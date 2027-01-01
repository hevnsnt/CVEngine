"""What one host costs in the database where a pass loops over hosts or CVEs.

The scope policy of a probe task (cveFeed.probe_scope) asks for each candidate name whether the organization excluded it. With a do-not-scan
network listed (and this server's own addresses always are), that question loads every stored address of the project, so asking it per name made a
route check's policy cost one full read per same-site host: a project with thousands of hosts held each route stage for minutes. The policy now
reads the exclusion set once per task and every name gets the same answer it got on its own.

The CVE correlation (cveFeed.correlation.collect_subdomain_matches) decides once per host whether the host is a name on a vendor's own service
(cveFeed.hosting.vendor_front) and where HTTP.sys answers (cveFeed.httpsys.sightings), before any loop over CVEs: the statements of a pass grow with
the hosts, never with the CVEs, and one host costs a fixed number of them. No network: example.test style names and documentation addresses.
"""
from django.db import connection
from django.test import TestCase

from cveFeed import correlation, exclusions, httpsys, kev_freshness, probe_scope
from cveFeed.models import CVEEntry, ExcludedAddress, HostExclusion
from startScan.models import IpAddress, Subdomain
from tests.test_httpsys import HttpSysFixture
from tests.test_httpsys import cve as bleed
from tests.test_httpsys_vendor_fronts import EXCHANGE_ONLINE, HTTPAPI
from tests.test_route_auth import RouteFixture

ADDRESS_READ = 'select distinct "startscan_ipaddress"."address"'  # exclusions._names_resolving_into: every stored address of the project


class Counter:
    """Every statement run inside the block (``connection.execute_wrapper``: no 9,000 statement cap, unlike ``CaptureQueriesContext``)."""

    def __init__(self):
        self.sql = []

    def __call__(self, execute, sql, params, many, context):
        self.sql.append(sql.lower())
        return execute(sql, params, many, context)

    def __enter__(self):
        self._wrap = connection.execute_wrapper(self)
        self._wrap.__enter__()
        return self

    def __exit__(self, *exc):
        self._wrap.__exit__(*exc)

    def count(self, fragment=''):
        return sum(1 for s in self.sql if fragment in s)


class RouteScopeCostTests(RouteFixture, TestCase):
    def policy(self, n_hosts):
        names = tuple(f'h{i}.rt.test' for i in range(n_hosts))
        scan = self.scan(names=names)
        ExcludedAddress.objects.create(org=self.project.org, cidr='192.0.2.0/24')  # a do-not-scan network: the address-aware read runs
        with Counter() as c:
            got = probe_scope.for_routes(self.project.id, scan, list(names[:3]))
        return got, c

    def test_the_address_read_is_once_per_task_whatever_the_number_of_same_site_hosts(self):
        small, c_small = self.policy(3)
        self.assertEqual(c_small.count(ADDRESS_READ), 1)
        ExcludedAddress.objects.all().delete()
        big, c_big = self.policy(40)
        self.assertEqual(c_big.count(ADDRESS_READ), 1)  # was one per planned and same-site host (43 here)
        self.assertGreater(len(big['hosts']), len(small['hosts']))  # the same-site hosts are listed
        self.assertLessEqual(c_big.count(), c_small.count() + 2)  # nothing else grows per host (the holder lookups are batched)

    def test_every_name_gets_the_answer_it_gets_on_its_own(self):
        names = ('a.rt.test', 'b.rt.test', 'c.rt.test', 'd.rt.test', 'e.rt.test')
        scan = self.scan(names=names[:3])
        self.scan(names=names[3:], ip='192.0.2.9')  # d and e resolve into the listed network
        HostExclusion.objects.create(org=self.project.org, host='b.rt.test')  # excluded by name
        ExcludedAddress.objects.create(org=self.project.org, cidr='192.0.2.0/24')  # d and e excluded by address
        alone = {n for n in names if exclusions.is_excluded(self.project.id, n)}
        self.assertEqual(alone, {'b.rt.test', 'd.rt.test', 'e.rt.test'})
        got = probe_scope.for_routes(self.project.id, scan, list(names))
        self.assertEqual(set(got['excluded']), alone)
        self.assertEqual({h for h in got['hosts'] if h.endswith('.rt.test')}, set(names) - alone)
        signed = probe_scope.for_signed_routes(self.project.id, list(names))
        self.assertEqual((set(signed['hosts']), set(signed['excluded'])), (set(names) - alone, alone))
        gate = probe_scope._Gate(self.project.id)
        self.assertEqual({n for n in names if gate.refusal(n)}, alone)

    def test_an_unreadable_name_list_still_excludes_everything(self):
        from unittest import mock
        from cvengine.resources import AddressExcluded
        self.scan(names=('a.rt.test', 'b.rt.test'))
        with mock.patch('cveFeed.exclusions.address_networks', side_effect=RuntimeError('db down')):
            gate = probe_scope._Gate(self.project.id)
            self.assertEqual((gate.refusal('a.rt.test'), gate.refusal('b.rt.test')), ('excluded', 'excluded'))
            with self.assertRaises(AddressExcluded):  # and the task is not built at all (fail closed, as before)
                probe_scope.for_signed_routes(self.project.id, ['a.rt.test', 'b.rt.test'])

    def test_the_kev_reread_reads_the_exclusion_set_once_per_project(self):
        scan = self.scan(names=('a.rt.test', 'b.rt.test', 'c.rt.test'))
        ExcludedAddress.objects.create(org=self.project.org, cidr='192.0.2.0/24')
        ids = list(Subdomain.objects.filter(scan_history=scan).values_list('pk', flat=True))
        from unittest import mock
        with mock.patch('cveFeed.exclusions.excluded_names', wraps=exclusions.excluded_names) as banned, \
                mock.patch('cveFeed.probes.plan_for_host', return_value=[{'probe': 'front-page', 'family': 'http', 'target': {}}]), mock.patch('cveFeed.probes.run_one'), \
                mock.patch('cveFeed.probes.recorrelate'), mock.patch('cvengine.resources.global_pause_requested', return_value=False):
            read = kev_freshness.reread(ids)
        self.assertEqual(read, 3)
        whole = [c for c in banned.call_args_list if not c.kwargs.get('names_only')]
        self.assertEqual((len(whole), banned.call_count), (1, 2))  # the address-aware read once, the scope rule's name read once: neither per host


class CorrelationCostTests(HttpSysFixture, TestCase):
    """Statements of one correlation pass: they do not grow with the CVEs, and each further host adds at most ``PER_HOST``."""
    PER_HOST = 40  # measured 2026-12: an IIS host costs well under this; the bound only stops a per-CVE or per-address read creeping in

    def cves(self, n, start=0):
        return [bleed(cve_id=f'CVE-2026-9{i:05d}') for i in range(start, start + n)]

    def pass_statements(self, scan_ids):
        cve_by_id, index = correlation.cve_pool()
        subs = list(correlation.candidate_subdomains(index).filter(scan_history_id__in=scan_ids))
        with Counter() as c:
            for sub in subs:
                correlation.collect_subdomain_matches(sub, index, cve_by_id, min_confidence=0.4, rows=[])
        return c, len(subs)

    def hosts(self, n, start=0):
        scans = []
        for i in range(start, start + n):
            scans.append(self.iis(name=f'web{i}.rt.test', address=f'203.0.113.{20 + i}')[0].pk)
        # and a tenant's autodiscover name on Microsoft 365: the vendor test runs for it too
        scans.append(self.host_scan(ports=[(80, 'http', '', '', {'scripts': {'http-headers': HTTPAPI}})], names=(f'autodiscover{start}.rt.test',),
                                    web=False, address=EXCHANGE_ONLINE).pk)
        return scans

    def test_the_statements_do_not_grow_with_the_cves(self):
        scans = self.hosts(2)
        self.cves(1)
        one, n_one = self.pass_statements(scans)
        self.cves(12, start=1)
        many, n_many = self.pass_statements(scans)
        self.assertEqual(n_one, n_many)
        self.assertEqual(many.count(), one.count(), '\n'.join(many.sql[:60]))
        self.assertEqual(many.count('startscan_ipaddress'), one.count('startscan_ipaddress'))

    def test_one_host_costs_a_fixed_number_of_statements(self):
        self.cves(5)
        small, n_small = self.pass_statements(self.hosts(1, start=0))
        big, n_big = self.pass_statements(self.hosts(4, start=10))
        per_host = (big.count() - small.count()) / max(1, n_big - n_small)
        self.assertGreater(n_big, n_small)
        self.assertLessEqual(per_host, self.PER_HOST)
        self.assertLessEqual(small.count() / n_small, self.PER_HOST)

    def test_the_vendor_test_reads_the_prefetched_addresses(self):
        self.cves(1)
        self.hosts(1)
        _pool, index = correlation.cve_pool()
        sub = correlation.candidate_subdomains(index).get(name='autodiscover0.rt.test')
        with Counter() as c:
            self.assertEqual(httpsys.vendor_service(sub), 'Microsoft 365')
        self.assertEqual(c.count(), 0)
        self.assertTrue(IpAddress.objects.filter(address=EXCHANGE_ONLINE).exists())
        self.assertTrue(CVEEntry.objects.exists())
