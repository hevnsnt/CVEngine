"""The path of one CVE stays cheap on a large project, a host the organization does not scan by address is never queued, and the lists lead with proven and
then known exploited matches nothing has decided (cveFeed.proof, cveFeed.validation_gate)."""
from unittest import mock

from django.db import connection
from django.test import RequestFactory
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi import services
from agentapi.models import DnsReading
from cveFeed import exclusions, hot_validation, proof, validation, validation_gate
from cveFeed.models import CVEEntry, CVEMatch, ExcludedAddress, OnDemandValidation
from startScan.models import IpAddress, Port, Subdomain, Technology
from tests.test_proof_path import RANGE, Base

HOSTS = 20000


class BigInventoryTests(Base):
    """20,000 hosts, of which three run the product. What is read follows those three."""

    def fill(self, count, start=0):
        now = timezone.now()
        subs = Subdomain.objects.bulk_create([Subdomain(name=f'h{n}.example.com', target_domain=self.domain, scan_history=self.scan, discovered_date=now)
                                              for n in range(start, start + count)], batch_size=2000)
        ips = IpAddress.objects.bulk_create([IpAddress(address=f'2001:db8::{n:x}') for n in range(start, start + count)], batch_size=2000)
        ports = Port.objects.bulk_create([Port(number=443, protocol='tcp', state='open', product=f'Appliance {n % 40}', version='1.0') for n in range(count)], batch_size=2000)
        techs = [Technology.objects.get_or_create(name=f'Widget {n}:1.{n}')[0] for n in range(40)]
        Subdomain.ip_addresses.through.objects.bulk_create(
            [Subdomain.ip_addresses.through(subdomain_id=s.pk, ipaddress_id=i.pk) for s, i in zip(subs, ips)], batch_size=5000)
        IpAddress.ports.through.objects.bulk_create(
            [IpAddress.ports.through(ipaddress_id=i.pk, port_id=p.pk) for i, p in zip(ips, ports)], batch_size=5000)
        Subdomain.technologies.through.objects.bulk_create(
            [Subdomain.technologies.through(subdomain_id=s.pk, technology_id=techs[n % 40].pk) for n, s in enumerate(subs)], batch_size=5000)

    def path(self):
        """``(answer, statements, the most rows one statement returned)``."""
        most = []

        def count(execute, sql, params, many, context):
            out = execute(sql, params, many, context)
            most.append(context['cursor'].rowcount)
            return out
        with CaptureQueriesContext(connection) as seen, connection.execute_wrapper(count):
            answer = proof.cve_path(self.cve, self.project.pk)
        return answer, len(seen), max(most)

    def test_the_cost_follows_the_hosts_that_run_the_product_not_the_inventory(self):
        self.match(self.host('affected.example.com', '1.18.0', '192.0.2.10'))
        self.host('fixed.example.com', '1.24.0', '192.0.2.11')
        self.host('hidden.example.com', '', '192.0.2.12')
        self.fill(200)
        proof.cve_path(self.cve, self.project.pk)  # what is read once per process is read
        small, few, _rows = self.path()
        self.fill(HOSTS - 200, start=200)
        with connection.cursor() as cursor:
            cursor.execute('ANALYZE')
        self.assertGreaterEqual(Subdomain.objects.count(), HOSTS)
        large, many, rows = self.path()
        self.assertEqual({h['host']: h['state'] for h in large['hosts']},
                         {'affected.example.com': proof.NEEDS_FACT, 'fixed.example.com': proof.RULED_OUT, 'hidden.example.com': proof.NEEDS_FACT})
        self.assertEqual(small['considered'], large['considered'])
        self.assertEqual(few, many)  # the same statements for 200 hosts and for 20,000
        self.assertLessEqual(many, 30)
        self.assertLess(rows, 200)  # and none of them returned the inventory: the longest lists the names the server knows
        self.assertFalse(large['partial'])

    def test_the_products_are_read_from_their_index(self):
        self.fill(3000)
        with connection.cursor() as cursor:
            cursor.execute('ANALYZE "startScan_port"')
            cursor.execute('EXPLAIN ' + proof._PORT_PRODUCTS)
            plan = '\n'.join(row[0] for row in cursor.fetchall())
        self.assertIn('port_product_idx', plan)
        self.assertNotIn('Seq Scan on "startScan_port"', plan)

    def test_more_matches_make_no_more_statements(self):
        self.match(self.host('a0.example.com', '1.18.0', '192.0.2.20'))
        proof.cve_path(self.cve, self.project.pk)
        _one, few, _rows = self.path()
        for n in range(1, 12):
            self.match(self.host(f'a{n}.example.com', '1.18.0', f'192.0.2.{20 + n}'))
        many_answer, many, _rows = self.path()
        self.assertEqual(many_answer['considered'], 12)
        self.assertLessEqual(many, few + 1)

    def test_an_answer_cut_short_says_so(self):
        for n in range(3):
            self.host(f'b{n}.example.com', '', f'192.0.2.{40 + n}')
        with mock.patch.object(proof, 'MAX_SURVEY_ROWS', 2):
            answer = proof.cve_path(self.cve, self.project.pk)
        self.assertTrue(answer['partial'])
        self.assertFalse(proof.cve_path(self.cve, self.project.pk)['partial'])


class AddressGateTests(Base):
    """The organization's do-not-scan list holds addresses. A host that points into one makes no job."""

    def setUp(self):
        super().setUp()
        self.cve.kev = True
        self.cve.save()
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        self.m = self.match(self.sub)
        (self.row,) = self.track(self.m)

    def exclude(self, cidr):
        ExcludedAddress.objects.create(org=self.org, cidr=cidr)
        exclusions.forget()

    def assert_held(self):
        self.assertEqual(validation_gate.refusals(self.project.pk, ['www.example.com']), {'www.example.com': validation_gate.ADDRESS})
        with mock.patch('cveFeed.tasks.validate_match_on_demand.apply_async') as queued, mock.patch('cveFeed.hot_validation._backfill_projects', return_value=0):
            self.assertEqual(hot_validation.enqueue(self.row, 'fire'), 'held')
            self.assertGreaterEqual(hot_validation.sweep()['held'], 1)
        queued.assert_not_called()
        self.assertEqual(validation.due_ids(self.project.pk), [])
        self.assertFalse(OnDemandValidation.objects.exists())

    def test_a_host_with_a_stored_address_on_the_list_is_not_queued(self):
        self.assertEqual(validation_gate.refusals(self.project.pk, ['www.example.com']), {})
        self.exclude('192.0.2.0/28')
        self.assert_held()

    def test_a_host_that_moved_onto_the_list_is_not_queued(self):
        self.exclude('198.51.100.0/24')
        self.assertEqual(validation_gate.refusals(self.project.pk, ['www.example.com']), {})
        now = timezone.now()
        DnsReading.objects.create(project=self.project, name='www.example.com', address='198.51.100.7', status='held', first_seen=now, last_seen=now)
        self.assert_held()

    def test_a_list_that_cannot_be_read_holds_every_host(self):
        with mock.patch('cveFeed.exclusions.address_networks', side_effect=RuntimeError('down')):
            self.assertEqual(validation_gate.refusals(self.project.pk, ['www.example.com']), {'www.example.com': validation_gate.ADDRESS})

    def test_a_person_is_told_at_once_and_no_job_is_made(self):
        self.exclude('192.0.2.10/32')
        ctx = mock.Mock(user=None, token=None)
        with mock.patch.object(services, 'get_one_project', return_value=(self.project, None)), self.assertRaises(services.ApiError) as raised:
            services.validate_match_now(ctx, self.project.slug, self.m.pk)
        self.assertIn('do-not-scan', str(raised.exception))
        self.assertFalse(OnDemandValidation.objects.exists())

    def test_the_lookup_is_the_same_number_of_statements_for_many_hosts(self):
        self.exclude('198.51.100.0/24')
        names = ['www.example.com'] + [self.host(f'n{n}.example.com', '', f'192.0.2.{100 + n}').name for n in range(20)]
        validation_gate.address_held(self.project.pk, names)
        with self.assertNumQueries(3):  # the list, the answers of the Sentinels, the stored addresses
            self.assertEqual(validation_gate.address_held(self.project.pk, names), set())


class OrderTests(Base):
    """Proven, then known exploited and undecided, then the rest by heat."""

    def test_a_known_exploited_match_that_needs_one_fact_follows_proven(self):
        kev = CVEEntry.objects.create(cve_id='CVE-2099-7101', cvss=5.0, kev=True, affected=RANGE, published_at=timezone.now())
        hot = CVEEntry.objects.create(cve_id='CVE-2099-7102', cvss=10.0, exploit_db=True, affected=RANGE, published_at=timezone.now())
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        other = self.host('two.example.com', '', '192.0.2.11')
        plain = self.match(sub, cve=hot, confidence=0.99)
        ruled = self.match(sub, version='1.24.0', in_range=False, cve=kev, confidence=0.98)
        needs = self.match(other, version='', in_range=None, cve=kev, confidence=0.4)
        proven = self.match(sub, template_result='vulnerable', confidence=0.3)
        rows = list(CVEMatch.objects.annotate(lead=proof.lead_rank_expr()).order_by('-lead', '-confidence').values_list('pk', 'lead'))
        self.assertEqual(rows, [(proven.pk, 2), (needs.pk, 1), (plain.pk, 0), (ruled.pk, 0)])

    def test_both_pages_open_on_that_order(self):
        kev = CVEEntry.objects.create(cve_id='CVE-2099-7101', cvss=5.0, kev=True, affected=RANGE, published_at=timezone.now())
        hot = CVEEntry.objects.create(cve_id='CVE-2099-7102', cvss=10.0, exploit_db=True, affected=RANGE, published_at=timezone.now())
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        plain, needs = self.match(sub, cve=hot, confidence=0.99), self.match(sub, version='', in_range=None, cve=kev, confidence=0.4)
        proven = self.match(sub, template_result='vulnerable', confidence=0.3)
        want = [proven.pk, needs.pk, plain.pk]
        ctx = mock.Mock(user=None, token=None)
        params = RequestFactory().get('/', {'status': ''}).GET
        with mock.patch.object(services, 'get_project', return_value=(self.project, None)):
            matches = services.list_matches(ctx, self.project.slug, params)
            findings = services.list_findings(ctx, self.project.slug, RequestFactory().get('/', {'type': 'cve', 'status': 'all'}).GET)
        self.assertEqual([m['id'] for m in matches['results']], want)
        self.assertEqual([f['id'] for f in findings['results']], want)
        self.assertEqual([m['proof']['state'] for m in matches['results']], [proof.PROVEN, proof.NEEDS_FACT, proof.NEEDS_FACT])
