"""Second review: what the services answer and the update step cost, and whether the step can be stopped, doubled or passed by a scan."""
import json
import random
import resource
import time
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.db import connection
from django.test import TestCase
from django.utils import timezone

from agentapi import service_inventory
from agentapi.auth import create_token
from cveFeed import correlation, source_versions, upgrade_backfills
from cveFeed.models import BackgroundCursor, ProbeObservation
from dashboard.models import ProjectMembership
from startScan.models import IpAddress, Port, ScanHistory, Subdomain
from tests.test_agentapi import call
from tests.test_version_ranges import pg
from tests.test_version_sources import VersionFixture


class Many(VersionFixture, TestCase):
    def setUp(self):
        super().setUp()
        cache.clear()
        correlation._INDEX_CACHE.update(key=None, value=None)

    def populate(self, count, start=0, per_host=2, extra=lambda i, n: {'method': 'probed'}, **fields):
        scan = ScanHistory.objects.filter(domain=self.domain).first() or self.host_scan(web=False)
        subs = Subdomain.objects.bulk_create([Subdomain(name=f'n{i}.rt.test', target_domain=self.domain, scan_history=scan) for i in range(start, start + count)])
        ips = IpAddress.objects.bulk_create([IpAddress(address=f'100.{64 + i // 62500}.{i // 250 % 250}.{i % 250 + 1}') for i in range(start, start + count)])
        numbers = [80, 443, *range(8000, 8000 + per_host)][:per_host]
        ports = Port.objects.bulk_create([Port(**{'number': n, 'protocol': 'tcp', 'state': 'open', 'service_name': 'http', 'last_seen': timezone.now(), 'extra': extra(i, n), **fields})
                                          for i in range(len(ips)) for n in numbers], batch_size=5000)
        Subdomain.ip_addresses.through.objects.bulk_create([Subdomain.ip_addresses.through(subdomain_id=s.pk, ipaddress_id=i.pk) for s, i in zip(subs, ips)], batch_size=5000)
        IpAddress.ports.through.objects.bulk_create([IpAddress.ports.through(ipaddress_id=ips[k // per_host].pk, port_id=p.pk) for k, p in enumerate(ports)], batch_size=5000)
        with connection.cursor() as cursor:
            cursor.execute('ANALYZE')
        return subs

    def cost(self, work):
        count = [0]

        def tally(execute, sql, params, many, context):
            count[0] += 1
            return execute(sql, params, many, context)
        begun = time.monotonic()
        with connection.execute_wrapper(tally):
            out = work()
        return count[0], round(time.monotonic() - begun, 2), out


class ServicesCost(Many):
    def test_services_of_20000_hosts(self):
        user = User.objects.create_user('m', password='***')
        ProjectMembership.objects.create(user=user, project=self.project, role='user')
        token = create_token(user, 't')[1]
        self.populate(20000, product='nginx')
        now = timezone.now()
        for probe, kind, product, outcome in (('vsrc:web-identity', 'version', 'nginx', 'hidden'), ('headers-root', 'version', 'nginx', 'hidden'), ('web-answer', 'banner', 'http', 'found')):
            ProbeObservation.objects.bulk_create([ProbeObservation(
                project=self.project, domain=self.domain, host=f'n{i}.rt.test', probe=probe, port=443, kind=kind, product=product, version='', outcome=outcome, source='t',
                evidence={'raw': 'GET /: HTTP 200\nserver: nginx'}, observed_at=now) for i in range(20000)], batch_size=2000)
        before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        queries, seconds, out = self.cost(lambda: service_inventory._compute(self.project))
        after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        print(f'\nRV2 COST compute: {queries} queries, {seconds} s, {out["coverage"]["services"]} services, kept {len(json.dumps(out))} bytes, peak memory {before // 1024} to {after // 1024} MB')
        cache.clear()
        for label, query in (('cold measure', '?page_size=0'), ('warm measure', '?page_size=0'), ('warm page of 100', '?page_size=100'), ('warm page 300', '?page=300&page_size=100'),
                             ('warm search', '?q=n1234&page_size=50')):
            queries, seconds, got = self.cost(lambda q=query: call(token, 'GET', f'/api/v1/projects/pr/services{q}'))
            print(f'RV2 COST {label}: status {got[0]}, {queries} queries, {seconds} s, {len(json.dumps(got[1], default=str))} bytes, {len(got[1]["results"])} rows of {got[1]["count"]}')
        self.assertLess(len(json.dumps(out)), 1_000_000)


class CatchUp(Many):
    TITLES = ('Apache Tomcat/9.0.30', 'Welcome to nginx!', 'Grafana', 'Login', 'Example Domain', 'Plesk Obsidian 18.0.61')

    def text(self, i, n):
        rnd = random.Random(i * 7 + n)
        return {'method': 'probed', 'scripts': {'http-title': self.TITLES[rnd.randrange(6)], 'http-server-header': rnd.choice(('nginx/1.18.0', 'Apache', 'Microsoft-IIS/10.0', 'cloudflare')),
                                                'http-headers': '\n  Server: nginx/1.18.0\n  X-Powered-By: PHP/7.4.33\n  Content-Type: text/html\n  \n  (Request type: HEAD)\n'}}

    def test_rate_of_the_step(self):
        """First run over realistic text with 400 CVEs in the pool, then a second run over the same hosts."""
        for i in range(100):
            pg(f'CVE-2097-1{i:03}', cvss=7.5, vendor='F5', product='nginx', ranges=({'introduced': '1.0.0', 'fixed': f'1.{i % 40 + 1}.0'},))
            pg(f'CVE-2097-2{i:03}', cvss=7.5, vendor='PHP Group', product='PHP', ranges=({'introduced': '7.0.0', 'fixed': f'7.4.{i % 60}'},))
        self.populate(1500, extra=self.text)
        for label in ('first', 'again'):
            queries, seconds, out = self.cost(lambda: source_versions.catch_up_port_texts(apply=True))
            print(f'\nRV2 STEP {label}: 1,500 hosts, 3,000 ports: {queries} queries, {seconds} s, {out}')

    def test_ports_with_no_text_cost_little(self):
        self.populate(4000, extra=lambda i, n: {'method': 'table'})
        queries, seconds, out = self.cost(lambda: source_versions.catch_up_port_texts(apply=True))
        print(f'\nRV2 STEP empty: 4,000 hosts, 8,000 ports: {queries} queries, {seconds} s, {out}')

    def test_a_scan_that_ends_between_two_runs_is_read(self):
        self.populate(6, extra=self.text)
        self.assertFalse(source_versions.catch_up_port_texts(apply=True, batch=2, seconds=0)['finished'])
        self.populate(2, start=100, extra=lambda i, n: {'method': 'probed', 'scripts': {'http-title': 'Apache Tomcat/9.0.99'}})
        self.assertTrue(source_versions.catch_up_port_texts(apply=True, batch=2)['finished'])
        self.assertEqual(ProbeObservation.objects.filter(version='9.0.99').values('host').distinct().count(), 2)

    def test_a_host_that_fails_does_not_stop_the_step_and_is_not_silently_done(self):
        subs = self.populate(4, extra=lambda i, n: {'method': 'probed', 'scripts': {'http-title': 'Apache Tomcat/9.0.30'}})
        real = source_versions.nmap_readings

        def bad(sub, ports):
            if sub.pk == subs[1].pk:
                raise ValueError('x')
            return real(sub, ports)
        with mock.patch.object(source_versions, 'nmap_readings', bad):
            self.assertEqual(upgrade_backfills.run_one('backfill_port_texts'), 'done')
        self.assertEqual(ProbeObservation.objects.filter(version='9.0.30').values('host').distinct().count(), 3)

    def test_a_correlation_that_fails_keeps_the_place(self):
        """The readings of a batch are stored, its correlation dies: the next run must correlate that batch, although its readings are no longer new."""
        self.populate(2, extra=lambda i, n: {'method': 'probed', 'scripts': {'http-title': 'Apache Tomcat/9.0.30'}})
        pg('CVE-2097-0001', kev=True, cvss=9.8, vendor='Apache Software Foundation', product='Apache Tomcat', ranges=({'introduced': '9.0.0', 'fixed': '9.0.31'},))
        from cveFeed.models import CVEMatch
        with mock.patch.object(correlation, 'correlate_subdomains', side_effect=RuntimeError('worker killed')):
            self.assertEqual(upgrade_backfills.run_one('backfill_port_texts'), 'failed')
        self.assertEqual(ProbeObservation.objects.filter(version='9.0.30').values('host').distinct().count(), 2)
        self.assertEqual(upgrade_backfills.run_one('backfill_port_texts'), 'done')
        self.assertEqual(CVEMatch.objects.count(), 2, 'the hosts whose correlation was cut short were never matched')

    def test_the_step_runs_after_the_steps_it_reads_from(self):
        order = list(upgrade_backfills.BACKFILLS)
        at = order.index('backfill_port_texts')
        self.assertTrue(all(order.index(n) < at for n in ('trim_flooded_ports', 'backfill_recog_readings', 'backfill_identities', 'backfill_source_versions')))
        self.assertLess(at, order.index('rerate_findings'))
        self.assertFalse(BackgroundCursor.objects.filter(lane=source_versions.CATCH_UP_LANE).exists())
