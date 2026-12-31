"""The update step that reads stored port text can be stopped, doubled, passed by a scan and cut in the middle of a batch (from the second review of the version work)."""
import random
from unittest import mock

from django.core.cache import cache
from django.db import connection
from django.test import TestCase
from django.utils import timezone

from cveFeed import correlation, source_versions, upgrade_backfills
from cveFeed.models import BackgroundCursor, ProbeObservation
from startScan.models import IpAddress, Port, ScanHistory, Subdomain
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


class CatchUp(Many):
    TITLES = ('Apache Tomcat/9.0.30', 'Welcome to nginx!', 'Grafana', 'Login', 'Example Domain', 'Plesk Obsidian 18.0.61')

    def text(self, i, n):
        rnd = random.Random(i * 7 + n)
        return {'method': 'probed', 'scripts': {'http-title': self.TITLES[rnd.randrange(6)], 'http-server-header': rnd.choice(('nginx/1.18.0', 'Apache', 'Microsoft-IIS/10.0', 'cloudflare')),
                                                'http-headers': '\n  Server: nginx/1.18.0\n  X-Powered-By: PHP/7.4.33\n  Content-Type: text/html\n  \n  (Request type: HEAD)\n'}}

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
