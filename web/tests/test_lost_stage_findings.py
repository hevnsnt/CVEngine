"""A scan that lost a stage reports nothing as fixed (1.5.6.4).

A host is stored once per scan, so the row of a new scan starts without the technologies the technology pass of an earlier one read. When no scanner did the
pass this time, the row stayed without them, correlation found no CVE match on it, and the open match of the earlier scan was listed as resolved."""
import os
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.utils import timezone

from agentapi import services
from agentapi.models import Agent, SentinelTask
from agentapi.services import Ctx
from cveFeed import discovery, ledger, nuclei_scan
from cveFeed.models import AssetChange, CVEEntry, CVEMatch
from cvengine.resources import ScannerUnavailable
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, Technology
from tests.test_claim_wait import Clock
from tests.test_sentinel_dispatch import DispatchBase

HOST, IP = 'www.example.test', '192.0.2.10'


def nginx_line(host=HOST, version='1.18.0'):
    return {'host': host, 'template-id': 'nginx-version', 'matched-at': f'https://{host}', 'extracted-results': [version], 'info': {'name': 'Nginx', 'severity': 'info'}}


class LostStageBase(DispatchBase):
    def setUp(self):
        super().setUp()
        for target, kwargs in (('cveFeed.tasks.run_hygiene_task.delay', {}), ('agentapi.probe_dispatch.resolve_for', {'return_value': {(HOST, IP)}}),
                               ('cveFeed.discovery._announce', {})):
            patcher = mock.patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.dict(os.environ, {'CVENGINE_ASYNC_STAGES': '0', 'CVENGINE_SENTINEL_CLAIM_TIMEOUT': '5'})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.cve('CVE-2099-0001', 'nginx', '1.20.0')
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=2)
        Subdomain.objects.update(target_domain=self.domain)
        IpAddress.objects.update(org=self.org)  # an address is one row per organization, which every scan of it shares
        self.before = Subdomain.objects.get()

    def cve(self, cve_id, product, fixed):
        return CVEEntry.objects.create(cve_id=cve_id, kev=True, cvss=9.8, title=f'{product} bug', published_at=timezone.now(),
                                       affected=[{'product': product, 'ranges': [{'introduced': '1.0.0', 'fixed': fixed}]}])

    def found_by_the_technology_pass(self, age=timedelta(hours=200)):
        """The last scan read nginx 1.18.0 on the host in its technology pass, and the match is open."""
        from cveFeed.models import ServiceRun
        from cveFeed.tasks import correlate_cves
        self.before.technologies.add(Technology.objects.get_or_create(name='Nginx:1.18.0')[0])
        ledger.record('nuclei-light', [HOST], self.project.pk, self.scan)
        ServiceRun.objects.filter(service='nuclei-light').update(finished_at=timezone.now() - age)
        correlate_cves(scan_history_id=self.scan.pk)
        self.assertEqual(self.seen(self.before), ['CVE-2099-0001'])

    def seen(self, sub):
        return sorted(CVEMatch.objects.filter(subdomain=sub).exclude(ai_verdict='not_affected').values_list('cve_entry__cve_id', flat=True))

    def scan_again(self, force=True, **stages):
        """Another scan of the host. Returns its host row."""
        discovery.run_host_pipeline(self.domain.pk, [HOST], retest=force, force=force, by_person=True, **stages)
        row = Subdomain.objects.filter(name=HOST).order_by('-pk').first()
        self.assertNotEqual(row.pk, self.before.pk)
        return row

    def listed(self, **params):
        if not hasattr(self, 'reader'):
            self.reader = User.objects.create_superuser('reader', 'reader@example.test', 'x')
        rows = services.list_findings(Ctx(user=self.reader), self.project.slug, {'type': 'cve', **params})['results']
        return [CVEMatch.objects.get(pk=r['id']).cve_entry.cve_id for r in rows]

    def assertStillOpen(self, row, cve='CVE-2099-0001'):
        self.assertEqual(self.listed(diff='resolved'), [])
        self.assertFalse(CVEMatch.objects.filter(resolved_in_host__isnull=False).exists())
        self.assertEqual(self.seen(row), [cve])
        self.assertEqual(self.listed(), [cve])
        self.assertFalse(AssetChange.objects.filter(kind='tech_removed').exists())


class TechnologyPassTests(LostStageBase):
    def setUp(self):
        super().setUp()
        self.found_by_the_technology_pass()

    def test_no_scanner_is_live(self):
        row = self.scan_again()
        self.assertStillOpen(row)
        self.assertEqual(services._host_heat(row), services._host_heat(Subdomain.objects.get(pk=self.before.pk)))
        self.assertFalse(ledger.fresh('nuclei-light', [HOST], self.project.pk))  # the pass is still due

    def test_a_live_scanner_never_takes_the_task(self):
        self.make_sentinel(['nuclei_light'])
        clock = Clock(lambda second: Agent.objects.update(last_seen=timezone.now()))
        with clock.running():
            row = self.scan_again()
        self.assertEqual(set(SentinelTask.objects.filter(kind='nuclei_light').values_list('status', flat=True)), {'expired'})
        self.assertStillOpen(row)

    def test_the_scanner_goes_away_part_way(self):
        def stream(path, **kwargs):
            raise ScannerUnavailable('nuclei_light', 'the Sentinel did not return a result in time')
            yield
        self.assertStillOpen(self.scan_again(light_stream=stream))

    def test_the_pass_fails(self):
        def stream(path, **kwargs):
            raise RuntimeError('nuclei crashed')
            yield
        self.assertStillOpen(self.scan_again(light_stream=stream))

    def test_the_host_was_only_partly_checked_today_and_is_not_asked_again(self):
        ledger.record(ledger.failed_service('nuclei-light'), [HOST], self.project.pk, self.scan)
        self.assertStillOpen(self.scan_again(force=False, light_stream=lambda path, **kwargs: iter(())))

    def test_another_scan_holds_the_host(self):
        from contextlib import contextmanager

        @contextmanager
        def nobody_wins(service, assets):
            yield []
        with mock.patch('cveFeed.ledger.claim_many', nobody_wins):
            self.assertStillOpen(self.scan_again(light_stream=lambda path, **kwargs: iter(())))

    def test_what_a_part_of_the_pass_read_wins_over_the_last_scan(self):
        """The pass got through the host and was lost on the next chunk: the version it read is the host's, the older one does not come back."""
        IpAddress.objects.get(address=IP).ports.add(Port.objects.create(number=8443, state='open', protocol='tcp'))

        def stream(path, **kwargs):
            with open(path) as handle:
                if handle.read().split() != [HOST]:
                    raise ScannerUnavailable('nuclei_light', 'gone')
            yield nginx_line(version='1.27.0')
        with mock.patch.object(nuclei_scan, '_chunk_size', return_value=1):
            row = self.scan_again(light_stream=stream)
        self.assertEqual(sorted(row.technologies.values_list('name', flat=True)), ['Nginx:1.27.0'])

    def test_a_port_that_was_checked_only_in_part(self):
        class Stream:
            unreached, not_checked = set(), [{'target': HOST, 'reason': 'out of time'}]

            def __call__(self, path, **kwargs):
                return iter(())
        self.assertStillOpen(self.scan_again(light_stream=Stream()))
        self.assertStillOpen(self.scan_again(force=False, light_stream=lambda path, **kwargs: iter(())))  # held for a day: not asked, still open

    def test_a_product_the_last_pass_found_gone_does_not_come_back_when_the_next_ones_are_lost(self):
        def broken(path, **kwargs):
            raise RuntimeError('nuclei crashed')
            yield
        self.scan_again(light_stream=lambda path, **kwargs: iter(()))
        self.assertEqual(self.listed(diff='resolved'), ['CVE-2099-0001'])
        for stages in ({'light_stream': broken}, {}, {'light_stream': broken}):
            row = self.scan_again(**stages)
            self.assertEqual((list(row.technologies.all()), self.seen(row), self.listed()), ([], [], []))

    def test_a_pass_that_ran_and_no_longer_finds_it_still_resolves_it(self):
        row = self.scan_again(light_stream=lambda path, **kwargs: iter(()))
        self.assertEqual(self.seen(row), [])
        self.assertEqual(self.listed(diff='resolved'), ['CVE-2099-0001'])

    def test_a_pass_that_ran_and_reads_a_fixed_version_still_resolves_it(self):
        row = self.scan_again(light_stream=lambda path, **kwargs: iter([nginx_line(version='1.27.0')]))
        self.assertEqual(self.seen(row), [])
        self.assertEqual(self.listed(diff='resolved'), ['CVE-2099-0001'])

    def test_several_lost_passes_in_a_row_keep_it_and_the_next_one_that_runs_decides(self):
        for _scan in range(3):
            row = self.scan_again()
        self.assertStillOpen(row)
        self.scan_again(light_stream=lambda path, **kwargs: iter([nginx_line(version='1.27.0')]))
        self.assertEqual(self.listed(diff='resolved'), ['CVE-2099-0001'])


class PortScanTests(LostStageBase):
    """A lost port scan does not do the same: ports belong to the address, which both scans share, and only a scan that looked at a port closes it."""

    def setUp(self):
        super().setUp()
        from cveFeed.tasks import correlate_cves
        self.port = Port.objects.create(number=443, state='open', protocol='tcp', service_name='https', product='nginx', version='1.18.0', source='nmap')
        IpAddress.objects.get(address=IP).ports.add(self.port)
        correlate_cves(scan_history_id=self.scan.pk)
        self.assertEqual(self.seen(self.before), ['CVE-2099-0001'])

    def light(self, path, **kwargs):
        return iter(())

    def test_no_scanner_takes_the_port_scan(self):
        row = self.scan_again(light_stream=self.light)
        self.assertFalse(ledger.fresh('nmap-fast', [IP], self.project.pk))  # the port scan is still due
        self.assertStillOpen(row)

    def test_the_ports_are_found_and_the_fingerprint_is_lost(self):
        agent = self.make_sentinel(['naabu', 'nmap'])

        def second_passes(second):
            Agent.objects.update(last_seen=timezone.now())
            SentinelTask.objects.filter(kind='naabu', status='queued').update(status='done', agent=agent, result={'outcome': 'done', 'ports': {IP: [443, 8443]}})
        with Clock(second_passes).running():
            row = self.scan_again(light_stream=self.light)
        self.assertEqual(SentinelTask.objects.get(kind='nmap').status, 'expired')
        self.assertTrue(IpAddress.objects.get(address=IP).ports.filter(number=8443).exists())
        self.assertStillOpen(row)
