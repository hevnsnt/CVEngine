"""An open CVE match is never listed as resolved because a stage did not run. The match rests on what one stage read (a technology, a port's service); when no
scanner does that stage in the next run, the new host row keeps what the last one read."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from agentapi import services
from agentapi.services import Ctx
from cveFeed import ledger, tech_carry
from cveFeed.models import CVEEntry, CVEMatch, HostAssessment, ServiceRun
from startScan.models import IpAddress, Port, Subdomain, Technology
from tests.test_busy_target import HOST, IP
from tests.test_unfinished_run import Lose, RescanBase


class LostStageTests(RescanBase):
    def setUp(self):
        super().setUp()
        from cveFeed import correlation
        for cache in (correlation._INDEX_CACHE, correlation._LOCAL_CACHE):  # the clock stands still, so each test's catalog has the stamp of the one before
            cache.clear()
            cache.update(key=None, value=None)
        CVEEntry.objects.create(cve_id='CVE-2099-0001', kev=True, cvss=9.8, title='nginx bug', published_at=timezone.now(),
                                affected=[{'product': 'nginx', 'ranges': [{'introduced': '1.0.0', 'fixed': '1.20.0'}]}])
        self.before = Subdomain.objects.get(scan_history=self.scan)

    def technology(self, hours=200):
        """The technology pass of an earlier run read nginx 1.18.0, so many hours ago."""
        self.before.technologies.add(Technology.objects.get_or_create(name='Nginx:1.18.0')[0])
        ledger.record('nuclei-light', [HOST], self.project.pk, self.scan)
        ServiceRun.objects.filter(service='nuclei-light').update(finished_at=timezone.now() - timedelta(hours=hours))

    def service(self):
        """The port scan of an earlier run read nginx 1.18.0 on port 443."""
        port = Port.objects.create(number=443, service_name='https', product='nginx', version='1.18.0', state='open', protocol='tcp', is_uncommon=False)
        IpAddress.objects.filter(address=IP).update(org=self.project.org)  # as discovery makes it: one row per address and organization, which every scan shares
        IpAddress.objects.get(address=IP).ports.add(port)

    def run_again(self, front=False):
        from cveFeed.tasks import correlate_cves
        correlate_cves(scan_history_id=self.scan.pk)
        self.assertEqual(CVEMatch.objects.count(), 1)
        job = HostAssessment.objects.create(project=self.project, domain=self.domain, host=HOST, front=front, source='person' if front else 'topup')
        from cveFeed import host_assessment
        host_assessment.execute(job.pk)
        return self.until_ended(job)

    def assertStillOpen(self, job):
        now = Subdomain.objects.get(scan_history_id=job.scan_id, name=HOST)
        self.assertEqual(list(CVEMatch.objects.exclude(resolved_in_host=None).values_list('subdomain_id', flat=True)), [])
        listed = services.list_findings(Ctx(user=self.node.ctx.user), self.project.slug, {'diff': 'resolved'})['results']
        self.assertEqual([r.get('cve') for r in listed], [])
        self.assertEqual(CVEMatch.objects.filter(subdomain=now, remediation_status='open').count(), 1)  # the row that is current now has it

    def test_a_technology_pass_no_live_scanner_took(self):
        self.technology()
        Lose(self, lambda t: t.kind == 'nuclei_light', times=99)
        job = self.run_again()
        self.assertEqual(job.status, 'inconclusive')
        self.assertStillOpen(job)

    def test_a_technology_pass_with_no_scanner_for_it(self):
        self.technology()
        type(self.node.agent).objects.filter(pk=self.node.agent.pk).update(capabilities=[k for k in self.node.kinds if k != 'nuclei_light'])
        self.assertStillOpen(self.run_again())

    def test_a_fresh_reading_with_no_scanner_for_the_pass(self):
        self.technology(hours=1)
        type(self.node.agent).objects.filter(pk=self.node.agent.pk).update(capabilities=[k for k in self.node.kinds if k != 'nuclei_light'])
        self.assertStillOpen(self.run_again())

    def test_a_technology_pass_that_broke(self):
        self.technology()
        with mock.patch('cveFeed.nuclei_scan.record_reached', side_effect=RuntimeError('boom')):
            self.assertStillOpen(self.run_again())

    def test_a_pass_that_ran_and_did_not_see_the_product_still_resolves_the_match(self):
        self.technology()
        job = self.run_again()
        self.assertEqual(job.status, 'completed', job.error)
        self.assertEqual(CVEMatch.objects.exclude(resolved_in_host=None).count(), 1)

    def test_a_lost_port_scan(self):
        self.service()
        Lose(self, lambda t: t.kind == 'nmap', times=99)
        job = self.run_again(front=True)
        self.assertEqual(job.status, 'inconclusive')
        self.assertNotIn('nmap', self.node.ran)
        self.assertStillOpen(job)

    def test_a_lost_port_scan_of_a_host_that_moved(self):
        """Nobody read the ports of the new address, so nobody knows whether the product still runs."""
        self.service()
        Lose(self, lambda t: t.kind == 'nmap', times=99)
        self.node.names[HOST] = '192.0.2.77'
        with mock.patch('agentapi.probe_dispatch.resolve_for', return_value={(HOST, '192.0.2.77')}):
            job = self.run_again(front=True)
        self.assertEqual(list(Subdomain.objects.get(scan_history_id=job.scan_id).ip_addresses.values_list('address', flat=True)), ['192.0.2.77'])
        self.assertEqual(CVEMatch.objects.exclude(resolved_in_host=None).count(), 0)

    def test_a_lost_technology_pass_of_a_host_that_moved_is_not_known(self):
        """What ran at the old address is not stated of the new one, and neither is that it is gone."""
        self.technology()
        Lose(self, lambda t: t.kind == 'nuclei_light', times=99)
        self.node.names[HOST] = '192.0.2.77'
        with mock.patch('agentapi.probe_dispatch.resolve_for', return_value={(HOST, '192.0.2.77')}):
            job = self.run_again(front=True)
        now = Subdomain.objects.get(scan_history_id=job.scan_id)
        self.assertEqual(list(now.ip_addresses.values_list('address', flat=True)), ['192.0.2.77'])
        self.assertEqual(job.status, 'inconclusive')
        self.assertEqual(now.technologies.filter(name__startswith='Nginx').count(), 0)
        self.assertEqual(CVEMatch.objects.filter(subdomain=now).count(), 0)
        self.assertEqual(CVEMatch.objects.exclude(resolved_in_host=None).count(), 0)

    def test_a_host_that_moved_and_was_port_scanned_resolves_the_match_of_the_old_address(self):
        self.service()
        self.node.names[HOST] = '192.0.2.77'
        self.node.result = lambda task, real=self.node.result: {**real(task), 'hosts': [{'ip': '192.0.2.77', 'ports': []}]} if task['kind'] == 'nmap' else real(task)
        with mock.patch('agentapi.probe_dispatch.resolve_for', return_value={(HOST, '192.0.2.77')}):
            self.run_again(front=True)
        self.assertIn('nmap', self.node.ran)
        self.assertEqual(CVEMatch.objects.exclude(resolved_in_host=None).count(), 1)


class CarryTests(RescanBase):
    def test_what_the_last_wordpress_or_firewall_scan_read_stays_while_its_next_one_waits(self):
        from django.utils import timezone as tz
        from startScan.models import ScanHistory
        before = Subdomain.objects.get(scan_history=self.scan)
        before.technologies.add(Technology.objects.get_or_create(name='Old Plugin:1.0')[0])
        scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.scan.scan_type, start_scan_date=tz.now(), scan_status=1, results_dir='/tmp')
        row = Subdomain.objects.create(scan_history=scan, target_domain=self.domain, name=HOST)
        tech_carry.carry_waiting(scan, self.project.pk, [HOST], 'wpscan')
        self.assertEqual(row.technologies.count(), 0)  # that scan never ran on the host: it has nothing to keep
        ledger.record('wpscan', [HOST], self.project.pk, self.scan)
        ServiceRun.objects.filter(service='wpscan').update(finished_at=tz.now() - timedelta(hours=900))
        tech_carry.carry_waiting(scan, self.project.pk, [HOST], 'wpscan')
        self.assertEqual(list(row.technologies.values_list('name', flat=True)), ['Old Plugin:1.0'])
