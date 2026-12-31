"""Final review B: cveFeed.kept_findings in the merged result. Each test states the rule, so a failure is the defect."""
import os
import time
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi import services as svc
from agentapi.services import Ctx
from cveFeed import counts, finding_lifecycle, kept_findings, node2shell_scan, proof, safe_tools, situations, triage, wpscan_scan
from cveFeed.models import AIJob, Triage
from dashboard.models import Org, Project
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, Vulnerability
from targetApp.models import Domain
from tests import ai_queue, test_kept_findings
from tests.test_triage import reply

PLUGIN = {'version': {'number': '6.5'}, 'plugins': {'contact-form': {'version': {'number': '5.1'}, 'vulnerabilities': [
    {'title': 'Contact Form < 5.2 - SQL Injection', 'fixed_in': '5.2', 'cvss': {'score': 9.8}, 'references': {'cve': ['2099-1111']}}]}}}
LOG = {'interesting_findings': [{'url': 'https://www.example.com/wp-content/debug.log', 'to_s': 'Debug log', 'type': 'debug_log', 'interesting_entries': [], 'references': {}}],
       'version': {'number': '6.5'}}


class FbBase(test_kept_findings.KeptBase):
    def setUp(self):
        super().setUp()
        self.root = User.objects.create_superuser('fb', 'fb@example.test', 'x')

    def page(self, slug=None):
        rows = svc.list_hosts(Ctx(user=self.root), slug or self.project.slug, {})['results']
        return {h['host']: (h['heat'], h['vuln_count']) for h in rows}

    def status(self, scan, status):
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=status)


class WindowTests(FbBase):
    """The finding must stay on the host page while the next scan is running, and after one that is stopped or fails."""

    def go(self, end):
        self.prove()
        self.assertEqual(self.page()['www.example.com'], ('fire', 1))
        scan, _sub = self.later()
        self.status(scan, 1)
        self.assertEqual(self.page()['www.example.com'], ('fire', 1), 'control: before the stage')
        kept_findings.carry(scan)  # what discovery does before the targeted pass, the triage and the change log
        if end is not None:
            self.status(scan, end)
        return self.page()['www.example.com'], counts.exposed_host_count()

    def test_while_the_scan_is_still_running(self):
        self.assertEqual(self.go(None), (('fire', 1), 1))

    def test_after_the_scan_was_stopped(self):
        self.assertEqual(self.go(3), (('fire', 1), 1))

    def test_after_the_scan_failed(self):
        self.assertEqual(self.go(0), (('fire', 1), 1))

    def test_control_after_success(self):
        self.assertEqual(self.go(2), (('fire', 1), 1))


class LostWriteTests(FbBase):
    """carry reads every row first and saves whole rows one by one: what is written in between is lost."""

    def during(self, write):
        self.prove()
        scan, _sub = self.later()
        real = kept_findings._describe

        def slow(row, observation):
            write()
            return real(row, observation)
        with mock.patch.object(kept_findings, '_describe', slow):
            kept_findings.carry(scan)
        return self.finding()

    def test_a_person_accepts_the_risk_meanwhile(self):
        row = self.during(lambda: Vulnerability.objects.filter(source='node2shell').update(
            remediation_status='accepted_risk', remediation_note='agreed with the owner', remediation_by=self.root))
        self.assertEqual((row.remediation_status, row.remediation_note), ('accepted_risk', 'agreed with the owner'))

    def test_the_check_closes_it_meanwhile(self):
        row = self.during(lambda: Vulnerability.objects.filter(source='node2shell').update(open_status=False))
        self.assertIs(row.open_status, False)


class PersonTests(FbBase):
    def test_what_a_person_decided_stays_through_three_scans(self):
        for status in ('accepted_risk', 'false_positive', 'fixed'):
            with self.subTest(status):
                Vulnerability.objects.all().delete()
                self.prove()
                Vulnerability.objects.update(remediation_status=status, remediation_note='mine', remediation_by=self.root, assignee=self.root)
                for _n in range(3):
                    scan, _sub = self.later()
                    kept_findings.carry(scan)
                row = self.finding()
                self.assertEqual((row.remediation_status, row.remediation_note, row.assignee_id, row.scan_history_id), (status, 'mine', self.root.pk, scan.pk))
                self.assertEqual(self.page()['www.example.com'][1], 0)

    def test_an_older_copy_a_person_dismissed_speaks_for_the_finding(self):
        """Two copies from before upserts: the older one a person marked false positive, the newer one open. earlier_copy takes the person's."""
        self.prove()
        old = self.finding()
        Vulnerability.objects.filter(pk=old.pk).update(remediation_status='false_positive', remediation_by=self.root, remediation_note='lab')
        scan, sub = self.later()
        old.pk = old.id = None
        old._state.adding = True
        old.scan_history, old.subdomain, old.remediation_status, old.remediation_note, old.remediation_by = scan, sub, 'open', '', None
        old.save()
        latest, _sub = self.later()
        kept_findings.carry(latest)
        shown = Vulnerability.objects.get(scan_history=latest)
        self.assertEqual(shown.remediation_status, 'false_positive')


class ScopeTests(FbBase):
    def test_another_organizations_row_of_the_same_name_is_left_alone(self):
        self.prove()
        now = timezone.now()
        org = Org.objects.create(name='Other', slug='fb-other')
        project = Project.objects.create(name='Other', slug='fb-other', org=org, insert_date=now)
        domain = Domain.objects.create(name='example.org', project=project, insert_date=now)
        scan = ScanHistory.objects.create(domain=domain, scan_type=self.engine, start_scan_date=now, scan_status=2)
        sub = Subdomain.objects.create(name='www.example.com', target_domain=domain, scan_history=scan, discovered_date=now)
        sub.ip_addresses.set(self.sub.ip_addresses.all())
        self.assertEqual(kept_findings.carry(scan), 0)
        self.assertEqual(self.finding().scan_history_id, self.scan.pk)

    def test_a_host_two_targets_of_one_project_hold_counts_once_after_each_scan(self):
        self.prove()
        now = timezone.now()
        second = Domain.objects.create(name='www.example.com', project=self.project, insert_date=now)
        for domain in (second, self.domain, second):
            scan = ScanHistory.objects.create(domain=domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
            sub = Subdomain.objects.create(name='www.example.com', target_domain=domain, scan_history=scan, discovered_date=now)
            sub.ip_addresses.set(self.sub.ip_addresses.all())
            kept_findings.carry(scan)
            rows = [h for h in svc.list_hosts(Ctx(user=self.root), self.project.slug, {})['results'] if h['host'] == 'www.example.com']
            self.assertEqual(max(h['vuln_count'] for h in rows), 1, [(h['target'], h['vuln_count']) for h in rows])
            self.assertEqual(Vulnerability.objects.filter(open_status=True).count(), 1)


class WordTests(FbBase):
    """Only what a check showed is called proven (cveFeed.proof)."""

    def shown(self, source):
        scan, _sub = self.later()
        kept_findings.carry(scan)
        row = Vulnerability.objects.get(source=source)
        page = svc.list_hosts(Ctx(user=self.root), self.project.slug, {})['results']
        kept = [v['kept'] for h in page for v in h['vulns'] if v['kept']]
        return row, kept, row.pk in proof.findings_shown_among([row.pk])

    def test_a_plugin_version_in_an_advisorys_range_is_not_proven(self):
        wpscan_scan.persist_report(self.scan, self.sub, 'https://www.example.com', PLUGIN)
        row, kept, shown = self.shown('wpscan')
        self.assertFalse(shown)
        self.assertTrue(kept, 'control: it was kept')
        self.assertNotIn('proven', row.description.lower(), row.description[:200])

    def test_an_openvas_banner_inference_is_not_proven(self):
        Vulnerability.objects.create(source='openvas', template_id='openvas:1.3.6.1.4.1.25623.1.0.1', name='OpenVAS: nginx < 1.20', severity=3, open_status=True,
                                     target_domain=self.domain, scan_history=self.scan, subdomain=self.sub, http_url='www.example.com:443/tcp',
                                     description='OpenVAS detection quality 30% (remote_banner_unreliable): a version or banner inference; Not confirmed.', discovered_date=timezone.now())
        row, _kept, shown = self.shown('openvas')
        self.assertFalse(shown)
        self.assertNotIn('proven on', row.description.lower(), row.description[:300])


class MovedTests(FbBase):
    def test_a_crash_check_of_another_server_does_not_prove_the_one_the_name_points_to_now(self):
        """The name moved to a new address; the check is off, so nobody asked the new server. Kept is right, proven is not (proof: never on an address the host left)."""
        self.prove()
        scan, sub = self.later(addresses=False)
        ip = IpAddress.objects.create(address='192.0.2.99')
        ip.ports.add(Port.objects.create(number=443, service_name='https', product='nginx', state='open', protocol='tcp'))
        sub.ip_addresses.add(ip)
        self.assertEqual(kept_findings.carry(scan), 1)
        row = self.finding()
        self.assertFalse(Vulnerability.objects.filter(pk=row.pk).filter(situations.vulnerability_proven_q()).exists(), row.description[:200])


class ReturnTests(FbBase):
    def test_a_port_that_closed_for_one_scan_brings_the_finding_back(self):
        self.prove()
        port = self.sub.ip_addresses.get().ports.all()
        port.update(state='closed')
        scan, _s = self.later()
        self.assertEqual(kept_findings.carry(scan), 0)
        port.update(state='open')
        scan, _s = self.later()
        self.assertEqual(kept_findings.carry(scan), 1)
        self.assertEqual(self.finding().scan_history_id, scan.pk)


class PaidAgainTests(FbBase):
    def test_a_kept_finding_asks_the_ai_nothing_new(self):
        """The same finding with the same evidence: how many questions do the scans between two weekly WordPress scans cost?"""
        ai_queue.configure('anthropic')
        wpscan_scan.persist_report(self.scan, self.sub, 'https://www.example.com', PLUGIN)
        fake = mock.Mock()
        fake.name, fake.model = 'anthropic', 'm'
        fake.complete.side_effect = lambda *a, **k: reply('likely')
        asked = []

        def triaged():
            row = Vulnerability.objects.select_related('subdomain', 'target_domain').get(source='wpscan')
            triage.run_triage(triage.track([row]))
            ai_queue.serve(fake)
            asked.append((fake.complete.call_count, Triage.objects.get(vulnerability=row).signature[:8]))
        triaged()
        for day in range(1, 5):
            scan, sub = self.later()
            if day == 3:
                wpscan_scan.persist_report(scan, sub, 'https://www.example.com', PLUGIN)
            kept_findings.carry(scan)
            triaged()
        print('FB-ASKED', asked, flush=True)
        self.assertEqual(asked[-1][0], 1, asked)

    def test_an_answer_that_closed_it_survives_the_note(self):
        ai_queue.configure('anthropic')
        wpscan_scan.persist_report(self.scan, self.sub, 'https://www.example.com', PLUGIN)
        row = Vulnerability.objects.select_related('subdomain', 'target_domain').get(source='wpscan')
        (tri, _d), = triage.track([row])
        Triage.objects.filter(pk=tri.pk).update(status='triaged', classification='not_applicable')
        scan, _sub = self.later()
        kept_findings.carry(scan)
        triage.track([Vulnerability.objects.select_related('subdomain', 'target_domain').get(source='wpscan')])
        self.assertEqual(Triage.objects.get(pk=tri.pk).classification, 'not_applicable')


class SpeedTests(FbBase):
    def test_a_host_with_three_thousand_findings(self):
        now = timezone.now()
        Vulnerability.objects.bulk_create([Vulnerability(
            source='wpscan', template_id=f'wpscan:WordPress plugin p{n}', name=f'WordPress plugin p{n} 1.0: flaw {n}', severity=3, open_status=True,
            target_domain=self.domain, scan_history=self.scan, subdomain=self.sub, http_url='https://www.example.com', description='x' * 1000, response='y' * 4000,
            discovered_date=now) for n in range(3000)], batch_size=500)
        for turn in range(2):
            scan, _sub = self.later()
            started = time.monotonic()
            with CaptureQueriesContext(connection) as queries:
                self.assertEqual(kept_findings.carry(scan), 3000)
            print('FB-SPEED', turn, 'seconds', round(time.monotonic() - started, 2), 'statements', len(queries), flush=True)
        self.assertLess(len(queries), 300)


assert os and finding_lifecycle and safe_tools and AIJob and node2shell_scan and timedelta


class ClosedMeanwhileTests(FbBase):
    def test_a_partial_rescan_that_is_stopped_after_the_stage_hides_a_finding_of_the_full_scan(self):
        """The common shape: the daily assessment of one host is stopped or fails late; the last full scan is still the inventory."""
        self.prove()
        scan, _sub = self.later()
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=1, tasks=['host_pipeline'])
        kept_findings.carry(scan)
        self.status(scan, 3)
        listed = svc.list_findings(Ctx(user=self.root), self.project.slug, {'kind': 'vulnerability'})
        print('FB-LISTED', listed.get('count') or listed.get('total') or len(listed.get('results', [])), self.page(), flush=True)
        self.assertEqual(self.page()['www.example.com'], ('fire', 1))


class SshAddressTests(FbBase):
    def test_a_partly_finished_wordpress_scan_does_not_take_a_finding_off_the_host(self):
        """A WordPress scan that was cut off says nothing about what it did not reach."""
        from cveFeed import ledger
        report = {'interesting_findings': [{'url': 'https://www.example.com/wp-config.bak', 'to_s': 'Backup', 'type': 'config_backup', 'interesting_entries': [], 'references': {}}],
                  'version': {'number': '6.5'}}
        wpscan_scan.persist_report(self.scan, self.sub, 'https://www.example.com', report)
        scan, copy = self.later()
        wpscan_scan.persist_report(scan, copy, 'https://www.example.com', {'version': {'number': '6.5'}, 'cvengine_partial': 'cut'})
        ledger.record(wpscan_scan.PARTIAL_SERVICE, [copy.name], self.project.pk, scan)
        kept_findings.carry(scan)
        self.assertEqual(Vulnerability.objects.get(template_id='wpscan:config_backup').scan_history_id, scan.pk)
