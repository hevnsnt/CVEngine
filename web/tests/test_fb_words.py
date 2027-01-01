"""Final review B: every surface follows the one rule of what is proven, also for a kept finding; and work that only waits for a newer Sentinel is no reason to assess."""
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.utils import timezone

from agentapi import services as svc
from agentapi.auth import create_token
from agentapi.models import Agent
from cveFeed import coverage_topup, kept_findings, openvas_scan, proof, report_data, situations, ssh_scan, triage, wpscan_scan
from cveFeed.models import CVEEntry, ProbeObservation
from startScan.models import Port, Vulnerability
from tests import test_fb_kept, test_kept_findings
from tests.fake_scanner import safe_info


class SurfaceTests(test_kept_findings.KeptBase):
    def kept(self):
        wpscan_scan.persist_report(self.scan, self.sub, 'https://www.example.com', test_fb_kept.PLUGIN)
        scan, _sub = self.later()
        kept_findings.carry(scan)
        row = Vulnerability.objects.select_related('subdomain', 'target_domain').get(source='wpscan')
        self.assertFalse(proof.finding_shown(row))
        return row

    def test_the_question_to_the_model(self):
        self.assertNotIn('proven', triage.describe(self.kept())['payload']['description'].lower())

    def test_the_report(self):
        entry = report_data._vulnerability_entry(self.kept(), 'smoke')
        self.assertFalse(entry['confirmed'])
        self.assertNotIn('proven', entry['description'].lower(), (entry['basis'], entry['description'][:160]))

    def test_a_session_opened_without_a_password_ranks_as_proven(self):
        """The host page says "Proven on" beside it, Situations and the emails rank it by ``vulnerability_proven_q``."""
        self.sub.ip_addresses.get().ports.add(Port.objects.create(number=22, service_name='ssh', state='open', protocol='tcp'))
        row = Vulnerability.objects.create(source='ssh-probe', template_id=ssh_scan.BYPASS_TEMPLATE_ID, name='bypass', severity=4, open_status=True, target_domain=self.domain,
                                           scan_history=self.scan, subdomain=self.sub, http_url='ssh://192.0.2.10:22', extracted_results=['vuln-sshhole: uid=0'], discovered_date=timezone.now())
        scan, _sub = self.later()
        kept_findings.carry(scan)
        row.refresh_from_db()
        self.assertTrue(row.description.startswith('Proven on'))
        self.assertTrue(Vulnerability.objects.filter(pk=row.pk).filter(situations.vulnerability_proven_q()).exists())


class OpenvasAfterThreeWeeks(test_kept_findings.KeptBase):
    def test_a_default_login_that_was_proven_still_counts_as_proven(self):
        CVEEntry.objects.create(cve_id='CVE-2099-4242', cvss=9.8, title='default login')
        evidence = {'oid': '1.3.6.1.4.1.25623.1.0.1', 'name': 'Default login', 'family': 'Default Accounts', 'port': '443/tcp', 'severity': 9.8, 'threat': 'High', 'qod': 99,
                    'qod_type': 'exploit', 'result': 'It was possible to log in as admin', 'cves': ['CVE-2099-4242'], 'urls': []}
        at = timezone.now()
        ProbeObservation.objects.create(project_id=self.project.pk, domain_id=self.domain.pk, host=self.sub.name, probe=openvas_scan.PROBE, port=443, kind=openvas_scan.OBS_KIND,
                                        product='1.3.6.1.4.1.25623.1.0.1', outcome='found', confidence=0.99, source='openvas', evidence=evidence, observed_at=at)
        openvas_scan.apply_observations(self.sub)
        row = Vulnerability.objects.get(source='openvas')
        self.assertIn(row.pk, proof.findings_shown_among([row.pk]), 'control: proven on the day it was found')
        ProbeObservation.objects.update(observed_at=at - timedelta(days=openvas_scan.FRESH_DAYS + 1))
        scan, _sub = self.later()
        with mock.patch.object(openvas_scan, '_enabled', return_value=True):
            openvas_scan.carry_forward(scan)
        kept_findings.carry(scan)
        row.refresh_from_db()
        self.assertEqual(row.scan_history_id, scan.pk, 'control: it was kept')
        self.assertIn(row.pk, proof.findings_shown_among([row.pk]), row.description[:120])


class NoReasonTests(test_kept_findings.KeptBase):
    def why(self, info):
        self.sub.ip_addresses.get().ports.add(Port.objects.create(number=22, service_name='ssh', product='OpenSSH', state='open', protocol='tcp', extra={'method': 'probed'}))
        token, _raw = create_token(User.objects.create_superuser('nr', 'nr@example.test', 'x'), 'nr')
        Agent.objects.create(token=token, name='Remote-1', kind='scanner', status='active', scope={'orgs': [], 'projects': [self.project.slug], 'hosts': []},
                             capabilities=['ssh_probe', 'nmap'], last_seen=timezone.now(), info=info)
        with mock.patch.object(coverage_topup, 'ASSESSED_CHECKS', frozenset(('ssh-inspection',))):
            return coverage_topup.why_due(self.project, [(timezone.now() - timedelta(days=2), self.sub.pk, self.sub.name)], timezone.now())

    def test_control_a_sentinel_that_can_take_it(self):
        self.assertTrue(self.why(safe_info()))

    def test_an_inspection_no_sentinel_may_take_is_no_reason_for_a_daily_assessment(self):
        self.assertEqual(self.why({'contract_version': 15}), {})


assert svc
