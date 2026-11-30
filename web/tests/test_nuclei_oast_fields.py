"""Audit N1 and N3: what nuclei reports beside a match reaches the finding, and the proof moves it up the list.

- A Sentinel's nuclei finding keeps the out-of-band callback (``interaction``), the curl command, the address and port reached, the CWE ids, the CVSS
  vector and the template's verified flag, through the broker's clean-up, the reshaping into a nuclei line and ``parse_nuclei_result``; malformed values are
  dropped, and a client that sends none gets none.
- A finding whose template saw the target call back is confirmed by that callback: it shows fire from its severity without waiting for a validation, a
  pending or clean triage does not hold it back, and the Python and database forms of the heat agree.
- A verified template's own CVSS score lifts its severity to the CVSS band; an unverified one keeps the template's severity.
- The finding detail shows the proof, the curl command and the callback.
"""
from django.test import SimpleTestCase

from agentapi import sentinel_broker, sentinel_dispatch, services
from cveFeed import nuclei_priority, threat
from cveFeed.models import Triage
from cveFeed.threat import FIRE, HEAT_RANK, SMOKE
from cvengine.tasks import parse_nuclei_result, save_vulnerability
from startScan.models import Vulnerability
from tests.test_heat_135 import Base

NAMES = {rank: heat for heat, rank in HEAT_RANK.items()}
INTERACTION = {'protocol': 'dns', 'unique_id': 'cn1abc', 'full_id': 'x.cn1abc', 'q_type': 'A', 'remote_address': '198.51.100.9',
               'timestamp': '2026-11-30T10:00:00Z', 'raw_request': ';; QUESTION\ncn1abc.oast.pro. IN A', 'raw_response': ';; ANSWER'}
SENT = {'template_id': 'CVE-2021-44228', 'name': 'Log4Shell', 'severity': 'high', 'host': 'app.example.test', 'matched_at': 'https://app.example.test/api',
        'type': 'http', 'cve_ids': ['CVE-2021-44228'], 'cvss_score': 10.0, 'cwe_ids': ['cwe-917', 'CWE-502', 'nope'],
        'cvss_metrics': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 'verified': True, 'ip': '203.0.113.7', 'port': 8443,
        'curl_command': "curl -X 'GET' -H 'Authorization: [REDACTED]' 'https://app.example.test/api'", 'interaction': INTERACTION}


class BrokerTests(SimpleTestCase):
    def test_the_new_fields_are_kept(self):
        (finding,), dropped = sentinel_broker._clean_findings([SENT])
        self.assertEqual(dropped, 0)
        self.assertEqual(finding['cwe_ids'], ['CWE-917', 'CWE-502'])
        self.assertEqual(finding['cvss_metrics'], SENT['cvss_metrics'])
        self.assertIs(finding['verified'], True)
        self.assertEqual((finding['ip'], finding['port']), ('203.0.113.7', 8443))
        self.assertEqual(finding['curl_command'], SENT['curl_command'])
        self.assertEqual(finding['interaction'], INTERACTION)

    def test_malformed_values_are_dropped_and_an_old_client_gets_none(self):
        bad = {**SENT, 'cwe_ids': 'CWE-1', 'cvss_metrics': 'AV:N; rm', 'verified': 'yes', 'ip': '999.1.1.1', 'port': True,
               'curl_command': '', 'interaction': {'unique_id': 'x'}}
        (finding,), _ = sentinel_broker._clean_findings([bad])
        (old,), _ = sentinel_broker._clean_findings([{k: v for k, v in SENT.items() if k not in sentinel_broker._nuclei_extras(SENT)}])
        for row in (finding, old):
            for key in ('cwe_ids', 'cvss_metrics', 'verified', 'ip', 'port', 'curl_command', 'interaction'):
                self.assertNotIn(key, row)

    def test_the_callback_text_is_clipped(self):
        (finding,), _ = sentinel_broker._clean_findings([{**SENT, 'interaction': {**INTERACTION, 'raw_request': 'A' * 9000}}])
        self.assertLessEqual(len(finding['interaction']['raw_request']), sentinel_broker.MAX_INTERACTION_TEXT + 40)


class IngestTests(SimpleTestCase):
    def parsed(self, finding):
        (clean,), _ = sentinel_broker._clean_findings([finding])
        return parse_nuclei_result(sentinel_dispatch._finding_to_nuclei_line(clean))

    def test_a_sentinel_finding_reaches_the_model_fields(self):
        data = self.parsed(SENT)
        self.assertEqual((data['ip_address'], data['port'], data['verified']), ('203.0.113.7', 8443, True))
        self.assertEqual(data['oast_interaction'], INTERACTION)
        self.assertEqual(data['curl_command'], SENT['curl_command'])
        self.assertEqual(data['cvss_metrics'], SENT['cvss_metrics'])
        self.assertEqual(sorted(data['cwe_ids']), ['CWE-502', 'CWE-917'])
        self.assertIn(nuclei_priority.OAST_TAG, data['tags'])
        self.assertEqual(data['severity'], 4)  # high, verified, CVSS 10: filed critical

    def test_nuclei_s_own_line_is_read_the_same_way(self):
        line = {'template': 't', 'template-id': 't', 'type': 'http', 'ip': '203.0.113.7', 'port': '443',
                'interaction': {'protocol': 'http', 'unique-id': 'u', 'remote-address': '198.51.100.9'},
                'info': {'name': 'n', 'severity': 'medium', 'tags': ['oast'], 'metadata': {'verified': False}}}
        data = parse_nuclei_result(line)
        self.assertEqual((data['ip_address'], data['port'], data['verified']), ('203.0.113.7', 443, False))
        self.assertEqual(data['oast_interaction'], {'protocol': 'http', 'unique_id': 'u', 'remote_address': '198.51.100.9'})
        self.assertEqual(data['severity'], 2)

    def test_a_line_without_the_fields_adds_none(self):
        data = parse_nuclei_result({'template': 't', 'template-id': 't', 'type': 'http', 'info': {'name': 'n', 'severity': 'low', 'tags': ['x']}})
        for key in ('ip_address', 'port', 'verified', 'oast_interaction'):
            self.assertNotIn(key, data)
        self.assertEqual(data['tags'], ['x'])


class SeverityTests(SimpleTestCase):
    def test_a_verified_template_s_cvss_lifts_its_severity(self):
        self.assertEqual(nuclei_priority.effective_severity(2, 9.8, True), 4)
        self.assertEqual(nuclei_priority.effective_severity(2, 7.5, True), 3)
        self.assertEqual(nuclei_priority.effective_severity(2, 9.8, False), 2)  # unverified: the template's own severity
        self.assertEqual(nuclei_priority.effective_severity(2, 9.8, None), 2)
        self.assertEqual(nuclei_priority.effective_severity(4, 5.0, True), 4)  # never lowered
        self.assertEqual(nuclei_priority.effective_severity(3, None, True), 3)
        self.assertEqual(nuclei_priority.effective_severity(1, True, True), 1)


class HeatTests(Base):
    def finding(self, name, interaction=None, severity=3, validation=None, status='triaged', classification='likely'):
        v = Vulnerability.objects.create(name=name, severity=severity, source='nuclei', template_id=name, subdomain=self.sub, target_domain=self.domain,
                                         scan_history=self.scan, open_status=True, oast_interaction=interaction)
        if validation is not None:
            Triage.objects.create(project=self.project, domain=self.domain, host=self.sub.name, kind='nuclei', vulnerability=v,
                                  classification=classification, status=status, validation_status=validation)
        return v

    def heats(self):
        vulns = Vulnerability.objects.select_related('triage').prefetch_related('cve_ids', 'tags')
        sql = dict(Vulnerability.objects.annotate(h=threat.finding_heat_rank_expr()).values_list('pk', 'h'))
        return {v.pk: (threat.finding_heat(v, hot_names=set()), NAMES.get(sql[v.pk])) for v in vulns}

    def test_an_out_of_band_callback_shows_fire_without_a_validation(self):
        proven = self.finding('blind-rce', INTERACTION, validation='no_check')
        pending = self.finding('blind-ssrf', INTERACTION, validation='none', status='pending', classification='')
        clean = self.finding('blind-xxe', INTERACTION, validation='clean')
        untriaged = self.finding('blind-ldap', INTERACTION)
        plain = self.finding('unauth-psql', None, validation='no_check')
        empty = self.finding('odd-row', {'unique_id': 'x'}, validation='no_check')  # no protocol: no callback
        heats = self.heats()
        for v in (proven, pending, clean, untriaged):
            self.assertEqual(heats[v.pk], (FIRE, FIRE), v.name)
        for v in (plain, empty):
            self.assertEqual(heats[v.pk], (SMOKE, SMOKE), v.name)
        self.assertTrue(threat.finding_confirmed(Vulnerability.objects.get(pk=proven.pk)))

    def test_save_stores_the_fields(self):
        data = parse_nuclei_result(sentinel_dispatch._finding_to_nuclei_line(sentinel_broker._clean_findings([SENT])[0][0]))
        vuln, _ = save_vulnerability(**data, target_domain=self.domain, scan_history=self.scan, subdomain=self.sub, http_url=SENT['matched_at'])
        vuln.refresh_from_db()
        self.assertEqual((vuln.ip_address, vuln.port, vuln.verified, vuln.severity), ('203.0.113.7', 8443, True, 4))
        self.assertEqual(vuln.oast_interaction, INTERACTION)
        self.assertIn(nuclei_priority.OAST_TAG, {t.name for t in vuln.tags.all()})
        how = services._how_found_vulnerability(vuln)
        steps = {s['label']: s['value'] for s in how['steps']}
        self.assertIn('confirmed out-of-band', steps['Out-of-band proof'])
        self.assertIn('198.51.100.9', steps['Out-of-band proof'])
        self.assertEqual(steps['Address reached'], '203.0.113.7:8443')
        self.assertTrue(steps['Template verified'].startswith('yes'))
        self.assertEqual(steps['CVSS vector'], SENT['cvss_metrics'])
        self.assertEqual(how['excerpts']['curl_command'], SENT['curl_command'])
        self.assertEqual(how['excerpts']['oast_request'], INTERACTION['raw_request'])
