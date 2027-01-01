"""Final review A5. Each test states the rule, so a failure is a defect."""
from datetime import timedelta

from django.utils import timezone

from agentapi.sentinel_broker import _clean_openvas_result
from cveFeed import correlation, ledger, openvas_scan, templategen, wpscan_scan
from cveFeed.models import CVEEntry, CVEMatch, ProbeObservation
from startScan.models import Port, Vulnerability
from tests.test_ai_asked_once import exchange
from tests.test_fd_stays import B
from tests.test_fe_ends import ended
from tests.test_final_openvas import ITEM
from tests.test_final_stays import HOST
from tests.test_version_ranges import pg
from tests.test_version_truth import fresh

OID = ITEM['oid']


def probed(minutes):
    return {'method': 'probed', 'text_at': {'product': (timezone.now() + timedelta(minutes=minutes)).isoformat()}}


class FirstVersionOnThePort(B):
    """CHANGELOG: "neither does the first version ever read there"."""

    def test_the_version_came_from_another_port(self):
        ip = self.sub.ip_addresses.get()
        ip.ports.update(version='', cpe='', extra=probed(-1440))  # 443: nginx, no version
        ip.ports.add(Port.objects.create(number=8443, service_name='https', product='nginx', version='1.18.0', cpe='cpe:/a:nginx:nginx:1.18.0', state='open',
                                         protocol='tcp', extra=probed(-1440)))
        cve = pg('CVE-2099-3012', kev=True, cvss=9.8, vendor='F5', product='nginx', ranges=({'introduced': '1.0.0', 'fixed': '1.20.1'},))
        correlate = lambda sub: correlation.correlate_subdomain(fresh(sub), correlation.build_product_index([cve]), {cve.id: cve}, min_confidence=0.4)
        correlate(self.sub)
        templategen.record_outcomes(CVEEntry.objects.get(pk=cve.pk), [{'host': HOST, 'vulnerable': True, 'template_evidence': templategen.BEHAVIOR_EVIDENCE,
                                    'hit': {**exchange(HOST), 'template-id': 'lab-check', 'matched-at': f'https://{HOST}/x'}}],
                                    project=self.project.pk, template_id='lab-check')
        row = Vulnerability.objects.get(source='nuclei-cve')
        print('FG matches', list(CVEMatch.objects.filter(cve_entry=cve).values_list('matched_version', 'evidence__port', 'evidence__ports', 'template_result')),
              'finding', row.http_url, flush=True)
        ip.ports.filter(number=443).update(version='1.24.0', cpe='cpe:/a:nginx:nginx:1.24.0', extra=probed(5))  # the first version ever read on 443
        scan = self.begin()
        correlate(scan.subdomain_set.get())
        self.end(scan)
        print('FG after', list(CVEMatch.objects.filter(cve_entry=cve, scan_history=scan).values_list('matched_version', 'evidence__ports')), self.page(), flush=True)
        self.assertFalse(ended(row), row.not_seen_why)


class WordPressNote(B):
    def test_seen_again_takes_the_note_away(self):
        report = {'interesting_findings': [{'url': 'https://www.example.com/wp-config.bak', 'to_s': 'Backup', 'type': 'config_backup', 'interesting_entries': [],
                                            'references': {}}], 'version': {'number': '6.5'}}
        wpscan_scan.persist_report(self.scan, self.sub, 'https://www.example.com', report)
        scan, sub = self.later()
        wpscan_scan.persist_report(scan, sub, 'https://www.example.com', {'version': {'number': '6.5'}})
        ledger.record(wpscan_scan.SERVICE, [HOST], self.project.pk, scan)
        self.next_scan()
        row = Vulnerability.objects.get(template_id='wpscan:config_backup')
        self.assertIsNotNone(row.not_seen_at, 'control')
        scan, sub = self.later()
        wpscan_scan.persist_report(scan, sub, 'https://www.example.com', report)
        rows = Vulnerability.objects.filter(template_id='wpscan:config_backup')
        self.assertEqual([(r.pk, r.not_seen_at) for r in rows], [(row.pk, None)])


class HostileAnswers(B):
    def test_nothing_breaks_and_nothing_closes(self):
        openvas_scan.record_observations(self.project.pk, self.domain.pk, self.sub.name, [ITEM], True)
        bad = ({'tests_ran': [[OID], {OID: 1}, None, OID + '/udp'], 'tests_silent': [{'oid': OID, 'why': 'attacks'}, {'oid': [OID], 'why': []}, 5, None]},
               {'tests_ran': [], 'tests_ran_without_snmp': {OID: 1}, 'tests_silent': [{'oid': OID, 'why': ['<script>', 'a' * 5000, {}, [], 'changed']}]},
               {'tests_ran': [], 'tests_silent': {OID: ['changed']}},
               {'tests_ran': OID, 'tests_silent': 'x'})
        for body in bad:
            answers = openvas_scan.answers_of(_clean_openvas_result({'results': [], **body}))
            openvas_scan.record_observations(self.project.pk, self.domain.pk, self.sub.name, [], True, target={}, answers=answers)
            row = ProbeObservation.objects.get(host=self.sub.name)
            self.assertEqual(row.outcome, 'found', body)
            self.assertNotIn('<', openvas_scan.why_kept(row.evidence))
