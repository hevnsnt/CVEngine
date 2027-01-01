"""The second round of the final review: what the page says about a check that did not run, and the last reviews of a day."""
import os
from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.utils import timezone

from cveFeed import finding_confirm, kept_findings, reviewer, safe_tools, service_intel, triage
from cveFeed.models import FindingReview, HygieneFinding, ReviewerSettings
from startScan.models import Port, Vulnerability
from tests.test_ai_asked_once import Lab
from tests.test_final_openvas import Shipped
from tests.test_kept_findings import KeptBase

S7 = 'Module: 6ES7 315-2EH14-0AB0\n  Version: 3.2.6\n  System Name: SIMATIC 300'


class NotAskedTests(Shipped, KeptBase):
    def filed(self, read_at):
        extra = {'scripts': {'s7-info': S7}, **({'text_at': {'scripts': read_at.isoformat()}} if read_at else {})}
        self.sub.ip_addresses.get().ports.add(Port.objects.create(number=102, service_name='iso-tsap', state='open', protocol='tcp', extra=extra))
        service_intel.record_service_findings(self.scan)
        return Vulnerability.objects.get(source='nmap')

    def test_the_page_says_that_the_port_was_not_asked_and_when_the_answer_is_from(self):
        read_at = self.scan.start_scan_date - timedelta(days=9)
        note = kept_findings.note_of(self.filed(read_at).description)
        self.assertEqual((note['proven'], note['proven_at']), (False, read_at.date().isoformat()))
        self.assertIn('Nothing was asked in the newest scan', note['why'])
        self.assertIn(safe_tools.NMAP_INDUSTRIAL, note['why'])

    def test_an_answer_without_a_date_says_it_without_a_day(self):
        self.assertTrue(self.filed(None).description.startswith('Nothing was asked in the newest scan'))

    def test_an_answer_of_this_scan_says_nothing(self):  # an older Sentinel still asks
        self.assertNotIn('Nothing was asked', self.filed(timezone.now() + timedelta(minutes=1)).description)

    def test_with_the_switch_on_it_says_nothing(self):
        with mock.patch.dict(os.environ, {safe_tools.NMAP_INDUSTRIAL: '1'}):
            self.assertNotIn('Nothing was asked', self.filed(self.scan.start_scan_date - timedelta(days=9)).description)


class RescanTests(Shipped, KeptBase):
    def text(self, **fields):
        row = Vulnerability.objects.create(**{'name': 'x', 'severity': 4, 'open_status': True, 'target_domain': self.domain, 'scan_history': self.scan,
                                              'subdomain': self.sub, 'discovered_date': timezone.now(), 'http_url': 'https://www.example.com/', **fields})
        text = finding_confirm.scanner_guide(row)['verdict']['not_affected']
        row.delete()
        return text

    def test_a_check_that_is_off_closes_nothing(self):
        self.assertIn('does not close the finding', self.text(source='node2shell', template_id='CVE-2026-111497'))
        self.assertIn('does not close the finding', self.text(source='nmap', template_id='s7-info', http_url='tcp://192.0.2.10:102'))
        with mock.patch.dict(os.environ, {safe_tools.NODE2SHELL: '1'}):
            self.assertIn('A rescan closes the finding.', self.text(source='node2shell', template_id='CVE-2026-111497'))

    def test_a_held_template_closes_nothing(self):
        with mock.patch('cveFeed.held_templates.held', return_value=True):
            self.assertIn('held', self.text(source='nuclei', template_id='x', template='http/cves/2024/x.yaml'))
        with mock.patch('cveFeed.held_templates.held', return_value=False):
            text = self.text(source='nuclei', template_id='x', template='http/cves/2024/x.yaml')
        self.assertIn('leaves the host page with the next scan after its check ran again in full', text)
        self.assertNotIn('closes the finding.', text)

    def test_the_check_of_one_cve_says_what_ends_it_and_who_closes_it(self):
        text = self.text(source='nuclei-cve', template_id='lab-check', name='CVE-2026-1111: x')
        for part in ('ran again in full and did not match', 'a version outside the range of the CVE was read on the same service', 'until a person closes it'):
            self.assertIn(part, text)
        self.assertNotIn('closes the finding.', text)


class ReviewsOfADayTests(Lab):
    def setUp(self):
        super().setUp()
        cache.clear()
        self.addCleanup(cache.clear)
        ReviewerSettings.objects.update_or_create(pk=ReviewerSettings.current().pk, defaults={'enabled': True, 'review_daily_max': 5})
        for n in range(12):
            HygieneFinding.objects.create(domain=self.domain, host='www.example.com', check_name=f'c{n}', severity=2, title='t')
        triage.track(list(HygieneFinding.objects.select_related('domain')))

    def answer(self, packet):
        FindingReview.objects.create(triage_id=int(packet['ref'][1:]), project=self.project, review_key='a' * 40, verdict='true_open', confidence='high', outcome='recorded')

    def test_an_answer_is_not_counted_twice_and_a_packet_given_back_is_free_again(self):
        first = reviewer.next_packets(10)
        self.assertEqual(len(first), 4)  # one of five is kept for known exploited CVEs
        self.assertEqual(reviewer.next_packets(10), [])
        self.answer(first[0])
        self.assertEqual(reviewer.next_packets(10), [])
        pk = int(first[1]['ref'][1:])
        cache.delete(f'cvengine:reviewer:lease:{pk}')  # the lease ran out: the container never answered
        self.assertEqual(len(reviewer.next_packets(10)), 1)
