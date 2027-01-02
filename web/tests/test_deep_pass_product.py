"""A product only the weekly deep pass saw stays on the host after an ordinary scan (1.5.6.4).

Its login page states no version. The reading is stored by host name, and a new scan was given the stored versions only: the product left the host page and the
review list with the next ordinary scan, and its matches were listed as resolved until the next deep pass."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from agentapi import services
from cveFeed import correlation, panel_versions
from cveFeed.models import CVEMatch, ProbeObservation
from startScan.models import SubdomainTechnology, Vulnerability
from tests.test_lost_stage_findings import HOST, LostStageBase

CVE, TEMPLATE = 'CVE-2099-0002', 'teamcity-login-panel'
CPE = 'cpe:2.3:a:jetbrains:teamcity'


class DeepPassTests(LostStageBase):
    def setUp(self):
        super().setUp()
        correlation._INDEX_CACHE.update(key=None, value=None)
        self.cve(CVE, 'TeamCity', '2026.1.2')
        line = {'host': HOST, 'template-id': TEMPLATE, 'matched-at': f'https://{HOST}/login.html', 'info': {'name': 'TeamCity Login Panel - Detect', 'severity': 'info', 'tags': ['panel']}}
        index = {TEMPLATE: {'name': 'TeamCity Login Panel - Detect', 'vendor': 'jetbrains', 'product': 'teamcity', 'part': 'a'}}
        with mock.patch('cveFeed.nuclei_templates.panel_products', return_value=index):
            collector = panel_versions.Collector()
            collector.offer(line, self.before)
            collector.flush()
        self.finding = Vulnerability.objects.create(name='TeamCity Login Panel - Detect', template_id=TEMPLATE, severity=0, source='nuclei', open_status=True,
                                                    subdomain=self.before, target_domain=self.domain, scan_history=self.scan, http_url=f'https://{HOST}/login.html')
        self.reading = ProbeObservation.objects.get(probe='vsrc:panel')
        self.assertEqual((self.reading.outcome, self.reading.version), ('hidden', ''))
        self.assertEqual(self.seen(self.before), [CVE])

    def ordinary(self):
        """An ordinary scan in which every pass runs and none of them sees the login page."""
        return self.scan_again(light_stream=lambda path, **kwargs: iter(()))

    def test_it_stays_with_its_match(self):
        seen_at = timezone.now() - timedelta(days=5)
        ProbeObservation.objects.update(observed_at=seen_at)
        for _scan in range(2):
            row = self.ordinary()
            self.assertEqual(self.seen(row), [CVE])
            self.assertEqual(self.listed(diff='resolved'), [])
            self.assertEqual(self.listed(status='review'), [CVE])
        link = SubdomainTechnology.objects.get(subdomain=row)
        self.assertEqual((link.source, link.observed_at, link.cpe.startswith(CPE)), ('vsrc:panel', seen_at, True))  # as old as it is, not as the scan

    def test_not_once_the_deep_passes_no_longer_see_it(self):
        ProbeObservation.objects.update(observed_at=timezone.now() - timedelta(days=13))  # two weekly passes
        row = self.ordinary()
        self.assertEqual((self.seen(row), self.listed(diff='resolved')), ([], [CVE]))

    def test_not_once_its_finding_was_closed(self):
        Vulnerability.objects.update(open_status=False)
        self.assertEqual(self.seen(self.ordinary()), [])

    def test_not_beside_a_version_of_the_same_product(self):
        line = {'host': HOST, 'template-id': 'teamcity-detect', 'matched-at': f'https://{HOST}', 'extracted-results': ['2026.2'], 'info': {'name': 'TeamCity', 'severity': 'info'}}
        row = self.scan_again(light_stream=lambda path, **kwargs: iter([line]))
        self.assertEqual(list(row.technologies.values_list('name', flat=True)), ['TeamCity:2026.2'])
        self.assertEqual(self.seen(row), [])
