"""The review queue (cveFeed.counts.held_q): what cannot be judged yet is listed apart, not counted as open work.

A CVE match whose CVE publishes no affected version range can be neither confirmed nor ruled out, and a nuclei hit the false-positive screen
could not check against the host's catch-all page may be that page. Both stay out of the actionable list, the counts, the heat and the host score,
and are listed under status=review. The hit leaves the queue when a later run screens it; the match when its CVE gains a range."""
from django.test import TestCase
from django.utils import timezone

from agentapi import services
from cveFeed import counts, nuclei_fp
from cveFeed.models import CVEEntry, CVEMatch
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain, Vulnerability, VulnerabilityTags
from targetApp.models import Domain


class ReviewQueueTests(TestCase):
    def setUp(self):
        org = Org.objects.create(name='Rq', slug='rq')
        self.project = Project.objects.create(name='Rq', slug='rq', insert_date=timezone.now(), org=org)
        self.domain = Domain.objects.create(name='rq.test', project=self.project, insert_date=timezone.now())
        engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=engine, scan_status=2, start_scan_date=timezone.now())
        self.sub = Subdomain.objects.create(name='app.rq.test', target_domain=self.domain, scan_history=self.scan)
        kev = CVEEntry.objects.create(cve_id='CVE-2026-80001', title='x', cvss=9.8, kev=True, published_at=timezone.now())
        ranged = CVEEntry.objects.create(cve_id='CVE-2026-80002', title='x', cvss=9.8, published_at=timezone.now())
        self.unknown = CVEMatch.objects.create(cve_entry=kev, subdomain=self.sub, source='tech', matched_product='Acme Portal', matched_version='',
                                               version_in_range=None, confidence=0.5, evidence={'source': 'tech', 'unbounded': True})
        self.ranged = CVEMatch.objects.create(cve_entry=ranged, subdomain=self.sub, source='tech', matched_product='Acme Portal', matched_version='2.1',
                                              version_in_range=True, confidence=0.6, evidence={'source': 'tech'})
        self.unscreened = self.vuln('Catch-all page hit', tags=[nuclei_fp.UNSCREENED_TAG])
        self.screened = self.vuln('Real hit')

    def vuln(self, name, tags=()):
        v = Vulnerability.objects.create(scan_history=self.scan, subdomain=self.sub, target_domain=self.domain, source='nuclei', name=name,
                                         severity=3, template_id=name.lower().replace(' ', '-'), http_url='https://app.rq.test/x', open_status=True)
        for tag in tags:
            v.tags.add(VulnerabilityTags.objects.get_or_create(name=tag)[0])
        return v

    def listed(self, status, kind):
        return set(services._finding_sources(self.project, {'status': status, 'type': kind})[kind].values_list('pk', flat=True))

    def test_the_tag_is_the_screen_s_own(self):
        self.assertEqual(counts.UNSCREENED_TAG, nuclei_fp.UNSCREENED_TAG)

    def test_held_items_leave_the_actionable_list_and_are_listed_for_review(self):
        self.assertEqual(self.listed('review', 'cve'), {self.unknown.pk})
        self.assertEqual(self.listed('actionable', 'cve'), {self.ranged.pk, self.unknown.pk})  # a known exploited CVE is in the default list as well
        self.unknown.cve_entry.kev = False
        self.unknown.cve_entry.save()
        self.assertEqual(self.listed('actionable', 'cve'), {self.ranged.pk})
        self.assertEqual(self.listed('actionable', 'scanner'), {self.screened.pk})
        self.assertEqual(self.listed('review', 'scanner'), {self.unscreened.pk})
        self.assertIn(self.unknown.pk, self.listed('all', 'cve'))  # still in the history of everything
        self.assertEqual(self.listed('review', 'hygiene'), set())

    def test_held_items_are_not_counted_or_live(self):
        self.assertEqual(set(counts.exposed_matches().values_list('pk', flat=True)), {self.ranged.pk})
        self.assertEqual(set(counts.actionable_findings(Vulnerability.objects.all()).values_list('pk', flat=True)), {self.screened.pk})
        matches, findings = counts.exposure_sources()
        self.assertEqual((set(matches.values_list('pk', flat=True)), set(findings.values_list('pk', flat=True))), ({self.ranged.pk}, {self.screened.pk}))
        self.assertFalse(counts.match_is_live(self.unknown))
        self.assertTrue(counts.match_is_live(self.ranged))
        self.assertFalse(counts.finding_is_live(self.unscreened))
        self.assertTrue(counts.finding_is_live(self.screened))

    def test_a_later_run_that_screens_the_hit_releases_it(self):
        self.assertTrue(nuclei_fp.screened(self.unscreened))
        self.assertFalse(nuclei_fp.screened(self.unscreened))
        self.assertEqual(self.listed('actionable', 'scanner'), {self.screened.pk, self.unscreened.pk})
        self.assertTrue(counts.finding_is_live(Vulnerability.objects.get(pk=self.unscreened.pk)))

    def test_a_published_range_releases_the_match(self):
        CVEMatch.objects.filter(pk=self.unknown.pk).update(evidence={'source': 'tech'}, version_in_range=True, matched_version='2.1')
        self.assertIn(self.unknown.pk, self.listed('actionable', 'cve'))
