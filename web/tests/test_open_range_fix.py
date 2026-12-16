"""#1120: an open-ended range (``introduced``, no upper bound) on a release line the advisory names a fix for.

The advisory's own bounded branch (7.0.3 up to the fix 7.0.4) is the fix for the open range starting at 7.0.3, so the fix is read as the
branch's upper bound: the fix itself is not affected, a version above it on that branch or on a later release line needs validation (never
inside the range and never cleared), and a version before the start is unchanged. A branch the advisory fixes on its own line keeps its own
bounds. An open range with no fix named keeps the reading it always had. Synthetic records only; nothing here names a customer.
"""
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import correlation, match_policy, module_line_recheck, open_range_recheck
from cveFeed.models import AgentActivity, BackgroundCursor, CVEEntry, CVEMatch
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain, Technology
from targetApp.models import Domain

WP = [{'type': 'SEMVER', 'introduced': '7.0.3'}, {'type': 'SEMVER', 'introduced': '7.0.3', 'fixed': '7.0.4'}]  # the issue's shape: fix 7.0.4
BRANCH = WP + [{'type': 'SEMVER', 'introduced': '7.2.0', 'fixed': '7.2.1'}]  # a separate branch the advisory fixes on its own line


def verdict(version, ranges):
    return correlation.range_verdict(correlation.parse_version(version), ranges)[0]


class OpenRangeReadingTests(SimpleTestCase):
    def test_the_issue_shape_host_before_the_start_is_not_affected_and_the_start_is_affected(self):
        self.assertIs(verdict('7.0.2', WP), False)
        self.assertIs(verdict('7.0.3', WP), True)

    def test_the_fix_itself_is_not_affected_and_a_later_patch_on_its_line_needs_validation(self):
        self.assertIs(verdict('7.0.4', WP), False)
        self.assertIsNone(verdict('7.0.5', WP))

    def test_a_host_on_a_later_release_line_needs_validation_and_is_never_inside(self):
        self.assertIsNone(verdict('7.2', WP))
        self.assertIsNone(verdict('7.1.4', WP))
        self.assertIsNone(verdict('7.2.0', WP))

    def test_the_needs_validation_answer_names_the_basis(self):
        result, basis, _ = correlation.range_verdict(correlation.parse_version('7.2'), WP)
        self.assertIsNone(result)
        self.assertEqual(basis, {'open_fix': {'introduced': '7.0.3', 'fixed': '7.0.4'}})

    def test_a_separate_branch_the_advisory_fixes_on_its_own_line_keeps_its_own_bounds(self):
        self.assertIs(verdict('7.2.0', BRANCH), True)  # inside the advisory's own 7.2 branch
        self.assertIs(verdict('7.2.1', BRANCH), False)  # fixed on its own line: the 7.0 fix does not reach it, and nothing holds it
        self.assertIsNone(verdict('7.2.5', WP))  # the same host without that branch: later line, needs validation

    def test_an_open_range_with_no_fix_named_keeps_the_reading_it_always_had(self):
        self.assertIs(verdict('7.2', [{'type': 'SEMVER', 'introduced': '7.0.3'}]), True)
        self.assertIs(verdict('7.0.2', [{'type': 'SEMVER', 'introduced': '7.0.3'}]), False)

    def test_a_range_with_last_affected_or_both_bounds_is_read_as_before(self):
        self.assertIs(verdict('7.0.9', [{'type': 'SEMVER', 'introduced': '7.0.3', 'lastAffected': '7.0.9'}]), True)
        self.assertIs(verdict('7.1', [{'type': 'SEMVER', 'introduced': '7.0.3', 'lastAffected': '7.0.9'}]), False)
        both = [{'type': 'SEMVER', 'introduced': '7.0.3', 'fixed': '7.0.4'}]
        self.assertIs(verdict('7.0.4', both), False)
        self.assertIs(verdict('7.2', both), False)

    def test_a_fix_on_another_line_does_not_bound_the_open_range(self):
        ranges = [{'type': 'SEMVER', 'introduced': '7.0.3'}, {'type': 'SEMVER', 'introduced': '8.0.0', 'fixed': '8.0.2'}]
        self.assertIs(verdict('7.2', ranges), True)  # no fix on the 7.0 line: today's reading

    def test_the_matcher_keeps_a_needs_validation_row_with_its_basis(self):
        cve = CVEEntry(id=9101, cve_id='CVE-2099-1120', kev=False, affected=correlation.clean_affected(
            [{'vendor': 'WordPress', 'product': 'WordPress', 'ranges': WP}]))
        details = {}
        found = list(correlation._match_candidates('WordPress', correlation.parse_version('7.2'), correlation._norm('WordPress'),
                                                   correlation.build_product_index([cve]), {cve.id: cve}, details=details, raw='7.2'))
        self.assertEqual([(c.cve_id, in_range) for c, _p, in_range in found], [('CVE-2099-1120', None)])
        self.assertEqual(details[cve.id]['open_fix'], {'introduced': '7.0.3', 'fixed': '7.0.4'})

    def test_a_kev_candidate_still_shows_as_needs_validation(self):
        cve = CVEEntry(id=9102, cve_id='CVE-2099-1121', kev=True, affected=correlation.clean_affected(
            [{'vendor': 'WordPress', 'product': 'WordPress', 'ranges': WP}]))
        details = {}
        found = list(correlation._match_candidates('WordPress', correlation.parse_version('7.2'), correlation._norm('WordPress'),
                                                   correlation.build_product_index([cve]), {cve.id: cve}, details=details, raw='7.2'))
        self.assertEqual([in_range for _c, _p, in_range in found], [None])
        self.assertIn('open_fix', details[cve.id])

    def test_the_reason_names_the_start_the_fix_and_the_host_in_plain_words(self):
        text = match_policy.unknown_reason({'open_fix': {'introduced': '7.0.3', 'fixed': '7.0.4'}, 'raw_version': '7.2'})
        self.assertEqual(text, 'The advisory gives only a start version (7.0.3); the fix named is 7.0.4; your host reads 7.2, which is later '
                               'than that fix, so it is probably fixed; confirm.')
        self.assertTrue(match_policy.is_version_unknown({'open_fix': {'introduced': '7.0.3'}}, None))
        self.assertFalse(match_policy.is_version_unknown({'open_fix': {'introduced': '7.0.3'}}, True))

    def test_the_new_text_has_no_dashes(self):
        text = match_policy.unknown_reason({'open_fix': {'introduced': '7.0.3', 'fixed': '7.0.4'}, 'raw_version': '7.2'})
        for mark in ('\u2014', '\u2013', '--'):
            self.assertNotIn(mark, text)


class OpenRangePassTests(TestCase):
    def setUp(self):
        correlation._INDEX_CACHE.update(key=None, value=None)
        org = Org.objects.create(name='A', slug='a')
        self.project = Project.objects.create(name='P', slug='pa', insert_date=timezone.now(), org=org)
        domain = Domain.objects.create(name='d.test', project=self.project, insert_date=timezone.now())
        engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
        scan = ScanHistory.objects.create(domain=domain, scan_type=engine, scan_status=2, start_scan_date=timezone.now())
        self.hosts = {}
        for label, version in (('later', '7.2'), ('patched', '7.0.4'), ('early', '7.0.2')):
            sub = Subdomain.objects.create(name=f'{label}.d.test', target_domain=domain, scan_history=scan)
            sub.technologies.add(Technology.objects.create(name=f'WordPress:{version}'))
            self.hosts[label] = (sub, version)
        self.cve = CVEEntry.objects.create(cve_id='CVE-2099-1122', cvss=7.5, published_at=timezone.now(),
                                           affected=[{'vendor': 'WordPress', 'product': 'WordPress', 'ranges': WP}])

    def store_old_reading(self):
        """What the stored matches say before this change: every host on or after the start is in range (the open range)."""
        for label, (sub, version) in self.hosts.items():
            if version != '7.0.2':
                CVEMatch.objects.create(cve_entry=self.cve, subdomain=sub, source='tech', matched_product='WordPress', matched_version=version,
                                        version_in_range=True, confidence=0.85, ai_verdict='uncertain', evidence={
                                            'source': 'tech', 'affected_index': 0, 'range': {'introduced': '7.0.3'}, 'raw_version': version})

    def test_the_pass_moves_the_later_host_to_needs_validation_and_closes_the_patched_one(self):
        self.store_old_reading()
        self.assertEqual(open_range_recheck.candidates()[2], 2)
        counts = open_range_recheck.recheck_once()
        self.assertEqual((counts['candidates'], counts['needs_validation'], counts['closed']), (2, 1, 1))
        later = CVEMatch.objects.get(subdomain=self.hosts['later'][0], cve_entry=self.cve)
        self.assertIsNone(later.version_in_range)
        self.assertEqual(later.evidence['open_fix'], {'introduced': '7.0.3', 'fixed': '7.0.4'})
        patched = CVEMatch.objects.get(subdomain=self.hosts['patched'][0], cve_entry=self.cve)
        self.assertEqual(patched.ai_verdict, 'not_affected')
        self.assertTrue(patched.ai_reason.startswith('Closed automatically:'))
        self.assertTrue(AgentActivity.objects.filter(project=self.project, detail__decision='open_range_fix_matches').exists())

    def test_the_second_pass_closes_nothing_and_the_marker_makes_it_a_single_read(self):
        self.store_old_reading()
        open_range_recheck.recheck_once()
        before = list(CVEMatch.objects.order_by('pk').values_list('pk', 'version_in_range', 'ai_verdict', 'remediation_status'))
        self.assertIsNone(open_range_recheck.recheck_once())
        self.assertEqual(open_range_recheck.recheck(apply=True)['closed'], 0)
        self.assertEqual(list(CVEMatch.objects.order_by('pk').values_list('pk', 'version_in_range', 'ai_verdict', 'remediation_status')), before)
        self.assertTrue(BackgroundCursor.objects.filter(lane=open_range_recheck.ONCE_LANE, last_pk=module_line_recheck.DONE).exists())

    def test_a_match_a_person_worked_is_never_reopened_or_changed_in_its_status(self):
        sub, _version = self.hosts['later']
        self.store_old_reading()
        CVEMatch.objects.filter(subdomain=sub, cve_entry=self.cve).update(remediation_status='fixed')
        open_range_recheck.recheck_once()
        kept = CVEMatch.objects.get(subdomain=sub, cve_entry=self.cve)
        self.assertEqual(kept.remediation_status, 'fixed')  # the person's decision stands
        self.assertEqual(kept.ai_verdict, 'uncertain')  # not a candidate (closed by a person), so the pass does not touch it
