"""The finding reviewer's queue: every finding is reached, one that cannot be described holds nothing back, and what has been learned about a finding
since it was read makes it a new question."""
from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.db import connection
from django.utils import timezone

from cveFeed import reviewer, triage
from cveFeed.changes import facts_fingerprint
from cveFeed.models import CVEEntry, CVEMatch, FindingReview, HygieneFinding, Triage
from tests.test_reviewer import Fixture
from tests.test_reviewer_queue_scale import copies

N = 6_000


class ReachTests(Fixture):
    def review(self, rows):
        states = reviewer._host_states({(self.proj.pk, 'www.example.com')})
        FindingReview.objects.bulk_create([FindingReview(triage=row, project=self.proj, review_key=reviewer.review_keys(row, states)[0], verdict='true_open',
                                                         confidence='high', outcome='recorded') for row in rows], batch_size=5000)

    def test_the_last_of_thousands_is_reached_and_the_order_is_stable(self):
        cves = copies(CVEEntry, self.cve, N, cve_id="'CVE-2098-' || i")
        ids = copies(CVEMatch, self.match, N, cve_entry_id=f'{min(cves)} + i - 1', finding_key="''")
        copies(Triage, Triage.objects.get(match=self.match), N, match_id=f'{min(ids)} + i - 1', signature='md5(i::text)', evidence_key='md5(i::text)')
        with connection.cursor() as cursor:
            for table in ('cveFeed_triage', 'cveFeed_cvematch', 'cveFeed_cveentry'):
                cursor.execute(f'ANALYZE "{table}"')
        order = reviewer.ranked(self.proj.pk)
        self.assertEqual(len(order), N + 1)
        self.assertEqual(order, reviewer.ranked(self.proj.pk))
        self.review(Triage.objects.exclude(pk=order[-1]))
        cache.clear()
        got = next((found for found in (reviewer.due(10) for _ in range(8)) if found), [])
        self.assertEqual([pk for pk, _ in got], [order[-1]])

    def test_the_walk_begins_again_so_a_finding_in_the_middle_that_changed_is_read(self):
        for i in range(40):
            HygieneFinding.objects.create(domain=self.domain, host='www.example.com', check_name=f'check_{i}', severity=2, title='t')
        triage.track(list(HygieneFinding.objects.select_related('domain')))
        self.review(Triage.objects.all())
        middle = reviewer.ranked(self.proj.pk)[20]
        cache.clear()
        with mock.patch.object(reviewer, 'WINDOW', 5), mock.patch.object(reviewer, 'LOOK', 10):
            for _ in range(3):
                self.assertEqual(reviewer.due(25), [])  # the walk is past the middle now
            FindingReview.objects.filter(triage_id=middle).delete()
            got = [pk for _ in range(8) for pk, _key in reviewer.due(25)]
        self.assertEqual(got, [middle])


class StuckTests(Fixture):
    def test_findings_whose_packet_cannot_be_built_do_not_hold_the_rest(self):
        for i in range(30):
            HygieneFinding.objects.create(domain=self.domain, host='www.example.com', check_name=f'check_{i}', severity=2, title='t')
        triage.track(list(HygieneFinding.objects.select_related('domain')))
        bad = set(reviewer.ranked(self.proj.pk)[:25])
        real = reviewer.build_packet

        def build(row, key):
            if row.pk in bad:
                raise ValueError('cannot be described')
            return real(row, key)
        cache.clear()
        with mock.patch.object(reviewer, 'build_packet', side_effect=build):
            got = [p['ref'] for _ in range(4) for p in reviewer.next_packets(10)]
        self.assertTrue(got)


class NewEvidenceTests(Fixture):
    def review(self):
        cache.clear()
        (pk, key), = reviewer.due(25)
        FindingReview.objects.create(triage_id=pk, project=self.proj, review_key=key, verdict='true_open', confidence='high', outcome='recorded')
        self.assertEqual(self.due(), 0)

    def due(self):
        cache.clear()
        return len(reviewer.due(25))

    def feed(self, **change):
        CVEEntry.objects.filter(pk=self.cve.pk).update(synced_at=timezone.now(), **change)
        self.tracked()

    def tracked(self):
        triage.track([CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=self.match.pk)])

    def says(self, status):
        Triage.objects.filter(match=self.match).update(validation_status=status, validated_at=timezone.now())

    def test_a_kev_listing_is_new_evidence(self):
        self.review()
        self.feed(kev=True)
        self.assertEqual(self.due(), 1)

    def test_a_new_score_is_new_evidence(self):
        self.review()
        self.feed(cvss=3.1)
        self.assertEqual(self.due(), 1)

    def test_a_public_exploit_is_new_evidence(self):
        self.review()
        self.feed(exploit_db=True)
        self.assertEqual(self.due(), 1)

    def test_a_clean_check_is_new_evidence(self):
        self.review()
        Triage.objects.filter(match=self.match).update(validation_status='clean')
        self.assertEqual(self.due(), 1)

    def test_a_template_hit_is_new_evidence(self):
        self.review()
        CVEMatch.objects.filter(pk=self.match.pk).update(template_result='vulnerable')
        self.tracked()
        self.assertEqual(self.due(), 1)

    def test_a_new_matched_version_is_new_evidence(self):
        self.review()
        CVEMatch.objects.filter(pk=self.match.pk).update(matched_version='1.3')
        self.tracked()
        self.assertEqual(self.due(), 1)

    def test_the_feeds_daily_refresh_and_a_check_that_waits_or_says_the_same_are_not(self):
        self.review()
        self.feed()
        self.assertEqual(self.due(), 0)
        self.says('clean')
        self.assertEqual(self.due(), 1)
        self.review()
        for status in ('pending', 'failed', 'skipped_blocked', 'clean'):  # tomorrow's re-check is queued, cannot run, is held, and finds the same
            self.says(status)
            self.assertEqual(self.due(), 0, status)
        self.says('observed')
        self.assertEqual(self.due(), 1)

    def test_a_review_from_an_earlier_version_stands_unless_something_that_matters_came_after_it(self):
        row = Triage.objects.get(match=self.match)
        CVEEntry.objects.filter(pk=self.cve.pk).update(cvss=7.5)
        old = reviewer._base_key(row, facts_fingerprint(self.state.state, self.state.fingerprint))  # the key as it was: nothing of what is known in it
        review = FindingReview.objects.create(triage=row, project=self.proj, review_key=old, verdict='true_open', confidence='high', outcome='recorded')
        self.feed()
        self.assertEqual(self.due(), 0)  # the feed's time moves daily: the update asks nothing again for that
        self.feed(kev=True)
        self.assertEqual(self.due(), 1)
        FindingReview.objects.filter(pk=review.pk).update(created_at=timezone.now() + timedelta(minutes=1))
        self.assertEqual(self.due(), 0)  # made after the listing: it answers
