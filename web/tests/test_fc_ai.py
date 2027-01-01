"""Final review B2: the limits on AI questions with several workers at once."""
import threading
from unittest import mock

from django.core.cache import cache
from django.db import connection
from django.test import TransactionTestCase
from django.utils import timezone

from cveFeed import reviewer, triage, validation_plan
from cveFeed.models import HygieneFinding, ReviewerSettings, TriageCall
from dashboard.models import Org, Project
from targetApp.models import Domain
from tests.test_ai_asked_once import Lab

WORKERS = 12


class SeveralWorkers(TransactionTestCase):
    def setUp(self):
        now = timezone.now()
        org = Org.objects.create(name='W', slug='fc-w')
        self.project = Project.objects.create(name='W', slug='fc-w', org=org, insert_date=now)

    def race(self, work):
        gate, out = threading.Barrier(WORKERS), []

        def run(n):
            try:
                gate.wait(10)
                out.append(work(n))
            finally:
                connection.close()
        threads = [threading.Thread(target=run, args=(n,)) for n in range(WORKERS)]
        [t.start() for t in threads]
        [t.join(60) for t in threads]
        return out

    def test_triage(self):
        with mock.patch.object(triage, 'cap', side_effect=lambda name: {'TRIAGE_MAX_PER_PROJECT_DAY': 5}.get(name, 100)):
            got = self.race(lambda n: triage._reserve_call('cve_match', f's{n}', self.project.pk)[0])
            self.assertEqual((got.count('reserved'), TriageCall.objects.count()), (4, 4), got)
            got = self.race(lambda n: triage._reserve_call('cve_match', f'k{n}', self.project.pk, worth=0)[0])
        self.assertEqual((got.count('reserved'), TriageCall.objects.count()), (1, 5), got)

    def test_one_question_asked_by_all_is_asked_once(self):
        got = self.race(lambda n: triage._reserve_call('cve_match', 'same', self.project.pk)[0])
        self.assertEqual((got.count('reserved'), TriageCall.objects.count()), (1, 1), got)

    def test_plans(self):
        with mock.patch.object(validation_plan, 'daily_limits', return_value=(100, 5)):
            got = self.race(lambda n: validation_plan._reserve(self.project.pk, f'p{n}')[0] is not None)
        self.assertEqual((got.count(True), TriageCall.objects.count()), (4, 4), got)


class ReviewsTests(Lab):
    def test_two_containers_are_not_handed_more_than_the_day_allows(self):
        cache.clear()
        ReviewerSettings.objects.update_or_create(pk=ReviewerSettings.current().pk, defaults={'enabled': True, 'review_daily_max': 5})
        for n in range(12):
            HygieneFinding.objects.create(domain=self.domain, host='www.example.com', check_name=f'c{n}', severity=2, title='t')
        triage.track(list(HygieneFinding.objects.select_related('domain')))
        handed = [len(reviewer.next_packets(10)) for _container in range(3)]
        print('FC-REVIEW', handed, flush=True)
        self.assertLessEqual(sum(handed), 5)

    def test_exploited_matches_leave_a_review_for_a_kev_match(self):
        cache.clear()
        ReviewerSettings.objects.update_or_create(pk=ReviewerSettings.current().pk, defaults={'enabled': True, 'review_daily_max': 10})
        from cveFeed.models import FindingReview, Triage
        for n in range(12):
            self.finding(self.cve_of(7300 + n, title=f'f{n}', cvss=9.8, exploit_db=True))
        done = 0
        for _ in range(12):
            cache.clear()
            packets = reviewer.next_packets(1)
            if not packets:
                break
            FindingReview.objects.create(triage_id=int(packets[0]['ref'][1:]), project=self.project, review_key='a' * 40, verdict='true_open', confidence='high', outcome='recorded')
            done += 1
        kev = Triage.objects.get(match=self.finding(self.cve_of(7601, kev=True)))
        cache.clear()
        self.assertIn(f't{kev.pk}', [p['ref'] for p in reviewer.next_packets(10)], done)


assert Domain
