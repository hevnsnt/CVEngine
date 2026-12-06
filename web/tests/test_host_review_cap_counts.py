"""The daily cap of host reviews counts the reviews the model answered, not the attempts: a day of rate limited calls (failed rows, and rows still
queued) used to fill the cap with two real reviews in it, and the queued host reviews were then held back for the rest of the day. The status
line that explains queued AI jobs says the reason that holds (a rate limit, a limit really spent), not "a daily AI limit reached" for every case."""
from datetime import timedelta

from django.utils import timezone

from cveFeed import ai_jobs, host_review
from cveFeed.models import AIJob, AIUsage, HostReview, ReviewerSettings
from tests.test_host_review_job import Fixture


class CapCountsReviews(Fixture):
    def failed_attempt(self, host, category='provider_rate_limit'):
        """A review of ``host`` today whose AI call the provider refused (its job answered with the error, as the container reports one)."""
        review = HostReview.objects.create(project=self.other, domain=self.other_domain, host=host, state_key='a' * 40)
        job = AIJob.objects.create(kind='host_review', stage='host_review', status='applied', answered_at=timezone.now(), error_category=category,
                                   result={})
        HostReview.objects.filter(pk=review.pk).update(ai_job=job, status='failed', step_detail=f'failed: {category}')
        return review

    def test_refused_and_queued_attempts_are_not_reviews_and_an_answered_one_is(self):
        self.match()
        for n in range(3):
            self.failed_attempt(f'r{n}.example.org')
        self.failed_attempt('t.example.org', 'provider_timeout')
        review = self.queue()
        self.assertEqual(host_review.reviews_today(), 0)  # four refused calls and one still queued: no review yet
        self.deliver(review, text='not json')  # the model answered, unusably: a review it made, and paid for
        self.assertEqual(host_review.reviews_today(), 1)

    def test_a_day_of_rate_limits_does_not_use_up_the_cap(self):
        ReviewerSettings.objects.update(host_review_daily_max=2)
        for n in range(3):
            self.failed_attempt(f'r{n}.example.org')
        self.match()
        self.assertEqual(host_review.available(), (True, ''))  # refused before: three attempts filled a cap of two
        review = self.queue()
        self.assertEqual(review.status, 'queued')

    def test_open_reviews_still_hold_their_place_so_the_queue_cannot_outgrow_the_cap(self):
        ReviewerSettings.objects.update(host_review_daily_max=1)
        self.match()
        self.queue()
        ok, why = host_review.available()
        self.assertFalse(ok)
        self.assertIn('daily limit', why)

    def test_a_review_queued_on_an_earlier_day_is_admitted_while_today_holds_only_refused_attempts(self):
        self.match()
        review = self.queue()
        HostReview.objects.filter(pk=review.pk).update(created_at=timezone.now() - timedelta(days=1))
        ReviewerSettings.objects.update(host_review_daily_max=2)
        for n in range(3):
            self.failed_attempt(f'r{n}.example.org')
        self.assertIs(host_review.job_admit(review.ai_job), True)

    def test_an_earlier_days_review_waits_when_answered_and_leased_reviews_fill_the_day(self):
        self.match()
        review = self.queue()
        HostReview.objects.filter(pk=review.pk).update(created_at=timezone.now() - timedelta(days=1))
        ReviewerSettings.objects.update(host_review_daily_max=1)
        done = self.failed_attempt('done.example.org', '')
        HostReview.objects.filter(pk=done.pk).update(status='applied')
        self.assertIs(host_review.job_admit(review.ai_job), False)


class HeldReasonSaysWhatHolds(Fixture):
    def test_a_rate_limit_is_named_and_no_daily_limit_is_claimed(self):
        for _ in range(4):
            AIUsage.objects.create(provider='openai', model='m', stage='finding_triage', status='failed', error_category='provider_rate_limit')
        text = ai_jobs.held_reason()
        self.assertIn('refused 4 calls with a rate limit in the last 15 minutes', text)
        self.assertNotIn('daily', text)

    def test_an_old_rate_limit_is_not_named(self):
        AIUsage.objects.create(provider='openai', model='m', stage='finding_triage', status='failed', error_category='provider_rate_limit',
                               started_at=timezone.now() - timedelta(hours=1))
        self.assertNotIn('rate limit', ai_jobs.held_reason())

    def test_a_spent_host_review_limit_is_named_with_the_reviews_it_holds(self):
        self.match()
        self.queue()
        ReviewerSettings.objects.update(host_review_daily_max=1)
        text = ai_jobs.held_reason()
        self.assertIn('1 host review waits for tomorrow because the daily limit of host reviews is used up', text)

    def test_otherwise_the_jobs_are_not_due_yet(self):
        text = ai_jobs.held_reason()
        self.assertIn('held back by their stage until they are due', text)
        self.assertNotIn('daily', text)
