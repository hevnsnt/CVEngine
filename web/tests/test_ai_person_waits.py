"""What a person waits for goes before the background work it joins: a check plan and a host review that a sweep had queued already."""
from cveFeed import ai_jobs, ai_value, host_review, validation_plan
from cveFeed.models import AIJob, ReviewerSettings, Triage
from tests.test_ai_asked_once import CHECKS, Lab
from tests.test_host_review_job import Fixture


class PlanTests(Lab):
    def plan(self, row, **kw):
        host = {'ports': [{'number': 443, 'product': 'nginx', 'version': '1.18.0'}]}
        return validation_plan.plan(self.project.pk, row, row.match.cve_entry, {'source': 'port'}, CHECKS, ('', 'no template'), host=host, **kw)[0]

    def test_a_person_who_validates_joins_the_queued_plan_and_moves_it_up(self):
        row = Triage.objects.get(match=self.finding(self.cve_of(7700)))
        first = self.plan(row)
        self.assertEqual(AIJob.objects.get(pk=first['job']).priority, ai_value.REST)
        mine = self.plan(row, person=True)
        self.assertEqual((mine['source'], mine['job'], AIJob.objects.count()), ('pending', first['job'], 1))
        self.assertEqual(AIJob.objects.get().priority, ai_value.PERSON)
        self.plan(row)  # the sweep looks again: it never goes back
        self.assertEqual(AIJob.objects.get().priority, ai_value.PERSON)
        self.assertEqual([job['id'] for job in ai_jobs.next_jobs(1)], [first['job']])


class HostReviewTests(Fixture):
    def queued(self):
        self.match()
        review = host_review.request(self.proj, 'www.example.com', priority=ai_value.BACKGROUND)
        self.assertEqual(review.ai_job.priority, ai_value.BACKGROUND)
        return review

    def press(self):
        with self.assertRaises(host_review.HostReviewRefused) as said:
            host_review.request(self.proj, 'www.example.com', priority=ai_value.PERSON)
        return str(said.exception), said.exception.status

    def test_review_now_on_a_queued_host_moves_it_up_and_says_so(self):
        review = self.queued()
        self.assertEqual(self.press(), ('a review of this host is already open: it now goes out before the background work', 409))
        self.assertEqual(AIJob.objects.get(pk=review.ai_job_id).priority, ai_value.PERSON)
        self.assertEqual(self.press(), ('a review of this host is already open', 409))

    def test_review_now_on_a_queued_host_works_when_the_days_reviews_are_used(self):
        """The queued review is one of the day's: the limit has room for it, and the press was refused before it could move up."""
        review = self.queued()
        ReviewerSettings.objects.update(host_review_daily_max=1)
        self.assertIn('goes out before', self.press()[0])
        self.assertEqual(AIJob.objects.get(pk=review.ai_job_id).priority, ai_value.PERSON)
