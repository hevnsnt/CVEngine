"""The system status says when the finding reviewer last wrote a review, so a review that stops getting its turn shows as a date that
stops moving (the reviewer container's loop is tested in reviewer/tests/test_jobs.py)."""
from datetime import timedelta

from django.utils import timezone

from agentapi import system_status
from cveFeed.models import FindingReview, HostReview, Triage
from tests.test_reviewer import Fixture


class LastFindingReview(Fixture):
    def test_none_before_any_review(self):
        self.assertIsNone(system_status._ai()['last_finding_review_at'])

    def test_the_newest_finding_review_and_not_a_host_reviews_verdict(self):
        t = Triage.objects.get(match=self.match)
        old = FindingReview.objects.create(triage=t, project=self.proj, review_key='a' * 40, verdict='uncertain', outcome='recorded')
        when = timezone.now() - timedelta(hours=3)
        FindingReview.objects.filter(pk=old.pk).update(created_at=when)
        host = HostReview.objects.create(project=self.proj, domain=self.domain, host=self.match.subdomain.name, state_key='s' * 40)
        FindingReview.objects.create(triage=t, project=self.proj, review_key='b' * 40, verdict='uncertain', outcome='recorded', host_review=host)
        self.assertEqual(system_status._ai()['last_finding_review_at'], when.isoformat())
