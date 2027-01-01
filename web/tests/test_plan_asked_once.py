"""Validations of unchanged evidence, through the real task to its end, ask their plan and their triage once (docs/AI-REVIEWER.md, "Asked once")."""
import json
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from cveFeed import tasks
from cveFeed.models import AIJob, OnDemandValidation, ProbeObservation
from tests import ai_queue
from tests.test_ai_asked_once import Lab
from tests.test_triage import reply

PLAN = json.dumps({'check_kinds': [], 'generate_template': False, 'reason': 'The version decides it.'})


class RepeatedValidationTests(Lab):
    def validate(self, match, source='automatic'):
        """One validation request run to its end, as the queue does it. ``(plans, triages)`` asked so far, since the first one."""
        answer = mock.Mock()
        answer.name, answer.model = 'anthropic', 'm'
        answer.complete.side_effect = lambda system, user: PLAN if 'VALIDATION_CONTEXT' in user else reply('likely')
        job = OnDemandValidation.objects.create(match=match, project=self.project, source=source)
        with mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda hosts, project=None: list(hosts)), \
                mock.patch('cveFeed.validation_authority.require_authority'), mock.patch('cveFeed.tasks.validate_match_on_demand.apply_async'):
            for _ in range(3):  # parked on its plan, then continued
                out = tasks.validate_match_on_demand(job.pk)
                ai_queue.serve(answer)
                job.refresh_from_db()
                if job.status not in ('queued', 'running'):
                    break
        self.assertIn(job.status, ('completed', 'failed'), (out, job.error))
        before = timezone.now() - timedelta(days=1)
        OnDemandValidation.objects.filter(pk=job.pk).update(finished_at=before, created_at=before)
        return tuple(AIJob.objects.filter(kind=kind).count() for kind in ('validation_plan', 'triage'))

    def test_three_validations_of_unchanged_evidence_ask_what_the_first_one_asked(self):
        match = self.finding()
        first = self.validate(match)
        self.assertGreater(min(first), 0)
        self.assertEqual([self.validate(match), self.validate(match)], [first, first])

    def test_a_reading_that_says_something_new_is_asked_about(self):
        match = self.finding()
        plans, triages = self.validate(match)
        ProbeObservation.objects.create(project=self.project, domain=self.domain, host='www.example.com', probe='p', kind='version', product='nginx', version='1.20.0')
        self.assertGreater(self.validate(match)[1], triages)

    def test_a_person_gets_a_fresh_answer(self):
        match = self.finding()
        plans, triages = self.validate(match)
        self.assertGreater(self.validate(match, source='manual')[1], triages)
