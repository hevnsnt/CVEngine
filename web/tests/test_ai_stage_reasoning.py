"""What a pipeline job asks of the model's effort and in which order its parts go (cveFeed.ai_jobs, cvengine.ai_profiles.STAGE_REASONING):
a listed stage names its own effort (with the reply limit the container derives from it) when the operator chose no Reasoning level, a level the
operator chose (or ``default``, which sends nothing) always wins, a stage that judges findings keeps medium, an unlisted stage gets nothing,
CVENGINE_AI_STAGE_REASONING=off restores the old requests, and a triage puts the host's context, the part that repeats for each finding of a host,
before the finding so a provider's prompt cache can serve it.

The container half (applying the level only on a model whose effort is a request field, with its reply limit) is in reviewer/tests/test_llm.py."""
import os
from unittest import mock

from django.test import TestCase

from cveFeed import ai_jobs
from cvengine import ai_profiles
from cvengine.ai_providers import triage_parts
from dashboard.models import AIProviderSettings


class StageReasoningTests(TestCase):
    def setUp(self):
        clean = {k: v for k, v in os.environ.items() if k not in ('CVENGINE_AI_REASONING', 'CVENGINE_AI_STAGE_REASONING')}
        patcher = mock.patch.dict(os.environ, clean, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def options(self, stage, kind, **row):
        job = ai_jobs.enqueue(kind, stage, system='s', parts=[{'text': 't'}], dedupe=f'stage-reasoning:{stage}:{len(row)}')
        settings = AIProviderSettings(provider='openai', model='gpt-5-mini', enabled=True, **row)
        return ai_jobs._for_container(job, settings)['options']

    def test_a_listed_stage_names_its_own_effort_when_none_is_set(self):
        self.assertEqual(self.options('finding_triage', 'triage')['stage_reasoning'], 'medium')
        self.assertEqual(self.options('nuclei_targeting', 'nuclei_targeting')['stage_reasoning'], 'medium')
        self.assertEqual(self.options('local_check_suggestion', 'local_checks')['stage_reasoning'], 'low')

    def test_a_level_the_operator_chose_wins_and_default_sends_nothing(self):
        self.assertNotIn('stage_reasoning', self.options('finding_triage', 'triage', reasoning='medium'))
        self.assertNotIn('stage_reasoning', self.options('finding_triage', 'triage', reasoning='default'))
        with mock.patch.dict(os.environ, {'CVENGINE_AI_REASONING': 'high'}):
            self.assertNotIn('stage_reasoning', self.options('finding_triage', 'triage'))

    def test_judging_stages_stay_at_medium_and_unlisted_stages_get_nothing(self):
        # measured: low effort agreed with the stored triage verdicts less often and closed fewer false positives than medium
        for stage in ('finding_triage', 'finding_triage_repair', 'nuclei_targeting', 'validation_plan', 'cve_detection', 'template_validation'):
            self.assertEqual(ai_profiles.stage_reasoning(stage), 'medium', stage)
        for stage in ('host_review', 'finding_review', 'template_generation', 'operations_check'):
            self.assertIsNone(ai_profiles.stage_reasoning(stage), stage)

    def test_the_switch_restores_the_old_requests(self):
        with mock.patch.dict(os.environ, {'CVENGINE_AI_STAGE_REASONING': 'off'}):
            self.assertNotIn('stage_reasoning', self.options('finding_triage', 'triage'))
            self.assertIsNone(ai_profiles.stage_reasoning('finding_triage'))

    def test_every_listed_stage_is_a_usage_stage_with_an_answer_room(self):
        for stage, level in ai_profiles.STAGE_REASONING.items():
            self.assertIn(stage, ai_profiles.STAGE_ANSWER_CAPS, stage)
            self.assertIn(level, ai_profiles.REASONING_LEVELS, stage)
            self.assertNotEqual(level, 'off', stage)  # an effort model cannot be switched off from here


class TriagePartOrderTests(TestCase):
    def test_the_host_context_comes_first_and_the_finding_last(self):
        parts = triage_parts('cve_match', {'product': 'nginx', 'version': '1.18.0'}, {'ports': [{'number': 443}]})
        self.assertEqual([p.get('fence') or p['text'] for p in parts], ['HOST_CONTEXT', 'Finding kind: cve_match', 'FINDING'])

    def test_without_a_host_context_the_kind_still_leads(self):
        parts = triage_parts('nuclei', {'name': 'Exposed panel'})
        self.assertEqual([p.get('fence') or p['text'] for p in parts], ['Finding kind: nuclei', 'FINDING'])
