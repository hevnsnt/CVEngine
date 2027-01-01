"""FA-5: the automatic validation of AI-written checks (cveFeed.templatevalidate) is new in 1.4 and spends AI calls (two a draft) and promotes drafts to checks that
run on hosts. In 1.3.6 a draft waited for a maintainer's explicit approval and nothing ran it. It is on as shipped (migration 0224); a person can switch it off, or answer Off to the AI question."""
import json

from django.core.cache import cache
from django.utils import timezone

from cveFeed import setup_questions, templatevalidate
from cveFeed.models import AIJob, CVEEntry, CVEEvidence, GeneratedTemplate, ReviewerSettings, SetupAnswer
from tests.test_setup_questions import API, Base, post

YAML = 'id: x\ninfo: {name: x, severity: low}\n'


class Gate(Base):
    def setUp(self):
        super().setUp()
        cache.clear()
        self.connect_ai()
        self.cve = CVEEntry.objects.create(cve_id='CVE-2099-5101', cvss=7.0, published_at=timezone.now(), affected=[])
        CVEEvidence.objects.create(cve_entry=self.cve)  # what is published of it was looked for, and there is nothing
        self.draft = GeneratedTemplate.objects.create(cve_entry=self.cve, template_id='x', yaml=YAML, status='draft', validation_stage='fixture',
                                                      validation_started_at=timezone.now())

    def run_validator(self):
        return templatevalidate.run_pending()

    def jobs(self):
        return AIJob.objects.filter(kind='template_validation').count()


def switch_off():
    ReviewerSettings.objects.update_or_create(pk=1, defaults={'template_validation_enabled': False})


class SwitchedOff(Gate):
    def setUp(self):
        super().setUp()
        switch_off()

    def test_a_switched_off_install_makes_no_ai_call(self):
        self.assertFalse(ReviewerSettings.current().template_validation_enabled)
        out = self.run_validator()
        self.assertEqual(self.jobs(), 0)
        self.assertIn('skipped', out)
        self.draft.refresh_from_db()
        self.assertEqual((self.draft.status, self.draft.validation_stage), ('draft', 'fixture'))  # it waits, as in 1.3.6: not even expired

    def test_a_waiting_draft_is_not_expired_while_it_is_off(self):
        GeneratedTemplate.objects.filter(pk=self.draft.pk).update(validation_started_at=timezone.now() - timezone.timedelta(days=30))
        self.run_validator()
        self.draft.refresh_from_db()
        self.assertEqual(self.draft.status, 'draft')

    def test_an_answer_that_arrives_while_off_changes_nothing(self):
        job = type('J', (), {'context': {'template': self.draft.pk, 'phase': 'fixture'}, 'model': ''})()
        self.assertIsNone(templatevalidate.job_answer(job, json.dumps({'vulnerable': None, 'not_affected': None})))
        self.draft.refresh_from_db()
        self.assertEqual((self.draft.status, self.draft.validation_attempts), ('draft', 0))  # no rejection, no retry: nothing happened

    def test_no_stuck_warning_while_it_is_off(self):
        GeneratedTemplate.objects.filter(pk=self.draft.pk).update(validation_started_at=timezone.now() - timezone.timedelta(days=1))
        self.assertIsNone(templatevalidate.problem())

    def test_recommend_only_starts_it(self):
        post(self.c, {'key': 'ai_validation', 'answer': 'recommend'})
        self.assertTrue(ReviewerSettings.current().template_validation_enabled)
        self.run_validator()
        self.assertEqual(self.jobs(), 1)

    def test_answering_on_starts_it(self):
        out = post(self.c, {'key': 'ai_validation', 'answer': 'act'})
        self.assertEqual(out.status_code, 200, out.content)
        self.assertTrue(ReviewerSettings.current().template_validation_enabled)
        self.run_validator()
        self.assertEqual(self.jobs(), 1)

    def test_answering_off_keeps_it_off(self):
        post(self.c, {'key': 'ai_validation', 'answer': 'off'})
        self.assertFalse(ReviewerSettings.current().template_validation_enabled)
        self.run_validator()
        self.assertEqual(self.jobs(), 0)

    def test_checks_already_promoted_keep_working_and_no_new_validation_starts(self):
        GeneratedTemplate.objects.create(cve_entry=self.cve, template_id='y', yaml=YAML, status='valid', path='/x/y.yaml', validated_at=timezone.now())
        self.run_validator()
        self.assertEqual(GeneratedTemplate.objects.filter(status='valid').count(), 1)
        self.assertEqual(self.jobs(), 0)


class Setting(Gate):
    def test_it_is_on_as_shipped(self):
        self.assertTrue(ReviewerSettings.current().template_validation_enabled)
        self.run_validator()
        self.assertEqual(self.jobs(), 1)

    def test_a_person_sets_it_in_settings_and_an_agent_cannot_turn_it_on(self):
        from cveFeed import settings_api
        from django.test import RequestFactory
        def put(body, agent):
            request = RequestFactory().generic('PUT', '/x', json.dumps(body), content_type='application/json')
            request.user, request.via_agent = self.admin, agent
            return settings_api.reviewer_put(request)
        switch_off()
        with self.assertRaises(settings_api.SettingsError) as raised:
            put({'template_validation_enabled': True}, True)
        self.assertEqual(raised.exception.status, 403)
        self.assertFalse(ReviewerSettings.current().template_validation_enabled)
        self.assertTrue(put({'template_validation_enabled': True}, False)['template_validation_enabled'])
        self.assertFalse(put({'template_validation_enabled': False}, True)['template_validation_enabled'])  # an agent may switch it off


class ReaskLine(Gate):
    def test_the_re_ask_changes_only_this_line(self):
        ReviewerSettings.objects.create(enabled=True, auto_close=False, host_review_enabled=True, template_validation_enabled=False, updated_by=self.admin)
        SetupAnswer.objects.create(key='ai_validation', answer='recommend', answered_by=self.admin, version=2)  # answered with the host review line
        q = self.question('ai_validation')
        self.assertEqual((q['state'], q['new_lines']), ('pending', ['AI-written checks']))
        self.assertEqual([c['value'] for c in q['choices']], ['off', 'recommend'])
        out = post(self.c, {'key': 'ai_validation', 'answer': 'recommend'})
        self.assertEqual(out.status_code, 200, out.content)
        row = ReviewerSettings.current()
        self.assertEqual((row.enabled, row.auto_close, row.host_review_enabled, row.template_validation_enabled), (True, False, True, True))
        self.assertEqual(SetupAnswer.objects.get(key='ai_validation').version, 3)
        self.assertEqual(self.question('ai_validation')['new_lines'], [])

    def test_declining_leaves_the_other_lines_alone(self):
        ReviewerSettings.objects.create(enabled=True, auto_close=True, host_review_enabled=True, updated_by=self.admin)
        SetupAnswer.objects.create(key='ai_validation', answer='act', answered_by=self.admin, version=2)
        post(self.c, {'key': 'ai_validation', 'answer': 'off'})
        row = ReviewerSettings.current()
        self.assertEqual((row.enabled, row.auto_close, row.host_review_enabled, row.template_validation_enabled), (True, True, True, False))

    def test_a_person_who_switched_it_on_in_settings_is_not_asked(self):
        ReviewerSettings.objects.create(enabled=True, host_review_enabled=True, template_validation_enabled=True, updated_by=self.admin)
        self.assertEqual(self.question('ai_validation')['state'], 'decided')

    def test_the_facts_state_what_it_costs(self):
        facts = ' '.join(self.question('ai_validation')['facts'])
        self.assertIn('AI-written checks', facts)
        self.assertIn('two AI calls', facts)
        self.assertIn('never more than 30 calls a day', facts)
        GeneratedTemplate.objects.all().delete()
        self.assertNotIn('Drafts that already wait', ' '.join(self.question('ai_validation')['facts']))
        cve = CVEEntry.objects.create(cve_id='CVE-2099-5102', cvss=7.0, published_at=timezone.now(), affected=[])
        for n in range(3):
            GeneratedTemplate.objects.create(cve_entry=cve, template_id=f'w{n}', yaml=YAML, status='draft')
        self.assertIn('Drafts that already wait: 3', ' '.join(self.question('ai_validation')['facts']))

    def test_every_text_about_the_switch_says_it_is_on(self):
        from pathlib import Path

        from cveFeed import ai_disclosure
        entry = next(e for e in ai_disclosure.JOBS if e['id'] == 'template_validation')
        self.assertTrue(entry['switch'].startswith('On by default'))
        row = next(line for line in (Path(__file__).resolve().parents[2] / 'docs/AI-DATA.md').read_text().splitlines() if '(`template_validation`)' in line)
        self.assertNotIn('off', row.split('|')[2])
