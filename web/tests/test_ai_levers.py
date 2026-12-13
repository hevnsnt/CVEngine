"""The auto-tuning advisor's two AI pipeline levers: the bulk share of AI hand outs and the per stage daily limits, inside hard bounds, audited,
reverted with one click, and never above a limit a person, the environment or the default set."""
import json
import os
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone

from cveFeed import ai_jobs, ai_levers, autotune, tunables
from cveFeed import autotune_policy as policy
from cveFeed.models import AutoTuneSettings, TuningDecision
from dashboard.models import AuditLog

TRIAGE = 'ai:cap:triage_max_per_day'


class Base(TestCase):
    def setUp(self):
        ai_levers.forget()
        self.addCleanup(ai_levers.forget)
        tunables.invalidate()
        self.addCleanup(tunables.invalidate)
        self.now = timezone.now()
        self.admin = User.objects.create_superuser('lever-admin', 'a@example.com', 'x')
        row = autotune.settings_row()
        AutoTuneSettings.objects.filter(pk=row.pk).update(mode='auto')
        env = mock.patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        for name in (ai_levers.BULK_ENV, 'CVENGINE_TRIAGE_MAX_PER_DAY'):
            os.environ.pop(name, None)

    def advise(self, mode, items):
        offered, _held = ai_levers.offer(self.now)
        reply = json.dumps({'recommendations': [{'setting': k, 'value': v, 'reason': 'measured'} for k, v in items]})
        accepted, refused, error = policy.validate_advice(reply, offered)
        return ai_levers.act(mode, offered, accepted, self.now), refused, offered


class HandOutTests(Base):
    def test_the_default_share_keeps_one_slot_in_four_as_before(self):
        self.assertEqual(ai_levers.bulk_share(), 25)
        self.assertEqual(ai_jobs._bulk_slots(8), 2)
        self.assertEqual(sum(ai_jobs._bulk_slots(1) for _ in range(8)), 2)  # a hand out of one: its bulk slot on one hand out in four
        self.assertEqual(ai_jobs._bulk_slots(8, share=50), 4)
        self.assertEqual(sum(ai_jobs._bulk_slots(1, share=10) for _ in range(10)), 1)

    def test_the_environment_pins_the_share(self):
        with mock.patch.dict(os.environ, {ai_levers.BULK_ENV: '40'}):
            self.assertEqual(ai_levers.bulk_share(), 40)
            offered, held = ai_levers.offer(self.now)
            self.assertNotIn(ai_levers.BULK_KEY, offered)
            self.assertIn('pinned by the environment', held[ai_levers.BULK_KEY])
        with mock.patch.dict(os.environ, {ai_levers.BULK_ENV: '90'}):
            self.assertEqual(ai_levers.bulk_share(), ai_levers.BULK_HIGH)  # held to the hard bound


class AdvisorTests(Base):
    def test_offers_within_hard_bounds_and_applies_audited_changes(self):
        made, refused, offered = self.advise('auto', [(ai_levers.BULK_KEY, 40), (TRIAGE, 1000)])
        self.assertEqual(offered[ai_levers.BULK_KEY]['range'], (10, 50))
        self.assertEqual(offered[TRIAGE]['range'], (500, 2000))  # a quarter of the default up to the default, never above it
        self.assertEqual(sorted((m['setting'], m['to'], m['applied']) for m in made), [(ai_levers.BULK_KEY, 40, True), (TRIAGE, 1000, True)])
        self.assertEqual(refused, [])
        self.assertEqual(ai_levers.bulk_share(), 40)
        self.assertEqual(ai_jobs._bulk_slots(10), 4)
        self.assertEqual(tunables.value('triage_max_per_day'), 1000)
        self.assertEqual(tunables.resolve('triage_max_per_day')['source'], 'auto')
        d = TuningDecision.objects.get(setting=TRIAGE)
        self.assertEqual((d.source, d.action, d.layer, d.applied, d.old_value, d.new_value), ('ai', 'lower', 'ai_lever', True, 2000, 1000))
        self.assertTrue(AuditLog.objects.filter(action='autotune.change', target=TRIAGE).exists())
        self.assertEqual(autotune.serialize(d)['label'], 'Triage questions per day (AI advisor)')
        self.assertEqual(autotune.status()['ai_levers'][TRIAGE]['in_force'], 1000)

    def test_a_raise_above_the_limit_set_and_a_dollar_limit_are_out_of_reach(self):
        made, refused, _offered = self.advise('auto', [(TRIAGE, 5000), ('ai:cap:daily_budget_usd', 1)])
        self.assertEqual(made, [])
        self.assertEqual({k for k, _why in refused}, {TRIAGE, '?'})
        self.assertEqual(tunables.value('triage_max_per_day'), 2000)
        # a stored number above the limit (the limit was lowered by a person since) never applies above it
        row = autotune.settings_row()
        AutoTuneSettings.objects.filter(pk=row.pk).update(meta={ai_levers.META_KEY: {TRIAGE: 1900}})
        ai_levers.forget()
        tunables.update({'triage_max_per_day': 800}, self.admin)
        tunables.invalidate()
        self.assertEqual(tunables.value('triage_max_per_day'), 800)  # a person's saved value wins and is not lowered by the advisor
        offered, held = ai_levers.offer(self.now)
        self.assertNotIn(TRIAGE, offered)
        self.assertIn('a value a person saved', held[TRIAGE])

    def test_the_environment_pins_a_stage_limit(self):
        with mock.patch.dict(os.environ, {'CVENGINE_TRIAGE_MAX_PER_DAY': '300'}):
            row = autotune.settings_row()
            AutoTuneSettings.objects.filter(pk=row.pk).update(meta={ai_levers.META_KEY: {TRIAGE: 100}})
            ai_levers.forget()
            self.assertEqual(tunables.value('triage_max_per_day'), 300)
            self.assertNotIn(TRIAGE, ai_levers.offer(self.now)[0])

    def test_suggest_records_and_off_drops_the_numbers(self):
        made, _refused, _offered = self.advise('suggest', [(ai_levers.BULK_KEY, 30)])
        self.assertEqual([(m['setting'], m['applied']) for m in made], [(ai_levers.BULK_KEY, False)])
        self.assertEqual(ai_levers.bulk_share(), 25)
        self.advise('auto', [(ai_levers.BULK_KEY, 45)])
        self.assertEqual(ai_levers.bulk_share(), 45)
        row = autotune.settings_row()
        AutoTuneSettings.objects.filter(pk=row.pk).update(mode='off')
        ai_levers.forget()
        self.assertEqual(ai_levers.bulk_share(), 25)

    def test_a_person_reverts_and_the_advisor_leaves_the_lever_alone(self):
        made, _refused, _offered = self.advise('auto', [(ai_levers.BULK_KEY, 45)])
        out = autotune.revert(self.admin, made[0]['id'])
        self.assertEqual((out['action'], out['new_value']), ('revert', 25))
        self.assertEqual(ai_levers.bulk_share(), 25)
        offered, held = ai_levers.offer(self.now)
        self.assertNotIn(ai_levers.BULK_KEY, offered)
        self.assertIn('taken back', held[ai_levers.BULK_KEY])
        with self.assertRaises(autotune.TuningError):
            autotune.release(self.admin, ai_levers.BULK_KEY)

    def test_the_daily_change_limit_of_the_ai_holds(self):
        for i in range(autotune.MAX_AI_CHANGES_PER_DAY):
            TuningDecision.objects.create(setting=f'x{i}', mode='auto', source='ai', action='raise', applied=True)
        made, _refused, _offered = self.advise('auto', [(ai_levers.BULK_KEY, 45)])
        self.assertEqual(made, [])

    def test_the_advisor_is_given_the_pipeline_numbers_and_the_levers(self):
        with mock.patch('cveFeed.pipeline_health.advisor_numbers', return_value={'kinds': {'cve_detection': {'waiting': 5, 'stalled': True}}}):
            self.assertEqual(autotune._pipeline_numbers()['kinds']['cve_detection']['waiting'], 5)
        offered, _held = ai_levers.offer(self.now)
        with mock.patch.object(ai_jobs, 'ai_on', return_value=True), mock.patch.object(ai_jobs, 'enqueue') as enqueue:
            self.assertEqual(autotune.ask_advisor(offered, {'ai_pipeline': {'kinds': {}}}, self.now.timestamp()), '')
        data = enqueue.call_args.kwargs['parts'][1]['data']
        self.assertIn(ai_levers.BULK_KEY, data['settings'])
        self.assertEqual(data['settings'][TRIAGE]['you_may_choose_to'], 2000)
        self.assertIn('ai_pipeline', data['measurements'])
        self.assertIn('ai:bulk_share', autotune.ADVISOR_SYSTEM)
