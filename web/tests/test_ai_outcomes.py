"""AI work that ends in a decision: the questions go out in the order of the proof queue, and what came of them is counted by decision, not by call
(cveFeed.ai_value, cveFeed.ai_outcomes)."""
from datetime import timedelta
from decimal import Decimal
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.utils import timezone

from cveFeed import activity, ai_budget, ai_jobs, ai_outcomes, ai_value, proof, reviewer, triage
from cveFeed.models import (AgentActivity, AIJob, AIPriceRate, AIUsage, CVEMatch, FindingDecision, GeneratedTemplate, ProbeObservation, Triage)
from tests.test_ai_asked_once import Lab


# ------------------------------------------------------------------------------------------------------- the order

class ValueOrderTests(Lab):
    def test_the_worth_of_a_question_follows_the_proof_queue(self):
        kev = self.finding(self.cve_of(7200, kev=True))
        exploit = self.finding(self.cve_of(7201, cvss=9.8, exploit_db=True))
        plain = self.finding(self.cve_of(7202, cvss=9.8))
        self.assertEqual([ai_value.of_match(m) for m in (kev, exploit, plain)], [ai_value.KEV, ai_value.EXPLOIT, ai_value.REST])
        by_database = dict(Triage.objects.filter(match__isnull=False).annotate(worth=ai_value.match_expr()).values_list('match_id', 'worth'))
        self.assertEqual([by_database[m.pk] for m in (kev, exploit, plain)], [ai_value.KEV, ai_value.EXPLOIT, ai_value.REST])
        self.prove(kev)  # nothing is urgent about it any more
        self.assertEqual(ai_value.of_match(CVEMatch.objects.select_related('cve_entry').get(pk=kev.pk)), ai_value.REST)
        CVEMatch.objects.filter(pk=kev.pk).update(template_address='198.51.100.77')  # the check answered on a machine the host has left: undecided again
        Triage.objects.filter(match=exploit).update(validation_status='hit')  # and a hit whose answer nobody kept decides nothing
        CVEMatch.objects.filter(pk=exploit.pk).update(ai_verdict='not_affected', ai_reason='The model thinks so.')  # nor does a model's word
        self.assertEqual([ai_value.of_match(CVEMatch.objects.select_related('cve_entry').get(pk=m.pk)) for m in (kev, exploit)], [ai_value.KEV, ai_value.EXPLOIT])
        by_database = dict(Triage.objects.filter(match__isnull=False).annotate(worth=ai_value.match_expr()).values_list('match_id', 'worth'))
        self.assertEqual([by_database[m.pk] for m in (kev, exploit)], [ai_value.KEV, ai_value.EXPLOIT])
        self.assertEqual(ai_value.of_cve(plain.cve_entry_id), ai_value.GAP)
        self.assertEqual(ai_value.of_cve(self.cve_of(7203).pk), ai_value.BACKGROUND)

    def test_triage_asks_about_the_kev_match_first_and_a_cap_cuts_off_the_rest(self):
        for n in range(3):
            self.finding(self.cve_of(7210 + n, cvss=9.9))
        kev = self.finding(self.cve_of(7219, cvss=5.0, kev=True))
        Triage.objects.exclude(match=kev).update(updated_at=timezone.now() - timedelta(days=20))  # the others have waited for weeks
        with mock.patch.object(triage, 'cap', side_effect=lambda name: 1 if name == 'TRIAGE_MAX_PER_RUN' else 1000):
            triage.sweep(self.project.pk, limit=2)
        job = AIJob.objects.get(kind='triage')
        self.assertEqual([pk for pk, _ in job.context['rows']], [Triage.objects.get(match=kev).pk])
        self.assertEqual(job.priority, ai_value.KEV)

    def job(self, kind, priority, name):
        AIJob.objects.create(kind=kind, stage=kind, priority=priority, dedupe=name, created_at=timezone.now() - timedelta(hours=2),
                             packet={'system': 's', 'parts': [{'text': name}]})

    def handed_out(self, limit=20):
        return [job['parts'][0]['text'] for job in ai_jobs.next_jobs(limit)]

    def test_the_jobs_go_out_in_that_order(self):
        for kind, priority, name in (('triage', ai_value.REST, 'rest'), ('template_generation', ai_value.GAP, 'gap'), ('template_generation', ai_value.REPAIR, 'repair'),
                                     ('triage', ai_value.EXPLOIT, 'exploit'), ('triage', ai_value.KEV, 'kev')):
            self.job(kind, priority, name)
        with mock.patch.object(ai_jobs, '_admit', return_value=True):
            self.assertEqual(self.handed_out(), ['kev', 'exploit', 'repair', 'gap', 'rest'])

    def test_a_short_budget_holds_what_is_worth_least_and_raises_no_limit(self):
        for priority, name in ((ai_value.KEV, 'kev'), (ai_value.REST, 'rest'), (6, 'background')):
            self.job('triage', priority, name)
        with mock.patch.object(ai_jobs, '_admit', return_value=True):
            with mock.patch.object(ai_budget, 'short', return_value=True):
                self.assertEqual(self.handed_out(), ['kev'])
            self.assertEqual(sorted(self.handed_out()), ['background', 'rest'])  # they waited, nothing was dropped

    def test_the_budget_is_short_near_the_daily_limit_until_the_evening(self):
        AIPriceRate.objects.create(provider='anthropic', model='m', input_per_million_usd=1, output_per_million_usd=1, source_url='https://example.com', as_of='2026-01-01')
        noon = timezone.now().replace(hour=12, minute=0, second=0, microsecond=0)
        with mock.patch.object(ai_budget, 'limits', return_value={'daily': (Decimal('10'), 'setting'), 'monthly': (None, '')}):
            for spent, hour, expected in (('7', 12, False), ('9', 12, True), ('9', ai_budget.RELEASE_HOUR, False)):
                with mock.patch.object(ai_budget, 'spend', return_value={'day': Decimal(spent)}):
                    self.assertEqual(ai_budget.short(noon.replace(hour=hour)), expected, (spent, hour))
        with mock.patch.object(ai_budget, 'limits', return_value={'daily': (None, ''), 'monthly': (None, '')}):
            self.assertFalse(ai_budget.short(noon))

    def test_a_short_budget_hands_the_reviewer_only_the_urgent_findings(self):
        self.finding(self.cve_of(7230))
        kev = self.finding(self.cve_of(7231, kev=True))
        cache.clear()
        self.assertEqual([pk for pk, _ in reviewer.due(25, valued_only=True)], [Triage.objects.get(match=kev).pk])


# ------------------------------------------------------------------------------------------------------- the outcomes

class DecisionTests(Lab):
    def settle(self, at=None):
        return ai_outcomes.settle(self.project.pk, at or timezone.now())

    def test_a_decision_is_counted_once_and_only_when_the_finding_was_open(self):
        proven, ruled, waits = (self.finding(self.cve_of(7300 + n)) for n in range(3))
        self.finding(self.cve_of(7304), in_range=False)  # outside the range from the start: never a question
        self.assertEqual(self.settle(), {'proven': 0, 'ruled_out': 0})
        self.assertEqual(FindingDecision.objects.count(), 3)
        self.prove(proven)
        CVEMatch.objects.filter(pk=ruled.pk).update(ai_verdict='not_affected', ai_reason=f'{proof.READ_OUTSIDE}.')
        self.assertEqual(self.settle(), {'proven': 1, 'ruled_out': 1})
        Triage.objects.filter(match=proven).update(validation_status='hit', validated_at=timezone.now())  # the next day's re-check confirms it again
        self.assertEqual(self.settle(), {'proven': 0, 'ruled_out': 0})
        self.assertEqual(FindingDecision.objects.get(key=ai_outcomes.flaw_key(self.project.pk, self.sub.name, waits.cve_entry.cve_id)).state, 'open')

    def test_what_was_decided_before_the_counting_began_is_in_no_window(self):
        old = self.finding(self.cve_of(7310), template_result='vulnerable')
        self.settle()
        self.assertIsNone(FindingDecision.objects.get(key=ai_outcomes.flaw_key(self.project.pk, self.sub.name, old.cve_entry.cve_id)).decided_at)
        self.assertEqual(ai_outcomes.effectiveness(self.project.pk)['periods'][0]['proven'], 0)

    def test_a_false_positive_the_reviewer_closed_is_not_ruled_out(self):
        """Only a ruling that rests on a reading, or a person's, is a decision: the finding page says Might be affected here (``cveFeed.proof.ruled_q``)."""
        match = self.finding()
        self.settle()
        CVEMatch.objects.filter(pk=match.pk).update(remediation_status='false_positive')
        self.assertEqual(self.settle(), {'proven': 0, 'ruled_out': 0})


class EffectivenessTests(Lab):
    def spend(self, stage, calls, days_ago=0, project=True, **over):
        for _ in range(calls):
            AIUsage.objects.create(**{'provider': 'anthropic', 'model': 'm', 'stage': stage, 'status': 'succeeded', 'input_tokens': 1000, 'output_tokens': 1000,
                                      'cache_read_tokens': 0, 'cache_write_tokens': 0, 'project': self.project if project else None,
                                      'started_at': timezone.now() - timedelta(days=days_ago, minutes=5), **over})

    def setUp(self):
        super().setUp()
        cache.clear()
        AIPriceRate.objects.create(provider='anthropic', model='m', input_per_million_usd=100, output_per_million_usd=400, source_url='https://example.com', as_of='2026-01-01')
        self.proven, self.waits = self.finding(self.cve_of(7400, kev=True)), self.finding(self.cve_of(7401), version='', in_range=None)
        ai_outcomes.settle(self.project.pk)
        self.prove(self.proven)
        ai_outcomes.settle(self.project.pk)
        self.spend('finding_review', 2)              # 0.05 each
        self.spend('host_review', 1, days_ago=3)
        self.spend('cve_detection', 4, project=False)

    def test_calls_and_cost_by_stage_decisions_and_cost_per_decision_for_each_period(self):
        day, week, month = ai_outcomes.effectiveness(self.project.pk)['periods']
        self.assertEqual([p['days'] for p in (day, week, month)], [1, 7, 30])
        self.assertEqual((day['calls'], day['usd'], day['proven'], day['ruled_out'], day['usd_per_decision'], day['calls_per_decision']),
                         (2, '1.0000', 1, 0, '1.0000', 2.0))
        self.assertEqual({s['stage']: s['calls'] for s in week['stages']}, {'finding_review': 2, 'host_review': 1})
        self.assertEqual(week['usd'], '1.5000')
        self.assertNotIn('shared_stages', day)  # what every project shares is the administrator's to see

    def test_a_call_with_no_price_is_said_and_never_guessed(self):
        AIPriceRate.objects.all().delete()
        day = ai_outcomes.effectiveness(self.project.pk)['periods'][0]
        self.assertEqual((day['usd'], day['usd_per_decision'], day['unpriced_calls']), (None, None, 2))

    def test_the_fact_the_open_findings_wait_for_is_named(self):
        needs = ai_outcomes.effectiveness(self.project.pk)['needs_a_fact']
        self.assertEqual((needs['findings'], [(f['fact'], f['findings']) for f in needs['facts']]), (1, [('version', 1)]))

    def test_repairs_are_counted_with_their_reason(self):
        for attempt, context in ((1, {}), (1, {'adjusted': {'long_note': 2}}), (2, {'repair_reason': 'a ref is answered twice'})):
            AIJob.objects.create(kind='host_review', stage='host_review', project=self.project, status='applied', attempt=attempt, context=context,
                                 finished_at=timezone.now(), dedupe=f'hr:{attempt}:{len(context)}')
        found = ai_outcomes.effectiveness(self.project.pk)['periods'][0]['repairs']
        self.assertEqual((found['host_reviews'], found['asked_twice'], found['share'], found['put_right']), (3, 1, 0.333, {'long_note': 2}))
        self.assertEqual(found['reasons'], [{'reason': 'a ref is answered twice', 'count': 1}])

    def test_the_rest_api_mcp_and_the_admin_page_give_the_same_measure(self):
        from agentapi import ai_effectiveness, mcp, rest
        from agentapi.services import ApiError
        from tests.test_tenancy import client_for
        root = User.objects.create_superuser('spend-root', 'r@example.com', 'x')
        ctx = mock.Mock(user=root)
        with mock.patch('agentapi.services.get_project', return_value=(self.project, 'admin')):
            out = ai_effectiveness.effectiveness(ctx, 'proof')
        self.assertEqual((out['project'], out['periods'][0]['proven']), ('proof', 1))
        self.assertIn('get_ai_effectiveness', [t[0] for t in mcp.TOOLS])
        self.assertTrue(any('ai/effectiveness' in r[1] for r in rest.ROUTES))
        page = client_for(root).get('/cve/api/settings/ai/usage?days=1&cost=0').json()['effectiveness']
        self.assertEqual([(p['project'], p['periods'][0]['proven']) for p in page], [('proof', 1)])
        self.assertEqual({s['stage']: s['calls'] for s in page[0]['periods'][0]['shared_stages']}, {'cve_detection': 4})
        outsider = User.objects.create_user('spend-outsider', password='x')
        with self.assertRaises(ApiError):
            ai_effectiveness.effectiveness(mock.Mock(user=outsider, token=None), 'proof')

    def test_a_call_is_recorded_for_the_project_of_its_job_and_of_its_finding(self):
        job = AIJob.objects.create(kind='host_review', stage='host_review', project=self.project, status='leased', lease='l' * 20, dedupe='x', packet={})
        ai_jobs.submit(job.pk, {'lease': 'l' * 20, 'text': '{}', 'provider': 'anthropic', 'model': 'm', 'calls': [{'status': 'succeeded'}]})
        self.assertEqual(AIUsage.objects.order_by('-id').first().project_id, self.project.pk)
        ref = f't{Triage.objects.get(match=self.waits).pk}'
        reviewer.record_usage({'stage': 'finding_review', 'provider': 'anthropic', 'model': 'm', 'status': 'succeeded', 'ref': ref})
        self.assertEqual(AIUsage.objects.order_by('-id').first().project_id, self.project.pk)
        reviewer.record_usage({'stage': 'finding_review', 'provider': 'anthropic', 'model': 'm', 'status': 'succeeded'})  # an older container
        self.assertIsNone(AIUsage.objects.order_by('-id').first().project_id)


class FeedTests(Lab):
    def test_the_hour_is_one_line_of_outcomes(self):
        proven, _waits = self.finding(self.cve_of(7500)), self.finding(self.cve_of(7501), version='', in_range=None)
        ai_outcomes.settle(self.project.pk)
        self.prove(proven)
        ProbeObservation.objects.create(project=self.project, domain=self.domain, host='www.example.com', probe='p', kind='version', product='nginx', version='1.18.0')
        GeneratedTemplate.objects.create(cve_entry=proven.cve_entry, template_id='t', yaml='id: t', status=GeneratedTemplate.STATUS_VALID, validated_at=timezone.now())
        AgentActivity.objects.all().delete()
        for _ in range(2):
            AIUsage.objects.create(provider='anthropic', model='m', stage='finding_review', status='succeeded', project=self.project)
        self.assertEqual(ai_outcomes.hourly()['projects'], 1)
        line = AgentActivity.objects.get()
        self.assertEqual(line.message, 'Last hour: 1 finding proven, 0 ruled out, 1 version learned; checks: 1 written, 1 passed, 0 refused; '
                                       'still missing: the product version (1); 2 AI calls')
        self.assertEqual(line.detail['rollup']['needs_a_fact'], 1)

    def test_an_hour_with_nothing_in_it_writes_nothing(self):
        self.finding()
        AgentActivity.objects.all().delete()
        ai_outcomes.hourly()
        self.assertFalse(AgentActivity.objects.exists())

    def test_the_ai_steps_of_validations_are_one_line_and_an_error_keeps_its_own(self):
        for n in range(4):
            entry = activity.log('confirm', f'Validation request #{n}: choosing permitted checks for CVE-2099-1', project=self.project, status='running')
            activity.settle(entry, 'done', f'Validation request #{n}: the version decides it')
        entry = activity.log('confirm', 'Validation request #9: AI review started for CVE-2099-1', project=self.project, status='running')
        activity.settle(entry, 'failed', 'Validation request #9: the AI review failed')
        lines = list(AgentActivity.objects.order_by('id').values_list('status', 'message'))
        self.assertEqual(lines, [('done', '4 AI steps of validations in the last hour; last: Validation request #3: the version decides it'),
                                 ('failed', 'Validation request #9: the AI review failed')])

    def test_the_housekeeping_starts_the_hour_once(self):
        from cveFeed import tasks
        with mock.patch('cveFeed.ledger.sweep_claim', side_effect=[True, False]) as claim, mock.patch.object(tasks.ai_outcomes_hourly, 'delay') as go:
            tasks.ai_jobs_housekeeping()
            tasks.ai_jobs_housekeeping()
        self.assertEqual((claim.call_args.args[0], go.call_count), ('ai_outcomes', 1))
