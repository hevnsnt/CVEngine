"""AI work that ends in a decision: the same question on the same evidence is asked once (a test per stage), the questions go out in the order of
the proof queue, and what came of them is counted by decision, not by call (cveFeed.ai_value, cveFeed.ai_outcomes)."""
import json
from datetime import timedelta
from decimal import Decimal
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.utils import timezone

from cveFeed import activity, ai_budget, ai_jobs, ai_outcomes, ai_value, detection_author, precond_author, reviewer, triage, validation_plan
from cveFeed.finding_key import cve_key
from cveFeed.models import (AgentActivity, AIJob, AIPriceRate, AIUsage, CVEDetection, CVEEntry, CVEMatch, FindingDecision, FindingReview, GeneratedTemplate,
                            HostState, ProbeObservation, Triage, TriageCall)
from tests import ai_queue
from tests.test_proof_path import Base

CHECKS = [{'kind': 'nmap_sv', 'label': 'Read the service version'}, {'kind': 'fact_probe', 'label': 'Version probes'}]
TRIAGE_ANSWER = {'classification': 'needs_validation', 'confidence': 'medium', 'reason': 'The version is inside the range and nothing shows the flaw.',
                 'missing_evidence': 'the installed build', 'next_check': 'none'}


class Lab(Base):
    def setUp(self):
        super().setUp()
        ai_queue.configure('anthropic')
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')

    def cve_of(self, n, **over):
        values = {'cvss': 7.0, 'kev': False, 'affected': self.cve.affected, 'published_at': timezone.now() - timedelta(days=3), 'title': 'nginx flaw',
                  'original_description': 'A remote attacker reads files outside the root of nginx.', **over}
        return CVEEntry.objects.create(cve_id=f'CVE-2099-{n}', **values)

    def finding(self, cve=None, sub=None, **kw):
        sub = sub or self.sub
        found = self.match(sub, cve=cve, **kw)
        CVEMatch.objects.filter(pk=found.pk).update(finding_key=cve_key(self.project.pk, sub.name, (cve or self.cve).cve_id, 'port', 'nginx'))
        self.track(found)
        return CVEMatch.objects.select_related('cve_entry').get(pk=found.pk)

    def model(self, *answers):
        fake = mock.Mock()
        fake.name, fake.model = 'anthropic', 'm'
        fake.complete.side_effect = [a if isinstance(a, str) else json.dumps(a) for a in answers]
        return fake


# ------------------------------------------------------------------------------------------------------- asked once, stage by stage

class AskedOnceTests(Lab):
    def test_finding_triage(self):
        match = self.finding()
        row = Triage.objects.get(match=match)
        fake = self.model('not an answer', 'not an answer either', 'never read')
        self.assertEqual(triage.run_triage(triage.track([match]))['asked'], 1)
        ai_queue.serve(fake)
        row.refresh_from_db()
        self.assertEqual((row.status, fake.complete.call_count), ('error', 2))
        for _ in range(3):  # three sweeps later: the same evidence, the same question
            triage.sweep(self.project.pk)
            self.assertEqual(triage.run_triage(triage.track([match])).get('asked'), 0)
        ai_queue.serve(fake)
        self.assertEqual(fake.complete.call_count, 2)

    def test_finding_triage_after_an_outage_is_asked_again(self):
        match = self.finding()
        triage.run_triage(triage.track([match]))
        job = AIJob.objects.get(kind='triage')
        job.status, job.answered_at, job.result = 'answered', timezone.now(), {'error': 'provider_network'}
        job.save()
        ai_jobs.apply(job.pk)
        self.assertEqual(triage.run_triage(triage.track([match]))['asked'], 1)  # nothing was answered

    def test_finding_review(self):
        self.finding()
        state = {'ips': {'192.0.2.10': {'ports': {'443/tcp': {'service': 'https', 'product': 'nginx', 'version': '1.18.0'}}}}, 'techs': ['nginx:1.18.0'],
                 'http': {'status': 200, 'title': 'Shop'}}
        row = HostState.objects.create(project=self.project, domain=self.domain, host='www.example.com', fingerprint='a' * 40, state=state)
        (pk, key), = reviewer.due(25)
        FindingReview.objects.create(triage_id=pk, project=self.project, review_key=key, verdict='true_open', confidence='high', outcome='recorded')
        HostState.objects.filter(pk=row.pk).update(fingerprint='b' * 40, state={**state, 'ips': {'192.0.2.99': state['ips']['192.0.2.10']}})
        cache.clear()
        self.assertEqual(reviewer.due(25), [])

    def plan(self, row, checks=CHECKS, summary='Read at 2026-12-30T10:00:00Z: nginx 1.18.0', ports=None):
        host = {'ports': ports or [{'number': 443, 'product': 'nginx', 'version': '1.18.0'}], 'earlier_checks': [{'at': str(timezone.now())}]}
        return validation_plan.plan(self.project.pk, row, self.cve, {'source': 'port'}, checks, ('', 'no template'), host=host,
                                    observations=[{'kind': 'http_head', 'result': 'reaffirmed', 'summary': summary}])[0]

    def test_validation_plan(self):
        row = Triage.objects.get(match=self.finding())
        self.assertEqual(self.plan(row)['source'], 'pending')
        fake = self.model({'check_kinds': ['nmap_sv'], 'generate_template': False, 'reason': 'The version decides it.'}, 'no', 'no', 'never read')
        ai_queue.serve(fake)
        AIJob.objects.update(finished_at=timezone.now() - timedelta(days=5))  # five daily re-checks later, the clock moved and nothing else
        self.assertEqual(self.plan(row, summary='Read at 2027-01-04T10:00:00Z: nginx 1.18.0')['source'], 'ai')
        self.assertEqual(fake.complete.call_count, 1)
        other = [{'number': 443, 'product': 'nginx', 'version': '1.20.0'}]
        self.assertEqual(self.plan(row, ports=other)['source'], 'pending')  # another version on the host is another question
        ai_queue.serve(fake)
        self.assertEqual(fake.complete.call_count, 3)
        self.assertEqual(self.plan(row, ports=other)['source'], 'policy_fallback')  # answered twice, unusably: not a third time
        self.assertFalse(AIJob.objects.filter(status='queued').exists())
        self.assertEqual(TriageCall.objects.filter(kind='validation_plan', status='running').count(), 0)

    def test_cve_detection(self):
        cve = self.cve_of(7100, kev=True, references=[{'url': f'https://example.com/{i}'} for i in range(6)])
        now = timezone.now()
        row = CVEDetection.objects.create(cve_entry=cve, source='ai', ai_model='m', strategy={'summary': 's'}, ai_attempted_at=now - timedelta(days=1),
                                          ai_input_hash=detection_author.question_hash(cve))
        CVEEntry.objects.filter(pk=cve.pk).update(references=[*cve.references, {'url': 'https://example.com/late'}], synced_at=now)
        self.assertEqual(detection_author.mark_changed_for_revision(), 0)  # the seventh reference is not shown to the model
        CVEEntry.objects.filter(pk=cve.pk).update(original_description='The flaw also needs the example module.')
        self.assertEqual(detection_author.mark_changed_for_revision(), 1)  # new words are
        row.refresh_from_db()
        self.assertIsNone(row.ai_attempted_at)

    def test_cve_detection_a_record_from_before_keeps_its_answer(self):
        cve = self.cve_of(7101, kev=True, synced_at=timezone.now())
        CVEDetection.objects.create(cve_entry=cve, source='ai', ai_model='m', strategy={'summary': 's'}, ai_attempted_at=timezone.now() - timedelta(days=1),
                                    ai_input_hash=detection_author.input_hash(cve))
        self.assertEqual(detection_author.mark_changed_for_revision(), 0)

    def test_cve_detection_the_precondition_question_outlives_its_job(self):
        CVEDetection.objects.create(cve_entry=self.cve, source='rules', strategy={'summary': 's'})
        with mock.patch.object(precond_author, 'budget_left', return_value=10):
            self.assertEqual(precond_author.author_precond(), 1)
            AIJob.objects.update(status='applied')  # answered: no rule could be made of it
            self.assertEqual(precond_author.author_precond(), 0)
            AIJob.objects.all().delete()  # finished jobs are deleted after 30 days
            self.assertEqual(precond_author.author_precond(), 0)

    def test_cve_detection_a_precondition_question_nobody_answered_is_asked(self):
        CVEDetection.objects.create(cve_entry=self.cve, source='rules', strategy={'summary': 's'})
        with mock.patch.object(precond_author, 'budget_left', return_value=10):
            precond_author.author_precond()
            AIJob.objects.update(status='expired')
            self.assertEqual(precond_author.author_precond(), 1)


# ------------------------------------------------------------------------------------------------------- the order

class ValueOrderTests(Lab):
    def test_the_worth_of_a_question_follows_the_proof_queue(self):
        kev = self.finding(self.cve_of(7200, kev=True))
        exploit = self.finding(self.cve_of(7201, cvss=9.8, exploit_db=True))
        plain = self.finding(self.cve_of(7202, cvss=9.8))
        self.assertEqual([ai_value.of_match(m) for m in (kev, exploit, plain)], [ai_value.KEV, ai_value.EXPLOIT, ai_value.REST])
        by_database = dict(Triage.objects.filter(match__isnull=False).annotate(worth=ai_value.match_expr()).values_list('match_id', 'worth'))
        self.assertEqual([by_database[m.pk] for m in (kev, exploit, plain)], [ai_value.KEV, ai_value.EXPLOIT, ai_value.REST])
        CVEMatch.objects.filter(pk=kev.pk).update(template_result='vulnerable')  # proven: nothing is urgent about it any more
        self.assertEqual(ai_value.of_match(CVEMatch.objects.select_related('cve_entry').get(pk=kev.pk)), ai_value.REST)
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
        CVEMatch.objects.filter(pk=proven.pk).update(template_result='vulnerable')
        CVEMatch.objects.filter(pk=ruled.pk).update(ai_verdict='not_affected', ai_reason='Closed automatically: the version read now is fixed.')
        self.assertEqual(self.settle(), {'proven': 1, 'ruled_out': 1})
        Triage.objects.filter(match=proven).update(validation_status='hit', validated_at=timezone.now())  # the next day's re-check confirms it again
        self.assertEqual(self.settle(), {'proven': 0, 'ruled_out': 0})
        self.assertEqual(FindingDecision.objects.get(key=waits.finding_key).state, 'open')

    def test_what_was_decided_before_the_counting_began_is_in_no_window(self):
        old = self.finding(self.cve_of(7310), template_result='vulnerable')
        self.settle()
        self.assertIsNone(FindingDecision.objects.get(key=old.finding_key).decided_at)
        self.assertEqual(ai_outcomes.effectiveness(self.project.pk)['periods'][0]['proven'], 0)

    def test_a_false_positive_the_reviewer_closed_is_a_decision(self):
        match = self.finding()
        self.settle()
        CVEMatch.objects.filter(pk=match.pk).update(remediation_status='false_positive')
        self.assertEqual(self.settle(), {'proven': 0, 'ruled_out': 1})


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
        CVEMatch.objects.filter(pk=self.proven.pk).update(template_result='vulnerable')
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
        CVEMatch.objects.filter(pk=proven.pk).update(template_result='vulnerable')
        ProbeObservation.objects.create(project=self.project, domain=self.domain, host='www.example.com', probe='p', kind='version', product='nginx', version='1.18.0')
        GeneratedTemplate.objects.create(cve_entry=self.cve, template_id='t', yaml='id: t', status=GeneratedTemplate.STATUS_VALID, validated_at=timezone.now())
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
