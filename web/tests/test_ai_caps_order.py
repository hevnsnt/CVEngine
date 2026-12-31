"""The AI budget and the limits on a day's questions: what still goes near them and at them, and whose numbers are shown."""
import json
from datetime import timedelta
from decimal import Decimal
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.utils import timezone

from cveFeed import ai_budget, ai_jobs, ai_outcomes, ai_value, reviewer, validation_plan
from cveFeed.models import AIJob, AIPriceRate, AIUsage, FindingReview, HygieneFinding, ReviewerSettings, Triage, TriageCall
from dashboard.models import AIProviderSettings, Org, Project
from tests import ai_queue
from tests.test_ai_asked_once import CHECKS, Lab


class Limits(Lab):
    def job(self, kind, priority, name, project=None, minutes=120):
        return AIJob.objects.create(kind=kind, stage=kind, priority=priority, dedupe=name, created_at=timezone.now() - timedelta(minutes=minutes), project=project or self.project,
                                    packet={'system': 's', 'parts': [{'text': name}]})

    def hand_out(self, day='0', month=None, daily=Decimal('10'), monthly=None, hour=12, checks='0', admit=None, limit=8):
        noon = timezone.now().replace(hour=hour, minute=0, second=0, microsecond=0)
        spend = {'month': Decimal(month or day), 'day': Decimal(day), 'day_checks': Decimal(checks), 'fallback_models': [], 'no_rates': False}
        with mock.patch.object(ai_jobs, '_admit', side_effect=admit or (lambda job: True)), mock.patch.object(ai_budget, 'spend', return_value=spend), \
                mock.patch.object(ai_budget, 'limits', return_value={'daily': (daily, 'setting'), 'monthly': (monthly, 'setting')}):
            return [j['parts'][0]['text'] for j in ai_jobs.next_jobs(limit, now=noon)]

    def queue(self):
        for kind, priority, name in (('host_review', 6, 'host'), ('triage', 5, 'rest'), ('cve_detection', 8, 'record'), ('template_generation', 4, 'gap'), ('template_generation', 3, 'repair'),
                                     ('validation_plan', 2, 'person'), ('triage', 1, 'exploit'), ('triage', 0, 'kev')):
            self.job(kind, priority, name)

    def test_what_goes_at_each_level(self):
        seen = {}
        for label, kw in {'50 percent': {'day': '5'}, '80 percent': {'day': '8'}, '86 percent': {'day': '8.6'}, '99.9 percent, reserve used': {'day': '9.99', 'checks': '1.5'},
                          '100 percent': {'day': '10'}, '96 percent of the month, no daily limit': {'daily': None, 'monthly': Decimal('100'), 'month': '96', 'day': '1'},
                          '100 percent of the month': {'daily': None, 'monthly': Decimal('100'), 'month': '100', 'day': '1'}, '86 percent at 20:00': {'day': '8.6', 'hour': 20}}.items():
            AIJob.objects.all().delete()
            self.queue()
            seen[label] = self.hand_out(**kw)
        for label, got in seen.items():
            if '100 percent' in label:
                self.assertEqual(got, [], label)
            else:
                self.assertEqual(got[:3], ['kev', 'exploit', 'person'], label)
        for label in ('80 percent', '86 percent', '96 percent of the month, no daily limit'):
            self.assertFalse({'host', 'rest'} & set(seen[label]), label)

    def test_no_deadlock_low_work_alone_goes_the_same_day_and_after_midnight(self):
        self.job('triage', 5, 'rest')
        self.assertEqual((self.hand_out(day='8.6'), self.hand_out(day='8.6', hour=20)), ([], ['rest']))
        self.job('triage', 5, 'next day')
        self.assertEqual(self.hand_out(day='0', hour=0), ['next day'])

    def test_kev_questions_a_project_may_not_ask_today_do_not_hold_another_projects(self):
        """200 KEV questions queued yesterday in a project whose day is used up (``triage.job_admit`` says no) and one of another project."""
        other = Project.objects.create(name='Two', slug='caps-two', org=self.org, insert_date=timezone.now())
        for n in range(200):
            self.job('triage', 0, f'held {n}', minutes=600)
        self.job('triage', 0, 'the other project', project=other, minutes=60)
        self.assertEqual(self.hand_out(daily=None, admit=lambda job: job.project_id == other.pk), ['the other project'])

    def test_a_question_left_from_yesterday_does_not_hold_the_ones_that_have_a_place_today(self):
        from cveFeed import triage
        with mock.patch.object(triage, 'cap', side_effect=lambda name: {'TRIAGE_MAX_PER_PROJECT_DAY': 1}.get(name, 100)):
            made = {}
            for name, days in (('yesterday', 1), ('today', 0)):
                at = timezone.now() - timedelta(days=days)
                claim = TriageCall.objects.create(kind='triage', signature=name, project_id=self.project.pk, status='running', started_at=at, expires_at=timezone.now() + timedelta(days=2))
                made[name] = AIJob.objects.create(kind='triage', stage='finding_triage', dedupe=name, priority=5, project=self.project, created_at=at, context={'claim': claim.pk},
                                                  packet={'system': 's', 'parts': [{'text': 'q'}]}).pk
            self.assertEqual([job['id'] for job in ai_jobs.next_jobs(5)], [made['today']])

    def test_the_real_ledger_stops_at_the_limit_and_no_setting_moves(self):
        AIPriceRate.objects.create(provider='anthropic', model='m', input_per_million_usd=100, output_per_million_usd=400, source_url='https://example.com', as_of='2026-01-01')
        AIProviderSettings.objects.update(daily_budget_usd=Decimal('1'), monthly_budget_usd=Decimal('30'))
        before = AIProviderSettings.objects.values('daily_budget_usd', 'monthly_budget_usd', 'model', 'bulk_model', 'provider', 'check_writing_share', 'plan_daily_total').get()
        self.queue()
        AIUsage.objects.create(provider='anthropic', model='m', stage='finding_review', status='succeeded', input_tokens=10_000, output_tokens=1, project=self.project, started_at=timezone.now())
        ai_budget.clear_cache()
        with mock.patch.object(ai_jobs, '_admit', return_value=True):
            self.assertEqual(ai_jobs.next_jobs(8), [])
        self.assertFalse(reviewer.enabled())
        ai_budget.clear_cache()
        self.assertEqual(before, AIProviderSettings.objects.values('daily_budget_usd', 'monthly_budget_usd', 'model', 'bulk_model', 'provider', 'check_writing_share', 'plan_daily_total').get())


class CountCaps(Lab):
    """The caps by number of questions: is a place left for a KEV match that is listed after the lesser work of the day?"""

    def test_a_kev_match_gets_its_plan_although_lesser_ones_used_the_day(self):
        n = 0
        while validation_plan._reserve(self.project.pk, f's{n}')[0]:  # lesser plans, until the day has no room for another
            TriageCall.objects.filter(status='running').update(status='succeeded', finished_at=timezone.now())
            n += 1
        row = Triage.objects.get(match=self.finding(self.cve_of(7600, kev=True)))
        host = {'ports': [{'number': 443, 'product': 'nginx', 'version': '1.18.0'}]}
        out = validation_plan.plan(self.project.pk, row, row.match.cve_entry, {'source': 'port'}, CHECKS, ('', 'no template'), host=host)[0]
        self.assertEqual(out['source'], 'pending', out['reason'])
        self.assertLessEqual(TriageCall.objects.count(), 20)  # the limit itself did not move

    def test_a_kev_plan_takes_the_place_of_a_lesser_one_that_is_only_queued(self):
        """The whole limit is held by lesser plans, as before the update: their questions are queued, no call was made."""
        AIProviderSettings.objects.update(plan_daily_per_project=2)
        for n in range(2):
            claim = TriageCall.objects.create(kind='validation_plan', signature=f's{n}', project_id=self.project.pk, status='running', expires_at=timezone.now() + timedelta(days=1))
            AIJob.objects.create(kind='validation_plan', stage='validation_plan', dedupe=f'plan:{n}', priority=5, project=self.project, context={'claim': claim.pk},
                                 packet={'system': 's', 'parts': [{'text': 'q'}]})
        AIJob.objects.filter(dedupe='plan:0').update(status='leased')  # the container has this one: it was asked
        self.assertIsNone(validation_plan._reserve(self.project.pk, 'lesser')[0])
        self.assertIsNotNone(validation_plan._reserve(self.project.pk, 'kev', ai_value.KEV)[0])
        self.assertEqual(sorted(AIJob.objects.values_list('dedupe', 'status')), [('plan:0', 'leased'), ('plan:1', 'expired')])
        self.assertEqual(TriageCall.objects.filter(kind='validation_plan').count(), 2)
        self.assertIsNone(validation_plan._reserve(self.project.pk, 'kev 2', ai_value.KEV)[0])  # no lesser one is left to give way

    def test_what_a_person_waits_for_never_gives_way(self):
        claim = TriageCall.objects.create(kind='triage', signature='p', project_id=self.project.pk, status='running', expires_at=timezone.now() + timedelta(days=1))
        AIJob.objects.create(kind='triage', stage='finding_triage', dedupe='p', priority=ai_value.PERSON, project=self.project, context={'claim': claim.pk}, packet={'system': 's', 'parts': []})
        self.assertFalse(ai_jobs.give_way(('triage',), self.project.pk))

    def test_the_share_kept_of_each_limit(self):
        self.assertEqual([ai_value.kept(cap) for cap in (0, 1, 2, 5, 20, 200, 500, 2000)], [0, 0, 1, 1, 4, 40, 100, 400])
        self.assertEqual([ai_value.room(worth, 400, 500) for worth in range(7)], [True, True, False, False, False, False, False])
        self.assertFalse(ai_value.room(ai_value.KEV, 500, 500))  # the limit holds for them too

    def test_a_kev_match_is_reviewed_although_lesser_findings_used_the_day(self):
        ReviewerSettings.objects.update_or_create(pk=ReviewerSettings.current().pk, defaults={'enabled': True, 'review_daily_max': 3})
        for n in range(5):
            HygieneFinding.objects.create(domain=self.domain, host='www.example.com', check_name=f'c{n}', severity=2, title='t')
        from cveFeed import triage
        triage.track(list(HygieneFinding.objects.select_related('domain')))
        while packets := reviewer.next_packets(1):  # lesser findings, until the day has no room for another
            FindingReview.objects.create(triage_id=int(packets[0]['ref'][1:]), project=self.project, review_key=packets[0]['review_key'], verdict='true_open', confidence='high',
                                         outcome='recorded')
        self.assertGreater(FindingReview.objects.count(), 0)
        kev = Triage.objects.get(match=self.finding(self.cve_of(7601, kev=True)))
        cache.clear()
        self.assertEqual([p['ref'] for p in reviewer.next_packets(10)], [f't{kev.pk}'])


class WhoseNumbers(Lab):
    def setUp(self):
        super().setUp()
        cache.clear()
        from agentapi.auth import create_token
        now = timezone.now()
        self.theirs = Org.objects.create(name='Theirs', slug='caps-theirs')
        self.foreign = Project.objects.create(name='Foreign', slug='caps-foreign', org=self.theirs, insert_date=now)
        self.root = User.objects.create_superuser('caps-admin', 'a@example.com', 'x')
        self.member = User.objects.create_user('caps-member', password='x')
        from dashboard.models import OrgMembership
        OrgMembership.objects.create(user=self.member, org=self.org)
        self.tokens = {name: create_token(user, name)[1] for name, user in (('root', self.root), ('member', self.member))}
        for project, n in ((self.project, 2), (self.foreign, 5), (None, 7)):
            for _ in range(n):
                AIUsage.objects.create(provider='anthropic', model='m', stage='finding_review', status='succeeded', input_tokens=1000, output_tokens=1000, project=project,
                                       started_at=now - timedelta(minutes=5))

    def rest(self, who, slug):
        from tests.test_reviewer import call
        return call(self.tokens[who], 'GET', f'/api/v1/projects/{slug}/ai/effectiveness')

    def mcp(self, who, slug):
        from tests.test_reviewer import call
        status, data = call(self.tokens[who], 'POST', '/mcp/', {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                                                                  'params': {'name': 'get_ai_effectiveness', 'arguments': {'project': slug}}})
        return status, data

    def test_rest_and_mcp_answer_only_for_the_callers_projects(self):
        status, own = self.rest('member', 'proof')
        self.assertEqual((status, own['periods'][0]['calls']), (200, 2))
        self.assertNotIn('shared_stages', own['periods'][0])
        self.assertIn(self.rest('member', 'caps-foreign')[0], (403, 404))
        self.assertEqual(self.rest('root', 'caps-foreign')[1]['periods'][0]['calls'], 5)
        self.assertNotIn('shared_stages', self.rest('root', 'caps-foreign')[1]['periods'][0])
        status, data = self.mcp('member', 'proof')
        text = json.dumps(data)
        self.assertEqual(status, 200)
        self.assertIn('calls', text)
        self.assertNotIn('isError": true', text)
        text = json.dumps(self.mcp('member', 'caps-foreign')[1])
        self.assertTrue('isError": true' in text or 'error' in text, text[:300])
        self.assertNotIn('periods', text)

    def test_the_admin_page_is_the_administrators(self):
        from tests.test_tenancy import client_for
        self.assertIn(client_for(self.member).get('/cve/api/settings/ai/usage?days=1&cost=0').status_code, (302, 403, 404))
        page = client_for(self.root).get('/cve/api/settings/ai/usage?days=1&cost=0').json()['effectiveness']
        self.assertEqual({p['project']: p['periods'][0]['calls'] for p in page}, {'proof': 2, 'caps-foreign': 5})

    def test_no_decision_and_no_price(self):
        day = ai_outcomes.effectiveness(self.project.pk)['periods'][0]
        self.assertEqual((day['decisions'], day['calls_per_decision'], day['usd'], day['usd_per_decision'], day['unpriced_calls']), (0, None, None, None, 2))

    def test_one_flaw_on_one_host_seen_two_ways_is_one_decision(self):
        """The same CVE on the same host and product, read from the port and from the page: a person sees one flaw."""
        from cveFeed.finding_key import cve_key
        from cveFeed.models import CVEMatch
        page = self.finding()
        CVEMatch.objects.filter(pk=page.pk).update(source='tech', finding_key=cve_key(self.project.pk, self.sub.name, self.cve.cve_id, 'tech', 'nginx'))
        port = self.finding()
        ai_outcomes.settle(self.project.pk)
        CVEMatch.objects.filter(pk__in=[port.pk, page.pk]).update(distro_status='patched')
        out = ai_outcomes.settle(self.project.pk)
        self.assertEqual(out, {'proven': 0, 'ruled_out': 1})

    def test_a_flaw_with_one_copy_still_open_is_not_decided(self):
        from cveFeed.finding_key import cve_key
        from cveFeed.models import CVEMatch
        page = self.finding()
        CVEMatch.objects.filter(pk=page.pk).update(source='tech', finding_key=cve_key(self.project.pk, self.sub.name, self.cve.cve_id, 'tech', 'nginx'))
        self.finding()
        ai_outcomes.settle(self.project.pk)
        CVEMatch.objects.filter(pk=page.pk).update(distro_status='patched')
        self.assertEqual(ai_outcomes.settle(self.project.pk), {'proven': 0, 'ruled_out': 0})


class WorthNames(Lab):
    def test_a_configured_queue_uses_one_worth(self):
        self.assertEqual((ai_value.KEV, ai_value.EXPLOIT, ai_value.PERSON, ai_value.LOW), (0, 1, 2, 5))
        self.assertTrue(ai_queue.configure().enabled)
