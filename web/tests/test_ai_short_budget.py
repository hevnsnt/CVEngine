"""What goes out while the AI budget runs short (docs/AI-USAGE.md): what matters most first, at 80, 85 and 100 percent of the day and near the month's limit."""
from datetime import timedelta
from decimal import Decimal
from unittest import mock

from django.core.cache import cache
from django.utils import timezone

from cveFeed import ai_budget, ai_jobs, ai_value, notes, reviewer
from cveFeed.models import AIJob, ReviewerSettings, Triage
from tests.test_ai_asked_once import Lab

TEN, HUNDRED = Decimal('10'), Decimal('100')


class HandOut(Lab):
    def setUp(self):
        super().setUp()
        self.noon = timezone.now().replace(hour=12, minute=0, second=0, microsecond=0)

    def job(self, kind, priority, name):
        AIJob.objects.create(kind=kind, stage=kind, priority=priority, dedupe=name, created_at=self.noon - timedelta(hours=2),
                             packet={'system': 's', 'parts': [{'text': name}]})

    def hand_out(self, day, daily=TEN, monthly=None, month=None, checks=Decimal(0), limit=8, now=None):
        spend = {'month': Decimal(month or day), 'day': Decimal(day), 'day_checks': checks, 'fallback_models': [], 'no_rates': False}
        with mock.patch.object(ai_jobs, '_admit', return_value=True), mock.patch.object(ai_budget, 'spend', return_value=spend), \
                mock.patch.object(ai_budget, 'limits', return_value={'daily': (daily, 'setting'), 'monthly': (monthly, 'setting')}):
            return [j['parts'][0]['text'] for j in ai_jobs.next_jobs(limit, now=now or self.noon)]


class ShortBudgetTests(HandOut):
    def queue(self):
        self.job('triage', ai_value.KEV, 'kev')
        self.job('validation_plan', ai_value.PERSON, 'person')
        self.job('triage', ai_value.REST, 'rest')
        self.job('cve_detection', 8, 'record of a CVE no host has')

    def test_at_81_percent_kev_and_the_person_go(self):
        self.queue()
        got = self.hand_out('8.1')
        self.assertEqual(got[:2], ['kev', 'person'])
        self.assertNotIn('rest', got)

    def test_at_86_percent_kev_and_the_person_still_go(self):
        self.queue()
        got = self.hand_out('8.6')
        self.assertIn('kev', got, got)
        self.assertIn('person', got, got)
        self.assertNotIn('rest', got, got)

    def test_at_100_percent_nothing_goes(self):
        self.queue()
        self.assertEqual(self.hand_out('10'), [])

    def test_when_checks_used_their_own_share_a_low_value_check_waits_too(self):
        self.queue()
        self.assertEqual(self.hand_out('9.5', checks=Decimal('2')), ['kev', 'person'])

    def test_low_work_alone_waits_until_the_evening_and_then_goes(self):
        self.job('triage', ai_value.REST, 'rest')
        self.assertEqual(self.hand_out('8.1'), [])
        self.assertEqual(self.hand_out('8.1', now=self.noon.replace(hour=20)), ['rest'])

    def test_near_the_monthly_limit_background_work_gives_way_and_kev_goes(self):
        self.job('host_review', ai_value.BACKGROUND, 'background')
        self.job('triage', ai_value.KEV, 'kev')
        near = {'daily': None, 'monthly': HUNDRED, 'month': '99'}
        self.assertEqual(self.hand_out('1', now=self.noon.replace(day=15), **near), ['kev'])
        AIJob.objects.filter(dedupe='kev').delete()
        self.assertEqual(self.hand_out('1', now=self.noon.replace(day=15, hour=22), **near), [])  # the month goes on: an evening frees nothing
        last = self.noon.replace(month=11, day=30, hour=21)
        self.assertEqual(self.hand_out('1', now=last, **near), ['background'])  # what is left on its last evening is anyone's


class FirstTurnTests(HandOut):
    """With money to spend, the reserved share for writing checks and the bulk turn still come after what matters most."""

    def fill(self):
        for n in range(6):
            self.job('cve_detection', 8, f'record {n}')
            self.job('host_review', ai_value.BACKGROUND, f'background {n}')

    def test_the_only_slot_goes_to_kev_then_to_the_person(self):
        self.fill()
        self.job('validation_plan', ai_value.PERSON, 'person')
        self.job('triage', ai_value.KEV, 'kev')
        with mock.patch.object(ai_budget, 'check_share', return_value=(50, 'setting')):
            self.assertEqual([self.hand_out('1', limit=1) for _ in range(2)], [['kev'], ['person']])

    def test_more_urgent_questions_than_slots_leave_none_to_the_reserved_share(self):
        self.fill()
        for n in range(4):
            self.job('triage', ai_value.KEV, f'kev {n}')
        with mock.patch.object(ai_budget, 'check_share', return_value=(50, 'setting')):
            self.assertEqual(sorted(self.hand_out('1', limit=4)), ['kev 0', 'kev 1', 'kev 2', 'kev 3'])


class ReviewerTests(Lab):
    def test_the_reviewer_hands_out_only_the_urgent_findings_while_the_budget_is_short(self):
        ReviewerSettings.objects.filter(pk=ReviewerSettings.current().pk).update(enabled=True)
        self.finding(self.cve_of(7230))
        kev = Triage.objects.get(match=self.finding(self.cve_of(7231, kev=True)))
        for short, expected in ((True, 1), (False, 2)):
            cache.clear()
            with mock.patch.object(ai_budget, 'short', return_value=short):
                got = [p['ref'] for p in reviewer.next_packets(25)]
            self.assertEqual((len(got), got[0]), (expected, f't{kev.pk}'), short)

    def test_a_finding_a_person_wrote_a_note_about_is_read_while_the_budget_is_short(self):
        row = Triage.objects.get(match=self.finding())
        cache.clear()
        self.assertEqual(reviewer.due(25, valued_only=True), [])
        self.assertEqual(notes.queue_rereview([row.pk], 7), 1)
        cache.clear()
        self.assertEqual([pk for pk, _ in reviewer.due(25)], [row.pk])
        cache.clear()
        self.assertEqual([pk for pk, _ in reviewer.due(25, valued_only=True)], [row.pk])
