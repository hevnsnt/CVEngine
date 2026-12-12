"""A share of the daily AI dollars and of every AI hand-out is reserved for writing checks (detection records and scan template drafts,
``ai_budget.CHECK_WRITING_KINDS``): while check work waits, other AI work stops at the daily limit less the unused reserve; from RELEASE_HOUR
UTC, or with no check work queued, the unused reserve flows back. The share comes from Settings, else the environment, else 15 percent, and is at
most 50 so finding review and triage keep half. The daily and monthly limits stay hard stops for every kind."""
import os
from datetime import timedelta
from decimal import Decimal
from unittest import mock

from django.contrib.auth.models import User
from django.utils import timezone

from cveFeed import ai_budget, ai_jobs
from cveFeed.models import AIJob, AIUsage
from dashboard.models import AIProviderSettings
from tests.test_ai_budget import SONNET, Base, at
from tests.test_settings import send
from tests.test_tenancy import client_for


class ReserveBase(Base):
    def setUp(self):
        super().setUp()
        self.rate(SONNET, '3', '15')  # 15 USD per million output tokens: 100,000 output tokens cost 1.50 USD

    def spend_on(self, stage, usd, when):
        AIUsage.objects.create(provider='anthropic', model=SONNET, stage=stage, status='succeeded', input_tokens=0, output_tokens=int(usd * 1_000_000 / 15),
                               cache_read_tokens=0, cache_write_tokens=0, started_at=when)
        ai_budget.clear_cache()

    def share(self, value):
        AIProviderSettings.objects.filter(pk=self.row.pk).update(check_writing_share=value)
        self.row.refresh_from_db()

    def queue(self, kind, priority, count=3, minutes_ago=60):
        when = timezone.now() - timedelta(minutes=minutes_ago)
        for i in range(count):
            AIJob.objects.create(kind=kind, stage=kind, priority=priority, dedupe=f'{kind}:{minutes_ago}:{i}', created_at=when, packet={'system': 's', 'parts': [{'text': 'q'}]})


class ShareTests(ReserveBase):
    def test_the_default_the_environment_and_the_page(self):
        self.assertEqual(ai_budget.check_share(self.row), (15, 'default'))
        with mock.patch.dict(os.environ, {ai_budget.CHECK_SHARE_ENV: '20'}):
            self.assertEqual(ai_budget.check_share(self.row), (20, 'env'))
            self.share(30)
            self.assertEqual(ai_budget.check_share(self.row), (30, 'setting'))  # the page wins
        for bad in ('51', '-1', '12.5', 'x', True):
            self.assertIsNone(ai_budget.clean_share(bad), bad)
        self.assertEqual(ai_budget.clean_share('0'), 0)
        self.assertEqual(ai_budget.check_share_line(15)[:40], '15 percent reserved for writing checks: ')
        self.assertIn('Nothing is reserved', ai_budget.check_share_line(0))

    def test_the_state_says_the_share_and_what_was_used_today(self):
        self.budget(daily=Decimal('10'))
        self.spend_on('cve_detection', Decimal('0.30'), at(2026, 11, 26, 6))
        current = ai_budget.state(at(2026, 11, 26, 8), row=self.row)
        self.assertEqual((current['check_share'], current['check_used_usd']), (15, '0.30'))
        self.assertTrue(current['check_line'].startswith('15 percent reserved for writing checks'))
        self.assertIn('Today $0.30 of the $1.50 reserve went to writing checks.', current['check_line'])


class ReserveTests(ReserveBase):
    def setUp(self):
        super().setUp()
        self.budget(daily=Decimal('10'))
        self.share(20)  # 2.00 USD of the 10.00 a day

    def reserve(self, hour=10, waiting=True):
        return ai_budget.check_reserve(at(2026, 11, 26, hour), self.row, waiting=lambda: waiting)

    def test_other_work_stops_at_the_limit_less_the_unused_reserve_while_check_work_waits(self):
        self.spend_on('finding_triage', Decimal('6.00'), at(2026, 11, 26, 6))
        self.assertFalse(self.reserve()['holding'])
        self.spend_on('finding_triage', Decimal('2.10'), at(2026, 11, 26, 7))  # 8.10 of the 8.00 the other stages may spend
        out = self.reserve()
        self.assertEqual((out['holding'], out['reserved_usd'], out['used_usd']), (True, '2.00', '0.00'))
        self.assertFalse(self.reserve(waiting=False)['holding'])  # no check work queued: nothing is kept back
        self.assertFalse(self.reserve(hour=ai_budget.RELEASE_HOUR)['holding'])  # the end of the day: the unused reserve flows back
        self.spend_on('cve_detection', Decimal('1.00'), at(2026, 11, 26, 8))  # 1.00 of the reserve used: the others may spend 9.00
        self.assertFalse(self.reserve()['holding'])

    def test_no_daily_limit_or_a_share_of_zero_keeps_nothing_back(self):
        self.spend_on('finding_triage', Decimal('9.50'), at(2026, 11, 26, 6))
        self.share(0)
        self.assertFalse(self.reserve()['holding'])
        self.share(20)
        self.budget(daily=None)
        self.assertFalse(self.reserve()['holding'])


class HandOutTests(ReserveBase):
    def setUp(self):
        super().setUp()
        admit = mock.patch.object(ai_jobs, '_admit', return_value=True)
        admit.start()
        self.addCleanup(admit.stop)
        late = mock.patch.object(ai_budget, 'RELEASE_HOUR', 24)  # the test may run after 20:00 UTC
        late.start()
        self.addCleanup(late.stop)

    def test_while_holding_only_check_work_is_handed_out_and_the_hard_stop_still_stops_everything(self):
        self.budget(daily=Decimal('10'))
        self.share(20)
        self.queue('triage', 3, 10, minutes_ago=1)
        self.queue('template_generation', 7, 2)
        self.queue('cve_detection', 8, 2)
        self.spend_on('finding_triage', Decimal('8.50'), timezone.now())
        batch = ai_jobs.next_jobs(8)
        self.assertEqual(sorted(job['kind'] for job in batch), ['cve_detection'] * 2 + ['template_generation'] * 2)
        self.spend_on('cve_detection', Decimal('1.60'), timezone.now())  # 10.10 of 10.00: the daily limit is a hard stop for every kind
        self.queue('cve_detection', 8, 1, minutes_ago=30)
        self.assertEqual(ai_jobs.next_jobs(8), [])

    def test_the_share_of_a_hand_out_goes_to_check_writing_first_and_urgent_work_keeps_the_rest(self):
        self.queue('triage', 3, 30, minutes_ago=1)
        self.queue('host_review', 6, 10)
        self.queue('cve_detection', 8, 10)
        self.share(50)
        kinds = [job['kind'] for job in ai_jobs.next_jobs(8)]
        self.assertEqual(kinds.count('cve_detection') + kinds.count('host_review'), 6)  # 4 for writing checks, 2 for the bulk turn
        self.assertGreaterEqual(kinds.count('cve_detection'), 4)
        self.assertEqual(kinds.count('triage'), 2)  # never starved: at most half goes to writing checks
        self.share(0)
        kinds = [job['kind'] for job in ai_jobs.next_jobs(8)]
        self.assertEqual(kinds.count('triage'), 6)  # no reservation: the bulk turn alone, as before


class SettingsPageTests(ReserveBase):
    def test_the_page_saves_the_share_and_refuses_a_bad_one(self):
        c = client_for(User.objects.create_superuser('share-root', 'r@x.io', 'x'))
        status, data = send(c, 'PUT', 'ai', {'check_writing_share': '30'})
        self.assertEqual(status, 200, data)
        self.assertEqual(data['check_writing_share'], 30)
        self.assertTrue(data['budget']['check_line'].startswith('30 percent reserved for writing checks'))
        for bad in ('60', '-5', 'many'):
            self.assertEqual(send(c, 'PUT', 'ai', {'check_writing_share': bad})[0], 400, bad)
        status, data = send(c, 'PUT', 'ai', {'check_writing_share': ''})
        self.assertEqual((status, data['check_writing_share']), (200, None))  # empty: the default
