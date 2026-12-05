"""A new server's notices read as what they are, and their numbers agree with each other.

A new server, about two hours after it was set up, showed: a per-kind failure list that added up to 424 failed and 56 completed under a summary of 432
of 642 with 210 completed; the same Sentinel name on every line; tasks a Sentinel refused as outside its scope counted as Sentinel failures; a slot-wait
list whose kinds added up to 58 of 73 beside "-5 then 78" and "Nothing is broken"; "has not taken work for 84 minutes (last call: never)"; a discovery
error cut mid-word; "Findings it would have judged wait"; and the CVE catalog's first load shown as a red problem with "649.9 hours behind". Example
data only.
"""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from agentapi import sentinel_broker
from agentapi.models import Agent, SentinelTask
from cveFeed import feed_health, install_age, maintainer_checks, reviewer
from cveFeed.models import IntelSource
from tests.fake_scanner import FakeScanner
from tests.test_reviewer import Fixture

WAIT = 'no Sentinel slot freed up in time; the targets stay due until a scanner can take the work'
SCOPE = f'{sentinel_broker.RELEASED}: example fleet: refused (out_of_scope)'


def ago(**kw):
    return timezone.now() - timedelta(**kw)


class Base(Fixture):
    def setUp(self):
        super().setUp()
        self.node = FakeScanner(external=True, name='example-node-0001', kinds=['nmap', 'dns_resolve'], max_concurrent=8).start_for(self)
        self.agent = Agent.objects.get(name='example-node-0001')

    def tasks(self, n, status, kind, error='', when=None, agent=True):
        SentinelTask.objects.bulk_create([SentinelTask(project=self.proj, kind=kind, target={}, status=status, error=error,
                                                       finished_at=when or ago(hours=1), agent=self.agent if agent else None) for _ in range(n)])

    def check(self, code):
        return {c['code']: c for c in reviewer.ops_checks()}[code]


class FailureNoticeTests(Base):
    def test_listed_kinds_and_totals_agree_and_the_sentinel_is_named_once(self):
        self.tasks(30, 'failed', 'dns_resolve', 'boom')
        self.tasks(2, 'done', 'dns_resolve')
        self.tasks(12, 'failed', 'nmap', 'boom')
        self.tasks(1, 'failed', 'http_probe', 'boom')
        self.tasks(40, 'done', 'http_probe')
        self.tasks(25, 'done', 'hygiene_check')
        found = self.check('sentinel_errors')
        detail = found['detail']
        self.assertEqual(found['state'], 'problem')
        self.assertLessEqual(detail.count('example-node-0001'), 1, detail)  # one Sentinel: named at most once, never on every line
        self.assertIn('name resolution: 30 failed, 2 completed; boom.', detail)
        self.assertIn('43 of 110 finished Sentinel tasks failed', detail)
        listed = found['facts']['listed_failed']
        self.assertEqual(listed, 42)
        self.assertIn(f"All other kinds together: 1 failed, {67 - found['facts']['listed_completed']} completed.", detail)

    def test_scope_refusals_are_named_apart_and_not_counted_as_failures(self):
        self.tasks(20, 'expired', 'dns_resolve', SCOPE, agent=False)
        self.tasks(30, 'done', 'dns_resolve')
        self.assertEqual(self.check('sentinel_errors')['state'], 'ok')
        refused = self.check('sentinel_scope_refusals')
        self.assertEqual((refused['state'], refused['facts']['refused']), ('warning', 20))
        self.assertIn('outside what may be scanned', refused['detail'])
        self.assertIn('These are not failures', refused['detail'])
        self.assertIn('name resolution (20)', refused['detail'])

    def test_a_refusal_for_another_reason_is_still_a_failure(self):
        self.tasks(8, 'expired', 'nmap', f'{sentinel_broker.RELEASED}: the tool crashed', agent=False)
        self.assertEqual(self.check('sentinel_scope_refusals')['state'], 'ok')
        self.assertEqual(self.check('sentinel_errors')['facts']['failed'], 8)


    def test_the_status_page_counts_scope_refusals_apart_from_failures(self):
        from agentapi import system_status
        self.tasks(40, 'expired', 'dns_resolve', SCOPE, agent=False)
        self.tasks(10, 'done', 'dns_resolve')
        self.tasks(2, 'failed', 'nmap', 'boom')
        problems = []
        out = system_status._sentinels(problems)
        self.assertEqual(out['finished_24h']['refused_out_of_scope'], 40)
        self.assertFalse([p for p in problems if 'failed or stopped reporting' in p], problems)  # 2 of 12, not 42 of 52
        line = [p for p in problems if 'refused' in p]
        self.assertEqual(len(line), 1, problems)
        self.assertIn('40 tasks in 24 hours were refused by a Sentinel because the target is outside the scope it may scan', line[0])


class WaitingNoticeTests(Base):
    def test_every_kind_is_counted_and_the_trend_reads_in_words(self):
        kinds = ['dns_resolve', 'bbot_discovery', 'nmap_verify', 'http_probe', 'nmap_udp', 'hygiene_check', 'bucket_check']
        for i, kind in enumerate(kinds):
            self.tasks(10 - i, 'expired', kind, WAIT, when=ago(hours=1), agent=False)
        self.tasks(5, 'expired', 'nmap', WAIT, when=ago(hours=5), agent=False)
        self.tasks(20, 'done', 'nmap')
        found = self.check('sentinel_waiting')
        detail = found['detail']
        total = sum(10 - i for i in range(len(kinds))) + 5
        self.assertEqual(found['facts']['waited'], total)
        self.assertIn(f'{total} tasks waited for a Sentinel slot', detail)
        numbers = [int(n) for n in __import__('re').findall(r'\((\d+)\)', detail.split('in the last six hours: ')[1].split('.')[0])]
        self.assertEqual(sum(numbers), total, detail)
        self.assertNotIn(' then ', detail)
        self.assertNotIn('Nothing is broken', detail)
        self.assertEqual(found['facts']['waited_earlier'] + found['facts']['waited_recent'], total)
        self.assertGreaterEqual(found['facts']['waited_earlier'], 0)

    def test_a_deep_queue_with_few_waits_says_so_instead_of_zero_percent(self):
        self.tasks(6, 'expired', 'dns_resolve', WAIT, when=ago(hours=5), agent=False)  # earlier, so the waits are not growing
        self.tasks(600, 'done', 'nmap')
        SentinelTask.objects.bulk_create([SentinelTask(project=self.proj, kind='nmap', target={}, status='queued') for _ in range(40)])
        detail = self.check('sentinel_waiting')['detail']
        self.assertNotIn('(0%)', detail)
        self.assertIn('the queue holds 40 tasks, more than three times the 8 slots', detail)


class ScanErrorTextTests(Base):
    def test_a_long_message_is_cut_at_a_word_not_mid_word(self):
        self.assertEqual(reviewer._whole('one two three', 50), 'one two three')
        cut = reviewer._whole('alpha beta gamma delta epsilon', 18)
        self.assertTrue(cut.endswith('\u2026'))
        self.assertIn(cut[:-1], ('alpha beta gamma', 'alpha beta'))


class AiNoticeTests(Base):
    def test_the_budget_notice_says_where_to_raise_it_in_plain_words(self):
        signals = {'ai_spend': {'state': 'known', 'caps': [{'key': 'plan_daily_per_project', 'label': 'AI validation plans per project a day', 'cap': 20,
                                                            'used': 20, 'state': 'known', 'scope': 'busiest project', 'window': 'since 00:00 UTC'}]}}
        got = maintainer_checks.ai_budget(signals)
        self.assertEqual(got['title'], 'A daily AI limit is reached')
        self.assertIn('set in Settings, AI model', got['detail'])
        spend = maintainer_checks.ai_budget({'ai_spend': {'state': 'known', 'caps': [{'key': 'validate_max_per_day', 'label': 'Validations a day',
                                                                                        'cap': 10, 'used': 10, 'state': 'known'}]}})
        # the plain words first, then the section's own name, which is the label a person finds on the Settings page
        self.assertIn('set in Settings, advanced performance settings (configMaxxing), AI spend card', spend['detail'])
        self.assertNotIn('Settings, configMaxxing for', spend['detail'])
        for bad in ('would have judged', 'nothing else says so'):
            self.assertNotIn(bad, got['detail'])


class CatalogLoadingTests(Base):
    def setUp(self):
        super().setUp()
        install_age.clear_cache()
        self.addCleanup(install_age.clear_cache)
        from cveFeed import feed_watermark
        row = feed_watermark.current()
        row.covered_through, row.checked_at = timezone.now() - timedelta(days=27, hours=2), None
        row.save()

    def walk(self, detail):
        IntelSource.objects.update_or_create(name='feed:cve_now_backfill', defaults={'last_checked': timezone.now(), 'last_changed': timezone.now(),
                                                                                     'last_modified': detail})

    def test_a_new_server_shows_its_first_load_as_a_status_with_time_left(self):
        self.walk('left 9000 read 1500')
        health = feed_health.status()
        self.assertFalse([p for p in health['problems'] if 'catalog' in p], health['problems'])
        load = health['watermark']['first_load']
        self.assertEqual((load['left'], load['per_run'], load['hours_left']), (9000, 1500, 6))
        self.assertIn('Your server is new: the CVE catalog is loading', load['text'])
        self.assertIn('about 6 hours left', load['text'])
        found = self.check('catalog_loading')
        self.assertEqual((found['state'], found['severity']), ('warning', 'info'))
        self.assertNotIn('CVE catalog', self.check('system')['detail'])

    def test_an_old_server_still_reports_the_gap_as_a_problem_in_days(self):
        with mock.patch('cveFeed.install_age.is_new', return_value=False):
            problems = feed_health.status()['problems']
        line = [p for p in problems if 'catalog' in p][0]
        self.assertIn('(27 days 2 hours behind)', line)
        self.assertNotIn('.', line.split('(')[1])  # whole hours and days, which a reader can check against the date

    def test_no_estimate_until_a_walk_reported(self):
        self.assertIn('no estimate yet', feed_health.status()['watermark']['first_load']['text'])

    def test_the_walk_records_its_progress(self):
        from cveFeed import tasks
        from cveFeed import feed_watermark
        tasks._record_backfill(feed_watermark.current(), {'status': 'ok', 'wanted': 5000, 'created': 1500})
        self.assertEqual(IntelSource.objects.get(name='feed:cve_now_backfill').last_modified, 'left 3500 read 1500')

    def test_behind_text(self):
        self.assertEqual(feed_health.behind_text(timedelta(hours=5)), '5 hours')
        self.assertEqual(feed_health.behind_text(timedelta(days=27, hours=2, minutes=10)), '27 days 2 hours')
        self.assertEqual(feed_health.behind_text(timedelta(days=3)), '3 days')
