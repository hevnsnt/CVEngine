"""Two system status probes ran past their five second deadline on a busy install, right after a sign in: ``sentinels`` read the last day's finished
Sentinel tasks eight times over (matching the error text in each pass), and ``finding_hosts`` counted every open finding inline whenever its half hourly
count had expired. The day is now read in one pass, and the finding hosts count is made by the half hourly operations checks task; the status shows the
last count while a new one is not there."""
from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi.models import SentinelTask
from agentapi.system_status import _sentinels
from cveFeed import finding_hosts
from tests.test_reviewer import Fixture



class SentinelsProbeReadsTheDayOnce(Fixture):
    def add(self, status, error='', n=1):
        SentinelTask.objects.bulk_create([SentinelTask(project=self.proj, kind='nmap', target={}, status=status, error=error,
                                                       finished_at=timezone.now() - timedelta(minutes=5)) for _ in range(n)])

    def test_the_counts_are_one_pass_and_say_the_same(self):
        self.add('done', n=7)
        self.add('failed', 'boom', n=2)
        self.add('expired', 'no Sentinel slot freed up in time; the targets stay due', n=3)
        self.add('expired', 'the stage stopped before the task finished', n=1)
        with CaptureQueriesContext(connection) as seen:
            out = _sentinels([])
        day_passes = [q['sql'] for q in seen.captured_queries
                      if 'agentapi_sentineltask' in q['sql'] and 'COUNT(' in q['sql'].upper() and '"finished_at" >=' in q['sql']
                      and '"claimed_at"' not in q['sql']]
        self.assertEqual(len(day_passes), 1, day_passes)  # eight before
        self.assertEqual({k: out['finished_24h'][k] for k in ('done', 'failed', 'expired', 'waiting_for_slot', 'cut_by_restart')},
                         {'done': 7, 'failed': 2, 'expired': 4, 'waiting_for_slot': 3, 'cut_by_restart': 1})
        self.assertEqual(out['finished_24h']['refused_out_of_scope'], 0)
        self.assertEqual(out['finished_24h']['refused_host_limit'], 0)


class FindingHostsAreNotCountedInsideTheStatus(Fixture):
    def setUp(self):
        super().setUp()
        cache.delete_many([finding_hosts.CACHE_KEY, finding_hosts.LAST_KEY])
        self.addCleanup(cache.delete_many, [finding_hosts.CACHE_KEY, finding_hosts.LAST_KEY])

    def test_an_expired_count_shows_the_last_one_and_counts_nothing_here(self):
        last = {'totals': {'gone': 2}, 'unresolved': []}
        cache.set(finding_hosts.LAST_KEY, last, 600)
        problems = []
        with mock.patch.object(finding_hosts, 'audit', side_effect=AssertionError('counted inside the status')):
            found = finding_hosts.status_check(problems)
        self.assertTrue(found['stale'])
        self.assertEqual(found['totals'], {'gone': 2})
        self.assertEqual(len(problems), 1)  # the last count still raises its line

    def test_a_first_start_counts_once_and_keeps_both(self):
        with mock.patch.object(finding_hosts, 'audit', return_value={'totals': {'ok': 1}, 'unresolved': []}) as audit:
            finding_hosts.status_check([])
            finding_hosts.status_check([])
        audit.assert_called_once()
        self.assertEqual(cache.get(finding_hosts.LAST_KEY)['totals'], {'ok': 1})

    def test_the_half_hourly_operations_task_makes_the_count(self):
        from cveFeed import tasks
        with mock.patch.object(finding_hosts, 'audit', return_value={'totals': {'ok': 3}, 'unresolved': []}), \
                mock.patch('cveFeed.reviewer.run_ops_checks', return_value={}), mock.patch('cveFeed.client_address.recheck_if_open'):
            tasks.reviewer_ops_checks()
        self.assertEqual(cache.get(finding_hosts.CACHE_KEY)['totals'], {'ok': 3})

    def test_a_failing_count_does_not_stop_the_operations_checks(self):
        from cveFeed import tasks
        with mock.patch.object(finding_hosts, 'audit', side_effect=RuntimeError('db')), \
                mock.patch('cveFeed.reviewer.run_ops_checks', return_value={'ran': True}) as run, mock.patch('cveFeed.client_address.recheck_if_open'):
            self.assertEqual(tasks.reviewer_ops_checks(), {'ran': True})
        run.assert_called_once()
