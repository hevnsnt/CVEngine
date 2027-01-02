"""Whose turn it is when more runs miss a stage than the server can repeat: every one gets a turn before any gets a second. The real dispatcher of the retries and
the real ``next_wait`` run over a simulated day; every repeated run misses its stage again."""
from collections import Counter
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from cveFeed import retest, scanner_wait
from cveFeed.models import DeferredRetest
from cveFeed.tasks import _finish_retest
from startScan.models import ScanHistory
from tests.test_sentinel_dispatch import DispatchBase


class TurnsTests(DispatchBase):
    def day(self, runs, per_run, minutes, spread=20, hours=24):
        """``runs`` runs of ``per_run`` hosts miss a stage, spread over ``spread`` hours; a repeated run takes ``minutes``. Returns how often each host had a turn."""
        start, tries, flying, made = timezone.now(), Counter(), [], 0
        now = [start]
        scans = ScanHistory.objects.bulk_create([ScanHistory(domain=self.domain, scan_type=self.scan.scan_type, start_scan_date=start, scan_status=2, results_dir='/tmp')
                                                 for _ in range(runs)])
        with mock.patch('django.utils.timezone.now', lambda: now[0]), mock.patch('cveFeed.tasks.retest_hosts.delay') as send, \
                mock.patch('cveFeed.scanner_wait.held_back', return_value=False), mock.patch('cveFeed.ledger.record'), mock.patch('cveFeed.activity.log'):
            for tick in range(hours * 12):
                now[0] = start + timedelta(minutes=5 * tick)
                upto = min(runs, int(runs * (tick + 1) / (spread * 12)) if spread else runs)
                DeferredRetest.objects.bulk_create([DeferredRetest(
                    project=self.project, domain=self.domain, scan=scans[r], host=f'r{r}h{h}.example.test', signature=scanner_wait.SIGNATURE,
                    next_attempt_at=now[0] + scanner_wait.delay(), created_at=now[0]) for r in range(made, upto) for h in range(per_run)])
                made = upto
                for _ends, ids in [f for f in flying if f[0] <= now[0]]:
                    _finish_retest({'status': 2, 'error': '', 'scanner_waited': ['nmap'], 'scan_id': None}, self.domain.pk, [], ids, ids)
                flying = [f for f in flying if f[0] > now[0]]
                send.reset_mock()
                retest.sweep(now[0])
                for call in send.call_args_list:
                    tries.update(call.args[1])
                    flying.append((now[0] + timedelta(minutes=minutes), call.args[3]))
                    DeferredRetest.objects.filter(pk__in=call.args[3]).update(status='running', updated_at=now[0])
        return tries

    def test_every_run_has_a_turn_on_a_server_that_is_behind(self):
        tries = self.day(150, 8, 100)  # 12 runs fit at once (``in_flight_cap``), so some 170 turns in the day
        self.assertEqual(len(tries), 1200)
        self.assertLessEqual(max(tries.values()), 6)

    def test_every_host_of_one_large_run_has_a_turn(self):
        size = 4 * retest.in_flight_cap()
        tries = self.day(1, size, 290, spread=0, hours=23)
        self.assertEqual(len(tries), size)

    def test_a_host_that_waited_has_spent_no_attempt(self):
        """Else a changed host whose first re-test never ran is taken for a second try, which forces none of its checks, and a real failure later has one try fewer."""
        from cveFeed.discovery import NOT_RUN
        row = DeferredRetest.objects.create(project=self.project, domain=self.domain, scan=self.scan, host='a.example.test', signature='changed', status='running', attempts=1)
        _finish_retest({'status': NOT_RUN, 'error': '', 'scan_id': None}, self.domain.pk, [], [row.pk], [row.pk])
        row.refresh_from_db()
        self.assertEqual((row.status, row.attempts), ('pending', retest.HAD_A_TURN))
        DeferredRetest.objects.filter(pk=row.pk).update(next_attempt_at=timezone.now())
        with mock.patch('cveFeed.tasks.retest_hosts.delay'):
            retest.sweep()
        row.refresh_from_db()
        self.assertEqual((row.status, row.attempts), ('queued', 1))
