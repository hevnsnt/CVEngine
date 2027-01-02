"""How long a dispatched task waits for a Sentinel, and how long it is held back for another one (1.5.6.4).

Measured on hosted servers: with the claim window at 30 seconds a task was held back from every scanner that asked for it for 28 of them, because another
scanner had fewer tasks and a free slot on paper, while that one did not ask (its node was full, or it waited for an address). The stage then gave up two
seconds later. The hold is 6 seconds again whatever the window is, and the window is long enough for a scanner that pauses for a minute."""
import os
import time as _time
from contextlib import contextmanager
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from agentapi import sentinel_broker as sb
from agentapi import sentinel_dispatch as dispatch
from agentapi.models import Agent, SentinelTask
from cvengine.resources import ScannerUnavailable
from tests.test_sentinel_balance import BalanceBase

CLAIM, QUEUE, HOSTED = 'CVENGINE_SENTINEL_CLAIM_TIMEOUT', 'CVENGINE_SENTINEL_QUEUE_TIMEOUT', 'CVENGINE_HOSTED'
BALANCE, PREFER, GRACE = 'CVENGINE_SENTINEL_BALANCE_DEFER_SECONDS', 'CVENGINE_SENTINEL_PREFER_DEFER_SECONDS', 'CVENGINE_BUILTIN_FALLBACK_SECONDS'


@contextmanager
def settings_of(**values):
    """The environment with only these of the wait settings."""
    with mock.patch.dict(os.environ):
        for name in (CLAIM, QUEUE, HOSTED, BALANCE, PREFER, GRACE, 'CVENGINE_SENTINEL_DISPATCH_TIMEOUT', 'CVENGINE_SENTINEL_BALANCE'):
            os.environ.pop(name, None)
        os.environ.update(values)
        yield


class Clock:
    """The time of the test, for ``timezone.now`` and the waits of ``sentinel_dispatch``. Each second of a wait the scanners do what ``each`` says."""

    def __init__(self, each=None):
        self.start, self.passed, self.each = timezone.now(), 0.0, each or (lambda second: None)

    def now(self):
        return self.start + timedelta(seconds=self.passed)

    def time(self):
        return self.now().timestamp()

    def monotonic(self):
        return 1000.0 + self.passed

    def sleep(self, seconds):
        before = int(self.passed)
        self.passed += max(0.05, seconds)
        for second in range(before + 1, int(self.passed) + 1):
            self.each(second)

    def __getattr__(self, name):
        return getattr(_time, name)

    @contextmanager
    def running(self):
        with mock.patch('django.utils.timezone.now', self.now), mock.patch('agentapi.sentinel_dispatch.time', self):
            yield self


class WaitBase(BalanceBase):
    def wait_for(self, each, kind='naabu', alive=True):
        """One stage that hands ``kind`` over while ``each(second)`` says what the scanners do. Returns the task and the seconds the stage waited for it."""
        def second_passes(second):
            if alive:
                Agent.objects.update(last_seen=timezone.now())
            each(second)
        clock = Clock(second_passes)
        with clock.running():
            try:
                dispatch.dispatch_or_none(self.project, kind, {'addresses': ['192.0.2.10']}, ips=['192.0.2.10'])
            except ScannerUnavailable:
                pass
        return SentinelTask.objects.filter(kind=kind).latest('pk'), clock.passed

    def asks(self, agent, kind='naabu'):
        """``agent`` asks for work and finishes what it gets at once."""
        task, _why = self.claim(agent, [kind], timezone.now())
        if task is not None:
            SentinelTask.objects.filter(pk=task.pk).update(status='done', result={'outcome': 'done', 'ports': {}}, finished_at=timezone.now())


class HoldTests(WaitBase):
    """A task is held back for a less loaded scanner for 6 seconds, not for the whole time its stage waits."""

    def test_the_hold_does_not_grow_with_the_claim_window(self):
        for window in ({}, {CLAIM: '8'}, {CLAIM: '30'}, {CLAIM: '120'}, {CLAIM: '300'}, {CLAIM: '30', HOSTED: '1'}):
            with settings_of(**window):
                self.assertEqual((sb.balance_defer_for('nmap'), sb.prefer_defer_for('nmap')), (6, 6), window)
                self.assertEqual((sb.balance_defer_for('openvas'), sb.prefer_defer_for('openvas')), (60, 60), window)  # no stage waits for it
        with settings_of(**{CLAIM: '5'}):
            self.assertEqual((sb.balance_defer_for('nmap'), sb.prefer_defer_for('nmap')), (3, 3))  # never longer than the window less two seconds

    def test_a_hold_an_owner_saved_stays_as_it_was(self):
        with settings_of(**{CLAIM: '30', BALANCE: '60', PREFER: '20'}):
            self.assertEqual((sb.balance_defer_for('nmap'), sb.prefer_defer_for('nmap')), (28, 20))
        with settings_of(**{BALANCE: '60', PREFER: '60'}):  # with no window saved it was held to 6 seconds, and still is
            self.assertEqual((sb.balance_defer_for('nmap'), sb.prefer_defer_for('nmap')), (6, 6))

    def test_a_scanner_that_asks_gets_the_task_a_silent_one_with_fewer_tasks_does_not_take(self):
        """The case of the hosted servers, with the window they had: one scanner has a free slot on paper and does not ask, the other asks every 10 seconds."""
        busier, _silent = self.pair(x_held=2, y_held=0, x_max=10, y_max=10)
        with settings_of(**{CLAIM: '30'}):
            task, waited = self.wait_for(lambda second: self.asks(busier) if second % 10 == 5 else None)
        self.assertEqual((task.status, task.error), ('done', ''))
        self.assertLess(waited, 17)

    def test_the_less_loaded_scanner_still_gets_it_when_it_asks(self):
        busier, idle = self.pair(x_held=2, y_held=0, x_max=10, y_max=10)
        with settings_of(**{CLAIM: '30'}):
            task, waited = self.wait_for(lambda second: self.asks(busier) if second < 5 else self.asks(idle))
        self.assertEqual((task.status, task.last_holder), ('done', idle.pk))
        self.assertLess(waited, 7)


class ClaimWindowTests(WaitBase):
    """How long a stage waits for a scanner that has a free slot on paper: 120 seconds, unless an owner saved another number."""

    def test_the_default_and_what_an_owner_saved(self):
        for values, seconds in (({}, 120), ({CLAIM: ''}, 120), ({CLAIM: 'soon'}, 120), ({CLAIM: '8'}, 8), ({CLAIM: '30'}, 30), ({CLAIM: '300'}, 300), ({CLAIM: '0'}, 1)):
            with settings_of(**values):
                self.assertEqual(dispatch._claim_timeout(), seconds, values)
                self.assertEqual(dispatch.budgets()['claim_seconds'], seconds, values)  # what the Sentinels page and the API show

    def test_the_30_seconds_the_hosted_setup_wrote_are_not_an_owners_choice(self):
        """The Compose file of a hosted server sets 30 for web and celery itself, over whatever .env says: that number, on such a server, is nobody's choice."""
        for values, seconds in (({HOSTED: '1', CLAIM: '30'}, 120), ({HOSTED: '1'}, 120), ({HOSTED: '1', CLAIM: '45'}, 45), ({HOSTED: '1', CLAIM: '8'}, 8),
                                ({HOSTED: '0', CLAIM: '30'}, 30), ({HOSTED: 'false', CLAIM: '30'}, 30), ({HOSTED: '', CLAIM: '30'}, 30)):
            with settings_of(**values):
                self.assertEqual(dispatch._claim_timeout(), seconds, values)

    def test_a_scanner_that_pauses_for_a_minute_still_gets_the_task(self):
        scanner = self.external('Only', max_concurrent=10)
        with settings_of():
            task, waited = self.wait_for(lambda second: self.asks(scanner) if second % 70 >= 60 else None)
        self.assertEqual(task.status, 'done')
        self.assertLess(waited, 70)
        with settings_of(**{CLAIM: '30'}):  # an owner's own number: the stage gives up after it, as before
            task, waited = self.wait_for(lambda second: self.asks(scanner) if second % 70 >= 60 else None)
        self.assertEqual(task.status, 'expired')
        self.assertLess(waited, 32)

    def test_nobody_takes_it_the_stage_waits_two_minutes_and_no_longer(self):
        self.external('Silent', max_concurrent=10)
        with settings_of():
            task, waited = self.wait_for(lambda second: None)
        self.assertIn('no Sentinel claimed the task in time', task.error)
        self.assertTrue(119 <= waited <= 122, waited)

    def test_without_a_live_scanner_no_stage_waits_at_all(self):
        gone = self.external('Gone', max_concurrent=10)
        Agent.objects.filter(pk=gone.pk).update(last_seen=timezone.now() - timedelta(minutes=4))
        with settings_of():
            clock = Clock()
            with clock.running():
                for _stage in range(5):
                    with self.assertRaises(ScannerUnavailable):
                        dispatch.dispatch_or_none(self.project, 'naabu', {'addresses': ['192.0.2.10']}, ips=['192.0.2.10'])
        self.assertEqual(clock.passed, 0)
        self.assertFalse(SentinelTask.objects.exists())

    def test_a_scanner_that_dies_ends_the_wait_of_every_stage_together(self):
        """It counts as live for three minutes after its last word, so the stages that start in that time share those three minutes: not two minutes each."""
        self.external('Dying', max_concurrent=10)
        clock = Clock()
        with settings_of(), clock.running():
            Agent.objects.update(last_seen=timezone.now())
            for _stage in range(8):
                with self.assertRaises(ScannerUnavailable):
                    dispatch.dispatch_or_none(self.project, 'naabu', {'addresses': ['192.0.2.10']}, ips=['192.0.2.10'])
        self.assertLess(clock.passed, 195)
        self.assertEqual(SentinelTask.objects.count(), 2)


class LastResortTests(BalanceBase):
    """The built-in scanner stays the last resort: it leaves a task to the external ones for two minutes, and then has time left to take it."""

    def test_the_longer_window_changes_nothing_about_it(self):
        with settings_of():
            self.assertEqual(sb.builtin_fallback_for('nmap'), 120)
        with settings_of(**{QUEUE: '60'}):  # an owner's shorter queue time: 50 seconds, as before, and not none at all
            self.assertEqual(sb.builtin_fallback_for('nmap'), 50)
        with settings_of(**{GRACE: '250'}):
            self.assertEqual(sb.builtin_fallback_for('nmap'), 250)

    def test_a_window_an_owner_saved_counts_as_it_did(self):
        for window, grace in (('8', 120), ('30', 120), ('120', 120), ('200', 98), ('300', 0)):  # at 300 the built-in scanner no longer waits for the others
            with settings_of(**{CLAIM: window}):
                self.assertEqual(sb.builtin_fallback_for('nmap'), grace, window)
