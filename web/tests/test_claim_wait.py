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
