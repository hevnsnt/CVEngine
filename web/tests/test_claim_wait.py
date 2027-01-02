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
from agentapi import stage_runs
from agentapi.models import Agent, SentinelTask
from cveFeed import discovery
from cvengine import resources
from cvengine.resources import ScannerUnavailable
from startScan.models import EngineType, ScanHistory
from targetApp.models import Domain
from tests.test_sentinel_balance import BalanceBase

CLAIM, QUEUE, HOSTED = 'CVENGINE_SENTINEL_CLAIM_TIMEOUT', 'CVENGINE_SENTINEL_QUEUE_TIMEOUT', 'CVENGINE_HOSTED'
BALANCE, PREFER, GRACE = 'CVENGINE_SENTINEL_BALANCE_DEFER_SECONDS', 'CVENGINE_SENTINEL_PREFER_DEFER_SECONDS', 'CVENGINE_BUILTIN_FALLBACK_SECONDS'


@contextmanager
def settings_of(**values):
    """The environment with only these of the wait settings."""
    with mock.patch.dict(os.environ):
        for name in (CLAIM, QUEUE, HOSTED, BALANCE, PREFER, GRACE, 'CVENGINE_SENTINEL_DISPATCH_TIMEOUT', 'CVENGINE_SENTINEL_BALANCE'):
            os.environ.pop(name, None)
        os.environ.update({'CVENGINE_ASYNC_STAGES': '1', **values})  # as on a server; the test settings turn them off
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
    def wait_for(self, each, kind='naabu', worker=False):
        """One stage that hands ``kind`` over while ``each(second)`` says what the scanners do. Returns the task and the seconds the stage waited for it.
        The stage gives its worker back while it waits (``stage_runs``); with ``worker`` the caller keeps it, as work outside a stage run does."""
        def second_passes(second):
            Agent.objects.update(last_seen=timezone.now())
            each(second)
        clock = Clock(second_passes)
        with clock.running():
            (self.blocking if worker else self.in_a_stage)(clock, kind)
        return SentinelTask.objects.filter(kind=kind).latest('pk'), clock.passed

    def send(self, kind, address='192.0.2.10'):
        return dispatch.dispatch_or_none(self.project, kind, {'addresses': [address]}, ips=[address])

    def blocking(self, clock, kind='naabu'):
        try:
            self.send(kind)
        except ScannerUnavailable:
            pass

    def in_a_stage(self, clock, kind='naabu', address='192.0.2.10'):
        """The stage in a stage run, driven every second until its task is over. ``ScannerUnavailable`` when it never got to send one."""
        stage_runs.adapter('test.wait', queue='discovery_queue')(lambda context: self.send(kind, address))
        self.addCleanup(stage_runs.ADAPTERS.pop, 'test.wait', None)
        began = clock.passed
        with mock.patch('cveFeed.tasks.stage_run_drive.apply_async'), mock.patch('cveFeed.tasks.stage_run_resume.apply_async'):
            first = stage_runs.run('test.wait', {}, first=lambda: self.send(kind, address), project=self.project)
            self.assertTrue(stage_runs.is_waiting(first))
            self.assertEqual(clock.passed, began)  # the worker is free
            while SentinelTask.objects.filter(kind=kind).latest('pk').status not in ('done', 'failed', 'expired') and clock.passed < began + 1000:
                clock.sleep(1)
                stage_runs.drive(first['stage_run'])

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
        """It counts as live for three minutes after its last word, so the stages that start in that time share those three minutes: not two minutes each.
        Each stage has its own address: work nobody took rests before the same address is sent again (``once_a_day.REST``)."""
        self.external('Dying', max_concurrent=10)
        clock = Clock()
        with settings_of(), clock.running():
            Agent.objects.update(last_seen=timezone.now())
            for stage in range(8):
                try:
                    self.in_a_stage(clock, address=f'192.0.2.{10 + stage}')
                except ScannerUnavailable:
                    pass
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


class WorkerTests(WaitBase):
    """Work that waits outside a stage run keeps its Celery worker while it waits: it keeps the short wait, and a stop of its scan ends it."""

    def host_run(self, stop_at=None):
        """The run of one host with a scanner that takes nothing: its first step is the name lookup, before its stages can give the worker back."""
        domain = Domain.objects.create(name='example.net', project=self.project)
        engine, _ = EngineType.objects.get_or_create(engine_name='test', defaults={'yaml_configuration': ''})
        self.external('Silent', caps=('dns_resolve',), max_concurrent=10)

        def second_passes(second):
            Agent.objects.update(last_seen=timezone.now())
            if stop_at and second >= stop_at:
                ScanHistory.objects.filter(scan_status=1).update(scan_status=3)  # what the Stop button writes first
        clock = Clock(second_passes)
        with clock.running(), mock.patch.object(discovery, 'pick_engine', return_value=engine):
            result = discovery.run_host_pipeline(domain.pk, ['www.example.net'], retest=True, force=True, by_person=True)
        return result, clock.passed, SentinelTask.objects.get(kind='dns_resolve')

    def test_the_name_lookup_of_a_host_run_holds_its_worker_no_longer_than_before(self):
        for values, seconds in (({}, 8), ({HOSTED: '1', CLAIM: '30'}, 30), ({HOSTED: '1'}, 30), ({CLAIM: '45'}, 45)):
            with settings_of(**values):
                Agent.objects.all().delete()
                SentinelTask.objects.all().delete()
                Domain.objects.filter(name='example.net').delete()
                result, waited, task = self.host_run()
                self.assertEqual((result['status'], task.status), ('inconclusive', 'expired'), values)
                self.assertTrue(seconds - 1 <= waited <= seconds + 2, (values, waited))

    def test_a_stop_ends_the_name_lookup(self):
        for values in ({HOSTED: '1', CLAIM: '30'}, {CLAIM: '300'}):
            with settings_of(**values):
                Agent.objects.all().delete()
                SentinelTask.objects.all().delete()
                Domain.objects.filter(name='example.net').delete()
                result, waited, task = self.host_run(stop_at=5)
                self.assertEqual((result['status'], task.status), ('aborted', 'expired'), values)
                self.assertLess(waited, 9)

    def test_with_the_stages_kept_in_their_workers_every_stage_keeps_the_short_wait(self):
        self.external('Silent', max_concurrent=10)
        with settings_of(CVENGINE_ASYNC_STAGES='0'):
            stage_runs.adapter('test.sync', queue='discovery_queue')(lambda context: None)
            self.addCleanup(stage_runs.ADAPTERS.pop, 'test.sync', None)
            clock = Clock(lambda second: Agent.objects.update(last_seen=timezone.now()))
            with clock.running(), self.assertRaises(ScannerUnavailable):
                stage_runs.run('test.sync', {}, first=lambda: dispatch.dispatch_or_none(self.project, 'naabu', {'addresses': ['192.0.2.10']}, ips=['192.0.2.10']))
        self.assertLess(clock.passed, 10)

    def test_a_single_check_of_a_person_keeps_the_short_wait_too(self):
        self.external('Silent', caps=('nmap_verify',), max_concurrent=10)
        with settings_of(**{HOSTED: '1', CLAIM: '30'}):
            task, waited = self.wait_for(lambda second: None, kind='nmap_verify', worker=True)
        self.assertEqual(task.status, 'expired')
        self.assertLess(waited, 32)

    def test_work_for_a_scan_that_was_stopped_long_ago_is_not_stopped_with_it(self):
        """A check of a finding names the scan that found it. That one may have been stopped: only the scan this work runs in can stop it."""
        domain = Domain.objects.create(name='example.net', project=self.project)
        engine, _ = EngineType.objects.get_or_create(engine_name='test', defaults={'yaml_configuration': ''})
        old = ScanHistory.objects.create(domain=domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=3, results_dir='/tmp')
        scanner = self.external('Only', max_concurrent=10)
        clock = Clock(lambda second: (Agent.objects.update(last_seen=timezone.now()), self.asks(scanner) if second == 6 else None))
        with settings_of(), clock.running():
            result = dispatch.dispatch_or_none(self.project, 'naabu', {'addresses': ['192.0.2.10']}, ips=['192.0.2.10'], scan=old)
        self.assertEqual(result['outcome'], 'done')

    def test_a_stop_ends_a_wait_for_a_busy_scanner_as_well(self):
        scanner = self.external('Full', max_concurrent=1)
        self.hold(scanner, 1)
        domain = Domain.objects.create(name='example.net', project=self.project)
        engine, _ = EngineType.objects.get_or_create(engine_name='test', defaults={'yaml_configuration': ''})
        scan = ScanHistory.objects.create(domain=domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=1, results_dir='/tmp')
        SentinelTask.objects.update(lease_expires_at=timezone.now() + timedelta(hours=1))
        clock = Clock(lambda second: (Agent.objects.update(last_seen=timezone.now()), ScanHistory.objects.filter(pk=scan.pk).update(scan_status=3) if second == 5 else None))
        with settings_of(**{CLAIM: '300'}), clock.running(), resources.scan_context(scan.pk), self.assertRaises(resources.ScanAborted):
            dispatch.dispatch_or_none(self.project, 'naabu', {'addresses': ['192.0.2.10']}, ips=['192.0.2.10'])
        self.assertLess(clock.passed, 9)
        self.assertFalse(SentinelTask.objects.filter(kind='naabu', status='queued').exists())
