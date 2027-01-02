"""A scan whose target is busy waits and runs (``agentapi.target_hold``). The times are those of a rescan of one host on staging (2027-01-02, UTC): a full port
scan held the address from 08:25:40 to 08:27:51, and the deep pass, the port scan and the light pass of the same host were handed back after 90 seconds each
with ``refused (per_target)`` and never ran."""
import os
from datetime import timedelta
from unittest import mock

from agentapi import sentinel_broker, stage_runs, target_hold
from agentapi import sentinel_dispatch as dispatch
from agentapi.models import SentinelTask, StageRun
from cveFeed import ledger, port_stage
from cvengine.resources import ScannerUnavailable
from dashboard.models import AuditLog
from tests.hosted_node import Clock, Node, run_until, sweep_task
from tests.test_async_stages import adapter
from tests.test_sentinel_dispatch import DispatchBase

IP, HOST = '192.0.2.10', 'www.example.test'
TAKES = {'nmap_full': 131, 'nmap_udp': 61, 'nuclei_deep': 60, 'nmap': 40, 'nuclei_light': 30, 'nuclei_targeted': 30, 'naabu': 20}


class BusyBase(DispatchBase):
    def setUp(self):
        super().setUp()
        self.clock = Clock().start_for(self)
        for patcher in (mock.patch.dict(os.environ, {'CVENGINE_ASYNC_STAGES': '1', 'CVENGINE_NAABU': '0'}),
                        mock.patch('cvengine.resources.global_pause_requested', return_value=False), mock.patch('cveFeed.discovery.stopped', return_value=False)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(lambda: [stage_runs.ADAPTERS.pop(k, None) for k in list(stage_runs.ADAPTERS) if k.startswith('test.')])
        self.node = Node(self, self.clock, TAKES, {HOST: IP})
        self.scan.start_scan_date = self.clock.now()
        self.scan.save(update_fields=['start_scan_date'])

    def port_scan(self):
        """The port scan of the host's run, without a worker that waits for it."""
        name = adapter('test.nmap', lambda ctx: port_stage.run_for_scan(self.scan.id))
        return stage_runs.run(name, {}, first=lambda: port_stage.run_for_scan(self.scan.id), project=self.project, scan=self.scan)

    def ended(self):
        return not StageRun.objects.filter(state__in=StageRun.OPEN_STATES).exists()


class HandedBackTests(BusyBase):
    def test_the_port_scan_of_a_host_whose_full_port_scan_runs_is_done_after_it(self):
        full = sweep_task(self.project, 'nmap_full')
        self.node.poll()
        self.clock.at += timedelta(seconds=10)
        self.port_scan()
        result = run_until(self.node, 1200, self.ended)[-1]
        full.refresh_from_db()
        task = SentinelTask.objects.get(kind='nmap')
        self.assertEqual((full.status, task.status), ('done', 'done'), self.node.log)
        self.assertEqual(self.node.ran, ['nmap_full', 'nmap'])
        self.assertGreaterEqual(task.accepted_at, full.finished_at)  # after it, not beside it
        self.assertLess((task.accepted_at - full.finished_at).total_seconds(), 15)  # and as soon as the address was free
        self.assertNotIn('skipped', result)
        self.assertEqual(result['fast']['ports'] > 0, True)
        self.assertTrue(ledger.fresh('nmap-fast', [IP], self.project.id))
        self.assertEqual(task.attempts, 2)  # handed back once, then kept here until the address was free
        row = AuditLog.objects.get(action='sentinel.task.requeue')
        self.assertEqual((row.detail['task_id'], row.detail['returns']), (task.pk, 1))

    def test_every_scan_of_the_staging_run_gets_its_turn_one_at_a_time(self):
        sweep_task(self.project, 'nmap_full')
        self.node.poll()
        deep = sweep_task(self.project, 'nuclei_deep', scan=self.scan)
        run_until(self.node, 40)
        udp = sweep_task(self.project, 'nmap_udp')
        self.port_scan()
        run_until(self.node, 1800, lambda: not SentinelTask.objects.exclude(status__in=('done', 'failed', 'expired')).exists())
        self.assertEqual(dict(SentinelTask.objects.values_list('kind', 'status')), {k: 'done' for k in ('nmap_full', 'nuclei_deep', 'nmap_udp', 'nmap')}, self.node.log)
        spans = sorted(SentinelTask.objects.values_list('accepted_at', 'finished_at'))
        self.assertTrue(all(earlier[1] <= later[0] for earlier, later in zip(spans, spans[1:])), self.node.log)  # one heavy scan per address at any time
        self.assertEqual(self.node.ran.count('nuclei_deep'), 1)
        self.assertEqual({deep.kind, udp.kind} <= set(self.node.ran), True)

    def test_a_sentinel_that_keeps_the_rule_is_not_given_the_task_while_the_server_knows_the_address_is_taken(self):
        target_hold.learn(self.node.agent.pk)
        sweep_task(self.project, 'nmap_full')
        self.node.poll()
        self.port_scan()
        run_until(self.node, 1200, self.ended)
        self.assertEqual(self.node.ran, ['nmap_full', 'nmap'])
        self.assertFalse([line for line in self.node.log if 'released' in line or 'claimed' in line], self.node.log)  # never parked: no slot of the node was lost to it
        self.assertEqual(SentinelTask.objects.get(kind='nmap').attempts, 1)

    def test_a_sentinel_that_runs_two_scans_of_a_host_side_by_side_goes_on_as_before(self):
        sweep_task(self.project, 'nmap_full')
        first = sentinel_broker.next_task(self.node.ctx, {})['task']
        sentinel_broker.accept_task(self.node.ctx, first['id'])
        sweep_task(self.project, 'nmap_udp')
        self.assertEqual(sentinel_broker.next_task(self.node.ctx, {})['task']['kind'], 'nmap_udp')

    def test_another_address_is_not_held(self):
        target_hold.learn(self.node.agent.pk)
        sweep_task(self.project, 'nmap_full')
        self.node.poll()
        sweep_task(self.project, 'nmap_udp', address='192.0.2.11')
        self.node.poll()
        self.assertEqual(self.node.ran, ['nmap_full', 'nmap_udp'])

    def test_a_name_is_held_by_its_address(self):
        target_hold.learn(self.node.agent.pk)
        sweep_task(self.project, 'nmap_full')
        self.node.poll()
        sweep_task(self.project, 'nuclei_deep', scan=self.scan)  # it names the host, not its address
        self.node.poll()
        self.assertEqual(self.node.ran, ['nmap_full'])
        self.assertEqual(self.node.parked, [])


class BoundsTests(BusyBase):
    """Waiting for a target ends: after so many returns, and after so long."""

    def test_a_target_another_customer_holds_is_asked_again_after_a_pause_and_not_for_ever(self):
        self.node.elsewhere = {IP}  # the node is shared: this server cannot see who holds the address
        self.port_scan()
        result = run_until(self.node, 7200, self.ended)[-1]
        task = SentinelTask.objects.get(kind='nmap')
        self.assertEqual(task.status, 'expired')
        self.assertLessEqual(task.attempts, target_hold.MAX_RETURNS + 1)
        self.assertLessEqual((task.finished_at - task.created_at).total_seconds(), target_hold.DEFAULT_LIMIT + 120)
        self.assertEqual(self.node.ran, [])
        self.assertIn('the targets stay due', result['skipped'])

    def test_it_runs_when_the_other_customer_is_done(self):
        self.node.elsewhere = {IP}
        self.port_scan()
        run_until(self.node, 400)
        self.node.elsewhere = set()
        run_until(self.node, 300, self.ended)
        self.assertEqual(SentinelTask.objects.get(kind='nmap').status, 'done', self.node.log)

    def test_the_wait_is_over_after_its_limit_and_the_work_does_not_rest(self):
        from agentapi.models import ScannerWork
        self.node.takes = {**TAKES, 'nmap_full': 3 * 3600}
        target_hold.learn(self.node.agent.pk)
        SentinelTask.objects.filter(pk=sweep_task(self.project, 'nmap_full').pk).update(target={'address': IP})
        self.node.poll()
        self.port_scan()
        with mock.patch.dict(os.environ, {'CVENGINE_TARGET_BUSY_SECONDS': '600'}):
            run_until(self.node, 2400, self.ended)
        task = SentinelTask.objects.get(kind='nmap')
        self.assertEqual(task.status, 'expired')
        self.assertTrue(task.error.startswith(target_hold.GAVE_UP), task.error)
        self.assertLess((task.finished_at - task.created_at).total_seconds(), 700)
        self.assertEqual(SentinelTask.objects.filter(sentinel_broker.waiting_q()).count(), 1)  # back-pressure, and no failure of the Sentinel
        self.assertIsNone(ScannerWork.objects.get(kind='nmap').retry_at)  # nobody tried it: the next run may ask at once

    def test_the_reaper_leaves_a_task_that_waits_for_its_target_and_takes_it_when_its_time_is_over(self):
        sweep = sweep_task(self.project, 'nuclei_deep', scan=self.scan)
        target_hold.note_waiting(sweep, target_hold.TARGET, self.clock.now())
        self.clock.at += timedelta(seconds=target_hold.DEFAULT_LIMIT - 60)
        self.assertEqual(sentinel_broker.reap_expired(), 0)
        self.clock.at += timedelta(seconds=200)
        self.assertEqual(sentinel_broker.reap_expired(), 1)

    def test_any_other_refusal_still_ends_the_task(self):
        for reason in ('cvENGINE fleet: refused (denylist)', 'cvENGINE fleet: refused (max_addresses)', 'out of memory budget on this Sentinel, retry later', ''):
            sweep_task(self.project, 'nmap_udp')
            task = sentinel_broker.next_task(self.node.ctx, {})['task']
            sentinel_broker.release_task(self.node.ctx, task['id'], reason)
            self.assertEqual(SentinelTask.objects.get(pk=task['id']).status, 'expired', reason)

    def test_a_stage_that_waits_in_its_worker_waits_for_the_target_too(self):
        """``CVENGINE_ASYNC_STAGES=0``: the same wait in the blocking loop."""
        sweep_task(self.project, 'nmap_full')
        self.node.poll()

        def sleep(seconds):
            self.clock.at += timedelta(seconds=5)
            self.node.poll()
        with mock.patch.dict(os.environ, {'CVENGINE_ASYNC_STAGES': '0'}), mock.patch.object(Clock, 'sleep', lambda _self, seconds: sleep(seconds)):
            try:
                dispatch.try_nmap(self.project, self.scan, [IP])
            except ScannerUnavailable as exc:
                self.fail(f'{exc} {self.node.log}')
        self.assertEqual(self.node.ran, ['nmap_full', 'nmap'])
