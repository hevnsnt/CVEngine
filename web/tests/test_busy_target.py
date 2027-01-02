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
        target_hold.note_waiting([(sweep, target_hold.TARGET, None)], self.clock.now())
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


class StoppedTests(BusyBase):
    """A Sentinel that stops hands back what it runs, and its gateway what waits there for a target: both are queued again."""

    def stop_at_0826(self):
        """08:26:10 of the staging run: the full port scan runs and the port scan waits for its address."""
        sweep_task(self.project, 'nmap_full')
        self.node.poll()
        self.clock.at += timedelta(seconds=41)
        self.port_scan()
        run_until(self.node, 30)
        self.assertEqual([p['task']['kind'] for p in self.node.parked], ['nmap'])
        self.node.stop()

    def test_what_a_stopped_worker_held_runs_after_its_restart(self):
        self.stop_at_0826()
        self.assertEqual(set(SentinelTask.objects.values_list('kind', 'status')), {('nmap_full', 'queued'), ('nmap', 'queued')})
        run_until(self.node, 1200, lambda: self.ended() and not SentinelTask.objects.exclude(status='done').exists())
        self.assertEqual(dict(SentinelTask.objects.values_list('kind', 'status')), {'nmap_full': 'done', 'nmap': 'done'}, self.node.log)
        self.assertTrue(ledger.fresh('nmap-fast', [IP], self.project.id))

    def test_a_restart_that_takes_longer_than_the_live_window_loses_nothing(self):
        self.stop_at_0826()
        run_until(self.node, 300, polls=False)
        self.assertEqual(SentinelTask.objects.get(kind='nmap').status, 'queued')
        run_until(self.node, 1200, self.ended)
        self.assertEqual(SentinelTask.objects.get(kind='nmap').status, 'done', self.node.log)

    def test_a_sentinel_that_never_comes_back_is_not_waited_for_all_day(self):
        self.stop_at_0826()
        result = run_until(self.node, 1200, self.ended, polls=False)[-1]
        task = SentinelTask.objects.get(kind='nmap')
        self.assertEqual(task.status, 'expired')
        self.assertLess((task.finished_at - task.created_at).total_seconds(), target_hold.RESTART + 120)
        self.assertIn('the targets stay due', result['skipped'])

    def claimed(self, kind, running=False):
        sweep_task(self.project, kind)
        task = sentinel_broker.next_task(self.node.ctx, {})['task']
        if running:
            sentinel_broker.accept_task(self.node.ctx, task['id'])
        return SentinelTask.objects.get(pk=task['id'])

    def test_every_way_a_sentinel_says_it_stopped_queues_the_task_again(self):
        for reason in ('Sentinel shutting down', 'Sentinel is draining', 'cvENGINE fleet: worker stopped', 'cvENGINE fleet: refused (node_draining)',
                       'cvENGINE fleet: global_pause', 'cvENGINE fleet: server_paused',
                       'this Sentinel is not running the task (a lease left by a restart)'):
            with self.subTest(reason=reason):
                task = self.claimed('nmap_udp', running=True)
                sentinel_broker.release_task(self.node.ctx, task.pk, reason)
                task.refresh_from_db()
                self.assertEqual((task.status, task.agent_id, task.lease_expires_at, task.accepted_at), ('queued', None, None, None))
                self.assertIsNone(sentinel_broker.next_task(self.node.ctx, {})['task'])  # not at once to the one that is going away
                SentinelTask.objects.all().delete()

    def test_a_task_that_stops_its_sentinel_each_time_is_not_started_for_ever(self):
        task = self.claimed('nmap_udp', running=True)
        for turn in range(target_hold.MAX_STOPS + 1):
            self.assertEqual(SentinelTask.objects.get(pk=task.pk).status, 'running', turn)
            sentinel_broker.release_task(self.node.ctx, task.pk, 'Sentinel shutting down')
            self.clock.at += timedelta(seconds=target_hold.BACKOFF + 1)
            again = sentinel_broker.next_task(self.node.ctx, {})['task']
            if again:
                sentinel_broker.accept_task(self.node.ctx, again['id'])
        task.refresh_from_db()
        self.assertEqual((task.status, task.attempts), ('expired', target_hold.MAX_STOPS + 1))

    def test_a_task_started_again_has_the_whole_time_for_its_second_run(self):
        """A waiting run is looked at once a minute, and a task is queued for half a minute after a stop: the stage may see only the second run."""
        from agentapi.models import ScannerWork
        from cveFeed.models import ServiceRun
        for stop_after in (600, 615, 630, 645):
            with self.subTest(stop_after=stop_after):
                for model in (SentinelTask, StageRun, ServiceRun, ScannerWork):
                    model.objects.all().delete()
                self.node.takes, stopped = {**TAKES, 'nmap': 870}, False  # of the 900 seconds a port scan has
                self.port_scan()
                for _ in range(700):
                    self.node.poll()
                    task = SentinelTask.objects.get(kind='nmap')
                    if not stopped and task.status == 'running' and (self.clock.now() - task.accepted_at).total_seconds() >= stop_after:
                        self.node.stop()
                        stopped = True
                    for pk in StageRun.objects.filter(state='waiting', deadline__lte=self.clock.now()).values_list('pk', flat=True):
                        stage_runs.drive(pk)
                    for pk in StageRun.objects.filter(state='ready').values_list('pk', flat=True):
                        stage_runs.resume(pk)
                    if self.ended():
                        break
                    self.clock.at += timedelta(seconds=5)
                task = SentinelTask.objects.get(kind='nmap')
                self.assertEqual((task.status, task.attempts), ('done', 2), task.error)

    def test_a_discovery_whose_first_names_are_stored_is_not_run_from_the_start_again(self):
        for seq, status in ((0, 'queued'), (2, 'expired')):
            task = SentinelTask.objects.create(project=self.project, kind='bbot_discovery', target={'domain': 'example.test'}, agent=self.node.agent, status='running',
                                               lease_expires_at=self.clock.now() + timedelta(hours=1), partial_seq=seq)
            sentinel_broker.release_task(self.node.ctx, task.pk, 'Sentinel shutting down')
            self.assertEqual(SentinelTask.objects.get(pk=task.pk).status, status, seq)


class RunFirstTests(BusyBase):
    """The stages of a run come before the sweeps' full port scan, UDP scan and deep pass of the same host."""

    def persons_run(self):
        from cveFeed.models import HostAssessment
        from cveFeed.discovery import HOST_PIPELINE_TASK
        self.scan.tasks, self.scan.initiated_by = [HOST_PIPELINE_TASK], self.node.ctx.user
        self.scan.save(update_fields=['tasks', 'initiated_by'])
        return HostAssessment.objects.create(project=self.project, domain=self.domain, host=HOST, front=True, requested_by=self.node.ctx.user, status='queued')

    def stage_task(self, kind):
        target = {'addresses': [IP]} if kind == 'nmap' else {'targets': [HOST]}
        return SentinelTask.objects.create(project=self.project, kind=kind, target=target, scan=self.scan, priority=dispatch.person_priority(self.scan, 1))

    def test_a_full_port_scan_queued_in_the_second_of_the_rescan_lets_the_stages_of_the_run_go_first(self):
        job = self.persons_run()  # 08:24:59: the button, and the sweep's task in the same second
        sweep_task(self.project, 'nmap_full')
        sweep_task(self.project, 'nmap_udp')
        run_until(self.node, 10)
        self.assertEqual(self.node.ran, [])
        type(job).objects.filter(pk=job.pk).update(status='running', scan=self.scan)
        for kind in ('nmap', 'nuclei_light', 'nuclei_targeted'):
            self.stage_task(kind)
            run_until(self.node, 90, lambda: SentinelTask.objects.filter(kind=kind, status='done').exists())
        self.assertEqual(self.node.ran, ['nmap', 'nuclei_light', 'nuclei_targeted'], self.node.log)
        type(job).objects.filter(pk=job.pk).update(status='completed')
        type(self.scan).objects.filter(pk=self.scan.pk).update(scan_status=2)
        run_until(self.node, 400, lambda: not SentinelTask.objects.exclude(status='done').exists())
        self.assertEqual(self.node.ran[3:], ['nmap_full', 'nmap_udp'], self.node.log)  # nothing of it is lost

    def test_a_sweep_lets_a_queued_stage_of_an_automatic_scan_go_first(self):
        sweep_task(self.project, 'nmap_full')
        SentinelTask.objects.create(project=self.project, kind='nmap', target={'addresses': [IP]}, scan=self.scan, priority=1)
        self.node.poll()
        self.assertEqual(self.node.ran, ['nmap'])

    def test_the_sweeps_of_other_hosts_go_on(self):
        self.persons_run()
        sweep_task(self.project, 'nmap_full', address='192.0.2.99')
        self.node.poll()
        self.assertEqual(self.node.ran, ['nmap_full'])

    def test_a_run_that_never_ends_does_not_hold_the_sweeps_for_ever(self):
        job = self.persons_run()
        type(job).objects.filter(pk=job.pk).update(created_at=self.clock.now() - timedelta(hours=4))
        type(self.scan).objects.filter(pk=self.scan.pk).update(start_scan_date=self.clock.now() - timedelta(hours=4))
        sweep_task(self.project, 'nmap_full')
        self.node.poll()
        self.assertEqual(self.node.ran, ['nmap_full'])

    def test_a_host_is_held_by_the_address_it_has_now_not_by_one_it_left(self):
        from django.utils import timezone
        from startScan.models import IpAddress, ScanHistory, Subdomain
        target_hold.learn(self.node.agent.pk)
        for address in (IP, '192.0.2.77'):  # two finished scans: the host moved from .10 to .77
            scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.scan.scan_type, start_scan_date=timezone.now(), scan_status=2, results_dir='/tmp')
            sub = Subdomain.objects.create(scan_history=scan, target_domain=self.domain, name='moved.example.test')
            sub.ip_addresses.add(IpAddress.objects.get_or_create(address=address)[0])
        self.node.names['moved.example.test'] = '192.0.2.77'
        sweep_task(self.project, 'nmap_full')
        self.node.poll()
        deep = sweep_task(self.project, 'nuclei_deep', name='moved.example.test')
        self.assertEqual(target_hold._named([deep])[deep.pk], {'moved.example.test', '192.0.2.77'})
        self.node.poll()
        self.assertEqual(self.node.ran, ['nmap_full', 'nuclei_deep'])
