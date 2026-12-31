"""With no scanner that can take the work (no kind runs on this server; ``CVENGINE_LOCAL_FALLBACK`` is ignored since 1.4), every scan stage waits instead of failing: the local tool is never
run, no ledger row says ``failed`` (nor ``done``: the target is still due), the stage returns without raising and its activity line names the
scanner, not memory. nmap, naabu and nuclei had no such handler until now; testssl, UDP and the WordPress scan are asserted here so a regression is caught."""
import os
from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi import sentinel_dispatch as dispatch
from agentapi import sentinel_policy
from cveFeed import discovery, ledger, nuclei_scan, performance_review, port_stage, tls_audit, udp_scan, wpscan_scan
from cveFeed.models import AgentActivity, BackgroundCursor, ServiceRun
from cvengine import resources
from startScan.models import ScanActivity, ScanHistory, Subdomain, Technology
from tests.fake_scanner import assert_ran_nowhere_locally
from tests.test_route_auth import RouteFixture
from tests.test_sentinel_dispatch import DispatchBase
from tests.test_udp_scan import UdpBase

ENV = 'CVENGINE_LOCAL_FALLBACK'  # ignored since 1.4
IP = '192.0.2.10'


class WaitsMixin:
    """The assertions every stage shares."""

    def reach_the_stage_handler(self):
        """The sweeps stop early when the derived scanner state says nothing can take the work (``scanner_state.skip_note``, its own tests are in
        ``test_scanner_waiting_state``); these tests are about the handler a sweep reaches when that read is stale or has not caught up."""
        mock.patch('agentapi.scanner_state.skip_note', return_value=None).start()
        self.addCleanup(mock.patch.stopall)

    def assertNothingRecorded(self, *services):
        self.assertFalse(ServiceRun.objects.filter(status='failed').exists(), list(ServiceRun.objects.values_list('service', 'asset', 'status')))
        for service in services:  # not a success either: the target is still due
            self.assertFalse(ServiceRun.objects.filter(service__startswith=service).exists(), service)

    def waiting_lines(self):
        return list(AgentActivity.objects.filter(message__icontains='waiting').values_list('message', 'status'))

    def assertNamesTheScanner(self, kind, lines=None):
        lines = self.waiting_lines() if lines is None else lines
        self.assertTrue(lines, 'the stage left no activity line saying it waits')
        for message, status in lines:
            if ' in the last hour; last: ' in message:  # several waiting lines of the hour in one, which quotes the last
                self.assertIn('steps waited for a scanner', message)
                self.assertTrue(kind in message or sentinel_policy.label(kind) in message, message)
            elif status == 'waiting':  # the dispatch's own line for work nobody claimed in time (one per scan, amber)
                self.assertRegex(message, r'is waiting for a (free )?Sentinel')
                self.assertIn(sentinel_policy.label(kind), message)  # named in plain words, never by its code
            else:
                self.assertIn('no scanner could take this work', message)
                self.assertIn(kind, message)
            self.assertNotIn('memory', message.lower())
            self.assertNotEqual(status, 'failed')
            self.assertNotEqual(status, 'running')


class NoScannerBase(WaitsMixin, DispatchBase):
    def setUp(self):
        super().setUp()


class NmapFastTests(NoScannerBase):
    def run_fast(self, **kwargs):
        return port_stage.run_for_scan(self.scan.id, **kwargs)

    def test_with_no_sentinel_the_stage_waits_and_nothing_runs_here(self):
        guard = assert_ran_nowhere_locally(self, 'nmap')
        result = self.run_fast()
        self.assertEqual(guard.calls, [])
        self.assertEqual(result['targets'], 1)
        self.assertNotIn('error', result)
        self.assertIn('no scanner could take this work (naabu)', result['skipped'])
        self.assertNothingRecorded('nmap-fast', 'naabu')
        self.assertFalse(ledger.fresh('nmap-fast', [IP], self.project.id))
        self.assertNamesTheScanner('naabu')

    def test_when_only_naabu_can_be_reached_nmap_itself_waits(self):
        guard = assert_ran_nowhere_locally(self, 'nmap')
        self.make_sentinel(['naabu'])
        answer = {'outcome': 'done', 'ports': {IP: [443]}}
        from tests.test_sentinel_dispatch import _answer_queued_task
        with mock.patch('agentapi.sentinel_dispatch.time.sleep', side_effect=_answer_queued_task(answer)):
            result = self.run_fast()
        self.assertEqual(guard.calls, [])
        self.assertNotIn('error', result)
        self.assertIn('no scanner could take this work (nmap)', result['skipped'])
        self.assertNothingRecorded('nmap-fast')
        self.assertNamesTheScanner('nmap')

    def test_the_activity_line_is_settled_not_left_running_and_not_failed(self):
        self.run_fast()
        running = AgentActivity.objects.filter(kind='run_check', message__icontains='port scan')
        self.assertTrue(running.exists())
        self.assertFalse(running.filter(status__in=('running', 'failed')).exists())

    def test_the_claim_is_released_so_another_scan_can_take_the_addresses(self):
        self.run_fast()
        with ledger.claim_many(f'nmap-fast@{self.project.id}', [IP]) as won:
            self.assertEqual(list(won), [IP])

    def test_a_genuine_failure_still_records_failed(self):
        with mock.patch('agentapi.sentinel_dispatch.try_nmap', side_effect=RuntimeError('the report broke')), \
                mock.patch('cveFeed.port_stage.enabled', return_value=False):
            result = self.run_fast()
        self.assertEqual(result['error'], 'the report broke')
        self.assertEqual(list(ServiceRun.objects.filter(service='nmap-fast').values_list('status', flat=True)), ['failed'])

    def test_even_with_the_fallback_switch_open_for_the_kind_nothing_runs_here(self):
        # nmap and naabu are in NEVER_LOCAL: CVENGINE_LOCAL_FALLBACK naming them (or ``all``) changes nothing
        for value in ('nmap,naabu', 'all'):
            with mock.patch.dict(os.environ, {ENV: value}):
                self.assertIn('nmap', dispatch.NEVER_LOCAL)
                self.assertIn('naabu', dispatch.NEVER_LOCAL)
                result = self.run_fast()
                self.assertIn('no scanner could take this work', result['skipped'])
        self.assertNothingRecorded('nmap-fast', 'naabu')


class NaabuDiscoverTests(NoScannerBase):
    def test_a_runner_no_scanner_could_serve_returns_none_without_a_failed_row(self):
        self.make_sentinel(['naabu'])  # live, but nobody claims the task in time
        with mock.patch('agentapi.sentinel_dispatch._claim_timeout', return_value=0.2):
            runner = dispatch.wrap_naabu_runner(self.project, self.scan, timeout=5)
            self.assertIsNone(port_stage.discover([IP], self.scan, runner))
        self.assertNothingRecorded('naabu')
        self.assertNamesTheScanner('naabu')

    def test_the_runner_raising_scanner_unavailable_directly_is_the_same(self):
        runner = mock.Mock(side_effect=resources.ScannerUnavailable('naabu', 'no Sentinel is live for this project'))
        self.assertIsNone(port_stage.discover([IP], self.scan, runner))
        runner.assert_called_once()
        self.assertNothingRecorded('naabu')
        self.assertNamesTheScanner('naabu')

    def test_the_claim_is_released_when_it_waits(self):
        port_stage.discover([IP], self.scan, mock.Mock(side_effect=resources.ScannerUnavailable('naabu')))
        with ledger.claim_many(f'{port_stage.SERVICE}@{self.project.id}', [IP]) as won:
            self.assertEqual(list(won), [IP])

    def test_a_genuine_naabu_failure_still_records_failed(self):
        self.assertIsNone(port_stage.discover([IP], self.scan, mock.Mock(side_effect=RuntimeError('naabu broke'))))
        self.assertEqual(list(ServiceRun.objects.filter(service=port_stage.SERVICE).values_list('status', flat=True)), ['failed'])


class NucleiStageTests(NoScannerBase):
    def test_light_pass_waits_and_runs_no_local_nuclei(self):
        assert_ran_nowhere_locally(self, 'nuclei_light')  # no local path at all: the guard fails the test if anything here runs the tool
        with mock.patch('agentapi.sentinel_dispatch._claim_timeout', return_value=0.2):
            self.make_sentinel(['nuclei_light'])
            stream = dispatch.wrap_nuclei_stream(self.scan, 'nuclei_light', timeout=5)
            result = nuclei_scan.run_light_nuclei(self.scan.id, stream=stream)
        self.assertNotIn('error', result)
        self.assertIn('no scanner could take this work (nuclei_light)', result['skipped'])
        self.assertEqual((result['technologies'], result['hosts']), (0, 0))
        self.assertNothingRecorded('nuclei-light')
        self.assertNamesTheScanner('nuclei_light')

    def test_targeted_pass_waits_and_runs_no_local_nuclei(self):
        assert_ran_nowhere_locally(self, 'nuclei_targeted')
        cve_runner = mock.Mock()
        sub = Subdomain.objects.get(scan_history=self.scan, name='www.example.test')
        sub.technologies.add(Technology.objects.create(name='WordPress'))
        with mock.patch('agentapi.sentinel_dispatch._claim_timeout', return_value=0.2):
            self.make_sentinel(['nuclei_targeted'])
            stream = dispatch.wrap_nuclei_stream(self.scan, 'nuclei_targeted', timeout=5)
            result = nuclei_scan.run_targeted_nuclei(self.scan.id, stream=stream, provider=None, cve_runner=cve_runner,
                                                     light_techs={'www.example.test': ['WordPress']})
        self.assertGreaterEqual(result['groups'], 1, 'the fixture must form a group, or this proves nothing')
        self.assertNotIn('error', result)
        self.assertIn('no scanner could take this work (nuclei_targeted)', result['skipped'])
        self.assertEqual((result['targets'], result['findings']), (0, 0))
        self.assertNothingRecorded('nuclei')
        self.assertNamesTheScanner('nuclei_targeted')

    def test_a_pass_that_waits_halfway_keeps_what_it_finished_and_leaves_the_rest_due(self):
        targets = [f'h{i}.example.test' for i in range(nuclei_scan.NUCLEI_CHUNK + 1)]

        def stream(path, **kwargs):
            if open(path).read().split() == targets[:nuclei_scan.NUCLEI_CHUNK]:
                return iter(())
            raise resources.ScannerUnavailable('nuclei_targeted', 'no Sentinel is live for this project')
        result = nuclei_scan._run_nuclei(self.scan.id, stream=stream, targets=targets, service_override='nuclei-half')
        self.assertIn('the 1 target stays due', result['skipped'])
        done = set(ServiceRun.objects.filter(service='nuclei-half', status='done').values_list('asset', flat=True))
        self.assertEqual(done, set(targets[:nuclei_scan.NUCLEI_CHUNK]))
        self.assertFalse(ServiceRun.objects.filter(service='nuclei-half', asset=targets[-1]).exists())
        self.assertFalse(ServiceRun.objects.filter(status='failed').exists())

    def test_a_genuine_nuclei_failure_still_records_failed(self):
        def broken(path, **kwargs):
            raise RuntimeError('nuclei crashed')
        light = nuclei_scan.run_light_nuclei(self.scan.id, stream=broken)
        self.assertEqual(light['error'], 'nuclei crashed')
        targeted = nuclei_scan._run_nuclei(self.scan.id, stream=broken, targets=['www.example.test'], service_override='nuclei-broken')
        self.assertEqual(targeted['error'], 'nuclei crashed')
        self.assertEqual(set(ServiceRun.objects.values_list('service', 'status')), {('nuclei-light', 'failed'), ('nuclei-broken', 'failed')})

    def test_the_weekly_deep_pass_waits_too_and_does_not_mark_the_host_checked(self):
        from cveFeed.tasks import weekly_deep_nuclei
        sub = Subdomain.objects.get(scan_history=self.scan, name='www.example.test')
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=2)  # weekly_deep_nuclei reads finished scans only
        Subdomain.objects.filter(pk=sub.pk).update(target_domain=self.domain)
        assert_ran_nowhere_locally(self, 'nuclei_deep')
        with mock.patch('cveFeed.nuclei_scan.approved_revision', return_value='rev1'), \
                mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda names, **kw: names), \
                mock.patch('cveFeed.nuclei_scan.scan_targets', return_value=({sub.name}, set(), set())):
            result = weekly_deep_nuclei()
        self.assertEqual((result['status'], result['host']), ('skipped', sub.name))
        self.assertIn('no scanner could take this work (nuclei_deep)', result['skipped'])
        self.assertNothingRecorded('nuclei-deep')
        self.assertNamesTheScanner('nuclei_deep')
        self.assertTrue(BackgroundCursor.objects.filter(lane='weekly_nuclei').exists())


class PipelineStageTests(NoScannerBase):
    """No Sentinel is live at all, so the wrappers themselves raise before any stage body runs: the pipeline's own stage rows are not failed."""

    def test_the_nmap_nuclei_and_wpscan_stages_are_not_marked_failed(self):
        assert_ran_nowhere_locally(self, 'nuclei_light')
        assert_ran_nowhere_locally(self, 'nuclei_targeted')
        assert_ran_nowhere_locally(self, 'wpscan')
        scan = self.scan
        Subdomain.objects.filter(scan_history=scan).update(target_domain=self.domain)
        Subdomain.objects.get(scan_history=scan).technologies.add(Technology.objects.create(name='WordPress'))  # a site for the WordPress scan to wait on
        with mock.patch('cveFeed.discovery.stopped', return_value=False):
            out = discovery._run_stages(
                scan.id, {'scan_id': scan.id, 'status': discovery.SUCCESS}, hygiene=False, db_exposure_checks={}, provider=None)
        rows = {row.name: row.status for row in ScanActivity.objects.filter(scan_of=scan)}
        for name in ('nmap_scan', 'nuclei_light_scan', 'nuclei_targeted_scan', 'wpscan'):
            self.assertEqual(rows[name], discovery.SUCCESS, f'{name}: {rows}')
        self.assertEqual(out['failed_stages'], [])
        self.assertNothingRecorded('nmap-fast', 'naabu', 'nuclei', 'wpscan')
        self.assertEqual(len(self.waiting_lines()), 1)  # every waiting stage is counted on one line of the hour
        self.assertRegex(self.waiting_lines()[0][0], r'^\d+ steps waited for a scanner in the last hour; last: ')
        for message, _status in self.waiting_lines():
            self.assertNotIn('memory', message.lower())


class TestsslTests(WaitsMixin, RouteFixture, TestCase):
    def setUp(self):
        super().setUp()
        self.scan_obj = self.scan(names=('www.rt.test',), ports=((443, 'https'),))
        self.reach_the_stage_handler()
        mock.patch('cvengine.resources.global_pause_requested', return_value=False).start()
        self.addCleanup(mock.patch.stopall)

    def test_the_sweep_waits_names_the_scanner_and_records_nothing(self):
        out = tls_audit.sweep(self.project.id, resolve=lambda host, port, project: '203.0.113.5')
        self.assertIn('no scanner could take this work (testssl)', out['skipped'])
        self.assertNotIn('memory', out['skipped'])
        self.assertEqual((out['tested'], out['failed']), (0, 0))
        self.assertNothingRecorded('testssl')
        self.assertNamesTheScanner('testssl')

    def test_a_real_memory_wait_keeps_the_memory_wording(self):
        with mock.patch('agentapi.sentinel_dispatch.try_testssl', side_effect=resources.MemoryBusy('waited too long for memory')):
            out = tls_audit.sweep(self.project.id, resolve=lambda host, port, project: '203.0.113.5')
        self.assertIn('memory was short', out['skipped'])
        self.assertNothingRecorded('testssl')


class UdpTests(WaitsMixin, UdpBase):
    def setUp(self):
        super().setUp()
        self.reach_the_stage_handler()

    def test_the_sweep_waits_names_the_scanner_and_runs_no_local_nmap(self):
        ip = self.ip(IP, name='edge.udp.test')
        guard = assert_ran_nowhere_locally(self, 'nmap_udp')
        out = udp_scan.run()
        self.assertEqual(guard.calls, [])
        self.assertEqual(out['scanned'], [{'ip': IP, 'ok': False, 'error': 'ScannerUnavailable', 'waiting': True}])
        self.assertNothingRecorded('udp-scan')
        self.assertFalse(ledger.fresh(udp_scan.FAILED_SERVICE, [udp_scan.asset_of(ip)]))
        self.assertNamesTheScanner('nmap_udp')

    def test_a_firing_does_not_ask_the_same_address_again_and_stops_after_a_few(self):
        for n in range(1, 7):
            self.ip(f'192.0.2.{n}', name=f'h{n}.udp.test')
        out = udp_scan.run()
        asked = [row['ip'] for row in out['scanned']]
        self.assertEqual(len(asked), udp_scan.MAX_WAITING)
        self.assertEqual(len(set(asked)), udp_scan.MAX_WAITING)  # never the same address twice in one firing


class WpscanTests(WaitsMixin, RouteFixture, TestCase):
    def setUp(self):
        super().setUp()
        self.scan_obj = self.scan(names=('www.rt.test', 'plain.rt.test'))
        self.wp = Subdomain.objects.get(scan_history=self.scan_obj, name='www.rt.test')
        self.wp.technologies.add(Technology.objects.create(name='WordPress'))
        self.addCleanup(mock.patch.stopall)

    def go(self, **kw):
        return wpscan_scan.run_wpscan(self.scan_obj.id, **kw)

    def test_with_no_sentinel_the_stage_waits_and_runs_no_local_wpscan(self):
        guard = assert_ran_nowhere_locally(self, 'wpscan')
        out = self.go()
        self.assertEqual(guard.calls, [])
        self.assertNotIn('error', out)
        self.assertIn('no scanner could take this work (wpscan)', out['skipped'])
        self.assertNothingRecorded('wpscan')
        self.assertNamesTheScanner('wpscan')

    def test_with_no_sentinel_the_probe_asks_nothing_and_no_site_is_read_as_not_wordpress(self):
        out = self.go()
        self.assertEqual(out['probe_waiting'], 'http_probe')  # the WordPress probe is a Sentinel's: none could take it
        from cveFeed import ledger
        from cveFeed.models import ProbeObservation
        self.assertFalse(ledger.fresh(wpscan_scan.PROBE_SERVICE, ['www.rt.test', 'plain.rt.test'], self.project.id))  # both stay due
        self.assertFalse(ProbeObservation.objects.filter(probe='wordpress-detect').exists())
        self.assertFalse(ProbeObservation.objects.filter(host='plain.rt.test').exists())  # no row at all: never 'not WordPress'

    def test_with_a_sentinel_nobody_claims_the_site_is_waiting_not_failed(self):
        from django.contrib.auth.models import User

        from agentapi.auth import create_token
        from agentapi.models import Agent
        user = User.objects.create_user('wpscan-wait-owner', password='x')
        token, _raw = create_token(user, 'wpscan-wait-token')
        Agent.objects.create(token=token, name='live-wpscan-sentinel', kind='scanner', status='active',
                             scope={'orgs': [], 'projects': [self.project.slug], 'hosts': []}, capabilities=['wpscan'], last_seen=timezone.now())
        guard = assert_ran_nowhere_locally(self, 'wpscan')
        with mock.patch('agentapi.sentinel_dispatch._claim_timeout', return_value=0.2), \
                mock.patch('cveFeed.wpscan_scan.queue_quick', return_value=[]):  # the retry job would go to the real broker
            out = self.go()
        self.assertEqual(guard.calls, [])
        self.assertNotIn('error', out)
        self.assertEqual(out['scanned'], 0)
        self.assertNothingRecorded('wpscan')
        from cveFeed.models import ProbeObservation
        state = wpscan_scan.state_of(list(ProbeObservation.objects.filter(host='www.rt.test')))
        self.assertEqual(state['state'], 'waiting')
        self.assertIn('no scanner could take this work (wpscan)', state['reason'])
        self.assertNotIn('memory', state['reason'])
        message = AgentActivity.objects.filter(message__startswith='WordPress scan finished').latest('id').message
        self.assertIn('no scanner could take the remaining sites (wpscan)', message)
        self.assertNotIn('memory', message)


class HostedLicenseSafeWpscanTests(WaitsMixin, RouteFixture, TestCase):
    """With ``CVENGINE_HOSTED_LICENSE_SAFE`` on, WPScan is turned off for good: the stage asks no Sentinel for it, says it is off, and the scan is
    not queued again as waiting for a scanner (it used to be, every few minutes, because the runner was built before the switch was read)."""

    def setUp(self):
        super().setUp()
        self.scan_obj = self.scan(names=('www.rt.test', 'plain.rt.test'))
        Subdomain.objects.get(scan_history=self.scan_obj, name='www.rt.test').technologies.add(Technology.objects.create(name='WordPress'))
        mock.patch.dict(os.environ, {'CVENGINE_HOSTED_LICENSE_SAFE': '1'}).start()
        self.addCleanup(mock.patch.stopall)

    def test_the_stage_is_off_and_nothing_waits_for_a_scanner(self):
        from cveFeed import scanner_wait
        from cveFeed.models import DeferredRetest
        guard = assert_ran_nowhere_locally(self, 'wpscan')
        wrapped = scanner_wait.requeues(lambda result, args, kwargs: None)(lambda scan_id: {**wpscan_scan.run_wpscan(scan_id), 'scan_id': scan_id})
        # detection is the http_probe kind's, which waits for its own scanner here (no Sentinel in this test); this test is about WPScan alone
        with mock.patch('agentapi.sentinel_dispatch.wrap_wpscan_runner') as wrap, mock.patch('cveFeed.wpscan_scan.detect', return_value={}):
            out = wrapped(self.scan_obj.id)
        wrap.assert_not_called()
        self.assertEqual(guard.calls, [])
        self.assertEqual(out['skipped'], wpscan_scan.WPSCAN_OFF)
        self.assertNotIn('wpscan', out.get('scanner_waited', []))
        self.assertFalse(DeferredRetest.objects.filter(signature=scanner_wait.SIGNATURE).exists())
        self.assertFalse(AgentActivity.objects.filter(message__icontains='waited for a scanner').exists())
        self.assertNothingRecorded('wpscan')


class NoLocalLicensedKindTests(TestCase):  # whether the kind comes back depends on a saved token (cveFeed.license_safe.denied_kinds)
    def noted(self, kind, env):
        from cveFeed import scanner_wait
        kinds = set()
        token = scanner_wait._waited.set(kinds)
        try:
            with mock.patch.dict(os.environ, env), self.assertRaises(resources.ScannerUnavailable):
                dispatch._no_local(kind, 'no Sentinel is live for this project')
        finally:
            scanner_wait._waited.reset(token)
        return kinds

    def test_a_kind_the_hosted_switch_turns_off_is_not_waited_for(self):
        on = {'CVENGINE_HOSTED_LICENSE_SAFE': '1'}
        self.assertEqual(self.noted('wpscan', on), set())
        self.assertEqual(self.noted('wpscan_thorough', on), set())
        self.assertEqual(self.noted('nmap', on), {'nmap'})  # every other kind still waits for its scanner

    def test_without_the_switch_wpscan_still_waits(self):
        self.assertEqual(self.noted('wpscan', {'CVENGINE_HOSTED_LICENSE_SAFE': ''}), {'wpscan'})

    def test_with_a_saved_token_the_hosted_switch_waits_for_a_scanner_again(self):
        from dashboard.models import ApiCredential, Org
        ApiCredential.objects.create(org=Org.objects.create(name='W', slug='w-token'), service='wpscan', value={'api_key': 'k' * 43})
        self.assertEqual(self.noted('wpscan', {'CVENGINE_HOSTED_LICENSE_SAFE': '1'}), {'wpscan'})


class PerformanceReviewTests(SimpleTestCase):
    def test_work_waiting_for_a_scanner_is_never_a_capacity_failure(self):
        for text in ('no scanner could run nmap work: the Sentinel reported it failed: timed out; it stays due until one can',
                     'no scanner could run nuclei_light work: the queue did not return a result in time; it stays due until one can',
                     'no scanner could take this work (nmap); the targets stay due until one can'):
            self.assertEqual(performance_review.failure_cause(text), 'other', text)
        self.assertEqual(performance_review.failure_cause('nmap on 1 address waited too long for memory (10 MB free)'), 'capacity')

    def test_failure_cause_separates_capacity_from_configuration(self):
        for message in ('nmap on web1 waited too long for memory (210 MB free, needs 600 MB)', 'Nuclei timed out',
                        'probe exceeded its total time budget', 'Nuclei exited with status -9', 'nmap exited with status 137'):
            self.assertEqual(performance_review.failure_cause(message), 'capacity', message)
        for message in ('Nuclei template library is unavailable', 'No installed Nuclei templates passed the read-only policy',
                        'invalid probe URL', 'www.example.com is not scanned: the program has not confirmed automated testing'):
            self.assertEqual(performance_review.failure_cause(message), 'configuration', message)
        for message in ('nmap exited with status 1', 'nmap returned no XML report', '', None):
            self.assertEqual(performance_review.failure_cause(message), 'other', message)


class MemoryPressureResponseTests(SimpleTestCase):
    def test_the_error_is_a_memory_busy_for_waiting_but_carries_its_kind_for_the_wording(self):
        error = resources.ScannerUnavailable('nmap', 'no Sentinel is live for this project')
        self.assertIsInstance(error, resources.MemoryBusy)
        self.assertNotIn('memory', str(error).lower())
        self.assertEqual(error.kind, 'nmap')
