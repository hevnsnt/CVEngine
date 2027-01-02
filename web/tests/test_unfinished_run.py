"""A run that could not do a stage says so and is asked again (``cveFeed.scanner_wait``). Built from a Rescan host on staging (2027-01-02, UTC): the deep pass,
the port scan and the light pass were handed back because their address was taken, all 17 stages read as successful, the host check read ``completed`` and no
retry was queued."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from agentapi import scanner_state, services
from agentapi.models import SentinelTask, StageRun
from agentapi.services import Ctx
from cveFeed import coverage_topup, discovery, host_assessment, retest, scanner_wait
from cveFeed.models import DeferredRetest, HostAssessment
from startScan.models import ScanActivity, ScanHistory, Subdomain
from tests.hosted_node import run_until, sweep_task
from tests.test_busy_target import HOST, IP, BusyBase


class RescanBase(BusyBase):
    def setUp(self):
        super().setUp()
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=2)
        Subdomain.objects.filter(scan_history=self.scan).update(target_domain=self.domain)
        others = [k for k in SentinelTask.KINDS if k not in self.node.kinds]  # this node has the heavy tools only: no scanner here ever had the others
        for patcher in (mock.patch.object(scanner_wait, 'not_offered', return_value=set(others), create=True),
                        mock.patch('agentapi.probe_dispatch.resolve_for', return_value={(HOST, IP)}),
                        mock.patch('cveFeed.tasks.stage_run_resume.apply_async'), mock.patch('cveFeed.tasks.stage_run_drive.apply_async')):
            patcher.start()
            self.addCleanup(patcher.stop)

    def rescan(self):
        """A person presses Rescan host; the worker runs the check until its stages wait on the scanner."""
        job = HostAssessment.objects.create(project=self.project, domain=self.domain, host=HOST, front=True, requested_by=self.node.ctx.user)
        host_assessment.execute(job.pk)
        job.refresh_from_db()
        return job

    def until_ended(self, job, seconds=10800, **kwargs):
        run_until(self.node, seconds, lambda: not HostAssessment.objects.filter(pk=job.pk, status='running').exists(), step=10, **kwargs)
        job.refresh_from_db()
        return job

    def stage(self, scan_id, name):
        return ScanActivity.objects.get(scan_of_id=scan_id, name=name)


class StagingRunTests(RescanBase):
    def test_the_rescan_of_0824_does_all_its_checks_behind_the_full_port_scan(self):
        sweep_task(self.project, 'nmap_full')  # 08:24:59
        self.node.poll()
        self.clock.at += timedelta(seconds=11)
        sweep_task(self.project, 'nuclei_deep', scan=self.scan)  # 08:25:10
        job = self.until_ended(self.rescan())
        ran = self.node.ran
        self.assertEqual(job.status, 'completed', (job.error, self.node.log))
        self.assertLess(ran.index('nmap'), ran.index('nuclei_light'))
        self.assertEqual(ran[0], 'nmap_full')
        run_until(self.node, 600, lambda: not SentinelTask.objects.exclude(status='done').exists())
        self.assertEqual(set(SentinelTask.objects.values_list('status', flat=True)), {'done'}, self.node.log)
        self.assertIsNone(ScanHistory.objects.get(pk=job.scan_id).error_message)
        self.assertFalse(DeferredRetest.objects.exists())


class UnfinishedTests(RescanBase):
    """The address stays taken the whole time (another customer's scan on the shared scanner): the checks could not be made."""

    def setUp(self):
        super().setUp()
        self.node.elsewhere = {IP}
        self.job = self.until_ended(self.rescan())

    def test_the_host_check_the_scan_and_the_api_say_which_stages_did_not_run_and_why(self):
        job, scan = self.job, ScanHistory.objects.get(pk=self.job.scan_id)
        why = 'the address was busy the whole time'
        self.assertEqual(job.status, 'inconclusive')
        for text in (job.error, scan.error_message):
            self.assertTrue(text.startswith('Not finished: nmap scan ('), text)
            self.assertIn(why, text)
            self.assertIn(scanner_wait.QUEUED_AGAIN, text)
        self.assertEqual(scan.scan_status, discovery.SUCCESS)  # the hosts it found stand
        row = self.stage(scan.pk, 'nmap_scan')
        self.assertTrue(row.error_message.startswith(scanner_wait.UNFINISHED), row.error_message)
        ctx = Ctx(user=self.node.ctx.user)
        answer = services.get_scan(ctx, self.project.slug, scan.pk)
        self.assertEqual(answer['not_finished'], scan.error_message)
        timeline = {r['name']: r['status'] for r in services.scan_activity(ctx, self.project.slug, scan.pk, {'page_size': 50})['results']}
        self.assertEqual((timeline['nmap_scan'], timeline['cve_correlation']), ('not_finished', 'success'))
        check = host_assessment.serialize(job)
        self.assertEqual([(m['stage'], m['kind'], m['retry']) for m in check['not_finished']][0], ('nmap_scan', 'nmap', True))
        self.assertTrue(next(s for s in check['stages'] if s['name'] == 'nmap_scan')['not_finished'])

    def test_the_missing_stages_are_queued_again_and_the_second_run_does_them(self):
        from cveFeed.tasks import retest_hosts
        row = DeferredRetest.objects.get()
        self.assertEqual((row.host, row.signature, row.status, row.scan_id), (HOST, scanner_wait.SIGNATURE, 'pending', self.job.scan_id))
        self.assertEqual(scanner_wait.persons_scan([row.pk]).pk, self.job.scan_id)  # still that person's request
        self.node.elsewhere = set()
        self.clock.at = row.next_attempt_at + timedelta(seconds=1)
        self.node.poll()
        with mock.patch.object(retest_hosts, 'delay') as send:
            self.assertEqual(retest.dispatch_deferred_retests()['queued'], 1)
        retest_hosts.apply(args=send.call_args.args, throw=True)
        run_until(self.node, 3600, self.ended)
        row.refresh_from_db()
        self.assertEqual(row.status, 'done', self.node.log)
        again = ScanHistory.objects.order_by('-pk').first()
        self.assertGreater(again.pk, self.job.scan_id)
        self.assertIsNone(again.error_message)
        self.assertIn('nmap', self.node.ran)
        self.assertEqual(again.initiated_by_id, self.node.ctx.user.pk)

    def test_the_host_still_counts_as_not_covered(self):
        self.clock.at += timedelta(hours=25)
        _, due = coverage_topup.host_coverage_due(self.project, timezone.now(), limit=5)
        self.assertEqual(list(Subdomain.objects.filter(pk__in=due).values_list('name', flat=True)), [HOST])


class PartTests(RescanBase):
    def test_a_run_that_left_out_a_target_that_rests_says_so(self):
        """Two targets of the technology pass; nobody took the work on one of them a while ago, so it rests and only the other one is sent."""
        from agentapi.models import ScannerWork
        from startScan.models import IpAddress, Port
        IpAddress.objects.filter(address=IP).update(org=self.project.org)
        IpAddress.objects.get(address=IP).ports.add(Port.objects.create(number=8443, state='open', protocol='tcp', service_name='https'))

        def check():
            job = HostAssessment.objects.create(project=self.project, domain=self.domain, host=HOST, front=False, source='topup')
            host_assessment.execute(job.pk)
            return self.until_ended(job)
        Lose(self, lambda t: t.kind == 'nuclei_light')
        check()
        *free, rests = ScannerWork.objects.filter(kind='nuclei_light').order_by('unit')
        ScannerWork.objects.filter(pk__in=[row.pk for row in free]).update(retry_at=None)
        ScannerWork.objects.filter(pk=rests.pk).update(retry_at=self.clock.now() + timedelta(hours=10), broke=True)
        job = check()
        self.assertLessEqual(len(SentinelTask.objects.filter(kind='nuclei_light').order_by('-pk').first().target['targets']), len(free))  # the one that rests is left out
        self.assertEqual(job.status, 'inconclusive')
        self.assertIn('a part of it', self.stage(job.scan_id, 'nuclei_light_scan').error_message)


class RulesTests(RescanBase):
    def test_a_run_a_person_stopped_is_not_started_again(self):
        self.node.elsewhere = {IP}
        job = self.rescan()
        run_until(self.node, 120)
        ScanHistory.objects.filter(pk=job.scan_id).update(scan_status=3)
        with mock.patch('cveFeed.discovery.stopped', return_value=True):
            run_until(self.node, 7200, self.ended)
        self.assertFalse(StageRun.objects.filter(state__in=StageRun.OPEN_STATES).exists())
        self.assertFalse(DeferredRetest.objects.exists())

    def test_a_tool_no_scanner_has_is_named_and_does_not_make_the_run_unfinished(self):
        result = {}
        with mock.patch.object(scanner_wait, 'not_offered', return_value={'node2shell'}):
            text = scanner_wait.settle_stage(result, [{'kind': 'node2shell', 'why': 'no scanner has it', 'retry': True}])
        self.assertTrue(text.startswith(scanner_wait.NOT_OFFERED))
        self.assertNotIn('not_finished', result)

    def test_many_stages_fit_in_the_row_and_keep_the_end_of_the_sentence(self):
        found = {f's{n}': {'title': f'Stage number {n} of the run', 'missed': [{'kind': 'nmap', 'why': 'w' * 150, 'retry': True}]} for n in range(17)}
        result = {}
        text = scanner_wait.settle_run(found, result)
        self.assertLessEqual(len(text), scanner_wait.TEXT_MAX)
        self.assertTrue(text.endswith(scanner_wait.QUEUED_AGAIN))
        self.assertEqual(len(result['not_finished']), 17)

    def test_a_refusal_that_would_only_be_repeated_is_said_and_not_queued_again(self):
        result = {}
        text = scanner_wait.settle_run({'nmap_scan': {'title': 'nmap scan', 'missed': [{'kind': 'nmap', 'why': 'out of scope', 'retry': False}]}}, result)
        self.assertNotIn(scanner_wait.QUEUED_AGAIN, text)
        self.assertNotIn('scanner_waited', result)


class HeldBackTests(BusyBase):
    def test_a_tool_that_is_switched_off_or_was_never_there_does_not_hold_the_retries_back(self):
        with mock.patch.object(scanner_state, 'state', return_value={'offline': True, 'kinds': ['openvas', 'testssl'], 'never_seen': ['openvas'], 'disabled': ['testssl']}):
            self.assertFalse(scanner_wait.held_back())
        with mock.patch.object(scanner_state, 'state', return_value={'offline': True, 'kinds': ['openvas', 'nmap'], 'never_seen': ['openvas']}):
            self.assertTrue(scanner_wait.held_back())

    def test_a_tool_none_of_the_installs_own_sentinels_has_is_not_waited_for(self):
        """Without the built-in scanner the page's scanner state says nothing, and every check would stay unfinished for a tool nobody has."""
        off = scanner_wait.not_offered()
        self.assertIn('ssh_probe', off)
        self.assertNotIn('nmap', off)
        type(self.node.agent).objects.all().delete()
        self.assertNotIn('ssh_probe', scanner_wait.not_offered())  # no scanner yet at all: everything waits for the first one

    def test_the_port_scan_and_the_nuclei_passes_always_count_as_missing(self):
        with mock.patch.object(scanner_state, 'state', return_value={'offline': True, 'kinds': ['nmap', 'wafw00f'], 'never_seen': ['nmap', 'wafw00f']}):
            self.assertEqual(scanner_wait.not_offered(), {'wafw00f'})


class Lose:
    """Ends, as the dispatcher does when nobody claims a task in time, the queued tasks that ``match`` accepts (at most ``times``)."""

    def __init__(self, test, match, times=1):
        from agentapi import sentinel_broker
        self.left, real = times, sentinel_broker.next_task

        def before(ctx, body=None):
            for task in SentinelTask.objects.filter(status='queued'):
                if self.left and match(task):
                    self.left -= 1
                    sentinel_broker.expire(task, 'no Sentinel claimed the task in time; the targets stay due until a scanner can take the work')
            return real(ctx, body)
        patcher = mock.patch('agentapi.sentinel_broker.next_task', before)
        patcher.start()
        test.addCleanup(patcher.stop)


class GroupsTests(RescanBase):
    """A targeted pass of two groups, one host each, sent one after the other: a later pass of the run reads the first group from its memo."""
    OTHER, OTHER_IP = 'b.example.test', '192.0.2.11'

    def batch(self, lost):
        from startScan.models import IpAddress
        plan = ([{'hosts': [HOST], 'tags': ['nginx'], 'severities': []}, {'hosts': [self.OTHER], 'tags': ['apache'], 'severities': []}], [])
        self.node.names[self.OTHER] = self.OTHER_IP
        Subdomain.objects.create(scan_history=self.scan, target_domain=self.domain, name=self.OTHER).ip_addresses.add(IpAddress.objects.create(address=self.OTHER_IP))
        jobs = [HostAssessment.objects.create(project=self.project, domain=self.domain, host=h, front=False, source='topup', celery_id='b') for h in (HOST, self.OTHER)]
        if lost:
            Lose(self, lambda t: t.kind == 'nuclei_targeted' and t.target.get('tags') == [lost], times=9)
        with mock.patch('cveFeed.nuclei_templates.plan_targeting', return_value=plan), \
                mock.patch('agentapi.probe_dispatch.resolve_for', return_value={(HOST, IP), (self.OTHER, self.OTHER_IP)}):
            host_assessment.execute_batch([j.pk for j in jobs])
            return self.until_ended(jobs[0])

    def test_a_group_lost_before_the_last_one_leaves_the_run_unfinished(self):
        job = self.batch('nginx')
        self.assertIn('nuclei_targeted', self.node.ran)  # the second group ran after it
        self.assertEqual(job.status, 'inconclusive')
        self.assertTrue(self.stage(job.scan_id, 'nuclei_targeted_scan').error_message.startswith(scanner_wait.UNFINISHED))
        self.assertTrue(DeferredRetest.objects.exists())

    def test_the_last_group_lost(self):
        self.assertEqual(self.batch('apache').status, 'inconclusive')

    def test_no_group_lost(self):
        self.assertEqual(self.batch(None).status, 'completed')
