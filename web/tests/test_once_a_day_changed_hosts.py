"""A host that changed inside the 24 hours of its last read stays due until it was read again, and a host that only waited for a scanner is not read again for it.

The tests of the second independent review of the once-a-day guard (agentapi.once_a_day) are here, with one test per scanner kind the guard holds back. A
``control`` test runs the same scenario with the guard taken out."""
import contextlib
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from agentapi import once_a_day, stage_runs
from agentapi import sentinel_dispatch as dispatch
from agentapi.models import ScannerWork, SentinelTask
from cveFeed import ledger, network_detection, node2shell_scan, nuclei_scan, probes, retest, scanner_wait, ssh_scan, waf_fingerprint, wpscan_scan
from cveFeed.models import AutomaticValidation, DeferredRetest, ServiceRun, Triage
from cvengine import resources
from startScan.models import Port, ScanHistory, Subdomain, Technology, Vulnerability
from tests.fake_scanner import fixture
from tests.test_once_a_day import RESPONDERS
from tests.test_once_a_day_results import ResultBase, critical, no_guard
from tests.test_ssh_scan import responder as ssh_answers

HOST = 'h0.example.com'


class Aged(ResultBase):
    def later(self, **ago):
        """Everything that happened so far happened ``ago`` earlier."""
        for model, field in ((ScannerWork, 'finished_at'), (ServiceRun, 'finished_at'), (SentinelTask, 'finished_at'), (ScanHistory, 'start_scan_date'),
                             (DeferredRetest, 'created_at'), (DeferredRetest, 'next_attempt_at')):
            for row in model.objects.filter(**{f'{field}__isnull': False}):
                model.objects.filter(pk=row.pk).update(**{field: getattr(row, field) - timedelta(**ago)})

    def new_scan(self, **kw):
        scan = self.scan(**kw)
        self.hosts(scan, 1)
        return scan, Subdomain.objects.get(scan_history=scan)


class ChangedHostTests(Aged):
    """The host is read at 08:00 and changes at noon: the re-test is answered from the store, and the host is read again when the 24 hours are over."""

    def check(self, kind, run, service, asset, weekly=True, **fake):
        def row():
            return ServiceRun.objects.get(service=service, asset=asset, project_id=self.project.pk)

        def go(**kw):
            scan, sub = self.new_scan()
            run(scan, sub, **kw)
        with self.fake(kinds=[kind], **fake):
            go()
            self.assertEqual((len(self.sent(kind)), row().status), (1, 'done'))
            self.later(hours=4)
            read = row().finished_at
            go(force=True)
            self.assertEqual(len(self.sent(kind)), 1, 'the guard holds the scanner to once a day')
            self.assertEqual((row().status, row().finished_at), ('due', read), 'the ledger must not call a stored answer a read')
            self.assertEqual(ledger.fresh(service, [asset], self.project.pk), set())
            self.later(hours=1)
            go()  # an ordinary run inside the 24 hours: answered from the store once more, and still due
            self.assertEqual((len(self.sent(kind)), row().status), (1, 'due'))
            self.later(hours=20)
            go()  # and now they are over
            self.assertEqual((len(self.sent(kind)), row().status), (2, 'done'))
            if weekly:
                self.later(hours=25)
                go()
                self.assertEqual(len(self.sent(kind)), 2)  # read once for the change, then back to its own window

    def test_the_firewall_fingerprint(self):
        def run(scan, sub, **kw):
            with mock.patch('cveFeed.waf_fingerprint.web_sites', return_value=[(sub, f'https://{HOST}/')]):
                waf_fingerprint.run_for_scan(scan.pk, **kw)
        self.check('waf', run, waf_fingerprint.SERVICE, HOST, responders={'waf': {'outcome': 'done', 'generic': False, 'products': []}})

    def test_the_wordpress_scan(self):
        for name, value in (('queue_quick', []), ('queue_thorough', 0), ('detect', {})):
            self.start(mock.patch(f'cveFeed.wpscan_scan.{name}', return_value=value))

        def run(scan, sub, **kw):
            sub.technologies.add(Technology.objects.get_or_create(name='WordPress')[0])
            wpscan_scan.run_wpscan(scan.pk, **kw)
        self.check('wpscan', run, wpscan_scan.SERVICE, HOST, responders={'wpscan': lambda task: fixture('wpscan')})

    def test_the_network_detection_pass(self):
        target = f'{HOST}:6379'
        self.start(mock.patch('cveFeed.network_detection.candidate_targets', return_value=([target], {target: 'redis'})))
        self.start(mock.patch('agentapi.sentinel_dispatch._require_network_detection'))

        def run(scan, sub, **kw):
            network_detection.run_for_scan(scan.pk, dispatch.wrap_nuclei_stream(scan, 'nuclei_light'), **kw)
        self.check('nuclei_light', run, network_detection.SERVICE, target)

    def probe(self, scan, sub, **kw):
        entry = {'probe': 'nmap-version-all', 'label': 'x', 'family': 'nmap', 'target': {'ip': '192.0.2.10', 'port': 443, 'service': 'https'}, 'for': ['x']}
        with mock.patch('cveFeed.probes.leads_for', return_value=['x']), mock.patch('cveFeed.probes.plan_for_host', return_value=[entry]):
            probes.run_for_scan(scan.pk, **kw)

    def test_the_version_probe(self):
        self.check('nmap_verify', self.probe, probes.SERVICE, f'{HOST}|nmap-version-all|192.0.2.10:443', weekly=False)

    def test_a_persons_rescan_always_runs_the_version_probe(self):
        with self.fake(kinds=['nmap_verify']):
            for person in (None, None, self.user):
                scan, sub = self.new_scan(person=person)
                self.probe(scan, sub, force=True)
        self.assertEqual(len(self.sent('nmap_verify')), 2)

    def test_the_node2shell_check(self):
        def run(scan, sub, **kw):
            with mock.patch.dict('os.environ', {'CVENGINE_NODE2SHELL': '1'}), mock.patch('cveFeed.node2shell_scan.node_sites', return_value=[(sub, f'https://{HOST}')]):
                node2shell_scan.run_for_scan(scan.pk, **kw)
        self.check('node2shell', run, node2shell_scan.SERVICE, HOST, weekly=False)

    def test_the_template_of_a_cve(self):
        cve = mock.Mock(cve_id='CVE-2026-9999')

        def runner(_cve, hosts, **kw):
            result = dispatch.dispatch_or_none(self.project, 'nuclei_validate', {'mode': 'test', 'template': 'id: x\n', 'template_sha256': 'a' * 64, 'targets': hosts})
            return {'results': [] if result is None else [{'host': h, 'vulnerable': False} for h in hosts]}

        def run(scan, sub, **kw):
            match = mock.Mock(subdomain=sub, cve_entry=cve, version_in_range=True)
            cve.attention_tier, cve.cvss = 'fire', 9.8
            with mock.patch('cveFeed.models.CVEMatch.objects') as found, mock.patch('cveFeed.templategen.is_confirmed', return_value=False), \
                    mock.patch('cveFeed.autofire.HOT_TIERS', ('fire',)):
                found.filter.return_value.exclude.return_value.exclude.return_value.select_related.return_value = [match]
                nuclei_scan.run_cve_checks(scan, [sub], cve_runner=runner, **kw)
        self.start(mock.patch('agentapi.ai_checks.task_problem', return_value=''))  # an approved check: the gate of the hand-out is proved in test_ai_checks_on_sentinels
        self.check('nuclei_validate', run, nuclei_scan.cve_service('CVE-2026-9999'), HOST, weekly=False,
                   responders={'nuclei_validate': lambda task: {'outcome': 'done', 'mode': 'test', 'outcomes': [
                       {'host': h, 'vulnerable': False, 'output': '', 'error': ''} for h in task['target']['targets']]}})

    def test_the_time_of_a_validation_is_the_time_of_its_read(self):
        """New evidence is a new ledger key for its check, so nothing is forced: an answer from this morning must not count as a check made now."""
        from cveFeed import triage, validation
        scan, sub = self.new_scan()
        vuln = Vulnerability.objects.create(target_domain=self.domain, scan_history=scan, subdomain=sub, name='x', severity=3, source='nuclei', open_status=True,
                                            http_url=f'https://{HOST}/')
        row = triage.track([vuln])[0][0]
        self.start(mock.patch.object(validation, 'PLANNED_KINDS', (row.kind,)))
        evidence = iter(('a' * 40, 'b' * 40, 'b' * 40, 'b' * 40))

        def runner(check):
            dispatch.try_nmap_verify(self.project, dispatch.nmap_verify_target('192.0.2.10', [443], intensity=5))
            return {'status': 'clean', 'summary': 'x'}

        def validate():
            signature = next(evidence)
            check = validation._check('nmap_sv', 'x', ['x'], 'x', '192.0.2.10:443', '192.0.2.10:443', signature, 60)
            with mock.patch('cveFeed.validation.plan_checks', return_value=([check], [])), mock.patch('cveFeed.validation._read_finding', return_value=(vuln, {'kind': row.kind})), \
                    mock.patch('cveFeed.validation.library_step', return_value=None):
                stats = validation.run_validation(self.project.pk, [row.pk], runners={'nmap_sv': runner})
            return stats, ServiceRun.objects.get(service=check['service'])
        with self.fake(kinds=['nmap_verify']):
            validate()
            self.later(hours=20)
            read = SentinelTask.objects.get(kind='nmap_verify').finished_at
            stats, ledger_row = validate()  # the evidence changed
            row.refresh_from_db()
            self.assertEqual((stats['ran'], len(self.sent('nmap_verify'))), (1, 1))
            self.assertEqual((ledger_row.finished_at, row.validated_at), (read, read))
            self.later(hours=5)
            Triage.objects.filter(pk=row.pk).update(validated_at=read - timedelta(hours=5))
            self.assertEqual(validation.due_ids(self.project.pk), [row.pk])  # 25 hours after the read, not 24 after the answer
            validate()
        self.assertEqual(len(self.sent('nmap_verify')), 2)

    def test_two_names_on_one_address_are_one_read_when_the_stage_gave_its_worker_back(self):
        """The stage runs again from its start once its tasks are in. The second name is answered by the task the stage itself was sent: that is a new read."""
        entry = {'probe': 'nmap-version-all', 'label': 'x', 'family': 'nmap', 'target': {'ip': '192.0.2.10', 'port': 443, 'service': 'https'}, 'for': ['x']}

        @stage_runs.adapter('test.changed')
        def body(context):
            return probes.run_for_scan(context['scan'], force=context['force'])
        self.addCleanup(stage_runs.ADAPTERS.pop, 'test.changed')
        with self.fake(kinds=['nmap_verify'], async_stages=True) as fake, mock.patch('cveFeed.probes.leads_for', return_value=['x']), \
                mock.patch('cveFeed.probes.plan_for_host', return_value=[entry]):
            for force in (False, True, False):
                scan = self.scan()
                self.hosts(scan, 2)
                context = {'scan': scan.pk, 'force': force}
                stage_runs.run('test.changed', context, first=lambda c=context: body(c), project=self.project.pk)
                fake.drain()
                states = set(ServiceRun.objects.filter(service=probes.SERVICE).values_list('status', flat=True))
                self.assertEqual((states, ServiceRun.objects.filter(service=probes.SERVICE).count()), ({'due' if force else 'done'}, 2))
                self.later(hours=4 if not force else 21)
        self.assertEqual(len(self.sent('nmap_verify')), 2)


class ChangedSiteTests(Aged):
    """The reviewer's own scenario: a WordPress site that changes four hours after its weekly read, and the daily assessments after it."""

    def life(self):
        for name, value in (('queue_quick', []), ('queue_thorough', 0), ('detect', {})):
            self.start(mock.patch(f'cveFeed.wpscan_scan.{name}', return_value=value))
        read = []
        with self.fake(kinds=['wpscan'], responders={'wpscan': lambda task: read.append(1) or fixture('wpscan')}):
            def run(**kw):
                scan, sub = self.new_scan()
                sub.technologies.add(Technology.objects.get_or_create(name='WordPress')[0])
                return wpscan_scan.run_wpscan(scan.pk, **kw)
            run()
            self.later(hours=4)
            run(force=True)
            self.at_once = len(read)
            for _day in range(5):
                self.later(hours=25)
                run()
        return len(read)

    def test_a_site_that_changed_hours_after_its_read_is_read_again_within_five_days(self):
        self.assertEqual(self.life(), 2)
        self.assertEqual(self.at_once, 1)

    def test_control_without_the_guard(self):
        with no_guard():
            self.assertGreaterEqual(self.life(), 2)
        self.assertEqual(self.at_once, 2)


class QueueTests(Aged):
    """The change re-test through ``retest_hosts``, and what follows it."""

    QUIET = ('triage.run_for_scan', 'route_auth.run_route_auth', 'hygiene.run_hygiene', 'web_shot.queue_for_scan', 'port_stage.run_for_scan', 'secrets_scan.run_for_scan',
             'java_runtime.run_for_scan', 'version_sources.run_for_scan', 'probes.run_for_scan', 'wpscan_scan.run_wpscan', 'db_exposure.run_db_exposure_checks',
             'nuclei_scan.run_targeted_nuclei')

    def setUp(self):
        super().setUp()
        for name in self.QUIET:
            self.start(mock.patch(f'cveFeed.{name}', return_value={}))
        self.start(mock.patch('cveFeed.retest.dispatch_deferred_retests', return_value={'queued': 0}))
        self.start(mock.patch('cveFeed.waf_fingerprint.web_sites',
                              side_effect=lambda scan: [(sub, f'https://{sub.name}/') for sub in Subdomain.objects.filter(scan_history=scan)]))
        self.source, sub = self.new_scan()
        sub.ip_addresses.get().ports.add(Port.objects.create(number=22, service_name='ssh', product='OpenSSH', state='open', protocol='tcp'))

    def scanners(self, *kinds):
        return self.fake(kinds=['dns_resolve', *kinds], responders={
            **RESPONDERS, 'ssh_probe': ssh_answers(), 'waf': {'outcome': 'done', 'generic': False, 'products': []}})

    def retest(self, signature):
        from cveFeed.tasks import retest_hosts
        row = DeferredRetest.objects.filter(signature=signature, status__in=('pending', 'queued')).first() or DeferredRetest.objects.create(
            project=self.project, domain=self.domain, scan=self.source, host=HOST, signature=signature)
        DeferredRetest.objects.filter(pk=row.pk).update(status='queued', attempts=row.attempts + 1)
        retest_hosts.apply(args=[self.domain.pk, [HOST], self.source.pk, [row.pk]])
        row.refresh_from_db()
        return row

    def states(self):
        return dict(ServiceRun.objects.filter(service__in=(ssh_scan.SERVICE, waf_fingerprint.SERVICE)).values_list('service', 'status'))

    def read_this_morning(self):
        scan, _sub = self.new_scan()
        ssh_scan.run_for_scan(scan.pk)
        waf_fingerprint.run_for_scan(scan.pk)
        self.later(hours=4)

    def test_a_changed_host_is_queued_for_the_moment_its_24_hours_are_over(self):
        with self.scanners('ssh_probe', 'waf', 'nuclei_light', 'nuclei_targeted'):
            self.read_this_morning()
            read = ServiceRun.objects.get(service=waf_fingerprint.SERVICE).finished_at
            self.retest('changed-1')
            self.assertEqual(self.states(), {ssh_scan.SERVICE: 'done', waf_fingerprint.SERVICE: 'due'})  # SSH is read by no guard: at once
            self.assertEqual((len(self.sent('ssh_probe')), len(self.sent('waf'))), (2, 1))
            row = DeferredRetest.objects.get(signature=retest.READ_AGAIN)
            self.assertEqual((row.host, row.status, row.next_attempt_at), (HOST, 'pending', read + once_a_day.WINDOW + retest.READ_AGAIN_MARGIN))
            self.later(hours=20, minutes=11)
            self.assertEqual(self.retest(retest.READ_AGAIN).status, 'done')
            self.assertEqual(self.states(), {ssh_scan.SERVICE: 'done', waf_fingerprint.SERVICE: 'done'})
            self.assertEqual((len(self.sent('ssh_probe')), len(self.sent('waf'))), (2, 2))  # only what was due
        self.assertEqual(list(DeferredRetest.objects.filter(status='pending').values_list('signature', flat=True)), [])

    def test_a_host_that_only_waits_for_a_scanner_is_read_by_no_other_one_for_it(self):
        """A day of tries of a host whose light pass finds no scanner: the kinds that are there read it once, as without the wait."""
        with self.scanners('ssh_probe', 'waf'):
            self.read_this_morning()
            scanner_wait.queue(self.source.pk, {'nuclei_light'}, [HOST])
            for _ in range(13):
                row = self.retest(scanner_wait.SIGNATURE)
                self.assertEqual(row.status, 'pending')  # it waited again
        self.assertEqual({kind: len(self.sent(kind)) for kind in ('ssh_probe', 'waf', 'nuclei_light')}, {'ssh_probe': 1, 'waf': 1, 'nuclei_light': 0})
        self.assertEqual(self.states(), {ssh_scan.SERVICE: 'done', waf_fingerprint.SERVICE: 'done'})

    def test_a_changed_host_whose_scanner_was_away_is_read_when_it_is_back(self):
        """The re-test of the change waits, so the host is tried again as one that waited: nothing is forced then, and its old read must not pass for a new one."""
        with self.scanners('ssh_probe', 'waf'):
            self.read_this_morning()
        SentinelTask.objects.filter(kind='dns_resolve').delete()
        with self.scanners():  # only the lookups have a scanner
            self.retest('changed-1')
        self.assertEqual(self.states(), {ssh_scan.SERVICE: 'due', waf_fingerprint.SERVICE: 'due'})
        self.later(hours=21)
        with self.scanners('ssh_probe', 'waf', 'nuclei_light'):
            self.retest(scanner_wait.SIGNATURE)
        self.assertEqual(self.states(), {ssh_scan.SERVICE: 'done', waf_fingerprint.SERVICE: 'done'})
        self.assertEqual((len(self.sent('ssh_probe')), len(self.sent('waf'))), (2, 2))


class ReopenTests(Aged):
    def test_only_the_reads_of_the_changed_host_from_before_the_change_are_due_again(self):
        scan, _sub = self.new_scan()  # h0.example.com on 192.0.2.10
        kept = ('h0.example.com.evil.example.net', 'xh0.example.com', '192.0.2.100:22', 'h1.example.com')
        mine = ('h0.example.com', '192.0.2.10:22', 'https://h0.example.com/login', f'{HOST}|nmap-version-all|192.0.2.10:443')
        for asset in (*kept, *mine):
            ledger.record(ssh_scan.SERVICE, [asset], self.project.pk)
        ledger.record('nmap-fast', ['192.0.2.10'], self.project.pk)  # a re-test does not force the port scan
        for asset, status in ((HOST, 'failed'), ('h1.example.com', 'failed')):
            ledger.record('route-auth', [asset], self.project.pk, status=status)
        self.later(hours=1)
        ledger.record('wafw00f', [HOST], self.project.pk)  # read after the change
        self.assertEqual(ledger.reopen(scan, timezone.now() - timedelta(minutes=30)), len(mine))
        self.assertEqual(set(ServiceRun.objects.filter(status='due').values_list('asset', flat=True)), set(mine))
        self.assertEqual(set(ServiceRun.objects.filter(status='failed').values_list('asset', flat=True)), {'h1.example.com'})
        self.assertEqual(ledger.reopen(scan, timezone.now(), everything=True), 2)  # a person's Rescan: the port scan and the fingerprint too


class ScopeOfForceTests(Aged):
    def test_the_secrets_read_of_a_changed_host_does_not_read_the_whole_target_again(self):
        from cveFeed import secrets_scan
        from cveFeed.models import RouteAuth
        scan, _sub = self.new_scan()  # the re-test: h0 alone
        for host in (HOST, 'h1.example.com'):
            RouteAuth.objects.create(project=self.project, domain=self.domain, url=f'https://{host}/', host=host, path='/', auth_state='open', http_status=200,
                                     content_type='text/html', checked_at=self.now, evidence={})
        ledger.record(secrets_scan.SERVICE, [HOST, 'h1.example.com'], self.project.pk)
        asked = []

        def send(project, target, hosts, scan):
            asked.extend(hosts)
        self.start(mock.patch('cveFeed.route_auth.host_allowed', return_value=True))
        for force in (False, True):
            with contextlib.suppress(resources.ScannerUnavailable):
                secrets_scan.run_for_scan(scan.pk, force=force, dispatch=send)
            self.assertEqual(asked, [HOST] if force else [])

    def test_a_database_that_answered_today_is_not_asked_again_while_its_host_waits_for_another_scanner(self):
        from cveFeed import db_exposure
        scan, sub = self.new_scan()
        sub.ip_addresses.get().ports.add(Port.objects.create(number=6379, service_name='redis', product='Redis', state='open', protocol='tcp'))
        with self.fake(kinds=['db_probe'], responders={'db_probe': {'outcome': 'done', 'open': True, 'evidence': 'redis 7.2.4'}}):
            with ledger.only_due():
                for _ in range(13):
                    db_exposure.run_db_exposure_checks(scan.pk)
            self.assertEqual((len(self.sent('db_probe')), Vulnerability.objects.count()), (1, 1))
            db_exposure.run_db_exposure_checks(scan.pk)  # an ordinary run, and a changed host's: asked as before
        self.assertEqual(len(self.sent('db_probe')), 2)


class BatchTests(Aged):
    def test_hosts_that_changed_and_hosts_that_waited_are_never_one_batch(self):
        scan, _sub = self.new_scan()
        for host, signature in ((HOST, 'changed-1'), ('h1.example.com', scanner_wait.SIGNATURE), ('h2.example.com', retest.READ_AGAIN)):
            DeferredRetest.objects.create(project=self.project, domain=self.domain, scan=scan, host=host, signature=signature)
        with mock.patch('cveFeed.tasks.retest_hosts.delay') as sent, mock.patch('cveFeed.scanner_wait.held_back', return_value=False):
            while retest.dispatch_deferred_retests().get('queued'):
                pass
        self.assertEqual(sorted(sorted(call.args[1]) for call in sent.call_args_list), [[HOST], ['h1.example.com', 'h2.example.com']])


class RetriedWaitTests(Aged):
    STAGES = ('ssh_scan', 'secrets_scan', 'java_runtime', 'version_sources', 'probes')

    def forced(self, signature):
        from cveFeed.tasks import retest_hosts
        scan, _sub = self.new_scan()
        DeferredRetest.objects.create(project=self.project, domain=self.domain, scan=scan, host=HOST, signature=signature, status='queued', attempts=1)
        forced = {}

        def note(name):
            return lambda *args, **kwargs: forced.__setitem__(name, bool(kwargs.get('force'))) or {}
        with contextlib.ExitStack() as stack:
            for name in self.STAGES:
                stack.enter_context(mock.patch(f'cveFeed.{name}.run_for_scan', side_effect=note(name)))
            for name in ('triage.run_for_scan', 'route_auth.run_route_auth', 'hygiene.run_hygiene', 'web_shot.queue_for_scan', 'port_stage.run_for_scan', 'wpscan_scan.run_wpscan',
                         'db_exposure.run_db_exposure_checks', 'nuclei_scan.run_light_nuclei', 'nuclei_scan.run_targeted_nuclei', 'waf_fingerprint.run_for_scan'):
                stack.enter_context(mock.patch(f'cveFeed.{name}', return_value={}))
            stack.enter_context(self.fake(kinds=['dns_resolve']))
            retest_hosts.apply(args=[self.domain.pk, [HOST], scan.pk, [DeferredRetest.objects.get().pk]])
        return forced

    def test_hosts_tried_again_after_a_wait_do_not_get_every_weekly_stage_forced(self):
        self.assertEqual(self.forced(scanner_wait.SIGNATURE), dict.fromkeys(self.STAGES, False))

    def test_hosts_that_changed_do(self):
        self.assertEqual(self.forced('changed-1'), dict.fromkeys(self.STAGES, True))


class FiledLateTests(ResultBase):
    def test_a_result_filed_late_keeps_the_patched_release_rule_of_the_stage(self):
        with self.fake(kinds=['nuclei_targeted'], responders={'nuclei_targeted': lambda t: {'outcome': 'done', 'findings': [critical(HOST)]}}), \
                mock.patch('cveFeed.template_gates.held_back', return_value=True):
            scan = self.scan()
            names = self.hosts(scan, 1)
            with mock.patch('cveFeed.nuclei_fp.RunScreen.prefetch', side_effect=RuntimeError('worker lost')):
                self.targeted(scan, names)
            with mock.patch('django.utils.timezone.now', return_value=timezone.now() + timedelta(hours=2)):
                self.assertEqual(once_a_day.file_left(), 1)
        self.assertEqual(Vulnerability.objects.count(), 0)

    def test_the_cleanup_files_left_results(self):
        from cveFeed import tasks
        with mock.patch('agentapi.once_a_day.file_left', return_value=3) as filed:
            out = tasks._reap_stuck_jobs()
        filed.assert_called_once()
        self.assertEqual(out['SentinelTask:filed'], 3)


class OtherFailurePointTests(ResultBase):
    """More places where the storing can fail after the report: nothing is lost."""

    def fails_once(self, where, run):
        for attempt in range(2):
            with mock.patch(where, side_effect=RuntimeError('database gone')) if attempt == 0 else contextlib.nullcontext(), contextlib.suppress(RuntimeError):
                run()

    def test_the_store_of_a_finding_and_the_panel_versions_after_it(self):
        def run():
            scan = self.scan()
            self.targeted(scan, self.hosts(scan, 2))
        for where in ('cvengine.tasks.save_vulnerability', 'cveFeed.panel_versions.Collector.flush'):
            with self.subTest(where=where), self.fake(kinds=['nuclei_targeted'], responders={'nuclei_targeted': lambda t: {'outcome': 'done', 'findings': [critical(HOST)]}}):
                ScannerWork.objects.all().delete()
                ServiceRun.objects.all().delete()
                Vulnerability.objects.all().delete()
                self.fails_once(where, run)
                self.assertEqual(Vulnerability.objects.count(), 1)

    def test_the_light_pass_while_it_writes_the_technologies(self):
        def run():
            scan = self.scan()
            self.hosts(scan, 2)
            nuclei_scan.run_light_nuclei(scan.pk, dispatch.wrap_nuclei_stream(scan, 'nuclei_light'))
        with self.fake(kinds=['nuclei_light']):
            self.fails_once('cveFeed.nuclei_scan.TechLinks.flush', run)
        last = ScanHistory.objects.latest('pk')
        self.assertEqual(Subdomain.objects.filter(scan_history=last, technologies__isnull=False).distinct().count(), 2)

    def test_the_internal_fingerprint(self):
        from cveFeed import internal_scan

        def run():
            scan = self.scan()

            def send(project, kind, target, **kw):
                kw.pop('internal', None)
                return dispatch.dispatch_or_none(project, kind, target, **{**kw, 'scan': scan})
            with mock.patch('cveFeed.host_names.mark_printer', return_value=None):
                internal_scan._nmap(scan, self.project, '192.0.2.10', self.org.pk, send)
        with self.fake(kinds=['nmap']):
            self.fails_once('cveFeed.port_inventory.persist_inventory', run)
        self.assertEqual((Port.objects.count(), len(self.sent('nmap'))), (1, 1))

    def test_a_finding_on_a_target_that_was_not_checked_to_the_end(self):
        """Task 1 finds a critical on a host it could not check to the end, and task 2 of the pass fails. The host is asked once more, and is down."""
        served = []

        def respond(task):
            served.append(1)
            if len(served) == 1:
                return {'outcome': 'done', 'findings': [critical(HOST)], 'not_checked': [{'target': HOST, 'reason': 'out of time'}]}
            if len(served) == 2:
                return {'outcome': 'error', 'error': 'nuclei crashed'}
            return {'outcome': 'done', 'findings': [], 'unreachable': [n for n in task['target']['targets'] if n == HOST]}
        with self.fake(kinds=['nuclei_targeted'], responders={'nuclei_targeted': respond}):
            for _ in range(2):
                scan = self.scan()
                self.targeted(scan, self.hosts(scan, 70))
        with mock.patch('django.utils.timezone.now', return_value=timezone.now() + timedelta(hours=2)):
            once_a_day.file_left()
        self.assertEqual(Vulnerability.objects.count(), 1)


class NamedExceptionTests(ResultBase):
    def test_an_unreached_target_is_sent_at_most_five_times_in_a_day(self):
        """The one named exception to once a day (docs/SENTINELS.md)."""
        start, now, sent = timezone.now(), [timezone.now()], 0
        target = {'targets': [HOST], 'tags': ['nginx']}
        with mock.patch('agentapi.once_a_day.timezone.now', side_effect=lambda: now[0]):
            while now[0] < start + timedelta(hours=24):
                made = once_a_day.plan(self.project, 'nuclei_targeted', target)
                if not made.nothing_to_send:
                    sent += 1
                    task = SentinelTask.objects.create(project=self.project, kind='nuclei_targeted', target=target, status='done', finished_at=now[0],
                                                       result={'findings': [], 'unreachable': [HOST]})
                    once_a_day.opened(task, made)
                    once_a_day.ended([task.pk])
                now[0] += timedelta(minutes=10)
        self.assertEqual(sent, 5)

    def test_an_openvas_import_that_failed_holds_the_host_for_more_than_a_day(self):
        ledger.record('openvas-failed', [HOST], self.project.pk)
        self.assertEqual(ledger.fresh('openvas-failed', [HOST], self.project.pk), {HOST})
        self.assertGreaterEqual(ledger.ttl('openvas-failed'), 24 * 3600)


class PromotedStepTests(ResultBase):
    def queued(self):
        from cveFeed import triage
        scan = self.scan()
        self.hosts(scan, 1)
        vuln = Vulnerability.objects.create(target_domain=self.domain, scan_history=scan, subdomain=Subdomain.objects.get(scan_history=scan), name='x', severity=3, source='nuclei',
                                            open_status=True, http_url=f'https://{HOST}/')
        row = triage.track([vuln])[0][0]
        AutomaticValidation.objects.create(triage=row, project=self.project, signature=row.signature, priority=9, source='automatic', attempts=1)
        return row

    def enqueue(self, row, **kw):
        from cveFeed import hot_validation
        with mock.patch('cveFeed.hot_validation.tier_for', return_value='fire'), mock.patch('cveFeed.tasks.automatic_validate_finding.apply_async'):
            return hot_validation.enqueue(row, 'fire', **kw)

    def test_a_person_who_starts_a_step_already_queued_by_the_sweep_is_its_requester(self):
        from cveFeed.validation_authority import by_person
        self.assertEqual(self.enqueue(self.queued(), source='host_review', requested_by=self.user), 'promoted')
        self.assertTrue(by_person(AutomaticValidation.objects.get()))
        self.assertEqual(AutomaticValidation.objects.get().requested_by, self.user)

    def test_so_is_one_whose_step_is_as_urgent_already(self):
        from cveFeed.validation_authority import by_person
        row = self.queued()
        AutomaticValidation.objects.update(priority=0)
        self.assertEqual(self.enqueue(row, source='host_review', requested_by=self.user), 'promoted')
        self.assertTrue(by_person(AutomaticValidation.objects.get()))

    def test_the_sweep_takes_no_step_away_from_a_person(self):
        row = self.queued()
        AutomaticValidation.objects.update(source='host_review', requested_by=self.user)
        self.enqueue(row)
        job = AutomaticValidation.objects.get()
        self.assertEqual((job.source, job.requested_by), ('host_review', self.user))
