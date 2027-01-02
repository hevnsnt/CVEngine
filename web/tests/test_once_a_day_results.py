"""No result a Sentinel returned is lost to the once-a-day guard (agentapi.once_a_day), and nothing is counted as done that was not stored.

Most of these tests came from an independent review of the guard. A ``control`` test runs the same scenario with the guard taken out."""
import contextlib
import tempfile
from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi import once_a_day, stage_runs
from agentapi import sentinel_dispatch as dispatch
from agentapi.models import ScannerWork, SentinelTask
from cveFeed import activity, coverage_topup, host_assessment, ledger, nuclei_scan, port_stage
from cveFeed.models import AgentActivity, HostAssessment, ServiceRun
from cvengine import resources
from dashboard.models import Project
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, Vulnerability
from targetApp.models import Domain
from tests.test_once_a_day import RESPONDERS, Base


def critical(target):
    return {'template_id': 'CVE-2026-9999', 'name': 'Remote code execution', 'severity': 'critical', 'host': target, 'matched_at': f'https://{target}/x',
            'matcher_name': 'rce', 'type': 'http', 'request': 'GET /x HTTP/1.1', 'response': 'HTTP/1.1 200 OK\n\nuid=0(root)'}


def no_guard():
    """The guard taken out: every task is sent."""
    return mock.patch('agentapi.once_a_day.plan', side_effect=lambda project, kind, target, ips=None, **kw: once_a_day.Plan(kind, target, ips))


class ResultBase(Base):
    def hosts(self, scan, n):
        out = []
        for i in range(n):
            sub = Subdomain.objects.create(target_domain=self.domain, name=f'h{i}.example.com', scan_history=scan)
            sub.ip_addresses.add(IpAddress.objects.get_or_create(address=f'192.0.2.{10 + i % 200}', org=self.org)[0])
            out.append(sub.name)
        return out

    def found(self):
        return sorted(Vulnerability.objects.values_list('subdomain__name', 'severity'))

    def targeted(self, scan, names, **kw):
        return nuclei_scan._run_nuclei(scan.pk, dispatch.wrap_nuclei_stream(scan, 'nuclei_targeted'), tags=['nginx'], targets=names, **kw)

    def rests_are_over(self):
        ScannerWork.objects.update(retry_at=None)


class LostResultTests(ResultBase):
    """A unit is done when its result was stored, not when its task was done."""

    def setUp(self):
        """The fake scanner serves one task at a time, and a task is given up when nobody claimed it in time. The fake's window is one second, and that clock sees
        the real time too: where storing 64 findings takes longer, the next task was given up and rested. A server's window is minutes."""
        super().setUp()
        self.enterContext(mock.patch.dict('os.environ', {'CVENGINE_SENTINEL_CLAIM_TIMEOUT': '120', 'CVENGINE_SENTINEL_DISPATCH_TIMEOUT': '120'}))

    def test_the_same_on_a_machine_where_every_task_takes_seconds(self):
        from tests.fake_scanner import FakeScanner
        real = FakeScanner.result_for

        def slow(fake, task):
            fake.clock.offset += 3
            return real(fake, task)
        with mock.patch.object(FakeScanner, 'result_for', slow):
            self.test_a_whole_pass_with_one_failed_chunk_stores_every_finding_and_asks_only_that_chunk_again()

    def first_scan_loses_a_chunk(self):
        """Scan 1: 70 targets, two tasks. The first finds a critical, the second is reported as failed. Scan 2 comes later the same day."""
        served = []

        def respond(task):
            served.append(task['target']['targets'])
            if len(served) == 2:
                return {'outcome': 'error', 'error': 'nuclei crashed'}
            return {'outcome': 'done', 'findings': [critical(t) for t in task['target']['targets'] if t == 'h0.example.com']}
        scan1 = self.scan()
        names = self.hosts(scan1, 70)
        with self.fake(kinds=['nuclei_targeted'], responders={'nuclei_targeted': respond}):
            first = self.targeted(scan1, names)
            self.assertIn('skipped', first)  # the pass waits: its targets stay due
            self.assertFalse(Vulnerability.objects.exists())
            self.assertEqual(ledger.fresh(ledger.nuclei_tag_service(['nginx']), names, self.project.pk), set())
            self.rests_are_over()
            scan2 = self.scan()
            self.hosts(scan2, 70)
            self.targeted(scan2, names)
        return names

    def test_a_critical_finding_of_a_chunk_is_stored_after_another_chunk_of_the_pass_failed(self):
        names = self.first_scan_loses_a_chunk()
        self.assertIn('h0.example.com', ledger.fresh(ledger.nuclei_tag_service(['nginx']), names, self.project.pk))  # recorded as scanned...
        self.assertEqual(self.found(), [('h0.example.com', 4)])  # ...so its finding must exist

    def test_control_the_same_without_the_guard(self):
        with no_guard():
            self.first_scan_loses_a_chunk()
        self.assertEqual(self.found(), [('h0.example.com', 4)])

    def test_a_whole_pass_with_one_failed_chunk_stores_every_finding_and_asks_only_that_chunk_again(self):
        """150 targets are three tasks. Every target has a finding, the second task fails, and the pass is asked for again twice the same day."""
        sent = []

        def respond(task):
            targets = task['target']['targets']
            sent.append(targets)
            return {'outcome': 'error', 'error': 'nuclei crashed'} if len(sent) == 2 else {'outcome': 'done', 'findings': [critical(t) for t in targets]}
        service = ledger.nuclei_tag_service(['nginx'])
        with self.fake(kinds=['nuclei_targeted'], responders={'nuclei_targeted': respond}):
            scan = self.scan()
            names = self.hosts(scan, 150)
            self.assertIn('skipped', self.targeted(scan, names))
            stored = {host for host, _severity in self.found()}
            self.assertLessEqual(ledger.fresh(service, names, self.project.pk), stored)  # nothing reads as scanned whose finding is not in the store
            first, failed = list(sent), sent[1]
            self.rests_are_over()
            for _ in range(2):
                scan = self.scan()
                self.hosts(scan, 150)
                self.targeted(scan, names)
        returned = {t for targets in sent if targets is not failed for t in targets}
        self.assertEqual(returned, set(names))
        self.assertEqual({host for host, _severity in self.found()}, returned)  # every finding a Sentinel returned is stored
        self.assertEqual(ledger.fresh(service, names, self.project.pk), set(names))
        once = {t for targets in first if targets is not failed for t in targets}
        self.assertEqual({t for targets in sent[len(first):] for t in targets}, set(names) - once)  # the failed chunk, and whatever was never sent, alone
        self.assertEqual(sorted(t for targets in sent for t in targets), sorted([*names, *failed]))  # and each of the others exactly once

    def nmap_store_fails_once(self):
        ip = '192.0.2.10'
        for attempt in (1, 2):
            scan = self.scan()
            self.hosts(scan, 1)
            fails = mock.patch('cveFeed.port_inventory.persist_inventory', side_effect=RuntimeError('deadlock detected')) if attempt == 1 else contextlib.nullcontext()
            with self.fake(kinds=['nmap']), mock.patch('cveFeed.port_stage.enabled', return_value=False), fails:
                port_stage.run_for_scan(scan.pk)
        return ip

    def test_ports_of_an_address_are_stored_after_the_first_attempt_could_not_store_them(self):
        ip = self.nmap_store_fails_once()
        self.assertEqual(ledger.fresh('nmap-fast', [ip], self.project.pk), {ip})
        self.assertEqual(list(Port.objects.values_list('number', flat=True)), [443])
        self.assertEqual(len(self.sent('nmap')), 1)  # from the result already in hand, not from a second scan

    def test_control_ports_without_the_guard(self):
        with no_guard():
            self.nmap_store_fails_once()
        self.assertEqual(list(Port.objects.values_list('number', flat=True)), [443])

    def test_ports_of_discovery_are_stored_after_the_first_attempt_could_not_store_them(self):
        for attempt in (1, 2):
            scan = self.scan()
            fails = mock.patch('cveFeed.port_stage.persist_open_ports', side_effect=RuntimeError('deadlock detected')) if attempt == 1 else contextlib.nullcontext()
            with self.fake(kinds=['naabu'], responders={'naabu': {'outcome': 'done', 'ports': {'192.0.2.10': [8443]}}}), fails:
                known = port_stage.discover(['192.0.2.10'], scan, dispatch.wrap_naabu_runner(self.project, scan))
            if attempt == 1:
                self.assertFalse(ServiceRun.objects.filter(status='done').exists())  # the ledger does not say scanned for ports that were not stored
        self.assertEqual(known, {'192.0.2.10': [8443]})
        self.assertEqual(len(self.sent('naabu')), 1)

    def test_a_stage_stopped_after_a_chunk_came_back_does_not_lose_it(self):
        """A pause, a stop or a dead worker between the report and the storing: the generator is closed with the result unread."""
        scan1 = self.scan()
        with self.fake(kinds=['nmap']):
            gen = dispatch.dispatch_many(self.project, 'nmap', [['192.0.2.10']], scan=scan1, stop_on_none=True)
            next(gen)
            gen.close()  # the worker is gone here; nothing was stored
            self.assertFalse(Port.objects.exists())
            dispatch.try_nmap(self.project, self.scan(), ['192.0.2.10'], org_id=self.org.pk)
        self.assertEqual(list(Port.objects.values_list('number', flat=True)), [443])

    def test_a_stored_finding_that_was_fixed_since_does_not_come_back(self):
        with self.fake(kinds=['nuclei_targeted'], responders={'nuclei_targeted': lambda task: {'outcome': 'done', 'findings': [critical('h0.example.com')]}}):
            scan = self.scan()
            names = self.hosts(scan, 1)
            self.targeted(scan, names)
            Vulnerability.objects.update(open_status=False)
            again = self.scan()
            self.hosts(again, 1)
            self.targeted(again, names, force=True)  # past the ledger, so the guard answers
        self.assertEqual(len(self.sent('nuclei_targeted')), 1)
        self.assertFalse(Vulnerability.objects.filter(open_status=True).exists())

    def test_deleted_target_added_again_gets_its_findings(self):
        with self.fake(kinds=['nuclei_targeted'], responders={'nuclei_targeted': lambda task: {'outcome': 'done', 'findings': [critical('h0.example.com')]}}):
            for attempt in (1, 2):
                scan = self.scan()
                self.hosts(scan, 1)
                self.targeted(scan, ['h0.example.com'], force=True)
                self.assertEqual(Vulnerability.objects.count(), 1, f'attempt {attempt}')
                if attempt == 1:
                    Vulnerability.objects.all().delete()
                    self.domain.delete()
                    self.domain = Domain.objects.create(name='example.com', project=self.project, insert_date=self.now)


class LeftResultTests(ResultBase):
    """``file_left``: nothing asks again, and the results still reach the store."""

    def left(self, after=timedelta(hours=2)):
        with mock.patch('django.utils.timezone.now', return_value=timezone.now() + after):
            return once_a_day.file_left()

    def test_what_a_failed_pass_left_behind_is_filed_without_another_scan(self):
        served = []

        def respond(task):
            served.append(1)
            return {'outcome': 'error', 'error': 'nuclei crashed'} if len(served) == 2 else {'outcome': 'done', 'findings': [critical('h0.example.com')]}
        scan = self.scan()
        with self.fake(kinds=['nuclei_targeted'], responders={'nuclei_targeted': respond}):
            self.targeted(scan, self.hosts(scan, 70))
        self.assertEqual(self.found(), [])
        self.assertEqual(self.left(timedelta(minutes=30)), 0)  # its own stage may still come back for it
        self.assertEqual(self.left(), 1)
        self.assertEqual(self.found(), [('h0.example.com', 4)])
        self.assertEqual(self.left(), 0)  # once

    def test_ports_are_filed_and_a_stored_result_is_left_alone(self):
        with self.fake(kinds=['nmap']):
            gen = dispatch.dispatch_many(self.project, 'nmap', [['192.0.2.10']], scan=self.scan(), stop_on_none=True)
            next(gen)
            gen.close()
            dispatch.try_nmap(self.project, self.scan(), ['192.0.2.11'], org_id=self.org.pk)
        from agentapi import sentinel_adopt
        with mock.patch('agentapi.sentinel_adopt.adopt', side_effect=sentinel_adopt.adopt) as adopt:
            self.assertEqual(self.left(), 1)
        self.assertEqual([call.args[0].ips for call in adopt.call_args_list], [['192.0.2.10']])
        self.assertEqual({ip.address: ip.ports.count() for ip in IpAddress.objects.all()}, {'192.0.2.10': 1, '192.0.2.11': 1})

    def test_results_that_cannot_be_filed_do_not_hold_back_the_others(self):
        for i in range(5):
            target = {'addresses': [f'192.0.2.{20 + i}']}
            made = once_a_day.plan(self.project, 'nmap', target)
            task = SentinelTask.objects.create(project=self.project, kind='nmap', target=target, ips=target['addresses'], status='done', finished_at=timezone.now(),
                                               result=RESPONDERS['nmap']({'target': target}))
            once_a_day.opened(task, made)
            once_a_day.ended([task.pk])
        tried = []
        with mock.patch.object(once_a_day, 'LEFT_PER_ROUND', 2), \
                mock.patch('agentapi.sentinel_adopt.adopt', side_effect=lambda task, *a: tried.append(task.ips[0]) or {'adopted': False}):
            for _ in range(3):
                self.left()
        self.assertEqual(set(tried), {f'192.0.2.{20 + i}' for i in range(5)})


class AsyncLostResultTests(ResultBase):
    """The same inside a StageRun, which is how production runs the stages."""

    def two_scans(self):
        served = []

        def respond(task):
            served.append(1)
            if len(served) == 2:
                return {'outcome': 'error', 'error': 'nuclei crashed'}
            return {'outcome': 'done', 'findings': [critical(t) for t in task['target']['targets'] if t == 'h0.example.com']}

        @stage_runs.adapter('test.results')
        def body(context):
            return self.targeted(ScanHistory.objects.get(pk=context['scan']), context['names'])
        self.addCleanup(stage_runs.ADAPTERS.pop, 'test.results')
        with self.fake(kinds=['nuclei_targeted'], responders={'nuclei_targeted': respond}, async_stages=True) as fake:
            for _ in range(2):
                scan = self.scan()
                context = {'scan': scan.pk, 'names': self.hosts(scan, 70)}
                stage_runs.run('test.results', context, first=lambda c=context: body(c), project=self.project.pk)
                fake.drain()
                self.rests_are_over()
        self.served = len(served)

    def test_a_critical_finding_survives_a_failed_chunk_when_the_stage_gave_its_worker_back(self):
        self.two_scans()
        self.assertGreaterEqual(self.served, 3)
        self.assertEqual(self.found(), [('h0.example.com', 4)])

    def test_control_async_without_the_guard(self):
        with no_guard():
            self.two_scans()
        self.assertEqual(self.found(), [('h0.example.com', 4)])


class ControlReadTests(ResultBase):
    def scans(self):
        """The catch-all control read finds no scanner in scan 1, so the chunk stays due."""
        from cveFeed import nuclei_fp
        with self.fake(kinds=['nuclei_targeted'], responders={'nuclei_targeted': {'outcome': 'done', 'findings': [critical('h0.example.com')]}}):
            for attempt in (1, 2):
                scan = self.scan()
                names = self.hosts(scan, 1)
                side = resources.ScannerUnavailable('http_probe', 'no scanner is live') if attempt == 1 else None
                with mock.patch.object(nuclei_fp.RunScreen, 'prefetch', side_effect=side):
                    self.targeted(scan, names)

    def test_a_critical_finding_is_stored_after_its_control_read_had_to_wait(self):
        self.scans()
        self.assertEqual(Vulnerability.objects.count(), 1)
        self.assertEqual(len(self.sent('nuclei_targeted')), 1)

    def test_control_read_without_the_guard(self):
        with no_guard():
            self.scans()
        self.assertEqual(Vulnerability.objects.count(), 1)


class TechnologyTests(ResultBase):
    def scans(self, count):
        """Hosts are stored once per scan, and the second of the two tasks of scan 1 fails. ``[{host: technologies}]`` per scan."""
        served = []

        def respond(task):
            served.append(1)
            return {'outcome': 'error', 'error': 'nuclei crashed'} if len(served) == 2 else RESPONDERS['nuclei_light'](task)
        rows = []
        with self.fake(kinds=['nuclei_light'], responders={'nuclei_light': respond}):
            for _ in range(count):
                scan = self.scan()
                self.hosts(scan, 40)  # 40 names and 40 addresses: two tasks
                nuclei_scan.run_light_nuclei(scan.pk, dispatch.wrap_nuclei_stream(scan, 'nuclei_light'))
                rows.append({s.name for s in Subdomain.objects.filter(scan_history=scan) if s.technologies.exists()})
                self.rests_are_over()
        return rows

    def test_a_new_scan_row_gets_the_technologies_of_a_target_answered_from_the_store(self):
        first, second = self.scans(2)
        self.assertTrue(first)
        self.assertEqual(first - second, set())

    def test_the_scan_after_the_next_does_not_bring_them_back_either(self):
        rows = self.scans(3)
        self.assertEqual([len(r) for r in rows], [40, 40, 40])  # it was 40, 16, 16


class SameWorkTests(ResultBase):
    def test_a_host_that_moved_to_another_address_is_scanned_again(self):
        with self.fake(kinds=['nuclei_light']):
            for address in ('192.0.2.10', '192.0.2.99', '192.0.2.99'):
                scan = self.scan()
                sub = Subdomain.objects.create(target_domain=self.domain, name='www.example.com', scan_history=scan)
                sub.ip_addresses.add(IpAddress.objects.get_or_create(address=address, org=self.org)[0])
                nuclei_scan.run_light_nuclei(scan.pk, dispatch.wrap_nuclei_stream(scan, 'nuclei_light'), force=True)
        sent = [t['targets'] for t in self.sent('nuclei_light')]
        self.assertEqual(sum(t.count('www.example.com') for t in sent), 2, sent)  # and once more at the address it has now is the same work

    def openvas(self, name, **task):
        made = once_a_day.plan(self.project, 'openvas', {'hosts': {'192.0.2.10': name}})
        if not made.nothing_to_send:
            row = SentinelTask.objects.create(project=self.project, kind='openvas', target=made.target, result={}, **task)
            once_a_day.opened(row, made)
            once_a_day.ended([row.pk])
            return row
        return None

    def test_another_host_on_an_address_openvas_scanned_is_other_work(self):
        done = {'status': 'done', 'finished_at': timezone.now()}
        once_a_day.confirm([(self.openvas('a.example.com', **done).pk, None)])  # imported
        self.assertIsNone(self.openvas('a.example.com', **done))
        self.assertIsNotNone(self.openvas('b.example.com', **done))

    def test_an_openvas_result_that_was_not_imported_is_asked_for_again(self):
        done = {'status': 'done', 'finished_at': timezone.now()}
        self.assertIsNotNone(self.openvas('a.example.com', **done))
        self.assertIsNotNone(self.openvas('a.example.com', **done))

    def test_two_workers_do_not_send_the_same_address_at_once(self):
        for kind, target in (('nmap', {'addresses': ['192.0.2.10']}), ('naabu', {'addresses': ['192.0.2.10']}), ('nuclei_light', {'targets': ['www.example.com']}),
                             ('openvas', {'hosts': {'192.0.2.10': 'a.example.com'}})):
            with self.subTest(kind=kind):
                made = once_a_day.plan(self.project, kind, target)
                task = SentinelTask.objects.create(project=self.project, kind=kind, target=target, status='running')
                once_a_day.opened(task, made)
                self.assertTrue(once_a_day.plan(self.project, kind, target).nothing_to_send)

    def under_way(self, project, kind, target):
        task = SentinelTask.objects.create(project=project, kind=kind, target=target, status='running')
        once_a_day.opened(task, once_a_day.plan(project, kind, target))
        return task

    def test_what_a_sibling_project_has_under_way_is_left_due_and_the_rest_is_sent(self):
        sibling = Project.objects.create(name='Twin', slug='twin', org=self.org, insert_date=self.now)
        ips = ['192.0.2.10', '192.0.2.11']
        with self.fake(kinds=['naabu', 'nmap']):
            for kind in ('naabu', 'nmap'):
                self.under_way(sibling, kind, {'addresses': ips[:1]})
            scan = self.scan()
            port_stage.discover(ips, scan, dispatch.wrap_naabu_runner(self.project, scan))
            self.assertEqual(ledger.fresh(port_stage.SERVICE, ips, self.project.pk), {ips[1]})
            self.assertFalse(ServiceRun.objects.filter(asset=ips[0]).exists())  # neither done nor failed
            with self.assertRaises(resources.ScannerUnavailable) as caught:
                dispatch.try_nmap(self.project, scan, ips, org_id=self.org.pk)
        self.assertEqual(caught.exception.done, ips[1:])
        mine = SentinelTask.objects.filter(project=self.project)
        self.assertEqual({t.kind: t.target['addresses'] for t in mine}, {'naabu': ips[1:], 'nmap': ips[1:]})

    def test_a_nuclei_target_under_way_is_left_due_and_is_not_failed(self):
        scan = self.scan()
        names = self.hosts(scan, 2)
        with self.fake(kinds=['nuclei_targeted']):
            stream = dispatch.wrap_nuclei_stream(scan, 'nuclei_targeted')
            with tempfile.NamedTemporaryFile('w', suffix='.txt') as handle:
                handle.write('\n'.join(names))
                handle.flush()
                target = {}
                with mock.patch.object(once_a_day, 'plan', side_effect=lambda p, k, t, *a, **kw: target.update(t) or once_a_day.Plan(k, t, None)):
                    list(stream(handle.name, tags=['nginx']))
                SentinelTask.objects.all().delete()
                scan2 = self.scan()
                self.hosts(scan2, 2)
                other = {**target, 'targets': names[:1]}
                made = once_a_day.plan(self.project, 'nuclei_targeted', other, scan=scan2)
                once_a_day.opened(SentinelTask.objects.create(project=self.project, kind='nuclei_targeted', target=other, status='running'), made)
                self.targeted(scan2, names)
        self.assertEqual([t['targets'] for t in self.sent('nuclei_targeted')], [names[:1], names[1:]])
        self.assertEqual(set(ServiceRun.objects.filter(service=ledger.nuclei_tag_service(['nginx'])).values_list('asset', 'status')), {(names[1], 'done')})

    def test_the_sibling_project_gets_the_service_features_of_a_shared_scan(self):
        sibling = Project.objects.create(name='Twin', slug='twin', org=self.org, insert_date=self.now)
        other = Domain.objects.create(name='example.net', project=sibling, insert_date=self.now)
        scans = [self.scan(), ScanHistory.objects.create(domain=other, scan_type=self.engine, start_scan_date=self.now, scan_status=1)]
        got, real = [], dispatch._store_nmap_features
        with self.fake(kinds=['nmap']), mock.patch('cveFeed.address_features.store_fingerprint', side_effect=lambda pid, *a, **k: got.append(pid)), \
                mock.patch('agentapi.sentinel_dispatch._store_nmap_features',
                           side_effect=lambda p, r, a: real(p, {**dict(r), 'service_features': [{'host': '192.0.2.10'}]}, a)):
            for scan in scans:
                dispatch.try_nmap(scan.domain.project, scan, ['192.0.2.10'], org_id=self.org.pk)
        self.assertEqual(got, [self.project.pk, sibling.pk])
        self.assertEqual(len(self.sent('nmap')), 1)

    def test_a_new_cves_template_runs_once_on_a_host_already_tested_today(self):
        def ask(sha):
            target = {'mode': 'test', 'template_path': 'x.yaml', 'template_sha256': sha, 'targets': ['www.example.com']}
            made = once_a_day.plan(self.project, 'nuclei_validate', target)
            if made.nothing_to_send:
                return False
            task = SentinelTask.objects.create(project=self.project, kind='nuclei_validate', target=target, status='done', finished_at=timezone.now(), result={'outcomes': []})
            once_a_day.opened(task, made)
            once_a_day.ended([task.pk])
            return True
        self.assertEqual([ask('a' * 64), ask('b' * 64), ask('b' * 64), ask('a' * 64)], [True, True, False, False])

    def test_signed_in_internal_and_other_tags_are_other_work(self):
        base = {'targets': ['www.example.com'], 'tags': ['nginx'], 'severities': ['high'], 'template_policy': {'rev': 'ro'}}
        keys = {(once_a_day.owner_of(self.project, 'nuclei_targeted', internal), once_a_day.scope_of('nuclei_targeted', {**base, **more}, secret))
                for internal, more, secret in ((False, {}, None), (True, {}, None), (False, {}, 'authcred:1'), (False, {'tags': ['apache']}, None),
                                               (False, {'severities': ['low']}, None), (False, {'template_policy': {'rev': 'all'}}, None), (False, {'network_detection': True}, None))}
        self.assertEqual(len(keys), 7)


class FailureTests(ResultBase):
    def validate(self, error):
        target = {'mode': 'test', 'template': 'id: x\n', 'template_sha256': 'a' * 64, 'targets': ['www.example.com']}
        made = once_a_day.plan(self.project, 'nuclei_validate', target)
        if made.nothing_to_send:
            return False
        task = SentinelTask.objects.create(project=self.project, kind='nuclei_validate', target=target, status='done', finished_at=timezone.now(),
                                           result={'outcomes': [{'host': 'www.example.com', 'vulnerable': False, 'output': '', 'error': error}]})
        once_a_day.opened(task, made)
        once_a_day.ended([task.pk])
        return True

    def test_a_new_cve_check_that_could_not_reach_the_host_is_tried_again_the_same_day(self):
        self.assertTrue(self.validate('connection timed out'))
        self.assertTrue(self.validate(''))  # asked again at once, and this time it was answered
        self.assertFalse(self.validate(''))

    def test_a_host_that_stays_down_is_not_asked_all_day_long(self):
        self.assertEqual([self.validate('connection timed out') for _ in range(5)], [True, True, False, False, False])
        row = ScannerWork.objects.get()
        self.assertAlmostEqual((row.retry_at - timezone.now()).total_seconds(), once_a_day.LATER.total_seconds(), delta=60)
        ScannerWork.objects.update(retry_at=timezone.now())
        self.assertTrue(self.validate('connection timed out'))
        row.refresh_from_db()
        self.assertAlmostEqual((row.retry_at - timezone.now()).total_seconds(), 2 * once_a_day.LATER.total_seconds(), delta=60)

    def test_an_address_nmap_gave_up_on_is_tried_again_the_same_day(self):
        gave_up = {'nmap': lambda task: {'outcome': 'done', 'hosts': [{'ip': ip, 'os_guess': '', 'ports': [], 'timed_out': True} for ip in task['target']['addresses']]}}
        with self.fake(kinds=['nmap'], responders=gave_up):
            for _ in range(2):
                with contextlib.suppress(resources.ScannerUnavailable):
                    dispatch.try_nmap(self.project, self.scan(), ['192.0.2.10'], org_id=self.org.pk)
        self.assertEqual(len(self.sent('nmap')), 2)

    def test_what_each_scanner_did_not_settle(self):
        def missed(kind, target, result):
            return once_a_day._not_settled(SentinelTask(kind=kind, target=target, result=result))
        hosts = {'targets': ['a.example.com', 'b.example.com']}
        gave_up = '<nmaprun><host starttime="1" timedout="true"><address addr="192.0.2.10"/></host></nmaprun>'
        self.assertEqual(missed('nuclei_targeted', hosts, {'findings': [], 'unreachable': ['a.example.com']}), {'a.example.com'})
        self.assertEqual(missed('nuclei_targeted', hosts, {'findings': []}), set())
        self.assertEqual(missed('naabu', {'addresses': ['192.0.2.10']}, {'ports': {}, 'incomplete': True, 'unfinished': ['192.0.2.10']}), {'192.0.2.10'})
        self.assertEqual(missed('nmap', {'addresses': ['192.0.2.10', '192.0.2.11']}, {'hosts': [{'ip': '192.0.2.11'}]}), {'192.0.2.10'})
        for kind in ('nmap_full', 'nmap_udp', 'nmap_verify'):
            self.assertIs(missed(kind, {}, {'xml': gave_up}), once_a_day.ALL)
            self.assertEqual(missed(kind, {}, {'xml': gave_up.replace('timedout="true"', '')}), set())
        self.assertIs(missed('testssl', {}, {'items': [{'id': 'scanProblem', 'finding': 'x'}]}), once_a_day.ALL)
        self.assertIs(missed('node2shell', {}, {'vulnerable': None}), once_a_day.ALL)
        self.assertEqual(missed('node2shell', {}, {'vulnerable': False}), set())

    def rested(self):
        """An address nobody took for a night: a 12 hour rest, an hour of it gone."""
        target = {'addresses': ['192.0.2.10']}
        key = once_a_day._key(once_a_day.owner_of(self.project, 'nmap'), 'nmap', once_a_day.scope_of('nmap', target), '192.0.2.10')
        return ScannerWork.objects.create(key=key, kind='nmap', unit='192.0.2.10', misses=7, retry_at=timezone.now() + timedelta(hours=11))

    def test_work_waits_no_longer_than_the_sentinel_is_away(self):
        self.rested()
        with self.fake(kinds=['nmap']):
            dispatch.try_nmap(self.project, self.scan(), ['192.0.2.10'], org_id=self.org.pk)
        self.assertEqual(len(self.sent('nmap')), 1)

    def test_work_a_sentinel_had_and_failed_keeps_its_rest(self):
        ScannerWork.objects.filter(pk=self.rested().pk).update(broke=True)
        with self.fake(kinds=['nmap']), self.assertRaises(resources.ScannerUnavailable):
            dispatch.try_nmap(self.project, self.scan(), ['192.0.2.10'], org_id=self.org.pk)
        self.assertEqual(self.sent('nmap'), [])

    def test_a_deleted_or_expired_task_never_holds_a_unit_for_ever(self):
        target = dispatch.nmap_verify_target('192.0.2.10', [443], version_all=True)
        for how in ('delete', 'expire'):
            ScannerWork.objects.all().delete()
            made = once_a_day.plan(self.project, 'nmap_verify', target)
            task = SentinelTask.objects.create(project=self.project, kind='nmap_verify', target=target, status='running')
            once_a_day.opened(task, made)
            self.assertTrue(once_a_day.plan(self.project, 'nmap_verify', target).held)
            if how == 'delete':
                task.delete()
            else:
                SentinelTask.objects.filter(pk=task.pk).update(status='expired')
            self.assertFalse(once_a_day.plan(self.project, 'nmap_verify', target).nothing_to_send, how)


class DueHostTests(ResultBase):
    def rest_of_the_project(self, gone):
        cache.set(f'{host_assessment.HOLD_KEY}{self.project.pk}', {'seconds': 6 * 3600, 'until': timezone.now() + timedelta(hours=6) - gone}, 12 * 3600)

    def feed(self, **fake):
        scan = self.scan()
        self.hosts(scan, 1)
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=2)
        with self.fake(kinds=['dns_resolve', 'nmap'], **fake), mock.patch('cveFeed.tasks.assess_host.apply_async') as one, \
                mock.patch('cveFeed.tasks.assess_hosts.apply_async') as many:
            one.return_value.id = many.return_value.id = 'x'
            coverage_topup.feed_sentinels()
        return HostAssessment.objects.count()

    def test_a_new_host_is_assessed_when_a_sentinel_is_back(self):
        self.rest_of_the_project(timedelta(minutes=10))
        self.assertEqual(self.feed(), 1)

    def test_the_first_ten_minutes_of_the_rest_stand(self):
        self.rest_of_the_project(timedelta(minutes=5))
        self.assertEqual(self.feed(), 0)

    def rounds(self, refused, hosts=6, minutes=5):
        scan = self.scan()
        names = self.hosts(scan, hosts)
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=2)

        def admit(project, sub, *a, **k):
            if sub.name in names[:refused]:
                raise ValueError('host is not scanned: the program does not list it')
            return sub.target_domain, sub.name
        with self.fake(kinds=['nmap'], max_concurrent=1), mock.patch('cveFeed.host_assessment._admit', side_effect=admit) as asked, \
                mock.patch('cveFeed.host_assessment.caps', return_value=(1, 1)), mock.patch('cveFeed.host_assessment.batch_size_for', return_value=2), \
                mock.patch('cveFeed.tasks.assess_host.apply_async') as one, mock.patch('cveFeed.tasks.assess_hosts.apply_async') as many:
            one.return_value.id = many.return_value.id = 'x'
            for minute in range(minutes):
                self.sweep(timezone.now() + timedelta(minutes=minute))
        self.asked = asked.call_count
        return HostAssessment.objects.count()

    def sweep(self, now):
        coverage_topup.assess_due(now)

    def test_control_nothing_refused(self):
        self.assertGreater(self.rounds(0), 0)

    def test_control_one_refused(self):
        self.assertGreater(self.rounds(1), 0)

    def test_three_refused(self):
        self.assertGreater(self.rounds(3), 0)

    def test_many_refused_hosts_do_not_even_cost_the_others_a_minute(self):
        self.assertGreater(self.rounds(40, hosts=45, minutes=1), 0)

    def test_refused_hosts_are_not_asked_about_every_minute(self):
        self.assertEqual(self.rounds(6, minutes=5), 0)
        self.assertEqual(self.asked, 6)


class FirstPassTests(DueHostTests):
    """The same for the hosts that miss a first pass (``top_up``)."""

    def sweep(self, now):
        coverage_topup.top_up(now)


class PersonTests(ResultBase):
    def test_a_persons_rescan_that_waited_for_a_scanner_is_still_the_persons_when_it_is_tried_again(self):
        from cveFeed import scanner_wait
        from cveFeed.models import DeferredRetest
        from cveFeed.tasks import retest_hosts
        asked = []

        def pipeline(*args, **kw):
            asked.append((kw.get('by_person'), kw.get('initiated_by_id')))
            return {'status': 2}
        tagged = {'tasks': ['host_pipeline', once_a_day.PERSON_TASK]}
        for scan in (self.scan(person=self.user, tasks=['host_pipeline']), self.scan(**tagged), self.scan(tasks=['host_pipeline'])):
            DeferredRetest.objects.all().delete()
            scanner_wait.queue(scan.pk, {'nuclei_light'}, ['h0.example.com'])
            DeferredRetest.objects.update(status='queued')
            with mock.patch('cveFeed.discovery.run_host_pipeline', side_effect=pipeline):
                retest_hosts.apply(args=[self.domain.pk, ['h0.example.com'], scan.pk, [DeferredRetest.objects.get().pk]])
        self.assertEqual(asked, [(True, self.user.pk), (True, None), (False, None)])

    def test_every_entry_point_of_a_person_is_marked(self):
        from cveFeed.discovery import run_host_pipeline
        self.assertTrue(once_a_day.asked_by_person(self.scan(person=self.user)))
        self.assertTrue(once_a_day.asked_by_person(self.scan(tasks=[once_a_day.PERSON_TASK])))
        seen = []

        def stages(scan_id, *a, **k):
            seen.append(once_a_day.asked_by_person(ScanHistory.objects.get(pk=scan_id)))
            return {'status': 2}
        with mock.patch('cveFeed.discovery._run_stages', side_effect=stages):
            for by_person in (True, False):
                run_host_pipeline(self.domain.pk, ['h1.example.com'], resolver=lambda names: {(n, '192.0.2.11') for n in names}, by_person=by_person)
        self.assertEqual(seen, [True, False])

    def finding(self):
        from cveFeed import triage
        scan = self.scan()
        self.hosts(scan, 1)
        vuln = Vulnerability.objects.create(target_domain=self.domain, scan_history=scan, subdomain=Subdomain.objects.get(scan_history=scan), name='x', severity=3,
                                            source='nuclei', open_status=True, http_url='https://h0.example.com/')
        return triage.track([vuln])[0][0]

    def review_step(self, agent=False, start='_start_revalidate'):
        """``host_actions`` starts a validation the way POST start_host_review_step does. Returns its row."""
        from cveFeed import host_actions
        from cveFeed.models import AutomaticValidation
        AutomaticValidation.objects.all().delete()
        row = self.finding()

        class Ctx:
            project, by, now = self.project, self.user, timezone.now()

            def row_for(self, target):
                return row

            def check_not_excluded(self):
                return None
        Ctx.agent = agent
        with mock.patch('cveFeed.hot_validation.manual_eligible', return_value=True), mock.patch('cveFeed.hot_validation.tier_for', return_value='fire'), \
                mock.patch('cveFeed.tasks.automatic_validate_finding.apply_async'):
            getattr(host_actions, start)(Ctx(), {})
        return AutomaticValidation.objects.get()

    def test_a_validation_a_person_starts_from_the_host_review_is_a_persons(self):
        from cveFeed.validation_authority import by_person
        for start in ('_start_revalidate', '_start_validate'):
            with self.subTest(start=start):
                job = self.review_step(start=start)
                self.assertEqual((job.source, job.requested_by_id, by_person(job)), ('host_review', self.user.pk, True))
                job = self.review_step(agent=True, start=start)  # an API key gets no person's authority
                self.assertEqual((job.source, job.requested_by_id, by_person(job)), ('host_review', None, False))


class RetestTests(ResultBase):
    STAGES = ('ssh_scan', 'secrets_scan', 'java_runtime', 'version_sources', 'probes', 'network_detection', 'waf_fingerprint', 'node2shell_scan')

    def forced(self, **kw):
        """Which stages ignore their weekly window in this run."""
        from cveFeed import discovery
        forced = {}
        scan = self.scan()
        self.hosts(scan, 1)

        def note(name):
            return lambda *args, **kwargs: forced.__setitem__(name, bool(kwargs.get('force'))) or {}
        with contextlib.ExitStack() as stack:
            for name in self.STAGES:
                stack.enter_context(mock.patch(f'cveFeed.{name}.run_for_scan', side_effect=note(name)))
            stack.enter_context(mock.patch('cveFeed.wpscan_scan.run_wpscan', side_effect=note('wpscan_scan')))
            stack.enter_context(mock.patch('cveFeed.rdp_shot.run_for_scan', side_effect=note('rdp_shot')))
            for name in ('network_detection.has_work', 'waf_fingerprint.enabled', 'waf_fingerprint.web_sites', 'node2shell_scan.enabled', 'node2shell_scan.node_sites',
                         'rdp_shot.rdp_candidates'):
                stack.enter_context(mock.patch(f'cveFeed.{name}', return_value=True))
            stack.enter_context(mock.patch('agentapi.sentinel_dispatch.wrap_nuclei_stream'))
            for name in ('triage.run_for_scan', 'route_auth.run_route_auth', 'hygiene.run_hygiene', 'web_shot.queue_for_scan', 'port_stage.run_for_scan',
                         'db_exposure.run_db_exposure_checks', 'nuclei_scan.run_light_nuclei', 'nuclei_scan.run_targeted_nuclei'):
                stack.enter_context(mock.patch(f'cveFeed.{name}', return_value={}))
            discovery._run_stages(scan.pk, {}, **kw)
        return forced

    def test_a_retest_of_a_changed_host_reads_it_again_even_inside_the_weekly_windows(self):
        stages = (*self.STAGES, 'wpscan_scan', 'rdp_shot')
        self.assertEqual(self.forced(retest=True), dict.fromkeys(stages, True))
        self.assertEqual(self.forced(), dict.fromkeys(stages, False))

    def test_a_retest_does_not_send_a_scanner_the_guard_knows_a_second_time_in_a_day(self):
        from cveFeed import waf_fingerprint
        scan = self.scan()
        self.hosts(scan, 1)
        site = [(Subdomain.objects.get(scan_history=scan), 'https://h0.example.com/')]
        with self.fake(kinds=['waf'], responders={'waf': {'outcome': 'done', 'generic': False, 'products': []}}), \
                mock.patch('cveFeed.waf_fingerprint.web_sites', return_value=site):
            for _ in range(3):
                waf_fingerprint.run_for_scan(scan.pk, force=True)
        self.assertEqual(len(self.sent('waf')), 1)


class FeedTests(ResultBase):
    def lines(self):
        return list(AgentActivity.objects.order_by('id').values_list('message', flat=True))

    def test_a_port_that_was_not_fully_checked_is_not_folded_away_as_waiting(self):
        for i in range(3):
            activity.log('run_check', f'Nuclei did not fully check 1 port(s): h{i}.example.com:22 (result cut: findings dropped above the cap). They stay due and are '
                         'scanned again on the next run.', project=self.project, scan_id=i)
        self.assertTrue(all(any(f'h{i}.example.com' in line for line in self.lines()) for i in range(3)), self.lines())

    def test_a_single_port_result_that_contains_the_words_is_not_folded(self):
        for n in range(2):
            activity.log('run_check', f'Nuclei focused pass skipped for h{n}.example.com: it asked only for checks that send credentials (default-login), which an '
                         'administrator has not allowed', project=self.project)
            activity.log('run_check', f'Automatic validation #{n} skipped: out of scope', project=self.project)
        self.assertEqual(len(self.lines()), 4, self.lines())

    def test_the_result_of_a_partly_waiting_pass_keeps_its_line(self):
        activity.log('run_check', '3 sites scanned, 2 findings; 2 wait for a scanner', project=self.project)
        activity.log('run_check', '4 sites scanned, 5 findings; 2 wait for a scanner', project=self.project)
        for found in (2, 3):
            activity.log('run_check', f'Database exposure check for example.com is waiting: no scanner could take this work (db_probe): {found} of 5 service(s) open '
                         'with no authentication so far; the rest is checked on the next scan', project=self.project)
        self.assertEqual(len(self.lines()), 4)

    def test_each_waiting_stage_keeps_one_line_that_names_its_scanner(self):
        for i in range(3):
            for stage, kind in (('Nuclei technology pass', 'nuclei_light'), ('WordPress scan', 'wpscan')):
                activity.log('run_check', f'{stage} for h{i}.example.com is waiting: no scanner could take this work ({kind}); the targets stay due until one can',
                             project=self.project, scan_id=i)
        lines = self.lines()
        self.assertEqual(len(lines), 2, lines)
        self.assertTrue(lines[0].startswith('3 ') and '(nuclei_light)' in lines[0], lines)
        self.assertTrue(lines[1].startswith('3 ') and '(wpscan)' in lines[1], lines)


class CostTests(ResultBase):
    def test_the_guard_costs_the_same_few_queries_for_64_and_for_5000_targets(self):
        asked = {}
        for size in (64, 5000):
            ScannerWork.objects.all().delete()
            target = {'targets': [f'h{i}.example.com' for i in range(size)], 'tags': ['nginx']}
            with CaptureQueriesContext(connection) as queries:
                made = once_a_day.plan(self.project, 'nuclei_targeted', target)
                task = SentinelTask.objects.create(project=self.project, kind='nuclei_targeted', target=target, status='running')
                once_a_day.opened(task, made)
                SentinelTask.objects.filter(pk=task.pk).update(status='done', finished_at=timezone.now(), result={})
                once_a_day.ended([task.pk])
                again = once_a_day.plan(self.project, 'nuclei_targeted', target)
            self.assertTrue(again.nothing_to_send)
            asked[size] = len([q for q in queries.captured_queries if 'SAVEPOINT' not in q['sql']])
        self.assertEqual(asked[64], asked[5000])
        self.assertLess(asked[64], 15)
