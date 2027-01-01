"""Every automatic scanner touches a host at most once in 24 hours, and only for a reason (agentapi.once_a_day, cveFeed.coverage_topup, cveFeed.activity).

``agentapi.once_a_day`` is imported inside the tests that need its names, so that the behaviour tests can be run against the code from before it existed."""
import os
from collections import defaultdict
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi import sentinel_dispatch as dispatch
from agentapi.models import SentinelTask
from cveFeed import activity, coverage_topup, host_assessment, ledger
from cveFeed.models import AgentActivity, HostAssessment, ServiceRun
from cvengine import resources
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import IpAddress, ScanHistory, Subdomain
from targetApp.models import Domain
from tests.fake_scanner import FakeScanner

SCANNERS = ('nmap', 'naabu', 'nmap_full', 'nmap_udp', 'nmap_verify', 'nuclei_light', 'nuclei_targeted', 'nuclei_deep', 'openvas', 'wpscan', 'testssl')
XML = ('<?xml version="1.0"?><nmaprun scanner="nmap" version="7.95"><host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports>{ports}</ports></host>'
       '<runstats><finished exit="success"/></runstats></nmaprun>')
PORT = ('<port protocol="tcp" portid="{n}"><state state="open"/><service name="https" product="nginx" version="1.25.3" method="probed" conf="10"/></port>')


def open_port(number):
    return {'number': number, 'protocol': 'tcp', 'state': 'open', 'service_name': 'https', 'product': 'nginx', 'version': '1.25.3', 'method': 'probed'}


RESPONDERS = {
    'nmap': lambda task: {'outcome': 'done', 'hosts': [{'ip': ip, 'os_guess': '', 'ports': [open_port(443)]} for ip in task['target']['addresses']]},
    'naabu': lambda task: {'outcome': 'done', 'ports': {ip: [443] for ip in task['target']['addresses']}},
    'nmap_verify': lambda task: {'outcome': 'done', 'xml': XML.format(ip=task['target']['address'], ports=''.join(PORT.format(n=n) for n in task['target']['ports']))},
    'nmap_full': lambda task: {'outcome': 'done', 'xml': XML.format(ip=task['target']['address'], ports=PORT.format(n=443))},
    'nuclei_light': lambda task: {'outcome': 'done', 'findings': [{'template_id': 'tech-detect', 'name': 'Tech detect', 'severity': 'info', 'host': t,
                                                                   'matched_at': f'https://{t}/', 'matcher_name': 'nginx'} for t in task['target']['targets']]},
    'nuclei_targeted': lambda task: {'outcome': 'done', 'findings': []},
    'dns_resolve': lambda task: {'outcome': 'done', 'resolved': {n: [address_of(n)] for n in task['target']['names']}, 'errors': {}, 'refused': []},
}


def address_of(name):
    return f'192.0.2.{10 + int("".join(c for c in name.split(".")[0] if c.isdigit()) or 0)}'


class Base(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.now = timezone.now()
        self.org = Org.objects.create(name='Once', slug='once')
        self.project = Project.objects.create(name='Once', slug='once', org=self.org, insert_date=self.now)
        self.domain = Domain.objects.create(name='example.com', project=self.project, insert_date=self.now)
        self.engine = EngineType.objects.create(engine_name='once', yaml_configuration='x', default_engine=True)
        self.user = User.objects.create_user('once-person', password='x')
        for target, value in (('cveFeed.scan_control.pause_requested', False), ('cvengine.resources.global_pause_requested', False),
                              ('targetApp.target_types.is_scannable_ip', True), ('cveFeed.hosting.shared_by_address', {})):  # 192.0.2.0/24 stands in for public addresses
            self.start(mock.patch(target, return_value=value))
        self.start(mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda hosts, **kw: list(hosts)))
        self.start(mock.patch('agentapi.agent_broker._limit'))  # the claims of two simulated days are made in seconds
        self.start(mock.patch('agentapi.sentinel_broker._limit'))

    def start(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def scan(self, person=None, **kw):
        return ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=1, initiated_by=person, **kw)

    def fake(self, **kw):
        kw.setdefault('responders', RESPONDERS)
        kw.setdefault('safe_tools', True)  # the kinds with a risky part (WPScan, SSH, OpenVAS, UDP) are among those these tests run
        return FakeScanner(**kw)

    def sent(self, kind):
        return [t for t in SentinelTask.objects.filter(kind=kind).order_by('id').values_list('target', flat=True)]

    def a_day_later(self):
        """The finished work of this test is a day old now."""
        from agentapi.models import ScannerWork
        ScannerWork.objects.update(finished_at=timezone.now() - timedelta(hours=24, minutes=1))


class GuardTests(Base):
    def verify(self, ports=(443,), scan=None, **kw):
        return dispatch.try_nmap_verify(self.project, dispatch.nmap_verify_target('192.0.2.10', ports, **{'version_all': True, 'host_timeout': 90, **kw}), scan=scan)

    def ports(self, hosts):
        return sorted(p['number'] for h in hosts for p in h['ports'])

    def test_the_same_address_and_port_is_read_once_a_day_and_every_caller_gets_the_answer(self):
        with self.fake(kinds=['nmap_verify']):
            first = self.verify()
            again = [self.verify(host_timeout=60) for _ in range(5)]  # a time limit does not make it other work
        self.assertEqual(len(self.sent('nmap_verify')), 1)
        self.assertEqual(self.ports(first), [443])
        self.assertTrue(all(hosts == first for hosts in again))

    def test_it_is_sent_again_after_a_day(self):
        with self.fake(kinds=['nmap_verify']):
            self.verify()
            self.a_day_later()
            self.verify()
        self.assertEqual(len(self.sent('nmap_verify')), 2)

    def test_other_ports_and_other_scripts_are_other_work_and_a_port_already_read_is_left_out(self):
        with self.fake(kinds=['nmap_verify']):
            self.verify([443])
            both = self.verify([443, 8443])
            self.verify([443], scripts=['http-title'])
        self.assertEqual([t['ports'] for t in self.sent('nmap_verify')], [[443], [8443], [443]])
        self.assertEqual(self.ports(both), [443, 8443])  # one record: the port of this morning and the one read now

    def test_a_person_always_gets_a_new_run_and_it_counts_for_the_automatic_ones_after_it(self):
        from agentapi import once_a_day
        with self.fake(kinds=['nmap_verify']):
            self.verify()
            with once_a_day.person():  # Validate now, Retest
                self.verify()
            self.verify(scan=self.scan(person=self.user))  # Rescan host, a scan a person started
            self.assertEqual(len(self.sent('nmap_verify')), 3)
            self.verify()
        self.assertEqual(len(self.sent('nmap_verify')), 3)

    def test_a_validation_a_person_asked_for_is_a_persons_work_and_an_automatic_one_is_not(self):
        """The real ``run_validation`` over a finding whose check reads a port through a Sentinel, and the real task of a host review step."""
        from cveFeed import tasks, triage, validation
        from cveFeed.models import AutomaticValidation
        from startScan.models import Vulnerability
        scan = self.scan()
        sub = Subdomain.objects.create(target_domain=self.domain, name='www.example.com', scan_history=scan)
        row = triage.track([Vulnerability.objects.create(target_domain=self.domain, scan_history=scan, subdomain=sub, name='x', severity=3, source='nuclei',
                                                         open_status=True, http_url='https://www.example.com/')])[0][0]
        asked = []
        with self.fake(kinds=['nmap_verify']), mock.patch.object(validation, 'PLANNED_KINDS', (row.kind,)), \
                mock.patch.object(validation, '_read_finding', side_effect=lambda finding, unattended: asked.append(unattended) or (self.verify() and (None, None))):
            sent = []
            for unattended in (True, True, False, True):
                validation.run_validation(self.project.pk, [row.pk], unattended=unattended)
                sent.append(len(self.sent('nmap_verify')))
            self.assertEqual(sent, [1, 1, 2, 2])  # only the person's request is sent again on the same day
            for person, more in ((None, 0), (self.user, 1)):  # a step of the host review: started by the review itself, and by a person
                row.refresh_from_db()
                job = AutomaticValidation.objects.create(triage=row, project=self.project, signature=row.signature, source='host_review', requested_by=person)
                before = len(self.sent('nmap_verify'))
                with mock.patch('cveFeed.validation_authority.require_authority'), mock.patch('cveFeed.hot_validation.manual_eligible', return_value=True):
                    out = tasks.automatic_validate_finding(job.pk)
                self.assertEqual(asked[-1], person is None, out)
                self.assertEqual(len(self.sent('nmap_verify')) - before, more)
        self.assertEqual(asked, [True, True, False, True, True, False])  # each of them did reach the check

    def test_a_chunk_loses_the_addresses_done_today_and_the_stage_still_covers_them_all(self):
        with self.fake(kinds=['nmap']):
            dispatch.try_nmap(self.project, self.scan(), ['192.0.2.10', '192.0.2.11'])
            dispatch.try_nmap(self.project, self.scan(), ['192.0.2.11', '192.0.2.12'])  # raises when an address is not covered
            dispatch.try_nmap(self.project, self.scan(), ['192.0.2.10', '192.0.2.12'])
        self.assertEqual([t['addresses'] for t in self.sent('nmap')], [['192.0.2.10', '192.0.2.11'], ['192.0.2.12']])

    def test_two_projects_of_one_organization_share_the_scan_of_an_address_and_another_organization_does_not(self):
        sibling = Project.objects.create(name='Twin', slug='twin', org=self.org, insert_date=self.now)
        stranger = Project.objects.create(name='Other', slug='other', org=Org.objects.create(name='O2', slug='o2'), insert_date=self.now)
        with self.fake(kinds=['nmap']):
            for project in (self.project, sibling, stranger):
                dispatch.try_nmap(project, None, ['192.0.2.10'])
        self.assertEqual(list(SentinelTask.objects.order_by('id').values_list('project_id', flat=True)), [self.project.pk, stranger.pk])

    def nuclei(self, targets, tags=(), kind='nuclei_targeted'):
        import tempfile
        with tempfile.NamedTemporaryFile('w', suffix='.txt') as handle:
            handle.write('\n'.join(targets))
            handle.flush()
            stream = dispatch.wrap_nuclei_stream(self.scan(), kind)
            return list(stream(handle.name, tags=list(tags))), stream

    def test_a_nuclei_pass_is_the_same_work_only_with_the_same_tags(self):
        with self.fake(kinds=['nuclei_targeted', 'nuclei_light']):
            self.nuclei(['www.example.com'], ['nginx'])
            self.nuclei(['www.example.com', 'api.example.com'], ['nginx'])
            self.nuclei(['www.example.com'], ['cve-2026-0001'])  # a check for another CVE runs on a host scanned today, once
            self.nuclei(['www.example.com'], ['cve-2026-0001'])
            found, _ = self.nuclei(['www.example.com'], kind='nuclei_light')
            again, stream = self.nuclei(['www.example.com'], kind='nuclei_light')
        self.assertEqual([(t['targets'], t['tags']) for t in self.sent('nuclei_targeted')],
                         [(['www.example.com'], ['nginx']), (['api.example.com'], ['nginx']), (['www.example.com'], ['cve-2026-0001'])])
        self.assertEqual(len(self.sent('nuclei_light')), 1)
        # covered by the stored result; the technologies are handed over again, because every scan has host rows of its own that need them
        self.assertEqual((len(found), again, stream.unreached, stream.not_checked), (1, found, set(), []))

    def test_a_finding_is_handed_over_until_its_stage_has_stored_it_and_not_after(self):
        hit = {'template_id': 'CVE-2026-9999', 'name': 'x', 'severity': 'critical', 'host': 'www.example.com', 'matched_at': 'https://www.example.com/'}
        with self.fake(kinds=['nuclei_targeted'], responders={'nuclei_targeted': {'outcome': 'done', 'findings': [hit]}}):
            first, _ = self.nuclei(['www.example.com'], ['nginx'])
            again, stream = self.nuclei(['www.example.com'], ['nginx'])  # nobody said the first one was stored
            stream.stored()
            after, last = self.nuclei(['www.example.com'], ['nginx'])
        self.assertEqual((len(first), again, after), (1, first, []))
        self.assertEqual((stream.known, last.known), (set(), {'www.example.com'}))
        self.assertEqual(len(self.sent('nuclei_targeted')), 1)

    def test_a_target_not_reached_today_is_not_read_as_scanned_clean_by_the_next_caller(self):
        down = {'nuclei_targeted': {'outcome': 'done', 'findings': [], 'unreachable': ['www.example.com']}}
        with self.fake(kinds=['nuclei_targeted'], responders=down):
            seen = [self.nuclei(['www.example.com'], ['nginx'])[1].unreached for _ in range(4)]
        self.assertEqual(seen, [{'www.example.com'}] * 4)
        self.assertEqual(len(self.sent('nuclei_targeted')), 2)  # tried once more the same day, then it rests and the stored answer (not reached) stands

    def test_work_nobody_took_rests_and_the_rest_doubles(self):
        from agentapi import once_a_day
        from agentapi.models import ScannerWork
        with self.fake(kinds=['nmap_verify'], mode='idle') as fake:
            for _ in range(3):
                with self.assertRaises(resources.ScannerUnavailable) as caught:
                    self.verify()
            self.assertEqual(len(self.sent('nmap_verify')), 1)  # not sent again at once
            self.assertTrue(caught.exception.waiting)  # back-pressure for the caller, not a failure
            row = ScannerWork.objects.get()
            self.assertEqual((row.misses, row.open_task), (1, None))
            ScannerWork.objects.update(retry_at=timezone.now())
            with self.assertRaises(resources.ScannerUnavailable):
                self.verify()
            row.refresh_from_db()
            self.assertEqual((len(self.sent('nmap_verify')), row.misses), (2, 2))
            self.assertAlmostEqual((row.retry_at - timezone.now()).total_seconds(), 2 * once_a_day.REST.total_seconds(), delta=60)
            with once_a_day.person():  # a person does not wait for the rest
                fake.set_mode('ok')
                self.assertEqual(self.ports(self.verify()), [443])
            row.refresh_from_db()
            self.assertEqual((row.misses, row.retry_at), (0, None))

    def test_the_same_check_under_way_is_not_started_a_second_time(self):
        from agentapi import once_a_day
        target = dispatch.nmap_verify_target('192.0.2.10', [443], version_all=True)
        with self.fake(kinds=['nmap_verify']):
            made = once_a_day.plan(self.project, 'nmap_verify', target)
            running = SentinelTask.objects.create(project=self.project, kind='nmap_verify', target=target, status='running')
            once_a_day.opened(running, made)
            with self.assertRaises(resources.ScannerUnavailable):
                self.verify()
            self.assertEqual(SentinelTask.objects.count(), 1)
            SentinelTask.objects.filter(pk=running.pk).update(status='expired')
            once_a_day.dropped(running.pk)  # its stage was stopped: the work is free again at once
            self.assertEqual(self.ports(self.verify()), [443])

    def test_the_guard_reads_its_rows_by_key_and_the_task_table_only_by_primary_key(self):
        from agentapi import once_a_day
        with self.fake(kinds=['nmap']):
            dispatch.try_nmap(self.project, None, ['192.0.2.10', '192.0.2.11'])
        with CaptureQueriesContext(connection) as asked:
            made = once_a_day.plan(self.project, 'nmap', {'addresses': ['192.0.2.10', '192.0.2.11']}, ips=['192.0.2.10', '192.0.2.11'])
            self.assertTrue(made.nothing_to_send)
            once_a_day.stored(made.reused)
        selects = [q['sql'] for q in asked.captured_queries if q['sql'].startswith('SELECT')]
        self.assertEqual(len(selects), 2)
        self.assertIn('"agentapi_scannerwork"."key" IN', selects[0])
        self.assertIn('"agentapi_sentineltask"."id" IN', selects[1])

    def test_a_guard_that_cannot_read_its_rows_sends_the_work(self):
        with self.fake(kinds=['nmap_verify']), mock.patch('agentapi.once_a_day._decide', side_effect=RuntimeError('no table')), self.assertLogs('agentapi.once_a_day'):
            self.assertEqual(self.ports(self.verify()), [443])

    def test_the_guard_answers_inside_a_stage_that_gave_its_worker_back(self):
        from agentapi import stage_runs
        done = []

        @stage_runs.adapter('test.once')
        def body(context):
            done.append(dispatch.try_nmap(self.project, None, context['ips']))
            return {'status': 'ok'}
        self.addCleanup(stage_runs.ADAPTERS.pop, 'test.once')
        with self.fake(kinds=['nmap'], async_stages=True) as fake:
            for ips in (['192.0.2.10'], ['192.0.2.10', '192.0.2.11'], ['192.0.2.10', '192.0.2.11']):
                context = {'ips': ips}
                stage_runs.run('test.once', context, first=lambda c=context: body(c), project=self.project.pk)
                fake.drain()
        self.assertEqual([t['addresses'] for t in self.sent('nmap')], [['192.0.2.10'], ['192.0.2.11']])
        self.assertEqual(len(done), 3)


    def test_a_unit_too_long_to_keep_is_sent_and_not_remembered(self):
        from agentapi import once_a_day
        made = once_a_day.plan(self.project, 'wpscan', {'url': 'https://www.example.com/' + 'a' * 1200})
        self.assertEqual((made.nothing_to_send, made.rows), (False, []))


class AssessmentTests(Base):
    def host(self, name='h1'):
        sub = Subdomain.objects.create(target_domain=self.domain, name=f'{name}.example.com', scan_history=self.scan())
        sub.ip_addresses.add(IpAddress.objects.get_or_create(address=address_of(sub.name), org=self.org)[0])
        ScanHistory.objects.filter(pk=sub.scan_history_id).update(scan_status=2)
        return sub

    def job(self, sub, person=None):
        with mock.patch('cveFeed.tasks.assess_host.apply_async') as sender:
            sender.return_value.id = 'task'
            return host_assessment.enqueue(self.project, sub, source='manual' if person else 'refresh', user=person)[0]

    def test_only_a_persons_request_ignores_the_freshness_windows(self):
        asked = []

        def pipeline(*args, **kw):
            asked.append((kw['force'], kw['retest']))
            return {'status': 2, 'hosts': 1, 'resolved': 1}
        sub = self.host()
        with mock.patch('cveFeed.discovery.run_host_pipeline', side_effect=pipeline):
            host_assessment.execute(self.job(sub).pk)
            host_assessment.execute(self.job(sub, self.user).pk)
            other = self.host('h2')
            host_assessment.execute_batch([self.job(sub).pk, self.job(other).pk])
        self.assertEqual(asked, [(False, False), (True, True), (False, False)])

    def test_an_automatic_run_that_says_force_is_not_believed(self):
        from cveFeed.discovery import run_host_pipeline
        with mock.patch('cveFeed.discovery._run_stages', return_value={'status': 2}) as stages:
            run_host_pipeline(self.domain.pk, ['h1.example.com'], resolver=lambda names: {(n, address_of(n)) for n in names}, force=True)
            run_host_pipeline(self.domain.pk, ['h1.example.com'], resolver=lambda names: {(n, address_of(n)) for n in names}, force=True, by_person=True)
        self.assertEqual([call.kwargs['force'] for call in stages.call_args_list], [False, True])

    def test_a_host_whose_lookup_no_sentinel_took_leaves_nothing_behind_and_its_project_rests(self):
        sub = self.host()
        scans, lines = ScanHistory.objects.count(), AgentActivity.objects.count()
        with self.fake(kinds=['dns_resolve', 'nmap'], mode='idle'):
            job = self.job(sub)
            host_assessment.execute(job.pk)
            self.assertFalse(HostAssessment.objects.exists())  # no inconclusive outcome
            self.assertEqual(ScanHistory.objects.count(), scans)  # no scan
            new = list(AgentActivity.objects.order_by('id').values_list('message', flat=True)[lines:])
            self.assertEqual(len(new), 1, new)  # one line for the project, none for the host
            self.assertNotIn(sub.name, new[0])
            self.assertEqual(coverage_topup.host_coverage_due(self.project, timezone.now(), need_count=False)[1], [sub.pk])  # still due
            self.assertTrue(host_assessment.held(self.project))
            with mock.patch('cveFeed.tasks.assess_host.apply_async') as sender:
                coverage_topup.feed_sentinels()
                sender.assert_not_called()  # not back at once
                later = timezone.now() + timedelta(minutes=11)
                with mock.patch('django.utils.timezone.now', return_value=later):
                    self.assertFalse(host_assessment.held(self.project))

    def test_the_rest_grows_and_an_answered_lookup_ends_it(self):
        sub = self.host()
        self.assertEqual(self.rest_after(sub, 3), [10, 20, 40])
        host_assessment._ran(self.project.pk)
        self.assertFalse(host_assessment.held(self.project))

    def rest_after(self, sub, times):
        minutes, now = [], timezone.now()
        for _ in range(times):
            job = self.job(sub)
            HostAssessment.objects.filter(pk=job.pk).update(status='running')
            with mock.patch('django.utils.timezone.now', return_value=now):
                host_assessment._not_run([HostAssessment.objects.get(pk=job.pk)])
            state = cache.get(f'{host_assessment.HOLD_KEY}{self.project.pk}')
            minutes.append(state['seconds'] // 60)
            now = state['until']
        return minutes

    def test_a_host_is_due_only_with_a_reason(self):
        from cveFeed.models import AssetChange
        sub, now = self.host(), timezone.now()
        old = HostAssessment.objects.create(project=self.project, domain=self.domain, host=sub.name, status='completed')
        HostAssessment.objects.filter(pk=old.pk).update(created_at=now - timedelta(hours=30))
        day = timedelta(hours=24)
        self.assertEqual([s.pk for s in coverage_topup.due_hosts(self.project, now, 5, day)], [sub.pk])  # its checks never ran
        cache.clear()
        with mock.patch('cveFeed.check_coverage.coverage', return_value={'checks': [{'id': 'nmap', 'label': 'x', 'state': 'done'}, {'id': 'openvas', 'label': 'y', 'state': 'due'}]}):
            self.assertEqual(coverage_topup.due_hosts(self.project, now, 5, day), [])  # nothing an assessment runs is past its window
            cache.clear()
            AssetChange.objects.create(project=self.project, domain=self.domain, host=sub.name, kind='port_opened', detected_at=now - timedelta(hours=1))
            self.assertEqual([s.pk for s in coverage_topup.due_hosts(self.project, now, 5, day)], [sub.pk])  # its evidence changed
        HostAssessment.objects.filter(pk=old.pk).update(created_at=now - timedelta(hours=23))
        cache.clear()
        self.assertEqual(coverage_topup.due_hosts(self.project, now, 5, day), [])  # never twice in a day, whatever the reason


class SavedSettingTests(Base):
    def test_a_smaller_gap_saved_before_the_floor_existed_counts_as_a_day(self):
        from cveFeed import conductor, tunables
        with mock.patch('cveFeed.tunables.stored_values', return_value={'sentinel_refresh_gap_hours': 6, 'work_min_gap_hours': 2}):
            self.assertEqual((coverage_topup.refresh_gap(), conductor.min_gap()), (timedelta(hours=24), timedelta(hours=24)))
        with mock.patch('cveFeed.tunables.stored_values', return_value={'sentinel_refresh_gap_hours': 0}):
            self.assertIsNone(coverage_topup.refresh_gap())  # off stays off
        with mock.patch.dict(os.environ, {'CVENGINE_SENTINEL_REFRESH_GAP_HOURS': '6', 'CVENGINE_WORK_MIN_GAP_HOURS': '0'}):
            self.assertEqual((coverage_topup.refresh_gap(), conductor.min_gap()), (timedelta(hours=24), timedelta(hours=24)))
        with mock.patch('cvengine.resources.auto_values', return_value={'sentinel_refresh_gap_hours': 3, 'work_min_gap_hours': 1}):
            self.assertEqual((coverage_topup.refresh_gap(), conductor.min_gap()), (timedelta(hours=24), timedelta(hours=24)))
        self.assertTrue(all(t.auto_min >= 24 for t in tunables.TUNABLES if t.key in ('sentinel_refresh_gap_hours', 'work_min_gap_hours')))


class ActivityTests(Base):
    def lines(self):
        return list(AgentActivity.objects.order_by('id').values_list('message', flat=True))

    def test_lines_that_say_nothing_happened_are_one_line_with_a_count(self):
        for i in range(40):
            activity.log('run_check', f'the port scan skipped for h{i}.example.com: all 1 IP were fingerprinted in the last 7 days', project=self.project, scan_id=i)
            activity.log('run_check', f'Nuclei technology pass for h{i}.example.com is waiting: no scanner could take this work (nuclei_light)', project=self.project, scan_id=i)
            activity.log('write_check', f'Not writing a nuclei check for CVE-2026-{1000 + i}: a version match is the check', project=self.project)
            line = activity.log('run_check', f'the check #{i}', project=self.project, status='running')
            activity.settle(line, 'done', message=f'TLS audit of h{i}.example.com:443 is waiting: no scanner could take this work (testssl); the target stays due until one can')
        lines = self.lines()
        self.assertEqual(len(lines), 4, lines)
        self.assertTrue(all(line.startswith('40 ') for line in lines), lines)
        self.assertIn('h39.example.com', lines[0])  # the last of them is named

    def test_errors_findings_and_refused_addresses_keep_their_own_line(self):
        for i in range(3):
            activity.log('run_check', f'the port scan skipped for h{i}.example.com: it failed', project=self.project, status='failed')
            activity.log('validate', f'Template matched CVE-2026-0001 on h{i}.example.com', project=self.project)
            activity.log('run_check', f'Skipped 192.0.2.{i}: on the do-not-scan list', project=self.project, address_excluded=True)
        self.assertEqual(len(self.lines()), 9)

    def test_projects_and_hours_are_not_mixed(self):
        other = Project.objects.create(name='P2', slug='p2', org=self.org, insert_date=self.now)
        for project in (self.project, other, self.project):
            activity.log('run_check', f'Nuclei skipped for {project.slug}.example.com: discovery found nothing to scan', project=project)
            activity.log('run_check', 'something else', project=project)  # another line in between does not start a new one
        self.assertEqual(AgentActivity.objects.filter(message__contains='skipped').count(), 2)
        cache.clear()  # an hour later
        activity.log('run_check', 'Nuclei skipped for once.example.com: discovery found nothing to scan', project=self.project)
        self.assertEqual(AgentActivity.objects.filter(message__contains='skipped').count(), 3)

    def test_a_pass_over_many_hosts_is_one_line_with_counts(self):
        jobs = [HostAssessment.objects.create(project=self.project, domain=self.domain, host=f'h{i}.example.com', status='running') for i in range(30)]
        for i, job in enumerate(jobs):
            host_assessment._finish(job, {'status': 'inconclusive', 'error': 'no answer'} if i % 10 == 0 else {'status': 2})
        self.assertEqual(self.lines(), ['Assessed 30 hosts in the last hour: 27 completed, 3 inconclusive'])
        broken = HostAssessment.objects.create(project=self.project, domain=self.domain, host='bad.example.com', status='running')
        host_assessment._finish(broken, {'status': 0, 'error': 'boom'})
        self.assertEqual(len(self.lines()), 2)  # a failure keeps its own line
        self.assertIn('bad.example.com', self.lines()[1])


class TwoDaysTests(Base):
    """48 hours of the beat tasks that make scanner work, on a small inventory, with Sentinels that have nothing else to do."""
    HOSTS = 4
    STEP = timedelta(minutes=10)

    def setUp(self):
        super().setUp()
        self.clock = self.now
        self.start(mock.patch('django.utils.timezone.now', side_effect=lambda: self.clock))
        self.start(mock.patch('cveFeed.ledger.sweep_claim', return_value=True))  # its keys live in Redis time, not in this clock's
        self.queue, self.starts = [], defaultdict(list)
        ids = iter(range(1, 10 ** 6))

        def queued(name):
            def send(args=(), kwargs=None, **options):
                self.queue.append((name, args, options))
                return mock.Mock(id=options.get('task_id') or f'task-{next(ids)}')
            return send
        for name in ('assess_host', 'assess_hosts'):
            self.start(mock.patch(f'cveFeed.tasks.{name}.apply_async', side_effect=queued(name)))
        self.start(mock.patch('cveFeed.tasks.run_bbot_discovery.delay', side_effect=self.discovered))
        self.start(mock.patch('cveFeed.fullscan.investigate', return_value={}))
        for name in ('triage.run_for_scan', 'secrets_scan.run_for_scan', 'ssh_scan.run_for_scan', 'java_runtime.run_for_scan', 'version_sources.run_for_scan',
                     'route_auth.run_route_auth', 'probes.run_for_scan', 'wpscan_scan.run_wpscan', 'hygiene.run_hygiene', 'web_shot.queue_for_scan',
                     'db_exposure.run_db_exposure_checks', 'waf_fingerprint.run_for_scan'):  # not what is counted here
            self.start(mock.patch(f'cveFeed.{name}', return_value={}))
        scan = self.scan()
        self.subs = [Subdomain.objects.create(target_domain=self.domain, name=f'h{i}.example.com', scan_history=scan) for i in range(self.HOSTS)]
        for sub in self.subs:
            sub.ip_addresses.add(IpAddress.objects.get_or_create(address=address_of(sub.name), org=self.org)[0])
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=2)

    def discovered(self, scan_id, mode=None):
        scan = ScanHistory.objects.get(pk=scan_id)
        self.starts[scan.domain_id].append(self.clock)
        ScanHistory.objects.filter(pk=scan_id).update(scan_status=0)  # ended without changing the inventory this test began with

    def work(self):
        while self.queue:
            name, args, options = self.queue.pop(0)
            if name == 'assess_host':
                host_assessment.execute(args[0], celery_id=options.get('task_id'))
            else:
                host_assessment.execute_batch(args[0], celery_id=options.get('task_id'))

    def two_days(self, fake):
        from cveFeed import conductor, fullscan
        for _ in range(int(timedelta(hours=48) / self.STEP)):
            fake.heartbeat()
            coverage_topup.feed_sentinels()
            coverage_topup.top_up()
            conductor.keep_work_queued()
            self.work()
            fullscan.run()
            self.clock += self.STEP

    def per_unit(self):
        """``{(kind, address or target, what is asked of it): [when its tasks were made]}``, worked out from the task rows alone."""
        out = defaultdict(list)
        for task in SentinelTask.objects.filter(kind__in=SCANNERS).order_by('id'):
            target = task.target
            units = target.get('addresses') or target.get('targets') or [f"{target.get('address')}:{','.join(map(str, target.get('ports') or []))}"]
            for unit in units:
                out[(task.kind, unit, ','.join(target.get('tags') or []))].append(task.created_at)
        return out

    def test_no_scanner_touches_a_host_twice_in_24_hours(self):
        kinds = ['dns_resolve', 'nmap', 'naabu', 'nmap_full', 'nmap_verify', 'nuclei_light', 'nuclei_targeted']
        with self.fake(kinds=kinds) as fake:
            self.two_days(fake)
        runs = self.per_unit()
        summary = {kind: max((len(times) for (k, _u, _t), times in runs.items() if k == kind), default=0) for kind in kinds if kind != 'dns_resolve'}
        print(f'\n48 h, {self.HOSTS} hosts: {HostAssessment.objects.count()} assessments, {SentinelTask.objects.count()} tasks, {ScanHistory.objects.count()} scans, '
              f'{AgentActivity.objects.count()} activity rows, discovery starts {len(self.starts[self.domain.pk])}, most runs of one unit by kind {summary}')
        self.assertGreater(len(runs), 0)
        self.assertGreaterEqual(summary['nuclei_light'], 2)  # it did come back when it was due again
        for (kind, unit, tags), times in runs.items():
            gaps = [b - a for a, b in zip(times, times[1:])]
            self.assertTrue(all(gap >= timedelta(hours=24) for gap in gaps), f'{kind} on {unit} ({tags}) ran again after {gaps}')
        per_host = HostAssessment.objects.filter(host=self.subs[0].name).count()
        self.assertLessEqual(per_host, 2 + 1)
        starts = self.starts[self.domain.pk]
        self.assertGreaterEqual(HostAssessment.objects.count(), self.HOSTS)
        self.assertEqual(len(starts), 1)  # the target is discovered once a day too: the first time a day after the scan the inventory came from
        self.assertGreaterEqual(starts[0] - self.now, timedelta(hours=24))

    def test_a_persons_rescan_still_runs_every_scanner_on_a_host_scanned_today(self):
        kinds = ['dns_resolve', 'nmap', 'naabu', 'nuclei_light', 'nuclei_targeted']
        with self.fake(kinds=kinds) as fake:
            coverage_topup.feed_sentinels()
            self.work()
            before = {k: SentinelTask.objects.filter(kind=k).count() for k in ('nmap', 'nuclei_light')}
            self.assertTrue(all(before.values()), before)
            self.clock += timedelta(hours=1)
            fake.heartbeat()
            host_assessment.enqueue(self.project, self.subs[0], user=self.user)
            self.work()
            after = {k: SentinelTask.objects.filter(kind=k, created_at__gte=self.clock).count() for k in before}
        self.assertEqual(after, {'nmap': 1, 'nuclei_light': 1})
        self.assertEqual(HostAssessment.objects.filter(requested_by=self.user).get().status, 'completed')


class LedgerImports(TestCase):
    def test_a_full_port_sweep_is_not_repeated_inside_its_window(self):
        from cveFeed import fullscan
        now = timezone.now()
        org = Org.objects.create(name='F', slug='f')
        project = Project.objects.create(name='F', slug='f', org=org, insert_date=now)
        domain = Domain.objects.create(name='example.com', project=project, insert_date=now)
        sub = Subdomain.objects.create(target_domain=domain, name='www.example.com')
        ages = {'192.0.2.1': None, '192.0.2.2': timedelta(hours=2), '192.0.2.3': timedelta(days=2), '192.0.2.4': timedelta(days=15)}
        for address, age in ages.items():
            sub.ip_addresses.add(IpAddress.objects.create(address=address, org=org, full_scanned_at=age and now - age))
        self.assertEqual([ip.address for ip in fullscan.candidates()], ['192.0.2.1', '192.0.2.4'])
        with mock.patch.dict(os.environ, {'CVENGINE_TTL_NMAP_FULL': '1'}):  # an hour asked for is still a day
            self.assertEqual([ip.address for ip in fullscan.candidates()], ['192.0.2.1', '192.0.2.4', '192.0.2.3'])
        self.assertTrue(ledger.ttl('nmap-full') >= 24 * 3600)
        self.assertFalse(ServiceRun.objects.exists())
