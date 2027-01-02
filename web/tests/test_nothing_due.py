"""A host run that looked at no host says so, with when the hosts were last scanned (``cveFeed.nothing_due``), and never reads as an ordinary finished scan."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from agentapi import services
from agentapi.models import SentinelTask
from cveFeed import host_assessment, ledger, nothing_due
from cveFeed.discovery import run_host_pipeline
from cveFeed.models import AgentActivity, HostAssessment, ServiceRun
from dashboard.models import Org, Project
from startScan.models import ScanHistory, Subdomain
from targetApp.models import Domain
from tests.test_once_a_day import RESPONDERS, Base

NAME = 'h1.example.com'


def all_fresh():
    """Every check of every host was done inside its window."""
    return mock.patch('cveFeed.ledger.fresh', side_effect=lambda service, assets, project=None: {ledger._norm(a) for a in assets})


class NothingDueTests(Base):
    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()
        self.ctx = services.Ctx(user=self.user)

    def first(self, *names):
        with self.fake(kinds=sorted(RESPONDERS)):
            out = run_host_pipeline(self.domain.pk, list(names) or [NAME])
        self.ago = timezone.now() - timedelta(hours=2)
        ServiceRun.objects.update(finished_at=self.ago)  # two hours ago
        return self.row(out)

    def again(self, fresh=True, names=(NAME,), **kw):
        with self.fake(kinds=sorted(RESPONDERS)):
            if not fresh:
                return self.row(run_host_pipeline(self.domain.pk, list(names), **kw))
            with all_fresh():
                return self.row(run_host_pipeline(self.domain.pk, list(names), **kw))

    def row(self, out):
        self.out, self.run = out, ScanHistory.objects.get(pk=out['scan_id'])
        return next(r for r in services.list_scans(self.ctx, self.project.slug, {})['results'] if r['id'] == self.run.pk)

    def sent_kinds(self):
        return set(self.run.sentinel_tasks.values_list('kind', flat=True))

    def test_a_run_that_scanned_says_nothing_of_it(self):
        row = self.first()
        self.assertIn('nmap', self.sent_kinds())
        self.assertEqual((row['status'], row['nothing_due'], row['note'], row['error']), (2, False, '', None))

    def test_a_run_with_nothing_due_says_so_and_when_the_host_was_scanned(self):
        self.first()
        for by_person in (True, False):
            row = self.again(by_person=by_person)
            self.assertEqual(self.sent_kinds(), {'dns_resolve'})
            said = f'Nothing was due: this host was scanned at {nothing_due.when(self.ago)}.'
            self.assertEqual((row['status'], row['nothing_due'], row['note'], row['error']), (2, True, said, None))  # also the second time: an idle run is no scan
            self.assertEqual(services.get_scan(self.ctx, self.project.slug, self.run.pk)['note'], said)
            self.assertEqual((self.out['nothing_due'], self.out['note'], self.out['error']), (True, said, ''))
        self.assertEqual(AgentActivity.objects.filter(message__contains='Nothing was due').count(), 1)  # a line for the person's run only

    def test_work_that_waits_for_a_scanner_is_said_as_that(self):
        self.first()
        row = self.again(fresh=False)  # no Sentinel takes the route and version reads
        self.assertEqual(self.sent_kinds(), {'dns_resolve'})
        self.assertEqual((row['nothing_due'], row['note'], row['error']), (
            False, f'Nothing was scanned: what is due waits for a scanner. This host was scanned at {nothing_due.when(self.ago)}.', None))

    def test_a_persons_forced_run_scans_whatever_was_done(self):
        self.first()
        row = self.again(by_person=True, force=True, retest=True)
        self.assertLessEqual({'nmap', 'nuclei_light'}, self.sent_kinds())
        self.assertEqual(row['note'], '')

    def test_rescan_hosts_stays_held_to_the_windows_and_says_when_the_host_was_scanned(self):
        self.first()
        with mock.patch('cveFeed.tasks.host_pipeline.delay') as queued:
            answer = services.rescan_hosts(self.ctx, self.project.slug, self.domain.pk, [NAME, 'new.example.com'])
        queued.assert_called_once_with(self.domain.pk, [NAME, 'new.example.com'], by_person=True)  # no force
        self.assertEqual((answer['queued'], answer['last_scanned']), (2, {NAME: self.ago.isoformat()}))
        self.assertIn('nothing_due', answer['note'])

    def test_an_automatic_assessment_says_it_too(self):
        self.first()
        sub = Subdomain.objects.get(scan_history=self.run)
        with mock.patch('cveFeed.tasks.assess_host.apply_async', return_value=mock.Mock(id='t')), mock.patch('cveFeed.hygiene.run_hygiene', return_value={'tls_hosts': 0}):
            job, _created = host_assessment.enqueue(self.project, sub)
            with self.fake(kinds=sorted(RESPONDERS)), all_fresh():
                host_assessment.execute(job.pk)
        said = host_assessment.serialize(HostAssessment.objects.get(pk=job.pk))
        self.assertEqual((said['status'], said['nothing_due'], said['error']), ('completed', True, ''))
        self.assertIn('Nothing was due: this host was scanned at', said['note'])

    def test_a_host_with_no_address_has_nothing_to_scan(self):
        with self.fake(kinds=sorted(RESPONDERS), responders={**RESPONDERS, 'dns_resolve': {'outcome': 'done', 'resolved': {NAME: []}, 'errors': {}, 'refused': []}}), all_fresh():
            row = self.row(run_host_pipeline(self.domain.pk, [NAME]))
        self.assertEqual(self.sent_kinds(), {'dns_resolve'})
        self.assertIn('no host of this run has an address to scan', row['note'].lower())

    def test_a_stage_that_failed_or_did_something_is_no_idle_run(self):
        scan = self.scan()
        for result, lead in (({'targets': 1, 'reused': 1}, nothing_due.PREFIX), ({'skipped': 'disabled'}, nothing_due.PREFIX), ({'skipped': 3}, nothing_due.PREFIX), (None, nothing_due.PREFIX),
                             ({'waiting': True}, nothing_due.WAITS), ({'skipped': 'no scanner could take this work (waf)'}, nothing_due.WAITS),
                             ({'error': 'x', 'waiting': 1}, ''), ({'queued': 1}, ''), ({'tls_hosts': 1}, '')):
            self.assertEqual(nothing_due.of(scan, (result,)), lead, result)
        AgentActivity.objects.create(kind='run_check', message='left out', detail={'scan_id': scan.pk, 'address_excluded': True, 'hosts': [NAME]})
        self.assertEqual(nothing_due.of(scan, ()), '')  # the scan page says why the host was not scanned

    def test_a_pause_and_a_scanner_that_did_not_finish_have_words_of_their_own(self):
        scan = self.scan()
        self.assertEqual(nothing_due.of(scan, ({'skipped': 'scanning is paused'},)), nothing_due.PAUSED)
        task = SentinelTask.objects.create(scan=scan, project=self.project, kind='nmap', target={}, status='failed')
        self.assertEqual(nothing_due.of(scan, ({},)), nothing_due.FAILED)
        for lead in (nothing_due.PAUSED, nothing_due.FAILED):
            row = ScanHistory(scan_status=2, error_message=lead + 'This host was scanned yesterday.')
            self.assertEqual((nothing_due.is_idle(row), nothing_due.error_of(row), nothing_due.note_of(row)), (False, None, row.error_message))
        for status in ('queued', 'running', 'done'):
            SentinelTask.objects.filter(pk=task.pk).update(status=status)
            self.assertEqual(nothing_due.of(scan, ({},)), '', status)

    def test_the_time_is_this_organizations_own(self):
        org = Org.objects.create(name='Foreign', slug='foreign')
        theirs = Project.objects.create(name='Foreign', slug='foreign', org=org, insert_date=self.now)
        scan = ScanHistory.objects.create(domain=Domain.objects.create(name='example.com', project=theirs, insert_date=self.now), scan_type=self.engine, start_scan_date=self.now, scan_status=2)
        ServiceRun.objects.create(service='nmap-fast', asset='192.0.2.11', scan=scan)
        ServiceRun.objects.create(service='probe', asset=NAME, scan=scan, project=theirs)
        self.assertEqual(nothing_due.last_scanned(self.project, {NAME: {'192.0.2.11'}}), {})
        self.assertEqual(set(nothing_due.last_scanned(theirs, {NAME: {'192.0.2.11'}})), {NAME})

    def test_several_hosts_in_one_sentence(self):
        early, late = self.now - timedelta(hours=5), self.now - timedelta(hours=1)
        self.assertEqual(nothing_due.sentence(2, {'a': early, 'b': late}), f'these 2 hosts were scanned between {nothing_due.when(early)} and {nothing_due.when(late)}.')
        self.assertEqual(nothing_due.sentence(3, {'a': late}), f'1 of these 3 hosts was scanned at {nothing_due.when(late)}.')
        self.assertEqual(nothing_due.sentence(1, {}), 'no earlier scan of this host is on record.')
