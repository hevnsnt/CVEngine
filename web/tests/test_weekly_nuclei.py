from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import ledger
from cveFeed.models import BackgroundCursor, ServiceRun
from cveFeed.tasks import weekly_deep_nuclei
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain
from targetApp.models import Domain


class WeeklyDeepNucleiTests(TestCase):
    def setUp(self):
        now = timezone.now()
        project = Project.objects.create(name='Test', slug='weekly', insert_date=now,
                                         org=Org.objects.create(name='Test', slug='weekly'))
        domain = Domain.objects.create(name='weekly.test', project=project, insert_date=now)
        engine = EngineType.objects.create(engine_name='weekly', yaml_configuration='x')
        self.scan = ScanHistory.objects.create(domain=domain, scan_type=engine, scan_status=2, start_scan_date=now)
        self.first = Subdomain.objects.create(name='a.weekly.test', target_domain=domain, scan_history=self.scan)
        self.second = Subdomain.objects.create(name='b.weekly.test', target_domain=domain, scan_history=self.scan)
        self.project = project
        self.stream = object()  # what a scanner-backed stream is to the sweep: handed to run_nuclei untouched

    def run_sweep(self, result=None, allowed=True):
        with mock.patch('agentapi.sentinel_dispatch.wrap_nuclei_stream', return_value=self.stream) as self.wrapped, mock.patch('cveFeed.nuclei_scan.approved_revision', return_value='rev1'), \
                mock.patch('cveFeed.nuclei_scan.full_set', return_value=True), \
                mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda names, **kw: names if allowed else []), \
                mock.patch('cveFeed.nuclei_scan.scan_targets', return_value=(
                    {self.first.name, self.second.name}, set(), {(self.first.name, 8443), (self.second.name, 9443)})), \
                mock.patch('cveFeed.nuclei_scan.run_nuclei', return_value=result or {'targets': 2, 'findings': 0}) as run:
            return weekly_deep_nuclei(), run

    def test_paced_hosts_get_successful_weekly_coverage_with_specific_port(self):
        first, run = self.run_sweep()
        self.assertEqual((first['status'], first['host']), ('done', self.first.name))
        self.assertEqual(run.call_args.kwargs['targets'], [self.first.name, f'{self.first.name}:8443'])
        self.assertEqual(run.call_args.kwargs['service_override'], 'nuclei-deep-target:rev1')
        second, _ = self.run_sweep()
        self.assertEqual((second['status'], second['host']), ('done', self.second.name))
        self.assertEqual(self.run_sweep()[0]['status'], 'no_due_host')
        self.assertEqual(ServiceRun.objects.filter(service='nuclei-deep-host:rev1', status='done').count(), 2)
        self.assertEqual(ledger.ttl('nuclei-deep-host:rev1'), 7 * 24 * 3600)
        self.assertEqual(BackgroundCursor.objects.get(lane='weekly_nuclei').last_pk, self.second.pk)

    def test_execution_failure_does_not_claim_successful_weekly_coverage(self):
        result, _ = self.run_sweep({'error': 'tool failed'})
        self.assertEqual(result['status'], 'failed')
        self.assertFalse(ServiceRun.objects.filter(service='nuclei-deep-host:rev1', status='done').exists())
        self.assertEqual(self.run_sweep()[0]['host'], self.second.name)

    def test_blocked_target_is_not_executed_or_marked_covered(self):
        result, run = self.run_sweep(allowed=False)
        self.assertEqual(result['status'], 'no_due_host')
        run.assert_not_called()
        self.assertFalse(ServiceRun.objects.filter(service='nuclei-deep-host:rev1').exists())

    def test_beat_schedule_routes_the_paced_task_to_the_feed_worker(self):
        from django_celery_beat.models import PeriodicTask
        row = PeriodicTask.objects.get(name='cvengine-weekly-deep-nuclei')
        self.assertEqual((row.task, row.queue, row.interval.every, row.interval.period),
                         ('weekly_deep_nuclei', 'cve_feed_queue', 10, 'minutes'))

    def test_the_pass_offers_its_stream_to_a_live_eligible_sentinel_first(self):
        # weekly_deep_nuclei builds its stream through sentinel_dispatch.wrap_nuclei_stream(scan, 'nuclei_deep'), the
        # same seam the per-scan light/targeted passes use, and hands it to run_nuclei untouched: there is no local stream.
        _, run = self.run_sweep()
        self.assertEqual(self.wrapped.call_count, 1)
        scan_arg, kind_arg = self.wrapped.call_args.args
        self.assertEqual(scan_arg.pk, self.scan.pk)
        self.assertEqual(kind_arg, 'nuclei_deep')
        self.assertIs(run.call_args.kwargs['stream'], self.stream)

    def _fresh_scan(self, status=1):
        scan = ScanHistory.objects.create(domain=self.scan.domain, scan_type=self.scan.scan_type, scan_status=status, start_scan_date=timezone.now())
        Subdomain.objects.create(name='a.weekly.test', target_domain=self.scan.domain, scan_history=scan)
        return scan

    def test_reuse_moves_only_the_newest_copy_of_each_finding(self):
        """Older copies filed before the move existed are left alone (dedupe_findings folds them): only the newest row of each finding moves."""
        from cveFeed import nuclei_scan
        from startScan.models import Vulnerability
        engine = EngineType.objects.first()
        domain = self.scan.domain
        scans = [self.scan] + [ScanHistory.objects.create(domain=domain, scan_type=engine, scan_status=2, start_scan_date=timezone.now()) for _ in range(3)]
        for number, old in enumerate(scans):
            sub = Subdomain.objects.get_or_create(name='a.weekly.test', target_domain=domain, scan_history=old)[0]  # setUp stored the first scan's
            for name in ('Exposed panel', 'Old TLS'):
                Vulnerability.objects.create(name=name, http_url='https://a.weekly.test/', target_domain=domain, scan_history=old,
                                             subdomain=sub, severity=2, description=f'copy {number}')
        fresh = self._fresh_scan()
        newest = set(Vulnerability.objects.filter(scan_history=scans[3]).values_list('pk', flat=True))
        self.assertEqual(nuclei_scan.reuse_findings(fresh, self.project.id, ['a.weekly.test']), (2, 1))
        self.assertEqual(set(Vulnerability.objects.filter(scan_history=fresh).values_list('pk', flat=True)), newest)
        self.assertEqual(Vulnerability.objects.filter(scan_history=scans[3]).count(), 0)
        self.assertEqual(Vulnerability.objects.count(), 8)  # nothing was copied or deleted

    def _old_finding(self, scan, sub, name, links=True, **fields):
        from startScan.models import CveId, CweId, Vulnerability, VulnerabilityReference, VulnerabilityTags
        vuln = Vulnerability.objects.create(name=name, http_url=f'https://{sub.name}/', target_domain=scan.domain, scan_history=scan,
                                            subdomain=sub, severity=2, **fields)
        if links:
            vuln.tags.set([VulnerabilityTags.objects.create(name=f'{name} tag {n}') for n in range(2)])
            vuln.references.add(VulnerabilityReference.objects.create(url=f'https://ref.test/{name}'))
            vuln.cve_ids.add(CveId.objects.get_or_create(name=f'CVE-2026-{len(name):04d}')[0])  # names are unique
            vuln.cwe_ids.add(CweId.objects.get_or_create(name='CWE-79')[0])
        return vuln

    def _links(self, vuln):
        return (sorted(vuln.tags.values_list('pk', flat=True)), sorted(vuln.references.values_list('pk', flat=True)),
                sorted(vuln.cve_ids.values_list('pk', flat=True)), sorted(vuln.cwe_ids.values_list('pk', flat=True)))

    def test_reuse_moves_the_row_with_its_id_status_and_links(self):
        """A reused finding is the same row on the new scan: id, links, status and note stay, and the old scan no longer holds a copy."""
        from cveFeed import nuclei_scan
        from startScan.models import Vulnerability
        linked = self._old_finding(self.scan, self.first, 'Exposed panel', open_status=False, description='kept note')
        before = self._links(linked)
        bare = self._old_finding(self.scan, self.first, 'Old TLS', links=False)
        fresh = self._fresh_scan()
        self.assertEqual(nuclei_scan.reuse_findings(fresh, self.project.id, ['a.weekly.test']), (2, 1))
        moved = {v.name: v for v in Vulnerability.objects.filter(scan_history=fresh)}
        self.assertEqual((moved['Exposed panel'].pk, moved['Old TLS'].pk), (linked.pk, bare.pk))
        self.assertEqual(self._links(moved['Exposed panel']), before)
        self.assertFalse(moved['Exposed panel'].open_status)  # a reuse is not a new sighting: a closed finding stays closed
        self.assertEqual(moved['Exposed panel'].description, 'kept note')
        self.assertEqual(moved['Old TLS'].subdomain.scan_history_id, fresh.pk)
        self.assertEqual(Vulnerability.objects.filter(scan_history=self.scan).count(), 0)
        self.assertEqual(Vulnerability.objects.count(), 2)

    def test_three_scans_inside_the_window_leave_one_open_row(self):
        """The report in issue 1157: each reuse added another open copy. Now the one row follows the newest scan."""
        from cveFeed import nuclei_scan
        from startScan.models import Vulnerability
        self._old_finding(self.scan, self.first, 'Exposed panel')
        for _ in range(2):
            fresh = self._fresh_scan()
            self.assertEqual(nuclei_scan.reuse_findings(fresh, self.project.id, ['a.weekly.test']), (1, 1))
            self.assertEqual(list(Vulnerability.objects.filter(open_status=True).values_list('scan_history_id', flat=True)), [fresh.pk])
        self.assertEqual(Vulnerability.objects.filter(name='Exposed panel').count(), 1)

    def test_two_matchers_of_one_template_on_one_url_stay_two_findings(self):
        from cveFeed import nuclei_scan
        from startScan.models import Vulnerability
        for matcher in ('one', 'two'):
            self._old_finding(self.scan, self.first, 'Exposed panel', links=False, source='nuclei', template_id='panel', matcher_name=matcher)
        fresh = self._fresh_scan()
        self.assertEqual(nuclei_scan.reuse_findings(fresh, self.project.id, ['a.weekly.test']), (2, 1))
        self.assertEqual(sorted(Vulnerability.objects.filter(scan_history=fresh).values_list('matcher_name', flat=True)), ['one', 'two'])

    def test_a_finding_this_scan_already_filed_is_not_moved_again(self):
        from cveFeed import nuclei_scan
        from startScan.models import Vulnerability
        old = self._old_finding(self.scan, self.first, 'Exposed panel', links=False)
        fresh = self._fresh_scan()
        mine = Subdomain.objects.get(scan_history=fresh, name='a.weekly.test')
        Vulnerability.objects.create(name='Exposed panel', http_url='https://a.weekly.test/', target_domain=fresh.domain, scan_history=fresh, subdomain=mine, severity=2)
        self.assertEqual(nuclei_scan.reuse_findings(fresh, self.project.id, ['a.weekly.test']), (0, 0))
        self.assertEqual(Vulnerability.objects.get(pk=old.pk).scan_history_id, self.scan.pk)

    def test_reuse_does_not_cost_a_query_per_finding(self):
        """Each extra moved finding costs its own UPDATE (and savepoint) only: the reads do not grow with the findings."""
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        from cveFeed import nuclei_scan
        self._old_finding(self.scan, self.first, 'F0', links=False)
        with CaptureQueriesContext(connection) as one:
            self.assertEqual(nuclei_scan.reuse_findings(self._fresh_scan(), self.project.id, ['a.weekly.test']), (1, 1))
        for n in range(1, 4):
            self._old_finding(self.scan, self.first, f'F{n}', links=False)
        with CaptureQueriesContext(connection) as four:
            self.assertEqual(nuclei_scan.reuse_findings(self._fresh_scan(), self.project.id, ['a.weekly.test']), (4, 1))
        self.assertEqual(len(four) - len(one), 3 * 3)  # per finding: savepoint, UPDATE, release
