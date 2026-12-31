"""What an earlier scan found and nobody looked for again: when it moves (B1), what it may be called (B2, B8, B10, B11), and what a rollback leaves behind (A4)."""
from datetime import timedelta
from unittest import mock

from django.db import connection
from django.utils import timezone

from agentapi.models import ScannerWork, SentinelTask
from cveFeed import discovery, kept_findings, maintenance, node2shell_scan, proof, triage
from cveFeed.models import AIUsage, FindingDecision
from cvengine.state_machines import SCAN
from startScan.models import IpAddress, Port, ScanHistory, Vulnerability
from tests.test_kept_findings import KeptBase
from tests.test_once_a_day_changed_hosts import QueueTests

ABORTED, RUNNING, SUCCESS = 3, 1, 2


class EndOfScanTests(KeptBase):
    """The real pipeline of one host; only the stages that would ask a scanner are quiet."""

    def go(self, at_the_end=None):
        self.prove()
        seen = []

        def changes(scan_id):  # the last stage before the scan ends
            seen.append(self.finding().scan_history_id)
            if at_the_end:
                at_the_end(scan_id)
            return {'changes': 0}
        quiet = [mock.patch(f'cveFeed.{name}', return_value={}) for name in QueueTests.QUIET]
        quiet += [mock.patch('cveFeed.waf_fingerprint.web_sites', return_value=[]), mock.patch('cveFeed.retest.dispatch_deferred_retests', return_value={'queued': 0}),
                  mock.patch('cveFeed.changes.record_scan_changes', side_effect=changes)]
        for patch in quiet:
            self.enterContext(patch)
        discovery.run_host_pipeline(self.domain.pk, [self.sub.name], resolver=lambda names: {(n, '192.0.2.10') for n in names})
        self.assertEqual(seen, [self.scan.pk], 'the finding left the finished scan while the next one ran')
        return ScanHistory.objects.latest('pk')

    def test_a_scan_that_finishes_takes_the_finding_with_it(self):
        scan = self.go()
        self.assertEqual((scan.scan_status, self.finding().scan_history_id), (SUCCESS, scan.pk))

    def test_a_scan_that_is_stopped_leaves_it_where_it_was(self):
        scan = self.go(lambda pk: SCAN.move(ScanHistory.objects.filter(pk=pk), ABORTED))
        self.assertEqual((scan.scan_status, self.finding().scan_history_id), (ABORTED, self.scan.pk))

    def test_the_triage_of_the_running_scan_reads_it_on_its_new_host_row(self):
        self.prove()
        scan, copy = self.later()
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=RUNNING)
        self.assertEqual(kept_findings.carry(scan), 0)
        rows = [r for r in triage.collect_for_scan(scan) if isinstance(r, Vulnerability)]
        self.assertEqual([(r.pk, r.subdomain_id) for r in rows], [(self.finding().pk, copy.pk)])
        self.assertTrue(rows[0].description.startswith('Proven on'))
        self.assertFalse(self.finding().description.startswith('Proven on'))  # nothing was written


class WordTests(KeptBase):
    def move_away(self):
        scan, sub = self.later(addresses=False)
        ip, new = IpAddress.objects.get_or_create(address='192.0.2.99')
        if new:
            ip.ports.add(Port.objects.create(number=443, service_name='https', product='nginx', state='open', protocol='tcp'))
        sub.ip_addresses.add(ip)
        return scan

    def test_a_finding_whose_name_points_elsewhere_was_last_seen_and_stays_so(self):
        day = self.prove()
        for _scan in range(2):
            self.assertEqual(kept_findings.carry(self.move_away()), 1)
            row = self.finding()
            self.assertEqual({k: v for k, v in kept_findings.note_of(row.description).items() if k != 'why'}, {'proven': False, 'proven_at': day})
            self.assertFalse(proof.finding_shown(row))

    def test_an_old_row_without_an_address_remembers_the_one_it_was_found_on(self):
        self.prove()
        Vulnerability.objects.filter(source='node2shell').update(ip_address=None)  # as every release before stored it
        kept_findings.carry(self.move_away())
        self.assertEqual(self.finding().ip_address, '192.0.2.10')
        self.assertFalse(proof.finding_shown(self.finding()))

    def test_found_again_it_is_proven_again_and_the_sentence_goes(self):
        self.prove()
        scan = self.move_away()
        kept_findings.carry(scan)
        node2shell_scan._record_finding(scan, scan.subdomain_set.get(), 'https://www.example.com', {'vulnerable': True, 'reason': 'r', 'response': 'HTTP/1.1 200 OK', 'status_code': 200})
        row = self.finding()
        self.assertEqual((kept_findings.note_of(row.description), row.ip_address), (None, '192.0.2.99'))
        self.assertTrue(proof.finding_shown(row))


class RollbackTests(KeptBase):
    def test_what_an_older_release_left_behind_goes_and_nothing_else(self):
        from dashboard.models import Project
        now = timezone.now()
        gone = Project.objects.create(name='Gone', slug='gone', org=self.org, insert_date=now)
        tasks = [SentinelTask.objects.create(project=self.project, kind='nmap', target={}, status='done', finished_at=now) for _n in range(2)]
        for n, task in enumerate(tasks):
            ScannerWork.objects.create(key=f'k{n}', kind='nmap', unit='u', task=task, finished_at=now - timedelta(hours=1))
        ScannerWork.objects.create(key='none', kind='nmap', unit='u')
        for project in (gone, self.project):
            FindingDecision.objects.create(project=project, key='k')
            AIUsage.objects.create(provider='anthropic', stage='triage', status='succeeded', project=project)
        self.assertEqual(maintenance.prune_left_behind(), 0)
        with connection.cursor() as cursor:  # as 1.5.6.1 does
            cursor.execute('DELETE FROM agentapi_sentineltask WHERE id = %s', [tasks[0].pk])
            cursor.execute('DELETE FROM dashboard_project WHERE id = %s', [gone.pk])
        self.assertEqual(maintenance.prune_operational(now)['LeftBehind'], 3)
        self.assertEqual(set(ScannerWork.objects.values_list('key', flat=True)), {'k1', 'none'})
        self.assertEqual(list(FindingDecision.objects.values_list('project_id', flat=True)), [self.project.pk])
        self.assertEqual(sorted(AIUsage.objects.values_list('project_id', flat=True), key=str), sorted([None, self.project.pk], key=str))  # the cost stays
