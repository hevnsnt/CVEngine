"""Recheck, part 1 (de2c0ca6). Every test states the rule; a failing one is a defect. Nothing is sent and no scanner is run."""
import threading
import time
from pathlib import Path
from unittest import mock

from django.db import connection, connections
from django.test import TestCase, TransactionTestCase
from django.utils import timezone

from agentapi.models import ScannerWork, SentinelTask
from cveFeed import maintenance, safe_tools, secrets_scan, validation, version_sources, waf_fingerprint, wpscan_scan
from cveFeed.models import AIUsage, FindingDecision, RouteAuth
from dashboard.models import Org, Project
from startScan.models import EndPoint, Subdomain
from tests.test_proof_path import Base
from tests.test_safe_tools import Shipped

ROOT = Path(__file__).resolve().parents[2]
URL = 'https://plc.example.com:9600/'


class StoredUrlTests(Shipped, Base):
    """An address an earlier release stored (a page discovery found on 9600) is a request to the port as well."""

    def setUp(self):
        super().setUp()
        self.sub = self.host('plc.example.com', '1.0', '192.0.2.10')
        Subdomain.objects.filter(pk=self.sub.pk).update(http_url=URL, http_status=200)
        self.sub.refresh_from_db()
        self.assertTrue(safe_tools.syn_only(9600))  # control

    def test_waf(self):
        with mock.patch('cveFeed.nuclei_scan.scan_targets', return_value=({self.sub.name}, set(), set())):
            sites = [url for _sub, url in waf_fingerprint.web_sites(self.scan)]
        print('FR waf', sites)
        self.assertFalse([u for u in sites if ':9600' in u])

    def test_wpscan(self):
        print('FR wpscan', wpscan_scan._base_of(self.sub))
        self.assertNotIn(':9600', wpscan_scan._base_of(self.sub))

    def test_version_read_of_a_page_that_was_found(self):
        EndPoint.objects.create(scan_history=self.scan, target_domain=self.domain, subdomain=self.sub, http_url=URL + 'phpinfo.php', http_status=200,
                                discovered_date=timezone.now())
        plan = version_sources.plan(self.project.pk, [self.sub])
        bases = [base for entry in plan.values() for _source, base in entry['reads']]
        print('FR version', bases)
        self.assertFalse([b for b in bases if ':9600' in b])

    def route(self):
        return RouteAuth.objects.create(project=self.project, domain=self.domain, host=self.sub.name, url=URL + 'app', path='/app', http_status=200,
                                        content_type='text/html', auth_state='open', checked_at=timezone.now())

    def test_secrets(self):
        self.route()
        urls = [u for entry in secrets_scan.plan(self.project.pk).values() for u in entry['urls']]
        print('FR secrets', urls)
        self.assertFalse([u for u in urls if ':9600' in u])

    def test_check_of_a_stored_route(self):
        route = self.route()
        row = mock.Mock(kind='route_auth', host=self.sub.name, project_id=self.project.pk)
        checks, _notes = validation.plan_checks(validation.subject_for(row, route), 'sig', ('', ''))
        print('FR route check', [(c['kind'], c['target']) for c in checks])
        self.assertFalse([c for c in checks if ':9600' in str(c['target'])])

    def test_queued_tasks(self):
        """The hand-out is the one place every path goes through."""
        passes = [kind for kind, target in (
            ('waf', {'url': URL}), ('wpscan', {'url': URL}), ('nuclei_light', {'targets': ['plc.example.com:9600']}), ('nuclei_deep', {'targets': ['192.0.2.10:502']}),
            ('page_read', {'requests': [{'url': URL}]}), ('testssl', {'host': 'plc.example.com', 'port': 44818}), ('ssh_probe', {'address': '192.0.2.10', 'port': 9600}),
            ('secrets_scan', {'hosts': [{'host': 'plc.example.com', 'urls': [URL]}]})) if not safe_tools.no_longer_allowed(kind, target)]
        self.assertTrue(safe_tools.no_longer_allowed('nmap_verify', {'ports': [9600]}))  # control
        print('FR handed out', passes)
        self.assertEqual(passes, [])


class LeftBehindTests(Base):
    def test_it_takes_only_what_is_left_behind(self):
        gone = Project.objects.create(name='Gone', slug='gone', org=self.org, insert_date=timezone.now())
        hidden = Project.objects.create(name='Leaving', slug='leaving', org=self.org, insert_date=timezone.now(), deleting_at=timezone.now())
        task = SentinelTask.objects.create(project=self.project, kind='nmap', target={}, status='done')
        old = SentinelTask.objects.create(project=self.project, kind='nmap', target={}, status='done')
        ScannerWork.objects.create(key='k1', kind='nmap', unit='a', task=task)
        ScannerWork.objects.create(key='k2', kind='nmap', unit='b', task=old)
        ScannerWork.objects.create(key='k3', kind='nmap', unit='c', open_task=task.pk)
        for p in (self.project, gone, hidden):
            FindingDecision.objects.create(project=p, key='k')
            AIUsage.objects.create(provider='a', stage='t', status='succeeded', project=p)
        AIUsage.objects.create(provider='a', stage='t', status='succeeded')
        with connection.cursor() as c:
            c.execute('DELETE FROM dashboard_project WHERE id = %s', [gone.pk])
            c.execute('DELETE FROM agentapi_sentineltask WHERE id = %s', [old.pk])
        self.assertEqual(maintenance.prune_left_behind(), 3)
        self.assertEqual(set(ScannerWork.objects.values_list('key', flat=True)), {'k1', 'k3'})
        self.assertEqual(set(FindingDecision.objects.values_list('project_id', flat=True)), {self.project.pk, hidden.pk})
        self.assertEqual(AIUsage.objects.count(), 4)
        self.assertEqual(maintenance.prune_left_behind(), 0)


class LeftBehindInUseTests(Base):
    def test_a_row_whose_next_task_is_under_way_survives(self):
        """Left behind by the older release, then used again after the update (``once_a_day.opened`` sets only ``open_task``)."""
        from types import SimpleNamespace

        from agentapi import once_a_day
        old = SentinelTask.objects.create(project=self.project, kind='nmap', target={}, status='done')
        ScannerWork.objects.create(key='k', kind='nmap', unit='a', task=old, finished_at=timezone.now() - timezone.timedelta(days=9))
        with connection.cursor() as c:
            c.execute('DELETE FROM agentapi_sentineltask WHERE id = %s', [old.pk])
        new = SentinelTask.objects.create(project=self.project, kind='nmap', target={}, status='running')
        once_a_day.opened(new, SimpleNamespace(rows=[('k', 'a')], kind='nmap'))
        self.assertEqual(ScannerWork.objects.get(key='k').open_task, new.pk)  # control
        maintenance.prune_left_behind()
        self.assertTrue(ScannerWork.objects.filter(key='k', open_task=new.pk).exists())


class LeftBehindRaceTests(TransactionTestCase):
    def race(self, old_gone):
        """A stage notes a finished task on a row (``once_a_day.ended``) while the cleanup runs."""
        now = timezone.now()
        project = Project.objects.create(name='R', slug='r', org=Org.objects.create(name='R', slug='r'), insert_date=now)
        old = SentinelTask.objects.create(project=project, kind='nmap', target={}, status='done')
        row = ScannerWork.objects.create(key='k', kind='nmap', unit='a', task=old)
        if old_gone:
            with connection.cursor() as c:
                c.execute('DELETE FROM agentapi_sentineltask WHERE id = %s', [old.pk])
        out, other = {}, connections.create_connection('default')
        try:
            other.set_autocommit(False)
            with other.cursor() as c:
                c.execute("INSERT INTO agentapi_sentineltask SELECT (jsonb_populate_record(t, '{\"id\": 999999}')).* FROM agentapi_sentineltask t LIMIT 1") if not old_gone else None
                c.execute('UPDATE agentapi_scannerwork SET task_id = %s, finished_at = now() WHERE id = %s', [999999, row.pk])

            def clean():
                try:
                    out['n'] = maintenance.prune_left_behind()
                finally:
                    connection.close()
            if old_gone:
                # the new task was committed just after the cleanup's statement began: made by a third connection while the cleanup waits for the row
                third = connections.create_connection('default')
            thread = threading.Thread(target=clean)
            thread.start()
            time.sleep(1.5)
            if old_gone:
                with third.cursor() as c:
                    c.execute('SELECT id FROM dashboard_project LIMIT 1')
                    pid = c.fetchone()[0]
                third.close()
                SentinelTask.objects.create(pk=999999, project_id=pid, kind='nmap', target={}, status='done')
            other.commit()
            thread.join(20)
        finally:
            other.close()
        return out.get('n'), ScannerWork.objects.filter(key='k').exists()

    def test_a_row_of_a_live_task_survives(self):
        print('FR race, live', got := self.race(False))
        self.assertTrue(got[1])

    def test_a_left_behind_row_that_is_used_again_at_that_moment_survives(self):
        print('FR race, left behind', got := self.race(True))
        self.assertTrue(got[1])


class RollbackDocTests(TestCase):
    def test_the_rollback_keeps_the_compose_files_of_the_install(self):
        text = (ROOT / 'docs/UPGRADE.md').read_text()
        steps = text[text.index('**A rollback to 1.5.6.1**'):][:1600]
        makefile = (ROOT / 'Makefile').read_text()
        self.assertIn('COMPOSE_ALL_FILES := -f docker-compose.yml\n', makefile)  # make up knows no other file
        self.assertTrue('make up' not in steps or 'CVENGINE_COMPOSE_FILES' in steps or 'overlay' in steps, steps[:700])
