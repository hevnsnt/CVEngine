"""Deleting a project or an organization in the background (cveFeed.tenant_delete).

The request marks it and answers 202; the project leaves every view and no Sentinel works for it; a Celery job removes its rows bottom-up, each
table by its own key, in small batches under a statement limit, and the project row last. The job resumes after it is interrupted, finishes a
project an older release deleted part way, removes exactly the rows one Django cascade removed (and nothing of any other project), keeps going
when the database cuts a batch off, and never holds a lock a Sentinel's claim waits on.
"""
import json
import threading
import time
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.db import OperationalError, connection, transaction
from django.test import TransactionTestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi import db_timeout
from agentapi.models import SentinelTask
from cveFeed import admin_api, bounded_delete, tenant_delete
from cveFeed.models import AgentActivity, AutomaticValidation, ServiceRun
from dashboard.models import AuditLog, Org, OrgMembership, Project, ProjectMembership
from startScan.models import IpAddress, ScanHistory, Subdomain
from targetApp.models import Domain
from tenancy import deleting, roles
from tests.test_bounded_delete import Fixture, snapshot


def quick():
    """Small batches and no pauses, so a test fixture of a few dozen rows goes through many batches."""
    return mock.patch.multiple(tenant_delete, FIRST_BATCH=2, MAX_BATCH=3, PAUSE=0)


class Base(Fixture):
    def setUp(self):
        super().setUp()
        cache.delete(deleting.KEY)
        for kind, pk in (('project', p.pk) for p in (self.a1, self.a2, self.b1)):
            cache.delete(tenant_delete.LOCK_KEY.format(kind=kind, pk=pk))
            cache.delete(tenant_delete.PROGRESS_KEY.format(kind=kind, pk=pk))
        self.queued = []
        patcher = mock.patch.object(tenant_delete, 'enqueue', side_effect=lambda kind, pk, countdown=0: self.queued.append((kind, pk)))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(cache.delete, deleting.KEY)

    def start(self, project, actor=None):
        with self.captureOnCommitCallbacks(execute=True):
            out = admin_api.projects_delete(self.request(project.name), actor or self.admin, project.pk)
        return out


class StartTests(Base):
    def setUp(self):
        super().setUp()
        self.fill(self.a1, 'one.test')
        self.fill(self.b1, 'other.test')

    def test_the_request_answers_202_at_once_and_the_project_leaves_every_view_but_the_admin_list(self):
        before = len(snapshot()['startScan.Subdomain'])
        with CaptureQueriesContext(connection) as ctx:
            out = self.start(self.a1)
        self.assertEqual(out, ({'deleting': True, 'id': self.a1.pk, 'name': 'A1'}, 202))
        self.assertFalse([q for q in ctx.captured_queries if q['sql'].startswith('DELETE')])  # the request deletes nothing itself
        self.assertEqual(len(snapshot()['startScan.Subdomain']), before)
        self.assertEqual(self.queued, [('project', self.a1.pk)])  # the job is queued once the mark commits
        self.assertFalse(Project.objects.filter(pk=self.a1.pk).exists())  # every page, picker and Sentinel scope reads projects this way
        self.assertTrue(Project.all_objects.filter(pk=self.a1.pk, deleting_at__isnull=False).exists())
        root = User.objects.create_superuser('root', password='x')
        for user in (root, self.admin, self.proj_user):  # an App Admin's All projects too, and a member of the project
            allowed = roles.allowed_project_ids(user)
            self.assertNotIn(self.a1.pk, allowed, user.username)
        self.assertIn(self.b1.pk, roles.allowed_project_ids(root))
        listed = {p['name']: p['deleting'] for p in admin_api.projects_list(None, self.admin)['results']}
        self.assertEqual(listed, {'A1': True, 'A2': False})  # administration shows it as "Deleting A1..." until it is gone
        start = AuditLog.objects.get(action='project.delete.start')
        self.assertEqual((start.target, start.actor_id, start.detail['project_id']), ('A1', self.admin.pk, self.a1.pk))
        # asking again queues the job again (how a deletion left part way is finished) and writes no second start entry
        self.start(self.a1)
        self.assertEqual((self.queued[-1], AuditLog.objects.filter(action='project.delete.start').count()), (('project', self.a1.pk), 1))

    def test_no_sweep_starts_work_for_a_project_being_deleted(self):
        from cveFeed import conductor
        from cveFeed.bounty_gate import Gate
        Domain.objects.filter(project__in=(self.a1, self.b1)).update(discovery_mode=Domain.DISCOVERY_STANDARD)
        later = timezone.now() + timedelta(days=365)  # every target is due

        def due():
            return set(Domain.objects.filter(pk__in=conductor.next_targets(10, now=later)).values_list('project_id', flat=True))
        self.assertTrue({self.a1.pk, self.b1.pk} <= due(), due())
        self.start(self.a1)
        self.assertIn(self.a1.pk, conductor.bounty_blocked_projects())  # the set every unattended sweep skips
        self.assertTrue(Gate().project_blocked(self.a1.pk))
        self.assertNotIn(self.a1.pk, due())
        self.assertIn(self.b1.pk, due())

    def test_only_an_admin_of_its_organization_may_delete_it_and_the_name_must_match(self):
        with self.assertRaises(admin_api.AdminError) as wrong:
            admin_api.projects_delete(self.request('nope'), self.admin, self.a1.pk)
        self.assertEqual(wrong.exception.status, 400)
        with self.assertRaises(admin_api.AdminError) as foreign:
            admin_api.projects_delete(self.request('B1'), self.admin, self.b1.pk)
        self.assertEqual(foreign.exception.status, 404)
        self.assertFalse(Project.all_objects.filter(deleting_at__isnull=False).exists())

    def test_the_admin_page_marks_the_row_and_takes_it_out_when_it_is_gone(self):
        src = open('static/cve/admin.js').read()
        self.assertIn('`Deleting ${p.name}...`', src)
        self.assertIn('`Deleting ${o.name}...`', src)
        self.assertIn('watchDeletions(panel, "projects")', src)
        self.assertIn('watchDeletions(panel, "orgs")', src)


class EquivalenceTests(Base):
    def setUp(self):
        super().setUp()
        self.fill(self.a1, 'one.test')
        self.fill(self.a1, 'two.test')
        self.fill(self.a2, 'kept.test')
        self.fill(self.b1, 'other.test')

    def test_a_project_delete_removes_the_same_rows_and_files_as_one_cascade_and_nothing_of_another_project(self):
        rows, removed, _ = self.expected(lambda: Project.all_objects.get(pk=self.a1.pk).delete())
        others = {p.pk: (Domain.objects.filter(project=p).count(), Subdomain.objects.filter(target_domain__project=p).count(),
                         AgentActivity.objects.filter(project=p).count()) for p in (self.a2, self.b1)}
        self.start(self.a1)
        with quick(), self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(tenant_delete.run_project(self.a1.pk), 'done')
        self.assertSameDatabase(rows, removed)
        self.assertEqual(len(removed), 6)  # the screenshot files of its hosts, through the delete signal
        self.assertEqual(others, {p.pk: (Domain.objects.filter(project=p).count(), Subdomain.objects.filter(target_domain__project=p).count(),
                                         AgentActivity.objects.filter(project=p).count()) for p in (self.a2, self.b1)})
        finish = AuditLog.objects.get(action='project.delete')
        self.assertEqual((finish.target, finish.actor_id, finish.detail['finished']), ('A1', self.admin.pk, True))
        self.assertGreater(finish.detail['rows'], 50)
        self.assertNotIn(self.a1.pk, deleting.ids())
        self.assertEqual([p['name'] for p in admin_api.projects_list(None, self.admin)['results']], ['A2'])

    def test_every_delete_statement_is_one_table_and_one_small_batch_of_its_own_ids(self):
        self.start(self.a1)
        with quick(), CaptureQueriesContext(connection) as ctx:
            tenant_delete.run_project(self.a1.pk)
        # the job's own deletes (a membership's delete signal also refreshes the person's permissions, through Django's auth tables)
        deletes = [q['sql'] for q in ctx.captured_queries if q['sql'].startswith('DELETE') and not q['sql'].startswith('DELETE FROM "auth_')]
        self.assertGreater(len(deletes), 40)
        for sql in deletes:
            self.assertNotIn(' JOIN ', sql)
            self.assertNotIn('SELECT', sql)  # never a delete of "every row under the project" in one statement
            inside = sql[sql.index(' IN (') + 5:sql.rindex(')')]
            self.assertLessEqual(len(inside.split(',')), 3, sql)  # at most MAX_BATCH ids
        reads = [q['sql'] for q in ctx.captured_queries if q['sql'].startswith('SELECT') and 'LIMIT' in q['sql'] and '"id" AS "pk"' in q['sql']]
        self.assertTrue(reads and all(not sql.rstrip().endswith('LIMIT 1000') or 'IN (' in sql for sql in reads))

    def test_an_organization_delete_removes_the_same_rows_as_one_cascade(self):
        root = User.objects.create_superuser('root', password='x')

        def old():
            for project in Project.all_objects.filter(org=self.org_a):
                project.delete()
            Org.objects.get(pk=self.org_a.pk).delete()
        rows, removed, _ = self.expected(old)
        cache.delete(tenant_delete.LOCK_KEY.format(kind='org', pk=self.org_a.pk))
        with self.captureOnCommitCallbacks(execute=True):
            out = admin_api.orgs_delete(self.request('A', delete_projects=True), root, self.org_a.pk)
        self.assertEqual(out, ({'deleting': True, 'id': self.org_a.pk, 'name': 'A', 'projects': 2}, 202))
        self.assertEqual(self.queued, [('org', self.org_a.pk)])
        self.assertFalse(Project.objects.filter(org=self.org_a).exists())
        self.assertTrue(admin_api.org_dict(Org.objects.get(pk=self.org_a.pk))['deleting'])
        with quick():
            self.assertEqual(tenant_delete.run_org(self.org_a.pk), 'done')
        self.assertSameDatabase(rows, removed)
        self.assertEqual([a.action for a in AuditLog.objects.filter(action__startswith='org.delete').order_by('id')], ['org.delete.start', 'org.delete'])
        self.assertTrue(Project.objects.filter(pk=self.b1.pk).exists())


class ResumeTests(Base):
    def setUp(self):
        super().setUp()
        self.fill(self.a1, 'one.test')
        self.fill(self.b1, 'other.test')

    def test_a_run_that_stops_part_way_keeps_its_work_and_the_next_run_queued_by_resume_finishes(self):
        rows, removed, _ = self.expected(lambda: Project.all_objects.get(pk=self.a1.pk).delete())
        total = lambda: sum(len(v) for v in snapshot().values())  # noqa: E731
        self.start(self.a1)
        before = total()
        ticks = iter(range(10 ** 6))
        with quick(), mock.patch.object(tenant_delete, '_clock', side_effect=lambda: next(ticks)):
            self.assertEqual(tenant_delete.run_project(self.a1.pk, slice_seconds=30), 'more')  # its time is up part way
        connection.check_constraints()  # nothing points at a deleted row
        self.assertLess(total(), before)  # the batches done stay done
        self.assertTrue(Project.all_objects.filter(pk=self.a1.pk).exists())
        self.assertFalse(AuditLog.objects.filter(action='project.delete').exists())
        self.queued.clear()
        self.assertEqual(tenant_delete.resume(), 1)  # a lost run (a restart, a timeout) is queued again
        self.assertEqual(self.queued, [('project', self.a1.pk)])
        with quick():
            self.assertEqual(tenant_delete.run_project(self.a1.pk), 'done')
        self.assertSameDatabase(rows, removed)
        self.assertEqual([a.action for a in AuditLog.objects.filter(action__startswith='project.delete').order_by('id')],
                         ['project.delete.start', 'project.delete'])
        self.assertEqual(tenant_delete.resume(), 0)

    def test_a_worker_killed_mid_run_leaves_its_lock_and_the_job_is_picked_up_when_the_lock_expires(self):
        self.start(self.a1)
        real = tenant_delete.delete_rows
        calls = []

        def dies(model, ids):
            calls.append(model)
            if len(calls) == 5:
                raise SystemExit('worker killed')
            return real(model, ids)
        with quick(), mock.patch.object(tenant_delete, 'delete_rows', side_effect=dies), mock.patch.object(tenant_delete, '_unlock'):
            with self.assertRaises(SystemExit):
                tenant_delete.run_project(self.a1.pk)
        self.queued.clear()
        self.assertEqual(tenant_delete.run_project(self.a1.pk), 'busy')  # its lock still stands: a second run does not start beside it
        self.assertEqual(tenant_delete.resume(), 0)
        cache.delete(tenant_delete.LOCK_KEY.format(kind='project', pk=self.a1.pk))  # the lock's time runs out
        self.assertEqual(tenant_delete.resume(), 1)
        with quick():
            self.assertEqual(tenant_delete.run_project(self.a1.pk), 'done')
        self.assertFalse(Project.all_objects.filter(pk=self.a1.pk).exists())
        self.assertTrue(Project.objects.filter(pk=self.b1.pk).exists())

    def test_a_project_an_older_release_deleted_part_way_is_finished_cleanly(self):
        """What an older release's request left after its statement was cut off: some tables drained, everything else in place."""
        rows, removed, _ = self.expected(lambda: Project.all_objects.get(pk=self.a1.pk).delete())
        bounded_delete.drain_below(Project, [self.a1.pk], keep=(ProjectMembership,), only=(ServiceRun, AutomaticValidation), batch=2)
        first = list(AgentActivity.objects.filter(project=self.a1).order_by('pk').values_list('pk', flat=True)[:2])
        AgentActivity.objects.filter(pk__in=first).delete()  # the batch of activity rows that was cut off had not committed; say one before it had
        connection.check_constraints()
        self.assertTrue(Project.all_objects.filter(pk=self.a1.pk).exists())
        self.start(self.a1)
        with quick():
            self.assertEqual(tenant_delete.run_project(self.a1.pk), 'done')
        self.assertSameDatabase(rows, removed)


class SlowDatabaseTests(TransactionTestCase):
    """A real statement limit in Postgres (not a mocked error), on a table whose deletes are made slow by a trigger, as they were on the host."""

    def setUp(self):
        now = timezone.now()
        self.org = Org.objects.create(name='Big', slug='big')
        self.big = Project.objects.create(name='Big', slug='big', insert_date=now, org=self.org)
        self.other = Project.objects.create(name='Other', slug='other-big', insert_date=now, org=self.org)
        AgentActivity.objects.bulk_create([AgentActivity(kind='scan', message=f'm{n}', project=self.big) for n in range(300)])
        AgentActivity.objects.bulk_create([AgentActivity(kind='scan', message=f'o{n}', project=self.other) for n in range(20)])
        with connection.cursor() as cursor:
            cursor.execute('CREATE OR REPLACE FUNCTION tenant_delete_test_slow() RETURNS trigger LANGUAGE plpgsql AS '
                           '$$ BEGIN PERFORM pg_sleep(0.01); RETURN OLD; END $$')
            cursor.execute('CREATE TRIGGER tenant_delete_test_slow BEFORE DELETE ON "cveFeed_agentactivity" FOR EACH ROW EXECUTE FUNCTION tenant_delete_test_slow()')
        self.addCleanup(self.drop)
        cache.delete(deleting.KEY)
        cache.delete(tenant_delete.LOCK_KEY.format(kind='project', pk=self.big.pk))

    def drop(self):
        with connection.cursor() as cursor:
            cursor.execute('DROP TRIGGER IF EXISTS tenant_delete_test_slow ON "cveFeed_agentactivity"')
            cursor.execute('DROP FUNCTION IF EXISTS tenant_delete_test_slow()')
        cache.delete(deleting.KEY)

    def test_a_large_project_is_deleted_under_a_low_statement_limit_that_cut_the_old_delete_off(self):
        # the old way: one 2,000 row batch in one statement, under the same limit, is cut off (the host's error)
        with self.assertRaises(OperationalError) as cut:
            with db_timeout.bounded(500):
                bounded_delete.drain(AgentActivity._base_manager.filter(project=self.big))
        self.assertTrue(db_timeout.hit(cut.exception))
        self.assertEqual(AgentActivity.objects.filter(project=self.big).count(), 300)
        Project.all_objects.filter(pk=self.big.pk).update(deleting_at=timezone.now())
        with mock.patch.multiple(tenant_delete, STATEMENT_MS=500, STEP_SECONDS=0.3, FIRST_BATCH=200, PAUSE=0), \
                mock.patch.object(tenant_delete.logger, 'info') as said:
            started = time.monotonic()
            self.assertEqual(tenant_delete.run_project(self.big.pk), 'done')
        self.assertLess(time.monotonic() - started, 60)
        self.assertTrue(any('was cut off' in str(c.args[0]) for c in said.call_args_list))  # it was cut off, made the batch smaller and went on
        self.assertFalse(AgentActivity.objects.filter(project_id=self.big.pk).exists())
        self.assertFalse(Project.all_objects.filter(pk=self.big.pk).exists())
        self.assertEqual(AgentActivity.objects.filter(project=self.other).count(), 20)


class SentinelClaimTests(TransactionTestCase):
    """A Sentinel keeps getting the work of other projects while a project is being deleted, and is never handed the deleted project's."""

    def setUp(self):
        from tests.test_sentinels import build_world, reset_rates
        build_world(self)
        reset_rates(self.tokens)
        now = timezone.now()
        self.pc = Project.objects.create(name='C', slug='sen-c', insert_date=now, org=self.org1)
        dc = Domain.objects.create(name='c.example', project=self.pc, insert_date=now)
        scan = ScanHistory.objects.create(domain=dc, scan_type=self.scan.scan_type, start_scan_date=now, scan_status=1, results_dir='/tmp')
        Subdomain.objects.create(scan_history=scan, target_domain=dc, name='www.c.example').ip_addresses.add(IpAddress.objects.create(address='192.0.2.51'))
        cache.delete(deleting.KEY)
        self.addCleanup(cache.delete, deleting.KEY)
        for kind, pk in (('project', self.pc.pk),):
            cache.delete(tenant_delete.LOCK_KEY.format(kind=kind, pk=pk))

    def claim(self):
        from tests.test_agentapi import call
        return call(self.tokens['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})

    def test_claims_go_on_during_a_delete_and_never_hand_out_the_deleted_projects_work(self):
        from tests.test_sentinels import register_sentinel
        status, _ = register_sentinel(self.tokens['dana'], scope={'orgs': ['one']})
        self.assertEqual(status, 201)
        mine = SentinelTask.objects.create(project=self.pc, kind='nmap', target={'addresses': ['192.0.2.51']}, ips=['192.0.2.51'], priority=9)
        with mock.patch.object(tenant_delete, 'enqueue'):
            tenant_delete.start_project(self.dana, self.pc)
        self.assertEqual(deleting.ids(), {self.pc.pk})
        other = SentinelTask.objects.create(project=self.pa, kind='nmap', target={'addresses': ['192.0.2.50']}, ips=['192.0.2.50'])
        # a batch of the deletion holds its rows locked (the deleted project's queued task among them) while the Sentinel asks for work
        holding, release = threading.Event(), threading.Event()

        def batch():
            try:
                with transaction.atomic():
                    tenant_delete.delete_rows(AgentActivity, list(AgentActivity.objects.filter(project=self.pc).values_list('pk', flat=True)))
                    SentinelTask.objects.select_for_update().filter(pk=mine.pk).first()
                    holding.set()
                    release.wait(20)
            finally:
                connection.close()
        worker = threading.Thread(target=batch)
        worker.start()
        try:
            self.assertTrue(holding.wait(10))
            started = time.monotonic()
            status, body = self.claim()
            took = time.monotonic() - started
        finally:
            release.set()
            worker.join(30)
        self.assertEqual(status, 200)
        self.assertEqual(body['task']['id'], other.pk)  # the other project's work, at once
        self.assertLess(took, 5)
        status, body = self.claim()
        self.assertIsNone(body['task'])  # the deleted project's task is never handed out
        mine.refresh_from_db()
        self.assertEqual((mine.status, mine.agent_id), ('queued', None))
        # the same task is handed out once the project is no longer being deleted: the mark is what kept it back
        Project.all_objects.filter(pk=self.pc.pk).update(deleting_at=None)
        deleting.refresh()
        status, body = self.claim()
        self.assertEqual(body['task']['id'], mine.pk)


class SchemaTests(Base):
    def test_every_key_a_delete_reads_or_clears_is_indexed_so_no_statement_scans_a_whole_table(self):
        from django.apps import apps  # noqa: F401
        bad = []
        planned = {m for m, _ in bounded_delete.plan(Project)} | {m for m, _ in bounded_delete.plan(Org)} | {Project, Org}

        def indexed(model, name):
            field = model._meta.get_field(name)
            if field.db_index or field.unique or field.primary_key:
                return True
            firsts = [idx.fields[0].lstrip('-') for idx in model._meta.indexes if idx.fields]
            firsts += [c.fields[0] for c in model._meta.constraints if getattr(c, 'fields', None)]
            firsts += [ut[0] for ut in model._meta.unique_together]
            return any(model._meta.get_field(f).column == field.column for f in firsts)
        for model in planned:
            form = tenant_delete.shape(model)
            for other, name in form.cascade + form.protect + form.links + [(o, n) for o, n, _ in form.set_null]:
                if not indexed(other, name):
                    bad.append(f'{other._meta.label}.{name}')
        self.assertEqual(bad, [])


class AdminRouteTests(Base):
    def test_the_route_answers_202_and_the_job_removes_the_row_from_the_list(self):
        from tests.test_admin import api, client_for
        self.fill(self.a1, 'one.test', scans=1)
        c = client_for(self.admin)
        with self.captureOnCommitCallbacks(execute=True):
            status, data = api(c, 'DELETE', f'projects/{self.a1.pk}', {'confirm': 'A1'})
        self.assertEqual((status, data['deleting']), (202, True))
        self.assertEqual({p['name']: p['deleting'] for p in api(c, 'GET', 'projects')[1]['results']}, {'A1': True, 'A2': False})
        with quick():
            tenant_delete.run_project(self.a1.pk)
        self.assertEqual([p['name'] for p in api(c, 'GET', 'projects')[1]['results']], ['A2'])
        actions = [a['action'] for a in api(c, 'GET', 'audit')[1]['results'] if a['action'].startswith('project.delete')]
        self.assertEqual(actions, ['project.delete', 'project.delete.start'])  # newest first
        self.assertEqual(OrgMembership.objects.filter(org=self.org_a).count(), 3)  # the organization's people stay
