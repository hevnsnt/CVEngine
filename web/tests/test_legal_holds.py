"""Counsel's log retention rulings (cveFeed.legal_holds, cveFeed.maintenance): the audit purge (CVENGINE_AUDIT_RETENTION_DAYS) with legal records
exempt, the lawful erasure override through the append only trigger, and legal holds on a project or an API key."""
import datetime
import io
import json
import os
import tarfile
import tempfile
from unittest import mock

from django.contrib.auth.models import User
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection, transaction
from django.test import TestCase
from django.utils import timezone

from agentapi.auth import create_token
from cveFeed import legal_holds, maintenance
from cveFeed.models import ApiCall, LegalHold, McpCall
from dashboard.models import AuditLog

NOW = timezone.now()


def ago(days):
    return timezone.now() - datetime.timedelta(days=days)


def api_call(days, **values):
    return ApiCall.objects.create(at=ago(days), method='GET', path='/api/v1/projects/{slug}/findings', status=200, **values)


def mcp_call(days, **values):
    return McpCall.objects.create(at=ago(days), tool='list_findings', **values)


def audit(days, action='tunable.set', **values):
    row = AuditLog.objects.create(action=action, **values)
    AuditLog.objects.filter(pk=row.pk).update(created_at=ago(days))
    return row


class Base(TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        patch = mock.patch.dict(os.environ, {'CVENGINE_LOG_ARCHIVE_DIR': self.dir})
        patch.start()
        self.addCleanup(patch.stop)
        self.user = User.objects.create_user('lh-user', password='x')
        self.token, _ = create_token(self.user, 'lh key')

    def archive(self, name, members, days_old):
        path = os.path.join(self.dir, name)
        legal_holds._write_archive(path, members)
        stamp = (timezone.now() - datetime.timedelta(days=days_old)).timestamp()
        os.utime(path, (stamp, stamp))
        return path

    def read(self, path):
        return legal_holds._read_members(path)


class AuditRetentionTests(Base):
    def test_zero_or_unset_keeps_the_audit_log_for_good(self):
        old = audit(4000)
        for value in ('', '0', 'nonsense', '-5'):
            with mock.patch.dict(os.environ, {'CVENGINE_AUDIT_RETENTION_DAYS': value}):
                self.assertEqual(maintenance.audit_retention_days(), 0)
                self.assertEqual(maintenance.prune_audit(timezone.now()), 0)
        self.assertTrue(AuditLog.objects.filter(pk=old.pk).exists())

    def test_365_deletes_older_general_rows_and_keeps_legal_records_and_young_rows(self):
        old, young = audit(400), audit(300)
        records = [audit(400, action=a) for a in sorted(legal_holds.LEGAL_RECORD_ACTIONS)]
        own = [audit(400, action=a) for a in ('legal.hold.place', 'legal.hold.clear', 'legal.erasure')]
        with mock.patch.dict(os.environ, {'CVENGINE_AUDIT_RETENTION_DAYS': '365'}):
            result = maintenance.run()
        self.assertEqual(result['audit_deleted'], 1)
        self.assertFalse(AuditLog.objects.filter(pk=old.pk).exists())
        self.assertEqual(AuditLog.objects.filter(pk__in=[young.pk] + [r.pk for r in records + own]).count(), 1 + len(records) + len(own))
        self.assertNotIn('AuditLog', result['archived'])  # deleted with no archive copy outliving the retention

    def test_the_legal_record_actions_are_the_ones_the_code_writes(self):
        import pathlib
        src = '\n'.join(p.read_text() for p in pathlib.Path(__file__).resolve().parents[1].glob('**/*.py') if 'tests' not in p.parts and p.name != 'legal_holds.py')
        for action in legal_holds.LEGAL_RECORD_ACTIONS:
            self.assertIn(repr(action).strip("'"), src.replace('"', "'"), action)


class ErasureTests(Base):
    def test_a_young_rest_row_is_refused_without_the_override(self):
        row = api_call(1, token_id=self.token.pk)
        with self.assertRaises(Exception) as caught, transaction.atomic():
            ApiCall.objects.filter(pk=row.pk).delete()
        self.assertIn('older than 90 days', str(caught.exception))

    def test_erasure_deletes_young_rows_live_and_archived_and_records_who_why_and_the_reference(self):
        mine, other = api_call(1, token_id=self.token.pk, username='jdoe'), api_call(1, token_id=999, username='someone')
        mcp_mine = mcp_call(2, username='jdoe')
        act = audit(3, actor_name='jdoe')
        path = self.archive('cvengine-logs-20260101T000000Z.tar.gz', {
            'ApiCall.jsonl': [{'id': 1, 'username': 'jdoe', 'at': '2026-01-01 00:00:00+00:00'}, {'id': 2, 'username': 'x'}],
            'AgentActivity.jsonl': [{'id': 5, 'message': 'kept'}]}, days_old=30)
        out = io.StringIO()
        call_command('erase_log_rows', '--table', 'apicall', '--table', 'mcpcall', '--table', 'audit', '--username', 'jdoe', '--reason', 'r',
                     '--reference', 'DSR-1', '--by', 'Jane Admin', stdout=out)
        self.assertIn('would erase', out.getvalue())
        self.assertTrue(ApiCall.objects.filter(pk=mine.pk).exists())  # without --confirm nothing goes
        call_command('erase_log_rows', '--table', 'apicall', '--table', 'mcpcall', '--table', 'audit', '--username', 'jdoe', '--reason',
                     'erasure request', '--reference', 'DSR-1', '--by', 'Jane Admin', '--confirm', stdout=io.StringIO())
        self.assertFalse(ApiCall.objects.filter(pk=mine.pk).exists())
        self.assertTrue(ApiCall.objects.filter(pk=other.pk).exists())
        self.assertFalse(McpCall.objects.filter(pk=mcp_mine.pk).exists())
        self.assertFalse(AuditLog.objects.filter(pk=act.pk).exists())
        members = self.read(path)
        self.assertEqual([r['id'] for r in members['ApiCall.jsonl']], [2])
        self.assertEqual(members['AgentActivity.jsonl'], [{'id': 5, 'message': 'kept'}])
        record = AuditLog.objects.get(action='legal.erasure')
        self.assertEqual((record.actor_name, record.target), ('Jane Admin', 'DSR-1'))
        self.assertEqual((record.detail['reason'], record.detail['reference'], record.detail['by']), ('erasure request', 'DSR-1', 'Jane Admin'))
        self.assertEqual(record.detail['deleted'], {'ApiCall': 1, 'McpCall': 1, 'AuditLog': 1})
        self.assertNotIn('jdoe', json.dumps(record.detail))  # the name used to select rows is kept only as a hash
        self.assertTrue(record.detail['filters']['username'].startswith('sha256:'))

    def test_the_override_is_off_again_after_the_erasure(self):
        legal_holds.erase(['ApiCall'], {'token_id': 12345}, by='a', reason='r', reference='x')
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_setting('cvengine.lawful_erasure', true)")
            self.assertEqual(cursor.fetchone()[0], 'off')

    def test_erasure_needs_a_selector_reason_reference_and_name(self):
        with self.assertRaises(legal_holds.HoldError):
            legal_holds.erase(['ApiCall'], {}, by='a', reason='r', reference='x')
        with self.assertRaises(legal_holds.HoldError):
            legal_holds.erase(['ApiCall'], {'token_id': 1}, by='', reason='r', reference='x')
        with self.assertRaises(CommandError):
            call_command('erase_log_rows', '--table', 'apicall', '--reason', 'r', '--reference', 'x', '--by', 'a', '--confirm')

    def test_legal_records_and_earlier_legal_rows_stay_unless_asked(self):
        ack = audit(5, action='bounty.policy_ack', actor_name='jdoe')
        earlier = audit(5, action='legal.erasure', actor_name='jdoe')
        legal_holds.erase(['AuditLog'], {'username': 'jdoe'}, by='a', reason='r', reference='x')
        self.assertTrue(AuditLog.objects.filter(pk=ack.pk).exists())
        legal_holds.erase(['AuditLog'], {'username': 'jdoe'}, by='a', reason='r', reference='x', include_legal_records=True)
        self.assertFalse(AuditLog.objects.filter(pk=ack.pk).exists())
        self.assertTrue(AuditLog.objects.filter(pk=earlier.pk).exists())


class LegalHoldTests(Base):
    def test_place_and_clear_are_logged(self):
        out = io.StringIO()
        call_command('legal_hold', 'place', '--token-id', str(self.token.pk), '--reason', 'litigation', '--reference', 'Case 1', '--by', 'Jane',
                     stdout=out)
        hold = LegalHold.objects.get()
        self.assertEqual((hold.kind, hold.token_id, hold.token_name), ('token', self.token.pk, 'lh key'))
        placed = AuditLog.objects.get(action='legal.hold.place')
        self.assertEqual((placed.actor_name, placed.detail['reference'], placed.detail['reason']), ('Jane', 'Case 1', 'litigation'))
        call_command('legal_hold', 'list', stdout=out)
        self.assertIn('Case 1', out.getvalue())
        call_command('legal_hold', 'clear', str(hold.pk), '--reason', 'case closed', '--by', 'Jane', stdout=out)
        hold.refresh_from_db()
        self.assertIsNotNone(hold.cleared_at)
        self.assertEqual(AuditLog.objects.get(action='legal.hold.clear').detail['reason'], 'case closed')
        with self.assertRaises(CommandError):
            call_command('legal_hold', 'clear', str(hold.pk), '--reason', 'again', '--by', 'Jane')

    def test_held_rows_outlive_retention_live_and_others_go(self):
        legal_holds.place(by='Jane', reason='r', reference='Case 2', project='held-proj')
        legal_holds.place(by='Jane', reason='r', reference='Case 3', token_id=self.token.pk)
        held_api, free_api = api_call(200, project='held-proj'), api_call(200, project='other')
        key_api = api_call(200, token_id=self.token.pk)
        held_mcp, free_mcp = mcp_call(200, project='held-proj'), mcp_call(200, project='other')
        key_audit = audit(500, detail={'via_token': {'name': 'lh key', 'id': self.token.pk}})
        proj_audit, proj_create = audit(500, detail={'project': 'held-proj'}), audit(500, action='project.create', target='held-proj')
        free_audit = audit(500, detail={'project': 'other'})
        routine = audit(30, action='sentinel.task.claim', detail={'project': 'held-proj'})
        with mock.patch.dict(os.environ, {'CVENGINE_AUDIT_RETENTION_DAYS': '365'}):
            result = maintenance.run()
        for row in (held_api, key_api):
            self.assertTrue(ApiCall.objects.filter(pk=row.pk).exists())
        self.assertFalse(ApiCall.objects.filter(pk=free_api.pk).exists())
        self.assertTrue(McpCall.objects.filter(pk=held_mcp.pk).exists())
        self.assertFalse(McpCall.objects.filter(pk=free_mcp.pk).exists())
        for row in (key_audit, proj_audit, proj_create, routine):
            self.assertTrue(AuditLog.objects.filter(pk=row.pk).exists(), row.action)
        self.assertFalse(AuditLog.objects.filter(pk=free_audit.pk).exists())
        self.assertEqual(result['legal_holds'], 2)

    def test_an_erasure_leaves_held_rows(self):
        legal_holds.place(by='Jane', reason='r', reference='Case 4', token_id=self.token.pk)
        held = api_call(1, token_id=self.token.pk, username='jdoe')
        result = legal_holds.erase(['ApiCall'], {'username': 'jdoe'}, by='a', reason='r', reference='x')
        self.assertTrue(ApiCall.objects.filter(pk=held.pk).exists())
        self.assertEqual((result['ApiCall'], result['held']['ApiCall']), (0, 1))

    def test_expired_archives_keep_held_rows_in_a_hold_archive_until_cleared(self):
        hold = legal_holds.place(by='Jane', reason='r', reference='Case 5', project='held-proj')
        old = self.archive('cvengine-logs-20250101T000000Z.tar.gz', {
            'McpCall.jsonl': [{'id': 1, 'project': 'held-proj'}, {'id': 2, 'project': 'other'}],
            'AuditLog.jsonl': [{'id': 9, 'action': 'x', 'detail': {'project': 'held-proj'}}]}, days_old=400)
        maintenance.run()
        self.assertFalse(os.path.exists(old))
        kept = [n for n in os.listdir(self.dir) if n.startswith(legal_holds.HOLD_PREFIX)]
        self.assertEqual(kept, [f'{legal_holds.HOLD_PREFIX}{hold.pk}-20250101T000000Z.tar.gz'])
        members = self.read(os.path.join(self.dir, kept[0]))
        self.assertEqual(([r['id'] for r in members['McpCall.jsonl']], [r['id'] for r in members['AuditLog.jsonl']]), ([1], [9]))
        maintenance.run()  # still in force: the hold archive stays
        self.assertTrue(os.path.exists(os.path.join(self.dir, kept[0])))
        legal_holds.clear(hold.pk, by='Jane', reason='done')
        maintenance.run()
        self.assertFalse(os.path.exists(os.path.join(self.dir, kept[0])))

    def test_a_cleared_holds_rows_past_the_archive_window_go_without_a_new_archive(self):
        hold = legal_holds.place(by='Jane', reason='r', reference='Case 6', project='held-proj')
        ancient, recent = api_call(600, project='held-proj'), api_call(200, project='held-proj')
        maintenance.run()
        self.assertEqual(ApiCall.objects.filter(pk__in=[ancient.pk, recent.pk]).count(), 2)
        legal_holds.clear(hold.pk, by='Jane', reason='done')
        result = maintenance.run()
        self.assertFalse(ApiCall.objects.filter(pk__in=[ancient.pk, recent.pk]).exists())
        self.assertEqual(result['archived'].get('ApiCall'), 1)  # only the row still inside the archive window is archived

    def test_a_factory_reset_is_refused_while_a_hold_is_in_force(self):
        from cveFeed import factory_reset
        legal_holds.place(by='Jane', reason='r', reference='Case 7', project='held-proj')
        admin = User.objects.create_superuser('lh-admin', password='x')
        with self.assertRaises(RuntimeError), mock.patch.object(factory_reset, '_clear_files'):
            factory_reset.reset(admin)

    def test_a_rest_call_on_a_project_route_records_the_project(self):
        from agentapi import api_log
        request = mock.Mock(method='GET', path='/api/v1/projects/p1/findings', api_route='/api/v1/projects/{slug}/findings', api_project='p1')
        with self.captureOnCommitCallbacks(execute=True):
            api_log.record(request, self.token, 200, 5)
        self.assertEqual(ApiCall.objects.get().project, 'p1')
