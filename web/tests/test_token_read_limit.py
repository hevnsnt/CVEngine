"""The read limit of an API key (agentapi.token_limit) and the REST call log (agentapi.api_log, cveFeed.ApiCall).

Counsel's conditions, one test class each: the limit covers every REST and MCP path that returns OpenVAS NVT text (finding rows and detail,
vulnerabilities, a scan's findings, the host export as REST ZIP and MCP export_host, report downloads); refused requests are logged as well as
answered ones (403 and 404 on another project's rows, 429); the log is append only and pruned only by age, for at least as long as the input
guard keeps its rows and never less than 90 days. The web interface, Sentinels and the AI reviewer are never counted.
"""
import os
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.db import IntegrityError, InternalError, connection, transaction
from django.test import TestCase, override_settings
from django.utils import timezone

from agentapi import api_log, mcp, rest, token_limit
from agentapi.auth import create_token
from cveFeed import maintenance
from cveFeed.models import ApiCall, McpCall
from dashboard.models import Org, Project, ProjectMembership
from tests.test_agentapi import call, rpc
from tests.test_tenancy import client_for

NOW = timezone.now()
# Every REST read that returns OpenVAS NVT text (tests/test_openvas_text_scope.py lists the same surfaces)
NVT_PATHS = (
    'projects/rl-own/findings', 'projects/rl-own/findings/vulnerability/1', 'projects/rl-own/findings/match/1',
    'projects/rl-own/vulnerabilities', 'projects/rl-own/matches', 'projects/rl-own/scans/1/vulnerabilities',
    'projects/rl-own/situations', 'projects/rl-own/situations/www.rl.test', 'projects/rl-own/triage',
    'projects/rl-own/hosts/1/export', 'projects/rl-own/reports/abc123/download', 'orgs/rl-org/reports/abc123/download',
)
NVT_TOOLS = (
    ('list_findings', {'project': 'rl-own'}), ('get_finding', {'project': 'rl-own', 'kind': 'vulnerability', 'finding_id': 1}),
    ('list_vulnerabilities', {'project': 'rl-own'}), ('list_scan_vulnerabilities', {'project': 'rl-own', 'scan_id': 1}),
    ('list_situations', {'project': 'rl-own'}), ('get_situation', {'project': 'rl-own', 'host': 'www.rl.test'}),
    ('export_host', {'project': 'rl-own', 'host_id': 1}), ('get_report', {'project': 'rl-own', 'report_id': 'abc123'}),
)


class Fixture(TestCase):
    @classmethod
    def setUpTestData(cls):
        org = Org.objects.create(name='RL Org', slug='rl-org')
        cls.own = Project.objects.create(name='Own', slug='rl-own', insert_date=NOW, org=org)
        cls.other = Project.objects.create(name='Other', slug='rl-other', insert_date=NOW, org=Org.objects.create(name='RL Two', slug='rl-two'))
        cls.alice = User.objects.create_user('rl-alice', password='x')
        ProjectMembership.objects.create(user=cls.alice, project=cls.own, role='user')
        cls.admin = User.objects.create_superuser('rl-admin', password='x')

    def setUp(self):
        cache.clear()  # the counters live in the cache; a fresh key per test also keeps them apart
        _, self.key = create_token(self.alice, 'rl script')


@override_settings(CVENGINE_TOKEN_READ_LIMIT=1, CVENGINE_TOKEN_READ_WINDOW_SECONDS=600, CVENGINE_TOKEN_DAILY_READ_LIMIT=0)
class EveryNvtPathIsLimitedTests(Fixture):
    def test_every_rest_path_with_nvt_text_answers_429_with_retry_after_once_the_key_is_over(self):
        self.assertEqual(call(self.key, 'GET', '/api/v1/me')[0], 200)  # the one read the window allows
        for path in NVT_PATHS:
            self.assertNotEqual(api_log.route_template('/api/v1/' + path), api_log.UNKNOWN_ROUTE, f'{path} names no route: the test would prove nothing')
            response = self.client.get('/api/v1/' + path, HTTP_AUTHORIZATION=f'Bearer {self.key}')
            self.assertEqual(response.status_code, 429, path)
            self.assertTrue(1 <= int(response['Retry-After']) <= 601, path)
            self.assertEqual(response.json()['retry_after_seconds'], int(response['Retry-After']))

    def test_every_mcp_tool_with_nvt_text_answers_429_with_retry_after_and_is_in_the_history(self):
        tool_names = {t[0] for t in mcp.TOOLS}
        self.assertEqual(call(self.key, 'GET', '/api/v1/me')[0], 200)
        for name, args in NVT_TOOLS:
            self.assertIn(name, tool_names)
            response = self.client.post('/mcp/', data={'jsonrpc': '2.0', 'id': 7, 'method': 'tools/call', 'params': {'name': name, 'arguments': args}},
                                        content_type='application/json', HTTP_AUTHORIZATION=f'Bearer {self.key}')
            self.assertEqual(response.status_code, 429, name)
            self.assertTrue(int(response['Retry-After']) >= 1)
            body = response.json()
            self.assertEqual(body['error']['code'], mcp.RATE_LIMITED_CODE)
            self.assertEqual(body['error']['data']['retry_after_seconds'], int(response['Retry-After']))
            row = McpCall.objects.filter(tool=name).latest('id')
            self.assertFalse(row.ok)
            self.assertTrue(row.error.startswith(mcp.RATE_LIMITED_ERROR))

    def test_the_rule_counts_every_rest_read_and_every_mcp_tool_that_does_not_write(self):
        from agentapi.auth import authenticate
        token = authenticate(self.key)
        for method, pattern, _, _ in rest.ROUTES:
            if method == 'GET':
                request = mock.Mock(method='GET', path='/api/v1/' + pattern)
                self.assertTrue(token_limit.counts_rest(token, request), pattern)
        for name, _, _, _, writes in mcp.TOOLS:
            self.assertEqual(token_limit.counts_tool(token, name, writes), not writes and name not in token_limit.UNCOUNTED_TOOLS, name)
        for name, _ in NVT_TOOLS:
            self.assertFalse(mcp.BY_NAME[name][4], f'{name} is a read')

    def test_a_batch_answers_the_refused_calls_with_their_error_and_retry_after(self):
        call(self.key, 'GET', '/api/v1/me')
        response = self.client.post('/mcp/', data=[{'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'list_projects', 'arguments': {}}}],
                                    content_type='application/json', HTTP_AUTHORIZATION=f'Bearer {self.key}')
        self.assertEqual(response.json()[0]['error']['code'], mcp.RATE_LIMITED_CODE)
        self.assertTrue(int(response['Retry-After']) >= 1)


class ExemptionsAndFailOpenTests(Fixture):
    @override_settings(CVENGINE_TOKEN_READ_LIMIT=1, CVENGINE_TOKEN_DAILY_READ_LIMIT=0)
    def test_the_web_interface_is_never_counted(self):
        browser = client_for(self.alice)
        for _ in range(3):
            self.assertEqual(browser.get('/api/v1/projects/rl-own/findings').status_code, 200)

    def test_sentinel_reviewer_and_inventory_keys_and_heartbeats_are_not_counted(self):
        for scope in ('sentinel', 'reviewer', 'inventory'):
            token, _ = create_token(self.alice, scope, scope=scope, project=self.own if scope == 'inventory' else None)
            self.assertFalse(token_limit.counts_rest(token, mock.Mock(method='GET', path='/api/v1/sentinel')))
            self.assertFalse(token_limit.counts_tool(token, 'list_findings', False))
        full, _ = create_token(self.alice, 'agent')
        self.assertFalse(token_limit.counts_tool(full, 'agent_heartbeat', False))
        self.assertFalse(token_limit.counts_rest(full, mock.Mock(method='POST', path='/api/v1/projects/rl-own/targets')))

    @override_settings(CVENGINE_TOKEN_READ_LIMIT=0, CVENGINE_TOKEN_READ_WINDOW_SECONDS=600, CVENGINE_TOKEN_DAILY_READ_LIMIT=2)
    def test_the_daily_limit_refuses_with_the_seconds_to_midnight_utc(self):
        self.assertEqual(call(self.key, 'GET', '/api/v1/me')[0], 200)
        self.assertEqual(call(self.key, 'GET', '/api/v1/me')[0], 200)
        response = self.client.get('/api/v1/me', HTTP_AUTHORIZATION=f'Bearer {self.key}')
        self.assertEqual(response.status_code, 429)
        self.assertTrue(1 <= int(response['Retry-After']) <= 86401)

    @override_settings(CVENGINE_TOKEN_READ_LIMIT=1, CVENGINE_TOKEN_READ_WINDOW_SECONDS=600, CVENGINE_TOKEN_DAILY_READ_LIMIT=3)
    def test_a_read_refused_in_the_window_does_not_spend_the_day(self):
        token, _ = create_token(self.alice, 'unit')
        clock = 1_000_000_200.0  # 200 s into a window, far from midnight
        self.assertIsNone(token_limit.check(token, now=clock))
        for _ in range(5):
            self.assertIsNotNone(token_limit.check(token, now=clock))
        self.assertIsNone(token_limit.check(token, now=clock + 600))  # the next window: the day has spent 2 of 3
        self.assertIsNone(token_limit.check(token, now=clock + 1200))
        self.assertIsNotNone(token_limit.check(token, now=clock + 1800))

    @override_settings(CVENGINE_TOKEN_READ_LIMIT=1)
    def test_a_broken_cache_lets_reads_through_but_never_a_bad_key(self):
        with mock.patch.object(token_limit.cache, 'incr', side_effect=ConnectionError('redis down')), \
             mock.patch.object(token_limit.cache, 'add', side_effect=ConnectionError('redis down')):
            for _ in range(3):
                self.assertEqual(call(self.key, 'GET', '/api/v1/me')[0], 200)
            self.assertEqual(call('cve_not-a-real-key', 'GET', '/api/v1/me')[0], 401)
            self.assertEqual(call(None, 'GET', '/api/v1/me')[0], 401)

    def test_the_defaults_are_generous(self):
        self.assertEqual(token_limit.limits(), (600, 600, 20000))


class RefusalsAreLoggedTests(Fixture):
    def rows(self):
        return list(ApiCall.objects.order_by('id').values_list('method', 'path', 'status', 'token_name', 'username'))

    def test_an_answered_read_is_logged_with_the_route_template_and_no_query_string(self):
        with self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(call(self.key, 'GET', '/api/v1/projects/rl-own/findings?q=secret-word&status=all')[0], 200)
        self.assertEqual(self.rows(), [('GET', '/api/v1/projects/{slug}/findings', 200, 'rl script', 'rl-alice')])
        self.assertNotIn('secret-word', str(ApiCall.objects.values().get()))
        self.assertNotIn('rl-own', ApiCall.objects.get().path)

    def test_another_projects_rows_are_refused_and_logged(self):
        with self.captureOnCommitCallbacks(execute=True):
            status, _ = call(self.key, 'GET', '/api/v1/projects/rl-other/findings')
            detail, _ = call(self.key, 'GET', '/api/v1/projects/rl-other/findings/vulnerability/999')
        self.assertIn(status, (403, 404))
        self.assertIn(detail, (403, 404))
        self.assertEqual([r[2] for r in self.rows()], [status, detail])

    @override_settings(CVENGINE_TOKEN_READ_LIMIT=1, CVENGINE_TOKEN_DAILY_READ_LIMIT=0)
    def test_a_429_is_logged(self):
        with self.captureOnCommitCallbacks(execute=True):
            call(self.key, 'GET', '/api/v1/me')
            call(self.key, 'GET', '/api/v1/projects/rl-own/hosts/1/export')
        self.assertEqual(self.rows()[-1][:3], ('GET', '/api/v1/projects/{slug}/hosts/{host_id}/export', 429))

    def test_a_key_refused_for_its_scope_is_logged_and_its_own_loop_is_not(self):
        _, sentinel = create_token(self.alice, 'sentinel key', scope='sentinel')
        with self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(call(sentinel, 'GET', '/api/v1/projects/rl-own/findings')[0], 403)
        self.assertEqual(self.rows(), [('GET', '/api/v1/projects/{slug}/findings', 403, 'sentinel key', 'rl-alice')])
        token = ApiCall.objects.get()
        self.assertFalse(api_log.worth_keeping(mock.Mock(scope='sentinel'), 200))
        self.assertFalse(api_log.worth_keeping(mock.Mock(scope='reviewer'), 204))
        self.assertTrue(api_log.worth_keeping(mock.Mock(scope='sentinel'), 429))
        self.assertFalse(api_log.worth_keeping(None, 200))
        self.assertTrue(token.token_id)

    def test_a_refused_mcp_call_on_another_projects_rows_is_in_the_mcp_history(self):
        status, data = rpc(self.key, 'tools/call', {'name': 'list_findings', 'arguments': {'project': 'rl-other'}})
        self.assertEqual(status, 200)
        self.assertTrue(data['result']['isError'])
        row = McpCall.objects.get(tool='list_findings')
        self.assertFalse(row.ok)
        self.assertEqual(row.project, 'rl-other')

    def test_a_session_request_is_not_logged(self):
        with self.captureOnCommitCallbacks(execute=True):
            client_for(self.alice).get('/api/v1/projects/rl-own/findings')
        self.assertFalse(ApiCall.objects.exists())

    def test_app_admins_read_the_log_in_administration_and_others_cannot(self):
        with self.captureOnCommitCallbacks(execute=True):
            call(self.key, 'GET', '/api/v1/projects/rl-other/findings')
        data = client_for(self.admin).get('/cve/api/admin/api-calls?refused=1').json()
        self.assertEqual(data['results'][0]['path'], '/api/v1/projects/{slug}/findings')
        self.assertEqual(data['retention_days'], api_log.retention_days())
        self.assertEqual(data['read_limit'], {'window_limit': 600, 'window_seconds': 600, 'daily_limit': 20000})
        org_admin = User.objects.create_user('rl-orgadmin', password='x')
        from dashboard.models import OrgMembership
        OrgMembership.objects.create(user=org_admin, org=self.own.org, role='admin')
        self.assertEqual(client_for(org_admin).get('/cve/api/admin/api-calls').status_code, 403)


class AppendOnlyRetentionTests(Fixture):
    def row(self, days_old=0):
        return ApiCall.objects.create(at=timezone.now() - timedelta(days=days_old), token_id=1, token_name='k', method='GET',
                                      path='/api/v1/me', status=200)

    def test_the_model_refuses_to_change_a_row(self):
        row = self.row()
        row.status = 500
        with self.assertRaises(TypeError):
            row.save()
        with self.assertRaises(TypeError):
            ApiCall.objects.filter(pk=row.pk).update(status=500)

    def test_the_database_refuses_an_update_and_a_young_delete_from_raw_sql(self):
        row = self.row()
        for sql in ('UPDATE "cveFeed_apicall" SET status = 500 WHERE id = %s', 'DELETE FROM "cveFeed_apicall" WHERE id = %s'):
            with self.assertRaises((InternalError, IntegrityError, Exception)) as caught, transaction.atomic():
                with connection.cursor() as cursor:
                    cursor.execute(sql, [row.pk])
            self.assertIn('cveFeed_apicall', str(caught.exception))
        self.assertEqual(ApiCall.objects.get(pk=row.pk).status, 200)

    def test_an_old_row_is_deleted_by_the_weekly_maintenance_and_a_young_one_kept(self):
        import tempfile
        old, young = self.row(days_old=api_log.retention_days() + 2), self.row(days_old=api_log.MIN_RETENTION_DAYS - 1)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {'CVENGINE_LOG_ARCHIVE_DIR': tmp}):
            result = maintenance.run()
        self.assertEqual(result['archived'].get('ApiCall'), 1)
        self.assertFalse(ApiCall.objects.filter(pk=old.pk).exists())
        self.assertTrue(ApiCall.objects.filter(pk=young.pk).exists())

    def test_retention_matches_the_input_guard_and_is_never_under_90_days(self):
        self.assertIn('ApiCall', maintenance.RETENTION)
        with mock.patch.dict(os.environ, {'CVENGINE_ABUSE_RETENTION_DAYS': '', 'CVENGINE_API_CALL_LOG_RETENTION_DAYS': ''}):
            self.assertEqual(api_log.retention_days(), 90)
        with mock.patch.dict(os.environ, {'CVENGINE_ABUSE_RETENTION_DAYS': '180', 'CVENGINE_API_CALL_LOG_RETENTION_DAYS': '30'}):
            self.assertEqual(api_log.retention_days(), 180)
        with mock.patch.dict(os.environ, {'CVENGINE_ABUSE_RETENTION_DAYS': '30', 'CVENGINE_API_CALL_LOG_RETENTION_DAYS': '400'}):
            self.assertEqual(api_log.retention_days(), 400)
        self.assertEqual(maintenance.OPERATIONAL_RETENTION['AbuseStrike'][1], api_log.MIN_RETENTION_DAYS)

    def test_a_factory_reset_still_wipes_the_log(self):
        from cveFeed import factory_reset
        self.row()
        with mock.patch.object(factory_reset, '_clear_files'):
            factory_reset.reset(self.admin)
        self.assertFalse(ApiCall.objects.exists())
