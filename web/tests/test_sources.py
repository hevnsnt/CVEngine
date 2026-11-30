"""Connected sources (cveFeed.sources, docs/SOURCES.md): the credential is checked with its provider and refused when it reports any write scope,
stored encrypted and write-only, deleted on disconnect, removal and expiry; the GitHub App manifest flow; REST and MCP; where a secret found in a
source is, and the Secrets list grouped by place. Every provider answer here is a fake: no request leaves the test."""
import datetime
import json
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.db import connection
from django.test import TestCase
from django.utils import timezone

from agentapi import secrets_api, sources_api
from agentapi.auth import create_token
from agentapi.services import ApiError, Ctx
from cveFeed import github_app, source_checks, sources
from cveFeed import secrets_inventory as inv
from cveFeed.models import GitHubAppRegistration, SecretOccurrence, SourceConnection
from dashboard.models import AuditLog, Org, Project, ProjectMembership
from tests.test_agentapi import call, tool_call

TOKEN = 'glpat-' + 'Q7w8E9r0T1y2U3i4O5p6'  # a fixture of the real length GitLab issues (glpat- and 20 characters)
GITHUB = 'ghp_' + 'Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2'
FUTURE = (timezone.now() + datetime.timedelta(days=60)).date().isoformat()


class Reply:
    def __init__(self, status=200, data=None, headers=None):
        self.status_code, self._data, self.headers = status, data, headers or {}

    def json(self):
        if self._data is None:
            raise ValueError('no body')
        return self._data


def fake(routes):
    """A stand-in for source_checks._send: the first route whose text is in the URL answers; any other address is a failure of the test."""
    calls = []

    def send(method, url, **kwargs):
        calls.append((method, url, kwargs))
        for part, reply in routes.items():
            if part in url:
                return reply(method, url, kwargs) if callable(reply) else reply
        raise AssertionError(f'unexpected request {method} {url}')
    send.calls = calls
    return send


def rsa_pem():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


class Base(TestCase):
    def setUp(self):
        cache.clear()
        inv.reset_key_cache()
        self.addCleanup(inv.reset_key_cache)
        now = timezone.now()
        self.org = Org.objects.create(name='Src', slug='src-org')
        self.project = Project.objects.create(name='Src', slug='src-p', insert_date=now, org=self.org)
        self.other = Project.objects.create(name='Other', slug='src-other', insert_date=now, org=Org.objects.create(name='O', slug='src-o'))
        self.member = User.objects.create_user('src-member', password='x')
        ProjectMembership.objects.create(user=self.member, project=self.project, role='user')
        self.auditor = User.objects.create_user('src-auditor', password='x')
        ProjectMembership.objects.create(user=self.auditor, project=self.project, role='audit')

    def ctx(self, user=None):
        return Ctx(user=user or self.member, token=None)

    def add(self, body, routes, user=None):
        with mock.patch.object(source_checks, '_send', fake(routes)):
            return sources_api.add_source(self.ctx(user), self.project.slug, body)

    def gitlab(self, scopes=('read_api', 'read_repository')):
        return {'personal_access_tokens/self': Reply(data={'scopes': list(scopes), 'name': 'scan', 'user_id': 7, 'active': True, 'revoked': False,
                                                           'expires_at': FUTURE}),
                '/api/v4/user': Reply(data={'username': 'alice', 'name': 'Alice'}),
                '/api/v4/groups/': Reply(data={'full_path': 'acme'})}


class AddAndStoreTests(Base):
    def test_a_read_only_token_is_stored_encrypted_and_never_returned(self):
        out, status = self.add({'kind': 'gitlab', 'group': 'acme', 'token': TOKEN}, self.gitlab())
        self.assertEqual(status, 201)
        self.assertEqual((out['status'], out['identity']['login'], out['identity']['group']), ('connected', 'alice', 'acme'))
        self.assertEqual(out['scopes'], ['read_api', 'read_repository'])
        self.assertTrue(out['expires_at'].startswith(FUTURE))
        self.assertEqual(out['masked'], f'glpa…{TOKEN[-4:]}')
        listed = sources_api.list_sources(self.ctx(self.auditor), self.project.slug)
        self.assertEqual(listed['count'], 1)
        for text in (json.dumps(out, default=str), json.dumps(listed, default=str),
                     json.dumps(list(AuditLog.objects.values_list('detail', flat=True)), default=str)):
            self.assertNotIn(TOKEN, text)
        conn = SourceConnection.objects.get()
        self.assertEqual(conn.secret, {'token': TOKEN})  # the model reads it back for a task
        with connection.cursor() as cur:
            cur.execute('SELECT secret::text FROM "cveFeed_sourceconnection" WHERE id = %s', [conn.pk])
            self.assertNotIn(TOKEN, cur.fetchone()[0])  # encrypted at rest
        self.assertEqual(AuditLog.objects.filter(action='sources.add').count(), 1)

    def test_a_token_with_a_write_scope_is_refused_and_nothing_is_stored(self):
        with self.assertRaises(ApiError) as caught:
            self.add({'kind': 'gitlab', 'group': 'acme', 'token': TOKEN}, self.gitlab(scopes=('read_repository', 'api')))
        self.assertEqual((caught.exception.status, caught.exception.extra), (400, {'refused': 'write_scope'}))
        self.assertIn('api', caught.exception.message)
        self.assertFalse(SourceConnection.objects.exists())
        refusal = AuditLog.objects.get(action='sources.refused')
        self.assertNotIn(TOKEN, json.dumps(refusal.detail))

    def test_a_read_role_may_not_add(self):
        with self.assertRaises(ApiError) as caught:
            self.add({'kind': 'gitlab', 'group': 'acme', 'token': TOKEN}, self.gitlab(), user=self.auditor)
        self.assertEqual(caught.exception.status, 403)

    def test_github_connects_only_through_the_app(self):
        with self.assertRaises(ApiError) as caught:
            self.add({'kind': 'github', 'organization': 'acme', 'token': GITHUB}, {})
        self.assertIn('GitHub App', caught.exception.message)

    def test_an_already_expired_token_is_refused(self):
        routes = self.gitlab()
        routes['personal_access_tokens/self'] = Reply(data={'scopes': ['read_api'], 'expires_at': '2020-01-01', 'active': True})
        with self.assertRaises(ApiError):
            self.add({'kind': 'gitlab', 'group': 'acme', 'token': TOKEN}, routes)
        self.assertFalse(SourceConnection.objects.exists())

    def test_another_projects_source_is_not_found(self):
        self.add({'kind': 'gitlab', 'group': 'acme', 'token': TOKEN}, self.gitlab())
        conn = SourceConnection.objects.get()
        outsider = User.objects.create_user('src-outsider', password='x')
        ProjectMembership.objects.create(user=outsider, project=self.other, role='user')
        with self.assertRaises(ApiError) as caught:
            sources_api.get_source(self.ctx(outsider), self.other.slug, conn.pk)
        self.assertEqual(caught.exception.status, 404)


class ProviderRefusalTests(Base):
    """Each provider's own report of what a credential may do: a write scope is refused, a read one stored."""

    def refused(self, body, routes, word):
        with self.assertRaises(ApiError) as caught:
            self.add(body, routes)
        self.assertEqual(caught.exception.extra.get('refused'), 'write_scope', caught.exception.message)
        self.assertIn(word, caught.exception.message)
        self.assertFalse(SourceConnection.objects.exists())

    def test_bitbucket(self):
        ws = lambda scopes: {'2.0/workspaces/': Reply(data={'slug': 'acme'}, headers={'X-OAuth-Scopes': scopes})}  # noqa: E731
        self.refused({'kind': 'bitbucket', 'workspace': 'acme', 'token': TOKEN}, ws('repository, repository:write'), 'repository:write')
        out, _ = self.add({'kind': 'bitbucket', 'workspace': 'acme', 'token': TOKEN}, ws('repository, account'))
        self.assertEqual((out['scopes'], out['scopes_reported']), (['account', 'repository'], True))

    def test_gitea(self):
        user = Reply(data={'login': 'bob', 'id': 3})
        self.refused({'kind': 'gitea', 'base_url': 'https://git.example.com', 'organization': 'acme', 'token': TOKEN},
                     {'/api/v1/user': user, '/api/v1/token': Reply(data={'scopes': ['read:repository', 'write:repository']})}, 'write:repository')
        self.refused({'kind': 'gitea', 'base_url': 'https://git.example.com', 'organization': 'acme', 'token': TOKEN},
                     {'/api/v1/user': user, '/api/v1/token': Reply(data={'scopes': ['all']})}, 'all')
        out, _ = self.add({'kind': 'gitea', 'base_url': 'https://git.example.com', 'organization': 'acme', 'token': TOKEN},
                          {'/api/v1/user': user, '/api/v1/token': Reply(404)})
        self.assertFalse(out['scopes_reported'])  # an older Gitea does not say: the page says so

    def test_huggingface(self):
        who = lambda access: {'whoami-v2': Reply(data={'name': 'carol', 'auth': {'accessToken': access}})}  # noqa: E731
        self.refused({'kind': 'huggingface', 'owner': 'acme', 'token': TOKEN}, who({'role': 'write'}), 'role:write')
        fine = {'role': 'fineGrained', 'fineGrained': {'scoped': [{'entity': {'type': 'org', 'name': 'acme'}, 'permissions': ['repo.content.read', 'repo.write']}]}}
        self.refused({'kind': 'huggingface', 'owner': 'acme', 'token': TOKEN}, who(fine), 'repo.write')
        out, _ = self.add({'kind': 'huggingface', 'owner': 'acme', 'token': TOKEN}, who({'role': 'read', 'displayName': 'scan'}))
        self.assertEqual(out['identity']['login'], 'carol')

    def test_container_registry(self):
        import base64

        def token_for(actions):
            claims = base64.urlsafe_b64encode(json.dumps({'access': [{'type': 'repository', 'name': 'acme/app', 'actions': actions}]}).encode()).decode().rstrip('=')
            return Reply(data={'token': f'e30.{claims}.sig'})
        challenge = Reply(401, headers={'WWW-Authenticate': 'Bearer realm="https://auth.example.com/token",service="registry.example.com"'})
        body = {'kind': 'docker', 'base_url': 'https://registry.example.com', 'images': ['acme/app:1.2'], 'username': 'u', 'token': TOKEN}
        self.refused(body, {'registry.example.com/v2/': challenge, 'auth.example.com/token': token_for(['pull', 'push'])}, 'push')
        out, _ = self.add(body, {'registry.example.com/v2/': challenge, 'auth.example.com/token': token_for(['pull'])})
        self.assertEqual(out['scopes'], ['acme/app:pull'])

    def test_jira_and_confluence(self):
        me = Reply(data={'emailAddress': 'd@example.com', 'displayName': 'D', 'accountId': 'x'})
        perms = lambda edit: Reply(data={'permissions': {'BROWSE_PROJECTS': {'havePermission': True}, 'EDIT_ISSUES': {'havePermission': edit}}})  # noqa: E731
        body = {'kind': 'jira', 'base_url': 'https://acme.atlassian.net', 'username': 'd@example.com', 'token': TOKEN}
        self.refused(body, {'myself': me, 'mypermissions': perms(True)}, 'EDIT_ISSUES')
        out, _ = self.add(body, {'myself': me, 'mypermissions': perms(False)})
        self.assertEqual(out['scopes'], ['BROWSE_PROJECTS'])
        SourceConnection.objects.all().delete()
        user = Reply(data={'email': 'd@example.com', 'displayName': 'D'})
        spaces = Reply(data={'results': [{'id': 11}]})
        ops = lambda more: Reply(data={'operations': [{'operation': 'read', 'targetType': 'space'}] + more})  # noqa: E731
        cbody = {'kind': 'confluence', 'base_url': 'https://acme.atlassian.net', 'username': 'd@example.com', 'token': TOKEN}
        self.refused(cbody, {'user/current': user, '/operations': ops([{'operation': 'create', 'targetType': 'page'}]), 'api/v2/spaces': spaces}, 'create:page')
        out, _ = self.add(cbody, {'user/current': user, '/operations': ops([]), 'api/v2/spaces': spaces})
        self.assertEqual(out['scopes'], ['read:space'])

    def test_azure_sas_must_be_read_and_list_with_an_expiry(self):
        se = (timezone.now() + datetime.timedelta(days=30)).strftime('%Y-%m-%dT%H:%M:%SZ')
        url = lambda sp, expiry=se: f'https://acct.blob.core.windows.net/box?sv=2024-11-04&sr=c&sp={sp}&se={expiry}&sig=abc'  # noqa: E731
        self.refused({'kind': 'azure_blob', 'sas_url': url('rwl')}, {}, 'sp=rwl')
        with self.assertRaises(ApiError) as caught:
            self.add({'kind': 'azure_blob', 'sas_url': url('rl', expiry='')}, {})
        self.assertIn('expiry', caught.exception.message)
        out, _ = self.add({'kind': 'azure_blob', 'sas_url': url('rl')}, {'comp=list': Reply(200, data={})})
        self.assertEqual((out['identity']['account'], out['identity']['container'], out['config']['account']), ('acct', 'box', 'acct'))
        self.assertTrue(out['expires_at'])
        self.assertNotIn('sig=abc', json.dumps(out))

    def test_gcs_service_account_with_write_permission(self):
        key = {'type': 'service_account', 'client_email': 'scan@acme.iam.gserviceaccount.com', 'private_key': rsa_pem(), 'project_id': 'acme',
               'private_key_id': 'k' * 40}
        test = lambda held: {'oauth2.googleapis.com/token': Reply(data={'access_token': 'ya29.x'}),  # noqa: E731
                             'testPermissions': Reply(data={'permissions': held})}
        self.refused({'kind': 'gcs', 'bucket': 'acme-data', 'key': json.dumps(key)}, test(['storage.objects.list', 'storage.objects.create']),
                     'storage.objects.create')
        send = fake(test(['storage.objects.list', 'storage.objects.get']))
        with mock.patch.object(source_checks, '_send', send):
            out, _ = sources_api.add_source(self.ctx(), self.project.slug, {'kind': 'gcs', 'bucket': 'acme-data', 'key': key})
        self.assertEqual(out['identity']['service_account'], key['client_email'])
        token_request = send.calls[0][2]['data']
        self.assertEqual(token_request['grant_type'], 'urn:ietf:params:oauth:grant-type:jwt-bearer')
        claims = json.loads(source_checks.base64.urlsafe_b64decode(token_request['assertion'].split('.')[1] + '=='))
        self.assertEqual(claims['scope'], source_checks.GCP_READ_SCOPE)  # the access token itself can only read
        self.assertNotIn('PRIVATE KEY', json.dumps(out))

    def test_azure_devops_reports_no_scopes(self):
        out, _ = self.add({'kind': 'azure_repos', 'organization': 'acme', 'token': TOKEN},
                          {'connectionData': Reply(data={'authenticatedUser': {'id': 'u1', 'providerDisplayName': 'Eve', 'descriptor': 'aad.x'}})})
        self.assertEqual((out['scopes_reported'], out['identity']['name']), (False, 'Eve'))

    def test_an_internal_address_is_never_asked(self):
        with mock.patch.object(source_checks.socket, 'getaddrinfo', return_value=[(2, 1, 6, '', ('10.0.0.5', 443))]):
            with self.assertRaises(source_checks.CheckFailed):
                source_checks._send('GET', 'https://git.internal.example/api/v1/user')
        with self.assertRaises(source_checks.CheckFailed):
            source_checks._send('GET', 'http://gitlab.com/api/v4/user')


class S3Tests(Base):
    def test_an_s3_source_gets_its_template_and_external_id(self):
        out, _ = self.add({'kind': 's3', 'bucket': 'acme-data', 'prefix': 'logs/', 'trusted_principal': 'arn:aws:iam::111122223333:role/scanner'}, {})
        self.assertEqual(out['status'], 'pending')
        self.assertTrue(out['external_id'].startswith('cvengine-'))
        role = out['template']['Resources']['CvengineReadRole']['Properties']
        trust = role['AssumeRolePolicyDocument']['Statement'][0]
        self.assertEqual(trust['Condition']['StringEquals']['sts:ExternalId'], out['external_id'])
        actions = {a for s in role['Policies'][0]['PolicyDocument']['Statement'] for a in s['Action']}
        self.assertEqual(actions, {'s3:ListBucket', 's3:GetBucketLocation', 's3:GetObject', 'iam:SimulatePrincipalPolicy'})
        with self.assertRaises(ApiError):
            sources_api.set_role(self.ctx(), self.project.slug, out['id'], {'role_arn': 'not an arn'})
        done = sources_api.set_role(self.ctx(), self.project.slug, out['id'], {'role_arn': 'arn:aws:iam::123456789012:role/cvengine-read'})
        self.assertEqual(done['identity']['account'], '123456789012')


class DeletionTests(Base):
    def connected(self, **extra):
        out, _ = self.add({'kind': 'gitlab', 'group': 'acme', 'token': TOKEN}, self.gitlab())
        conn = SourceConnection.objects.get(pk=out['id'])
        for k, v in extra.items():
            setattr(conn, k, v)
        conn.save()
        return conn

    def test_disconnect_deletes_the_credential_and_keeps_the_source(self):
        conn = self.connected()
        out = sources_api.disconnect_source(self.ctx(), self.project.slug, conn.pk)
        conn.refresh_from_db()
        self.assertEqual((conn.secret, conn.status, out['has_credential']), ({}, 'disconnected', False))
        self.assertIsNotNone(conn.token_deleted_at)
        self.assertIsNone(sources.credential(conn))
        with self.assertRaises(ApiError) as caught:
            sources_api.scan_source(self.ctx(), self.project.slug, conn.pk)
        self.assertEqual(caught.exception.status, 409)

    def test_expiry_deletes_the_credential(self):
        conn = self.connected(expires_at=timezone.now() - datetime.timedelta(minutes=1))
        self.assertEqual(sources.expire_due(), 1)
        conn.refresh_from_db()
        self.assertEqual((conn.secret, conn.status), ({}, 'expired'))
        later = self.connected(expires_at=timezone.now() - datetime.timedelta(seconds=1))
        self.assertIsNone(sources.credential(later))  # a read deletes an expired one before the beat task does
        later.refresh_from_db()
        self.assertEqual(later.secret, {})

    def test_the_beat_task_is_scheduled(self):
        from django_celery_beat.models import PeriodicTask
        self.assertEqual(PeriodicTask.objects.get(name='cvengine-source-token-expiry').task, 'expire_source_tokens')

    def test_remove_deletes_the_source_and_keeps_its_secrets_with_their_place(self):
        conn = self.connected()
        row = inv.record(self.project.pk, host='', url='https://gitlab.com/acme/app/-/blob/abc/config.py#L3', source='kingfisher',
                         rule_id='kingfisher.github.1', value=GITHUB)
        SecretOccurrence.objects.filter(finding=row).update(source_connection=conn, locator={'repo': 'acme/app', 'commit': 'abc', 'path': 'config.py', 'line': 3})
        sources_api.remove_source(self.ctx(), self.project.slug, conn.pk)
        self.assertFalse(SourceConnection.objects.exists())
        occ = SecretOccurrence.objects.get(finding=row)
        self.assertEqual((occ.source_connection_id, occ.locator['repo']), (None, 'acme/app'))


class GitHubAppTests(Base):
    def setUp(self):
        super().setUp()
        self.pem = rsa_pem()

    def created(self, permissions=None):
        start = github_app.start(self.project, self.member, 'acme', 'organization', 'https://cve.example.com')
        manifest = json.loads(start['manifest'])
        self.assertEqual(manifest['default_permissions'], {'contents': 'read', 'metadata': 'read'})
        self.assertEqual((manifest['public'], manifest['hook_attributes']['active'], manifest['default_events']), (False, False, []))
        self.assertTrue(manifest['setup_url'].endswith('/api/v1/projects/src-p/sources/github-app/installed'))
        self.assertTrue(start['action'].startswith('https://github.com/organizations/acme/settings/apps/new?state='))
        conversion = Reply(201, data={'id': 99, 'slug': 'cvengine-acme', 'name': 'cvENGINE acme', 'owner': {'login': 'acme', 'type': 'Organization'},
                                      'html_url': 'https://github.com/apps/cvengine-acme', 'client_id': 'Iv1.x', 'client_secret': 'cs',
                                      'webhook_secret': 'ws', 'pem': self.pem, 'permissions': permissions or {'contents': 'read', 'metadata': 'read'}})
        with mock.patch.object(source_checks, '_send', fake({'app-manifests/code1/conversions': conversion})):
            return github_app.created(self.project, self.member, 'code1', start['state'])

    def test_the_whole_flow_makes_a_read_only_source_and_mints_a_read_only_token(self):
        app, install = self.created()
        self.assertTrue(install.startswith('https://github.com/apps/cvengine-acme/installations/new?state='))
        state = install.split('state=')[1]
        installation = Reply(data={'account': {'login': 'acme', 'type': 'Organization', 'id': 5}, 'repository_selection': 'selected',
                                   'permissions': {'contents': 'read', 'metadata': 'read'}})
        with mock.patch.object(source_checks, '_send', fake({'/app/installations/77': installation})):
            conn = github_app.installed(self.project, self.member, '77', state)
        self.assertEqual((conn.kind, conn.config['organization'], conn.scopes), ('github', 'acme', ['contents:read', 'metadata:read']))
        sent = {}

        def mint(method, url, kwargs):
            sent.update(kwargs)
            return Reply(201, data={'token': 'ghs_x', 'expires_at': '2030-01-01T00:00:00Z', 'permissions': {'contents': 'read', 'metadata': 'read'}})
        with mock.patch.object(source_checks, '_send', fake({'/app/installations/77/access_tokens': mint})):
            self.assertEqual(github_app.installation_token(conn)['token'], 'ghs_x')
        self.assertEqual(sent['json'], {'permissions': {'contents': 'read', 'metadata': 'read'}})
        self.assertTrue(sent['headers']['Authorization'].startswith('Bearer ey'))
        with self.assertRaises(source_checks.Refused):
            with mock.patch.object(source_checks, '_send', fake({'access_tokens': Reply(201, data={'token': 't', 'permissions': {'contents': 'write'}})})):
                github_app.installation_token(conn)
        # removing the last source of the app deletes the app's private key
        sources_api.remove_source(self.ctx(), self.project.slug, conn.pk)
        app.refresh_from_db()
        self.assertIsNone(app.private_key)

    def test_an_app_or_installation_with_write_permission_is_refused(self):
        with self.assertRaises(source_checks.Refused):
            self.created(permissions={'contents': 'write', 'metadata': 'read'})
        self.assertFalse(GitHubAppRegistration.objects.exists())
        app, install = self.created()
        installation = Reply(data={'account': {'login': 'acme'}, 'permissions': {'contents': 'read', 'administration': 'write'}})
        with mock.patch.object(source_checks, '_send', fake({'/app/installations/': installation})):
            with self.assertRaises(source_checks.Refused):
                github_app.installed(self.project, self.member, '78', install.split('state=')[1])
        self.assertFalse(SourceConnection.objects.exists())

    def test_a_state_is_single_use_and_bound_to_its_person(self):
        start = github_app.start(self.project, self.member, 'acme', 'organization', 'https://cve.example.com')
        with self.assertRaises(sources.SourceError):
            github_app.created(self.project, self.auditor, 'code1', start['state'])
        with self.assertRaises(sources.SourceError):  # the failed try used it up
            github_app.created(self.project, self.member, 'code1', start['state'])

    def test_the_rest_callbacks_redirect_back_to_the_tab(self):
        from tests.test_tenancy import client_for
        c = client_for(self.member)
        response = c.get('/api/v1/projects/src-p/sources/github-app/created?code=x&state=nope')
        self.assertEqual(response.status_code, 302)
        self.assertIn('/cve/src-p/targets/?tab=sources&source_error=', response['Location'])


class McpAndSecretsTests(Base):
    def test_mcp_add_list_scan_remove(self):
        _, raw = create_token(self.member, 'src-mcp')
        with mock.patch.object(source_checks, '_send', fake(self.gitlab())):
            err, out = tool_call(raw, 'add_source', {'project': self.project.slug, 'kind': 'gitlab', 'group': 'acme', 'token': TOKEN})
        self.assertFalse(err, out)
        self.assertNotIn(TOKEN, json.dumps(out))
        err, listed = tool_call(raw, 'list_sources', {'project': self.project.slug})
        self.assertEqual((err, listed['count']), (False, 1))
        self.assertNotIn(TOKEN, json.dumps(listed))
        err, scanned = tool_call(raw, 'scan_source', {'project': self.project.slug, 'id': out['id']})
        self.assertEqual((err, scanned['queued']), (False, True))
        err, removed = tool_call(raw, 'remove_source', {'project': self.project.slug, 'id': out['id']})
        self.assertEqual((err, removed['removed']), (False, True))

    def test_rest_add_never_echoes_the_token(self):
        _, raw = create_token(self.member, 'src-rest')
        with mock.patch.object(source_checks, '_send', fake(self.gitlab())):
            status, data = call(raw, 'POST', '/api/v1/projects/src-p/sources', {'kind': 'gitlab', 'group': 'acme', 'token': TOKEN})
        self.assertEqual(status, 201)
        self.assertNotIn(TOKEN, json.dumps(data))
        status, data = call(raw, 'GET', f'/api/v1/projects/src-p/sources/{data["id"]}')
        self.assertEqual((status, data['has_credential']), (200, True))

    def test_the_secrets_list_names_each_place_and_filters_by_source(self):
        out, _ = self.add({'kind': 'gitlab', 'group': 'acme', 'token': TOKEN}, self.gitlab())
        on_host = inv.record(self.project.pk, host='www.example.com', url='https://www.example.com/app.js', source='kingfisher',
                             rule_id='kingfisher.github.1', value=GITHUB)
        inv.record(self.project.pk, host='', url='https://gitlab.com/acme/app/-/blob/abc/config.py#L3', source='kingfisher',
                   rule_id='kingfisher.github.1', value=GITHUB)
        SecretOccurrence.objects.filter(url__contains='gitlab.com').update(source_connection_id=out['id'],
                                                                          locator={'repo': 'acme/app', 'commit': 'abc', 'path': 'config.py', 'line': 3})
        page = secrets_api.list_secrets(self.ctx(), self.project.slug, {})
        self.assertEqual(page['count'], 1)
        places = {(p['type'], p['name']) for p in page['results'][0]['places']}
        self.assertEqual(places, {('host', 'www.example.com'), ('repository', 'acme/app')})
        self.assertEqual(secrets_api.list_secrets(self.ctx(), self.project.slug, {'source': out['id']})['count'], 1)
        self.assertEqual(secrets_api.list_secrets(self.ctx(), self.project.slug, {'source': out['id'] + 1000})['count'], 0)
        self.assertEqual(sources_api.get_source(self.ctx(), self.project.slug, out['id'])['secrets'], 1)
        detail = secrets_api.get_secret(self.ctx(), self.project.slug, on_host.pk)
        self.assertIn({'repo': 'acme/app', 'commit': 'abc', 'path': 'config.py', 'line': 3}, [o['locator'] for o in detail['occurrence_list']])


class LocatorTests(TestCase):
    def test_clean_locator_keeps_only_known_keys(self):
        self.assertEqual(sources.clean_locator({'repo': 'a/b', 'line': '12', 'evil': 'x', 'path': 'p'}), {'repo': 'a/b', 'line': 12, 'path': 'p'})
        self.assertEqual(sources.clean_locator('nope'), {})

    def test_each_kind_has_an_address_without_a_credential(self):
        loc = {'repo': 'acme/app', 'commit': 'abc', 'path': 'src/a b.py', 'line': 4}
        self.assertEqual(sources.locator_url('github', {}, loc), 'https://github.com/acme/app/blob/abc/src/a%20b.py#L4')
        self.assertEqual(sources.locator_url('gitlab', {'base_url': 'https://gl.example.com'}, loc), 'https://gl.example.com/acme/app/-/blob/abc/src/a%20b.py#L4')
        self.assertEqual(sources.locator_url('s3', {}, {'bucket': 'b', 'key': 'k/x.env'}), 's3://b/k/x.env')
        self.assertEqual(sources.locator_url('jira', {'base_url': 'https://acme.atlassian.net'}, {'issue': 'OPS-1', 'field': 'description'}),
                         'https://acme.atlassian.net/browse/OPS-1')
        self.assertEqual(sources.locator_url('azure_blob', {'account': 'acct'}, {'bucket': 'box', 'key': 'a.txt'}), 'https://acct.blob.core.windows.net/box/a.txt')
        self.assertEqual(sources.locator_url('docker', {}, {'image': 'acme/app', 'digest': 'sha256:1', 'layer': 'sha256:2'}), 'docker://acme/app@sha256:1#layer=sha256:2')

    def test_place_of(self):
        self.assertEqual(sources.place_of('', '', {}, 'www.example.com'), ('host', 'www.example.com'))
        self.assertEqual(sources.place_of('github', 'GitHub acme', {'repo': 'acme/app'}), ('repository', 'acme/app'))
        self.assertEqual(sources.place_of('s3', 'S3', {'bucket': 'b'}), ('bucket', 'b'))
        self.assertEqual(sources.place_of('jira', 'Jira acme', {'issue': 'OPS-1'}), ('issue', 'Jira acme'))

    def test_config_is_checked(self):
        with self.assertRaises(sources.SourceError):
            sources.clean_config('gitlab', {})
        with self.assertRaises(sources.SourceError):
            sources.clean_config('gitea', {'organization': 'a', 'base_url': 'http://git.example.com'})
        self.assertEqual(sources.clean_config('gitlab', {'group': 'acme'})['base_url'], 'https://gitlab.com')
        self.assertEqual(sources.clean_config('docker', {'images': 'a/b, c/d'})['images'], ['a/b', 'c/d'])
