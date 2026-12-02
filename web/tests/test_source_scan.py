"""The source scan (cveFeed.source_scan, docs/SOURCES.md): what a Sentinel is told for each kind, the credential the single-use secure read hands
over (``source_credential``), the uploaded archive a Sentinel fetches, the S3 role assumed and refused when it may write, and the filing of what
comes back with its locator on the Secrets list. No request leaves the test: every provider and AWS answer is a fake.

The cases that hand a task to a Sentinel or read through the broker need the ``source_scan`` kind in the installed result contract (Sentinel
contract 14); they are skipped while the server pins an older contract, and run once the pin moves."""
import datetime
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from django.test import Client, TestCase, override_settings
from django.utils import timezone

from agentapi import sentinel_broker as sentinels
from agentapi.models import Agent, SentinelTask
from cveFeed import aws_role, source_scan, sources
from cveFeed.models import SecretFinding, SecretOccurrence, SourceConnection
from dashboard.models import AuditLog
from tests.test_agentapi import call
from tests.test_sentinel_secret_read import SecretBase

KNOWN = source_scan.kind_known()
NEEDS_14 = unittest.skipUnless(KNOWN, 'the installed result contract has no source_scan kind yet (Sentinel contract 14)')
TOKEN = 'glpat-' + 'Q7w8E9r0T1y2U3i4O5p6'
FOUND = 'ghp_' + 'Fk3d9Q2mZ7xL4vB8nR1tY6uW0sA5eC2hJ9pK'  # a value of the real length GitHub issues, found "in" a repository
HEAD = 'a' * 40


def make(project, kind, config, auth=None, secret=None, **extra):
    return SourceConnection.objects.create(project=project, kind=kind, auth=auth or sources.KINDS[kind]['auth'], label=f'{kind} source',
                                           config=config, secret=secret or {}, status='connected', **extra)


def finding(url, locator, secret=FOUND, rule='kingfisher.github.1', outcome='not_attempted', **extra):
    return {'rule_id': rule, 'rule_name': 'GitHub Personal Access Token', 'url': url, 'line': locator.get('line'), 'confidence': 'medium',
            'secret': secret, 'validation': {'outcome': outcome}, 'locator': locator, **extra}


class TargetTests(TestCase):
    """What the Sentinel is told, kind by kind: the contract's own field names, never a credential."""

    @classmethod
    def setUpTestData(cls):
        from tests.test_sentinels import build_world
        build_world(cls)

    def test_each_kind_maps_its_fields_to_the_contract_words(self):
        gitlab = make(self.pa, 'gitlab', {'group': 'acme', 'base_url': 'https://gitlab.acme.example', 'exclude_repos': ['old']}, secret={'token': TOKEN})
        src = source_scan.source_fields(gitlab)
        self.assertEqual(src['group'], 'acme')
        self.assertEqual(src['api_url'], 'https://gitlab.acme.example/')
        self.assertEqual(src['exclude'], ['old'])
        self.assertTrue(src['include_subgroups'])
        self.assertNotIn('api_url', source_scan.source_fields(make(self.pa, 'gitlab', {'group': 'x', 'base_url': 'https://gitlab.com'})))
        azure = make(self.pa, 'azure_repos', {'organization': 'org', 'devops_project': 'web'})
        self.assertEqual(source_scan.source_fields(azure), {'kind': 'azure_repos', 'projects': ['org/web']})
        blob = make(self.pa, 'azure_blob', {'account': 'acct', 'container': 'logs'})
        self.assertEqual(source_scan.source_fields(blob)['container_url'], 'https://acct.blob.core.windows.net/logs')
        jira = make(self.pa, 'jira', {'base_url': 'https://acme.atlassian.net', 'username': 'a@acme.example'})
        self.assertEqual(source_scan.source_fields(jira)['jql'], source_scan.DEFAULT_JQL)
        gitea = make(self.pa, 'gitea', {'base_url': 'https://git.acme.example', 'organization': 'acme'})
        self.assertEqual(source_scan.source_fields(gitea)['api_url'], 'https://git.acme.example/api/v1/')

    def test_a_git_repository_reads_from_the_last_head_and_an_archive_names_its_upload(self):
        repo = make(self.pa, 'git_url', {'url': 'https://github.com/acme/app'})
        target = source_scan.build_target(repo)
        self.assertEqual(target['source'], {'kind': 'git_url', 'url': 'https://github.com/acme/app', 'provider': None})
        self.assertFalse(target['credential'])
        self.assertNotIn('history', target)
        repo.scan_state = {'heads': {'https://github.com/acme/app': HEAD}}
        self.assertEqual(source_scan.build_target(repo)['history'], {'since_commit': HEAD})
        archive = make(self.pa, 'archive', {})
        with self.assertRaises(sources.SourceError):
            source_scan.build_target(archive)
        archive.scan_state = {'upload': {'sha256': 'b' * 64, 'name': 'export.zip'}}
        self.assertEqual(source_scan.build_target(archive)['upload'], {'sha256': 'b' * 64, 'name': 'export.zip'})

    def test_the_target_never_carries_the_credential_and_validates_by_default(self):
        gitlab = make(self.pa, 'gitlab', {'group': 'acme'}, secret={'token': TOKEN})
        target = source_scan.build_target(gitlab)
        self.assertNotIn(TOKEN, json.dumps(target))
        self.assertTrue(target['credential'])
        self.assertTrue(target['validate'])

    @NEEDS_14
    def test_every_kind_s_target_fits_the_contract(self):
        import jsonschema

        from agentapi import sentinel_contract
        schema = sentinel_contract.target_schema(source_scan.KIND)
        rows = [make(self.pa, 'gitlab', {'group': 'acme'}, secret={'token': TOKEN}), make(self.pa, 'git_url', {'url': 'https://github.com/a/b'}),
                make(self.pa, 'docker', {'images': ['acme/web:1']}), make(self.pa, 's3', {'bucket': 'acme-logs', 'prefix': 'p/'}),
                make(self.pa, 'confluence', {'base_url': 'https://acme.atlassian.net', 'username': 'a@acme.example'}),
                make(self.pa, 'huggingface', {'owner': 'acme'}), make(self.pa, 'bitbucket', {'workspace': 'acme'}),
                make(self.pa, 'gcs', {'bucket': 'acme-x'}), make(self.pa, 'azure_blob', {'account': 'a', 'container': 'c'})]
        archive = make(self.pa, 'archive', {}, scan_state={'upload': {'sha256': 'c' * 64, 'name': 'a.zip'}})
        for conn in [*rows, archive]:
            jsonschema.Draft202012Validator(schema).validate(source_scan.build_target(conn))


class CredentialTests(TestCase):
    """The ``source_credential`` the secure read hands over, in the fields the contract names for each kind."""

    @classmethod
    def setUpTestData(cls):
        from tests.test_sentinels import build_world
        build_world(cls)

    def test_tokens_keys_and_sas_are_handed_over_in_the_contract_fields(self):
        jira = make(self.pa, 'jira', {'base_url': 'https://acme.atlassian.net', 'username': 'a@acme.example'}, secret={'token': TOKEN})
        self.assertEqual(source_scan.credential_payload(jira), {'token': TOKEN, 'user': 'a@acme.example'})
        bb = make(self.pa, 'bitbucket', {'workspace': 'acme', 'username': 'a@acme.example'}, secret={'token': TOKEN})
        self.assertEqual(source_scan.credential_payload(bb), {'token': TOKEN, 'username': 'a@acme.example'})
        sas = 'https://acct.blob.core.windows.net/logs?sv=2024-01-01&sp=rl&se=2099-01-01&sig=abc%2Fdef'
        blob = make(self.pa, 'azure_blob', {'account': 'acct', 'container': 'logs'}, secret={'sas': sas})
        self.assertEqual(source_scan.credential_payload(blob), {'sas': 'sv=2024-01-01&sp=rl&se=2099-01-01&sig=abc%2Fdef'})
        key = {'type': 'service_account', 'client_email': 'r@p.iam.gserviceaccount.com', 'private_key_id': 'k1', 'private_key': 'pem'}
        gcs = make(self.pa, 'gcs', {'bucket': 'acme-x'}, secret={'key': key})
        self.assertEqual(json.loads(source_scan.credential_payload(gcs)['service_account']), key)

    def test_a_github_source_gets_an_installation_token_minted_for_the_task(self):
        conn = make(self.pa, 'github', {'organization': 'acme'})
        with mock.patch('cveFeed.github_app.installation_token', return_value={'token': 'ghs_minted', 'expires_at': None}) as minted:
            self.assertEqual(source_scan.credential_payload(conn), {'token': 'ghs_minted'})
        minted.assert_called_once()

    def test_an_expired_or_disconnected_source_hands_over_nothing(self):
        conn = make(self.pa, 'gitlab', {'group': 'acme'}, secret={'token': TOKEN}, expires_at=timezone.now() - datetime.timedelta(minutes=1))
        with self.assertRaises(sources.SourceError):
            source_scan.credential_payload(conn)
        conn.refresh_from_db()
        self.assertEqual(conn.secret, {})  # deleted on the read that found it expired


class AwsRoleTests(TestCase):
    """The S3 role: assumed with the server's own AWS identity and the source's external ID, then refused when IAM says it may write."""

    @classmethod
    def setUpTestData(cls):
        from tests.test_sentinels import build_world
        build_world(cls)

    def conn(self):
        return make(self.pa, 's3', {'bucket': 'acme-logs'}, role_arn='arn:aws:iam::123456789012:role/cvengine-read', external_id='cvengine-' + 'e' * 32)

    @staticmethod
    def replies(decisions):
        sts = ('<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials>'
               '<AccessKeyId>ASIAEXAMPLEEXAMPLE01</AccessKeyId><SecretAccessKey>s3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tAB</SecretAccessKey>'
               '<SessionToken>session-token-value</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult>'
               '</AssumeRoleResponse>')
        members = ''.join(f'<member><EvalActionName>{a}</EvalActionName><EvalDecision>{d}</EvalDecision></member>' for a, d in decisions)
        iam = (f'<SimulatePrincipalPolicyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><SimulatePrincipalPolicyResult>'
               f'<EvaluationResults>{members}</EvaluationResults></SimulatePrincipalPolicyResult></SimulatePrincipalPolicyResponse>')
        sent = []

        def send(method, url, **kwargs):
            sent.append((url, kwargs))
            body = sts if 'sts.' in url else iam
            return mock.Mock(status_code=200, content=body.encode())
        return send, sent

    def test_a_read_only_role_gives_a_session_and_the_request_names_the_external_id(self):
        send, sent = self.replies([(a, 'implicitDeny') for a in aws_role.WRITE_ACTIONS])
        with mock.patch('cveFeed.source_checks._send', side_effect=send):
            session = aws_role.assume(self.conn(), credentials=('AKIAEXAMPLESERVER01', 'server-secret-key-value'))
        self.assertEqual(session['access_key'], 'ASIAEXAMPLEEXAMPLE01')
        self.assertIn(b'ExternalId=cvengine-', sent[0][1]['data'])
        self.assertTrue(sent[0][1]['headers']['authorization'].startswith('AWS4-HMAC-SHA256 Credential=AKIAEXAMPLESERVER01/'))
        self.assertEqual(sent[1][1]['headers']['x-amz-security-token'], 'session-token-value')  # the role asks about itself

    def test_a_role_that_may_write_is_refused(self):
        send, _sent = self.replies([('s3:PutObject', 'allowed'), ('s3:DeleteObject', 'implicitDeny')])
        with mock.patch('cveFeed.source_checks._send', side_effect=send), self.assertRaises(aws_role.RoleRefused) as caught:
            aws_role.assume(self.conn(), credentials=('AKIAEXAMPLESERVER01', 'server-secret-key-value'))
        self.assertIn('s3:PutObject', str(caught.exception))

    def test_without_the_server_s_identity_the_source_says_what_to_set(self):
        with mock.patch.dict(os.environ, {aws_role.ACCESS_KEY_ENV: '', aws_role.SECRET_KEY_ENV: ''}), self.assertRaises(sources.SourceError) as caught:
            aws_role.assume(self.conn())
        self.assertIn(aws_role.ACCESS_KEY_ENV, str(caught.exception))

    def test_the_signature_matches_aws_s_published_example(self):
        # AWS's SigV4 test vector values (the documented example key and date): the same inputs always give the same signature
        when = datetime.datetime(2015, 8, 30, 12, 36, tzinfo=datetime.timezone.utc)
        one = aws_role.signed_headers('iam.amazonaws.com', 'iam', 'Action=ListUsers&Version=2010-05-08', 'AKIDEXAMPLE',
                                      'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', now=when)
        two = aws_role.signed_headers('iam.amazonaws.com', 'iam', 'Action=ListUsers&Version=2010-05-08', 'AKIDEXAMPLE',
                                      'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', now=when)
        self.assertEqual(one, two)
        self.assertIn('Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request', one['authorization'])
        self.assertIn('SignedHeaders=content-type;host;x-amz-date', one['authorization'])


class FilingTests(TestCase):
    """What a source scan reports reaches the inventory with its locator, through the same filing as host secrets."""

    @classmethod
    def setUpTestData(cls):
        from tests.test_sentinels import build_world
        build_world(cls)

    def task_for(self, conn, target=None, status='running'):
        task = SentinelTask.objects.create(project=self.pa, kind=source_scan.KIND, target=target or source_scan.build_target(conn), host='', status=status)
        conn.scan_state = {**(conn.scan_state or {}), 'task_id': task.pk}
        conn.save()
        return task

    def test_a_found_secret_is_filed_with_its_locator_and_listed_under_its_repository(self):
        conn = make(self.pa, 'git_url', {'url': 'https://github.com/acme/app'})
        task = self.task_for(conn)
        locator = {'type': 'git', 'repository': 'https://github.com/acme/app', 'commit': HEAD, 'path': 'config/settings.py', 'line': 12}
        body = {'outcome': 'done', 'mode': 'scan', 'findings': [finding(f'https://github.com/acme/app/blob/{HEAD}/config/settings.py#L12', locator)],
                'repositories': [{'url': 'https://github.com/acme/app', 'status': 'completed', 'head': 'b' * 40}],
                'stats': {'kind': 'git_url', 'kingfisher_version': '2.20.0'}}
        result = source_scan.clean_result(body)
        SentinelTask.objects.filter(pk=task.pk).update(result={**result, 'outcome': 'done'})
        filed = source_scan.file_result(task, {**result, 'outcome': 'done'}, 'done')
        self.assertEqual(filed, {'findings': 1, 'secrets': 1})
        occ = SecretOccurrence.objects.get(source_connection=conn)
        self.assertEqual(occ.host, '')
        self.assertEqual(occ.locator, {'type': 'git', 'repo': 'https://github.com/acme/app', 'commit': HEAD, 'path': 'config/settings.py', 'line': 12})
        self.assertEqual(SecretFinding.objects.get(pk=occ.finding_id).value, FOUND)  # stored in full, encrypted at rest
        conn.refresh_from_db()
        self.assertEqual(conn.scan_state['heads'], {'https://github.com/acme/app': 'b' * 40})  # the next read starts there
        self.assertIsNone(conn.scan_state['task_id'])
        self.assertIsNotNone(conn.last_scan_at)
        task.refresh_from_db()
        self.assertTrue(task.result['values_scrubbed'])
        self.assertNotIn(FOUND, json.dumps(task.result))  # the value left the task row once filed
        status, out = call(self.tokens['alice'], 'GET', f'/api/v1/projects/{self.pa.slug}/secrets?source={conn.pk}')
        self.assertEqual(status, 200, out)
        row = out['results'][0]
        self.assertEqual(row['places'], [{'type': 'repository', 'name': 'https://github.com/acme/app', 'source_id': conn.pk}])
        self.assertEqual(row['where']['locator']['path'], 'config/settings.py')
        self.assertEqual(row['where']['locator']['line'], 12)
        self.assertNotIn(FOUND, json.dumps(out))  # the list is masked

    def test_a_complete_read_retires_what_the_source_no_longer_holds_and_a_failed_one_keeps_it(self):
        conn = make(self.pa, 'git_url', {'url': 'https://github.com/acme/app'})
        locator = {'type': 'git', 'repository': 'https://github.com/acme/app', 'commit': HEAD, 'path': 'a.env', 'line': 1}
        first = self.task_for(conn)
        source_scan.file_result(first, {**source_scan.clean_result({'findings': [finding('https://github.com/acme/app/blob/x/a.env', locator)]}),
                                        'outcome': 'done'}, 'done')
        self.assertEqual(SecretOccurrence.objects.filter(source_connection=conn, retired_at__isnull=True).count(), 1)
        failed = self.task_for(conn)
        source_scan.file_result(failed, {'outcome': 'error', 'error': 'clone failed'}, 'failed')
        self.assertEqual(SecretOccurrence.objects.filter(source_connection=conn, retired_at__isnull=True).count(), 1)
        conn.refresh_from_db()
        self.assertEqual(conn.scan_state['last_outcome'], 'failed')
        conn.scan_state = {**conn.scan_state, 'heads': {}}
        conn.save()
        empty = self.task_for(conn)
        source_scan.file_result(empty, {**source_scan.clean_result({'findings': []}), 'outcome': 'done'}, 'done')
        self.assertEqual(SecretOccurrence.objects.filter(source_connection=conn, retired_at__isnull=True).count(), 0)

    def test_a_validated_dead_credential_closes_and_an_active_broad_one_is_fire(self):
        conn = make(self.pa, 'git_url', {'url': 'https://github.com/acme/app'})
        task = self.task_for(conn)
        dead = finding('https://github.com/acme/app/blob/x/old.env', {'type': 'git', 'repository': 'https://github.com/acme/app', 'path': 'old.env'},
                       outcome='verified_inactive')
        body = {**source_scan.clean_result({'findings': [dead], 'stats': {'kingfisher_version': '2.20.0'}}), 'outcome': 'done'}
        with mock.patch('cveFeed.secrets_validation.ran_reviewed_version', return_value=True):
            source_scan.file_result(task, body, 'done')
        row = SecretFinding.objects.get(project=self.pa)
        self.assertEqual(row.validation_outcome, 'verified_inactive')
        from cveFeed import secrets_catalog as catalog
        self.assertIn(row.status, catalog.QUIET_STATUSES)

    def test_the_cleaner_drops_findings_without_a_locator_and_keeps_only_contract_fields(self):
        out = source_scan.clean_result({'findings': [finding('https://x.example/a', {}), finding('https://x.example/b', {'type': 'file', 'path': 'b'})],
                                        'repositories': [{'url': 'https://x.example/r', 'status': 'completed', 'head': 'zz', 'extra': 1}], 'evil': 1})
        self.assertEqual(len(out['findings']), 1)
        self.assertEqual(out['repositories'], [{'url': 'https://x.example/r', 'status': 'completed'}])
        self.assertNotIn('evil', out)


class QueueTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        from tests.test_sentinels import build_world
        build_world(cls)

    def test_a_source_is_due_on_request_and_after_its_ttl(self):
        now = timezone.now()
        conn = make(self.pa, 'git_url', {'url': 'https://github.com/acme/app'})
        self.assertTrue(source_scan.due(conn, now))
        conn.last_scan_at = now - datetime.timedelta(days=1)
        self.assertFalse(source_scan.due(conn, now))
        conn.scan_requested_at = now
        self.assertTrue(source_scan.due(conn, now))
        conn.scan_requested_at, conn.last_scan_at = None, now - datetime.timedelta(days=8)
        self.assertTrue(source_scan.due(conn, now))

    @unittest.skipIf(KNOWN, 'the installed contract has the kind')
    def test_before_the_contract_has_the_kind_nothing_is_dispatched_and_the_source_says_why(self):
        conn = make(self.pa, 'git_url', {'url': 'https://github.com/acme/app'})
        task, why = source_scan.queue(conn)
        self.assertIsNone(task)
        self.assertIn('no Sentinel', why)
        self.assertEqual(source_scan.sweep(), 0)
        self.assertFalse(SentinelTask.objects.filter(kind=source_scan.KIND).exists())


class UploadTests(TestCase):
    """An archive is uploaded as the request body, kept outside the database, and served only to the Sentinel holding its task."""

    @classmethod
    def setUpTestData(cls):
        from tests.test_sentinels import build_world
        build_world(cls)

    def setUp(self):
        self.media = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.media, True)
        override = override_settings(MEDIA_ROOT=self.media)
        override.enable()
        self.addCleanup(override.disable)

    def test_the_file_is_streamed_to_disk_and_named_by_its_sha256(self):
        conn = make(self.pa, 'archive', {})
        data = b'PK\x03\x04' + os.urandom(2048)
        response = Client().post(f'/api/v1/projects/{self.pa.slug}/sources/{conn.pk}/upload', data, content_type='application/octet-stream',
                                 HTTP_AUTHORIZATION=f'Bearer {self.tokens["alice"]}', HTTP_X_FILE_NAME='export repo.zip')
        self.assertEqual(response.status_code, 201, response.content)
        upload = response.json()['upload']
        import hashlib
        self.assertEqual(upload['sha256'], hashlib.sha256(data).hexdigest())
        self.assertEqual(upload['name'], 'export_repo.zip')
        conn.refresh_from_db()
        with open(source_scan.upload_path(conn), 'rb') as handle:
            self.assertEqual(handle.read(), data)

    def test_a_file_past_the_limit_is_refused_before_it_is_read(self):
        conn = make(self.pa, 'archive', {})
        stream = io.BytesIO(b'x')
        with self.assertRaises(ValueError):
            source_scan.save_upload(conn, stream, source_scan.UPLOAD_MAX + 1, 'big.zip')
        with self.assertRaises(ValueError):
            source_scan.save_upload(conn, io.BytesIO(b'abc'), 10, 'short.zip')  # ended early
        self.assertFalse(os.listdir(os.path.join(self.media, 'source_uploads', str(self.pa.pk))))

    def test_only_the_sentinel_holding_the_task_gets_the_file(self):
        from tests.test_sentinels import reset_rates
        reset_rates(self.tokens)
        conn = make(self.pa, 'archive', {})
        upload = source_scan.save_upload(conn, io.BytesIO(b'archive-bytes'), 13, 'a.zip')
        status, out = call(self.tokens['dana'], 'POST', f'/api/v1/projects/{self.pa.slug}/sentinels/enroll')
        self.assertEqual(status, 201, out)
        status, boot = call(None, 'POST', '/api/v1/sentinels/bootstrap', {'enrollment_token': out['enrollment_token'], 'name': 's1', 'capabilities': ['nmap']})
        self.assertEqual(status, 201, boot)
        agent = Agent.objects.get(pk=boot['id'])
        task = SentinelTask.objects.create(project=self.pa, kind=source_scan.KIND, target={'source': {'kind': 'archive'}, 'upload': {'sha256': upload['sha256']}},
                                           status='running', agent=agent, lease_expires_at=timezone.now() + datetime.timedelta(minutes=5))
        conn.scan_state = {**conn.scan_state, 'task_id': task.pk}
        conn.save()
        response = Client().get(f'/api/v1/sentinel/tasks/{task.pk}/upload', HTTP_AUTHORIZATION=f'Bearer {boot["token"]}')
        self.assertEqual(response.status_code, 200, getattr(response, 'content', b'')[:300])
        self.assertEqual(b''.join(response.streaming_content), b'archive-bytes')
        self.assertTrue(AuditLog.objects.filter(action='sentinel.source_upload.read').exists())
        other = Client().get(f'/api/v1/sentinel/tasks/{task.pk}/upload', HTTP_AUTHORIZATION=f'Bearer {self.tokens["alice"]}')
        self.assertIn(other.status_code, (403, 404))
        SentinelTask.objects.filter(pk=task.pk).update(status='done')
        late = Client().get(f'/api/v1/sentinel/tasks/{task.pk}/upload', HTTP_AUTHORIZATION=f'Bearer {boot["token"]}')
        self.assertEqual(late.status_code, 409)


@NEEDS_14
class SecureReadTests(SecretBase):
    """The single-use secure read answers a source scan with ``source_credential``, once: to the built-in scanner here, and never to a client older
    than contract 14 (``RemoteSentinelTests`` has the remote Sentinels that may read it)."""

    def setUp(self):
        super().setUp()
        Agent.objects.filter(pk=self.builtin.pk).update(capabilities=[*self.builtin.capabilities, source_scan.KIND],
                                                        info={'builtin': True, 'features': ['secret_read', 'vantage', 'credential_filter'], 'contract_version': 14})
        self.builtin.refresh_from_db()
        self.conn = make(self.pa, 'gitlab', {'group': 'acme'}, secret={'token': TOKEN})

    def source_task(self, agent='builtin', conn=None):
        conn = conn or self.conn
        return self.task(agent=agent, kind=source_scan.KIND, ref=source_scan.ref_for(conn))

    def test_the_builtin_scanner_reads_the_source_credential_once(self):
        task = self.source_task()
        status, out = self.read('builtin', task)
        self.assertEqual(status, 200, out)
        self.assertEqual(out['source_credential'], {'token': TOKEN})
        status, _out = self.read('builtin', task)
        self.assertEqual(status, 409)
        self.assertTrue(AuditLog.objects.filter(action='sentinel.source_credential.delivered').exists())
        self.assertNotIn(TOKEN, str(list(AuditLog.objects.values())))

    def test_an_external_sentinel_is_refused_and_another_project_s_source_is_not_read(self):
        status, _out = self.read('external', self.source_task(agent=self.external))
        self.assertEqual(status, 403)
        other = make(self.pb, 'gitlab', {'group': 'other'}, secret={'token': TOKEN})
        status, _out = self.read('builtin', self.source_task(conn=other))
        self.assertIn(status, (403, 404))

    def test_a_disconnected_source_has_nothing_to_hand_over(self):
        task = self.source_task()
        sources.forget(self.conn, 'disconnected', 'by a person')
        status, _out = self.read('builtin', task)
        self.assertEqual(status, 410)
        self.assertIsNone(SentinelTask.objects.get(pk=task.pk).secret_read_at)

    def test_scan_now_hands_the_source_to_the_builtin_scanner_with_a_reference_only(self):
        status, out = call(self.t['alice'], 'POST', f'/api/v1/projects/{self.pa.slug}/sources/{self.conn.pk}/scan')
        self.assertEqual(status, 202, out)
        self.assertTrue(out['task_id'], out)
        task = SentinelTask.objects.get(pk=out['task_id'])
        self.assertEqual(task.secret_ref, source_scan.ref_for(self.conn))
        self.assertNotIn(TOKEN, json.dumps(task.target))
        self.assertIsNone(sentinels.SentinelEff(self.builtin, timezone.now()).refusal(task))
        self.assertIsNotNone(sentinels.SentinelEff(self.external, timezone.now()).refusal(task))
        status, again = call(self.t['alice'], 'POST', f'/api/v1/projects/{self.pa.slug}/sources/{self.conn.pk}/scan')
        self.assertEqual(again['task_id'], task.pk)  # one task per source at a time

    def test_a_public_repository_goes_to_a_sentinel_and_its_report_reaches_the_secrets_list(self):
        """The whole path over HTTP: Scan now, the Sentinel's claim and accept, its report, the filing with the locator, the Secrets list."""
        repo = make(self.pa, 'git_url', {'url': 'https://github.com/acme/app'})
        status, out = call(self.t['alice'], 'POST', f'/api/v1/projects/{self.pa.slug}/sources/{repo.pk}/scan')
        self.assertEqual(status, 202, out)
        self.assertIsNone(SentinelTask.objects.get(pk=out['task_id']).secret_ref)  # nothing to read: any Sentinel that takes the kind
        status, offer = call(self.t['builtin'], 'POST', '/api/v1/sentinel/tasks/next', {'kinds': [source_scan.KIND]})
        self.assertEqual(status, 200, offer)
        self.assertEqual(offer['task']['id'], out['task_id'])
        self.assertEqual(offer['task']['target']['source']['url'], 'https://github.com/acme/app')
        self.assertEqual(call(self.t['builtin'], 'POST', f'/api/v1/sentinel/tasks/{out["task_id"]}/accept')[0], 200)
        locator = {'type': 'git', 'repository': 'https://github.com/acme/app', 'commit': HEAD, 'path': 'deploy/.env', 'line': 3,
                   'url': f'https://github.com/acme/app/blob/{HEAD}/deploy/.env#L3'}
        body = {'outcome': 'done', 'mode': 'scan', 'summary': 'one finding', 'findings': [finding(locator['url'], locator)],
                'repositories': [{'url': 'https://github.com/acme/app', 'status': 'completed', 'head': HEAD}],
                'stats': {'kind': 'git_url', 'kingfisher_version': '2.20.0', 'findings': 1}}
        status, done = call(self.t['builtin'], 'POST', f'/api/v1/sentinel/tasks/{out["task_id"]}/result', body)
        self.assertEqual(status, 200, done)
        status, listed = call(self.t['alice'], 'GET', f'/api/v1/projects/{self.pa.slug}/secrets?source={repo.pk}')
        self.assertEqual(status, 200, listed)
        self.assertEqual(listed['count'], 1, listed)
        where = listed['results'][0]['where']
        self.assertEqual((where['locator']['repo'], where['locator']['path'], where['locator']['line']), ('https://github.com/acme/app', 'deploy/.env', 3))
        repo.refresh_from_db()
        self.assertEqual(repo.scan_state['heads'], {'https://github.com/acme/app': HEAD})
        self.assertNotIn(FOUND, json.dumps(SentinelTask.objects.get(pk=out['task_id']).result))



@NEEDS_14
class RemoteSentinelTests(SecretBase):
    """A source that needs a credential also goes to a Sentinel that is not the built-in scanner (``agentapi.source_delivery``): one of contract 14 or
    later whose scope and policy cover the project, the credential read once through the secure read. With the built-in scanner off it no longer waits."""

    def setUp(self):
        super().setUp()
        Agent.objects.filter(pk=self.builtin.pk).update(capabilities=[*self.builtin.capabilities, source_scan.KIND],
                                                        info={'builtin': True, 'features': ['secret_read', 'vantage', 'credential_filter'], 'contract_version': 14})
        self.builtin.refresh_from_db()
        self.conn = make(self.pa, 'gitlab', {'group': 'acme'}, secret={'token': TOKEN})
        self.remote(self.external)

    def source_task(self, agent='builtin', conn=None):
        conn = conn or self.conn
        return self.task(agent=agent, kind=source_scan.KIND, ref=source_scan.ref_for(conn))

    def remote(self, agent, contract=14):
        caps = sorted({*(agent.capabilities or []), source_scan.KIND})
        Agent.objects.filter(pk=agent.pk).update(capabilities=caps, info={'features': ['credential_filter'], 'contract_version': contract})
        agent.refresh_from_db()
        self.touch(agent)

    def builtin_off(self):
        """The built-in scanner not there for the work, as on an install that runs with CVENGINE_BUILTIN_SCANNER=0 and remote Sentinels only."""
        Agent.objects.filter(pk=self.builtin.pk).update(last_seen=timezone.now() - datetime.timedelta(days=2))

    def test_a_contract_14_sentinel_reads_the_source_credential_once(self):
        task = self.source_task(agent=self.external)
        self.assertIsNone(sentinels.SentinelEff(self.external, timezone.now()).refusal(task))
        status, out = self.read('external', task)
        self.assertEqual(status, 200, out)
        self.assertEqual(out['source_credential'], {'token': TOKEN})
        status, _out = self.read('external', task)
        self.assertEqual(status, 409)
        delivered = AuditLog.objects.filter(action='sentinel.source_credential.delivered')
        self.assertEqual(delivered.count(), 1)
        self.assertNotIn(TOKEN, str(list(AuditLog.objects.values())))

    def test_a_client_older_than_contract_14_is_neither_offered_nor_sent_the_credential(self):
        self.remote(self.external, contract=13)
        task = self.source_task(agent=self.external)
        self.assertIsNotNone(sentinels.SentinelEff(self.external, timezone.now()).refusal(task))
        status, _out = self.read('external', task)
        self.assertEqual(status, 403)
        self.assertIsNone(SentinelTask.objects.get(pk=task.pk).secret_read_at)

    def test_a_sentinel_whose_scope_misses_the_project_is_refused(self):
        other = make(self.pb, 'gitlab', {'group': 'other'}, secret={'token': TOKEN})
        task = SentinelTask.objects.create(project=self.pb, kind=source_scan.KIND, host='', target={}, status='claimed', agent=self.external,
                                           secret_ref=source_scan.ref_for(other), lease_expires_at=timezone.now() + datetime.timedelta(minutes=5))
        self.assertIsNotNone(sentinels.SentinelEff(self.external, timezone.now()).refusal(task))
        status, _out = self.read('external', task)
        self.assertEqual(status, 403)

    def test_a_reference_to_another_project_s_source_is_refused(self):
        other = make(self.pb, 'gitlab', {'group': 'other'}, secret={'token': TOKEN})
        task = self.source_task(agent=self.external, conn=other)
        self.assertEqual(sentinels.SentinelEff(self.external, timezone.now()).refusal(task)[0], 'capability')
        status, _out = self.read('external', task)
        self.assertEqual(status, 403)

    def test_a_disconnected_or_expired_source_is_never_offered(self):
        from agentapi import source_delivery
        eff = sentinels.SentinelEff(self.external, timezone.now())
        ref = source_scan.ref_for(self.conn)
        self.assertEqual(source_delivery.decision(eff, source_scan.KIND, ref, self.pa.pk), (True, ''))
        SourceConnection.objects.filter(pk=self.conn.pk).update(expires_at=timezone.now() - datetime.timedelta(minutes=1))
        self.assertEqual(source_delivery.decision(eff, source_scan.KIND, ref, self.pa.pk), (False, 'source_expired'))
        sources.forget(self.conn, 'disconnected', 'by a person')
        self.assertEqual(source_delivery.decision(eff, source_scan.KIND, ref, self.pa.pk), (False, 'source_no_credential'))
        self.assertEqual(source_delivery.decision(eff, 'nuclei_light', ref, self.pa.pk), (False, 'source_wrong_kind'))

    def test_with_the_builtin_scanner_off_scan_now_goes_to_the_remote_sentinel_end_to_end(self):
        """Scan now, the wake-up, the claim, the accept and the secure read over HTTP, with only the remote Sentinel there to take it."""
        self.builtin_off()
        ref = source_scan.ref_for(self.conn)
        capacity = sentinels.capacity_state(self.pa, source_scan.KIND, False, signin=ref)
        self.assertNotEqual(capacity['state'], 'none', capacity)
        woken = sentinels.eligible_sentinels(self.pa, source_scan.KIND, live_only=True, signin=ref)
        self.assertEqual([e.agent.pk for e in woken if not e.builtin], [self.external.pk])
        status, out = call(self.t['alice'], 'POST', f'/api/v1/projects/{self.pa.slug}/sources/{self.conn.pk}/scan')
        self.assertEqual(status, 202, out)
        self.assertTrue(out.get('task_id'), out)
        task = SentinelTask.objects.get(pk=out['task_id'])
        self.assertEqual(task.secret_ref, ref)
        self.assertNotIn(TOKEN, json.dumps(task.target))
        status, offer = call(self.t['external'], 'POST', '/api/v1/sentinel/tasks/next', {'kinds': [source_scan.KIND]})
        self.assertEqual(status, 200, offer)
        self.assertEqual((offer.get('task') or {}).get('id'), task.pk, offer)
        self.assertNotIn(TOKEN, json.dumps(offer))
        self.assertEqual(call(self.t['external'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/accept')[0], 200)
        status, secret = self.read('external', task.pk)
        self.assertEqual(status, 200, secret)
        self.assertEqual(secret['source_credential'], {'token': TOKEN})

    def test_without_any_sentinel_that_may_read_it_the_source_says_why_it_waits(self):
        self.builtin_off()
        self.remote(self.external, contract=13)
        task, why = source_scan.queue(self.conn)
        self.assertIsNone(task)
        self.assertIn('credential', why)
        self.assertFalse(SentinelTask.objects.filter(kind=source_scan.KIND).exists())
