"""Export of exposed secrets: ``GET projects/{slug}/secrets/export``, ``GET orgs/{org}/secrets/export`` and the MCP tool ``export_secrets``
(agentapi/secret_export.py). SARIF 2.1.0 is checked against the official OASIS schema (tests/fixtures/sarif-schema-2.1.0.json, errata01)."""
import json
import os
from unittest import mock

import jsonschema
from django.contrib.auth.models import User
from django.utils import timezone

from agentapi import auth, mcp, secret_export
from agentapi.auth import create_token
from agentapi.services import ApiError, Ctx
from cveFeed import secrets_catalog as catalog
from cveFeed import secrets_inventory as inv
from cveFeed.models import SecretFinding
from dashboard.models import AuditLog, Org, Project, ProjectMembership
from tests.test_agentapi import call, rpc, tool_call
from tests.test_secrets_api import GITHUB, Base

SCHEMA_PATH = os.path.join(os.path.dirname(__file__), 'fixtures', 'sarif-schema-2.1.0.json')
SLACK = 'xoxb-' + '1234567890-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx'
PROPERTY_KEYS = {'secret_id', 'project', 'project_name', 'organization', 'rule_id', 'provider', 'kind', 'label', 'class', 'masked', 'severity',
                 'heat', 'level', 'verdict', 'status', 'validation_outcome', 'permission_level', 'identity', 'checked_at', 'link', 'host', 'url',
                 'line', 'source', 'served_now', 'retired_at', 'first_seen', 'last_seen', 'finding_id'}


def sarif_validator():
    with open(SCHEMA_PATH, encoding='utf-8') as fh:
        schema = json.load(fh)
    jsonschema.Draft4Validator.check_schema(schema)
    return jsonschema.Draft4Validator(schema)


class ExportBase(Base):
    def setUp(self):
        super().setUp()
        # a second place for the same secret, with a line, and the secret confirmed active with admin access: Fire
        inv.record(self.project.pk, host='api.example.com', url='https://api.example.com/static/main.js', source='kingfisher',
                   rule_id='betterleaks.github-pat', value=GITHUB, domain_id=self.domain.pk, line=42)
        SecretFinding.objects.filter(pk=self.row.pk).update(
            status='live', severity=catalog.LEVELS.index('critical'), validation_outcome='active', validated_at=timezone.now(),
            access={'provider': 'github', 'identity': 'octo-bot', 'counts': {'admin': 2}})
        self.row.refresh_from_db()
        # another project of the same organization the member cannot read, and a secret in the other organization's project
        self.hidden = Project.objects.create(name='Hidden', slug='api-hidden', insert_date=timezone.now(), org=self.org)
        inv.record(self.hidden.pk, host='hidden.example.com', url='https://hidden.example.com/a.js', source='kingfisher',
                   rule_id='kingfisher.slack.2', value=SLACK)
        inv.record(self.other.pk, host='other.example.com', url='https://other.example.com/a.js', source='kingfisher',
                   rule_id='kingfisher.slack.2', value=SLACK)

    def export(self, user, fmt='sarif', slug=None, org=None, **params):
        if slug is None and org is None:
            slug = self.project.slug
        return json.loads(secret_export.prepare(Ctx(user=user, token=None), {'format': fmt, **params}, slug=slug, org=org).text())


class SarifTests(ExportBase):
    def test_the_sarif_file_is_valid_sarif_2_1_0(self):
        doc = self.export(self.member)
        errors = sorted(sarif_validator().iter_errors(doc), key=lambda e: list(e.path))
        self.assertEqual([f'{list(e.path)}: {e.message}' for e in errors], [])
        self.assertEqual((doc['version'], doc['$schema']), ('2.1.0', secret_export.SARIF_SCHEMA))
        bad = json.loads(json.dumps(doc))
        bad['runs'][0]['results'][0]['level'] = 'fatal'  # the validator does refuse a file that is not SARIF
        self.assertTrue(list(sarif_validator().iter_errors(bad)))

    def test_one_result_per_place_with_the_level_from_heat_and_the_location(self):
        run = self.export(self.member)['runs'][0]
        results = run['results']
        self.assertEqual(len(results), 2)  # one secret, two places
        self.assertEqual({r['ruleId'] for r in results}, {'betterleaks.github-pat'})
        self.assertEqual([r['id'] for r in run['tool']['driver']['rules']], ['betterleaks.github-pat'])
        self.assertEqual({r['ruleIndex'] for r in results}, {0})
        self.assertEqual({r['level'] for r in results}, {'error'})  # active with broad access: fire
        uris = {r['locations'][0]['physicalLocation']['artifactLocation']['uri']: r['locations'][0]['physicalLocation'].get('region')
                for r in results}
        self.assertEqual(uris, {'https://www.example.com/app.js': None, 'https://api.example.com/static/main.js': {'startLine': 42}})
        props = results[0]['properties']
        self.assertEqual(set(props), PROPERTY_KEYS)
        self.assertEqual((props['kind'], props['status'], props['validation_outcome'], props['permission_level'], props['identity']),
                         (self.row.kind, 'live', 'active', 'admin', 'octo-bot'))
        self.assertTrue(props['checked_at'])
        self.assertTrue(props['link'].endswith(f'/cve/{self.project.slug}/secrets/?open={self.row.pk}'))
        self.assertEqual(results[0]['hostedViewerUri'], props['link'])
        self.assertEqual(len({r['partialFingerprints']['cvengineSecretPlace/v1'] for r in results}), 2)

    def test_the_levels_follow_heat(self):
        SecretFinding.objects.filter(pk=self.row.pk).update(status='unverified', severity=catalog.LEVELS.index('high'), access={})
        self.assertEqual({r['level'] for r in self.export(self.member)['runs'][0]['results']}, {'warning'})  # a server secret not checked yet: smoke
        SecretFinding.objects.filter(pk=self.row.pk).update(klass='P')
        self.assertEqual({r['level'] for r in self.export(self.member)['runs'][0]['results']}, {'note'})  # a browser key not checked yet: ice
        SecretFinding.objects.filter(pk=self.row.pk).update(status='accepted')
        results = self.export(self.member, status='all')['runs'][0]['results']
        self.assertEqual({r['level'] for r in results}, {'none'})  # closed: adds nothing
        self.assertEqual(results[0]['suppressions'][0]['status'], 'accepted')
        self.assertEqual(list(sarif_validator().iter_errors(self.export(self.member, status='all'))), [])

    def test_the_value_is_never_in_the_file_only_the_mask_and_the_link(self):
        for fmt in secret_export.FORMATS:
            text = secret_export.prepare(Ctx(user=self.member, token=None), {'format': fmt}, slug=self.project.slug).text()
            self.assertNotIn(GITHUB, text)
            self.assertNotIn(GITHUB[4:-4], text)
            self.assertIn(self.row.masked, text)
        self.assertFalse(AuditLog.objects.filter(action='secrets.reveal').exists())  # an export is not a read of the value

    def test_a_secret_with_no_recorded_place_still_has_a_result(self):
        self.row.occurrences.all().delete()
        doc = self.export(self.member)
        self.assertEqual(list(sarif_validator().iter_errors(doc)), [])
        results = doc['runs'][0]['results']
        self.assertEqual(len(results), 1)
        self.assertNotIn('locations', results[0])
        self.assertEqual((results[0]['properties']['url'], results[0]['properties']['served_now']), (None, False))


class JsonTests(ExportBase):
    def test_the_json_file_carries_the_same_fields(self):
        doc = self.export(self.member, fmt='json')
        self.assertEqual(doc['schema'], secret_export.SCHEMA)
        self.assertEqual((doc['secrets'], doc['results_count'], len(doc['results'])), (1, 2, 2))
        sarif = self.export(self.member)['runs'][0]['results']
        self.assertEqual([{k: v for k, v in r.items() if k != 'fingerprint'} for r in doc['results']], [r['properties'] for r in sarif])
        self.assertEqual({r['level'] for r in doc['results']}, {'error'})

    def test_filters_and_a_bad_format(self):
        self.assertEqual(self.export(self.member, fmt='json', status='quiet')['results'], [])
        self.assertEqual(len(self.export(self.member, fmt='json', host='api.example.com')['results']), 2)  # the secret, with all its places
        with self.assertRaises(ApiError) as caught:
            self.export(self.member, fmt='csv')
        self.assertEqual(caught.exception.status, 400)
        with self.assertRaises(ApiError) as caught:
            self.export(self.member, fmt='json', status='nonsense')
        self.assertEqual(caught.exception.status, 400)


class TenancyTests(ExportBase):
    def test_a_project_the_caller_cannot_read_is_not_found(self):
        for slug in (self.other.slug, self.hidden.slug, 'no-such-project'):
            with self.assertRaises(ApiError) as caught:
                self.export(self.member, slug=slug)
            self.assertEqual(caught.exception.status, 404, slug)

    def test_an_organization_export_holds_only_the_projects_the_caller_reads(self):
        doc = self.export(self.member, fmt='json', org=self.org.slug)
        self.assertEqual(doc['scope']['projects'], [self.project.slug])
        self.assertEqual({r['project'] for r in doc['results']}, {self.project.slug})
        with self.assertRaises(ApiError) as caught:
            self.export(self.member, org='b-org')
        self.assertEqual(caught.exception.status, 404)
        admin = User.objects.create_superuser('root-exp', password='x')
        everything = self.export(admin, fmt='json', org=self.org.slug)
        self.assertEqual(sorted({r['project'] for r in everything['results']}), sorted([self.project.slug, self.hidden.slug]))

    def test_all_projects_is_the_callers_projects(self):
        doc = self.export(self.member, fmt='json', slug='_all')
        self.assertEqual(({r['project'] for r in doc['results']}, doc['scope']['kind']), ({self.project.slug}, 'all'))
        self.assertEqual(self.export(self.member, slug='_all')['runs'][0]['results'][0]['properties']['project'], self.project.slug)

    def test_a_read_only_role_may_export_and_each_export_is_audited(self):
        doc = self.export(self.auditor, fmt='json')
        self.assertEqual(len(doc['results']), 2)
        log = AuditLog.objects.get(action='secrets.export')
        self.assertEqual((log.detail['format'], log.detail['secrets'], log.detail['results'], log.detail['projects']), ('json', 1, 2, [self.project.slug]))

    def test_project_and_org_together_or_neither_is_refused(self):
        for slug, org in ((self.project.slug, self.org.slug), (None, None)):
            with self.assertRaises(ApiError) as caught:
                secret_export.prepare(Ctx(user=self.member, token=None), {}, slug=slug, org=org)
            self.assertEqual(caught.exception.status, 400)


class RestAndMcpTests(ExportBase):
    def setUp(self):
        super().setUp()
        self.token = create_token(self.member, 'exp')[1]

    def _download(self, path):
        from django.test import Client
        response = Client().get(path, HTTP_AUTHORIZATION=f'Bearer {self.token}')
        body = b''.join(response.streaming_content) if response.streaming else response.content
        return response, body

    def test_the_rest_download(self):
        response, body = self._download(f'/api/v1/projects/{self.project.slug}/secrets/export')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'application/sarif+json')
        self.assertRegex(response['Content-Disposition'], r'attachment; filename="cvengine-secrets-api-p-\d{4}-\d\d-\d\d\.sarif"')
        self.assertEqual((response['X-Export-Secrets'], response['X-Export-Results'], response['Cache-Control']), ('1', '2', 'no-store'))
        self.assertEqual(list(sarif_validator().iter_errors(json.loads(body))), [])
        response, body = self._download(f'/api/v1/orgs/{self.org.slug}/secrets/export?format=json')
        self.assertEqual((response.status_code, response['Content-Type']), (200, 'application/json'))
        self.assertEqual(json.loads(body)['scope']['projects'], [self.project.slug])
        self.assertEqual(self._download(f'/api/v1/projects/{self.other.slug}/secrets/export')[0].status_code, 404)
        self.assertEqual(self._download('/api/v1/orgs/b-org/secrets/export')[0].status_code, 404)
        self.assertEqual(self._download(f'/api/v1/projects/_all/secrets/export?format=json')[0].status_code, 200)

    def test_a_findings_token_is_refused(self):
        findings = create_token(self.member, 'siem', scope=auth.SCOPE_FINDINGS)[1]
        self.assertEqual(call(findings, 'GET', f'/api/v1/projects/{self.project.slug}/secrets/export')[0], 403)

    def test_the_mcp_tool(self):
        error, out = tool_call(self.token, 'export_secrets', {'project': self.project.slug, 'format': 'json'})
        self.assertFalse(error, out)
        self.assertEqual((out['secrets'], out['results'], out['format'], out['projects']), (1, 2, 'json', [self.project.slug]))
        self.assertNotIn(GITHUB, out['content'])
        self.assertEqual(len(json.loads(out['content'])['results']), 2)
        error, out = tool_call(self.token, 'export_secrets', {'project': self.project.slug})
        self.assertEqual(list(sarif_validator().iter_errors(json.loads(out['content']))), [])
        self.assertTrue(AuditLog.objects.filter(action='secrets.export', detail__channel='mcp').exists())
        error, _ = tool_call(self.token, 'export_secrets', {'project': self.other.slug})
        self.assertTrue(error)
        with mock.patch.object(secret_export, 'MCP_MAX_BYTES', 100):
            error, text = tool_call(self.token, 'export_secrets', {'project': self.project.slug})
        self.assertTrue(error)
        self.assertIn('secrets/export', text)

    def test_the_tool_is_read_only_heavy_and_refuses_unknown_arguments(self):
        tools = {name: write for name, _d, _s, _fn, write in mcp.TOOLS}
        self.assertFalse(tools['export_secrets'])
        self.assertIn('export_secrets', mcp.HEAVY_TOOLS)
        status, data = rpc(self.token, 'tools/call', {'name': 'export_secrets', 'arguments': {'project': self.project.slug, 'value': True}})
        self.assertIn('unknown argument', json.dumps(data))
