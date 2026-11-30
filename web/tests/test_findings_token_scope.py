"""A findings token: the least-privilege API key an integration (a ticket system, a SIEM) uses to read findings and write triage state.

It may read findings and the hosts they sit on and write remediation status, notes and host notes; every other route and /mcp/ answer 403.
"""
import json

from django.test import RequestFactory, SimpleTestCase

from agentapi import auth
from agentapi.auth import create_token
from dashboard.models import ApiToken, AuditLog
from tests.test_agentapi import call
from tests.test_host_inventory import Base
from tests.test_tenancy import client_for


class FindingsTokenTests(Base):
	@classmethod
	def setUpTestData(cls):
		super().setUpTestData()
		cls.t_findings = create_token(cls.alice, 'tickets', scope=auth.SCOPE_FINDINGS)[1]
		cls.t_findings_ro = create_token(cls.alice, 'siem', scope=auth.SCOPE_FINDINGS, read_only=True)[1]

	def test_a_person_mints_one_and_the_list_says_its_scope(self):
		response = client_for(self.alice).post('/api/v1/tokens', json.dumps({'name': 'jira', 'scope': 'findings'}), content_type='application/json')
		self.assertEqual(response.status_code, 201)
		self.assertEqual(response.json()['scope'], 'findings')
		token = ApiToken.objects.get(user=self.alice, name='jira')
		self.assertEqual((token.scope, token.project_id), ('findings', None))
		self.assertTrue(AuditLog.objects.filter(action='token.create', detail__scope='findings').exists())
		listed = {t['name']: t['scope'] for t in client_for(self.alice).get('/api/v1/tokens').json()['results']}
		self.assertEqual(listed['jira'], 'findings')

	def test_it_reads_findings_and_hosts(self):
		for path in ('/api/v1/me', '/api/v1/projects', '/api/v1/projects/proj-a/findings', '/api/v1/projects/proj-a/matches',
		             '/api/v1/projects/proj-a/vulnerabilities', '/api/v1/projects/proj-a/hosts', '/api/v1/projects/proj-a/situations',
		             '/api/v1/projects/proj-a/stats/history', '/api/v1/projects/proj-a/hygiene'):
			self.assertEqual(call(self.t_findings, 'GET', path)[0], 200, path)

	def test_it_keeps_its_creators_project_scope(self):
		self.assertEqual(call(self.t_findings, 'GET', '/api/v1/projects/proj-b/findings')[0], 404)

	def test_everything_else_is_refused(self):
		refused = (
			('GET', '/api/v1/projects/proj-a/targets', None),
			('POST', '/api/v1/projects/proj-a/targets', {'value': 'example.test'}),
			('POST', '/api/v1/projects/proj-a/scans', {'target_id': 1}),
			('GET', '/api/v1/projects/proj-a/hosts/export', None),
			('GET', '/api/v1/projects/proj-a/api-keys', None),
			('GET', '/api/v1/system/status', None),
			('POST', '/api/v1/projects/proj-a/inventory', {}),
			('POST', '/api/v1/projects/proj-a/hosts/example.test/archive', {'reason': 'x'}),
			('DELETE', '/api/v1/projects/proj-a/exclusions/example.test', None),
			('GET', '/api/v1/tokens', None),
			('PATCH', '/api/v1/projects/proj-a/findings/status', {}),
		)
		for method, path, body in refused:
			status, data = call(self.t_findings, method, path, body)
			self.assertEqual(status, 403, (method, path))
			self.assertIn('findings token', data['error'])
		self.assertEqual(call(self.t_findings, 'POST', '/mcp/', {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'})[0], 403)

	def test_it_writes_triage_state(self):
		# the routes answer for themselves (a missing match is a 404, an empty body a 400): the scope lets the request through
		self.assertEqual(call(self.t_findings, 'PATCH', '/api/v1/projects/proj-a/matches/999999', {'status': 'in_progress'})[0], 404)
		self.assertNotEqual(call(self.t_findings, 'POST', '/api/v1/projects/proj-a/findings/status', {})[0], 403)
		self.assertNotEqual(call(self.t_findings, 'POST', '/api/v1/projects/proj-a/hosts/999999/notes', {'text': 'ticket CVE-1 opened'})[0], 403)

	def test_a_read_only_findings_token_reads_but_never_writes(self):
		self.assertEqual(call(self.t_findings_ro, 'GET', '/api/v1/projects/proj-a/findings')[0], 200)
		self.assertEqual(call(self.t_findings_ro, 'POST', '/api/v1/projects/proj-a/findings/status', {'items': [], 'status': 'fixed'})[0], 403)
		self.assertEqual(call(self.t_findings_ro, 'PATCH', '/api/v1/projects/proj-a/matches/1', {'status': 'fixed'})[0], 403)


class RequestAllowedTests(SimpleTestCase):
	"""The path rules alone, without a database."""

	def allowed(self, method, path):
		token = ApiToken(scope=auth.SCOPE_FINDINGS)
		return auth.request_allowed(token, getattr(RequestFactory(), method.lower())(path))

	def test_reads(self):
		for path in ('/api/v1/me', '/api/v1/projects', '/api/v1/projects/_all/findings', '/api/v1/projects/p-1/situations/www.example.test',
		             '/api/v1/projects/p/hosts/12/notes', '/api/v1/projects/p/changes', '/api/v1/projects/p/certificates', '/api/v1/projects/p/triage'):
			self.assertTrue(self.allowed('GET', path), path)

	def test_writes(self):
		self.assertTrue(self.allowed('PATCH', '/api/v1/projects/p/matches/5'))
		self.assertTrue(self.allowed('POST', '/api/v1/projects/p/findings/status'))
		self.assertTrue(self.allowed('POST', '/api/v1/projects/p/hosts/5/notes'))

	def test_near_misses_are_refused(self):
		for method, path in (('GET', '/api/v1/projects/p/findings/export'), ('GET', '/api/v1/projects/p/hosts/export'),
		                     ('POST', '/api/v1/projects/p/matches/5'), ('PATCH', '/api/v1/projects/p/findings/status'),
		                     ('GET', '/api/v1/projects/p/targets'), ('POST', '/api/v1/projects/p/findings/heat'),
		                     ('GET', '/api/v1/sentinel/tasks/next'), ('GET', '/api/v1/reviewer/config'), ('POST', '/mcp/'),
		                     ('GET', '/api/v1/projects/p/hosts/5/review'), ('GET', '/api/v1/projectsx')):
			self.assertFalse(self.allowed(method, path), (method, path))

	def test_a_person_may_ask_for_it_but_never_for_a_sentinel_or_reviewer_token(self):
		self.assertIn(auth.SCOPE_FINDINGS, auth.USER_TOKEN_SCOPES)
		self.assertNotIn(auth.SCOPE_SENTINEL, auth.USER_TOKEN_SCOPES)
		self.assertNotIn(auth.SCOPE_REVIEWER, auth.USER_TOKEN_SCOPES)
