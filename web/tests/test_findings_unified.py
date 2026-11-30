from django.contrib.auth.models import User
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi.auth import create_token
from cveFeed.models import CVEEntry, CVEMatch, HygieneFinding
from dashboard.models import Org, Project, ProjectMembership
from startScan.models import Subdomain, Vulnerability
from targetApp.models import Domain
from tests.test_agentapi import call, rpc

NOW = timezone.now()


class UnifiedFindingsTests(TestCase):
	@classmethod
	def setUpTestData(cls):
		org = Org.objects.create(name='Widgets', slug='widgets')
		cls.pa = Project.objects.create(name='Acme', slug='uf-a', insert_date=NOW, org=org)
		cls.pb = Project.objects.create(name='Other', slug='uf-b', insert_date=NOW, org=org)
		cls.da = Domain.objects.create(name='acme.example', project=cls.pa, insert_date=NOW)
		cls.db = Domain.objects.create(name='other.example', project=cls.pb, insert_date=NOW)
		cls.www = Subdomain.objects.create(name='www.acme.example', target_domain=cls.da)
		cls.api = Subdomain.objects.create(name='api.acme.example', target_domain=cls.da)
		kev = CVEEntry.objects.create(cve_id='CVE-2099-7001', kev=True, cvss=9.8, title='t', published_at=NOW)
		mild = CVEEntry.objects.create(cve_id='CVE-2099-7002', cvss=5.0, title='t', published_at=NOW)
		# a template hit: fire on the host needs hard evidence since 1.3.2 (a version-only KEV match is smoke)
		cls.fire_match = CVEMatch.objects.create(cve_entry=kev, subdomain=cls.www, matched_product='nginx', matched_version='1.18.0',
												 template_result='vulnerable')
		cls.ice_match = CVEMatch.objects.create(cve_entry=mild, subdomain=cls.api, matched_product='php')
		cls.ruled_out = CVEMatch.objects.create(cve_entry=mild, subdomain=cls.www, ai_verdict='not_affected')

		def vuln(name, severity, sub=cls.www, domain=cls.da, open_status=True):
			return Vulnerability.objects.create(name=name, severity=severity, subdomain=sub, target_domain=domain,
												open_status=open_status, discovered_date=NOW, http_url=f'https://{sub.name}/')
		cls.high = vuln('Exposed admin panel', 3)
		cls.medium = vuln('Directory listing', 2, sub=cls.api)
		cls.info = vuln('Server banner', 0)
		cls.closed = vuln('Old XSS', 4, open_status=False)
		cls.weak_dmarc = HygieneFinding.objects.create(domain=cls.da, host='acme.example', check_name='dmarc_none', severity=2,
													   title='DMARC policy is none', status='open')
		cls.hyg_info = HygieneFinding.objects.create(domain=cls.da, host='acme.example', check_name='mta_sts_missing',
													 severity=0, title='No MTA-STS', status='open')
		other = Subdomain.objects.create(name='www.other.example', target_domain=cls.db)
		vuln('Other project finding', 4, sub=other, domain=cls.db)
		cls.alice, cls.root = User.objects.create_user('uf-alice', password='x'), User.objects.create_superuser('uf-root', 'r@x.io', 'x')
		ProjectMembership.objects.create(user=cls.alice, project=cls.pa, role='user')
		_, cls.token = create_token(cls.alice, 'uf')
		_, cls.root_token = create_token(cls.root, 'uf-root')

	def get(self, project='uf-a', token=None, **params):
		query = '&'.join(f'{k}={v}' for k, v in params.items())
		status, body = call(token or self.token, 'GET', f'/api/v1/projects/{project}/findings?{query}')
		self.assertEqual(status, 200, body)
		return body

	def keys(self, body):
		return [(r['type'], r['id']) for r in body['results']]

	def test_actionable_merges_the_three_types_hottest_first(self):
		body = self.get()
		# heat, then severity, then newest first: the hygiene finding was seen after the scanner finding of equal rank
		self.assertEqual(self.keys(body), [('cve', self.fire_match.id), ('scanner', self.high.id), ('hygiene', self.weak_dmarc.id),
										   ('scanner', self.medium.id), ('cve', self.ice_match.id)])
		# the high scanner finding is smoke until a validation reproduces it (1.3.5)
		self.assertEqual([r['heat'] for r in body['results']], ['fire', 'smoke', 'smoke', 'smoke', 'ice'])
		self.assertEqual(body['counts'], {'cve': 2, 'scanner': 2, 'hygiene': 1})
		self.assertEqual((body['count'], body['total'], body['truncated']), (5, 5, False))
		first = body['results'][0]
		self.assertEqual((first['kind'], first['title'], first['host'], first['severity']), ('match', 'CVE-2099-7001', 'www.acme.example', 'critical'))
		self.assertIn('triage', first)

	def test_the_heat_counts_reconcile_with_the_host_card(self):
		from agentapi.services import _heat_reasons
		for sub in (self.www, self.api):
			card = sorted(r['temp'] for r in _heat_reasons(Subdomain.objects.get(pk=sub.pk)))
			listed = sorted(r['heat'] for r in self.get(host=sub.name, type='all')['results'] if r['type'] != 'hygiene')
			self.assertEqual(listed, card, sub.name)

	def test_status_all_adds_informational_closed_and_ruled_out(self):
		body = self.get(status='all')
		found = set(self.keys(body))
		self.assertTrue({('scanner', self.info.id), ('scanner', self.closed.id), ('cve', self.ruled_out.id),
						 ('hygiene', self.hyg_info.id)} <= found)
		self.assertEqual(body['total'], 9)

	def test_facets_compose(self):
		self.assertEqual(self.keys(self.get(type='scanner')), [('scanner', self.high.id), ('scanner', self.medium.id)])
		self.assertEqual(self.keys(self.get(heat='smoke')), [('scanner', self.high.id), ('hygiene', self.weak_dmarc.id), ('scanner', self.medium.id)])
		self.assertEqual(self.keys(self.get(severity='critical')), [('cve', self.fire_match.id)])
		self.assertEqual(self.keys(self.get(type='hygiene', status='all', severity='info')), [('hygiene', self.hyg_info.id)])
		self.assertEqual(self.get(heat='fire')['counts'], {'cve': 1, 'scanner': 0, 'hygiene': 0})  # the scanner finding waits for a validation
		self.assertEqual(self.keys(self.get(host='api.')), [('scanner', self.medium.id), ('cve', self.ice_match.id)])

	def test_pages_split_the_merged_order(self):
		first, second = self.get(page_size=2), self.get(page_size=2, page=2)
		self.assertEqual(self.keys(first) + self.keys(second), self.keys(self.get())[:4])

	def test_a_member_sees_only_their_project_and_all_projects_tags_rows(self):
		status, _ = call(self.token, 'GET', '/api/v1/projects/uf-b/findings')
		self.assertIn(status, (403, 404))
		mine = self.get(project='_all')
		self.assertEqual({r['project'] for r in mine['results']}, {'uf-a'})
		everything = self.get(project='_all', token=self.root_token)
		self.assertEqual({r['project'] for r in everything['results']}, {'uf-a', 'uf-b'})
		self.assertEqual(everything['counts']['scanner'], 3)

	def test_bad_facets_are_400_and_mcp_lists_the_same(self):
		for param in ('type=nope', 'heat=warm', 'severity=huge', 'status=open', 'page=x'):
			self.assertEqual(call(self.token, 'GET', f'/api/v1/projects/uf-a/findings?{param}')[0], 400, param)
		status, body = rpc(self.token, 'tools/call', {'name': 'list_findings', 'arguments': {'project': 'uf-a'}})
		self.assertEqual(status, 200)
		self.assertIn('CVE-2099-7001', str(body))

	def test_rows_carry_first_seen_and_who_last_changed_status(self):
		body = self.get()
		fire = next(r for r in body['results'] if r['type'] == 'cve' and r['id'] == self.fire_match.id)
		self.assertEqual(fire['first_seen'], fire['detected'])
		self.assertIsNotNone(fire['first_seen'])
		self.assertIsNone(fire['status_changed_at'])
		self.assertIsNone(fire['status_changed_by'])
		status, data = call(self.token, 'PATCH', f'/api/v1/projects/uf-a/findings/match/{self.fire_match.id}', {'status': 'in_progress'})
		self.assertEqual(status, 200)
		row = next(r for r in self.get()['results'] if r['type'] == 'cve' and r['id'] == self.fire_match.id)
		self.assertIsNotNone(row['status_changed_at'])
		self.assertEqual(row['status_changed_by'], {'id': self.alice.id, 'username': 'uf-alice', 'name': 'uf-alice'})

	def test_every_row_is_reachable_page_by_page(self):
		"""No cap on the rows a page can reach (it stopped at 2,000): each page says whether more follow, and the pages together hold every row once."""
		first, second, third = (self.get(page_size=2, page=n) for n in (1, 2, 3))
		self.assertEqual((second['count'], second['total'], second['truncated'], len(second['results'])), (5, 5, False, 2))
		self.assertEqual([(b['has_more'], b['next_page']) for b in (first, second, third)], [(True, 2), (True, 3), (False, None)])
		seen = [(r['type'], r['id']) for b in (first, second, third) for r in b['results']]
		self.assertEqual(len(seen), 5)
		self.assertEqual(len(set(seen)), 5)
		self.assertEqual(seen, [(r['type'], r['id']) for r in self.get(page_size=50)['results']])

	def test_grouped_pages_reach_every_row_too(self):
		pages = [self.get(page_size=2, page=n, group='cve') for n in (1, 2, 3)]
		seen = [(r['type'], r['id']) for b in pages for r in b['results']]
		self.assertEqual(seen, [(r['type'], r['id']) for r in self.get(page_size=50, group='cve')['results']])
		self.assertFalse(pages[-1]['has_more'])

	def test_a_page_of_scanner_findings_costs_no_query_per_row(self):
		# DB-3: the scanner rows read their domain's project; a page of 50 used to ask for the domain 50 times
		for i in range(60):
			sub = Subdomain.objects.create(name=f'h{i}.acme.example', target_domain=self.da)
			Vulnerability.objects.create(name=f'Scanner finding {i}', severity=3, subdomain=sub, target_domain=self.da, open_status=True, discovered_date=NOW,
										 http_url=f'https://{sub.name}/')

		def queries(size):
			with CaptureQueriesContext(connection) as ctx:
				body = self.get(type='scanner', page_size=size)
			self.assertEqual(len(body['results']), size)
			return len(ctx)
		queries(5)  # the first request reads the token and the caches: not the page's own work
		self.assertEqual(queries(5), queries(50), 'the number of queries must not grow with the rows of the page')
