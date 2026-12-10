"""Administration, People: the Scope of each person (what they can see), served once by GET /cve/api/admin/users as ``scope``.

App Admin: everything. Org roles: the organization and how many projects it has. Project roles: the project and its organization, left out when
an organization role already covers it. No role: nothing yet. A viewer who is an Org Admin only ever reads the names of their own
organizations: a person's role in any other organization is left out, as the memberships list already does."""
import json

from django.contrib.auth.models import User
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from dashboard.models import Org, OrgMembership, Project, ProjectMembership, UserProfile
from tests.test_tenancy import client_for


def people(client):
	r = client.get('/cve/api/admin/users')
	assert r.status_code == 200, r.status_code
	return {u['username']: u for u in r.json()['results']}, r.content.decode()


class PeopleScopeTests(TestCase):
	@classmethod
	def setUpTestData(cls):
		now = timezone.now()
		cls.org = Org.objects.create(name='Example Org', slug='example-org')
		cls.other = Org.objects.create(name='Hidden Example Org', slug='hidden-example-org')
		mkp = lambda name, org, **kw: Project.objects.create(name=name, slug=name.lower().replace(' ', '-'), insert_date=now, org=org, **kw)
		cls.web, cls.api, cls.mail = mkp('Web', cls.org), mkp('Api', cls.org), mkp('Mail', cls.org)
		mkp('Leaving', cls.org, deleting_at=now)  # a project being deleted is not counted
		cls.secret = mkp('Secret Side Project', cls.other)
		mk = lambda n, **kw: User.objects.create_user(n, email=f'{n}@example.test', password='pw-Secret-1', **kw)
		cls.root = User.objects.create_superuser('root', 'root@example.test', 'pw-Secret-1')
		cls.admin = mk('orgadmin')
		OrgMembership.objects.create(user=cls.admin, org=cls.org, role='admin')
		cls.member = mk('member')
		OrgMembership.objects.create(user=cls.member, org=cls.org, role='user')
		cls.one = mk('oneproject')
		ProjectMembership.objects.create(user=cls.one, project=cls.web, role='user')
		cls.three = mk('threeprojects')
		for p in (cls.web, cls.api, cls.mail):
			ProjectMembership.objects.create(user=cls.three, project=p, role='user')
		cls.both = mk('organdproject')  # an org role covers the project role in the same organization
		OrgMembership.objects.create(user=cls.both, org=cls.org, role='user')
		ProjectMembership.objects.create(user=cls.both, project=cls.web, role='user')
		cls.nobody = mk('nobody')
		cls.split = mk('split')  # in the viewer's organization and in another one
		ProjectMembership.objects.create(user=cls.split, project=cls.web, role='user')
		OrgMembership.objects.create(user=cls.split, org=cls.other, role='user')
		ProjectMembership.objects.create(user=cls.split, project=cls.secret, role='user')
		cls.invited = User.objects.create_user('invited', email='invited@example.test')  # no usable password until they choose one
		OrgMembership.objects.create(user=cls.invited, org=cls.org, role='user')
		UserProfile.objects.create(user=cls.invited, must_change_password=True)

	def test_app_admin_sees_everything(self):
		rows, _ = people(client_for(self.root))
		self.assertEqual(rows['root']['scope'], {'everything': True, 'orgs': [], 'projects': [], 'summary': 'Everything'})

	def test_org_member_sees_the_organization_and_its_live_project_count(self):
		rows, _ = people(client_for(self.root))
		scope = rows['member']['scope']
		self.assertFalse(scope['everything'])
		self.assertEqual(scope['orgs'], [{'id': self.org.pk, 'name': 'Example Org', 'projects': 3}])
		self.assertEqual(scope['projects'], [])
		self.assertEqual(scope['summary'], 'Example Org')

	def test_project_member_sees_the_project_with_its_organization(self):
		rows, _ = people(client_for(self.root))
		self.assertEqual(rows['oneproject']['scope']['projects'],
						 [{'id': self.web.pk, 'name': 'Web', 'org_id': self.org.pk, 'org_name': 'Example Org'}])
		self.assertEqual(rows['oneproject']['scope']['summary'], 'Web')

	def test_several_projects_are_sorted_and_summarised_with_a_count(self):
		rows, _ = people(client_for(self.root))
		scope = rows['threeprojects']['scope']
		self.assertEqual([p['name'] for p in scope['projects']], ['Api', 'Mail', 'Web'])
		self.assertEqual(scope['summary'], 'Api, Mail and 1 more')

	def test_an_org_role_covers_a_project_role_in_the_same_organization(self):
		rows, _ = people(client_for(self.root))
		scope = rows['organdproject']['scope']
		self.assertEqual([o['name'] for o in scope['orgs']], ['Example Org'])
		self.assertEqual(scope['projects'], [])

	def test_a_person_with_no_role_sees_nothing_yet(self):
		rows, _ = people(client_for(self.root))
		self.assertEqual(rows['nobody']['scope'], {'everything': False, 'orgs': [], 'projects': [], 'summary': 'Nothing yet'})

	def test_an_invited_person_shows_the_scope_they_will_get(self):
		rows, _ = people(client_for(self.root))
		self.assertTrue(rows['invited']['invite_pending'])
		self.assertEqual([o['name'] for o in rows['invited']['scope']['orgs']], ['Example Org'])

	def test_app_admin_sees_every_organization_of_a_split_person(self):
		rows, _ = people(client_for(self.root))
		scope = rows['split']['scope']
		self.assertEqual([o['name'] for o in scope['orgs']], ['Hidden Example Org'])
		self.assertEqual([p['name'] for p in scope['projects']], ['Web'])  # Secret Side Project is covered by the org role
		self.assertEqual(scope['summary'], 'Hidden Example Org and Web')

	def test_an_org_admin_never_reads_another_organizations_names(self):
		rows, raw = people(client_for(self.admin))
		self.assertNotIn('nobody', rows)  # not in the viewer's organizations at all
		scope = rows['split']['scope']
		self.assertEqual(scope['orgs'], [])
		self.assertEqual([p['name'] for p in scope['projects']], ['Web'])
		self.assertEqual(scope['summary'], 'Web')
		for name in ('Hidden Example Org', 'Secret Side Project', 'hidden-example-org'):
			self.assertNotIn(name, raw)
		self.assertEqual(rows['member']['scope']['orgs'][0]['projects'], 3)

	def test_scope_is_also_in_the_single_person_answers(self):
		r = client_for(self.admin).patch(f'/cve/api/admin/users/{self.split.pk}', json.dumps({'first_name': 'Sam'}), content_type='application/json')
		self.assertEqual(r.status_code, 200)
		self.assertEqual(r.json()['scope']['summary'], 'Web')
		self.assertNotIn('Hidden Example Org', r.content.decode())

	def test_the_list_costs_the_same_queries_for_many_people(self):
		def count(client):
			with CaptureQueriesContext(connection) as ctx:
				people(client)
			return len(ctx.captured_queries)
		client = client_for(self.root)
		people(client)  # warm the session and any per-process reads
		few = count(client)
		now = timezone.now()
		extra_org = Org.objects.create(name='Example Org Two', slug='example-org-two')
		extra = [Project.objects.create(name=f'Extra {i}', slug=f'extra-{i}', insert_date=now, org=extra_org) for i in range(5)]
		for i in range(30):
			u = User.objects.create_user(f'bulk{i}', email=f'bulk{i}@example.test', password='pw-Secret-1')
			OrgMembership.objects.create(user=u, org=extra_org if i % 2 else self.org, role='user')
			ProjectMembership.objects.create(user=u, project=extra[i % 5] if i % 2 == 0 else self.web, role='user')
		self.assertEqual(count(client), few)
