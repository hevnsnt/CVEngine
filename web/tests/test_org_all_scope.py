"""All projects narrowed to one organization (the switcher's organization with "All projects") on every surface, and the server's own
organization check behind it.

The page names its organization (?org=); the browser session remembers it for addresses that name none. Two things used to let a page that
said "Harbor Holdings" show every organization: a poll of the previous page that was still running when the person switched wrote the
old session values back after the new page had saved its choice (sessions are saved on every request), and the page's own polls named
no organization, so they followed whatever the session held (another tab, or that stale write). Each page now names its organization on
every request it makes (static/cve/scope-org.js), and a request that changed nothing in the session only moves its expiry.

Whatever the address or the session says, nobody sees a project they may not read: the organization only ever narrows the caller's own
projects, and that is checked here for every All projects read a browser or a token can make."""
import json
import re

from django.conf import settings
from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import Client, TestCase
from django.utils import timezone

from agentapi import rest
from agentapi.auth import create_token
from cveFeed.models import AgentActivity, CVEEntry
from cvengine.hashed_sessions import SessionStore
from dashboard.models import Org, OrgMembership, Project
from scanEngine.models import EngineType
from tenancy.roles import SCOPE_ORG_KEY
from tests.test_all_projects import AllProjectsBase, bearer
from tests.test_tenancy import client_for

# The Overview's own calls (static/cve/dashboard.js, overview.js) and the internal network page's
CVE_API = ('/cve/api/stats', '/cve/api/overview', '/cve/api/graph', '/cve/api/graph-live', '/cve/api/soc-top', '/cve/api/activity', '/cve/api/discovery',
           '/cve/api/internal')
# The All projects pages the switcher opens (Situations, Findings, Hygiene, Hosts, Suppliers and their tabs)
SECTIONS = ('situations', 'vulns', 'matches', 'hygiene', 'changes', 'hosts', 'targets', 'suppliers', 'secrets', 'scans', 'activity')
# Rows of the other organization's project (gadgets) and of Harbor Holdings's projects (acme, widgets), as the seed names them
GADGETS = ('gadgets.example.com', 'panel gadgets', 'scanned gadgets', '"gadgets"', '203.0.113.3')
HARBOR = ('acme.example.com', 'widgets.example.com', 'panel acme', 'panel widgets', 'scanned acme', 'scanned widgets', '"acme"', '"widgets"',
          '203.0.113.1', '203.0.113.2')


def all_reads():
    """Every /api/v1 read of a project that takes no other id, spelled for All projects."""
    out = []
    for method, pattern, *_ in rest.ROUTES:
        if method == 'GET' and pattern.startswith('projects/(?P<slug>') and pattern.count('(?P<') == 1:
            out.append('/api/v1/' + re.sub(r'\(\?P<slug>[^)]*\)', '_all', pattern))
    return out


def body_of(response):
    if response.streaming:
        return b''.join(response.streaming_content).decode(errors='replace')
    return response.content.decode(errors='replace')


def found(text, markers):
    return [m for m in markers if m in text]


class OrgScopeBase(TestCase):
    """The usual shape of an older install: the first organization kept the slug ``default`` when it was renamed (Harbor Holdings), beside another one."""

    @classmethod
    def setUpTestData(cls):
        now = timezone.now()
        cls.now = now
        cls.harbor, _ = Org.objects.update_or_create(slug='default', defaults={'name': 'Harbor Holdings'})  # the migrations' first organization, renamed
        cls.lakeside = Org.objects.create(name='Lakeside', slug='lakeside')
        cls.pa = Project.objects.create(name='Acme', slug='acme', insert_date=now, org=cls.harbor)
        cls.pb = Project.objects.create(name='Widgets', slug='widgets', insert_date=now, org=cls.harbor)
        cls.pc = Project.objects.create(name='Gadgets', slug='gadgets', insert_date=now, org=cls.lakeside)
        cls.engine = EngineType.objects.create(engine_name='fast', yaml_configuration='x')
        cls.cve = CVEEntry.objects.create(cve_id='CVE-2099-7', kev=True, cvss=9.8, title='shared bug', published_at=now)
        for p in (cls.pa, cls.pb, cls.pc):
            AllProjectsBase.seed.__func__(cls, p)
        cls.boss = User.objects.create_user('boss', password='x', is_superuser=True)  # an App Admin: every organization
        cls.lake = User.objects.create_user('lake', password='x')  # a member of Lakeside only
        OrgMembership.objects.create(user=cls.lake, org=cls.lakeside, role='admin')
        AgentActivity.objects.create(kind='feed', message='read the feed', project=None)

    def setUp(self):
        cache.clear()  # the headline snapshots are shared through the cache

    def client_of(self, user):
        """A signed-in browser that has seen the App Admin's once-per-session question page, so the Overview opens."""
        from cveFeed import setup_questions
        c = client_for(user)
        s = self.session_of(c)
        s[setup_questions.SESSION_KEY] = True
        s.save()
        return c

    def session_of(self, client):
        return SessionStore(client.cookies[settings.SESSION_COOKIE_NAME].value)

    def set_session_org(self, client, org):
        s = self.session_of(client)
        s[SCOPE_ORG_KEY] = org
        s.save()


class StaleRequestTests(OrgScopeBase):
    """The reported bug: Harbor Holdings with All projects, chosen for the first time, showed every organization."""

    def test_a_request_that_was_still_running_does_not_undo_the_organization_just_chosen(self):
        c = self.client_of(self.boss)
        c.get('/cve/?project=acme')  # a Harbor Holdings project: the session holds no organization yet
        stale = self.session_of(c)
        self.assertIsNone(stale.get(SCOPE_ORG_KEY))  # a poll of that page starts (a slow count), reading the session as it is now
        self.assertEqual(c.get('/cve/?project=_all&org=default').status_code, 200)  # the person picks Harbor Holdings, All projects
        self.assertEqual(self.session_of(c).load().get(SCOPE_ORG_KEY), 'default')
        stale.save()  # the poll ends: sessions are saved on every request
        self.assertEqual(self.session_of(c).load().get(SCOPE_ORG_KEY), 'default', 'an unchanged session only moves its expiry')
        self.assertEqual(c.get('/cve/api/stats?project=_all').json()['targets'], 2, 'the Overview counts Harbor Holdings only')

    def test_an_unchanged_session_still_gets_its_new_expiry_and_a_changed_one_its_values(self):
        c = self.client_of(self.boss)
        s = self.session_of(c)
        self.assertIsNone(s.get(SCOPE_ORG_KEY))  # read, as every request does
        row = s.model.objects.get()
        row.expire_date = timezone.now() + timezone.timedelta(minutes=5)
        row.save()
        s.save()
        self.assertGreater(s.model.objects.get().expire_date, timezone.now() + timezone.timedelta(hours=11))
        s[SCOPE_ORG_KEY] = 'lakeside'
        s.save()
        self.assertEqual(self.session_of(c).load()[SCOPE_ORG_KEY], 'lakeside')

    def test_a_session_that_ended_meanwhile_is_not_brought_back(self):
        from django.contrib.sessions.backends.base import UpdateError
        c = self.client_of(self.boss)
        stale = self.session_of(c)
        stale.get(SCOPE_ORG_KEY)
        self.session_of(c).delete()  # signed out in another request
        with self.assertRaises(UpdateError):
            stale.save()
        self.assertFalse(stale.model.objects.exists())


class PageNamesItsOrganizationTests(OrgScopeBase):
    """Every All projects page tells its own scripts which organization it shows, before any of them runs."""

    def mark(self, html):
        m = re.search(r'<html lang="en"(?: data-scope-org="([^"]*)")?>', html)
        self.assertIsNotNone(m)
        return m.group(1)

    def test_every_all_projects_page_carries_its_organization(self):
        c = self.client_of(self.boss)
        pages = ['/cve/?project=_all&org=default', '/cve/graph/?project=_all&org=default'] + [f'/cve/_all/{s}/?org=default' for s in SECTIONS]
        for page in pages:
            html = c.get(page).content.decode()
            self.assertEqual(self.mark(html), 'default', page)
            self.assertIn('All projects in Harbor Holdings' if '/cve/_all/' in page else 'Harbor Holdings', html, page)
        reports = c.get('/cve/reports/').content.decode()  # Reporting (and its weekly email preview) opens on the organization chosen
        self.assertIn('data-org="default"', reports)

    def test_the_script_runs_before_every_page_script(self):
        html = self.client_of(self.boss).get('/cve/?project=_all&org=default').content.decode()
        head = html[:html.index('</head>')]
        self.assertIn('cve/scope-org.js', head)
        self.assertNotIn('type="module"', head[:head.index('cve/scope-org.js')])

    def test_every_organization_and_a_named_project_and_an_unknown_organization(self):
        c = self.client_of(self.boss)
        self.assertEqual(self.mark(c.get('/cve/?project=_all&org=').content.decode()), '')  # every organization is named too
        self.assertIsNone(self.mark(c.get('/cve/?project=acme').content.decode()))  # a project page has no organization to name
        self.assertEqual(self.mark(c.get('/cve/?project=_all&org=no-such-org').content.decode()), '')  # only an organization the caller has
        self.assertEqual(self.mark(c.get('/cve/_all/hosts/?org=lakeside').content.decode()), 'lakeside')


class ExplicitOrganizationWinsTests(OrgScopeBase):
    """What the page's requests rely on: a call that names the organization gets that organization, whatever the session holds."""

    def assert_harbor_only(self, c, path, sep):
        r = c.get(f'{path}{sep}org=default')
        self.assertIn(r.status_code, (200, 400), path)
        if r.status_code == 200:
            self.assertEqual(found(body_of(r), GADGETS), [], path)
        return r

    def test_the_overview_calls(self):
        c = self.client_of(self.boss)
        for session_org in ('', 'lakeside'):
            self.set_session_org(c, session_org)
            for path in CVE_API:
                self.assert_harbor_only(c, f'{path}?project=_all', '&')
            self.assertEqual(c.get('/cve/api/stats?project=_all&org=default').json()['targets'], 2, session_org)
            self.assertEqual(c.get('/cve/api/stats?project=_all&org=').json()['targets'], 3, 'org= names every organization')

    def test_every_all_projects_read(self):
        c = self.client_of(self.boss)
        self.set_session_org(c, 'lakeside')
        shown = set()
        for path in all_reads():
            r = self.assert_harbor_only(c, path, '?')
            if r.status_code == 200:
                shown.update(found(body_of(r), HARBOR))
        self.assertTrue({'"acme"', '"widgets"'} <= shown, 'the reads still show the organization asked for')

    def test_the_weekly_email_preview(self):
        c = self.client_of(self.boss)
        self.set_session_org(c, 'lakeside')
        r = c.get('/api/v1/reporting/digest-preview?org=default&cadence=weekly&format=text')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(found(body_of(r), GADGETS), [])


class OrganizationNeverWidensTests(OrgScopeBase):
    """Tenancy: ``org`` (in the address or forged into the session) only narrows the caller's own projects. A member of Lakeside never
    sees a Harbor Holdings row, on any All projects surface, through the browser or a token."""

    def assert_none_of_harbor(self, text, where):
        self.assertEqual(found(text, HARBOR), [], where)

    def test_browser_reads(self):
        c = self.client_of(self.lake)
        for session_org in ('', 'default'):
            self.set_session_org(c, session_org)  # a forged or stale session value
            for qs in ('', 'org=default', 'org=', 'org=lakeside'):
                for path in CVE_API:
                    r = c.get(f'{path}?project=_all' + (f'&{qs}' if qs else ''))
                    self.assertIn(r.status_code, (200, 400, 404), path)
                    self.assert_none_of_harbor(body_of(r), (path, qs, session_org))
                for path in all_reads():
                    r = c.get(path + (f'?{qs}' if qs else ''))
                    self.assertNotEqual(r.status_code, 500, path)
                    self.assert_none_of_harbor(body_of(r), (path, qs, session_org))
            for section in SECTIONS:
                html = c.get(f'/cve/_all/{section}/?org=default').content.decode()
                self.assertNotIn('Harbor Holdings', html, section)
                self.assertNotIn('data-scope-org="default"', html, section)
            self.assertEqual(c.get('/cve/api/stats?project=_all&org=default').json()['targets'], 1)
        self.assertEqual(c.get('/cve/api/stats?project=acme').status_code, 404)
        r = c.get('/api/v1/reporting/digest-preview?org=default&cadence=weekly&format=text')
        self.assertIn(r.status_code, (400, 403, 404))
        self.assert_none_of_harbor(body_of(r), 'digest preview')

    def test_token_reads(self):
        _, token = create_token(self.lake, 'lake')
        for qs in ('', '?org=default'):
            for path in all_reads():
                status, body = bearer(token, 'GET', path + qs)
                self.assertNotEqual(status, 500, path)
                self.assert_none_of_harbor(json.dumps(body), (path, qs))

    def test_mcp_all_projects(self):
        from tests.test_agentapi import rpc
        _, token = create_token(self.lake, 'lake')
        for tool in ('list_situations', 'search_hosts', 'list_findings', 'list_hosts', 'list_vulnerabilities', 'list_matches'):
            status, data = rpc(token, 'tools/call', {'name': tool, 'arguments': {'project': '_all'}})
            self.assertEqual(status, 200, tool)
            self.assert_none_of_harbor(json.dumps(data), tool)

    def test_an_app_admin_is_narrowed_never_widened(self):
        c = self.client_of(self.boss)
        self.assertEqual(c.get('/cve/api/stats?project=_all&org=lakeside').json()['targets'], 1)
        self.assertEqual(c.get('/cve/api/stats?project=_all&org=default').json()['targets'], 2)
