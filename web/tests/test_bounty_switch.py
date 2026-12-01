"""CVENGINE_BOUNTY=0 turns the bug bounty feature off for everyone, App Admins included: hidden, refused, nothing fetched, nothing deleted."""
from unittest import mock

from django.core.cache import cache
from django.test import SimpleTestCase

from agentapi.auth import create_token
from cveFeed import bounty_switch
from cveFeed.models import BountyEngagement
from dashboard.models import Org, Project, UserProfile
from tenancy import roles
from tests.test_agentapi import call as agent_call, tool_call
from tests.test_bounty_api import A, B, BountyBase, call
from tests.test_tenancy import client_for

OFF = {'CVENGINE_BOUNTY': '0'}


class SwitchValueTests(SimpleTestCase):
    def test_unset_and_empty_and_one_are_on(self):
        for env in ({}, {'CVENGINE_BOUNTY': ''}, {'CVENGINE_BOUNTY': '1'}, {'CVENGINE_BOUNTY': 'yes'}):
            with self.subTest(env=env), mock.patch.dict('os.environ', env, clear=False):
                if not env:
                    import os
                    os.environ.pop('CVENGINE_BOUNTY', None)
                self.assertTrue(bounty_switch.enabled())

    def test_the_documented_off_values_turn_it_off(self):
        for value in ('0', 'false', 'no', 'off', 'OFF', ' False '):
            with self.subTest(value=value), mock.patch.dict('os.environ', {'CVENGINE_BOUNTY': value}):
                self.assertFalse(bounty_switch.enabled())

    def test_the_access_check_refuses_every_bounty_route_for_an_app_admin(self):
        with mock.patch.dict('os.environ', OFF):
            for path in ('/cve/bounty/', '/cve/api/bounty/status', '/proj/bountyhub/', '/scanEngine/x/hackerone_settings'):
                with self.subTest(path=path):
                    self.assertEqual(roles.check_access(roles.ADMIN, 'GET', path, is_superuser=True), roles.BOUNTY_OFF)
            self.assertIsNone(roles.check_access(roles.ADMIN, 'GET', '/cve/', is_superuser=True))
        self.assertIsNone(roles.check_access(roles.ADMIN, 'GET', '/cve/api/bounty/status', is_superuser=True))


class SwitchOffTests(BountyBase):
    def setUp(self):
        super().setUp()
        cache.clear()
        self.root_c = client_for(self.root)

    def test_switched_on_the_app_admin_still_has_the_feature(self):
        self.assertEqual(call(self.root_c, 'GET', B + 'status')[0], 200)
        self.assertEqual(self.root_c.get('/cve/bounty/?project=a1').status_code, 200)

    def test_rest_routes_answer_404_for_an_app_admin_and_an_authorized_user(self):
        with mock.patch.dict('os.environ', OFF):
            for client in (self.root_c, self.c):
                for method, path in (('GET', 'status'), ('GET', 'programs'), ('GET', 'engagements?project=a1'), ('GET', 'stats')):
                    with self.subTest(method=method, path=path):
                        status, data = call(client, method, B + path)
                        self.assertEqual(status, 404)
                        self.assertEqual(data['error'], bounty_switch.REASON)

    def test_the_page_answers_404(self):
        with mock.patch.dict('os.environ', OFF):
            self.assertEqual(self.root_c.get('/cve/bounty/?project=a1').status_code, 404)
            self.assertEqual(self.c.get('/cve/bounty/').status_code, 404)

    def test_no_engagement_and_no_bug_bounty_project_can_be_created(self):
        with mock.patch.dict('os.environ', OFF):
            status, _ = call(self.root_c, 'POST', B + 'engagements', {'program_id': self.acme.pk})
        self.assertEqual(status, 404)
        self.assertFalse(BountyEngagement.objects.exists())
        self.assertFalse(Org.objects.filter(slug='bug-bounty').exists())
        self.assertFalse(Project.objects.filter(slug__startswith='bb-').exists())

    def test_nobody_can_be_authorized_and_the_flag_reads_false(self):
        with mock.patch.dict('os.environ', OFF):
            status, _ = call(self.root_c, 'PUT', f'{A}users/{self.member.pk}/bug-bounty', {'enabled': True})
            self.assertEqual(status, 404)
            self.assertFalse(UserProfile.objects.filter(user=self.member, bugbounty_enabled=True).exists())
            status, users = call(self.root_c, 'GET', f'{A}users')
            self.assertEqual(status, 200)
            self.assertIs(users['actor']['bounty_available'], False)
            self.assertFalse(any(u['bugbounty_enabled'] for u in users['results']))
            self.assertIs(call(self.root_c, 'GET', '/cve/api/account/me')[1]['bugbounty_enabled'], False)
            self.assertIs(call(self.c, 'GET', '/cve/api/account/me')[1]['bugbounty_enabled'], False)
        status, users = call(self.root_c, 'GET', f'{A}users')
        self.assertIs(users['actor']['bounty_available'], True)

    def test_the_agent_api_me_answer_reads_false_over_rest_and_mcp(self):
        _, token = create_token(self.root, 'agent')
        self.assertIs(agent_call(token, 'GET', '/api/v1/me')[1]['bugbounty_enabled'], True)
        with mock.patch.dict('os.environ', OFF):
            self.assertIs(agent_call(token, 'GET', '/api/v1/me')[1]['bugbounty_enabled'], False)
            self.assertIs(tool_call(token, 'whoami')[1]['bugbounty_enabled'], False)

    def test_the_rail_has_no_bug_bounty_entry(self):
        def labels(client):
            html = client.get('/cve/?project=a1&skip=1').content.decode()
            return '/cve/bounty/' in html
        self.assertTrue(labels(self.root_c))
        with mock.patch.dict('os.environ', OFF):
            self.assertFalse(labels(self.root_c))
            self.assertFalse(labels(self.c))

    def test_the_catalogue_task_fetches_nothing(self):
        from cveFeed import bounty_data, tasks
        with mock.patch.dict('os.environ', OFF), mock.patch.object(bounty_data, 'sync_all') as sync:
            self.assertEqual(tasks.sync_bounty_catalogue(force=True), {'status': 'disabled'})
        sync.assert_not_called()

    def test_stored_rows_are_kept(self):
        status, e = call(self.c, 'POST', B + 'engagements', {'program_id': self.acme.pk})
        self.assertEqual(status, 201)
        with mock.patch.dict('os.environ', OFF):
            self.assertEqual(call(self.root_c, 'GET', B + 'engagements?project=' + e['project'])[0], 404)
        self.assertTrue(BountyEngagement.objects.filter(pk=e['id']).exists())
        self.assertEqual(call(self.c, 'GET', B + 'engagements?project=' + e['project'])[0], 200)

