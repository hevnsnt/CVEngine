"""WordPress sites not checked for want of a token: the plain status on the host and in the counts, the token reminder in the status strip (who sees
it, once a day, hidden for 30 days, gone with a token), a saved token queuing the sites, the token kept out of every page and log, and the hosted
license-safe rule that runs the WordPress scan only under a token saved on the install."""
import json
import logging
import os
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import TestCase
from django.utils import timezone

from agentapi import sentinel_policy as policy
from cveFeed import license_safe, wp_token_nudge, wpscan_scan
from cveFeed.models import ProbeObservation
from dashboard.models import ApiCredential, Org, OrgMembership, UserProfile
from tests.test_hosted_license_safe import ON, off_env
from tests.test_sentinel_capability_policy import PolicyBase
from tests.test_tenancy import client_for
from tests.test_probes import page
from tests.test_wordpress import LINK, WordPressFixture

TOKEN = 'Tk' + 'q7Zx' * 10 + 'w'  # a token of the length WPScan issues (43 characters)
HOSTS = ('www.rt.test', 'rt.test', 'plain.rt.test')


def nudge_of(response):
    """The reminder's data a page carries, or None."""
    html = response.content.decode()
    marker = '<script id="wp-token-nudge-data" type="application/json">'
    if marker not in html:
        return None
    return json.loads(html.split(marker, 1)[1].split('</script>', 1)[0])


class Base(WordPressFixture, TestCase):
    def setUp(self):
        super().setUp()
        cache.clear()
        self.addCleanup(cache.clear)
        for host in HOSTS:  # three WordPress sites a run without a token scanned: plugins and themes listed, not checked
            wpscan_scan.record_state(self.project.id, self.domain.id, host, 'scanned', '', vulnerability_data=wpscan_scan.NO_TOKEN)
        self.admin = User.objects.create_superuser('wp-admin', 'a@example.test', 'x')
        UserProfile.objects.get_or_create(user=self.admin)

    def page(self, user=None, url='/cve/'):
        return client_for(user or self.admin).get(url)


class StatusTests(Base):
    def test_a_site_scanned_without_a_token_says_it_was_not_checked_and_the_counts_say_so(self):
        self.assertEqual(self.state('www.rt.test')['vulnerability_data'], 'Not checked for WordPress plugin and theme vulnerabilities: no WPScan token yet')
        counts = wpscan_scan.status_counts([self.project.id])
        self.assertEqual((counts['hosts'], counts['scanned'], counts['not_checked_no_token']), (3, 3, 3))
        self.assertEqual(wpscan_scan.status_counts_by_project([self.project.id])[self.project.id], counts)  # the grouped read counts the same

    def test_the_words_an_earlier_run_stored_read_the_same(self):
        wpscan_scan.record_state(self.project.id, self.domain.id, 'rt.test', 'scanned', '', vulnerability_data='not checked: no API token')
        self.assertEqual(self.state('rt.test')['vulnerability_data'], wpscan_scan.NO_TOKEN)
        self.assertTrue(wpscan_scan.needs_token(self.state('rt.test')))

    def test_a_run_without_a_token_stores_the_plain_words(self):
        ProbeObservation.objects.filter(probe='wpscan').delete()
        self.table = {'/wp-login.php': page(200, headers=LINK, body='<form id="loginform">')}
        with off_env():
            self.go()
        self.assertEqual(self.state('www.rt.test')['vulnerability_data'], wpscan_scan.NO_TOKEN)
        self.assertEqual(wpscan_scan.status_counts([self.project.id])['not_checked_no_token'], 3)

    def test_a_checked_site_is_not_counted(self):
        wpscan_scan.record_state(self.project.id, self.domain.id, 'rt.test', 'scanned', '', vulnerability_data='checked')
        self.assertEqual(wpscan_scan.status_counts([self.project.id])['not_checked_no_token'], 2)


class NudgeTests(Base):
    def test_an_app_admin_sees_it_with_the_count_and_both_buttons(self):
        data = nudge_of(self.page())
        self.assertEqual(data['text'], 'We found 3 WordPress sites. Add a WPScan API token to check their plugins and themes against known vulnerabilities.')
        self.assertEqual(data['lead'], 'We found 3 WordPress sites. Open Details to check them.')
        self.assertEqual(data['register_url'], 'https://wpscan.com/register/')
        self.assertEqual(data['settings_url'], '/cve/settings/#keys')
        self.assertIsNotNone(nudge_of(self.page()))  # a page never writes: until the page that showed it says so, the next one shows it too
        self.assertEqual(client_for(self.admin).post('/cve/nudges/wordpress-token/', {'action': 'seen'}).status_code, 204)
        self.assertIsNone(nudge_of(self.page(url='/cve/about/')))  # the rest of the day: none

    def test_one_site_reads_in_the_singular(self):
        ProbeObservation.objects.filter(host__in=('rt.test', 'plain.rt.test')).delete()
        self.assertEqual(nudge_of(self.page())['text'],
                         'We found 1 WordPress site. Add a WPScan API token to check its plugins and themes against known vulnerabilities.')

    def seen(self, user=None):
        self.assertEqual(client_for(user or self.admin).post('/cve/nudges/wordpress-token/', {'action': 'seen'}).status_code, 204)

    def test_at_most_once_a_day(self):
        self.assertIsNotNone(nudge_of(self.page()))
        self.seen()
        self.assertIsNone(nudge_of(self.page()))
        tomorrow = timezone.localdate() + timedelta(days=1)
        with mock.patch('django.utils.timezone.localdate', return_value=tomorrow):
            self.assertIsNotNone(nudge_of(self.page()))
            self.seen()
            self.assertIsNone(nudge_of(self.page()))

    def test_hide_for_30_days(self):
        client = client_for(self.admin)
        response = client.post('/cve/nudges/wordpress-token/', {'action': 'hide', 'next': '/cve/about/'})
        self.assertEqual((response.status_code, response['Location']), (302, '/cve/about/'))
        self.assertEqual(client.get('/cve/nudges/wordpress-token/').status_code, 405)
        for target in ('https://evil.example/', '//evil.example/', '/\\evil.example/', 'javascript:alert(1)', ''):
            self.assertEqual(client.post('/cve/nudges/wordpress-token/', {'action': 'hide', 'next': target})['Location'], '/cve/', target)
        self.assertEqual(client.post('/cve/nudges/wordpress-token/', {'action': 'hide'})['Location'], '/cve/')
        later = timezone.now() + timedelta(days=29)
        with mock.patch('django.utils.timezone.now', return_value=later), mock.patch('django.utils.timezone.localdate', return_value=later.date()):
            self.assertIsNone(nudge_of(self.page()))
        later = timezone.now() + timedelta(days=31)
        with mock.patch('django.utils.timezone.now', return_value=later), mock.patch('django.utils.timezone.localdate', return_value=later.date()):
            self.assertIsNotNone(nudge_of(self.page()))

    def test_gone_once_a_token_is_saved_for_the_project_or_its_organization(self):
        ApiCredential.objects.create(project=self.project, service='wpscan', value={'api_key': TOKEN})
        wp_token_nudge.forget()
        self.assertIsNone(nudge_of(self.page()))
        ApiCredential.objects.all().delete()
        ApiCredential.objects.create(org=self.project.org, service='wpscan', value={'api_key': TOKEN})
        wp_token_nudge.forget()
        self.assertIsNone(nudge_of(self.page()))

    def test_only_people_who_can_set_the_token(self):
        member = User.objects.create_user('wp-member', password='x')
        UserProfile.objects.get_or_create(user=member)
        OrgMembership.objects.create(user=member, org=self.project.org, role='user')
        self.assertIsNone(nudge_of(self.page(member)))
        org_admin = User.objects.create_user('wp-org-admin', password='x')
        UserProfile.objects.get_or_create(user=org_admin)
        OrgMembership.objects.create(user=org_admin, org=self.project.org, role='admin')
        data = nudge_of(self.page(org_admin))
        self.assertEqual((data['count'], data['settings_url']), (3, '/cve/admin/'))
        other = User.objects.create_user('wp-other-admin', password='x')
        UserProfile.objects.get_or_create(user=other)
        OrgMembership.objects.create(user=other, org=Org.objects.create(name='Other', slug='other'), role='admin')
        self.assertIsNone(nudge_of(self.page(other)))  # an admin of another organization: none of its projects has WordPress

    def test_never_on_settings_and_never_without_wordpress(self):
        self.assertIsNone(nudge_of(self.page(url='/cve/settings/')))
        ProbeObservation.objects.all().delete()
        cache.clear()
        self.assertIsNone(nudge_of(self.page()))

    def test_an_api_token_request_gets_none(self):
        request = mock.Mock(user=self.admin, api_token=object())
        self.assertIsNone(wp_token_nudge.for_request(request, True, 'dashboard'))


class TokenSavedTests(Base):
    def test_saving_a_token_queues_the_sites_and_they_are_due_again_whatever_the_ledger_says(self):
        from cveFeed import ledger
        ledger.record(wpscan_scan.SERVICE, list(HOSTS), self.project.id, self.scan_obj)
        client = client_for(self.admin)
        with mock.patch('cveFeed.tasks.wpscan_quick.apply_async') as start:
            response = client.put(f'/api/v1/projects/{self.project.slug}/api-keys/wpscan', json.dumps({'api_key': TOKEN}), content_type='application/json')
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json()['wordpress_sites_queued'], 3)
        self.assertEqual(start.call_args.kwargs['args'], [self.scan_obj.id, sorted(HOSTS), 1])
        state = self.state('www.rt.test')
        self.assertEqual((state['state'], state['reason'], state['vulnerability_data']), ('queued', wpscan_scan.TOKEN_ADDED, wpscan_scan.NO_TOKEN))
        self.assertNotIn(TOKEN, response.content.decode())
        # the run that follows checks every one of them, with the token, although the ledger says they were scanned this week
        self.table = {'/wp-login.php': page(200, headers=LINK, body='<form id="loginform">')}
        with off_env():
            self.go(only=set(HOSTS))
        self.assertEqual({t for _u, t in self.calls}, {TOKEN})
        self.assertEqual(len(self.calls), 3)
        self.assertEqual(self.state('www.rt.test')['vulnerability_data'], 'checked')

    def test_a_site_scanned_without_a_token_this_week_stays_fresh_while_there_is_still_no_token(self):
        from cveFeed import ledger
        ledger.record(wpscan_scan.SERVICE, list(HOSTS), self.project.id, self.scan_obj)
        self.table = {'/wp-login.php': page(200, headers=LINK, body='<form id="loginform">')}
        with off_env():
            out = self.go(only=set(HOSTS))
        self.assertEqual((self.calls, out['reused']), ([], 3))

    def test_the_token_never_reaches_a_page_the_status_or_the_log(self):
        ApiCredential.objects.create(project=self.project, service='wpscan', value={'api_key': TOKEN})
        client = client_for(self.admin)
        with self.assertLogs(level=logging.DEBUG) as logs:
            logging.getLogger('cveFeed').debug('marker')
            self.table = {'/wp-login.php': page(200, headers=LINK, body='<form id="loginform">')}
            bodies = [client.get(url).content.decode() for url in ('/cve/', '/cve/settings/', f'/api/v1/projects/{self.project.slug}/api-keys',
                                                                   '/api/v1/status')]
            with off_env():
                self.go()
        for body in bodies:
            self.assertNotIn(TOKEN, body)
        self.assertNotIn(TOKEN, '\n'.join(logs.output))
        from agentapi.models import SentinelTask
        for task in SentinelTask.objects.all():
            self.assertNotIn(TOKEN, json.dumps(task.target))


class HostedTokenRuleTests(Base):
    def test_the_kinds_are_denied_until_a_token_is_saved(self):
        with off_env():
            self.assertEqual(license_safe.denied_kinds(), ())
        with mock.patch.dict(os.environ, ON):
            self.assertEqual(set(license_safe.denied_kinds()), {'wpscan', 'wpscan_thorough'})
            ApiCredential.objects.create(project=self.project, service='wpscan', value={'api_key': TOKEN})
            self.assertEqual(license_safe.denied_kinds(), ())

    def test_without_a_token_no_task_is_sent_and_each_site_says_why(self):
        ProbeObservation.objects.filter(probe='wpscan').delete()
        self.table = {'/wp-login.php': page(200, headers=LINK, body='<form id="loginform">')}
        with mock.patch.dict(os.environ, ON), mock.patch('agentapi.sentinel_dispatch.wrap_wpscan_runner') as wrap:
            out = self.go(runner=None)
        wrap.assert_not_called()
        self.assertEqual(out['skipped'], wpscan_scan.WPSCAN_OFF)
        state = self.state('www.rt.test')
        self.assertEqual((state['state'], state['reason']), ('needs_token', wpscan_scan.NO_TOKEN))
        self.assertEqual(wpscan_scan.status_counts([self.project.id])['reasons'].get('needs_token'), 3)

    def test_with_the_projects_own_token_the_scan_runs_with_it(self):
        ProbeObservation.objects.filter(probe='wpscan').delete()
        ApiCredential.objects.create(org=self.project.org, service='wpscan', value={'api_key': TOKEN})
        self.table = {'/wp-login.php': page(200, headers=LINK, body='<form id="loginform">')}
        with mock.patch.dict(os.environ, ON), mock.patch('agentapi.sentinel_dispatch.wrap_wpscan_runner', return_value=self.runner), \
                mock.patch('agentapi.sentinel_dispatch.prefetch_wpscan'), mock.patch.object(wpscan_scan, 'queue_thorough', return_value=0):
            out = self.go(runner=None)
        self.assertEqual(out['scanned'], 3)
        self.assertEqual({t for _u, t in self.calls}, {TOKEN})
        self.assertEqual(self.state('rt.test')['vulnerability_data'], 'checked')

    def test_the_thorough_pass_follows_the_same_rule(self):
        with mock.patch.dict(os.environ, ON), mock.patch('agentapi.sentinel_dispatch.wrap_wpscan_thorough_runner') as wrap:
            self.assertEqual(wpscan_scan.run_thorough(self.project.id)['skipped'], wpscan_scan.WPSCAN_OFF)
            ApiCredential.objects.create(project=self.project, service='wpscan', value={'api_key': TOKEN})
            self.assertNotIn('skipped', wpscan_scan.run_thorough(self.project.id))  # nothing pending: it runs and finds no work
        wrap.assert_not_called()


class HostedPolicyTests(PolicyBase):
    def test_a_saved_token_lifts_the_hosted_deny(self):
        agent = self.external('wp-token', caps=('nmap', 'wpscan', 'wpscan_thorough'))
        with mock.patch.dict(os.environ, ON):
            self.assertEqual(policy.resolve(agent, False)['wpscan']['source'], 'hosted license')
            ApiCredential.objects.create(org=Org.objects.create(name='T', slug='t-wp'), service='wpscan', value={'api_key': TOKEN})
            resolved = policy.resolve(agent, False)
            self.assertEqual((resolved['wpscan']['mode'], resolved['wpscan_thorough']['mode']), ('allow', 'allow'))
            self.assertNotIn('wpscan', policy.wire_disabled_kinds(agent, False))
