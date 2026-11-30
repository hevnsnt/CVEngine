"""The script origins of captured pages (cveFeed.script_inventory): a baseline, then an alert on a new third-party source and on a known-bad one."""
from datetime import timedelta

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi import web_screenshot_results
from cveFeed import script_inventory as inv
from cveFeed.models import HostScreenshot, HygieneFinding, ProbeObservation
from dashboard.models import Org, Project
from targetApp.models import Domain


class PureTests(SimpleTestCase):
    def test_first_party_known_bad_and_cleaning(self):
        self.assertTrue(inv.first_party('https://static.shop.example.com', 'www.example.com'))
        self.assertTrue(inv.first_party('https://cdn.example.net', 'www.example.com', domains=['example.net']))
        self.assertFalse(inv.first_party('https://cdn.jsdelivr.net', 'www.example.com'))
        self.assertTrue(inv.known_bad('https://cdn.polyfill.io'))
        self.assertFalse(inv.known_bad('https://notpolyfill.io.example.com'))
        self.assertEqual(inv.clean(['https://A.example', 'javascript:x', 'https://a.example', 'http://b.example:8080', 7, 'https://x y']),
                         ['https://a.example', 'http://b.example:8080'])

    def test_the_result_cleaner_keeps_the_origins_of_any_page(self):
        result = web_screenshot_results.clean({'sandbox': {'engaged': True}, 'pages': [
            {'id': '1', 'outcome': 'timeout', 'script_origins': ['https://cdn.example.net', 'file:///etc/passwd']}]})
        self.assertEqual(result['pages'][0]['script_origins'], ['https://cdn.example.net'])


class RecordTests(TestCase):
    def setUp(self):
        now = timezone.now()
        self.project = Project.objects.create(name='SO', slug='sorig', insert_date=now, org=Org.objects.create(name='SO', slug='sorig'))
        self.domain = Domain.objects.create(name='example.com', project=self.project, insert_date=now)
        self.row = HostScreenshot.objects.create(project=self.project, domain=self.domain, host='www.example.com', scheme='https', port=443)

    def alerts(self):
        return {f.check_name: f for f in HygieneFinding.objects.filter(domain=self.domain, status='open')}

    def test_the_first_inventory_is_a_baseline_and_a_new_third_party_origin_is_an_alert(self):
        self.assertEqual(inv.record(self.row, ['https://www.example.com', 'https://www.googletagmanager.com']), 0)
        self.assertEqual(ProbeObservation.objects.filter(probe=inv.PROBE).count(), 2)
        self.assertEqual(inv.record(self.row, ['https://www.example.com', 'https://www.googletagmanager.com', 'https://evil-cdn.example.org',
                                               'https://assets.example.com']), 1)
        alert = self.alerts()['web_new_script_origin']
        self.assertEqual(alert.severity, 2)
        self.assertEqual(alert.evidence['origins'], ['https://evil-cdn.example.org'])  # the first-party one is not news
        # once the origin has been there NEW_DAYS it is part of the baseline: the alert resolves
        ProbeObservation.objects.filter(url='https://evil-cdn.example.org').update(first_seen=timezone.now() - timedelta(days=inv.NEW_DAYS + 1))
        inv.record(self.row, ['https://www.example.com', 'https://evil-cdn.example.org'])
        self.assertNotIn('web_new_script_origin', self.alerts())

    def test_a_known_bad_source_is_a_high_alert_even_in_the_baseline(self):
        self.assertEqual(inv.record(self.row, ['https://cdn.polyfill.io']), 1)
        self.assertEqual(self.alerts()['web_script_known_bad'].severity, 3)
        inv.record(self.row, ['https://www.example.com'])  # removed from the page: resolved
        self.assertNotIn('web_script_known_bad', self.alerts())
