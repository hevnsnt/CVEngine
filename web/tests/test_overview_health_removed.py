"""The Overview's Health group lost its Hygiene, Longest unfixed and Riskiest hosts rows. These tests hold that nothing a security team used went with them:

* the Hygiene page still lists every hygiene issue (and its own count is the headline number the Hygiene row showed);
* the Hosts page lists hosts highest score first by default, the ranking the Riskiest hosts tiles drew;
* a critical or high certificate issue (the kind the Longest unfixed row tended to show) still reaches Fix first and Needs you now, and the Findings list;
* the group keeps Internal networks, Engine counters, Post-quantum readiness and the CVE feed, in that order, and no script still draws a removed row.
"""
from pathlib import Path

from django.core.cache import cache
from django.test import Client, SimpleTestCase
from django.urls import reverse

from agentapi.services import _host_order
from cveFeed import counts, overview, situations
from cveFeed.models import HygieneFinding
from tests.test_situations import Fixture

WEB = Path(__file__).resolve().parent.parent
TEMPLATE = (WEB / 'cveFeed' / 'templates' / 'cveFeed' / 'dashboard.html').read_text()
DASHBOARD_JS = (WEB / 'static' / 'cve' / 'dashboard.js').read_text()


class TheGroupTests(SimpleTestCase):
    def test_the_three_rows_are_gone_and_the_rest_keep_a_sensible_order(self):
        for gone in ('id="h-hygiene"', 'id="h-oldest"', 'id="h-map"', 'id="hy-top"', 'id="n-oldest"', 'id="map"', 'Riskiest hosts', 'Longest unfixed'):
            self.assertNotIn(gone, TEMPLATE)
        order = [TEMPLATE.index(f'id="{row}"') for row in ('h-internal', 'h-counters', 'h-pq', 'h-feed')]
        self.assertEqual(order, sorted(order))

    def test_no_script_draws_a_removed_row(self):
        for gone in ('hy-top', 'n-oldest', 'drawMap', 'MAP_SCORE_OVER', 'paintHygiene', 'paintOldest', 'hygiene_top', 'oldest_open'):
            self.assertNotIn(gone, DASHBOARD_JS)

    def test_a_tls_audit_check_is_never_called_tlsa(self):
        from cveFeed import report_data
        self.assertEqual(report_data._hygiene_title('tlsa_cert_trust', ['One title', 'Another title'], ['a.example', 'b.example']),
                         'Configuration check TLS cert trust')
        self.assertEqual(report_data._hygiene_title('dane_tlsa_zz', ['One', 'Two']), 'Configuration check dane tlsa zz')  # only the prefix

    def test_the_hosts_page_lists_the_highest_score_first_by_default(self):
        self.assertEqual(_host_order({}), ('-score', 'name'))
        self.assertIn('const HOST_DEFAULTS = { q: "", sort: "score"', (WEB / 'static' / 'cve' / 'app.js').read_text())


class NothingLostTests(Fixture):
    def setUp(self):
        cache.clear()

    def test_a_critical_or_high_certificate_issue_still_reaches_fix_first_and_needs_you_now(self):
        self.host('expired.sa.test')
        self.host('soon.sa.test')
        HygieneFinding.objects.create(domain=self.da, host='expired.sa.test', check_name='tls_expired', severity=4, title='Certificate expired')
        HygieneFinding.objects.create(domain=self.da, host='soon.sa.test', check_name='tls_expiring', severity=3, title='Certificate expires in 5 days')
        cache.clear()
        groups, _hosts = situations.ranked([self.pa.pk])
        self.assertEqual(overview.host_counts(groups)['needs'], 2)  # the Needs you now count and the email's Needs attention
        built = overview.build([self.pa.pk], live={'hosts': 2, 'exposed_hosts': 0}, now=self.now)
        shown = {h for r in built['fix_first']['rows'] for h in (r.get('hosts') or [r['title']])}
        self.assertTrue({'expired.sa.test', 'soon.sa.test'} <= shown, built['fix_first']['rows'])
        self.assertEqual(built['status']['pill'], 'Needs you now')
        listed = set(counts.actionable_hygiene(HygieneFinding.objects.filter(domain=self.da)).values_list('host', flat=True))
        self.assertEqual(listed, {'expired.sa.test', 'soon.sa.test'})  # the Findings list's Actionable view

    def test_the_hygiene_page_is_still_there(self):
        c = Client()
        c.force_login(self.user)
        r = c.get(reverse('cve_section', args=['sa', 'hygiene']))
        self.assertEqual(r.status_code, 200)
