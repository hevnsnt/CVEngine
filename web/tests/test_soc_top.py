"""SOC mode's Top 10 to fix (GET /cve/api/soc-top, cveFeed.soc_top): the brief's Needs you items in the brief's order, confirmed before likely; never a
setting, a finding whose owner is not confirmed, or a closed finding (fixed, false positive, accepted risk); only the caller's projects in the scope
asked for; each row names its host and address; and the route is one shared snapshot, so a second wall display of the same projects costs no ranking.

The scene is test_report_brief's: a CVE a check reproduced on nginx (a match and a scanner finding about the same CVE), a likely CVE by version, two
confirmed TLS settings, an open proxy on a vendor's SaaS name and a public bucket whose owner was only guessed; the other organization holds its own CVE.
"""
from django.core.cache import cache
from django.db import connection
from django.test.utils import CaptureQueriesContext

from cveFeed import report_brief, situations, soc_top
from cveFeed.models import CVEMatch
from tests.test_report_brief import Scene
from tests.test_tenancy import client_for


class SocTopTests(Scene):
    def top(self, user=None, project='acme-web'):
        cache.clear()
        response = client_for(user or self.org_admin).get('/cve/api/soc-top', {'project': project})
        self.assertEqual(response.status_code, 200, response.content[:300])
        return response.json()

    def test_the_list_is_the_briefs_needs_in_the_briefs_order(self):
        data = self.top()
        brief = report_brief.build([self.web.pk], 'https://x')
        self.assertEqual([i['host'] for i in data['items']], [n['host'] for n in brief['needs']])
        self.assertEqual(data['total'], brief['counts']['needs'])
        self.assertEqual([i['sure'] for i in data['items']], ['Confirmed', 'Likely'])  # a proven flaw before a likely CVE
        first = data['items'][0]
        self.assertEqual((first['rank'], first['cve'], first['kind'], first['id']), (1, 'CVE-2099-42530', 'match', self.match.pk))
        self.assertEqual(first['what'], 'nginx 1.31.1')
        self.assertEqual(first['address'], '203.0.113.21')  # the host is written with its address
        self.assertEqual(first['project'], 'acme-web')
        self.assertEqual(data['items'][1]['cve'], 'CVE-2099-11023')
        self.assertTrue(data['items'][1]['kev'])

    def test_settings_unconfirmed_owners_and_hygiene_never_show(self):
        text = str(self.top())
        for word in ('3DES', '1473', 'atlassian', 'example-static', 'renegotiation'):
            self.assertNotIn(word, text)

    def test_a_closed_finding_never_shows(self):
        old = CVEMatch.objects.get(cve_entry__cve_id='CVE-2099-11023')
        for status in ('fixed', 'false_positive', 'accepted_risk'):
            CVEMatch.objects.filter(pk=old.pk).update(remediation_status=status)
            self.assertNotIn('CVE-2099-11023', str(self.top()), status)
        CVEMatch.objects.filter(pk=old.pk).update(remediation_status='open')
        self.assertIn('CVE-2099-11023', str(self.top()))

    def test_only_the_callers_projects_in_the_scope_asked_for(self):
        mine = str(self.top(project='_all'))
        self.assertIn('CVE-2099-42530', mine)
        self.assertNotIn('CVE-2099-9999', mine)  # the other organization's CVE on a host of the same name
        theirs = str(self.top(user=self.outsider, project='_all'))
        self.assertNotIn('CVE-2099-42530', theirs)
        self.assertNotIn('shop.example.test', theirs)
        self.assertEqual(client_for(self.outsider).get('/cve/api/soc-top', {'project': 'acme-web'}).status_code, 404)
        self.assertEqual(self.top(project='acme-api')['items'], [])  # a project with nothing to fix lists nothing

    def test_at_most_ten_rows(self):
        self.assertEqual(soc_top.LIMIT, 10)
        data = soc_top.top([self.web.pk], limit=1)
        self.assertEqual(len(data['items']), 1)
        self.assertEqual(data['total'], 2)

    def test_the_route_is_one_shared_snapshot_with_an_etag(self):
        cache.clear()
        client = client_for(self.org_admin)
        with CaptureQueriesContext(connection) as cold:
            first = client.get('/cve/api/soc-top', {'project': 'acme-web'})
        with CaptureQueriesContext(connection) as warm:
            again = client.get('/cve/api/soc-top', {'project': 'acme-web'}, HTTP_IF_NONE_MATCH=first['ETag'])
        self.assertEqual(again.status_code, 304)
        self.assertLess(len(warm), len(cold))
        self.assertLessEqual(len(warm), 12, [q['sql'][:120] for q in warm.captured_queries])  # the session, the user and the scope; no finding table
        self.assertNotIn('cvefeed_cvematch', ' '.join(q['sql'] for q in warm.captured_queries).lower())
        # a second viewer of the same projects reads the stored list: no finding table is read again
        other = client_for(self.org_member)
        with CaptureQueriesContext(connection) as shared:
            self.assertEqual(other.get('/cve/api/soc-top', {'project': 'acme-web'}).status_code, 200)
        sql = ' '.join(q['sql'] for q in shared.captured_queries)
        self.assertNotIn('cvefeed_cvematch', sql.lower())

    def test_the_rows_come_from_the_shared_ranking(self):
        cache.clear()
        calls = []
        real = situations.ranked
        situations.ranked = lambda ids: calls.append(sorted(ids)) or real(ids)
        try:
            soc_top.top([self.web.pk])
        finally:
            situations.ranked = real
        self.assertEqual(calls, [[self.web.pk]])
