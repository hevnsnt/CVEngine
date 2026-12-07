"""The findings PDF in risk order, with counts in one unit and titles in plain words, agreeing with the weekly email (cveFeed.report_data).

A live weekly report ranked "TLS certificate does not match the host name" (30 hosts) and "No DMARC record" as the most serious issues while a CVE that
cvENGINE's own check confirmed was item 13, said "213 distinct issues" and "883 distinct issues" one paragraph apart, and printed "Tlsa breach" and
"Dangling NS Records (NS records without SOA). Confidence" as titles. These tests pin the fixes: the issues come in the order of the email's top
findings (``report_data.risk_sort_key`` over the Situations tier), the confirmed issue is first and carries its proof, every count in the summary adds
up to the issues listed, the email and the PDF give the same numbers and the same Needs you now lists, and no title is a check's code name.

The scene is tests.test_report_needs_now's (a confirmed Ice CVE, seven likely Smoke CVEs, an expired certificate) plus findings a severity label
would put first: a High certificate name mismatch on three hosts and a High open proxy.
"""
import re

from django.core.cache import cache
from django.test import SimpleTestCase

from cveFeed import report_data, report_digest, report_pdf, situations
from cveFeed.models import CVEMatch, HygieneFinding
from startScan.models import CveId, Vulnerability
from tests.test_report_email_digest import END
from tests.test_report_needs_now import Scene


class RiskScene(Scene):
    def setUp(self):
        super().setUp()
        project, domain = self.web, self.domains['acme-web']
        # a High configuration finding on three hosts: the old order (severity, then hosts) put it first
        for i in range(3):
            HygieneFinding.objects.create(domain=domain, host=f'mismatch{i}.acme.test:443', check_name='tls_hostname_mismatch', severity=3,
                                          title=f'Certificate for mismatch{i}.acme.test:443 does not cover mismatch{i}.acme.test')
        # a TLS audit check on two hosts whose titles name the host: the old title was the code name "Tlsa breach"
        for i in range(2):
            HygieneFinding.objects.create(domain=domain, host=f'breach{i}.acme.test:443', check_name='tlsa_breach', severity=2,
                                          title=f'BREACH, HTTP compression (CVE-2013-3587): precondition present on breach{i}.acme.test:443, not confirmed exploitable')
        # a bbot name the ingest cut at the first colon
        self.dangling = Vulnerability.objects.create(subdomain=self.www, target_domain=domain, scan_history=self.www.scan_history, source='bbot', template_id='baddns',
                                                     name='Dangling NS Records (NS records without SOA) with known impact. Confidence', severity=1, open_status=True,
                                                     http_url='https://www.acme.test/', discovered_date=END, description='Dangling NS.')
        # a bucket whose name was only guessed
        self.bucket = HygieneFinding.objects.create(
            domain=domain, host='acme-static.storage.googleapis.com', check_name='bkt_listing', severity=2,
            title='Google Cloud Storage bucket acme-static lists its objects to anyone (name guess, ownership unconfirmed)',
            detail='The listing is public but name guess, ownership unconfirmed: verify the bucket is yours.',
            evidence={'via': 'name guess from acme.test', 'tier': 'guess', 'bucket': 'acme-static', 'provider': 'gcs', 'listing': 'public'})
        cache.clear()

    def pdf(self):
        cache.clear()
        scope = self.scope(self.org_admin, org='acme-org')
        return report_data.collect(scope.svc_scope(), now=END, org=scope.org, whole=scope.whole)

    def issue(self, data, start):
        return next(i for i in data['issues'] if i['title'].startswith(start))


class RiskOrderTests(RiskScene):
    def test_the_confirmed_issue_is_first_and_a_severity_label_alone_never_decides_the_order(self):
        data = self.pdf()
        titles = [i['title'] for i in data['issues']]
        first = data['issues'][0]
        self.assertEqual(first['title'], 'CVE-2099-4253 in NGINX Open Source')
        self.assertEqual((first['risk'], first['basis'], first['number']), ('Proven', 'Confirmed', 1))
        # likely before high-priority hygiene before the rest, whatever their labels: the High certificate mismatch on three hosts comes after them all
        mismatch = titles.index('TLS certificate does not match the host name')
        self.assertEqual(self.issue(data, 'TLS certificate does not match')['level'], 'high')
        for i in data['issues'][:mismatch]:
            self.assertIn(i['risk'], ('Proven', 'Likely', 'Hygiene', 'Exposure', 'Check owner'), i['title'])
        self.assertLess(titles.index('Expired TLS certificate'), mismatch)
        self.assertTrue(all(titles.index(t) < titles.index('Expired TLS certificate') for t in titles if t.startswith('CVE-2099-42')))
        # the order is the risk key, and the numbers follow it
        keys = [report_data.risk_key(i) for i in data['major']]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual([i['number'] for i in data['issues']], list(range(1, len(data['issues']) + 1)))
        tiers = [i['tier'] for i in data['major']]
        self.assertEqual(tiers, sorted(tiers, reverse=True))

    def test_the_risk_tiers_are_the_situations_tiers(self):
        self.assertEqual(report_data.RISK_ORDER, (situations.PROVEN, situations.LIKELY, situations.HYGIENE, situations.EXPOSURE, situations.MINOR))
        self.assertEqual(set(report_data.RISK_LABELS), set(report_data.RISK_ORDER))

    def test_the_executive_summary_names_the_issues_in_the_same_order(self):
        data = self.pdf()
        text = ' '.join(data['executive']['paragraphs'])
        self.assertIn('The most serious issue is CVE-2099-4253 in NGINX Open Source (', text)
        self.assertIn('confirmed by a check on www.acme.test.', text)
        named = re.findall(r'(CVE-\d+-\d+ in [A-Za-z ]+?|TLS certificate does not match the host name|Expired TLS certificate) \(', text)
        order = [i['title'] for i in data['issues']]
        self.assertEqual([order.index(n) for n in named], sorted(order.index(n) for n in named))
        self.assertTrue(data['actions'][0].startswith('Upgrade NGINX Open Source'), data['actions'])  # the first action fixes the first issue

    def test_the_confirmed_write_up_says_confirmed_with_its_proof(self):
        data = self.pdf()
        first = data['issues'][0]
        self.assertTrue(first['detailed'])
        self.assertTrue(first['proven_on'].startswith('Confirmed on www.acme.test by template check for CVE-2099-4253'), first['proven_on'])
        self.assertIn('a check reproduced it on 1 host', first['rating_reason'])
        html = report_pdf.build_html(data)
        article = html[html.index('id="issue-1"'):html.index('id="issue-2"')]
        self.assertIn('<td>Proof</td><td>Confirmed on www.acme.test', article)
        self.assertIn('<td>Priority</td><td>Proven</td>', article)

    def test_a_proven_or_confirmed_issue_is_written_up_whatever_its_label(self):
        data = self.pdf()
        for i in data['issues']:
            if i['tier'] >= situations.LIKELY or i['basis'] == 'Confirmed':
                self.assertIn(i, data['major'], i['title'])
        for i in data['minor']:
            self.assertEqual((i['tier'] < situations.LIKELY, i['basis'] != 'Confirmed', i['level'] in ('low', 'info')), (True, True, True), i['title'])


class AgreesWithTheEmailTests(RiskScene):
    def test_the_pdf_and_the_email_rank_the_same_findings_in_the_same_order(self):
        data, digest = self.pdf(), self.digest()
        pdf_order = [i['title'] for i in data['issues']]
        email = [(re.sub(r' [\d.]+$', '', t['title']), t['proven']) for t in digest['top_findings']]
        self.assertTrue(email)
        positions = [pdf_order.index(title) for title, _ in email]
        self.assertEqual(positions, sorted(positions), (email, pdf_order[:12]))
        for title, proven in email:
            self.assertEqual(self.issue(data, title)['risk'] == 'Proven', proven, title)

    def test_the_counts_agree_with_the_email_and_add_up_to_the_issues_listed(self):
        data, digest = self.pdf(), self.digest()
        s, h = data['summary'], digest['headline']
        self.assertEqual(s['findings'] + s['hygiene'], h['open_findings'])
        self.assertEqual(s['distinct_issues'], h['open_issues'])
        issues = data['issues']
        self.assertEqual(len(data['major']) + data['minor_total'], len(issues))
        self.assertEqual(sum(row['issues'] for row in s['levels']), len(issues))
        text = data['executive']['paragraphs'][0]
        self.assertIn(f'cvENGINE found {h["open_findings"]:,} open findings', text)
        self.assertIn(f'they are {len(issues)} issues (', text)
        self.assertIn(f'The {len(data["major"])} issues that are confirmed by a check, likely, or rated medium or higher are written up', text)
        minor = data['minor_total']
        self.assertIn('the other one is listed in Appendix A.' if minor == 1 else f'the other {minor} are listed in Appendix A.', text)
        self.assertIn(f'count the same {h["open_findings"]:,} findings once per host instead, as {h["open_issues"]} distinct issues.', text)
        # "distinct issues" names the email's per-host count only: the report's own issues are never called that
        self.assertNotIn(f'{len(issues)} distinct issues', ' '.join(data['executive']['paragraphs']))
        html = report_pdf.build_html(data)
        self.assertNotIn(f'{len(issues)} distinct issue', html)

    def test_what_needs_you_is_the_emails(self):
        data, digest = self.pdf(), self.digest(org=True)
        self.assertEqual(data['needs_now']['counts'], digest['brief']['counts'])
        self.assertEqual(data['needs_now']['needs'], digest['brief']['needs'])
        self.assertEqual(data['needs_now']['headline'], digest['brief_headline'].replace(' this week', ' now'))


class TitleTests(RiskScene):
    def test_no_title_is_a_check_code_name(self):
        data = self.pdf()
        titles = [i['title'] for i in data['issues']]
        self.assertIn('BREACH, HTTP compression (CVE-2013-3587): precondition present, not confirmed exploitable', titles)
        self.assertIn('Dangling NS Records (NS records without SOA)', titles)
        for t in titles:
            self.assertNotRegex(t, r'^(Tlsa|Bkt|Dkim) |\. Confidence$|Original Event$', t)

    def test_a_guessed_bucket_says_what_to_check(self):
        data = self.pdf()
        bucket = self.issue(data, 'Google Cloud Storage bucket acme-static')
        self.assertEqual(bucket['title'], 'Google Cloud Storage bucket acme-static lists its objects to anyone: ownership not confirmed, check whether it is yours')
        self.assertNotIn('name guess', bucket['title'])
        if bucket.get('detailed'):
            self.assertIn('gcloud storage buckets describe gs://acme-static', bucket['ownership'])
            self.assertIn('the name was guessed from acme.test', bucket['ownership'])
            self.assertNotIn('name guess, ownership unconfirmed', bucket['description'])


class FoldTests(RiskScene):
    def test_a_scanner_finding_about_a_cve_joins_that_cves_issue_and_a_host_is_listed_once(self):
        vuln = Vulnerability.objects.create(subdomain=self.www, target_domain=self.domains['acme-web'], scan_history=self.www.scan_history, source='nuclei',
                                            template_id='cve-2099-4253', name='CVE-2099-4253', severity=1, open_status=True, http_url='https://www.acme.test/',
                                            discovered_date=END)
        vuln.cve_ids.add(CveId.objects.get_or_create(name='CVE-2099-4253')[0])
        data = self.pdf()
        self.assertEqual(sum(1 for i in data['issues'] if 'CVE-2099-4253' in i['title']), 1)
        first = data['issues'][0]
        self.assertEqual((first['host_count'], first['instances']), (1, 2))
        self.assertEqual([h['host'] for h in first['hosts']], ['www.acme.test'])
        self.assertEqual(CVEMatch.objects.filter(cve_entry__cve_id='CVE-2099-4253').count(), 1)


class NameTests(SimpleTestCase):
    def test_finding_title_drops_field_labels_and_known_impact(self):
        cases = {
            'Dangling NS Records (NS records without SOA) with known impact. Confidence': 'Dangling NS Records (NS records without SOA)',
            'Dangling NS Records (NS records without SOA). Confidence': 'Dangling NS Records (NS records without SOA)',
            'Weak Cipher Suites Detection Original Event': 'Weak Cipher Suites Detection',
            'Vulnerable Host [x.example] in TXT Record. Original Event': 'Vulnerable Host [x.example] in TXT Record',
            'IIS Shortname Vulnerability Detected. Potentially Vulnerable Method/Techniques': 'IIS Shortname Vulnerability Detected',
            'Open Proxy To Internal Network': 'Open Proxy To Internal Network',
            'Exposed .git directory': 'Exposed .git directory',
        }
        for name, expected in cases.items():
            self.assertEqual(report_data.finding_title(name), expected, name)
        self.assertEqual(report_digest._short_finding_title('Dangling NS Records (NS records without SOA) with known impact. Confidence'),
                         'Dangling NS Records (NS records without SOA)')  # the email names it as the PDF does

    def test_a_hygiene_title_without_its_host(self):
        titles = ['TLS listener on a.test:443 offers X', 'TLS listener on b.test:8443 offers X']
        self.assertEqual(report_data._hygiene_title('tlsa_new_check', titles, ['a.test:443', 'b.test:8443']), 'TLS listener offers X')
        self.assertEqual(report_data._hygiene_title('tlsa_other', ['a.test:443 does Y', 'b.test:443 does Y'], ['a.test:443', 'b.test:443']), 'Service does Y')
        self.assertEqual(report_data._hygiene_title('tlsa_breach', ['anything'], ['a.test']),
                         'BREACH, HTTP compression (CVE-2013-3587): precondition present, not confirmed exploitable')
        self.assertEqual(report_data._hygiene_title('odd_check', ['A on a.test', 'B on b.test'], ['x', 'y']), 'Configuration check odd check')
