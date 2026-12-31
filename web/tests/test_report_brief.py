"""The weekly email's brief (cveFeed.report_brief): every item says what it is, why it matters, what to do and how sure cvENGINE is; confirmed means a
check reproduced it or cvENGINE observed it on a name the company runs and it is not a setting; settings go to their own section; a finding on a vendor's
shared platform or a bucket whose owner was only guessed is asked about, never counted; one item per real issue; the subject, the headline, the first
list, the Overview's status sentence and the PDF carry one count; and New in cvENGINE shows once after the server changed version.

The scene is shaped like a real week's email, with made-up names: a CVE a check reproduced on nginx (as a match and as a scanner finding), a likely CVE
by version, a confirmed 3DES cipher and a confirmed TLS renegotiation, an open proxy a check reproduced on a vendor-hosted SaaS name, and a public
bucket whose owner the bucket check only guessed.
"""
import re
from datetime import timedelta
from unittest import mock

from django.core.cache import cache

from cveFeed import overview, report_brief, report_data, report_digest, report_digests, situations, whats_new
from cveFeed.models import sole_address
from cveFeed.models import CVEEntry, CVEMatch, HygieneFinding, ReportDelivery, ReportSubscription, Triage
from startScan.models import Vulnerability
from tests.test_report_email_digest import END, NOW, START, Base


def _proof(label):
    return [{'result': 'hit', 'label': label, 'ran_at': NOW.isoformat()}]


class Scene(Base):
    def setUp(self):
        super().setUp()
        self.quiet()
        dom, scan = self.domains['acme-web'], self.scans['acme-web']
        self.shop = self.host('shop.example.test', address='203.0.113.21')
        self.vpn = self.host('vpn.example.test', address='203.0.113.22')
        self.old = self.host('old.example.test', address='203.0.113.23')
        self.saas = self.host('examplecorp.atlassian.net')
        # confirmed: one CVE a check reproduced, stored as a match and as a scanner finding about the same CVE on the same host
        cve = CVEEntry.objects.create(cve_id='CVE-2099-42530', cvss=8.2, title='CVE-2099-42530', summary='A crafted request can crash the web server or run code on it.',
                                      published_at=NOW - timedelta(days=20), affected=[{'product': 'nginx', 'ranges': [{'fixed': '1.31.2'}]}])
        self.match = CVEMatch.objects.create(cve_entry=cve, subdomain=self.shop, matched_product='nginx', matched_version='1.31.1', confidence=.9, source='port',
                                             version_in_range=True)
        Triage.objects.create(project=self.web, domain=dom, host=self.shop.name, kind='cve_match', match=self.match, status='triaged', validation_status='hit',
                              validation_steps=_proof('template check for CVE-2099-42530'),
                              validation_evidence={'last_hit': {'address': sole_address(self.shop), 'check_id': 'cve-2099-42530'}})
        self.vuln = Vulnerability.objects.create(subdomain=self.shop, target_domain=dom, scan_history=scan, name='CVE-2099-42530 on shop.example.test', severity=3,
                                                 source='nuclei', http_url='https://shop.example.test/', discovered_date=NOW)
        Triage.objects.create(project=self.web, domain=dom, host=self.shop.name, kind='nuclei', vulnerability=self.vuln, status='triaged', validation_status='hit',
                              validation_steps=_proof('template check for CVE-2099-42530'))
        # likely, version based: a KEV CVE matched by version only
        CVEMatch.objects.create(cve_entry=self.kev('CVE-2099-11023'), subdomain=self.old, matched_product='jquery', matched_version='2.1.3', confidence=.9,
                                source='port', version_in_range=True)
        # settings: a confirmed 3DES cipher and a confirmed renegotiation (a denial of service precondition)
        HygieneFinding.objects.create(domain=dom, host='shop.example.test:443', check_name='tlsa_cipherlist_3des_idea', severity=2,
                                      title='shop.example.test:443 offers 3DES or IDEA ciphers', evidence={'confidence': 'confirmed', 'cve': ['CVE-2016-2183']})
        HygieneFinding.objects.create(domain=dom, host='vpn.example.test:443', check_name='tlsa_secure_client_renego', severity=2,
                                      title='Client-initiated TLS renegotiation (CVE-2011-1473) confirmed on vpn.example.test:443',
                                      evidence={'confidence': 'confirmed', 'cve': ['CVE-2011-1473']})
        # a vendor's SaaS: an open proxy a check reproduced, on a name the vendor runs
        self.proxy = Vulnerability.objects.create(subdomain=self.saas, target_domain=dom, scan_history=scan, name='Open Proxy To Internal Network', severity=4,
                                                  source='nuclei', http_url='https://examplecorp.atlassian.net/', discovered_date=NOW)
        Triage.objects.create(project=self.web, domain=dom, host=self.saas.name, kind='nuclei', vulnerability=self.proxy, status='triaged', validation_status='hit',
                              validation_steps=_proof('open proxy check'))
        # a public bucket whose owner the bucket check guessed from the domain name
        HygieneFinding.objects.create(domain=dom, host='cdn.example.test', check_name='bkt_listing', severity=2,
                                      title='Google Cloud Storage bucket example-static lists its objects to anyone (name guess, ownership unconfirmed)',
                                      evidence={'tier': 'guess', 'bucket': 'example-static', 'provider': 'gcs', 'via': 'name guess from example.test'})
        cache.clear()

    def digest(self, org=False, user=None, cadence='weekly', sub=None):
        cache.clear()
        scope = self.scope(user or self.org_admin, **({'org': 'acme-org'} if org else {'project': 'acme-web'}))
        return report_digest.build(scope, START, END, cadence, END, sub=sub)


class ConfirmedTests(Scene):
    def test_a_finding_on_a_vendor_saas_is_not_confirmed_and_not_in_the_headline(self):
        d = self.digest()
        hosts = {i['host'] for i in d['brief']['needs']}
        self.assertNotIn('examplecorp.atlassian.net', hosts)
        owner = [o for o in d['brief']['check_owner'] if o['host'] == 'examplecorp.atlassian.net']
        self.assertEqual(len(owner), 1)
        self.assertIn('Atlassian Cloud', owner[0]['why'])
        self.assertNotIn('atlassian', d['brief_headline'] + d['brief_sub'] + report_digest.subject(d))
        # the Overview's status sentence counts the same way: the vendor's name is no confirmed host
        ranking = situations.ranked([self.web.pk])[0]
        g = next(g for g in ranking if g['name'] == 'examplecorp.atlassian.net')
        self.assertEqual(overview.host_class(g['n'], g['c']), 'check_owner')

    def test_3des_and_renegotiation_are_settings_not_confirmed(self):
        brief = self.digest()['brief']
        self.assertTrue(all('3DES' not in i['what'] and '1473' not in i['what'] for i in brief['needs']), brief['needs'])
        labels = {h['label'] for h in brief['hygiene']}
        self.assertTrue({'Disable 3DES and IDEA', 'Disable renegotiation'} <= labels, labels)
        reneg = next(h for h in brief['hygiene'] if h['label'] == 'Disable renegotiation')
        self.assertIn('denial of service', reneg['why'])
        self.assertEqual(brief['counts']['confirmed'], 1)  # the reproduced CVE only

    def test_one_cve_as_a_match_and_a_scanner_finding_on_one_host_is_one_item(self):
        brief = self.digest()['brief']
        items = [i for i in brief['needs'] if 'CVE-2099-42530' in i['what']]
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item['cls'], situations.CONFIRMED_CLASS)
        self.assertEqual(item['what'], 'shop.example.test runs nginx 1.31.1, which has a known security flaw (CVE-2099-42530).')
        self.assertEqual(item['why'], 'A crafted request can crash the web server or run code on it.')
        self.assertEqual(item['action'], 'Upgrade nginx on shop.example.test to 1.31.2 or later.')
        self.assertTrue(item['sure_text'].startswith('Confirmed by a template check for CVE-2099-42530 on '), item['sure_text'])
        self.assertTrue(item['link'].endswith(f'#match-{self.match.pk}'), item['link'])

    def test_a_version_only_match_says_likely_version_based(self):
        brief = self.digest()['brief']
        item = next(i for i in brief['needs'] if i['host'] == 'old.example.test')
        self.assertEqual(item['cls'], situations.LIKELY_CLASS)
        self.assertTrue(item['sure_text'].startswith('Likely, version based'), item['sure_text'])
        self.assertTrue(item['why'].startswith('This flaw is known to be exploited in the wild'), item['why'])
        self.assertEqual([i['cls'] for i in brief['needs']], ['confirmed', 'likely'])  # confirmed first

    def test_a_bucket_of_unknown_owner_says_check_whether_it_is_yours(self):
        brief = self.digest()['brief']
        bucket = next(o for o in brief['check_owner'] if 'example-static' in o['what'])
        self.assertNotIn('ownership unconfirmed', bucket['what'])
        self.assertIn('guessed this bucket', bucket['why'])
        self.assertTrue(bucket['action'].startswith('If it is yours, make it private'), bucket['action'])
        self.assertEqual(brief['counts']['check_owner'], 2)
        self.assertTrue(all('example-static' not in i['what'] for i in brief['needs']))


class CountTests(Scene):
    def test_the_subject_the_headline_and_the_first_list_say_one_count(self):
        d = self.digest()
        n = len(d['brief']['needs']) + d['brief']['needs_more']
        self.assertEqual(d['brief']['counts']['needs'], n)
        self.assertEqual(n, 2)
        self.assertTrue(report_digest.subject(d).endswith(': 2 things need you'), report_digest.subject(d))
        self.assertEqual(d['brief_headline'], '2 things need you this week.')
        self.assertEqual(d['brief_sub'], 'These are on 2 hosts: 1 confirmed by a check and 1 likely and worth a review.')
        _, text, html = report_digest.render(d, None, 'a@example.org', 'https://x/u/')
        for body in (text, html):
            self.assertIn('2 things need you this week.', body)
            self.assertEqual(len(re.findall(r'Upgrade (?:nginx|jquery) on ', body)), 2)

    def test_the_hosts_of_the_headline_are_the_overviews_confirmed_and_likely_hosts(self):
        d = self.digest()
        ranking = situations.ranked([self.web.pk])[0]
        c = overview.host_counts(ranking)
        self.assertEqual(d['brief']['counts']['needs_hosts'], c['proven'] + c['likely'])
        self.assertEqual((c['proven'], c['likely']), (1, 1))
        self.assertIn('1 host has a confirmed vulnerability, and 1 more likely has one', d['status']['headline'])

    def test_the_pdf_carries_the_same_brief_and_counts(self):
        d = self.digest()
        scope = self.scope(self.org_admin, project='acme-web')
        data = report_data.collect(scope.svc_scope(), now=END, org=scope.org, whole=scope.whole, whats_new=[{'text': 'A thing', 'link': ''}])
        pdf = data['needs_now']
        self.assertEqual(pdf['counts'], d['brief']['counts'])
        self.assertEqual([i['what'] for i in pdf['needs']], [i['what'] for i in d['brief']['needs']])
        self.assertEqual(pdf['headline'], '2 things need you now.')
        html = __import__('cveFeed.report_pdf', fromlist=['build_html']).build_html(data)
        self.assertIn('What needs you', html)
        self.assertIn('Settings to tidy up', html)
        self.assertIn('Check whether these are yours', html)
        self.assertIn('New in cvENGINE', html)
        # the summary of findings never calls a cipher or a vendor's finding Proven
        risks = {i['title']: i['risk'] for i in data['issues']}
        self.assertEqual(risks['TLS service offers 3DES or IDEA ciphers'], 'Hygiene')
        self.assertEqual(risks['Open Proxy To Internal Network'], 'Check owner')

    def test_fixed_and_no_longer_seen_are_said_apart(self):
        lines = report_digest.progress({'person': 2, 'retest': 0, 'scan': 3, 'gone': 432}, 114, 8, {'count': 0, 'names': []})['lines']
        self.assertEqual(lines[0], '5 issues were fixed this week: 2 by your team and 3 found fixed by a later scan.')
        self.assertEqual(lines[1], '432 findings are no longer seen because their hosts were archived or went away.')
        self.assertEqual(lines[2], 'cvENGINE watched 114 hosts in 8 projects.')
        self.assertNotIn('fixed', lines[1])

    def test_a_quiet_week_is_one_sentence(self):
        self.quiet()
        d = self.digest()
        self.assertEqual((d['brief_headline'], d['brief_sub']), ('Nothing needs you this week.', ''))
        self.assertTrue(report_digest.subject(d).endswith(': nothing needs you'))
        _, text, html = report_digest.render(d, None, 'a@example.org', 'https://x/u/')
        for body in (text, html):
            self.assertNotIn('Settings to tidy up', body)
            self.assertNotIn('Check whether these are yours', body)

    def test_no_raw_inventory_lines_or_tiles(self):
        d = self.digest()
        _, text, html = report_digest.render(d, None, 'a@example.org', 'https://x/u/')
        for body in (text, html):
            for gone in ('items are tracked', 'distinct issues', 'Needs attention', 'Hosts with open findings', 'TOP FINDINGS', 'Fixed this week', 'by heat'):
                self.assertNotIn(gone, body)
            self.assertNotIn('\u2014', body)
            self.assertNotIn('\u2013', body)


class WhatsNewTests(Scene):
    def _sub(self):
        return ReportSubscription.objects.create(project=self.web, name='Weekly', recipients=['a@example.org'], owner=self.org_admin, created_by=self.org_admin)

    def _sent(self, sub, version, days):
        start = START - timedelta(days=days)
        ReportDelivery.objects.create(subscription=sub, period_start=start, period_end=start + timedelta(days=7), status='sent', summary={'version': version})

    def test_the_block_shows_once_after_a_version_change(self):
        sub = self._sub()
        self.assertEqual(self.digest(sub=sub)['whats_new'], [])  # the first email of a subscription: nothing is new since
        self._sent(sub, 'v1.5.3', 14)
        with mock.patch.object(whats_new, 'current', return_value='v1.5.3.2'):
            d = self.digest(sub=sub)
            texts = [n['text'] for n in d['whats_new']]
            self.assertTrue(2 <= len(texts) <= whats_new.SHOWN, texts)
            self.assertEqual(texts, [e['text'] for e in whats_new.since('v1.5.3', 'v1.5.3.2')])
            _, text, html = report_digest.render(d, sub, 'a@example.org', 'https://x/u/')
            self.assertEqual(text.count('NEW IN CVENGINE'), 1)
            self.assertIn('New in cvENGINE', html)
            # the email of this period records the version it was made by; the next one says nothing new
            self._sent(sub, 'v1.5.3.2', 7)
            d2 = self.digest(sub=sub)
            self.assertEqual(d2['whats_new'], [])
            self.assertNotIn('New in cvENGINE', report_digest.render(d2, sub, 'a@example.org', 'https://x/u/')[2])

    def test_every_entry_is_plain_and_versionless(self):
        for release, entries in whats_new.RELEASES.items():
            self.assertIsNotNone(whats_new.parse(release))
            self.assertTrue(1 <= len(entries) <= whats_new.SHOWN, release)
            for e in entries:
                self.assertNotRegex(e['text'], r'\d+\.\d+\.\d+')
                self.assertNotRegex(e['text'], '[\u2013\u2014]|--')
                self.assertLessEqual(len(e['text']), 150)
                self.assertIn(e['link'], ('', 'overview', 'crypto', 'reporting', 'findings'))

    def test_a_real_send_records_the_version(self):
        sub = self._sub()
        d = self.digest(sub=sub)
        self.assertEqual(d['version'], whats_new.current())
        with mock.patch.object(report_digests, '_send'), mock.patch.object(report_digests.mailer, 'ready', return_value=True):
            ReportSubscription.objects.filter(pk=sub.pk).update(next_run_at=END)
            sub.refresh_from_db()
            report_digests.deliver_period(sub, END)
        row = ReportDelivery.objects.filter(subscription=sub, test=False).latest('id')
        self.assertEqual(row.summary['version'], whats_new.current())
        self.assertEqual(row.summary['needs'], 2)


class PreviewTests(Scene):
    def test_the_preview_and_the_test_send_make_the_same_email(self):
        sub = ReportSubscription.objects.create(project=self.web, name='Weekly', recipients=['a@example.org'], owner=self.org_admin, created_by=self.org_admin)
        from agentapi import report_subscriptions
        made = []
        real_render = report_digest.render

        def spy(digest, *a, **kw):
            out = real_render(digest, *a, **kw)
            made.append((out[0], digest['brief']['counts'], [i['what'] for i in digest['brief']['needs']]))
            return out
        with mock.patch.object(report_digest, 'render', side_effect=spy), mock.patch.object(report_digests.mailer, 'ready', return_value=True), \
                mock.patch.object(report_digests.mailer, 'send_many', side_effect=lambda msgs, cfg: [(True, '', False)] * len(msgs)), \
                mock.patch.object(report_digests.mailer, 'digest_message', return_value=object()):
            cache.clear()
            report_subscriptions._preview(type('Ctx', (), {'user': self.org_admin})(), sub, self.scope(self.org_admin, project='acme-web'), 'json')
            cache.clear()
            report_digests.send_test(sub, self.org_admin, now=END)
        self.assertEqual(len(made), 2)
        self.assertEqual(made[0][1:], made[1][1:])  # the subject differs only by the period it names
        self.assertEqual(made[0][0].rsplit('): ', 1)[1], made[1][0].rsplit('): ', 1)[1])
