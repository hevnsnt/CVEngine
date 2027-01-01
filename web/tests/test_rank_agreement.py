"""One ranking on three surfaces: the weekly email's top findings, the findings PDF and the Situations page give every finding the same tier and come
in the same order (``situations.finding_tier``, ``situations.hygiene_tier``, ``report_data.risk_order_key``).

Three findings a live install ranked differently on each surface:

* a dangling DNS record whose target anyone can claim (rated high): the email's tier function still called it high-priority hygiene while the
  Situations page called it proven (an exposure cvENGINE observed directly);
* a CVE a check confirmed on the host (the TLS audit's "Client-initiated TLS renegotiation (CVE-2011-1473) confirmed", a nuclei CVE template that
  kept the exchange that showed the flaw): reproduced is fire, so it is proven, but it ranked as "Other";
* a bucket that lists its objects to anyone, whose owner cvENGINE only guessed (rated medium): observed directly, so proven on Situations whatever its
  severity label, but the company may not own it, so the email and the PDF rank it with the exposures and call it Check owner, never Proven.

The scene is tests.test_report_risk_order's (a confirmed CVE, seven likely CVEs, an expired certificate, a High certificate mismatch, a guessed bucket,
a low dangling NS record) plus those findings.
"""
import re
from unittest import mock

from cveFeed import emergency_rule, report_data, report_digest, situations, template_proof, threat
from cveFeed.models import HygieneFinding
from startScan.models import CveId, Vulnerability
from tests.test_report_email_digest import END
from tests.test_report_risk_order import RiskScene

TOP = 10
APP_CVE = 'CVE-2021-41773'  # a template of the release that is judged to show the flaw (cveFeed.template_proof): a hit of one nobody judged is likely at most
UNKNOWN_CVE = 'CVE-2099-5100'  # a template no list names
# the order on this scene, which the three surfaces must all give (the PDF's issue titles)
EXPECTED_TOP = [
    'CVE-2099-4253 in NGINX Open Source',  # proven: a template check reproduced it
    'Dangling CNAME record to an unclaimed app',  # proven: claimable, observed directly
    'Example App path traversal',  # proven: a nuclei CVE template showed the flaw
    'CVE-2099-4200 in nginx', 'CVE-2099-4201 in nginx', 'CVE-2099-4202 in nginx', 'CVE-2099-4203 in nginx', 'CVE-2099-4204 in nginx',  # likely, KEV
    'CVE-2099-4205 in nginx', 'CVE-2099-4206 in nginx',
]  # the renegotiation the TLS audit confirmed is proven configuration hygiene: it ranks below the likely KEV CVEs (OneFindingOnEverySurfaceTests);
# the guessed bucket is observed but may not be the company's: it ranks with the exposures, below them all


class AgreementScene(RiskScene):
    def setUp(self):
        super().setUp()
        domain = self.domains['acme-web']
        shop = self.host('shop.acme.test', address='203.0.113.120')
        self.claimable = Vulnerability.objects.create(subdomain=shop, target_domain=domain, scan_history=shop.scan_history, source='bbot', template_id='baddns',
                                                      name='Dangling CNAME record to an unclaimed app', severity=3, open_status=True,
                                                      http_url='https://shop.acme.test/', discovered_date=END, description='Anyone can claim the target.\n\ncvENGINE check: the target is at a provider anyone can claim')
        app = self.host('app.acme.test', address='203.0.113.121')
        self.nuclei = Vulnerability.objects.create(subdomain=app, target_domain=domain, scan_history=app.scan_history, source='nuclei', template_id=APP_CVE,
                                                   name='Example App path traversal', severity=2, open_status=True, http_url='https://app.acme.test/../../etc/passwd',
                                                   discovered_date=END, response='HTTP/1.1 200 OK\r\n\r\nroot:x:0:0:root:/root:/bin/sh', description='Path traversal.')
        self.nuclei.cve_ids.add(CveId.objects.get_or_create(name=APP_CVE)[0])
        self.host('vpn.acme.test', address='203.0.113.122')
        self.renego = HygieneFinding.objects.create(
            domain=domain, host='vpn.acme.test:443', check_name='tlsa_secure_client_renego', severity=2,
            title='Client-initiated TLS renegotiation (CVE-2011-1473) confirmed on vpn.acme.test:443',
            evidence={'source': 'testssl.sh', 'test': 'secure_client_renego', 'result': 'VULNERABLE, DoS threat', 'host': 'vpn.acme.test', 'port': 443,
                      'cve': ['CVE-2011-1473'], 'proven': True, 'state': 'proven', 'confidence': 'confirmed'})

    def surfaces(self):
        """``(pdf issues, email top findings, situations findings)`` of the scene, the email at TOP rows so all ten can be compared."""
        data = self.pdf()
        with mock.patch.object(report_digest, 'TOP_FINDINGS', TOP):
            digest = self.digest()
        ids = sorted(self.scope(self.org_admin, org='acme-org').ids)
        listing = situations.listing(ids, size=200)
        found = {(f['kind'], f['id']): (f['tier'], row['host'], row['rank']) for row in listing['results'] for f in row['findings']}
        return data['issues'], digest['top_findings'], found


def _email_title(row):
    return re.sub(r' [\d.]+$', '', row['title'])  # the email names a CVE match's version, the PDF's issue the CVE and product


class ThreeSurfacesAgreeTests(AgreementScene):
    def test_the_top_ten_is_one_order_on_the_email_and_the_pdf(self):
        issues, email, _ = self.surfaces()
        self.assertEqual([i['title'] for i in issues[:TOP]], EXPECTED_TOP)
        self.assertEqual([_email_title(r) for r in email], EXPECTED_TOP)
        self.assertEqual([r['risk'] for r in email], [i['risk'] for i in issues[:TOP]])
        self.assertEqual([r['proven'] for r in email], [i['risk'] == 'Proven' for i in issues[:TOP]])

    def test_every_finding_has_the_same_tier_on_all_three_surfaces(self):
        issues, email, found = self.surfaces()
        by_title = {i['title']: i for i in issues}
        cases = {  # (situations kind, id): PDF issue title
            ('match', self.proven.pk): 'CVE-2099-4253 in NGINX Open Source',
            ('vulnerability', self.claimable.pk): 'Dangling CNAME record to an unclaimed app',
            ('vulnerability', self.nuclei.pk): 'Example App path traversal',
            ('hygiene', self.renego.pk): 'Client-initiated TLS renegotiation (CVE-2011-1473) confirmed',
            ('hygiene', self.bucket.pk): 'Google Cloud Storage bucket acme-static lists its objects to anyone: ownership not confirmed, check whether it is yours',
            ('hygiene', self.cert.pk): 'Expired TLS certificate',
            ('vulnerability', self.dangling.pk): 'Dangling NS Records (NS records without SOA)',
        }
        email_risk = {_email_title(r): r['risk'] for r in email}
        # the PDF's priority word follows what the finding asks of the reader (report_data._settle_risk): a proven setting is Hygiene, a guessed bucket Check owner
        priority = {'proven': 'Proven', 'likely': 'Likely', 'hygiene': 'Hygiene', 'exposure': 'Exposure', 'minor': 'Other'}
        special = {('hygiene', self.renego.pk): 'Hygiene', ('hygiene', self.bucket.pk): 'Check owner'}
        for key, title in cases.items():
            pdf_risk = by_title[title]['risk']
            self.assertIn(key, found, title)
            self.assertEqual(special.get(key, priority[found[key][0]]), pdf_risk, title)
            if title in email_risk:
                self.assertEqual(email_risk[title], pdf_risk, title)
        self.assertEqual(by_title['Expired TLS certificate']['risk'], 'Hygiene')
        self.assertEqual(by_title['Dangling NS Records (NS records without SOA)']['risk'], 'Exposure')  # not claimable: an exposure, not proven

    def test_situations_puts_the_proven_hosts_first_in_the_same_tiers(self):
        _, _, found = self.surfaces()
        rank = {}
        for tier, host, r in found.values():
            rank[host] = min(rank.get(host, r), r)
        proven = {host for tier, host, _ in found.values() if tier == 'proven'}
        self.assertEqual(proven, {'www.acme.test', 'shop.acme.test', 'app.acme.test', 'vpn.acme.test', 'acme-static.storage.googleapis.com'})
        # a proven exploitable flaw or exposure first; the confirmed renegotiation is configuration hygiene and ranks below the likely KEV CVEs
        flaws = proven - {'vpn.acme.test'}
        others = set(rank) - flaws
        self.assertLess(max(rank[h] for h in flaws), min(rank[h] for h in others))
        likely_kev = {host for tier, host, _ in found.values() if tier == 'likely'}
        self.assertTrue(likely_kev)
        self.assertLess(max(rank[h] for h in likely_kev), rank['vpn.acme.test'])


class ReproducedIsProvenTests(AgreementScene):
    def test_a_cve_a_check_confirmed_is_proven_not_other(self):
        issues, _, found = self.surfaces()
        renego = next(i for i in issues if 'CVE-2011-1473' in i['title'])
        self.assertEqual((renego['risk'], renego['basis']), ('Hygiene', 'Confirmed'))  # confirmed, and a setting: never counted as a confirmed vulnerability
        self.assertEqual(found[('hygiene', self.renego.pk)][0], 'proven')
        self.assertEqual(found[('vulnerability', self.nuclei.pk)][0], 'proven')

    def test_a_possible_tls_result_and_a_detection_template_stay_below_proven(self):
        self.renego.evidence = {**self.renego.evidence, 'confidence': 'unconfirmed', 'proven': False, 'state': 'possible'}
        self.renego.save()
        self.nuclei.template_id = 'example-app-version-detect'
        self.nuclei.save()
        _, _, found = self.surfaces()
        self.assertNotEqual(found.get(('hygiene', self.renego.pk), ('minor',))[0], 'proven')
        self.assertNotEqual(found.get(('vulnerability', self.nuclei.pk), ('minor',))[0], 'proven')

    def test_a_template_hit_on_a_cve_match_is_proven_without_a_validation(self):
        from cveFeed.models import Triage
        Triage.objects.filter(match=self.proven).update(validation_status='none')
        self.proven.template_result = 'vulnerable'
        self.proven.template_address = '203.0.113.5'  # where the check found it: the address www has
        self.proven.evidence = {'result': 'what the host answered'}
        self.proven.save()
        issues, email, found = self.surfaces()
        self.assertEqual(found[('match', self.proven.pk)][0], 'proven')
        self.assertEqual(issues[0]['title'], 'CVE-2099-4253 in NGINX Open Source')
        self.assertEqual((email[0]['risk'], email[0]['proven']), ('Proven', True))


class UnjudgedTemplateTests(AgreementScene):
    """A hit of a template nobody judged (``cveFeed.template_proof``) is likely on every surface, ranks with the likely known exploited ones and is no
    emergency, until its stored answer holds what only the flaw gives."""
    PAGE = ('GET /app/ HTTP/1.1\r\nHost: app.acme.test\r\n\r\n', 'HTTP/1.1 200 OK\r\n\r\n<title>Example App</title>')
    FILE = ('GET /../../etc/passwd HTTP/1.1\r\nHost: app.acme.test\r\n\r\n', 'HTTP/1.1 200 OK\r\n\r\nroot:x:0:0:root:/root:/bin/sh')

    def hit(self, template_id, exchange):
        """The finding of the scene as a hit of ``template_id``, on a known exploited CVE."""
        from cveFeed.models import CVEEntry
        CVEEntry.objects.update_or_create(cve_id=template_id, defaults={'cvss': 9.1, 'kev': True, 'title': 'Example App path traversal'})
        Vulnerability.objects.filter(pk=self.nuclei.pk).update(template_id=template_id, request=exchange[0], response=exchange[1])
        self.nuclei.cve_ids.set([CveId.objects.get_or_create(name=template_id)[0]])
        issues, email, found = self.surfaces()
        ids = sorted(self.scope(self.org_admin, org='acme-org').ids)
        app = next(row for row in situations.listing(ids, size=200)['results'] if row['host'] == 'app.acme.test')
        return issues, email, found, app, emergency_rule.items(ids, vulnerabilities=[self.nuclei.pk])

    def test_its_hit_is_likely_ranks_below_the_proven_ones_and_sends_no_emergency_email(self):
        unread = next(i for i in template_proof.unread_ids() if i.startswith('CVE-'))
        for template_id in (UNKNOWN_CVE, unread):  # on no list, and on the list of known exploited templates still to be read
            with self.subTest(template_id):
                issues, email, found, app, emergency = self.hit(template_id, self.PAGE)
                self.assertEqual(found[('vulnerability', self.nuclei.pk)][0], 'likely')
                self.assertEqual(app['rank_reason'], 'Likely real, known exploited, internet-facing')
                self.assertEqual(emergency, ({}, set()))
                issue = next(i for i in issues if i['title'] == 'Example App path traversal')
                self.assertEqual((issue['risk'], issue['kev']), ('Likely', True))
                row = next(r for r in email if _email_title(r) == 'Example App path traversal')  # the weekly email still names it
                self.assertEqual((row['risk'], row['proven']), ('Likely', False))
                titles = [i['title'] for i in issues]
                self.assertEqual(titles[:2], EXPECTED_TOP[:2])  # the two proven ones
                self.assertLess(titles.index('Example App path traversal'), titles.index('Expired TLS certificate'))
                stored = Vulnerability.objects.get(pk=self.nuclei.pk)
                self.assertIn('its answer is not known to show the flaw', threat.finding_heat_reason(stored, threat.finding_heat(stored)))

    def test_the_answer_only_the_flaw_gives_makes_the_same_hit_proven(self):
        issues, email, found, app, emergency = self.hit(UNKNOWN_CVE, self.FILE)
        self.assertEqual(found[('vulnerability', self.nuclei.pk)][0], 'proven')
        self.assertTrue(app['rank_reason'].startswith('Proven by a check, known exploited'), app['rank_reason'])
        self.assertEqual(emergency, ({('vulnerability', self.nuclei.pk): 'exploited_cve'}, set()))
        self.assertEqual(next(i for i in issues if i['title'] == 'Example App path traversal')['risk'], 'Proven')
        self.assertTrue(next(r for r in email if _email_title(r) == 'Example App path traversal')['proven'])


class ObservedExposureTests(AgreementScene):
    def test_a_claimable_dangling_record_is_proven_in_the_email_tier_too(self):
        from cveFeed.threat import finding_heat_rank_expr
        tier = (Vulnerability.objects.filter(pk=self.claimable.pk).annotate(heat_rank=finding_heat_rank_expr()).annotate(t=report_digest._tier('scanner', []))
                .values_list('t', flat=True).get())
        self.assertEqual(tier, situations.PROVEN)  # it was HYGIENE in the email's own rule

    def test_a_guessed_public_bucket_is_observed_but_asks_whose_it_is(self):
        for severity in (1, 2, 3):
            HygieneFinding.objects.filter(pk=self.bucket.pk).update(severity=severity)
            issues, email, found = self.surfaces()
            bucket = next(i for i in issues if i['title'].startswith('Google Cloud Storage bucket acme-static'))
            self.assertEqual(bucket['risk'], 'Check owner', severity)
            self.assertIn('ownership not confirmed', bucket['title'])
            self.assertEqual(found[('hygiene', self.bucket.pk)][0], 'proven', severity)  # observed directly, so Situations keeps it proven
            row = next((r for r in email if r['title'].startswith('Google Cloud Storage bucket acme-static')), None)
            if row is not None:
                self.assertEqual((row['risk'], row['proven']), ('Check owner', False))

    def test_a_dangling_storage_reference_still_needs_a_claimable_rating(self):
        HygieneFinding.objects.create(domain=self.domains['acme-web'], host='old.acme.test', check_name='bkt_takeover', severity=2,
                                      title='Dangling storage reference on old.acme.test', evidence={'tier': 'cname', 'bucket': 'acme-old', 'provider': 's3'})
        tiers = situations.hygiene_tiers([self.web.pk])
        row = HygieneFinding.objects.get(check_name='bkt_takeover')
        self.assertEqual(tiers[row.pk], situations.MINOR)


class OrderKeyTests(AgreementScene):
    def test_a_tie_on_every_risk_figure_is_broken_by_the_title_on_both_surfaces(self):
        a = report_data.risk_order_key(4, 2, 2, 1, 'Google bucket')
        b = report_data.risk_order_key(4, 2, 2, 1, 'Client renegotiation')
        self.assertLess(b, a)
        self.assertEqual(report_data.risk_order_key(1, 2, 3, 4, ' A  b ')[-1], 'a b')


class OneFindingOnEverySurfaceTests(AgreementScene):
    """A proven weak cipher ranks below a likely KEV CVE on Situations, the email and the PDF, and a scanner finding's own KEV CVE is known exploited
    (tests.test_situations_single_finding_rank has the live top 20 this comes from)."""

    def add_weak_cipher(self):
        self.host('legacy.acme.test', address='203.0.113.123')
        return HygieneFinding.objects.create(
            domain=self.domains['acme-web'], host='legacy.acme.test:443', check_name='tlsa_cipherlist_3DES_IDEA', severity=1,
            title='legacy.acme.test:443 offers 3DES or IDEA ciphers',
            evidence={'source': 'testssl.sh', 'test': 'cipherlist_3DES_IDEA', 'result': 'offered', 'host': 'legacy.acme.test', 'port': 443,
                      'cve': ['CVE-2016-2183'], 'proven': True, 'state': 'proven', 'confidence': 'confirmed'})

    def test_a_proven_weak_cipher_ranks_below_a_likely_kev_cve_everywhere_and_is_called_hygiene(self):
        weak = self.add_weak_cipher()
        issues, email, found = self.surfaces()
        self.assertEqual(found[('hygiene', weak.pk)][0], 'proven')
        titles = [i['title'] for i in issues]
        cipher = next(t for t in titles if '3DES' in t)
        self.assertEqual(next(i for i in issues if i['title'] == cipher)['risk'], 'Hygiene')
        likely_kev = [t for t in titles if t.startswith('CVE-2099-420')]
        self.assertTrue(likely_kev)
        self.assertLess(max(titles.index(t) for t in likely_kev), titles.index(cipher))
        self.assertLess(titles.index('Example App path traversal'), min(titles.index(t) for t in likely_kev))
        email_titles = [_email_title(r) for r in email]
        self.assertNotIn(cipher, email_titles[:5])
        listing = situations.listing(sorted(self.scope(self.org_admin, org='acme-org').ids), size=200)['results']
        rank = {row['host']: row for row in listing}
        legacy = rank['legacy.acme.test']
        self.assertEqual(legacy['rank_reason'], 'Proven configuration weakness, internet-facing')
        kev_hosts = [row['rank'] for row in listing if any(f['known_exploited'] and f['tier'] == 'likely' for f in row['findings'])]
        self.assertTrue(kev_hosts)
        self.assertLess(max(kev_hosts), legacy['rank'])

    def test_a_scanner_finding_naming_a_kev_cve_is_known_exploited(self):
        from cveFeed.models import CVEEntry
        CVEEntry.objects.update_or_create(cve_id=APP_CVE, defaults={'cvss': 9.1, 'kev': True, 'title': 'Example App path traversal'})
        issues, _email, _found = self.surfaces()
        listing = situations.listing(sorted(self.scope(self.org_admin, org='acme-org').ids), size=200)['results']
        app = next(row for row in listing if row['host'] == 'app.acme.test')
        finding = next(f for f in app['findings'] if f['kind'] == 'vulnerability' and f['id'] == self.nuclei.pk)
        self.assertTrue(finding['known_exploited'])
        self.assertTrue(app['rank_reason'].startswith('Proven by a check, known exploited'), app['rank_reason'])
        self.assertTrue(next(i for i in issues if i['title'] == 'Example App path traversal')['kev'])

    def test_python_and_sql_give_every_finding_the_same_urgency(self):
        self.add_weak_cipher()
        ids = sorted(self.scope(self.org_admin, org='acme-org').ids)
        disputed = situations.disputed_ids()
        sources = situations._sources(ids, disputed)
        for kind in ('match', 'vulnerability', 'hygiene'):
            sql = dict(sources[kind].annotate(urgency=situations.urgency_expr(kind)).values_list('pk', 'urgency'))
            rows = situations._ranking_values(kind, situations._sources(ids, disputed, tiers=False)[kind], disputed)
            python = {r['pk']: situations.row_urgency(kind, r) for r in rows}
            self.assertTrue(python, kind)
            self.assertEqual(python, sql, kind)
