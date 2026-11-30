"""Certificate transparency issuers (cveFeed.ct_issuers): a certificate the CAA record does not allow, and a new issuing authority no host serves."""
from datetime import timedelta

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import ct_issuers
from cveFeed.models import HygieneFinding, ProbeObservation, TlsCertificate
from dashboard.models import Org, Project
from targetApp.models import Domain


def entry(issuer, names, days_ago=5, ident=1):
    when = (timezone.now() - timedelta(days=days_ago)).strftime('%Y-%m-%dT%H:%M:%S')
    return {'issuer_name': issuer, 'name_value': '\n'.join(names), 'not_before': when, 'id': ident}


LE = "C=US, O=Let's Encrypt, CN=R11"
DIGICERT = 'C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1'
ODD = 'C=XX, O=Odd Trust Services, CN=Odd CA 1'


class PureTests(SimpleTestCase):
    def test_issuer_organisation_and_caa_identifiers(self):
        self.assertEqual(ct_issuers.issuer_org(LE), "let's encrypt")
        self.assertEqual(ct_issuers.issuer_org('CN=Only A Name'), 'only a name')
        self.assertEqual(ct_issuers.issuer_org("Let's Encrypt"), "let's encrypt")  # a served certificate's issuer is stored as the O value
        self.assertIn('letsencrypt.org', ct_issuers.caa_ids("let's encrypt"))
        self.assertIn('digicert.com', ct_issuers.caa_ids('digicert inc'))
        self.assertIsNone(ct_issuers.caa_ids('odd trust services'))

    def test_caa_parsing_and_verdicts(self):
        policy = ct_issuers.parse_caa(['0 issue "letsencrypt.org"', '0 issuewild ";"', '0 iodef "mailto:a@b"'])
        self.assertEqual(policy, {'issue': ['letsencrypt.org'], 'issuewild': ['']})
        self.assertTrue(ct_issuers.allowed("let's encrypt", policy))
        self.assertFalse(ct_issuers.allowed('digicert inc', policy))
        self.assertFalse(ct_issuers.allowed("let's encrypt", policy, wildcard=True))  # issuewild ";" forbids wildcards from anyone
        self.assertIsNone(ct_issuers.allowed('odd trust services', policy))  # an authority the table cannot map gets no CAA verdict
        self.assertIsNone(ct_issuers.allowed("let's encrypt", None))

    def test_issuances_keep_only_the_domains_tree(self):
        found = ct_issuers.issuances([entry(LE, ['www.example.test', 'evil.other.test']), entry(LE, ['*.example.test'], ident=2), 'junk',
                                      {'issuer_name': '', 'name_value': 'a.example.test'}], 'example.test')
        self.assertEqual(set(found), {"let's encrypt"})
        self.assertEqual(found["let's encrypt"]['names'], {'www.example.test', 'example.test'})
        self.assertTrue(found["let's encrypt"]['wildcard'])


class RecordTests(TestCase):
    def setUp(self):
        now = timezone.now()
        self.project = Project.objects.create(name='CT', slug='ctiss', insert_date=now, org=Org.objects.create(name='CT', slug='ctiss'))
        self.domain = Domain.objects.create(name='example.test', project=self.project, insert_date=now)

    def open_checks(self):
        return {f.check_name: f for f in HygieneFinding.objects.filter(domain=self.domain, status='open')}

    def test_the_first_run_is_a_baseline_and_a_later_new_authority_is_an_alert(self):
        self.assertEqual(ct_issuers.record(self.domain, [entry(LE, ['www.example.test'])]), 0)
        self.assertEqual(self.open_checks(), {})
        self.assertEqual(ProbeObservation.objects.filter(probe='ct-monitor', kind='ct-issuer').count(), 1)
        self.assertEqual(ct_issuers.record(self.domain, [entry(LE, ['www.example.test']), entry(ODD, ['login.example.test'], ident=2)]), 1)
        alert = self.open_checks()['ct_unexpected_ca']
        self.assertEqual(alert.severity, 2)
        self.assertIn('Odd Trust Services', alert.title)
        self.assertEqual(alert.evidence['names'], ['login.example.test'])
        # the next run that still sees it keeps one row; the run after the authority is known stays quiet
        ct_issuers.record(self.domain, [entry(ODD, ['login.example.test'], ident=2)])
        self.assertEqual(HygieneFinding.objects.filter(domain=self.domain, check_name='ct_unexpected_ca', status='open').count(), 0)

    def test_an_authority_the_hosts_serve_certificates_from_is_not_unexpected(self):
        ct_issuers.record(self.domain, [entry(LE, ['www.example.test'])])
        TlsCertificate.objects.create(domain=self.domain, host='shop.example.test', port=443, issuer='DigiCert Inc')
        self.assertEqual(ct_issuers.record(self.domain, [entry(LE, ['www.example.test']), entry(DIGICERT, ['shop.example.test'], ident=3)]), 0)

    def test_a_certificate_the_caa_record_does_not_allow_is_a_high_alert_even_on_the_first_run(self):
        ct_issuers.store_caa(self.domain, 'example.test', {'issue': ['letsencrypt.org'], 'issuewild': []})
        self.assertEqual(ct_issuers.record(self.domain, [entry(LE, ['www.example.test']), entry(DIGICERT, ['pay.example.test'], ident=4)]), 1)
        alert = self.open_checks()['ct_caa_mismatch']
        self.assertEqual(alert.severity, 3)
        self.assertEqual(alert.evidence['caa']['issue'], ['letsencrypt.org'])
        # the CAA record now allows DigiCert: the next run resolves the alert
        ct_issuers.store_caa(self.domain, 'example.test', {'issue': ['letsencrypt.org', 'digicert.com']})
        ct_issuers.record(self.domain, [entry(LE, ['www.example.test']), entry(DIGICERT, ['pay.example.test'], ident=4)])
        self.assertNotIn('ct_caa_mismatch', self.open_checks())

    def test_old_issuances_are_history_not_alerts(self):
        ct_issuers.store_caa(self.domain, 'example.test', {'issue': ['letsencrypt.org']})
        self.assertEqual(ct_issuers.record(self.domain, [entry(DIGICERT, ['old.example.test'], days_ago=400)]), 0)
