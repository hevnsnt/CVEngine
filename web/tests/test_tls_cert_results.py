"""testssl.sh's certificate results (-S): chain of trust, host name match, revocation and the signature hash become findings; STARTTLS covers every
protocol testssl.sh speaks."""
from django.test import SimpleTestCase

from cveFeed import tls_audit, tls_catalogue

WHERE = 'www.example.com:443'


def item(test_id, severity, finding):
    return {'id': test_id, 'severity': severity, 'finding': finding, 'cve': ''}


class CertificateResultTests(SimpleTestCase):
    def test_an_untrusted_chain_a_name_mismatch_and_a_revoked_certificate_are_findings(self):
        result = tls_audit.evaluate([
            item('cert_chain_of_trust <hostCert#1>', 'CRITICAL', 'failed (self signed CA in chain).'),
            item('cert_trust <hostCert#1>', 'HIGH', 'certificate does not match supplied URI (same w/o SNI)'),
            item('cert_ocspRevoked <hostCert#1>', 'CRITICAL', 'revoked'),
            item('cert_revocation <hostCert#1>', 'HIGH', 'Neither CRL nor OCSP URI provided'),
            item('cert_signatureAlgorithm <hostCert#1>', 'MEDIUM', 'SHA1 with RSA'),
            item('TLS1_2', 'OK', 'offered'),
        ], WHERE)
        found = {f['check']: f for f in result.findings}
        self.assertEqual(set(found), {'tlsa_cert_chain_of_trust', 'tlsa_cert_trust', 'tlsa_cert_ocsprevoked', 'tlsa_cert_revocation',
                                      'tlsa_cert_signaturealgorithm'})
        self.assertEqual(found['tlsa_cert_chain_of_trust']['severity'], tls_catalogue.HIGH)  # testssl.sh's CRITICAL held to the ceiling
        self.assertEqual(found['tlsa_cert_trust']['severity'], tls_catalogue.HIGH)
        self.assertEqual(found['tlsa_cert_ocsprevoked']['severity'], tls_catalogue.HIGH)
        self.assertEqual(found['tlsa_cert_revocation']['severity'], tls_catalogue.LOW)
        self.assertEqual(found['tlsa_cert_signaturealgorithm']['severity'], tls_catalogue.MEDIUM)
        self.assertIn('self signed CA in chain', found['tlsa_cert_chain_of_trust']['evidence']['result'])
        self.assertTrue(all(f['evidence']['proven'] for f in found.values()))
        self.assertIn('does not match the host name', found['tlsa_cert_trust']['title'])

    def test_a_good_certificate_is_no_finding(self):
        result = tls_audit.evaluate([
            item('cert_chain_of_trust', 'OK', 'passed.'), item('cert_trust', 'OK', 'Ok via SAN (same w/o SNI)'),
            item('cert_ocspRevoked', 'OK', 'not revoked'), item('cert_signatureAlgorithm', 'OK', 'SHA256 with RSA'), item('TLS1_3', 'OK', 'offered'),
        ], WHERE)
        self.assertEqual(result.findings, [])

    def test_every_certificate_test_has_a_catalogue_entry_and_a_label(self):
        for test_id in ('cert_chain_of_trust', 'cert_trust', 'cert_ocspRevoked', 'cert_crlRevoked', 'cert_revocation', 'cert_signatureAlgorithm'):
            self.assertIn(test_id, tls_audit.CONFIG)
            self.assertIn(test_id, tls_catalogue.CATALOGUE)
            self.assertIn(test_id, tls_catalogue.TEST_LABELS)
            self.assertTrue(tls_catalogue.describe_result(test_id, 'failed'))


class StarttlsTests(SimpleTestCase):
    def test_every_protocol_testssl_speaks_is_audited_on_its_port(self):
        self.assertEqual(tls_audit.STARTTLS_PORTS, tls_catalogue.STARTTLS_PORTS)
        for port, proto in ((5432, 'postgres'), (3306, 'mysql'), (5222, 'xmpp'), (5269, 'xmpp-server'), (25, 'smtp'), (389, 'ldap')):
            self.assertEqual(tls_audit.STARTTLS_PORTS[port], proto)

        class P:
            service_name = ''
        self.assertIn((5432, 'postgres'), tls_audit.tls_ports({5432: P()}))
