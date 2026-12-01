"""One host, one finding: a host's rank comes from its single worst finding, judged on that finding's own evidence, severity and KEV listing
(``situations.lead_of_row``, ``situations.lead_key``), on every surface that shares the ranking (Situations, the Fix first box, the weekly email, the PDF).

A live install's Situations list put two hosts first whose only proven finding was a weak cipher (3DES or IDEA, low), with the reason "Proven by a
check, known exploited, internet-facing": the "known exploited" came from a different finding on the host, a version-only CVE on the KEV. Four internal
hosts followed on a proven "Deprecated TLSv1.0 and TLSv1.1" plus a likely KEV CVE, all before a reproduced critical KEV CVE (CVE-2024-38475), a
reproduced remote code execution, a dangling NS record anyone can claim and a public bucket. The reproduced KEV CVE also showed known_exploited false,
because a scanner finding's KEV listing was never read (it has no ``cve_entry``; ``threat.finding_kev_expr`` reads its named CVEs).

``SHAPE`` is that top 20 as the live list gave it (host names replaced), with each finding that was not minor. The order the new rule gives:
reproduced flaws and observed exposures first, by that finding's severity and KEV listing; then the likely KEV CVEs, internet-facing before
internal; then proven configuration hygiene, with high hygiene.
"""
from datetime import datetime

from django.test import SimpleTestCase

from cveFeed import situations
from cveFeed.situations import HYGIENE, LIKELY, PROVEN

SEV = {'info': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
TIER = {'proven': PROVEN, 'likely': LIKELY, 'hygiene': HYGIENE}

SHAPE = [  # (host, internal, oldest open item, [(kind, tier, severity, its own CVE on the KEV, title, hygiene check)])
    ('shop.example.com', False, '2026-10-24T03:17:35.851716+00:00', [
        ('hygiene', 'proven', 'low', False, 'shop.example.com:443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
        ('match', 'likely', 'high', True, 'CVE-2023-44487', ''),
    ]),
    ('staging.example.net', False, '2026-10-30T13:30:55.821210+00:00', [
        ('hygiene', 'proven', 'low', False, 'staging.example.net:443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
        ('match', 'likely', 'high', True, 'CVE-2023-44487', ''),
    ]),
    ('10.20.0.119', True, '2026-11-27T03:35:15.719350+00:00', [
        ('vulnerability', 'proven', 'medium', False, 'OpenVAS: SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection', ''),
        ('match', 'likely', 'high', True, 'CVE-2026-123158', ''),
        ('vulnerability', 'likely', 'high', False, 'OpenVAS: OpenBSD OpenSSH < 4.4p1, 8.5p1 - 9.7p1 RCE Vulnerability (regreSSHion)', ''),
        ('match', 'likely', 'high', False, 'CVE-2024-6387', ''),
        ('match', 'likely', 'low', False, 'CVE-2011-3389', ''),
    ]),
    ('10.20.0.173', True, '2026-11-27T03:37:46.014902+00:00', [
        ('vulnerability', 'proven', 'medium', False, 'OpenVAS: SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection', ''),
        ('match', 'likely', 'high', True, 'CVE-2026-123158', ''),
        ('vulnerability', 'likely', 'high', False, 'OpenVAS: OpenBSD OpenSSH < 4.4p1, 8.5p1 - 9.7p1 RCE Vulnerability (regreSSHion)', ''),
        ('match', 'likely', 'high', False, 'CVE-2024-6387', ''),
        ('match', 'likely', 'low', False, 'CVE-2011-3389', ''),
    ]),
    ('10.20.0.225', True, '2026-11-28T04:11:24.230778+00:00', [
        ('vulnerability', 'proven', 'medium', False, 'OpenVAS: SSL/TLS: Report Weak Cipher Suites', ''),
        ('match', 'likely', 'high', True, 'CVE-2026-123158', ''),
        ('match', 'likely', 'medium', False, 'CVE-2013-2566', ''),
        ('match', 'likely', 'low', False, 'CVE-2015-4000', ''),
    ]),
    ('10.20.0.115', True, '2026-11-26T16:06:52.706829+00:00', [
        ('vulnerability', 'proven', 'medium', False, 'OpenVAS: SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection', ''),
        ('match', 'likely', 'high', True, 'CVE-2026-123158', ''),
        ('vulnerability', 'likely', 'high', False, 'OpenVAS: OpenBSD OpenSSH < 4.4p1, 8.5p1 - 9.7p1 RCE Vulnerability (regreSSHion)', ''),
    ]),
    ('media.example.org', False, '2026-11-04T07:26:31.535459+00:00', [
        ('vulnerability', 'proven', 'critical', True, 'CVE-2024-38475', ''),
        ('vulnerability', 'proven', 'critical', False, 'CVE-2023-25690', ''),
        ('vulnerability', 'proven', 'medium', False, 'OpenVAS: HTTP Debugging Methods (TRACE/TRACK) Enabled', ''),
        ('vulnerability', 'likely', 'critical', False, 'OpenVAS: PHP < 8.1.29, 8.2.x < 8.2.20, 8.3.x < 8.3.8 Multiple Vulnerabilities - Linux', ''),
        ('vulnerability', 'likely', 'critical', False, 'OpenVAS: Apache HTTP Server <= 2.4.51 Buffer Overflow Vulnerability - Linux', ''),
        ('vulnerability', 'likely', 'critical', False, 'OpenVAS: Apache HTTP Server < 2.4.49 Multiple Vulnerabilities - Linux', ''),
        ('vulnerability', 'likely', 'critical', False, 'OpenVAS: Apache HTTP Server < 2.4.60 Multiple Vulnerabilities - Linux', ''),
        ('vulnerability', 'likely', 'critical', False, 'OpenVAS: PHP Multiple RCE Vulnerabilities (Oct 2026, PHP2Shell) - Linux', ''),
        ('vulnerability', 'likely', 'high', False, 'OpenVAS: Apache HTTP Server < 2.4.39 Privilege Escalation Vulnerability - Linux', ''),
        ('vulnerability', 'likely', 'medium', False, 'OpenVAS: Apache HTTP Server 2.4.0 - 2.4.40 Multiple Vulnerabilities - Linux', ''),
    ]),
    ('imp.example.org', False, '2026-11-08T22:07:41.731540+00:00', [
        ('vulnerability', 'proven', 'critical', True, 'PHP2Shell (CVE-2026-109618/CVE-2026-109619) - Active Crash Detection', ''),
        ('vulnerability', 'likely', 'critical', False, 'OpenVAS: PHP < 8.1.29, 8.2.x < 8.2.20, 8.3.x < 8.3.8 Multiple Vulnerabilities - Linux', ''),
    ]),
    ('example.com', False, '2026-10-24T03:18:05.402850+00:00', [
        ('match', 'proven', 'high', False, 'CVE-2026-42530', ''),
        ('vulnerability', 'proven', 'high', False, 'CVE-2026-42530', ''),
        ('vulnerability', 'proven', 'high', False, 'CVE-2026-42530', ''),
        ('vulnerability', 'proven', 'high', False, 'CVE-2026-42530', ''),
        ('vulnerability', 'proven', 'high', False, 'CVE-2026-42530', ''),
        ('vulnerability', 'proven', 'high', False, 'CVE-2026-42530', ''),
        ('vulnerability', 'proven', 'high', False, 'CVE-2026-42530', ''),
        ('vulnerability', 'proven', 'high', False, 'CVE-2026-42530', ''),
        ('vulnerability', 'proven', 'high', False, 'CVE-2026-42530', ''),
        ('vulnerability', 'proven', 'high', False, 'CVE-2026-42530', ''),
        ('vulnerability', 'proven', 'high', False, 'CVE-2026-42530', ''),
        ('match', 'likely', 'medium', False, 'CVE-2019-11358', ''),
    ]),
    ('ns1.zone.example.org', False, '2026-11-30T04:29:29.232462+00:00', [
        ('vulnerability', 'proven', 'high', False, 'Dangling NS Records (NS records without SOA) with known impact. Confidence', ''),
    ]),
    ('ns2.zone.example.org', False, '2026-11-30T09:40:08.897527+00:00', [
        ('vulnerability', 'proven', 'high', False, 'Dangling NS Records (NS records without SOA) with known impact. Confidence', ''),
    ]),
    ('vpn.example.com', False, '2026-10-29T03:35:48.386766+00:00', [
        ('hygiene', 'proven', 'medium', False, 'Client-initiated TLS renegotiation (CVE-2011-1473) confirmed on vpn.example.com:4', 'tlsa_secure_client_renego'),
        ('match', 'proven', 'low', False, 'CVE-2011-1473', ''),
    ]),
    ('acme-static.storage.googleapis.com', False, '2026-10-28T01:39:41.315630+00:00', [
        ('hygiene', 'proven', 'medium', False, 'Google Cloud Storage bucket acme-static lists its objects to anyone (name guess, own', 'bkt_listing'),
    ]),
    ('example.net', False, '2026-10-26T16:17:35.468751+00:00', [
        ('hygiene', 'proven', 'low', False, 'example.net:443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
        ('hygiene', 'proven', 'low', False, 'example.net:8443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
    ]),
    ('www.example.net', False, '2026-10-26T18:57:05.668375+00:00', [
        ('hygiene', 'proven', 'low', False, 'www.example.net:443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
        ('hygiene', 'proven', 'low', False, 'www.example.net:8443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
    ]),
    ('desk2.example.net', False, '2026-10-27T06:09:09.704008+00:00', [
        ('hygiene', 'proven', 'low', False, 'desk2.example.net:443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
        ('hygiene', 'proven', 'low', False, 'desk2.example.net:8443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
    ]),
    ('desk4.example.net', False, '2026-10-27T06:09:09.754385+00:00', [
        ('hygiene', 'proven', 'low', False, 'desk4.example.net:443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
        ('hygiene', 'proven', 'low', False, 'desk4.example.net:8443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
    ]),
    ('desk3.example.net', False, '2026-10-27T06:09:09.797657+00:00', [
        ('hygiene', 'proven', 'low', False, 'desk3.example.net:443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
        ('hygiene', 'proven', 'low', False, 'desk3.example.net:8443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
    ]),
    ('desk1.example.net', False, '2026-10-27T06:09:09.849339+00:00', [
        ('hygiene', 'proven', 'low', False, 'desk1.example.net:443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
        ('hygiene', 'proven', 'low', False, 'desk1.example.net:8443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
    ]),
    ('support.example.com', False, '2026-10-24T03:17:35.867705+00:00', [
        ('hygiene', 'proven', 'low', False, 'support.example.com:443 offers 3DES or IDEA ciphers', 'tlsa_cipherlist_3DES_IDEA'),
    ]),
]

EXPECTED_TOP_15 = [
    'media.example.org',  # CVE-2024-38475 reproduced, critical, on the KEV (two reproduced critical CVEs)
    'imp.example.org',  # PHP2Shell active check, critical, on the KEV
    'example.com',  # CVE-2026-42530 reproduced, high, eleven times
    'ns1.zone.example.org', 'ns2.zone.example.org',  # a dangling NS record anyone can claim, high
    'acme-static.storage.googleapis.com',  # a bucket that lists its objects to anyone
    'shop.example.com', 'staging.example.net',  # a likely KEV CVE, internet-facing (their weak cipher ranks below it)
    '10.20.0.115', '10.20.0.119', '10.20.0.173', '10.20.0.225',  # a likely KEV CVE, internal (oldest open item first)
    'vpn.example.com',  # proven configuration hygiene: TLS renegotiation, medium
    'example.net', 'www.example.net',  # proven weak ciphers, low
]
WEAK_CIPHER_HOSTS = {'example.net', 'www.example.net', 'desk1.example.net', 'desk2.example.net', 'desk3.example.net', 'desk4.example.net',
                     'support.example.com'}


def _row(kind, tier, severity, kev, title, check):
    row = {'tier': TIER[tier], 'sev': SEV[severity], 'triage__heat_override': None}
    if kind == 'match':
        row.update({'cve_entry__cve_id': title, 'cve_entry__kev': kev})
    elif kind == 'vulnerability':
        row.update({'name': title, 'kev': kev})
    else:
        row.update({'title': title, 'check_name': check})
    return kind, row


def rank(shape=SHAPE):
    """``[(host, best, reason)]`` of ``shape`` in rank order, through the ranking's own functions."""
    out = []
    for host, internal, oldest, findings in shape:
        best, at = situations.host_lead([_row(*f) for f in findings])
        key = situations.lead_key(best, at, internal, 'unknown', datetime.fromisoformat(oldest), host, 1)
        out.append((key, host, best, situations._reason(best, internal)))
    out.sort()
    return [(host, best, reason) for _key, host, best, reason in out]


class SingleFindingRankTests(SimpleTestCase):
    def test_the_live_top_20_comes_in_the_order_of_real_risk(self):
        self.assertEqual([host for host, _, _ in rank()[:15]], EXPECTED_TOP_15)

    def test_every_reproduced_flaw_and_observed_exposure_comes_before_any_weak_cipher_host(self):
        order = [host for host, _, _ in rank()]
        first_weak = min(order.index(h) for h in WEAK_CIPHER_HOSTS | {'shop.example.com', 'staging.example.net'})
        for host in ('imp.example.org', 'media.example.org', 'example.com', 'ns1.zone.example.org', 'ns2.zone.example.org',
                     'acme-static.storage.googleapis.com'):
            self.assertLess(order.index(host), first_weak, host)

    def test_internal_tls_hosts_come_after_internet_facing_proven_flaws(self):
        order = [host for host, _, _ in rank()]
        internal = [order.index(h) for h in ('10.20.0.119', '10.20.0.173', '10.20.0.225', '10.20.0.115')]
        proven = [order.index(h) for h in ('imp.example.org', 'media.example.org', 'example.com', 'ns1.zone.example.org')]
        self.assertLess(max(proven), min(internal))

    def test_the_reason_describes_one_finding(self):
        by_host = {host: (best, reason) for host, best, reason in rank()}
        self.assertEqual(by_host['shop.example.com'][1], 'Likely real, known exploited, internet-facing')
        self.assertEqual(by_host['10.20.0.119'][1], 'Likely real, known exploited, internal')
        self.assertEqual(by_host['media.example.org'][1], 'Proven by a check, known exploited, internet-facing')
        self.assertEqual(by_host['example.net'][1], 'Proven configuration weakness, internet-facing')
        self.assertEqual(by_host['vpn.example.com'][1], 'Proven configuration weakness, internet-facing')
        for host, internal, _oldest, findings in SHAPE:
            best, reason = by_host[host]
            lead = [f for f in findings if situations.lead_of_row(*_row(*f)) == best]
            self.assertTrue(lead, host)
            # "known exploited" is the lead finding's own KEV listing, "Proven" its own tier
            self.assertEqual('known exploited' in reason, lead[0][3], host)
            self.assertEqual(reason.startswith('Proven'), lead[0][1] == 'proven', host)

    def test_the_first_item_of_a_host_is_the_finding_it_ranks_by(self):
        for host, _internal, _oldest, findings in SHAPE:
            items = []
            for f in findings:
                kind, row = _row(*f)
                items.append({'kind': kind, 'id': len(items), 'tier': row['tier'], 'severity_n': row['sev'], 'heat_n': 0, 'first': None,
                              'kev': situations.row_kev(kind, row), 'urgency': situations.row_urgency(kind, row), 'title': f[4]})
            best, _ = situations.host_lead([_row(*f) for f in findings])
            first = sorted(items, key=situations._item_key)[0]
            self.assertEqual((first['urgency'], first['severity_n'], int(first['kev'])), best[:3], host)


class ConfigHygieneTests(SimpleTestCase):
    def test_proven_configuration_hygiene_is_named_by_its_own_text(self):
        for kind, text in (('hygiene', 'shop.example.com:443 offers 3DES or IDEA ciphers'), ('vulnerability', 'OpenVAS: SSL/TLS: Report Weak Cipher Suites'),
                           ('vulnerability', 'OpenVAS: SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection'),
                           ('vulnerability', 'OpenVAS: HTTP Debugging Methods (TRACE/TRACK) Enabled'), ('match', 'CVE-2011-1473'),
                           ('hygiene', 'Client-initiated TLS renegotiation (CVE-2011-1473) confirmed on vpn.example.com:443'),
                           ('hygiene', 'Lucky Thirteen (CVE-2013-0169): precondition present on www.example.net:443'),
                           ('hygiene', 'BREACH, HTTP compression (CVE-2013-3587): precondition present on desk1.example.net:443'),
                           ('hygiene', 'www.example.net:443 still accepts TLS 1.0 / 1.1')):
            self.assertTrue(situations.is_config_hygiene(kind, text), text)
            self.assertEqual(situations.urgency(PROVEN, config=situations.is_config_hygiene(kind, text)), situations.U_HYGIENE, text)

    def test_an_exploitable_flaw_or_an_observed_exposure_is_not_hygiene(self):
        for kind, text, check in (('vulnerability', 'CVE-2024-38475', ''), ('vulnerability', 'PHP2Shell (CVE-2026-109618/CVE-2026-109619) - Active Crash Detection', ''),
                                  ('hygiene', 'OpenSSL Heartbleed (CVE-2014-0160) confirmed on www.example.net:443', 'tlsa_heartbleed'),
                                  ('hygiene', 'OpenSSL CCS injection (CVE-2014-0224) confirmed on www.example.net:443', 'tlsa_ccs'),
                                  ('vulnerability', 'Dangling NS Records (NS records without SOA) with known impact. Confidence', ''),
                                  ('hygiene', 'Google Cloud Storage bucket acme-static lists its objects to anyone', 'bkt_listing'),
                                  ('hygiene', 'Bucket acme-weak-cipher-logs lists its objects to anyone', 'bkt_listing')):
            self.assertFalse(situations.is_config_hygiene(kind, text, check), text)

    def test_a_likely_kev_cve_outranks_proven_hygiene_and_ranks_below_a_proven_flaw(self):
        self.assertGreater(situations.urgency(PROVEN), situations.urgency(LIKELY, kev=True))
        self.assertGreater(situations.urgency(LIKELY, kev=True), situations.urgency(PROVEN, config=True))
        self.assertEqual(situations.urgency(PROVEN, config=True), situations.urgency(HYGIENE))
        self.assertGreater(situations.urgency(HYGIENE), situations.urgency(LIKELY))
