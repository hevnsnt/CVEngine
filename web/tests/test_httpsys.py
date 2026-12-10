"""Windows HTTP.sys CVEs on hosts whose web server answers through HTTP.sys (cveFeed.httpsys): the sightings (a Server header, nmap's IIS and
HTTPAPI products, an IIS technology), the releases an IIS version allows, the candidates (release known as a family, patch level unknown, never a
version in range, never fire, never an emergency), the HTTP/2 exposure a write-up names (exposed with a direct h2 reading, never ruled out), the
explanation and the guide. No network: every host is a stored fake (rt.test names, documentation addresses)."""
from datetime import timedelta
from types import SimpleNamespace

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import confirm_guide, emergency_rule, httpsys, match_explain, match_policy, threat, triage, version_sources
from cveFeed.models import CVEEntry, CVEMatch, ServiceFeature
from startScan.models import Subdomain, Technology
from tests.test_windows_builds import RDP, WindowsFixture

NETWORK_READ = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'
BLEED = 'CVE-2026-145705'


def bleed_affected():
    """The affected entries of the HTTP/2 range over-read's record, as the catalog stores them."""
    rows = (('Windows 10 Version 1809', '10.0.17763.0', '10.0.17763.9623'), ('Windows 10 Version 22H2', '10.0.19045.0', '10.0.19045.7940'),
            ('Windows 11 Version 24H2', '10.0.26100.0', '10.0.26100.10248'), ('Windows Server 2019', '10.0.17763.0', '10.0.17763.9623'),
            ('Windows Server 2019 (Server Core installation)', '10.0.17763.0', '10.0.17763.9623'),
            ('Windows Server 2022', '10.0.20348.0', '10.0.20348.6016'), ('Windows Server 2025', '10.0.26100.0', '10.0.26100.34029'))
    return [{'vendor': 'Microsoft', 'product': name, 'ranges': [{'type': 'SEMVER', 'introduced': low, 'fixed': high}]} for name, low, high in rows]


def cve(cve_id=BLEED, affected=None, title='Microsoft Windows information disclosure in HTTP.sys', kev=False, cvss=7.5, vector=NETWORK_READ,
        description='Out-of-bounds read in Windows HTTP.sys allows an unauthorized attacker to disclose information over a network.'):
    return CVEEntry.objects.create(cve_id=cve_id, title=title, original_description=description, summary=description, cvss=cvss, cvss_vector=vector,
                                   kev=kev, affected=bleed_affected() if affected is None else affected, published_at=timezone.now())


class PureTests(SimpleTestCase):
    def test_server_headers(self):
        self.assertEqual(httpsys.parse_server('Microsoft-IIS/10.0'), ('IIS', '10.0'))
        self.assertEqual(httpsys.parse_server('Microsoft-HTTPAPI/2.0'), ('HTTPAPI', '2.0'))
        self.assertIsNone(httpsys.parse_server('nginx/1.25.3'))
        self.assertIsNone(httpsys.parse_server(''))

    def test_iis_versions_name_windows_releases(self):
        ten = [e['name'] for e in httpsys.iis_releases('10.0')]
        self.assertEqual(ten[:2], ['Windows Server 2016', 'Windows Server 2019'])  # server releases first
        self.assertIn('Windows Server 2025', ten)
        self.assertIn('Windows 10 Version 22H2', ten)
        self.assertNotIn('Windows Server 2012 R2', ten)
        self.assertEqual([e['name'] for e in httpsys.iis_releases('8.5')], ['Windows Server 2012 R2', 'Windows 8.1'])
        self.assertEqual(httpsys.iis_releases('6.0'), ())

    def test_only_network_cves_without_user_interaction(self):
        self.assertTrue(httpsys.reachable(SimpleNamespace(cvss_vector=NETWORK_READ)))
        self.assertFalse(httpsys.reachable(SimpleNamespace(cvss_vector='CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N')))
        self.assertFalse(httpsys.reachable(SimpleNamespace(cvss_vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N')))

    def test_the_protocol_need_is_the_write_ups(self):
        need = httpsys.PROTOCOL_NEEDS[BLEED]
        self.assertEqual(need['feature'], 'http2')
        self.assertIn('HTTP/3', need['what'])
        self.assertIn('EnableHttp2Tls', need['workaround'])


class HttpSysFixture(WindowsFixture):
    def iis(self, version='10.0', port=443, name='web.rt.test', address='203.0.113.20', scripts=None, product='Microsoft IIS httpd'):
        ports = [(port, 'https', product, version, {'scripts': scripts or {}})]
        if scripts and 'rdp-ntlm-info' in scripts:
            ports = [(port, 'https', product, version, {}), (3389, 'ms-wbt-server', 'Microsoft Terminal Services', '', {'scripts': scripts})]
        scan = self.host_scan(ports=ports, names=(name,), web=False, address=address)
        return scan, Subdomain.objects.get(scan_history=scan, name=name)

    def h2(self, sub, value='yes', port=443, age=timedelta(0)):
        ServiceFeature.objects.create(domain=sub.target_domain, host=sub.name, port=port, feature='http2', value=value,
                                      detail='ALPN h2' if value == 'yes' else 'ALPN http/1.1', source='hygiene_check',
                                      observed_at=timezone.now() - age)

    def match_of(self, scan, row):
        self.correlate(scan, row)
        return CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(subdomain__scan_history=scan, cve_entry=row)


class CorrelationTests(HttpSysFixture, TestCase):
    def test_iis_with_no_h2_reading_is_a_patch_unknown_candidate(self):
        row = cve()
        scan, _sub = self.iis()
        match = self.match_of(scan, row)
        self.assertEqual((match.source, match.version_in_range, match.matched_version), ('windows', None, ''))
        self.assertEqual(match.confidence, httpsys.UNKNOWN_CONFIDENCE)
        ev = match.evidence
        self.assertTrue(ev['windows_patch_unknown'])
        self.assertEqual(ev['limit'], 'httpsys')
        self.assertEqual(ev['release'], 'Windows Server 2019 or Windows Server 2022 or Windows Server 2025 or Windows 10 Version 1809')
        self.assertTrue(ev['windows']['ambiguous'])
        self.assertIn({'release': 'Windows Server 2022', 'fixed_build': '10.0.20348.6016'}, ev['fixed_builds'])
        self.assertEqual(len(ev['fixed_builds']), len({(f['release'], f['fixed_build']) for f in ev['fixed_builds']}))  # Server Core folded
        self.assertEqual(ev['exposure']['state'], 'unknown')
        self.assertIn('port 443: Microsoft IIS httpd 10.0', ev['said'])
        self.assertTrue(match_policy.version_unknown(match))
        self.assertEqual(threat.match_heat(match), threat.ICE)
        self.assertTrue(triage.describe_cve_match(match)['facts']['windows_patch_unknown'])

    def test_a_direct_h2_reading_makes_it_exposed_until_patched_never_proof(self):
        row = cve(kev=True)  # even on the KEV list: exposure is a precondition, never proof
        scan, sub = self.iis()
        self.h2(sub)
        match = self.match_of(scan, row)
        ev = match.evidence
        self.assertEqual(ev['exposure']['state'], 'exposed')
        self.assertIn('offers HTTP/2 (ALPN h2) on port 443', ev['exposure']['why'])
        self.assertEqual(match.confidence, httpsys.UNKNOWN_CONFIDENCE + 0.05)
        self.assertIsNone(match.version_in_range)
        self.assertTrue(match_policy.version_unknown(match) and match_policy.patch_level_unknown(match))
        self.assertEqual(threat.match_heat(match), threat.SMOKE)  # likely on the KEV list: the patch level alone is unknown, never fire
        rank = CVEMatch.objects.filter(pk=match.pk).annotate(r=threat.match_heat_rank_expr()).values_list('r', flat=True).get()
        self.assertEqual(rank, threat.HEAT_RANK[threat.SMOKE])
        self.assertFalse(match_policy.has_hard_evidence(match.source, ev))
        ready, _waiting = emergency_rule.items([self.project.pk], matches=[match.pk])
        self.assertEqual(ready, {})  # a guess that cannot become proof is never an emergency

    def test_h2_off_or_stale_never_rules_it_out(self):
        row = cve()
        scan, sub = self.iis()
        self.h2(sub, value='no')
        match = self.match_of(scan, row)
        self.assertEqual(match.evidence['exposure']['state'], 'unknown')
        self.assertEqual(match.confidence, httpsys.UNKNOWN_CONFIDENCE)
        ServiceFeature.objects.all().delete()
        self.h2(sub, age=timedelta(days=30))
        match = self.match_of(scan, row)
        self.assertEqual(match.evidence['exposure']['state'], 'unknown')

    def test_a_cve_with_no_protocol_need_has_no_exposure_entry(self):
        row = cve(cve_id='CVE-2026-90101', title='HTTP Protocol Stack Remote Code Execution Vulnerability', cvss=9.8,
                  description='HTTP Protocol Stack Remote Code Execution Vulnerability')
        scan, _sub = self.iis()
        match = self.match_of(scan, row)
        self.assertNotIn('exposure', match.evidence)

    def test_an_httpapi_header_alone_allows_any_release(self):
        row = cve()
        scan, _sub = self.iis(product='', version='', scripts={'http-headers': '  Content-Type: text/html\n  Server: Microsoft-HTTPAPI/2.0\n'})
        match = self.match_of(scan, row)
        self.assertIn('any Windows release', match.evidence['httpsys']['basis'])
        self.assertIn('Server: Microsoft-HTTPAPI/2.0', match.evidence['said'])

    def test_an_iis_technology_and_the_stored_server_header_count(self):
        row = cve()
        scan, sub = self.iis(product='', version='')
        sub.technologies.add(Technology.objects.create(name='Microsoft IIS:10.0'))
        self.assertEqual(len(self.correlate(scan, row)), 1)
        CVEMatch.objects.all().delete()
        sub.technologies.clear()
        sub.webserver = 'Microsoft-IIS/10.0'
        sub.save(update_fields=['webserver'])
        self.assertEqual(len(self.correlate(scan, row)), 1)

    def test_an_iis_release_the_record_does_not_name_matches_nothing(self):
        row = cve()
        scan, _sub = self.iis(version='8.5')  # Windows Server 2012 R2: not in this record
        self.assertEqual(self.correlate(scan, row), [])

    def test_no_http_sys_no_words_no_network_no_match(self):
        cve(cve_id='CVE-2026-90102', title='Windows Kerberos elevation', description='Kerberos in Windows allows elevation.', cvss=9.8)
        cve(cve_id='CVE-2026-90103', vector='CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N')
        scan, _sub = self.iis()
        self.assertEqual(self.correlate(scan), [])
        row = cve()
        scan2, _sub2 = self.iis(product='nginx', version='1.25.3', name='other.rt.test', address='203.0.113.21')
        self.assertEqual(self.correlate(scan2, row), [])

    def test_an_ntlm_release_narrows_the_candidates(self):
        row = cve()
        scan, sub = self.iis(scripts={'rdp-ntlm-info': RDP})  # Windows Server 2022
        version_sources.refresh_host(sub)
        match = self.match_of(scan, row)
        ev = match.evidence
        self.assertEqual((ev['release'], ev['build'], ev['fixed_build']), ('Windows Server 2022', '10.0.20348', '10.0.20348.6016'))
        self.assertFalse(ev['windows']['ambiguous'])

    def test_the_explanation_and_the_guide_name_what_was_read_and_the_workaround(self):
        row = cve()
        scan, sub = self.iis()
        self.h2(sub)
        match = self.match_of(scan, row)
        explained = match_explain.explain(match)
        self.assertEqual((explained['basis'], explained['confidence']), ('windows_patch_unknown', match_explain.NOT_CONFIRMED))
        self.assertIn('answers through HTTP.sys', explained['why'])
        self.assertIn('exposed until the update is installed', explained['why'])
        self.assertIn('EnableHttp2Tls', explained['why'])
        self.assertIn('no request that triggers the flaw is sent', explained['why'])
        self.assertIn('ver', [s['command'] for s in explained['steps']])
        guide = confirm_guide.match_guide(match)
        self.assertEqual(guide['class'], 'windows_release')
        texts = ' '.join(f"{s.get('title', '')} {s.get('detail', '')}" for s in guide['steps'])
        self.assertIn('Windows Server 2022: 10.0.20348.6016', texts)
        self.assertIn('Until the update is installed', texts)
        self.assertIn('HTTP/2 or HTTP/3', texts)
        for step in explained['steps']:
            self.assertNotIn('web.rt.test', step['command'])

    def test_a_name_on_a_vendors_service_is_the_vendors_to_patch(self):
        row = cve()
        scan, sub = self.iis(product='', version='', scripts={'http-headers': '  Server: Microsoft-HTTPAPI/2.0\n'}, name='mail.rt.test')
        sub.cname = 'mail.rt.test.mail.protection.outlook.com'
        sub.save(update_fields=['cname'])
        self.assertEqual(httpsys.vendor_service(sub), 'Microsoft 365')
        self.assertEqual(self.correlate(scan, row), [])
        sub.cname, sub.is_cdn, sub.cdn_name = '', True, 'Imperva'
        sub.save(update_fields=['cname', 'is_cdn', 'cdn_name'])
        self.assertEqual(httpsys.vendor_service(sub), '')  # a CDN in front of the company's own server: still theirs
        self.assertEqual(len(self.correlate(scan, row)), 1)
