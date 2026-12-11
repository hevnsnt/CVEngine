"""A vendor's own service is never the company's to patch: a tenant's autodiscover name on Microsoft 365 answers with Microsoft's HTTP.sys
(``Server: Microsoft-HTTPAPI/2.0``), so neither the HTTP.sys CVEs (cveFeed.httpsys) nor the .NET Framework patch level CVEs
(cveFeed.version_sources) nor the NTLM release candidates (cveFeed.windows_builds) may make it a candidate, and a candidate stored before the
host was known as one is closed by the next pass. The decision reads what is stored, as the shared platform checks do: the CNAME, the address
flag the port stage sets (``hosting.mark_shared``) and the vendor's published service ranges, never the label alone. A company's own IIS under
the same label still matches, and so does an internal address; a Windows Remote Management listener is not a web server. No network: every
host is a stored fake (example.test names, documentation and private addresses; 52.96.10.10 stands for an address in Microsoft's published
Exchange Online range)."""
import importlib

from django.apps import apps
from django.test import SimpleTestCase, TestCase

from cveFeed import emergency_rule, hosting, httpsys, threat, windows_builds
from cveFeed.models import CVEEntry, CVEMatch
from startScan.models import IpAddress, Subdomain
from tests.test_dotnet_framework_patch import DotnetFixture
from tests.test_dotnet_framework_patch import cve as nemesiis
from tests.test_httpsys import HttpSysFixture
from tests.test_httpsys import cve as bleed

HTTPAPI = '  Content-Type: text/html; charset=us-ascii\n  Server: Microsoft-HTTPAPI/2.0\n'
IIS = '  Content-Type: text/html\n  Server: Microsoft-IIS/10.0\n  X-Powered-By: ASP.NET\n'
EXCHANGE_ONLINE = '52.96.10.10'


class RangeTests(SimpleTestCase):
    def test_microsofts_published_service_ranges_are_its_own_and_not_a_cdn_edge(self):
        for address in (EXCHANGE_ONLINE, '40.97.1.1', '2603:1036:304:86e::8', '20.190.157.13', '104.47.1.1'):
            self.assertEqual(hosting.vendor_range(address), ('Microsoft 365', 'saas'), address)
            self.assertIsNone(hosting.provider_range(address), address)  # not a CDN edge: other checks read that list as one
        for address in ('20.127.160.138', '4.151.32.174', '203.0.113.5', '192.168.1.171', 'not an address'):
            self.assertIsNone(hosting.vendor_range(address), address)  # Azure tenant machines and the rest are nobody's service

    def test_the_label_alone_is_no_vendor(self):
        bare = Subdomain(name='autodiscover.example.test')
        self.assertEqual(hosting.vendor_front(bare), ('', ''))
        self.assertEqual(hosting.vendor_front(Subdomain(name='autodiscover.example.test', cname='autodiscover.outlook.com'))[0], 'Microsoft 365')


class Fronts(HttpSysFixture):
    def host(self, name='autodiscover.example.test', address=EXCHANGE_ONLINE, ports=((80, 'http', '', '', {'scripts': {'http-headers': HTTPAPI}}),),
             cname='', flagged=False):
        scan = self.host_scan(ports=list(ports), names=(name,), web=False, address=address)
        sub = Subdomain.objects.get(scan_history=scan, name=name)
        if cname:
            sub.cname = cname
            sub.save(update_fields=['cname'])
        if flagged:
            hosting.mark_shared({address: {}})
        return scan, sub

    def all_matches(self, scan):
        return list(CVEMatch.objects.filter(subdomain__scan_history=scan))


class VendorFrontTests(Fronts, TestCase):
    def test_an_autodiscover_name_pointed_at_microsoft_365_is_never_a_candidate(self):
        row = bleed()
        scan, sub = self.host(address='203.0.113.50', cname='autodiscover.outlook.com')
        self.assertEqual(httpsys.vendor_service(sub), 'Microsoft 365')
        self.assertEqual(self.correlate(scan, row), [])

    def test_with_no_stored_cname_the_port_stages_shared_flag_decides(self):
        row = bleed()
        scan, sub = self.host(address='203.0.113.51', flagged=True)  # shared_by_address resolved the name to a platform and marked the address
        self.assertEqual(sub.cname or '', '')
        self.assertEqual(httpsys.sightings(sub), [])  # the banner on a shared address is the platform's server
        self.assertEqual(self.correlate(scan, row), [])

    def test_with_nothing_stored_but_the_address_microsofts_published_range_decides(self):
        row = bleed()
        scan, sub = self.host()  # no CNAME, no flag: the address is inside Exchange Online's published range
        self.assertEqual(hosting.vendor_front(sub)[0], 'Microsoft 365')
        self.assertEqual(self.correlate(scan, row), [])

    def test_a_companys_own_iis_under_the_same_label_still_matches_never_hot(self):
        row = bleed(kev=True)
        scan, sub = self.host(address='203.0.113.40', ports=((443, 'https', 'Microsoft IIS httpd', '10.0', {'scripts': {'http-headers': IIS}}),))
        self.assertEqual(httpsys.vendor_service(sub), '')
        match, = self.correlate(scan, row)
        self.assertEqual((match.source, match.version_in_range, match.matched_product), ('windows', None, httpsys.MATCHED_PRODUCT))
        self.assertIn('Windows Server 2019 or Windows Server 2022', match.evidence['release'])  # the releases it allows, not one claimed
        self.assertEqual(match.evidence['build'], '')
        self.assertNotEqual(threat.match_heat(match), threat.FIRE)
        ready, _waiting = emergency_rule.items([self.project.pk], matches=[match.pk])
        self.assertEqual(ready, {})

    def test_a_companys_iis_behind_a_cdn_is_still_theirs(self):
        row = bleed()
        scan, sub = self.host(name='www.example.test', address='203.0.113.41', flagged=True)
        sub.webserver = 'Microsoft-IIS/10.0'  # the origin's header through the edge
        sub.save(update_fields=['webserver'])
        self.assertEqual(hosting.vendor_front(sub), ('', ''))
        match, = self.correlate(scan, row)
        self.assertEqual(match.evidence['said'], 'Server: Microsoft-IIS/10.0')  # the edge's own port banner is not read

    def test_an_ntlm_answer_on_a_shared_address_names_no_release(self):
        _scan, sub = self.rdp_2022(name='autodiscover.example.test', address='203.0.113.52')
        self.assertTrue(windows_builds.host_readings(sub))
        hosting.mark_shared({'203.0.113.52': {}})
        sub = Subdomain.objects.prefetch_related('ip_addresses__ports').get(pk=sub.pk)
        self.assertEqual(windows_builds.host_readings(sub), [])


class RemoteManagementTests(Fronts, TestCase):
    def test_winrm_on_an_internal_address_is_no_web_server_but_iis_there_is(self):
        row = bleed()
        winrm = (5985, 'http', 'Microsoft HTTPAPI httpd', '2.0', {'scripts': {'http-headers': HTTPAPI}})
        scan, sub = self.host(name='192.168.1.171', address='192.168.1.171', ports=(winrm,))
        skipped = []
        self.assertEqual(httpsys.sightings(sub, skipped=skipped), [])
        self.assertEqual({s['why'] for s in skipped}, {'winrm'})
        self.assertEqual(self.correlate(scan, row), [])
        iis = (80, 'http', 'Microsoft IIS httpd', '10.0', {})
        scan2, _sub2 = self.host(name='intranet.example.test', address='192.168.1.172', ports=(winrm, iis))
        match, = self.correlate(scan2, row)  # an internal address is the company's own host
        self.assertEqual(match.evidence['said'], 'port 80: Microsoft IIS httpd 10.0')


class StaleTests(Fronts, TestCase):
    def test_a_stored_candidate_closes_once_the_address_is_known_as_shared(self):
        row = bleed()
        scan, sub = self.host(address='203.0.113.53')
        self.assertEqual(len(self.correlate(scan, row)), 1)  # before the port stage knew the address was a platform's
        hosting.mark_shared({'203.0.113.53': {}})
        self.assertEqual(self.correlate(scan, row), [])
        match, = self.all_matches(scan)
        self.assertEqual((match.ai_verdict, match.confidence), ('not_affected', 0.0))
        self.assertIn('an address a platform shares with other customers', match.ai_reason)

    def test_a_stored_candidate_closes_once_the_cname_names_microsoft_365(self):
        row = bleed()
        scan, sub = self.host(address='203.0.113.54')
        self.assertEqual(len(self.correlate(scan, row)), 1)
        sub.cname = 'autodiscover.outlook.com'
        sub.save(update_fields=['cname'])
        self.assertEqual(self.correlate(scan, row), [])
        match, = self.all_matches(scan)
        self.assertEqual(match.ai_verdict, 'not_affected')
        self.assertIn("Microsoft 365's own service", match.ai_reason)

    def test_a_release_claimed_before_is_replaced_by_the_component_name(self):
        row = bleed()
        scan, sub = self.host(address='203.0.113.55', ports=((443, 'https', 'Microsoft IIS httpd', '10.0', {}),))
        self.correlate(scan, row)
        CVEMatch.objects.filter(subdomain=sub).update(matched_product='Windows Server 2019')  # what the earlier build stored
        open_now, = self.correlate(scan, row)
        self.assertEqual(open_now.matched_product, httpsys.MATCHED_PRODUCT)
        old = CVEMatch.objects.get(subdomain=sub, matched_product='Windows Server 2019')
        self.assertEqual(old.ai_verdict, 'not_affected')
        self.assertIn('no Windows release was read', old.ai_reason)


class DotnetFrontTests(DotnetFixture, TestCase):
    def test_nemesiis_is_never_a_candidate_on_a_microsoft_365_name_and_a_stored_one_closes(self):
        row = nemesiis()
        scan, sub = self.dotnet_host(name='autodiscover.example.test', address='203.0.113.60')
        self.assertEqual(len(self.correlate(scan, row)), 1)  # the company's own ASP.NET host: a candidate by patch level
        sub.cname = 'autodiscover.outlook.com'
        sub.save(update_fields=['cname'])
        match, = self.correlate(scan, row)
        self.assertEqual((match.ai_verdict, match.confidence), ('not_affected', 0.0))
        self.assertIn("Microsoft 365's own service", match.ai_reason)
        scan2, _sub2 = self.dotnet_host(name='autodiscover.example.test', address=EXCHANGE_ONLINE)
        self.assertEqual(self.correlate(scan2, row), [])

    def test_a_companys_aspnet_host_behind_a_cdn_keeps_its_candidate(self):
        # the CDN's published edge range is not a vendor's own service: the origin behind it is still the company's
        row = nemesiis()
        scan, sub = self.dotnet_host(name='www.example.test', address='104.16.5.9')
        self.assertEqual(hosting.vendor_front(sub), ('', ''))
        match, = self.correlate(scan, row)
        self.assertNotEqual(match.ai_verdict, 'not_affected')
        self.assertTrue(match.evidence['patch_level_unknown'])

    def test_the_companys_own_aspnet_host_keeps_its_candidate(self):
        row = nemesiis()
        scan, sub = self.dotnet_host(name='autodiscover.example.test', address='203.0.113.61')
        match, = self.correlate(scan, row)
        self.assertNotEqual(match.ai_verdict, 'not_affected')
        self.assertTrue(match.evidence['patch_level_unknown'])
        self.assertNotEqual(threat.match_heat(match), threat.FIRE)
        IpAddress.objects.filter(address='203.0.113.61').update(is_cdn=True)  # a CDN in front: the runtime header is still the origin's
        self.assertEqual(len([m for m in self.correlate(scan, row) if m.ai_verdict != 'not_affected']), 1)


class MigrationTests(Fronts, TestCase):
    def test_the_update_marks_the_cves_of_open_windows_and_patch_level_candidates_for_recorrelation(self):
        row = bleed()
        scan, sub = self.host(address='203.0.113.56', ports=((443, 'https', 'Microsoft IIS httpd', '10.0', {}),))
        self.correlate(scan, row)
        other = bleed(cve_id='CVE-2026-90104')
        CVEMatch.objects.create(cve_entry=other, subdomain=sub, source='windows', matched_product='Windows HTTP.sys', confidence=0.0,
                                ai_verdict='not_affected', evidence={})  # already closed: nothing to judge again
        CVEEntry.objects.update(needs_recorrelation=False)
        importlib.import_module('cveFeed.migrations.0209_recorrelate_windows_candidates').mark_for_recorrelation(apps, None)
        self.assertEqual(set(CVEEntry.objects.filter(needs_recorrelation=True).values_list('cve_id', flat=True)), {row.cve_id})

    def test_the_refreshed_cve_run_the_feed_sync_queues_closes_the_stale_candidate(self):
        row = bleed()
        scan, sub = self.host(address='203.0.113.57')
        self.assertEqual(len(self.correlate(scan, row)), 1)
        hosting.mark_shared({'203.0.113.57': {}})
        importlib.import_module('cveFeed.migrations.0209_recorrelate_windows_candidates').mark_for_recorrelation(apps, None)
        from cveFeed import tasks
        tasks.correlate_refreshed_cves()
        match, = self.all_matches(scan)
        self.assertEqual((match.ai_verdict, match.confidence), ('not_affected', 0.0))
        self.assertFalse(CVEEntry.objects.filter(needs_recorrelation=True).exists())
