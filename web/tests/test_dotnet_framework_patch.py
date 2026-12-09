"""The .NET Framework on hosts that state it from outside, and CVEs whose fix is a patch of a .NET Framework line (NemesIIS, CVE-2026-142748): the
CNA's product names reach the runtime, a family line (CLR 4.0.30319 is every 4.x) can hold a range, the candidate stands only on the patch level
(``evidence.patch_level_unknown``), a CVE on the KEV is likely (smoke) and never fire, proof or an emergency, and the same holds in the database
form of the heat. No network: every host is a stored fake (rt.test names, documentation addresses)."""
from django.db.models import Q
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import correlation, emergency_rule, match_explain, match_policy, threat, version_catalogue, version_sources
from cveFeed.models import CVEEntry, CVEMatch
from startScan.models import Subdomain
from tests.test_version_sources import VersionFixture

NETWORK = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'


def nemesiis_affected():
    """The affected entries of CVE-2026-142748 as the catalog stores them (some with no range)."""
    rows = (('Microsoft .NET Framework 3.5', [{'introduced': '3.5.0', 'fixed': '2.0.50727.9192'}]),
            ('Microsoft .NET Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2', []), ('Microsoft .NET Framework 3.5 AND 4.8', []),
            ('Microsoft .NET Framework 4.8', [{'introduced': '4.8.0', 'fixed': '4.8.4813.0'}]),
            ('Microsoft .NET Framework 4.8.1', [{'introduced': '4.8.0.0', 'fixed': '4.8.9366.0'}]))
    return [{'vendor': 'Microsoft', 'product': name, 'ranges': [{'type': 'SEMVER', **r} for r in ranges]} for name, ranges in rows]


def cve(cve_id='CVE-2026-142748', kev=True, cvss=9.8, affected=None):
    return CVEEntry.objects.create(cve_id=cve_id, title='Microsoft .NET Framework remote code execution via improper code generation', cvss=cvss,
                                   cvss_vector=NETWORK, kev=kev, affected=nemesiis_affected() if affected is None else affected,
                                   published_at=timezone.now(), original_description='Improper control of generation of code in .NET Framework.')


class PureTests(SimpleTestCase):
    def test_the_cnas_product_names_are_the_runtime(self):
        for item in nemesiis_affected():
            self.assertEqual(version_catalogue.runtime_of_item(item), 'dotnet-framework', item['product'])
        for product in ('Microsoft .NET 8.0', 'ASP.NET Core 8.0', '.NET Core 3.1', 'Microsoft Visual Studio 2022'):
            self.assertIsNone(version_catalogue.runtime_of_item({'vendor': 'Microsoft', 'product': product}), product)
        self.assertIsNone(version_catalogue.runtime_of_item({'vendor': 'Acme', 'product': 'Microsoft .NET Framework 4.8'}))

    def test_a_family_line_can_hold_a_range(self):
        items = nemesiis_affected()[3:]  # the bounded 4.8 and 4.8.1 entries only
        self.assertTrue(version_sources.line_possible('4', items))  # CLR 4.0.30319: every 4.x, 4.8 included
        self.assertTrue(version_sources.line_possible('3.5', nemesiis_affected()[:1]))
        self.assertFalse(version_sources.line_possible('1.1', items))
        self.assertFalse(version_sources.line_possible('4', [{'ranges': [{'introduced': '5.0.0', 'fixed': '5.0.9'}]}]))


class DotnetFixture(VersionFixture):
    def dotnet_host(self, tech='.NET Framework CLR:4.0.30319', name='app.rt.test', address='203.0.113.30'):
        scan = self.host_scan(techs=(tech,) if tech else (), names=(name,), address=address)
        sub = Subdomain.objects.prefetch_related('technologies', 'ip_addresses__ports').get(scan_history=scan, name=name)
        version_sources.refresh_host(sub)
        return scan, sub

    def correlate(self, scan, row):
        cve_by_id, index = correlation.cve_pool()
        subs = correlation.candidate_subdomains(index).filter(scan_history=scan)
        correlation.correlate_subdomains(list(subs), index, cve_by_id, min_confidence=0.4)
        return list(CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').filter(subdomain__scan_history=scan, cve_entry=row))


class CorrelationTests(DotnetFixture, TestCase):
    def rank(self, match, capped=True):
        return CVEMatch.objects.filter(pk=match.pk).annotate(r=threat.match_heat_rank_expr(capped)).values_list('r', flat=True).get()

    def test_aspnet_4_on_a_kev_cve_is_likely_by_patch_level_never_proof(self):
        row = cve()
        scan, _sub = self.dotnet_host()
        match, = self.correlate(scan, row)
        ev = match.evidence
        self.assertEqual((match.source, match.version_in_range, match.matched_version), ('runtime', None, ''))
        self.assertTrue(ev['runtime_unknown'] and ev['patch_level_unknown'])
        self.assertIn('serviced in place by Windows Update', ev['runtime_note'])
        self.assertTrue(match_policy.patch_level_unknown(match))
        self.assertTrue(CVEMatch.objects.filter(match_policy.patch_level_unknown_q(), pk=match.pk).exists())
        self.assertEqual(threat.match_heat(match), threat.SMOKE)  # likely: never fire on a banner
        self.assertEqual(self.rank(match), threat.HEAT_RANK[threat.SMOKE])  # the database form agrees
        self.assertEqual(threat.validation_heat(match), threat.FIRE)  # proving it is what would make it fire
        self.assertEqual(self.rank(match, capped=False), threat.HEAT_RANK[threat.FIRE])
        self.assertEqual(threat.heat_reason(match), threat.REASON_PATCH_LEVEL)
        self.assertFalse(match_policy.has_hard_evidence(match.source, ev))
        ready, _waiting = emergency_rule.items([self.project.pk], matches=[match.pk])
        self.assertEqual(ready, {})  # a KEV listing on a version-only match is never an emergency
        explained = match_explain.explain(match)
        self.assertEqual(explained['confidence'], match_explain.NOT_CONFIRMED)
        self.assertIn('likely on this host until its update history shows the fix', explained['why'])

    def test_a_cve_off_the_kev_with_no_exploit_stays_ice(self):
        row = cve(cve_id='CVE-2026-90201', kev=False)
        scan, _sub = self.dotnet_host()
        match, = self.correlate(scan, row)
        self.assertTrue(match.evidence['patch_level_unknown'])
        self.assertEqual(threat.match_heat(match), threat.ICE)
        self.assertEqual(self.rank(match), threat.HEAT_RANK[threat.ICE])

    def test_clr_2_is_the_35_line(self):
        row = cve()
        scan, _sub = self.dotnet_host(tech='.NET Framework CLR:2.0.50727')
        match, = self.correlate(scan, row)
        self.assertIn('3.5', match.evidence['runtime_note'])
        self.assertEqual(threat.match_heat(match), threat.SMOKE)

    def test_a_weak_presence_matches_nothing(self):
        row = cve()
        scan, _sub = self.dotnet_host(tech='ASP.NET')  # X-Powered-By: ASP.NET is sent by IIS whatever runs behind it
        self.assertEqual(self.correlate(scan, row), [])
        scan2, _sub2 = self.dotnet_host(tech='', name='plain.rt.test', address='203.0.113.31')
        self.assertEqual(self.correlate(scan2, row), [])

    def test_other_version_unknown_matches_keep_ice(self):
        row = cve(cve_id='CVE-2026-90202')
        scan, _sub = self.dotnet_host()
        match, = self.correlate(scan, row)
        ev = dict(match.evidence)
        ev.pop('patch_level_unknown')
        CVEMatch.objects.filter(pk=match.pk).update(evidence=ev)
        match.refresh_from_db()
        self.assertEqual(threat.match_heat(match), threat.ICE)
        self.assertEqual(self.rank(match), threat.HEAT_RANK[threat.ICE])
        self.assertFalse(CVEMatch.objects.filter(Q(pk=match.pk) & match_policy.patch_level_unknown_q()).exists())
