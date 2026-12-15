"""Product name mappings written by AI and checked by rules, read by the matcher (cveFeed.correlation._ai_alias_rows): a name the mapping reads
as a CVE's product gives a likely row with the patch level unknown, never a version in range, never fire or an emergency, closable and
counted like any match; disabled or held mappings give nothing; the hand table wins; the query count of a host stays flat."""
from django.db import connection
from django.test import SimpleTestCase, TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi import services
from cveFeed import alias_author, correlation, cve_explorer, emergency_rule, match_explain, match_policy, threat
from cveFeed.models import CVEEntry, CVEMatch, ProductAlias
from startScan.models import Subdomain
from tests.test_version_sources import VersionFixture

PRODUCT = 'Microsoft Exchange Server Subscription Edition RTM'
EXCHANGE = [{'vendor': 'Microsoft', 'product': PRODUCT, 'ranges': [{'introduced': '15.02.0', 'fixed': '15.02.2562.029'}]}]
SMTPD = 'Microsoft Exchange smtpd'


def cve(cve_id='CVE-2099-72001', kev=True, cvss=9.3, affected=None):
    return CVEEntry.objects.create(cve_id=cve_id, title=f'{cve_id} title', cvss=cvss, kev=kev, affected=affected or EXCHANGE,
                                   published_at=timezone.now(), cvss_vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')


def mapping(names=(SMTPD,), status='accepted', enabled=True, product=PRODUCT, vendor='Microsoft'):
    return ProductAlias.objects.create(vendor=vendor, product=product, product_hash=alias_author.product_hash(vendor, product), status=status,
                                       enabled=enabled, confidence=0.85, model='fake:model', prompt_version=alias_author.PROMPT_VERSION,
                                       aliases=[{'name': n, 'token': correlation._norm(n), 'kind': 'service_banner', 'match': 'product_only',
                                                 'why': 'test'} for n in names])


class TableTests(SimpleTestCase):
    def test_the_hand_table_wins(self):
        table = correlation.ai_alias_table([(1, 'Microsoft', PRODUCT, [{'name': SMTPD}, {'name': 'Outlook Web App'}, {'name': '.NET'}])])
        self.assertEqual(set(table), {'microsoftexchangesmtpd'})  # OWA is the hand table's, .NET is held to Microsoft by it
        (vendors, pk, product), = table['microsoftexchangesmtpd'].values()
        self.assertEqual((vendors, pk, product), (('microsoft',), 1, PRODUCT))

    def test_a_row_without_a_vendor_is_never_read(self):
        self.assertEqual(correlation.ai_alias_table([(1, '', PRODUCT, [{'name': SMTPD}])]), {})


class Fixture(VersionFixture):
    def setUp(self):
        super().setUp()
        correlation.ai_aliases_changed()
        self.addCleanup(correlation.ai_aliases_changed)

    def mail(self, name='mail.example.test', address='203.0.113.70', version=''):
        scan = self.host_scan(ports=((25, 'smtp', SMTPD, version),), names=(name,), web=False, address=address)
        return scan, Subdomain.objects.get(scan_history=scan, name=name)

    def correlate(self, scan, row=None):
        cve_by_id, index = correlation.cve_pool()
        subs = correlation.candidate_subdomains(index).filter(scan_history=scan)
        correlation.correlate_subdomains(list(subs), index, cve_by_id, min_confidence=0.4)
        qs = CVEMatch.objects.filter(subdomain__scan_history=scan).exclude(ai_verdict='not_affected')
        return list(qs.filter(cve_entry=row) if row is not None else qs)


class RowTests(Fixture, TestCase):
    def test_without_a_mapping_the_name_reaches_nothing(self):
        row = cve()
        scan, _sub = self.mail()
        self.assertEqual(self.correlate(scan, row), [])

    def test_an_accepted_mapping_gives_a_likely_row_marked_as_written_by_ai(self):
        row = cve()
        alias = mapping()
        scan, sub = self.mail()
        match, = self.correlate(scan, row)
        match = CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=match.pk)
        self.assertEqual((match.source, match.version_in_range, match.matched_version, match.matched_product), ('product', None, '', PRODUCT))
        ev = match.evidence
        self.assertEqual((ev['name_mapping'], ev['alias_id'], ev['seen_as']), ('ai', alias.pk, SMTPD))
        self.assertTrue(ev['product_unversioned'] and ev['patch_level_unknown'])
        self.assertIn('name mapping written by AI and checked by rules', ev['note'])
        self.assertTrue(match_policy.version_unknown(match) and match_policy.patch_level_unknown(match))
        self.assertFalse(match_policy.has_hard_evidence(match.source, ev))
        self.assertEqual(threat.match_heat(match), threat.SMOKE)  # KEV: likely, never fire
        ready, _waiting = emergency_rule.items([self.project.pk], matches=[match.pk])
        self.assertEqual(ready, {})
        _key, _level, why = match_explain._unversioned_assessment(match)
        self.assertIn('written by AI and checked by rules', why)
        self.assertIn(f'hosts are matched to {PRODUCT} when they show {SMTPD}', cve_explorer.name_mapping(row))
        host = services._host(Subdomain.objects.get(pk=sub.pk))
        self.assertEqual((host['cve_matches'], host['cve_likely']), (0, 1))

    def test_a_version_on_the_name_is_never_compared_through_a_mapping(self):
        row = cve()
        mapping()
        scan, _sub = self.mail(version='15.2.1544.4')  # inside the range if it were compared: still patch level unknown
        match, = self.correlate(scan, row)
        self.assertEqual((match.version_in_range, match.matched_version), (None, ''))
        self.assertTrue(match.evidence['patch_level_unknown'])

    def test_low_severity_held_disabled_and_vendor_fronts_give_nothing(self):
        low = cve('CVE-2099-72002', kev=False, cvss=6.1)
        held = mapping(status='held')
        scan, _sub = self.mail()
        self.assertEqual(self.correlate(scan), [])
        held.status = 'accepted'
        held.save()
        self.assertEqual(self.correlate(scan, low), [])  # not KEV, not critical
        row = cve()
        scan2, _sub2 = self.mail(name='autodiscover.example.test', address='52.96.10.11')  # Microsoft 365's own service
        self.assertEqual(self.correlate(scan2, row), [])

    def test_disabling_a_mapping_closes_its_rows_and_a_closed_row_stays_closed(self):
        row = cve()
        alias = mapping()
        scan, sub = self.mail()
        match, = self.correlate(scan, row)
        match.remediation_status, match.remediation_note = 'fixed', 'the installed cumulative update is the fixed one'
        match.save()
        self.correlate(scan)
        self.assertEqual(CVEMatch.objects.get(pk=match.pk).remediation_status, 'fixed')
        self.assertEqual(services._host(Subdomain.objects.get(pk=sub.pk))['cve_likely'], 0)
        row2 = cve('CVE-2099-72003')
        open_, = self.correlate(scan, row2)
        alias.enabled = False
        alias.save()
        self.assertEqual(self.correlate(scan, row2), [])  # the open row is closed as stale on the pass that no longer finds it
        self.assertIn('no longer matches', CVEMatch.objects.get(pk=open_.pk).ai_reason)
        self.assertEqual(CVEMatch.objects.get(pk=match.pk).remediation_status, 'fixed')  # the person's decision stands


class QueryCostTests(Fixture, TestCase):
    def queries(self, sub, expect):
        cve_by_id, index = correlation.cve_pool()
        correlation.load_ai_aliases()
        correlation.collect_subdomain_matches(Subdomain.objects.get(pk=sub.pk), index, cve_by_id, min_confidence=0.4, rows=[])  # warm the caches
        sub = Subdomain.objects.get(pk=sub.pk)
        with CaptureQueriesContext(connection) as ctx:
            rows = correlation.collect_subdomain_matches(sub, index, cve_by_id, min_confidence=0.4, rows=[])
        self.assertEqual(len([r for r in rows if r['evidence'].get('name_mapping') == 'ai']), expect)
        return len(ctx.captured_queries)

    def test_the_query_count_does_not_grow_with_the_number_of_cves_or_mappings(self):
        cve('CVE-2099-72101')
        mapping()
        _scan, sub = self.mail()
        one = self.queries(sub, 1)
        for n in range(2, 7):
            cve(f'CVE-2099-721{n:02d}')
        for n in range(4):
            other = f'Exchange Subscription Hub Unit {n}'  # a name the name rules alone never reach
            mapping(names=(SMTPD,), product=other)
            cve(f'CVE-2099-722{n:02d}', affected=[{'vendor': 'Microsoft', 'product': other, 'ranges': EXCHANGE[0]['ranges']}])
        self.assertEqual(self.queries(sub, 10), one)
