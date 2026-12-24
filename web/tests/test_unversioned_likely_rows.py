"""A vendor-built product a host shows without a version (BIG-IP, Exchange, a FortiGate) carries its KEV and critical CVEs as likely rows, patch
level unknown (``correlation._unversioned_rows``, source ``product``): never a version in range, never confirmed, never fire, never an emergency,
triaged without a model, and closable by a person like any match. A low severity CVE, a distribution-packaged product (nginx), a product the
host shows with a version elsewhere, and a name on a vendor's own service get none. No network: every host is a stored fake (example.test names,
documentation addresses; 52.96.10.10 stands for an address in Microsoft's published Exchange Online range)."""
from django.db import connection
from django.test import SimpleTestCase, TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi import services
from cveFeed import correlation, emergency_rule, match_explain, match_policy, report_threats, source_versions, threat, triage, version_sources
from cveFeed.models import CVEEntry, CVEMatch, ProbeObservation
from startScan.models import Port, Subdomain
from tests.test_version_sources import VersionFixture

BIGIP = [{'vendor': 'F5', 'product': 'BIG-IP', 'ranges': [{'type': 'SEMVER', 'introduced': '17.1.0', 'fixed': '17.1.2'}]}]
NGINX = [{'vendor': 'F5', 'product': 'nginx', 'ranges': [{'type': 'SEMVER', 'introduced': '1.0.0', 'fixed': '1.20.0'}]}]


def cve(cve_id='CVE-2099-71001', affected=None, kev=True, cvss=9.8, exploit=False):
    return CVEEntry.objects.create(cve_id=cve_id, title=f'{cve_id} title', cvss=cvss, kev=kev, exploit_db=exploit,
                                   affected=BIGIP if affected is None else affected, published_at=timezone.now())


class GateTests(SimpleTestCase):
    def test_products(self):
        for name in ('BIG-IP', 'F5 BIG-IP', 'FortiGate', 'Microsoft Exchange smtpd', 'Exchange', 'Atlassian Confluence', 'IIS',
                     # labels the panel templates and Recog store without the vendor
                     'Micollab', 'Email Security Gateway', 'Barracuda Email Security Gateway', 'Adaptive Security Appliance Software'):
            self.assertTrue(match_policy.unversioned_product(name), name)
        for name in ('nginx', 'Apache httpd', 'PHP', 'OpenSSH', '', 'jQuery'):
            self.assertFalse(match_policy.unversioned_product(name), name)

    def test_cves(self):
        class C:
            def __init__(self, kev=False, cvss=None, exploit_db=False):
                self.kev, self.cvss, self.exploit_db = kev, cvss, exploit_db
        self.assertTrue(match_policy.unversioned_cve(C(kev=True, cvss=5.0)))
        self.assertTrue(match_policy.unversioned_cve(C(cvss=9.0)))
        self.assertTrue(match_policy.unversioned_cve(C(cvss=7.5, exploit_db=True)))
        self.assertFalse(match_policy.unversioned_cve(C(cvss=6.5, exploit_db=True)))
        self.assertFalse(match_policy.unversioned_cve(C(cvss=8.8)))
        self.assertFalse(match_policy.unversioned_cve(C()))


class Fixture(VersionFixture):
    def edge(self, name='edge.example.test', address='203.0.113.60', techs=('BIG-IP',), ports=()):
        scan = self.host_scan(techs=techs, ports=ports, names=(name,), web=True, address=address)
        return scan, Subdomain.objects.get(scan_history=scan, name=name)

    def correlate(self, scan, row=None):
        cve_by_id, index = correlation.cve_pool()
        subs = correlation.candidate_subdomains(index).filter(scan_history=scan)
        correlation.correlate_subdomains(list(subs), index, cve_by_id, min_confidence=0.4)
        qs = CVEMatch.objects.filter(subdomain__scan_history=scan).exclude(ai_verdict='not_affected')
        return list(qs.filter(cve_entry=row) if row is not None else qs)


class RowTests(Fixture, TestCase):
    def test_a_kev_cve_of_a_product_seen_without_a_version_is_a_likely_row_never_fire(self):
        row = cve()
        scan, sub = self.edge()
        match, = self.correlate(scan, row)
        match = CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=match.pk)
        self.assertEqual((match.source, match.version_in_range, match.matched_version), ('product', None, ''))
        ev = match.evidence
        self.assertTrue(ev['product_unversioned'] and ev['patch_level_unknown'])
        self.assertEqual(ev['note'], 'Seen as BIG-IP; the version cannot be read from outside, so check the installed update against the advisory.')
        self.assertTrue(match_policy.version_unknown(match) and match_policy.patch_level_unknown(match))
        self.assertFalse(match_policy.has_hard_evidence(match.source, ev))
        self.assertEqual(threat.match_heat(match), threat.SMOKE)  # likely, never fire
        self.assertEqual(threat.heat_reason(match), threat.REASON_PRODUCT_UNVERSIONED)
        ready, _waiting = emergency_rule.items([self.project.pk], matches=[match.pk])
        self.assertEqual(ready, {})  # a guess that cannot become proof is never an emergency
        facts = triage.describe_cve_match(match)['facts']
        self.assertTrue(facts['version_unknown'] and facts['product_unversioned'])
        self.assertIn('Product seen, version unknown', triage.version_unknown_outcome(product_unversioned=True)['reason'])
        key, _level, why = match_explain._unversioned_assessment(match)
        self.assertEqual(key, 'product_unversioned')
        self.assertIn('check the installed update against the advisory', why)
        self.assertEqual(correlation.invalid_identity_reason(match), '')  # the name check never closes it
        self.assertEqual(match_policy.closable(CVEMatch.objects.filter(pk=match.pk)).count(), 0)  # nor does the no-version sweep

    def test_a_label_stored_without_its_vendor_gives_the_vendors_likely_row(self):
        libraesva = cve('CVE-2099-71010', affected=[{'vendor': 'Libraesva', 'product': 'Email Security Gateway', 'ranges': [{'introduced': '4.5', 'fixed': '5.0.31'}]}])
        records = (
            ('Micollab', {'vendor': 'Mitel', 'product': 'MiCollab', 'ranges': [{'introduced': '0', 'fixed': '10.3 HF1 (10.3.0.105)'}]}),
            ('Email Security Gateway', {'vendor': 'Barracuda Networks', 'product': 'Email Security Gateway (ESG)', 'ranges': [{'introduced': '0', 'fixed': '9.4.0.033'}]}),
            ('Adaptive Security Appliance Software', {'vendor': 'Cisco', 'product': 'Cisco Secure Firewall Adaptive Security Appliance (ASA) Software',
                                                      'ranges': [], 'versions': ['9.16.1']}),
        )
        rows = [cve(f'CVE-2099-7101{n}', affected=[entry]) for n, (_label, entry) in enumerate(records, 1)]
        for n, ((label, _entry), row) in enumerate(zip(records, rows)):
            with self.subTest(label=label):
                scan, _sub = self.edge(name=f'edge{n}.example.test', address=f'203.0.113.{70 + n}', techs=(label,))
                got = self.correlate(scan)
                self.assertEqual([(m.cve_entry_id, m.source, m.version_in_range, m.matched_version) for m in got], [(row.pk, 'product', None, '')])
                self.assertNotIn(libraesva.pk, [m.cve_entry_id for m in got])

    BARRACUDA = [{'vendor': 'Barracuda Networks', 'product': 'Email Security Gateway (ESG)', 'ranges': [{'introduced': '0', 'fixed': '9.4.0.033'}]}]
    BARRACUDA_BANNER = '220 mail.example.test ESMTP (0a8d40ef45300cc1bd0f16ced5c9e6f1)'

    def banner_host(self, banner, techs=()):
        """A host whose only sign of the product is the SMTP banner its port row stores, read as a scan reads it."""
        scan, sub = self.edge(name='mail.example.test', techs=techs, ports=((25, 'smtp', '', ''),))
        Port.objects.filter(number=25, service_name='smtp').update(banner=banner)
        sub = Subdomain.objects.get(pk=sub.pk)
        version_sources.refresh_host(sub)
        return scan, sub

    def test_a_product_only_recog_names_from_a_banner_gives_a_likely_row(self):
        row = cve(affected=self.BARRACUDA)  # CVE-2026-151754
        scan, sub = self.banner_host(self.BARRACUDA_BANNER)
        self.assertEqual(sub.technologies.count(), 0)  # an identity, never a technology
        match, = self.correlate(scan)
        self.assertEqual((match.cve_entry_id, match.source, match.version_in_range, match.matched_version), (row.pk, 'product', None, ''))
        ev = match.evidence
        self.assertTrue(ev['product_unversioned'] and ev['patch_level_unknown'])
        self.assertEqual((ev['seen_as'], ev['source'], ev['port']), ('Email Security Gateway', 'recog', 25))
        self.assertIn('SMTP banner: 220 mail.example.test ESMTP', ev['said'])
        self.assertEqual(correlation.invalid_identity_reason(match), '')
        self.assertTrue(match_policy.version_unknown(match))

    def test_the_recog_likely_row_closes_when_the_banner_goes(self):
        cve(affected=self.BARRACUDA)
        scan, sub = self.banner_host(self.BARRACUDA_BANNER)
        self.assertEqual(len(self.correlate(scan)), 1)
        Port.objects.filter(number=25).update(banner='')
        version_sources.refresh_host(Subdomain.objects.get(pk=sub.pk))
        self.assertEqual(self.correlate(scan), [])

    def test_a_version_read_on_the_host_decides_over_the_recog_name(self):
        cve(affected=self.BARRACUDA)
        scan, _sub = self.banner_host(self.BARRACUDA_BANNER, techs=('Email Security Gateway:9.5.0',))
        self.assertEqual(self.correlate(scan), [])

    def test_a_packaged_product_or_another_identity_source_gives_no_likely_row(self):
        cve(affected=[{'vendor': 'Exim', 'product': 'Exim', 'ranges': [{'introduced': '0', 'fixed': '4.98'}]}])
        cve('CVE-2099-71002', affected=[{'vendor': 'Fortinet', 'product': 'FortiGate', 'ranges': [{'introduced': '7.0', 'fixed': '7.2.6'}]}])
        scan, sub = self.edge(name='mail.example.test', techs=('BIG-IP',))
        for probe, product in ((source_versions.RECOG_PROBE, 'exim'), (source_versions.NMAP_PROBE, 'FortiGate')):  # nmap's: an OS guess or certificate
            ProbeObservation.objects.create(project=self.project, domain=sub.target_domain, host=sub.name, probe=probe, port=25, kind='version',
                                            product=product, outcome='hidden')
        cve('CVE-2099-71003')  # BIG-IP: the host is correlated
        self.assertEqual([m.cve_entry.cve_id for m in self.correlate(scan)], ['CVE-2099-71003'])

    def test_a_critical_cve_with_no_exploit_is_listed_but_stays_ice(self):
        row = cve(kev=False, cvss=9.8)
        scan, _sub = self.edge()
        match, = self.correlate(scan, row)
        self.assertEqual(threat.match_heat(CVEMatch.objects.select_related('cve_entry').get(pk=match.pk)), threat.ICE)

    def test_a_low_severity_cve_or_a_distribution_product_gives_nothing(self):
        low = cve('CVE-2099-71002', kev=False, cvss=5.3, exploit=True)
        scan, _sub = self.edge()
        self.assertEqual(self.correlate(scan, low), [])
        kev_nginx = cve('CVE-2099-71003', affected=NGINX)
        scan2, _sub2 = self.edge(name='www.example.test', address='203.0.113.61', techs=('nginx',))
        self.assertEqual(self.correlate(scan2, kev_nginx), [])

    def test_a_product_seen_with_a_version_elsewhere_on_the_host_is_judged_by_that_version(self):
        row = cve()
        scan, _sub = self.edge(ports=((443, 'https', 'BIG-IP', '17.1.3'),))  # outside the range: no row at all
        self.assertEqual(self.correlate(scan, row), [])

    def test_a_name_on_a_vendors_own_service_gives_nothing(self):
        row = cve()
        scan, _sub = self.edge(name='autodiscover.example.test', address='52.96.10.10')
        self.assertEqual(self.correlate(scan, row), [])

    def test_a_closed_match_stays_closed_and_the_counts_agree(self):
        row = cve()
        scan, sub = self.edge()
        match, = self.correlate(scan, row)
        host = services._host(Subdomain.objects.get(pk=sub.pk))
        self.assertEqual((host['cve_matches'], host['cve_likely']), (0, 1))  # never confirmed, counted as likely
        (likely,) = host['likely_matches']
        self.assertEqual((likely['cve_id'], likely['match_ids'], likely['kev'], likely['patch_unknown']), (row.cve_id, [match.pk], True, True))
        card = report_threats.impact([self.project.pk], [row])[row.id]  # what the threat cards and the digest email count (report_threats.top)
        self.assertEqual(len(card['matched']), 1)
        self.assertEqual(len(card['confirmed']), 0)
        (detail,) = card['detail'].values()
        self.assertTrue(detail['likely'] and detail['patch_unknown'])
        self.assertEqual(detail['ids'], [match.pk])
        match.remediation_status, match.remediation_note = 'fixed', 'the installed update is the fixed release'
        match.save()
        self.correlate(scan)
        self.assertEqual({(m.remediation_status, m.remediation_note) for m in CVEMatch.objects.filter(subdomain__scan_history=scan, cve_entry=row)},
                         {('fixed', 'the installed update is the fixed release')})
        self.assertEqual(services._host(Subdomain.objects.get(pk=sub.pk))['cve_likely'], 0)
        self.assertEqual(report_threats.impact([self.project.pk], [row])[row.id]['matched'], set())


class QueryCostTests(Fixture, TestCase):
    def queries(self, sub, cves):
        cve_by_id, index = correlation.cve_pool()
        correlation.collect_subdomain_matches(Subdomain.objects.get(pk=sub.pk), index, cve_by_id, min_confidence=0.4, rows=[])  # warm the caches
        sub = Subdomain.objects.get(pk=sub.pk)
        with CaptureQueriesContext(connection) as ctx:
            rows = correlation.collect_subdomain_matches(sub, index, cve_by_id, min_confidence=0.4, rows=[])
        self.assertEqual(len([r for r in rows if r['source'] == 'product']), cves)
        return len(ctx.captured_queries)

    def host_queries(self, sub, cves):
        services._host(Subdomain.objects.get(pk=sub.pk))  # warm the per-process caches the first read fills
        with CaptureQueriesContext(connection) as ctx:  # loaded the way the hosts page loads its rows (services.list_hosts' load)
            row = Subdomain.objects.select_related('target_domain').prefetch_related(
                'ip_addresses__ports', 'cve_matches__cve_entry', services.triage_prefetch('cve_matches__triage'), 'vulnerability_set',
                services.triage_prefetch('vulnerability_set__triage'), 'vulnerability_set__cve_ids', 'vulnerability_set__tags', 'technologies').get(pk=sub.pk)
            host = services._host(row)
        self.assertEqual(host['cve_likely'], cves)
        return len(ctx.captured_queries)

    def test_the_query_count_does_not_grow_with_the_number_of_cves(self):
        cve('CVE-2099-71101')
        scan, sub = self.edge()
        one = self.queries(sub, 1)
        self.correlate(scan)
        host_one = self.host_queries(sub, 1)
        for n in range(2, 7):
            cve(f'CVE-2099-711{n:02d}')
        self.assertEqual(self.queries(sub, 6), one)
        self.correlate(scan)
        self.assertEqual(self.host_queries(sub, 6), host_one)
