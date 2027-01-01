"""Ranges in correlation, what the API shows, and what it costs."""
import json

from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone

from agentapi.auth import create_token
from cveFeed import correlation, service_records, source_versions
from cveFeed.models import CVEEntry, CVEMatch
from dashboard.models import Project, ProjectMembership
from startScan.models import IpAddress, Port, ScanHistory, Subdomain
from targetApp.models import Domain
from tests.test_agentapi import call
from tests.test_version_sources import VersionFixture


def pg(name, kev=False, cvss=5.0, product='PostgreSQL', vendor='PostgreSQL', ranges=(), **kw):
    return CVEEntry.objects.create(cve_id=name, title=name, kev=kev, cvss=cvss, affected=[
        {'vendor': vendor, 'product': product, 'ranges': [{'type': 'SEMVER', **r} for r in ranges], **kw}])


class SpanTests(VersionFixture, TestCase):
    def rows(self, scan, leads=None):
        cves = list(CVEEntry.objects.all())
        by_id = {c.id: c for c in cves}
        sub = Subdomain.objects.prefetch_related('technologies', 'ip_addresses__ports').select_related('target_domain').get(pk=scan.subdomain_set.get().pk)
        got = correlation.collect_subdomain_matches(sub, correlation.build_product_index(cves), by_id, leads=leads, min_confidence=0.4)
        return {by_id[r['cve_entry_id']].cve_id: r for r in got}

    def test_an_exact_version_on_the_host_decides_before_the_range(self):
        """nmap says '9.6.0 or later'; the database's own reply on the same port says 16.2. The CVE stops at 13.4."""
        scan = self.host_scan(ports=((5432, 'postgresql', 'PostgreSQL DB', '9.6.0 or later', {'method': 'probed'}),), web=False)
        source_versions.store_port(scan.subdomain_set.select_related('target_domain').get(), source_versions.DB_PROBE, 5432,
                                   [source_versions.product_reading('PostgreSQL', '16.2', 'db-probe')])
        pg('CVE-2099-0101', kev=True, cvss=9.8, ranges=({'introduced': '9.0', 'fixed': '13.4'},))
        self.assertEqual(sorted(self.rows(scan)), [])

    def test_a_partly_affected_high_cve_is_visible_somewhere(self):
        """Not KEV, CVSS 8.8: on develop the host is matched. Here the exact version decides: it is told, as needs validation."""
        from tests.test_agentapi import call as rest
        scan = self.host_scan(ports=((5432, 'postgresql', 'PostgreSQL DB', '9.6.0 or later', {'method': 'probed'}),), web=False)
        cve = pg('CVE-2099-0102', cvss=8.8, ranges=({'introduced': '9.0', 'fixed': '13.4'},))
        leads = {}
        row = self.rows(scan, leads)['CVE-2099-0102']
        self.assertEqual((row['version_in_range'], row['confidence'], row['evidence']['range_read']), (None, 0.4, True))  # needs validation, low
        user = User.objects.create_user('m', password='x')
        ProjectMembership.objects.create(user=user, project=self.project, role='user')
        token = create_token(user, 't')[1]
        correlation.correlate_subdomains(Subdomain.objects.filter(pk=scan.subdomain_set.get().pk), correlation.build_product_index([cve]), {cve.id: cve}, min_confidence=0.4)
        said = json.dumps([rest(token, 'GET', '/api/v1/projects/pr/hosts')[1], rest(token, 'GET', '/api/v1/projects/pr/services')[1],
                           rest(token, 'GET', '/api/v1/projects/pr/findings')[1]], default=str)
        self.assertIn('CVE-2099-0102', said)

    def test_a_match_the_new_rule_no_longer_makes_is_not_closed_as_not_affected(self):
        scan = self.host_scan(ports=((5432, 'postgresql', 'PostgreSQL DB', '9.6.0 or later', {'method': 'probed'}),), web=False)
        sub = scan.subdomain_set.get()
        cve = pg('CVE-2099-0103', cvss=8.8, ranges=({'introduced': '9.0', 'fixed': '13.4'},))
        held = CVEMatch.objects.create(cve_entry=cve, subdomain=sub, scan_history=scan, source='port', matched_product='PostgreSQL DB', matched_version='9.6.0 or later',
                                       version_in_range=True, confidence=0.85, evidence={'source': 'port', 'port': 5432, 'ip': self.ADDRESS, 'raw_version': '9.6.0 or later'})
        source_versions.catch_up_port_texts(apply=True)
        row = CVEMatch.objects.filter(pk=held.pk).values().first()
        self.assertIsNotNone(row, 'the match was deleted by the upgrade step')
        self.assertNotEqual(row['ai_verdict'], 'not_affected', row['ai_reason'])

    def test_a_critical_cve_with_no_range_stays_listed_for_a_vendor_product_read_as_a_range(self):
        """A vendor product seen with no version lists its critical CVEs. Seen with a range it knows more, and must not list less."""
        pg('CVE-2099-0104', cvss=9.8, vendor='Wing FTP Server', product='Wing FTP Server', ranges=())
        bare = self.host_scan(ports=((21, 'ftp', 'Wing FTP Server', '', {'method': 'probed'}),), web=False, address='203.0.113.21')
        self.assertEqual(sorted(self.rows(bare)), ['CVE-2099-0104'])
        ranged = self.host_scan(ports=((21, 'ftp', 'Wing FTP Server', '6.0.0 or later', {'method': 'probed'}),), names=('b.rt.test',), web=False, address='203.0.113.22')
        self.assertEqual(sorted(self.rows(ranged)), ['CVE-2099-0104'])


class ApiTests(VersionFixture, TestCase):
    def setUp(self):
        super().setUp()
        user = User.objects.create_user('m', password='x')
        ProjectMembership.objects.create(user=user, project=self.project, role='user')
        self.token = create_token(user, 't')[1]

    def port_of(self, scan, number):
        _s, data = call(self.token, 'GET', '/api/v1/projects/pr/hosts')
        return next(p for h in data['results'] for ip in h['ips'] for p in ip['ports'] if p['number'] == number)

    def test_the_raw_text_of_a_record_carries_no_session_cookie_or_internal_address(self):
        dump = ('\n  Server: Apache\n  Set-Cookie: PHPSESSID=9f8e7d6c5b4a39281706; path=/\n  Set-Cookie: auth_token=eyJhbGciOiJIUzI1NiJ9.e30.abcdef\n'
                '  Location: http://10.20.30.40:8080/login\n  X-Backend-Server: app01.corp.internal\n  \n  (Request type: HEAD)\n')
        scan = self.host_scan(ports=((8081, 'http', 'Apache httpd', '', {'method': 'probed', 'scripts': {'http-headers': dump}}),), web=False)
        raw = self.port_of(scan, 8081)['record']['raw']
        self.assertEqual([w for w in ('9f8e7d6c5b4a39281706', 'eyJhbGciOiJIUzI1NiJ9', '10.20.30.40') if w in raw], [], raw)

    def test_another_projects_reading_of_the_same_address_is_not_shown(self):
        scan = self.host_scan(ports=((8080, 'http', '', ''),), web=False)
        other = Project.objects.create(name='Q', slug='qr', insert_date=timezone.now(), org=self.project.org)
        domain = Domain.objects.create(name='other.test', project=other, insert_date=timezone.now())
        theirs = ScanHistory.objects.create(domain=domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2, tasks=[], results_dir='x')
        sub = Subdomain.objects.create(name='x.other.test', target_domain=domain, scan_history=theirs)
        sub.ip_addresses.add(IpAddress.objects.get(address=self.ADDRESS))
        source_versions.store_port(sub, 'vsrc:web-identity', 8080, [source_versions.product_reading('SecretApp', '6.6.6', 't')])
        status, data = call(self.token, 'GET', '/api/v1/projects/pr/services')
        self.assertEqual(status, 200)
        self.assertNotIn('6.6.6', json.dumps(data))
        self.assertNotIn('6.6.6', json.dumps(call(self.token, 'GET', '/api/v1/projects/pr/hosts')[1], default=str))
        self.assertEqual(call(self.token, 'GET', '/api/v1/projects/qr/services')[0], 404)
        self.assertEqual(scan.subdomain_set.count(), 1)
