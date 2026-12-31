"""Second review, second batch: cut texts at every offset, distributions, what the ranges add to a host, order in lists and reports, older Sentinels over days."""
import json
import random
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi.auth import create_token
from cveFeed import correlation, probes, source_versions, tech_links, version_sources, web_identity, whole_text
from cveFeed.models import CVEMatch, ProbeObservation
from dashboard.models import ProjectMembership
from startScan.models import IpAddress, Port, Subdomain
from tests.service_lab import APACHE, HIDDEN, NGINX, STATED, UNNAMED_TLS, http, page, svc, web
from tests.test_agentapi import call
from tests.test_version_port_truth import NOT, Base, answers
from tests.test_version_ranges import pg
from tests.test_version_requests import RequestTests as _Days
from tests.test_version_truth import fresh
from tests.test_version_truth_matches import matched

HTTPD = {'vendor': 'Apache Software Foundation', 'product': 'Apache HTTP Server'}


class CutEverywhere(SimpleTestCase):
    """Each text is cut at every offset by a pad in front of it, as a page of 1,024 characters or a header of 200. No version but the true ones may come out."""
    PAGES = (
        ('<title>404</title><hr><center>nginx/1.18.0 (Ubuntu)</center></body>', {'1.18.0'}),
        ('<h3>Apache Tomcat/9.0.30</h3></body>', {'9.0.30'}),
        ('<title>Apache Tomcat/10.1.16</title></head>', {'10.1.16'}),
        ('<title>Plesk Obsidian 18.0.61</title></head>', {'18.0.61'}),
        ('<address>Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f PHP/7.4.33 Server at x.example.com Port 443</address>', {'2.4.41', '1.1.1f', '7.4.33'}),
        ('<a href="http://eclipse.org/jetty">Powered by Jetty:// 9.4.51.v20230217</a>', {'9.4.51.v20230217', '9.4.51'}),
        ('<h3>JBoss Web/7.0.13.Final</h3>', {'7.0.13.Final', '7.0.13'}),
        ('<meta name="application-name" content="JIRA" data-name="jira" data-version="9.12.22">', {'9.12.22'}),
    )
    HEADERS = (
        ('nginx/1.18.0 (Ubuntu) PHP/7.4.33 OpenSSL/1.0.2k-fips', {'1.18.0', '7.4.33', '1.0.2k-fips', '1.0.2k'}),
        ('Apache/2.4.41 (Ubuntu) mod_wsgi/4.9.10 Python/3.10.12', {'2.4.41', '4.9.10', '3.10.12'}),
        ('Jetty(10.0.18)', {'10.0.18'}), ('AcmeHTTPd/3.12.11', {'3.12.11'}), ('Microsoft-IIS/10.0', {'10.0'}),
    )

    def read(self, status, headers, text):
        raw = {'path': web_identity.ERROR_PATH, 'status': status, 'headers': headers, 'text': text}
        out = {(r['label'], r['version']) for r in web_identity.read([None, dict(raw)]) if r['version']}
        got = whole_text.answer(dict(raw))
        response = {'status': status, 'headers': got['headers'], 'body': got['text'], 'title': ''}
        return out | {(o['product'], o['version']) for o in probes.apply_rules(probes.BY_ID['error-page'], [response]) if o['version']}

    def test_pages(self):
        wrong = []
        for tail, true in self.PAGES:
            for shown in range(1, len(tail) + 1):
                text = 'x' * (whole_text.PAGE - shown) + tail
                wrong += [(tail[:shown][-14:], *v) for v in self.read(404, {}, text[:whole_text.PAGE]) if v[1] not in true]
        self.assertEqual(wrong, [])

    def test_headers(self):
        wrong = []
        for tail, true in self.HEADERS:
            for shown in range(1, len(tail) + 1):
                for pad in ('x' * (whole_text.HEADER - shown), 'Apache ' + 'x' * (whole_text.HEADER - shown - 8) + ' '):
                    value = (pad + tail)[:whole_text.HEADER]
                    for name in ('server', 'x-powered-by', 'x-generator'):
                        wrong += [(name, tail[:shown][-14:], *v) for v in self.read(404, {name: value}, '') if v[1] not in true]
        self.assertEqual(wrong, [])

    def test_scripts_and_banners(self):
        wrong = []
        for shown in range(1, len('Apache/2.4.41 (Ubuntu)') + 1):
            tail = 'Apache/2.4.41 (Ubuntu)'[:shown]
            port = Port(number=80, protocol='tcp', service_name='http', extra={'scripts': {'http-headers': ('\n  X: ' + 'y' * 5000)[:whole_text.SCRIPT - shown - 11] + '\n  Server: ' + tail}})
            wrong += [(tail, r['version']) for r in source_versions.port_readings(port) if r['version'] and r['version'] != '2.4.41']
        for shown in range(1, len('Exim 4.97.1') + 1):
            head = '220 mx.example.com ESMTP '
            port = Port(number=25, protocol='tcp', service_name='smtp', extra={}, banner=head + 'x' * (1024 - len(head) - shown - 1) + ' ' + 'Exim 4.97.1'[:shown])
            wrong += [(shown, r['version']) for r in source_versions.port_readings(port) if r['version'] and r['version'] != '4.97.1']
        self.assertEqual(wrong, [])

    def test_a_banner_stripped_by_the_library_after_the_cut(self):
        """The library cuts at its cap and then strips: a cut banner may be one character shorter than the cap. The version before the space is whole."""
        head = '220 mx.example.com ESMTP '
        for lead in ('', ' ', '\r\n'):  # a greeting that starts with white space loses it after the cut
            text = lead + head + 'x' * (1024 - len(lead) - len(head) - len(' Exim 4.9')) + ' Exim 4.97.1'
            port = Port(number=25, protocol='tcp', service_name='smtp', extra={}, banner=text[:1024].strip())
            got = [r['version'] for r in source_versions.port_readings(port) if r['version']]
            with self.subTest(lead=lead):
                self.assertEqual(got, [])


class Distributions(Base):
    def test_every_signature_names_its_distribution(self):
        missed = []
        for text, want in (('Apache/2.4.41 (Ubuntu) Server at x', 'ubuntu'), ('Apache/2.4.57 (Debian) Server at x', 'debian'), ('Apache/2.4.6 (CentOS) Server at x', 'centos'),
                           ('Apache/2.4.37 (Red Hat Enterprise Linux) Server at x', 'rhel'), ('Apache/2.4.57 (Rocky Linux) Server at x', 'rhel'),
                           ('Apache/2.4.57 (AlmaLinux) Server at x', 'rhel'), ('Apache/2.4.37 (centos) OpenSSL/1.1.1k Server at x', 'centos'),
                           ('nginx/1.18.0 (Ubuntu)', 'ubuntu'), ('Apache/2.4.41 (Ubuntu) PHP/7.4.3 Server at x', 'ubuntu')):
            if source_versions.distribution_of(text) != want:
                missed.append((text, source_versions.distribution_of(text), want))
        self.assertEqual(missed, [])

    def judged(self, read):
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        read(fresh(sub))
        cve = pg('CVE-2099-3010', cvss=7.5, ranges=({'introduced': '2.4.0', 'fixed': '2.4.50'},), **HTTPD)
        rows = correlation.collect_subdomain_matches(fresh(sub), correlation.build_product_index([cve]), {cve.id: cve})
        return [(r['matched_version'], r['confidence'], (r['evidence'].get('distro') or {}).get('distro')) for r in rows]

    def test_a_footer_of_an_error_page(self):
        text = APACHE.format('<hr> <address>Apache/2.4.41 (Ubuntu) Server at app.rt.test Port 443</address> ').replace('\n', ' ')
        got = self.judged(lambda sub: web_identity.store(sub, 443, answers('Apache', error=text)))
        self.assertEqual([g[2] for g in got], ['ubuntu'], got)

    def test_a_header(self):
        got = self.judged(lambda sub: web_identity.store(sub, 443, answers('Apache/2.4.41 (Ubuntu)')))
        self.assertEqual([g[2] for g in got], ['ubuntu'], got)

    def test_a_title_script_of_a_port(self):
        def read(sub):
            Port.objects.filter(number=443).update(extra={'method': 'probed', 'scripts': {'http-server-header': 'Apache/2.4.41 (Ubuntu)'}}, last_seen=timezone.now())
            version_sources.refresh_host(fresh(sub))
        got = self.judged(read)
        self.assertEqual([g[2] for g in got], ['ubuntu'], got)

    def test_two_reads_of_which_only_one_names_the_distribution(self):
        """The Server header says Apache/2.4.41, the footer of the error page Apache/2.4.41 (Ubuntu)."""
        text = APACHE.format('<hr> <address>Apache/2.4.41 (Ubuntu) Server at app.rt.test Port 443</address> ').replace('\n', ' ')
        got = self.judged(lambda sub: web_identity.store(sub, 443, answers('Apache/2.4.41', error=text)))
        self.assertEqual([g[2] for g in got], ['ubuntu'], got)


class WhatRangesAdd(Base):
    COUNT = 60

    def pool(self):
        """60 CVEs each for Apache, nginx, OpenSSH and PHP. Each is fixed in one release of the product's line, so a line is partly affected by every one."""
        out = []
        for i in range(self.COUNT):
            out.append(pg(f'CVE-2098-1{i:03}', cvss=9.8 if i % 3 == 0 else 7.5, ranges=({'introduced': '2.4.0', 'fixed': f'2.4.{i + 1}'},), **HTTPD))
            out.append(pg(f'CVE-2098-2{i:03}', cvss=7.5, vendor='F5', product='nginx', ranges=({'introduced': '1.0.0', 'fixed': f'1.{i + 1}.0'},)))
            out.append(pg(f'CVE-2098-3{i:03}', cvss=7.5, vendor='OpenBSD', product='OpenSSH', ranges=({'introduced': '1.0', 'fixed': f'{i // 6 + 1}.{i % 6}'},)))
            out.append(pg(f'CVE-2098-4{i:03}', cvss=7.5, vendor='PHP Group', product='PHP', ranges=({'introduced': '8.1.0', 'fixed': f'8.1.{i + 1}'},)))
        return out

    def rows(self, sub, cves):
        got = correlation.collect_subdomain_matches(fresh(sub), correlation.build_product_index(cves), {c.id: c for c in cves}, min_confidence=0.4)
        return len(got), len([r for r in got if (r['evidence'] or {}).get('range_read')])

    def test_a_host_whose_versions_are_known_gets_no_extra_row(self):
        scan = self.host_scan(ports=((22, 'ssh', 'OpenSSH', '8.9p1', {'method': 'probed'}), (80, 'http', 'nginx', '1.27.0', {'method': 'probed'})), web=True)
        sub = scan.subdomain_set.get()
        web_identity.store(fresh(sub), 443, answers('Apache/2.4.58 (Unix) PHP/8.1.27'))
        total, ranged = self.rows(sub, self.pool())
        print(f'\nRV2 ROWS exact host: {total} rows, {ranged} from a range')
        self.assertEqual(ranged, 0)

    def test_one_release_line_adds_a_row_for_every_cve_of_the_line(self):
        scan = self.host_scan(ports=((22, 'ssh', 'OpenSSH', '8.9p1', {'method': 'probed'}),), web=True)
        sub = scan.subdomain_set.get()
        manual = {'path': '/manual/en/index.html', 'status': 200, 'headers': {}, 'text': '<title>Apache HTTP Server Version 2.4 Documentation - Apache HTTP Server Version 2.4</title>'}
        from cveFeed import version_catalogue
        source_versions.store_port(fresh(sub), 'vsrc:apache-files', 443, version_catalogue.read_apache_files([None, manual]))
        total, ranged = self.rows(sub, self.pool())
        print(f'\nRV2 ROWS Apache 2.4.x host: {total} rows, {ranged} from a range')
        self.assertEqual(ranged, self.COUNT)

    def test_a_range_row_never_ranks_above_a_match_in_range(self):
        scan = self.host_scan(ports=((5432, 'postgresql', 'PostgreSQL DB', '9.6.0 or later', {'method': 'probed'}), (80, 'http', 'nginx', '1.18.0', {'method': 'probed'})), web=False)
        sub = scan.subdomain_set.get()
        pg('CVE-2098-0001', cvss=7.5, vendor='F5', product='nginx', ranges=({'introduced': '1.0.0', 'fixed': '1.20.1'},))
        pg('CVE-2098-0002', cvss=9.8, ranges=({'introduced': '9.0', 'fixed': '13.4'},))
        pg('CVE-2098-0003', cvss=9.8, kev=True, ranges=({'introduced': '9.0', 'fixed': '13.5'},))
        from cveFeed.models import CVEEntry
        cves = list(CVEEntry.objects.all())
        correlation.correlate_subdomains(Subdomain.objects.filter(pk=sub.pk), correlation.build_product_index(cves), {c.id: c for c in cves}, min_confidence=0.4)
        user = User.objects.create_user('m', password='***')
        ProjectMembership.objects.create(user=user, project=self.project, role='user')
        token = create_token(user, 't')[1]
        orders = {}
        for query in ('', '?status=all', '?status=open', '?type=cve&status=all'):
            data = call(token, 'GET', f'/api/v1/projects/pr/findings{query}')[1]
            orders[query or 'default'] = [r['title'] for r in data.get('results', [])]
        data = call(token, 'GET', f'/api/v1/projects/pr/hosts/{sub.pk}')[1]
        orders['host heat reasons'] = [r['label'] for r in (data.get('heat_reasons') or data.get('reasons') or [])]
        from cveFeed import report_data
        report = report_data.collect(self.project)
        issues = report.get('issues') or report.get('findings') or []
        orders['report'] = [(i['title'][:24], i.get('level'), i.get('basis')) for i in issues]
        print('\nRV2 ORDER', json.dumps(orders, default=str))
        print('RV2 HOST KEYS', [k for k in data if 'reason' in k or 'cve' in k or 'likely' in k], data.get('cve_matches'), data.get('cve_likely'))
        for where, titles in orders.items():
            names = [t if isinstance(t, str) else t[0] for t in titles]
            names = [n[:13] for n in names if n.startswith('CVE-')]
            if 'CVE-2098-0001' in names:
                with self.subTest(where=where):
                    self.assertEqual(names[0], 'CVE-2098-0001', names)


class Taken(Base):
    """What the new step that takes an old version back (web_identity.retire_older) does to a finding."""

    def go(self, retire):
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        cve = pg('CVE-2099-3011', kev=True, cvss=9.8, vendor='F5', product='nginx', ranges=({'introduced': '1.0.0', 'fixed': '1.20.1'},))
        pool = (correlation.build_product_index([cve]), {cve.id: cve})
        found = [probes._observation('version', 'nginx', '1.18.0', confidence=0.95, source='x', port=443)]
        probes.record(self.project.pk, self.domain.pk, sub.name, 'headers-root', found)
        probes.apply_to_subdomain(fresh(sub), found, tech_links.PROBE)
        correlation.correlate_subdomain(fresh(sub), *pool, min_confidence=0.4)
        held = CVEMatch.objects.get(subdomain=sub)
        CVEMatch.objects.filter(pk=held.pk).update(remediation_status='in_progress')
        self.age(15)
        Port.objects.filter(number=443).update(product='nginx', extra={'method': 'probed'}, last_seen=timezone.now())
        with mock.patch.object(web_identity, 'retire_older', **({'wraps': web_identity.retire_older} if retire else {'return_value': False})):
            web_identity.store(fresh(sub), 443, answers('nginx', error=NOT.format('nginx')))
        correlation.correlate_subdomain(fresh(sub), *pool, min_confidence=0.4)
        return CVEMatch.objects.filter(pk=held.pk).values_list('ai_verdict', 'ai_reason').first()

    def test_control_without_the_step_the_match_stays(self):
        self.assertNotEqual((self.go(retire=False) or ('gone',))[0], 'not_affected')

    def test_a_worked_kev_match_is_not_ruled_out_because_the_server_hides_its_version(self):
        self.assertNotEqual((self.go(retire=True) or ('gone',))[0], 'not_affected')

    def test_a_name_that_moved_to_another_address(self):
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        found = [probes._observation('version', 'nginx', '1.18.0', confidence=0.95, source='x', port=443)]
        probes.record(self.project.pk, self.domain.pk, sub.name, 'headers-root', found)
        self.age(10)
        new = IpAddress.objects.create(address='203.0.113.9')
        new.ports.add(Port.objects.create(number=443, protocol='tcp', state='open', service_name='https', product='nginx', extra={'method': 'probed'}, last_seen=timezone.now()))
        sub.ip_addresses.set([new])
        web_identity.store(fresh(sub), 443, answers('nginx', error=NOT.format('nginx')))
        record = self.record(sub, address='203.0.113.9')
        self.assertEqual((record['product'], record['version']), ('nginx', ''), (record['read_by'], record['read_at']))

    def test_samba_from_openvas(self):
        scan = self.host_scan(ports=((445, 'netbios-ssn', 'Samba smbd', '3.X - 4.X', {'method': 'probed'}),), web=False)
        sub = scan.subdomain_set.get()
        source_versions.store_openvas(fresh(sub), {445: ['cpe:/a:samba:samba:4.18.9']})
        cve = pg('CVE-2017-7494', kev=True, cvss=9.8, vendor='Samba', product='Samba', ranges=({'introduced': '3.5.0', 'fixed': '4.4.14'},))
        self.assertEqual(matched(sub, cve), [])


class OldSentinelDays(_Days):
    """The day by day stages with a Sentinel that says nothing of the port (``tests.test_version_requests.sentinel`` sends no ``own_port``)."""
    test_the_new_reads_carry_no_method_body_or_header_to_send = test_no_url_is_asked_twice_in_a_day = None
    test_the_whole_day_asks_no_url_twice_whoever_asks = test_without_the_sharing_the_same_pages_are_asked_twice = None
    test_a_redirect_from_80_to_443_does_not_ask_443_twice = None

    def test_no_day_stores_443s_version_on_port_80(self):
        """Apache on 80 answers a health check itself and sends every other path to nginx 1.27.5 on 443."""
        services = (svc('half', 443, UNNAMED_TLS, (STATED, 'nginx', '1.27.5'),
                        web(page('ok', server='nginx/1.27.5'), page(NGINX.format('nginx/1.27.5'), 404, server='nginx/1.27.5')),
                        also=((80, http('Apache httpd'), (HIDDEN, 'apache', ''),
                               web(page('healthy', server='Apache'), page('', 301, server='Apache', location='https://half.example.com/.cvengine-probe/404'))),)),)
        self.week(services, days=9)
        rows = list(ProbeObservation.objects.filter(port=80).exclude(version='').values_list('probe', 'product', 'version'))
        self.assertEqual(rows, [])


assert random and timedelta
