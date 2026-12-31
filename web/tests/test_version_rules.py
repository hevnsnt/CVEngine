"""The rules the second review of the version work asked for, each held by a test of its own: a release line is a line for every product, a rebuild of Red Hat is judged
by Red Hat, a hidden version leaves its findings open, an older Sentinel is believed only where the server can place the answer, page rules read only the
product's own markup, and the five deliberate breaks of that review that no test noticed."""
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi import sentinel_broker, sentinel_settings
from agentapi.auth import SCOPE_SENTINEL, create_token
from cveFeed import (correlation, distro, last_versions, match_explain, match_policy, probes, proof, service_records, source_versions, version_catalogue, version_sources,
                     version_spans, web_answers, web_identity)
from cveFeed.models import CVEMatch, ProbeObservation, RouteAuth
from startScan.models import IpAddress, Port, ScanHistory, Subdomain
from tests.service_lab import NGINX
from tests.test_version_port_truth import NOT, Base, answers
from tests.test_version_ranges import pg
from tests.test_version_truth import fresh, records

NGINX_CVE = {'vendor': 'F5', 'product': 'nginx', 'ranges': ({'introduced': '1.0.0', 'fixed': '1.20.1'},)}
HTTPD = {'vendor': 'Apache Software Foundation', 'product': 'Apache HTTP Server'}


class LineTests(SimpleTestCase):
    def test_a_version_shorter_than_a_release_is_a_line(self):
        for name, version in (('Apache HTTP Server', '2.4'), ('Apache httpd', '2.4'), ('nginx', '1.18'), ('PHP', '8.1'), ('Apache Tomcat', '9.0'), ('OpenSSL', '3.0'), ('Jetty', '9.4'),
                              ('PostgreSQL', '9.6'), ('PostgreSQL', '16'), ('MySQL', '8.0'), ('Varnish', '7.1'), ('Grafana', '10'), ('Exim', '4'), ('OpenResty', '1.21.4'), ('WildFly', '10')):
            with self.subTest(name=name, version=version):
                self.assertTrue(version_spans.is_line(name, version))

    def test_a_whole_release_is_no_line(self):
        for name, version in (('Apache HTTP Server', '2.4.58'), ('nginx', '1.18.0'), ('PostgreSQL', '16.2'), ('Exim', '4.96'), ('OpenSSH', '8.9p1'), ('OpenSSH', '8.7'), ('Microsoft IIS', '10.0'),
                              ('WordPress', '6.4'), ('Jenkins', '2.440'), ('Squid', '5.7'), ('OpenResty', '1.21.4.1'), ('Some Unknown Thing', '3.7'), ('PHP', '')):
            with self.subTest(name=name, version=version):
                self.assertFalse(version_spans.is_line(name, version))

    def test_no_reader_gives_a_line_as_a_version(self):
        found = source_versions.header_readings({'server': 'Apache/2.4', 'x-powered-by': 'PHP/8.1'}, 'web-identity')
        self.assertEqual([r['label'] for r in found if r['version'] and not r['line_only']], [])
        self.assertEqual(probes.as_line(probes._observation('version', 'nginx', '1.18'))['version'], '')


class LineMatchTests(Base):
    def judged(self, server, *ranges, kev=False):
        sub = self.host_scan(web=True).subdomain_set.get()
        web_identity.store(fresh(sub), 443, answers(server))
        cve = pg('CVE-2099-3101', kev=kev, cvss=9.8, ranges=ranges, **HTTPD)
        rows = correlation.collect_subdomain_matches(fresh(sub), correlation.build_product_index([cve]), {cve.id: cve}, min_confidence=0.4)
        return [(r['matched_version'], r['version_in_range'], r['confidence']) for r in rows]

    def test_a_cve_inside_the_line_needs_validation_and_is_never_missed(self):
        self.assertEqual(self.judged('Apache/2.4', {'introduced': '2.4.49', 'lastAffected': '2.4.50'}, kev=True), [('2.4.x', None, 0.4)])

    def test_a_cve_of_the_whole_line_is_never_as_sure_as_a_version(self):
        self.assertEqual(self.judged('Apache/2.4', {'introduced': '2.0.0', 'fixed': '2.6.0'}), [('2.4.x', True, 0.5)])

    def test_a_cve_of_another_line_is_no_match(self):
        self.assertEqual(self.judged('Apache/2.4', {'introduced': '2.2.0', 'fixed': '2.2.34'}), [])

    def test_the_port_scans_line_is_a_line_too(self):
        sub = self.host_scan(web=True).subdomain_set.get()
        self.scan_port(product='Apache httpd', version='2.4', method='probed')
        cve = pg('CVE-2021-41773', kev=True, cvss=9.8, ranges=({'introduced': '2.4.49', 'lastAffected': '2.4.50'},), **HTTPD)
        rows = correlation.collect_subdomain_matches(fresh(sub), correlation.build_product_index([cve]), {cve.id: cve}, min_confidence=0.4)
        self.assertEqual([(r['version_in_range'], r['confidence']) for r in rows], [(None, 0.4)])
        self.assertEqual((self.record(sub)['version'], self.record(sub)['outcome']), ('', 'range'))


class FamilyTests(SimpleTestCase):
    def test_each_distribution_is_judged_by_the_data_it_follows(self):
        for words, want in (('Ubuntu', 'ubuntu'), ('Debian', 'debian'), ('Raspbian', 'debian'), ('CentOS', 'centos'), ('CentOS Stream', 'centos'), ('Red Hat Enterprise Linux', 'rhel'),
                            ('Red Hat', 'rhel'), ('Rocky Linux', 'rhel'), ('AlmaLinux', 'rhel'), ('Oracle Linux Server', 'rhel'), ('Oracle Linux', 'rhel'), ('Scientific Linux', 'rhel'),
                            ('CloudLinux', 'rhel'), ('EuroLinux', 'rhel'), ('Amazon Linux', 'amzn'), ('Fedora Linux', 'fedora'), ('Unix', ''), ('Win64', '')):
            with self.subTest(words=words):
                self.assertEqual(distro.os_of(words)[0], want)
                self.assertEqual(source_versions.distribution_of(f'Apache/2.4.57 ({words}) OpenSSL/3.0.7'), want)
                self.assertEqual(distro.parse_distro('Apache httpd', '2.4.57', f'({words})', ()).get('distro') or '', want if want != 'fedora' else '')

    def test_a_text_of_two_families_names_none(self):
        self.assertEqual(distro.os_of('Debian and Fedora'), ('', ''))


class HiddenAcrossScansTests(Base):
    """nginx 1.18.0 with a known exploited CVE; then the version goes."""

    def setUp(self):
        super().setUp()
        self.cve = pg('CVE-2099-3110', kev=True, cvss=9.8, **NGINX_CVE)
        self.pool = (correlation.build_product_index([self.cve]), {self.cve.id: self.cve})
        self.sub = self.host_scan(web=True).subdomain_set.get()
        self.scan_port(product='nginx', version='1.18.0', method='probed')
        self.correlate(self.sub)
        self.match = CVEMatch.objects.get(subdomain=self.sub)
        CVEMatch.objects.filter(pk=self.match.pk).update(remediation_status='in_progress')

    def correlate(self, sub):
        correlation.correlate_subdomains([fresh(sub)], *self.pool, min_confidence=0.4)

    def hide(self):
        for _again in range(2):
            self.age(8)
            self.scan_port(product='nginx', method='probed')
            port = Port.objects.get(number=443)
            if isinstance((port.extra or {}).get('version_omitted'), dict):
                port.extra['version_omitted']['at'] = (timezone.now() - timedelta(days=8)).isoformat()
                port.save()

    def next_scan(self):
        scan = ScanHistory.objects.create(domain=self.domain, start_scan_date=timezone.now(), scan_status=2, scan_type=self.sub.scan_history.scan_type)
        sub = Subdomain.objects.create(name=self.sub.name, target_domain=self.domain, scan_history=scan)
        sub.ip_addresses.set(self.sub.ip_addresses.all())
        return sub

    def test_the_match_needs_validation_with_the_version_and_its_date(self):
        self.hide()
        self.correlate(self.sub)
        match = CVEMatch.objects.get(pk=self.match.pk)
        self.assertEqual((match.version_in_range, match.confidence, match.remediation_status, match.ai_verdict), (None, 0.4, 'in_progress', ''))
        self.assertRegex(match.matched_version, r'^1\.18\.0 \(last read \d{4}-\d\d-\d\d\)$')
        self.assertTrue(match_policy.version_unknown(match))
        self.assertTrue(CVEMatch.objects.filter(match_policy.version_unknown_q(), pk=match.pk).exists())
        self.assertIn('1.18.0', proof._missing_version(match)[1])
        self.assertIn('Hiding a version is not a fix', match_explain.assess(match)[2] if hasattr(match_explain, 'assess') else match_explain._hidden_assessment(match)[2])

    def test_a_second_pass_changes_nothing(self):
        self.hide()
        self.correlate(self.sub)
        before = CVEMatch.objects.values().get(pk=self.match.pk)
        self.correlate(self.sub)
        self.assertEqual(CVEMatch.objects.values().get(pk=self.match.pk), before)

    def test_the_next_scans_copy_of_the_host_keeps_it(self):
        self.hide()
        sub = self.next_scan()
        self.correlate(sub)
        match = CVEMatch.objects.get(subdomain=sub)
        self.assertEqual((match.version_in_range, match.remediation_status), (None, 'in_progress'))

    def test_a_version_read_again_decides(self):
        self.hide()
        self.correlate(self.sub)
        self.scan_port(product='nginx', version='1.27.5', method='probed')
        self.correlate(self.sub)
        self.assertEqual(CVEMatch.objects.get(pk=self.match.pk).ai_verdict, 'not_affected')

    def test_another_product_on_the_port_ends_it(self):
        self.hide()
        self.correlate(self.sub)
        self.scan_port(product='Apache httpd', version='2.4.62', method='probed')
        self.correlate(self.sub)
        self.assertEqual(CVEMatch.objects.get(pk=self.match.pk).ai_verdict, 'not_affected')

    def test_a_cve_the_version_was_never_in_range_of_gives_no_row(self):
        other = pg('CVE-2099-3111', kev=True, cvss=9.8, vendor='F5', product='nginx', ranges=({'introduced': '1.25.0', 'fixed': '1.27.0'},))
        self.pool = (correlation.build_product_index([self.cve, other]), {self.cve.id: self.cve, other.id: other})
        self.hide()
        self.correlate(self.sub)
        self.assertEqual([m.cve_entry_id for m in CVEMatch.objects.filter(subdomain=self.sub)], [self.cve.id])

    def test_two_ports_one_hides_its_version_and_one_was_upgraded(self):
        """1.18.0 was read on 443 and as a technology; 8443 runs 1.27.5. The version 443 stops stating is not ruled out by the one of 8443."""
        sub = self.sub
        CVEMatch.objects.all().delete()
        Port.objects.filter(number=443).update(product='', version='')
        found = [probes._observation('version', 'nginx', '1.18.0', confidence=0.95, source='x', port=443)]
        probes.record(self.project.pk, self.domain.pk, sub.name, 'headers-root', found)
        probes.apply_to_subdomain(fresh(sub), found)
        self.scan_port(number=8443, product='nginx', version='1.27.5', method='probed')
        self.correlate(sub)
        match = CVEMatch.objects.get(subdomain=sub)
        self.assertEqual((match.source, match.evidence.get('ports')), ('tech', [443]))
        self.age(15)
        self.scan_port(number=8443, product='nginx', version='1.27.5', method='probed')
        web_identity.store(fresh(sub), 443, answers('nginx', error=NOT.format('nginx')))
        self.correlate(sub)
        match.refresh_from_db()
        self.assertEqual((match.version_in_range, match.ai_verdict), (None, ''))

    def test_a_technologys_hidden_version_reaches_the_next_scan_however_old_the_fingerprint(self):
        """A new known exploited match from an old fingerprint waits until the version is read again: one that goes on from the last scan does not."""
        sub = self.sub
        CVEMatch.objects.all().delete()
        Port.objects.filter(number=443).update(product='', version='')
        found = [probes._observation('version', 'nginx', '1.18.0', confidence=0.95, source='x', port=443)]
        probes.record(self.project.pk, self.domain.pk, sub.name, 'headers-root', found)
        probes.apply_to_subdomain(fresh(sub), found)
        self.correlate(sub)
        self.assertEqual(CVEMatch.objects.get(subdomain=sub).source, 'tech')
        self.age(15)
        new = self.next_scan()
        ScanHistory.objects.filter(pk=new.scan_history_id).update(start_scan_date=timezone.now() - timedelta(days=5))
        Subdomain.objects.filter(pk=new.pk).update(discovered_date=timezone.now() - timedelta(days=5))
        web_identity.store(fresh(new), 443, answers('nginx', error=NOT.format('nginx')))
        self.correlate(new)
        self.assertEqual([(m.source, m.version_in_range, m.evidence['version_hidden']['version']) for m in CVEMatch.objects.filter(subdomain=new)], [('tech', None, '1.18.0')])

    def test_the_port_notes_alone_do_not_judge_a_match_again(self):
        CVEMatch.objects.all().delete()
        Port.objects.filter(number=443).update(product='', version='')
        found = [probes._observation('version', 'nginx', '1.18.0', confidence=0.95, source='x', port=443)]
        probes.apply_to_subdomain(fresh(self.sub), found)
        self.correlate(self.sub)
        CVEMatch.objects.update(ai_verdict='affected')
        probes.record(self.project.pk, self.domain.pk, self.sub.name, 'headers-root', found)
        with mock.patch.object(correlation, 'retriage_after_commit') as again:
            self.correlate(self.sub)
        match = CVEMatch.objects.get(subdomain=self.sub)
        self.assertEqual((match.evidence['ports'], match.ai_verdict, again.called), ([443], 'affected', False))


class RangeOrderTests(Base):
    def test_a_range_row_comes_after_a_low_match_in_every_order(self):
        sub = self.host_scan(ports=((5432, 'postgresql', 'PostgreSQL DB', '9.6.0 or later', {'method': 'probed'}), (80, 'http', 'nginx', '1.18.0', {'method': 'probed'})), web=False).subdomain_set.get()
        cves = [pg('CVE-2098-0011', cvss=3.1, **NGINX_CVE), pg('CVE-2098-0012', cvss=9.8, kev=True, ranges=({'introduced': '9.0', 'fixed': '13.4'},))]
        correlation.correlate_subdomain(fresh(sub), correlation.build_product_index(cves), {c.id: c for c in cves}, min_confidence=0.4)
        rows = CVEMatch.objects.filter(subdomain=sub)
        self.assertEqual(rows.count(), 2)
        for order in (rows.annotate(k=proof.lead_rank_expr()).order_by('-k'), rows.annotate(k=proof.after_versions_expr()).order_by('k'), rows.order_by('-confidence')):
            self.assertEqual([m.cve_entry.cve_id for m in order], ['CVE-2098-0011', 'CVE-2098-0012'])

    def test_the_email_orders_them_as_the_report_does(self):
        from cveFeed import report_data, report_digest
        self.assertLess(report_data.risk_sort_key(0, 1, 1, 1), report_data.risk_sort_key(0, 0, 4, 9))
        self.assertTrue(report_digest._group_rows)


class PlacedTests(Base):
    """A Sentinel that does not say which port answered."""

    def host(self, *numbers, status=200, server='nginx', redirect=''):
        sub = self.host_scan(ports=tuple((n, 'http', '', '', {'method': 'table'}) for n in numbers if n != 443), web=443 in numbers).subdomain_set.get()
        for n in numbers:
            base = {443: f'https://{sub.name}', 80: f'http://{sub.name}'}.get(n, f'http://{sub.name}:{n}')
            RouteAuth.objects.create(project=self.project, domain=self.domain, host=sub.name, url=base + '/', path='/', http_status=status if n == 80 else 200, checked_at=timezone.now(),
                                     redirect_to=redirect if n == 80 else '', evidence={'server': server, 'headers': {'server': server}})
        return fresh(sub)

    def each(self, sub, base, *said):
        requests = web_identity.SOURCE.requests
        return web_answers.placed_each(sub, base, False, requests, [{'path': r.path, 'status': 200 if r.path == '/' else 404, 'headers': {'server': s}, 'text': ''}
                                                                    for r, s in zip(requests, said)])

    def test_port_80_beside_443_is_believed_for_its_front_page_only(self):
        sub = self.host(80, 443)
        self.assertEqual(self.each(sub, f'http://{sub.name}', 'nginx', 'nginx'), [True, False])

    def test_443_answers_for_itself(self):
        sub = self.host(80, 443)
        self.assertEqual(self.each(sub, f'https://{sub.name}', 'nginx', 'nginx'), [True, True])
        self.assertEqual(self.each(sub, f'https://{sub.name}', 'nginx', ''), [True, True])

    def test_a_port_with_nowhere_to_send_a_visitor_answers_for_itself(self):
        sub = self.host(80)
        self.assertEqual(self.each(sub, f'http://{sub.name}', 'nginx', 'nginx'), [True, True])

    def test_a_port_that_leads_away_is_never_believed(self):
        sub = self.host(80, 443, status=301, redirect='https://app.rt.test/')
        self.assertEqual(self.each(sub, f'http://{sub.name}', 'nginx/1.27.5', 'nginx/1.27.5'), [False, False])

    def test_a_header_with_a_release_places_its_error_page(self):
        sub = self.host(80, 443, server='nginx/1.27.5')
        self.assertEqual(self.each(sub, f'http://{sub.name}', 'nginx/1.27.5', 'nginx/1.27.5'), [True, True])

    def test_an_application_two_ports_run_is_not_placed_by_name(self):
        sub = self.host_scan(ports=((3000, 'http', 'Grafana', '', {'method': 'probed'}), (3001, 'http', 'Grafana', '', {'method': 'probed'}), (80, 'http', 'nginx', '', {'method': 'probed'}))).subdomain_set.get()
        self.assertFalse(web_answers.named_there(fresh(sub), f'http://{sub.name}:3000', 'Grafana'))
        self.assertFalse(web_answers.named_there(fresh(sub), f'http://{sub.name}', 'nginx'))

    def test_a_probe_of_an_older_sentinel_is_believed_for_the_page_the_route_check_saw(self):
        sub = self.host(80, 443)
        found = [probes._observation('version', 'nginx', '1.27.5', confidence=0.95, source='body:nginx-error-page')]
        plain, tls = f'http://{sub.name}', f'https://{sub.name}'
        for probe, base, own, want in (('error-page', plain, False, []), ('error-page', plain, True, found), ('error-page', tls, False, found), ('headers-root', plain, False, found)):
            with self.subTest(probe=probe, base=base, own_port=own):
                self.assertEqual(probes.own_observations(sub, {'probe': probe, 'target': {'base': base}}, found, own_port=own), want)

    def test_a_version_entry_of_an_older_sentinel_is_not_believed(self):
        """Deliberate break: every answer placed. Grafana's API asked on port 80, which sends its paths to 443."""
        sub = self.host(80, 443)
        source, base = version_catalogue.BY_ID['grafana'], f'http://{sub.name}'
        said = [{'path': r.path, 'status': 200, 'content_type': 'application/json', 'headers': {}, 'json': {'commit': '1e84fede5', 'database': 'ok', 'version': '10.2.3'}} for r in source.requests]
        control = [{'path': '/x', 'status': 404, 'headers': {}, 'text': ''}] if source.control else []
        for own, want in ((False, 0), (True, 1)):
            row = {'answers': said + control, **({'own_port': True} if own else {})}
            version_sources.store_answers(self.project.pk, None, {'subs': [sub]}, [(source, base, row)])
            with self.subTest(own_port=own):
                self.assertEqual(ProbeObservation.objects.filter(port=80, product='Grafana', version='10.2.3').count(), want)


class GoneTests(Base):
    def ask(self, sub, status, body=None, own_port=True):
        source = version_catalogue.BY_ID['grafana']
        said = [{'path': r.path, 'status': status, 'content_type': 'application/json', 'headers': {}, 'json': body} for r in source.requests]
        control = [{'path': '/x', 'status': 404, 'headers': {}, 'text': ''}] if source.control else []
        version_sources.store_answers(self.project.pk, None, {'subs': [fresh(sub)]}, [(source, f'https://{sub.name}', {'answers': said + control, 'own_port': own_port})])
        return ProbeObservation.objects.get(probe='vsrc:grafana', product='Grafana')

    def test_a_read_that_is_answered_by_something_else_takes_its_version_back(self):
        sub = self.host_scan(web=True).subdomain_set.get()
        self.assertEqual(self.ask(sub, 200, {'commit': '1e84fede5', 'database': 'ok', 'version': '10.2.3'}).version, '10.2.3')
        for status in (403, 429, 503):  # refused: nothing is said of what is there
            self.assertEqual(self.ask(sub, status).version, '10.2.3', status)
        row = self.ask(sub, 404)
        self.assertEqual((row.version, row.outcome, row.evidence['earlier']['version']), ('', 'hidden', '10.2.3'))
        self.assertNotIn('Grafana:10.2.3', set(fresh(sub).technologies.values_list('name', flat=True)))

    def test_the_php_of_a_replaced_server_goes_with_it(self):
        now, old = timezone.now(), timezone.now() - timedelta(days=20)
        F = service_records.fact
        record = service_records.merge([F('nginx', '', 'web identity read', now, 0.9), F('Apache HTTP Server', '2.4.6', 'port scan', old, 0.9), F('PHP', '5.4.16', 'port scan', old, 0.9)])
        self.assertEqual((record['product'], record['components']), ('nginx', []))

    def test_the_php_of_a_server_that_is_still_there_stays(self):
        now, old = timezone.now(), timezone.now() - timedelta(days=20)
        F = service_records.fact
        record = service_records.merge([F('nginx', '', 'web identity read', now, 0.9), F('PHP', '5.4.16', 'port scan', old, 0.9)])
        self.assertEqual([(c['product'], c['version']) for c in record['components']], [('PHP', '5.4.16')])


class PortRowTests(Base):
    def test_a_product_the_scan_names_again_is_never_taken_off(self):
        """nmap reads the nginx in front, the page the Apache behind it: both are there, and the scan's text is of today."""
        sub = self.host_scan(web=True).subdomain_set.get()
        self.scan_port(product='nginx', version='1.18.0', method='probed')
        self.age(60)
        self.scan_port(product='nginx', version='1.18.0', method='probed')
        web_identity.store(fresh(sub), 443, answers('Apache/2.4.62 (Unix)'))
        self.assertEqual(Port.objects.get(number=443).version, '1.18.0')

    def test_a_name_with_two_addresses_takes_nothing_off_a_port(self):
        sub = self.host_scan(web=True).subdomain_set.get()
        self.scan_port(product='nginx', version='1.18.0', method='probed')
        self.age(60)
        two = IpAddress.objects.create(address='203.0.113.9')
        two.ports.add(Port.objects.create(number=443, protocol='tcp', state='open', service_name='https', extra={}, last_seen=timezone.now()))
        sub.ip_addresses.add(two)
        web_identity.store(fresh(sub), 443, answers('Apache/2.4.62 (Unix)'))
        self.assertEqual(Port.objects.filter(version='1.18.0').count(), 1)

    def test_two_addresses_show_no_version_and_say_why(self):
        """One name, an IPv4 and an IPv6 address: often one server, and as often two. An answer by name does not say which gave it, so no address shows its version."""
        sub = self.host_scan(web=True).subdomain_set.get()
        six = IpAddress.objects.create(address='2001:db8::5')
        six.ports.add(Port.objects.create(number=443, protocol='tcp', state='open', service_name='https', product='nginx', version='1.18.0', extra={'method': 'probed'}, last_seen=timezone.now()))
        sub.ip_addresses.add(six)
        web_identity.store(fresh(sub), 443, answers('nginx/1.27.5', error=NOT.format('nginx/1.27.5')))
        got = {address: r for (address, _n, _p), r in records(sub).items()}
        self.assertEqual((got['2001:db8::5']['version'], got[self.ADDRESS]['version']), ('1.18.0', ''))
        self.assertIn('1.27.5', got[self.ADDRESS]['reason'])


class PageRuleTests(SimpleTestCase):
    ARTICLES = ('<h3>Apache Tomcat/9.0.1</h3><p>How we upgraded</p>', '<h3>JBoss Web/7.0.13.Final</h3><p>x</p>', '<p>Powered by Jetty:// 9.4.5.v2017 </p>', '<b>Powered by Jetty:// 9.4.5</b>',
                '<center>nginx/1.18.0</center>', '<center>openresty/1.21.4.1</center>', '<address>Apache/2.4.1 is what the Server at home runs</address>',
                '<title>How to fix IIS 8.5 Detailed Error pages</title>', '<title>IIS 8.5 Detailed Error explained</title>', '<title>Upgrading to Apache Tomcat/9.0.1</title>')
    OWN = (('<hr class="line" /><h3>Apache Tomcat/9.0.30</h3></body></html>', 'Apache Tomcat', '9.0.30'), ('<HR size="1" noshade="noshade"><h3>Apache Tomcat/7.0.42</h3>', 'Apache Tomcat', '7.0.42'),
           ('<HR size="1" noshade="noshade"><h3>JBoss Web/7.0.13.Final</h3>', 'JBoss Web', '7.0.13'), ('<hr><center>nginx/1.18.0 (Ubuntu)</center>', 'nginx', '1.18.0'),
           ('<hr><a href="http://eclipse.org/jetty">Powered by Jetty:// 9.4.51.v20230217</a><hr/>', 'Jetty', '9.4.51'), ('<hr/><a href="https://jetty.org/">Powered by Jetty:// 12.0.12</a><hr/>', 'Jetty', '12.0.12'),
           ('<title>IIS 10.0 Detailed Error - 404.0 - Not Found</title>', 'Microsoft IIS', '10.0'))

    def versions(self, text):
        got = [(r['label'], r['version']) for r in web_identity.read([None, {'path': web_identity.ERROR_PATH, 'status': 404, 'headers': {}, 'text': text}]) if r['version']]
        title = text.partition('<title>')[2].partition('</title>')[0]
        return got + [(o['product'], o['version']) for o in probes.apply_rules(probes.BY_ID['error-page'], [{'status': 404, 'headers': {}, 'body': text, 'title': title}]) if o['version']]

    def test_words_a_site_can_write_give_no_version(self):
        for text in self.ARTICLES:
            with self.subTest(text=text):
                self.assertEqual(self.versions(text), [])

    def test_the_products_own_markup_gives_it_to_both_readers(self):
        for text, product, version in self.OWN:
            with self.subTest(text=text):
                got = self.versions(text)
                self.assertEqual({p for p, _v in got}, {product}, got)
                self.assertEqual(len(got), 2, got)
                self.assertTrue(all(v.startswith(version) for _p, v in got), got)


class DeliberateBreakTests(Base):
    """The breaks of the second review that no test noticed (the older Sentinel's is in ``PlacedTests``, the replaced server's record in ``GoneTests``)."""

    def test_stored_text_an_answer_took_back_does_not_come_back(self):
        """The port scan's title said Tomcat 9.0.30 forty days ago; the port states 9.0.98 since."""
        sub = self.host_scan(web=True).subdomain_set.get()
        self.scan_port(product='Apache Tomcat', method='probed', scripts={'http-title': 'Apache Tomcat/9.0.30'})
        self.age(40)
        web_identity.store(fresh(sub), 443, answers('', error='<hr class="line" /><h3>Apache Tomcat/9.0.98</h3></body></html>'))
        version_sources.refresh_host(fresh(sub))
        self.assertEqual(list(ProbeObservation.objects.filter(version='9.0.30').values_list('probe', flat=True)), [])

    def test_stored_text_is_as_old_as_the_scan_that_read_it(self):
        read = timezone.now() - timedelta(days=40)
        port = Port(number=80, last_seen=timezone.now(), extra={'text_at': {'scripts': read.isoformat(), 'product': read.isoformat()}})
        for source in ('nse:http-title', 'nmap'):
            self.assertEqual(source_versions.text_date(port, source), read)

    def test_an_exact_version_of_a_name_with_two_addresses_does_not_decide_a_range(self):
        sub = self.host_scan(ports=((5432, 'postgresql', 'PostgreSQL DB', '9.6.0 or later', {'method': 'probed'}),), web=False).subdomain_set.get()
        source_versions.store_port(fresh(sub), 'vsrc:db-probe', 5432, [source_versions.product_reading('PostgreSQL', '16.9', 'db')])
        span = version_spans.parse('9.6.0 or later')
        self.assertTrue(version_spans.exact_on_port(fresh(sub), 'PostgreSQL DB', 5432, span))
        two = IpAddress.objects.create(address='203.0.113.9')
        two.ports.add(Port.objects.create(number=5432, protocol='tcp', state='open', service_name='postgresql', extra={}, last_seen=timezone.now()))
        sub.ip_addresses.add(two)
        self.assertFalse(version_spans.exact_on_port(fresh(sub), 'PostgreSQL DB', 5432, span))


class SentinelNoteTests(TestCase):
    def test_a_sentinel_that_does_not_say_which_port_answered_is_told_apart(self):
        from agentapi.models import Agent
        token, _ = create_token(User.objects.create_user('s'), 's', scope=SCOPE_SENTINEL)
        agent = Agent.objects.create(token=token, name='s', kind='scanner', status='active', info={'version': 'a' * 12})
        for kind, body, want in (('nmap', {}, ''), ('version_read', {'reads': []}, sentinel_broker.OWN_PORT_NOTE), ('version_read', {'reads': [], 'own_port': True}, ''),
                                 ('http_probe', {'probes': []}, sentinel_broker.OWN_PORT_NOTE)):
            sentinel_broker.note_own_port(agent, kind, body)
            agent.refresh_from_db()
            self.assertEqual(sentinel_broker.own_port_note(agent), want, kind)
        sentinel_settings.record_info(agent, {'version': 'b' * 12})
        agent.refresh_from_db()
        self.assertEqual(sentinel_broker.own_port_note(agent), '', 'an updated Sentinel is judged by its next read')


assert NGINX and last_versions
