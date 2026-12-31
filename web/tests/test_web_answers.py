"""The second round of the version reads: every web port asked whatever the scan's limits, one answer shared by every check that wants the page, the host's web
server field, the products and versions in stored script output, and a version that is only a range."""
from datetime import timedelta
from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import (check_coverage, correlation, ledger, probes, service_signatures, source_versions, version_sources, version_spans, web_answers,
                     web_identity, work_planner)
from cveFeed.models import CVEEntry, ProbeObservation, RouteAuth, ServiceRun
from startScan.models import IpAddress, Port, ScanHistory, Subdomain
from tests import service_lab
from tests.fake_scanner import FakeScanner
from tests.test_service_inventory import Lab
from tests.test_version_sources import VersionFixture, by_path, responder

NGINX_404 = '<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.24.0</center></body></html>'


def answer(text='', status=200, **headers):
    return {'status': status, 'content_type': 'text/html', 'headers': {k.replace('_', '-'): v for k, v in headers.items()}, 'text': text}


class ScaleTests(VersionFixture, TestCase):
    def hosts(self, count, ports=(80, 443, 8443)):
        scan = self.host_scan(web=False)
        for i in range(count):
            sub = Subdomain.objects.create(name=f'h{i}.rt.test', target_domain=self.domain, scan_history=scan)
            ip = IpAddress.objects.create(address=f'192.0.2.{i + 1}')
            sub.ip_addresses.add(ip)
            for number in ports:
                ip.ports.add(Port.objects.create(number=number, protocol='tcp', state='open', service_name='https' if number != 80 else 'http', extra={}))
        return scan

    def identity_reads(self):
        return [(e['host'], e['base']) for t in self.vtasks for e in t['target']['reads'] if '|web-identity|' in e['id']]

    def test_every_web_port_of_every_host_is_asked_in_one_scan_and_in_full_tasks(self):
        scan = self.hosts(130)  # over twice the hosts a scan sends the products' entries of
        # the fake scanner's one second budgets are shorter than storing a full task takes here: what a server gives
        with mock.patch.dict('os.environ', {'CVENGINE_SENTINEL_DISPATCH_TIMEOUT': '600', 'CVENGINE_SENTINEL_CLAIM_TIMEOUT': '600'}), self.sentinel({'/': answer(server='nginx')}):
            result = version_sources.run_for_scan(scan.id)
        asked = self.identity_reads()
        self.assertEqual((len(asked), len(set(asked))), (390, 390))
        self.assertEqual(result['asked'], 130)
        self.assertEqual([len(t['target']['reads']) for t in self.vtasks][:4], [100, 100, 100, 90])
        self.assertEqual(ServiceRun.objects.filter(service=web_identity.SERVICE, status='done').count(), 390)

    def test_a_port_found_after_the_hosts_weekly_read_is_asked_alone(self):
        scan = self.hosts(1, ports=(443,))
        with self.sentinel({'/': answer(server='nginx')}):
            version_sources.run_for_scan(scan.id)
            self.vtasks.clear()
            IpAddress.objects.get(address='192.0.2.1').ports.add(Port.objects.create(number=8443, protocol='tcp', state='open', service_name='https', extra={}))
            version_sources.run_for_scan(scan.id)
        self.assertEqual(self.identity_reads(), [('h0.rt.test', 'https://h0.rt.test:8443')])

    def test_the_planner_sees_a_port_with_no_read_on_a_host_whose_own_read_is_fresh(self):
        scan = self.hosts(1, ports=(443, 8443))
        ledger.record(version_sources.SERVICE, ['h0.rt.test'], self.project.pk, scan)
        ledger.record(web_identity.SERVICE, ['h0.rt.test|https://h0.rt.test'], self.project.pk, scan)
        sub = Subdomain.objects.select_related('target_domain').prefetch_related('technologies', 'ip_addresses__ports').get(name='h0.rt.test')
        ev = check_coverage.load([(sub, [], self.project.pk)])
        with mock.patch('targetApp.target_types.is_scannable_ip', return_value=True):
            check = next(c for c in check_coverage.coverage(ev.facts[sub.id], ev, rich=True)['checks'] if c['id'] == 'version-sources')
        self.assertEqual((check['state'], [(u['unit'], u['state']) for u in check['units']]),
                         ('due', [('https://h0.rt.test:8443', 'due'), ('https://h0.rt.test', 'done')]))
        spec = work_planner.specs()['version_read']
        for unit, ready in (({'u': 'h0.rt.test', 's': [0], 'w': 1}, 1), ({'u': 'h0.rt.test', 's': [0]}, 0)):
            entry = {'slug': 'x', 'kinds': {'version_read': {'units': [unit]}}}
            self.assertEqual(len(work_planner._ready_units(spec, self.project, entry, set(), 10, {'reasons': {}})), ready)

    def test_a_silent_port_is_asked_again_after_a_day_and_then_weekly(self):
        scan = self.hosts(1, ports=(443,))
        asset = ['h0.rt.test|https://h0.rt.test']
        silent = by_path({}, {'status': 0, 'error': 'TimeoutError'})
        with FakeScanner(kinds=['version_read'], responders={'version_read': responder(self.vtasks, silent)}):
            version_sources.run_for_scan(scan.id)
            self.assertTrue(ledger.fresh(web_identity.FAILED_SERVICE, asset, self.project.pk))
            self.assertFalse(ledger.fresh(web_identity.SERVICE, asset, self.project.pk))
            version_sources.run_for_scan(scan.id)
            self.assertEqual(len(self.identity_reads()), 1)  # not twice in a day
            ServiceRun.objects.filter(service=web_identity.FAILED_SERVICE).update(finished_at=timezone.now() - timedelta(hours=25))
            version_sources.run_for_scan(scan.id)
        self.assertEqual(len(self.identity_reads()), 2)
        self.assertTrue(ledger.fresh(web_identity.SERVICE, asset, self.project.pk))


class SharedAnswerTests(Lab):
    services = (service_lab.svc('one', 443, service_lab.http('nginx', tls=True), (service_lab.STATED, 'nginx', '1.24.0'), service_lab.web(
        service_lab.page('<title>x</title>', server='nginx'), service_lab.page(NGINX_404, 404, server='nginx'))),)

    def setUp(self):
        self.sub = Subdomain.objects.select_related('target_domain', 'scan_history').get(name='one.example.com')

    def test_the_error_page_is_asked_once_a_day_whoever_wants_it(self):
        asked, scan = [], self.sub.scan_history
        ProbeObservation.objects.all().delete()
        ServiceRun.objects.all().delete()
        with service_lab.using(self.services):
            service_lab.run(scan, passes=1, asked=asked)  # the route check, the probes and the version reads, as a scan runs them
        self.assertEqual([u for u in asked if u.endswith(web_identity.ERROR_PATH)], ['https://one.example.com' + web_identity.ERROR_PATH])
        row = ProbeObservation.objects.get(host='one.example.com', probe='error-page', product='nginx', kind='version')
        self.assertEqual((row.version, row.port), ('1.24.0', 443))  # the probe's own rules read the answer the identity read got
        self.assertTrue(ledger.fresh(probes.SERVICE, ['one.example.com|error-page|https://one.example.com'], scan.domain.project_id))
        entry = {'probe': 'error-page', 'target': {'base': 'https://one.example.com'}}
        found = probes.run_one(scan.domain.project_id, scan.domain_id, self.sub, entry)  # a validation the same day: no scanner is up, so none is asked
        self.assertIn('1.24.0', [o['version'] for o in found])

    def test_the_web_server_field_is_filled_and_filled_again_on_a_new_row(self):
        self.sub.refresh_from_db()
        self.assertEqual(self.sub.webserver, 'nginx')
        rescan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2, tasks=[], results_dir='y')
        again = Subdomain.objects.create(name='one.example.com', target_domain=self.sub.target_domain, scan_history=rescan)
        again.ip_addresses.set(self.sub.ip_addresses.all())
        self.assertEqual(web_answers.fill_webserver([again]), 1)
        self.assertEqual(Subdomain.objects.get(pk=again.pk).webserver, 'nginx')
        again.webserver = 'set by the discovery'
        self.assertEqual(web_answers.fill_webserver([again]), 0)

    def test_a_port_the_probe_asked_itself_today_waits(self):
        base = 'https://one.example.com'
        ServiceRun.objects.all().delete()
        ledger.record(probes.SERVICE, [f'one.example.com|error-page|{base}'], self.sub.target_domain.project_id)
        sub = Subdomain.objects.select_related('target_domain').get(pk=self.sub.pk)
        found = {'one.example.com': {'subs': [sub], 'reads': [], 'identity': [(web_identity.SOURCE, base)]}}
        self.assertEqual(version_sources.identity_due(sub.target_domain.project_id, found), {})
        ServiceRun.objects.update(finished_at=timezone.now() - timedelta(hours=25))
        found['one.example.com']['subs'] = [Subdomain.objects.select_related('target_domain').get(pk=self.sub.pk)]
        self.assertEqual(list(version_sources.identity_due(sub.target_domain.project_id, found)), ['one.example.com'])


class SignatureTests(SimpleTestCase):
    def names(self, readings):
        return [(r['label'], r['version']) for r in readings]

    def test_titles_name_the_product_only_in_its_own_words(self):
        read = lambda title: self.names(service_signatures.title_readings(title, 't'))  # noqa: E731
        self.assertEqual(read('Apache Tomcat/11.0.25'), [('Apache Tomcat', '11.0.25')])
        self.assertEqual(read('IIS Windows Server'), [('Microsoft IIS', '')])
        self.assertEqual(read('JFrog'), [('Artifactory', '')])
        for other in ('Learn Apache Tomcat/11.0.25 today', 'Grafana dashboards for sale', 'Welcome to Example Tomcat Rescue', 'nginx', '', 'Vault of Records'):
            self.assertEqual(read(other), [], other)

    def test_a_protocol_number_is_no_version(self):
        for text in ('RFB 003.008', '@RSYNCD: 31.0 sha512', 'SSH-2.0-Cisco-1.25'):
            self.assertFalse([r for r in service_signatures.greeting_readings(text, 't') if r['version']], text)
        self.assertEqual(correlation.stated_version('Cisco SSH', '1.25'), '')

    def test_an_etag_names_its_server_and_never_a_version(self):
        read = lambda **h: self.names(service_signatures.etag_readings({k.replace('_', '-'): v for k, v in h.items()}, 't'))  # noqa: E731
        when = 'Wed, 13 Mar 2024 15:09:24 GMT'  # 0x65f1c1a4
        self.assertEqual(read(etag='"65f1c1a4-267"', last_modified=when), [('nginx', '')])
        self.assertEqual(read(etag='"65f1c1a5-267"', last_modified=when), [])  # the tag's time is not the file's: not nginx's shape
        self.assertEqual(read(etag='"65f1c1a4-267"'), [])
        self.assertEqual(read(etag='"2aa6-5e8f1b2c3d4e5"'), [('Apache HTTP Server', '')])
        self.assertEqual(read(etag='"0123456789abcdef:0"'), [('Microsoft IIS', '')])
        self.assertEqual(read(etag='"65f1c1a4-267"', last_modified=when, server='cloudflare'), [])

    def test_a_script_text_stripped_by_the_scanner_keeps_its_fields(self):
        stripped = 'Server version: VMware ESXi 7.0.3\n  Build: 21930508\n  Locale version: INTL 000'
        self.assertEqual([r['version'] for r in source_versions.vmware_readings(stripped)], ['7.0.3-21930508'])
        self.assertEqual([r['version'] for r in source_versions.vmware_readings('\n  ' + stripped)], ['7.0.3-21930508'])


class SpanTests(SimpleTestCase):
    def verdict(self, text, *ranges, **more):
        return version_spans.verdict(version_spans.parse(text), {'ranges': [{'type': 'SEMVER', **r} for r in ranges], **more})[0]

    def test_what_is_a_range(self):
        for text, first, end, last in (('9.6.0 or later', (9, 6, 0), None, None), ('2.0.7 or earlier', (0,), (2, 0, 8), (2, 0, 7)),
                                       ('8.3.0 - 8.3.7', (8, 3, 0), (8, 3, 8), (8, 3, 7)), ('3.X - 4.X', (3,), (5,), None), ('2.4.x', (2, 4), (2, 5), None)):
            span = version_spans.parse(text)
            self.assertEqual((tuple(span), span.end, span.last, span.text), (first, end, last, text))
        for text in ('9.6.0', '', '8.3.7 - 8.3.0', '8.9p1 or later than that', '2.4.x86', '5.5.5-10.6.18'):
            self.assertIsNone(version_spans.parse(text), text)

    def test_in_only_when_all_of_it_is_out_only_when_none_is(self):
        self.assertIs(self.verdict('8.3.0 - 8.3.7', {'introduced': '8.3.0', 'fixed': '8.3.8'}), True)
        self.assertIs(self.verdict('8.3.0 - 8.3.7', {'introduced': '8.0', 'lastAffected': '8.3.7'}), True)
        self.assertIsNone(self.verdict('8.3.0 - 8.3.7', {'introduced': '8.3.0', 'fixed': '8.3.7'}))
        self.assertIs(self.verdict('8.3.0 - 8.3.7', {'introduced': '8.3.8', 'fixed': '8.4'}), False)
        self.assertIs(self.verdict('8.3.0 - 8.3.7', {'introduced': '8.2', 'fixed': '8.3.0'}), False)
        self.assertIs(self.verdict('2.4.x', {'introduced': '2.4.0', 'fixed': '2.5'}), True)
        self.assertIsNone(self.verdict('2.4.x', {'introduced': '2.4.49', 'lastAffected': '2.4.49'}))
        self.assertIsNone(self.verdict('2.4.x', {'introduced': '2.4', 'lastAffected': '2.4'}))  # 2.4 alone is not all of 2.4.x
        self.assertIs(self.verdict('2.4.x', {'introduced': '2.2.0', 'fixed': '2.2.35'}), False)
        self.assertIsNone(self.verdict('9.6.0 or later', {'introduced': '9.6', 'fixed': '9.6.24'}, {'introduced': '10', 'fixed': '10.19'}))
        self.assertIs(self.verdict('9.6.0 or later', {'introduced': '9.0', 'fixed': '9.5.2'}), False)
        self.assertIs(self.verdict('9.6.0 or later', {'introduced': '9.0'}), True)

    def test_a_doubt_is_never_an_answer(self):
        self.assertIsNone(self.verdict('9.6.0 or later'))
        self.assertIsNone(self.verdict('2.4.x', {'type': 'GIT', 'introduced': 'abc', 'fixed': 'def'}))
        self.assertIsNone(self.verdict('2.4.x', {'introduced': 'unspecified'}))
        self.assertIsNone(self.verdict('2.4.x', {'introduced': '3.0', 'fixed': '3.1'}, builds=['2.4.1-7']))
        self.assertIsNone(self.verdict('2.0 - 3.5', {'introduced': '1.0', 'fixed': '4.0'}, {'introduced': '2.1', 'fixed': '2.1.9'}))  # a fix inside the span


class SpanMatchTests(VersionFixture, TestCase):
    def cve(self, name, kev=False, cvss=5.0, **rng):
        return CVEEntry.objects.create(cve_id=name, title=name, kev=kev, cvss=cvss, affected=[
            {'vendor': 'PostgreSQL', 'product': 'PostgreSQL', 'ranges': [{'type': 'SEMVER', **rng}]}])

    def test_a_ports_range_is_matched_as_a_range(self):
        scan = self.host_scan(ports=((5432, 'postgresql', 'PostgreSQL DB', '9.6.0 or later'),), web=False)
        self.cve('CVE-2099-0001', introduced='9.0')                          # every release from 9.0, no fix: all of it
        self.cve('CVE-2099-0002', kev=True, introduced='9.0', fixed='9.5.2')  # none of it
        self.cve('CVE-2099-0003', kev=True, introduced='9.0', fixed='13.4')   # part of it: the exact version decides
        self.cve('CVE-2099-0004', introduced='9.0', fixed='13.4')             # part of it, and neither exploited nor critical: kept the same way
        cves = list(CVEEntry.objects.filter(cve_id__startswith='CVE-2099-'))
        index, by_id = correlation.build_product_index(cves), {c.id: c for c in cves}
        leads = {}
        rows = correlation.collect_subdomain_matches(scan.subdomain_set.get(), index, by_id, leads=leads)
        got = {by_id[r['cve_entry_id']].cve_id: r for r in rows}
        self.assertEqual(sorted(got), ['CVE-2099-0001', 'CVE-2099-0003', 'CVE-2099-0004'])
        self.assertEqual((got['CVE-2099-0001']['version_in_range'], got['CVE-2099-0001']['matched_version']), (True, '9.6.0 or later'))
        partly = got['CVE-2099-0004']
        self.assertEqual((partly['version_in_range'], partly['confidence']), (None, 0.4))
        self.assertTrue(partly['evidence']['range_read'] and got['CVE-2099-0003']['evidence']['range_read'])
        self.assertIn('CVE-2099-0004', {by_id[pk].cve_id for pk in leads})
        from cveFeed import match_policy
        self.assertTrue(match_policy.is_version_unknown(partly['evidence'], None))


class BackfillTests(VersionFixture, TestCase):
    def test_stored_script_output_is_read_and_a_second_run_changes_nothing(self):
        from cveFeed import upgrade_backfills
        self.assertIn('backfill_port_texts', upgrade_backfills.BACKFILLS)
        scan = self.host_scan(ports=((8080, 'http', '', '', {'scripts': {'http-title': 'Apache Tomcat/11.0.25'}}),
                                     (5985, 'http', '', '', {'scripts': {'http-server-header': 'Microsoft-HTTPAPI/2.0'}})), web=False)
        RouteAuth.objects.create(project=self.project, domain=self.domain, auth_state='open', host='app.rt.test', url='http://app.rt.test:8080/', path='/', http_status=200,
                                 evidence={'server': 'from the route check'}, checked_at=timezone.now())
        self.assertEqual(source_versions.catch_up_port_texts(apply=False)['hosts'], 1)
        self.assertFalse(ProbeObservation.objects.exists())
        first = source_versions.catch_up_port_texts(apply=True)
        state = lambda: sorted(ProbeObservation.objects.values_list('probe', 'port', 'product', 'version', 'outcome'))  # noqa: E731
        kept = state()
        self.assertIn(('vsrc:nmap', 8080, 'Apache Tomcat', '11.0.25', 'found'), kept)
        self.assertIn(('vsrc:nmap', 5985, 'Microsoft HTTP.sys', '', 'hidden'), kept)
        self.assertEqual(scan.subdomain_set.get().webserver, 'from the route check')
        self.assertEqual(first['webservers'], 1)
        again = source_versions.catch_up_port_texts(apply=True)
        self.assertEqual((again['webservers'], state()), (0, kept))
