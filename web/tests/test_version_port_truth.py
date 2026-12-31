"""Second review: new variations of B2, B3, B5 and B6, written against 09411156."""
from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import port_inventory, probes, service_records, source_versions, tech_links, version_sources, web_identity
from cveFeed.models import ProbeObservation, RouteAuth
from startScan.models import IpAddress, Port, Technology
from tests import service_lab
from tests.service_lab import APACHE, HIDDEN, NGINX, STATED, UNNAMED_TLS, http, page, svc, web
from tests.test_service_inventory import Lab
from tests.test_version_ranges import pg
from tests.test_version_sources import VersionFixture
from tests.test_version_truth import fresh, records
from tests.test_version_truth_matches import matched

NOT = NGINX.replace('\r\n', ' ')
APACHE_VENDOR = {'vendor': 'Apache Software Foundation', 'product': 'Apache HTTP Server'}


def answers(server, front='ok', error='', status=200):
    headers = {'server': server} if server else {}
    return [{'path': '/', 'status': status, 'headers': headers, 'text': front}, {'path': web_identity.ERROR_PATH, 'status': 404, 'headers': headers, 'text': error}]


class Base(VersionFixture, TestCase):
    def setUp(self):
        super().setUp()
        mock.patch('cveFeed.probes.recorrelate', return_value=0).start()

    def scan_port(self, number=443, address=None, now=None, **rec):
        inventory = [{'ip': address or self.ADDRESS, 'ports': [{'number': number, 'protocol': 'tcp', 'state': 'open', 'service_name': 'https', **rec}]}]
        port_inventory.persist_inventory(inventory, source='nmap')

    def age(self, days, number=443):
        """Everything stored so far was read ``days`` ago."""
        step = timedelta(days=days)
        for port in Port.objects.filter(number=number):
            port.last_seen = (port.last_seen or timezone.now()) - step
            extra = dict(port.extra or {})
            for key, value in (extra.get('text_at') or {}).items():
                extra['text_at'][key] = (timezone.datetime.fromisoformat(value) - step).isoformat()
            port.extra = extra
            port.save()
        for row in ProbeObservation.objects.all():
            ProbeObservation.objects.filter(pk=row.pk).update(observed_at=row.observed_at - step, first_seen=row.first_seen - step)

    def record(self, sub, number=443, address=None):
        return records(sub)[(address or self.ADDRESS, number, 'tcp')]


class StalePortRow(Base):
    """The port row's own version, when the server behind it changed and the newer port scans could not name the new one."""

    def replaced(self, rec, server):
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        self.scan_port(product='nginx', version='1.18.0', method='probed')
        self.age(60)
        for _week in range(3):  # three weekly rounds of the port scan and of the identity read
            self.scan_port(**rec)
            web_identity.store(fresh(sub), 443, answers(server))
            version_sources.refresh_host(fresh(sub))
            self.age(7)
        self.scan_port(**rec)
        web_identity.store(fresh(sub), 443, answers(server))
        return sub, self.record(sub)

    def test_table_guess_then_apache_hidden(self):
        sub, record = self.replaced({'method': 'table'}, 'Apache')
        self.assertEqual((record['product'], record['version']), ('Apache HTTP Server', ''), (record['read_by'], record['read_at']))

    def test_probed_unnamed_then_apache_hidden(self):
        sub, record = self.replaced({'method': 'probed'}, 'Apache')
        self.assertEqual((record['product'], record['version']), ('Apache HTTP Server', ''), (record['read_by'], record['read_at']))

    def test_table_guess_then_apache_stated(self):
        sub, record = self.replaced({'method': 'table'}, 'Apache/2.4.62 (Unix)')
        self.assertEqual((record['product'], record['version']), ('Apache HTTP Server', '2.4.62'), (record['read_by'], record['read_at']))

    def test_table_guess_then_nginx_upgraded(self):
        sub, record = self.replaced({'method': 'table'}, 'nginx/1.28.1')
        self.assertEqual((record['product'], record['version']), ('nginx', '1.28.1'), (record['read_by'], record['read_at']))

    def test_the_date_shown_is_the_date_it_was_read(self):
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        self.scan_port(product='nginx', version='1.18.0', method='probed')
        self.age(60)
        self.scan_port(method='table')
        record = self.record(sub)
        self.assertEqual(record['version'], '1.18.0')
        self.assertLess(record['read_at'], (timezone.now() - timedelta(days=50)).isoformat(), 'a version read 60 days ago is dated today')

    def test_the_replaced_nginx_gives_no_finding(self):
        sub, _record = self.replaced({'method': 'table'}, 'Apache/2.4.62 (Unix)')
        cve = pg('CVE-2099-3001', kev=True, cvss=9.8, vendor='F5', product='nginx', ranges=({'introduced': '1.0.0', 'fixed': '1.20.1'},))
        self.assertEqual(matched(sub, cve), [])


class OtherAddress(Base):
    def test_a_name_that_moved_to_another_server_does_not_keep_the_old_ones_version(self):
        """app.rt.test pointed at .5 (nginx 1.18.0, read by its error page ten days ago). Today it points at .9, whose nginx states no version."""
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        probes.record(self.project.pk, self.domain.pk, sub.name, 'error-page', [probes._observation('version', 'nginx', '1.18.0', confidence=0.95, source='x', port=443)])
        self.age(10)
        new = IpAddress.objects.create(address='203.0.113.9')
        new.ports.add(Port.objects.create(number=443, protocol='tcp', state='open', service_name='https', product='nginx', extra={'method': 'probed'}, last_seen=timezone.now()))
        sub.ip_addresses.set([new])
        web_identity.store(fresh(sub), 443, answers('nginx', error=NOT.format('nginx')))
        record = self.record(sub, address='203.0.113.9')
        self.assertEqual((record['product'], record['version']), ('nginx', ''), (record['read_by'], record['read_at']))

    def test_a_dual_stack_host_still_shows_its_version(self):
        """One server, an A and an AAAA record, both scanned. The answer by name states nginx 1.27.5."""
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        six = IpAddress.objects.create(address='2001:db8::5')
        six.ports.add(Port.objects.create(number=443, protocol='tcp', state='open', service_name='https', extra={}, last_seen=timezone.now()))
        sub.ip_addresses.add(six)
        web_identity.store(fresh(sub), 443, answers('nginx/1.27.5', error=NOT.format('nginx/1.27.5')))
        got = {a: (r['product'], r['version'], r['reason']) for (a, _n, _p), r in records(sub).items()}
        self.assertEqual({v[:2] for v in got.values()}, {('nginx', '1.27.5')}, got)


class ReplacedApp(Base):
    """B5c for the roles the rule leaves out: an application, and a server whose name the table does not know."""

    def old_and_new(self, product, version, now_server, title='', probe='vsrc:grafana'):
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        probes.record(self.project.pk, self.domain.pk, sub.name, probe, [probes._observation('version', product, version, confidence=0.95, source='x', port=443)])
        probes.apply_to_subdomain(fresh(sub), [probes._observation('version', product, version, confidence=0.95, source='x', port=443)], tech_links.VERSION_SOURCE)
        self.age(30)
        Port.objects.filter(number=443).update(product='nginx', extra={'method': 'probed'}, last_seen=timezone.now())
        web_identity.store(fresh(sub), 443, answers(now_server, front=f'<title>{title}</title>' if title else 'ok', error=NOT.format('nginx')))
        version_sources.refresh_host(fresh(sub))
        return sub, self.record(sub)

    def test_grafana_replaced_by_kibana(self):
        _sub, record = self.old_and_new('Grafana', '10.2.3', 'nginx', title='Kibana')
        self.assertNotEqual((record['product'], record['version']), ('Grafana', '10.2.3'), (record['read_by'], record['read_at'], record['components']))

    def test_miniserv_replaced_by_nginx(self):
        _sub, record = self.old_and_new('Webmin MiniServ', '1.910', 'nginx', probe='headers-root')
        self.assertEqual((record['product'], record['version']), ('nginx', ''), (record['read_by'], record['read_at'], record['components']))

    def test_miniserv_replaced_gives_no_finding(self):
        sub, _record = self.old_and_new('Webmin MiniServ', '1.910', 'nginx', probe='headers-root')
        self.assertNotIn('Webmin MiniServ:1.910', set(fresh(sub).technologies.values_list('name', flat=True)))


class OldSentinel(Lab):
    """Today's production: a Sentinel with no ``own_port`` word. The library installed here follows a redirect to another port of the name.
    Port 80 answers its front page itself (a health check) and sends every other path to 443."""
    services = (svc('half', 443, UNNAMED_TLS, (STATED, 'nginx', '1.27.5'),
                    web(page('ok', server='nginx/1.27.5'), page(NGINX.format('nginx/1.27.5'), 404, server='nginx/1.27.5')),
                    also=((80, http('Apache httpd'), (HIDDEN, 'apache', ''),
                           web(page('healthy', server='Apache'), page('', 301, server='Apache', location='https://half.example.com/.cvengine-probe/404'))),)),
                # the same Server header on both, no version in it; the error page of 443 names one
                svc('same', 443, UNNAMED_TLS, (STATED, 'nginx', '1.27.5'),
                    web(page('ok', server='nginx'), page(NGINX.format('nginx/1.27.5'), 404, server='nginx')),
                    also=((80, http('nginx'), (HIDDEN, 'nginx', ''),
                           web(page('healthy', server='nginx'), page('', 301, server='nginx', location='https://same.example.com/.cvengine-probe/404'))),)))

    @classmethod
    def setUpTestData(cls):
        real = service_lab.sentinel
        with mock.patch.object(service_lab, 'sentinel', lambda asked=None, own_port=True: real(asked, own_port=False)):
            super().setUpTestData()

    def check(self, name):
        rows = list(ProbeObservation.objects.filter(host=f'{name}.example.com', port=80).exclude(version='').values_list('probe', 'product', 'version'))
        self.assertEqual(rows, [], self.found[(f'{name}.example.com', 80)]['version'])

    def test_control_443_has_its_version(self):
        self.assertEqual(self.found[('half.example.com', 443)]['version'], '1.27.5')

    def test_an_error_page_of_443_is_not_stored_on_port_80(self):
        self.check('half')

    def test_an_error_page_of_443_with_the_same_server_header_is_not_stored_on_port_80(self):
        self.check('same')


class Hiding(Base):
    """A server that stops stating its version is not a server that was patched."""

    def hidden(self, worked):
        from cveFeed import correlation
        from cveFeed.models import CVEMatch
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        cve = pg('CVE-2099-3002', kev=True, cvss=9.8, vendor='F5', product='nginx', ranges=({'introduced': '1.0.0', 'fixed': '1.20.1'},))
        pool = ({cve.id: cve}, correlation.build_product_index([cve]))
        self.scan_port(product='nginx', version='1.18.0', method='probed')
        correlation.correlate_subdomain(fresh(sub), pool[1], pool[0], min_confidence=0.4)
        match = CVEMatch.objects.get(subdomain=sub)
        self.assertTrue(match.version_in_range)
        if worked:
            CVEMatch.objects.filter(pk=match.pk).update(remediation_status='in_progress')
        for _again in range(2):  # server_tokens off: nmap and the identity read name nginx and no version, a week apart
            self.age(8)
            self.scan_port(product='nginx', method='probed')
            port = Port.objects.get(number=443)
            if isinstance((port.extra or {}).get('version_omitted'), dict):
                port.extra['version_omitted']['at'] = (timezone.now() - timedelta(days=8)).isoformat()
                port.save()
            web_identity.store(fresh(sub), 443, answers('nginx', error=NOT.format('nginx')))
        correlation.correlate_subdomain(fresh(sub), pool[1], pool[0], min_confidence=0.4)
        return CVEMatch.objects.filter(pk=match.pk).values('ai_verdict', 'ai_reason', 'confidence').first()

    def test_a_worked_kev_match_is_not_ruled_out(self):
        row = self.hidden(worked=True)
        self.assertNotEqual((row or {}).get('ai_verdict'), 'not_affected', row)

    def test_an_open_kev_match_is_not_ruled_out(self):
        row = self.hidden(worked=False)
        self.assertNotEqual((row or {}).get('ai_verdict'), 'not_affected', row)


class Ranges(Base):
    def test_samba_exact_version_decides_before_its_range(self):
        """nmap: Samba smbd 3.X - 4.X (the range it prints most often). The exact 4.18.9 is read on the same port."""
        scan = self.host_scan(ports=((445, 'netbios-ssn', 'Samba smbd', '3.X - 4.X', {'method': 'probed'}),), web=False)
        sub = scan.subdomain_set.get()
        source_versions.store_port(fresh(sub), 'vsrc:nmap', 445, [source_versions.product_reading('Samba', '4.18.9', 'nse:smb-os-discovery')])
        cve = pg('CVE-2017-7494', kev=True, cvss=9.8, vendor='Samba', product='Samba', ranges=({'introduced': '3.5.0', 'fixed': '4.4.14'},))
        self.assertEqual(matched(sub, cve), [])

    def test_a_template_match_on_an_exact_version_survives_a_later_range(self):
        """A person works a match made from the technology PostgreSQL 10.1. The next pass has only nmap's '9.6.0 or later'."""
        from cveFeed import correlation
        from cveFeed.models import CVEMatch
        scan = self.host_scan(ports=((5432, 'postgresql', 'PostgreSQL DB', '9.6.0 or later', {'method': 'probed'}),), web=False)
        sub = scan.subdomain_set.get()
        cve = pg('CVE-2099-3003', cvss=8.8, ranges=({'introduced': '9.0', 'fixed': '13.4'},))
        held = CVEMatch.objects.create(cve_entry=cve, subdomain=sub, scan_history=scan, source='tech', matched_product='PostgreSQL', matched_version='10.1', version_in_range=True,
                                       confidence=0.85, remediation_status='in_progress', evidence={'source': 'tech', 'raw_version': '10.1'})
        correlation.correlate_subdomain(fresh(sub), correlation.build_product_index([cve]), {cve.id: cve}, min_confidence=0.4)
        row = CVEMatch.objects.filter(pk=held.pk).values('ai_verdict', 'ai_reason', 'remediation_status').first()
        self.assertNotEqual((row or {}).get('ai_verdict'), 'not_affected', row)


assert APACHE and RouteAuth and Technology and service_records
