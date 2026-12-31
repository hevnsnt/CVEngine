"""Ways a wrong version was once stored or shown (review of the version reads, December 2026)."""
from datetime import timedelta
from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import port_inventory, probes, service_records, service_signatures, source_versions, version_sources, web_identity
from cveFeed.models import ProbeObservation
from startScan.models import IpAddress, Port, Subdomain
from tests import service_lab
from tests.service_lab import APACHE, NGINX, UNNAMED_TLS, http, page, svc, web
from tests.test_service_inventory import Lab
from tests.test_version_sources import VersionFixture

HIDDEN, STATED = service_lab.HIDDEN, service_lab.STATED


def fresh(sub):
    return Subdomain.objects.select_related('target_domain', 'scan_history').prefetch_related('technologies', 'ip_addresses__ports').get(pk=sub.pk)


def records(sub):
    return service_records.load([fresh(sub)])[sub.pk]


class RedirectLab(Lab):
    """Port 80 is an old Apache that sends everyone to the same name on 443, where another server answers."""
    services = (svc('hop', 443, UNNAMED_TLS, (STATED, 'nginx', '1.27.5'),
                    web(page('ok', server='nginx/1.27.5'), page(NGINX.format('nginx/1.27.5'), 404, server='nginx/1.27.5')),
                    also=((80, http(), (HIDDEN, 'apache', ''),
                           web(page('', 301, server='Apache', location='https://hop.example.com/'),
                               page('', 301, server='Apache', location='https://hop.example.com/.cvengine-probe/404'))),)),)

    def test_the_answer_of_443_is_not_stored_on_port_80(self):
        record = self.found[('hop.example.com', 80)]
        rows = list(ProbeObservation.objects.filter(host='hop.example.com', port=80).values_list('probe', 'product', 'version'))
        self.assertNotEqual((record['product'], record['version']), ('nginx', '1.27.5'), rows)
        self.assertEqual([r for r in rows if r[2] == '1.27.5'], [])


class RecordTests(VersionFixture, TestCase):
    def observe(self, sub, probe, port, product, version='', days=0, kind='version', confidence=0.95, **evidence):
        return ProbeObservation.objects.create(project=self.project, domain=self.domain, host=sub.name, probe=probe, port=port, kind=kind, product=product, version=version,
                                               outcome='found' if version else 'hidden', confidence=confidence, source='t', evidence={'version_source': True, **evidence},
                                               observed_at=timezone.now() - timedelta(days=days))

    def test_a_reading_of_one_address_is_not_shown_on_another_address(self):
        scan = self.host_scan(ports=((22, 'ssh', 'OpenSSH', '9.6p1', {'method': 'probed'}),), web=False, address='203.0.113.5')
        sub = scan.subdomain_set.get()
        other = IpAddress.objects.create(address='203.0.113.6')
        other.ports.add(Port.objects.create(number=22, protocol='tcp', state='open', service_name='ssh', product='OpenSSH', version='7.4', last_seen=timezone.now() - timedelta(days=1),
                                            extra={'method': 'probed'}))
        sub.ip_addresses.add(other)
        source_versions.store_ssh(fresh(sub), 22, 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5')  # the inspection reached the first address
        got = records(sub)
        self.assertEqual(got[('203.0.113.6', 22, 'tcp')]['version'], '7.4')

    def test_a_reading_with_no_port_is_not_shown_as_the_web_ports_product(self):
        scan = self.host_scan(ports=((22, 'ssh', '', ''),), web=True)
        sub = scan.subdomain_set.get()
        Port.objects.filter(number=443).update(product='nginx', extra={'method': 'probed'})
        source_versions.store_openvas(fresh(sub), {0: ['cpe:/a:openbsd:openssh:7.4']})
        record = records(sub)[(self.ADDRESS, 443, 'tcp')]
        self.assertNotIn('7.4', record['version'], (record['product'], record['version'], record['read_by']))

    def test_the_server_was_replaced_and_the_old_version_is_gone(self):
        """nginx 1.18.0 was read a month ago; the port scan and the identity read of today both say Apache, no version."""
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        Port.objects.filter(number=443).update(product='Apache httpd', version='', extra={'method': 'probed'}, last_seen=timezone.now())
        self.observe(sub, 'error-page', 443, 'nginx', '1.18.0', days=30)
        answers = [{'path': '/', 'status': 200, 'headers': {'server': 'Apache'}, 'text': 'ok'}, {'path': web_identity.ERROR_PATH, 'status': 404, 'headers': {'server': 'Apache'}, 'text': ''}]
        web_identity.store(fresh(sub), 443, answers)
        record = records(sub)[(self.ADDRESS, 443, 'tcp')]
        self.assertEqual((record['product'], record['version']), ('Apache HTTP Server', ''))

    def test_same_server_that_now_hides_its_version_does_not_keep_a_month_old_one(self):
        """The newest answer of every read of the port says nginx and no version: an old reading of another probe is history."""
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        Port.objects.filter(number=443).update(product='nginx', version='', extra={'method': 'probed'}, last_seen=timezone.now())
        self.observe(sub, 'headers-root', 443, 'nginx', '1.18.0', days=60)
        answers = [{'path': p, 'status': 200, 'headers': {'server': 'nginx'}, 'text': ''} for p in ('/', web_identity.ERROR_PATH)]
        web_identity.store(fresh(sub), 443, answers)
        record = records(sub)[(self.ADDRESS, 443, 'tcp')]
        self.assertEqual((record['product'], record['version']), ('nginx', ''), 'a 60 day old reading is shown as the version, with no note')

    def scan_port(self, sub, **rec):
        ip = sub.ip_addresses.get()
        inventory = [{'ip': ip.address, 'ports': [{'number': 8080, 'protocol': 'tcp', 'state': 'open', 'service_name': 'http', 'method': 'probed', **rec}]}]
        port_inventory.persist_inventory(inventory, source='nmap')

    def test_a_title_of_replaced_software_does_not_live_on(self):
        """An old Tomcat's title is kept in extra.scripts. The next port scan finds nginx there, whose http-title printed nothing."""
        scan = self.host_scan(ports=((8080, 'http', '', '', {}),), web=False)
        sub = scan.subdomain_set.get()
        self.scan_port(sub, scripts={'http-title': 'Apache Tomcat/9.0.30'})
        version_sources.refresh_host(fresh(sub))
        self.assertEqual(records(sub)[(self.ADDRESS, 8080, 'tcp')]['version'], '9.0.30')
        self.scan_port(sub, product='nginx')
        version_sources.refresh_host(fresh(sub))
        record = records(sub)[(self.ADDRESS, 8080, 'tcp')]
        self.assertEqual((record['product'], record['version']), ('nginx', ''))
        self.assertNotIn('Apache Tomcat:9.0.30', set(fresh(sub).technologies.values_list('name', flat=True)))

    def test_text_a_port_scan_stored_long_ago_does_not_beat_a_later_read(self):
        """The port was last scanned 40 days ago (title Tomcat 9.0.30); the identity read of yesterday says 9.0.98. The backfill re-reads the title."""
        scan = self.host_scan(ports=((8080, 'http', '', '', {'method': 'probed', 'scripts': {'http-title': 'Apache Tomcat/9.0.30'}}),), web=False)
        sub = scan.subdomain_set.get()
        Port.objects.filter(number=8080).update(last_seen=timezone.now() - timedelta(days=40))
        self.observe(sub, 'vsrc:web-identity', 8080, 'Apache Tomcat', '9.0.98', days=1)
        self.assertEqual(records(sub)[(self.ADDRESS, 8080, 'tcp')]['version'], '9.0.98')
        source_versions.catch_up_port_texts(apply=True)
        record = records(sub)[(self.ADDRESS, 8080, 'tcp')]
        self.assertEqual(record['version'], '9.0.98', record['conflicts'])


class LooseSignatureTests(SimpleTestCase):
    def names(self, text='', status=200, **headers):
        answers = [{'path': '/', 'status': status, 'headers': headers, 'text': text}, None]
        return sorted({(r['label'], r['version']) for r in web_identity.read(answers)})

    def test_the_red_hat_family_test_page_does_not_name_apache(self):
        """Rocky Linux's nginx package serves the same file as its httpd package: /usr/share/testpage/index.html."""
        self.assertEqual(self.names('<!doctype html><html><head><title>HTTP Server Test Page powered by: Rocky Linux</title>', server='nginx'), [('nginx', '')])

    def test_a_companys_own_title_is_no_product(self):
        for title in ('Harbor', 'Vault', 'Elastic', 'Rancher', 'Consul', 'Webmail Login'):
            with self.subTest(title=title):
                self.assertEqual(self.names(f'<title>{title}</title>'), [])

    def test_text_that_talks_about_a_server_is_no_reading(self):
        for text in ('<p>Our guide: <code>Apache/2.4.1 (Unix) Server at example.com Port 80</code></p>',
                     '<title>How to upgrade Apache Tomcat/9.0.1 safely</title>', '<pre>&lt;center&gt;nginx/1.2.3&lt;/center&gt;</pre>'):
            with self.subTest(text=text):
                self.assertEqual([n for n in self.names(text) if n[1]], [])

    def test_the_error_page_probe_reads_no_article(self):
        """The error page the identity read got goes through the error page probe's looser rules too (read_error_page)."""
        body = '<html><title>Knowledge base</title><p>Apache Tomcat/9.0.1 and later are supported. Apache/2.4.1 (Unix) Server at the origin.</p>'
        found = probes.apply_rules(probes.BY_ID['error-page'], [{'status': 200, 'headers': {}, 'body': body, 'title': 'Knowledge base'}])
        self.assertEqual([(o['product'], o['version']) for o in found if o['version']], [])


class DistributionTests(VersionFixture, TestCase):
    def test_an_ubuntu_build_read_from_a_page_is_judged_as_one(self):
        """The footer says Apache/2.4.41 (Ubuntu). Ubuntu fixes 2.4.41 in place, so an upstream range must not make it a plain in-range match."""
        from cveFeed import correlation
        from cveFeed.models import CVEEntry
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        icons = ('<address>Apache/2.4.41 (Ubuntu) Server at app.rt.test Port 443</address>')
        with mock.patch('cveFeed.probes.recorrelate', return_value=0), self.sentinel({'/': {'status': 200, 'headers': {'server': 'Apache'}, 'text': ''},
                                                                                       '/icons/': {'status': 200, 'headers': {}, 'text': icons}}):
            version_sources.run_for_scan(scan.id)
        cve = CVEEntry.objects.create(cve_id='CVE-2099-1000', title='t', cvss=7.5, affected=[
            {'vendor': 'Apache Software Foundation', 'product': 'Apache HTTP Server', 'ranges': [{'type': 'SEMVER', 'introduced': '2.4.0', 'fixed': '2.4.50'}]}])
        rows = correlation.collect_subdomain_matches(fresh(sub), correlation.build_product_index([cve]), {cve.id: cve})
        self.assertEqual(len(rows), 1, ProbeObservation.objects.values_list('probe', 'product', 'version'))
        self.assertEqual(rows[0]['evidence'].get('distro', {}).get('distro'), 'ubuntu', {k: rows[0][k] for k in ('version_in_range', 'confidence', 'distro_status', 'matched_version')})


class OutcomeTests(VersionFixture, TestCase):
    def test_a_title_names_nothing_the_static_read_does_not_block_a_later_product(self):
        """Day one: a web port that names nothing is asked for its favicon, and the host's weekly version-source row is written. Day two: an open Docker
        API appears on the host. On develop it is read the same day."""
        scan = self.host_scan(web=True)
        with self.sentinel({}):
            version_sources.run_for_scan(scan.id)
            self.vtasks.clear()
            IpAddress.objects.get(address=self.ADDRESS).ports.add(Port.objects.create(number=2375, protocol='tcp', state='open', service_name='docker', product='Docker', extra={}))
            version_sources.run_for_scan(scan.id)
        asked = [r['path'] for t in self.vtasks for e in t['target']['reads'] if e['base'].endswith(':2375') for r in e['requests']]
        self.assertIn('/version', asked)
