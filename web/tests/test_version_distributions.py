"""Second review: Rocky Linux and AlmaLinux builds (H3's fix), an old loose page rule, two versions of one runtime, a release line on a port."""
from unittest import mock

from django.utils import timezone

from cveFeed import correlation, distro, service_records, source_versions, web_answers, web_identity
from cveFeed.models import DistroFix
from startScan.models import Port
from tests.test_version_port_truth import Base, answers
from tests.test_version_ranges import pg
from tests.test_version_truth import fresh, records

HTTPD = {'vendor': 'Apache Software Foundation', 'product': 'Apache HTTP Server'}


class RedHatFamily(Base):
    def judged(self, server, nmap=None):
        """The match of a host whose web server says ``server``: ``(version, confidence, distribution, status)``."""
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        if nmap:
            Port.objects.filter(number=443).update(product='Apache httpd', version='2.4.57', service_extra=nmap, extra={'method': 'probed'}, last_seen=timezone.now())
        web_identity.store(fresh(sub), 443, answers(server))
        web_answers.fill_webserver([fresh(sub)])
        cve = pg('CVE-2099-3030', cvss=7.5, ranges=({'introduced': '2.4.0', 'fixed': '2.4.59'},), **HTTPD)
        DistroFix.objects.create(distro='rhel', release='9', package='httpd', cve_id='CVE-2099-3030', fixed_version='2.4.57-8.el9', status='fixed')
        rows = correlation.collect_subdomain_matches(fresh(sub), correlation.build_product_index([cve]), {cve.id: cve}, fix_lookup=correlation.DbFixLookup())
        return sorted({(r['matched_version'], r['source'], r['confidence'], (r['evidence'].get('distro') or {}).get('distro'), r['distro_status']) for r in rows})

    def test_control_red_hat(self):
        got = self.judged('Apache/2.4.57 (Red Hat Enterprise Linux)')
        self.assertEqual({g[3] for g in got}, {'rhel'}, got)

    def test_rocky(self):
        got = self.judged('Apache/2.4.57 (Rocky Linux) OpenSSL/3.0.7')
        self.assertEqual({g[3] for g in got}, {'rhel'}, got)

    def test_control_rocky_without_the_new_rule(self):
        with mock.patch.object(source_versions, 'distributions', return_value=set()):
            got = self.judged('Apache/2.4.57 (Rocky Linux) OpenSSL/3.0.7')
        self.assertEqual({g[3] for g in got}, {'rhel'}, got)

    def test_alma(self):
        got = self.judged('Apache/2.4.57 (AlmaLinux)')
        self.assertEqual({g[3] for g in got}, {'rhel'}, got)

    def test_rocky_when_the_port_scan_read_it_too(self):
        got = self.judged('Apache/2.4.57 (Rocky Linux) OpenSSL/3.0.7', nmap='(Rocky Linux) OpenSSL/3.0.7')
        self.assertEqual({g[3] for g in got}, {'rhel'}, got)

    def test_openssl_of_a_rocky_host_the_port_scan_read(self):
        """OpenSSL has no port row of its own: it is judged by the host's distribution."""
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        Port.objects.filter(number=443).update(product='Apache httpd', version='2.4.57', service_extra='(Rocky Linux) OpenSSL/3.0.7', extra={'method': 'probed'}, last_seen=timezone.now())
        web_identity.store(fresh(sub), 443, answers('Apache/2.4.57 (Rocky Linux) OpenSSL/3.0.7'))
        self.assertEqual(correlation.host_distro(fresh(sub)).get('distro'), 'rhel', correlation._host_readings(fresh(sub)))


class Pages(Base):
    def test_an_article_on_an_error_page_gives_no_jetty_version(self):
        text = '<title>Not here</title><h2>Popular posts</h2><p>Powered by Jetty:// 9.4.5.v2017 and proud</p>'
        got = [(r['label'], r['version']) for r in web_identity.read(answers('nginx', error=text)) if r['version']]
        self.assertEqual(got, [])

    def test_both_php_versions_a_port_states_are_known(self):
        """mod_php 5.4.16 in the Server header, the PHP 7.4.33 that ran the page in X-Powered-By."""
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        said = answers('Apache/2.4.6 (CentOS) PHP/5.4.16')
        said[0]['headers']['x-powered-by'] = 'PHP/7.4.33'
        web_identity.store(fresh(sub), 443, said)
        record = records(sub)[(self.ADDRESS, 443, 'tcp')]
        told = str(record['components']) + str(record['conflicts']) + str([e['version'] for e in record['evidence']])
        self.assertIn('5.4.16', told)
        self.assertIn('7.4.33', told)


assert distro and service_records
