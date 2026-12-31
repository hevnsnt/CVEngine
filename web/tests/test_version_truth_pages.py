"""Cut text, pages that mention software, and the outcomes a service record gives (review of the version reads, December 2026)."""
from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import ledger, version_sources, web_identity
from cveFeed.models import ProbeObservation
from startScan.models import IpAddress, Port
from tests import service_lab
from tests.service_lab import UNNAMED_TLS, http, page, svc, web
from tests.test_service_inventory import Lab
from tests.test_version_sources import VersionFixture
from tests.test_version_truth import fresh, records

_HEAD = '<!doctype html><html><head><title>Not found</title></head><body><p>'
_PAD = 'x' * (1024 - len(_HEAD) - len('</p><h3>Apache Tomcat/9.0.3'))
CUT_PAGE = _HEAD + _PAD + '</p><h3>Apache Tomcat/9.0.30</h3></body></html>'
_MODULES = 'Apache/2.4.6 (CentOS) mod_auth_gssapi/1.5.1 mod_auth_kerb/5.4 mod_fcgid/2.3.9 mod_nss/1.0.14 NSS/3.28.4 mod_wsgi/3.4 Python/2.7.5 mod_perl/2.0.11'
_FILL = 200 - len(_MODULES) - len(' ') - len(' PHP/5.4.1')
LONG = f'{_MODULES} {"y" * _FILL} PHP/5.4.16 OpenSSL/1.0.2k-fips'


class CutLab(Lab):
    """A read hands back 1,024 characters of a page and 200 of a header. Both answers here are cut inside a version."""
    services = (svc('cut', 8080, http(), (service_lab.STATED, 'tomcat', '9.0.30'), web(page('ok'), page(CUT_PAGE, 404))),
                svc('long', 80, http(), (service_lab.STATED, 'apache', '2.4.6'), web(page('ok', server=LONG), page('no', 404, server=LONG))))

    def test_a_version_the_excerpt_cut_is_not_stored(self):
        self.assertEqual(CUT_PAGE[:1024][-19:], 'Apache Tomcat/9.0.3')
        rows = list(ProbeObservation.objects.filter(host='cut.example.com', product='Apache Tomcat').values_list('probe', 'version'))
        self.assertNotEqual(self.found[('cut.example.com', 8080)]['version'], '9.0.3', rows)

    def test_a_version_a_clipped_header_cut_is_not_stored(self):
        self.assertEqual(LONG[:200][-9:], 'PHP/5.4.1')
        rows = sorted(set(ProbeObservation.objects.filter(host='long.example.com', product='PHP').values_list('probe', 'version')))
        self.assertEqual([r for r in rows if r[1] == '5.4.1'], [], rows)


class CatchAllLab(Lab):
    """A site that answers every path with its own page, which mentions a server it does not run."""
    services = (svc('docs', 443, UNNAMED_TLS, (service_lab.SILENT, '', ''),
                    web(page('<html><head><title>Support portal</title></head><body><p>Known issue: Apache Tomcat/9.0.1 fails to start.</p></body></html>'))),)

    def test_a_page_that_mentions_a_release_gives_the_port_no_version(self):
        record = self.found[('docs.example.com', 443)]
        rows = list(ProbeObservation.objects.filter(host='docs.example.com').exclude(version='').values_list('probe', 'product', 'version', 'confidence'))
        self.assertEqual((record['product'], record['version']), ('', ''), rows)


class OutcomeTests(VersionFixture, TestCase):
    def docker_on_day_two(self, static):
        """The paths asked of a Docker API port that appears the day after a web port that names nothing was read."""
        scan = self.host_scan(web=True)
        off = {} if static else {'return_value': []}
        with self.sentinel({}), mock.patch.object(web_identity, 'follow_ups', **({'wraps': web_identity.follow_ups} if static else off)):
            version_sources.run_for_scan(scan.id)
            self.vtasks.clear()
            IpAddress.objects.get(address=self.ADDRESS).ports.add(Port.objects.create(number=2375, protocol='tcp', state='open', service_name='docker', product='Docker', extra={}))
            version_sources.run_for_scan(scan.id)
        return [r['path'] for t in self.vtasks for e in t['target']['reads'] if e['base'].endswith(':2375') for r in e['requests']]

    def test_control_without_the_static_read_the_new_docker_port_is_asked_the_same_day(self):
        self.assertIn('/version', self.docker_on_day_two(static=False))

    def test_the_static_read_does_not_hold_back_the_new_docker_port(self):
        self.assertIn('/version', self.docker_on_day_two(static=True))

    def test_a_product_whose_own_version_read_was_not_made_is_not_called_hidden(self):
        """The title says Grafana. /api/health, which states the version to anyone, was not asked yet."""
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        web_identity.store(fresh(sub), 443, [{'path': '/', 'status': 200, 'headers': {}, 'text': '<title>Grafana</title>'},
                                             {'path': web_identity.ERROR_PATH, 'status': 404, 'headers': {}, 'text': ''}])
        self.assertFalse(ledger.fresh(version_sources.SERVICE, ['app.rt.test'], self.project.pk))
        record = records(sub)[(self.ADDRESS, 443, 'tcp')]
        self.assertEqual(record['product'], 'Grafana')
        self.assertNotEqual(record['outcome'], 'hidden', record['reason'])

    def test_the_customers_own_big_ip_is_not_edge_only(self):
        """A BIG-IP on the customer's own address is the customer's to patch, not a CDN in front of a server."""
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        web_identity.store(fresh(sub), 443, [{'path': p, 'status': 302, 'headers': {'server': 'BigIP'}, 'text': ''} for p in ('/', web_identity.ERROR_PATH)])
        record = records(sub)[(self.ADDRESS, 443, 'tcp')]
        self.assertNotEqual(record['outcome'], 'edge', record['reason'])

    def test_stored_text_keeps_its_own_date(self):
        """refresh_host runs in every scan: text a port scan stored 40 days ago is dated today each time, so it never gets old."""
        scan = self.host_scan(ports=((8080, 'http', '', '', {'method': 'probed', 'scripts': {'http-title': 'Apache Tomcat/9.0.30'}}),), web=False)
        Port.objects.filter(number=8080).update(last_seen=timezone.now() - timedelta(days=40))
        version_sources.refresh_host(fresh(scan.subdomain_set.get()))
        read_at = records(scan.subdomain_set.get())[(self.ADDRESS, 8080, 'tcp')]['read_at']
        self.assertLess(read_at, (timezone.now() - timedelta(days=39)).isoformat())


class KnownTomcatLab(Lab):
    """The port scan names the Tomcat, so the error page probe would read the whole page: the identity read must not leave it a cut one."""
    services = (svc('cut', 8080, http('Apache Tomcat'), (service_lab.STATED, 'tomcat', '9.0.30'), web(page('ok'), page(CUT_PAGE, 404))),)

    def test_the_identity_read_does_not_replace_the_whole_version_with_a_cut_one(self):
        self.assertEqual(self.found[('cut.example.com', 8080)]['version'], '9.0.30')
