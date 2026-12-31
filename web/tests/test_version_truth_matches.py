"""What a wrong reading does to CVE matching, on a page of the host and in correlation."""
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import correlation, port_inventory, version_sources, web_identity
from startScan.models import Port
from tests import service_lab
from tests.service_lab import http, page, svc, web
from tests.test_version_truth_pages import CUT_PAGE
from tests.test_version_ranges import pg
from tests.test_version_truth import fresh
from tests.test_service_inventory import Lab
from tests.test_version_sources import VersionFixture

TOMCAT = {'vendor': 'Apache Software Foundation', 'product': 'Apache Tomcat'}


def matched(sub, *cves):
    by_id = {c.id: c for c in cves}
    rows = correlation.collect_subdomain_matches(fresh(sub), correlation.build_product_index(cves), by_id, min_confidence=0.4)
    return sorted((by_id[r['cve_entry_id']].cve_id, r['matched_version'], r['version_in_range'], r['confidence']) for r in rows)


class CutMatchLab(Lab):
    """The error page of a Tomcat 9.0.98, cut by the read limit after "9.0.9"."""
    services = (svc('cut', 8080, http(), (service_lab.STATED, 'tomcat', '9.0.98'), web(page('ok'), page(CUT_PAGE.replace('9.0.30', '9.0.98'), 404))),)

    def test_a_patched_tomcat_gets_no_finding_from_a_cut_version(self):
        cve = pg('CVE-2099-2001', kev=True, cvss=9.8, ranges=({'introduced': '9.0.0', 'fixed': '9.0.31'},), **TOMCAT)
        self.assertEqual(matched(self.scan.subdomain_set.get(), cve), [])


class MatchTests(VersionFixture, TestCase):
    def test_a_catch_all_page_that_mentions_tomcat_gives_no_finding(self):
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        text = '<html><head><title>Support portal</title></head><body><p>Known issue: Apache Tomcat/9.0.1 fails to start.</p></body></html>'
        web_identity.store(fresh(sub), 443, [{'path': p, 'status': 200, 'headers': {}, 'text': text} for p in ('/', web_identity.ERROR_PATH)])
        cve = pg('CVE-2099-2002', kev=True, cvss=9.8, ranges=({'introduced': '9.0.0', 'fixed': '9.0.31'},), **TOMCAT)
        self.assertEqual(matched(sub, cve), [])

    def test_a_replaced_tomcat_gives_no_finding(self):
        scan = self.host_scan(ports=((8080, 'http', '', '', {}),), web=False)
        sub = scan.subdomain_set.get()
        for rec in ({'scripts': {'http-title': 'Apache Tomcat/9.0.30'}}, {'product': 'nginx'}):
            port_inventory.persist_inventory([{'ip': self.ADDRESS, 'ports': [{'number': 8080, 'protocol': 'tcp', 'state': 'open', 'service_name': 'http', 'method': 'probed', **rec}]}], source='nmap')
        self.assertEqual(Port.objects.get(number=8080).product, 'nginx')
        version_sources.refresh_host(fresh(sub), now=timezone.now())
        cve = pg('CVE-2099-2003', kev=True, cvss=9.8, ranges=({'introduced': '9.0.0', 'fixed': '9.0.31'},), **TOMCAT)
        self.assertEqual(matched(sub, cve), [])

    def test_the_second_product_version_of_one_read_is_matched(self):
        """nginx 1.25.3 in front, nginx 1.14.0 behind it: the old one's CVE must not be lost."""
        from tests.service_lab import NGINX
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        behind = {'path': web_identity.ERROR_PATH, 'status': 404, 'headers': {'server': 'nginx/1.25.3'}, 'text': NGINX.format('nginx/1.14.0').replace('\r\n', ' ')}
        with mock.patch('cveFeed.probes.recorrelate', return_value=0):
            web_identity.store(fresh(sub), 443, [{'path': '/', 'status': 200, 'headers': {'server': 'nginx/1.25.3'}, 'text': 'ok'}, behind])
        cve = pg('CVE-2099-2004', cvss=9.8, vendor='F5', product='nginx', ranges=({'introduced': '1.0.0', 'fixed': '1.20.1'},))
        self.assertEqual([m[1] for m in matched(sub, cve)], ['1.14.0'])
