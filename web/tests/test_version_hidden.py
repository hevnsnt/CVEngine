"""Second review: the front page the route check and the version probes each ask on one day, counted, and what a hidden version leaves of a KEV finding."""
import collections
from datetime import timedelta
import json

from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone

from agentapi.auth import create_token
from cveFeed import correlation
from cveFeed.models import CVEEntry
from dashboard.models import ProjectMembership
from startScan.models import Port
from tests import service_lab
from tests.test_agentapi import call
from tests.test_version_port_truth import Base
from tests.test_version_ranges import pg
from tests.test_version_requests import KINDS, SIZES, RequestTests as _Days, site
from tests.test_version_truth import fresh


class SamePage(_Days):
    test_the_new_reads_carry_no_method_body_or_header_to_send = test_no_url_is_asked_twice_in_a_day = None
    test_the_whole_day_asks_no_url_twice_whoever_asks = test_without_the_sharing_the_same_pages_are_asked_twice = None
    test_a_redirect_from_80_to_443_does_not_ask_443_twice = None

    def test_how_often(self):
        for label, kind in KINDS:
            for size, ports in SIZES:
                services = (site(f'{label}{size}', kind, ports),)
                with service_lab.using(services):
                    scan = service_lab.store(self.domain, self.engine)
                    out = []
                    for _day in range(8):
                        asked = self.day(scan)
                        by_url = collections.defaultdict(list)
                        for asker, url in asked:
                            by_url[url].append(asker)
                        out.append((len(asked), {u: k for u, k in by_url.items() if len(k) > 1}))
                        self.pass_a_day()
                self.clear()
                print(f'\nRV2 ASKED {label} {size} port(s): requests a day {[n for n, _t in out]}; twice {json.dumps([sorted((u.split("example.com")[1], k) for u, k in t.items()) for _n, t in out])}')


class AfterHiding(Base):
    def test_a_kev_finding_of_a_server_that_hides_its_version_is_still_listed_somewhere(self):
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        pg('CVE-2099-3040', kev=True, cvss=9.8, vendor='F5', product='nginx', ranges=({'introduced': '1.0.0', 'fixed': '1.20.1'},))
        cves = list(CVEEntry.objects.all())
        pool = (correlation.build_product_index(cves), {c.id: c for c in cves})
        self.scan_port(product='nginx', version='1.18.0', method='probed')
        correlation.correlate_subdomain(fresh(sub), *pool, min_confidence=0.4)
        user = User.objects.create_user('m', password='***')
        ProjectMembership.objects.create(user=user, project=self.project, role='user')
        token = create_token(user, 't')[1]

        def listed():
            findings = call(token, 'GET', '/api/v1/projects/pr/findings')[1]
            host = call(token, 'GET', '/api/v1/projects/pr/hosts')[1]['results'][0]
            return [f['title'] for f in findings['results'] if f['title'].startswith('CVE')], host.get('cve_matches'), host.get('cve_likely')
        before = listed()
        for _again in range(2):
            port = Port.objects.get(number=443)
            if isinstance((port.extra or {}).get('version_omitted'), dict):
                port.extra['version_omitted']['at'] = (timezone.now() - timedelta(days=7)).isoformat()
                port.save()
            self.scan_port(product='nginx', method='probed')
        correlation.correlate_subdomain(fresh(sub), *pool, min_confidence=0.4)
        after = listed()
        print('\nRV2 HIDDEN', before, after, Port.objects.get(number=443).version)
        self.assertEqual(after[0], ['CVE-2099-3040'], (before, after))


assert TestCase
