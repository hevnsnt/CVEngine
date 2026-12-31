"""Second review: a host over five weekly rounds of the real stages (port scan stored again, route check, version probes, version reads; the scanner library's own code
over the lab's wire, a Sentinel that says ``own_port``). In week 0 one server answers, from week 1 on another."""
from datetime import datetime, timedelta
from unittest import mock

from django.db.models import F
from django.test import TestCase
from django.utils import timezone

from cveFeed import probes, route_auth, version_sources, web_answers
from cveFeed.models import ProbeObservation, RouteAuth, ServiceRun
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import Port, SubdomainTechnology
from targetApp.models import Domain
from tests import service_lab
from tests.service_lab import APACHE, HIDDEN, JSON, NGINX, STATED, UNNAMED_TLS, http, page, svc, web
from tests.test_version_ranges import pg
from tests.fake_scanner import FakeScanner
from tests.test_version_sources import DOCKER, GRAFANA as GRAFANA_API, VersionFixture, by_path, responder
from tests.test_version_truth_matches import matched

NGINX_OFF = web(page('ok', server='nginx'), page(NGINX.format('nginx'), 404, server='nginx'))
APACHE_OFF = web(page('ok', server='Apache'), page(APACHE.format(''), 404, server='Apache'))
NGINX_118 = web(page('ok', server='nginx/1.18.0'), page(NGINX.format('nginx/1.18.0'), 404, server='nginx/1.18.0'))
GRAFANA = web(page('<title>Grafana</title>', server='nginx'), page(NGINX.format('nginx'), 404, server='nginx'),
              **{'/api/health': (200, {**JSON, 'server': 'nginx'}, '{"commit":"1e84fede5","database":"ok","version":"10.2.3"}')})
KIBANA = web(page('<title>Kibana</title>', server='nginx'), page(NGINX.format('nginx'), 404, server='nginx'))
HIDE = (HIDDEN, 'x', '')


class Weeks(TestCase):
    def setUp(self):
        org = Org.objects.create(name='Lab', slug='lab')
        self.project = Project.objects.create(name='Lab', slug='lab', insert_date=timezone.now(), org=org)
        self.domain = Domain.objects.create(name='example.com', project=self.project, insert_date=timezone.now())
        self.engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)

    def later(self, days=7):
        step = timedelta(days=days)
        ServiceRun.objects.update(finished_at=F('finished_at') - step)
        RouteAuth.objects.update(checked_at=F('checked_at') - step)
        ProbeObservation.objects.update(observed_at=F('observed_at') - step, first_seen=F('first_seen') - step)
        SubdomainTechnology.objects.filter(observed_at__isnull=False).update(observed_at=F('observed_at') - step)

        def back(value):
            if isinstance(value, dict):
                return {k: back(v) for k, v in value.items()}
            try:
                return (datetime.fromisoformat(value) - step).isoformat() if isinstance(value, str) and value[:2] == '20' and 'T' in value else value
            except ValueError:
                return value
        for port in Port.objects.all():
            port.last_seen = port.last_seen - step
            port.extra = {k: back(v) if k in ('text_at', 'version_omitted', 'earlier_version') else v for k, v in (port.extra or {}).items()}
            port.save()

    def round(self, services, own_port=True, scan=None):
        """The port scan stored as a new scan (or ``scan`` as it stands: a later day of the same week), then the web stages."""
        with service_lab.using(services):
            scan = scan or service_lab.store(self.domain, self.engine)
            with service_lab.sentinel(own_port=own_port), mock.patch('agentapi.sentinel_broker.claim_limit', return_value=10 ** 6), \
                    mock.patch.object(probes, '_sentinel_nmap_probe', side_effect=RuntimeError('no nmap here')), \
                    mock.patch('cveFeed.probes.recorrelate', return_value=0), mock.patch('cveFeed.route_auth.host_allowed', return_value=True), \
                    mock.patch('targetApp.target_types.is_scannable_ip', return_value=True):
                probes.apply_known(scan)
                route_auth.run_route_auth(scan.id)
                probes.run_for_scan(scan.id)
                version_sources.run_for_scan(scan.id)
            return scan, service_lab.inventory(scan)

    def weeks(self, before, after, label, count=5, own_port=True):
        out = []
        for week in range(count):
            services = (before if week == 0 else after,)
            scan, found = self.round(services, own_port)
            for _day in range(3):  # and the three days after it, so a read that waits a day for another one is made
                self.later(1)
                scan, found = self.round(services, own_port, scan)
            row = next(iter(found.values()))
            out.append((row['product'], row['version']))
            print(f'RV2 WEEK {label} {week}: {row["outcome"]} {row["product"]} {row["version"]} read {str(row["read_at"])[:10]} by {row["read_by"]}; '
                  f'components {[(c["product"], c["version"]) for c in row["components"]]}; technologies {sorted(t.name for t in scan.subdomain_set.get().technologies.all())}')
            if week < count - 1:
                self.later(4)
        return scan.subdomain_set.get(), out

    def test_miniserv_replaced_by_nginx(self):
        old = web(page('ok', server='MiniServ/1.910'), page('no', 404, server='MiniServ/1.910'))
        sub, seen = self.weeks(svc('w', 443, UNNAMED_TLS, HIDE, old), svc('w', 443, UNNAMED_TLS, HIDE, NGINX_OFF), 'miniserv')
        self.assertEqual(seen[-1], ('nginx', ''))
        self.assertNotIn('Webmin MiniServ:1.910', [t.name for t in sub.technologies.all()])

    def test_grafana_replaced_by_kibana(self):
        sub, seen = self.weeks(svc('w', 443, UNNAMED_TLS, HIDE, GRAFANA, techs=('Grafana',)), svc('w', 443, UNNAMED_TLS, HIDE, KIBANA), 'grafana')
        self.assertNotEqual(seen[-1], ('Grafana', '10.2.3'))
        cve = pg('CVE-2099-3020', kev=True, cvss=9.8, vendor='Grafana', product='Grafana', ranges=({'introduced': '8.0.0', 'fixed': '10.4.0'},))
        self.assertEqual(matched(sub, cve), [])

    def test_nginx_named_by_the_port_scan_replaced_by_an_apache_it_cannot_name(self):
        sub, seen = self.weeks(svc('w', 443, http('nginx', '1.18.0', tls=True), HIDE, NGINX_118), svc('w', 443, UNNAMED_TLS, HIDE, APACHE_OFF), 'nginx to apache')
        self.assertEqual(seen[-1], ('Apache HTTP Server', ''))

    def test_control_the_same_with_no_finding(self):
        sub, _seen = self.weeks(svc('w', 443, http('nginx', '1.18.0', tls=True), HIDE, NGINX_118), svc('w', 443, UNNAMED_TLS, HIDE, APACHE_OFF), 'nginx to apache, CVE')
        cve = pg('CVE-2099-3021', kev=True, cvss=9.8, vendor='F5', product='nginx', ranges=({'introduced': '1.0.0', 'fixed': '1.20.1'},))
        self.assertEqual(matched(sub, cve), [])

    def test_nginx_that_hides_its_version(self):
        _sub, seen = self.weeks(svc('w', 443, UNNAMED_TLS, HIDE, NGINX_118), svc('w', 443, UNNAMED_TLS, HIDE, NGINX_OFF), 'hides')
        self.assertEqual(seen[-1], ('nginx', ''))

    def test_a_name_that_moved(self):
        _sub, seen = self.weeks(svc('w', 443, UNNAMED_TLS, HIDE, NGINX_118, address='192.0.2.77'), svc('w', 443, UNNAMED_TLS, HIDE, NGINX_OFF, address='192.0.2.78'), 'moved')
        self.assertEqual(seen[1], ('nginx', ''))


class OldSentinelLoses(VersionFixture, TestCase):
    """A Docker API on 2375 and a Grafana on 3000 beside a site on 443 and 80. The version source reads of these ports are not new in this stream."""

    def versions(self, own_port, rule=True):
        scan = self.host_scan(ports=((80, 'http', 'nginx', ''), (3000, 'http', 'Grafana', ''), (2375, 'docker', 'Docker', '')))
        fake = FakeScanner(kinds=['version_read'], responders={'version_read': responder(self.vtasks, by_path({'/version': DOCKER, '/api/health': GRAFANA_API}), own_port=own_port)})
        with fake, mock.patch('cveFeed.probes.recorrelate', return_value=0), mock.patch.object(
                web_answers, 'placed', **({'wraps': web_answers.placed} if rule else {'return_value': True})):
            version_sources.run_for_scan(scan.id, force=True)
        return sorted(ProbeObservation.objects.filter(port__in=(2375, 3000), kind='version').exclude(version='').values_list('port', 'version'))

    def test_control_with_the_new_sentinel(self):
        self.assertEqual(self.versions(True), [(2375, '24.0.7'), (3000, '10.2.3')])

    def test_control_without_the_rule(self):
        self.assertEqual(self.versions(False, rule=False), [(2375, '24.0.7'), (3000, '10.2.3')])

    def test_with_the_sentinels_in_service(self):
        self.assertEqual(self.versions(False), [(2375, '24.0.7'), (3000, '10.2.3')])


assert APACHE and STATED
