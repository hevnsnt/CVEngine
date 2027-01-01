"""A port that was asked and said nothing, on an address that accepts everything, is no service (cveFeed.port_flood.sort_ports): what is scanned, counted,
shown and closed. What must never be hidden or closed is in test_real_ports_evidence, the asking in test_port_ask."""
from io import StringIO
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlencode

from django.contrib.auth.models import User
from django.core.management import call_command
from django.db import connection
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi.auth import create_token
from cveFeed import (
    changes,
    check_coverage,
    cleartext,
    db_exposure,
    inventory_counts,
    network_detection,
    nuclei_scan,
    port_flood,
    port_inventory,
    port_stage,
    port_trim,
    probes,
    report_data,
    route_auth,
    scoring,
    tls_audit,
    upgrade_backfills,
    validation,
    version_sources,
    vhost_scan,
    views,
    web_shot,
)
from cveFeed.models import CVEEntry, CVEMatch, FindingAuditEvent, HostState, HygieneFinding, TlsCertificate
from cvengine import tasks
from dashboard.models import Org, Project, ProjectMembership
from scanEngine.models import EngineType
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, Vulnerability, open_ports, open_services
from targetApp.models import Domain
from tests.test_agentapi import call

NOTE = 'This address accepts connections on every port, 2 real services found.'
# port numbers a scanner would be drawn to by the number alone: databases, TLS, web, FTP, RDP
TEMPTING = (21, 22, 23, 465, 993, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 9200, 27017)


def quiet(number, **kw):
    return Port(number=number, state='open', protocol='tcp', **kw)


def wrapped(number):
    return quiet(number, service_name='tcpwrapped', extra={'method': 'probed'})


def front_end(asked=False):
    """The measured shape: 564 open ports, 2 with a service, 498 tcpwrapped and 64 with no name. ``asked``: a service probe asked those 64 too."""
    numbers = [n for n in (*TEMPTING, *range(10000, 11000)) if n not in (80, 443)][:562]
    return [quiet(80, service_name='http', product='gws', extra={'method': 'probed'}), quiet(443, service_name='https', tls={'subject': 'example.com'}),
            *[wrapped(n) for n in numbers[:498]], *[quiet(n, extra={'asked': 1} if asked else {}) for n in numbers[498:]]]


def busy_server(silent=0):
    return [quiet(1000 + n, service_name='http', product='nginx', version='1.28.0') for n in range(60)] + [wrapped(3000 + n) for n in range(silent)]


class RuleTests(SimpleTestCase):
    def sizes(self, ports):
        return tuple(len(rows) for rows in port_flood.sort_ports(ports))

    def test_what_proves_a_port(self):
        for kw in ({'banner': '220 ready'}, {'product': 'nginx'}, {'tls': {'subject': 'x'}}, {'http': {'status': 200}}, {'extra': {'tunnel': 'ssl'}},
                   {'service_name': 'ssh', 'extra': {'method': 'probed'}}, {'extra': {'scripts': {'banner': 'hello'}}}, {'service_extra': 'protocol 2.0'},
                   {'service_name': 'ssl/tcpwrapped'}, {'extra': {'db': {'x': 1}}}, {'cpe': 'cpe:/a:x:y'}):
            self.assertTrue(port_flood.proven(quiet(1, **kw)), kw)
        for kw in ({}, {'service_name': 'tcpwrapped', 'extra': {'method': 'probed'}}, {'service_name': 'unknown', 'extra': {'method': 'probed'}},
                   {'service_name': 'mysql', 'extra': {'method': 'table'}}, {'service_name': 'https'}, {'extra': {'scripts': {'x': 'ERROR: failed'}}},
                   {'extra': {'cpes': [], 'ostype': '', 'method': ''}}):
            self.assertFalse(port_flood.proven(quiet(1, **kw)), kw)

    def test_the_shape_decides_not_the_count(self):
        self.assertEqual(self.sizes(front_end(asked=True)), (2, 562))
        self.assertEqual(self.sizes(front_end()), (66, 498))  # the 64 nobody asked are services until they are asked
        self.assertEqual(self.sizes(busy_server()), (60, 0))
        self.assertEqual(self.sizes(busy_server(silent=100)), (160, 0))  # quiet ports of a real server stay
        self.assertEqual(self.sizes([wrapped(n) for n in range(1, 25)]), (24, 0))
        self.assertEqual(self.sizes([wrapped(n) for n in range(1, 26)]), (0, 25))
        self.assertEqual(self.sizes([quiet(n) for n in range(1, 1001)]), (1000, 0))  # nobody asked these: their number says nothing
        self.assertEqual(self.sizes([quiet(n, extra={'asked': 1}) for n in range(1, 1001)]), (1000, 0))  # silent, but none closed the line: not that shape
        for real, sizes in ((26, (126, 0)), (25, (25, 100))):  # four silent ports for each real one
            self.assertEqual(self.sizes([wrapped(n) for n in range(1, 101)] + [quiet(n, product='x') for n in range(200, 200 + real)]), sizes)
        self.assertEqual(self.sizes([quiet(9999)]), (1, 0))

    def test_udp_and_closed_ports_take_no_part(self):
        udp = [Port(number=n, state='open', protocol='udp') for n in range(1, 101)]
        self.assertEqual(self.sizes(udp), (100, 0))
        self.assertEqual(self.sizes([Port(number=n, state='closed', protocol='tcp') for n in range(1, 101)]), (0, 0))

    def test_the_line(self):
        self.assertEqual(port_flood.note_for(front_end(asked=True)), NOTE)
        self.assertEqual(port_flood.note_for(front_end()), NOTE + ' 64 more ports are not asked yet and count as open until then.')
        self.assertEqual(port_flood.note_for([wrapped(n) for n in range(60)]), 'This address accepts connections on every port, no real services found.')
        self.assertEqual(port_flood.note_for(busy_server(100)), '')


class Fixture(TestCase):
    ASKED = False  # whether a service probe asked the 64 nameless ports of the front end

    @classmethod
    def tearDownClass(cls):
        """Some of these tests store hundreds of thousands of ports. Rolled back, the dead rows stay in the tables, and every read of the test classes that
        follow in the same database goes over them: one test that takes a second took four minutes on CI, longer than its fake Sentinel counts as live."""
        super().tearDownClass()
        cls.on_tables('VACUUM')

    @staticmethod
    def on_tables(command):
        tables = [model._meta.db_table for model in (Port, IpAddress, IpAddress.ports.through, Subdomain, Subdomain.ip_addresses.through)]
        with connection.cursor() as cursor:
            cursor.execute(f'{command} ' + ', '.join(f'"{table}"' for table in tables))

    def counted(self):
        """Give the database the real size of what a test just stored. Its own background ANALYZE does not see the rows of a test's transaction: when it ran in
        the middle it wrote down empty tables, and one read of 17,000 ports then took over a minute for one second (the part of a CI run that never ended).
        This one sees them, and holds the background one off until the test is over."""
        self.on_tables('ANALYZE')

    def setUp(self):
        now = timezone.now()
        self.org = Org.objects.create(name='RP', slug='rp')
        self.project = Project.objects.create(name='RP', slug='rpp', insert_date=now, org=self.org)
        self.domain = Domain.objects.create(name='example.com', project=self.project, insert_date=now)
        engine = EngineType.objects.create(engine_name='rp', yaml_configuration='x', default_engine=True)
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=now, scan_status=2, tasks=[], results_dir='x')
        self.flooded, self.edge = self.host('edge.example.com', '192.0.2.10', front_end(self.ASKED))
        self.busy, _ = self.host('busy.example.com', '192.0.2.20', busy_server())
        self.normal, _ = self.host('one.example.com', '192.0.2.30', [quiet(22, service_name='ssh', product='OpenSSH'), quiet(9999)])

    def host(self, name, address, ports):
        ip = IpAddress.objects.create(address=address, org=self.org)
        for port in ports:
            port.ip_address = ip
        Port.objects.bulk_create(ports)
        ip.ports.add(*ports)
        sub = Subdomain.objects.create(name=name, target_domain=self.domain, scan_history=self.scan)
        sub.ip_addresses.add(ip)
        return ip, sub

    def fresh(self, sub):
        return Subdomain.objects.prefetch_related('ip_addresses__ports', 'technologies').get(pk=sub.pk)

    def targets(self):
        return nuclei_scan.build_targets(*nuclei_scan.scan_targets(self.scan))


class TargetTests(Fixture):
    ASKED = True

    def check_targets(self):
        got = self.targets()
        edge = [t for t in got if t.startswith(('edge.', '192.0.2.10'))]
        self.assertEqual(edge, ['edge.example.com', '192.0.2.10'])  # ports 80 and 443 are what the bare host is probed on
        self.assertEqual(sorted(p for h, p in nuclei_scan.scan_targets(self.scan)[2] if h == 'edge.example.com'), [80, 443])
        self.assertEqual(len([t for t in got if t.startswith('busy.example.com:')]), 60)
        self.assertIn('one.example.com:9999', got)
        self.assertEqual(nuclei_scan._target_strings(self.fresh(self.edge)), ['edge.example.com'])
        self.assertEqual([t for t in network_detection.candidate_targets(self.scan)[0] if t.startswith('edge.')], [])

    def test_no_template_pass_is_aimed_at_an_unproven_port_before_or_after_the_upgrade_step(self):
        self.check_targets()
        port_trim.settle()
        self.check_targets()

    def test_no_other_scanner_is_either(self):
        for settled in (False, True):
            if settled:
                port_trim.settle()
            with self.subTest(settled=settled):
                sub = self.fresh(self.edge)
                self.assertEqual(sorted(p.number for p in open_ports(sub.ip_addresses.all()[0])), [80, 443])
                self.assertEqual(route_auth.web_bases(sub, limit=None), ['https://edge.example.com', 'http://edge.example.com'])
                self.assertEqual(web_shot.web_targets(sub), [('https', 443), ('http', 80)])
                self.assertEqual(vhost_scan.web_base(sub.ip_addresses.all()[0]), ('https', 443))
                self.assertEqual(probes.unidentified_port_leads(sub), [])
                self.assertEqual({p.number for _a, p in version_sources._ports(sub)}, {80, 443})
                self.assertEqual([p for p in open_ports(sub.ip_addresses.all()[0]) if db_exposure.checker_for(p)], [])
                self.assertEqual([t[1] for t in tls_audit.targets(self.project.pk) if t[0] == 'edge.example.com'], [443])
                self.assertEqual([p.number for a in check_coverage.HostFacts.from_rows(sub, [], self.project.pk).addresses.values() for p in a.ports], [80, 443])
                with mock.patch('targetApp.target_types.is_public_address', return_value=True):  # the test's addresses are documentation ones
                    self.assertEqual(scoring._exposure(sub)['open_ports'], [80, 443])

    def test_a_validation_only_names_proven_ports(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2026-0001')
        match = CVEMatch.objects.create(cve_entry=cve, subdomain=self.edge, source='port', evidence={'ip': '192.0.2.10', 'port': 443})

        class Row:
            kind, host, project_id = 'cve_match', 'edge.example.com', self.project.pk
        self.assertEqual([c['port'] for c in validation.subject_for(Row, match)['candidate_services']], [80, 443])

    def test_an_inventory_of_the_measured_shape_loses_its_port_targets(self):
        for n in range(1, 6):
            self.host(f'edge{n}.example.com', f'192.0.2.{100 + n}', front_end(asked=True))
        self.counted()
        every = {(s.name, p.number) for s in Subdomain.objects.all() for ip in s.ip_addresses.all() for p in ip.ports.all()}
        names, ips, ports = nuclei_scan.scan_targets(self.scan)
        before, after = len(nuclei_scan.build_targets(names, ips, every)), len(nuclei_scan.build_targets(names, ips, ports))
        self.assertEqual((before, after), (16 + 6 * 562 + 62, 16 + 62))


class SettleTests(Fixture):
    ASKED = True

    def states(self, ip):
        return dict(ip.ports.values_list('number', 'state'))

    def test_the_upgrade_step_on_both_shapes_twice(self):
        out = StringIO()
        call_command('settle_unproven_ports', stdout=out)
        self.assertIn('Dry run: 1 addresses accept connections on every port, with 2 real services; 562 of their 562 unproven ports would be set aside', out.getvalue())
        self.assertFalse(Port.objects.filter(state='unproven').exists())
        call_command('settle_unproven_ports', '--apply', stdout=out)
        self.assertEqual(sorted(n for n, s in self.states(self.flooded).items() if s == 'open'), [80, 443])
        self.assertEqual(self.flooded.ports.count(), 564)  # the raw count stays
        self.assertEqual(self.busy.ports.filter(state='open').count(), 60)
        self.assertEqual(self.states(self.normal), {22: 'open', 9999: 'open'})
        again = port_trim.settle()
        self.assertEqual((again['set_aside'], again['restored'], again['closed'], again['unproven']), (0, 0, 0, 562))
        self.assertIn('settle_unproven_ports', upgrade_backfills.BACKFILLS)

    def test_only_a_low_finding_with_no_evidence_of_its_own_closes(self):
        def vuln(port, **kw):
            return Vulnerability.objects.create(target_domain=self.domain, scan_history=self.scan, subdomain=self.edge, source='nuclei', severity=1, open_status=True,
                                                name=f'on {port}', http_url=f'edge.example.com:{port}', **kw)
        hit, read, web = vuln(3306), vuln(9200, response='HTTP/1.1 200 OK'), vuln(443)
        cve = CVEEntry.objects.create(cve_id='CVE-2026-0002', cvss=3.1)

        def on_port(port, **kw):
            entry = CVEEntry.objects.create(cve_id=f'CVE-2026-1{port}', **kw)
            return CVEMatch.objects.create(cve_entry=entry, subdomain=self.edge, source='port', evidence={'port': port})
        medium, unscored, exploited = on_port(6379, cvss=5.0), on_port(27017), on_port(1433, cvss=3.1, kev=True)
        match = CVEMatch.objects.create(cve_entry=cve, subdomain=self.edge, source='port', evidence={'port': 5432})
        kept = CVEMatch.objects.create(cve_entry=cve, subdomain=self.edge, source='tech')
        telnet = HygieneFinding.objects.create(domain=self.domain, host='edge.example.com', check_name='cleartext_telnet', title='t', evidence={'port': 23, 'ports': [23]})
        tls = HygieneFinding.objects.create(domain=self.domain, host='edge.example.com:993', check_name=tls_audit.NO_HANDSHAKE, title='t')
        ftp = HygieneFinding.objects.create(domain=self.domain, host='edge.example.com', check_name='cleartext_ftp', title='t', severity=2, evidence={'port': 21})
        spf = HygieneFinding.objects.create(domain=self.domain, host='edge.example.com', check_name='spf_missing', title='t')
        TlsCertificate.objects.create(domain=self.domain, host='edge.example.com', port=8443)
        out = port_trim.settle()
        self.assertEqual((out['closed'], out['kept']), (3, 7))
        for row, port in ((match, 5432), (telnet, 23), (tls, 993)):
            row.refresh_from_db()
            self.assertEqual(row.remediation_status, 'fixed')
            self.assertEqual(row.remediation_note, 'Closed automatically: this address accepts connections on every port and nothing was ever read from '
                                                   f'port {port}, so no service is known to be there.')
        for row in (hit, read, web, kept, spf, medium, unscored, exploited, ftp):
            row.refresh_from_db()
            self.assertEqual(row.remediation_status, 'open')
        # a scanner's hit, with or without its response, and a certificate were read from the port. The others are open findings this step does not close:
        # their ports stay services, so the scans go on testing them
        self.assertEqual(sorted(n for n, s in self.states(self.flooded).items() if s == 'open'), [21, 80, 443, 1433, 3306, 6379, 8443, 9200, 27017])
        self.assertLessEqual({f'edge.example.com:{n}' for n in (21, 1433, 3306, 6379, 9200, 27017)}, set(self.targets()))
        self.assertEqual(FindingAuditEvent.objects.filter(after__by=port_trim.BY).count(), 3)
        self.assertEqual(port_trim.settle()['closed'], 0)

    def test_no_port_is_reported_closed(self):
        old = changes.host_state(self.fresh(self.edge))
        old['ips']['192.0.2.10'] = {'ports': {f'{p.number}/tcp': {'service': p.service_name or '', 'product': p.product, 'version': ''} for p in self.flooded.ports.all()}}
        row = HostState.objects.create(project=self.project, domain=self.domain, host='edge.example.com', state=old, fingerprint=changes.fingerprint(old))
        new = changes.host_state(self.fresh(self.edge))
        self.assertEqual(changes.diff_states(old, new), [])
        port_trim.settle()
        row.refresh_from_db()
        self.assertEqual((row.state, row.fingerprint), (new, changes.fingerprint(new)))

    def test_the_trim_keeps_every_proven_service(self):
        Port.objects.filter(pk__in=[p.pk for p in self.flooded.ports.filter(number=10500)]).update(banner='220 ready')
        port_trim.trim(apply=True)
        self.assertEqual(self.flooded.ports.count(), 100)
        self.assertTrue(self.flooded.ports.filter(number=10500).exists())


class ScanTests(Fixture):
    """A port report over an address that accepts everything."""

    def report(self, records, **kw):
        port_inventory.persist_inventory([{'ip': '192.0.2.40', 'os_guess': '', 'ports': records, **kw}], org_id=self.org.pk)
        return IpAddress.objects.get(address='192.0.2.40')

    def record(self, number, name='tcpwrapped', **kw):
        return {'number': number, 'state': 'open', 'protocol': 'tcp', 'service_name': name, 'method': 'probed', **kw}

    def test_a_report_settles_the_address_and_a_port_that_speaks_comes_back(self):
        ip = self.report([self.record(443, 'https', product='nginx'), *[self.record(n) for n in range(2000, 2100)]])
        self.assertEqual([p.number for p in open_services(ip)], [443])
        self.assertEqual(ip.ports.filter(state='unproven').count(), 100)
        self.assertEqual(len(port_stage.known_open_ports(['192.0.2.40'], self.org.pk)['192.0.2.40']), 101)  # a later sweep does not call them new
        ip = self.report([self.record(443, 'https', product='nginx'), self.record(2000, 'ssh', product='OpenSSH'), *[self.record(n) for n in range(2001, 2100)]])
        self.assertEqual(sorted(ip.ports.filter(state='open').values_list('number', flat=True)), [443, 2000])
        self.assertEqual(ip.ports.filter(state='unproven').count(), 99)

    def test_an_address_that_stops_accepting_everything_shows_its_quiet_port_again(self):
        self.report([self.record(n) for n in range(2000, 2100)])
        ip = self.report([self.record(2000)], scanned=set(range(1, 65536)), extraports=['closed'])
        self.assertEqual([p.number for p in open_services(ip)], [2000])
        self.assertEqual(ip.ports.filter(state='closed').count(), 99)

    def test_a_cut_port_list_closes_nothing(self):
        self.report([self.record(8443, 'https', product='nginx')])
        ip = self.report([self.record(n) for n in range(1, 101)], scanned=set(range(1, 65536)), port_list_truncated=True)
        self.assertEqual([p.number for p in open_services(ip)], [8443])


class DiscoveryTests(Fixture):
    """The discovery writers (cvengine.tasks): a new port is a service until it is asked, and an HTTP answer proves one."""

    def test_a_new_port_of_an_address_that_accepts_everything_is_a_service_until_it_is_asked(self):
        ctx = {'scan_history_id': self.scan.id, 'domain_id': self.domain.id}
        port_trim.settle()
        added = Port(number=20000, service_name='http')
        tasks.create_ports([(self.flooded.pk, added)])
        port_trim.settle()
        added.refresh_from_db()
        self.assertEqual(added.state, 'open')
        Port.objects.filter(pk=added.pk).update(extra={'asked': 1})
        port_trim.settle()
        added.refresh_from_db()
        self.assertEqual(added.state, 'unproven')
        rec = {'host': 'edge.example.com', 'port': 20000, 'url': 'http://edge.example.com:20000/', 'status': 200, 'title': 't', 'webserver': 'nginx',
               'content_type': '', 'location': ''}
        tasks._persist_bbot_http(SimpleNamespace(http=[rec]), ctx, {})
        added.refresh_from_db()
        self.assertEqual((added.state, added.http['status']), ('open', 200))


class CountTests(Fixture):
    ASKED = True

    def setUp(self):
        super().setUp()
        port_trim.settle()
        user = User.objects.create_user('rp-user', password='x')
        ProjectMembership.objects.create(user=user, project=self.project, role='user')
        self.token = create_token(user, 'rp')[1]

    def search(self, q):
        status, data = call(self.token, 'GET', '/api/v1/projects/rpp/search?' + urlencode({'q': q}))
        self.assertEqual(status, 200, data)
        return data

    def test_the_api_lists_services_and_one_line(self):
        (host,) = self.search('host:edge.example.com')['results']
        (ip,) = host['ips']
        self.assertEqual(sorted(p['number'] for p in ip['ports']), [80, 443])
        self.assertEqual((ip['open_ports_total'], ip['unproven_ports'], ip['unasked_ports'], ip['ports_note']), (564, 562, 0, NOTE))
        (host,) = self.search('host:one.example.com')['results']
        self.assertEqual((host['ips'][0]['open_ports_total'], host['ips'][0]['unproven_ports'], host['ips'][0]['ports_note']), (2, 0, ''))

    def test_search_and_totals_count_services(self):
        self.assertEqual(self.search('port:3306')['results'], [])
        self.assertEqual([h['host'] for h in self.search('port:9999')['results']], ['one.example.com'])
        self.assertEqual(views.discovery_counts()['ports'], 2 + 60 + 2)
        self.assertEqual(sum(len(v) for v in inventory_counts._open_ports([self.flooded.pk]).values()), 2)

    def test_the_report_counts_services_and_says_the_line(self):
        rows = report_data._hosts(self.project, None, {}, 10)[1]
        row = next(r for r in rows if r['host'] == 'edge.example.com')
        self.assertEqual((row['port_count'], row['ports_notes']), (2, [NOTE]))

    def test_the_note_finding_still_stands_and_a_busy_server_has_none(self):
        self.host('many.example.com', '192.0.2.50', [quiet(n, product='nginx') for n in range(1, 151)])
        found = port_flood.findings_for(self.domain)
        self.assertEqual([f.host for f in found], ['edge.example.com'])
        self.assertEqual((found[0].evidence['open_ports_kept'], found[0].evidence['real_services']), (564, 2))
        self.assertIn('192.0.2.10', cleartext._responders({self.flooded.pk}))
