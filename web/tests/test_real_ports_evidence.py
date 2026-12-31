"""What the real ports rule (cveFeed.port_flood) must never do: hide a real service or close a real finding. From the independent review of the change."""
from unittest import mock

from django.utils import timezone

from agentapi import sentinel_dispatch as dispatch
from cveFeed import changes, network_detection, port_inventory, port_stage, port_trim, probes
from cveFeed.models import CVEEntry, CVEMatch, HygieneFinding, RouteAuth, Triage
from startScan.models import IpAddress, Port, Vulnerability, open_ports, open_services
from tests.test_fullscan import sweep_ip_with, xml
from tests.test_real_ports import Fixture, quiet, wrapped

NODE_PORTS = list(range(30000, 30060))  # 60 published services of a Kubernetes or Docker host


class RealServerTests(Fixture):
    """Q9. A real server with 60 services on high ports, in the order the product meets them: port discovery first (numbers only), then the fingerprint pass,
    which is sent addresses and no port numbers, so it asks nmap's top thousand ports and 37 more."""

    def discovered(self, high=NODE_PORTS):
        ip, sub = self.host('k8s.example.com', '192.0.2.77', [])
        port_stage.persist_open_ports({'192.0.2.77': [22, 443, *high]}, self.org.pk)
        port_inventory.persist_inventory([{'ip': '192.0.2.77', 'os_guess': '', 'ports': [
            {'number': 22, 'state': 'open', 'protocol': 'tcp', 'service_name': 'ssh', 'product': 'OpenSSH', 'version': '9.6', 'method': 'probed'},
            {'number': 443, 'state': 'open', 'protocol': 'tcp', 'service_name': 'https', 'product': 'nginx', 'method': 'probed', 'tunnel': 'ssl'}]}], org_id=self.org.pk)
        return ip, self.fresh(sub)

    def aimed_at(self):
        return {t for t in self.targets() if t.startswith('k8s.example.com:')}

    def test_control_45_unasked_ports_are_scanned(self):
        self.discovered(NODE_PORTS[:45])
        self.assertEqual(len(self.aimed_at()), 45 + 1)  # and 22

    def test_the_services_of_a_real_server_nobody_asked_yet_are_still_looked_at(self):
        ip, sub = self.discovered()
        asked = self.aimed_at() | {str(e['target']) for e in probes.plan_for_host(sub, limit=None)} | set(network_detection.candidate_targets(self.scan)[0])
        self.assertTrue(any(str(n) in a for n in NODE_PORTS for a in asked), f'{len(open_services(ip))} services of 62, and no scanner is aimed at any of the 60')

    def test_the_full_sweep_brings_them_to_the_fingerprint_pass(self):
        ip, _sub = self.discovered()
        fingerprinted = []
        report = xml('192.0.2.77', [(n, 'unknown') for n in (22, 443, *NODE_PORTS)])
        out = sweep_ip_with(ip, lambda *a: report, fingerprint_runner=lambda t, f, h: fingerprinted.append(f) or xml('192.0.2.77', []), pipeline=lambda d, n: None)
        self.assertTrue(out['ok'], out)
        self.assertTrue(fingerprinted, 'every one of them is "known" already, so nothing is fingerprinted')

    def test_the_fingerprint_pass_is_told_the_ports(self):
        """The Sentinel takes ``ports`` for an nmap task (client/daemon.py); the server never sends it."""
        self.discovered()
        sent = []

        def answer(project, kind, target, **kw):
            sent.append(target)
            return dispatch.Result({'hosts': [{'ip': '192.0.2.77', 'os_guess': '', 'ports': []}]})
        with mock.patch('agentapi.sentinel_dispatch.any_scanner_for', return_value=True), mock.patch('agentapi.sentinel_dispatch.dispatch_or_none', side_effect=answer):
            dispatch.try_nmap(self.project, self.scan, ['192.0.2.77'], org_id=self.org.pk)
        self.assertIn('ports', sent[0])

    def test_sixty_new_ports_on_a_known_host_are_a_change(self):
        """Somebody published 60 services overnight. Nothing says so: no change, so no alert and no retest."""
        _ip, sub = self.host('grows.example.com', '192.0.2.78', [quiet(22, service_name='ssh', product='OpenSSH')])
        before = changes.host_state(self.fresh(sub))
        port_stage.persist_open_ports({'192.0.2.78': [22, *NODE_PORTS]}, self.org.pk)
        found = changes.diff_states(before, changes.host_state(self.fresh(sub)))
        self.assertIn('port_opened', {row[0] for row in found})


class BalancerTests(Fixture):
    """Q9, Q10. Three real services among 500 accepting ports."""

    def test_a_web_port_that_answers_only_by_name_is_a_service(self):
        """nmap asks by address and gets tcpwrapped (no SNI). The route check asked by name and read a page on 8443."""
        RouteAuth.objects.create(project=self.project, domain=self.domain, host='edge.example.com', url='https://edge.example.com:8443/admin', path='/admin',
                                 auth_state='open', http_status=200, title='Admin')
        port_trim.settle()
        self.assertIn(8443, [p.number for p in open_ports(self.flooded)])

    def test_a_set_aside_port_outside_the_top_thousand_is_asked_again_by_something(self):
        port_trim.settle()
        sub = self.fresh(self.edge)
        planned = {e['target'].get('port') for e in probes.plan_for_host(sub, limit=None) if 'port' in e['target']}
        aside = set(self.flooded.ports.filter(state='unproven', number__gte=10000).values_list('number', flat=True))
        self.assertTrue(aside)
        self.assertTrue((planned & aside) or [t for t in self.targets() if t.startswith('edge.example.com:')])

    def test_the_cut_of_a_sweep_keeps_a_port_that_said_something(self):
        report = ('<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><ports>'
                  + ''.join(f'<port protocol="tcp" portid="{n}"><state state="open"/><service name="tcpwrapped" method="probed"/></port>' for n in range(1, 501))
                  + '<port protocol="tcp" portid="30022"><state state="open"/><service name="ssh" product="OpenSSH" version="8.0" method="probed"/></port></ports></host>'
                  '<runstats><finished exit="success"/></runstats></nmaprun>')
        (host,) = dispatch.nmap_hosts(report, '192.0.2.10')
        self.assertIn(30022, [p['number'] for p in host['ports']])

    def test_ipv6_and_udp_follow_the_same_rule(self):
        ip, _ = self.host('six.example.com', '2001:db8::10', [wrapped(n) for n in range(1, 101)] + [Port(number=n, state='open', protocol='udp') for n in range(1, 61)])
        port_trim.settle()
        self.assertEqual((ip.ports.filter(state='unproven', protocol='tcp').count(), ip.ports.filter(state='open', protocol='udp').count()), (100, 60))

    def test_tls_only_ports_are_services(self):
        ip, _ = self.host('tls.example.com', '192.0.2.90', [wrapped(n) for n in range(1, 101)] + [quiet(9443, service_name='tcpwrapped', extra={'method': 'probed', 'tunnel': 'ssl'})])
        port_trim.settle()
        self.assertEqual([p.number for p in open_ports(ip)], [9443])


class ClosureTests(Fixture):
    """Q11. What the upgrade step closes."""

    def closed(self, row):
        port_trim.settle()
        row.refresh_from_db()
        return row.remediation_status

    def test_a_critical_template_hit_with_its_matcher_is_not_closed(self):
        """A template hit IS an answer that was read. The response is missing for a signed-in pass (parse_nuclei_jsonl evidence=False) and for every row
        stored before the field existed."""
        row = Vulnerability.objects.create(target_domain=self.domain, scan_history=self.scan, subdomain=self.edge, source='nuclei', severity=4, open_status=True, type='tcp',
                                           name='Redis Server - Unauthenticated Access', template_id='exposed-redis', matcher_name='redis', http_url='edge.example.com:6379')
        self.assertEqual(self.closed(row), 'open')

    def test_a_finding_with_no_source_written_down_is_not_closed(self):
        row = Vulnerability.objects.create(target_domain=self.domain, scan_history=self.scan, subdomain=self.edge, source=None, severity=4, open_status=True,
                                           name='Exposed admin', http_url='https://edge.example.com:9200/')
        self.assertEqual(self.closed(row), 'open')

    def test_a_cve_match_a_check_proved_is_not_closed(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2026-0007')
        match = CVEMatch.objects.create(cve_entry=cve, subdomain=self.edge, source='port', evidence={'ip': '192.0.2.10', 'port': 5432}, template_result='vulnerable',
                                        template_id='CVE-2026-0007', template_tested_at=timezone.now())
        Triage.objects.create(project=self.project, kind='cve_match', match=match, host='edge.example.com', signature='s', validation_status='hit',
                              validation_steps=[{'kind': 'nuclei_template', 'target': 'edge.example.com:5432', 'result': 'hit'}])
        self.assertEqual(self.closed(match), 'open')

    def test_a_cleartext_finding_that_keeps_its_greeting_is_not_closed(self):
        row = HygieneFinding.objects.create(domain=self.domain, host='edge.example.com', check_name='cleartext_telnet', title='t', evidence={
            'port': 23, 'ports': [23], 'verified': True, 'identified': 'banner', 'banner': 'Welcome login:'})
        self.assertEqual(self.closed(row), 'open')

    def test_a_port_row_shared_with_an_ordinary_address_keeps_its_state_there(self):
        """Older code linked one Port row to several addresses (``port_rows.release_ports`` exists for them)."""
        shared = self.flooded.ports.get(number=9200)
        self.normal.ports.add(shared)
        self.assertIn(9200, [p.number for p in open_ports(self.normal)])
        port_trim.settle()
        self.assertIn(9200, [p.number for p in open_ports(IpAddress.objects.get(pk=self.normal.pk))])

    def test_the_two_bugs_the_builder_fixed(self):
        ip, _ = self.host('many.example.com', '192.0.2.60', [quiet(n, product='nginx') for n in range(1, 161)])
        port_trim.trim(apply=True)
        self.assertEqual(ip.ports.count(), 160)
        port_inventory.persist_inventory([{'ip': '192.0.2.60', 'os_guess': '', 'scanned': set(range(1, 65536)), 'port_list_truncated': True,
                                           'ports': [{'number': n, 'state': 'open', 'protocol': 'tcp'} for n in range(1, 101)]}], org_id=self.org.pk)
        self.assertEqual(ip.ports.filter(state='open').count(), 160)


class CountTests(Fixture):
    """Q12. Readers in SQL and readers in Python agree on what is a service, before and after the step."""

    def test_sql_and_python_readers_agree(self):
        from cveFeed import inventory_counts
        for settled in (False, True):
            if settled:
                port_trim.settle()
            with self.subTest(settled=settled):
                sql = sum(len(v) for v in inventory_counts._open_ports([self.flooded.pk, self.busy.pk, self.normal.pk]).values())
                python = sum(len(open_services(IpAddress.objects.get(pk=ip.pk))) for ip in (self.flooded, self.busy, self.normal))
                self.assertEqual(sql, python)

    def test_the_host_review_key_does_not_move_with_the_step(self):
        from cveFeed import host_review
        before = host_review.services_digest(self.fresh(self.edge))
        port_trim.settle()
        self.assertEqual(host_review.services_digest(self.fresh(self.edge)), before)


class RoundTwoTests(Fixture):
    def test_a_server_with_60_common_services_is_whole_before_and_after_the_fingerprint_pass(self):
        numbers = list(range(1000, 1060))
        port_stage.persist_open_ports({'192.0.2.70': numbers}, self.org.pk)
        ip = IpAddress.objects.get(address='192.0.2.70')
        self.assertEqual(ip.ports.filter(state='open').count(), 60)  # nobody asked them yet: they are services
        port_inventory.persist_inventory([{'ip': '192.0.2.70', 'os_guess': '', 'ports': [
            {'number': n, 'state': 'open', 'protocol': 'tcp', 'service_name': 'http', 'product': 'nginx', 'method': 'probed'} for n in numbers]}], org_id=self.org.pk)
        self.assertEqual(ip.ports.filter(state='open').count(), 60)
