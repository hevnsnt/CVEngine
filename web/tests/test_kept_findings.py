"""What a check proved stays on its host while the check is off (cveFeed.kept_findings), and what the ports and templates that are left alone by default are not sent."""
import os
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi import sentinel_broker
from agentapi import sentinel_dispatch as dispatch
from agentapi import services as svc
from agentapi.auth import create_token
from agentapi.models import Agent
from agentapi.services import Ctx
from cveFeed import check_coverage, held_templates, kept_findings, node2shell_scan, nuclei_scan, port_ask, port_inventory, safe_tools, ssh_scan, udp_scan, validation, wpscan_scan
from cveFeed.models import HygieneFinding
from startScan.models import Port, ScanHistory, Subdomain, Vulnerability
from tests.fake_scanner import safe_info
from tests.test_proof_path import Base
from tests.test_safe_tools import Shipped
from tests.test_udp_scan import UdpBase

FOUND = {'vulnerable': True, 'reason': 'r', 'response': 'HTTP/1.1 200 OK', 'status_code': 200}


class KeptBase(Shipped, Base):
    def setUp(self):
        super().setUp()
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')

    def later(self, addresses=True):
        scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        copy = Subdomain.objects.create(name=self.sub.name, target_domain=self.domain, scan_history=scan, discovered_date=timezone.now())
        if addresses:
            copy.ip_addresses.set(self.sub.ip_addresses.all())
        return scan, copy

    def prove(self, days=9):
        node2shell_scan._record_finding(self.scan, self.sub, 'https://www.example.com', FOUND)
        when = timezone.now() - timedelta(days=days)
        Vulnerability.objects.filter(source='node2shell').update(discovered_date=when)
        ScanHistory.objects.filter(pk=self.scan.pk).update(start_scan_date=when)
        return when.date().isoformat()

    def finding(self, source='node2shell'):
        return Vulnerability.objects.get(source=source)


class KeptTests(KeptBase):
    def test_the_finding_moves_with_the_day_it_was_proven_and_says_the_check_is_off(self):
        day = self.prove()
        for _scan in range(2):  # the second scan keeps the day of the proof, not its own
            scan, _copy = self.later()
            node2shell_scan.run_for_scan(scan.pk)
            kept_findings.carry(scan)
            row = self.finding()
            self.assertEqual((row.scan_history_id, row.open_status), (scan.pk, True))
            note = kept_findings.note_of(row.description)
            self.assertEqual(note['proven_at'], day)
            self.assertIn(f'off now ({safe_tools.NODE2SHELL}=1', note['why'])
            self.assertEqual(row.description.count('Proven on'), 1)
        page = svc.list_hosts(Ctx(user=User.objects.create_superuser('kb', 'kb@example.test', 'x')), self.project.slug, {})
        shown = next(h for h in page['results'] if h['host'] == self.sub.name)
        self.assertEqual([v['kept']['proven_at'] for v in shown['vulns'] if v['kept']], [day])

    def test_a_check_that_is_on_and_has_not_run_again_keeps_it_too_without_saying_it_is_off(self):
        self.prove()
        scan, _copy = self.later()
        with mock.patch.dict(os.environ, {safe_tools.NODE2SHELL: '1'}):
            kept_findings.carry(scan)
        self.assertEqual(self.finding().scan_history_id, scan.pk)
        self.assertEqual(kept_findings.note_of(self.finding().description)['why'], 'It was not tested again since.')

    def test_a_finding_whose_port_or_address_is_gone_is_not_carried(self):
        self.prove()
        Port.objects.filter(ports__in=self.sub.ip_addresses.all()).update(state='closed')
        scan, _copy = self.later()
        self.assertEqual(kept_findings.carry(scan), 0)
        self.assertEqual(self.finding().scan_history_id, self.scan.pk)
        scan, _copy = self.later(addresses=False)
        self.assertEqual(kept_findings.carry(scan), 0)

    def test_a_host_that_was_tested_again_and_passed_loses_it(self):
        self.prove()
        scan, copy = self.later()
        node2shell_scan._close_finding(scan, copy)
        self.assertEqual(kept_findings.carry(scan), 0)
        self.assertEqual((self.finding().scan_history_id, self.finding().open_status), (self.scan.pk, False))

    def test_an_ssh_finding_goes_with_its_service(self):
        ip = self.sub.ip_addresses.get()
        ssh = Port.objects.create(number=22, service_name='ssh', state='open', protocol='tcp')
        ip.ports.add(ssh)
        Vulnerability.objects.create(source='ssh-probe', template_id=ssh_scan.BYPASS_TEMPLATE_ID, name='bypass', severity=4, open_status=True, target_domain=self.domain,
                                     scan_history=self.scan, subdomain=self.sub, http_url='ssh://192.0.2.10:22', extracted_results=['vuln-sshhole: uid=0'],
                                     discovered_date=timezone.now())
        scan, _copy = self.later()
        self.assertEqual(kept_findings.carry(scan), 1)
        self.assertIn(safe_tools.SSH, self.finding('ssh-probe').description)
        Port.objects.filter(pk=ssh.pk).update(service_name='http')  # a guess from the port table
        scan, _copy = self.later()
        self.assertEqual(kept_findings.carry(scan), 1)
        Port.objects.filter(pk=ssh.pk).update(extra={'method': 'probed'})  # the service said so itself
        scan, _copy = self.later()
        self.assertEqual(kept_findings.carry(scan), 0)

    def test_a_wordpress_finding_the_scan_looked_for_again_is_not_carried(self):
        report = {'interesting_findings': [{'url': 'https://www.example.com/wp-config.bak', 'to_s': 'Backup', 'type': 'config_backup', 'interesting_entries': [], 'references': {}}],
                  'version': {'number': '6.5'}}
        wpscan_scan.persist_report(self.scan, self.sub, 'https://www.example.com', report)
        scan, copy = self.later()
        wpscan_scan.persist_report(scan, copy, 'https://www.example.com', {'interesting_findings': [], 'version': {'number': '6.5'}})
        from cveFeed import ledger
        ledger.record(wpscan_scan.SERVICE, [copy.name], self.project.pk, scan)
        kept_findings.carry(scan)
        self.assertEqual(Vulnerability.objects.get(template_id='wpscan:config_backup').scan_history_id, self.scan.pk)


class SnmpTests(Shipped, UdpBase):
    def test_a_sweep_without_snmp_resolves_no_snmp_finding(self):
        ip = self.ip('192.0.2.40')
        ip.ports.add(Port.objects.create(number=161, protocol='udp', state='open', service_name='snmp', extra={'scripts': {'snmp-sysdescr': 'Linux box'}}))
        udp_scan.store_findings(ip)
        self.assertEqual(HygieneFinding.objects.get(check_name='udp_snmp_public').resolved_at, None)
        swept = {'ip': '192.0.2.40', 'status': 'up', 'scanned_udp': {53, 123}, 'extraports': ['closed'], 'ports': []}  # as shipped: 161 is not in the list
        udp_scan.record_run(ip, swept)
        udp_scan.store_findings(ip)
        self.assertEqual(ip.ports.get(number=161).state, 'open')
        self.assertEqual(HygieneFinding.objects.get(check_name='udp_snmp_public').resolved_at, None)


class IndustrialUdpTests(Shipped, UdpBase):
    def test_a_sweep_without_the_controllers_resolves_no_finding_of_one(self):
        ip = self.ip('192.0.2.41')
        for number, script, said in ((47808, 'bacnet-info', 'Vendor ID: Siemens (7)'), (9600, 'omron-info', 'Controller Model: CJ2M-CPU32')):
            ip.ports.add(Port.objects.create(number=number, protocol='udp', state='open', extra={'scripts': {script: said}}))
        udp_scan.store_findings(ip)
        swept = {'ip': '192.0.2.41', 'status': 'up', 'scanned_udp': set(udp_scan.ports()), 'extraports': ['closed'], 'ports': []}  # everything it asked is closed
        udp_scan.record_run(ip, swept)
        udp_scan.store_findings(ip)
        self.assertEqual(set(ip.ports.filter(protocol='udp', state='open').values_list('number', flat=True)), {9600, 47808})
        self.assertEqual(set(HygieneFinding.objects.filter(resolved_at=None).values_list('check_name', flat=True)), {'udp_bacnet', 'udp_omron'})
        with mock.patch.dict(os.environ, {safe_tools.NMAP_INDUSTRIAL: '1'}):  # asked again and closed: now it is an answer
            udp_scan.record_run(ip, {**swept, 'scanned_udp': set(udp_scan.ports())})
            udp_scan.store_findings(ip)
        self.assertFalse(HygieneFinding.objects.filter(resolved_at=None).exists())


class IndustrialPortTests(KeptBase):
    PORTS = tuple(sorted(safe_tools.INDUSTRIAL_PORTS))

    def setUp(self):
        super().setUp()
        self.ip = self.sub.ip_addresses.get()
        for number in (*self.PORTS, 8123):
            self.ip.ports.add(Port.objects.create(number=number, state='open', protocol='tcp', last_seen=timezone.now() - timedelta(days=1)))

    def test_no_probe_and_no_template_is_sent_to_an_industrial_port(self):
        with mock.patch('agentapi.sentinel_dispatch._hosts_of_task', return_value=[]) as sent:
            dispatch.try_nmap_verify(self.project, dispatch.nmap_verify_target('192.0.2.10', [*self.PORTS, 8123]))
            self.assertEqual(sent.call_args.args[2]['ports'], [8123])
            for port in self.PORTS:
                with self.assertRaises(ValueError):
                    dispatch.try_nmap_verify(self.project, dispatch.nmap_verify_target('192.0.2.10', [port]))
                said = validation.run_nmap_sv({'params': {'ip': '192.0.2.10', 'port': port, 'project_id': self.project.pk}})
                self.assertEqual(said['status'], 'failed')  # never a miss: nobody looked
                self.assertIn(safe_tools.NMAP_INDUSTRIAL, said['summary'])
                self.assertNotEqual(safe_tools.no_longer_allowed('nmap_verify', {'address': '192.0.2.10', 'ports': [port, 8123]}), '')  # one queued before the update
            self.assertEqual(sent.call_count, 1)
        numbers = {number for _host, number in nuclei_scan.scan_targets(self.scan)[2]}
        self.assertEqual(numbers & {*self.PORTS, 8123}, {8123})
        self.assertEqual(set(port_ask._due_ports().values_list('number', flat=True)) & {*self.PORTS, 8123}, {8123})

    def test_the_switch_brings_the_probe_back(self):
        with mock.patch.dict(os.environ, {safe_tools.NMAP_INDUSTRIAL: '1'}):
            self.assertLessEqual({*self.PORTS}, {number for _host, number in nuclei_scan.scan_targets(self.scan)[2]})
            self.assertLessEqual({*self.PORTS}, set(port_ask._due_ports().values_list('number', flat=True)))
            self.assertEqual(safe_tools.no_longer_allowed('nmap_verify', {'address': '192.0.2.10', 'ports': [*self.PORTS]}), '')

    def test_a_web_page_an_earlier_scan_named_on_9600_keeps_its_name(self):
        """9600 is an ordinary web port on some hosts. The SYN pass only knows nmap's port table, and that never replaces what a probe read."""
        page = self.ip.ports.get(number=9600)
        Port.objects.filter(pk=page.pk).update(service_name='http', product='nginx', version='1.26.1', extra={'method': 'probed'})
        port_inventory.persist_inventory([{'ip': '192.0.2.10', 'scanned': None, 'os_guess': '', 'ports': [
            {'number': n, 'protocol': 'tcp', 'state': 'open', 'service_name': name, 'method': 'table'} for n, name in ((9600, 'micromuse-ncpw'), (4911, 'unknown'))]}])
        page.refresh_from_db()
        self.assertEqual((page.service_name, page.product, page.version, page.state), ('http', 'nginx', '1.26.1', 'open'))
        self.assertEqual(self.ip.ports.get(number=4911).state, 'open')


class CoverageTests(KeptBase):
    def test_a_check_that_waits_for_a_newer_sentinel_says_so_and_names_nobody(self):
        token, _raw = create_token(User.objects.create_superuser('cv', 'cv@example.test', 'x'), 'cv')
        agent = Agent.objects.create(token=token, name='Remote-1', kind='scanner', status='active', scope={'orgs': [], 'projects': [self.project.slug], 'hosts': []},
                                     capabilities=['ssh_probe', 'nmap'], last_seen=timezone.now(), info={'features': ['credential_filter'], 'contract_version': 15})
        self.assertEqual(sentinel_broker.too_old_for(self.project), frozenset({'ssh_probe'}))
        self.assertNotIn('Remote-1', check_coverage.TOO_OLD)
        Agent.objects.filter(pk=agent.pk).update(info=safe_info())
        self.assertEqual(sentinel_broker.too_old_for(self.project), frozenset())


class TemplateLoginTests(SimpleTestCase):
    def setUp(self):
        from tests.test_safe_tools import as_shipped
        self.addCleanup(as_shipped().stop)

    def test_every_template_that_signs_in_is_held_until_the_owner_allows_it(self):
        paths = held_templates.logins()
        self.assertGreaterEqual(len(paths), 50)
        held = held_templates.held_paths()
        for path in paths:
            self.assertNotEqual(held_templates.state(path)[0], held_templates.UNJUDGED, f'{path}: its text is not the one that was read')
            self.assertTrue(held_templates.held(path), path)
            self.assertIn(path, held)
        with mock.patch.dict(os.environ, {safe_tools.TEMPLATE_LOGINS: '1'}):
            free = [path for path in paths if path not in held_templates.held_paths()]
        self.assertIn('http/default-logins/wildfly/wildfly-default-login.yaml', free)
