"""No scanner tool changes something on a target, locks an account or can crash a service until the owner of the server switches it on (cveFeed.safe_tools): what
each task says, which Sentinel is given it, and what a finding and a host say while a check is off."""
import os
import re
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi import once_a_day, sentinel_broker, sentinel_stream
from agentapi import sentinel_dispatch as dispatch
from agentapi.auth import create_token
from agentapi.models import Agent, SentinelTask
from agentapi.services import Ctx
from cveFeed import check_outcome, node2shell_scan, proof, safe_tools, ssh_scan
from cveFeed.models import CVEDetection, CVEEntry, CVEMatch, ProbeObservation
from cvengine.discovery_events import MODES
from cvengine_scanner import contract as scanner_contract
from cvengine_scanner import flags as scan_flags
from startScan.models import Vulnerability
from tests.test_openvas import APACHE
from tests.test_openvas import Fixture as OpenvasFixture
from tests.test_proof_path import Base
from tests.test_ssh_scan import SshFixture, host_row

DOCS = Path(__file__).resolve().parents[2] / 'docs'
WPSCAN = {'url': 'https://www.example.com', 'token': ''}
SSH = {'targets': [{'address': '192.0.2.10', 'port': 22}], 'scope': {'hosts': ['192.0.2.10']}}
OPENVAS = {'hosts': {'192.0.2.10': 'www.example.com'}, 'excluded_families': [], 'max_hours': 4, 'preferences': {}}
TARGETS = {'wpscan': WPSCAN, 'wpscan_thorough': {**WPSCAN, 'timeout_seconds': 7200}, 'ssh_probe': SSH, 'nmap': {'addresses': ['192.0.2.10']}, 'openvas': OPENVAS,
           'nmap_udp': {'address': '192.0.2.10'}}
FIELDS = {'wpscan': (safe_tools.WPSCAN, 'active_checks'), 'wpscan_thorough': (safe_tools.WPSCAN, 'active_checks'), 'ssh_probe': (safe_tools.SSH, 'login_checks'),
          'nmap': (safe_tools.NMAP_INDUSTRIAL, 'industrial_scripts'), 'openvas': (safe_tools.OPENVAS, 'login_and_write_checks'),
          'nmap_udp': (safe_tools.SNMP, 'snmp_public')}


def as_shipped():
    """The environment of an install that sets none of the switches."""
    env = mock.patch.dict(os.environ)
    env.start()
    for switch in safe_tools.DOES:
        os.environ.pop(switch, None)
    return env


class Shipped:
    def setUp(self):
        super().setUp()
        self.addCleanup(as_shipped().stop)


class SwitchTests(Shipped, SimpleTestCase):
    def test_every_switch_is_off_and_only_a_plain_yes_turns_it_on(self):
        for switch in safe_tools.DOES:
            self.assertFalse(safe_tools.allowed(switch), switch)
            for word, on in (('1', True), ('true', True), (' Yes ', True), ('on', True), ('0', False), ('', False), ('no', False), ('2', False), ('sure', False)):
                with mock.patch.dict(os.environ, {switch: word}):
                    self.assertIs(safe_tools.allowed(switch), on, f'{switch}={word}')

    def test_the_docs_name_every_switch(self):
        for name in ('CONFIGURATION.md', 'UPGRADE.md'):
            text = (DOCS / name).read_text(encoding='utf-8')
            for switch in safe_tools.DOES:
                self.assertIn(f'`{switch}', text, name)

    def test_nothing_calls_the_node2shell_check_read_only(self):
        root, name = DOCS.parent, r'(node2shell|cve-2026-111497)'
        near = re.compile(rf'read[- ]only[^.;|]{{0,60}}{name}|{name}[^.;|]{{0,60}}read[- ]only')
        for path in (root / 'THIRD-PARTY.md', root / 'README.md', *DOCS.glob('*.md'), root / 'web/cveFeed/node2shell_scan.py', root / 'web/cveFeed/software.py'):
            for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
                self.assertIsNone(near.search(line.lower()), f'{path.name}:{number}')


class IndustrialPortListTests(Shipped, SimpleTestCase):
    """The ports of industrial and building controllers: one list here (cveFeed.safe_tools) and one in the scanner library, which builds the command."""

    def test_the_lists(self):
        self.assertEqual(safe_tools.INDUSTRIAL_PORTS, {102, 502, 1911, 1962, 2404, 4911, 5094, 9600, 20000, 44818})
        self.assertEqual(safe_tools.INDUSTRIAL_UDP_PORTS, {3671, 9600, 44818, 47808})

    @unittest.skipIf(scanner_contract.version() < safe_tools.SINCE, 'the pinned scanner library is older than the lists: they are compared as soon as the pin moves')
    def test_the_scanner_library_has_the_same_lists(self):
        self.assertEqual(set(scan_flags.INDUSTRIAL_PORTS), safe_tools.INDUSTRIAL_PORTS)
        self.assertEqual(set(scan_flags.INDUSTRIAL_UDP_PORTS), safe_tools.INDUSTRIAL_UDP_PORTS)
        self.assertEqual(scan_flags.SNMP_PORT, safe_tools.SNMP_PORT)
        self.assertFalse(set(scan_flags.UDP_PORTS) & safe_tools.udp_left_out())

    def test_the_docs_name_every_port(self):
        rows = [line for line in (DOCS / 'CONFIGURATION.md').read_text(encoding='utf-8').splitlines() if line.startswith(f'| `{safe_tools.NMAP_INDUSTRIAL}`')]
        self.assertEqual(len(rows), 1)
        tcp, udp = re.search(r'TCP ports of industrial controllers: ([^.]*)\..*? UDP ports ([^.]*)\.', rows[0]).groups()
        self.assertEqual({int(n) for n in re.findall(r'\d+', re.sub(r'\([^)]*\)', '', tcp))}, safe_tools.INDUSTRIAL_PORTS)
        self.assertEqual({int(n) for n in re.findall(r'\d+', re.sub(r'\([^)]*\)', '', udp))}, safe_tools.INDUSTRIAL_UDP_PORTS)

    def test_only_the_switch_ends_the_rule(self):
        for port in safe_tools.INDUSTRIAL_PORTS:
            self.assertTrue(safe_tools.syn_only(port), port)
        self.assertFalse(safe_tools.syn_only(3671))  # a UDP port: TCP 3671 is a port like any other
        self.assertEqual(safe_tools.udp_left_out(), {161, 3671, 9600, 44818, 47808})
        with mock.patch.dict(os.environ, {safe_tools.NMAP_INDUSTRIAL: '1'}):
            self.assertFalse([port for port in safe_tools.INDUSTRIAL_PORTS if safe_tools.syn_only(port)])
            self.assertEqual(safe_tools.udp_left_out(), {161})

    def test_the_coverage_table_names_what_the_udp_sweep_left_out(self):
        both = safe_tools.part_off('nmap_udp')
        self.assertIn('SNMP on port 161 (CVENGINE_SNMP_PUBLIC is off)', both)
        self.assertIn('industrial and building controllers on ports 3671, 9600, 44818, 47808 (CVENGINE_NMAP_INDUSTRIAL_SCRIPTS is off)', both)
        with mock.patch.dict(os.environ, {safe_tools.SNMP: '1'}):
            self.assertNotIn('SNMP on', safe_tools.part_off('nmap_udp'))
            self.assertIn('controllers', safe_tools.part_off('nmap_udp'))
            with mock.patch.dict(os.environ, {safe_tools.NMAP_INDUSTRIAL: '1'}):
                self.assertEqual(safe_tools.part_off('nmap_udp'), '')


class BbotTests(Shipped, SimpleTestCase):
    def runs(self, mode):
        """(the modules the task adds, the ones it takes out)."""
        domain = SimpleNamespace(name='example.com', is_host_scoped=lambda: False)
        with mock.patch('agentapi.sentinel_stream.scope_policy', return_value={}):
            target = sentinel_stream.bbot_target(domain, mode, 3600)
        return set(target.get('modules') or ()) - set(target.get('exclude_modules') or ()), set(target.get('exclude_modules') or ())

    def test_no_discovery_sends_data_to_service_ports_or_values_to_forms(self):
        for mode in MODES:
            added, out = self.runs(mode)
            self.assertFalse(added & {'fingerprintx', *safe_tools.PARAMETER_MODULES}, mode)
            if mode != 'passive':
                self.assertLessEqual({'fingerprintx', 'oauth'}, out, mode)
        self.assertLessEqual({*safe_tools.PARAMETER_MODULES, *safe_tools.FOLDER_MODULES}, self.runs('deep')[1])  # its preset turns them on: only naming them takes them out

    def test_the_switches_bring_them_back(self):
        with mock.patch.dict(os.environ, {safe_tools.BBOT_SERVICES: '1'}):
            self.assertIn('fingerprintx', self.runs('deep')[0])
            self.assertIn('reflected_parameters', self.runs('deep')[1])  # one switch, one thing
        with mock.patch.dict(os.environ, {safe_tools.BBOT_PARAMETERS: '1'}):
            self.assertFalse(set(safe_tools.PARAMETER_MODULES) & self.runs('deep')[1])
            self.assertIn('fingerprintx', self.runs('deep')[1])
        with mock.patch.dict(os.environ, {safe_tools.BBOT_FOLDERS: '1'}):
            self.assertFalse(set(safe_tools.FOLDER_MODULES) & self.runs('deep')[1])
            self.assertIn('reflected_parameters', self.runs('deep')[1])


class TaskTests(Shipped, Base):
    """The task payload a Sentinel is sent, and which Sentinel is sent it."""

    def setUp(self):
        super().setUp()
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')

    def sentinel(self, name, contract, kinds=tuple(TARGETS), feature=True):
        token, _raw = create_token(User.objects.create_superuser(f'o-{name}', f'{name}@example.test', 'x'), f't-{name}')
        said = ['credential_filter', *([safe_tools.FEATURE, *safe_tools.KIND_FEATURES.values()] if feature and contract == 16 else [])]
        info = {'features': said, **({'contract_version': contract} if contract is not None else {})}
        return Agent.objects.create(token=token, name=name, kind='scanner', status='active', scope={'orgs': [], 'projects': [self.project.slug], 'hosts': []},
                                    capabilities=list(kinds), last_seen=timezone.now(), info=info)

    def claim(self, agent, kind):
        return sentinel_broker.next_task(Ctx(user=agent.token.user, token=agent.token), {'kinds': [kind], 'wait': 0})['task']

    def queue(self, kind, **more):
        return SentinelTask.objects.create(project=self.project, kind=kind, scan=self.scan, target={**TARGETS[kind], **more}, ips=['192.0.2.10'])

    def sent(self, kind):
        """The target of the task the server makes for ``kind`` while a current Sentinel is there to take it."""
        made = []

        def stop(*args, **kwargs):
            made.append(SentinelTask.objects.filter(kind=kind).latest('pk').target)
            raise KeyboardInterrupt
        with mock.patch('agentapi.sentinel_dispatch.time.sleep', side_effect=stop), self.assertRaises(KeyboardInterrupt):
            dispatch.dispatch_or_none(self.project, kind, dict(TARGETS[kind]), ips=['192.0.2.10'], scan=self.scan, timeout=5)
        SentinelTask.objects.all().delete()
        return made[0]

    def test_a_task_carries_no_switch_as_shipped_and_exactly_one_when_the_owner_set_it(self):
        self.sentinel('new', 16)
        for kind, (switch, field) in FIELDS.items():
            if kind == 'openvas':  # its own sweep makes the task (OpenvasTests)
                continue
            with self.subTest(kind):
                self.assertEqual(self.sent(kind), TARGETS[kind])
                with mock.patch.dict(os.environ, {switch: '1'}):
                    self.assertEqual(self.sent(kind), {**TARGETS[kind], field: True})

    def test_the_udp_sweep_has_two_switches_and_the_task_carries_each_by_itself(self):
        self.sentinel('new', 16)
        plain = TARGETS['nmap_udp']
        with mock.patch.dict(os.environ, {safe_tools.NMAP_INDUSTRIAL: '1'}):
            self.assertEqual(self.sent('nmap_udp'), {**plain, 'industrial_scripts': True})
            with mock.patch.dict(os.environ, {safe_tools.SNMP: '1'}):
                self.assertEqual(self.sent('nmap_udp'), {**plain, 'snmp_public': True, 'industrial_scripts': True})
        scopes = {once_a_day.scope_of('nmap_udp', {**plain, **more}) for more in ({}, {'snmp_public': True}, {'industrial_scripts': True},
                                                                               {'snmp_public': True, 'industrial_scripts': True})}
        self.assertEqual(len(scopes), 4)  # a sweep without a part does not answer for one with it

    def test_an_older_sentinel_gets_the_udp_sweep_only_when_the_owner_allowed_both_parts(self):
        """It asks SNMP and the controllers, whatever the task says."""
        old = self.sentinel('old', 15)
        for on in ({}, {safe_tools.SNMP: '1'}, {safe_tools.NMAP_INDUSTRIAL: '1'}):
            with self.subTest(on=on), mock.patch.dict(os.environ, on):
                task = self.queue('nmap_udp')
                self.assertIsNone(self.claim(old, 'nmap_udp'))
                task.refresh_from_db()
                self.assertEqual(task.status, 'queued')
                note = sentinel_broker.kind_report(old)['nmap_udp']['note']
                self.assertIs('the community "public"' in note, safe_tools.SNMP not in on)
                self.assertIs('industrial and building controllers' in note, safe_tools.NMAP_INDUSTRIAL not in on)
                SentinelTask.objects.all().delete()
        with mock.patch.dict(os.environ, {safe_tools.SNMP: '1', safe_tools.NMAP_INDUSTRIAL: '1'}):
            task = self.queue('nmap_udp', snmp_public=True, industrial_scripts=True)
            self.assertEqual(self.claim(old, 'nmap_udp')['id'], task.pk)

    def test_a_sentinel_that_cannot_be_told_is_not_given_the_work_and_a_current_one_is(self):
        old, silent, new = self.sentinel('old', 15), self.sentinel('silent', None), self.sentinel('new', 16)
        number_only = self.sentinel('number-only', 16, feature=False)  # a build of contract 16 without the switches: the number proves nothing
        for kind in ('wpscan', 'wpscan_thorough', 'ssh_probe', 'openvas', 'nmap_udp'):
            with self.subTest(kind):
                if kind == 'wpscan_thorough':
                    Agent.objects.filter(pk=silent.pk).update(info={'contract_version': 14})
                task = self.queue(kind)
                self.assertIsNone(self.claim(old, kind))
                self.assertIsNone(self.claim(silent, kind))
                self.assertIsNone(self.claim(number_only, kind))
                task.refresh_from_db()
                self.assertEqual(task.status, 'queued')  # it waits: nothing is lost and nothing reads as checked
                self.assertEqual(self.claim(new, kind)['id'], task.pk)
                SentinelTask.objects.all().delete()

    def test_the_owner_who_allows_the_risky_part_gets_the_older_sentinels_back(self):
        old = self.sentinel('old', 15)
        for kind in ('wpscan', 'ssh_probe', 'openvas'):
            switch, field = FIELDS[kind]
            # OpenVAS has three: an older Sentinel always scans the ports of controllers and asks SNMP as well
            both = {safe_tools.NMAP_INDUSTRIAL: '1', safe_tools.SNMP: '1'} if kind == 'openvas' else {}
            with self.subTest(kind), mock.patch.dict(os.environ, {switch: '1', **both}):
                task = self.queue(kind, **{field: True})
                self.assertEqual(self.claim(old, kind)['id'], task.pk)
                SentinelTask.objects.all().delete()

    def test_an_older_sentinel_still_reads_the_ports_and_its_card_says_what_is_missing(self):
        old = self.sentinel('old', 15)
        task = self.queue('nmap')
        self.assertEqual(self.claim(old, 'nmap')['id'], task.pk)
        rows = sentinel_broker.kind_report(old)
        self.assertEqual((rows['nmap']['state'], rows['nmap']['note']), ('on', safe_tools.NMAP_NOTE))
        self.assertEqual(rows['ssh_probe']['state'], 'outdated')
        self.assertIn('random passwords for root', rows['ssh_probe']['note'])

    def test_a_task_from_before_the_update_or_the_switch_is_never_handed_out(self):
        new = self.sentinel('new', 16, kinds=(*TARGETS, 'node2shell'))
        SentinelTask.objects.create(project=self.project, kind='node2shell', scan=self.scan, target={'url': 'https://www.example.com'}, ips=['192.0.2.10'])
        self.assertIsNone(self.claim(new, 'node2shell'))
        self.assertEqual(SentinelTask.objects.get(kind='node2shell').status, 'expired')
        for kind, field in (*((kind, FIELDS[kind][1]) for kind in ('wpscan', 'ssh_probe', 'nmap', 'openvas', 'nmap_udp')), ('nmap_udp', 'industrial_scripts')):
            task = self.queue(kind, **{field: True})  # the owner turned the switch off while it waited
            self.assertIsNone(self.claim(new, kind), kind)
            task.refresh_from_db()
            self.assertEqual(task.status, 'expired', kind)
        old_bbot = {**sentinel_stream.bbot_target(self.domain, 'deep', 3600), 'exclude_modules': []}
        self.assertNotEqual(safe_tools.no_longer_allowed('bbot_discovery', old_bbot), '')
        for mode in MODES:
            self.assertEqual(safe_tools.no_longer_allowed('bbot_discovery', sentinel_stream.bbot_target(self.domain, mode, 3600)), '', mode)


class Node2ShellFindingTests(Shipped, Base):
    """While the active check is off, a host that may have the flaw reads as neither clean nor checked."""

    def setUp(self):
        super().setUp()
        self.sub = self.host('api.example.com', '1.18.0', '192.0.2.10')
        self.flaw = CVEEntry.objects.create(cve_id=node2shell_scan.CVE_ID, cvss=9.8, affected=[], published_at=timezone.now())

    def found(self):
        return CVEMatch.objects.create(cve_entry=self.flaw, subdomain=self.sub, scan_history=self.scan, matched_product='Node.js', matched_version='22.1.0',
                                       version_in_range=True, source='tech', evidence={'range': {'fixed': '22.9.0'}})

    def test_the_finding_stays_open_and_says_that_the_check_is_off_and_why(self):
        said = proof.decide(self.found(), None)
        self.assertNotIn(said['state'], (proof.PROVEN, proof.RULED_OUT))
        self.assertIn(f'Not tested: {safe_tools.NODE2SHELL_OFF}', said['summary'])
        self.assertIn('can crash or hang', said['summary'])
        self.assertEqual(proof.facet_of(CVEMatch.objects.get(cve_entry=self.flaw)), 'might_be_affected')
        with mock.patch.dict(os.environ, {safe_tools.NODE2SHELL: '1'}):
            self.assertNotIn('Not tested', proof.decide(CVEMatch.objects.get(cve_entry=self.flaw), None)['summary'])

    def test_no_other_cve_carries_the_sentence(self):
        self.assertNotIn('Not tested', proof.decide(self.match(self.sub), None)['summary'])

    def test_the_outcome_of_the_check_says_it_too(self):
        CVEDetection.objects.create(cve_entry=self.flaw, strategy={'remote_checks': [], 'validation': {'remote_determinable': 'yes', 'attack_vector': 'network'}})
        self.assertIn(safe_tools.NODE2SHELL, str(check_outcome.of(self.flaw, ('', ''))))

    def test_a_finding_it_proved_before_stays_open_and_shown(self):
        vuln = Vulnerability.objects.create(target_domain=self.domain, scan_history=self.scan, subdomain=self.sub, source='node2shell', severity=4, open_status=True,
                                            name='node2shell', http_url='https://api.example.com', template_id='node2shell', response='HTTP/1.1 200 OK')
        self.assertEqual(node2shell_scan.run_for_scan(self.scan.pk), {'checked': 0, 'skipped': 'disabled'})
        vuln.refresh_from_db()
        self.assertTrue(vuln.open_status)
        self.assertTrue(Vulnerability.objects.filter(proof.finding_shown_q(), pk=vuln.pk).exists())
        self.assertFalse(SentinelTask.objects.filter(kind='node2shell').exists())


class SshFindingTests(Shipped, SshFixture, TestCase):
    """The checks that sign in are off: what one of them proved is not closed by a run that did not repeat it."""

    def read(self, scan, evidence='', hit=''):
        row = host_row(self.ADDRESS, 22, 'bypass_clear' if evidence else 'bypass')
        if evidence:
            next(o for o in row['observations'] if o['id'] == ssh_scan.BYPASS_CLEAR_ID)['evidence'] = evidence
        elif hit:
            row = {**row, 'check_hits': [{**h, 'id': hit} for h in row['check_hits']]}
        fake = self.sentinel()
        fake.responders['ssh_probe'] = lambda task: {'outcome': 'done', 'hosts': [row], 'touched': [self.ADDRESS], 'refused': []}
        self.go(scan, fake, force=True)
        return Vulnerability.objects.get(template_id='ssh-auth-bypass')

    def test_a_finding_of_a_check_that_is_off_stays_open_and_one_that_ran_again_closes(self):
        short, full = 'checks run: skip-auth, skip-auth-none', 'checks run: skip-auth, skip-auth-none, ' + ', '.join(sorted(ssh_scan.LOGIN_CHECKS))
        scan = self.ssh_scan_obj()
        self.assertTrue(self.read(scan, hit='vuln-sshhole').open_status)
        self.assertTrue(self.read(scan, evidence=short).open_status)
        self.assertFalse(self.read(scan, evidence=full).open_status)
        self.assertTrue(self.read(scan, hit='skip-auth-none').open_status)
        self.assertFalse(self.read(scan, evidence=short).open_status)


class OpenvasTests(Shipped, OpenvasFixture, TestCase):
    DEFAULT = {**APACHE, 'oid': '1.3.6.1.4.1.25623.1.0.111111', 'name': 'Default Login', 'over': {'family': 'Default Accounts'}}
    WRITING_OID = '1.3.6.1.4.1.25623.1.0.10498'  # "Test HTTP dangerous methods"
    WRITES = {**APACHE, 'oid': WRITING_OID, 'name': 'Test HTTP dangerous methods', 'over': {'family': 'Web Servers'}}

    def task(self):
        self.make_sentinel()
        self.assertEqual(self.tick()['status'], 'running')
        return SentinelTask.objects.get(kind='openvas')

    def test_the_sweeps_task_leaves_out_default_accounts_and_carries_no_switch(self):
        target = self.task().target
        self.assertIn('Default Accounts', target['excluded_families'])
        self.assertNotIn('login_and_write_checks', target)

    def test_the_switch_puts_both_back_and_never_the_two_that_are_always_out(self):
        with mock.patch.dict(os.environ, {safe_tools.OPENVAS: '1'}):
            target = self.task().target
        self.assertEqual(target['excluded_families'], ['Denial of Service', 'Brute force attacks', 'SNMP'])  # SNMP has a switch of its own
        self.assertNotIn('snmp_public', target)
        self.assertIs(target['login_and_write_checks'], True)

    def test_a_scan_that_left_a_test_out_closes_nothing_it_found(self):
        with mock.patch.dict(os.environ, {safe_tools.OPENVAS: '1'}):
            self.run_scan([APACHE, self.DEFAULT, self.WRITES])
        self.run_scan([], scanned={APACHE['host']}, silent=[self.WRITING_OID])
        state = dict(Vulnerability.objects.filter(source='openvas', scan_history=self.scan_obj).values_list('template_id', 'open_status'))
        self.assertEqual(state, {f'openvas:{APACHE["oid"]}': False, f'openvas:{self.DEFAULT["oid"]}': True, f'openvas:{self.WRITING_OID}': True})
        self.assertEqual(ProbeObservation.objects.filter(outcome='absent').count(), 1)
        with mock.patch.dict(os.environ, {safe_tools.OPENVAS: '1'}):
            self.run_scan([], scanned={APACHE['host']})  # the tests ran and found nothing: now it is an answer
        self.assertFalse(Vulnerability.objects.filter(source='openvas', scan_history=self.scan_obj, open_status=True).exists())
