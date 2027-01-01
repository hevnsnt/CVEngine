"""Review 5: every test states the rule (off means off, and off closes or hides nothing). A failing one is a defect."""
import json
import os
import unittest
from pathlib import Path
from unittest import mock

from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi import once_a_day, sentinel_broker
from agentapi import sentinel_dispatch as dispatch
from agentapi import services as svc
from agentapi.auth import create_token
from agentapi.models import Agent, SentinelTask
from agentapi.services import Ctx
from cveFeed import node2shell_scan, proof, safe_tools, ssh_scan
from cveFeed.models import CVEEntry, CVEMatch, ProbeObservation, ServiceRun
from startScan.models import ScanHistory, Subdomain, Vulnerability
from tests.test_openvas import APACHE
from tests.test_openvas import Fixture as OpenvasFixture
from tests.test_proof_path import Base
from tests.test_safe_tools import OpenvasTests as Theirs
from tests.test_safe_tools import Shipped, SSH, WPSCAN
from tests.test_ssh_scan import SshFixture, host_row

ROOT = Path(__file__).resolve().parents[2]
OLD_FAMILIES = ['Denial of Service', 'Brute force attacks']  # what v1.5.6 puts in a task


@unittest.skipUnless(os.environ.get('CVENGINE_RELEASE_CHECKS') == '1', 'release gate: the pinned scanner library is older than the switches of the risky checks until '
                     'cvENGINE-sentinel PR 167 is released and pinned (docs/UPGRADE.md, order of release). Run it with CVENGINE_RELEASE_CHECKS=1 before a release')
class PinTests(SimpleTestCase):
    def test_the_scanner_this_release_ships_can_leave_the_risky_parts_out(self):
        floor = json.loads((ROOT / 'scanner.lock.json').read_text())['floor']
        self.assertGreaterEqual(floor['contract_version'], safe_tools.SINCE, 'the built-in scanner still runs the four industrial scripts, and gets no WPScan or SSH work')


class SwitchValueTests(Shipped, SimpleTestCase):
    def test_words(self):
        for word, on in (('false', False), (' 0', False), ('', False), ('yes', True), ('TRUE\n', True), ('"1"', False), ('enabled', False), ('off', False)):
            with mock.patch.dict(os.environ, {s: word for s in safe_tools.DOES}):
                for switch in safe_tools.DOES:
                    self.assertIs(safe_tools.allowed(switch), on, (switch, word))

    def test_a_contract_version_that_is_no_number_is_an_old_sentinel(self):
        for said in ('16', 16.0, True, None, [16], {}):
            self.assertIn('ssh_probe', safe_tools.withheld({'contract_version': said}), repr(said))
        self.assertIn('ssh_probe', safe_tools.withheld(None))

    def test_malformed_targets_of_a_queued_discovery(self):
        for target in (None, [], {'presets': ['kitchen-sink']}, {'presets': ['kitchen-sink'], 'exclude_modules': None}):
            said = safe_tools.no_longer_allowed('bbot_discovery', target)
            self.assertEqual(bool(said), isinstance(target, dict), target)


class Ends:
    """The final round moves a kept finding when its scan ends, not while it runs. These two fixtures never ended theirs."""

    def ends(self, scan):
        from cveFeed import kept_findings
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=2)
        kept_findings.carry(scan)


class OpenvasTests(Ends, Shipped, OpenvasFixture, TestCase):
    """The task was made by the older server (or before the update) and is reported to this one by a Sentinel of contract 16, which leaves the family out by itself."""

    def test_a_task_made_before_the_update_closes_no_default_account_finding(self):
        with mock.patch.dict(os.environ, {safe_tools.OPENVAS: '1'}):
            self.run_scan([APACHE, Theirs.DEFAULT])
        self.make_sentinel()
        ServiceRun.objects.all().delete()
        self.assertEqual(self.tick()['status'], 'running')
        task = SentinelTask.objects.filter(kind='openvas').latest('pk')
        task.target = {**task.target, 'excluded_families': OLD_FAMILIES}  # as v1.5.6 made it; no login_and_write_checks, so a contract 16 Sentinel skips the family
        from agentapi.sentinel_broker import _clean_openvas_result
        task.result = _clean_openvas_result({'results': [], 'scanned_addresses': [APACHE['host']], 'without_cve': 0, 'unusable': 0, 'partial': False, 'nvt_cache_stale': 0})
        task.status = 'done'
        task.save()
        self.tick()
        self.assertTrue(Vulnerability.objects.get(template_id=f'openvas:{Theirs.DEFAULT["oid"]}').open_status)

    def test_a_finding_of_a_family_that_is_off_is_still_on_the_host_after_a_month(self):
        with mock.patch.dict(os.environ, {safe_tools.OPENVAS: '1'}):
            self.run_scan([APACHE, Theirs.DEFAULT])
        ProbeObservation.objects.update(observed_at=timezone.now() - timezone.timedelta(days=22))
        self.run_scan([APACHE])  # weekly scans go on; the family is off, the apache finding is found again
        later = self.scan(names=('www.rt.test',), ip='93.184.216.5')
        from cveFeed import openvas_scan
        openvas_scan.carry_forward(later)
        self.ends(later)
        on_it = set(Vulnerability.objects.filter(subdomain__scan_history=later).values_list('template_id', flat=True))
        self.assertIn(f'openvas:{APACHE["oid"]}', on_it)
        self.assertIn(f'openvas:{Theirs.DEFAULT["oid"]}', on_it)


class SshTests(Ends, Shipped, SshFixture, TestCase):
    def read(self, scan, hits=(), clear=''):
        row = host_row(self.ADDRESS, 22, 'bypass_clear' if clear else 'bypass')
        if clear:
            next(o for o in row['observations'] if o['id'] == ssh_scan.BYPASS_CLEAR_ID)['evidence'] = clear
        else:
            row['check_hits'] = [{**row['check_hits'][0], 'id': h} for h in hits]
        fake = self.sentinel()
        fake.responders['ssh_probe'] = lambda task: {'outcome': 'done', 'hosts': [row], 'touched': [self.ADDRESS], 'refused': []}
        self.go(scan, fake, force=True)
        return Vulnerability.objects.get(template_id='ssh-auth-bypass')

    def test_a_login_check_proved_beside_another_one_stays_open_when_only_the_other_is_fixed(self):
        scan = self.ssh_scan_obj()
        self.read(scan, hits=('skip-auth', 'vuln-sshhole'))       # while the login checks ran
        self.read(scan, hits=('skip-auth',))                       # they are off now: only the other one is seen again
        after = self.read(scan, clear='checks run: skip-auth, skip-auth-none')  # and that one is fixed
        self.assertTrue(after.open_status, 'sshhole was never looked at again')

    def test_the_finding_is_on_the_host_of_the_next_scan(self):
        first = self.ssh_scan_obj()
        self.read(first, hits=('vuln-sshhole',))
        ScanHistory.objects.filter(pk=first.pk).update(scan_status=2)
        later = self.ssh_scan_obj()
        after = self.read(later, clear='checks run: skip-auth, skip-auth-none')
        self.ends(later)
        after.refresh_from_db()
        self.assertTrue(after.open_status)
        self.assertEqual(after.scan_history_id, later.pk, 'the open finding stays on the host row of the old scan, which the host page and the score do not read')


class TaskTests(Shipped, Base):
    def setUp(self):
        super().setUp()
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')

    def sentinel(self, contract, kinds):
        self.boss = User.objects.create_superuser(f'o{contract}', f'o{contract}@example.test', 'x')
        token, _raw = create_token(self.boss, f't{contract}')
        return Agent.objects.create(token=token, name=f's{contract}', kind='scanner', status='active', scope={'orgs': [], 'projects': [self.project.slug], 'hosts': []},
                                    capabilities=list(kinds), last_seen=timezone.now(), info={'features': ['credential_filter'], 'contract_version': contract})

    def handed(self, kind, target, contract=16):
        agent = self.sentinel(contract, (kind,))
        task = SentinelTask.objects.create(project=self.project, kind=kind, scan=self.scan, target=target, ips=['192.0.2.10'], status='claimed', agent=agent,
                                           claimed_at=timezone.now(), lease_expires_at=timezone.now() + timezone.timedelta(seconds=60))
        return Ctx(user=agent.token.user, token=agent.token), task

    def test_a_node2shell_task_handed_out_before_the_restart_is_not_started_after_it(self):
        ctx, task = self.handed('node2shell', {'url': 'https://www.example.com'})
        with self.assertRaises(svc.ApiError):  # a held nuclei template is taken back here (accept_task); a tool is not
            sentinel_broker.accept_task(ctx, task.pk)

    def test_a_withheld_kind_handed_to_an_old_sentinel_before_the_restart_is_taken_back(self):
        ctx, task = self.handed('ssh_probe', SSH, contract=15)
        with self.assertRaises(svc.ApiError):
            sentinel_broker.accept_task(ctx, task.pk)

    def test_a_switch_the_owner_turned_on_makes_other_work_than_yesterdays(self):
        self.assertNotEqual(once_a_day.scope_of('wpscan', WPSCAN), once_a_day.scope_of('wpscan', {**WPSCAN, 'active_checks': True}))

    def test_a_switch_turned_on_is_not_answered_by_the_result_without_it(self):
        self.sentinel(16, ('wpscan',))
        old = SentinelTask.objects.create(project=self.project, kind='wpscan', scan=self.scan, target=WPSCAN, ips=['192.0.2.10'], status='done', result={'outcome': 'done'},
                                          finished_at=timezone.now())
        from agentapi.models import ScannerWork
        made = once_a_day.plan(self.project, 'wpscan', WPSCAN, ['192.0.2.10'], scan=self.scan)
        for key, unit in made.rows:
            ScannerWork.objects.create(key=key, kind='wpscan', unit=unit, task_id=old.pk, finished_at=timezone.now(), updated_at=timezone.now())
        sent = []

        def stop(*a, **k):
            sent.append(SentinelTask.objects.filter(kind='wpscan').exclude(pk=old.pk).values_list('target', flat=True).first())
            raise KeyboardInterrupt
        with mock.patch.dict(os.environ, {safe_tools.WPSCAN: '1'}), mock.patch('agentapi.sentinel_dispatch.time.sleep', side_effect=stop):
            try:
                dispatch.dispatch_or_none(self.project, 'wpscan', dict(WPSCAN), ips=['192.0.2.10'], scan=self.scan, timeout=5)
            except KeyboardInterrupt:
                pass
        with mock.patch.dict(os.environ, {safe_tools.WPSCAN: '1'}), mock.patch('agentapi.sentinel_dispatch.time.sleep', side_effect=stop), self.assertRaises(KeyboardInterrupt):
            dispatch.dispatch_or_none(self.project, 'wpscan', {**WPSCAN, 'url': 'https://other.example.com'}, ips=['192.0.2.10'], scan=self.scan, timeout=5)
        self.assertTrue(sent.pop()['active_checks'])  # control: a site with no stored result is sent, with the switch
        self.assertTrue(sent and sent[0] and sent[0].get('active_checks'), 'the stored result without the active checks answered for them')


class Node2shellOnTheHostTests(Shipped, Base):
    """A critical finding the check proved, and the next full scan with the check off."""

    def test_the_host_still_shows_it_after_the_next_scan(self):
        sub = self.host('api.example.com', '1.18.0', '192.0.2.10')
        CVEEntry.objects.create(cve_id=node2shell_scan.CVE_ID, cvss=9.8, affected=[], published_at=timezone.now())
        from cvengine.tasks import save_vulnerability
        with mock.patch.dict(os.environ, {safe_tools.NODE2SHELL: '1'}):
            node2shell_scan._record_finding(self.scan, sub, 'https://api.example.com', {'vulnerable': True, 'reason': 'r', 'response': 'HTTP/1.1 200 OK', 'status_code': 200})
        self.assertTrue(save_vulnerability)
        user = User.objects.create_superuser('boss', 'boss@example.test', 'x')
        ctx = Ctx(user=user)

        def shown():
            page = svc.list_hosts(ctx, self.project.slug, {})
            row = next(h for h in page['results'] if h['host'] == 'api.example.com')
            print('RT5 host:', row['heat'], row['vuln_count'], [v['name'] for v in row['vulns']])
            return row['heat'], row['vuln_count']
        before = shown()
        later = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        copy = Subdomain.objects.create(name='api.example.com', target_domain=self.domain, scan_history=later, discovered_date=timezone.now())
        copy.ip_addresses.set(sub.ip_addresses.all())
        self.assertEqual(node2shell_scan.run_for_scan(later.pk), {'checked': 0, 'skipped': 'disabled'})
        self.assertTrue(Vulnerability.objects.get(source='node2shell').open_status)
        off = shown()
        node2shell_scan._record_finding(later, copy, 'https://api.example.com', {'vulnerable': True, 'reason': 'r', 'response': 'HTTP/1.1 200 OK', 'status_code': 200})
        self.assertEqual(shown(), before)  # control: with the check on, the daily run moves the same row onto the new scan's host
        self.assertEqual(off, before, 'the proven critical finding left the host page and its heat')


class WpscanOnTheHostTests(Shipped, Base):
    def test_an_exposed_debug_log_is_still_on_the_host_after_a_passive_scan(self):
        from cveFeed import wpscan_scan
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        log = {'interesting_findings': [{'url': 'https://www.example.com/wp-content/debug.log', 'to_s': 'Debug Log found', 'type': 'debug_log', 'interesting_entries': [],
                                         'references': {}}], 'version': {'number': '6.5'}}
        wpscan_scan.persist_report(self.scan, sub, 'https://www.example.com', log)  # v1.5.6: the direct request was made
        found = Vulnerability.objects.filter(source='wpscan', severity=2)
        print('RT5 wpscan rows:', list(Vulnerability.objects.filter(source='wpscan').values_list('name', 'severity', 'open_status')))
        self.assertEqual(found.count(), 1)
        later = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        copy = Subdomain.objects.create(name=sub.name, target_domain=self.domain, scan_history=later, discovered_date=timezone.now())
        copy.ip_addresses.set(sub.ip_addresses.all())
        wpscan_scan.persist_report(later, copy, 'https://www.example.com', {'interesting_findings': [], 'version': {'number': '6.5'}})  # as shipped: not asked for
        self.assertEqual(found.get().scan_history_id, later.pk)


class OtherFlawTests(Shipped, Base):
    def test_the_other_flaws_whose_only_check_is_off_say_so_too(self):
        sub = self.host('ssh.example.com', '1.18.0', '192.0.2.10')
        for name in ('CVE-2026-67279', 'CVE-2026-86060', 'CVE-2016-4455'):
            flaw = CVEEntry.objects.create(cve_id=name, cvss=9.8, affected=[], published_at=timezone.now())
            match = CVEMatch.objects.create(cve_entry=flaw, subdomain=sub, scan_history=self.scan, matched_product='openssh', matched_version='7.2', version_in_range=True,
                                            source='port', evidence={'range': {'fixed': '9.9'}})
            with self.subTest(name):
                self.assertIn('Not tested', proof.decide(match, None)['summary'])


class NucleiPasswordTests(TestCase):
    def test_no_installed_template_tries_a_vendor_password_with_the_default_settings(self):
        from cveFeed import held_templates, nuclei_scan, validation
        from cvengine_scanner import template_index
        reads_only, creds = not validation.all_templates_allowed(), validation.credential_checks_allowed()
        held = held_templates.held_paths()
        every = template_index.load()['templates']
        free = [p for p, e in every.items() if p not in held and not template_index.policy_problem(e, reads_only, creds)]
        runs = [p for p in free if 'default-login' in p]
        sends = [p for p in free if template_index.policy_problem(every[p], False, False)]  # refused as soon as "send credentials" is off
        print(f'RT5 policy read_only={reads_only} credentials={creds}; default login templates: {sum("default-login" in p for p in every)} installed, {len(runs)} not held:', runs)
        print(f'RT5 not held and send a credential of their own: {len(sends)}:', sends)
        self.assertTrue(nuclei_scan)
        self.assertEqual(runs, [])
