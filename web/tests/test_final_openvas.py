"""OpenVAS as shipped: what a task says, which Sentinel gets it, and that nothing closes because a test was left out."""
import os
from unittest import mock

from django.test import SimpleTestCase

from agentapi.models import SentinelTask
from agentapi.sentinel_broker import _clean_openvas_result
from cveFeed import kept_findings, openvas_scan, safe_tools, source_versions
from cveFeed.models import OpenvasRun, ProbeObservation
from startScan.models import Vulnerability
from tests.fake_scanner import safe_info
from tests.test_kept_findings import KeptBase

ITEM = {'name': 'A test', 'family': 'General', 'port': '443/tcp', 'port_number': 443, 'severity': 7.5, 'threat': 'High', 'qod': 99, 'qod_type': 'exploit', 'result': 'x',
        'summary': '', 'insight': '', 'impact': '', 'affected': '', 'solution': '', 'solution_type': '', 'cvss_vector': '', 'cves': ['CVE-2026-1111'], 'urls': [],
        'oid': '1.3.6.1.4.1.25623.1.0.1'}


class Shipped:
    def setUp(self):
        super().setUp()
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for switch in (safe_tools.OPENVAS, safe_tools.SNMP, safe_tools.NMAP_INDUSTRIAL):
            os.environ.pop(switch, None)


class TaskTests(Shipped, SimpleTestCase):
    def test_the_task_leaves_out_known_passwords_and_snmp_until_each_switch_is_on(self):
        self.assertLessEqual({'Default Accounts', 'SNMP'}, set(openvas_scan.excluded_families()))
        self.assertEqual(safe_tools.task_options('openvas'), {})
        os.environ[safe_tools.SNMP] = '1'
        self.assertNotIn('SNMP', openvas_scan.excluded_families())
        self.assertIn('Default Accounts', openvas_scan.excluded_families())
        self.assertEqual(safe_tools.task_options('openvas'), {'snmp_public': True})

    def test_a_sentinel_that_only_knows_the_first_switches_gets_no_openvas_work(self):
        new = safe_info()
        self.assertNotIn('openvas', safe_tools.withheld(new))
        for info in ({**new, 'features': ['safe_tools']}, {**new, 'contract_version': 15}, {**new, 'features': ['openvas_reads_only']},
                     {**new, 'features': ['safe_tools', 'safe_openvas']}, {}):  # the fourth: two test builds that still ran tests that attack
            self.assertIn('openvas', safe_tools.withheld(info))
        self.assertNotIn('wpscan', safe_tools.withheld({**new, 'features': ['safe_tools']}))  # the other kinds need the first name only
        os.environ.update(dict.fromkeys((safe_tools.OPENVAS, safe_tools.SNMP), '1'))
        self.assertIn('openvas', safe_tools.withheld({}))
        os.environ[safe_tools.NMAP_INDUSTRIAL] = '1'
        self.assertNotIn('openvas', safe_tools.withheld({}))


class NothingClosesTests(Shipped, KeptBase):
    """The Sentinel says which tests spoke. Nothing else ends a finding."""

    def outcome(self, ran=None, without_snmp=(), silent=(), **changes):
        """What becomes of a finding that a complete scan does not report again. ``ran``: whether the Sentinel names its test. ``silent``: why it did not answer."""
        ProbeObservation.objects.all().delete()
        item = {**ITEM, **changes}
        openvas_scan.record_observations(self.project.pk, self.domain.pk, self.sub.name, [item], True)
        target = {'excluded_families': openvas_scan.excluded_families(), **safe_tools.task_options('openvas')}
        answers = openvas_scan.answers_of({'tests_ran': [item['oid']] if ran else [], 'tests_ran_without_snmp': without_snmp,
                                           'tests_silent': [{'oid': item['oid'], 'why': list(silent)}]})
        openvas_scan.record_observations(self.project.pk, self.domain.pk, self.sub.name, [], True, target=target, answers=answers)
        self.evidence = ProbeObservation.objects.get(host=self.sub.name).evidence
        return ProbeObservation.objects.get(host=self.sub.name).outcome

    def test_only_a_test_the_sentinel_names_ends_its_finding(self):
        self.assertEqual(self.outcome(ran=True), 'absent')
        self.assertEqual(self.outcome(ran=False, silent=['attacks']), 'found')
        self.assertEqual(openvas_scan.needs(self.evidence), [safe_tools.OPENVAS])  # the page says which switch it needs
        for changes in ({'family': 'SNMP'}, {'family': 'Default Accounts'}, {'port': '161/udp', 'port_number': 161}, {'port': '502/tcp', 'port_number': 502},
                        {'port': '47808/tcp', 'port_number': 47808}):  # the last: read over UDP, and the test writes /tcp
            self.assertEqual(self.outcome(ran=True, **changes), 'found', changes)  # its port or family was not asked, whatever the Sentinel names
        os.environ.update(dict.fromkeys((safe_tools.OPENVAS, safe_tools.SNMP), '1'))
        self.assertEqual(self.outcome(ran=False), 'found')
        self.assertEqual(self.outcome(ran=True, family='SNMP'), 'absent')

    def test_the_page_names_a_switch_only_when_it_helps(self):
        self.outcome(ran=True)
        self.assertEqual(openvas_scan.why_kept({**ITEM}), '')
        for silent, switches, words in ((['attacks'], [safe_tools.OPENVAS], 'off now (CVENGINE_OPENVAS_LOGINS_AND_WRITES=1 switches it on)'),
                                        (['controllers'], [safe_tools.NMAP_INDUSTRIAL], 'off now (CVENGINE_NMAP_INDUSTRIAL_SCRIPTS=1 switches it on)'),
                                        (['snmp'], [safe_tools.OPENVAS, safe_tools.SNMP], 'CVENGINE_OPENVAS_LOGINS_AND_WRITES=1 and CVENGINE_SNMP_PUBLIC=1 switch it on'),
                                        (['changed'], [], 'Greenbone changed its test after this Sentinel was made'), (['no_system'], [], 'did not recognize the system'),
                                        (['gone'], [], 'not in the feed any more'), (['never'], [], 'cannot say whether it is gone.'), (['attacks', 'later_word'], [], 'cannot say'),
                                        ([], [], 'The last scan cannot say whether it is gone. Close it by hand')):
            self.assertEqual(self.outcome(silent=silent), 'found')
            said = openvas_scan.why_kept(self.evidence)
            self.assertEqual(openvas_scan.needs(self.evidence), switches, silent)
            self.assertIn(words, said)
            self.assertEqual('CVENGINE_' in said, bool(switches), said)
            self.assertIn('Close it by hand once it is fixed.', said)

    def test_the_host_page_says_it(self):
        scan = self.sub.scan_history
        openvas_scan.record_observations(self.project.pk, self.domain.pk, self.sub.name, [ITEM], True)
        openvas_scan.apply_observations(self.sub)
        row = Vulnerability.objects.get(source='openvas')
        openvas_scan.record_observations(self.project.pk, self.domain.pk, self.sub.name, [], True, target={},
                                         answers=openvas_scan.answers_of({'tests_ran': [], 'tests_silent': [{'oid': ITEM['oid'], 'why': ['changed']}]}))
        text = kept_findings._describe(row, ProbeObservation.objects.get(host=self.sub.name))
        note = kept_findings.note_of(text)
        self.assertEqual(note['why'], 'The last scan cannot say whether it is gone: Greenbone changed its test after this Sentinel was made. Close it by hand once it is fixed.')
        self.assertEqual(scan.pk, row.scan_history_id)

    def test_a_finding_about_a_product_only_snmp_may_have_named_stays(self):
        whole_host = {'port': 'general/tcp', 'port_number': 0, 'without_snmp': [ITEM['oid']]}
        for on in ((), (safe_tools.SNMP,), (safe_tools.OPENVAS,)):  # with either switch alone a device with another community name than "public" is silent
            with mock.patch.dict(os.environ, dict.fromkeys(on, '1')):
                self.assertEqual(self.outcome(**whole_host), 'found', on)
                self.assertIn('may have been found over SNMP', openvas_scan.why_kept(self.evidence))
        self.assertEqual(openvas_scan.needs(self.evidence), [safe_tools.OPENVAS, safe_tools.SNMP])
        with mock.patch.dict(os.environ, dict.fromkeys((safe_tools.OPENVAS, safe_tools.SNMP), '1')):
            self.assertEqual(self.outcome(**whole_host), 'absent')
        self.assertEqual(self.outcome(**{**whole_host, 'without_snmp': ()}, ran=True), 'absent')  # SNMP has no part in this test
        self.assertEqual(self.outcome(**whole_host, qod_type='package'), 'absent')
        self.assertEqual(self.outcome(without_snmp=[ITEM['oid']]), 'absent')  # a finding of one port: its service was read there

    def test_a_scan_that_says_nothing_of_the_tests_closes_nothing(self):
        openvas_scan.record_observations(self.project.pk, self.domain.pk, self.sub.name, [ITEM], True)
        self.assertEqual(openvas_scan.known_tests(self.project.pk, [self.sub.name.upper()]), [ITEM['oid']])
        everything = dict.fromkeys(('login_and_write_checks', 'snmp_public', 'industrial_scripts'), True)
        for target, answers, left in (({}, None, 'found'), ({'login_and_write_checks': True}, None, 'found'), ({}, (frozenset(), frozenset(), {}), 'found'),
                                      (everything, None, 'absent')):
            task = SentinelTask.objects.create(project=self.project, kind='openvas', target=target)
            run = OpenvasRun(project=self.project, sentinel_task=task, hosts={'192.0.2.10': self.sub.name})
            summary, _names = openvas_scan._apply_import(run, [], {'192.0.2.10'}, 0, 0, answers=answers)
            self.assertEqual((summary['hosts_scanned'], ProbeObservation.objects.get(host=self.sub.name).outcome), (1, left), target)

    def test_the_answer_is_read_from_the_result(self):
        clean = _clean_openvas_result({'results': [], 'tests_ran': [ITEM['oid'], ITEM['oid'], 7, 'x y'], 'tests_ran_without_snmp': ['1.2.3'],
                                       'tests_silent': [{'oid': '1.2.4', 'why': ['changed', 7, '<b>']}, {'oid': 'x y', 'why': []}, {'oid': '1.2.5'}, 'no', None]})
        self.assertEqual(openvas_scan.answers_of(clean), ({ITEM['oid']}, {'1.2.3'}, {'1.2.4': ['changed']}))
        self.assertIsNone(openvas_scan.answers_of(_clean_openvas_result({'results': [], 'tests_ran': 'all'})))

    def test_a_scan_that_left_tests_out_takes_no_reading_of_the_inventory_away(self):
        def readings():
            return set(ProbeObservation.objects.filter(probe=source_versions.OPENVAS_PROBE, host=self.sub.name).values_list('port', 'version'))
        source_versions.store_openvas(self.sub, {80: ['cpe:/a:apache:http_server:2.4.52'], 5432: ['cpe:/a:postgresql:postgresql:12.1']})
        self.assertEqual(readings(), {(80, '2.4.52'), (5432, '12.1')})
        source_versions.store_openvas(self.sub, {80: ['cpe:/a:apache:http_server:2.4.62']}, complete=False)
        self.assertEqual(readings(), {(80, '2.4.62'), (5432, '12.1')})
        source_versions.store_openvas(self.sub, {80: ['cpe:/a:apache:http_server:2.4.62']})
        self.assertEqual(readings(), {(80, '2.4.62')})

