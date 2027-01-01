"""OpenVAS as shipped: what a task says, which Sentinel gets it, and that nothing closes because a test was left out."""
import os
from unittest import mock

from django.test import SimpleTestCase

from cveFeed import openvas_left_out, openvas_scan, safe_tools
from cveFeed.models import ProbeObservation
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
        for info in ({**new, 'features': ['safe_tools']}, {**new, 'contract_version': 15}, {**new, 'features': ['safe_openvas']}, {}):
            self.assertIn('openvas', safe_tools.withheld(info))
        self.assertNotIn('wpscan', safe_tools.withheld({**new, 'features': ['safe_tools']}))  # the other kinds need the first name only
        os.environ.update(dict.fromkeys((safe_tools.OPENVAS, safe_tools.SNMP), '1'))
        self.assertIn('openvas', safe_tools.withheld({}))
        os.environ[safe_tools.NMAP_INDUSTRIAL] = '1'
        self.assertNotIn('openvas', safe_tools.withheld({}))

    def test_the_list_holds_the_two_tests_that_were_named(self):
        self.assertEqual(len(set(openvas_left_out.OIDS)), len(openvas_left_out.OIDS))
        self.assertLessEqual({'1.3.6.1.4.1.25623.1.0.10498', '1.3.6.1.4.1.25623.1.0.140054'}, set(openvas_left_out.OIDS))


class NothingClosesTests(Shipped, KeptBase):
    def outcome(self, **changes):
        ProbeObservation.objects.all().delete()
        item = {**ITEM, **changes}
        openvas_scan.record_observations(self.project.pk, self.domain.pk, self.sub.name, [item], True)
        target = {'excluded_families': openvas_scan.excluded_families(), **safe_tools.task_options('openvas')}
        openvas_scan.record_observations(self.project.pk, self.domain.pk, self.sub.name, [], True, target=target)
        return ProbeObservation.objects.get(host=self.sub.name).outcome

    def test_a_result_of_a_left_out_test_stays_and_any_other_ends(self):
        self.assertEqual(self.outcome(), 'absent')
        silent = '1.3.6.1.4.1.25623.1.0.' + openvas_left_out.SILENT[0]  # runs, but says nothing without a detection that is left out
        self.assertNotIn(silent, openvas_left_out.OIDS)
        self.assertEqual(self.outcome(oid=silent), 'found')
        for changes in ({'oid': '1.3.6.1.4.1.25623.1.0.140054'}, {'family': 'SNMP'}, {'port': '161/udp', 'port_number': 161}):
            self.assertEqual(self.outcome(**changes), 'found', changes)
        os.environ.update(dict.fromkeys((safe_tools.OPENVAS, safe_tools.SNMP), '1'))
        self.assertEqual(self.outcome(oid='1.3.6.1.4.1.25623.1.0.140054'), 'absent')
        self.assertEqual(self.outcome(family='SNMP'), 'absent')

    def test_a_finding_about_a_product_only_snmp_named_stays(self):
        whole_host = {'port': 'general/tcp', 'port_number': 0}
        self.assertEqual(self.outcome(**whole_host), 'absent')
        port = self.sub.ip_addresses.get().ports.create(number=161, protocol='udp', state='open')
        self.assertEqual(self.outcome(**whole_host), 'found')
        self.assertEqual(openvas_scan.needs(ProbeObservation.objects.get(host=self.sub.name).evidence), [safe_tools.SNMP])
        port.delete()
