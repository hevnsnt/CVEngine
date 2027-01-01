"""Recheck 4, part 1 (0ea516c9): try to close an OpenVAS finding wrongly, through the result cleaner and the import. Every test states the rule; a failing one is a
defect. Nothing is scanned."""
import os

from django.utils import timezone

from agentapi.models import SentinelTask
from agentapi.sentinel_broker import _clean_openvas_result
from cveFeed import kept_findings, openvas_scan, safe_tools
from cveFeed.models import OpenvasRun, ProbeObservation
from tests.test_final_openvas import ITEM, Shipped
from tests.test_kept_findings import KeptBase

IP = '192.0.2.10'
ALL = {'login_and_write_checks': True, 'snmp_public': True, 'industrial_scripts': True}
OLD = {'hosts': {IP: 'www.example.com'}, 'excluded_families': ['Denial of Service', 'Brute force attacks'], 'max_hours': 24, 'preferences': {}}


class Case(Shipped, KeptBase):
    def after(self, body, target=None, **changes):
        """What becomes of a stored finding after a run with this raw result."""
        ProbeObservation.objects.all().delete()
        OpenvasRun.objects.all().delete()
        item = {**ITEM, **changes}
        openvas_scan.record_observations(self.project.pk, self.domain.pk, self.sub.name, [item], True)
        if target is None:
            target = {**OLD, 'excluded_families': openvas_scan.excluded_families(), 'known_tests': [item['oid']], **safe_tools.task_options('openvas')}
        task = SentinelTask.objects.create(project=self.project, kind='openvas', target=target, status='done', finished_at=timezone.now(),
                                           result=_clean_openvas_result({'results': [], 'scanned_addresses': [IP], **body}))
        run = OpenvasRun.objects.create(project=self.project, status='running', sentinel_task=task, hosts={IP: self.sub.name})
        out = openvas_scan.poll_sentinel(run)
        self.assertEqual(out['hosts_scanned'], 1)
        run.refresh_from_db()
        self.run_error = run.error
        self.evidence = ProbeObservation.objects.get(host=self.sub.name, kind=openvas_scan.OBS_KIND).evidence
        return ProbeObservation.objects.get(host=self.sub.name, kind=openvas_scan.OBS_KIND).outcome


class WrongCloseTests(Case):
    def test_control(self):
        self.assertEqual(self.after({'tests_ran': [ITEM['oid']], 'tests_ran_without_snmp': []}), 'absent')

    def test_answers_that_prove_nothing(self):
        oid = ITEM['oid']
        cases = {'an old Sentinel, complete': ({}, None), 'a task queued before the update, old Sentinel': ({}, OLD),
                 'a task queued before the update, new Sentinel': ({'partial': True}, OLD),
                 'the hotfix Sentinel': ({'partial': True}, None), 'the hotfix Sentinel, every switch on': ({'partial': True}, {**OLD, **ALL}),
                 'timed out, test named': ({'partial': True, 'tests_ran': [oid]}, None), 'stale cache, test named': ({'nvt_cache_stale': 1, 'tests_ran': [oid]}, None),
                 'nothing named': ({'tests_ran': [], 'tests_ran_without_snmp': []}, None), 'only the second list': ({'tests_ran_without_snmp': [oid]}, None),
                 'a text': ({'tests_ran': oid}, None), 'an object': ({'tests_ran': {oid: True}}, None), 'true': ({'tests_ran': True}, None),
                 'null': ({'tests_ran': None}, None), 'lists in the list': ({'tests_ran': [[oid], {'oid': oid}, None, 1]}, None),
                 'another test': ({'tests_ran': [oid + '1']}, None), 'the udp name': ({'tests_ran': [oid + '/udp']}, None),
                 'unreached': ({'tests_ran': [oid], 'unreached_hosts': []}, {**OLD, 'known_tests': []})}
        closed = [name for name, (body, target) in cases.items() if name != 'unreached' and self.after(body, target) != 'found']
        print('FR4 closed wrongly:', closed)
        self.assertEqual(closed, [])

    def test_a_controller_finding_on_the_tcp_twin_of_its_udp_port(self):
        """The KMC test (106129) reports on get_app_port() with no protocol, so gvmd writes 47808/tcp for what was read on 47808/udp."""
        got = self.after({'tests_ran': ['1.3.6.1.4.1.25623.1.0.106129']}, oid='1.3.6.1.4.1.25623.1.0.106129', port='47808/tcp', port_number=47808)
        print('FR4 47808/tcp', got)
        self.assertEqual(got, 'found')

    def test_what_the_sentinel_says_of_lexmark_closes_it(self):
        """The effect of the Sentinel's answer (client/tests/test_fa4_reach.py), on a printer with a known SNMP agent. The review sent the wrong answer of 3c16484
        (``tests_ran``). The server has no list of its own and has to trust that, so this copy sends what the Sentinel says now. The assertion is the review's."""
        self.sub.ip_addresses.get().ports.create(number=161, protocol='udp', state='open')
        got = self.after({'tests_ran': [], 'tests_ran_without_snmp': ['1.3.6.1.4.1.25623.1.0.152046']}, oid='1.3.6.1.4.1.25623.1.0.152046', port='general/tcp', port_number=0, qod_type='remote_banner', qod=80)
        print('FR4 lexmark', got)
        self.assertEqual(got, 'found')

    def test_a_device_whose_community_is_not_public(self):
        """The port sweep asks with "public" only, so it never saw this agent. Siemens S7 and 617 more tests."""
        got = self.after({'tests_ran': [], 'tests_ran_without_snmp': [ITEM['oid']]}, port='general/tcp', port_number=0)
        print('FR4 agent never seen by the sweep', got)
        self.assertEqual(got, 'found')


class WordsTests(Case):
    def test_the_reason_for_a_changed_test_is_not_a_switch(self):
        """A test Greenbone changed after the feed of the Sentinel's list is not claimed, whatever this one switch says (answer_of)."""
        self.assertEqual(self.after({'tests_ran': [], 'tests_ran_without_snmp': []}), 'found')
        named = openvas_scan.needs(self.evidence)
        print('FR4 reason', named)
        os.environ[safe_tools.OPENVAS] = '1'
        self.assertEqual(self.after({'tests_ran': [], 'tests_ran_without_snmp': []}), 'found')  # the switch does not help
        self.assertEqual(named, [])

    def test_which_sentinel_gets_openvas_work_and_what_the_card_says(self):
        infos = {'1.5.3': {'contract_version': 15, 'features': ['bbot_keys', 'secret_read_external']}, 'PR 168': {'contract_version': 15, 'features': ['bbot_keys']},
                 '18a9b5c': {'contract_version': 16, 'features': ['safe_tools', 'safe_openvas']}, '3c16484': {'contract_version': 16, 'features': ['safe_tools', 'openvas_reads_only']}}
        got = {name: 'openvas' in safe_tools.withheld(info) for name, info in infos.items()}
        print('FR4 withheld', got, '| This Sentinel', safe_tools.withheld_reason('openvas'))
        self.assertEqual(got, {'1.5.3': True, 'PR 168': True, '18a9b5c': True, '3c16484': False})
        os.environ.update(dict.fromkeys((safe_tools.OPENVAS, safe_tools.SNMP, safe_tools.NMAP_INDUSTRIAL), '1'))
        self.assertEqual(self.after({'partial': True}), 'found')
        print('FR4 the run of a PR 168 Sentinel says:', self.run_error)
        self.assertNotIn('time budget', self.run_error)
