"""Final review B: what falls between the switches of the risky checks, the once a day guard, the ledger and the port rule. Each test states the rule."""
import os
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.utils import timezone

from agentapi import once_a_day
from agentapi import services as svc
from agentapi.services import Ctx
from cveFeed import held_templates, ledger, nuclei_scan, outside_checks, port_ask, port_inventory, safe_tools
from cveFeed.models import CVEEntry, CVEMatch, HygieneFinding
from startScan.models import UNPROVEN, Port
from tests import test_kept_findings, test_real_ports
from tests.test_real_ports import quiet, wrapped

ON = {safe_tools.TEMPLATE_LOGINS: '1'}
OWNER = {outside_checks.OWNER_FLAG: '1'}


class SwitchTests(test_kept_findings.KeptBase):
    def scope(self):
        policy = held_templates.policy_for(True, False, nuclei_scan.policy_rev(), 'x')
        return once_a_day.scope_of('nuclei_deep', {'targets': ['www.example.com'], 'tags': [], 'severities': ['high'], 'etags': [], 'template_policy': policy}), policy

    def test_the_template_login_switch_changes_what_a_sentinel_is_told(self):
        """Control: the task itself is other work."""
        off = self.scope()[1]['reviewed']
        with mock.patch.dict(os.environ, ON):
            self.assertNotEqual(self.scope()[1]['reviewed'], off)

    def test_the_weekly_pass_is_due_again_when_template_logins_are_switched_on(self):
        off = nuclei_scan.approved_revision()
        with mock.patch.dict(os.environ, OWNER):
            self.assertNotEqual(nuclei_scan.approved_revision(), off, 'control: the owner switch')
        with mock.patch.dict(os.environ, ON):
            self.assertNotEqual(nuclei_scan.approved_revision(), off)

    def test_todays_answer_without_the_logins_does_not_answer_for_them(self):
        off = self.scope()[0]
        with mock.patch.dict(os.environ, ON):
            self.assertNotEqual(self.scope()[0], off)

    def test_todays_answer_without_the_owner_held_templates_does_not_answer_for_them(self):
        off = self.scope()[0]
        with mock.patch.dict(os.environ, OWNER):
            self.assertNotEqual(self.scope()[0], off)


class IndustrialTests(test_real_ports.Fixture):
    """A SYN is no question: a port nobody asked is never silent (cveFeed.port_flood)."""

    def test_an_open_modbus_port_beside_many_silent_ones_stays_listed(self):
        ip, _sub = self.host('plant.example.com', '192.0.2.77', [quiet(443, product='nginx', extra={'method': 'probed'}), *[wrapped(n) for n in range(10000, 10060)], quiet(502)])
        ports = [{'number': 443, 'state': 'open', 'protocol': 'tcp', 'service_name': 'https', 'product': 'nginx', 'method': 'probed'},
                 *[{'number': n, 'state': 'open', 'protocol': 'tcp', 'service_name': 'tcpwrapped', 'method': 'probed'} for n in range(10000, 10060)],
                 {'number': 502, 'state': 'open', 'protocol': 'tcp', 'service_name': 'mbap', 'method': 'table'},  # the SYN-only pass of the Sentinel
                 {'number': 9100, 'state': 'open', 'protocol': 'tcp', 'service_name': 'jetdirect', 'method': 'table'}]
        port_inventory.persist_inventory([{'ip': ip.address, 'os_guess': '', 'service_probe': True, 'ports': ports}], org_id=self.org.pk)
        state = dict(Port.objects.filter(ports=ip, number__in=(443, 502, 9100, 10001)).values_list('number', 'state'))
        self.assertEqual((state[10001], state[9100], state[443]), (UNPROVEN, 'open', 'open'), 'control')
        self.assertTrue(port_ask.never_asked(502))
        self.assertEqual(state[502], 'open', (state, Port.objects.get(ports=ip, number=502).extra))


class CloseTests(test_kept_findings.KeptBase):
    """Nothing closes on a check that is off."""

    def test_the_host_page_does_not_read_node2shell_as_clean(self):
        from startScan.models import Technology
        self.sub.technologies.add(Technology.objects.create(name='Node.js'))
        ledger.record('node2shell', [self.sub.name], self.project.pk, self.scan)
        page = svc.list_hosts(Ctx(user=User.objects.create_superuser('fb2', 'fb2@example.test', 'x')), self.project.slug, {})
        row = next(h for h in page['results'] if h['host'] == self.sub.name)
        states = {c['id']: c['state'] for c in (row.get('check_coverage') or {}).get('checks', [])}
        self.assertNotEqual(states.get('node2shell'), 'done', states)


assert CVEEntry and CVEMatch and HygieneFinding and timedelta and timezone
