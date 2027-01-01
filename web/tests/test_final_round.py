"""The fixes of the final round, each by the rule it keeps. The two final reviewers' own tests are in test_fa_final.py and test_fb_*.py."""
import os
import re
from unittest import mock

from django.test import SimpleTestCase

from cveFeed import held_templates, safe_tools
from tests.test_safe_tools import BbotTests, Shipped

# the only ways a template that runs may speak of a sign-in: it opens a page, and hands nothing over
ONLY_A_PAGE = re.compile(r'opens a sign-in or status page|opens (?:a|an upload) page behind the sign-in|asks for (?:a script of )?the sign-in page|'
                         r'an error before the sign-in|the first message of an NTLM sign-in')
DEFAULT_SECRETS = ('http/cves/2023/CVE-2023-27524', 'http/cves/2023/CVE-2023-27584', 'http/cves/2026/CVE-2026-26190', 'http/cves/2026/CVE-2026-73969',
                   'http/misconfiguration/genieacs-default-jwt', 'http/misconfiguration/kerberos-agent-default-jwt', 'http/misconfiguration/nacos-authentication-bypass')


class PortListTests(BbotTests):
    def test_no_active_discovery_takes_ports_from_shodan_or_censys(self):
        for mode in ('standard', 'deep'):
            self.assertLessEqual(set(safe_tools.PORT_LIST_MODULES), self.runs(mode)[1], mode)
        self.assertFalse(set(safe_tools.PORT_LIST_MODULES) & self.runs('passive')[1])  # it sends nothing to a host
        with mock.patch.dict(os.environ, {safe_tools.BBOT_SERVICES: '1'}):
            self.assertFalse(set(safe_tools.PORT_LIST_MODULES) & self.runs('standard')[1])

    def test_a_discovery_queued_before_the_update_is_not_handed_out(self):
        task = {'presets': ['subdomain-enum', 'web'], 'modules': [], 'require_flags': [], 'exclude_modules': ['fingerprintx', 'oauth']}
        self.assertTrue(safe_tools.no_longer_allowed('bbot_discovery', task))
        self.assertEqual(safe_tools.no_longer_allowed('bbot_discovery', {**task, 'exclude_modules': [*task['exclude_modules'], *safe_tools.PORT_LIST_MODULES]}), '')
        self.assertEqual(safe_tools.no_longer_allowed('bbot_discovery', {**task, 'require_flags': ['passive']}), '')


class SignInTests(Shipped, SimpleTestCase):
    def test_no_template_that_runs_has_a_verdict_that_speaks_of_a_sign_in(self):
        speaks = re.compile(r'sign(?:s|ed)?[- ]in|log(?:s|ged)?[- ]in|default (?:password|cookie|key|token|secret)', re.I)
        runs = {p: v['why'] for p, v in held_templates.judgments().items() if speaks.search(v['why']) and not held_templates.held(p)}
        self.assertGreater(len(runs), 50)  # control: the panels are in it
        self.assertEqual({p: why for p, why in runs.items() if not ONLY_A_PAGE.search(why)}, {})

    def test_a_template_let_in_by_a_default_key_is_held_by_the_switch_of_the_sign_ins(self):
        for name in DEFAULT_SECRETS:
            self.assertEqual(held_templates.state(name + '.yaml')[0], held_templates.LOGIN, name)
            self.assertIn(safe_tools.TEMPLATE_LOGINS, held_templates.held(name + '.yaml'))
        with mock.patch.dict(os.environ, {safe_tools.TEMPLATE_LOGINS: '1'}):
            self.assertEqual([n for n in DEFAULT_SECRETS if held_templates.held(n + '.yaml')], [])

    def test_the_couchdb_check_is_held_as_a_change(self):
        path = 'network/cves/2022/CVE-2022-24706.yaml'
        self.assertEqual(held_templates.state(path)[0], held_templates.CHANGES)
        with mock.patch.dict(os.environ, {safe_tools.TEMPLATE_LOGINS: '1'}):
            self.assertTrue(held_templates.held(path))
