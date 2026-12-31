"""Templates that name only a GET and still change a host, open a session on it or have it write its memory to disk: none runs by itself, on any path. The first list
is what the third review found by reading (each text was read whole); the class they belong to is held until each one is read."""
from unittest import mock

from cvengine_scanner import template_index
from django.test import SimpleTestCase
from django.utils import timezone

from agentapi import ai_checks
from agentapi import sentinel_dispatch as dispatch
from cveFeed import held_templates, outside_checks, templategen, validation
from cveFeed.models import CVEEntry
from dashboard.models import ScanPolicy
from tests import test_held_templates as held
from tests.test_proof_path import Base

C, V = 'http/cves/', 'http/vulnerabilities/'
CHANGES = {
    C + '2025/CVE-2025-12841.yaml': 'replaces the payment account of the shop',
    C + '2024/CVE-2024-11238.yaml': 'deletes the folder of the site icon',
    V + 'other/tamronos-user-creation.yaml': 'creates a user',
    C + '2026/CVE-2026-39808.yaml': 'writes a file into the web folder (known exploited)',
    C + '2026/CVE-2026-22777.yaml': 'writes a line into the configuration file',
    C + '2016/CVE-2016-15043.yaml': 'has the site store a fetched file under a .php name',
    C + '2021/CVE-2021-34427.yaml': 'writes a script file',
    C + '2026/CVE-2026-13001.yaml': 'writes a file into the cache folder',
    V + 'thinkphp/thinkphp6-arbitrary-write.yaml': 'writes a session file as .php into the web folder',
    V + 'weaver/weaver-group-xml-sqli.yaml': 'writes a script file with a database query',
    'javascript/cves/2026/CVE-2026-48909.yaml': 'writes a script file through a cookie',
    C + '2019/CVE-2019-5127.yaml': 'writes command output into the web folder',
    C + '2019/CVE-2019-5128.yaml': 'writes command output into the web folder',
    C + '2019/CVE-2019-5129.yaml': 'writes command output into the web folder',
    C + '2022/CVE-2022-25082.yaml': 'writes a file into the web folder of the router',
    C + '2020/CVE-2020-13167.yaml': 'writes a file into the web folder',
    V + 'dedecms/dedecms-rce.yaml': 'leaves a cache file that runs a command',
}
SESSIONS = [C + p + '.yaml' for p in ('2026/CVE-2026-18072', '2026/CVE-2026-23550', '2025/CVE-2025-13390', '2025/CVE-2025-5947', '2022/CVE-2022-4305', '2017/CVE-2017-16562',
                                      '2026/CVE-2026-9198')] + ['http/misconfiguration/teamcity/teamcity-guest-login-enabled.yaml']
MEMORY = [C + '2025/CVE-2025-48927.yaml', 'http/misconfiguration/springboot/springboot-heapdump.yaml', C + '2025/CVE-2025-60021.yaml']
HELD = [*CHANGES, *SESSIONS, *MEMORY, C + '2017/CVE-2017-12794.yaml']


class PassTests(Base):
    """The passes that name tags: weekly, targeted, signed in, internal; for a Sentinel that knows the judged set and for an older one."""
    sent = held.ByTagTests.sent

    def setUp(self):
        super().setUp()
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        ScanPolicy.objects.all().delete()  # as shipped

    def none_in(self, *targets):
        self.assertTrue(targets)
        for target in targets:
            self.assertEqual({path for path in HELD if path in held.picked(target)}, set())

    def test_the_weekly_and_the_internal_pass(self):
        for new in (True, False):
            with self.subTest(contract_16=new):
                self.none_in(*self.sent('nuclei_deep', new=new))
                self.none_in(*self.sent('nuclei_deep', new=new, internal=True))

    def test_the_targeted_pass_by_severity_and_by_tag(self):
        for new in (True, False):
            for asked in ({'severities': ['high', 'critical']}, {'tags': ['wordpress', 'fortinet', 'joomla', 'thinkphp', 'totolink', 'dedecms', 'springboot']}):
                with self.subTest(contract_16=new, **asked):
                    self.none_in(*self.sent('nuclei_targeted', new=new, **asked))

    def test_the_signed_in_pass(self):
        items = [mock.Mock(url='https://www.example.com', credential=mock.Mock(pk=1))]
        for new in (True, False):
            with mock.patch.object(dispatch, 'dispatch_or_none', return_value={'findings': []}) as sent, mock.patch.object(dispatch, '_knows_reviewed', return_value=new), \
                    mock.patch('cveFeed.auth_checks.entries_for', return_value=[(items[0].credential, [])]):
                list(dispatch.signed_in_stream(self.scan, 'nuclei_deep')(items))
            self.none_in(sent.call_args.args[2])


class ByPathTests(Base):
    def setUp(self):
        super().setUp()
        self.host('www.example.com', '1.18.0', '192.0.2.10')
        ScanPolicy.objects.all().delete()

    def test_the_check_of_one_cve_never_chooses_one(self):
        with mock.patch.object(ai_checks, 'builtin_in_use', return_value=True):
            for path in HELD:
                self.assertNotEqual(ai_checks.installed_problem(path, template_index.entry_for(path)['sha256']), '', path)
                name = path.rsplit('/', 1)[-1][:-5]
                if name.startswith('CVE-'):
                    self.assertFalse(validation.resolve_template(name)[0].endswith(path), path)

    def test_no_run_of_one_leaves_the_server(self):
        for path in HELD:
            with mock.patch.object(dispatch, 'dispatch_many', side_effect=lambda *_a, **_kw: (row for row in ())) as sent, mock.patch.object(dispatch, 'scanner_or_local', return_value=True), \
                    mock.patch('agentapi.sentinel_broker.installed_check_scanner', return_value=True), mock.patch.object(ai_checks, 'builtin_in_use', return_value=True):
                templategen.run_template(templategen.INSTALLED_PREFIX + path, ['www.example.com'], project=self.project)
            sent.assert_not_called()

    def test_the_finding_names_the_hold(self):
        CVEEntry.objects.create(cve_id='CVE-2025-12841', cvss=7.5, affected=[], published_at=timezone.now())
        self.assertIn('it replaces the payment account of the shop', held_templates.for_cve('CVE-2025-12841'))


class WrittenCheckTests(SimpleTestCase):
    """The gate for a check somebody wrote refuses the requests of these templates, however the address is spelled."""
    requests = ('/sys/ui/sys_ui_component/sysUiComponent.do?method=delPreviewFile&directoryPath=../a/', '/wp-json/bookit/v1/commerce/stripe/return?stripe=e30=',
                '/api/manager/submit?group=1&username=abcdef&password=abcdefghijkl', '/manager/db_mode?value=local', '/plus/flink.php?dopost=save&c=id',
                '/wp-content/plugins/wp-mobile-detector/resize.php?src=http://192.0.2.1/a.php', '/actuator/heapdump', '/heapdump',
                '/api/modular-connector/login/abc?origin=mo&type=x', '/OS/startup/restore/restoreAdmin.php', '/create_user/?username=a')

    def refused(self, request):
        """What the gate says to the shipped FortiOS check with ``request`` (YAML inside double quotes) as its address."""
        good, address = outside_checks.templates()['CVE-2024-55591']['yaml'], '/service-worker.js?local_access_token=cvengine'
        self.assertEqual(templategen.gate_problem(good, 'CVE-2024-55591'), '')
        self.assertIn('"{{BaseURL}}' + address + '"', good)
        return templategen.gate_problem(good.replace(address, request), 'CVE-2024-55591')

    def test_a_harmless_address_passes(self):
        for address in ('/service-worker.js?local_access_token=cvengine', '/a/../service-worker.js?local_access_token=cvengine', '/heap/status'):
            self.assertEqual(self.refused(address), '')

    def test_each_request_is_refused_as_written(self):
        for request in self.requests:
            self.assertNotEqual(self.refused(request), '', request)

    def test_a_detour_or_an_escape_changes_nothing(self):
        for request in self.requests:
            path, mark, query = request.partition('?')
            head, _slash, last = path.rstrip('/').rpartition('/')
            code = ord(last[1])
            for other in (f'x/../{last}', f'x/y/../../{last}', f'./{last}', f'/{last}', f'%78/%2e%2e/{last}', f'x;a=b/../{last}', *(
                    last[0] + spelled + last[2:] for spelled in (f'%{code:02x}', f'%25{code:02x}', f'\\x{code:02x}', f'\\u{code:04x}'))):
                self.assertNotEqual(self.refused(f'{head}/{other}{mark}{query}'), '', other)
        self.assertNotEqual(self.refused('/wp-admin/admin-post.php?do_reset\\x5fwordpress=1'), '')


class ClassTests(SimpleTestCase):
    """A template that names only reads and sends a query, a body, a cookie or a header of its own waits until it was read."""

    def test_the_text_of_a_template_says_whether_it_sends_something_of_its_own(self):
        asks, get = held.script().asks, 'id: x\ninfo: {name: x}\nhttp:\n  - method: GET\n    path: ["{{BaseURL}}/a"]\n'
        raw = 'id: x\ninfo: {name: x}\nhttp:\n  - raw:\n      - |\n        GET /a HTTP/1.1\n        Host: {{Hostname}}\n%s'
        path = 'http/cves/2099/x.yaml'
        for text in (get, get + '    headers: {User-Agent: "Mozilla/5.0 (X11)", Accept: "*/*", Referer: "{{BaseURL}}/b"}\n', raw % ''):
            self.assertEqual(asks(path, text), '', text)
        for text, what in ((get.replace('/a', '/a?b=c'), 'a query'), (get + '    headers: {Cookie: a=b}\n', 'a cookie'), (get + '    headers: {X-Forwarded-For: a}\n', 'a header'),
                           (get + '    body: a\n', 'a body'), (get + '    headers: {Referer: "<?php x ?>"}\n', 'a header'), (get + '    headers: {User-Agent: "${jndi:x}"}\n', 'a header'),
                           (raw % '        Cookie: a=b\n', 'a cookie'), (raw % '        X-Own: 1\n', 'a header'), (raw % '\n        a=b\n', 'a body')):
            self.assertEqual(asks(path, text), what, text)
            for folder in ('technologies', 'exposed-panels', 'exposures'):
                self.assertEqual(asks(f'http/{folder}/x.yaml', text), '')
            for folder in ('token-spray', 'osint'):  # they send a key or a name to another company, not to the host
                self.assertEqual(asks(f'http/{folder}/x.yaml', text), what)

    def test_one_that_was_not_read_is_held_and_says_so(self):
        waiting = held_templates._unread()['templates']
        self.assertEqual(held_templates._unread()['nuclei_templates'], template_index.release())
        self.assertFalse(set(waiting) & set(held_templates.judgments()))
        self.assertLessEqual(set(waiting), set(held_templates.held_paths()))
        for path in sorted(waiting)[::100]:
            self.assertTrue(template_index.entry_for(path)['sha256'].startswith(waiting[path][0]), path)
            self.assertEqual(held_templates.state(path), (held_templates.UNJUDGED, held_templates.UNREAD_WHY))
            self.assertIn(outside_checks.UNJUDGED_FLAG, outside_checks.owner_hold(relative=path))

    def test_under_another_release_everything_outside_the_detection_folders_waits(self):
        plain = next(p for p in sorted(template_index.approved(True, False)) if p.startswith(C) and held_templates.state(p)[0] == held_templates.NOT_READ)
        page = next(p for p in sorted(template_index.approved(True, False)) if p.startswith('http/technologies/') and held_templates.state(p)[0] == held_templates.NOT_READ)
        with mock.patch.object(template_index, 'release', return_value='v99.0.0'):
            self.assertEqual(held_templates.state(plain)[0], held_templates.UNJUDGED)
            self.assertEqual(held_templates.state(page)[0], held_templates.NOT_READ)

    def test_a_held_read_is_named_by_path_and_by_text(self):
        """A newer release on a Sentinel can move the same text to another path. A contract 16 Sentinel takes the longer list as it is."""
        said = held_templates.reviewed(False)
        self.assertEqual(template_index.reviewed_problem(said) if hasattr(template_index, 'reviewed_problem') else '', '')
        self.assertLess(len(said['leave_out']), 5000)  # the most a Sentinel accepts in one list
        for path in (p for p in HELD if held_templates._reads(p, template_index.entry_for(p))):
            self.assertIn(path, said['leave_out'])
            self.assertIn(template_index.entry_for(path)['sha256'][:16], said['leave_out'])
        safe = {template_index.entry_for(p)['sha256'][:16] for p in template_index.load()['templates'] if p not in held_templates.held_paths()}
        self.assertFalse(safe & set(said['leave_out']))

    def test_the_check_bank_page_names_the_numbers_of_this_release(self):
        text = (held.ROOT / 'docs' / 'CHECK-BANK.md').read_text(encoding='utf-8')
        found, waiting = [held_templates.state(p)[0] for p in template_index.load()['templates']], len(held_templates._unread()['templates'])
        for number in (found.count(held_templates.CHANGES), found.count(held_templates.UNSURE), found.count(held_templates.SAFE), found.count(held_templates.UNJUDGED) - waiting, waiting,
                       found.count(held_templates.NOT_READ)):
            self.assertRegex(text, rf'\| {number:,} \| (Yes|No) \|')

    def test_the_detection_folders_are_the_same_in_the_script(self):
        self.assertEqual(held.script().DETECTION, held_templates.DETECTION)
