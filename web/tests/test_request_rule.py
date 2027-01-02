"""A check nobody judged asks only for pages known to be read (``cveFeed.request_rule``): when it is written or taken in, when it is chosen, and again each
time it is handed to a scanner. The cases are in the corpus both sides share (``fixtures/checks/corpus.json``, field ``unjudged``)."""
import hashlib
import json
import os
import pathlib
import tempfile
from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi import ai_checks
from cveFeed import check_allowlist, request_rule, templategen, validation
from cveFeed.models import CVEEntry, GeneratedTemplate

CASES = [c for c in json.loads((pathlib.Path(__file__).parent / 'fixtures' / 'checks' / 'corpus.json').read_text(encoding='utf-8'))['cases'] if 'unjudged' in c]
HOSTILE = [c for c in CASES if not c['unjudged']]
PLAIN = [c for c in CASES if c['unjudged']]
CVE = 'CVE-2026-99999'
# The sha256 of the five files both repositories ship, in this order. The Sentinel's ``test_request_rule`` holds the same line: change both together.
SHARED = ('request_rule.py', 'check_allowlist.py', 'data/read_pages.json', 'data/check_judgments.json', 'corpus.json')
SHARED_SHA256 = 'cd092205fd789f2c01177b95e0ff018609e70ab76b466bb25415b7e2fb19f291'
DATA = pathlib.Path(request_rule.__file__).parent / 'data'


def judged(text, by='person', why='Read: it only asks for the version.'):
    return mock.patch.object(request_rule, '_entries', return_value={request_rule.digest(text): {'by': by, 'why': why}})


class RuleTests(SimpleTestCase):
    def test_every_case_of_the_shared_corpus(self):
        self.assertGreaterEqual((len(HOSTILE), len(PLAIN)), (70, 15))
        for case in CASES:
            with self.subTest(case=case['name']):
                self.assertEqual(request_rule.problem(case['template']) == '', case['unjudged'])

    def test_the_gate_of_a_draft_says_the_same(self):
        for case in HOSTILE:
            with self.subTest(case=case['name']):
                self.assertTrue(templategen.gate_problem(case['template'], CVE))
        for case in (c for c in PLAIN if 'redirects' not in c['template']):  # the static check has its own word on a redirect key
            with self.subTest(case=case['name']):
                self.assertEqual(templategen.gate_problem(case['template'], CVE), '')

    def test_no_case_goes_to_any_scanner_even_when_everything_else_approves_it(self):
        flags = {'CVENGINE_ALLOW_OWNER_HELD_CHECKS': '1', 'CVENGINE_ALLOW_UNJUDGED_CHECKS': '1'}  # no switch of a server replaces the judgment of a text
        with mock.patch.object(ai_checks, '_approved_generated', return_value=True), mock.patch.object(ai_checks, 'binding_problem', return_value=''), \
                mock.patch.object(validation, 'all_templates_allowed', return_value=True), mock.patch.dict('os.environ', flags):
            for case in HOSTILE:
                for builtin in (True, False):
                    for mode in ai_checks.MODES:
                        with self.subTest(case=case['name'], builtin=builtin, mode=mode):
                            self.assertTrue(ai_checks.approval_problem(mode, case['template'], builtin=builtin))

    def test_a_judgment_holds_for_exactly_its_text_and_only_from_a_person_or_a_fixed_reading(self):
        text = next(c['template'] for c in HOSTILE if c['name'] == 'unjudged_control_delete_first_word')
        with judged(text):
            self.assertEqual(request_rule.problem(text), '')
            self.assertTrue(request_rule.problem(text + '\n'))
            self.assertTrue(request_rule.problem(text.replace('id=1', 'id=2')))
        for row, holds in (({'by': 'person', 'why': 'read'}, True), ({'by': 'reading', 'why': 'read'}, True), ({'by': 'ai', 'why': 'read'}, False), ({'by': 'person', 'why': ''}, False),
                           ({'why': 'read'}, False), ('yes', False)):
            with self.subTest(row=row), tempfile.TemporaryDirectory() as folder:
                path = pathlib.Path(folder) / 'check_judgments.json'
                path.write_text(json.dumps({'checks': {request_rule.digest(text): row}}), encoding='utf-8')
                request_rule._entries.cache_clear()
                self.addCleanup(request_rule._entries.cache_clear)
                with mock.patch.object(request_rule, 'JUDGMENTS', path):
                    self.assertEqual(request_rule.judged(text), holds)

    def test_the_shipped_list_names_who_judged_each_text(self):
        request_rule._entries.cache_clear()
        rows = json.loads(request_rule.JUDGMENTS.read_text(encoding='utf-8'))['checks']
        self.assertEqual(set(rows), set(request_rule._entries()))  # an entry without a person or a reading behind it would count for nothing

    def test_it_refuses_and_never_raises(self):
        for text in (None, '', 'id: [', '- a', 'id: x\nhttp: 1\n'):
            with self.subTest(text=text):
                self.assertTrue(request_rule.problem(text))

    def test_the_sentinel_has_the_same_rule(self):
        try:
            from cvengine_scanner import request_rule as library
        except ImportError:
            self.skipTest('the pinned scanner library does not have the rule yet')
        for name in ('request_rule.py', 'data/check_judgments.json', 'data/read_pages.json'):
            with self.subTest(file=name):
                self.assertEqual(pathlib.Path(request_rule.__file__).parent.joinpath(name).read_bytes(), pathlib.Path(library.__file__).parent.joinpath(name).read_bytes())

    def test_the_files_both_repositories_ship_are_the_ones_the_other_one_has(self):
        corpus = pathlib.Path(__file__).parent / 'fixtures' / 'checks' / 'corpus.json'
        found = hashlib.sha256(b''.join((corpus if name == 'corpus.json' else DATA.parent / name).read_bytes() for name in SHARED)).hexdigest()
        self.assertEqual(found, SHARED_SHA256, 'copy the changed file to cvENGINE-sentinel and write this digest in the tests of both')

    def test_a_page_that_is_not_listed_is_refused_for_that_and_not_for_a_word(self):
        cases = [c for c in HOSTILE if c['name'].startswith('unjudged_unlisted_')]
        self.assertGreaterEqual(len(cases), 40)
        for case in cases:
            with self.subTest(case=case['name']):
                self.assertIn('not on the list of pages known to only be read', request_rule.problem(case['template']))

    def test_the_list_leaves_out_what_this_server_holds(self):
        """The script that makes the list is the Sentinel's, and reads what the server holds from the list itself. So the server checks that this is still true."""
        from cvengine_scanner import template_index
        listed = json.loads((DATA / 'read_pages.json').read_text(encoding='utf-8'))
        if listed['nuclei_templates'] != template_index.release():
            self.skipTest('the pinned scanner library is of another nuclei-templates release')

        def rows(name):
            return json.loads((DATA / name).read_text(encoding='utf-8'))['templates']
        held = {p for p, row in rows('template_judgments.json').items() if row['verdict'] != 'does not change'} | set(rows('template_logins.json')) | set(rows('template_unread.json'))
        index = template_index.load()['templates']
        clean = {p for p in held if p in index and not any(template_index.reason(index[p], verdict) for verdict in template_index.VERDICTS)
                 and not p.startswith(('http/exposures/', 'http/misconfiguration/'))}
        self.assertGreater(len(clean), 50)
        self.assertEqual(set(listed['held']), clean, 'a judgment changed: make the list again with --judgments (scripts/generate_read_pages.py of the Sentinel)')

    def test_a_target_with_a_path_of_its_own_gets_no_check_nobody_judged(self):
        text = next(c['template'] for c in PLAIN if c['name'] == 'unjudged_plain_front_page')
        with mock.patch.object(ai_checks, '_approved_generated', return_value=True), mock.patch.object(ai_checks, 'binding_problem', return_value=''), \
                mock.patch('cveFeed.upstream_templates.text_hold', return_value=''), mock.patch('cveFeed.upstream_templates.text_withdrawn', return_value=''):
            for builtin in (True, False):
                with self.subTest(builtin=builtin):
                    self.assertEqual(ai_checks.approval_problem('test', text, builtin=builtin, targets=['www.example.com', 'https://www.example.com:8443/']), '')
                    for target in ('https://www.example.com/reboot', 'gopher://www.example.com', 'www.example.com,192.0.2.9', '192.0.2.1-192.0.2.254', '192.0.2.0/24'):
                        self.assertIn('target', ai_checks.approval_problem('test', text, builtin=builtin, targets=['www.example.com', target]), target)


class NamesOfTheTargetTests(SimpleTestCase):
    """A check may not give a value to a name nuclei fills from the target: a later step would go to another host or port."""
    PAGE = 'id: cve-2026-99999\ninfo: {name: Sample, author: x, severity: high}\n%shttp:\n  - method: GET\n    path: ["{{BaseURL}}/login"]\n%s    matchers:\n      - type: word\n        words: [x]\n'
    TAKEN = ('BaseURL', 'RootURL', 'Hostname', 'Host', 'Port', 'Path', 'Query', 'File', 'Scheme', 'Input', 'FQDN', 'RDN', 'DN', 'TLD', 'SD', 'ip', 'randstr', 'randstr_1')

    def extractor(self, name, internal='true'):
        return self.PAGE % ('', f'    extractors:\n      - {{type: regex, name: {name}, internal: {internal}, regex: ["v[0-9]+"]}}\n')

    def refused(self, text):
        """By the rule of a draft, by the rule for a Sentinel of the owner and by the one asked at every hand-out, also to the built-in scanner."""
        return [bool(gate(text)) for gate in (lambda t: templategen.gate_problem(t, CVE), ai_checks.external_problem, request_rule.problem)]

    def test_no_extractor_takes_such_a_name_in_any_letter_case(self):
        for name in self.TAKEN:
            for spelled in {name, name.lower(), name.upper(), name.swapcase(), f'"{name} "'} - {'hostname'}:
                for internal in ('true', 'false'):
                    with self.subTest(name=spelled, internal=internal):
                        self.assertEqual(self.refused(self.extractor(spelled, internal)), [True, True, True])

    def test_no_variable_takes_such_a_name(self):
        for name in self.TAKEN:
            for spelled in (name, name.lower(), name.upper()):
                with self.subTest(name=spelled):
                    self.assertEqual(self.refused(self.PAGE % (f'variables:\n  {spelled}: x\n', '')), [True, True, True])

    def test_no_judgment_lifts_it(self):
        for text in (self.extractor('Host'), self.extractor('hostname'), self.PAGE % ('constants:\n  Port: "1"\n', ''), self.PAGE % ('', '    payloads:\n      BaseURL: [x]\n')):
            with self.subTest(text=text), judged(text):
                self.assertIn('fills from the target', request_rule.problem(text))
        text = self.PAGE % ('constants:\n  Port: "{{Port}}"\n', '')
        with judged(text):  # it hands the target's own value on
            self.assertEqual(request_rule.problem(text), '')

    def test_a_name_of_its_own_passes(self):
        for name in ('version', 'release_host', 'hosts', 'ports', 'ip_address'):
            with self.subTest(name=name):
                self.assertEqual(self.refused(self.extractor(name)), [False, False, False])

    def test_an_installed_template_may_read_a_text_under_hostname_in_lower_case(self):
        self.assertEqual(self.refused(self.extractor('hostname')), [True, False, True])  # nuclei tells letter cases apart; two installed templates do this

    def test_the_writer_is_told(self):
        for name in check_allowlist.TARGET_NAMES:
            self.assertIn(name, templategen.sentinel_rules())


class ApprovedEarlierTests(TestCase):
    """A check approved before the rule existed is stopped where it is chosen and where it is handed out."""

    def approved(self, text):
        cve = CVEEntry.objects.create(cve_id=CVE, title='t', original_description='x', affected=[], references=[])
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = os.path.join(folder.name, 'cve-2026-99999.yaml')
        pathlib.Path(path).write_text(text, encoding='utf-8')
        patch = mock.patch.object(templategen, 'GENERATED_DIR', folder.name)
        patch.start()
        self.addCleanup(patch.stop)
        templategen.invalidate_template_index()
        self.addCleanup(templategen.invalidate_template_index)
        GeneratedTemplate.objects.create(cve_entry=cve, template_id='cve-2026-99999', yaml=text, path=path, status='valid', positive_fixture_source='review',
                                         positive_fixture_verified_at=timezone.now())
        return path

    def test_it_is_not_chosen_and_not_handed_out(self):
        text = next(c['template'] for c in HOSTILE if c['name'] == 'unjudged_stop_goform_formreboot')
        path = self.approved(text)
        self.assertEqual(validation.approved_template(path, CVE)[0], '')
        self.assertIn('cvENGINE maintainers', validation.approved_template(path, CVE)[1])
        self.assertEqual(validation.resolve_template(CVE)[0], '')
        self.assertTrue(ai_checks.approval_problem('test', text, builtin=True))
        outcomes = templategen.run_template(path, ['www.example.com'], project=1)
        self.assertIn('cvENGINE maintainers', outcomes[0]['error'])
        with judged(text):
            self.assertEqual(validation.approved_template(path, CVE), (text, ''))
            self.assertEqual(ai_checks.approval_problem('test', text, builtin=True), '')

    def test_a_plain_page_is_chosen_and_handed_out_as_before(self):
        text = next(c['template'] for c in PLAIN if c['name'] == 'unjudged_plain_version_page')
        path = self.approved(text)
        self.assertEqual(validation.resolve_template(CVE), (path, ''))
        self.assertEqual(ai_checks.approval_problem('test', text, builtin=True), '')
