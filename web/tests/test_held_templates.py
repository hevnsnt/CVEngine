"""Checks that change something on a host, may, or were not judged yet never run by themselves (cveFeed.held_templates), on every path that hands a template to
a scanner."""
import importlib.util
import json
import re
import tempfile
from pathlib import Path
from unittest import mock

from cvengine_scanner import flags as scan_flags
from cvengine_scanner import nuclei_allowlist, template_index
from django.contrib.auth.models import User
from django.test import SimpleTestCase
from django.utils import timezone

from agentapi import ai_checks, sentinel_broker, sentinel_settings
from agentapi import sentinel_dispatch as dispatch
from agentapi.auth import create_token
from agentapi.models import Agent, SentinelTask
from agentapi.services import Ctx
from cveFeed import ai_outcomes, check_outcome, held_templates, nuclei_scan, outside_checks, proof, templategen, validation
from cveFeed.models import CVEDetection, CVEEntry, CVEMatch
from dashboard.models import ScanPolicy
from tests.test_proof_path import Base

ROOT = Path(__file__).resolve().parents[2]
C, V = 'http/cves/', 'http/vulnerabilities/'
RESET, WIPE = C + '2024/CVE-2024-5910.yaml', C + '2020/CVE-2020-36333.yaml'
OWNER = {outside_checks.OWNER_FLAG: '1'}
EVERYTHING = {**OWNER, outside_checks.UNJUDGED_FLAG: '1'}
SEVERITIES = scan_flags.NUCLEI_SEVERITIES.split(',')
# known exploited, sent with a writing method, and each changes the host without an account: what the review of the first list found
WRITERS = [C + p + '.yaml' for p in (
    '2026/CVE-2026-116606', '2026/CVE-2026-23760', '2024/CVE-2024-6670', '2023/CVE-2023-42793', '2023/CVE-2023-27351', '2024/CVE-2024-4358', '2024/CVE-2024-7593',
    '2018/CVE-2018-19410', '2024/CVE-2024-11680', '2017/CVE-2017-12615', '2017/CVE-2017-12617', '2025/CVE-2025-24813', '2020/CVE-2020-25213', '2022/CVE-2022-29464',
    '2024/CVE-2024-29824', '2020/CVE-2020-12641', '2025/CVE-2025-57819', '2026/CVE-2026-48907')]
READERS = [WIPE, C + '2024/CVE-2024-7120.yaml', V + 'topsec/topsec-topacm-rce.yaml', V + 'other/cacti-weathermap-file-write.yaml']  # a GET, and it changes the host
CRASHERS = ['network/cves/2019/CVE-2019-5544.yaml', C + '2023/CVE-2023-6549.yaml', C + '2026/CVE-2026-19490.yaml', V + 'wordpress/wordpress-wp-cron.yaml']
NAMED = [RESET, *WRITERS, *READERS, *CRASHERS, *sorted(outside_checks.OWNER_HELD)]


def unjudged_writer(kind='http/'):
    """A template that can write, has no verdict and would run in a pass of every template."""
    return next(path for path, entry in sorted(template_index.approved(False, False).items())
                if path.startswith(kind) and held_templates.state(path)[0] == held_templates.UNJUDGED and 'cve' in (entry.get('tags') or ()))


def picked(target):
    """The templates a Sentinel picks for the web targets of a task: its approved set for the policy, then nuclei's own tag filter (client.tools). ``reviewed`` is
    read as contract 16 reads it (``cvengine_scanner.template_index.reviewed_allows``): the server's list of plain reads stands in for the rule on the text."""
    policy, credentials = target['template_policy'], target.get('allow_credential_checks') is True
    out = {'dos'} | (set() if credentials else {'default-login', 'bruteforce'})
    tags = {t for t in target['tags'] if re.fullmatch(r'[a-z0-9][a-z0-9-]{0,39}', t)}
    if target['tags'] and not tags:
        return set()  # it refuses such a task
    said = policy.get('reviewed')
    run = template_index.approved(policy['read_only'] if said is None else said['set'] != 'all', credentials)
    if said is not None:
        run = {path: entry for path, entry in run.items() if path not in said['leave_out'] and (held_templates._reads(path, entry) or entry['sha256'][:16] in said['writing'])}
    return {path for path, entry in run.items() if not set(entry.get('tags') or ()) & out and (not tags or tags & set(entry.get('tags') or ()))}


def ignorant(target):
    """The same pick by a Sentinel that does not know ``reviewed``."""
    return picked({**target, 'template_policy': {k: v for k, v in target['template_policy'].items() if k != 'reviewed'}})


def script():
    spec = importlib.util.spec_from_file_location('refresh_template_judgments', ROOT / 'scripts' / 'refresh_template_judgments.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ListTests(SimpleTestCase):
    def test_every_verdict_is_about_a_template_of_the_pinned_release_and_says_why(self):
        rows = held_templates.judgments()
        for path, row in rows.items():
            self.assertEqual(template_index.entry_for(path)['sha256'], row['sha256'], path)
            self.assertIn(row['verdict'], (held_templates.CHANGES, held_templates.SAFE, held_templates.UNSURE), path)
            self.assertIn(row['severity'], (*SEVERITIES, 'unknown'), path)
            self.assertRegex(row['why'], r'^(it|the server) [a-z].{8,}[^.]$', path)
            self.assertNotRegex(row['why'], '[\u2013\u2014]', path)
        self.assertGreater(len(rows), 1100)

    def test_what_is_held_is_what_changes_may_change_or_was_not_judged(self):
        held = held_templates.held_paths()
        for path in template_index.load()['templates']:
            verdict = held_templates.state(path)[0]
            self.assertEqual(path in held, verdict in (held_templates.CHANGES, held_templates.UNSURE, held_templates.UNJUDGED, held_templates.LOGIN) or path in outside_checks.OWNER_HELD, path)
        self.assertLessEqual(set(NAMED), set(held))
        counts = held_templates.counts()
        self.assertGreater(counts['unjudged'], 4000)

    def test_a_template_that_was_not_read_is_not_said_to_be_harmless(self):
        """It runs because it names nothing but reads, which is a rule and not a verdict."""
        path = next(p for p in sorted(template_index.approved(True, False)) if p not in held_templates.judgments())
        self.assertEqual(held_templates.state(path), (held_templates.NOT_READ, ''))
        self.assertEqual(held_templates.held(path), '')

    def test_no_text_says_that_a_person_judged_a_template(self):
        for name in ('template_judgments.json', 'template_reads.json'):
            about = json.loads((held_templates.DATA / name).read_text(encoding='utf-8'))['about']
            self.assertNotRegex(about.replace('not by a person', ''), r'(?i)person|by hand|somebody|nobody')
        self.assertIn('not by a person', json.loads((held_templates.DATA / 'template_judgments.json').read_text(encoding='utf-8'))['about'])

    def test_a_changed_text_is_not_judged_any_more(self):
        safe = next(p for p, r in sorted(held_templates.judgments().items()) if r['verdict'] == held_templates.SAFE and not held_templates._reads(p, template_index.entry_for(p)))
        reads = next(p for p in sorted(held_templates._only_read()) if p not in held_templates.judgments() and p.startswith('http/'))
        for path in (safe, reads, WIPE):
            entry = template_index.entry_for(path)
            before = held_templates.state(path)[0]
            with mock.patch.object(template_index, 'entry_for', return_value={**entry, 'sha256': 'f' * 64}):
                self.assertEqual(held_templates.state(path), (held_templates.UNJUDGED, held_templates.UNJUDGED_WHY), path)
                self.assertIn('not judged yet', outside_checks.owner_hold(relative=path))
            self.assertEqual(held_templates.state(path)[0], before)
        self.assertEqual(held_templates.state('http/cves/2099/CVE-2099-1.yaml')[0], held_templates.UNJUDGED)

    def test_the_reason_of_an_unjudged_one_differs_from_the_reason_of_one_that_changes(self):
        unjudged, changes = outside_checks.owner_hold(relative=unjudged_writer()), outside_checks.owner_hold(relative=RESET)
        self.assertIn('not judged yet', unjudged)
        self.assertIn(outside_checks.UNJUDGED_FLAG, unjudged)
        self.assertNotIn('not judged yet', changes)
        self.assertIn('it resets the administrator password of an affected server', changes)

    def test_the_list_in_the_docs_is_the_list_that_is_held(self):
        text, tool = (ROOT / 'docs' / 'CHECK-BANK.md').read_text(encoding='utf-8'), script()
        self.assertEqual(tool.with_table(text, held_templates.judgments()), text)
        self.assertIn(tool.START, text)

    def test_the_data_file_is_sorted_with_one_template_a_line(self):
        for name in ('template_judgments.json', 'template_reads.json'):
            text = (held_templates.DATA / name).read_text(encoding='utf-8')
            self.assertEqual(script().dump(json.loads(text), 'templates'), text, name)

    def test_the_rule_on_the_text_finds_everything_that_can_write(self):
        writes, get = script().writes, 'id: x\ninfo: {name: x}\nhttp:\n  - method: GET\n    path: ["{{BaseURL}}/a"]\n'
        raw = 'id: x\ninfo: {name: x}\nhttp:\n  - raw:\n      - |\n        %s /a HTTP/1.1\n        Host: x\n'
        for text in (get, get.replace('GET', 'HEAD'), raw % 'GET', 'id: x\ninfo: {}\ndns:\n  - name: "{{FQDN}}"\n'):
            self.assertEqual(writes(text), '', text)
        for text in (*(get.replace('GET', m) for m in ('POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS')), raw % 'POST', raw % 'GET' + '\n        DELETE /b HTTP/1.1\n',
                     get + '    headers: {X-HTTP-Method-Override: PUT}\n', *(get + f'{key}: []\n' for key in ('code', 'javascript', 'headless', 'tcp', 'network', 'workflows', 'file')),
                     'a: [', ''):
            self.assertNotEqual(writes(text), '', text)

    def test_nothing_on_the_list_for_other_ports_is_held(self):
        """Those ports are not reached by the lists of a task: what a Sentinel runs there is the library's own reviewed list."""
        listed = nuclei_allowlist.load_allowlist()['templates']
        held = held_templates.held_paths()
        for path, entry in template_index.load()['templates'].items():
            if listed.get(entry.get('id'), {}).get('sha256') == entry['sha256']:
                self.assertNotIn(path, held)

    def test_no_shipped_draft_changes_anything(self):
        for cve_id, row in outside_checks.templates().items():
            self.assertEqual(held_templates.change_of(text=row['yaml']), '', cve_id)

    def test_the_second_flag_alone_allows_nothing(self):
        with mock.patch.dict('os.environ', {outside_checks.UNJUDGED_FLAG: '1'}):
            self.assertFalse(outside_checks.unjudged_allowed())
            self.assertIn(unjudged_writer(), held_templates.held_paths())
        with mock.patch.dict('os.environ', OWNER):
            held = held_templates.held_paths()
            self.assertNotIn(RESET, held)
            self.assertIn(unjudged_writer(), held)  # whoever accepts the known changes has not accepted the unknown ones
        with mock.patch.dict('os.environ', EVERYTHING):
            self.assertEqual(held_templates.held_paths(), {})


class ByPathTests(Base):
    """A CVE's check, validation, a person's re-test and the AI host review name one template."""

    def setUp(self):
        super().setUp()
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        ScanPolicy.objects.all().delete()  # what a new install has: every template and the credential checks, on

    def test_a_held_template_is_never_chosen_and_the_reason_says_what_it_does(self):
        self.assertTrue(ScanPolicy.current().nuclei_all_templates and ScanPolicy.current().allow_credential_checks)
        path, why = validation.resolve_template('CVE-2024-5910')
        self.assertEqual(path, '')
        self.assertIn('it resets the administrator password of an affected server', why)
        self.assertIn(f'the owner of this server has not allowed it ({outside_checks.OWNER_FLAG} is off)', why)
        with mock.patch.dict('os.environ', OWNER):
            self.assertEqual(validation.resolve_template('CVE-2024-5910')[0], templategen.INSTALLED_PREFIX + RESET)

    def test_no_held_or_unjudged_template_is_approved_by_path(self):
        for relative in held_templates.held_paths():
            self.assertIn('the owner of this server', validation.installed_approval(relative)[1], relative)

    def test_the_check_of_one_cve_never_chooses_one(self):
        """What validation, auto fire, a person's re-test and the AI host review ask."""
        with mock.patch.object(ai_checks, 'builtin_in_use', return_value=True):
            for path in [p for p in NAMED if 'CVE-' in p] + [unjudged_writer()]:
                self.assertEqual(validation.resolve_template(path.rsplit('/', 1)[-1][:-5])[0], '', path)
                for builtin in (True, False):
                    self.assertNotEqual(ai_checks.installed_problem(path, template_index.entry_for(path)['sha256'], builtin=builtin, project=self.project,
                                                                    targets=['www.example.com']), '', path)

    def test_a_writing_template_judged_to_change_nothing_runs_on_the_builtin_scanner(self):
        with mock.patch.object(ai_checks, 'builtin_in_use', return_value=True):
            for cve_id in ('CVE-2024-24919', 'CVE-2019-19781'):
                path, why = validation.resolve_template(cve_id)
                self.assertTrue(path.endswith(f'{cve_id}.yaml'), why)

    def test_no_run_of_a_held_template_leaves_the_server(self):
        for relative in [*NAMED, unjudged_writer()]:
            sha = template_index.entry_for(relative)['sha256']
            with mock.patch.object(dispatch, 'dispatch_many') as sent, mock.patch.object(dispatch, 'dispatch_or_none') as one:
                for outcomes in (templategen.run_template(templategen.INSTALLED_PREFIX + relative, ['www.example.com'], project=self.project),
                                 dispatch.try_installed_template_test(relative, sha, ['www.example.com'], self.project)[0]):
                    self.assertIn('the owner of this server', outcomes[0]['error'], relative)
                    self.assertFalse(outcomes[0]['vulnerable'])
                sent.assert_not_called()
                one.assert_not_called()

    def test_a_task_made_before_it_was_held_is_refused_when_it_is_handed_out(self):
        for relative, words in ((RESET, 'administrator password'), (unjudged_writer(), 'not judged yet')):
            task = SentinelTask(kind='nuclei_validate', project=self.project,
                                target=ai_checks.installed_target(relative, template_index.entry_for(relative)['sha256'], ['www.example.com']))
            for builtin in (True, False):
                self.assertIn(words, ai_checks.task_problem(task, builtin=builtin))

    def draft(self, request):
        good = outside_checks.templates()['CVE-2024-55591']['yaml']
        text = good.replace('/service-worker.js?local_access_token=cvengine', request)
        self.assertNotEqual(text, good)
        return text

    def test_a_written_check_that_sends_the_same_request_is_held(self):
        for request, words in (('/OS/startup/restore/restoreAdmin.php', 'administrator password'), ('/%4fS/startup/restore/restoreAdmin%2ephp', 'administrator password'),
                               ('/upgrade_handle.php?cmd=writeuploaddir&uploaddir=x', 'upload folder')):
            text = self.draft(request)
            self.assertIn(words, templategen.gate_problem(text, 'CVE-2024-55591'))
            for mode in ('validate', 'test'):
                self.assertIn(words, ai_checks.approval_problem(mode, text))
        self.assertEqual(outside_checks.owner_hold(text=outside_checks.templates()['CVE-2024-55591']['yaml']), '')

    def test_a_written_check_with_another_spelling_of_a_held_request_is_held(self):
        for request in ('/OS/startup/restore//restoreAdmin.php', '/OS/startup/restore/./restoreAdmin.php', '/OS/startup/x/../restore/restoreAdmin.php',
                        '/upgrade_handle.php?uploaddir=x&cmd=writeuploaddir', '/OS/startup/restore/restoreAdmin%252ephp', '/OS/startup/restore/restoreAdmin.php/x.css',
                        '/esp/cms_changeDeviceContext%2Eesp?device=aaaaa', '/wp-admin/admin-post.php?do_reset_wordpress=1',
                        '/plugins/weathermap/editor.php?plug=0&mapname=poc.conf&action=set_map_properties&map_title=x', '/api/user/delete?id=1', '/x?cmd=id>/tmp/x'):
            with self.subTest(request):
                self.assertNotEqual(templategen.gate_problem(self.draft(request), 'CVE-2024-55591'), '')

    def test_a_text_that_writes_and_is_no_installed_template_is_not_sent(self):
        """Settings allows every template, and nothing judged this one."""
        text = self.draft('/a').replace('method: GET', 'method: POST')
        self.assertNotEqual(text, self.draft('/a'))
        for builtin in (True, False):
            self.assertNotEqual(ai_checks.approval_problem('test', text, builtin=builtin), '')

    def test_the_finding_says_the_check_is_held_and_stays_undecided(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2024-5910', cvss=9.3, kev=True, affected=[], published_at=timezone.now())
        for in_range in (True, None):
            match = CVEMatch.objects.create(cve_entry=cve, subdomain=self.sub, matched_product='Expedition', matched_version='1.2.90' if in_range else '',
                                            version_in_range=in_range, source='tech')
            said = proof.decide(match, None)
            self.assertIn('The installed check is held: it resets the administrator password of an affected server', said['summary'])
            self.assertNotIn(said['state'], (proof.PROVEN, proof.RULED_OUT))
            self.assertEqual(proof.facet_of(match), 'might_be_affected')
            with mock.patch.dict('os.environ', OWNER):
                self.assertNotIn('is held', proof.decide(match, None)['summary'])
            match.delete()

    def test_a_held_check_decides_no_finding_and_every_one_counts_as_open(self):
        unjudged = unjudged_writer(C).rsplit('/', 1)[-1][:-5]
        for cve_id in ('CVE-2024-5910', 'CVE-2024-0012', 'CVE-2023-27351', unjudged):
            cve = CVEEntry.objects.create(cve_id=cve_id, cvss=9.8, kev=True, affected=[], published_at=timezone.now())
            match = CVEMatch.objects.create(cve_entry=cve, subdomain=self.sub, matched_product='Product ' + cve_id, matched_version='1.0', version_in_range=True, source='tech',
                                            evidence={'range': {'fixed': '2.0'}}, finding_key='key-' + cve_id)
            self.track(match)
            with self.subTest(cve_id):
                template = validation.resolve_template(cve_id)
                found = self.decide(match, template)
                self.assertNotIn(found['state'], (proof.PROVEN, proof.RULED_OUT))
                self.assertIn('is held', found['summary'])
                self.assertIn(outside_checks.OWNER_FLAG, found['summary'])
                self.assertNotEqual(check_outcome.of(cve, template)['code'], 'exists')
        self.assertEqual(ai_outcomes.settle(self.project.pk), {'proven': 0, 'ruled_out': 0})
        self.assertEqual(ai_outcomes.waiting(self.project.pk)['findings'], 4)

    def test_the_outcome_of_a_check_names_the_hold(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2023-1389', cvss=8.8, kev=True, affected=[], published_at=timezone.now())
        CVEDetection.objects.create(cve_entry=cve, strategy={'remote_checks': [], 'validation': {'remote_determinable': 'yes', 'attack_vector': 'network'}})
        out = check_outcome.of(cve, validation.resolve_template(cve.cve_id))
        self.assertIn('allowed', str(out), out)


class ByTagTests(Base):
    """The light, targeted, weekly, internal and signed-in passes name tags, and the Sentinel picks the templates. ``new``: a Sentinel that knows the judged set
    can take the pass (contract 16)."""

    def setUp(self):
        super().setUp()
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        ScanPolicy.objects.all().delete()  # what a new install has: every template and the credential checks, on

    def policy(self, every, credentials):
        ScanPolicy.objects.all().delete()
        ScanPolicy.objects.create(nuclei_all_templates=every, allow_credential_checks=credentials)

    def sent(self, kind, targets=('www.example.com', 'www.example.com:8443'), labels=None, internal=False, new=False, **kwargs):
        """The targets of the tasks one pass sends."""
        out = []

        def fake_many(project, kind, chunks, prepare=None, **_kw):
            for index, chunk in enumerate(chunks):
                out.append(prepare(chunk)[0])
                yield index, {'findings': [], 'unreachable': []}
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'targets'
        path.write_text('\n'.join(targets), encoding='utf-8')
        with mock.patch.object(dispatch, 'dispatch_many', side_effect=fake_many), mock.patch.object(dispatch, 'any_scanner_for', return_value=True), \
                mock.patch.object(dispatch, '_knows_reviewed', return_value=new), \
                mock.patch('cveFeed.nuclei_services.labels_for', return_value=labels or {'www.example.com:8443': 'web'}):
            self.assertEqual(list(dispatch.wrap_nuclei_stream(self.scan, kind, internal=internal)(str(path), **kwargs)), [])
        return out

    def passes(self):
        """Every way a pass asks for templates: with no filter, by severity, by tag, by both, inside a network, a printer."""
        yield 'nuclei_light', {}
        yield 'nuclei_light', {'printer': True}
        yield 'nuclei_deep', {}
        yield 'nuclei_deep', {'internal': True}
        for severity in SEVERITIES:
            yield 'nuclei_targeted', {'severities': [severity]}
            for tags in (['cve'], ['kev'], ['vkev', 'rce'], ['intrusive'], ['cve2024', 'auth-bypass']):
                yield 'nuclei_targeted', {'tags': tags, 'severities': [severity]}
        for tag in sorted({t for path in NAMED for t in template_index.entry_for(path)['tags']}):
            yield 'nuclei_targeted', {'tags': [tag]}
        yield 'nuclei_targeted', {'tags': ['wordpress', 'cms'], 'severities': ['high', 'critical']}
        yield 'nuclei_targeted', {'tags': ['panos', 'paloalto', 'palo-alto', 'exposure'], 'severities': ['high', 'critical']}

    def assert_none_held(self, targets, *said):
        severities = held_templates.held_paths()
        for target in targets:
            for run in (picked(target), ignorant(target)) if 'reviewed' not in target['template_policy'] else (picked(target),):
                run = {p for p in run & set(severities) if not severities[p] or severities[p] in target['severities']}
                self.assertEqual(run, set(), said)

    def test_no_pass_sends_anything_that_picks_a_held_or_unjudged_template(self):
        for every, credentials in ((True, True), (True, False), (False, False)):
            self.policy(every, credentials)
            for new in (False, True):
                for kind, asked in self.passes():
                    asked = dict(asked)
                    self.assert_none_held(self.sent(kind, internal=asked.pop('internal', False), new=new, **asked), every, credentials, new, kind, asked)

    def test_the_weekly_pass_as_shipped_runs_none_of_the_named_ones(self):
        for new in (False, True):
            run = set().union(*map(picked, self.sent('nuclei_deep', new=new)))
            for path in NAMED:
                self.assertNotIn(path, run)

    def test_without_the_hold_the_same_passes_would_have_run_them(self):
        """What the tests above would miss if their reading of a Sentinel were wrong."""
        with mock.patch.dict('os.environ', EVERYTHING):
            for kind, asked in (('nuclei_deep', {}), ('nuclei_targeted', {'tags': ['palo-alto']}), ('nuclei_targeted', {'tags': ['kev'], 'severities': ['critical']})):
                target, = self.sent(kind, **asked)
                self.assertEqual(target['tags'], sorted(asked.get('tags') or []))  # the owner allowed them: the pass is sent as it was asked for
                self.assertIn(RESET, picked(target))
            run = picked(self.sent('nuclei_deep')[0])
            self.assertLessEqual({*WRITERS, *READERS}, run)
            self.assertIn(unjudged_writer(), run)

    def test_an_older_sentinel_gets_the_read_only_set_whatever_settings_says(self):
        for kind, asked in self.passes():
            asked = dict(asked)
            for target in self.sent(kind, internal=asked.pop('internal', False), **asked):
                self.assertEqual((target['template_policy']['read_only'], 'reviewed' in target['template_policy']), (True, False))

    def test_a_policy_with_the_judged_set_is_still_read_only_for_one_that_does_not_know_it(self):
        target, = self.sent('nuclei_deep', new=True)
        self.assertIs(target['template_policy']['read_only'], True)
        self.assertLessEqual(ignorant(target), set(template_index.approved(True, True)))

    def test_the_judged_set_wins_back_the_harmless_writing_templates(self):
        run = picked(self.sent('nuclei_deep', new=True)[0])
        for name in ('2024/CVE-2024-24919', '2019/CVE-2019-19781'):
            self.assertIn(C + name + '.yaml', run)
        self.assertNotIn(C + '2022/CVE-2022-1388.yaml', run)  # it changes nothing, but it signs in as admin
        self.assertGreater(len(run), 7000)
        old = picked(self.sent('nuclei_deep')[0])
        self.assertLess(old, run)
        self.assertGreater(len(old), 4000)

    def test_settings_off_keeps_the_judged_writing_templates_out(self):
        self.policy(False, False)
        target, = self.sent('nuclei_deep', new=True)
        self.assertEqual((target['template_policy']['reviewed']['set'], target['template_policy']['reviewed']['writing']), ('read_only', []))
        self.assertLessEqual(picked(target), set(template_index.approved(True, False)))

    def test_the_read_only_templates_an_older_sentinel_loses_are_known(self):
        """It is told tags, not templates, so it also loses the ones that share every tag with a held one. The more templates wait to be read, the more it loses."""
        self.policy(False, False)
        target, = self.sent('nuclei_deep')
        everything = picked({**target, 'tags': []}) - set(held_templates.held_paths())
        missed = everything - picked(target)
        self.assertEqual(missed, held_templates.lost([], SEVERITIES))
        self.assertLessEqual(len(missed), 1100)
        self.assertGreater(len(everything), 5000)
        self.assertLess(len(','.join(target['tags'])), 25000)

    def test_a_pass_that_picks_no_held_template_is_sent_as_it_was_asked_for(self):
        stopped = {t for path in held_templates.held_paths() for t in template_index.entry_for(path).get('tags') or ()}
        free = next(t for path in sorted(template_index.approved(True, False)) for t in template_index.entry_for(path).get('tags') or () if t not in stopped and re.fullmatch('[a-z]{4,}', t))
        self.assertEqual(held_templates.selected([free], SEVERITIES), frozenset())
        self.assertEqual(self.sent('nuclei_targeted', tags=[free])[0]['tags'], [free])
        self.assertEqual(self.sent('nuclei_targeted', tags=['wordpress', 'cms'], new=True)[0]['tags'], ['cms', 'wordpress'])  # told what to leave out: the tags stay

    def test_a_pass_never_grows_beyond_what_was_asked_for(self):
        for tags in (['cve'], ['rce'], ['apache', 'struts'], ['vpn']):
            for target in self.sent('nuclei_targeted', tags=tags):
                self.assertLessEqual(picked(target), picked({**target, 'tags': tags}), tags)

    def test_a_pass_with_nothing_left_is_not_sent_rather_than_sent_with_no_tags(self):
        """No tags at all means every template."""
        rows = {'http/x.yaml': {'tags': ['lab-only'], 'sha256': 'a' * 64}, RESET: {'tags': ['lab-only'], 'sha256': 'b' * 64}}
        with mock.patch.object(held_templates, 'held_paths', return_value={RESET: 'critical'}), mock.patch.object(template_index, 'approved', return_value=rows), \
                mock.patch.object(template_index, 'digest', return_value='lab'):
            self.assertEqual(self.sent('nuclei_targeted', tags=['lab-only']), [])
            with self.assertRaises(ValueError):
                dispatch._nuclei_target('nuclei_targeted', ['www.example.com'], {'tags': ['lab-only']})

    def test_a_port_that_is_not_web_keeps_the_templates_of_its_protocol(self):
        """The policy and the tags of a task also choose what an SSH port gets, so it goes in a task of its own as the pass asked for it."""
        for new in (False, True):
            web, rest = self.sent('nuclei_deep', targets=('www.example.com', 'www.example.com:22'), labels={'www.example.com:22': 'ssh'}, new=new)
            self.assertEqual((web['targets'], rest['targets']), (['www.example.com'], ['www.example.com:22']))
            self.assertEqual((rest['tags'], rest['services'], rest['template_policy']['read_only']), ([], {'www.example.com:22': 'ssh'}, False))
            self.assertNotIn('reviewed', rest['template_policy'])

    def test_a_signed_in_pass_leaves_them_out(self):
        items = [mock.Mock(url='https://www.example.com', credential=mock.Mock(pk=1))]
        for new in (False, True):
            with mock.patch.object(dispatch, 'dispatch_or_none', return_value={'findings': []}) as sent, mock.patch.object(dispatch, '_knows_reviewed', return_value=new), \
                    mock.patch('cveFeed.auth_checks.entries_for', return_value=[(items[0].credential, [])]):
                self.assertEqual(list(dispatch.signed_in_stream(self.scan, 'nuclei_deep')(items)), [])
            self.assert_none_held([sent.call_args.args[2]], new)

    def test_a_persons_rescan_leaves_them_out(self):
        """force: nothing the ledger remembers holds it back, and the hold still does."""
        out = []

        def fake_many(project, kind, chunks, prepare=None, **_kw):
            for index, chunk in enumerate(chunks):
                out.append(prepare(chunk)[0])
                yield index, {'findings': [], 'unreachable': []}
        with mock.patch.object(dispatch, 'dispatch_many', side_effect=fake_many), mock.patch.object(dispatch, 'any_scanner_for', return_value=True):
            nuclei_scan.run_nuclei(self.scan.pk, stream=dispatch.wrap_nuclei_stream(self.scan, 'nuclei_targeted'), tags=['palo-alto', 'panos'],
                                   targets=[self.sub.name], force=True)
        self.assertTrue(out)
        self.assert_none_held(out)

    def test_a_stored_task_is_read_again_when_it_is_handed_out(self):
        for flags in (OWNER, EVERYTHING):
            for new in (False, True):
                with mock.patch.dict('os.environ', flags):
                    allowed, = self.sent('nuclei_deep', new=new)
                    self.assertEqual(held_templates.task_runs(allowed), frozenset())
                self.assertTrue(held_templates.task_runs(allowed))  # the owner turned a flag off while the task waited
                now, = self.sent('nuclei_deep', new=new)
                self.assertEqual(held_templates.task_runs(now), frozenset())
                self.assertEqual(held_templates.task_runs({**allowed, 'targets': ['www.example.com:22'], 'services': {'www.example.com:22': 'ssh'}}), frozenset())
        before = {'targets': ['www.example.com'], 'tags': [], 'severities': SEVERITIES, 'allow_credential_checks': True, 'template_policy': {'rev': 'all-5', 'read_only': False, 'source': 'index'}}
        self.assertLessEqual({RESET, *WRITERS}, held_templates.task_runs(before))  # what the release before this one had queued

    def test_the_weekly_pass_is_due_again_when_a_flag_or_a_verdict_changes(self):
        seen = {nuclei_scan.approved_revision()}
        for flags in (OWNER, EVERYTHING):
            with mock.patch.dict('os.environ', flags):
                seen.add(nuclei_scan.approved_revision())
        with mock.patch.object(held_templates, 'revision', return_value='other'):
            seen.add(nuclei_scan.approved_revision())
        self.assertEqual(len(seen), 4)


class SentinelAgeTests(Base):
    """Which Sentinel gets a pass that says what to leave out: one that declared contract 16, never an older one."""

    def sentinel(self, name, contract_version, **kw):
        token, _raw = create_token(User.objects.create_superuser(f'owner-{name}', f'{name}@example.test', 'x'), f'token-{name}')
        return Agent.objects.create(token=token, name=name, kind='scanner', status='active', scope={'orgs': [], 'projects': [self.project.slug], 'hosts': []},
                                    capabilities=['nuclei_deep', 'nuclei_light'], last_seen=timezone.now(),
                                    info={'features': ['credential_filter'], 'contract_version': contract_version}, **kw)

    def claim(self, agent):
        return sentinel_broker.next_task(Ctx(user=agent.token.user, token=agent.token), {'kinds': ['nuclei_deep'], 'wait': 0})['task']

    def test_an_older_sentinel_is_never_handed_the_judged_set_and_a_current_one_is(self):
        old, new = self.sentinel('old', 15), self.sentinel('new', 16)
        target = dispatch._nuclei_target('nuclei_deep', ['www.example.com'], {}, reviewed=True)
        task = SentinelTask.objects.create(project=self.project, kind='nuclei_deep', scan=self.scan, target=target)
        self.assertIsNone(self.claim(old))
        self.assertEqual(sentinel_broker.effective(old).refusal(task), ('capability', sentinel_broker.REVIEWED))
        self.assertEqual(self.claim(new)['id'], task.pk)

    def test_the_pass_takes_the_form_every_live_sentinel_can_follow(self):
        self.assertFalse(dispatch._knows_reviewed(self.project, 'nuclei_deep'))
        self.sentinel('old', 15)
        self.assertFalse(dispatch._knows_reviewed(self.project, 'nuclei_deep'))
        new = self.sentinel('new', 16)
        self.assertTrue(dispatch._knows_reviewed(self.project, 'nuclei_deep'))
        Agent.objects.filter(pk=new.pk).update(last_seen=timezone.now() - timezone.timedelta(days=1))
        self.assertFalse(dispatch._knows_reviewed(self.project, 'nuclei_deep'))

    def test_a_current_sentinel_that_serves_some_hosts_only_does_not_count(self):
        """It may never take the pass of another host of the project, which would wait for it instead of going to the older one."""
        self.sentinel('old', 15)
        some = self.sentinel('some', 16)
        Agent.objects.filter(pk=some.pk).update(scope={**some.scope, 'hosts': ['www.example.com']})
        self.assertFalse(dispatch._knows_reviewed(self.project, 'nuclei_deep'))
        Agent.objects.filter(pk=some.pk).update(scope=some.scope)
        self.assertTrue(dispatch._knows_reviewed(self.project, 'nuclei_deep'))

    def test_signed_in_work_counts_only_a_current_sentinel_that_reads_a_sign_in(self):
        new = self.sentinel('new', 16)
        self.assertTrue(dispatch._knows_reviewed(self.project, 'nuclei_deep'))
        self.assertFalse(dispatch._knows_reviewed(self.project, 'nuclei_deep', signed_in=True))
        Agent.objects.filter(pk=new.pk).update(info={**new.info, 'features': ['credential_filter', 'secret_read']})
        self.assertFalse(dispatch._knows_reviewed(self.project, 'nuclei_deep', signed_in=True))  # only the built-in scanner is ever given a sign-in
        with mock.patch.object(sentinel_broker.sentinel_policy, 'is_builtin', return_value=True):
            self.assertTrue(dispatch._knows_reviewed(self.project, 'nuclei_deep', signed_in=True))

    def test_a_task_the_release_before_queued_is_ended_and_never_handed_out(self):
        new = self.sentinel('new', 16)
        target = {'targets': ['www.example.com'], 'tags': [], 'severities': SEVERITIES, 'etags': ['dos'], 'template_policy': {'rev': 'all-5', 'read_only': False, 'source': 'index'}}
        task = SentinelTask.objects.create(project=self.project, kind='nuclei_deep', scan=self.scan, target=target)
        self.assertIsNone(self.claim(new))
        task.refresh_from_db()
        self.assertEqual(task.status, 'expired')

    def test_the_server_says_which_sentinels_are_too_old_for_the_full_set(self):
        self.sentinel('old', 15)
        self.sentinel('new', 16)
        self.assertEqual(sentinel_broker.reviewed_missing(), ['old'])

    def test_a_scanner_that_runs_read_only_templates_only_is_never_sent_the_judged_set(self):
        shared = self.sentinel('shared', 16)
        Agent.objects.filter(pk=shared.pk).update(info={**shared.info, 'features': ['credential_filter', sentinel_broker.READS_ONLY_FEATURE]})
        self.assertIn(sentinel_broker.READS_ONLY_FEATURE, sentinel_settings.FEATURES)
        self.assertFalse(sentinel_broker.runs_reviewed_sets(Agent.objects.get(pk=shared.pk)))
        self.assertFalse(dispatch._knows_reviewed(self.project, 'nuclei_deep'))
        self.assertEqual(sentinel_broker.reviewed_missing(), [])  # it is not too old: an update changes nothing
        self.assertEqual(sentinel_broker.reviewed_note(Agent.objects.get(pk=shared.pk)), sentinel_broker.READS_ONLY_NOTE)
