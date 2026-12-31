"""Checks that change something on a host never run by themselves (cveFeed.held_templates), on every path that hands a template to a scanner."""
import re
import tempfile
from pathlib import Path
from unittest import mock

from cvengine_scanner import flags as scan_flags
from cvengine_scanner import template_index
from django.test import SimpleTestCase
from django.utils import timezone

from agentapi import ai_checks
from agentapi import sentinel_dispatch as dispatch
from agentapi.models import SentinelTask
from cveFeed import held_templates, nuclei_scan, outside_checks, proof, template_proof, templategen, validation
from cveFeed.models import CVEEntry, CVEMatch
from dashboard.models import ScanPolicy
from tests.test_proof_path import Base

RESET = 'http/cves/2024/CVE-2024-5910.yaml'
HELD = sorted([*held_templates.CHANGES, *outside_checks.OWNER_HELD])
OWNER = {outside_checks.OWNER_FLAG: '1'}
SEVERITIES = scan_flags.NUCLEI_SEVERITIES.split(',')


def picked(target):
    """The templates a Sentinel of today picks for the web targets of a task: its approved set for the policy, then nuclei's own tag filter (client.tools)."""
    policy, credentials = target['template_policy'], target.get('allow_credential_checks') is True
    out = {'dos'} | (set() if credentials else {'default-login', 'bruteforce'})
    tags = {t for t in target['tags'] if re.fullmatch(r'[a-z0-9][a-z0-9-]{0,39}', t)}
    if target['tags'] and not tags:
        return set()  # it refuses such a task
    return {path for path, entry in template_index.approved(policy['read_only'], credentials).items()
            if not set(entry.get('tags') or ()) & out and (not tags or tags & set(entry.get('tags') or ()))}


class ListTests(SimpleTestCase):
    def test_every_held_template_is_one_of_the_pinned_release_and_goes_to_web_targets_only(self):
        for path in HELD:
            self.assertIsNotNone(template_index.entry_for(path), path)
            self.assertTrue(path.startswith('http/'), path)  # the pass by tag leaves them out on web targets: a Sentinel sends no http template elsewhere
        self.assertEqual(sorted(held_templates.held_paths()), HELD)
        self.assertTrue(all(severity in SEVERITIES for severity in held_templates.held_paths().values()))

    def test_every_template_that_changes_something_was_one_whose_hit_is_proof(self):
        for path in held_templates.CHANGES:
            self.assertTrue(template_proof.installed(path)['proof'], path)

    def test_the_list_in_the_docs_is_the_list_that_is_held(self):
        text = (Path(__file__).resolve().parents[2] / 'docs' / 'CHECK-BANK.md').read_text(encoding='utf-8')
        rows = dict(re.findall(r'^\| (CVE-\d{4}-\d+) \| (.+?) \|$', text, re.M))
        for path, (_severity, change, certain) in held_templates.CHANGES.items():
            said = change[0].upper() + change[1:] + ('.' if certain else '. Not certain, so it is held.')
            self.assertEqual(rows.pop(Path(path).stem, None), said)
        self.assertEqual(rows, {})

    def test_no_shipped_draft_changes_anything(self):
        for cve_id, row in outside_checks.templates().items():
            self.assertEqual(held_templates.change_of(text=row['yaml']), '', cve_id)


class ByPathTests(Base):
    """A CVE's check, validation, a person's re-test and the AI host review name one template."""

    def setUp(self):
        super().setUp()
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        ScanPolicy.objects.all().delete()
        ScanPolicy.objects.create(nuclei_all_templates=True)  # whatever Settings allows

    def test_a_held_template_is_never_chosen_and_the_reason_says_what_it_does(self):
        path, why = validation.resolve_template('CVE-2024-5910')
        self.assertEqual(path, '')
        self.assertIn('it resets the administrator password of an affected server', why)
        self.assertIn(f'the owner of this server has not allowed it ({outside_checks.OWNER_FLAG} is off)', why)
        for relative in HELD:
            self.assertIn('the owner of this server', validation.approved_template(templategen.INSTALLED_PREFIX + relative)[1], relative)
        with mock.patch.dict('os.environ', OWNER):
            self.assertEqual(validation.resolve_template('CVE-2024-5910')[0], templategen.INSTALLED_PREFIX + RESET)

    def test_no_run_of_a_held_template_leaves_the_server(self):
        for relative in HELD:
            sha = template_index.entry_for(relative)['sha256']
            with mock.patch.object(dispatch, 'dispatch_many') as sent, mock.patch.object(dispatch, 'dispatch_or_none') as one:
                for outcomes in (templategen.run_template(templategen.INSTALLED_PREFIX + relative, ['www.example.com'], project=self.project),
                                 dispatch.try_installed_template_test(relative, sha, ['www.example.com'], self.project)[0]):
                    self.assertIn('the owner of this server', outcomes[0]['error'], relative)
                    self.assertFalse(outcomes[0]['vulnerable'])
                sent.assert_not_called()
                one.assert_not_called()

    def test_a_task_made_before_it_was_held_is_refused_when_it_is_handed_out(self):
        task = SentinelTask(kind='nuclei_validate', project=self.project,
                            target=ai_checks.installed_target(RESET, template_index.entry_for(RESET)['sha256'], ['www.example.com']))
        for builtin in (True, False):
            self.assertIn('administrator password', ai_checks.task_problem(task, builtin=builtin))

    def test_a_written_check_that_sends_the_same_request_is_held(self):
        good = outside_checks.templates()['CVE-2024-55591']['yaml']
        for request, words in (('/OS/startup/restore/restoreAdmin.php', 'administrator password'), ('/%4fS/startup/restore/restoreAdmin%2ephp', 'administrator password'),
                               ('/upgrade_handle.php?cmd=writeuploaddir&uploaddir=x', 'upload folder')):
            text = good.replace('/service-worker.js?local_access_token=cvengine', request)
            self.assertNotEqual(text, good)
            self.assertIn(words, templategen.gate_problem(text, 'CVE-2024-55591'))
            for mode in ('validate', 'test'):
                self.assertIn(words, ai_checks.approval_problem(mode, text))
        self.assertEqual(outside_checks.owner_hold(text=good), '')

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


class ByTagTests(Base):
    """The light, targeted, weekly, internal and signed-in passes name tags, and the Sentinel picks the templates."""

    def setUp(self):
        super().setUp()
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        ScanPolicy.objects.all().delete()
        ScanPolicy.objects.create(nuclei_all_templates=False)

    def sent(self, kind, targets=('www.example.com', 'www.example.com:8443'), labels=None, internal=False, **kwargs):
        """The targets of the tasks one pass sends."""
        out = []

        def fake_many(project, kind, chunks, prepare=None, **_kw):
            for index, chunk in enumerate(chunks):
                out.append(prepare(chunk)[0])
                yield index, {'findings': [], 'unreachable': []}
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'targets'
        path.write_text('\n'.join(targets), encoding='utf-8')
        with mock.patch.object(dispatch, 'dispatch_many', side_effect=fake_many), mock.patch.object(dispatch, 'any_scanner_for', return_value=True), \
                mock.patch('cveFeed.nuclei_services.labels_for', return_value=labels or {'www.example.com:8443': 'web'}):
            self.assertEqual(list(dispatch.wrap_nuclei_stream(self.scan, kind, internal=internal)(str(path), **kwargs)), [])
        return out

    def passes(self):
        """Every way a pass asks for templates: with no filter, by severity, by tag, by both, inside a network, a printer."""
        yield 'nuclei_light', {}
        yield 'nuclei_light', {'printer': True}
        yield 'nuclei_deep', {}
        yield 'nuclei_deep', {'internal': True}
        yield 'nuclei_targeted', {'severities': ['critical']}
        yield 'nuclei_targeted', {'severities': ['high', 'medium']}
        for tag in sorted({t for path in HELD for t in template_index.entry_for(path)['tags']}):
            yield 'nuclei_targeted', {'tags': [tag]}
        yield 'nuclei_targeted', {'tags': ['panos', 'paloalto', 'palo-alto', 'exposure'], 'severities': ['high', 'critical']}

    def test_no_pass_sends_anything_that_picks_a_held_template(self):
        for every, credentials in ((False, False), (True, False), (True, True)):
            ScanPolicy.objects.update(nuclei_all_templates=every, allow_credential_checks=credentials)
            for kind, asked in self.passes():
                asked = dict(asked)
                for target in self.sent(kind, internal=asked.pop('internal', False), **asked):
                    severities = held_templates.held_paths()
                    run = {p for p in picked(target) & set(HELD) if severities[p] in target['severities']}
                    self.assertEqual(run, set(), (every, credentials, kind, asked))

    def test_without_the_hold_the_same_passes_would_have_run_them(self):
        """What the test above would miss if its reading of a Sentinel were wrong."""
        with mock.patch.dict('os.environ', OWNER):
            for kind, asked in (('nuclei_deep', {}), ('nuclei_targeted', {'tags': ['palo-alto']}), ('nuclei_targeted', {'tags': ['kev'], 'severities': ['critical']})):
                target, = self.sent(kind, **asked)
                self.assertEqual(target['tags'], sorted(asked.get('tags') or []))  # the owner allowed them: the pass is sent as it was asked for
                self.assertIn(RESET, picked(target))
            self.assertIn('http/cves/2025/CVE-2025-0108.yaml', picked(self.sent('nuclei_targeted', tags=['panos'])[0]))

    def test_the_weekly_pass_still_runs_all_but_a_few_of_the_templates(self):
        target, = self.sent('nuclei_deep')
        everything = picked({**target, 'tags': []}) - set(HELD)
        missed = everything - picked(target)
        self.assertEqual(missed, held_templates.lost([], SEVERITIES))
        self.assertLessEqual(len(missed), 5)
        self.assertGreater(len(everything), 6000)
        self.assertLess(len(','.join(target['tags'])), 5000)

    def test_a_pass_that_picks_no_held_template_is_sent_as_it_was_asked_for(self):
        for tags in (['wordpress', 'cms'], ['jira', 'atlassian'], ['cisco'], ['exposure']):
            self.assertEqual(self.sent('nuclei_targeted', tags=tags)[0]['tags'], sorted(tags))

    def test_a_pass_never_grows_beyond_what_was_asked_for(self):
        for tags in (['cve'], ['rce'], ['apache', 'struts'], ['vpn']):
            target, = self.sent('nuclei_targeted', tags=tags)
            self.assertLessEqual(picked(target), picked({**target, 'tags': tags}), tags)

    def test_a_pass_with_nothing_left_is_not_sent_rather_than_sent_with_no_tags(self):
        """No tags at all means every template."""
        only = {RESET: ('critical', 'it changes the host', True)}
        tag = {'http/x.yaml': {'tags': ['lab-only'], 'sha256': 'a' * 64}, RESET: {'tags': ['lab-only'], 'sha256': 'b' * 64}}
        with mock.patch.dict(held_templates.CHANGES, only, clear=True), mock.patch.object(template_index, 'approved', return_value=tag), \
                mock.patch.object(template_index, 'digest', return_value='lab'):
            self.assertEqual(self.sent('nuclei_targeted', tags=['lab-only']), [])
            with self.assertRaises(ValueError):
                dispatch._nuclei_target('nuclei_targeted', ['www.example.com'], {'tags': ['lab-only']})

    def test_a_port_that_is_not_web_keeps_the_templates_of_its_protocol(self):
        """The tags of a task also choose what an SSH port gets, so it goes in a task of its own with the tags the pass asked for."""
        web, rest = self.sent('nuclei_deep', targets=('www.example.com', 'www.example.com:22'), labels={'www.example.com:22': 'ssh'})
        self.assertEqual((web['targets'], rest['targets']), (['www.example.com'], ['www.example.com:22']))
        self.assertTrue(web['tags'])
        self.assertEqual((rest['tags'], rest['services']), ([], {'www.example.com:22': 'ssh'}))

    def test_a_signed_in_pass_leaves_them_out(self):
        items = [mock.Mock(url='https://www.example.com', credential=mock.Mock(pk=1))]
        with mock.patch.object(dispatch, 'dispatch_or_none', return_value={'findings': []}) as sent, \
                mock.patch('cveFeed.auth_checks.entries_for', return_value=[(items[0].credential, [])]):
            self.assertEqual(list(dispatch.signed_in_stream(self.scan, 'nuclei_deep')(items)), [])
        self.assertEqual(picked(sent.call_args.args[2]) & set(HELD), set())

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
        self.assertEqual(set().union(*(picked(t) for t in out)) & set(HELD), set())

    def test_a_stored_task_is_read_again_when_it_is_handed_out(self):
        with mock.patch.dict('os.environ', OWNER):
            allowed, = self.sent('nuclei_deep')
            self.assertEqual(held_templates.task_runs(allowed), frozenset())
        self.assertIn(RESET, held_templates.task_runs(allowed))  # the owner turned the flag off while the task waited
        self.assertEqual(held_templates.task_runs(self.sent('nuclei_deep')[0]), frozenset())
        self.assertEqual(held_templates.task_runs({**allowed, 'targets': ['www.example.com:22'], 'services': {'www.example.com:22': 'ssh'}}), frozenset())

    def test_the_weekly_pass_is_due_again_when_the_owner_allows_them(self):
        before = nuclei_scan.approved_revision()
        with mock.patch.dict('os.environ', OWNER):
            self.assertNotEqual(nuclei_scan.approved_revision(), before)
