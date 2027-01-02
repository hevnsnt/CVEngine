"""A template upstream published and signed after the release is used like one of the installed release, also when nothing published says what an affected host
shows: no fixture, no AI call, and never called proven for it. Every other check keeps the fixture. No network, no scanner, no AI."""
import datetime
import hashlib
import json
import re
from unittest import mock

from django.utils import timezone

from agentapi import ai_checks
from cveFeed import (
    check_evidence,
    check_outcome,
    cve_decision,
    cve_explorer,
    hot_validation,
    proof,
    tasks,
    templatefixture,
    templategen,
    templatevalidate,
    threat,
    triage,
    validation,
)
from cveFeed import upstream_templates as ut
from cveFeed.models import (
    AgentActivity,
    AIJob,
    CVEDecision,
    CVEDecisionRead,
    CVEDetection,
    CVEEntry,
    CVEEvidence,
    CVEMatch,
    GeneratedTemplate,
    OnDemandValidation,
    Triage,
    UpstreamTemplate,
)
from dashboard.models import AIProviderSettings, Org, Project
from scanEngine.models import EngineType
from startScan.models import IpAddress, ScanHistory, Subdomain, Vulnerability
from targetApp.models import Domain
from tests import test_proof_path
from tests.test_new_cve_review import PATH, PEM, signed
from tests.test_proof_path import RANGE
from tests.test_template_validation import AGREE
from tests.test_template_validation import GOOD as WRITTEN
from tests.test_upstream_templates import FILES, GOOD, UpstreamBase, line

REMOTE = {'remote_checks': [], 'local_checks': [], 'validation': {'remote_determinable': 'yes', 'attack_vector': 'network'}}
NO_ANSWER = json.dumps({'vulnerable': None, 'not_affected': None})


def page(version):
    return {'status': 200, 'headers': {'Content-Type': 'text/html'}, 'body': f'<title>Log in to TeamCity</title><span class="vWord">Version</span> {version} (build 1)'}


class OneFile(UpstreamBase):
    """Upstream publishes one file, ``self.file``, for a known exploited CVE."""

    def setUp(self):
        super().setUp()
        self.listing, self.now = line(GOOD), timezone.now()
        self.file = (FILES / f'{GOOD}.yaml').read_bytes()

    def get(self, url, headers=None, **kw):
        if not url.endswith(f'{GOOD}.yaml'):
            return super().get(url, headers, **kw)
        reply = mock.Mock(status_code=200 if self.file is not None else 404, headers={})
        reply.iter_content = lambda size: iter([self.file or b''])
        return reply

    def sync(self, hours=0):
        return ut.sync(get=self.get, now=self.now + datetime.timedelta(hours=hours))

    def text(self, *changes):
        """Upstream's file with ``changes``, signed by the key of this test (``self.ours``)."""
        text = ut._SIGNATURE.sub('', self.file.decode())
        for old, new in changes:
            self.assertEqual(text.count(old), 1, old)
            text = text.replace(old, new)
        return signed(text)

    def ours(self):
        return mock.patch.object(ut, 'SIGNER_KEY', PEM)

    def facts(self):
        """The CVE has a record that says a check from outside can decide it, and something is published beside upstream's file."""
        CVEDetection.objects.create(cve_entry=self.good, source='ai', ai_model='m', strategy=REMOTE)
        sources = [{'source': 'reference', 'url': 'https://www.jetbrains.com/x', 'text': 'The sign-in page names the version.'}]
        CVEEvidence.objects.update_or_create(cve_entry=self.good, defaults={'sources': sources, 'digest': check_evidence.digest(sources), 'read_at': timezone.now()})
        self.good = CVEEntry.objects.get(pk=self.good.pk)

    def row(self):
        return GeneratedTemplate.objects.select_related('cve_entry').get(cve_entry=self.good)

    def used(self, row, because):
        """``because``: the name of the reason in templatevalidate, or its words."""
        self.assertEqual((row.status, row.positive_fixture_verified_at, row.positive_fixture_source), ('valid', None, ''), row.validation_reason)
        self.assertEqual(row.validation_reason, f'{templatevalidate.UNTESTED}, because {getattr(templatevalidate, because, because)}')
        self.assertEqual(validation.resolve_template(GOOD), (row.path, ''))
        self.assertEqual((validation.approved_template(row.path, GOOD), validation.waits_for(row)), ((row.yaml, ''), ''))
        self.assertEqual(ai_checks.approval_problem('test', row.yaml), '')

    def refused(self, row):
        self.assertTrue(validation.approved_template(row.path, GOOD)[1])
        self.assertTrue(ai_checks.approval_problem('test', row.yaml) or not ai_checks._approved_generated(row.yaml))


class UseTests(OneFile):
    def test_without_anything_published_it_is_used_and_no_ai_call_is_spent(self):
        self.sync()
        self.assertEqual(self.run_validator()['valid'], 1)
        self.used(self.row(), 'NO_ANSWER_KNOWN')
        self.assertFalse(AIJob.objects.exists())
        self.sentinel.assert_called_once()
        said = AgentActivity.objects.filter(cve_id=GOOD, message__contains='may now be run on hosts').get().message
        self.assertTrue(said.startswith(f'The upstream check for {GOOD} '), said)

    def test_a_record_and_nothing_published_costs_no_ai_call_either(self):
        self.sync()
        CVEDetection.objects.create(cve_entry=self.good, source='ai', ai_model='m', strategy=REMOTE)
        self.run_validator()  # the pages are read first, and there are none
        self.used(self.row(), 'NOTHING_PUBLISHED')
        self.assertFalse(AIJob.objects.exists())

    def test_the_case_of_the_known_exploited_flaw_whose_data_say_nothing(self):
        """CVE-2026-136858 on a server: the Sentinel said valid, the harmless page did not match, and the AI found no answer of an affected host."""
        self.facts()
        self.sync()
        self.run_validator()
        self.assertEqual(self.row().status, 'draft')
        self.answer('fixture', NO_ANSWER)
        self.used(self.row(), 'ASKED_BEFORE')
        self.assertEqual(AIJob.objects.count(), 1)
        self.assertEqual(templategen.fixture_hold_reason(self.good), '')

    def test_it_does_not_wait_for_an_ai_that_cannot_be_asked(self):
        self.facts()
        self.sync()
        with mock.patch('cveFeed.ai_jobs.ai_on', return_value=False):
            self.run_validator()
        self.used(self.row(), f'the AI cannot be asked what an affected host shows: {templatevalidate.NO_AI}')

    def test_an_ai_that_gives_nothing_usable_is_asked_once(self):
        for how in ('not json', json.dumps({'vulnerable': 'x', 'not_affected': 'y'}), None, 'failed', 'expired'):
            with self.subTest(how):
                GeneratedTemplate.objects.all().delete()
                UpstreamTemplate.objects.all().delete()
                AIJob.objects.all().delete()
                CVEDetection.objects.all().delete()
                self.etag = f'"{how}"'
                self.good = CVEEntry.objects.get(pk=self.good.pk)
                templategen.invalidate_template_index()
                with mock.patch.object(templategen, 'GENERATED_DIR', f'{self.dir}/{abs(hash(how))}'):
                    self.facts()
                    self.sync()
                    self.run_validator()
                    job = self.open_job('fixture')
                    if how in (None, 'failed', 'expired'):
                        AIJob.objects.filter(pk=job.pk).update(status='failed')
                        if how is None:
                            self.run_validator()  # the job ended and nobody applied an answer
                        else:
                            templatevalidate.job_failure(job, 'refused', '') if how == 'failed' else templatevalidate.job_expired(job)
                    else:
                        self.answer('fixture', how)
                    self.used(self.row(), 'NO_ANSWER_GIVEN')
                    self.assertEqual(AIJob.objects.count(), 1)

    def test_a_matcher_the_offline_test_cannot_read_costs_no_ai_call(self):
        self.facts()
        self.sync()
        with mock.patch.object(templatefixture, 'matches_whole', side_effect=templatefixture.Unsupported('x')):
            self.run_validator()
        self.used(self.row(), 'NOT_READABLE')
        self.assertFalse(AIJob.objects.exists())

    def test_the_pages_of_many_cves_are_read_before_the_question_and_it_waits_for_that(self):
        self.sync()
        CVEDetection.objects.create(cve_entry=self.good, source='ai', ai_model='m', strategy=REMOTE)
        with mock.patch.object(templatevalidate, '_room_to_read', return_value=False):
            self.run_validator()
            self.assertEqual((self.row().status, self.row().validation_reason), ('draft', 'waiting: what is published of the CVE is read first'))
            self.run_validator(now=timezone.now() + datetime.timedelta(days=2))
        self.used(self.row(), 'NOTHING_READ')

    def test_a_disk_that_cannot_be_written_makes_it_wait_and_asks_no_ai(self):
        self.facts()
        self.sync()
        with mock.patch('cveFeed.ai_jobs.ai_on', return_value=False), mock.patch.object(templategen, 'save_template_file', side_effect=OSError('full')):
            self.run_validator()
        self.assertEqual((self.row().status, self.row().validation_attempts), ('draft', 0))
        with mock.patch('cveFeed.ai_jobs.ai_on', return_value=False):
            self.run_validator(now=timezone.now() + datetime.timedelta(hours=1))
        self.assertEqual(self.row().status, 'valid')


class GateTests(OneFile):
    """What is not loosened: the Sentinel's word, the harmless pages, the holds, and a fixture that says no."""

    def test_the_sentinel_and_the_harmless_page_still_decide(self):
        for answer, why in (((False, 'unknown field', None, ''), 'did not accept'), ((True, 'ok', False, 'matched'), 'benign page')):
            with self.subTest(why):
                GeneratedTemplate.objects.all().delete()
                UpstreamTemplate.objects.all().delete()
                self.etag = f'"{why}"'
                self.sync()
                self.run_validator(sentinel=answer)
                self.assertEqual(self.row().status, 'invalid')
                self.assertIn(why, self.row().validation_reason)

    def test_a_harmless_page_it_matches_offline_stops_it(self):
        self.sync()
        with mock.patch.object(templatefixture, 'matches_whole', return_value=True):
            self.run_validator()
        self.assertEqual(self.row().status, 'invalid')
        self.assertIn('benign page', self.row().validation_reason)

    def test_a_fixture_is_used_when_the_facts_allow_one_and_is_recorded(self):
        self.facts()
        self.sync()
        self.run_validator()
        self.answer('fixture', json.dumps({'vulnerable': page('2026.1.2'), 'not_affected': page('2026.1.7'), 'basis': 'the sign-in page names the version'}))
        self.answer('critique', AGREE)
        row = self.row()
        self.assertEqual((row.status, row.validation_reason), ('valid', 'passed every automatic gate'))
        self.assertTrue(ut.tested(row))

    def test_a_fixture_that_contradicts_the_file_stops_it(self):
        self.facts()
        self.sync()
        self.run_validator()
        self.answer('fixture', json.dumps({'vulnerable': page('2026.1.2'), 'not_affected': page('2026.1.3')}))
        self.assertEqual(self.row().status, 'invalid')
        self.assertIn('the fixed release', self.row().validation_reason)

    def test_an_affected_answer_it_does_not_match_stops_it_after_the_usual_tries(self):
        self.facts()
        self.sync()
        now = timezone.now()
        for hour in (0, 5, 10):
            self.run_validator(now=now + datetime.timedelta(hours=hour))
            self.answer('fixture', json.dumps({'vulnerable': page('2026.3'), 'not_affected': page('2026.4')}))
        self.assertEqual(self.row().status, 'invalid')
        self.assertIn('did not match the response an affected host gives (tried 3 times)', self.row().validation_reason)

    def test_a_contradiction_is_not_forgotten_when_the_ai_goes_away(self):
        self.facts()
        self.sync()
        self.run_validator()
        self.answer('fixture', json.dumps({'vulnerable': page('2026.3'), 'not_affected': page('2026.4')}))
        with mock.patch('cveFeed.ai_jobs.ai_on', return_value=False):
            self.run_validator(now=timezone.now() + datetime.timedelta(hours=2))
        self.assertEqual(self.row().status, 'draft')
        self.run_validator(now=timezone.now() + datetime.timedelta(hours=8))
        self.answer('fixture', NO_ANSWER)  # nor when the next answer says nothing
        self.assertEqual((self.row().status, self.row().validation_reason), ('invalid', templatevalidate.CONTRADICTED))

    def test_a_harmless_page_test_that_did_not_run_at_first_is_no_contradiction(self):
        self.sync()
        now = timezone.now()
        self.run_validator(sentinel=(True, 'ok', None, ''), now=now)
        self.assertEqual((self.row().status, self.row().validation_attempts), ('draft', 1))
        self.run_validator(now=now + datetime.timedelta(hours=8))
        self.used(self.row(), 'NO_ANSWER_KNOWN')

    def test_a_second_reading_that_disagrees_stops_it(self):
        self.facts()
        self.sync()
        self.run_validator()
        self.answer('fixture', json.dumps({'vulnerable': page('2026.1.2'), 'not_affected': page('2026.1.7')}))
        self.answer('critique', json.dumps({'verdict': 'disagree', 'reasons': ['it would flag a fixed host']}))
        self.assertEqual(self.row().status, 'invalid')

    def test_a_hold_and_the_policy_for_installed_templates_stop_it_at_every_run(self):
        self.sync()
        self.run_validator()
        row = self.row()
        with mock.patch('cveFeed.held_templates.judgments', return_value={PATH: {'verdict': 'changes', 'why': 'it deletes a user', 'sha256': row.upstream_sha256, 'severity': 'high'}}):
            self.refused(row)
        with mock.patch.object(validation, 'installed_template_problem', return_value='template not validated: it is tagged default-login, a check that sends credentials'):
            self.refused(row)
            self.assertEqual(validation.waits_for(row), 'it is tagged default-login, a check that sends credentials')
        self.assertEqual(validation.approved_template(row.path, GOOD)[1], '')


class HostileTests(OneFile):
    """What may not come in on upstream's name."""

    def test_a_changed_file_with_a_good_signature_line_is_no_draft(self):
        self.file = self.file.replace(b'{{BaseURL}}/login.html', b'{{BaseURL}}/version', 1)
        self.sync()
        row = UpstreamTemplate.objects.get()
        self.assertEqual((row.verdict, row.draft, row.text), ('refused', None, ''))
        self.assertFalse(GeneratedTemplate.objects.exists())

    def test_a_stored_text_that_was_touched_afterwards_does_not_run(self):
        self.sync()
        self.run_validator()
        row, kept = self.row(), UpstreamTemplate.objects.get()
        changed = row.yaml.replace('{{BaseURL}}/login.html', '{{BaseURL}}/version')
        with open(row.path, 'w', encoding='utf-8') as handle:
            handle.write(changed)
        GeneratedTemplate.objects.filter(pk=row.pk).update(yaml=changed)
        row = self.row()
        self.refused(row)
        self.assertEqual(validation.waits_for(row), 'its text is not the one upstream signed')
        text = kept.text.replace('{{BaseURL}}/login.html', '{{BaseURL}}/version')  # and the stored file with it, its hash as well
        sha = hashlib.sha256(text.encode()).hexdigest()
        UpstreamTemplate.objects.update(text=text, sha256=sha)
        GeneratedTemplate.objects.update(upstream_sha256=sha)
        row = self.row()
        self.refused(row)
        self.assertIn('its signature does not fit', validation.waits_for(row))

    def test_a_signed_file_that_does_more_than_ask_for_a_plain_page_is_refused_and_never_runs(self):
        path = '      - "{{BaseURL}}/login.html"\n'
        cases = {
            'a query': (path, path.replace('login.html', 'login.html?x=1')),
            'an unlisted page': (path, path.replace('login.html', 'admin/restart')),
            'another method': ('  - method: GET\n', '  - method: POST\n'),
            'a header': ('    matchers-condition: and\n', '    headers:\n      X-Test: "1"\n    matchers-condition: and\n'),
            'a second host': (path, path + '      - "https://192.0.2.9/login.html"\n'),
            'a redirect to another host': ('    matchers-condition: and\n', '    redirects: true\n    max-redirects: 3\n    matchers-condition: and\n'),
            'a redirect on the host': ('    matchers-condition: and\n', '    host-redirects: true\n    matchers-condition: and\n'),
            'an extractor named Host': ('        name: version\n', '        name: Host\n'),
        }
        original = self.file
        for name, change in cases.items():
            with self.subTest(name), self.ours():
                UpstreamTemplate.objects.all().delete()
                GeneratedTemplate.objects.all().delete()
                self.etag, self.file = f'"{name}"', original
                raw = self.file = self.text(change)
                self.assertEqual(ut.signature_problem(raw), '')
                self.sync()
                kept = UpstreamTemplate.objects.get()
                self.assertEqual((kept.verdict, kept.draft), ('refused', None))
                # a row that says "valid" and "passes" by mistake changes nothing: the rules are asked at every run
                text = ut.draft_text(raw.decode())
                UpstreamTemplate.objects.update(verdict='passes', text=raw.decode())
                templategen.invalidate_template_index()
                file = templategen.save_template_file(f"cve-{len(name)}-{abs(hash(name)) % 10 ** 9}", text)
                row = GeneratedTemplate.objects.create(cve_entry=self.good, template_id=GOOD.lower(), yaml=text, status='valid', path=file, upstream_path=kept.path, upstream_sha256=kept.sha256)
                self.assertTrue(validation.approved_template(file, GOOD)[1])
                self.assertTrue(ai_checks.approval_problem('test', text))
                GeneratedTemplate.objects.filter(pk=row.pk).update(status='draft', path='')
                self.run_validator()
                self.assertEqual(self.row().status, 'invalid')
                self.sentinel.assert_not_called()

    def test_an_id_that_is_another_cve_needs_the_fixture(self):
        self.file = self.text((f'id: {GOOD}\n\ninfo:', 'id: CVE-2026-99999\n\ninfo:'))
        with self.ours():
            self.facts()
            self.sync()
            row = self.row()
            self.assertEqual(ut.official_problem(row), 'its id is not the CVE it is used for')
            self.run_validator()
            self.answer('fixture', NO_ANSWER)
            self.assertEqual((self.row().status, self.row().validation_reason), ('invalid', templategen.FIXTURE_UNKNOWN_REASON))
            GeneratedTemplate.objects.update(template_id=GOOD.lower())  # the id of the row is not the id of the text
            self.assertEqual(ut.official_problem(self.row()), 'its id is not the CVE it is used for')

    def test_a_file_upstream_corrects_or_withdraws_stops_at_once(self):
        self.sync()
        self.run_validator()
        row = self.row()
        self.file = None
        self.assertEqual(self.sync(25)['changed'], 1)
        row.refresh_from_db()
        self.assertEqual(row.status, 'invalid')
        GeneratedTemplate.objects.update(status='valid')  # and a row that came back by mistake does not run
        self.refused(self.row())
        self.assertEqual(validation.waits_for(self.row()), 'it is not a file upstream publishes now')


class OtherChecksTests(OneFile):
    """A check the AI wrote, a person brought or somebody revised keeps the fixture exactly as it was."""

    def test_one_the_ai_wrote_is_closed_when_the_data_say_nothing(self):
        row = self.draft(validation_started_at=None)
        CVEDetection.objects.create(cve_entry=self.cve, source='ai', ai_model='m', strategy=REMOTE)
        self.run_validator()
        self.answer('fixture', NO_ANSWER)
        row.refresh_from_db()
        self.assertEqual((row.status, row.validation_reason), ('invalid', templategen.FIXTURE_UNKNOWN_REASON))

    def test_one_the_ai_wrote_waits_for_the_ai(self):
        row = self.draft()
        with mock.patch('cveFeed.ai_jobs.ai_on', return_value=False):
            self.run_validator()
        row.refresh_from_db()
        self.assertEqual(row.status, 'draft')
        self.assertEqual(templatevalidate.promote(row, None, untested='x'), 'invalid')
        self.assertIn('not a file upstream publishes', row.validation_reason)

    def test_neither_a_revision_nor_a_name_makes_a_check_upstreams(self):
        self.sync()
        self.run_validator()
        good, kept = self.row(), UpstreamTemplate.objects.get()
        text = good.yaml.replace(f'id: {GOOD.lower()}', f'id: {GOOD.lower()}-r2')
        for why, fields in (('a revision', {'yaml': text, 'template_id': f'{GOOD.lower()}-r2', 'supersedes': good}),
                            ('a revision with upstream\'s words', {'yaml': good.yaml, 'template_id': GOOD.lower(), 'supersedes': good, 'upstream_path': kept.path, 'upstream_sha256': kept.sha256}),
                            ('the path of the file', {'yaml': text, 'template_id': GOOD.lower(), 'upstream_path': kept.path, 'upstream_sha256': kept.sha256}),
                            ('the writer\'s name', {'yaml': text, 'template_id': GOOD.lower(), 'ai_model': good.ai_model}),
                            ('another text', {'yaml': WRITTEN, 'template_id': 'cve-2099-1234', 'upstream_path': kept.path, 'upstream_sha256': kept.sha256})):
            with self.subTest(why):
                row = GeneratedTemplate.objects.create(cve_entry=self.good, status='valid', path=f'{self.dir}/none.yaml', **fields)
                self.assertTrue(ut.official_problem(row))
                self.assertIsNone(ut.tested_or_official([row]))
                row.delete()


class Hosts(OneFile):
    """A project whose hosts run the product, and a Sentinel that answers as nuclei would: the pages of ``self.pages`` against the text it is sent."""

    def setUp(self):
        super().setUp()
        now = timezone.now()
        CVEEntry.objects.filter(pk=self.good.pk).update(affected=RANGE)
        self.good = CVEEntry.objects.get(pk=self.good.pk)
        self.org = Org.objects.create(name='Up', slug='up')
        self.project = Project.objects.create(name='Up', slug='up', org=self.org, insert_date=now)
        self.domain = Domain.objects.create(name='example.com', project=self.project, insert_date=now)
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=EngineType.objects.create(engine_name='full', yaml_configuration='x'), start_scan_date=now, scan_status=2, stop_scan_date=now)
        self.pages, self.ran = {}, []
        for patched in (mock.patch('targetApp.target_types.is_scannable_ip', return_value=True), mock.patch('cveFeed.notify._send', return_value=False),
                        mock.patch('cveFeed.validation_gate.scanner_ready', return_value=True), mock.patch('cveFeed.tasks.read_for_decisions.delay'),
                        mock.patch('agentapi.sentinel_dispatch.try_template_test', side_effect=self.scan_with)):
            patched.start()
            self.addCleanup(patched.stop)

    host, match, decide = (getattr(test_proof_path.Base, name) for name in ('host', 'match', 'decide'))

    def scan_with(self, text, hosts, _project):
        self.ran.append(list(hosts))
        out = []
        for host in hosts:
            answer = self.pages[host]
            hit = templatefixture.matches_whole(text, answer)
            seen = re.findall(r'Version</span> ([0-9.]+)', answer['body']) if 'extractors' in text else []
            out.append({'host': host, 'vulnerable': hit, 'output': '', **({'hit': {
                'host': host, 'ip': '192.0.2.10', 'matched-at': f'https://{host}/login.html', 'template-id': GOOD.lower(), 'info': {'name': GOOD, 'severity': 'critical'}, 'extracted-results': seen,
                'request': f'GET /login.html HTTP/1.1\r\nHost: {host}\r\n\r\n', 'response': 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n' + answer['body']}} if hit else {})})
        return out

    def usable(self):
        """Upstream's file, through the validator, without a fixture."""
        self.sync()
        self.run_validator()
        row = self.row()
        self.assertEqual(row.status, 'valid', row.validation_reason)
        return row

    def check(self, *hosts):
        return tasks.template_test_for_cve(self.good.pk, list(hosts), self.project.pk)


NO_COMPARISON = ("""      - type: dsl
        dsl:
          - 'compare_versions(version, "< 2026.1.7")'
          - 'compare_versions(version, ">= 2026.2") && compare_versions(version, "< 2026.2.3")'
        condition: or

""", '')


class LabelTests(Hosts):
    """What a hit and a miss of an untested upstream check say."""

    def test_a_check_that_compares_a_version_says_affected_by_version_and_no_proof(self):
        self.usable()
        match = self.match(self.host('build.example.com', '', '192.0.2.10'), version='', in_range=None, cve=self.good)
        self.pages['build.example.com'] = page('2026.1.2')
        self.assertEqual(self.check('build.example.com')['vulnerable'], [])
        match.refresh_from_db()
        self.assertEqual((match.template_result, match.ai_verdict or ''), ('version_only', ''))
        self.assertFalse(Vulnerability.objects.exists())
        found = self.decide(match, validation.resolve_template(GOOD))
        self.assertNotEqual(found['state'], proof.PROVEN)
        self.assertIn('read a nginx version inside the affected range. That is not proof.', found['summary'])
        self.assertIn(f'The upstream check {GOOD.lower()}.yaml cannot prove the flaw.', found['summary'])
        self.assertEqual(proof.facet_of(match), 'might_be_affected')
        row = cve_decision.evaluate(self.good, self.project.pk)
        self.assertEqual((row['outcome'], row['affected'], row['unknown']), (cve_decision.AFFECTED, 1, 0))
        self.assertIn('1 affected by version', row['summary'])
        self.assertIn('no proof of the flaw itself', row['summary'])

    def test_a_host_that_hides_its_version_stays_not_known(self):
        self.usable()
        match = self.match(self.host('hides.example.com', '', '192.0.2.10'), version='', in_range=None, cve=self.good)
        self.pages['hides.example.com'] = {**page('x'), 'body': '<title>Log in to TeamCity</title>'}
        self.check('hides.example.com')
        match.refresh_from_db()
        self.assertEqual((match.template_result, match.remediation_status, match.ai_verdict or ''), ('no_match', 'open', ''))
        found = self.decide(match, validation.resolve_template(GOOD))
        self.assertEqual((found['state'] == proof.RULED_OUT, found['fact']['key']), (False, 'version'))
        row = cve_decision.evaluate(self.good, self.project.pk)
        self.assertEqual((row['not_affected'], row['affected'], row['unknown']), (0, 0, 1))

    def test_a_fixed_version_it_read_is_a_miss_and_rules_nothing_out(self):
        self.usable()
        self.match(self.host('fixed.example.com', '', '192.0.2.10'), version='', in_range=None, cve=self.good)
        self.pages['fixed.example.com'] = page('2026.3.1')
        self.check('fixed.example.com')
        row = cve_decision.evaluate(self.good, self.project.pk)
        self.assertEqual((row['not_affected'], row['unknown']), (0, 1))

    def test_a_version_another_reading_states_counts_before_the_check(self):
        self.usable()
        match = self.match(self.host('build.example.com', '', '192.0.2.10'), version='', in_range=None, cve=self.good)
        self.pages['build.example.com'] = page('2026.1.2')
        self.check('build.example.com')
        match.refresh_from_db()
        self.assertTrue(proof.version_hit(match, None))
        self.assertFalse(proof.version_hit(match, {'version': '9.9', 'verdict': proof.OUTSIDE}))

    def test_a_version_read_on_an_address_the_host_left_says_nothing(self):
        self.usable()
        match = self.match(self.host('build.example.com', '', '192.0.2.10'), version='', in_range=None, cve=self.good)
        self.pages['build.example.com'] = page('2026.1.2')
        self.check('build.example.com')
        match.refresh_from_db()
        self.assertEqual(match.template_address, '192.0.2.10')
        match.subdomain.ip_addresses.set([IpAddress.objects.create(address='198.51.100.7')])
        self.assertFalse(proof.version_hit(CVEMatch.objects.get(pk=match.pk), None))
        row = cve_decision.evaluate(self.good, self.project.pk)
        self.assertEqual((row['affected'], row['unknown']), (0, 1))

    def test_a_distribution_build_is_not_called_affected_on_the_version_the_check_read(self):
        self.usable()
        match = self.match(self.host('build.example.com', '', '192.0.2.10'), version='', in_range=None, cve=self.good, evidence={'distro': {'distro': 'ubuntu'}})
        self.pages['build.example.com'] = page('2026.1.2')
        self.check('build.example.com')
        match.refresh_from_db()
        self.assertEqual(self.decide(match, validation.resolve_template(GOOD))['fact']['key'], 'distro_build')
        row = cve_decision.evaluate(self.good, self.project.pk)
        self.assertEqual((row['affected'], row['unknown'], row['fact']['key']), (0, 1, 'distro_build'))

    def test_a_hit_that_shows_a_page_reads_like_the_hit_of_an_installed_template_nobody_judged(self):
        self.file = self.text(NO_COMPARISON, ('auth-bypass,passive,kev', 'auth-bypass,kev'))
        with self.ours():
            self.usable()
            copy = self.match(self.host('copy.example.com', '', '192.0.2.10'), version='', in_range=None, cve=self.good)
            self.pages['copy.example.com'] = page('2026.1.2')
            self.assertEqual(self.check('copy.example.com')['vulnerable'], [])
            found = self.decide(copy, validation.resolve_template(GOOD))
        copy.refresh_from_db()
        self.assertEqual((found['state'], found['fact']['key']), (proof.NEEDS_FACT, 'check_unjudged'))
        finding = Vulnerability.objects.get()
        self.assertFalse(proof.finding_shown(finding))

        # the same text as a template of the release, which carries no verdict either
        other = self.match(self.host('installed.example.com', '', '192.0.2.11'), version='', in_range=None, cve=self.good)
        self.pages['installed.example.com'] = page('2026.1.2')
        text, path = ut._SIGNATURE.sub('\n', self.file.decode()), templategen.INSTALLED_PREFIX + PATH
        with mock.patch('cveFeed.validation.installed_approval', return_value=({'sha256': 'a' * 64}, '')), mock.patch('cveFeed.validation.resolve_template', return_value=(path, '')), \
                mock.patch('agentapi.sentinel_dispatch.try_installed_template_test', side_effect=lambda _r, _s, hosts, project: (self.scan_with(text, hosts, project), text)):
            self.check('installed.example.com')
        other.refresh_from_db()
        twin = Vulnerability.objects.exclude(pk=finding.pk).get()
        self.assertEqual((copy.template_result, proof.facet_of(copy)), (other.template_result, proof.facet_of(other)))
        self.assertEqual((copy.template_result, proof.facet_of(copy)), ('presence', 'might_be_affected'))
        for name in ('source', 'severity', 'open_status', 'remediation_status'):
            self.assertEqual(getattr(finding, name), getattr(twin, name), name)
        self.assertEqual((proof.finding_shown(twin), threat.finding_heat(finding)), (False, threat.finding_heat(twin)))

    def test_a_hit_is_no_proof_even_when_the_text_asks_for_the_flaw_itself(self):
        self.file = self.text(NO_COMPARISON, ('auth-bypass,passive,kev', 'auth-bypass,kev'))
        match = self.match(self.host('build.example.com', '', '192.0.2.10'), version='', in_range=None, cve=self.good)
        self.pages['build.example.com'] = page('2026.1.2')
        with self.ours(), mock.patch('cveFeed.template_proof.judge', return_value={'proof': True, 'why': ''}), mock.patch('cveFeed.template_proof.unjudged', return_value=False):
            row = self.usable()
            self.assertEqual(self.check('build.example.com')['vulnerable'], [])
            match.refresh_from_db()
            self.assertEqual(match.template_result, 'presence')
            self.assertFalse(proof.finding_shown(Vulnerability.objects.get()))
            self.assertIn('it asks for the flaw itself, and was not tested on an affected host', ut.evidence(UpstreamTemplate.objects.get()))
            GeneratedTemplate.objects.filter(pk=row.pk).update(positive_fixture_verified_at=timezone.now(), positive_fixture_source='x')
            self.assertEqual(self.check('build.example.com')['vulnerable'], ['build.example.com'])  # a fixture still raises the trust

    def test_a_tag_alone_does_not_say_affected_by_version_on_a_page_without_one(self):
        self.file = self.text(NO_COMPARISON, ("          - 'contains(body, \"Version</span>\")'\n", ''))  # "passive", and it matches every sign-in page
        with self.ours():
            self.usable()
            match = self.match(self.host('hides.example.com', '', '192.0.2.10'), version='', in_range=None, cve=self.good)
            self.pages['hides.example.com'] = {**page('x'), 'body': '<title>Log in to TeamCity</title>'}
            self.check('hides.example.com')
        match.refresh_from_db()
        self.assertEqual(match.template_result, 'version_only')  # as the installed template is kept: a hit of it is no proof and no finding
        row = cve_decision.evaluate(self.good, self.project.pk)
        self.assertEqual((row['affected'], row['unknown']), (0, 1))
        self.assertNotIn('by version', row['summary'])

    def test_a_version_that_is_printed_and_never_compared_says_nothing(self):
        self.file = self.text(NO_COMPARISON)  # tagged passive: it matches every sign-in page, and prints the version
        with self.ours():
            self.usable()
            self.assertIn('so a hit says that the host may be affected', ut.words(ut.for_cve(GOOD)))
            match = self.match(self.host('fixed.example.com', '', '192.0.2.10'), version='', in_range=None, cve=self.good)
            self.pages['fixed.example.com'] = page('2030.9.9')
            self.check('fixed.example.com')
            row = cve_decision.evaluate(self.good, self.project.pk)
        match.refresh_from_db()
        self.assertEqual((match.template_result, row['affected'], row['unknown']), ('version_only', 0, 1))


class SecondLookTests(OneFile):
    """The upstream checks an earlier version closed for want of an affected host's answer."""

    def closed(self, **fields):
        """The draft as the version before left it: asked, answered with nothing, closed."""
        self.sync()
        row = self.row()
        reason = templategen.FIXTURE_UNKNOWN_REASON
        GeneratedTemplate.objects.filter(pk=row.pk).update(**{'status': 'invalid', 'validation_reason': reason, 'validation_stage': '', 'validated_at': self.now,
                                                             'validation_output': f'{row.validation_output}\nautomatic validation: {reason}', **fields})
        return self.row()

    def test_it_gets_one_new_look_without_an_ai_request(self):
        self.facts()  # also when something is published: the AI read it, and it said nothing
        self.closed()
        self.run_validator()
        self.used(self.row(), 'ASKED_BEFORE')
        self.sentinel.assert_called_once()
        self.assertFalse(AIJob.objects.exists())
        self.assertEqual(AgentActivity.objects.filter(cve_id=GOOD, message__contains=templatevalidate.REOPENED).count(), 1)

    def test_it_is_one_look(self):
        self.closed()
        self.assertEqual(templatevalidate.reopen_upstream(self.now), 1)
        row = self.row()
        GeneratedTemplate.objects.filter(pk=row.pk).update(status='invalid', validation_reason=templategen.FIXTURE_UNKNOWN_REASON)
        self.assertEqual(templatevalidate.reopen_upstream(self.now), 0)

    def test_it_is_bounded(self):
        self.closed()
        self.assertEqual(templatevalidate.reopen_upstream(self.now, limit=0), 0)
        self.assertEqual(self.row().status, 'invalid')

    def test_what_stays_closed(self):
        row = self.closed()
        for why, fields in (('another reason', {'validation_reason': 'the AI second pass disagreed: x'}), ('a try was used', {'validation_attempts': 1}),
                            ('a text that was touched', {'yaml': row.yaml + '\n# x'}), ('no upstream file', {'upstream_path': '', 'upstream_sha256': ''}),
                            ('a file upstream changed', {'upstream_sha256': '0' * 64})):
            with self.subTest(why):
                before = {key: getattr(row, key) for key in fields}
                GeneratedTemplate.objects.filter(pk=row.pk).update(**fields)
                self.assertEqual(templatevalidate.reopen_upstream(self.now), 0)
                GeneratedTemplate.objects.filter(pk=row.pk).update(**before)
        other = GeneratedTemplate.objects.create(cve_entry=self.good, template_id='x', yaml='x', status='draft')
        self.assertEqual(templatevalidate.reopen_upstream(self.now), 0)  # another check of the CVE is on its way
        other.delete()
        with mock.patch.object(ut, 'hold', return_value='held'):
            self.assertEqual(templatevalidate.reopen_upstream(self.now), 0)
        self.assertEqual(templatevalidate.reopen_upstream(self.now), 1)

    def test_nothing_is_reopened_while_validation_is_off(self):
        self.closed()
        with mock.patch.object(templatevalidate, 'enabled', return_value=False):
            self.run_validator()
        self.assertEqual(self.row().status, 'invalid')

    def test_one_that_expired_or_was_contradicted_before_stays_closed(self):
        row = self.closed()
        for trace in (templatevalidate.EXPIRED, templatevalidate.CONTRADICTED):
            GeneratedTemplate.objects.update(validation_output=f'{trace}\n{row.validation_output}')
            self.assertEqual(templatevalidate.reopen_upstream(self.now), 0)

    def test_what_can_never_come_back_does_not_take_the_place_of_what_can(self):
        row = self.closed()
        for n in range(6):  # newer, and for a known exploited CVE as well: a file upstream does not publish any more
            cve = CVEEntry.objects.create(cve_id=f'CVE-2026-{70000 + n}', title='x', affected=[], references=[], kev=True)
            GeneratedTemplate.objects.create(cve_entry=cve, template_id='x', yaml='x', status='invalid', validation_reason=templategen.FIXTURE_UNKNOWN_REASON, upstream_path=f'gone/{n}.yaml', upstream_sha256='0' * 64)
        self.assertEqual(templatevalidate.reopen_upstream(self.now, limit=1), 1)
        row.refresh_from_db()
        self.assertEqual(row.status, 'draft')


class WordsTests(Hosts):
    """The reason a person reads at each stage."""

    def words(self):
        return ut.words(ut.for_cve(GOOD))

    def page_says(self):
        return cve_explorer.coverage(CVEEntry.objects.get(pk=self.good.pk), 1)['why']

    def outcome(self):
        return check_outcome.of(CVEEntry.objects.select_related('detection', 'evidence').get(pk=self.good.pk))

    def test_each_stage(self):
        self.sync()
        self.assertIn('It is being validated.', self.words())
        self.assertEqual((self.outcome()['code'], self.outcome()['text']), ('writing', 'The check upstream published is being validated.'))
        with mock.patch.object(templatevalidate, 'enabled', return_value=False):
            self.assertIn('It waits for a person', self.words())
            self.assertEqual(self.outcome()['code'], 'waits_for_setting')
        self.run_validator()
        self.assertIn('It runs like a template of the installed release. It was not tested on the answer of an affected host', self.words())
        self.assertEqual(self.outcome()['text'].split(' cannot')[0], f'The upstream check {GOOD.lower()}.yaml')
        self.assertIn('is no proof, and a miss rules nothing out', self.page_says())
        with mock.patch.object(ut, 'hold', return_value='it deletes a user'):
            self.assertIn('It is waiting: it deletes a user.', self.words())
            self.assertIn('is waiting: it deletes a user', self.page_says())
        for shown in (self.words(), self.outcome()['text'], self.page_says(), self.row().validation_reason):
            self.assertNotRegex(shown, '[\u2013\u2014]|--|cannot be tested')

    def test_a_refused_one_says_upstream_and_why(self):
        self.sync()
        self.run_validator(sentinel=(False, 'unknown field', None, ''))
        said = AgentActivity.objects.filter(cve_id=GOOD, message__contains='was rejected').get().message
        self.assertTrue(said.startswith(f'The upstream check for {GOOD} was rejected by automatic validation: the scanner did not accept'), said)
        self.assertIn('It did not pass validation: the scanner did not accept', self.words())


class DecisionTests(Hosts):
    """Step d: the decision waits for upstream's check, runs it, and takes its answer."""

    def setUp(self):
        super().setUp()
        AIProviderSettings.objects.update_or_create(pk=AIProviderSettings.objects.values_list('pk', flat=True).first(), defaults={'auto_fire': True})
        self.sent = []
        patched = mock.patch('cveFeed.tasks.template_test_for_cve.delay', side_effect=lambda *args: self.sent.append(args))
        patched.start()
        self.addCleanup(patched.stop)
        for n, name in enumerate(('build.example.com', 'hides.example.com')):
            self.host(name, '', f'192.0.2.{10 + n}')
        self.pages = {'build.example.com': page('2026.1.2'), 'hides.example.com': {**page('x'), 'body': '<title>Log in to TeamCity</title>'}}

    def row_of(self, now=None):
        cve_decision.run(now=now)
        return CVEDecision.objects.get(cve_entry=self.good, project=self.project)

    def read(self):
        """The CVE arrived, and the reads of the version brought none."""
        cve_decision.arrived([self.good.pk])
        self.assertEqual(self.row_of().outcome, cve_decision.READ_QUEUED)
        CVEDecisionRead.objects.update(done_at=timezone.now(), result='read')
        cve_decision.touch([self.good.pk])

    def step(self, row, name):
        return next(s for s in row.steps if s['step'] == name)

    def run_sent(self):
        sent, self.sent[:] = list(self.sent), []
        for args in sent:
            tasks.template_test_for_cve(*args)
        return [sorted(args[1]) for args in sent]

    def test_it_waits_for_the_check_runs_it_and_takes_its_answer(self):
        self.sync()
        self.read()
        row = self.row_of()
        self.assertEqual((row.outcome, self.sent), (cve_decision.UPSTREAM_CHECK, []))  # on its way: nothing runs
        self.assertIn('It is being validated.', row.summary)
        CVEDecision.objects.update(recheck_at=timezone.now() + datetime.timedelta(hours=5))
        self.run_validator()
        self.assertLessEqual(CVEDecision.objects.get(cve_entry=self.good).recheck_at, timezone.now())  # due at once
        row = self.row_of()
        self.assertEqual(row.outcome, cve_decision.UPSTREAM_CHECK)
        self.assertIn('It was not tested on the answer of an affected host, so a hit says that the version is in the affected range, and is no proof of the flaw.', row.summary)
        self.assertEqual((self.step(row, 'c')['answer'], self.step(row, 'c')['text']), ('no', 'No installed template covers this CVE.'))
        self.assertIn('a hit shows the version only', self.step(row, 'd')['evidence'])
        self.assertEqual(self.run_sent(), [['build.example.com', 'hides.example.com']])
        row = self.row_of()
        self.assertEqual((row.outcome, row.affected, row.not_affected, row.unknown), (cve_decision.HOST_ONLY, 1, 0, 1))
        self.assertRegex(row.summary, r'ran on every one of them, last on \w+ \d+, \d{4} at \d\d:\d\d UTC\. 1 host did not match\. That could not settle the question and '
                                      r'rules nothing out: the host states no version\.')
        for hours in (1, 30, 60):  # the same file is not sent to the same host again
            cve_decision.touch([self.good.pk])
            self.row_of(timezone.now() + datetime.timedelta(hours=hours))
        self.assertEqual(self.sent, [])
        self.assertFalse(AIJob.objects.filter(kind__in=('template_generation', 'template_validation')).exists())

    def test_it_says_where_the_check_ran_while_it_waits_for_the_other_hosts(self):
        """Seen on a server: the check had run on the only host without a match, and the text said only that it is first in the validation queue."""
        self.usable()
        self.match(self.host('matched.example.com', '', '192.0.2.30'), version='', in_range=None, cve=self.good)
        self.pages['build.example.com'] = self.pages['hides.example.com']
        self.read()
        self.row_of()
        self.assertEqual(self.run_sent(), [['build.example.com', 'hides.example.com']])
        at = datetime.datetime(2027, 1, 2, 12, 20, tzinfo=datetime.timezone.utc)
        GeneratedTemplate.objects.update(validated_at=at - datetime.timedelta(hours=1))
        CVEDecisionRead.objects.exclude(check_result='').update(check_at=at)
        row = self.row_of()
        self.assertEqual((row.outcome, row.affected, row.not_affected, row.unknown), (cve_decision.UPSTREAM_CHECK, 0, 0, 3))
        self.assertIn('It ran on 2 hosts, last on January 2, 2027 at 12:20 UTC. 2 hosts did not match. That could not settle the question and rules nothing out: '
                      'these hosts state no version. It has still to run on 1 more host. It is first in the validation queue.', row.summary)

    def test_an_installed_check_says_the_same(self):
        self.file = None  # upstream has no newer file: the release has a check that shows the flaw
        found = {'code': check_outcome.EXISTS, 'text': 'x', 'reason': '', 'template': f'{GOOD}.yaml'}
        self.match(self.host('matched.example.com', '', '192.0.2.30'), version='', in_range=None, cve=self.good)
        self.read()
        at = datetime.datetime(2027, 1, 2, 12, 20, tzinfo=datetime.timezone.utc)
        CVEDecisionRead.objects.update(check_result='no_match', check_at=at)
        with mock.patch('cveFeed.check_outcome.of', return_value=found), mock.patch('cveFeed.validation.resolve_template', return_value=(templategen.INSTALLED_PREFIX + PATH, '')):
            row = self.row_of()
            self.assertEqual((row.outcome, row.unknown), (cve_decision.INSTALLED_CHECK, 3))
            self.assertIn('last on January 2, 2027 at 12:20 UTC. 2 hosts did not match. That could not settle the question', row.summary)
            self.assertIn('It has still to run on 1 more host. It is first in the validation queue.', row.summary)
            CVEMatch.objects.update(template_result='no_match', template_tested_at=at)
            cve_decision.touch([self.good.pk])
            row = self.row_of()
        self.assertEqual((row.outcome, row.unknown), (cve_decision.HOST_ONLY, 3))
        self.assertIn('ran on every one of them, last on January 2, 2027 at 12:20 UTC. 3 hosts did not match.', row.summary)

    def test_every_host_with_an_affected_version_ends_as_affected_by_version(self):
        self.pages['hides.example.com'] = page('2026.1.3')
        self.usable()
        self.read()
        self.row_of()
        self.run_sent()
        row = self.row_of()
        self.assertEqual((row.outcome, row.affected), (cve_decision.AFFECTED, 2))
        self.assertIn('2 affected by version', row.summary)
        self.assertIn('no proof of the flaw itself', row.summary)

    def test_a_copy_that_shows_a_page_is_never_said_to_show_the_flaw(self):
        self.file = self.text(NO_COMPARISON, ('auth-bypass,passive,kev', 'auth-bypass,kev'))
        with self.ours():
            self.usable()
            self.read()
            row = self.row_of()
            self.assertEqual(row.outcome, cve_decision.UPSTREAM_CHECK)
            self.assertNotIn('shows the flaw itself', row.summary)
            self.assertIn('a hit says that the host may be affected, and is no proof of the flaw', row.summary)
            self.run_sent()
            row = self.row_of()
        self.assertEqual((row.outcome, row.affected, row.unknown), (cve_decision.HOST_ONLY, 1, 1))  # its finding is a report, as that of an installed one nobody judged
        self.assertIn('0 affected, 1 reported by nuclei', row.summary)
        self.assertNotIn('proven by a check', row.summary)

    def test_nothing_runs_with_auto_fire_off_or_while_it_is_held(self):
        self.usable()
        self.read()
        AIProviderSettings.objects.update(auto_fire=False)
        self.assertIn('auto-fire is off, so a person starts it there', self.row_of().summary)
        AIProviderSettings.objects.update(auto_fire=True)
        with mock.patch.object(ut, 'hold', return_value='it deletes a user'):
            cve_decision.touch([self.good.pk])
            self.row_of()
        self.assertEqual(self.sent, [])

    def test_an_answer_of_another_check_does_not_stand_in_for_this_one(self):
        self.read()
        CVEDecisionRead.objects.update(check_result='no_match', check_at=timezone.now() - datetime.timedelta(days=2))
        self.usable()
        self.assertEqual(self.row_of().outcome, cve_decision.UPSTREAM_CHECK)
        self.assertEqual(self.run_sent(), [['build.example.com', 'hides.example.com']])

    def matched(self):
        match = self.match(Subdomain.objects.get(name='build.example.com'), version='', in_range=None, cve=self.good)
        triage.track([match])
        return match, lambda: Triage.objects.select_related('match__cve_entry', 'match__subdomain__target_domain').get(match=match)

    def test_a_host_with_a_match_that_was_validated_before_is_due_once(self):
        match, row = self.matched()
        before = timezone.now() - datetime.timedelta(days=2)
        job = OnDemandValidation.objects.create(match=match, project=self.project, status='completed', evidence_signature=row().signature, finished_at=before, result={'ai_state': 'done'})
        OnDemandValidation.objects.filter(pk=job.pk).update(created_at=before)
        Triage.objects.filter(match=match).update(validation_status='no_check', validated_at=before)
        with mock.patch('cveFeed.tasks.validate_match_on_demand.apply_async') as queued, mock.patch('cveFeed.hot_validation._backfill_projects', return_value=0):
            lane = hot_validation.tier_for(row())
            self.assertEqual(hot_validation.enqueue(row(), lane), 'fresh')  # validated two days ago, and no check for it
            self.sync()
            self.assertEqual(hot_validation.enqueue(row(), lane), 'fresh')  # not usable yet
            self.run_validator()
            hot_validation.sweep()
            queued.assert_called_once()
            self.assertEqual(hot_validation.newly_checkable([row()]), set())
            OnDemandValidation.objects.filter(status='queued').update(status='completed', finished_at=timezone.now(), result={'ai_state': 'done'})
            later = timezone.now() + datetime.timedelta(days=2)
            self.assertEqual(hot_validation.newly_checkable([row()], later), set())  # once
            self.assertEqual(hot_validation.enqueue(row(), lane), 'fresh')

    def test_a_match_is_checked_at_most_once_a_day_for_it(self):
        match, row = self.matched()
        before = timezone.now() - datetime.timedelta(hours=3)
        job = OnDemandValidation.objects.create(match=match, project=self.project, status='completed', evidence_signature=row().signature, finished_at=before, result={'ai_state': 'done'})
        OnDemandValidation.objects.filter(pk=job.pk).update(created_at=before)
        self.usable()
        self.assertEqual(hot_validation.newly_checkable([row()]), {row().pk})
        self.assertEqual(hot_validation.enqueue(row(), hot_validation.tier_for(row())), 'fresh')

    def test_the_validation_of_a_match_plans_the_check(self):
        match, row = self.matched()
        self.usable()
        subject = validation.subject_for(row(), CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=match.pk))
        checks, _notes = validation.plan_checks(subject, row().signature, validation.resolve_template(GOOD, self.project.pk))
        self.assertIn('nuclei_template', [c['kind'] for c in checks if c])


class GoneTests(Hosts):
    """A file upstream moves, withdraws, or that cannot be asked for."""

    def test_a_file_that_is_published_again_or_moved_is_used_again(self):
        file = self.file
        self.usable()
        self.file = None
        self.assertEqual(self.sync(25)['changed'], 1)
        self.assertEqual(self.row().status, 'invalid')
        self.file, self.listing, self.etag = file, line(GOOD, f'http/cves/2026/moved/{GOOD}.yaml'), '"again"'
        self.sync(28)
        self.assertEqual(GeneratedTemplate.objects.filter(status='draft').count(), 1)
        self.run_validator()
        self.assertEqual(GeneratedTemplate.objects.filter(status='valid').count(), 1)
        self.assertTrue(validation.resolve_template(GOOD)[0])

    def test_a_passed_file_without_a_check_is_not_on_its_way(self):
        self.sync()
        UpstreamTemplate.objects.update(draft=None)
        self.assertFalse(ut.usable(UpstreamTemplate.objects.get()))
        UpstreamTemplate.objects.update(verdict='listed')
        self.assertTrue(ut.usable(UpstreamTemplate.objects.get()))

    def test_a_copy_waits_when_upstream_could_not_be_asked_for_two_weeks(self):
        row = self.usable()
        UpstreamTemplate.objects.update(judged_at=timezone.now() - datetime.timedelta(days=15))
        self.assertIn('could not be asked for 14 days', validation.waits_for(row))
        self.refused(row)
        self.assertEqual(self.row().status, 'valid')  # it runs again with the next reading
        UpstreamTemplate.objects.update(judged_at=timezone.now())
        self.assertEqual(validation.waits_for(row), '')

    def test_a_task_that_was_queued_before_the_withdrawal_is_not_handed_out(self):
        row = self.usable()
        self.assertEqual(ai_checks.approval_problem('test', row.yaml), '')
        self.file = None
        self.sync(25)
        for builtin in (True, False):
            self.assertTrue(ai_checks.approval_problem('test', row.yaml, builtin=builtin))
        self.assertIn('was withdrawn', ai_checks.approval_problem('test', row.yaml))
