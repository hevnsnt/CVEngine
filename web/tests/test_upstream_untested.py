"""A template upstream published and signed after the release is used like one of the installed release, also when nothing published says what an affected host
shows: no fixture, no AI call, and never called proven for it. Every other check keeps the fixture. No network, no scanner, no AI."""
import datetime
import hashlib
import json
from unittest import mock

from django.utils import timezone

from agentapi import ai_checks
from cveFeed import check_evidence, templatefixture, templategen, templatevalidate, validation
from cveFeed import upstream_templates as ut
from cveFeed.models import AgentActivity, AIJob, CVEDetection, CVEEntry, CVEEvidence, GeneratedTemplate, UpstreamTemplate
from tests.test_new_cve_review import PATH, PEM, signed
from tests.test_template_validation import AGREE, GOOD as WRITTEN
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
