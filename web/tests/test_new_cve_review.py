"""What the review of the answer to a new CVE asked for, apart from the rule for a request (test_request_rule) and the reads (test_cve_decision): upstream's
signature, the holds on a copied file, a file that changes, the daily limit and the patience of the validator, and the setting that is switched on once."""
import datetime
import importlib
import json
import time
from unittest import mock

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.apps import apps
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi import ai_checks
from cveFeed import check_evidence, outside_checks, templatefixture, templategen, templatevalidate, validation
from cveFeed import upstream_templates as ut
from cveFeed.models import AIJob, BackgroundCursor, CVEDetection, CVEEntry, CVEEvidence, GeneratedTemplate, ReviewerSettings, UpstreamTemplate
from tests.test_template_validation import AGREE, FIXTURE_REPLY, GOOD as PLAIN, Base
from tests.test_upstream_templates import COMMIT, FILES, GOOD, UpstreamBase, line

KEY = ec.generate_private_key(ec.SECP256R1())
PEM = KEY.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
PATH = f'http/cves/2026/{GOOD}.yaml'


def signed(text, key=KEY, old_line=False):
    """``text`` as upstream's signer writes it, with a key of this test."""
    body = text.strip().encode()
    der = key.sign(body, ec.ECDSA(hashes.SHA256()))
    gob = bytes((len(der) + 3, 0x0a, 0, len(der))) + der
    return body + f"\n# digest-v2: {gob.hex()}:{'a' * 32}".encode() + (f"\n# digest: 4a0a{'0' * 20}:{'b' * 32}".encode() if old_line else b'')


class SignatureTests(SimpleTestCase):
    def test_upstreams_own_files_verify_and_one_changed_letter_does_not(self):
        for path in sorted(FILES.glob('*.yaml')):
            raw = path.read_bytes()
            with self.subTest(path.stem):
                if b'# digest-v2: ' not in raw:
                    self.assertIn('no signature of the key', ut.signature_problem(raw))  # signed with the key upstream retired
                    continue
                self.assertEqual(ut.signature_problem(raw), '')
                self.assertEqual(ut.signature_problem(raw.replace(b'\n', b'\r\n')), '')
                self.assertIn('does not fit', ut.signature_problem(raw.replace(b'severity', b'Severity', 1)))

    def test_what_may_follow_the_signed_text(self):
        with mock.patch.object(ut, 'SIGNER_KEY', PEM):
            self.assertEqual(ut.signature_problem(signed(PLAIN)), '')
            self.assertEqual(ut.signature_problem(signed(PLAIN, old_line=True)), '')
            self.assertTrue(ut.signature_problem(signed(PLAIN) + b'\nhttp: []\n'))  # a text added behind the signature
            self.assertTrue(ut.signature_problem(signed(PLAIN, ec.generate_private_key(ec.SECP256R1()))))
            self.assertTrue(ut.signature_problem(PLAIN.encode()))
            self.assertTrue(ut.signature_problem(PLAIN.encode() + b'\n# digest-v2: ' + b'00' * 40 + b':' + b'a' * 32))
        self.assertTrue(ut.signature_problem(signed(PLAIN)))  # a good signature of a key that is not upstream's

    def test_both_lines_leave_the_text_that_runs(self):
        self.assertNotIn('digest', ut.draft_text(signed(PLAIN, old_line=True).decode()))


class FileTests(UpstreamBase):
    """One file of upstream's, over time. ``self.file`` is what upstream holds, None when it is gone."""

    def setUp(self):
        super().setUp()
        self.listing, self.now = line(GOOD), timezone.now()
        self.file = (FILES / f'{GOOD}.yaml').read_bytes()

    def get(self, url, headers=None, **kw):
        self.assertIs(kw['allow_redirects'], False)
        if not url.endswith(f'{GOOD}.yaml'):
            return super().get(url, headers, **kw)
        self.asked.append(url)
        reply = mock.Mock(status_code=200 if self.file is not None else 404, headers={})
        reply.iter_content = lambda size: iter([self.file or b''])
        return reply

    def sync(self, hours=0):
        return ut.sync(get=self.get, now=self.now + datetime.timedelta(hours=hours))

    def valid(self):
        """The draft after every gate passed."""
        row = GeneratedTemplate.objects.get()
        templatevalidate.promote(row, mock.Mock(model='m', usage={}))
        row.refresh_from_db()
        self.assertEqual(row.status, 'valid', row.validation_reason)
        return row

    def test_a_file_without_upstreams_signature_is_no_draft_and_no_evidence(self):
        self.file = self.file.replace(b'severity: ', b'severity:  ', 1)
        self.sync()
        row = UpstreamTemplate.objects.get()
        self.assertEqual((row.verdict, row.text, row.draft), ('refused', '', None))
        self.assertIn('signature', row.reason)
        self.assertFalse(CVEEvidence.objects.exists())

    def test_a_judged_file_is_read_again_a_day_later_and_not_before(self):
        self.sync()
        draft = GeneratedTemplate.objects.get()
        self.assertEqual((draft.upstream_path, draft.upstream_sha256), (PATH, UpstreamTemplate.objects.get().sha256))
        self.asked.clear()
        self.sync(3)
        self.assertEqual([u for u in self.asked if u.endswith('.yaml')], [])
        self.assertEqual(self.sync(25)['changed'], 0)
        self.assertEqual(len([u for u in self.asked if u.endswith('.yaml')]), 1)
        draft.refresh_from_db()
        self.assertEqual(draft.status, 'draft')

    def test_a_file_upstream_withdraws_or_corrects_retires_the_check_made_from_it(self):
        self.sync()
        row = self.valid()
        self.assertEqual(validation.resolve_template(GOOD)[1], '')
        text = self.file.decode()
        self.file = signed(ut._SIGNATURE.sub('', text).replace('severity: ', 'severity:  ', 1))
        with mock.patch.object(ut, 'SIGNER_KEY', PEM):
            self.assertEqual(self.sync(25)['changed'], 1)
        row.refresh_from_db()
        self.assertEqual(row.status, 'invalid')
        self.assertIn('upstream changed this template', row.validation_reason)
        fresh = GeneratedTemplate.objects.exclude(pk=row.pk).get()  # the corrected text starts at the first gate
        self.assertEqual((fresh.status, fresh.path), ('draft', ''))
        self.file = None
        self.assertEqual(self.sync(50)['changed'], 1)
        fresh.refresh_from_db()
        self.assertEqual(fresh.status, 'invalid')
        self.assertFalse(UpstreamTemplate.objects.exists())

    def test_one_draft_a_cve_however_many_files_the_list_names(self):
        self.listing = '\n'.join(line(GOOD, f'http/cves/2026/copy-{n}/{GOOD}.yaml') for n in range(50))
        self.assertEqual(self.sync()['judged'], ut.PER_CVE)
        self.sync(3)
        self.assertEqual((GeneratedTemplate.objects.count(), UpstreamTemplate.objects.exclude(verdict='listed').count()), (1, ut.PER_CVE))

    def test_a_hold_on_the_installed_file_holds_the_copy_at_every_run(self):
        self.sync()
        row = self.valid()
        self.assertEqual((validation.approved_template(row.path)[1], ai_checks.approval_problem('test', row.yaml)), ('', ''))
        entry = {'id': GOOD, 'sha256': row.upstream_sha256, 'severity': 'high', 'tags': []}
        for path in (PATH, 'http/cves/2026/renamed.yaml'):  # by its path, and by the sha256 of the original file under another one
            with self.subTest(path), mock.patch('cvengine_scanner.template_index.entry_for', side_effect={path: entry}.get), \
                    mock.patch('cvengine_scanner.template_index.by_sha256', side_effect=lambda sha: [(path, entry)] if sha == entry['sha256'] else []):
                self.assertTrue(outside_checks.owner_hold(relative=path))  # new in the release, and not judged yet
                self.assertIn('not judged yet', validation.approved_template(row.path)[1])
                self.assertIn('not judged yet', ai_checks.approval_problem('test', row.yaml))
                with mock.patch.object(outside_checks, 'owner_hold', return_value=''):
                    self.assertEqual(validation.approved_template(row.path)[1], ut.INSTALLED_NOW)

    def test_a_verdict_on_the_file_holds_the_copy_before_any_release_has_it(self):
        self.sync()
        row = self.valid()
        for key, sha in ((PATH, row.upstream_sha256), ('http/cves/2026/other.yaml', row.upstream_sha256)):
            with self.subTest(key), mock.patch('cveFeed.held_templates.judgments', return_value={key: {'verdict': 'changes', 'why': 'it deletes a user', 'sha256': sha, 'severity': 'high'}}), \
                    mock.patch('cveFeed.held_templates.known_change', return_value=''):
                self.assertIn('it deletes a user', validation.approved_template(row.path)[1])
                with mock.patch.dict('os.environ', {outside_checks.OWNER_FLAG: '1'}):
                    self.assertEqual(validation.approved_template(row.path)[1], '')

    def test_the_fixture_question_does_not_hold_the_file_that_is_tested(self):
        CVEDetection.objects.create(cve_entry=self.good, source='ai', ai_model='m', strategy={'validation': {'remote_determinable': 'yes'}})
        CVEEvidence.objects.create(cve_entry=self.good, sources=[{'source': 'reference', 'url': '', 'text': 'The sign-in page names the version.'}], digest='x')  # what makes it worth asking
        self.sync()
        self.run_validator()
        packet = json.dumps(AIJob.objects.get(kind='template_validation').packet)
        self.assertIn('REQUESTS', packet)
        self.assertNotIn('matchers', packet)
        self.assertNotIn('upstream check', json.dumps([p for p in AIJob.objects.get(kind='template_validation').packet['parts'] if p.get('fence')]))


class FlagTests(SimpleTestCase):
    def test_one_flag_does_not_allow_what_nobody_judged(self):
        text = PLAIN.replace('{{BaseURL}}/', '{{BaseURL}}/api/delete?id=1&x=', 1)
        self.assertIn('/api/delete', text)
        for env, held in (({}, True), ({outside_checks.OWNER_FLAG: '1'}, True), ({outside_checks.OWNER_FLAG: '1', outside_checks.UNJUDGED_FLAG: '1'}, False)):
            with self.subTest(env), mock.patch.dict('os.environ', env):
                self.assertEqual(bool(outside_checks.owner_hold(text=text)), held)
                self.assertTrue(templategen.gate_problem(text, 'CVE-2099-1234'))  # no flag replaces the judgment of the text (cveFeed.request_rule)


class PatienceTests(Base):
    """A draft waits for the AI as long as it takes, and the questions of a day have a limit."""

    def setUp(self):
        super().setUp()
        CVEEvidence.objects.create(cve_entry=self.cve)

    def drafts(self, count, kev=()):
        out = []
        for n in range(count):
            cve = CVEEntry.objects.create(cve_id=f'CVE-2099-70{n:02d}', title='t', original_description='x', cvss=5, affected=[], references=[], published_at=timezone.now(), kev=n in kev)
            CVEEvidence.objects.create(cve_entry=cve)
            out.append(GeneratedTemplate.objects.create(cve_entry=cve, template_id=cve.cve_id.lower(), yaml=PLAIN.replace('CVE-2099-1234', cve.cve_id).replace('cve-2099-1234', cve.cve_id.lower()),
                                                        status='draft'))
        return out

    def days(self, count):
        now = timezone.now()
        for hour in range(0, count * 24, 6):
            self.run_validator(now=now + datetime.timedelta(hours=hour))

    def test_without_an_ai_no_draft_is_lost(self):
        row = self.draft(validation_started_at=None)
        with mock.patch('cveFeed.ai_jobs.ai_on', return_value=False):
            self.days(30)
        row.refresh_from_db()
        self.assertEqual(row.status, 'draft')
        self.assertIn('not turned on', row.validation_reason)
        self.run_validator(now=timezone.now() + datetime.timedelta(days=30, hours=1))
        row.refresh_from_db()
        self.assertEqual((row.status, row.validation_stage), ('draft', 'waiting:fixture'))

    def test_while_the_budget_is_spent_nothing_is_asked_and_nothing_expires(self):
        self.drafts(12)
        with mock.patch('cveFeed.ai_budget.blocked', return_value=(True, 'the monthly limit is reached')):
            self.days(10)
            self.assertFalse(AIJob.objects.exists())
        self.assertEqual(GeneratedTemplate.objects.filter(status='draft', validation_attempts=0).count(), 12)

    def test_a_question_that_is_queued_and_never_taken_loses_no_draft(self):
        """The budget ran out after the question was queued: it is handed out to nobody, lives as long as the draft, and is asked again after that."""
        from cveFeed import ai_jobs
        rows, now = self.drafts(12), timezone.now()
        for hour in range(0, 24 * 20, 6):
            at = now + datetime.timedelta(hours=hour)
            self.run_validator(now=at)
            for job in AIJob.objects.filter(status='queued', created_at__lt=at - ai_jobs.TTL):
                ai_jobs._expire(job, at)
        self.assertGreater(AIJob.objects.count(), 0)
        self.assertEqual(GeneratedTemplate.objects.filter(status='draft', validation_attempts=0).count(), len(rows))

    def test_a_question_nobody_took_is_no_try(self):
        row = self.draft()
        self.run_validator()
        templatevalidate.job_expired(AIJob.objects.get())
        row.refresh_from_db()
        self.assertEqual((row.status, row.validation_attempts, row.validation_stage), ('draft', 0, 'fixture'))

    def test_a_draft_an_earlier_version_let_expire_for_want_of_an_ai_comes_back(self):
        row = self.draft()
        GeneratedTemplate.objects.update(status='expired', validation_reason='expired, not validated: still pending after 7 days (the AI provider is not turned on)')
        with mock.patch('agentapi.sentinel_dispatch.nuclei_validate_ready'), mock.patch.object(templategen, 'skip_draft_reason', return_value=''):
            with mock.patch('cveFeed.ai_jobs.ai_on', return_value=False):
                self.assertEqual(templatevalidate.repair_drafts()['returned'], 0)
            self.assertEqual(templatevalidate.repair_drafts()['returned'], 1)
        row.refresh_from_db()
        self.assertEqual(row.status, 'draft')

    def test_the_time_the_switch_was_off_does_not_count(self):
        row = self.draft(validation_started_at=timezone.now() - datetime.timedelta(days=60), validation_reason=templatevalidate.SWITCHED_OFF)
        self.assertEqual(self.run_validator()['expired'], 0)
        row.refresh_from_db()
        self.assertEqual(row.status, 'draft')

    def test_the_questions_of_a_day_are_limited_and_the_known_exploited_come_first(self):
        rows = self.drafts(20, kev=(17, 18, 19))
        with mock.patch.dict('os.environ', {'CVENGINE_TEMPLATE_VALIDATION_MAX_PER_DAY': '5'}):
            for _ in range(6):
                self.run_validator()
                GeneratedTemplate.objects.update(validation_next_at=None)
            asked = set(AIJob.objects.values_list('context__template', flat=True))
            self.assertLessEqual({rows[n].pk for n in (17, 18, 19)}, asked)
            self.assertEqual(len(asked), 4)  # the last one of the five is kept for another known exploited CVE
            self.assertTrue(GeneratedTemplate.objects.exclude(pk__in=asked).filter(validation_reason__contains='5 AI questions a day').exists())
            AIJob.objects.update(created_at=timezone.now() - datetime.timedelta(hours=25), status='applied')
            GeneratedTemplate.objects.filter(pk__in=asked).update(status='invalid')
            self.run_validator()
            self.assertEqual(AIJob.objects.exclude(context__template__in=asked).count(), 4)  # the next day goes on
        self.assertFalse(GeneratedTemplate.objects.filter(status='expired').exists())

    def test_a_draft_that_passes_costs_two_questions(self):
        row = self.draft()
        self.run_validator()
        self.answer('fixture', FIXTURE_REPLY)
        self.answer('critique', AGREE)
        row.refresh_from_db()
        self.assertEqual((row.status, templatevalidate.asked_today()), ('valid', 2))


class EvidenceTests(Base):
    def reply(self, status=200, chunks=(b'[]',), kind='application/json'):
        out = mock.Mock(status_code=status, headers={'Content-Type': kind})
        out.iter_content = lambda size: iter(chunks)
        return out

    def setUp(self):
        super().setUp()
        mock.patch.stopall()
        self.addCleanup(mock.patch.stopall)
        self.cve.references = [{'url': 'https://www.papercut.com/kb/bulletin'}]
        self.cve.save()

    def test_an_outage_is_not_nothing_published(self):
        for status in (403, 429, 503):
            with self.subTest(status):
                from django.core.cache import cache
                cache.clear()
                self.assertIsNone(check_evidence.gather(self.cve, get=lambda *a, **k: self.reply(status)))
                self.assertFalse(CVEEvidence.objects.exists())
        asked = []
        check_evidence.gather(self.cve, get=lambda *a, **k: asked.append(a) or self.reply())
        self.assertEqual(asked, [])  # and it is not asked again at once
        cache.clear()
        row = check_evidence.gather(self.cve, get=lambda *a, **k: self.reply())
        self.assertEqual(row.sources, [])  # everything answered, and there is nothing

    def test_a_pack_that_misses_a_source_is_read_again_a_day_later(self):
        page = b'<p>An affected release answers GET /version with ExampleApp 1.2.3.</p>' * 10
        now = timezone.now()
        row = check_evidence.gather(self.cve, get=lambda url, **k: self.reply(chunks=(page,), kind='text/html') if 'papercut' in url else self.reply(503), now=now)
        self.assertEqual([s['source'] for s in row.sources], ['reference'])
        self.assertEqual(row.read_at, now - check_evidence.FRESH + datetime.timedelta(days=1))

    def test_a_slow_page_ends_with_the_time_for_the_cve(self):
        def drip():
            for _ in range(200):
                time.sleep(0.02)
                yield b'x'
        reply = self.reply(kind='text/html')
        reply.iter_content = lambda size: drip()
        started, failed = time.monotonic(), []
        with mock.patch.object(check_evidence, 'SECONDS', 0.1):
            check_evidence.read(self.cve, get=lambda *a, **k: reply, failed=failed)
        self.assertLess(time.monotonic() - started, 2)
        self.assertTrue(failed)


class CostTests(SimpleTestCase):
    def test_a_page_of_open_tags_is_read_in_a_moment(self):
        started = time.monotonic()
        check_evidence._without_blocks('<nav' * 200_000 + '<!--' * 100_000)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(check_evidence.plain('<nav>menu</nav><p>The text</p><!-- no --!><SCRIPT >x()</SCRIPT ><p>goes on</p>'), 'The text\ngoes on')

    def test_a_deep_expression_is_refused_and_not_an_error(self):
        text = PLAIN.replace('type: word\n        words: ["ExampleApp 1.2.3"]', 'type: dsl\n        dsl: [\'' + '(' * 3000 + 'status_code == 200' + ')' * 3000 + '\']')
        self.assertIn('dsl', text)
        with self.assertRaises(templatefixture.Unsupported):
            templatefixture.matches_whole(text, {'status': 200, 'headers': {}, 'body': ''})


class SwitchedOnOnceTests(TestCase):
    migration = importlib.import_module('cveFeed.migrations.0224_template_validation_on')

    def value(self):
        return ReviewerSettings.objects.get().template_validation_enabled

    def test_the_setting_is_switched_on_once_and_a_persons_no_stays(self):
        BackgroundCursor.objects.filter(lane=self.migration.DONE).delete()  # an install before the update
        ReviewerSettings.objects.all().delete()
        ReviewerSettings.objects.create(template_validation_enabled=False)
        self.migration.switch_on(apps, None)
        self.assertTrue(self.value())
        ReviewerSettings.objects.update(template_validation_enabled=False)  # a person's choice
        self.migration.switch_on(apps, None)
        self.assertFalse(self.value())
        self.migration.keep_the_choice(apps, None)  # undone, and applied again by the next update
        self.migration.switch_on(apps, None)
        self.assertFalse(self.value())

    def test_an_install_that_applied_it_before_the_mark_keeps_the_choice_too(self):
        BackgroundCursor.objects.filter(lane=self.migration.DONE).delete()
        ReviewerSettings.objects.all().delete()
        ReviewerSettings.objects.create(template_validation_enabled=False)
        self.migration.keep_the_choice(apps, None)
        self.migration.switch_on(apps, None)
        self.assertFalse(self.value())
