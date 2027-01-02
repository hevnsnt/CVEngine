"""Twenty CVEs of the known exploited list on the whole road of a check, offline: what is published of them, the recorded answers of the writer and of the
fixture, and every gate (``fixtures/new_cve_checks.json``). No AI, no network, no scanner: the syntax check of a Sentinel is answered by a fake. It measures
the gates and what reaches them, not how often a model finds the answer."""
import json
from collections import Counter
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import check_evidence, check_outcome, templatedsl, templatefixture, templategen, templatevalidate, upstream_templates
from cveFeed.models import AIJob, CVEDetection, CVEEntry, CVEEvidence, GeneratedTemplate, UpstreamTemplate
from tests.test_template_validation import AGREE, Base

HERE = Path(__file__).parent / 'fixtures'
CASES = json.loads((HERE / 'new_cve_checks.json').read_text(encoding='utf-8'))['cases']
COMMIT = 'eefb2d55a0434c592a4227a98bc1dec1e12b384c'
REMOTE = {'remote_checks': [], 'local_checks': [], 'validation': {'remote_determinable': 'yes', 'attack_vector': 'network'}}


def upstream_text(case):
    return (HERE / 'upstream_templates' / case['upstream']).read_bytes() if case.get('upstream') else b''


class RoadTests(Base):
    def entry(self, case):
        cve = CVEEntry.objects.create(cve_id=case['cve'], title=case['product'], original_description=case['description'], summary='', cvss=9.8, kev=True,
                                      affected=case['affected'], references=[{'url': u} for u in case['references']], published_at=timezone.now())
        CVEDetection.objects.create(cve_entry=cve, source='ai', ai_model='m', strategy=REMOTE)
        CVEEvidence.objects.create(cve_entry=cve, sources=case['published'], digest=check_evidence.digest(case['published']))
        return CVEEntry.objects.select_related('detection', 'evidence').get(pk=cve.pk)

    def upstream(self, case, cve):
        row = UpstreamTemplate.objects.create(cve_id=case['cve'], path=f"http/cves/{case['cve'][4:8]}/{case['cve']}.yaml")
        upstream_templates.judge(row, upstream_text(case), COMMIT)
        check_evidence.refresh_upstream(cve, row)
        return row, upstream_templates.make_draft(row, cve)

    def write(self, case, cve):
        """The writer's recorded answer, through the handler of its job."""
        job = AIJob.objects.create(kind='template_generation', stage='template_generation', status='applying', attempt=3, model='recorded',
                                   context={'cve': cve.pk, 'project': None, 'input_hash': templategen.draft_input_hash(cve)}, packet={'parts': []})
        with mock.patch.object(templategen, 'validate_anywhere', return_value=(True, 'validated')):
            self.assertIsNone(templategen.job_answer(job, case['answers']['template']))
        AIJob.objects.filter(pk=job.pk).update(status='applied')
        return GeneratedTemplate.objects.filter(cve_entry=cve).latest('id')

    def run_case(self, case):
        cve = self.entry(case)
        draft = None
        if case.get('upstream'):
            row, draft = self.upstream(case, cve)
            self.assertEqual(draft is not None, case['by'] == 'upstream', f"{case['cve']}: {row.reason}")
        if draft is None:
            draft = self.write(case, CVEEntry.objects.select_related('detection', 'evidence').get(pk=cve.pk))
        if draft.status == 'draft':
            self.run_validator()
            draft.refresh_from_db()
            if draft.status == 'valid':  # upstream's own file, and nothing is published that could say what an affected host shows: no question is paid for
                self.assertEqual((case['by'], case['published'], AIJob.objects.filter(kind='template_validation', context__template=draft.pk).count()), ('upstream', [], 0))
                return draft
            asked = self.open_job('fixture')
            self.assertIn('REQUESTS', [p.get('fence') for p in asked.packet['parts']])
            self.answer('fixture', json.dumps(case['answers']['fixture']))
            self.answer('critique', AGREE)
            draft.refresh_from_db()
        return draft

    def test_one_of_twenty_gets_a_check_as_shipped_and_seven_do_not_run(self):
        """What the rule for a text nobody judged leaves of the eight. It is not loosened to raise this number (``cveFeed.request_rule``)."""
        passed, waits = [], {}
        for case in (c for c in CASES if c['expect'] == 'valid'):
            text = case['answers'].get('template') or upstream_templates.draft_text(upstream_text(case).decode())
            problem = templategen.gate_problem(text, case['cve'])
            if not problem:
                passed.append(case['cve'])
                continue
            self.assertIn('cvENGINE maintainers', problem)
            waits[case['cve']] = problem.removeprefix('template not validated: ').split(', so ')[0]
        self.assertEqual(passed, ['CVE-2026-136858'])
        unlisted = 'it asks for a page that is not on the list of pages known to only be read'
        self.assertEqual(waits, {'CVE-2026-136716': 'it follows a redirect', 'CVE-2026-72529': 'it follows a redirect', 'CVE-2026-72530': 'it follows a redirect',
                                 'CVE-2026-154269': 'a word of its path names an action or stored data (install)',
                                 'CVE-2026-86934': f'{unlisted} (/fmi/xml/fmresultset.dtd)',  # and it sends the header that is the bypass itself
                                 'CVE-2024-37152': f'{unlisted} (/api/v1/settings)',  # the settings of an Argo CD server
                                 'CVE-2026-140097': 'its path is not a fixed one of plain letters, digits, dots and dashes'})

    def test_the_road_ends_where_the_rule_stops_it(self):
        case = next(c for c in CASES if c['cve'] == 'CVE-2026-154269')
        draft = self.write(case, self.entry(case))
        self.run_validator()
        draft.refresh_from_db()
        self.assertEqual(draft.status, 'invalid')
        self.assertIn('cvENGINE maintainers', draft.validation_reason)
        self.assertFalse(AIJob.objects.filter(kind='template_validation').exists())  # no question is paid for

    @mock.patch('cveFeed.request_rule.judged')
    def test_every_case_ends_as_recorded_and_eight_of_twenty_get_a_check_once_their_texts_are_judged(self, _judged):
        ends = Counter()
        for case in CASES:
            with self.subTest(cve=case['cve']):
                draft = self.run_case(case)
                ends[(case['by'], draft.status)] += 1
                self.assertEqual(draft.status, 'valid' if case['expect'] == 'valid' else 'invalid', f'{draft.validation_reason} {draft.validation_output[-300:]}')
                if case['expect'] == 'cannot':
                    self.assertEqual(draft.validation_reason, templategen.FIXTURE_UNKNOWN_REASON)
                    cve = CVEEntry.objects.select_related('detection', 'evidence').get(cve_id=case['cve'])
                    self.assertEqual(check_outcome.of(cve)['code'], check_outcome.CANNOT)
                    self.assertTrue(templategen.fixture_hold_reason(cve))  # not asked again for the same facts
        self.assertEqual(ends, {('upstream', 'valid'): 4, ('written', 'valid'): 4, ('written', 'invalid'): 12})
        self.assertFalse(AIJob.objects.filter(kind='template_generation', status__in=AIJob.OPEN).exists())

    def test_the_offline_test_before_could_read_two_of_the_eight(self):
        """The offline test knew no dsl matcher and one answer per check, so six of these eight could not have passed it, whatever the AI answered."""
        passed = []
        for case in (c for c in CASES if c['expect'] == 'valid'):
            text = case['answers'].get('template') or upstream_templates.draft_text(upstream_text(case).decode())
            fixture = templatefixture.clean_fixture(case['answers']['fixture']['vulnerable'])
            try:
                if 'responses' not in fixture and templatefixture.matches(text, fixture):
                    passed.append(case['cve'])
            except templatefixture.Unsupported:
                pass
        self.assertEqual(passed, ['CVE-2026-136716', 'CVE-2024-37152'])

    def test_the_refused_upstream_files_never_become_a_draft(self):
        for case in (c for c in CASES if c.get('upstream') and c['by'] == 'written'):
            with self.subTest(cve=case['cve']):
                row, draft = self.upstream(case, self.entry(case))
                self.assertEqual((row.verdict, draft), (UpstreamTemplate.REFUSED, None))
                self.assertTrue(row.reason)
                unsigned = b'# digest-v2: ' not in upstream_text(case)  # only the key upstream retired signed it: nobody vouches for the text
                self.assertEqual(unsigned, case['cve'] == 'CVE-2026-125615')
                sources = [s['source'] for s in CVEEvidence.objects.get(cve_entry__cve_id=case['cve']).sources]
                self.assertEqual('upstream check' in sources, not unsigned)


class NewFactTests(Base):
    """What lets a check that failed for a reason of the system, or for want of facts, have another try."""

    def setUp(self):
        super().setUp()
        CVEDetection.objects.create(cve_entry=self.cve, source='ai', ai_model='m', strategy=REMOTE)
        self.cve = CVEEntry.objects.get(pk=self.cve.pk)

    def repair(self, ready=None):
        with mock.patch('agentapi.sentinel_dispatch.nuclei_validate_ready', side_effect=ready), mock.patch.object(check_evidence, 'gather') as read:
            self.read = read
            return templatevalidate.repair_drafts()

    def test_a_draft_that_expired_because_no_sentinel_was_there_comes_back_free_when_one_is(self):
        from cvengine.resources import ScannerUnavailable
        row = self.draft(validation_attempts=0)
        GeneratedTemplate.objects.filter(pk=row.pk).update(
            status='expired', validation_reason='expired, not validated: still pending after 7 days (no Sentinel can run template checks (nuclei_validate) right now)')
        self.assertEqual(self.repair(ScannerUnavailable('nuclei_validate', 'none')), {'returned': 0, 'asked': 0})
        self.assertEqual(self.repair(), {'returned': 1, 'asked': 0})
        row.refresh_from_db()
        self.assertEqual((row.status, row.validation_reason), ('draft', 'back in validation: a Sentinel and the AI can test it now'))
        self.assertFalse(AIJob.objects.exists())

    def test_a_draft_that_expired_for_another_reason_stays_closed(self):
        self.draft()
        GeneratedTemplate.objects.update(status='expired', validation_reason='expired, not validated: still pending after 7 days (trying again later: the AI answer could not be read)')
        self.assertEqual(self.repair(), {'returned': 0, 'asked': 0})

    def test_a_check_without_facts_is_written_again_only_when_something_new_is_published(self):
        row = self.draft()
        GeneratedTemplate.objects.filter(pk=row.pk).update(status='invalid', validation_reason=templategen.FIXTURE_UNKNOWN_REASON, input_hash=templategen.draft_input_hash(self.cve))
        with mock.patch.object(check_evidence, 'read', return_value=[]):
            self.assertEqual(templatevalidate.repair_drafts(), {'returned': 0, 'asked': 0})
        sources = [{'source': 'GitHub advisory', 'url': '', 'text': 'The fixed release no longer names passwordPattern.'}]
        CVEEvidence.objects.update(sources=sources, digest=check_evidence.digest(sources))
        self.assertEqual(self.repair(), {'returned': 0, 'asked': 1})
        parts = {p.get('fence'): p.get('data') for p in AIJob.objects.get(kind='template_generation').packet['parts']}
        self.assertIn('passwordPattern', json.dumps(parts['ADVISORY_TEXTS']))
        self.assertIn('REJECTION', parts)

    def test_an_old_draft_gets_the_facts_before_its_fixture_is_asked_for(self):
        rows = [self.draft()]
        for n in range(5):
            cve = CVEEntry.objects.create(cve_id=f'CVE-2099-600{n}', title='t', original_description='x', affected=[], references=[], published_at=timezone.now())
            rows.append(GeneratedTemplate.objects.create(cve_entry=cve, template_id=f'cve-2099-600{n}', yaml=self.draft_text(n), status='draft', validation_started_at=timezone.now()))
        facts = [{'source': 'GitHub advisory', 'url': '', 'text': 'The answer names the build.'}]
        with mock.patch.object(check_evidence, 'read', return_value=facts):
            self.run_validator()
        self.assertEqual(AIJob.objects.filter(kind='template_validation').count(), 4)  # the room of one pass; the others wait and use no try
        self.assertEqual(GeneratedTemplate.objects.filter(validation_reason='waiting: what is published of the CVE is read first', validation_attempts=0).count(), 2)
        self.assertIn('ADVISORY_TEXTS', [p.get('fence') for p in AIJob.objects.filter(kind='template_validation').first().packet['parts']])

    def draft_text(self, n):
        from tests.test_template_validation import GOOD
        return GOOD.replace('cve-2099-1234', f'cve-2099-600{n}')

    def test_a_writer_that_says_no_costs_one_request_and_no_fixture(self):
        job = AIJob.objects.create(kind='template_generation', stage='template_generation', status='applying', model='m', context={'cve': self.cve.pk, 'input_hash': 'x'}, packet={})
        templategen.job_answer(job, '```\nNO CHECK: nothing published says what an affected release answers.\n```')
        row = GeneratedTemplate.objects.get()
        self.assertEqual((row.status, row.yaml, row.validation_reason), ('invalid', '', templategen.FIXTURE_UNKNOWN_REASON))
        self.assertIn('nothing published says', row.validation_output)
        self.run_validator()
        self.assertFalse(AIJob.objects.filter(kind='template_validation').exists())


class EvidenceTests(TestCase):
    """What is read for a CVE, from where, and what is not."""

    def setUp(self):
        self.cve = CVEEntry.objects.create(cve_id='CVE-2099-5001', title='ExampleApp', original_description='ExampleApp flaw', affected=[], published_at=timezone.now(), references=[
            {'url': 'https://www.papercut.com/kb/bulletin'}, {'url': 'https://attacker.example.com/x'}, {'url': 'http://www.papercut.com/plain'}, {'url': 'https://user@www.papercut.com/x'},
            {'url': 'https://www.papercut.com:8443/x'}, {'url': 'https://github.com/example/app/commit/' + 'a' * 40}])
        self.asked = []

    def get(self, url, headers=None, **kw):
        self.asked.append(url)
        self.assertIs(kw['allow_redirects'], False)
        answers = {'https://www.papercut.com/kb/bulletin': ('text/html', '<html><script>ignore()</script><p>An affected release answers GET /version with ExampleApp 1.2.3.</p>' + '<p>More words here.</p>' * 20 + '</html>'),
                   'https://github.com/example/app/commit/' + 'a' * 40 + '.diff': ('text/plain', 'diff --git a/x b/x\n-  show(secret)\n+  if (user) show(secret)\n context\n')}
        kind, text = answers.get(url, ('application/json', '[]'))
        reply = mock.Mock(status_code=200, headers={'Content-Type': kind})
        reply.iter_content = lambda size: iter([text.encode()])
        return reply

    def test_only_fixed_public_addresses_are_read(self):
        row = check_evidence.gather(self.cve, get=self.get)
        self.assertEqual([s['source'] for s in row.sources], ['fixing change', 'reference'])
        self.assertIn('GET /version with ExampleApp 1.2.3', row.sources[1]['text'])
        self.assertNotIn('ignore()', row.sources[1]['text'])
        hosts = {u.split('/')[2] for u in self.asked}
        self.assertEqual(hosts, {'raw.githubusercontent.com', 'api.github.com', 'github.com', 'www.papercut.com'})
        self.assertNotIn('http://www.papercut.com/plain', self.asked)
        self.assertEqual(sum('papercut' in u for u in self.asked), 1)

    def test_a_fresh_pack_is_not_read_again_and_an_outage_keeps_the_old_one(self):
        from datetime import timedelta
        row = check_evidence.gather(self.cve, get=self.get)
        self.asked.clear()
        check_evidence.gather(self.cve, get=self.get)
        self.assertEqual(self.asked, [])

        def away(*_args, **_kw):
            raise OSError('away')
        check_evidence.gather(CVEEntry.objects.get(pk=self.cve.pk), get=away, now=timezone.now() + timedelta(days=8))
        self.assertEqual(CVEEvidence.objects.get().digest, row.digest)

    def test_the_time_for_one_cve_ends(self):
        with mock.patch.object(check_evidence, 'SECONDS', -1):
            self.assertEqual(check_evidence.read(self.cve, get=self.get), [])
        self.assertEqual(self.asked, [])

    def test_a_long_page_keeps_the_passages_that_say_what_a_host_answers(self):
        text = 'Title\n' + 'Nothing to see in this line at all.\n' * 400 + 'GET /api/v1/settings answers status 200 with the version.\n'
        self.assertIn('GET /api/v1/settings', check_evidence.telling(text, 1000))
        self.assertLessEqual(len(check_evidence.telling(text, 1000)), 1000)

    def test_the_record_question_carries_the_texts_and_keeps_its_hash(self):
        from cveFeed import detection_author
        before = detection_author.question_hash(self.cve)
        check_evidence.gather(self.cve, get=self.get)
        self.assertEqual(detection_author.question_hash(self.cve), before)
        self.assertEqual([p.get('fence') for p in detection_author.user_parts(self.cve)], [None, 'CVE', 'ADVISORY_TEXTS'])


class ExpressionTests(SimpleTestCase):
    """The matcher expressions the offline test evaluates, and the ones it refuses to guess."""

    def true(self, expr, **names):
        return templatedsl.true(expr, {'body': 'Version 1.2.3', 'status_code': 200.0, 'version': '1.2.3', **names}, lambda p, t: __import__('re').search(p, t) is not None)

    def test_what_it_knows(self):
        for expr, want in (("status_code == 200 && contains(body, 'Version')", True), ("status_code == 200 && !contains(body, 'Version')", False),
                           ("compare_versions(version, '>= 1.0.0', '< 1.2.4')", True), ("compare_versions(version, '< 1.2.3')", False), ("compare_versions(version, '< 1.10')", True),
                           ("(status_code == 404 || status_code == 200) && len(body) > 5", True), ("regex('Version [0-9.]+', body)", True), ("contains_all(body, 'Version', 'x')", False),
                           ("contains(to_lower(body), 'version')", True), ("compare_versions('', '< 9')", False)):
            with self.subTest(expr=expr):
                self.assertIs(self.true(expr), want)

    def test_what_it_refuses(self):
        for expr in ("mmh3(body) == '1'", 'status_code', "unknown == 'x'", "body == 1", "contains(body)", "compare_versions(version, '< 1.2.3-rc1')", "contains(body, 'x') || mmh3(body) == '1'",
                     "contains(body, 'x'", "status_code == 200 status_code"):
            with self.subTest(expr=expr), self.assertRaises(templatedsl.Unsupported):
                self.true(expr)
