"""A check that passed every gate earlier and is stopped by the rule now covers no CVE (``validation.waits_for``): the CVE page, the decision, the finding, the API
and MCP say that it is waiting, why, and who can allow it, and no model is asked for another one."""
import json
import tempfile
from pathlib import Path
from unittest import mock

from django.contrib.auth import get_user_model
from django.utils import timezone

from agentapi import agent_tasks, generated_templates, services
from agentapi.services import Ctx
from cveFeed import check_outcome, cve_decision, cve_explorer, detection, outside_checks, proof, request_rule, template_review, templategen, templatevalidate, upstream_templates, validation
from cveFeed.models import CVEDetection, CVEEntry, GeneratedTemplate, UpstreamTemplate
from tests.test_cve_decision import DecisionBase
from tests.test_template_validation import GOOD

WAITING_TEXT = GOOD.replace('{{BaseURL}}/version', '{{BaseURL}}/version?x=1').replace('cve-2099-1234', 'cve-2099-7001')
MAINTAINERS = 'only the cvENGINE maintainers can allow this exact text, in a release'


class WaitingCheckTests(DecisionBase):
    def setUp(self):
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        patched = mock.patch.object(templategen, 'GENERATED_DIR', folder.name)
        patched.start()
        self.addCleanup(patched.stop)
        self.addCleanup(templategen.invalidate_template_index)
        self.sub = self.host('runs.example.com', '1.18.0', '192.0.2.10')
        self.cve = self.new(7001, kev=True)
        self.check = self.approved(WAITING_TEXT)

    def approved(self, text):
        path = Path(templategen.GENERATED_DIR) / 'cve-2099-7001.yaml'
        path.write_text(text, encoding='utf-8')
        row = GeneratedTemplate.objects.create(cve_entry=self.cve, template_id='cve-2099-7001', yaml=text, path=str(path), status='valid', validation_reason='',
                                               positive_fixture_verified_at=timezone.now(), positive_fixture_source='x')
        templategen.invalidate_template_index()
        return row

    def allowed(self):
        return mock.patch.object(request_rule, '_entries', return_value={request_rule.digest(WAITING_TEXT): {'by': 'person', 'why': 'read'}})

    def test_the_cve_page(self):
        found = cve_explorer.coverage(self.cve, 1)
        self.assertEqual(found['state'], 'waiting')
        self.assertIn('is waiting: its path carries a query', found['why'])
        self.assertIn(MAINTAINERS, found['why'])
        self.assertNotIn('An approved check covers', str(found))
        self.assertEqual(found['drafted']['status'], 'waiting')
        self.assertIn(MAINTAINERS, found['drafted']['reason'])
        with self.allowed():  # a release that carries the judgment: the same row covers the CVE again
            found = cve_explorer.coverage(self.cve, 1)
        self.assertEqual((found['state'], found['drafted']['status']), ('check', 'valid'))

    def test_the_decision_and_the_finding(self):
        match = self.match(self.sub, cve=self.cve)
        outcome = check_outcome.of(self.cve)
        self.assertEqual(outcome['code'], check_outcome.STOPPED)
        self.assertIn(MAINTAINERS, outcome['text'])
        state = proof.decide(match, None, validation.resolve_template(self.cve.cve_id))
        self.assertIn('is waiting', state['summary'])
        self.assertNotIn('on a Sentinel', str(state['check']))
        self.host('hidden.example.com', '', '192.0.2.11')
        cve_decision.arrived([self.cve.pk])
        found = cve_decision.evaluate(self.cve, self.project.pk)
        step = next(s for s in found['steps'] if s['step'] == 'c')
        self.assertEqual(step['answer'], 'no')
        self.assertIn('is waiting', step['text'])
        self.assertNotIn(found['outcome'], (cve_decision.INSTALLED_CHECK, cve_decision.CHECK_WRITING))

    def record(self, *template_ids):
        """The CVE's stored detection record, written by the rules while the checks named here covered it."""
        CVEDetection.objects.filter(cve_entry=self.cve).delete()
        strategy = detection.finalize(detection.rules_strategy(self.cve, list(template_ids)), self.cve.cvss_vector)
        CVEDetection.objects.create(cve_entry=self.cve, source='rules', strategy=strategy, rules_at=timezone.now(), schema_version=detection.SCHEMA_VERSION)
        self.assertIn('the nuclei template', json.dumps(strategy))
        return CVEEntry.objects.select_related('detection').get(pk=self.cve.pk)

    def test_the_stored_detection_record_does_not_offer_it(self):
        ctx = Ctx(user=get_user_model().objects.create_superuser('reader', 'reader@example.com', 'x'), token=None)
        match, cve = self.match(self.sub, cve=self.cve), self.record('cve-2099-7001')

        def shown():
            return [services.get_cve(ctx, cve.cve_id)['detection'], services.get_cve_detection(ctx, cve.cve_id),
                    services.finding_detail(ctx, self.project.slug, 'match', match.pk)['cve']['detection'], {'strategy': agent_tasks.strategy_of(cve)}]
        for found in shown():
            self.assertNotRegex(json.dumps(found['strategy']), r'(?i)nuclei|validate now')
            self.assertTrue(found['strategy']['remote_checks'])  # the version check stays
        self.assertIn('cve-2099-7001', shown()[1]['note'])
        with self.allowed():  # a release that carries the judgment: the record offers it again, nothing had to be rewritten
            for found in shown():
                self.assertIn('nuclei_template', [c['kind'] for c in found['strategy']['remote_checks']])
                self.assertIn('Run Validate now: the nuclei template for this CVE checks it from outside.', found['strategy']['confirm_steps'])
                self.assertNotIn('note', found)

    def test_the_record_names_a_template_that_is_not_installed(self):
        cve = self.record('CVE-2099-7001-gone')
        found = services._detection(cve)
        self.assertNotRegex(json.dumps(found['strategy']), r'(?i)nuclei|validate now')
        self.assertIn('CVE-2099-7001-gone', found['note'])

    def test_one_of_two_checks_still_runs(self):
        cve = self.record('cve-2099-7001', 'CVE-2099-7001-gone')
        with self.allowed():
            found = services._detection(cve)
        self.assertEqual([c['params']['template_id'] for c in found['strategy']['remote_checks'] if c['kind'] == 'nuclei_template'], ['cve-2099-7001'])
        self.assertIn('Run Validate now: the nuclei template for this CVE checks it from outside.', found['strategy']['confirm_steps'])

    def test_no_model_is_asked_for_another_one(self):
        with mock.patch.object(templategen, 'generate_template') as asked, mock.patch.object(templategen, 'undecided_reason', return_value=''), \
                mock.patch.object(templategen, 'banner_only_reason', return_value=''), mock.patch.object(templategen, 'not_remote_reason', return_value=''):
            out = templategen.run_cve_tests(self.cve, ['runs.example.com'], ai=True, project=self.project.pk)
        self.assertEqual((out['source'], out['outcome']['code']), ('none', check_outcome.STOPPED))
        asked.assert_not_called()

    def test_the_api_mcp_and_the_numbers(self):
        ctx = Ctx(user=get_user_model().objects.create_superuser('reader', 'reader@example.com', 'x'), token=None)
        row = generated_templates.list_generated_templates(ctx, {})['results'][0]
        self.assertEqual((row['status'], row['may_run']), ('valid', False))
        self.assertIn(MAINTAINERS, row['waits_for'])
        self.assertIn('is waiting', ' '.join(template_review.report(self.check, template_review.recorded_matches(self.check))['findings']))
        self.assertEqual(templatevalidate.summary()['waiting'], 1)
        self.check.delete()
        self.approved(WAITING_TEXT.replace('?x=1', ''))
        row = generated_templates.list_generated_templates(ctx, {})['results'][0]
        self.assertEqual((row['may_run'], row['waits_for']), (True, ''))
        self.assertEqual(templatevalidate.summary()['waiting'], 0)

    def test_may_run_is_false_for_a_check_no_host_gets(self):
        """``waits_for`` knows the holds and the rule. A file that is gone or edited, a fixture nobody reviewed and a text the gate refuses today stop a check too."""
        ctx = Ctx(user=get_user_model().objects.create_superuser('reader', 'reader@example.com', 'x'), token=None)

        def row():
            return generated_templates.list_generated_templates(ctx, {})['results'][0]
        self.check.delete()
        check = self.approved(WAITING_TEXT.replace('?x=1', ''))
        path = Path(check.path)
        self.assertTrue(row()['may_run'])
        path.write_text(check.yaml + '# edited\n', encoding='utf-8')
        self.assertEqual((row()['status'], row()['may_run']), ('valid', False))
        self.assertIn('unchanged', row()['waits_for'])
        path.unlink()
        self.assertFalse(row()['may_run'])
        path.write_text(check.yaml, encoding='utf-8')
        GeneratedTemplate.objects.filter(pk=check.pk).update(positive_fixture_source='')
        self.assertFalse(row()['may_run'])

    def test_a_reason_stored_by_1562_is_shown_in_todays_words(self):
        ctx = Ctx(user=get_user_model().objects.create_superuser('reader', 'reader@example.com', 'x'), token=None)
        old = 'template not validated: its path carries a query, so it waits until a person or a fixed reading has judged this exact text'
        GeneratedTemplate.objects.filter(pk=self.check.pk).update(status='invalid', validation_reason=old, validated_at=timezone.now())
        shown = [generated_templates.list_generated_templates(ctx, {})['results'][0]['validation_reason'], cve_explorer.coverage(self.cve, 1)['drafted']['reason'],
                 str(templatevalidate.summary()['reasons']), templategen.repair_hint(old),
                 upstream_templates.words(UpstreamTemplate(cve_id=self.cve.cve_id, path='http/cves/2099/CVE-2099-7001.yaml', verdict=UpstreamTemplate.PASSES,
                                                           draft=GeneratedTemplate.objects.get(pk=self.check.pk)))]
        for text in shown:
            self.assertNotIn('a person or a fixed reading', text)
        self.assertIn(MAINTAINERS, shown[0])
        self.assertIn(MAINTAINERS, shown[1])
        self.assertIn('known to be read', shown[3])

    def test_no_text_promises_a_judgment_the_server_has_no_way_to_give(self):
        for text in (request_rule.WAITS, *(row['why'] for row in outside_checks.bank().values())):
            self.assertNotRegex(text, r'waits until|no person has judged|a person judges')
        root = Path(__file__).resolve().parents[2]
        for name in ('CHANGELOG.md', 'docs/AI-REVIEWER.md', 'docs/CHECK-BANK.md', 'docs/PIPELINE.md', 'docs/UPGRADE.md'):
            text = (root / name).read_text(encoding='utf-8')
            if name == 'CHANGELOG.md':
                text = text.split('\n## ')[1]  # the version in work: what was published stays as it was published
            self.assertNotRegex(text, r'waits? until a person,? or a fixed reading|until a person or a fixed reading', name)
