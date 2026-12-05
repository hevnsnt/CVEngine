"""The AI cost cuts of the gpt-6 change: reasoning switched off where the answer is a choice from a list, the informational template rule,
one answer per asset evidence across a project's hosts, the Flex tier on background stages, the ledger's reasoning tokens, finding kind and
tier, and the offline comparison command (cveFeed.ai_compare). The container half is in reviewer/tests/test_llm.py."""
import json
import os
import stat
import tempfile
from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import ai_compare, ai_jobs, triage
from cveFeed.models import AIUsage, Triage, TriageVerdict
from cvengine import ai_profiles
from dashboard.models import AIProviderSettings
from startScan.models import Subdomain, Vulnerability
from tests import ai_queue
from tests.test_triage import TriageDbBase, model_reply


class OffEffortTests(SimpleTestCase):
    def test_the_off_value_of_each_openai_family(self):
        for model, off in (('gpt-6-luna', 'none'), ('gpt-6', 'none'), ('gpt-5.4-nano', 'none'), ('gpt-5.4-mini', 'none'), ('gpt-5.1', 'none'),
                           ('gpt-5-mini', 'minimal'), ('gpt-5', 'minimal'), ('gpt-5-nano-2025-08-07', 'minimal'), ('openai/gpt-6-luna', 'none'),
                           ('o3', None), ('o4-mini', None), ('gpt-4.1', None)):
            self.assertEqual(ai_profiles.openai_off_effort(model), off, model)
        self.assertEqual(ai_profiles.reasoning_mechanism('openai', 'gpt-6-luna'), 'effort')
        self.assertEqual(ai_profiles.thinking_reserve('openai', 'gpt-6-luna', 'off'), 0)

    def test_a_measured_model_has_its_own_stage_levels(self):
        with mock.patch.dict(os.environ, {k: v for k, v in os.environ.items() if k != 'CVENGINE_AI_STAGE_REASONING'}, clear=True):
            self.assertEqual(ai_profiles.stage_reasoning('finding_triage', 'gpt-6-luna'), 'low')
            self.assertEqual(ai_profiles.stage_reasoning('finding_triage', 'gpt-6-luna-2026-09-22'), 'low')
            self.assertEqual(ai_profiles.stage_reasoning('finding_triage', 'gpt-5-mini'), ai_profiles.STAGE_REASONING['finding_triage'])
            self.assertEqual(ai_profiles.stage_reasoning('validation_plan', 'gpt-6-luna'), ai_profiles.STAGE_REASONING['validation_plan'])
            self.assertEqual(ai_profiles.stage_reasoning('finding_triage'), ai_profiles.STAGE_REASONING['finding_triage'])
        with mock.patch.dict(os.environ, {'CVENGINE_AI_STAGE_REASONING': 'off'}):
            self.assertIsNone(ai_profiles.stage_reasoning('finding_triage', 'gpt-6-luna'))

    def test_the_container_copy_agrees(self):
        ai_queue.container()
        from cvengine_reviewer import profiles
        for model in ('gpt-6-luna', 'gpt-5.4-nano', 'gpt-5-mini', 'gpt-5', 'o3', 'gpt-4.1', 'gpt-6-luna-2026-09-22'):
            self.assertEqual(profiles.openai_off_effort(model), ai_profiles.openai_off_effort(model), model)
            for level in ai_profiles.REASONING_LEVELS:
                self.assertEqual(profiles.reasoning_plan('openai', model, level)[0], ai_profiles.reasoning_plan('openai', model, level)[0], (model, level))


@mock.patch('cveFeed.activity.log', return_value=None)
class InfoTemplateRuleTests(TriageDbBase):
    def finding(self, severity=0, name='TLS Version - Detect', template='tls-version', host='www.tr.test', **kw):
        sub = Subdomain.objects.create(name=host, target_domain=self.domain)
        return Vulnerability.objects.create(target_domain=self.domain, subdomain=sub, source='nuclei', name=name, severity=severity, template_id=template,
                                            matcher_name='tls12', http_url=f'https://{host}/', discovered_date=timezone.now(), **kw)

    def run_one(self, v, text=None):
        p = self.provider(text or model_reply('needs_validation', 'Cannot tell.'))
        stats = self.run_all(matches=triage.vulnerabilities(Vulnerability.objects.filter(pk=v.pk)), provider=p)
        return stats, p, Triage.objects.get(vulnerability=v)

    def test_an_informational_template_is_decided_by_rule_without_a_question(self, _log):
        stats, p, row = self.run_one(self.finding())
        self.assertEqual((stats['asked'], p.complete.call_count), (0, 0))
        self.assertEqual((row.status, row.classification), ('triaged', 'likely'))
        self.assertEqual(TriageVerdict.objects.get(pk=row.verdict_id).model, 'deterministic-policy')
        self.assertEqual(row.reason, triage.INFO_TEMPLATE_REASON)

    def test_a_rated_finding_still_asks_and_so_does_the_old_behavior_when_switched_off(self, _log):
        stats, p, _ = self.run_one(self.finding(severity=1, host='a.tr.test'))
        self.assertEqual(p.complete.call_count, 1)
        with mock.patch.dict(os.environ, {'CVENGINE_TRIAGE_INFO_RULE': 'off'}):
            stats, p, _ = self.run_one(self.finding(host='b.tr.test', name='Other detect', template='other-detect'))
        self.assertEqual(p.complete.call_count, 1)

    def test_an_informational_finding_that_names_a_cve_still_asks(self, _log):
        v = self.finding(host='c.tr.test', name='Some CVE check', template='cve-check')
        with mock.patch.object(triage, 'info_template', wraps=triage.info_template) as rule:
            d = triage.describe(triage.vulnerabilities(Vulnerability.objects.filter(pk=v.pk))[0])
            d['payload']['cve_ids'] = ['CVE-2099-1']
            self.assertFalse(rule(d))


@mock.patch('cveFeed.activity.log', return_value=None)
class SiblingAnswerTests(TriageDbBase):
    """A scanner finding's signature carries what its prompt showed (a path, a snippet), so the same finding on two hosts of a project with
    another path asked two questions. A non-closing answer now carries to the other host with the same asset evidence; a closing one is still
    reached on each host's own evidence."""

    def finding(self, host, path):
        sub = Subdomain.objects.create(name=host, target_domain=self.domain)
        return Vulnerability.objects.create(target_domain=self.domain, subdomain=sub, source='bbot', name='Heuristic thing', severity=1,
                                            template_id='heuristic', http_url=f'https://{host}{path}', discovered_date=timezone.now())

    def ask(self, v, said):
        p = self.provider(model_reply(said, 'Judged.'))
        self.run_all(matches=triage.vulnerabilities(Vulnerability.objects.filter(pk=v.pk)), provider=p)
        return p, Triage.objects.get(vulnerability=v)

    def test_a_non_closing_answer_is_shared_with_the_same_evidence_on_another_host(self, _log):
        first, row_one = self.ask(self.finding('a.tr.test', '/one'), 'likely')
        self.assertEqual(first.complete.call_count, 1)
        second, row_two = self.ask(self.finding('b.tr.test', '/two'), 'needs_validation')
        self.assertNotEqual(row_one.signature, row_two.signature)  # what the prompt showed differs ...
        self.assertEqual(row_one.evidence_key, row_two.evidence_key)  # ... the asset evidence does not
        self.assertEqual(second.complete.call_count, 0)
        self.assertEqual((row_two.classification, row_two.verdict_id), ('likely', row_one.verdict_id))

    def test_a_closing_answer_is_never_shared_and_the_switch_turns_sharing_off(self, _log):
        self.ask(self.finding('a.tr.test', '/one'), 'likely_false_positive')
        second, _ = self.ask(self.finding('b.tr.test', '/two'), 'likely')
        self.assertEqual(second.complete.call_count, 1)
        with mock.patch.dict(os.environ, {'CVENGINE_TRIAGE_SHARE_SIBLINGS': 'off'}):
            third, _ = self.ask(self.finding('c.tr.test', '/three'), 'likely')
        self.assertEqual(third.complete.call_count, 1)

    def test_another_project_never_takes_the_answer(self, _log):
        from dashboard.models import Org, Project
        from targetApp.models import Domain
        self.ask(self.finding('a.tr.test', '/one'), 'likely')
        org = Org.objects.create(name='O2', slug='o2')
        other = Project.objects.create(name='P2', slug='p2', insert_date=timezone.now(), org=org)
        self.domain = Domain.objects.create(name='other.test', project=other, insert_date=timezone.now())
        second, _ = self.ask(self.finding('b.other.test', '/two'), 'likely')
        self.assertEqual(second.complete.call_count, 1)


class FlexAndLedgerTests(TestCase):
    def job(self, stage, kind='triage', **context):
        return ai_jobs.enqueue(kind, stage, system='s', parts=[{'text': 't'}], context=context, dedupe=f'flex:{stage}')

    def test_background_stages_ask_for_flex_and_the_switch_turns_it_off(self):
        row = AIProviderSettings(provider='openai', model='gpt-6-luna', enabled=True)
        self.assertEqual(ai_jobs._for_container(self.job('finding_triage'), row)['options']['service_tier'], 'flex')
        self.assertNotIn('service_tier', ai_jobs._for_container(self.job('nuclei_targeting', 'nuclei_targeting'), row)['options'])
        with mock.patch.dict(os.environ, {'CVENGINE_AI_FLEX': 'off'}):
            self.assertNotIn('service_tier', ai_jobs._for_container(self.job('validation_plan', 'validation_plan'), row)['options'])

    def test_the_job_names_the_measured_level_of_the_model_it_runs_on(self):
        with mock.patch.dict(os.environ, {k: v for k, v in os.environ.items() if k not in ('CVENGINE_AI_STAGE_REASONING', 'CVENGINE_AI_REASONING')}, clear=True):
            luna = AIProviderSettings(provider='openai', model='gpt-5.4-mini', bulk_model='gpt-6-luna', enabled=True)  # triage runs on the bulk model
            mini = AIProviderSettings(provider='openai', model='gpt-5.4-mini', bulk_model='gpt-5-mini', enabled=True)
            self.assertEqual(ai_jobs._for_container(self.job('finding_triage'), luna)['options']['stage_reasoning'], 'low')
            self.assertEqual(ai_jobs._for_container(self.job('finding_triage'), mini)['options']['stage_reasoning'], 'medium')

    def test_the_ledger_keeps_reasoning_tokens_finding_kind_and_tier(self):
        job = self.job('finding_triage', finding_kind='cve_match')
        ai_jobs._record_calls(job, 'openai', [{'status': 'succeeded', 'model': 'gpt-6-luna', 'input_tokens': 10, 'output_tokens': 5, 'reasoning_tokens': 0,
                                               'service_tier': 'flex', 'duration_ms': 5}, {'status': 'succeeded', 'model': 'gpt-6-luna', 'service_tier': 'Bad Tier'}],
                              timezone.now())
        rows = list(AIUsage.objects.order_by('id').values_list('reasoning_tokens', 'finding_kind', 'service_tier'))
        self.assertEqual(rows, [(0, 'cve_match', 'flex'), (None, 'cve_match', '')])


class CompareToolTests(SimpleTestCase):
    def packet(self, stage, pid, **kw):
        base = {'stage': stage, 'id': pid, 'kind': 'cve_match', 'title': 't', 'severity': 4, 'kev': True, 'system': 's', 'user': 'u', 'schema': {}}
        if stage == 'triage':
            base.update(ref_classification='likely', finding_kind='cve_match', facts={'version_in_range': False}, info_template=False)
        else:
            base.update(set='real', server_may_close=True, prior_real=0)
        return {**base, **kw}

    def test_score_counts_agreement_misses_and_closures_on_real_findings(self):
        packets = [self.packet('triage', 1), self.packet('triage', 2, ref_classification='not_applicable'), self.packet('review', 3),
                   self.packet('review', 4, set='closed')]
        triage_text = lambda c: json.dumps({'classification': c, 'reason': 'r', 'impact': '', 'severity_adjust': 0, 'severity_reason': '', 'remediation': '',  # noqa: E731
                                            'validation_steps': []})
        review_text = lambda v, c: json.dumps({'verdict': v, 'confidence': c, 'reason_code': 'other', 'note': 'a short note', 'notes_effect': 'no_notes'})  # noqa: E731
        replies = {('triage', 1): {'text': triage_text('not_applicable'), 'usage': {'prompt_tokens': 100, 'completion_tokens': 10}, 'usd': 0.001},
                   ('triage', 2): {'text': triage_text('not_applicable'), 'usage': {}, 'finish': 'stop'},
                   ('review', 3): {'text': review_text('false_positive', 'high')},
                   ('review', 4): {'text': review_text('false_positive', 'medium')}}
        report, disagreements = ai_compare.score(packets, replies)
        self.assertEqual((report['triage']['n'], report['triage']['group_agree'], report['triage']['missed_real'], report['triage']['missed_real_hot']), (2, 1, 1, 1))
        self.assertEqual((report['review']['close_on_real'], report['review']['close_on_real_hot'], report['review']['closed_agree']), (1, 1, 0))
        self.assertEqual(len(disagreements), 3)

    def test_the_meter_stops_before_the_limit(self):
        meter = ai_compare.Meter(1.0, spent=0.9)
        self.assertTrue(meter.admit(0.05))
        meter.settle(0.05, 0.01)
        self.assertFalse(meter.admit(0.2))
        self.assertFalse(meter.admit(0.0001))  # once stopped, stopped
        self.assertAlmostEqual(meter.spent, 0.91)

    def test_send_stops_at_the_limit_and_never_writes_the_key(self):
        packets = [self.packet('triage', n) for n in range(5)]
        sent = []

        class Reply:
            def __init__(self, body):
                self.body = body

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return json.dumps(self.body).encode()

        def opener(request, timeout):
            sent.append(json.loads(request.data))
            return Reply({'choices': [{'message': {'content': '{}'}, 'finish_reason': 'stop'}], 'usage': {'prompt_tokens': 1000, 'completion_tokens': 400}})
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, 'r.jsonl')
            spent = ai_compare.send(packets, out, 'https://x.test/v1/chat/completions', 'secret-key', 'gpt-6-luna', {'triage': 'none', 'review': 'low'},
                                    (100.0, 10.0, 500.0), max_usd=0.9, workers=1, opener=opener, log=lambda *_: None)
            text = open(out).read()
        self.assertLessEqual(spent, 0.9)
        self.assertEqual(len(sent), 3)  # each call costs 0.3 at these prices: a fourth would pass the limit, so it is not started
        self.assertEqual((sent[0]['reasoning_effort'], sent[0]['max_completion_tokens']), ('none', 400))
        self.assertNotIn('secret-key', text)

    def test_the_key_file_must_be_private(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'k.env')
            with open(path, 'w') as f:
                f.write('AZURE_AI_ENDPOINT=https://x\nAZURE_AI_KEY=abc\n')
            os.chmod(path, 0o644)
            with self.assertRaises(ValueError):
                ai_compare.read_key(path)
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
            self.assertEqual(ai_compare.read_key(path), 'abc')
