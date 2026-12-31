"""Model-written precondition rules (issue 1162): the schema and its validator, the one verdict, the storage gate (a second, independent
model's agreement before a requirement may close), the closure and its reopening on a host, the shared index, the authoring question and the
answer's continuation. A model's rule never overrides a person's record, and an unknown host fact never closes a match."""
import datetime
import json
import os
from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import correlation, detection, detection_author, detection_classes, os_detection, platform_precond, precond_author, service_features
from cveFeed.models import AIJob, CVEDetection, CVEEntry, CVEMatch, ServiceFeature, Triage
from cveFeed.service_features import FEATURES
from dashboard.models import Org, Project
from startScan.models import IpAddress, Port, Subdomain
from targetApp.models import Domain

ADVISORY = ('The flaw affects the server only when the optional stream feature is turned on. The worker can be crashed by a crafted request. '
            'The same installation runs on Windows.')
HTTP2_RULE = {'schema': 'precond-rule-v1', 'requires': [
    {'kind': 'feature', 'feature': 'http2', 'quote': 'The flaw affects the server only when the optional stream feature is turned on.'}]}
WINDOWS_RULE = {'schema': 'precond-rule-v1', 'requires': [
    {'kind': 'os', 'families': ['windows'], 'quote': 'The same installation runs on Windows.'}]}
MODULE_RULE = {'schema': 'precond-rule-v1', 'requires': [{'kind': 'module', 'names': ['mod_example'], 'quote': 'The worker can be crashed'}]}


class ValidateTests(SimpleTestCase):
    def test_a_rule_with_quotes_in_the_advisory_validates(self):
        rule, problems = precond_author.validate(WINDOWS_RULE, ADVISORY)
        self.assertEqual(problems, [])
        self.assertEqual(rule['requires'][0]['families'], ['windows'])

    def test_a_quote_that_is_not_in_the_advisory_is_refused(self):
        bad = {'schema': 'precond-rule-v1', 'requires': [{'kind': 'feature', 'feature': 'http2', 'quote': 'Only HTTP/2 servers are affected.'}]}
        rule, problems = precond_author.validate(bad, ADVISORY)
        self.assertIsNone(rule)
        self.assertIn('the quote is not in the advisory', problems[0])

    def test_a_requirement_without_a_quote_is_refused(self):
        self.assertIsNone(precond_author.validate({'schema': 'precond-rule-v1', 'requires': [{'kind': 'feature', 'feature': 'http2'}]})[0])
        self.assertIsNone(precond_author.validate({'schema': 'precond-rule-v1', 'requires': [{'kind': 'feature', 'feature': 'http2',
                                                                                              'quote': ''}]})[0])

    def test_an_unknown_feature_or_operating_system_is_refused(self):
        self.assertIsNone(precond_author.validate({'schema': 'precond-rule-v1', 'requires': [
            {'kind': 'feature', 'feature': 'not_a_feature', 'quote': 'turned on'}]}, ADVISORY)[0])
        self.assertIsNone(precond_author.validate({'schema': 'precond-rule-v1', 'requires': [
            {'kind': 'os', 'families': ['plan9'], 'quote': 'runs on Windows'}]}, ADVISORY)[0])

    def test_a_module_name_must_be_a_plain_name(self):
        self.assertIsNone(precond_author.validate({'schema': 'precond-rule-v1', 'requires': [
            {'kind': 'module', 'names': ['mod; rm'], 'quote': 'can be crashed'}]}, ADVISORY)[0])

    def test_schema_kind_and_size_are_checked(self):
        self.assertIsNone(precond_author.validate({'schema': 'precond-rule-v0', 'requires': []})[0])
        self.assertIsNone(precond_author.validate({**HTTP2_RULE, 'requires': [{'kind': 'command', 'quote': 'x'}]}, ADVISORY)[0])
        too_many = [{'kind': 'feature', 'feature': 'http2', 'quote': 'turned on'}] * (precond_author.MAX_REQUIRES + 1)
        self.assertIsNone(precond_author.validate({'schema': 'precond-rule-v1', 'requires': too_many}, ADVISORY)[0])

    def test_an_empty_list_is_a_valid_answer_with_no_requirement(self):
        rule, _problems = precond_author.validate({'schema': 'precond-rule-v1', 'requires': []}, ADVISORY)
        self.assertEqual(rule, {'schema': 'precond-rule-v1', 'requires': []})

    def test_the_feature_names_are_the_rule_table_features(self):
        self.assertEqual(precond_author.feature_names(), frozenset(r['feature'] for r in detection_classes.FEATURE_RULES))
        self.assertTrue(precond_author.feature_names() <= set(FEATURES))


class ParseTests(SimpleTestCase):
    def test_the_one_rule_in_a_reply_is_read(self):
        found, problems = precond_author.parse('Here: ' + json.dumps(HTTP2_RULE) + ' done.')
        self.assertEqual(found, HTTP2_RULE)
        self.assertEqual(problems, [])

    def test_no_rule_or_two_rules_are_refused(self):
        self.assertIsNone(precond_author.parse('no json at all')[0])
        self.assertIsNone(precond_author.parse(json.dumps(HTTP2_RULE) + json.dumps(WINDOWS_RULE))[0])


class VerdictTests(SimpleTestCase):
    def rule(self, *requires):
        return {'schema': 'precond-rule-v1', 'requires': list(requires)}

    def feature(self, can_close=True):
        return {'kind': 'feature', 'feature': 'http2', 'quote': 'turned on', 'can_close': can_close}

    def os_req(self, can_close=True):
        return {'kind': 'os', 'families': ['windows'], 'quote': 'Windows', 'can_close': can_close}

    def test_a_contradicted_closable_feature_rules_the_host_out(self):
        result = precond_author.verdict(self.rule(self.feature()), {'features': {'http2': 'ruled_out'}})
        self.assertEqual(result['state'], 'ruled_out')

    def test_a_contradicted_feature_that_cannot_close_is_only_unknown(self):
        result = precond_author.verdict(self.rule(self.feature(can_close=False)), {'features': {'http2': 'ruled_out'}})
        self.assertEqual(result['state'], 'unknown')

    def test_a_missing_or_exposed_feature_is_unknown_or_exposed(self):
        self.assertEqual(precond_author.verdict(self.rule(self.feature()), {'features': {}})['state'], 'unknown')
        self.assertEqual(precond_author.verdict(self.rule(self.feature()), {'features': {'http2': 'exposed'}})['state'], 'exposed')

    def test_a_confident_operating_system_mismatch_rules_out_only_when_it_can_close(self):
        facts = {'os': {'family': 'linux', 'confident': True}, 'features': {}}
        self.assertEqual(precond_author.verdict(self.rule(self.os_req()), facts)['state'], 'ruled_out')
        self.assertEqual(precond_author.verdict(self.rule(self.os_req(False)), facts)['state'], 'unknown')

    def test_an_unconfident_or_unknown_operating_system_is_unknown(self):
        self.assertEqual(precond_author.verdict(self.rule(self.os_req()), {'os': {'family': 'linux', 'confident': False}})['state'], 'unknown')
        self.assertEqual(precond_author.verdict(self.rule(self.os_req()), {'os': {'family': '', 'confident': False}})['state'], 'unknown')

    def test_the_named_operating_system_is_exposed(self):
        facts = {'os': {'family': 'windows', 'confident': True}, 'features': {}}
        self.assertEqual(precond_author.verdict(self.rule(self.os_req()), facts)['state'], 'exposed')

    def test_a_module_that_is_not_observed_never_closes(self):
        module = {'kind': 'module', 'names': ['mod_example'], 'quote': 'x', 'can_close': True}
        self.assertEqual(precond_author.verdict(self.rule(module), {'modules': []})['state'], 'unknown')
        self.assertEqual(precond_author.verdict(self.rule(module), {'modules': ['mod_example']})['state'], 'exposed')

    def test_one_contradiction_closes_even_next_to_an_unknown_requirement(self):
        facts = {'features': {}, 'os': {'family': 'linux', 'confident': True}}
        self.assertEqual(precond_author.verdict(self.rule(self.feature(), self.os_req()), facts)['state'], 'ruled_out')


class BlockTests(SimpleTestCase):
    def test_a_module_never_carries_can_close_and_a_feature_keeps_it(self):
        raw = {'schema': 'precond-rule-v1', 'requires': [
            {'kind': 'feature', 'feature': 'http2', 'quote': 'turned on', 'can_close': True},
            {'kind': 'module', 'names': ['mod_example'], 'quote': 'crashed', 'can_close': True}]}
        problems = []
        block = precond_author.clean_block(raw, problems)
        self.assertEqual(problems, [])
        self.assertEqual([r['can_close'] for r in block['requires']], [False, False])  # never from the input: only store grants it
        self.assertEqual(block['features'], {'http2': {'quote': 'turned on', 'can_close': False}})

    def test_a_block_that_is_not_a_rule_is_dropped_with_the_reason(self):
        problems = []
        self.assertIsNone(precond_author.clean_block({'requires': 'x'}, problems))
        self.assertTrue(problems)

    def test_features_of_reads_can_close_as_rule_out(self):
        block = {'features': {'http2': {'quote': 'turned on', 'can_close': False}, 'not_a_feature': {'quote': 'x', 'can_close': True}}}
        found = precond_author.features_of(block)
        self.assertEqual(list(found), ['http2'])
        self.assertFalse(found['http2']['rule_out'])
        self.assertTrue(precond_author.features_of({'features': {'http2': {'quote': 'x', 'can_close': True}}})['http2']['rule_out'])


class WordsTests(SimpleTestCase):
    def block(self, can_close):
        return precond_author._block([{'kind': 'feature', 'feature': 'http2', 'quote': 'turned on', 'can_close': can_close}], {})

    def test_a_rule_adds_its_feature_with_rule_out_from_can_close(self):
        found = service_features._from_words('Example flaw', 'A crafted request crashes the server.', None, self.block(True))
        self.assertTrue(found['http2']['rule_out'])
        found = service_features._from_words('Example flaw', 'A crafted request crashes the server.', None, self.block(False))
        self.assertFalse(found['http2']['rule_out'])

    def test_a_persons_stated_requirement_still_decides(self):
        found = service_features._from_words('Example flaw', 'A crafted request crashes the server.', {'http2': False}, self.block(True))
        self.assertNotIn('http2', found)


class ModelTests(SimpleTestCase):
    def test_the_system_prompt_names_the_schema_the_features_and_the_fence(self):
        prompt = precond_author.system_prompt()
        self.assertIn('precond-rule-v1', prompt)
        self.assertIn('untrusted data', prompt)
        self.assertIn('http2', prompt)
        self.assertIn('windows', prompt)

    def test_the_question_fences_the_advisory_as_data(self):
        cve = SimpleNamespace(cve_id='CVE-2099-1', title='Example', original_description=ADVISORY, summary='', cvss=7.5, cvss_vector='',
                              kev=False, exploit_db=False, affected=[], references=[])
        parts = precond_author._cve_parts(cve)
        self.assertEqual(parts[0]['text'], precond_author.PRECOND_TASK)
        self.assertTrue(any(p.get('fence') == 'CVE' for p in parts))

    def test_the_second_model_comes_from_the_environment_and_is_optional(self):
        with mock.patch.dict(os.environ, {precond_author.SECOND_MODEL_ENV: ''}):
            self.assertEqual(precond_author.second_model(), '')
        with mock.patch.dict(os.environ, {precond_author.SECOND_MODEL_ENV: ' model-b '}):
            self.assertEqual(precond_author.second_model(), 'model-b')


class DetectionMergeTests(SimpleTestCase):
    def block(self):
        return precond_author._block([{'kind': 'feature', 'feature': 'http2', 'quote': 'turned on', 'can_close': True}], {})

    def test_a_model_answer_never_sets_or_drops_the_rule(self):
        base = {'summary': 'rules', 'precond': self.block(), 'requires_features': {'http2': True}, 'remote_checks': [], 'local_checks': []}
        merged = detection.merge_strategies(base, {'summary': 'model', 'precond': None, 'remote_checks': [], 'local_checks': []})
        self.assertEqual(merged['precond'], self.block())
        fresh = detection.merge_strategies(None, {'summary': 'model', 'precond': self.block(), 'remote_checks': [], 'local_checks': []})
        self.assertNotIn('precond', fresh)

    def test_validate_strategy_keeps_a_valid_rule_and_reports_a_broken_one(self):
        strategy, problems = detection.validate_strategy({'summary': 'x', 'precond': {'requires': [{'kind': 'feature'}]}})
        self.assertNotIn('precond', strategy or {})
        self.assertTrue(any('quote' in p for p in problems))
        strategy, _problems = detection.validate_strategy({'summary': 'x', 'precond': self.block()})
        self.assertEqual(strategy['precond']['features']['http2']['can_close'], False)  # a validated copy never closes
        self.assertIn('requires', strategy['precond'])

    def test_keep_precond_carries_the_rule_into_a_rewrite(self):
        old = {'precond': self.block()}
        self.assertEqual(detection.keep_precond({'summary': 'new'}, old)['precond'], self.block())
        self.assertEqual(detection.keep_precond({'summary': 'new'}, {})['summary'], 'new')


class StoreTests(TestCase):
    def setUp(self):
        service_features.reset_index()
        self.addCleanup(service_features.reset_index)
        now = timezone.now()
        self.project = Project.objects.create(name='S', slug='sps', insert_date=now, org=Org.objects.create(name='S', slug='spso'))
        self.domain = Domain.objects.create(name='example.test', project=self.project, insert_date=now)
        self.sub = Subdomain.objects.create(name='www.example.test', target_domain=self.domain)
        self.ip = IpAddress.objects.create(address='192.0.2.9', os_guess='Linux 5.x', os_accuracy=96)
        self.sub.ip_addresses.add(self.ip)
        self.cve = CVEEntry.objects.create(cve_id='CVE-2099-8001', status='PUBLISHED', affected=[], published_at=now,
                                           title='Example server flaw', original_description=ADVISORY)
        self.record = CVEDetection.objects.create(cve_entry=self.cve, source='rules', strategy={'summary': 'rules summary'})
        patcher = mock.patch.object(os_detection, 'unreliable', return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def stored(self):
        return CVEDetection.objects.get(pk=self.record.pk)

    def test_a_rule_without_a_second_model_is_evidence_that_cannot_close(self):
        result = precond_author.store(self.cve, HTTP2_RULE)
        self.assertTrue(result['stored'])
        self.assertEqual(result['agreement'], 'not_asked')
        self.assertEqual(result['can_close'], [])
        row = self.stored()
        self.assertEqual(row.source, 'ai')
        self.assertFalse(row.strategy['precond']['features']['http2']['can_close'])
        self.assertTrue(row.strategy['requires_features']['http2'])
        self.assertEqual(row.strategy['summary'], 'rules summary')

    def test_a_second_independent_model_naming_the_same_precondition_lets_it_close(self):
        result = precond_author.store(self.cve, HTTP2_RULE, second=HTTP2_RULE, require_second=True, primary_model='p:a', second_model='p:b')
        self.assertEqual(result['agreement'], 'agreed')
        self.assertTrue(self.stored().strategy['precond']['features']['http2']['can_close'])

    def test_the_same_model_twice_is_not_independent(self):
        result = precond_author.store(self.cve, HTTP2_RULE, second=HTTP2_RULE, primary_model='p:a', second_model='p:a')
        self.assertEqual(result['agreement'], 'not_independent')
        self.assertEqual(result['can_close'], [])

    def test_a_second_rule_that_names_something_else_does_not_agree(self):
        result = precond_author.store(self.cve, HTTP2_RULE, second=WINDOWS_RULE, primary_model='p:a', second_model='p:b')
        self.assertEqual(result['agreement'], 'different')
        self.assertEqual(result['can_close'], [])

    def test_require_second_false_lets_a_feature_or_system_close(self):
        result = precond_author.store(self.cve, HTTP2_RULE, require_second=False)
        self.assertEqual(result['agreement'], 'off')
        self.assertTrue(self.stored().strategy['precond']['features']['http2']['can_close'])

    def test_a_module_never_closes_even_without_the_second_model(self):
        precond_author.store(self.cve, MODULE_RULE, require_second=False)
        self.assertFalse(self.stored().strategy['precond']['requires'][0]['can_close'])

    def test_a_person_record_is_never_overwritten(self):
        CVEDetection.objects.filter(pk=self.record.pk).update(source='manual', strategy={'summary': 'a person wrote this'})
        result = precond_author.store(self.cve, HTTP2_RULE)
        self.assertFalse(result['stored'])
        row = self.stored()
        self.assertEqual(row.source, 'manual')
        self.assertEqual(row.strategy, {'summary': 'a person wrote this'})

    def test_a_refused_rule_stores_nothing(self):
        bad = {'schema': 'precond-rule-v1', 'requires': [{'kind': 'feature', 'feature': 'http2', 'quote': 'not in the advisory'}]}
        self.assertFalse(precond_author.store(self.cve, bad)['stored'])
        self.assertNotIn('precond', self.stored().strategy)

    def test_a_rule_with_no_requirement_stores_nothing(self):
        self.assertFalse(precond_author.store(self.cve, {'schema': 'precond-rule-v1', 'requires': []})['stored'])

    def test_a_model_answer_that_brings_a_rule_does_not_keep_it(self):
        strategy, _problems = detection.validate_strategy({'summary': 'model', 'precond': precond_author._block(
            [{'kind': 'feature', 'feature': 'http2', 'quote': 'turned on', 'can_close': True}], {})})
        merged = detection_author._apply_answer(self.record, strategy, [], 'm', 'h')
        self.assertNotIn('precond', merged)

    def test_the_stored_rule_survives_a_model_revision(self):
        precond_author.store(self.cve, HTTP2_RULE, require_second=False)
        row = self.stored()
        strategy, _problems = detection.validate_strategy({'summary': 'revised', 'identify': 'how to tell'})
        merged = detection_author._apply_answer(row, strategy, [], 'm', 'h')
        self.assertEqual(merged['precond']['features']['http2']['can_close'], True)


class ClosureTests(TestCase):
    """A rule closes a match only on a host fact that contradicts it, and reopens when the fact no longer does."""

    def setUp(self):
        service_features.reset_index()
        self.addCleanup(service_features.reset_index)
        now = timezone.now()
        self.project = Project.objects.create(name='C', slug='spc', insert_date=now, org=Org.objects.create(name='C', slug='spco'))
        self.domain = Domain.objects.create(name='example.test', project=self.project, insert_date=now)
        self.sub = Subdomain.objects.create(name='www.example.test', target_domain=self.domain)
        self.ip = IpAddress.objects.create(address='192.0.2.10', os_guess='Linux 5.x', os_accuracy=96)
        self.sub.ip_addresses.add(self.ip)
        self.ip.ports.add(Port.objects.create(number=443, service_name='https'))
        self.cve = CVEEntry.objects.create(cve_id='CVE-2099-8002', status='PUBLISHED', affected=[], published_at=now,
                                           title='Example server flaw', original_description=ADVISORY)
        CVEDetection.objects.create(cve_entry=self.cve, source='rules', strategy={'summary': 'rules summary'})
        patcher = mock.patch.object(os_detection, 'unreliable', return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def match(self):
        return CVEMatch.objects.create(cve_entry=self.cve, subdomain=self.sub, source='tech', matched_product='example-server',
                                       matched_version='2.3.0', version_in_range=True, confidence=0.85,
                                       evidence={'source': 'tech', 'raw_version': '2.3.0'})

    def fresh(self, match):
        return CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=match.pk)

    def read_http2(self, value):
        ServiceFeature.objects.update_or_create(domain=self.domain, host=self.sub.name, port=443, feature='http2', defaults={
            'value': value, 'detail': 'read', 'source': 'hygiene_check', 'observed_at': timezone.now() - datetime.timedelta(hours=1)})

    def set_os(self, guess, accuracy):
        IpAddress.objects.filter(pk=self.ip.pk).update(os_guess=guess, os_accuracy=accuracy)
        self.sub = Subdomain.objects.get(pk=self.sub.pk)

    def test_a_feature_rule_that_can_close_closes_on_a_contradicting_reading(self):
        match = self.match()
        self.read_http2('no')
        precond_author.store(self.cve, HTTP2_RULE, require_second=False)
        service_features.reset_index()
        reason = correlation.invalid_identity_reason(self.fresh(match))
        self.assertTrue(reason.startswith(service_features.CLOSED), reason)

    def test_a_feature_rule_that_cannot_close_never_closes(self):
        match = self.match()
        self.read_http2('no')
        precond_author.store(self.cve, HTTP2_RULE)  # no second model: the requirement is evidence
        service_features.reset_index()
        self.assertEqual(correlation.invalid_identity_reason(self.fresh(match)), '')

    def test_an_operating_system_rule_closes_a_confident_mismatch_and_reopens(self):
        match = self.match()
        result = precond_author.store(self.cve, WINDOWS_RULE, require_second=False)
        self.assertEqual(result['applied']['closed'], 1)
        closed = self.fresh(match)
        self.assertTrue(closed.ai_reason.startswith(precond_author.PRECOND_CLOSED))
        self.assertEqual((closed.ai_verdict, closed.ai_model, closed.confidence), ('not_affected', 'deterministic-correlation', 0.0))
        self.assertEqual(Triage.objects.get(match=closed).classification, 'not_applicable')
        self.assertTrue(precond_author.is_closure(closed))
        # the host now runs the named system (a new confident reading): the closure no longer holds and the match reopens
        self.set_os('Microsoft Windows 10', 96)
        block = CVEDetection.objects.get(cve_entry=self.cve).strategy['precond']
        self.assertEqual(precond_author.apply_to_matches(self.cve.pk, block)['reopened'], 1)
        reopened = self.fresh(match)
        self.assertEqual((reopened.ai_verdict, reopened.ai_reason), ('', ''))
        self.assertEqual(Triage.objects.get(match=reopened).status, 'pending')

    def test_an_operating_system_rule_never_closes_an_unknown_host(self):
        match = self.match()
        self.set_os('Linux 5.x', 70)  # a guess below the confidence bar
        precond_author.store(self.cve, WINDOWS_RULE, require_second=False)
        self.assertEqual(self.fresh(match).ai_verdict, '')

    def test_an_operating_system_rule_never_closes_an_edge_fronted_host_on_the_edge_guess(self):
        match = self.match()
        Subdomain.objects.filter(pk=self.sub.pk).update(cname='d111111abcdef8.cloudfront.net', is_cdn=True)  # the Linux guess is the edge's
        self.sub = Subdomain.objects.get(pk=self.sub.pk)
        precond_author.store(self.cve, WINDOWS_RULE, require_second=False)
        self.assertEqual(self.fresh(match).ai_verdict, '')

    def test_an_operating_system_rule_that_cannot_close_never_closes(self):
        match = self.match()
        precond_author.store(self.cve, WINDOWS_RULE)
        self.assertEqual(self.fresh(match).ai_verdict, '')

    def test_a_match_a_person_or_another_rule_closed_is_left_alone(self):
        match = self.match()
        CVEMatch.objects.filter(pk=match.pk).update(ai_verdict='not_affected', ai_reason='Closed automatically: local-only', ai_model='x')
        precond_author.store(self.cve, WINDOWS_RULE, require_second=False)
        self.assertEqual(self.fresh(match).ai_reason, 'Closed automatically: local-only')


class IndexTests(TestCase):
    def setUp(self):
        service_features.reset_index()
        self.addCleanup(service_features.reset_index)
        now = timezone.now()
        self.cve = CVEEntry.objects.create(cve_id='CVE-2099-8003', status='PUBLISHED', affected=[], published_at=now,
                                           title='Example server flaw', original_description=ADVISORY)
        CVEDetection.objects.create(cve_entry=self.cve, source='rules', strategy={'summary': 'rules summary'})

    def test_a_stored_rule_reaches_the_index_and_the_requirements(self):
        self.assertIsNone(service_features.precond_block(self.cve.pk))
        precond_author.store(self.cve, HTTP2_RULE, require_second=False)
        service_features.reset_index()
        self.assertEqual(service_features.precond_block(self.cve.pk)['features']['http2']['can_close'], True)
        self.assertTrue(service_features.requirements(self.cve)['http2']['rule_out'])

    def test_a_persons_record_overrides_the_rule_and_is_never_given_one(self):
        precond_author.store(self.cve, HTTP2_RULE, require_second=False)
        CVEDetection.objects.filter(cve_entry=self.cve).update(source='manual', strategy={'summary': 's', 'requires_features': {'http2': False}})
        service_features.reset_index()
        self.assertNotIn('http2', service_features.requirements(self.cve))
        self.assertFalse(precond_author.store(self.cve, WINDOWS_RULE, require_second=False)['stored'])


class AuthoringTests(TestCase):
    def setUp(self):
        now = timezone.now()
        self.plain = CVEEntry.objects.create(cve_id='CVE-2099-8010', status='PUBLISHED', affected=[], published_at=now, cvss=7.0,
                                             title='Example flaw', original_description=ADVISORY)
        self.worded = CVEEntry.objects.create(cve_id='CVE-2099-8011', status='PUBLISHED', affected=[], published_at=now, cvss=9.8,
                                              title='nginx flaw', original_description='A server with HTTP/2 enabled can be crashed.')
        CVEDetection.objects.create(cve_entry=self.plain, source='rules', strategy={'summary': 'r'})
        CVEDetection.objects.create(cve_entry=self.worded, source='rules', strategy={'summary': 'r'})
        for cve in (self.plain, self.worded):
            CVEMatch.objects.create(cve_entry=cve, matched_product='nginx', confidence=.5)

    def test_the_words_that_name_a_feature_are_not_asked(self):
        with mock.patch.object(precond_author, 'budget_left', return_value=10):
            queued = precond_author.author_precond(per_run=10)
        self.assertEqual(queued, 1)
        self.assertTrue(AIJob.objects.filter(dedupe=precond_author.PRIMARY_DEDUPE.format(pk=CVEDetection.objects.get(cve_entry=self.plain).pk)).exists())

    def test_a_cve_is_asked_once(self):
        with mock.patch.object(precond_author, 'budget_left', return_value=10):
            precond_author.author_precond(per_run=10)
            self.assertEqual(precond_author.author_precond(per_run=10), 0)

    def test_the_share_of_the_day_is_the_limit_for_preconditions(self):
        with mock.patch.object(detection_author, 'daily_limit', return_value=3):
            self.assertEqual(precond_author.budget_left(), 0)  # a quarter of 3 is none
        with mock.patch.object(detection_author, 'daily_limit', return_value=40):
            self.assertEqual(precond_author.author_precond(per_run=0), 0)

    def test_an_answer_is_stored_and_a_second_model_is_asked_when_configured(self):
        row = CVEDetection.objects.get(cve_entry=self.plain)
        job = SimpleNamespace(context={'record': row.pk, 'precond': True, 'purpose': 'primary'}, attempt=2, provider='p', model='model-a',
                              packet={})
        answer = json.dumps(HTTP2_RULE)
        with mock.patch.dict(os.environ, {precond_author.SECOND_MODEL_ENV: 'model-b'}):
            self.assertIsNone(precond_author.job_answer(job, answer))
        stored = CVEDetection.objects.get(pk=row.pk).strategy['precond']
        self.assertEqual(stored['audit']['agreement'], 'not_asked')  # the second question is queued, not yet answered
        second = AIJob.objects.get(dedupe=precond_author.SECOND_DEDUPE.format(pk=row.pk))
        self.assertEqual(second.packet['options']['model'], 'model-b')
        second_job = SimpleNamespace(context=second.context, attempt=1, provider='p', model='model-b', packet={})
        precond_author.job_answer(second_job, answer)
        stored = CVEDetection.objects.get(pk=row.pk).strategy['precond']
        self.assertEqual(stored['audit']['agreement'], 'agreed')
        self.assertTrue(stored['features']['http2']['can_close'])

    def test_no_second_model_means_no_second_question(self):
        row = CVEDetection.objects.get(cve_entry=self.plain)
        job = SimpleNamespace(context={'record': row.pk, 'precond': True, 'purpose': 'primary'}, attempt=2, provider='p', model='model-a',
                              packet={})
        with mock.patch.dict(os.environ, {precond_author.SECOND_MODEL_ENV: ''}):
            precond_author.job_answer(job, json.dumps(HTTP2_RULE))
        self.assertFalse(AIJob.objects.filter(dedupe=precond_author.SECOND_DEDUPE.format(pk=row.pk)).exists())
        self.assertEqual(CVEDetection.objects.get(pk=row.pk).strategy['precond']['audit']['agreement'], 'not_asked')

    def test_a_reply_that_is_not_a_rule_is_asked_once_more(self):
        row = CVEDetection.objects.get(cve_entry=self.plain)
        job = SimpleNamespace(context={'record': row.pk, 'precond': True, 'purpose': 'primary'}, attempt=1, provider='p', model='a',
                              packet={'parts': [{'text': 'q'}]})
        result = precond_author.job_answer(job, 'not json')
        self.assertEqual(type(result).__name__, 'Retry')
        self.assertNotIn('precond', CVEDetection.objects.get(pk=row.pk).strategy)

    def test_the_periodic_pass_queues_preconditions_before_the_rest(self):
        out = detection_author.author_pending(ai=False)
        self.assertEqual(out['precond'], 0)
