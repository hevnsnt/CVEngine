import unittest

from cveFeed.templategen import extract_yaml, static_check

GOOD = """
id: cve-2024-1234
info:
  name: Example detection
  author: cvengine-ai
  severity: high
  tags: cve,cve2024
http:
  - method: GET
    path:
      - "{{BaseURL}}/version"
    matchers:
      - type: word
        words:
          - "nginx/1.18"
"""


class StaticCheckTests(unittest.TestCase):
	def test_good_template_passes(self):
		self.assertEqual(static_check(GOOD, 'CVE-2024-1234'), (True, ''))

	def test_rejects_code_protocol(self):
		bad = GOOD + "\ncode:\n  - engine: [sh]\n    source: id\n"
		ok, reason = static_check(bad, 'CVE-2024-1234')
		self.assertFalse(ok)
		self.assertIn('forbidden', reason)

	def test_rejects_other_dangerous_or_offschema(self):
		for extra in ('javascript:\n  - code: x\n', 'headless:\n  - steps: []\n', 'file:\n  - extensions: [all]\n', 'weird: 1\n'):
			self.assertFalse(static_check(GOOD + '\n' + extra, 'CVE-2024-1234')[0], extra)

	def test_rejects_interactsh_and_wrong_cve_and_junk(self):
		self.assertFalse(static_check(GOOD.replace('/version', '/{{interactsh-url}}'), 'CVE-2024-1234')[0])
		self.assertFalse(static_check(GOOD, 'CVE-2020-9999')[0])
		self.assertFalse(static_check('not: [valid', None)[0])
		self.assertFalse(static_check('- a list', None)[0])
		self.assertFalse(static_check('', None)[0])
		self.assertFalse(static_check(GOOD.replace('severity: high', 'severity: wild'), 'CVE-2024-1234')[0])

	def test_word_roast_is_not_oast(self):
		self.assertTrue(static_check(GOOD.replace('nginx/1.18', 'roast'), 'CVE-2024-1234')[0])

	def test_extract_yaml_from_fence(self):
		self.assertEqual(extract_yaml("here:\n```yaml\nid: x\n```\nthanks"), "id: x")
		self.assertEqual(extract_yaml("id: y"), "id: y")


class CoverageTests(unittest.TestCase):
	def test_find_existing_template_case_insensitive(self):
		import os
		import tempfile
		from cveFeed.templategen import find_existing_template
		with tempfile.TemporaryDirectory() as d:
			os.makedirs(os.path.join(d, 'http', 'cves'))
			for name in ('CVE-2024-1.yaml', 'cve-2024-2.yaml', 'CVE-2024-3.txt'):
				open(os.path.join(d, 'http', 'cves', name), 'w').close()
			self.assertEqual(len(find_existing_template('CVE-2024-1', roots=[d])), 1)
			self.assertEqual(len(find_existing_template('CVE-2024-2', roots=[d])), 1)
			self.assertEqual(find_existing_template('CVE-2024-3', roots=[d]), [])


EXTRACTOR_ONLY = """
id: cve-2024-1234
info:
  name: Version extractor
  severity: high
  tags: cve,cve2024
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    extractors:
      - type: regex
        regex:
          - "Server: (.*)"
"""


def _with_matchers(block, condition=None):
	"""GOOD with its matchers replaced by ``block`` (yaml text of the matchers list, indented 6)."""
	head = GOOD.split('    matchers:')[0]
	return head + ('    matchers-condition: %s\n' % condition if condition else '') + '    matchers:\n' + block


class GateEvidenceTests(unittest.TestCase):
	"""Review 2.2 / 5.5: a generated template must carry real evidence and stay read-only."""

	def test_extractor_only_template_is_rejected(self):
		ok, reason = static_check(EXTRACTOR_ONLY, 'CVE-2024-1234')
		self.assertFalse(ok)
		self.assertIn('no matchers', reason)

	def test_non_read_only_methods_are_rejected(self):
		for method in ('DELETE', 'PUT', 'PATCH', 'POST'):
			ok, reason = static_check(GOOD.replace('method: GET', f'method: {method}'), 'CVE-2024-1234')
			self.assertFalse(ok, method)
			self.assertIn('method', reason)
		for method in ('GET', 'HEAD', 'OPTIONS'):
			self.assertTrue(static_check(GOOD.replace('method: GET', f'method: {method}'), 'CVE-2024-1234')[0], method)

	def test_raw_request_methods_are_checked_too(self):
		raw = GOOD.split('    path:')[0] + '    raw:\n      - |\n        %s /x HTTP/1.1\n        Host: {{Hostname}}\n' % '%s' + \
			'    matchers:' + GOOD.split('    matchers:')[1]
		self.assertTrue(static_check(raw % 'GET', 'CVE-2024-1234')[0])
		self.assertFalse(static_check(raw % 'DELETE', 'CVE-2024-1234')[0])

	def test_a_status_matcher_alone_is_rejected(self):
		bad = _with_matchers('      - type: status\n        status:\n          - 200\n')
		self.assertFalse(static_check(bad, 'CVE-2024-1234')[0])

	def test_a_status_matcher_with_or_is_rejected_and_with_and_is_accepted(self):
		pair = '      - type: status\n        status:\n          - 200\n      - type: word\n        words:\n          - "nginx/1.18"\n'
		self.assertFalse(static_check(_with_matchers(pair, 'or'), 'CVE-2024-1234')[0])
		self.assertFalse(static_check(_with_matchers(pair), 'CVE-2024-1234')[0])  # nuclei's default is or
		self.assertTrue(static_check(_with_matchers(pair, 'and'), 'CVE-2024-1234')[0])

	def test_a_dsl_status_only_matcher_counts_as_status_only(self):
		bad = _with_matchers('      - type: dsl\n        dsl:\n          - "status_code == 200"\n')
		self.assertFalse(static_check(bad, 'CVE-2024-1234')[0])

	def test_a_generic_server_word_alone_is_rejected_but_paired_with_a_version_regex_is_fine(self):
		generic = _with_matchers('      - type: word\n        words:\n          - "nginx"\n')
		self.assertFalse(static_check(generic, 'CVE-2024-1234')[0])
		paired = _with_matchers('      - type: word\n        words:\n          - "nginx"\n      - type: regex\n'
			'        regex:\n          - "nginx/1\\\\.1[0-8]\\\\."\n', 'and')
		self.assertTrue(static_check(paired, 'CVE-2024-1234')[0])

	def test_request_multipliers_are_forbidden(self):
		for extra in ('    payloads:\n      p: [a, b, c]\n', '    attack: clusterbomb\n', '    threads: 50\n', '    iterate-all: true\n',
				'    fuzzing:\n      - part: query\n', '    cookie-reuse: true\n', '    skip-variables-check: true\n'):
			text = GOOD.replace('    matchers:', extra + '    matchers:')
			ok, reason = static_check(text, 'CVE-2024-1234')
			self.assertFalse(ok, extra)
			self.assertIn('forbidden', reason)


class RunOnScannerTests(unittest.TestCase):
	"""``run_template`` hands the template to the built-in scanner and returns what it reports; nothing runs on this server."""


	def _run(self, outcomes, project=1):
		with mock.patch('cveFeed.validation.approved_template', return_value=(GOOD, '')), \
				mock.patch('agentapi.sentinel_dispatch.try_template_test', return_value=outcomes) as sent:
			out = templategen.run_template('/t.yaml', ['www.t.test'], project=project)
		return out[0], sent

	def test_the_scanners_outcome_is_returned_as_reported(self):
		outcome = {'host': 'www.t.test', 'vulnerable': True, 'output': '{}', 'hit': {'matcher-name': 'version'}}
		out, sent = self._run([outcome])
		self.assertEqual(out, outcome)
		self.assertEqual(sent.call_args.args, (GOOD, ['www.t.test'], 1))  # exactly the approved bytes, for the project the host belongs to

	def test_an_error_outcome_is_an_error_not_a_negative_result(self):
		out, _ = self._run([{'host': 'www.t.test', 'vulnerable': False, 'output': '', 'error': 'not tested: no scanner could take this work (nuclei_validate)'}])
		self.assertFalse(out['vulnerable'])
		self.assertIn('not tested', out['error'])

	def test_without_a_project_the_check_is_not_tested_and_asks_no_scanner(self):
		out, sent = self._run([], project=None)
		sent.assert_not_called()
		self.assertIn('not tested', out['error'])

	def test_a_template_the_policy_refuses_is_never_sent(self):
		with mock.patch('cveFeed.validation.approved_template', return_value=('', 'template not validated: write method')), \
				mock.patch('agentapi.sentinel_dispatch.try_template_test') as sent:
			out = templategen.run_template('/t.yaml', ['www.t.test'], project=1)
		sent.assert_not_called()
		self.assertIn('write method', out[0]['error'])


import datetime
import os
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import templategen
from cveFeed.models import CVEDetection, CVEEntry, CVEMatch, GeneratedTemplate
from dashboard.models import Org, Project
from startScan.models import EngineType, ScanHistory, Subdomain, Vulnerability
from targetApp.models import Domain


def decidable(cve):
	"""A detection record that says a check from outside decides ``cve``: only then is a draft asked (templategen.skip_draft_reason)."""
	CVEDetection.objects.create(cve_entry=cve, source='rules', strategy={'remote_checks': [], 'validation': {'remote_determinable': 'yes'}})
	return CVEEntry.objects.get(pk=cve.pk)


def _hit(host='www.t.test', **extra):
	row = {'host': host, 'matched-at': f'https://{host}/version', 'template-id': 'cve-2099-5', 'type': 'http', 'template': 'x.yaml',
		'matcher-name': 'version', 'request': 'GET /version', 'response': 'HTTP/1.1 200\nServer: nginx/1.18.0',
		'extracted-results': ['1.18.0'], 'info': {'name': 'Example detection', 'severity': 'high', 'tags': ['cve']}}
	row.update(extra)
	return row


class RecordOutcomesTests(TestCase):
	"""Review 2.1: a confirmed template hit is a finding, and a tested host remembers the result."""

	def setUp(self):
		org = Org.objects.create(name='o', slug='o')
		self.project = Project.objects.create(name='p', slug='pp', insert_date=timezone.now(), org=org)
		self.other = Project.objects.create(name='q', slug='pq', insert_date=timezone.now(), org=org)
		engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
		self.domain = Domain.objects.create(name='t.test', project=self.project, insert_date=timezone.now())
		self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=2)
		self.sub = Subdomain.objects.create(scan_history=self.scan, target_domain=self.domain, name='www.t.test')
		self.quiet = Subdomain.objects.create(scan_history=self.scan, target_domain=self.domain, name='quiet.t.test')
		self.cve = decidable(CVEEntry.objects.create(cve_id='CVE-2099-5', kev=True, cvss=9.8, published_at=timezone.now()))
		for sub in (self.sub, self.quiet):
			CVEMatch.objects.create(cve_entry=self.cve, subdomain=sub, matched_product='nginx', confidence=0.9)

	def _run(self, outcomes, project=None):
		# as a check that is known to show the flaw reports a hit (cveFeed.template_proof)
		outcomes = [{'template_evidence': templategen.BEHAVIOR_EVIDENCE, **o} if o['vulnerable'] else o for o in outcomes]
		with mock.patch('cveFeed.validation.resolve_template', return_value=('/t/cve-2099-5.yaml', '')), \
				mock.patch.object(templategen, '_test_chunk', return_value=outcomes):
			return templategen.run_cve_tests(self.cve, [o['host'] for o in outcomes], project=project or self.project.id)

	def test_missing_installed_template_stays_a_draft_without_customer_execution(self):
		from types import SimpleNamespace
		with mock.patch('cveFeed.validation.resolve_template', return_value=('', 'no template covers this CVE')), \
				mock.patch('cveFeed.templatevalidate.enabled', return_value=True), \
				mock.patch.object(templategen, 'generate_template', return_value=SimpleNamespace(pk=7)) as generate, \
				mock.patch.object(templategen, '_test_chunk') as run:
			result = templategen.run_cve_tests(self.cve, ['www.t.test'], ai=True, project=self.project.id)
		self.assertEqual((result['source'], result['results'], result['job']), ('candidate', [], 7))
		self.assertIn('never run on a host', result['reason'])
		self.assertTrue(generate.call_args.kwargs['candidate_only'])
		run.assert_not_called()

	def test_a_vulnerable_host_becomes_a_vulnerability_linked_to_the_cve_and_heats_the_host(self):
		self._run([{'host': 'www.t.test', 'vulnerable': True, 'output': '{}', 'hit': _hit()},
			{'host': 'quiet.t.test', 'vulnerable': False, 'output': '', 'hit': None}])
		vuln = Vulnerability.objects.get()
		self.assertEqual(vuln.subdomain, self.sub)
		self.assertEqual(vuln.source, 'nuclei-cve')
		self.assertEqual(vuln.template_id, 'cve-2099-5')
		self.assertEqual(vuln.severity, 4)  # from the CVE's 9.8
		self.assertEqual(vuln.http_url, 'https://www.t.test/version')
		self.assertIn('CVE-2099-5', [c.name for c in vuln.cve_ids.all()])
		self.assertIn('nginx/1.18.0', vuln.response)
		from agentapi.services import _host_heat
		self.assertEqual(_host_heat(Subdomain.objects.get(pk=self.sub.pk)), 'fire')

	def test_each_tested_host_records_its_result_on_the_match(self):
		self._run([{'host': 'www.t.test', 'vulnerable': True, 'output': '{}', 'hit': _hit()},
			{'host': 'quiet.t.test', 'vulnerable': False, 'output': '', 'hit': None}])
		hot, quiet = (CVEMatch.objects.get(subdomain=s) for s in (self.sub, self.quiet))
		self.assertEqual((hot.template_result, hot.template_id), ('vulnerable', 'cve-2099-5'))
		self.assertEqual(quiet.template_result, 'no_match')
		self.assertIsNotNone(quiet.template_tested_at)

	def test_a_host_that_could_not_be_tested_is_an_error_not_a_clean_bill(self):
		self._run([{'host': 'www.t.test', 'vulnerable': False, 'output': '', 'error': 'not tested: the server ran low on memory'}])
		self.assertEqual(CVEMatch.objects.get(subdomain=self.sub).template_result, 'error')
		self.assertFalse(Vulnerability.objects.exists())

	def test_another_projects_host_of_the_same_name_is_untouched(self):
		self._run([{'host': 'www.t.test', 'vulnerable': True, 'output': '{}', 'hit': _hit()}], project=self.other.id)
		self.assertFalse(Vulnerability.objects.exists())
		self.assertEqual(CVEMatch.objects.get(subdomain=self.sub).template_result, '')

	def test_no_project_persists_nothing(self):
		outcomes = [{'host': 'www.t.test', 'vulnerable': True, 'output': '{}', 'hit': _hit()}]
		self.assertEqual(templategen.record_outcomes(self.cve, outcomes, project=None), 0)
		self.assertFalse(Vulnerability.objects.exists())

	def test_a_hit_without_the_full_nuclei_shape_is_still_recorded(self):
		self._run([{'host': 'www.t.test', 'vulnerable': True, 'output': '{}', 'hit': {'host': 'www.t.test', 'matched-at': 'http://www.t.test/x'}}])
		self.assertEqual(Vulnerability.objects.get().name, 'CVE-2099-5')

	def test_the_same_hit_twice_is_one_finding(self):
		outcomes = [{'host': 'www.t.test', 'vulnerable': True, 'output': '{}', 'hit': _hit()}]
		self._run(outcomes)
		self._run(outcomes)
		self.assertEqual(Vulnerability.objects.count(), 1)


if __name__ == '__main__':
	unittest.main()


class GenerationBudgetTests(TestCase):
	def setUp(self):
		from django.core.cache import cache
		cache.clear()
		ready = mock.patch('agentapi.sentinel_dispatch.nuclei_validate_ready')  # a live scanner could check the template: not what these tests are about
		ready.start()
		self.addCleanup(ready.stop)
		self.provider = mock.Mock(model='m')
		self.provider.name = 'test'
		self.cve = decidable(CVEEntry.objects.create(cve_id='CVE-2099-0101', cvss=9.8, title='t', published_at=timezone.now()))

	def generate(self, cve=None):
		"""Queue one draft; 'written' when the question was queued."""
		job = templategen.generate_template(cve or self.cve)
		return ('written' if job.kind == 'template_generation' else job), None

	def test_one_attempt_per_cve_inside_the_window_whatever_its_outcome(self):
		GeneratedTemplate.objects.create(cve_entry=self.cve, yaml='', status=GeneratedTemplate.STATUS_INVALID)
		with self.assertRaisesRegex(templategen.TemplateBudgetExceeded, 'already attempted'):
			self.generate()
		GeneratedTemplate.objects.update(created_at=timezone.now() - datetime.timedelta(days=8))
		self.assertEqual(self.generate()[0], 'written')

	def test_daily_budget_across_all_cves(self):
		for i in range(templategen.generation_limit('TEMPLATE_GEN_MAX_PER_DAY')):
			other = CVEEntry.objects.create(cve_id=f'CVE-2099-02{i:02d}', title='t', published_at=timezone.now())
			GeneratedTemplate.objects.create(cve_entry=other, yaml='')
		with self.assertRaisesRegex(templategen.TemplateBudgetExceeded, 'daily'):
			self.generate()
		with mock.patch.dict(os.environ, {'CVENGINE_TEMPLATE_GEN_MAX_PER_DAY': '50'}):
			self.assertEqual(self.generate()[0], 'written')

	def test_a_cve_being_written_is_not_written_twice_and_the_lease_is_released(self):
		from django.core.cache import cache
		cache.add(f'cvengine:templategen:{self.cve.pk}', 1)
		with self.assertRaisesRegex(templategen.TemplateBudgetExceeded, 'already being written'):
			self.generate()
		cache.clear()
		self.generate()
		with self.assertRaisesRegex(templategen.TemplateBudgetExceeded, 'already being written'):
			self.generate()  # its question is still open in the AI job queue
		from cveFeed.models import AIJob
		AIJob.objects.update(status='applied')
		self.generate()  # the cache lease of the first call was released

	def test_scan_path_reports_the_budget_instead_of_calling_the_ai(self):
		GeneratedTemplate.objects.create(cve_entry=self.cve, yaml='')
		with mock.patch('cveFeed.validation.resolve_template', return_value=(None, 'no installed template')), mock.patch('cveFeed.templatevalidate.enabled', return_value=True):
			outcome = templategen.run_cve_tests(self.cve, ['www.acme.example'], ai=True, project=None)
		self.assertEqual(outcome['source'], 'none')
		self.assertIn('already attempted', outcome['reason'])
		self.provider.complete.assert_not_called()


class ProviderFailureLedgerTests(TestCase):
	def test_a_failed_provider_call_still_counts_as_the_attempt_for_that_cve(self):
		from django.core.cache import cache
		cache.clear()
		ready = mock.patch('agentapi.sentinel_dispatch.nuclei_validate_ready')
		ready.start()
		self.addCleanup(ready.stop)
		provider = mock.Mock(model='m')
		provider.name = 'test'
		from cvengine.ai_providers import AIProviderError
		from tests import ai_queue
		provider.complete.side_effect = AIProviderError('provider down', category='provider_network')
		cve = decidable(CVEEntry.objects.create(cve_id='CVE-2099-0303', cvss=9.8, title='t', published_at=timezone.now()))
		ai_queue.asking(templategen.generate_template, provider, cve)
		row = GeneratedTemplate.objects.get(cve_entry=cve)
		self.assertEqual(row.status, GeneratedTemplate.STATUS_INVALID)
		self.assertIn('provider_network', row.validation_output)
		self.assertIn('provider_network', row.validation_reason)  # the reason a person reads says why too (it was empty)
		with self.assertRaisesRegex(templategen.TemplateBudgetExceeded, 'already attempted'):  # the next run does not ask again
			templategen.generate_template(cve)
		self.assertEqual(provider.complete.call_count, 1)


class LaunchTimeResolutionTests(TestCase):
	def test_no_name_is_looked_up_here_every_host_goes_to_the_scanner(self):
		"""The server resolves no target name (contract 11): the Sentinel judges every address a name resolves to and reports a refused host as not
		tested, so ``run_template`` hands every host on."""
		seen = []

		def fake(path, hosts, project):
			seen.append(list(hosts))
			return [{'host': h, 'vulnerable': False, 'output': ''} for h in hosts]
		with mock.patch.object(templategen, '_run_on_scanner', side_effect=fake):
			out = templategen.run_template('/t.yaml', ['ok.example.test', 'rebind.example.test', '203.0.113.7:8443'])
		self.assertEqual(seen, [['ok.example.test', 'rebind.example.test', '203.0.113.7:8443']])
		self.assertEqual([o['host'] for o in out], ['ok.example.test', 'rebind.example.test', '203.0.113.7:8443'])
		self.assertEqual(templategen.run_template('/t.yaml', []), [])


class ValidateBeforeSaveTests(TestCase):
	"""The model's draft is asked of the AI reviewer container (cveFeed.ai_jobs); when it lands it is gated here, as before."""

	def setUp(self):  # the generation budget is covered by GenerationBudgetTests
		lease = mock.patch.object(templategen, '_generation_lease', return_value='cvengine:templategen:test')
		lease.start()
		self.addCleanup(lease.stop)
		ready = mock.patch('agentapi.sentinel_dispatch.nuclei_validate_ready')
		ready.start()
		self.addCleanup(ready.stop)
		self.cve = decidable(CVEEntry.objects.create(cve_id='CVE-2024-1234', title='t', original_description='d', summary='', cvss=9.8,
													 affected=[], references=[], published_at=timezone.now()))

	def provider(self, text):
		provider = mock.Mock(model='m')
		provider.name = 'anthropic'
		provider.complete.return_value = text
		return provider

	def test_on_demand_candidate_stays_draft_after_syntax_and_benign_fixture(self):
		from tests import ai_queue
		with mock.patch('agentapi.sentinel_dispatch.try_nuclei_validate', return_value=(True, 'syntax ok', True, 'no benign match')) as checked, \
				mock.patch.object(templategen, 'save_template_file') as install:
			job = ai_queue.asking(templategen.generate_template, self.provider(GOOD), self.cve, candidate_only=True)
		self.assertEqual(job.kind, 'template_generation')
		tmpl = GeneratedTemplate.objects.get(cve_entry=self.cve)
		self.assertEqual((tmpl.status, tmpl.path, tmpl.ai_model), (tmpl.STATUS_DRAFT, '', 'anthropic:m'))
		self.assertIn('positive fixture', tmpl.validation_output)
		checked.assert_called_once()  # the syntax check and the benign fixture ran on the scanner
		install.assert_not_called()

	def test_literal_secrets_in_a_drafted_template_survive_the_round_trip(self):
		"""The reply is a nuclei template: a hardcoded JWT, a Basic credential and a PEM header matcher must reach the saved YAML as written."""
		from tests import ai_queue
		jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk'
		yaml_text = ('id: CVE-2024-1234\ninfo:\n  name: t\n  severity: high\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/x"\n'
					 '    headers:\n      Authorization: "Bearer ' + jwt + '"\n      X-Basic: "Basic YWRtaW46YWRtaW4="\n'
					 '    matchers:\n      - type: word\n        words:\n          - "-----BEGIN RSA PRIVATE KEY-----"\n')
		with mock.patch.object(templategen, 'GENERATED_DIR', '/nonexistent-cvengine-test'), \
				mock.patch('agentapi.sentinel_dispatch.try_nuclei_validate', return_value=(True, 'syntax ok', True, 'no benign match')), \
				mock.patch.object(templategen, 'save_template_file'):
			ai_queue.asking(templategen.generate_template, self.provider('```yaml\n' + yaml_text + '```'), self.cve, candidate_only=True)
		tmpl = GeneratedTemplate.objects.get(cve_entry=self.cve)
		for literal in (jwt, 'Basic YWRtaW46YWRtaW4=', '-----BEGIN RSA PRIVATE KEY-----'):
			self.assertIn(literal, tmpl.yaml)
		self.assertNotIn('[redacted', tmpl.yaml)

	def _generate(self, valid):
		import tempfile
		from tests import ai_queue
		seen = {}
		with tempfile.TemporaryDirectory() as generated:
			def validate(text, project=None):
				seen['generated_during_validation'] = os.listdir(generated)
				seen['validated_text'] = text
				return valid, 'ok' if valid else 'error: bad', True, 'no benign match'
			with mock.patch.object(templategen, 'GENERATED_DIR', generated), mock.patch('agentapi.sentinel_dispatch.try_nuclei_validate', validate):
				ai_queue.asking(templategen.generate_template, self.provider(GOOD), self.cve)
			seen['after'] = os.listdir(generated)
		return GeneratedTemplate.objects.get(cve_entry=self.cve), seen

	def test_syntax_valid_draft_never_reaches_the_scan_path(self):
		tmpl, seen = self._generate(True)
		self.assertEqual(seen['generated_during_validation'], [])
		self.assertEqual(seen['validated_text'], GOOD.strip())  # the scanner checks the text, not a file on this server
		self.assertEqual(seen['after'], [])
		self.assertEqual(tmpl.path, '')
		self.assertEqual(tmpl.status, 'draft')
		with self.assertRaisesRegex(ValueError, 'positive fixture'):
			templategen.generate_template(None, candidate_only=False)

	def test_with_no_scanner_the_ai_is_not_asked_for_a_template_nothing_could_check(self):
		from cvengine.resources import ScannerUnavailable
		from cveFeed.models import AIJob
		with mock.patch('agentapi.sentinel_dispatch.nuclei_validate_ready', side_effect=ScannerUnavailable('nuclei_validate', 'no live built-in scanner')):
			with self.assertRaises(ScannerUnavailable):
				templategen.generate_template(self.cve)
		self.assertFalse(AIJob.objects.exists())

	def test_a_scanner_that_went_away_leaves_a_draft_waiting_for_its_check_never_a_valid_one(self):
		"""The answer was paid for: it is not thrown away (nor the CVE blocked for a week) because no Sentinel could check it at that moment.
		It waits in the syntax stage, and the automatic validator checks it again when a Sentinel can."""
		from cvengine.resources import ScannerUnavailable
		from cveFeed import templatevalidate
		from tests import ai_queue
		with mock.patch('agentapi.sentinel_dispatch.try_nuclei_validate', side_effect=ScannerUnavailable('nuclei_validate', 'gone')):
			ai_queue.asking(templategen.generate_template, self.provider(GOOD), self.cve)
		tmpl = GeneratedTemplate.objects.get(cve_entry=self.cve)
		self.assertEqual((tmpl.status, tmpl.validation_stage, tmpl.path), ('draft', 'syntax', ''))
		self.assertIn('waiting: no Sentinel can run template checks', tmpl.validation_reason)
		self.assertIn('not validated yet', tmpl.validation_output)
		self.assertIsNone(tmpl.validated_at)
		with mock.patch('agentapi.sentinel_dispatch.try_nuclei_validate', return_value=(True, 'ok', True, 'no benign match')), \
				mock.patch('cveFeed.check_evidence.read', return_value=[]), \
				mock.patch.object(templatevalidate, '_ask', return_value='asked') as ask:
			self.assertEqual(templatevalidate.step(tmpl), 'asked')  # the same check again, then on to the fixture
		ask.assert_called_once()
		self.assertEqual(GeneratedTemplate.objects.get(pk=tmpl.pk).validation_stage, 'fixture')

	def test_a_draft_the_static_gate_refuses_is_sent_back_once_with_the_reason(self):
		from tests import ai_queue
		from cveFeed.models import AIJob
		redirecting = GOOD.replace('    matchers:', '    redirects: true\n    matchers:')
		self.assertFalse(static_check(redirecting, 'CVE-2024-1234')[0])
		provider = self.provider(None)
		provider.complete.side_effect = [redirecting, GOOD]
		with mock.patch('agentapi.sentinel_dispatch.try_nuclei_validate', return_value=(True, 'syntax ok', True, 'no benign match')):
			job = ai_queue.asking(templategen.generate_template, provider, self.cve)
		self.assertEqual(provider.complete.call_count, 2)
		user = provider.complete.call_args.args[1]
		self.assertIn('REJECTED by the safety gate', user)
		self.assertIn('redirects', user)  # the reason, fenced with the refused draft
		self.assertIn('<<<REJECTION', user)
		self.assertEqual(AIJob.objects.get(pk=job.pk).attempt, 2)
		tmpl = GeneratedTemplate.objects.get(cve_entry=self.cve)  # one row: the attempt of this CVE
		self.assertEqual(tmpl.status, 'draft')

	def test_the_last_refusal_is_final_and_named(self):
		from tests import ai_queue
		redirecting = GOOD.replace('    matchers:', '    redirects: true\n    matchers:')
		provider = self.provider(redirecting)
		ai_queue.asking(templategen.generate_template, provider, self.cve)
		self.assertEqual(provider.complete.call_count, 1 + templategen.MAX_GATE_REPAIRS)  # the repairs, never one more
		tmpl = GeneratedTemplate.objects.get(cve_entry=self.cve)
		self.assertEqual(tmpl.status, 'invalid')
		self.assertTrue(tmpl.validation_reason.startswith('static check:'))
		self.assertIsNotNone(tmpl.validated_at)

	def test_no_repair_when_the_days_budget_has_no_room_for_it(self):
		from tests import ai_queue
		redirecting = GOOD.replace('    matchers:', '    redirects: true\n    matchers:')
		provider = self.provider(redirecting)
		with mock.patch.dict(os.environ, {'CVENGINE_TEMPLATE_GEN_MAX_PER_DAY': '1'}):
			ai_queue.asking(templategen.generate_template, provider, self.cve)
		self.assertEqual(provider.complete.call_count, 1)
		self.assertEqual(GeneratedTemplate.objects.get(cve_entry=self.cve).status, 'invalid')

	def test_the_tools_own_warning_is_never_the_reason(self):
		sonic = ('WARNING: sonic/ast only supports (go1.17~1.26 and amd64 CPU) or (go1.20~1.26 and arm64 CPU), but your environment is not '
				 'suitable and will fallback to encoding/json')
		with mock.patch('agentapi.sentinel_dispatch.try_nuclei_validate', return_value=(False, sonic + '\n[ERR] template could not be parsed', None, '')):
			from tests import ai_queue
			ai_queue.asking(templategen.generate_template, self.provider(GOOD), self.cve)
		tmpl = GeneratedTemplate.objects.get(cve_entry=self.cve)
		self.assertEqual((tmpl.status, tmpl.validation_reason), ('invalid', '[ERR] template could not be parsed'))
		self.assertEqual(templategen.plain_reason('nuclei exited with status 1: WARNING: sonic/ast only supports x'), 'nuclei exited with status 1')
		self.assertEqual(templategen.plain_reason(sonic, 'the scanner did not accept the template'), 'the scanner did not accept the template')

	def test_an_invalid_template_never_reaches_the_scan_path(self):
		tmpl, seen = self._generate(False)
		self.assertEqual(seen['after'], [])
		self.assertEqual(tmpl.path, '')
		self.assertEqual(tmpl.status, 'invalid')
