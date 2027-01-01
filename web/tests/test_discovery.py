import json
from unittest import mock

from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone

from cvengine_scanner import flags as scan_flags

from cveFeed import activity, discovery
from cveFeed.models import AgentActivity, CVEEntry, DiscoveryEvent
from dashboard.models import Org, Project, UserProfile
from scanEngine.models import EngineType
from startScan.models import IpAddress, Port, ScanActivity, ScanHistory, Subdomain
from targetApp.models import Domain
from tests.discovery_fixtures import sentinel_discovery
from tests.test_tenancy import client_for
from tests.port_stage_stub import port_double

EVENTS = [
	{'type': 'DNS_NAME', 'id': 'D1', 'data': 'example.test', 'host': 'example.test', 'module': 'SEED', 'resolved_hosts': ['192.0.2.1'], 'parent': 'S'},
	{'type': 'DNS_NAME', 'id': 'D2', 'data': 'www.example.test', 'host': 'www.example.test', 'module': 'crt', 'resolved_hosts': ['192.0.2.2'], 'parent': 'D1'},
	{'type': 'OPEN_TCP_PORT', 'id': 'P1', 'data': 'www.example.test:443', 'host': 'www.example.test', 'module': 'shodan_idb', 'parent': 'D2'},
	{'type': 'TECHNOLOGY', 'id': 'T1', 'data': None, 'host': 'www.example.test', 'module': 'shodan_idb', 'parent': 'D2',
	 'data_json': {'host': 'www.example.test', 'technology': 'nginx'}},
]


class DiscoveryTests(TestCase):
	def setUp(self):
		org = Org.objects.create(name='D', slug='d')
		self.project = Project.objects.create(name='P', slug='pd', insert_date=timezone.now(), org=org)
		self.domain = Domain.objects.create(name='example.test', project=self.project, insert_date=timezone.now())
		EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)

	def test_domain_resolving_to_a_blocked_address_is_never_handed_to_a_scanner(self):
		scan = self._scan()
		with mock.patch('cveFeed.tasks.correlate_cves.delay'), \
				mock.patch('targetApp.target_types.blocked_address', return_value=True), \
				mock.patch('agentapi.sentinel_stream.dispatch_stream', side_effect=AssertionError('no task may be created')) as dispatch:
			out = discovery.run_discovery(scan.id)
		self.assertEqual(out['status'], discovery.FAILED)
		self.assertIn('is a loopback, link-local or internal address', out['error'])
		dispatch.assert_not_called()

	def _scan(self):
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay') as queued:
			scan = discovery.start_discovery(self.domain)
		queued.assert_called_once_with(scan.id, 'standard')  # standard is the default
		return scan

	def _hosts(self, count, extra=()):
		events = [{'type': 'DNS_NAME', 'id': f'D{i}', 'data': f'h{i}.example.test', 'host': f'h{i}.example.test', 'module': 'crt',
				   'resolved_hosts': [f'192.0.2.{i + 1}'], 'parent': 'S'} for i in range(count)]
		return events + list(extra)

	def _run_for_web_check(self, events, mode='standard'):
		scan = self._scan()
		with mock.patch('cveFeed.tasks.correlate_cves.delay'), sentinel_discovery(events, mode=mode):
			discovery.run_discovery(scan.id, mode=mode)
		return [a for a in AgentActivity.objects.filter(message__contains='no web page').order_by('id')]

	def test_many_hosts_and_no_web_page_at_all_is_said_in_the_activity_feed_with_where_to_look(self):
		said = self._run_for_web_check(self._hosts(6))
		self.assertEqual(len(said), 1)
		self.assertEqual((said[0].status, said[0].kind, said[0].project_id), ('failed', 'discovery', self.project.id))
		self.assertIn('found 6 hosts but the scanner reported no web page', said[0].message)
		self.assertIn('scan log on the Sentinel that ran it', said[0].message)
		self.assertIn('are not affected', said[0].message)  # the screenshot stage and the route checks make their own requests

	def test_a_discovery_that_reported_a_url_or_an_http_response_says_nothing(self):
		url = {'type': 'URL', 'id': 'U1', 'data': 'https://h0.example.test/', 'host': 'h0.example.test', 'module': 'http', 'parent': 'D0', 'tags': ['status-200']}
		response = {'type': 'HTTP_RESPONSE', 'id': 'R1', 'data': None, 'host': 'h0.example.test', 'module': 'http', 'parent': 'D0',
					'data_json': {'url': 'https://h0.example.test/', 'status_code': 200}}
		self.assertEqual(self._run_for_web_check(self._hosts(6, [url])), [])
		AgentActivity.objects.all().delete()
		self.assertEqual(self._run_for_web_check(self._hosts(6, [response])), [])

	def test_a_few_hosts_or_a_passive_discovery_is_not_a_reason_to_warn(self):
		self.assertEqual(self._run_for_web_check(self._hosts(discovery.MIN_HOSTS_FOR_WEB_CHECK - 1)), [])
		self.assertEqual(self._run_for_web_check(self._hosts(8), mode='passive'), [])  # passive never visits a host

	def test_a_rejected_key_becomes_an_activity_line_naming_the_service(self):
		from cveFeed.models import AgentActivity
		from dashboard.models import ApiCredential
		ApiCredential.objects.create(project=self.project, service='virustotal', value={'api_key': 'vt-bad'})
		scan = self._scan()

		problems = [('virustotal', 'Error with API (401 Unauthorized'), ('crt', 'unrelated module without a key')]
		with mock.patch('cveFeed.tasks.correlate_cves.delay'), sentinel_discovery(EVENTS, problems=problems):
			discovery.run_discovery(scan.id)
		lines = list(AgentActivity.objects.filter(message__contains='key was not accepted').values_list('message', 'status'))
		self.assertEqual(len(lines), 1)  # the module without a configured key is not blamed on a key
		self.assertIn('VirusTotal', lines[0][0])
		self.assertIn('401', lines[0][0])
		self.assertEqual(lines[0][1], 'failed')

	def test_a_module_that_failed_to_set_up_is_one_activity_line_and_discovery_is_otherwise_unchanged(self):
		scan = self._scan()
		hard = [('shotmod', 'Failed to set up the browser. Please install manually.'), ('shotmod', ''), ('other', 'x')]
		with mock.patch('cveFeed.tasks.correlate_cves.delay'), sentinel_discovery(EVENTS, hard_failures=hard):
			out = discovery.run_discovery(scan.id)
		self.assertEqual(out['status'], discovery.SUCCESS)  # a missing module never fails the discovery
		lines = list(AgentActivity.objects.filter(message__startswith='A discovery module failed to set up').order_by('id').values_list('message', 'status'))
		self.assertEqual(lines, [
			('A discovery module failed to set up: shotmod (Failed to set up the browser. Please install manually.); what it covers is missing from this run '
			 '(the browser screenshot stage is separate and not affected)', 'failed'),
			('A discovery module failed to set up: other (x); what it covers is missing from this run (the browser screenshot stage is separate and not affected)', 'failed')])

	def test_a_hard_failure_with_no_reason_says_so(self):
		scan = self._scan()
		with mock.patch('cveFeed.tasks.correlate_cves.delay'), \
				sentinel_discovery(EVENTS, hard_failures=[('shotmod', '')]):
			discovery.run_discovery(scan.id)
		self.assertEqual(AgentActivity.objects.filter(message__contains='shotmod (no reason given)').count(), 1)

	def test_no_activity_line_when_nothing_hard_failed(self):
		from cveFeed.models import AgentActivity
		scan = self._scan()
		with mock.patch('cveFeed.tasks.correlate_cves.delay'), sentinel_discovery(EVENTS):
			discovery.run_discovery(scan.id)
		self.assertFalse(AgentActivity.objects.filter(message__startswith='A discovery module failed').exists())

	def test_streaming_discovery_persists_assets_events_and_activity(self):
		scan = self._scan()
		self.assertEqual(scan.scan_status, -1)  # queued until a worker starts it
		with mock.patch('cveFeed.tasks.correlate_cves.delay') as correlate, sentinel_discovery(EVENTS):
			out = discovery.run_discovery(scan.id)
		self.assertEqual(out['status'], discovery.SUCCESS)
		scan.refresh_from_db()
		self.assertEqual(scan.scan_status, 2)
		self.assertEqual(sorted(Subdomain.objects.filter(scan_history=scan).values_list('name', flat=True)),
			['example.test', 'www.example.test'])
		www = Subdomain.objects.get(scan_history=scan, name='www.example.test')
		self.assertEqual([ip.address for ip in www.ip_addresses.all()], ['192.0.2.2'])
		self.assertEqual([p.number for p in www.ip_addresses.first().ports.all()], [443])  # port linked via the host
		kinds = list(DiscoveryEvent.objects.filter(scan=scan).values_list('type', flat=True))
		self.assertEqual(kinds, ['DNS_NAME', 'DNS_NAME', 'OPEN_TCP_PORT', 'TECHNOLOGY'])
		child = DiscoveryEvent.objects.get(scan=scan, label='www.example.test')
		self.assertEqual((child.parent_host, child.module), ('example.test', 'crt'))
		correlate.assert_called_once_with(scan_history_id=scan.id)
		messages = list(AgentActivity.objects.filter(kind='discovery').order_by('id').values_list('message', 'status'))
		self.assertEqual(messages[-1], ('Discovery of example.test finished: 2 hosts found', 'done'))

	def test_every_batch_is_stored_as_it_arrives_so_the_graph_fills_while_running(self):
		scan = self._scan()
		seen_midway = []
		batches = [[{'type': 'DNS_NAME', 'id': f'X{n}{i}', 'data': f'h{n}{i}.example.test', 'host': f'h{n}{i}.example.test', 'module': 'crt', 'parent': 'S'}
					for i in range(5)] for n in range(3)]
		with mock.patch('cveFeed.tasks.correlate_cves.delay'), \
				sentinel_discovery(batches=batches, after_batch=lambda n: seen_midway.append(Subdomain.objects.filter(scan_history=scan).count())):
			discovery.run_discovery(scan.id)
		self.assertEqual(seen_midway, [5, 10, 15])  # stored before the next batch, not at the end
		self.assertEqual(Subdomain.objects.filter(scan_history=scan).count(), 15)

	def test_several_port_rows_with_the_same_number_do_not_break_persistence(self):
		Port.objects.create(number=443, product='nginx', version='1.18')
		Port.objects.create(number=443, product='apache', version='2.4')  # enrichment stores one row per product
		scan = self._scan()
		with mock.patch('cveFeed.tasks.correlate_cves.delay'), sentinel_discovery(EVENTS):
			out = discovery.run_discovery(scan.id)
		self.assertEqual(out['status'], discovery.SUCCESS, out)
		# each IP gets its own row: the other hosts' nginx and apache rows are never adopted (their product would bleed in)
		self.assertEqual(Port.objects.filter(number=443).count(), 3)
		self.assertEqual(Port.objects.filter(number=443, product='').count(), 1)

	def test_failure_ends_the_scan_visibly_never_stuck_running(self):
		scan = self._scan()
		with mock.patch('cveFeed.tasks.correlate_cves.delay') as correlate, \
				sentinel_discovery([EVENTS[0]], error=RuntimeError('the stream broke')):
			out = discovery.run_discovery(scan.id)
		self.assertEqual(out['status'], discovery.FAILED)
		scan.refresh_from_db()
		self.assertEqual((scan.scan_status, scan.error_message), (0, 'the stream broke'))
		correlate.assert_not_called()
		self.assertEqual(AgentActivity.objects.filter(kind='discovery').order_by('-id').first().status, 'failed')

	def test_a_run_that_stopped_part_way_keeps_what_it_found_and_the_scan_goes_on_without_counting_as_a_finished_discovery(self):
		from cveFeed.models import ServiceRun
		scan = self._scan()
		with mock.patch('cveFeed.tasks.correlate_cves.delay'), \
				sentinel_discovery([EVENTS[0]], incomplete='the lease expired after producing partial results'):
			out = discovery.run_discovery(scan.id)
		# the hosts it found are the scan's (a failed scan's hosts are not the domain's current inventory), the discovery stage says it was cut short,
		# and it is not coverage another target may reuse
		self.assertEqual(out['status'], discovery.SUCCESS)
		self.assertIn('partial results', out['partial'])
		self.assertTrue(Subdomain.objects.filter(scan_history=scan, name='example.test').exists())
		self.assertTrue(DiscoveryEvent.objects.filter(scan=scan, label='example.test').exists())
		stage = ScanActivity.objects.get(scan_of=scan, name='bbot_discovery')
		self.assertEqual(stage.status, discovery.FAILED)
		self.assertIn('partial results', stage.error_message)
		self.assertFalse(ServiceRun.objects.filter(service='bbot', scan=scan, status='done').exists())

	def test_a_failure_with_nothing_found_still_fails_the_scan(self):
		scan = self._scan()
		with mock.patch('cveFeed.tasks.correlate_cves.delay'), \
				sentinel_discovery([], error=RuntimeError('the Sentinel reported it failed')):
			out = discovery.run_discovery(scan.id)
		self.assertEqual(out['status'], discovery.FAILED)

	def test_a_finished_deep_run_is_recorded_for_the_weekly_sweep_and_a_standard_one_is_not(self):
		from cveFeed.models import ServiceRun
		scan = self._scan()
		with mock.patch('cveFeed.tasks.correlate_cves.delay'):
			with sentinel_discovery(EVENTS, mode='standard'):
				discovery.run_discovery(scan.id, mode='standard')
			self.assertFalse(ServiceRun.objects.filter(service='bbot-deep').exists())
			with sentinel_discovery(EVENTS, mode='deep'):
				discovery.run_discovery(scan.id, mode='deep')
			self.assertEqual(list(ServiceRun.objects.filter(service='bbot-deep').values_list('asset', flat=True)), [self.domain.name])
			ServiceRun.objects.filter(service='bbot-deep').delete()
			with sentinel_discovery(EVENTS, mode='passive'):  # asked deep, run as the lighter mode: not a deep run
				discovery.run_discovery(scan.id, mode='deep')
			self.assertFalse(ServiceRun.objects.filter(service='bbot-deep').exists())

	def test_with_no_scanner_able_to_take_it_the_scan_waits_and_nothing_runs_here(self):
		from tests.fake_scanner import LocalFallback, assert_ran_nowhere_locally
		scan = self._scan()
		for fallback in ('none', 'all', None):  # the kind has no local path, whatever CVENGINE_LOCAL_FALLBACK says
			with self.subTest(fallback=fallback), LocalFallback(fallback), mock.patch('cveFeed.tasks.correlate_cves.delay') as correlate:
				assert_ran_nowhere_locally(self, 'bbot_discovery')
				out = discovery.run_discovery(scan.id)
				self.assertEqual(out['status'], discovery.FAILED)
				self.assertIn('waiting for a scanner', out['error'])
				correlate.assert_not_called()
		self.assertFalse(Subdomain.objects.filter(scan_history=scan).exists())
		self.assertFalse(__import__('cveFeed.models', fromlist=['ServiceRun']).ServiceRun.objects.filter(service='bbot').exists())  # nothing recorded as done


class ScreenshotPersistenceTests(TestCase):
	"""The screenshots a Sentinel sends with its batches (``sentinel_stream.clean_partial`` checked them) are stored on the matching host."""

	PNG = __import__('base64').b64encode(b'\x89PNG\r\n\x1a\nfake-bytes').decode()

	def setUp(self):
		import tempfile
		org = Org.objects.create(name='S', slug='s-shot')
		self.project = Project.objects.create(name='P', slug='p-shot', insert_date=timezone.now(), org=org)
		self.domain = Domain.objects.create(name='example.test', project=self.project, insert_date=timezone.now())
		EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
		self.media_root = tempfile.mkdtemp()
		self.addCleanup(lambda: __import__('shutil').rmtree(self.media_root, ignore_errors=True))

	def _scan(self):
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay'):
			return discovery.start_discovery(self.domain)

	def test_a_screenshot_is_written_and_set_on_the_subdomain(self):
		import os
		scan = self._scan()
		Subdomain.objects.create(scan_history=scan, name='www.example.test')
		with self.settings(MEDIA_ROOT=self.media_root):
			discovery.persist_screenshot_blobs(scan, [{'host': 'www.example.test', 'filename': 'shot.png', 'content_type': 'image/png', 'data': self.PNG}])
		sub = Subdomain.objects.get(scan_history=scan, name='www.example.test')
		self.assertRegex(sub.screenshot_path, rf'^example\.test_{scan.id}/screenshots/sentinel-[0-9a-f]{{32}}\.png$')  # the server's name, never the Sentinel's
		with open(os.path.join(self.media_root, sub.screenshot_path), 'rb') as f:
			self.assertEqual(f.read(), b'\x89PNG\r\n\x1a\nfake-bytes')

	def test_an_unknown_host_or_an_unsafe_name_is_skipped_not_fatal(self):
		scan = self._scan()
		Subdomain.objects.create(scan_history=scan, name='www.example.test')
		with self.settings(MEDIA_ROOT=self.media_root):
			discovery.persist_screenshot_blobs(scan, [{'host': 'nobody.example.test', 'filename': 'x.png', 'content_type': 'image/png', 'data': self.PNG},
													  {'host': 'www.example.test', 'filename': 'x.png', 'content_type': 'image/png', 'data': '!!not base64!!'},
													  {'host': 'www.example.test', 'filename': 'x.png', 'content_type': 'image/jpeg', 'data': self.PNG},
													  {'host': 'www.example.test', 'filename': 'x.png', 'content_type': 'image/png',
													   'data': __import__('base64').b64encode(b'<svg onload=alert(1)>').decode()}])
		self.assertEqual(Subdomain.objects.filter(screenshot_path__isnull=False).count(), 0)


class DiscoveryApiCredentialWiringTests(TestCase):
	"""A project's (or its organization's) Shodan/Censys/etc. keys must reach the scanner by reference, never in the task itself."""

	def setUp(self):
		self.org = Org.objects.create(name='K', slug='k')
		self.project = Project.objects.create(name='K', slug='pk2', insert_date=timezone.now(), org=self.org)
		self.domain = Domain.objects.create(name='keyed.test', project=self.project, insert_date=timezone.now())
		EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)

	def _dispatched(self):
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay'):
			scan = discovery.start_discovery(self.domain)
		seen = {}
		with mock.patch('cveFeed.tasks.correlate_cves.delay'), sentinel_discovery(EVENTS, seen=seen):
			discovery.run_discovery(scan.id)
		return seen

	def test_configured_keys_are_named_by_reference_for_the_scanners_the_gate_allows(self):
		from dashboard.models import ApiCredential
		ApiCredential.objects.create(org=self.org, service='shodan', value={'api_key': 'sk-live'})
		seen = self._dispatched()
		self.assertTrue(seen['target']['api_keys'])
		self.assertEqual((seen['secret_ref'], seen['bbot_keys'], seen.get('builtin_only', False)), (f'bbotkeys:{self.project.pk}', True, False))  # no longer the built-in scanner alone (sentinel_stream.key_delivery_decision decides)
		self.assertNotIn('sk-live', json.dumps(seen['target']))

	def test_no_keys_configured_means_no_reference_and_any_scanner_may_take_it(self):
		seen = self._dispatched()
		self.assertFalse(seen['target']['api_keys'])
		self.assertEqual((seen['secret_ref'], seen['bbot_keys'], seen.get('builtin_only', False)), (None, False, False))


class TrufflehogBountyTests(TestCase):
	"""bbot's live-verifying trufflehog module runs in every project's discovery by default (CVENGINE_BBOT_TRUFFLEHOG=0 turns it off), except a bug bounty project's."""

	def setUp(self):
		self.org = Org.objects.create(name='T', slug='truffle')
		self.project = Project.objects.create(name='T', slug='ptruffle', insert_date=timezone.now(), org=self.org)
		self.domain = Domain.objects.create(name='truffle.test', project=self.project, insert_date=timezone.now())
		EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)

	def run_with(self, env):
		"""Whether the dispatched task says the secret-verifying module may run."""
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay'):
			scan = discovery.start_discovery(self.domain)
		seen = {}
		with mock.patch.dict('os.environ', {'CVENGINE_BBOT_TRUFFLEHOG': env}), mock.patch('cveFeed.tasks.correlate_cves.delay'), \
				sentinel_discovery(EVENTS, seen=seen):
			discovery.run_discovery(scan.id)
		return seen['target']

	def bounty(self):
		from cveFeed.models import BountyEngagement, BountyProgram
		program = BountyProgram.objects.create(platform='hackerone', handle='acme-t', name='Acme')
		BountyEngagement.objects.create(project=self.project, program=program, status='active')

	def test_on_by_default_with_the_downloads_it_reads(self):
		target = self.run_with('')
		self.assertTrue(target['trufflehog'])
		self.assertNotIn('trufflehog', target['exclude_modules'])
		for module in ('trufflehog', 'git_clone', 'docker_pull', 'dockerhub'):
			self.assertIn(module, target['modules'], module)

	def test_the_operator_can_turn_it_off(self):
		target = self.run_with('0')
		self.assertEqual(target['trufflehog'], False)
		self.assertIn('trufflehog', target['exclude_modules'])
		self.assertNotIn('trufflehog', target['modules'])

	def test_a_bug_bounty_project_never_gets_it_even_with_the_setting_on(self):
		from cvengine.discovery_events import trufflehog_allowed
		self.bounty()
		with mock.patch.dict('os.environ', {'CVENGINE_BBOT_TRUFFLEHOG': '1'}):
			self.assertFalse(trufflehog_allowed(self.project.id))
			self.assertTrue(trufflehog_allowed(None))
		self.assertFalse(self.run_with('1')['trufflehog'])
		self.assertFalse(self.run_with('')['trufflehog'])


class ActivityTests(TestCase):
	def test_step_runs_then_settles_and_failure_is_recorded(self):
		with activity.step('feed', 'Reading') as handle:
			running = AgentActivity.objects.get(message='Reading')
			self.assertEqual(running.status, 'running')
			handle.done_message = 'Read 3 CVEs'
		done = AgentActivity.objects.get(pk=running.pk)
		self.assertEqual((done.status, done.message), ('done', 'Read 3 CVEs'))
		self.assertIsNotNone(done.finished_at)
		with self.assertRaises(ValueError):
			with activity.step('confirm', 'Thinking'):
				raise ValueError('nope')
		self.assertEqual(AgentActivity.objects.get(kind='confirm').status, 'failed')

	def test_log_never_raises(self):
		with mock.patch('cveFeed.models.AgentActivity.objects') as objects:
			objects.create.side_effect = RuntimeError('db down')
			self.assertIsNone(activity.log('feed', 'x'))

	def test_pipeline_steps_are_narrated(self):
		from cveFeed.autofire import fire_for_cve
		org = Org.objects.create(name='A', slug='a')
		project = Project.objects.create(name='P', slug='pa', insert_date=timezone.now(), org=org)
		domain = Domain.objects.create(name='af.test', project=project, insert_date=timezone.now())
		sub = Subdomain.objects.create(name='www.af.test', target_domain=domain)
		ip = IpAddress.objects.create(address='192.0.2.9')
		sub.ip_addresses.add(ip)
		ip.ports.add(Port.objects.create(number=80, product='nginx', version='1.18.0'))
		cve = CVEEntry.objects.create(cve_id='CVE-2099-5', kev=True, cvss=9.8, published_at=timezone.now(),
			affected=[{'product': 'nginx', 'ranges': [{'introduced': '1.0.0', 'fixed': '1.20.0'}]}])
		calls = []
		fire_for_cve(cve, 1, 3, test_dispatcher=lambda *a: calls.append(a))
		texts = [m for m, in AgentActivity.objects.order_by('id').values_list('message')]
		self.assertTrue(any('is FIRE: looking for exposed hosts' in t or 'identified 1 target' in t for t in texts))
		self.assertTrue(any('Testing 1 host(s) of af.test for CVE-2099-5' in t for t in texts))
		self.assertEqual(calls[0][2], project.id)  # project travels to the template step
		self.assertEqual(AgentActivity.objects.get(cve_id='CVE-2099-5', kind='target').status, 'done')


class WelcomeApiTests(TestCase):
	def setUp(self):
		self.root = User.objects.create_superuser('wroot', 'w@x.io', 'x')
		self.c = client_for(self.root)

	def call(self, method, path, body=None):
		fn = getattr(self.c, method.lower())
		r = fn(f'/cve/api/welcome/{path}', json.dumps(body) if body is not None else None, content_type='application/json') if method != 'GET' else fn(f'/cve/api/welcome/{path}')
		return r.status_code, r.json()

	def test_wizard_renames_the_starter_org_and_project_in_place(self):
		Org.objects.get_or_create(slug='default', defaults={'name': 'Default'})
		Project.objects.create(name='Default', slug='default', insert_date=timezone.now(), org=Org.objects.get(slug='default'))
		self.assertEqual(self.call('GET', 'state')[1]['org']['named'], False)
		self.assertEqual(self.call('POST', 'org', {'name': 'x'})[0], 400)  # too short
		status, s = self.call('POST', 'org', {'name': 'Acme Security'})
		self.assertEqual((status, s['org']['name']), (200, 'Acme Security'))
		self.assertEqual(Org.objects.filter(slug='default').count(), 1)  # renamed, not duplicated
		status, s = self.call('POST', 'project', {'name': 'Production'})
		self.assertEqual((s['project']['name'], s['project']['slug']), ('Production', 'production'))
		self.assertEqual(Project.objects.count(), 1)

	def test_first_target_requires_authorization_and_starts_discovery(self):
		Org.objects.get_or_create(slug='default', defaults={'name': 'Default'})
		self.call('POST', 'org', {'name': 'Acme'})
		self.call('POST', 'project', {'name': 'Prod'})
		EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
		self.assertEqual(self.call('POST', 'target', {'value': 'example.org'})[0], 400)  # not confirmed
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay') as queued:
			status, r = self.call('POST', 'target', {'value': 'example.org', 'authorized': True})
		self.assertEqual((status, r['created']), (200, ['example.org']))
		self.assertTrue(r['scan_id'])
		queued.assert_called_once()
		self.assertEqual(self.call('POST', 'target', {'value': 'not a target', 'authorized': True})[0], 400)
		self.call('POST', 'finish')
		self.assertTrue(UserProfile.objects.get(user=self.root).onboarded)
		self.assertTrue(self.call('GET', 'state')[1]['onboarded'])


	def _wizard_project(self):
		Org.objects.get_or_create(slug='default', defaults={'name': 'Default'})
		self.call('POST', 'org', {'name': 'Acme'})
		self.call('POST', 'project', {'name': 'Prod'})

	def test_a_missing_engine_is_a_retryable_message_and_the_retry_starts_discovery(self):
		self._wizard_project()
		status, r = self.call('POST', 'target', {'value': 'example.org', 'authorized': True})
		self.assertEqual(status, 503)
		self.assertIn('try again', r['error'])
		self.assertTrue(Domain.objects.filter(name='example.org').exists())  # the target was kept
		EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay') as queued:
			status, r = self.call('POST', 'target', {'value': 'example.org', 'authorized': True})
			self.assertEqual((status, r['created'], r['already_exists']), (200, [], ['example.org']))
			self.assertTrue(r['scan_id'])
			again = self.call('POST', 'target', {'value': 'example.org', 'authorized': True})[1]
		self.assertEqual(again['scan_id'], r['scan_id'])  # still the one scan: starting is safe to repeat
		queued.assert_called_once()

	def test_keys_are_saved_without_ever_being_returned(self):
		from dashboard.models import ApiCredential
		self._wizard_project()
		status, r = self.call('POST', 'keys', {'keys': {'shodan': ' SECRETSHODAN ', 'virustotal': '', 'github': 'not-offered'}})
		self.assertEqual((status, r), (200, {'saved': ['shodan']}))
		cred = ApiCredential.objects.get(service='shodan')
		self.assertEqual(cred.value, {'api_key': 'SECRETSHODAN'})
		self.assertEqual(cred.project.slug, 'prod')
		self.assertFalse(ApiCredential.objects.filter(service__in=['virustotal', 'github']).exists())
		self.assertNotIn('SECRETSHODAN', json.dumps(self.call('GET', 'state')[1]))

	def test_saving_no_keys_is_fine_and_a_non_superuser_is_refused(self):
		self._wizard_project()
		self.assertEqual(self.call('POST', 'keys', {'keys': {}}), (200, {'saved': []}))
		other = client_for(User.objects.create_user('plain', 'p@x.io', 'x'))
		self.assertEqual(other.post('/cve/api/welcome/keys', '{}', content_type='application/json').status_code, 403)


NUCLEI_LINES = [
	{'template': 'http/technologies/nginx-version.yaml', 'template-id': 'nginx-version', 'type': 'http',
	 'info': {'name': 'nginx version', 'severity': 'info', 'description': 'nginx detected', 'tags': ['tech', 'nginx']},
	 'host': 'https://www.example.test', 'matched-at': 'https://www.example.test/', 'matcher-name': 'v'},
	{'template': 'http/cves/CVE-2099-1.yaml', 'template-id': 'CVE-2099-1', 'type': 'http',
	 'info': {'name': 'Example RCE', 'severity': 'critical', 'description': 'bad',
	          'classification': {'cve-id': ['cve-2099-1'], 'cwe-id': ['cwe-77'], 'cvss-score': 9.8}, 'reference': ['https://x']},  # nuclei's own keys and case
	 'host': 'www.example.test:8443', 'matched-at': 'https://www.example.test:8443/x'},
]


class NucleiStageTests(TestCase):
	def setUp(self):
		org = Org.objects.create(name='N', slug='n')
		self.project = Project.objects.create(name='P', slug='pn', insert_date=timezone.now(), org=org)
		self.domain = Domain.objects.create(name='example.test', project=self.project, insert_date=timezone.now())
		EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)

	def test_pure_target_building_and_host_parsing(self):
		from cveFeed import nuclei_scan as ns
		self.assertEqual(ns.build_targets({'b.test', 'a.test'}, {'192.0.2.1'}, {('a.test', 443), ('a.test', 8080), ('a.test', 80)}),
			['a.test', 'b.test', '192.0.2.1', 'a.test:8080'])  # default ports add nothing; other ports become host:port
		self.assertEqual(ns.host_of({'host': 'https://Www.Example.test:8443/x'}), 'www.example.test')
		self.assertEqual(ns.host_of({'host': 'www.example.test:8443'}), 'www.example.test')
		self.assertEqual(ns.host_of({'host': 'www.example.test'}), 'www.example.test')
		self.assertIn('info', scan_flags.NUCLEI_SEVERITIES.split(','))  # info severity is scanned

	def _pipeline(self, events=EVENTS, **overrides):
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay'):
			scan = discovery.start_discovery(self.domain)
		kwargs = dict(light_stream=lambda path, **k: iter([]), targeted_stream=lambda path, **k: iter([]),
			port_stage_run=port_double(), db_exposure_checks={}, provider=None)
		discover = overrides.pop('discover', None) or sentinel_discovery(events)
		kwargs.update(overrides)
		with mock.patch('cveFeed.tasks.run_hygiene_task.delay'), discover:
			return scan, discovery.run_pipeline(scan.id, **kwargs)

	def test_a_run_that_stopped_part_way_still_runs_the_later_stages_on_what_it_found(self):
		ran = []

		def nmap(targets):
			ran.append(list(targets))
			return ''
		scan, out = self._pipeline(discover=sentinel_discovery([EVENTS[0]], incomplete='the lease expired after producing partial results'), port_stage_run=port_double(nmap))
		scan.refresh_from_db()
		self.assertEqual(scan.scan_status, 2)  # the hosts it found are the domain's current inventory
		self.assertIn('bbot_discovery', out['failed_stages'])  # and the cut-short discovery is on record
		self.assertIn('bbot_discovery', scan.error_message)
		self.assertTrue(Subdomain.objects.filter(scan_history=scan, name='example.test').exists())
		self.assertTrue(ran, 'nmap did not run on what the discovery found')

	def test_nuclei_results_persist_including_info(self):
		from startScan.models import Vulnerability
		scan, out = self._pipeline(targeted_stream=lambda path, **k: iter(NUCLEI_LINES))
		self.assertEqual(out['nuclei_targeted']['findings'], 2)
		vulns = {v.name: v for v in Vulnerability.objects.filter(scan_history=scan)}
		self.assertEqual((vulns['nginx version'].severity, vulns['Example RCE'].severity), (0, 4))  # info is kept
		self.assertEqual(vulns['Example RCE'].subdomain.name, 'www.example.test')
		self.assertEqual([c.name for c in vulns['Example RCE'].cve_ids.all()], ['CVE-2099-1'])
		scan.refresh_from_db()
		self.assertEqual(scan.scan_status, 2)  # finished only after the targeted pass
		names = list(AgentActivity.objects.order_by('id').values_list('message', flat=True))
		self.assertTrue(any('Nuclei confirmed Example RCE (critical) on www.example.test' in m for m in names))
		self.assertTrue(any(m.startswith('Nuclei finished example.test: 2 findings') for m in names))
		# running the blanket runner again does not duplicate findings
		from cveFeed import nuclei_scan
		again = nuclei_scan.run_nuclei(scan.id, stream=lambda path: iter(NUCLEI_LINES))
		self.assertEqual(again['findings'], 0)
		self.assertEqual(Vulnerability.objects.filter(scan_history=scan).count(), 2)

	def test_scan_stays_running_until_the_targeted_pass_is_done_and_its_errors_do_not_fail_discovery(self):
		from startScan.models import ScanActivity

		def boom(path, **kwargs):
			raise RuntimeError('nuclei crashed')
			yield
		scan, out = self._pipeline(targeted_stream=boom)
		self.assertEqual(out['nuclei_targeted']['error'], 'nuclei crashed')
		scan.refresh_from_db()
		self.assertEqual(scan.scan_status, 2)  # discovery results stand
		self.assertEqual(ScanActivity.objects.get(scan_of=scan, name='nuclei_targeted_scan').status, 0)

	def test_the_network_detection_pass_runs_after_the_light_pass_and_before_correlation_when_there_is_a_port_for_it(self):
		from unittest import mock as _mock
		from cveFeed import network_detection
		from startScan.models import ScanActivity
		sent = []

		def run(scan_id, stream, force=False):
			sent.append((scan_id, stream, force))
			return {'targets': 1, 'sent': 1, 'ports': 1, 'readings': 0, 'hosts': {}}
		with _mock.patch.object(network_detection, 'has_work', return_value=True), _mock.patch.object(network_detection, 'run_for_scan', side_effect=run), \
				_mock.patch('agentapi.sentinel_dispatch.wrap_nuclei_stream', return_value='the light stream of a Sentinel') as wrap:
			scan, out = self._pipeline(light_stream=lambda path, **k: iter([]), targeted_stream=lambda path, **k: iter([]))
		names = list(ScanActivity.objects.filter(scan_of=scan).order_by('id').values_list('name', flat=True))
		self.assertLess(names.index('nuclei_light_scan'), names.index('nuclei_netdetect_scan'))
		self.assertLess(names.index('nuclei_netdetect_scan'), names.index('cve_correlation'))
		self.assertEqual(ScanActivity.objects.get(scan_of=scan, name='nuclei_netdetect_scan').title, 'Nuclei network detection pass')
		self.assertEqual(sent, [(scan.id, 'the light stream of a Sentinel', False)])  # a Sentinel's stream, never the test's light one
		wrap.assert_called_once_with(scan, 'nuclei_light')
		self.assertEqual(out['network_detection']['ports'], 1)

	def test_stages_run_in_order_and_the_light_pass_comes_before_the_targeted_one(self):
		from startScan.models import ScanActivity
		calls = []
		scan, out = self._pipeline(light_stream=lambda path, **k: calls.append('light') or iter([]),
			targeted_stream=lambda path, **k: calls.append('targeted') or iter([]))
		self.assertEqual(list(ScanActivity.objects.filter(scan_of=scan).order_by('id').values_list('name', flat=True)),
			['bbot_discovery', 'nmap_scan', 'web_screenshot', 'db_exposure_scan', 'nuclei_light_scan', 'route_auth_scan', 'secrets_scan', 'ssh_probe', 'version_probes', 'java_runtime', 'version_sources', 'wpscan', 'cve_correlation', 'nuclei_targeted_scan', 'triage', 'asset_changes'])
		self.assertEqual(calls, ['light', 'targeted'])
		self.assertEqual(ScanActivity.objects.get(scan_of=scan, name='triage').title, 'AI triage and validation')
		self.assertEqual(ScanActivity.objects.get(scan_of=scan, name='nuclei_light_scan').title, 'Nuclei HTTP and technology pass')
		self.assertEqual(ScanActivity.objects.get(scan_of=scan, name='nuclei_targeted_scan').title, 'AI-targeted nuclei scan')
		self.assertEqual(set(ScanActivity.objects.filter(scan_of=scan).values_list('status', flat=True)), {2})

	MYSQL_XML = """<?xml version="1.0"?><nmaprun><host><address addr="192.0.2.2" addrtype="ipv4"/><ports><port protocol="tcp" portid="3306">
		<state state="open"/><service name="mysql" product="MySQL" version="8.0"/></port></ports></host>
		<runstats><finished exit="success"/></runstats></nmaprun>"""
	WORDPRESS = {'template-id': 'tech-detect', 'matcher-name': 'WordPress', 'host': 'https://www.example.test',
	             'info': {'name': 'Wappalyzer Technology Detection', 'severity': 'info'}}

	def test_the_targeted_pass_gets_tags_from_nmap_and_the_light_pass_and_works_without_an_ai(self):
		from startScan.models import Subdomain
		seen = []

		def targeted(path, **kwargs):
			seen.append((sorted(kwargs['tags']), open(path).read().split(), kwargs.get('severities')))
			return iter([])
		scan, out = self._pipeline(port_stage_run=port_double(lambda targets: self.MYSQL_XML), light_stream=lambda path, **k: iter([self.WORDPRESS]),
			targeted_stream=targeted)
		self.assertEqual(seen, [(['cms', 'mysql', 'nginx', 'wordpress'], ['www.example.test', 'www.example.test:3306'], None)])
		self.assertEqual(out['nuclei_light']['techs'], {'www.example.test': ['WordPress']})
		self.assertEqual(sorted(t.name for t in Subdomain.objects.get(scan_history=scan, name='www.example.test').technologies.all()),
			['WordPress', 'nginx'])  # the light pass writes onto the same Technology rows bbot fills
		names = list(AgentActivity.objects.order_by('id').values_list('message', flat=True))
		self.assertTrue(any(m.startswith('nuclei targeted scan of www.example.test:') and '(from bbot, nmap 3306 MySQL 8.0, light pass)' in m
			for m in names), names)

	def _answer_targeting(self, fake):
		"""Play the reviewer container for the nuclei targeting questions only (tests/ai_queue.py): the triage questions the pipeline queued too
		are not this test's."""
		from cveFeed import ai_jobs
		from tests import ai_queue
		for job in ai_jobs.next_jobs(ai_jobs.BATCH_MAX):
			if job['kind'] == 'nuclei_targeting':
				ai_jobs.submit(job['id'], ai_queue.answer(job, fake))
				ai_jobs.apply(job['id'])

	def _fresh_ai(self):
		from django.core.cache import cache
		from cveFeed import nuclei_templates
		from tests import ai_queue
		cache.clear()  # the AI's choices and a failed request are kept in the shared cache
		nuclei_templates._failed.clear()
		self.addCleanup(cache.clear)
		self.addCleanup(nuclei_templates._failed.clear)
		ai_queue.configure()

	def test_an_ai_reply_naming_unknown_tags_or_severities_is_dropped(self):
		"""The scan does not wait for the AI: its answer is used by the next scan of the same hosts, and only what is installed survives."""
		self._fresh_ai()
		fake = mock.Mock(model='m')
		fake.name = 'anthropic'
		fake.complete.return_value = '{"0": {"tags": ["php", "not-a-real-tag", "x; rm -rf /"], "severities": ["high", "bogus"]}}'
		seen = []

		def targeted(path, **kwargs):
			seen.append((sorted(kwargs['tags']), kwargs.get('severities')))
			return iter([])
		self._pipeline(provider=False, targeted_stream=targeted)
		self.assertEqual(seen, [(['nginx'], None)])  # this scan: the static table
		names = list(AgentActivity.objects.order_by('id').values_list('message', flat=True))
		self.assertTrue(any('the AI reviewer container was asked to choose tags for 1 host profile(s)' in m for m in names), names)
		self._answer_targeting(fake)
		self._pipeline(provider=False, targeted_stream=targeted)
		self.assertEqual(seen[1], (['nginx', 'php'], ['high']))  # the next scan: the static tag stays, the unknown ones are gone

	def test_a_model_that_answers_with_no_text_leaves_the_scan_on_the_standard_templates_and_says_why(self):
		from cvengine import ai_providers
		self._fresh_ai()
		fake = mock.Mock(model='m')
		fake.name = 'anthropic'
		fake.complete.side_effect = ai_providers.AIProviderError('no text', category='output_truncated', stop_reason='max_tokens')
		seen = []

		def targeted(path, **kwargs):
			seen.append(sorted(kwargs['tags']))
			return iter([])
		self._pipeline(provider=False, targeted_stream=targeted)
		with self.assertLogs('cveFeed.nuclei_templates', 'WARNING'):
			self._answer_targeting(fake)
		scan, out = self._pipeline(provider=False, targeted_stream=targeted)
		self.assertEqual(seen, [['nginx']])  # the static table's tag: the targeted pass ran (the second scan reuses what it covered)
		scan.refresh_from_db()
		self.assertEqual(scan.scan_status, 2)
		names = list(AgentActivity.objects.order_by('id').values_list('message', flat=True))
		self.assertTrue(any('The model answered with no text (it stopped at the token limit); not asked again for' in m and
		                    'the scan used the standard templates' in m for m in names), names)

	def test_a_fire_cve_match_runs_its_template_test(self):
		from cveFeed import nuclei_scan
		from cveFeed.models import CVEEntry, CVEMatch
		scan = ScanHistory.objects.create(domain=self.domain, scan_type=EngineType.objects.first(), start_scan_date=timezone.now(), scan_status=1)
		sub = Subdomain.objects.create(scan_history=scan, target_domain=self.domain, name='www.example.test')
		hot = CVEEntry.objects.create(cve_id='CVE-2099-7', kev=True, cvss=9.8, published_at=timezone.now())
		cold = CVEEntry.objects.create(cve_id='CVE-2099-8', cvss=2.0, published_at=timezone.now())
		for cve in (hot, cold):
			CVEMatch.objects.create(cve_entry=cve, subdomain=sub, scan_history=scan, confidence=0.9, ai_verdict='affected')
		calls = []
		out = nuclei_scan.run_targeted_nuclei(scan.id, stream=lambda path, **k: iter([]), provider=None,
			cve_runner=lambda cve, hosts, ai=False, project=None: calls.append((cve.cve_id, hosts, project)) or
				{'results': [{'host': hosts[0], 'vulnerable': True}]})
		self.assertEqual(calls, [('CVE-2099-7', ['www.example.test'], self.project.id)])  # fire and smoke only
		self.assertEqual((out['cves'], out['vulnerable']), (1, [('CVE-2099-7', 'www.example.test')]))
		again = nuclei_scan.run_targeted_nuclei(scan.id, stream=lambda path, **k: iter([]), provider=None,
			cve_runner=lambda *a, **k: self.fail('a host checked for this CVE inside the TTL is not checked again'))
		self.assertEqual(again['cve_hosts'], 0)

	def test_discovery_findings_become_scanner_findings(self):
		from startScan.models import Vulnerability
		events = EVENTS + [{'type': 'VULNERABILITY', 'id': 'V1', 'data': None, 'host': 'www.example.test', 'module': 'baddns', 'parent': 'D2',
			'data_json': {'host': 'www.example.test', 'severity': 'HIGH', 'description': 'Subdomain takeover: dangling CNAME', 'url': 'https://www.example.test'}}]
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay'):
			scan = discovery.start_discovery(self.domain)
		with mock.patch('cveFeed.tasks.correlate_cves.delay'), sentinel_discovery(events):
			discovery.run_discovery(scan.id)
		v = Vulnerability.objects.get(scan_history=scan)
		self.assertEqual((v.name, v.severity, v.source), ('Subdomain takeover', 3, 'bbot'))


class OneDiscoveryPerTargetTests(TestCase):
	"""Many copies of one target's pipeline ran at once on a small server and starved each other of memory."""

	def setUp(self):
		org = Org.objects.create(name='D', slug='d-one')
		project = Project.objects.create(name='Dp', slug='dp-one', insert_date=timezone.now(), org=org)
		self.domain = Domain.objects.create(name='once.example', project=project, insert_date=timezone.now())
		EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)

	def test_a_second_start_returns_the_scan_already_running(self):
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay') as queued:
			first = discovery.start_discovery(self.domain)
			again = discovery.start_discovery(self.domain)
		self.assertEqual(first.id, again.id)
		self.assertEqual(queued.call_count, 1)  # nothing was queued the second time

	def test_a_finished_scan_does_not_block_the_next(self):
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay') as queued:
			first = discovery.start_discovery(self.domain)
			first.scan_status = discovery.SUCCESS
			first.save()
			second = discovery.start_discovery(self.domain)
		self.assertNotEqual(first.id, second.id)
		self.assertEqual(queued.call_count, 2)

	def test_only_one_pipeline_runs_per_target(self):
		from startScan.models import ScanHistory
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay'):
			holder = discovery.start_discovery(self.domain)
		holder.scan_status = discovery.SUCCESS  # so a second scan row can be created for the same domain
		holder.save()
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay'):
			other = discovery.start_discovery(self.domain)
		ScanHistory.objects.filter(pk=holder.id).update(scan_status=discovery.RUNNING)  # the holder is the scan whose pipeline is running
		ran = []
		with discovery.domain_lock(self.domain.id, holder.id) as mine:
			if mine is not True:
				self.skipTest('no Redis to hold the lock in this environment')
			with mock.patch('agentapi.sentinel_stream.dispatch_stream', side_effect=lambda *a, **k: ran.append(1)):
				out = discovery.run_pipeline(other.id)
				same = discovery.run_pipeline(holder.id)
		self.assertEqual(out['status'], 'skipped')
		self.assertEqual(same['status'], 'duplicate')  # the same task delivered twice leaves the first one alone
		self.assertEqual(ran, [])  # neither started a discovery
		self.assertEqual(ScanHistory.objects.get(pk=other.id).scan_status, 3)  # aborted, with the reason recorded
		self.assertIn('already running', ScanHistory.objects.get(pk=other.id).error_message)


class RedeliveredDiscoveryTests(TestCase):
	"""A message the queue gives back after a worker died finds the dead worker's lock still held: it asks again later instead of being acked."""

	def test_a_duplicate_for_the_same_scan_is_asked_again_after_the_lock_would_have_expired(self):
		from celery.exceptions import Retry
		from cveFeed.tasks import DUPLICATE_RETRIES, run_bbot_discovery
		task = run_bbot_discovery._get_current_object()
		task.push_request(id='abc', retries=0, called_directly=False)
		self.addCleanup(task.pop_request)
		with mock.patch('cveFeed.discovery.run_pipeline', return_value={'scan_id': 7, 'status': 'duplicate'}), mock.patch('startScan.models.ScanHistory.objects'):
			with mock.patch.object(task, 'retry', side_effect=Retry()) as retry:
				with self.assertRaises(Retry):
					task.run(7)
			retry.assert_called_once_with(countdown=discovery.LOCK_TTL + 15, max_retries=DUPLICATE_RETRIES)
			task.request.retries = DUPLICATE_RETRIES  # it kept finding the lock: a live twin, so the message is let go
			with mock.patch.object(task, 'retry', side_effect=AssertionError('retried forever')):
				self.assertEqual(task.run(7)['status'], 'duplicate')


class NucleiLedgerTests(TestCase):
	"""Nuclei runs once per host per project inside its TTL; a repeat scan reuses the findings instead."""

	def setUp(self):
		org = Org.objects.create(name='NL', slug='nl')
		self.p1 = Project.objects.create(name='P1', slug='nl1', insert_date=timezone.now(), org=org)
		self.p2 = Project.objects.create(name='P2', slug='nl2', insert_date=timezone.now(), org=org)
		self.engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
		# no real DNS: a name that is slow to answer counts as blocked, which dropped a host from the chunk test on a loaded runner

	def _scan(self, project, name, host='shared.example.test'):
		domain = Domain.objects.create(name=name, project=project, insert_date=timezone.now())
		scan = ScanHistory.objects.create(domain=domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=1)
		Subdomain.objects.create(scan_history=scan, target_domain=domain, name=host)
		return scan

	def _lines(self, host):
		return [{'template': 'x.yaml', 'template-id': 'x', 'type': 'http',
		         'info': {'name': 'Example RCE', 'severity': 'high', 'description': 'bad'},
		         'host': host, 'matched-at': f'https://{host}/x'}]

	def test_second_scan_in_a_project_never_streams_the_shared_host_and_gets_its_findings(self):
		from cveFeed import nuclei_scan
		from startScan.models import Vulnerability
		first, second = self._scan(self.p1, 'one.test'), self._scan(self.p1, 'two.test')
		seen = []

		def stream(path, **kwargs):
			seen.append(open(path).read().split())
			return iter(self._lines('shared.example.test'))
		nuclei_scan.run_nuclei(first.id, stream=stream)
		out = nuclei_scan.run_nuclei(second.id, stream=stream)
		self.assertEqual(seen, [['shared.example.test']])  # the second run had nothing left to scan
		self.assertEqual(out['reused'], 1)
		self.assertFalse(Vulnerability.objects.filter(scan_history=second).exists())  # it follows when the scan ends, not before
		from cveFeed import kept_findings
		ScanHistory.objects.filter(pk=second.pk).update(scan_status=2)
		kept_findings.carry(second)
		copied = Vulnerability.objects.get(scan_history=second)
		self.assertEqual((copied.name, copied.target_domain.name, copied.subdomain.scan_history_id), ('Example RCE', 'two.test', second.id))
		self.assertTrue(AgentActivity.objects.filter(message__contains='reused 1 finding(s) on 1 host(s) scanned in the last 24h').exists())

	def test_a_different_project_scans_the_same_host_again(self):
		from cveFeed import nuclei_scan
		first, other = self._scan(self.p1, 'one.test'), self._scan(self.p2, 'other.test')
		seen = []

		def stream(path, **kwargs):
			seen.append(open(path).read().split())
			return iter([])
		nuclei_scan.run_nuclei(first.id, stream=stream)
		nuclei_scan.run_nuclei(other.id, stream=stream)
		self.assertEqual(seen, [['shared.example.test'], ['shared.example.test']])

	def test_targets_run_in_chunks_and_each_chunk_is_recorded(self):
		from cveFeed import ledger, nuclei_scan
		scan = self._scan(self.p1, 'one.test')
		for i in range(nuclei_scan.NUCLEI_CHUNK + 5):
			Subdomain.objects.create(scan_history=scan, target_domain=scan.domain, name=f'h{i}.example.test')
		sizes = []

		def stream(path, **kwargs):
			sizes.append(len(open(path).read().split()))
			return iter([])
		nuclei_scan.run_nuclei(scan.id, stream=stream)
		self.assertEqual(sizes, [nuclei_scan.NUCLEI_CHUNK, 6])
		self.assertEqual(len(ledger.fresh('nuclei', [f'h{i}.example.test' for i in range(105)], self.p1)), 105)


class BbotCoverageTests(TestCase):
	"""A target under an already-discovered parent skips bbot and takes the parent's hosts."""

	def setUp(self):
		org = Org.objects.create(name='BC', slug='bc')
		self.project = Project.objects.create(name='P', slug='pbc', insert_date=timezone.now(), org=org)
		self.engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)

	def _parent(self):
		from cveFeed import ledger
		domain = Domain.objects.create(name='example.test', project=self.project, insert_date=timezone.now())
		scan = ScanHistory.objects.create(domain=domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
		www = Subdomain.objects.create(scan_history=scan, target_domain=domain, name='www.example.test')
		ip = IpAddress.objects.create(address='192.0.2.9')
		www.ip_addresses.add(ip)
		Subdomain.objects.create(scan_history=scan, target_domain=domain, name='mail.example.test')
		ledger.record('bbot', ['example.test'], self.project, scan)
		return scan

	def _run(self, name):
		domain = Domain.objects.create(name=name, project=self.project, insert_date=timezone.now())
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay'):
			scan = discovery.start_discovery(domain)
		bbot, nmap, nuclei = mock.patch('cveFeed.discovery._discover_on_sentinel', side_effect=AssertionError('the discovery must not run')).start(), [], []
		self.addCleanup(mock.patch.stopall)

		def nmap_runner(targets):
			nmap.append(list(targets))
			return '<nmaprun><runstats><finished exit="success"/></runstats></nmaprun>'
		with mock.patch('cveFeed.tasks.run_hygiene_task.delay'):
			out = discovery.run_pipeline(scan.id, light_stream=lambda path, **k: nuclei.append(open(path).read().split()) or iter([]),
				targeted_stream=lambda path, **k: iter([]), port_stage_run=port_double(nmap_runner), db_exposure_checks={}, provider=None)
		return scan, out, bbot, nmap, nuclei

	def test_a_subdomain_of_a_discovered_target_never_calls_the_discovery_and_is_seeded(self):
		parent = self._parent()
		scan, out, bbot, nmap, nuclei = self._run('www.example.test')
		bbot.assert_not_called()
		self.assertEqual(out['covered_by'], parent.id)
		self.assertEqual(list(Subdomain.objects.filter(scan_history=scan).values_list('name', 'target_domain__name')),
			[('www.example.test', 'www.example.test')])  # only the hosts under this target, owned by it
		self.assertEqual([ip.address for ip in Subdomain.objects.get(scan_history=scan).ip_addresses.all()], ['192.0.2.9'])
		self.assertEqual(nmap, [['192.0.2.9']])  # one pass: the later stages still run, on the seeded host
		self.assertEqual(nuclei, [['www.example.test', '192.0.2.9']])
		from startScan.models import ScanActivity
		self.assertEqual(ScanActivity.objects.get(scan_of=scan, name='bbot_discovery').status, discovery.SUCCESS)
		self.assertTrue(AgentActivity.objects.filter(message__contains=f'covered by scan #{parent.id} of example.test').exists())
		scan.refresh_from_db()
		self.assertEqual(scan.scan_status, 2)

	def test_an_expired_or_unrelated_discovery_does_not_cover(self):
		from cveFeed.models import ServiceRun
		from datetime import timedelta
		self._parent()
		ServiceRun.objects.update(finished_at=timezone.now() - timedelta(days=30))
		domain = Domain.objects.create(name='www.example.test', project=self.project, insert_date=timezone.now())
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay'):
			scan = discovery.start_discovery(domain)
		self.assertIsNone(discovery.covering_scan(scan))
		ServiceRun.objects.update(finished_at=timezone.now())
		other = Domain.objects.create(name='other.test', project=self.project, insert_date=timezone.now())
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay'):
			self.assertIsNone(discovery.covering_scan(discovery.start_discovery(other)))


class QueuedScanTests(TestCase):
	def setUp(self):
		org = Org.objects.create(name='Q', slug='q-one')
		self.project = Project.objects.create(name='Qp', slug='qp-one', insert_date=timezone.now(), org=org)
		self.domain = Domain.objects.create(name='queued.example', project=self.project, insert_date=timezone.now())
		EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)

	def test_a_new_scan_is_queued_and_running_only_once_the_pipeline_starts(self):
		from startScan.models import ScanActivity
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay'):
			scan = discovery.start_discovery(self.domain)
		self.assertEqual(scan.scan_status, discovery.QUEUED)
		self.assertEqual(ScanActivity.objects.get(scan_of=scan, name='bbot_discovery').status, discovery.QUEUED)
		seen = []

		def started(_batch):
			seen.append((ScanHistory.objects.get(pk=scan.id).scan_status, ScanActivity.objects.get(scan_of=scan, name='bbot_discovery').status))
		with mock.patch('cveFeed.tasks.correlate_cves.delay'), \
				mock.patch('cveFeed.tasks.run_hygiene_task.delay'), sentinel_discovery(batches=[[]], after_batch=started):
			discovery.run_pipeline(scan.id, light_stream=lambda path, **k: iter([]), targeted_stream=lambda path, **k: iter([]),
				port_stage_run=port_double(), db_exposure_checks={}, provider=None)
		self.assertEqual(seen, [(discovery.RUNNING, discovery.RUNNING)])

	def test_a_queued_scan_blocks_a_duplicate_whatever_its_age_but_a_stale_running_one_does_not(self):
		from datetime import timedelta
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay') as queued:
			first = discovery.start_discovery(self.domain)
			ScanHistory.objects.filter(pk=first.id).update(start_scan_date=timezone.now() - timedelta(hours=5))
			self.assertEqual(discovery.start_discovery(self.domain).id, first.id)
			ScanHistory.objects.filter(pk=first.id).update(scan_status=discovery.RUNNING)  # a restart left it "running"
			second = discovery.start_discovery(self.domain)
		self.assertNotEqual(second.id, first.id)
		self.assertEqual(queued.call_count, 2)


class IpTargetTests(TestCase):
	"""bbot finds subdomains; a bare IP has none, so it gets a reverse lookup and its certificate names instead."""

	def setUp(self):
		org = Org.objects.create(name='IP', slug='ip-one')
		self.project = Project.objects.create(name='Ip', slug='ip-p', insert_date=timezone.now(), org=org)
		self.domain = Domain.objects.create(name='203.0.113.5', project=self.project, insert_date=timezone.now())
		EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)

	def _run(self, **overrides):
		with mock.patch('cveFeed.tasks.run_bbot_discovery.delay'):
			scan = discovery.start_discovery(self.domain)
		bbot, nmap = mock.patch('cveFeed.discovery._discover_on_sentinel', side_effect=AssertionError('the discovery must not run for an IP')).start(), []
		self.addCleanup(mock.patch.stopall)

		def runner(targets):
			nmap.append(list(targets))
			return '<nmaprun><runstats><finished exit="success"/></runstats></nmaprun>'
		kwargs = dict(light_stream=lambda path, **k: iter([]), targeted_stream=lambda path, **k: iter([]), port_stage_run=port_double(runner),
			db_exposure_checks={}, provider=None,
			ip_lookups={'ptr': lambda ip: ['host-5.example.net'], 'certificate': lambda ip: ['shop.example.org', 'www.example.org']})
		kwargs.update(overrides)
		with mock.patch('cveFeed.tasks.run_hygiene_task.delay'):
			out = discovery.run_pipeline(scan.id, **kwargs)
		return scan, out, bbot, nmap

	def test_an_ip_target_never_calls_the_discovery_has_its_ip_attached_and_goes_to_nmap(self):
		scan, out, bbot, nmap = self._run()
		bbot.assert_not_called()
		sub = Subdomain.objects.get(scan_history=scan)
		self.assertEqual((sub.name, [ip.address for ip in sub.ip_addresses.all()]), ('203.0.113.5', ['203.0.113.5']))
		self.assertEqual(nmap, [['203.0.113.5']])  # a single fingerprint pass
		scan.refresh_from_db()
		self.assertEqual(scan.scan_status, 2)

	def test_names_are_kept_as_events_on_the_host_and_not_added_as_targets(self):
		scan, out, _bbot, _nmap = self._run()
		names = {(e.module, e.label) for e in DiscoveryEvent.objects.filter(scan=scan, type='DNS_NAME', host='203.0.113.5')}
		self.assertEqual(names, {('ptr', 'host-5.example.net'), ('tls-san', 'shop.example.org'), ('tls-san', 'www.example.org')})
		self.assertEqual(list(Domain.objects.values_list('name', flat=True)), ['203.0.113.5'])  # may be out of scope: shown, not scanned
		self.assertEqual(sorted(out['names']), ['host-5.example.net', 'shop.example.org', 'www.example.org'])

	def test_failing_lookups_do_not_stop_the_pipeline(self):
		def boom(ip):
			raise OSError('refused')
		scan, out, _bbot, nmap = self._run(ip_lookups={'ptr': boom, 'certificate': boom})
		self.assertEqual(out['status'], discovery.SUCCESS)
		self.assertEqual(len(nmap), 1)

	def test_certificate_sweep_skips_ip_targets(self):
		from cveFeed.tasks import watch_certificates_all
		named = Domain.objects.create(name='named.example', project=self.project, insert_date=timezone.now())
		with mock.patch('cveFeed.tasks.watch_certificate_transparency.apply_async') as queued, \
				mock.patch('cveFeed.ledger.sweep_claim', return_value=True), \
				mock.patch('cveFeed.ct_queue._client', return_value=None):  # the real claim and markers outlive the test, in Redis
			out = watch_certificates_all()
		self.assertEqual(out['queued'], 1)
		self.assertEqual(queued.call_args[1]['args'], [named.id])


class DiscoveryCountsTests(TestCase):
	def test_counts_are_live_numbers_for_the_followed_scan(self):
		from tests.test_tenancy import client_for
		from django.contrib.auth.models import User
		from dashboard.models import ProjectMembership
		org = Org.objects.create(name='C', slug='c-one')
		project = Project.objects.create(name='Cp', slug='cp-one', insert_date=timezone.now(), org=org)
		domain = Domain.objects.create(name='counts.example', project=project, insert_date=timezone.now())
		engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
		scan = ScanHistory.objects.create(domain=domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=1)
		a, b = IpAddress.objects.create(address='192.0.2.1', os_guess=''), IpAddress.objects.create(address='192.0.2.2', os_guess='')
		for i, ips in enumerate(([a], [a, b], [b])):
			sub = Subdomain.objects.create(scan_history=scan, target_domain=domain, name=f'h{i}.counts.example')
			sub.ip_addresses.add(*ips)
		for ip, numbers in ((a, (22, 80)), (b, (80, 443))):  # ports are rows per IP
			for n in numbers:
				ip.ports.add(Port.objects.create(number=n))
		user = User.objects.create_user('countsuser', password='x')
		ProjectMembership.objects.create(user=user, project=project, role='user')
		d = client_for(user).get(f'/cve/api/discovery?scan={scan.id}').json()
		self.assertEqual(d['counts'], {'hosts': 3, 'ips': 2, 'ports': 4})
		self.assertEqual(d['scan']['error'], '')
		scan.scan_status, scan.error_message = 0, 'bbot exited with code 2'
		scan.save()
		d = client_for(user).get(f'/cve/api/discovery?scan={scan.id}').json()
		self.assertEqual((d['scan']['status'], d['scan']['error']), (0, 'bbot exited with code 2'))  # the badge shows why on hover

	def test_counts_total_every_live_host_not_only_the_followed_scan(self):
		"""The graph drawn above the ticker is the whole project's live map (every host a completed scan or rescan has
		found so far), not just the scan being followed, so the counts below it must total the same picture; otherwise
		a rescan that adds one host reads as "1 host" under a graph showing everything found to date."""
		from cveFeed.discovery import HOST_PIPELINE_TASK
		from tests.test_tenancy import client_for
		from django.contrib.auth.models import User
		from dashboard.models import ProjectMembership
		org = Org.objects.create(name='D', slug='d-one')
		project = Project.objects.create(name='Dp', slug='dp-one', insert_date=timezone.now(), org=org)
		domain = Domain.objects.create(name='total.example', project=project, insert_date=timezone.now())
		engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
		full = ScanHistory.objects.create(domain=domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=2)
		old = Subdomain.objects.create(scan_history=full, target_domain=domain, name='old.total.example')
		old.ip_addresses.add(IpAddress.objects.create(address='192.0.2.9', os_guess=''))
		rescan = ScanHistory.objects.create(domain=domain, scan_type=engine, start_scan_date=timezone.now(),
		                                    scan_status=2, tasks=[HOST_PIPELINE_TASK])
		new = Subdomain.objects.create(scan_history=rescan, target_domain=domain, name='new.total.example')
		new.ip_addresses.add(IpAddress.objects.create(address='192.0.2.10', os_guess=''))
		user = User.objects.create_user('totaluser', password='x')
		ProjectMembership.objects.create(user=user, project=project, role='user')
		d = client_for(user).get(f'/cve/api/discovery?scan={rescan.id}&project=dp-one').json()
		self.assertEqual(d['counts'], {'hosts': 2, 'ips': 2, 'ports': 0})  # old.total.example counts too, not only the followed rescan's own row


class BbotUrlTests(TestCase):
	def setUp(self):
		org = Org.objects.create(name='U', slug='u')
		self.project = Project.objects.create(name='P', slug='pu', insert_date=timezone.now(), org=org)
		self.domain = Domain.objects.create(name='url.test', project=self.project, insert_date=timezone.now())
		engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
		self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=1, tasks=[],
			results_dir='x')
		self.ctx = {'scan_history_id': self.scan.id, 'domain_id': self.domain.id, 'subdomain_id': None, 'subscan_id': None}
		self.addCleanup(mock.patch.stopall)

	def persist(self, urls, names=('www.url.test',)):
		from cvengine import discovery_events as bbot_lib
		from cvengine.tasks import persist_bbot_result
		persist_bbot_result(bbot_lib.BbotResult(subdomains=set(names), urls=set(urls)), ctx=self.ctx)

	def test_a_url_event_with_a_status_tag_becomes_an_endpoint_and_fills_the_root_host_fields(self):
		from startScan.models import EndPoint
		from tests.discovery_fixtures import event_batch
		batch = event_batch([{'type': 'URL', 'id': 'U1', 'data': 'https://www.url.test/', 'host': 'www.url.test',
			'module': 'httpx', 'tags': ['status-200', 'in-scope'], 'parent': 'S'}])
		result = discovery.batch_result(batch)[0]  # what a Sentinel's batch becomes before it is stored
		self.assertEqual(result.urls, {('https://www.url.test/', 200)})
		self.persist(result.urls)
		endpoint = EndPoint.objects.get(scan_history=self.scan)
		self.assertEqual((endpoint.http_url, endpoint.http_status, endpoint.source, endpoint.target_domain_id),
			('https://www.url.test/', 200, 'bbot', self.domain.id))
		sub = Subdomain.objects.get(scan_history=self.scan, name='www.url.test')
		self.assertEqual((sub.http_url, sub.http_status), ('https://www.url.test/', 200))
		self.persist(result.urls)  # a repeat adds nothing
		self.assertEqual(EndPoint.objects.filter(scan_history=self.scan).count(), 1)

	def test_a_deep_path_does_not_become_the_host_url_and_unknown_hosts_are_skipped(self):
		from startScan.models import EndPoint
		self.persist({('https://www.url.test/admin', 403), ('https://other.example.net/', 200)})
		self.assertEqual(list(EndPoint.objects.values_list('http_url', flat=True)), ['https://www.url.test/admin'])
		self.assertFalse(Subdomain.objects.get(name='www.url.test').http_url)

	def test_the_per_scan_cap_holds(self):
		from cvengine import tasks
		from startScan.models import EndPoint
		urls = {(f'https://www.url.test/p{i}', 200) for i in range(8)}
		with mock.patch.object(tasks, 'MAX_BBOT_URLS_PER_SCAN', 5):
			self.persist(urls)
			self.persist({('https://www.url.test/more', 200)})
		self.assertEqual(EndPoint.objects.filter(scan_history=self.scan).count(), 5)
