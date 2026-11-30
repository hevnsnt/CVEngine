from unittest import mock

from django.test import TestCase

from cveFeed import discovery, node2shell_scan
from cveFeed.models import RouteAuth, ServiceRun
from startScan.models import Subdomain, Technology, Vulnerability
from tests.test_route_auth import RouteFixture
from tests.port_stage_stub import port_double

VULNERABLE = {'vulnerable': True, 'verdict': 'VULNERABLE', 'reason': 'the 23068764-byte probe reached the valid route',
              'response': 'HTTP/1.1 200 OK\r\n\r\n{"ok":true}', 'status_code': 200}
NOT_VULNERABLE = {'vulnerable': False, 'verdict': 'NO SIGNAL', 'reason': 'the probe matched neither learned class'}
INCONCLUSIVE = {'vulnerable': None, 'verdict': 'INCONCLUSIVE', 'error': 'valid Brotli control request failed: timed out'}


class EnabledTests(TestCase):
	def test_on_by_default_and_off_only_when_turned_off(self):
		with mock.patch.dict('os.environ', {}, clear=False):
			import os
			os.environ.pop('CVENGINE_NODE2SHELL', None)
			self.assertTrue(node2shell_scan.enabled())
		for off in ('off', 'false', 'no'):
			with mock.patch.dict('os.environ', {'CVENGINE_NODE2SHELL': off}):
				self.assertFalse(node2shell_scan.enabled(), off)
		with mock.patch.dict('os.environ', {'CVENGINE_NODE2SHELL': '1'}):
			self.assertTrue(node2shell_scan.enabled())
		with mock.patch.dict('os.environ', {'CVENGINE_NODE2SHELL': '0'}):
			self.assertFalse(node2shell_scan.enabled())


class NodeSitesTests(RouteFixture, TestCase):
	def test_a_technology_row_names_the_site(self):
		scan = self.scan(names=('api.rt.test',), ports=((443, 'https'),))
		sub = Subdomain.objects.get(scan_history=scan)
		sub.technologies.add(Technology.objects.create(name='Express:4.18.2'))
		self.assertEqual([s.name for s, _u in node2shell_scan.node_sites(scan)], ['api.rt.test'])

	def test_a_plain_nodejs_technology_name_also_matches(self):
		scan = self.scan(names=('api.rt.test',), ports=((443, 'https'),))
		sub = Subdomain.objects.get(scan_history=scan)
		sub.technologies.add(Technology.objects.create(name='Node.js'))
		self.assertEqual(len(node2shell_scan.node_sites(scan)), 1)

	def test_a_route_fingerprint_also_identifies_a_node_host(self):
		scan = self.scan(names=('api.rt.test',), ports=((443, 'https'),))
		sub = Subdomain.objects.get(scan_history=scan)
		RouteAuth.objects.create(project=self.project, domain=self.domain, host=sub.name, url=f'https://{sub.name}/', path='/',
								 auth_state='open', evidence={'fingerprint_names': ['Express:4.18.2']})
		self.assertEqual(len(node2shell_scan.node_sites(scan)), 1)

	def test_an_unrelated_technology_is_not_a_candidate(self):
		scan = self.scan(names=('www.rt.test',), ports=((443, 'https'),))
		sub = Subdomain.objects.get(scan_history=scan)
		sub.technologies.add(Technology.objects.create(name='nginx'))
		self.assertEqual(node2shell_scan.node_sites(scan), [])

	def test_the_other_runtimes_that_carry_the_decoder_are_candidates(self):
		# the same bug is in Bun and in Envoy (and so in the sidecars built on it), and in the frameworks that run on Node
		for name in ('envoy', 'Envoy', 'Bun:1.1.0', 'Next.js', 'NestJS', 'fastify', 'koa'):
			scan = self.scan(names=(f'h{abs(hash(name)) % 10000}.rt.test',), ports=((443, 'https'),))
			Subdomain.objects.get(scan_history=scan).technologies.add(Technology.objects.create(name=name))
			self.assertEqual(len(node2shell_scan.node_sites(scan)), 1, name)

	def test_names_that_only_start_like_a_runtime_are_not(self):
		for name in ('bunny-cdn', 'envoyer', 'kotlin', 'nodemailer'):
			scan = self.scan(names=(f'x{abs(hash(name)) % 10000}.rt.test',), ports=((443, 'https'),))
			Subdomain.objects.get(scan_history=scan).technologies.add(Technology.objects.create(name=name))
			self.assertEqual(node2shell_scan.node_sites(scan), [], name)

	def test_the_all_scope_takes_every_web_host_and_the_default_does_not(self):
		scan = self.scan(names=('www.rt.test', 'dark.rt.test'), ports=((443, 'https'),))
		Subdomain.objects.filter(scan_history=scan, name='www.rt.test').update(http_status=200)  # answered over HTTP, nothing fingerprinted
		self.assertEqual(node2shell_scan.node_sites(scan), [])
		with mock.patch.dict('os.environ', {'CVENGINE_NODE2SHELL_SCOPE': 'all'}):
			self.assertEqual([s.name for s, _u in node2shell_scan.node_sites(scan)], ['www.rt.test'])  # the host that never answered stays out
		with mock.patch.dict('os.environ', {'CVENGINE_NODE2SHELL_SCOPE': 'nonsense'}):
			self.assertEqual(node2shell_scan.scope(), 'runtimes')

	def test_no_hosts_at_all_is_a_no_op(self):
		scan = self.scan(names=(), ports=())
		self.assertEqual(node2shell_scan.node_sites(scan), [])

	def test_the_technologies_are_read_once_not_once_per_host(self):
		"""Every host's technologies come from one read: the queries do not grow with the hosts, and the same hosts are picked."""
		from django.db import connection
		from django.test.utils import CaptureQueriesContext
		names = ('a.rt.test', 'b.rt.test', 'c.rt.test', 'd.rt.test')
		scan = self.scan(names=names, ports=((443, 'https'),))
		node = Technology.objects.create(name='Express:4.18.2')
		Subdomain.objects.get(scan_history=scan, name='a.rt.test').technologies.add(node)
		with mock.patch('cveFeed.nuclei_scan.scan_targets', return_value=({'a.rt.test'}, set(), set())), \
				CaptureQueriesContext(connection) as one:
			self.assertEqual([s.name for s, _u in node2shell_scan.node_sites(scan)], ['a.rt.test'])
		for name in names[1:3]:
			Subdomain.objects.get(scan_history=scan, name=name).technologies.add(node, Technology.objects.create(name=f'nginx {name}'))
		with mock.patch('cveFeed.nuclei_scan.scan_targets', return_value=(set(names), set(), set())), \
				CaptureQueriesContext(connection) as four:
			self.assertEqual([s.name for s, _u in node2shell_scan.node_sites(scan)], ['a.rt.test', 'b.rt.test', 'c.rt.test'])
		self.assertEqual(len(four), len(one))


def node2shell_dispatch(answer):
	"""The Sentinel's ``node2shell`` in place: ``answer(url)`` is the result the Sentinel reports for one site (the detector's result shape)."""
	import contextlib

	def dispatch_each(project, kind, items, target_of, scan=None, label_of=None, ips_of=None):
		if kind != 'node2shell':
			return
		for index, item in enumerate(list(items)):
			yield index, answer(target_of(item)['url'])
	stack = contextlib.ExitStack()
	stack.enter_context(mock.patch('agentapi.sentinel_dispatch.scanner_or_local', return_value=True))
	stack.enter_context(mock.patch('agentapi.sentinel_dispatch.dispatch_each', side_effect=dispatch_each))
	return stack


class RunForScanTests(RouteFixture, TestCase):
	def setUp(self):
		super().setUp()
		self.scan_obj = self.scan(names=('api.rt.test',), ports=((443, 'https'),))
		self.sub = Subdomain.objects.get(scan_history=self.scan_obj)
		self.sub.technologies.add(Technology.objects.create(name='Express:4.18.2'))
		self.calls = []

	def checker(self, url, **kw):
		self.calls.append(url)
		return self.result

	def go(self, **kw):
		with mock.patch('cveFeed.node2shell_scan.enabled', return_value=True), node2shell_dispatch(self.checker):
			return node2shell_scan.run_for_scan(self.scan_obj.id, **kw)

	def test_turned_off_it_never_runs(self):
		self.result = VULNERABLE
		with node2shell_dispatch(self.checker), mock.patch.dict('os.environ', {'CVENGINE_NODE2SHELL': '0'}):
			out = node2shell_scan.run_for_scan(self.scan_obj.id)
		self.assertEqual(out, {'checked': 0, 'skipped': 'disabled'})
		self.assertEqual(self.calls, [])

	def test_a_vulnerable_verdict_is_a_critical_finding_with_the_cve_id(self):
		self.result = VULNERABLE
		out = self.go()
		self.assertEqual(self.calls, ['https://api.rt.test'])
		self.assertEqual((out['tested'], out['vulnerable'], out['errors']), (1, 1, 0))
		vuln = Vulnerability.objects.get(source='node2shell')
		self.assertEqual((vuln.severity, vuln.subdomain_id, vuln.http_url), (4, self.sub.id, 'https://api.rt.test'))
		self.assertEqual([c.name for c in vuln.cve_ids.all()], ['CVE-2026-111497'])
		self.assertTrue(ServiceRun.objects.filter(service='node2shell', asset='api.rt.test').exists())

	def test_not_vulnerable_creates_no_finding(self):
		self.result = NOT_VULNERABLE
		out = self.go()
		self.assertEqual((out['tested'], out['vulnerable'], out['errors']), (1, 0, 0))
		self.assertFalse(Vulnerability.objects.filter(source='node2shell').exists())

	def test_inconclusive_creates_no_finding_but_is_counted(self):
		self.result = INCONCLUSIVE
		out = self.go()
		self.assertEqual((out['vulnerable'], out['errors']), (0, 1))
		self.assertFalse(Vulnerability.objects.filter(source='node2shell').exists())

	def test_runs_once_per_window_then_only_on_force(self):
		self.result = NOT_VULNERABLE
		self.go()
		again = self.go()
		self.assertEqual(again['tested'], 0)
		self.assertEqual(again['reused'], 1)
		self.go(force=True)
		self.assertEqual(len(self.calls), 2)

	def test_bounded_per_scan(self):
		self.result = NOT_VULNERABLE
		for i in range(3):
			sub = Subdomain.objects.create(name=f'api{i}.rt.test', target_domain=self.domain, scan_history=self.scan_obj)
			sub.technologies.add(Technology.objects.get(name='Express:4.18.2'))
		with mock.patch('cveFeed.node2shell_scan.max_hosts', return_value=2):
			out = self.go()
		self.assertEqual(out['tested'], 2)

	def test_no_candidates_is_a_no_op(self):
		other = self.scan(names=('plain.rt.test',), ports=((443, 'https'),))
		with mock.patch('cveFeed.node2shell_scan.enabled', return_value=True), node2shell_dispatch(self.checker):
			out = node2shell_scan.run_for_scan(other.id)
		self.assertEqual(out, {'checked': 0})
		self.assertEqual(self.calls, [])


class PipelineWiringTests(RouteFixture, TestCase):
	def test_the_pipeline_runs_the_stage_only_when_enabled_and_a_candidate_exists(self):
		scan = self.scan(names=('api.rt.test',), ports=((443, 'https'),))
		sub = Subdomain.objects.get(scan_history=scan)
		sub.technologies.add(Technology.objects.create(name='Express:4.18.2'))
		calls = []

		def checker(url, **kw):
			calls.append(url)
			return NOT_VULNERABLE
		with mock.patch('cveFeed.node2shell_scan.enabled', return_value=True), mock.patch('cveFeed.discovery.stopped', return_value=False), \
				node2shell_dispatch(checker):
			discovery._run_stages(scan.id, {'scan_id': scan.id, 'status': discovery.SUCCESS}, hygiene=False,
								  port_stage_run=port_double(), db_exposure_checks={}, provider=None,
								  light_stream=lambda path, **k: iter([]), targeted_stream=lambda path, **k: iter([]))
		self.assertEqual(calls, ['https://api.rt.test'])
		from startScan.models import ScanActivity
		self.assertTrue(ScanActivity.objects.filter(scan_of=scan, name='node2shell').exists())

	def test_turned_off_the_stage_never_starts(self):
		scan = self.scan(names=('api.rt.test',), ports=((443, 'https'),))
		sub = Subdomain.objects.get(scan_history=scan)
		sub.technologies.add(Technology.objects.create(name='Express:4.18.2'))
		from startScan.models import ScanActivity
		with mock.patch('cveFeed.discovery.stopped', return_value=False), mock.patch.dict('os.environ', {'CVENGINE_NODE2SHELL': '0'}):
			discovery._run_stages(scan.id, {'scan_id': scan.id, 'status': discovery.SUCCESS}, hygiene=False,
								  port_stage_run=port_double(), db_exposure_checks={}, provider=None,
								  light_stream=lambda path, **k: iter([]), targeted_stream=lambda path, **k: iter([]))
		self.assertFalse(ScanActivity.objects.filter(scan_of=scan, name='node2shell').exists())
