import os
from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import correlation, notify
from cveFeed.models import CVEEntry, CVEMatch
from cveFeed.tasks import auto_fire_new_cves
from dashboard.models import AIProviderSettings, Org, Project
from scanEngine.models import EngineType, Notification
from startScan.models import IpAddress, Port, ScanHistory, Subdomain
from targetApp.models import Domain
from tests import ai_queue

SENDERS = ('send_discord_message', 'send_slack_message', 'send_lark_message', 'send_telegram_message')
NGINX = [{'product': 'nginx', 'ranges': [{'introduced': '1.0.0', 'fixed': '1.20.0'}]}]
NO_RANGE = [{'product': 'nginx'}]  # names the product, no version bound: the AI may clear it


class FeedAnnouncementTests(TestCase):
	"""Verdict 1: the feed sync's fire notification fires, after the AI, with or without auto-fire."""

	def setUp(self):
		correlation._INDEX_CACHE.update(key=None, value=None)
		org = Org.objects.create(name='N', slug='n')
		project = Project.objects.create(name='P', slug='pn', insert_date=timezone.now(), org=org)
		domain = Domain.objects.create(name='feed.test', project=project, insert_date=timezone.now())
		engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
		self.scan = ScanHistory.objects.create(domain=domain, scan_type=engine, scan_status=2, start_scan_date=timezone.now())
		sub = Subdomain.objects.create(name='www.feed.test', target_domain=domain, scan_history=self.scan)  # hosts always have a scan
		ip = IpAddress.objects.create(address='198.51.100.60')
		sub.ip_addresses.add(ip)
		ip.ports.add(Port.objects.create(number=80, product='nginx', version='1.18.0'))
		self.sent = []
		for name in SENDERS:
			patcher = mock.patch(f'cvengine.common_func.{name}', side_effect=lambda text, n=name: self.sent.append((n, text)))
			patcher.start()
			self.addCleanup(patcher.stop)
		Notification.objects.create(send_to_slack=True, slack_hook_url='https://hooks.invalid/x')
		# The host's only evidence is its nginx banner, a version-only match: since 1.3.2 that is smoke on the host, never paged as fire
		# (test_version_only_heat). These tests are about the announcement's plumbing, so they run with the cap the owner can set to
		# restore the old rating; test_with_the_default_cap_a_banner_version_alone_is_not_paged covers the default. That cap is read under the
		# legacy heat policy only (under the KEV rule a banner nmap did not probe is no proof: tests.test_heat_policy), so they run under it.
		cap = mock.patch.dict(os.environ, {'CVENGINE_VERSION_ONLY_MAX_HEAT': 'fire', 'CVENGINE_HEAT_POLICY': 'legacy'})
		cap.start()
		self.addCleanup(cap.stop)

	def cve(self, affected=NGINX, cve_id='CVE-2099-60'):
		return CVEEntry.objects.create(cve_id=cve_id, kev=True, cvss=9.8, published_at=timezone.now(), affected=affected)

	def slack(self):
		return [t for n, t in self.sent if n == 'send_slack_message']

	def test_a_feed_match_on_a_scanned_host_is_announced_even_with_auto_fire_off(self):
		cve = self.cve()
		out = auto_fire_new_cves([cve.pk])
		self.assertEqual(out['skipped'], 'auto-fire disabled')
		self.assertEqual(len(self.slack()), 1)
		self.assertIn('1 new fire-tier CVE match on 1 host', self.slack()[0])
		self.assertTrue(CVEMatch.objects.get().scan_history_id)  # the case the old scan=None filter could never see

	def test_with_the_default_cap_a_banner_version_alone_is_not_paged(self):
		with mock.patch.dict(os.environ, {'CVENGINE_VERSION_ONLY_MAX_HEAT': ''}):
			cve = self.cve()
			auto_fire_new_cves([cve.pk])
			match = CVEMatch.objects.get()
			self.assertEqual((match.version_in_range, match.template_result, match.source), (True, '', 'port'))
			self.assertEqual(self.slack(), [])
			CVEMatch.objects.update(template_result='vulnerable')  # a template test confirmed it: now it is fire, and pageable
			self.assertTrue(notify.fire_matches(timezone.now() - timedelta(minutes=5)))
		self.assertIn('1 new fire-tier CVE match on 1 host', self.slack()[0])

	def test_with_auto_fire_off_only_the_new_cves_are_announced_not_the_backlog(self):
		self.cve(cve_id='CVE-2099-61')  # an older hot CVE nobody fired
		fresh = self.cve(cve_id='CVE-2099-62')
		auto_fire_new_cves([fresh.pk])
		self.assertEqual(CVEMatch.objects.count(), 1)
		self.assertEqual(CVEMatch.objects.get().cve_entry_id, fresh.pk)
		self.assertEqual(auto_fire_new_cves(), {'skipped': 'auto-fire disabled'})  # nothing new: no walk, no message
		self.assertEqual(len(self.slack()), 1)

	def test_a_rerun_does_not_announce_the_same_matches_again(self):
		cve = self.cve()
		auto_fire_new_cves([cve.pk])
		auto_fire_new_cves([cve.pk])
		self.assertEqual(len(self.slack()), 1)

	def test_a_match_the_ai_calls_a_false_positive_stays_open_but_is_not_announced(self):
		# the version is in range, so the AI cannot close the match on its own; it does keep it from paging anyone
		AIProviderSettings.objects.create(auto_fire=True, enabled=True, api_key='sk-ant-test-key')
		cve = self.cve()
		provider = mock.Mock(model='m')
		provider.name = 'anthropic'
		provider.complete.return_value = '{"classification": "likely_false_positive", "reason": "banner says patched"}'
		with mock.patch('cveFeed.tasks.template_test_for_cve.delay'):
			out = auto_fire_new_cves([cve.pk])
			ai_queue.serve(provider)  # the AI reviewer container answers the triage auto-fire queued
		self.assertEqual(out, {'fired': 1})  # still tested: a template hit is evidence, and is announced on its own
		self.assertEqual(CVEMatch.objects.get().ai_verdict, 'uncertain')
		self.assertEqual(self.slack(), [])

	def test_a_match_without_version_evidence_is_not_announced(self):
		cve = self.cve(NO_RANGE)
		auto_fire_new_cves([cve.pk])
		match = CVEMatch.objects.get()  # a KEV advisory with no bound is kept for a versioned host, but only as a candidate that needs validation
		self.assertEqual((match.version_in_range, match.evidence.get('unbounded')), (None, True))
		self.assertEqual(self.slack(), [])
		not_kev = CVEEntry.objects.create(cve_id='CVE-2099-63', kev=False, cvss=9.8, published_at=timezone.now(), affected=NO_RANGE)
		auto_fire_new_cves([not_kev.pk])
		self.assertEqual(list(CVEMatch.objects.values_list('cve_entry_id', flat=True)), [cve.pk])  # no bound and not KEV: no evidence at all

	def test_the_message_is_sent_after_the_confirmation_not_before(self):
		AIProviderSettings.objects.create(auto_fire=True, enabled=True)
		cve = self.cve()
		order = []
		with mock.patch('cveFeed.autofire.fire_for_cve', side_effect=lambda *a, **k: order.append('fire')), \
				mock.patch.object(notify, 'fire_matches', side_effect=lambda *a, **k: order.append('notify')):
			auto_fire_new_cves([cve.pk])
		self.assertEqual(order, ['fire', 'notify'])

	def test_a_patched_match_is_not_announced(self):
		cve = self.cve()
		auto_fire_new_cves([cve.pk])
		self.sent.clear()
		CVEMatch.objects.update(distro_status='patched', created_at=timezone.now())
		self.assertFalse(notify.fire_matches(timezone.now() - timedelta(minutes=1)))
		self.assertEqual(self.slack(), [])

	def test_a_scan_scoped_call_still_filters_on_its_scan(self):
		cve = self.cve()
		auto_fire_new_cves([cve.pk])
		self.sent.clear()
		CVEMatch.objects.update(fire_notified_at=None)  # a match is paged as fire once (1.3.2): forget that page to test the scan filter again
		other = ScanHistory.objects.create(domain=self.scan.domain, scan_type=self.scan.scan_type, scan_status=1, start_scan_date=timezone.now())
		self.assertFalse(notify.fire_matches(timezone.now() - timedelta(minutes=5), other))
		self.assertTrue(notify.fire_matches(timezone.now() - timedelta(minutes=5), self.scan))

	def test_the_sync_hands_its_new_cves_to_the_task(self):
		from cveFeed import tasks
		client = mock.Mock()
		client.iter_entries.return_value = iter([{'id': 'CVE-2099-63'}])
		client.get_entry.return_value = {'id': 'CVE-2099-63'}
		entry = mock.Mock(threat_tier='fire', pk=77)
		with mock.patch('cveFeed.tasks.CVENowClient', return_value=client), mock.patch('cveFeed.tasks.CVEEntry.from_api', return_value=(entry, True)), \
				mock.patch('cveFeed.tasks.auto_fire_new_cves.delay') as delay:
			tasks.sync_cve_now_feed()
		delay.assert_called_once_with([77])


JENKINS = [{'product': 'jenkins', 'ranges': [{'introduced': '1.0', 'fixed': '2.442'}]}]


class KevFeedAnnouncementTests(FeedAnnouncementTests):
	"""The same announcement plumbing under the KEV heat policy (the default): the host's evidence is a banner nmap probed from a vendor-built
	service (Jenkins) and runZero's report of the CVE on it (hard evidence: since 1.3.5 a proven version alone is smoke), so a KEV CVE in its
	range is fire and paged; the cap of the legacy policy is not read. The inherited false positive test holds here too: the AI cannot close
	a match whose version is in range. A needs validation triage no longer holds a match with hard evidence (runZero's report) at smoke
	(audit item 18): the AI can only lower it and the server refused that, so it is fire and paged once."""

	def setUp(self):
		super().setUp()
		kev = mock.patch.dict(os.environ, {'CVENGINE_HEAT_POLICY': 'kev', 'CVENGINE_VERSION_ONLY_MAX_HEAT': ''})
		kev.start()
		self.addCleanup(kev.stop)
		Port.objects.update(product='Jenkins', version='2.440', extra={'method': 'probed'})
		IpAddress.objects.update(fingerprint={'runzero': {'vulns': [{'cve': f'CVE-2099-6{i}', 'port': 80} for i in range(5)]}})

	def cve(self, affected=NGINX, cve_id='CVE-2099-60'):
		affected = {id(NGINX): JENKINS, id(NO_RANGE): [{'product': 'jenkins'}]}.get(id(affected), affected)
		return super().cve(affected, cve_id)

	def test_a_match_the_ai_calls_a_false_positive_stays_open_but_is_not_announced(self):
		# under the KEV rule with runZero's report the evidence already justifies fire: a triage that asks for validation does not hold it
		# (audit item 18), so it is paged once, after the AI answered
		AIProviderSettings.objects.create(auto_fire=True, enabled=True, api_key='***')
		cve = self.cve()
		provider = mock.Mock(model='m')
		provider.name = 'anthropic'
		provider.complete.return_value = '{"classification": "likely_false_positive", "reason": "banner says patched"}'
		with mock.patch('cveFeed.tasks.template_test_for_cve.delay'):
			out = auto_fire_new_cves([cve.pk])
			ai_queue.serve(provider)
		self.assertEqual(out, {'fired': 1})
		self.assertEqual(CVEMatch.objects.get().remediation_status, 'open')  # stays open: the AI cannot close a match with hard evidence
		self.assertEqual(len(self.slack()), 1)

	def test_with_the_default_cap_a_banner_version_alone_is_not_paged(self):
		# under the KEV rule: a version nmap guessed from the port table, and no report of the flaw, so the KEV match is smoke and not paged
		Port.objects.update(extra={'method': 'table'})
		IpAddress.objects.update(fingerprint={})
		cve = self.cve()
		auto_fire_new_cves([cve.pk])
		match = CVEMatch.objects.get()
		self.assertEqual((match.version_in_range, match.template_result, match.source), (True, '', 'port'))
		self.assertEqual(self.slack(), [])
		CVEMatch.objects.update(template_result='vulnerable')  # a template test confirmed it: now it is fire, and pageable
		self.assertTrue(notify.fire_matches(timezone.now() - timedelta(minutes=5)))
		self.assertIn('1 new fire-tier CVE match on 1 host', self.slack()[0])

	def test_a_cve_that_is_neither_on_the_kev_nor_exploited_is_never_announced(self):
		cve = CVEEntry.objects.create(cve_id='CVE-2099-64', kev=False, exploit_db=False, cvss=10.0, epss_reached=True,
									  published_at=timezone.now(), affected=JENKINS)
		auto_fire_new_cves([cve.pk])
		self.assertEqual(CVEMatch.objects.get().cve_entry_id, cve.pk)  # found and kept: ice, not paged
		self.assertEqual(self.slack(), [])
