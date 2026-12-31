"""Risk order, not process order (defender-friction audit items 3, 4, 5, 6, 18 and 19).

* item 3: a finding cvENGINE's own check reproduced on the host is fire, whether or not its CVE is on the KEV or Exploit-DB;
* item 18: a triage still queued (the AI is behind) or asking for validation never holds a finding whose evidence already justifies fire;
* item 19: a scanner match that kept the exchange that showed the flaw is its own proof, so it is not held at smoke until a second check runs;
* item 4: Situations ranks what cvENGINE observed directly (an open database, a claimable dangling record, a public bucket, a live secret) as
  proven, above version-only guesses;
* item 5: the host's business criticality weights its score and breaks ties in Situations and Findings;
* item 6: the exposure line of a score comes from ports a scan saw open, per finding, and Findings sorts internet-reachable rows first.

Each heat rule is checked in its Python form and its database form, which must agree.
"""
import os
from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.test import TestCase
from django.utils import timezone

from cveFeed import scoring, situations, threat
from cveFeed.models import CVEEntry, CVEMatch, HostProfile, HygieneFinding, SecretFinding, SecretOccurrence, Triage
from cveFeed.threat import FIRE, HEAT_RANK, ICE, SMOKE
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, Vulnerability, VulnerabilityTags
from targetApp.models import Domain

NAMES = {rank: heat for heat, rank in HEAT_RANK.items()}
RESPONSE = 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nroot:x:0:0:root:/root:/bin/bash'


class Base(TestCase):
	@classmethod
	def setUpTestData(cls):
		cls.now = now = timezone.now()
		org = Org.objects.create(name='P', slug='prio')
		cls.project = Project.objects.create(name='Prio', slug='prio', insert_date=now, org=org)
		engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
		cls.domain = Domain.objects.create(name='prio.test', project=cls.project, insert_date=now)
		cls.scan = ScanHistory.objects.create(domain=cls.domain, scan_type=engine, scan_status=2, start_scan_date=now - timedelta(hours=2), tasks=[])
		cls._ip = 0
		cls.kev = CVEEntry.objects.create(cve_id='CVE-2099-7001', cvss=6.1, kev=True, affected=[])
		cls.cold = CVEEntry.objects.create(cve_id='CVE-2099-7002', cvss=9.8, affected=[])  # not on the KEV, no known exploit

	def setUp(self):
		super().setUp()
		cache.clear()  # situations and the heat policy tunable are cached
		env = mock.patch.dict(os.environ)
		env.start()
		self.addCleanup(env.stop)
		os.environ.pop(threat.HEAT_POLICY_ENV, None)

	@classmethod
	def host(cls, name, address=None, ports=()):
		sub = Subdomain.objects.create(target_domain=cls.domain, name=name, scan_history=cls.scan)
		cls._ip += 1
		ip = IpAddress.objects.create(address=address or f'192.0.2.{cls._ip}')
		for number in ports:
			ip.ports.add(Port.objects.create(number=number, service_name='http', state='open'))
		sub.ip_addresses.add(ip)
		return sub

	def match(self, sub, cve, **fields):
		fields.setdefault('evidence', {'source': 'tech'})
		fields.setdefault('source', 'tech')
		return CVEMatch.objects.create(cve_entry=cve, subdomain=sub, matched_product='nginx', matched_version='1.0', confidence=.8, version_in_range=True,
									   **fields)

	def triage(self, obj, status='pending', classification='', validation='none'):
		kind = {'match': obj} if isinstance(obj, CVEMatch) else {'vulnerability': obj}
		sub = obj.subdomain
		return Triage.objects.create(project=self.project, domain=self.domain, host=sub.name, kind='cve_match' if 'match' in kind else 'nuclei',
									 status=status, classification=classification, validation_status=validation, **kind)

	def finding(self, sub, severity=4, source='nuclei', template_id='x-rce', response=RESPONSE, tags=(), cves=(), name=None, description=''):
		v = Vulnerability.objects.create(subdomain=sub, target_domain=self.domain, scan_history=self.scan, name=name or template_id, severity=severity,
										 source=source, template_id=template_id, response=response, open_status=True, description=description,
										 discovered_date=self.now - timedelta(days=1), http_url=f'https://{sub.name}/')
		for tag in tags:
			v.tags.add(VulnerabilityTags.objects.get_or_create(name=tag)[0])
		from startScan.models import CveId
		for cve in cves:
			v.cve_ids.add(CveId.objects.get_or_create(name=cve)[0])
		return v

	def match_heat(self, m):
		"""(Python heat, database heat) of a CVE match: they must agree."""
		loaded = CVEMatch.objects.select_related('cve_entry', 'triage').get(pk=m.pk)
		sql = CVEMatch.objects.annotate(h=threat.match_heat_rank_expr()).get(pk=m.pk).h
		return threat.match_heat(loaded), NAMES[sql]

	def finding_heat(self, v):
		loaded = Vulnerability.objects.select_related('triage').prefetch_related('cve_ids', 'tags').get(pk=v.pk)
		sql = Vulnerability.objects.annotate(h=threat.finding_heat_rank_expr()).get(pk=v.pk).h
		return threat.finding_heat(loaded), NAMES.get(sql)


class ReproducedIsFireTests(Base):
	"""Item 3."""

	def test_a_template_hit_on_a_cve_not_on_the_kev_is_fire(self):
		sub = self.host('a.prio.test')
		m = self.match(sub, self.cold, template_result='vulnerable', evidence={'source': 'tech', 'result': 'the answer of the host'})
		self.assertEqual(self.match_heat(m), (FIRE, FIRE))
		loaded = CVEMatch.objects.select_related('cve_entry', 'triage').get(pk=m.pk)
		self.assertIn(threat.REASON_REPRODUCED, threat.heat_reason(loaded))
		self.assertEqual(threat.validation_heat(loaded), FIRE)

	def test_the_reason_never_says_reproduced_for_a_hit_whose_answer_was_not_kept(self):
		m = self.match(self.host('a2.prio.test'), self.cold, template_result='vulnerable')
		self.assertEqual(self.match_heat(m), (FIRE, FIRE))
		loaded = CVEMatch.objects.select_related('cve_entry', 'triage').get(pk=m.pk)
		self.assertIn('its answer is not known to show the flaw', threat.heat_reason(loaded))

	def test_a_validation_hit_on_a_cve_not_on_the_kev_is_fire(self):
		m = self.match(self.host('b.prio.test'), self.cold)
		self.triage(m, status='triaged', classification='likely', validation='hit')
		self.assertEqual(self.match_heat(m), (FIRE, FIRE))

	def test_version_evidence_alone_on_a_cve_not_on_the_kev_stays_ice(self):
		# the host's inventory and the distribution's tracker prove the version, not the flaw: not a reproduction
		m = self.match(self.host('c.prio.test'), self.cold, source='host', evidence={'source': 'host', 'host_reported': True})
		n = self.match(self.host('d.prio.test'), self.cold, distro_status='vulnerable')
		self.assertEqual(self.match_heat(m), (ICE, ICE))
		self.assertEqual(self.match_heat(n), (ICE, ICE))

	def test_a_scanner_finding_reproduced_on_a_cve_not_on_the_kev_is_fire(self):
		sub = self.host('e.prio.test')
		kept = self.finding(sub, cves=['CVE-2099-7002'], template_id='cve-2099-7002')
		blind = self.finding(sub, cves=['CVE-2099-7002'], template_id='cve-2099-7002-b', response=None)
		self.assertEqual(self.finding_heat(kept), (FIRE, FIRE))
		self.assertEqual(self.finding_heat(blind), (ICE, ICE))  # nothing shows what the check saw: a CVE that is not hot stays ice
		self.triage(blind, status='triaged', classification='likely', validation='hit')
		self.assertEqual(self.finding_heat(blind), (FIRE, FIRE))  # until a validation reproduces it

	def test_legacy_policy_is_unchanged(self):
		m = self.match(self.host('f.prio.test'), CVEEntry.objects.create(cve_id='CVE-2099-7003', cvss=5.0, affected=[]), template_result='vulnerable')
		with mock.patch.dict(os.environ, {threat.HEAT_POLICY_ENV: 'legacy'}):
			self.assertEqual(self.match_heat(m), (ICE, ICE))


class ProcessDoesNotHoldHeatTests(Base):
	"""Items 18 and 19."""

	def test_a_queued_triage_does_not_hold_a_kev_match_with_hard_evidence(self):
		for n, (classification, status) in enumerate((('', 'pending'), ('needs_validation', 'pending'), ('needs_validation', 'triaged'))):
			with self.subTest(classification=classification, status=status):
				m = self.match(self.host(f'q{n}.prio.test'), self.kev, source='port', evidence={'source': 'port', 'runzero': True})
				self.triage(m, status=status, classification=classification)
				self.assertEqual(self.match_heat(m), (FIRE, FIRE))

	def test_a_version_only_kev_match_is_still_smoke(self):
		m = self.match(self.host('v.prio.test'), self.kev)
		self.triage(m)
		self.assertEqual(self.match_heat(m), (SMOKE, SMOKE))

	def test_a_nuclei_hit_that_kept_its_exchange_is_fire_without_a_second_check(self):
		sub = self.host('n.prio.test')
		proof = self.finding(sub)
		queued = self.finding(sub, template_id='y-rce')
		self.triage(queued)  # the AI queue is behind
		self.assertEqual(self.finding_heat(proof), (FIRE, FIRE))
		self.assertEqual(self.finding_heat(queued), (FIRE, FIRE))
		self.assertEqual(threat.finding_heat_reason(Vulnerability.objects.prefetch_related('cve_ids', 'tags').get(pk=queued.pk), FIRE), '')

	def test_a_match_that_is_not_its_own_proof_still_waits(self):
		sub = self.host('w.prio.test')
		cases = {
			'no response stored': self.finding(sub, template_id='a-rce', response=None),
			'empty response': self.finding(sub, template_id='b-rce', response=''),
			'a detection template': self.finding(sub, template_id='apache-detect'),
			'a version template': self.finding(sub, template_id='nginx-version'),
			'a technology tag': self.finding(sub, template_id='c-panel', tags=('tech',)),
			'the catch-all screen could not rule it out': self.finding(sub, template_id='d-rce', tags=(threat.UNSCREENED_TAG,)),
			'a scanner that is not a template scanner with an exchange': self.finding(sub, source='wpscan', template_id='wp-plugin'),
		}
		for why, v in cases.items():
			with self.subTest(why):
				self.assertEqual(self.finding_heat(v), (SMOKE, SMOKE))

	def test_the_tags_are_the_ones_the_scanners_write(self):
		from cveFeed import nuclei_fp
		self.assertEqual(threat.UNSCREENED_TAG, nuclei_fp.UNSCREENED_TAG)
		import inspect

		from cveFeed import openvas_scan
		self.assertIn(f"'{threat.OPENVAS_CONFIRMED_TAG}' if hard", inspect.getsource(openvas_scan))

	def test_openvas_at_its_quality_bar_proves_itself(self):
		sub = self.host('o.prio.test')
		confirmed = self.finding(sub, source='openvas', template_id='1.3.6.1.4.1.25623.1.0.1', response=None, tags=('openvas', 'qod-confirmed'))
		unconfirmed = self.finding(sub, source='openvas', template_id='1.3.6.1.4.1.25623.1.0.2', response=None, tags=('openvas', 'qod-unconfirmed'))
		self.triage(confirmed)
		self.assertEqual(self.finding_heat(confirmed), (FIRE, FIRE))
		self.assertEqual(self.finding_heat(unconfirmed), (SMOKE, SMOKE))

	def test_a_clean_validation_still_lowers_a_self_proving_match(self):
		v = self.finding(self.host('k.prio.test'))
		self.triage(v, status='triaged', classification='likely', validation='clean')
		self.assertEqual(self.finding_heat(v), (ICE, ICE))


class SituationsTests(Base):
	"""Items 4 and 5 in Situations."""

	def ranked(self):
		groups, _ = situations._rank([self.project.id])
		return [(g['name'], situations.TIER_NAMES[g['lead']]) for g in groups]

	def test_direct_observations_rank_as_proven_above_version_only_guesses(self):
		guess = self.host('guess.prio.test')
		m = self.match(guess, self.kev)  # on the KEV, version only: likely
		Triage.objects.create(project=self.project, domain=self.domain, host=guess.name, kind='cve_match', match=m, status='triaged',
							  classification='likely', validation_status='none')
		db = self.host('db.prio.test')
		self.finding(db, source='db_exposure', template_id='db-exposure-redis', name='Unauthenticated Redis exposure')
		takeover = self.host('takeover.prio.test')
		self.finding(takeover, severity=3, source='bbot', template_id='dangling', name='Dangling CNAME Record', response=None,
					 description='baddns text\n\ncvENGINE check: the target is at a provider anyone can claim')  # rated claimable by the check
		self.host('bucket.prio.test')
		HygieneFinding.objects.create(domain=self.domain, host='bucket.prio.test', check_name='bkt_listing', severity=3, title='S3 bucket lists its objects to anyone')
		self.host('secret.prio.test')
		live = SecretFinding.objects.create(project=self.project, fingerprint='a' * 64, kind='aws_key', klass='S', masked='AKIA...WXYZ', severity=4,
											provider='aws', status='live')
		SecretOccurrence.objects.create(finding=live, project=self.project, host='secret.prio.test', url='https://secret.prio.test/a.js',
										source='kingfisher', rule_id='aws')
		self.host('unverified.prio.test')
		unverified = SecretFinding.objects.create(project=self.project, fingerprint='b' * 64, kind='aws_key', klass='S', masked='AKIA...ABCD', severity=3,
												  provider='aws')
		SecretOccurrence.objects.create(finding=unverified, project=self.project, host='unverified.prio.test', url='https://unverified.prio.test/a.js',
										source='kingfisher', rule_id='aws')
		order = self.ranked()
		leads = dict(order)
		for name in ('db.prio.test', 'takeover.prio.test', 'bucket.prio.test', 'secret.prio.test'):
			self.assertEqual(leads[name], 'proven', name)
		self.assertEqual(leads['guess.prio.test'], 'likely')
		self.assertEqual(leads['unverified.prio.test'], 'hygiene')  # a secret nobody showed to work stays high hygiene
		names = [n for n, _ in order]
		self.assertLess(names.index('db.prio.test'), names.index('guess.prio.test'))
		self.assertLess(names.index('secret.prio.test'), names.index('guess.prio.test'))
		row = situations.listing([self.project.id])['results'][names.index('db.prio.test')]
		self.assertEqual(row['lead'], 'proven')
		self.assertTrue(row['first_action'].startswith('Close the open database port'))

	def test_criticality_breaks_a_tie(self):
		for name in ('a-low.prio.test', 'b-plain.prio.test', 'c-crit.prio.test'):
			self.finding(self.host(name), source='db_exposure', template_id='db-exposure-redis', name='Unauthenticated Redis exposure')
		HostProfile.objects.create(project=self.project, host='c-crit.prio.test', criticality='critical')
		HostProfile.objects.create(project=self.project, host='a-low.prio.test', criticality='low')
		self.assertEqual([n for n, _ in self.ranked()], ['c-crit.prio.test', 'b-plain.prio.test', 'a-low.prio.test'])
		row = situations.listing([self.project.id])['results'][0]
		self.assertEqual(row['criticality'], 'critical')
		self.assertIn('critical criticality host', row['rank_reason'])


class ScoreTests(TestCase):
	"""Items 5 and 6 in the host score (pure)."""

	def test_exposure_comes_from_observed_ports(self):
		cve = {'id': 'CVE-1', 'temp': FIRE, 'port': 8443}
		self.assertEqual(scoring.score_host({'cves': [cve], 'exposure': None})[0], 40)  # no public address
		unobserved = scoring.score_host({'cves': [cve], 'exposure': {'public': True}})[1][-1]
		self.assertEqual((unobserved['points'], unobserved['observed']), (scoring.EXPOSURE_UNOBSERVED, False))
		self.assertNotIn('unverified', unobserved['label'])
		other = scoring.score_host({'cves': [cve], 'exposure': {'public': True, 'open_ports': [22, 443]}})[1][-1]
		self.assertEqual((other['points'], other['observed']), (scoring.EXPOSURE_OTHER_PORTS, True))
		own = scoring.score_host({'cves': [cve], 'exposure': {'public': True, 'open_ports': [22, 8443]}})[1][-1]
		self.assertEqual((own['points'], own['observed']), (scoring.EXPOSURE_POINTS, True))
		self.assertIn('port 8443', own['label'])
		any_port = scoring.score_host({'cves': [{'id': 'CVE-1', 'temp': FIRE}], 'exposure': {'public': True, 'web': True}})[1][-1]
		self.assertEqual(any_port['points'], scoring.EXPOSURE_POINTS)

	def test_criticality_weights_the_score_and_the_lines_add_up(self):
		base = {'cves': [{'id': 'CVE-1', 'temp': SMOKE}], 'exposure': {'public': True, 'open_ports': [443]}}  # 20 + 10
		for level, want in (('critical', 45), ('high', 38), ('medium', 30), ('unknown', 30), (None, 30), ('low', 22)):
			with self.subTest(level=level):
				score, detail = scoring.score_host({**base, 'criticality': level})
				self.assertEqual(score, want)
				self.assertEqual(sum(line['points'] for line in detail), want)
		full = {'cves': [{'id': 'CVE-1', 'temp': FIRE, 'ai_verdict': 'affected'}], 'findings': [{'severity': 4}], 'hygiene': [{'severity': 4}],
				'routes': [{'path': '/admin', 'auth_state': 'open'}]}
		self.assertEqual(scoring.score_host({**full, 'criticality': 'critical'})[0], 100)
		score, detail = scoring.score_host({**full, 'criticality': 'low'})
		self.assertEqual((score, sum(line['points'] for line in detail)), (75, 75))  # the 100 cap is applied before the weight


class StoredScoreAndFindingsOrderTests(Base):
	"""Items 5 and 6 end to end: the stored score reads open ports and criticality, and Findings sorts by them inside a heat."""

	def test_rescore_and_findings_order(self):
		from agentapi import services
		internet = self.host('internet.prio.test', address='8.8.8.8', ports=(443,))
		quiet = self.host('quiet.prio.test', address='8.8.4.4')  # a public address, nothing seen open
		crit = self.host('crit.prio.test', address='9.9.9.9')
		HostProfile.objects.create(project=self.project, host='crit.prio.test', criticality='critical')
		for sub in (quiet, crit, internet):
			self.match(sub, self.kev)  # the same smoke match on each
		scoring.rescore_hosts(self.project.id, [s.name for s in (internet, quiet, crit)])
		lines = {s.name: {line['kind']: line for line in Subdomain.objects.get(pk=s.pk).score_detail} for s in (internet, quiet, crit)}
		self.assertTrue(lines['internet.prio.test']['exposure']['observed'])
		self.assertEqual(lines['internet.prio.test']['exposure']['ports'], [443])
		self.assertFalse(lines['quiet.prio.test']['exposure']['observed'])
		self.assertEqual(lines['crit.prio.test']['criticality']['level'], 'critical')
		ctx = mock.Mock()
		with mock.patch.object(services, 'get_project', return_value=(self.project, None)):
			rows = services.list_findings(ctx, self.project.slug, {'type': 'cve'})['results']
		self.assertEqual([r['host'] for r in rows], ['internet.prio.test', 'crit.prio.test', 'quiet.prio.test'])
		self.assertEqual([r['reach'] for r in rows], ['observed', 'unobserved', 'unobserved'])

	def test_setting_criticality_rescores_the_host(self):
		from agentapi import host_manage
		sub = self.host('set.prio.test', address='8.8.8.8', ports=(443,))
		self.match(sub, self.kev)
		scoring.rescore_hosts(self.project.id, [sub.name])
		before = Subdomain.objects.get(pk=sub.pk).score
		with mock.patch.object(host_manage, 'get_project', return_value=(self.project, None)):
			host_manage.update_host_profile(mock.Mock(), self.project.slug, sub.name, criticality='critical')
		self.assertGreater(Subdomain.objects.get(pk=sub.pk).score, before)
