"""One recorded decision per new CVE and project (cveFeed.cve_decision): every CVE ends in an outcome with its evidence, the missing fact is read once per
CVE and host, a later fact reopens it, and nothing of it depends on auto-fire."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from cveFeed import cve_decision as cd
from cveFeed import tasks, templategen
from cveFeed.models import CVEDecision, CVEDecisionRead, CVEDetection, CVEEntry, GeneratedTemplate, ReviewerSettings, UpstreamTemplate
from dashboard.models import AIProviderSettings, Project
from startScan.models import Subdomain
from tests.test_proof_path import RANGE, Base
from tests.test_template_validation import GOOD

OFF = ('', 'no template covers this CVE')


class DecisionBase(Base):
    def setUp(self):
        super().setUp()
        self.cve.delete()  # of the base class: the sweep would rightly decide it too
        AIProviderSettings.objects.update(auto_fire=False)
        self.other = Project.objects.create(name='Other', slug='other', org=self.org, insert_date=timezone.now())
        self.sent = []
        patched = mock.patch('cveFeed.tasks.read_for_decisions.delay', side_effect=self.sent.append)
        patched.start()
        self.addCleanup(patched.stop)

    def new(self, number, **kw):
        return CVEEntry.objects.create(**{'cve_id': f'CVE-2099-{number}', 'cvss': 7.5, 'affected': RANGE, 'published_at': timezone.now(), 'title': 'nginx flaw',
                                          'original_description': 'A remote attacker reads files of nginx.', **kw})

    def run_once(self, **kw):
        return cd.run(**kw)

    def row(self, cve, project=None):
        return CVEDecision.objects.get(cve_entry=cve, project=project or self.project)

    def answer(self, result='read', version=None):
        """The worker's side: what the Sentinel made of the reads that were handed over."""
        def reread(ids, report):
            for pk in ids:
                report[pk] = result
                if version is not None:
                    for ip in Subdomain.objects.get(pk=pk).ip_addresses.all():
                        ip.ports.update(version=version)
            return len(ids) if result == 'read' else 0
        chunks, self.sent[:] = list(self.sent), []
        with mock.patch('cveFeed.kev_freshness.reread', side_effect=reread):
            return [cd.read_hosts(chunk) for chunk in chunks]


class WhatIsKnownTests(DecisionBase):
    def test_every_project_gets_an_answer_and_a_known_version_needs_no_read(self):
        self.host('affected.example.com', '1.18.0', '192.0.2.10')
        self.host('fixed.example.com', '1.24.0', '192.0.2.11')
        cve = self.new(8001)
        tasks.correlate_cve_rows([cve])
        cd.arrived([cve.pk])
        self.run_once()
        row = self.row(cve)
        self.assertEqual((row.outcome, row.step, row.hosts, row.affected, row.not_affected, row.unknown), (cd.AFFECTED, 'a', 2, 1, 1, 0))
        self.assertIn('no proof', row.summary)
        self.assertIn('affected.example.com: nginx 1.18.0', row.steps[0]['evidence'])
        self.assertEqual(self.row(cve, self.other).outcome, cd.NOT_PRESENT)
        self.assertEqual(self.sent, [])
        self.assertIsNotNone(row.decided_at)

    def test_a_host_outside_the_range_is_not_affected(self):
        self.host('fixed.example.com', '1.24.0', '192.0.2.11')
        cve = self.new(8002)
        cd.arrived([cve.pk])
        self.run_once()
        self.assertEqual(self.row(cve).outcome, cd.NOT_AFFECTED)

    def test_a_distribution_build_is_not_called_affected_on_the_upstream_version(self):
        sub = self.host('distro.example.com', '1.18.0', '192.0.2.12')
        cve = self.new(8003)
        self.match(sub, cve=cve, evidence={'distro': {'distro': 'ubuntu', 'release': '22.04'}}, distro_status='unknown')
        cd.arrived([cve.pk])
        self.run_once()
        row = self.row(cve)
        self.assertEqual((row.affected, row.unknown, row.fact['key'], row.fact['from_outside']), (0, 1, 'distro_build', False))
        self.assertEqual(row.outcome, cd.HOST_ONLY)
        self.assertEqual(self.sent, [])  # no read from outside gives a package build

    def test_old_catalog_history_is_not_a_new_cve_and_a_withdrawn_one_leaves_no_decision(self):
        old = self.new(8004, published_at=timezone.now() - timedelta(days=400))
        cve = self.new(8005)
        self.assertEqual(cd.arrived([old.pk, cve.pk]), 2)  # two projects, one CVE
        CVEEntry.objects.filter(pk=cve.pk).update(status='REJECTED')
        self.run_once()
        self.assertFalse(CVEDecision.objects.exists())


class ReadTests(DecisionBase):
    def setUp(self):
        super().setUp()
        self.hidden = self.host('hidden.example.com', '', '192.0.2.20')

    def test_the_missing_version_is_named_and_read_once_for_each_cve_even_on_the_same_day(self):
        first = self.new(8101)
        cd.arrived([first.pk])
        self.run_once()
        row = self.row(first)
        self.assertEqual((row.outcome, row.step, row.fact['key'], row.fact['from_outside']), (cd.READ_QUEUED, 'b', 'version', True))
        self.assertEqual(self.sent, [[self.hidden.pk]])
        self.answer()
        self.run_once()
        self.assertEqual(self.sent, [])  # answered: never asked again for this CVE
        second = self.new(8102)
        cd.arrived([second.pk])
        self.run_once()
        self.assertEqual(self.sent, [[self.hidden.pk]])  # the host was read minutes ago, and not for this CVE

    def test_cves_that_arrive_together_share_one_read(self):
        cves = [self.new(8110 + n) for n in range(5)]
        cd.arrived([c.pk for c in cves])
        self.run_once()
        self.assertEqual(self.sent, [[self.hidden.pk]])
        self.assertEqual(CVEDecisionRead.objects.count(), 5)
        self.answer()
        self.assertEqual(CVEDecisionRead.objects.filter(done_at=None).count(), 0)

    def test_a_version_the_read_finds_decides_it_and_the_change_is_kept(self):
        cve = self.new(8120)
        cd.arrived([cve.pk])
        self.run_once()
        self.answer(version='1.24.0')
        self.run_once()
        row = self.row(cve)
        self.assertEqual((row.outcome, row.reopened, row.history[-1]['outcome']), (cd.NOT_AFFECTED, 1, cd.READ_QUEUED))
        self.assertEqual(row.history[-1]['reason'], 'the version reads finished')

    def test_a_host_that_hides_its_version_goes_on_to_the_checks_and_ends_with_what_to_run_on_it(self):
        cve = self.new(8121)
        cd.arrived([cve.pk])
        self.run_once()
        self.answer()
        self.run_once()
        row = self.row(cve)
        self.assertEqual((row.outcome, row.step), (cd.HOST_ONLY, 'f'))
        self.assertIn('none states it', row.steps[1]['text'])
        self.assertEqual([s['step'] for s in row.steps], list('abcdef'))
        self.assertIn('On the host:', row.summary)

    def test_a_read_no_sentinel_could_take_waits_and_one_that_may_not_be_made_says_why(self):
        cve = self.new(8122)
        cd.arrived([cve.pk])
        for result in ('no_scanner', 'paused'):
            self.run_once()
            self.answer(result)
            self.assertEqual(CVEDecisionRead.objects.get().done_at, None)
            self.assertIn('waits', CVEDecisionRead.objects.get().note)
        self.run_once()
        self.answer('not_allowed')
        self.run_once()
        row = self.row(cve)
        self.assertEqual(row.outcome, cd.HOST_ONLY)
        self.assertTrue(any('may not read this host' in e for e in row.steps[1]['evidence']))

    def test_more_hosts_than_one_run_reads_are_read_by_the_next_runs(self):
        for n in range(4):
            self.host(f'more{n}.example.com', '', f'192.0.2.{30 + n}')
        cve = self.new(8123)
        cd.arrived([cve.pk])
        with mock.patch.object(cd, 'READS_PER_TASK', 2):
            cd.find_missed()
            cd.decide(cd.due(timezone.now()))
            self.assertEqual(cd.send_reads(limit=3), 3)
            self.assertEqual(cd.send_reads(limit=3), 2)
            self.assertEqual(cd.send_reads(limit=3), 0)
        self.assertEqual(sorted(len(c) for c in self.sent), [1, 2, 2])

    def test_a_known_exploited_cve_is_read_first(self):
        plain, kev = self.new(8124), self.new(8125, kev=True)
        later = self.host('second.example.com', '', '192.0.2.40')
        rows = {c: cd.open_for(c, self.project.pk) for c in (plain, kev)}
        cd.ask_reads(rows[plain], ['hidden.example.com'])
        cd.ask_reads(rows[kev], ['second.example.com'])
        cd.send_reads(limit=1)
        self.assertEqual(self.sent, [[later.pk]])


class ArrivalTests(DecisionBase):
    def test_the_feed_opens_and_makes_the_decisions_with_auto_fire_off(self):
        cve = self.new(8201, kev=True)
        with mock.patch('cveFeed.tasks.decide_new_cves.delay') as asked:
            tasks._decide([cve.pk])
        asked.assert_called_once_with()
        self.assertEqual(CVEDecision.objects.filter(cve_entry=cve, trigger='kev', outcome='').count(), 2)

    def test_a_kev_listing_is_a_new_arrival_of_the_same_row(self):
        hidden = self.host('hidden.example.com', '', '192.0.2.20')
        cve = self.new(8202)
        cd.arrived([cve.pk], now=timezone.now() - timedelta(days=5))
        self.run_once()
        self.answer()
        self.run_once()
        self.assertEqual(self.row(cve).outcome, cd.HOST_ONLY)
        CVEEntry.objects.filter(pk=cve.pk).update(kev=True)
        self.run_once()
        row = self.row(cve)
        self.assertEqual((row.trigger, row.kev, row.outcome), ('kev', True, cd.READ_QUEUED))
        self.assertLess(row.decided_at - row.arrived_at, cd.WITHIN)
        self.assertEqual(row.history[-2]['reason'], 'the CVE joined a known exploited list')
        self.assertEqual(self.sent, [[hidden.pk]])

    def test_the_sweep_finds_what_the_feed_tasks_did_not_hand_over(self):
        cve = self.new(8203)
        self.new(8204, published_at=timezone.now() - timedelta(days=90))
        listed = self.new(8205, kev=True, published_at=timezone.now() - timedelta(days=900), intel={'kev': {'cisa_kev': {'added': timezone.now().date().isoformat()}}})
        CVEEntry.objects.filter(pk=listed.pk).update(created_at=timezone.now() - timedelta(days=500))
        self.run_once()
        self.assertEqual(set(CVEDecision.objects.filter(project=self.other).values_list('cve_entry__cve_id', flat=True)), {cve.cve_id, listed.cve_id})
        self.assertFalse(CVEDecision.objects.filter(outcome='').exists())

    def test_a_host_that_shows_up_later_reopens_an_absent_product(self):
        cve = self.new(8206)
        cd.arrived([cve.pk])
        self.run_once()
        self.assertEqual(self.row(cve).outcome, cd.NOT_PRESENT)
        self.host('new.example.com', '1.18.0', '192.0.2.50')
        tasks.correlate_cve_rows([cve])
        self.run_once(now=timezone.now() + timedelta(days=1, hours=1))
        row = self.row(cve)
        self.assertEqual((row.outcome, row.history[-1]['reason']), (cd.AFFECTED, 'a host now runs the product'))


class CheckTests(DecisionBase):
    """The host hides its version and the read gave none, so a check is what is left."""

    def setUp(self):
        super().setUp()
        ReviewerSettings.objects.update_or_create(pk=1, defaults={'template_validation_enabled': False})  # these are about the switch turned off
        self.host('hidden.example.com', '', '192.0.2.20')
        self.cve = self.new(8301, kev=True)
        cd.arrived([self.cve.pk])
        self.run_once()
        self.answer()

    def decided(self):
        cd.touch([self.cve.pk])
        self.run_once()
        return self.row(self.cve)

    def record(self, **checks):
        probe = {'id': 'marker', 'kind': 'http_probe', 'description': 'the page', 'confidence': 'high', 'params': {'method': 'GET', 'path': '/x', 'expect_status': [200], 'expect_contains': 'y'}}
        CVEDetection.objects.update_or_create(cve_entry=self.cve, defaults={'source': 'ai', 'ai_model': 'm', 'strategy': {
            'remote_checks': [probe], 'local_checks': [], 'validation': {'remote_determinable': 'yes', 'attack_vector': 'network'}, **checks}})

    def test_an_installed_check_that_shows_the_flaw_is_the_next_step(self):
        path = templategen.INSTALLED_PREFIX + 'http/cves/2099/CVE-2099-8301.yaml'
        with mock.patch('cveFeed.validation.resolve_template', return_value=(path, '')), mock.patch('cveFeed.templategen.installed_shows_no_flaw', return_value=''):
            row = self.decided()
        self.assertEqual((row.outcome, row.step), (cd.INSTALLED_CHECK, 'c'))
        self.assertIn('CVE-2099-8301.yaml', row.summary)

    def test_with_auto_fire_the_check_runs_once_on_the_hosts_without_a_match_and_its_answer_decides(self):
        from cveFeed.models import CVEMatch
        CVEMatch.objects.filter(cve_entry=self.cve).delete()
        path = templategen.INSTALLED_PREFIX + 'http/cves/2099/CVE-2099-8301.yaml'
        with mock.patch('cveFeed.validation.resolve_template', return_value=(path, '')), mock.patch('cveFeed.templategen.installed_shows_no_flaw', return_value=''), \
                mock.patch('cveFeed.tasks.template_test_for_cve.delay') as sent:
            row = self.decided()
            self.assertIn('auto-fire is off, so a person starts it there', row.summary)
            sent.assert_not_called()
            AIProviderSettings.objects.update_or_create(pk=AIProviderSettings.objects.values_list('pk', flat=True).first(), defaults={'auto_fire': True})
            self.decided()
            self.decided()
            sent.assert_called_once_with(self.cve.pk, ['hidden.example.com'], self.project.pk)
            hit = {'host': 'hidden.example.com', 'vulnerable': True}
            with mock.patch('cveFeed.templategen.is_version_hit', return_value=False), mock.patch('cveFeed.templategen.is_presence_hit', return_value=True):
                cd.checked(self.cve, self.project.pk, [hit])
            self.run_once()
            row = self.row(self.cve)
            self.assertEqual(row.outcome, cd.HOST_ONLY)
            self.assertIn('not known to prove the flaw', row.summary)
            with mock.patch('cveFeed.templategen.is_version_hit', return_value=False), mock.patch('cveFeed.templategen.is_presence_hit', return_value=False):
                cd.checked(self.cve, self.project.pk, [hit])
            self.run_once()
        self.assertEqual(self.row(self.cve).outcome, cd.AFFECTED)

    def test_an_upstream_template_comes_before_a_written_check(self):
        self.record()
        UpstreamTemplate.objects.create(cve_id=self.cve.cve_id, path='http/cves/2099/CVE-2099-8301.yaml')
        row = self.decided()
        self.assertEqual((row.outcome, row.step), (cd.UPSTREAM_CHECK, 'd'))
        UpstreamTemplate.objects.update(verdict='refused', reason="forbidden key 'flow'")
        row = self.decided()
        self.assertEqual(row.outcome, cd.WAITS)
        self.assertIn('read-only gate refuses it', row.steps[3]['text'])

    def test_with_the_switch_off_a_check_waits_for_a_person_and_no_model_is_asked_for_one(self):
        self.record()
        with mock.patch('cveFeed.ai_jobs.enqueue') as asked:
            row = self.decided()
        self.assertEqual((row.outcome, row.step), (cd.WAITS, 'e'))
        asked.assert_not_called()

    def test_with_the_switch_on_the_check_is_asked_for_at_once_without_a_match_or_auto_fire(self):
        self.record()
        ReviewerSettings.objects.update_or_create(pk=1, defaults={'template_validation_enabled': True})
        with mock.patch('cveFeed.ai_jobs.ai_on', return_value=True), mock.patch('cveFeed.ai_jobs.enqueue') as asked, \
                mock.patch('agentapi.sentinel_dispatch.nuclei_validate_ready'), mock.patch('cveFeed.activity.rollup'):
            row = self.decided()
        self.assertEqual(row.outcome, cd.CHECK_WRITING)
        self.assertEqual([c.args[0] for c in asked.call_args_list], ['template_generation'])
        self.assertEqual(asked.call_args.kwargs['project'], self.project.pk)

    def test_a_record_only_the_rules_wrote_is_read_by_the_ai_first(self):
        from cveFeed import detection_author
        detection_author.author_rules()
        with mock.patch('cveFeed.ai_jobs.ai_on', return_value=True), mock.patch('cveFeed.ai_jobs.enqueue') as asked:
            row = self.decided()
        self.assertEqual(row.outcome, cd.CHECK_WRITING)
        self.assertEqual([c.args[0] for c in asked.call_args_list], ['cve_detection'])

    def test_a_check_that_was_refused_for_good_ends_on_the_host(self):
        self.record()
        for _ in range(3):
            GeneratedTemplate.objects.create(cve_entry=self.cve, template_id='cve-2099-8301', yaml=GOOD, status='invalid', validation_reason='it matched a benign page')
        row = self.decided()
        self.assertEqual(row.outcome, cd.HOST_ONLY)
        self.assertIn('it matched a benign page', row.steps[4]['text'])


class MeasureTests(DecisionBase):
    def test_the_statement_in_the_docs_is_the_one_that_is_tested(self):
        from pathlib import Path
        docs = Path(__file__).resolve().parents[2] / 'docs' / 'CVE-INTAKE.md'
        self.assertIn(cd.MEASURE_SQL, docs.read_text(encoding='utf-8'))

    def test_one_statement_gives_the_time_and_the_share_of_every_outcome(self):
        self.host('fixed.example.com', '1.24.0', '192.0.2.11')
        now = timezone.now()
        cve, kev = self.new(8401), self.new(8402, kev=True)
        cd.arrived([cve.pk, kev.pk], at=now - timedelta(minutes=30))
        cd.decide(cd.due(now), now)
        rows = {(r['cves'], r['outcome']): r for r in cd.status()}
        self.assertEqual(set(rows), {('other', cd.NOT_AFFECTED), ('other', cd.NOT_PRESENT), ('known exploited', cd.NOT_AFFECTED), ('known exploited', cd.NOT_PRESENT)})
        self.assertEqual((rows[('known exploited', cd.NOT_PRESENT)]['median_minutes'], rows[('known exploited', cd.NOT_PRESENT)]['share_percent']), (30.0, 50.0))
        late = self.new(8403)
        cd.arrived([late.pk], at=now - timedelta(hours=3))
        self.assertEqual({r['outcome']: r['later_than_an_hour'] for r in cd.status() if r['cves'] == 'other'}['open'], 2)


class ShownTests(DecisionBase):
    def setUp(self):
        super().setUp()
        from django.contrib.auth.models import User

        from agentapi.services import Ctx
        self.affected = self.host('affected.example.com', '1.18.0', '192.0.2.10')
        self.cve = self.new(8501, kev=True)
        tasks.correlate_cve_rows([self.cve])
        cd.arrived([self.cve.pk])
        self.run_once()
        self.user = User.objects.create_superuser('decision-admin', 'd@example.com', 'x')
        self.ctx = Ctx(user=self.user)

    def test_the_api_the_list_and_the_cve_page_say_the_same(self):
        from agentapi import services
        from cveFeed import cve_explorer
        one = services.get_cve_decision(self.ctx, 'proof', 'cve-2099-8501')
        self.assertEqual((one['recorded'], one['outcome'], one['label'], one['hosts']['affected']), (True, cd.AFFECTED, 'Affected by version', 1))
        self.assertEqual([s['step'] for s in one['steps']], ['a', 'c', 'd', 'e', 'f'])
        listed = services.list_cve_decisions(self.ctx, 'proof', {'kev': '1'})
        self.assertEqual([d['cve_id'] for d in listed['results']], ['CVE-2099-8501'])
        self.assertEqual(listed['summary']['outcomes'][cd.AFFECTED]['share_percent'], 100.0)
        with self.assertRaises(services.ApiError):
            services.list_cve_decisions(self.ctx, 'proof', {'outcome': 'nonsense'})
        shown = cve_explorer.detail('CVE-2099-8501')['decisions']
        self.assertEqual([(d['project'], d['outcome']) for d in shown], [('proof', cd.AFFECTED), ('other', cd.NOT_PRESENT)])

    def test_a_cve_from_before_the_decisions_is_worked_out_and_not_stored(self):
        from agentapi import services
        CVEDecision.objects.all().delete()
        one = services.get_cve_decision(self.ctx, 'proof', 'CVE-2099-8501')
        self.assertEqual((one['recorded'], one['outcome']), (False, cd.AFFECTED))
        self.assertFalse(CVEDecision.objects.exists())

    def test_the_finding_carries_the_decision_of_its_project(self):
        from agentapi import services
        from cveFeed.models import CVEMatch
        match = CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(cve_entry=self.cve)
        self.assertEqual(services._cve_decision(match)['outcome'], cd.AFFECTED)
