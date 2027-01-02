"""One recorded decision per new CVE and project (cveFeed.cve_decision): every CVE ends in an outcome with its evidence, the missing fact is read once per
CVE and host, a later fact reopens it, and nothing of it depends on auto-fire."""
from collections import Counter
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from cveFeed import cve_decision as cd
from cveFeed import kev_freshness, probes, proof, tasks, templategen
from cveFeed.models import CVEDecision, CVEDecisionRead, CVEDetection, CVEEntry, CVEMatch, GeneratedTemplate, ReviewerSettings, UpstreamTemplate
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

    def answer(self, result='read', version=None, now=None):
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
            return [cd.read_hosts(chunk, now=now) for chunk in chunks]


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


    def test_a_cve_that_names_no_product_says_nothing_about_the_hosts(self):
        self.host('runs.example.com', '1.18.0', '192.0.2.13')
        cve = self.new(8006, affected=[], kev=True)
        cd.arrived([cve.pk])
        self.run_once()
        row = self.row(cve)
        self.assertEqual(row.outcome, cd.NO_PRODUCT)
        self.assertNotIn('No current host', row.summary)
        CVEEntry.objects.filter(pk=cve.pk).update(affected=RANGE, synced_at=timezone.now() + timedelta(minutes=1))
        self.run_once()
        row = self.row(cve)
        self.assertEqual((row.outcome, row.history[-1]['reason']), (cd.AFFECTED, 'the CVE names a product now'))

    def test_a_placeholder_is_no_product(self):
        """Every spelling found in the public CVE List, and the shapes a feed can send by mistake. None may read as "no host runs it"."""
        self.host('runs.example.com', '1.18.0', '192.0.2.13')
        names = ('n/a', 'N/A', 'na', 'Unknown', '[UNKNOWN]', 'unspecified', '-', '*', '?', ' ', '', None, 'none', 'None available', 'null', 'TBD', 'Not a product', 'Not public', 'not applicable',
                 'see "References" section', 'See references', 'multiple', 'Multiple products', 'various', 'product', 'placeholder', 'all versions',
                 'unknown unknown', 'N/A - not assigned yet', 'NaN', 'TBC', 'other products', 'Not yet known', 'unknow', 'No product name', 'n/a, n/a', 'none specified')
        shapes = [[{'vendor': 'n/a', 'product': name, 'ranges': []}] for name in names]
        shapes += [[{'vendor': 'x', 'package': 'N/A'}], [{'vendor': 'f5'}], [], {}, 'nginx', ['nginx', None], [[{'product': 'nginx'}]], 7]
        for n, affected in enumerate(shapes):
            with self.subTest(affected=affected):
                cve = self.new(8100 + n, affected=affected, kev=True)
                cd.arrived([cve.pk])
                self.run_once()
                for row in (self.row(cve), self.row(cve, self.other)):
                    self.assertEqual(row.outcome, cd.NO_PRODUCT)
                    self.assertIn('names no product', row.summary)
                    self.assertNotIn('No current host', row.summary)

    def test_a_description_is_no_product_and_a_name_without_a_search_word_was_not_searched(self):
        described = ('Multiple Routers', 'Unspecified robots', 'Multiple MFPs (multifunction printers)', 'n/a (see description)', 'To be determined', 'version')
        blind = ('qs', 'os', 'Service', 'AWS', 'WAF', '1С-Битрикс', '用友U8')
        names = ('Other Half Player', 'None Shall Pass', 'NanoCMS', 'Product Designer', 'Multiple Page Generator Plugin', 'Various Tool', 'Widget (see advisory)', 'Citroën App')
        n = 8600
        for group, outcome, said in ((described, cd.NO_PRODUCT, 'names no product'), (blind, cd.NO_PRODUCT, 'too short or too general'), (names, cd.NOT_PRESENT, 'No current host runs')):
            for name in group:
                n += 1
                with self.subTest(name=name):
                    cve = self.new(n, affected=[{'vendor': 'n/a', 'product': name, 'ranges': []}], kev=True)
                    found = cd._absent(cve)
                    self.assertEqual(found['outcome'], outcome)
                    self.assertIn(said, found['summary'])

    def test_a_name_beside_a_placeholder_is_a_name(self):
        none = {'vendor': 'n/a', 'product': 'n/a'}
        for n, affected in enumerate(([*[none] * 6, {'vendor': 'acme', 'product': 'Widget Server'}], [{**none, 'package': 'widgetlib'}])):
            with self.subTest(affected=affected):
                cve = self.new(8150 + n, affected=affected)
                cd.arrived([cve.pk])
                self.run_once()
                self.assertEqual(self.row(cve).outcome, cd.NOT_PRESENT)

    def test_a_malformed_record_stops_no_other_and_its_good_entries_count(self):
        self.host('runs.example.com', '1.18.0', '192.0.2.13')
        for n, (affected, outcomes) in enumerate((('a text', {cd.NO_PRODUCT}), ([*RANGE, 'a text', None], {cd.AFFECTED}), ([{**RANGE[0], 'ranges': 'all'}], set(cd.OUTCOMES) - {cd.NO_PRODUCT, cd.NOT_PRESENT}))):
            with self.subTest(affected=affected):
                bad, good = self.new(8160 + 2 * n, affected=affected), self.new(8161 + 2 * n)
                cd.arrived([bad.pk, good.pk])
                self.assertEqual(self.run_once()['failed'], 0)
                self.assertEqual(self.row(good).outcome, cd.AFFECTED)
                self.assertIn(self.row(bad).outcome, outcomes)

    def test_a_product_in_another_script_is_not_called_absent(self):
        cve = self.new(8170, affected=[{'vendor': 'x', 'product': '\u7b80\u6570\u91c7\u96c6\u5668'}])
        cd.arrived([cve.pk])
        self.run_once()
        self.assertEqual(self.row(cve).outcome, cd.NO_PRODUCT)
        self.assertIn('Look for it by hand', self.row(cve).summary)

    def test_a_survey_that_was_cut_never_says_not_affected(self):
        for n in range(3):
            self.host(f'fixed{n}.example.com', '1.24.0', f'192.0.2.{20 + n}')
        self.host('hidden.example.com', '', '192.0.2.40')
        cve = self.new(8007)
        cd.arrived([cve.pk])
        with mock.patch.object(proof, 'MAX_SURVEY_ROWS', 2):
            self.run_once()
        row = self.row(cve)
        self.assertEqual(row.outcome, cd.PARTLY_READ)
        self.assertIn('no host is called not affected', row.summary)

    def test_a_decision_nobody_works_out_any_more_owns_no_draft(self):
        from agentapi import ai_checks
        self.host('hidden.example.com', '', '192.0.2.20')
        cve = self.new(8008)
        cd.arrived([cve.pk])
        self.run_once()
        self.assertEqual(ai_checks.cve_projects([cve.pk]), [self.project.pk])
        CVEDecision.objects.update(checked_at=timezone.now() - cd.STANDS_FOR - timedelta(hours=1))
        self.assertEqual(ai_checks.cve_projects([cve.pk]), [])


class ReadTests(DecisionBase):
    def setUp(self):
        super().setUp()
        self.hidden = self.host('hidden.example.com', '', '192.0.2.20')

    def test_the_missing_version_is_named_and_one_read_a_day_answers_every_cve(self):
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
        self.assertEqual(self.sent, [])  # the host was read minutes ago, and its answer is stored
        row = self.row(second)
        self.assertEqual(row.outcome, cd.HOST_ONLY)
        self.assertIn('1 host was read and none states it', row.steps[1]['text'])
        third = self.new(8103, kev=True)
        later = timezone.now() + timedelta(hours=25)
        cd.arrived([third.pk], now=later)
        self.run_once(now=later)
        self.assertEqual(self.sent, [[self.hidden.pk]])  # a day later it is asked again

    def test_one_new_cve_an_hour_reads_a_host_once_a_day(self):
        now, reads = timezone.now(), 0
        for hour in range(24):
            cve = self.new(8300 + hour)
            cd.arrived([cve.pk], now=now + timedelta(hours=hour))
            self.run_once(now=now + timedelta(hours=hour))
            reads += sum(map(len, self.sent))
            self.answer(now=now + timedelta(hours=hour))
        self.assertEqual(reads, 1)

    def test_a_host_whose_version_is_known_is_matched_and_not_read(self):
        known = self.host('known.example.com', '1.18.0', '192.0.2.21')
        cve = self.new(8104)
        cd.arrived([cve.pk])
        self.run_once()
        self.assertEqual(self.sent, [[self.hidden.pk]])
        self.assertEqual(CVEMatch.objects.get(cve_entry=cve).subdomain_id, known.pk)
        self.assertEqual((self.row(cve).affected, self.row(cve).unknown), (1, 1))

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
            self.run_once()
            self.assertEqual(cd.send_reads(), 0)  # one task at a time: the others wait until it is back
            sizes = []
            while self.sent:
                sizes += [len(c) for c in self.sent]
                self.answer()
                cd.send_reads()
        self.assertEqual(sizes, [2, 2, 1])
        self.assertFalse(CVEDecisionRead.objects.filter(done_at=None).exists())

    def probes(self, effect, names=('front-page',)):
        """``kev_freshness.reread`` itself, with the probes ``names`` a host, each of which does ``effect``."""
        def plan(*_args, **_kw):
            return [{'probe': name, 'family': 'http', 'target': {'base': 'https://www.example.com'}} for name in names]
        for patch in (mock.patch.object(probes, 'plan_for_host', side_effect=plan), mock.patch.object(probes, 'run_one', side_effect=effect), mock.patch.object(probes, 'recorrelate', return_value=0),
                      mock.patch('cvengine.resources.global_pause_requested', return_value=False), mock.patch('cveFeed.validation_gate.refusals', return_value={})):
            patch.start()
            self.addCleanup(patch.stop)

    def test_a_read_that_failed_is_not_a_read_and_is_tried_three_times(self):
        cve = self.new(8126)
        cd.arrived([cve.pk])
        self.probes(RuntimeError('timed out'))
        now, tries = timezone.now(), 0
        for hour in range(0, 30):
            at = now + timedelta(hours=hour)
            self.run_once(now=at)
            while self.sent:
                tries += 1
                cd.read_hosts(self.sent.pop(), now=at)
                read = CVEDecisionRead.objects.get()
                self.assertNotEqual(read.result, 'read')
                if tries < cd.MAX_TRIES:
                    self.assertIsNone(read.done_at)
                    self.assertEqual(self.row(cve).outcome, cd.READ_QUEUED)
        self.assertEqual((tries, read.result), (3, 'no_answer'))
        row = self.row(cve)
        self.assertEqual(row.outcome, cd.HOST_ONLY)
        self.assertIn('1 host could not be read', row.steps[1]['text'])
        self.assertNotIn('none states it', row.steps[1]['text'])

    def test_half_a_read_is_no_read_and_is_tried_three_times(self):
        """The front page answers and the probe that could state the version does not, with an error or, for a port, with nothing at all."""
        for n, silent in enumerate((False, True)):
            with self.subTest(silent=silent):
                CVEDecisionRead.objects.all().delete()
                cve = self.new(8140 + n, kev=True)
                cd.arrived([cve.pk])
                asked = []

                def one(_project, _domain, _sub, entry):
                    asked.append(entry['probe'])
                    if entry['probe'] == 'version-port':
                        if not silent:
                            raise RuntimeError('timed out')
                        entry['silent'] = True
                    return []
                self.probes(one, ('front-page', 'version-port'))
                now = timezone.now()
                for hour in range(72):
                    self.run_once(now=now + timedelta(hours=hour))
                    while self.sent:
                        cd.read_hosts(self.sent.pop(), now=now + timedelta(hours=hour))
                read = CVEDecisionRead.objects.get(decision__cve_entry=cve)
                self.assertEqual((asked.count('version-port'), read.result), (cd.MAX_TRIES, 'partly'))
                text = self.row(cve).steps[1]['text']
                self.assertIn('1 host could not be read', text)
                self.assertNotIn('none states it', text)
                self.assertFalse(kev_freshness.read_today(self.project.pk, 'hidden.example.com'))  # it was not read, and the road of the decisions may ask it again
                self.assertEqual(kev_freshness.not_read_today([self.hidden_pk()]), [])  # the road of the held matches asks it once a day

    def hidden_pk(self):
        return Subdomain.objects.get(name='hidden.example.com').pk

    def test_held_matches_ask_a_half_read_host_once_a_day(self):
        """Eight known exploited CVEs held on one host whose port stays silent: each may ask, and only the first read is made."""
        asked = []

        def one(_project, _domain, _sub, entry):
            asked.append(entry['probe'])
            entry['silent'] = entry['probe'] == 'version-port'
            return []
        self.probes(one, ('front-page', 'version-port'))
        for _cve in range(8):
            tasks.reread_stale_fingerprints([self.hidden_pk()])
        self.assertEqual(asked, ['front-page', 'version-port'])

    def test_half_a_read_that_is_whole_the_second_time_is_a_read(self):
        cve = self.new(8142)
        cd.arrived([cve.pk])
        fails = iter([True, False])

        def one(_project, _domain, _sub, entry):
            if entry['probe'] == 'version-port' and next(fails):
                raise RuntimeError('timed out')
            return []
        self.probes(one, ('front-page', 'version-port'))
        now = timezone.now()
        for hour in range(6):
            self.run_once(now=now + timedelta(hours=hour))
            while self.sent:
                cd.read_hosts(self.sent.pop(), now=now + timedelta(hours=hour))
        self.assertEqual(CVEDecisionRead.objects.get().result, 'read')
        self.assertTrue(kev_freshness.read_today(self.project.pk, 'hidden.example.com'))

    def test_an_edge_that_refuses_the_read_is_not_the_host(self):
        cve = self.new(8143)
        cd.arrived([cve.pk])
        self.probes(lambda *_a: [{'kind': 'edge', 'outcome': 'challenged', 'product': 'Cloudflare'}])
        self.run_once()
        cd.read_hosts(self.sent.pop())
        self.run_once()
        self.assertEqual(CVEDecisionRead.objects.get().result, 'challenged')
        text = str(self.row(cve).steps[1])
        self.assertIn('1 host could not be read', text)
        self.assertIn('refused the read', text)

    def test_a_task_that_is_ended_keeps_what_it_read_and_no_host_is_asked_again_and_again(self):
        for n in range(5):
            self.host(f'more{n}.example.com', '', f'192.0.2.{30 + n}')
        cve = self.new(8127)
        cd.arrived([cve.pk])
        asked = Counter()

        class Ended(BaseException):
            """What the worker's pool raises in a task that is over its time limit."""

        def probe(_project, _domain, sub, _entry):
            asked[sub.name] += 1
            if sub.name == 'hidden.example.com':
                raise Ended
        self.probes(probe)
        now = timezone.now()
        for hour in range(0, 48):
            self.run_once(now=now + timedelta(hours=hour))
            while self.sent:
                try:
                    cd.read_hosts(self.sent.pop(), now=now + timedelta(hours=hour))
                except Ended:
                    pass
        self.assertEqual(asked, {'hidden.example.com': cd.MAX_TRIES, **{f'more{n}.example.com': 1 for n in range(5)}})
        self.assertEqual(Counter(CVEDecisionRead.objects.values_list('result', flat=True)), {'read': 5, 'no_answer': 1})

    def test_a_task_starts_no_further_host_when_its_time_is_up(self):
        self.host('second.example.com', '', '192.0.2.31')
        cve = self.new(8128)
        cd.arrived([cve.pk])
        self.run_once()
        self.probes(None)
        ticks = iter([0, 1, cd.READ_SECONDS + 1, cd.READ_SECONDS + 2])
        self.assertEqual(cd.read_hosts(self.sent.pop(), clock=lambda: next(ticks))['read'], 1)
        self.assertEqual(CVEDecisionRead.objects.filter(done_at=None, sent_at=None).count(), 1)  # the next task takes it at once

    def test_a_host_that_was_scanned_again_meanwhile_is_still_read(self):
        cve = self.new(8129)
        cd.arrived([cve.pk])
        self.run_once()
        Subdomain.objects.filter(pk=self.hidden.pk).delete()
        again = self.host('hidden.example.com', '', '192.0.2.29')
        self.probes(None)
        cd.read_hosts(self.sent.pop())
        self.assertNotEqual(again.pk, self.hidden.pk)
        self.assertEqual(CVEDecisionRead.objects.get().result, 'read')

    def test_a_known_exploited_cve_is_read_first(self):
        plain, kev = self.new(8124), self.new(8125, kev=True)
        later = self.host('second.example.com', '', '192.0.2.40')
        rows = {c: cd.open_for(c, self.project.pk) for c in (plain, kev)}
        cd.ask_reads(rows[plain], ['hidden.example.com'])
        cd.ask_reads(rows[kev], ['second.example.com'])
        with mock.patch.object(cd, 'READS_PER_TASK', 1):
            cd.send_reads()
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
        CVEDecisionRead.objects.update(done_at=timezone.now() - timedelta(days=4))  # a read of the last day would stand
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


class AHostShowsItLaterTests(DecisionBase):
    """"No current host runs a product this CVE names. A host that shows one later reopens it": within one run of the decisions, not once a day or never."""

    WIDGET = [{'vendor': 'acme', 'product': 'Widget Server', 'ranges': [{'introduced': '0', 'fixed': '3.0'}]}]

    def setUp(self):
        super().setUp()
        from django.core.cache import cache
        cache.clear()
        self.old = timezone.now() - timedelta(days=40)  # past RECHECK_FOR: the clock looks at it no more
        self.nginx, self.kev, self.widget = self.new(9101), self.new(9102, kev=True), self.new(9103, affected=self.WIDGET)
        cd.arrived([self.nginx.pk, self.kev.pk, self.widget.pk])
        CVEDecision.objects.update(arrived_at=self.old)
        self.run_once()
        self.assertEqual(set(CVEDecision.objects.values_list('outcome', flat=True)), {cd.NOT_PRESENT})
        self.assertIsNone(self.row(self.nginx).recheck_at)
        self.before = {r.pk: (r.checked_at, r.recheck_at) for r in CVEDecision.objects.all()}

    def correlate(self, subs, scan=None):
        from cveFeed import correlation
        by_id, index = correlation.cve_pool()
        return correlation.correlate_subdomains(subs, index, by_id, min_confidence=0.4, scan_history=scan)

    def assertReopened(self, later):
        for cve in (self.nginx, self.kev):
            row = self.row(cve)
            self.assertEqual((row.outcome, row.reopened, row.history[-1]['reason']), (cd.AFFECTED, 1, 'a host now runs the product'), cve.cve_id)
            self.assertEqual(row.checked_at, later)
        for row in [self.row(self.widget), *CVEDecision.objects.filter(project=self.other)]:
            self.assertEqual((row.outcome, (row.checked_at, row.recheck_at)), (cd.NOT_PRESENT, self.before[row.pk]))

    def test_a_host_that_is_read_and_matched_reopens_the_decision_in_the_next_run(self):
        later = timezone.now() + timedelta(minutes=5)
        self.correlate([self.host('new.example.com', '1.18.0', '192.0.2.30')])
        self.run_once(now=later)
        self.assertReopened(later)

    def test_a_scan_reopens_it_when_it_ends(self):
        from startScan.models import ScanHistory
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=2, stop_scan_date=self.old)
        running = ScanHistory.objects.create(domain=self.domain, scan_type=self.scan.scan_type, scan_status=1, start_scan_date=timezone.now())
        sub = self.host('new.example.com', '1.18.0', '192.0.2.31')
        Subdomain.objects.filter(pk=sub.pk).update(scan_history=running)
        self.correlate([Subdomain.objects.get(pk=sub.pk)], running)
        self.run_once(now=timezone.now() + timedelta(minutes=5))
        self.assertEqual(self.row(self.nginx).outcome, cd.NOT_PRESENT)  # the scan runs: its hosts are not the inventory yet
        ScanHistory.objects.filter(pk=running.pk).update(scan_status=2, stop_scan_date=timezone.now())
        later = timezone.now() + timedelta(minutes=10)
        self.run_once(now=later)
        self.assertReopened(later)
        with mock.patch.object(cd, 'shown') as again:
            self.run_once(now=later + timedelta(minutes=5))
        again.assert_not_called()  # one look at each scan

    def test_ten_thousand_decisions_cost_what_ten_do(self):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        from cveFeed import correlation

        def fill(start, count):
            made = CVEEntry.objects.bulk_create([CVEEntry(cve_id=f'CVE-2098-{100000 + n}', affected=[{'vendor': 'acme', 'product': f'Gadget {n} Controller', 'ranges': []}], published_at=self.old)
                                                 for n in range(start, start + count)], batch_size=1000)
            CVEDecision.objects.bulk_create([CVEDecision(cve_entry=c, project=self.project, outcome=cd.NOT_PRESENT, arrived_at=self.old, decided_at=self.old, checked_at=timezone.now())
                                             for c in made], batch_size=1000)

        def cost():
            correlation._INDEX_CACHE.update(key=None, value=None)
            by_id, index = correlation.cve_pool()
            names = {self.domain.pk: {'nginx', 'OpenSSH', 'Gadget 5 Controller'}}
            with CaptureQueriesContext(connection, ) as seen:
                due = cd.shown(names, index, by_id)
            return due, len(seen)
        fill(0, 10)
        few = cost()
        CVEDecision.objects.filter(pk__in=self.before).update(recheck_at=None)
        fill(10, 9990)
        many = cost()
        self.assertEqual((few, many), ((3, 3), (3, 3)))  # the two nginx CVEs and the one gadget, in three statements
        self.assertEqual(CVEDecision.objects.filter(recheck_at__isnull=False).count(), 3)

    def test_known_exploited_ones_are_worked_out_first(self):
        self.correlate([self.host('new.example.com', '1.18.0', '192.0.2.32')])
        self.assertEqual([r.cve_entry_id for r in cd.due(timezone.now() + timedelta(minutes=1))][:2], [self.kev.pk, self.nginx.pk])
