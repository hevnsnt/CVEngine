"""A match that is stored or changes makes the decision of its CVE due, whatever the decision says and however old it is (``cve_decision.matches_changed``)."""
from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.utils import timezone

from cveFeed import correlation
from cveFeed import cve_decision as cd
from cveFeed.models import CVEDecision, CVEDecisionRead, CVEEntry, CVEMatch
from dashboard.models import Org, Project
from startScan.models import CveId, ScanHistory, Subdomain, Vulnerability
from targetApp.models import Domain
from tests.test_cve_decision import DecisionBase


class ReopenBase(DecisionBase):
    def setUp(self):
        super().setUp()
        self.old = timezone.now() - timedelta(days=40)  # past RECHECK_FOR
        self.later = timezone.now() + timedelta(minutes=5)

    def correlate(self, subs, scan=None):
        by_id, index = correlation.cve_pool()
        return correlation.correlate_subdomains(subs, index, by_id, min_confidence=0.4, scan_history=scan)

    def standing(self, number, **kw):
        """A CVE whose decision is worked out, and that arrived long ago."""
        cve = self.new(number, **kw)
        cd.arrived([cve.pk])
        CVEDecision.objects.filter(cve_entry=cve).update(arrived_at=self.old)
        self.run_once()
        return cve

    def counts(self, cve):
        row = self.row(cve)
        return row.outcome, row.affected, row.not_affected, row.unknown


class AMatchComesLaterTests(ReopenBase):
    def test_an_affected_host_reopens_not_affected_in_the_next_run(self):
        """The same for a CVE of any age, known exploited or not."""
        for n, (days, kev) in enumerate(((1, False), (1, True), (40, False), (40, True))):
            with self.subTest(days=days, kev=kev):
                CVEMatch.objects.all().delete()
                Subdomain.objects.all().delete()
                self.host(f'fixed{n}.example.com', '1.24.0', f'192.0.2.{11 + n}')
                self.old = timezone.now() - timedelta(days=days)
                cve = self.standing(9600 + n, kev=kev)
                self.assertEqual(self.counts(cve), (cd.NOT_AFFECTED, 0, 1, 0))
                self.correlate([self.host(f'new{n}.example.com', '1.18.0', f'192.0.2.{31 + n}')])
                out = self.run_once(now=self.later)
                self.assertEqual(self.counts(cve), (cd.AFFECTED, 1, 1, 0))
                self.assertGreaterEqual(out['matched'], 1)
                self.assertEqual(self.run_once(now=self.later + timedelta(minutes=5))['matched'], 0)  # once, not at every run

    def test_every_outcome_is_looked_at_again(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.40')
        cves = {}
        for n, outcome in enumerate(cd.OUTCOMES):
            cves[outcome] = self.new(9620 + n)
            CVEDecision.objects.create(cve_entry=cves[outcome], project=self.project, outcome=outcome, arrived_at=self.old, decided_at=self.old, checked_at=self.old)
        self.assertEqual(cd.matches_changed(), 0)
        for cve in cves.values():
            self.match(sub, cve=cve)
        self.assertEqual(cd.matches_changed(), len(cd.OUTCOMES))

    def test_a_match_that_is_closed_or_judged_or_worked_is_a_change(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.40')
        cve = self.new(9640)
        match = self.match(sub, cve=cve)
        cd.arrived([cve.pk])
        CVEDecision.objects.update(arrived_at=self.old)
        self.run_once(now=timezone.now() + timedelta(seconds=1))
        self.assertEqual((self.counts(cve), cd.matches_changed()), ((cd.AFFECTED, 1, 0, 0), 0))
        for change in ({'updated_at': self.later}, {'remediation_updated_at': self.later}, {'template_tested_at': self.later}):
            CVEMatch.objects.filter(pk=match.pk).update(**change)
            self.assertEqual(cd.matches_changed(), 1, change)
            CVEDecision.objects.update(recheck_at=None, checked_at=self.later)
            self.assertEqual(cd.matches_changed(), 0, change)
            CVEDecision.objects.update(checked_at=timezone.now())
            CVEMatch.objects.filter(pk=match.pk).update(updated_at=self.old, remediation_updated_at=None, template_tested_at=None)

    def test_a_host_that_hides_its_version_reopens_not_affected(self):
        self.host('fixed.example.com', '1.24.0', '192.0.2.11')
        cve = self.standing(9650)
        self.assertEqual(self.row(cve).outcome, cd.NOT_AFFECTED)
        self.correlate([self.host('fixed2.example.com', '1.24.0', '192.0.2.12')])
        self.assertIsNone(self.row(cve).recheck_at)  # a version that is fixed changes nothing
        self.correlate([self.host('hidden.example.com', '', '192.0.2.13')])
        self.run_once(now=self.later)
        self.assertEqual(self.counts(cve), (cd.READ_QUEUED, 0, 2, 1))

    def test_another_organization_changes_nothing(self):
        org = Org.objects.create(name='Foreign', slug='foreign')
        theirs = Project.objects.create(name='Foreign', slug='foreign', org=org, insert_date=timezone.now())
        domain = Domain.objects.create(name='example.com', project=theirs, insert_date=timezone.now())
        self.host('www.example.com', '1.24.0', '192.0.2.40')
        cve = self.standing(9660)
        sub = Subdomain.objects.create(name='www.example.com', target_domain=domain, discovered_date=timezone.now())
        self.match(sub, cve=cve, ip='192.0.2.40')
        self.assertEqual(cd.matches_changed(), 1)
        self.assertEqual([r.project_id for r in CVEDecision.objects.filter(cve_entry=cve, recheck_at__isnull=False)], [theirs.pk])


class AnUpdatedHostTests(ReopenBase):
    def test_a_port_that_is_read_again_reopens_an_answer_of_openvas(self):
        cve = self.new(9665)
        sub = self.host('www.example.com', '1.24.0', '192.0.2.40')
        CVEMatch.objects.create(cve_entry=cve, subdomain=sub, scan_history=self.scan, source='openvas', matched_product='OpenVAS NVT 1.2.3 on 443/tcp', matched_version='1.18.0', confidence=0.3,
                                evidence={'source': 'openvas', 'oid': '1.2.3', 'nvt': 'nginx < 1.20.1 flaw', 'port': '443/tcp', 'qod': 30, 'installed_version': '1.18.0', 'fixed_version': '1.20.1',
                                          'tested_at': self.old.isoformat()})
        cd.arrived([cve.pk])
        CVEDecision.objects.filter(cve_entry=cve).update(arrived_at=self.old)
        self.run_once()
        self.assertEqual(self.counts(cve), (cd.AFFECTED, 1, 0, 0))  # when the port was read is not known
        self.assertEqual(cd.matches_changed(), 0)
        sub.ip_addresses.first().ports.update(last_seen=timezone.now(), extra={'text_at': {'product': timezone.now().isoformat()}})
        self.assertEqual(self.run_once(now=self.later)['matched'], 1)
        self.assertEqual(self.counts(cve), (cd.NOT_AFFECTED, 0, 1, 0))


class AScanEndsTests(ReopenBase):
    def setUp(self):
        super().setUp()
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=2, stop_scan_date=self.old)
        self.host('www.example.com', '1.24.0', '192.0.2.11')
        self.cve = self.standing(9670)
        self.before = self.counts(self.cve)

    def scan_of(self, version):
        """The next scan of the host: it runs, and its matches are stored."""
        scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.scan.scan_type, scan_status=1, start_scan_date=timezone.now())
        self.scan = scan  # what ``host`` files the row under
        self.correlate([self.host('www.example.com', version, f'192.0.2.{30 + scan.pk % 200}')], scan)
        return scan

    def ends(self, scan):
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=2, stop_scan_date=timezone.now())

    def test_it_counts_when_the_scan_ends_and_a_carried_copy_is_no_change(self):
        self.assertEqual(self.before[0], cd.NOT_AFFECTED)
        scan = self.scan_of('1.18.0')
        self.assertEqual(cd.matches_changed(), 0)  # its hosts are not the inventory yet
        self.run_once()
        self.assertEqual(self.counts(self.cve), self.before)
        self.ends(scan)
        self.assertEqual(cd.matches_changed(), 1)
        self.run_once()
        self.assertEqual(self.counts(self.cve), (cd.AFFECTED, 1, 0, 0))
        self.ends(self.scan_of('1.18.0'))  # the same again
        self.assertEqual(cd.matches_changed(), 0)

    def test_a_match_the_next_scan_no_longer_finds(self):
        self.ends(self.scan_of('1.18.0'))
        self.run_once()
        self.assertEqual(self.row(self.cve).outcome, cd.AFFECTED)
        scan = self.scan_of('1.24.0')
        self.assertEqual(cd.matches_changed(), 0)
        self.ends(scan)
        self.assertEqual(cd.matches_changed(), 1)
        self.run_once()
        self.assertEqual(self.counts(self.cve), (cd.NOT_AFFECTED, 0, 1, 0))


class AScanThatIsNotCompleteTests(ReopenBase):
    """A scan that failed or was stopped, and an error in the look at one."""

    def setUp(self):
        super().setUp()
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=1, stop_scan_date=None)  # the first scan of the target still runs
        self.cve = self.standing(9680)
        self.assertEqual(self.row(self.cve).outcome, cd.NOT_PRESENT)
        self.host('hidden.example.com', '', '192.0.2.31')  # no version, so no match: only the names say that the host runs it

    def test_the_hosts_of_a_first_scan_that_failed_or_was_stopped_are_looked_at(self):
        for status in (0, 3):
            CVEDecision.objects.update(outcome=cd.NOT_PRESENT, recheck_at=None, checked_at=self.old)
            CVEDecisionRead.objects.all().delete()
            cache.clear()
            ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=status, stop_scan_date=timezone.now())
            self.assertEqual(self.run_once(now=self.later)['shown'], 1, status)
            self.assertEqual(self.counts(self.cve), (cd.READ_QUEUED, 0, 0, 1))

    def test_an_error_does_not_lose_the_scan_and_does_not_stop_the_run(self):
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=2, stop_scan_date=timezone.now())
        other = self.new(9681)
        cd.arrived([other.pk])
        # the look at the inventory would find the host too: this is about the one that failed
        with mock.patch.object(cd, 'shown', side_effect=RuntimeError('database away')), mock.patch('cveFeed.decision_marks.inventory', return_value=0), self.assertLogs('cveFeed.cve_decision', 'ERROR'):
            out = self.run_once(now=self.later)
        self.assertEqual((out['failed'], out['shown']), (1, 0))
        self.assertEqual((self.row(self.cve).outcome, self.row(other).outcome), (cd.NOT_PRESENT, cd.READ_QUEUED))  # what was due is decided all the same
        self.assertEqual(self.run_once(now=self.later + timedelta(minutes=5))['shown'], 1)
        self.assertEqual(self.row(self.cve).outcome, cd.READ_QUEUED)


class TwoRowsOfOneHostTests(ReopenBase):
    def test_an_affected_copy_comes_before_one_that_hides_its_version(self):
        """The name runs an affected version on one address. The row of its other address shows no version."""
        bare = self.host('192.0.2.50', '', '192.0.2.50')
        sub = self.host('www.example.com', '1.18.0', '192.0.2.51')
        sub.ip_addresses.add(bare.ip_addresses.first())
        cve = self.new(9690)
        self.correlate([sub, bare])
        cd.arrived([cve.pk])
        self.run_once()
        self.assertEqual(self.counts(cve), (cd.AFFECTED, 1, 0, 0))
        self.assertEqual(self.sent, [])


class CostTests(ReopenBase):
    def test_ten_thousand_decisions_and_matches_cost_what_ten_do(self):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        sub = self.host('www.example.com', '1.18.0', '192.0.2.40')

        def fill(start, count):
            cves = CVEEntry.objects.bulk_create([CVEEntry(cve_id=f'CVE-2098-{100000 + n}', affected=[], published_at=self.old) for n in range(start, start + count)], batch_size=1000)
            CVEDecision.objects.bulk_create([CVEDecision(cve_entry=c, project=self.project, outcome=cd.NOT_AFFECTED, arrived_at=self.old, decided_at=self.old,
                                                         checked_at=self.old if n % 2 else self.later) for n, c in enumerate(cves)], batch_size=1000)
            CVEMatch.objects.bulk_create([CVEMatch(cve_entry=c, subdomain=sub, source='port', matched_product='nginx', matched_version='1.18.0') for c in cves], batch_size=1000)

        def cost():
            with CaptureQueriesContext(connection) as seen:
                return cd.matches_changed(), len(seen)
        fill(0, 10)
        few = cost()
        fill(10, 9990)
        self.assertEqual((few, cost()), ((5, 3), (4995, 3)))


class AnOlderKnownExploitedCVETests(ReopenBase):
    """A CVE that was on a known exploited list before decisions were recorded has none. It gets one when a host shows its product, and only then."""
    TEAMCITY = [{'vendor': 'JetBrains', 'product': 'TeamCity', 'ranges': [{'introduced': '0', 'fixed': '2026.1.2'}]}]

    def setUp(self):
        super().setUp()
        self.year = timezone.now() - timedelta(days=400)
        self.first = self.old_listed(9700, affected=self.TEAMCITY)
        CVEDecision.objects.create(cve_entry=self.new(9701), project=self.project, arrived_at=self.old, decided_at=self.old, checked_at=timezone.now(), outcome=cd.NOT_AFFECTED)
        self.run_once()
        self.assertFalse(CVEDecision.objects.filter(cve_entry=self.first).exists())  # neither the feed nor the sweep hands it over

    def old_listed(self, number, **kw):
        cve = self.new(number, **{'kev': True, 'published_at': self.year, **kw})
        CVEEntry.objects.filter(pk=cve.pk).update(created_at=self.year, synced_at=self.year)
        return cve

    def teamcity(self, name='ci.example.com', address='192.0.2.60', version=''):
        sub = self.host(name, version, address)
        sub.ip_addresses.first().ports.update(product='JetBrains TeamCity', cpe='')
        return sub

    def decisions(self):
        return sorted(CVEDecision.objects.filter(kev=True).values_list('cve_entry__cve_id', 'project__slug'))

    def test_more_than_one_look_opens_when_no_later_scan_comes(self):
        """The matching of a host by a probe or a version read, which no scan ends."""
        CVEEntry.objects.bulk_create([CVEEntry(cve_id=f'CVE-2097-{100000 + n}', kev=True, affected=self.TEAMCITY, published_at=self.year) for n in range(cd.OPEN_LISTED + 200)])
        CVEEntry.objects.filter(cve_id__startswith='CVE-2097-').update(created_at=self.year, synced_at=self.year)
        correlation._INDEX_CACHE.update(key=None, value=None)
        self.correlate([self.teamcity()])
        self.assertEqual(CVEDecision.objects.filter(kev=True).count(), cd.OPEN_LISTED + 201)

    def test_a_scanner_finding_opens_it_too(self):
        """On a host that shows no product of it, in its project only, and not for a finding that does not count or a CVE that is not listed."""
        plain = self.new(9711, kev=False, published_at=self.year, affected=self.TEAMCITY)
        closed = self.old_listed(9712, affected=self.TEAMCITY)
        sub = Subdomain.objects.create(name='www.example.com', target_domain=self.domain, scan_history=self.scan, discovered_date=timezone.now())
        for cve, is_open in ((self.first, True), (plain, True), (closed, False)):
            found = Vulnerability.objects.create(target_domain=self.domain, scan_history=self.scan, subdomain=sub, name='TeamCity flaw', severity=4, source='nuclei', template_id=cve.cve_id,
                                                 http_url='https://www.example.com/', open_status=is_open, discovered_date=timezone.now())
            found.cve_ids.add(CveId.objects.get_or_create(name=cve.cve_id)[0])
        self.run_once(now=self.later)
        self.assertEqual(self.decisions(), [(self.first.cve_id, 'proof')])
        self.assertEqual(self.row(self.first).outcome, cd.AFFECTED)

    def test_a_host_that_shows_the_product_opens_it_in_its_project_only(self):
        others = [self.old_listed(9702, affected=[{'vendor': 'acme', 'product': 'Widget Server', 'ranges': []}]), self.new(9703, kev=False, published_at=self.year, affected=self.TEAMCITY)]
        self.correlate([self.teamcity()])
        self.assertEqual(self.decisions(), [(self.first.cve_id, 'proof')])
        self.run_once(now=self.later)
        row = self.row(self.first)
        self.assertEqual((row.outcome, row.trigger, row.hosts, row.unknown, len(self.sent)), (cd.READ_QUEUED, cd.KEV, 1, 1, 1))  # the version is read for it now
        self.assertFalse(CVEDecision.objects.filter(cve_entry__in=others).exists())
        before = self.decisions()
        self.correlate([self.teamcity('ci2.example.com', '192.0.2.61')])
        self.assertEqual(self.decisions(), before)  # once

    def test_a_scan_that_ends_opens_it_too(self):
        self.teamcity(version='2025.11.1')
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=2, stop_scan_date=timezone.now())
        cache.clear()
        self.assertGreaterEqual(self.run_once(now=self.later)['shown'], 1)
        self.assertEqual((self.decisions(), self.row(self.first).hosts), ([(self.first.cve_id, 'proof')], 1))

    def test_two_thousand_without_a_decision(self):
        """1,400 name other products and get none. 600 name the product: 500 in the first run, the others in the next, for the same number of statements as for one."""
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        def fill(start, count, affected):
            CVEEntry.objects.bulk_create([CVEEntry(cve_id=f'CVE-2097-{100000 + n}', kev=True, affected=affected(n), published_at=self.year) for n in range(start, start + count)], batch_size=1000)
            CVEEntry.objects.filter(cve_id__startswith='CVE-2097-').update(created_at=self.year, synced_at=self.year)
            correlation._INDEX_CACHE.update(key=None, value=None)

        def cost():
            by_id, index = correlation.cve_pool()
            left = []
            with CaptureQueriesContext(connection) as seen:
                due = cd.shown({self.domain.pk: {'JetBrains TeamCity', 'nginx'}}, index, by_id, left=left)
            return due, left[0], len(seen)
        correlation._INDEX_CACHE.update(key=None, value=None)
        due, left, statements = cost()
        self.assertEqual((due, left), (1, 0))
        fill(0, 1400, lambda n: [{'vendor': 'acme', 'product': f'Gadget {n} Controller', 'ranges': []}])
        fill(1400, 600, lambda n: self.TEAMCITY)
        self.assertEqual(cost(), (500, 100, statements))
        self.assertEqual(cost(), (100, 0, statements))
        self.assertEqual(cost()[:2], (0, 0))
        self.assertEqual(CVEDecision.objects.filter(kev=True).count(), 601)
        self.assertEqual(set(CVEDecision.objects.filter(kev=True).values_list('project__slug', flat=True)), {'proof'})

    def test_a_scan_is_looked_at_until_every_one_has_its_decision(self):
        self.old_listed(9704, affected=self.TEAMCITY)
        self.teamcity()
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=2, stop_scan_date=timezone.now())
        cache.clear()
        with mock.patch.object(cd, 'OPEN_LISTED', 1):
            self.assertEqual([cd.scans_done(self.later) for _ in range(3)], [1, 1, 0])
        self.assertEqual(len(self.decisions()), 2)
