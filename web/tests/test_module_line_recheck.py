"""#987: the one-time pass that judges again the matches a package registry's entry decided.

A Grafana 12.3.3 fingerprint (``Grafana:12.3.3``, as the ``vsrc:grafana`` web probe stores it) on one host, and the issue's record shapes:
the old reading put the release inside every CVE through the Go database's entries. Then curl 8.5.0, from a banner and from an Ubuntu
host's own package list, read against the NuGet package ``curl`` of CVE-2018-1000120. Each fixture is stored by running correlation with
``fingerprint_entries`` switched off (the old reading), then the pass runs once with the new one.
"""
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import correlation, inventory_match, module_line_recheck
from cveFeed.models import AgentActivity, BackgroundCursor, CVEEntry, CVEMatch
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain, Technology
from targetApp.models import Domain


def _go(ranges, advisory='GO-2024-2523'):
    return {'package': 'github.com/grafana/grafana', 'advisory': advisory, 'ecosystem': 'Go', 'ranges': ranges}


GRAFANA = {'vendor': 'grafana', 'product': 'grafana'}
RECORDS = {
    'CVE-2020-11110': [_go([{'introduced': '0', 'fixed': '6.7.2'}], 'GHSA-CMR2-6V24-27P4'), _go([{'introduced': '0'}])],
    'CVE-2020-13430': [{**GRAFANA, 'ranges': [{'fixed': '7.0.0'}]}, _go([{'introduced': '0'}])],
    'CVE-2022-39229': [{**GRAFANA, 'ranges': [{'introduced': '0', 'fixed': '8.5.14'}, {'introduced': '9.0.0', 'fixed': '9.1.8'}]},
                       _go([{'introduced': '5.0.0-beta1+incompatible'}])],
    'CVE-2024-1442': [{**GRAFANA, 'ranges': [{'introduced': '9.5.0', 'fixed': '9.5.16'}, {'introduced': '10.3.0', 'fixed': '10.3.3'}]},
                      _go([{'introduced': '0.0.0-20250101000000-0123456789ab'}])],
    # an open Go entry that is the only word on the product: a module's entry all the same, never read against a web probe's version
    'CVE-2099-0987': [_go([{'introduced': '0'}], 'GO-2099-0987')],
}


class ModuleLineRecheckTests(TestCase):
    def setUp(self):
        correlation._INDEX_CACHE.update(key=None, value=None)
        org = Org.objects.create(name='A', slug='a')
        self.project = Project.objects.create(name='P', slug='pa', insert_date=timezone.now(), org=org)
        domain = Domain.objects.create(name='d.test', project=self.project, insert_date=timezone.now())
        engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
        scan = ScanHistory.objects.create(domain=domain, scan_type=engine, scan_status=2, start_scan_date=timezone.now())
        self.sub = Subdomain.objects.create(name='grafana.d.test', target_domain=domain, scan_history=scan)
        self.sub.technologies.add(Technology.objects.create(name='Grafana:12.3.3'))
        self.cves = [CVEEntry.objects.create(cve_id=cve_id, cvss=7.5, published_at=timezone.now(), affected=affected)
                     for cve_id, affected in RECORDS.items()]

    def correlate(self):
        cves = [CVEEntry.objects.get(pk=c.pk) for c in self.cves]
        for cve in cves:
            cve.affected = correlation.clean_affected(cve.affected)
        subs = Subdomain.objects.filter(pk=self.sub.pk).prefetch_related('technologies', 'ip_addresses__ports')
        correlation.correlate_subdomains(subs, correlation.build_product_index(cves), {c.id: c for c in cves})

    def open_ids(self):
        return set(CVEMatch.objects.filter(subdomain=self.sub, version_in_range=True).exclude(ai_verdict='not_affected')
                   .values_list('cve_entry__cve_id', flat=True))

    def store_old_reading(self):
        with mock.patch.object(correlation, 'fingerprint_entries', side_effect=lambda hit, *_a, **_k: hit):
            self.correlate()
        return self.open_ids()

    def test_the_old_reading_matched_every_record_and_the_pass_closes_them_all(self):
        before = self.store_old_reading()
        self.assertEqual(before, set(RECORDS))  # what the reporter saw: every Grafana CVE in range
        self.assertEqual(module_line_recheck.recheck(apply=False)['candidates'], 5)
        counts = module_line_recheck.recheck_once()
        self.assertEqual((counts['candidates'], counts['closed'], counts['hosts']), (5, 5, 1))
        self.assertEqual(counts['projects'], {self.project.id: 5})
        self.assertEqual(self.open_ids(), set())
        self.assertIsNone(module_line_recheck.recheck_once())  # once: the marker makes every later call a single read
        self.assertTrue(BackgroundCursor.objects.filter(lane=module_line_recheck.ONCE_LANE, last_pk=module_line_recheck.DONE).exists())
        self.assertTrue(AgentActivity.objects.filter(project=self.project, detail__decision='closed_module_line_matches').exists())

    def test_a_new_correlation_never_makes_those_matches(self):
        self.correlate()
        self.assertEqual(self.open_ids(), set())
        self.assertEqual(module_line_recheck.recheck(apply=True)['closed'], 0)

    def test_a_match_a_person_worked_is_kept_closed_as_not_affected(self):
        self.store_old_reading()
        CVEMatch.objects.filter(subdomain=self.sub, cve_entry__cve_id='CVE-2020-11110').update(remediation_status='in_progress')
        module_line_recheck.recheck()
        worked = CVEMatch.objects.get(subdomain=self.sub, cve_entry__cve_id='CVE-2020-11110')
        self.assertEqual((worked.ai_verdict, worked.remediation_status), ('not_affected', 'in_progress'))

    def test_the_restore_pass_leaves_these_closed(self):
        self.store_old_reading()
        module_line_recheck.recheck_once()
        before = self.open_ids()
        counts = module_line_recheck.restore_once()
        self.assertEqual((counts['candidates'], counts['reopened']), (0, 0))
        self.assertEqual(self.open_ids(), before)

    def test_the_shape_test_reads_the_deciding_entry(self):
        match = mock.Mock(evidence={'affected_index': 1, 'range': {'introduced': '0'}})
        self.assertTrue(module_line_recheck.decided_on_module_line(match, RECORDS['CVE-2020-11110']))
        match.evidence = {'affected_index': 0, 'range': {'introduced': '0', 'fixed': '6.7.2'}}
        self.assertTrue(module_line_recheck.decided_on_module_line(match, RECORDS['CVE-2020-11110']))  # a Go entry, bounded or not
        match.evidence = {'affected_index': 0, 'range': {'fixed': '7.0.0'}}
        self.assertFalse(module_line_recheck.decided_on_module_line(match, RECORDS['CVE-2020-13430']))  # the product's own entry
        match.evidence = {'affected_index': 0, 'range': {'introduced': '5.0.0+incompatible', 'fixed': '5.2.3+incompatible'}}
        self.assertTrue(module_line_recheck.decided_on_module_line(match, RECORDS['CVE-2020-11110']))


# CVE-2018-1000120 as the feed stores it: no product from the CNA, and GHSA-674j-7m97-j2p9's NuGet package "curl" open from 7.12.3
CURL_NUGET = [{'vendor': 'n/a', 'product': 'n/a', 'ranges': []},
              {'package': 'curl', 'advisory': 'GHSA-674J-7M97-J2P9', 'ecosystem': 'NuGet', 'versions': ['7.30.0.1', '7.30.0.2'],
               'ranges': [{'introduced': '7.12.3'}]}]
# a curl CVE whose own entry does hold 8.5.0, beside the same NuGet entry: it stays
CURL_OWN = [{'vendor': 'curl', 'product': 'curl', 'ranges': [{'introduced': '8.5.0', 'lastAffected': '8.6.0'}]},
            {'package': 'curl', 'ecosystem': 'NuGet', 'ranges': [{'introduced': '7.12.3'}]}]


class CurlBannerRecheckTests(ModuleLineRecheckTests):
    """curl 8.5.0 as a fingerprint (``curl:8.5.0``) on one host, read against the NuGet package of the same name."""

    def setUp(self):
        super().setUp()
        self.sub.technologies.set([Technology.objects.create(name='curl:8.5.0')])
        CVEEntry.objects.filter(pk__in=[c.pk for c in self.cves]).delete()
        self.cves = [CVEEntry.objects.create(cve_id='CVE-2018-1000120', cvss=9.8, published_at=timezone.now(), affected=CURL_NUGET),
                     CVEEntry.objects.create(cve_id='CVE-2024-2398', cvss=8.6, published_at=timezone.now(), affected=CURL_OWN)]

    def test_the_old_reading_matched_every_record_and_the_pass_closes_them_all(self):
        self.assertEqual(self.store_old_reading(), {'CVE-2018-1000120', 'CVE-2024-2398'})
        counts = module_line_recheck.recheck_once()
        self.assertEqual((counts['candidates'], counts['closed']), (1, 1))
        self.assertEqual(self.open_ids(), {'CVE-2024-2398'})

    def test_a_new_correlation_never_makes_those_matches(self):
        self.correlate()
        self.assertEqual(self.open_ids(), {'CVE-2024-2398'})
        self.assertEqual(module_line_recheck.recheck(apply=True)['closed'], 0)

    def test_a_match_a_person_worked_is_kept_closed_as_not_affected(self):
        self.store_old_reading()
        CVEMatch.objects.filter(subdomain=self.sub, cve_entry__cve_id='CVE-2018-1000120').update(remediation_status='in_progress')
        module_line_recheck.recheck()
        worked = CVEMatch.objects.get(subdomain=self.sub, cve_entry__cve_id='CVE-2018-1000120')
        self.assertEqual((worked.ai_verdict, worked.remediation_status), ('not_affected', 'in_progress'))

    def test_the_shape_test_reads_the_deciding_entry(self):
        match = mock.Mock(evidence={'affected_index': 1, 'range': {'introduced': '7.12.3'}}, matched_product='curl')
        self.assertTrue(module_line_recheck.decided_on_module_line(match, CURL_NUGET))
        match.evidence = {'affected_index': 0, 'range': {'introduced': '8.5.0', 'lastAffected': '8.6.0'}}
        self.assertFalse(module_line_recheck.decided_on_module_line(match, CURL_OWN))
        library = mock.Mock(evidence={'affected_index': 0, 'range': {}}, matched_product='jquery')
        self.assertFalse(module_line_recheck.decided_on_module_line(library, [{'package': 'jquery', 'ecosystem': 'npm', 'ranges': [{'introduced': '1.2', 'fixed': '3.5.0'}]}]))


# GHSA-VPP8-G58W-M8MP as production stores it (the version list cut short): its only entry is the PyPI package twisted, and Twisted Web's
# banner version is that package's version (correlation.RELEASE_PACKAGES)
TWISTED_VPP8 = [{'package': 'twisted', 'ecosystem': 'PyPI', 'ranges': [{'introduced': '0', 'fixed': '26.10.0rc1'}],
                 'versions': ['21.7.0', '22.1.0', '24.3.0']}]


class ReleasePackageTests(ModuleLineRecheckTests):
    """Twisted Web 22.1.0 (``Twisted Web:22.1.0``, as production stores it) on one host, read against PyPI twisted."""

    def setUp(self):
        super().setUp()
        self.sub.technologies.set([Technology.objects.create(name='Twisted Web:22.1.0')])
        CVEEntry.objects.filter(pk__in=[c.pk for c in self.cves]).delete()
        self.cves = [CVEEntry.objects.create(cve_id='GHSA-VPP8-G58W-M8MP', cvss=7.5, published_at=timezone.now(), affected=TWISTED_VPP8)]

    def close_as_before_the_list(self):
        """The reading of a build without the list: the stale rule closed the match (what the #987 pass did on such a server)."""
        with mock.patch.object(correlation, 'release_packages', return_value=frozenset()):
            self.correlate()
        match = CVEMatch.objects.get(subdomain=self.sub)
        self.assertEqual(match.ai_verdict, 'not_affected')
        self.assertTrue(match.ai_reason.startswith(module_line_recheck.STALE_REASON))
        return match

    def test_the_old_reading_matched_every_record_and_the_pass_closes_them_all(self):
        self.assertEqual(self.store_old_reading(), {'GHSA-VPP8-G58W-M8MP'})
        counts = module_line_recheck.recheck_once()
        self.assertEqual(counts['closed'], 0)  # the pass correlates the host again, and the list keeps the match
        self.assertEqual(self.open_ids(), {'GHSA-VPP8-G58W-M8MP'})

    def test_a_new_correlation_never_makes_those_matches(self):
        self.correlate()  # here: a new correlation makes exactly this match, and the pass leaves it
        self.assertEqual(self.open_ids(), {'GHSA-VPP8-G58W-M8MP'})
        self.assertEqual(module_line_recheck.recheck(apply=True)['closed'], 0)

    def test_a_match_a_person_worked_is_kept_closed_as_not_affected(self):
        self.store_old_reading()
        CVEMatch.objects.filter(subdomain=self.sub).update(remediation_status='in_progress')
        module_line_recheck.recheck()
        worked = CVEMatch.objects.get(subdomain=self.sub)
        self.assertEqual((worked.ai_verdict, worked.remediation_status), ('', 'in_progress'))  # kept open: the list holds it in range

    def test_the_shape_test_reads_the_deciding_entry(self):
        self.assertTrue(correlation.own_release_package(TWISTED_VPP8[0], correlation.release_packages(correlation._norm('Twisted Web'))))
        self.assertFalse(correlation.own_release_package(TWISTED_VPP8[0], correlation.release_packages(correlation._norm('Grafana'))))

    def test_a_match_the_pass_closed_before_the_list_opens_again_once(self):
        self.store_old_reading()
        self.close_as_before_the_list()
        self.assertEqual(module_line_recheck.restore(apply=False)['candidates'], 1)
        counts = module_line_recheck.restore_once()
        self.assertEqual((counts['candidates'], counts['reopened'], counts['hosts']), (1, 1, 1))
        self.assertEqual(counts['projects'], {self.project.id: 1})
        self.assertEqual(self.open_ids(), {'GHSA-VPP8-G58W-M8MP'})
        self.assertIsNone(module_line_recheck.restore_once())  # once: the marker makes every later call a single read
        self.assertTrue(AgentActivity.objects.filter(project=self.project, detail__decision='reopened_release_package_matches').exists())

    def test_a_match_a_person_closed_is_never_reopened(self):
        self.store_old_reading()
        CVEMatch.objects.filter(subdomain=self.sub).update(remediation_status='false_positive')
        self.close_as_before_the_list()
        counts = module_line_recheck.restore_once()
        self.assertEqual((counts['candidates'], counts['reopened']), (0, 0))
        closed = CVEMatch.objects.get(subdomain=self.sub)
        self.assertEqual((closed.remediation_status, closed.ai_verdict), ('false_positive', 'not_affected'))
        # and a later correlation never changes a person's status either
        self.correlate()
        self.assertEqual(CVEMatch.objects.get(subdomain=self.sub).remediation_status, 'false_positive')

    def test_the_next_correlation_recreates_a_lost_match(self):
        self.store_old_reading()
        self.close_as_before_the_list()
        self.correlate()
        self.assertEqual(self.open_ids(), {'GHSA-VPP8-G58W-M8MP'})

