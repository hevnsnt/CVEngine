"""#987: the one-time pass that correlates again the matches an open Go module range decided.

A Grafana 12.3.3 fingerprint (``Grafana:12.3.3``, as the ``vsrc:grafana`` web probe stores it) on one host, and the issue's record shapes:
the old reading put the release inside every CVE through the Go database's open entries. The fixture is stored by running correlation
with ``fingerprint_entries`` switched off (the old reading), then the pass runs once with the new one.
"""
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import correlation, module_line_recheck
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
    # an open Go entry that is the only word on the product: still a match, before and after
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
        with mock.patch.object(correlation, 'fingerprint_entries', side_effect=lambda hit: hit):
            self.correlate()
        return self.open_ids()

    def test_the_old_reading_matched_every_record_and_the_pass_closes_all_but_the_lone_open_entry(self):
        before = self.store_old_reading()
        self.assertEqual(before, set(RECORDS))  # what the reporter saw: every Grafana CVE in range
        self.assertEqual(module_line_recheck.recheck(apply=False)['candidates'], 5)
        counts = module_line_recheck.recheck_once()
        self.assertEqual((counts['candidates'], counts['closed'], counts['hosts']), (5, 4, 1))
        self.assertEqual(counts['projects'], {self.project.id: 4})
        self.assertEqual(self.open_ids(), {'CVE-2099-0987'})
        self.assertIsNone(module_line_recheck.recheck_once())  # once: the marker makes every later call a single read
        self.assertTrue(BackgroundCursor.objects.filter(lane=module_line_recheck.ONCE_LANE, last_pk=module_line_recheck.DONE).exists())
        self.assertTrue(AgentActivity.objects.filter(project=self.project, detail__decision='closed_module_line_matches').exists())

    def test_a_new_correlation_never_makes_those_matches(self):
        self.correlate()
        self.assertEqual(self.open_ids(), {'CVE-2099-0987'})
        self.assertEqual(module_line_recheck.recheck(apply=True)['closed'], 0)

    def test_a_match_a_person_worked_is_kept_closed_as_not_affected(self):
        self.store_old_reading()
        CVEMatch.objects.filter(subdomain=self.sub, cve_entry__cve_id='CVE-2020-11110').update(remediation_status='in_progress')
        module_line_recheck.recheck()
        worked = CVEMatch.objects.get(subdomain=self.sub, cve_entry__cve_id='CVE-2020-11110')
        self.assertEqual((worked.ai_verdict, worked.remediation_status), ('not_affected', 'in_progress'))

    def test_the_shape_test_reads_the_deciding_entry(self):
        match = mock.Mock(evidence={'affected_index': 1, 'range': {'introduced': '0'}})
        self.assertTrue(module_line_recheck.decided_on_module_line(match, RECORDS['CVE-2020-11110']))
        match.evidence = {'affected_index': 0, 'range': {'introduced': '0', 'fixed': '6.7.2'}}
        self.assertFalse(module_line_recheck.decided_on_module_line(match, RECORDS['CVE-2020-11110']))
        match.evidence = {'affected_index': 0, 'range': {'introduced': '5.0.0+incompatible', 'fixed': '5.2.3+incompatible'}}
        self.assertTrue(module_line_recheck.decided_on_module_line(match, RECORDS['CVE-2020-11110']))
