"""The queue of the finding reviewer on a server that has scanned for months (reviewer.due, GET findings/next): the work of a call follows the open
findings of the current inventory, not every finding ever recorded, and it ends in time however many of them are reviewed already."""
import json
import time
from unittest import mock

from django.core.cache import cache
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from cveFeed import reviewer, triage
from cveFeed.models import CVEEntry, CVEMatch, FindingReview, HostState, HygieneFinding, Triage
from startScan.models import ScanHistory, Subdomain
from tests.test_reviewer import Fixture

HISTORY = 200_000  # findings of earlier scans: every rescan writes the matches of a host again


def copies(model, template, n, **columns):
    """``n`` copies of the row ``template``, written by the database itself. ``columns`` are SQL expressions over ``i`` (1 to n)."""
    names = [f.column for f in model._meta.concrete_fields if not f.primary_key]
    values = [str(columns.get(name, f'"{name}"')) for name in names]
    with connection.cursor() as cursor:
        cursor.execute(f'INSERT INTO "{model._meta.db_table}" ({", ".join(chr(34) + c + chr(34) for c in names)}) SELECT {", ".join(values)} '
                       f'FROM "{model._meta.db_table}", generate_series(1, {int(n)}) AS i WHERE id = {int(template.pk)} RETURNING id')
        return [row[0] for row in cursor.fetchall()]


class LargeTableTests(Fixture):
    def setUp(self):
        """The host is scanned again: ``self.match`` is what the first scan left, and the current scan has its own copy of the finding."""
        super().setUp()
        scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.scan.scan_type, scan_status=2, start_scan_date=timezone.now())
        sub = Subdomain.objects.create(name='www.example.com', target_domain=self.domain, scan_history=scan)
        self.current = CVEMatch.objects.create(cve_entry=self.cve, subdomain=sub, source='tech', matched_product='lib-a', matched_version='1.2',
                                               version_in_range=False, confidence=0.8, ai_verdict='uncertain', scan_history=scan, evidence={'source': 'tech'})
        triage.track([self.current])

    def history(self, n=HISTORY):
        """``n`` more open matches of the first scan, each with its Triage row, as months of daily scans leave them."""
        cves = copies(CVEEntry, self.cve, n, cve_id="'CVE-2098-' || i")
        self.assertEqual(max(cves) - min(cves) + 1, n)
        ids = copies(CVEMatch, self.match, n, cve_entry_id=f'{min(cves)} + i - 1', finding_key="''")
        self.assertEqual(max(ids) - min(ids) + 1, n)
        copies(Triage, Triage.objects.get(match=self.match), n, match_id=f'{min(ids)} + i - 1', signature="md5(i::text)", evidence_key="md5(i::text)")
        with connection.cursor() as cursor:
            for table in ('cveFeed_triage', 'cveFeed_cvematch', 'startScan_subdomain', 'startScan_scanhistory'):
                cursor.execute(f'ANALYZE "{table}"')

    def test_the_work_of_a_call_does_not_follow_the_history(self):
        cache.clear()
        with CaptureQueriesContext(connection) as small:
            before = reviewer.due(25)
        self.assertEqual([pk for pk, _ in before], [Triage.objects.get(match=self.current).pk])
        self.history()
        self.assertGreater(Triage.objects.count(), HISTORY)
        cache.clear()
        started = time.monotonic()
        with CaptureQueriesContext(connection) as large:
            after = reviewer.due(25)
        took = time.monotonic() - started
        self.assertEqual(after, before)  # a copy an earlier scan left is nobody's question
        self.assertLessEqual(len(large.captured_queries), len(small.captured_queries))
        self.assertLess(took, 20)  # the container gives up after 60 seconds
        for query in large.captured_queries:
            if query['sql'].startswith('SELECT') and ('cveFeed_triage' in query['sql'] or 'cveFeed_cvematch' in query['sql']):
                self.assertLess(self.rows_read(query['sql']), 5000, query['sql'][:300])

    def rows_read(self, sql):
        """How many Triage and CVEMatch rows the database really read to answer ``sql``."""
        with connection.cursor() as cursor:
            cursor.execute('EXPLAIN (ANALYZE, FORMAT JSON) ' + sql)
            plan = cursor.fetchone()[0]
        plan = json.loads(plan) if isinstance(plan, str) else plan

        def walk(node):
            mine = 0
            if node.get('Relation Name') in ('cveFeed_triage', 'cveFeed_cvematch'):
                mine = (node['Actual Rows'] + node.get('Rows Removed by Filter', 0)) * node['Actual Loops']
            return mine + sum(walk(child) for child in node.get('Plans', []))
        return walk(plan[0]['Plan'])


class ManyReviewedTests(Fixture):
    def findings(self, n):
        for i in range(n):
            HygieneFinding.objects.create(domain=self.domain, host='www.example.com', check_name=f'check_{i}', severity=2, title='t')
        triage.track(list(HygieneFinding.objects.select_related('domain')))

    def review_all(self, but=()):
        key = lambda row: reviewer.review_key(row, reviewer._fingerprints({(row.project_id, row.host)}).get((row.project_id, row.host), ''))  # noqa: E731
        FindingReview.objects.bulk_create([FindingReview(triage=row, project=self.proj, review_key=key(row), verdict='true_open', confidence='high', outcome='recorded')
                                           for row in Triage.objects.exclude(pk__in=but)])

    def test_a_call_looks_at_a_bounded_number_and_the_next_one_goes_on_from_there(self):
        self.findings(40)
        last = reviewer.ranked(self.proj.pk)[-1]
        self.review_all(but=[last])
        cache.clear()
        with mock.patch.object(reviewer, 'WINDOW', 5), mock.patch.object(reviewer, 'LOOK', 10):
            calls, queries = [], []
            for _ in range(5):
                with CaptureQueriesContext(connection) as seen:
                    calls.append([pk for pk, _ in reviewer.due(25)])
                queries.append(len(seen.captured_queries))
        self.assertIn([last], calls)  # found within a few calls, however many reviewed ones come before it
        self.assertEqual(calls[0], [])  # and no call walks them all
        self.assertLess(max(queries), 25)

    def test_a_new_urgent_finding_is_seen_by_the_next_call_wherever_the_walk_is(self):
        self.findings(40)
        self.review_all()
        cache.clear()
        with mock.patch.object(reviewer, 'WINDOW', 5), mock.patch.object(reviewer, 'LOOK', 10):
            self.assertEqual(reviewer.due(25), [])
            kev = CVEEntry.objects.create(cve_id='CVE-2099-5001', cvss=9.8, kev=True, published_at=timezone.now(), affected=[])
            match = CVEMatch.objects.create(cve_entry=kev, subdomain=self.sub, source='tech', matched_product='lib-z', matched_version='2.0', version_in_range=True,
                                            confidence=0.8, scan_history=self.scan, evidence={'source': 'tech'})
            triage.track([match])
            self.assertEqual([pk for pk, _ in reviewer.due(25)], [Triage.objects.get(match=match).pk])

    def test_packets_that_take_too_long_are_given_back_and_the_answer_is_sent(self):
        self.findings(5)
        cache.clear()
        with mock.patch.object(reviewer, 'PACKET_SECONDS', -1):
            first = reviewer.next_packets(25)
            second = reviewer.next_packets(25)
        self.assertEqual((len(first), len(second)), (1, 1))  # always one, never none; the rest is not leased away for 15 minutes
        self.assertNotEqual(first[0]['ref'], second[0]['ref'])


class SameEvidenceTests(Fixture):
    """The host's address, clock and tokens are no evidence about a finding: a scan that changes only those asks nothing again."""

    STATE = {'ips': {'192.0.2.1': {'ports': {'443/tcp': {'service': 'https', 'product': 'nginx', 'version': '1.18.0'}}}}, 'techs': ['nginx:1.18.0'],
             'http': {'status': 200, 'title': 'Shop, 15 days left'}}

    def put(self, **over):
        from cveFeed import changes
        state = {**self.STATE, **over}
        HostState.objects.filter(pk=self.state.pk).update(state=state, fingerprint=changes.fingerprint(state))
        cache.clear()

    def review(self):
        (pk, key), = reviewer.due(25)
        FindingReview.objects.create(triage_id=pk, project=self.proj, review_key=key, verdict='true_open', confidence='high', outcome='recorded')

    def test_another_address_behind_a_cdn_and_a_day_count_make_no_new_question(self):
        self.put()
        self.review()
        port = self.STATE['ips']['192.0.2.1']
        self.put(ips={'192.0.2.77': port, '192.0.2.78': port}, http={'status': 200, 'title': 'Shop, 14 days left'})
        self.assertEqual(reviewer.due(25), [])

    def test_a_new_port_version_status_or_title_does(self):
        self.put()
        self.review()
        newer = {'ports': {'443/tcp': {'service': 'https', 'product': 'nginx', 'version': '1.20.0'}}}
        for over in ({'ips': {'192.0.2.1': newer}}, {'techs': ['nginx:1.20.0']}, {'http': {'status': 500, 'title': 'Shop, 15 days left'}},
                     {'http': {'status': 200, 'title': 'Maintenance'}}):
            self.put(**over)
            self.assertEqual(len(reviewer.due(25)), 1, over)

    def test_a_review_made_under_the_old_key_still_answers(self):
        from cveFeed import changes
        self.put()
        row = Triage.objects.get(match=self.match)
        old = reviewer._base_key(row, changes.review_fingerprint(self.STATE))  # what an earlier version stored: nothing of the feed or of a check in it
        FindingReview.objects.create(triage=row, project=self.proj, review_key=old, verdict='true_open', confidence='high', outcome='recorded')
        self.assertEqual(reviewer.due(25), [])  # the update asks nothing again
