"""A finding is reviewed once per state that matters to its verdict (issue 1040). The review key holds the finding's evidence key and its host's
state without the screenshot hash (``changes.review_fingerprint``): a rescan recaptures the screenshot, and with its hash in the key every open
finding of the host was handed to the AI reviewer again, a billed call on unchanged evidence. The HTTP status and page title stay in the key. Twin
rows of one finding (a rescan's copy, the same review key) are handed out once, and the update's migration carries the reviews of each host's
current state over to the new key."""
import importlib
import inspect

from django.apps import apps as django_apps
from django.core.cache import cache

from cveFeed import changes, reviewer, triage
from cveFeed.models import CVEMatch, FindingReview, HostState, Triage
from startScan.models import ScanHistory, Subdomain
from tests.test_reviewer import Fixture

STATE = {'ips': {'203.0.113.10': {'ports': {'443/tcp': {'service': 'https', 'product': 'nginx', 'version': '1.25.3'}}}},
         'techs': ['nginx'], 'http': {'status': 200, 'title': 'Welcome'}}


def shot(digest, scan_id=7):
    return {'hash': digest, 'subdomain_id': 11, 'scan_id': scan_id}


class ReviewKeyFixture(Fixture):
    def set_state(self, state):
        """What ``changes.record`` stores after a scan: the snapshot and its fingerprint."""
        HostState.objects.filter(pk=self.state.pk).update(state=state, fingerprint=changes.fingerprint(state))

    def handed_out(self):
        """The cve_match packets the reviewer would send now (each one a billed call), after the 15-minute leases have run out."""
        cache.clear()
        return [p for p in reviewer.next_packets(25) if p['kind'] == 'cve_match']

    def review(self):
        """One billed review: the packet goes out and the container's verdict lands (a real verdict, so the finding stays open)."""
        packets = self.handed_out()
        self.assertEqual(len(packets), 1)
        status, data = self.verdict(packets[0], verdict='true_open', confidence='high', reason_code='plausible_exposure')
        self.assertEqual(status, 200, data)
        return packets[0]


class FingerprintTests(Fixture):
    def test_the_screenshot_and_its_ids_are_not_in_the_review_fingerprint(self):
        a = {**STATE, 'screenshot': shot('a' * 64)}
        b = {**STATE, 'screenshot': shot('b' * 64, scan_id=8)}
        self.assertNotEqual(changes.fingerprint(a), changes.fingerprint(b))  # the asset change step still sees a new picture
        self.assertEqual(changes.review_fingerprint(a), changes.review_fingerprint(b))
        self.assertEqual(changes.review_fingerprint(a), changes.fingerprint(STATE))

    def test_a_state_without_a_screenshot_keeps_its_stored_fingerprint(self):
        self.assertEqual(changes.review_fingerprint(STATE, changes.fingerprint(STATE)), changes.fingerprint(STATE))
        self.assertEqual(changes.review_fingerprint({}, 'f' * 40), 'f' * 40)
        self.assertEqual(changes.review_fingerprint(STATE), changes.fingerprint(STATE))

    def test_status_title_ports_and_versions_still_change_it(self):
        base = changes.review_fingerprint({**STATE, 'screenshot': shot('a' * 64)})
        for other in ({**STATE, 'http': {'status': 403, 'title': 'Welcome'}}, {**STATE, 'http': {'status': 200, 'title': 'Index of /'}},
                      {**STATE, 'ips': {'203.0.113.10': {'ports': {'443/tcp': {'service': 'https', 'product': 'nginx', 'version': '1.27.0'}}}}},
                      {**STATE, 'techs': ['nginx', 'php']}):
            self.assertNotEqual(changes.review_fingerprint({**other, 'screenshot': shot('a' * 64)}), base, other)


class ReporterScenarioTests(ReviewKeyFixture):
    def test_a_rescan_that_only_recaptures_the_screenshot_bills_one_review(self):
        """The reporter's case: the same finding on the same host, unchanged evidence, scanned twice. One billed call, not two."""
        self.set_state({**STATE, 'screenshot': shot('a' * 64, scan_id=7)})
        first = self.review()
        self.set_state({**STATE, 'screenshot': shot('b' * 64, scan_id=8)})  # the next scheduled scan: a new picture, nothing else
        self.assertEqual(self.handed_out(), [])
        self.assertEqual(FindingReview.objects.filter(triage__match=self.match, host_review__isnull=True).count(), 1)
        self.assertEqual(reviewer.review_key(Triage.objects.get(match=self.match),
                                             reviewer._fingerprints({(self.proj.pk, self.sub.name)})[(self.proj.pk, self.sub.name)]),
                         first['review_key'])

    def test_a_new_http_status_or_title_is_reviewed_again(self):
        self.set_state({**STATE, 'screenshot': shot('a' * 64)})
        self.review()
        self.set_state({**STATE, 'http': {'status': 500, 'title': 'Welcome'}, 'screenshot': shot('a' * 64)})
        self.assertEqual(len(self.handed_out()), 1)
        self.set_state({**STATE, 'http': {'status': 200, 'title': 'Maintenance'}, 'screenshot': shot('a' * 64)})
        self.assertEqual(len(self.handed_out()), 1)

    def test_the_host_review_writes_the_finding_reviewer_key(self):
        """A host review's verdicts satisfy the finding reviewer for the same state, so the two never ask about one finding twice."""
        self.set_state({**STATE, 'screenshot': shot('a' * 64)})
        state = HostState.objects.get(pk=self.state.pk)
        row = Triage.objects.get(match=self.match)
        from cveFeed import host_review
        source = inspect.getsource(host_review.apply_reply)
        self.assertTrue('reviewer.review_key(triage, review_fingerprint(state.state, state.fingerprint))' in source,
                        'host_review.apply_reply must key its verdicts as the finding reviewer does')
        self.assertEqual(reviewer.review_key(row, changes.review_fingerprint(state.state, state.fingerprint)),
                         reviewer.review_key(row, reviewer._fingerprints({(row.project_id, row.host)})[(row.project_id, row.host)]))


class TwinRowTests(ReviewKeyFixture):
    def test_twin_rows_of_one_finding_are_handed_out_once(self):
        """Two open rows with the same host, kind and evidence key (the same review key) cost one call, in one batch and in the next."""
        self.set_state({**STATE, 'screenshot': shot('a' * 64)})
        row = Triage.objects.get(match=self.match)
        scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.scan.scan_type, scan_status=2, start_scan_date=self.scan.start_scan_date)
        rescanned = Subdomain.objects.create(name=self.sub.name, target_domain=self.domain, scan_history=scan)  # a rescan's new row
        copy = CVEMatch.objects.create(cve_entry=self.cve, subdomain=rescanned, source='tech', matched_product='lib-a', matched_version='1.2',
                                       version_in_range=False, confidence=0.8, ai_verdict='uncertain', scan_history=scan,
                                       evidence={'source': 'tech'})
        triage.track([copy])
        twin = Triage.objects.get(match=copy)
        self.assertEqual((twin.kind, twin.host, twin.evidence_key or twin.signature), (row.kind, row.host, row.evidence_key or row.signature))
        cache.clear()
        picked = reviewer.due(25)
        keys = [key for pk, key in picked if pk in (row.pk, twin.pk)]
        self.assertEqual(len(keys), 1, picked)
        self.assertEqual([key for pk, key in reviewer.due(25) if pk in (row.pk, twin.pk)], [])  # the twin waits while the packet is out


class CarryOverTests(ReviewKeyFixture):
    def test_the_migration_moves_reviews_of_the_current_state_to_the_new_key(self):
        """A review written under the old key (screenshot hash in it) is found under the new one after the update, so it is not asked again."""
        state = {**STATE, 'screenshot': shot('a' * 64)}
        self.set_state(state)
        row = Triage.objects.get(match=self.match)
        old = reviewer.review_key(row, changes.fingerprint(state))
        earlier = reviewer.review_key(row, changes.fingerprint({**STATE, 'screenshot': shot('c' * 64)}))
        current = FindingReview.objects.create(triage=row, project=self.proj, review_key=old, verdict='true_open', confidence='high',
                                               outcome='recorded')
        stale = FindingReview.objects.create(triage=row, project=self.proj, review_key=earlier, verdict='true_open', confidence='high',
                                             outcome='recorded')
        self.assertEqual(len(self.handed_out()), 1)  # before the migration the old key no longer matches: it would be reviewed again
        migration = importlib.import_module('cveFeed.migrations.0208_findingreview_key_without_screenshot')
        migration.carry_reviews_over(django_apps, None)
        new = reviewer.review_key(row, changes.review_fingerprint(state))
        self.assertEqual(FindingReview.objects.get(pk=current.pk).review_key, new)
        self.assertEqual(FindingReview.objects.get(pk=stale.pk).review_key, earlier)  # an earlier state of the host keeps its key
        self.assertEqual(self.handed_out(), [])
        migration.carry_reviews_over(django_apps, None)  # running it again changes nothing
        self.assertEqual(FindingReview.objects.get(pk=current.pk).review_key, new)

    def test_hosts_without_a_screenshot_keep_their_keys(self):
        self.set_state(STATE)
        row = Triage.objects.get(match=self.match)
        key = reviewer.review_key(row, changes.fingerprint(STATE))
        review = FindingReview.objects.create(triage=row, project=self.proj, review_key=key, verdict='true_open', confidence='high', outcome='recorded')
        importlib.import_module('cveFeed.migrations.0208_findingreview_key_without_screenshot').carry_reviews_over(django_apps, None)
        self.assertEqual(FindingReview.objects.get(pk=review.pk).review_key, key)
        self.assertEqual(self.handed_out(), [])
