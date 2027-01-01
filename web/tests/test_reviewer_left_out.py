"""What the finding reviewer's queue leaves out, on purpose: the copy a later scan replaced, and a finding of a host the last full scan did not see. The second
is out of the current inventory everywhere (the lists, the proof queue, triage), so no AI money is spent on it alone; it is read the moment the host is
seen again (docs/AI-REVIEWER.md)."""
from django.core.cache import cache
from django.utils import timezone

from cveFeed import reviewer, triage
from cveFeed.correlation import latest_scan_q
from cveFeed.models import CVEMatch, Triage
from startScan.models import ScanHistory, Subdomain
from tests.test_reviewer import Fixture


class LeftOutTests(Fixture):
    def scan_again(self, status=2):
        return ScanHistory.objects.create(domain=self.domain, scan_type=self.scan.scan_type, scan_status=status, start_scan_date=timezone.now())

    def seen_in(self, scan):
        sub = Subdomain.objects.create(name='www.example.com', target_domain=self.domain, scan_history=scan)
        now = CVEMatch.objects.create(cve_entry=self.cve, subdomain=sub, source='tech', matched_product='lib-a', matched_version='1.2', version_in_range=False,
                                      confidence=0.8, ai_verdict='uncertain', scan_history=scan, evidence={'source': 'tech'})
        triage.track([now])
        return now

    def due(self):
        cache.clear()
        return [pk for pk, _ in reviewer.due(25)]

    def listed(self):
        return list(CVEMatch.objects.filter(latest_scan_q('subdomain__')).values_list('pk', flat=True))

    def test_a_replaced_copy_is_left_out_and_the_current_one_is_not(self):
        now = self.seen_in(self.scan_again())
        self.assertEqual(self.due(), [Triage.objects.get(match=now).pk])

    def test_a_finding_of_a_host_the_last_full_scan_did_not_see_is_nowhere_and_comes_back_with_the_host(self):
        mine = [Triage.objects.get(match=self.match).pk]
        self.assertEqual((self.due(), self.listed()), (mine, [self.match.pk]))
        self.scan_again()  # it finished and saw no host
        self.assertTrue(Triage.objects.filter(reviewer.open_q(), match=self.match).exists())  # still open, nothing closed it
        self.assertEqual((self.due(), self.listed()), ([], []))  # the queue and the lists say the same
        back = self.seen_in(self.scan_again())
        self.assertEqual((self.due(), self.listed()), ([Triage.objects.get(match=back).pk], [back.pk]))

    def test_a_scan_that_failed_or_still_runs_hides_nothing(self):
        for status in (0, 1):
            self.scan_again(status)
            self.assertEqual(len(self.due()), 1, status)
