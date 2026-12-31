"""Final review B: a switch turned on, through the real weekly pass, the real once a day guard and the real ledger, for eight days."""
import os
from datetime import timedelta
from unittest import mock

from agentapi.models import ScannerWork, SentinelTask
from cveFeed import outside_checks, safe_tools
from cveFeed.models import ServiceRun
from startScan.models import ScanHistory, Subdomain
from tests.fake_scanner import FakeScanner
from tests.test_fake_scanner import HOST, StageBase
from tests.test_scanner_unavailable_stages import NoScannerBase


class WeekTests(StageBase, NoScannerBase):
    def setUp(self):
        super().setUp()
        from cveFeed import tasks  # noqa: F401
        self.sub = Subdomain.objects.get(scan_history=self.scan, name=HOST)
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=2)
        Subdomain.objects.filter(pk=self.sub.pk).update(target_domain=self.domain)
        self.enterContext(mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda names, **kw: names))
        self.enterContext(mock.patch('cveFeed.nuclei_scan.scan_targets', return_value=({HOST}, set(), set())))

    def later(self, **delta):
        for run in ServiceRun.objects.all():
            ServiceRun.objects.filter(pk=run.pk).update(finished_at=run.finished_at - timedelta(**delta))
        for work in ScannerWork.objects.exclude(finished_at=None):
            ScannerWork.objects.filter(pk=work.pk).update(finished_at=work.finished_at - timedelta(**delta))

    def days_until_other_work(self, flags, same_day):
        from cveFeed.tasks import weekly_deep_nuclei
        with FakeScanner(kinds=['nuclei_deep'], safe_tools=True, responders={'nuclei_deep': {'outcome': 'done', 'findings': []}}):
            said = [weekly_deep_nuclei()['status']]
            self.assertEqual(SentinelTask.objects.count(), 1, 'control: the morning pass')
            if not same_day:
                self.later(hours=25)
            with mock.patch.dict(os.environ, flags):
                for day in range(9):
                    said.append(weekly_deep_nuclei()['status'])
                    if SentinelTask.objects.count() > 1:
                        print('FB-WEEK', sorted(flags), same_day, 'day', day, said, flush=True)
                        return day
                    self.later(hours=25)
        print('FB-WEEK', sorted(flags), same_day, 'never', said, flush=True)
        return None

    def test_owner_switch_the_day_after(self):
        self.assertEqual(self.days_until_other_work({outside_checks.OWNER_FLAG: '1'}, False), 0)

    def test_owner_switch_the_same_day(self):
        self.assertLessEqual(self.days_until_other_work({outside_checks.OWNER_FLAG: '1'}, True), 1)

    def test_template_logins(self):
        self.assertLessEqual(self.days_until_other_work({safe_tools.TEMPLATE_LOGINS: '1'}, False), 1)
