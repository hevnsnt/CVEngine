"""Tasks that were made before a template was held, through the real broker and the real weekly stage: none is handed out, none is started after it was handed out,
and the activity line says why it was ended (cveFeed.held_templates, agentapi.sentinel_broker, agentapi.sentinel_dispatch)."""
from datetime import timedelta
from unittest import mock

from cvengine_scanner import template_index
from django.utils import timezone

from agentapi import ai_checks, sentinel_broker
from agentapi import sentinel_dispatch as dispatch
from agentapi.models import SentinelTask, StageRun
from cveFeed import held_templates
from cveFeed.models import AgentActivity
from startScan.models import ScanHistory, Subdomain
from tests.fake_scanner import FakeScanner
from tests.test_fake_scanner import HOST, StageBase
from tests.test_held_templates import EVERYTHING, RESET, picked
from tests.test_scanner_unavailable_stages import NoScannerBase


class QueuedTaskTests(StageBase, NoScannerBase):
    def setUp(self):
        super().setUp()
        from cveFeed import tasks  # noqa: F401
        self.sub = Subdomain.objects.get(scan_history=self.scan, name=HOST)
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=2)
        Subdomain.objects.filter(pk=self.sub.pk).update(target_domain=self.domain)
        self.enterContext(mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda names, **kw: names))
        self.enterContext(mock.patch('cveFeed.nuclei_scan.scan_targets', return_value=({HOST}, set(), set())))

    def sweep(self):
        from cveFeed.tasks import weekly_deep_nuclei
        return weekly_deep_nuclei()

    def test_a_queued_pass_is_ended_once_and_the_host_gets_one_clean_task(self):
        """The guard where a task is handed out (``sentinel_broker.next_task``)."""
        self.no_real_sleep()
        with FakeScanner(kinds=['nuclei_deep'], responders={'nuclei_deep': {'outcome': 'done', 'findings': []}}, async_stages=True) as fake:
            with mock.patch.dict('os.environ', EVERYTHING):
                self.assertEqual(self.sweep()['status'], 'waiting')
            old = SentinelTask.objects.get()
            self.assertEqual(old.status, 'queued')
            self.assertTrue(held_templates.task_runs(old.target))
            fake.drain()
            old.refresh_from_db()
            self.assertEqual((old.status, fake.served), ('expired', []))
            self.assertIn(held_templates.TASK_HELD, old.error)
            self.assertFalse(StageRun.objects.filter(state__in=('waiting', 'running', 'ready')).exists())
            for _ in range(4):
                self.sweep()
                fake.drain()
        self.assertEqual(list(SentinelTask.objects.order_by('id').values_list('status', flat=True)), ['expired', 'done'])
        new = SentinelTask.objects.order_by('-id').first()
        self.assertEqual(held_templates.task_runs(new.target), frozenset())
        self.assertFalse(picked(new.target) & set(held_templates.held_paths()) - {p for p, s in held_templates.held_paths().items() if s and s not in new.target['severities']})

    def test_the_activity_line_of_an_ended_task_says_why(self):
        self.no_real_sleep()
        with FakeScanner(kinds=['nuclei_deep'], async_stages=True) as fake:
            with mock.patch.dict('os.environ', EVERYTHING):
                self.sweep()
            fake.drain()
        said = ' | '.join(AgentActivity.objects.values_list('message', flat=True))
        self.assertIn(held_templates.TASK_HELD, said)
        self.assertNotIn('no scanner could take this work', said)

    def claimed(self, fake, kind, target):
        return SentinelTask.objects.create(kind=kind, project=self.project, scan=self.scan, target=target, status='claimed', agent=fake.agent,
                                           claimed_at=timezone.now(), lease_expires_at=timezone.now() + timedelta(minutes=5))

    def test_a_pass_handed_out_but_not_started_is_taken_back(self):
        with FakeScanner(kinds=['nuclei_deep']) as fake:
            with mock.patch.dict('os.environ', EVERYTHING):
                before = dispatch._nuclei_target('nuclei_deep', [HOST], {})
            task = self.claimed(fake, 'nuclei_deep', before)
            with self.assertRaises(sentinel_broker.ApiError) as refused:
                sentinel_broker.accept_task(fake._ctx(), task.pk)
            self.assertIn(held_templates.TASK_HELD, str(refused.exception))
            task.refresh_from_db()
            self.assertEqual(task.status, 'expired')
            fine = self.claimed(fake, 'nuclei_deep', dispatch._nuclei_target('nuclei_deep', [HOST], {}))
            self.assertTrue(sentinel_broker.accept_task(fake._ctx(), fine.pk)['accepted'])

    def test_a_check_of_one_cve_handed_out_before_is_refused_when_the_sentinel_asks(self):
        with FakeScanner(kinds=['nuclei_validate']) as fake:
            task = self.claimed(fake, 'nuclei_validate', ai_checks.installed_target(RESET, template_index.entry_for(RESET)['sha256'], [HOST]))
            with self.assertRaises(sentinel_broker.ApiError):
                sentinel_broker.approved_check(fake._ctx(), task.pk)
