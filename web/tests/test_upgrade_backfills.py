"""The update backfills run by themselves once per install (cveFeed.upgrade_backfills): nobody runs a command on a headless install."""
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import fp_rules, port_trim, upgrade_backfills
from cveFeed.models import AgentActivity, BackgroundCursor, CVEEntry, CVEMatch
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain
from targetApp.models import Domain
from tests.test_real_ports import Fixture


class Calls:
    def __init__(self, fail=()):
        self.names, self.fail = [], set(fail)

    def __call__(self, name, **kwargs):
        assert kwargs.get('apply') is True
        self.names.append(name)
        if name in self.fail:
            raise RuntimeError('boom')
        kwargs['stdout'].write(f'{name}: changed 2\n')


def run_all(call, limit=None):
    """Runs until nothing is left. Each step takes one run, and one that fails takes two more (``MAX_ATTEMPTS``): more runs than that for every step of the
    list means that one never says it is finished."""
    for _ in range(limit or len(upgrade_backfills.BACKFILLS) * upgrade_backfills.MAX_ATTEMPTS + 1):
        result = upgrade_backfills.run_next(call=call)
        if result['state'] in ('none', 'off', 'held'):
            return result
    raise AssertionError('did not finish')


class RunNextTests(TestCase):
    def test_every_backfill_runs_once_in_order_and_says_so(self):
        call = Calls()
        self.assertEqual(run_all(call)['state'], 'none')
        self.assertEqual(call.names, list(upgrade_backfills.BACKFILLS))
        self.assertEqual(upgrade_backfills.pending(), [])
        lines = list(AgentActivity.objects.values_list('message', flat=True))
        self.assertTrue(any('Update step dedupe_findings applied: dedupe_findings: changed 2' in line for line in lines))
        run_all(call)
        self.assertEqual(len(call.names), len(upgrade_backfills.BACKFILLS))  # a second worker start runs nothing again

    def test_rerate_findings_runs_last_so_the_rescore_counts_everything_above(self):
        self.assertEqual(upgrade_backfills.BACKFILLS[-1], 'rerate_findings')

    def test_a_failing_backfill_does_not_hold_the_others_back_and_is_given_up_after_three_tries(self):
        call = Calls(fail={'dedupe_findings'})
        self.assertEqual(run_all(call)['state'], 'none')
        others = [name for name in upgrade_backfills.BACKFILLS if name != 'dedupe_findings']
        self.assertEqual([name for name in call.names if name != 'dedupe_findings'], others)
        self.assertEqual(call.names.count('dedupe_findings'), upgrade_backfills.MAX_ATTEMPTS)
        self.assertLess(call.names.index('fold_alias_findings'), call.names.index('dedupe_findings', 3))  # retried after the rest
        failed = AgentActivity.objects.filter(status='failed', message__contains='dedupe_findings')
        self.assertTrue(failed.filter(message__contains='given up').exists())

    def test_a_backfill_that_succeeds_on_a_retry_is_done(self):
        call = Calls(fail={'rerate_hygiene'})
        upgrade_backfills.run_next(call=call)  # the first one runs
        for _ in range(4):
            upgrade_backfills.run_next(call=call)
        call.fail.clear()
        run_all(call)
        self.assertEqual(upgrade_backfills.pending(), [])
        self.assertFalse(AgentActivity.objects.filter(message__contains='given up').exists())

    def test_it_can_be_turned_off(self):
        call = Calls()
        with mock.patch.dict('os.environ', {'CVENGINE_AUTO_BACKFILLS': '0'}):
            self.assertEqual(upgrade_backfills.run_next(call=call)['state'], 'off')
        self.assertEqual(call.names, [])

    def test_another_worker_holding_the_claim_runs_nothing(self):
        import contextlib
        call = Calls()

        @contextlib.contextmanager
        def held(*args):
            yield 'other-worker'
        with mock.patch('cvengine.resources.redis_claim', held):
            self.assertEqual(upgrade_backfills.run_next(call=call)['state'], 'held')
        self.assertEqual(call.names, [])

    def test_a_backfill_added_later_runs_alone_on_an_install_that_ran_the_rest(self):
        run_all(Calls())
        call = Calls()
        with mock.patch.object(upgrade_backfills, 'BACKFILLS', upgrade_backfills.BACKFILLS + ('a_new_backfill',)):
            run_all(call)
        self.assertEqual(call.names, ['a_new_backfill'])


class OrderTests(Fixture):
    """The steps that depend on each other, as an update runs them: the migration settles the ports first (cveFeed.apps.settle_ports), then the steps run."""
    LINKED = ('recheck_installed_version_hits', 'recheck_template_hits', 'backfill_port_texts', 'reopen_missed_checks', 'close_known_false_positives',
              'settle_unproven_ports', 'rerate_findings')

    def test_each_step_comes_after_the_ones_it_reads(self):
        """What a confirmation really showed is known before a match is reopened or closed on it; the text of the ports is read before a port is set aside for
        having said nothing; a missed check's match is open again before the false positive rules judge it; and the ports are settled last, because an open
        finding keeps its port in service."""
        self.assertEqual([name for name in upgrade_backfills.BACKFILLS if name in self.LINKED], list(self.LINKED))

    def test_the_port_of_a_finding_that_opens_again_is_a_service_again(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2099-0301', cvss=8.1)
        match = CVEMatch.objects.create(cve_entry=cve, subdomain=self.edge, source='port', matched_product='Elasticsearch', matched_version='7.0.0', version_in_range=True,
                                        evidence={'ip': '192.0.2.10', 'port': 9200}, template_result='no_match', remediation_status='false_positive',
                                        remediation_note=f'{fp_rules.PREFIX[fp_rules.NOT_REPRODUCED]} An older release closed it.')
        port_trim.settle()  # the migration: nothing open rests on the port yet
        self.assertEqual(self.flooded.ports.get(number=9200).state, 'unproven')
        with mock.patch.object(upgrade_backfills, 'BACKFILLS', self.LINKED):
            self.assertEqual(run_all(None)['state'], 'none')
        match.refresh_from_db()
        self.assertEqual((match.remediation_status, self.flooded.ports.get(number=9200).state), ('open', 'open'))
        self.assertFalse(AgentActivity.objects.filter(status='failed').exists())


class RealCommandsTests(TestCase):
    def test_every_listed_command_applies_cleanly_on_an_install_with_nothing_to_change(self):
        """A fresh install (or one with nothing to fix) runs each real command with --apply, without a person or an error."""
        with mock.patch('cveFeed.tasks.run_upgrade_backfills.apply_async'):
            result = run_all(None)
        self.assertEqual(result['state'], 'none')
        self.assertFalse(AgentActivity.objects.filter(status='failed').exists(),
                         list(AgentActivity.objects.filter(status='failed').values_list('message', flat=True)))
        for name in upgrade_backfills.BACKFILLS:
            self.assertTrue(BackgroundCursor.objects.filter(lane=('bf:' + name)[:32]).exists(), name)


class WorkerStartTests(TestCase):
    def test_a_worker_start_queues_the_run_while_backfills_are_pending_and_not_after(self):
        from cvengine.celery import run_pending_backfills
        with mock.patch('cveFeed.tasks.run_upgrade_backfills.apply_async') as queued:
            run_pending_backfills()
        queued.assert_called_once()
        run_all(Calls())
        with mock.patch('cveFeed.tasks.run_upgrade_backfills.apply_async') as queued:
            run_pending_backfills()
        queued.assert_not_called()

    def test_the_task_queues_the_next_run_while_any_remain(self):
        from cveFeed.tasks import run_upgrade_backfills
        with mock.patch.object(upgrade_backfills, 'run_next', return_value={'state': 'done', 'name': 'x', 'remaining': 3}), \
                mock.patch('cveFeed.tasks.run_upgrade_backfills.apply_async') as queued:
            run_upgrade_backfills()
        queued.assert_called_once_with(countdown=5)
        with mock.patch.object(upgrade_backfills, 'run_next', return_value={'state': 'failed', 'name': 'x', 'remaining': 3}), \
                mock.patch('cveFeed.tasks.run_upgrade_backfills.apply_async') as queued:
            run_upgrade_backfills()
        queued.assert_called_once_with(countdown=600)
        with mock.patch.object(upgrade_backfills, 'run_next', return_value={'state': 'none', 'name': '', 'remaining': 0}), \
                mock.patch('cveFeed.tasks.run_upgrade_backfills.apply_async') as queued:
            run_upgrade_backfills()
        queued.assert_not_called()


class KilledWorkerTests(TestCase):
    def test_a_step_that_kills_its_worker_does_not_hold_the_others_back(self):
        """Out of memory, or the task's hard time limit: the process is gone before ``run_one`` can count the attempt. The next worker start runs the list again."""
        ran = []

        class Killed(BaseException):
            pass

        def call(name, **kw):
            ran.append(name)
            if name == 'backfill_port_texts':
                raise Killed
        with mock.patch('cveFeed.tasks.run_upgrade_backfills.apply_async'):
            for _ in range(len(upgrade_backfills.BACKFILLS) + 20):
                try:
                    if upgrade_backfills.run_next(call=call)['state'] == 'none':
                        break
                except Killed:
                    pass
        self.assertIn('settle_unproven_ports', ran, f'backfill_port_texts was started {ran.count("backfill_port_texts")} times')
        self.assertEqual(ran.count('backfill_port_texts'), upgrade_backfills.MAX_ATTEMPTS)
        self.assertEqual(upgrade_backfills.pending(), [])
        said = AgentActivity.objects.get(status='failed').message
        self.assertIn('did not end', said)

    def test_a_catch_up_cut_short_every_time_still_ends(self):
        """One batch a run (the budget is over at once): each run moves the place on, so the list goes on after it."""
        from cveFeed import source_versions
        with mock.patch.object(source_versions, '_catch_up_batch', return_value=([], 0)), mock.patch('cveFeed.web_answers.fill_webserver', return_value=0):
            for i in range(5):
                Subdomain.objects.create(name=f'k{i}.example.com', target_domain=self.domain, scan_history=self.scan)
            runs = 0
            while not source_versions.catch_up_port_texts(apply=True, batch=2, seconds=0)['finished']:
                runs += 1
                self.assertLess(runs, 10)

    def setUp(self):
        now = timezone.now()
        project = Project.objects.create(name='K', slug='killed', insert_date=now, org=Org.objects.create(name='K', slug='killed'))
        self.domain = Domain.objects.create(name='example.com', project=project, insert_date=now)
        engine = EngineType.objects.create(engine_name='killed', yaml_configuration='x', default_engine=True)
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=now, scan_status=2, tasks=[], results_dir='x')
