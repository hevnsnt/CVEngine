"""A check nobody can do holds nothing else back (``coverage_topup.asked_stages``, ``coverage_topup.sweep_turn``, ``scanner_wait.not_offered``): with the targeted
nuclei pass switched off, every host was due again each day, the full port and UDP sweeps stood still and no waiting retry was sent."""
from datetime import timedelta
from unittest import mock

from django.core.cache import cache

from cveFeed import coverage_topup, fullscan, scanner_wait, udp_scan
from startScan.models import ScanActivity, Subdomain
from tests.test_coverage_gate import BacklogExistsTests, fully_covered

OFF = {'offline': True, 'kinds': ['nuclei_targeted'], 'never_seen': [], 'disabled': ['nuclei_targeted']}
NEVER = {'offline': True, 'kinds': ['nuclei_targeted'], 'never_seen': ['nuclei_targeted']}
AWAY = {'offline': True, 'kinds': ['nuclei_targeted'], 'never_seen': []}
NO_SCANNER = {'offline': True, 'kinds': sorted(scanner_wait.CORE), 'never_seen': sorted(scanner_wait.CORE)}


class NobodyCanTests(BacklogExistsTests):
    def setUp(self):
        super().setUp()
        sub = fully_covered(self.domain, self.engine, 'covered.gate.example')
        ScanActivity.objects.filter(scan_of=sub.scan_history, name='nuclei_targeted_scan').update(error_message=scanner_wait.UNFINISHED + 'targeted nuclei')
        self.missed = [{'kind': 'nuclei_targeted', 'why': 'no scanner was available for it', 'retry': True}]

    def with_state(self, state):
        patcher = mock.patch('agentapi.scanner_state.state', return_value=state)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_pass_a_person_switched_off_is_no_backlog_and_is_not_asked_for_again(self):
        for state in (OFF, NEVER):
            with self.subTest(state=state), mock.patch('agentapi.scanner_state.state', return_value=state):
                self.assertFalse(coverage_topup.backlog_exists(now=self.now))
                self.assertEqual(coverage_topup.backlog_summary(self.now), (0, 0))
                self.assertEqual(coverage_topup.host_coverage_due(self.project, self.now, stages=coverage_topup.asked_stages()), (0, []))
                self.assertFalse(scanner_wait.held_back())
                result = {}
                text = scanner_wait.settle_run({'nuclei_targeted_scan': {'title': 'Targeted nuclei', 'missed': self.settled(result)}}, result)
                self.assertTrue(text.startswith(scanner_wait.UNFINISHED))  # the run says it lacks the pass all the same
                self.assertNotIn(scanner_wait.QUEUED_AGAIN, text)
                self.assertNotIn('scanner_waited', result)

    def settled(self, result):
        scanner_wait.settle_stage(result, self.missed)
        return result['not_finished']

    def test_a_pass_whose_scanner_is_only_away_is_waited_for(self):
        self.with_state(AWAY)
        self.assertTrue(coverage_topup.backlog_exists(now=self.now))
        self.assertTrue(scanner_wait.held_back())
        self.assertTrue(self.settled({})[0]['retry'])

    def test_before_the_first_scanner_everything_waits(self):
        self.with_state(NO_SCANNER)
        self.assertTrue(coverage_topup.backlog_exists(now=self.now))
        self.assertTrue(scanner_wait.held_back())


class ShareTests(BacklogExistsTests):
    """A server that is always behind with its first passes still runs a deep sweep now and then."""

    def setUp(self):
        super().setUp()
        Subdomain.objects.create(target_domain=self.domain, name='due.gate.example')
        for label in ('full-port', 'udp'):
            cache.delete(f'cvengine:coverage-gate-turn:{label}')
            self.addCleanup(cache.delete, f'cvengine:coverage-gate-turn:{label}')

    def deferred(self, sweep, minutes):
        with mock.patch('cveFeed.coverage_topup.timezone.now', return_value=self.now + timedelta(minutes=minutes)), \
                mock.patch('agentapi.scanner_state.skip_note', return_value=None):
            return sweep.run().get('skipped') == 'coverage backlog: first-pass hosts are still outstanding'

    def test_every_fourth_firing_runs_while_there_is_a_backlog(self):
        for sweep in (fullscan, udp_scan):
            with self.subTest(sweep=sweep.__name__):
                self.assertEqual([self.deferred(sweep, m) for m in range(0, 100, 10)], [True, True, True, True, False, True, True, True, False, True])


for name in [n for n in dir(BacklogExistsTests) if n.startswith('test_')]:  # they run in their own module
    setattr(NobodyCanTests, name, None)
    setattr(ShareTests, name, None)
del BacklogExistsTests
