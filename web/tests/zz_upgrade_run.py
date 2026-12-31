"""Second review: the update's one-time steps, in the order an update runs them, on a project of the measured shape. What each changes, and how long it takes."""
import time
from unittest import mock

from django.db.models import Count, Q

from cveFeed import port_trim, upgrade_backfills
from cveFeed.models import AgentActivity, AIJob, BackgroundCursor, CVEMatch, HygieneFinding, Triage
from startScan.models import Port
from tests.zz_measured_server import Shape

# the steps 1.5.6 does not have (git diff origin/develop -- upgrade_backfills.py): what a server that is up to date runs
NEW = ('recheck_installed_version_hits', 'backfill_port_texts', 'reopen_missed_checks', 'settle_unproven_ports')


def counts():
    ports = Port.objects.aggregate(open=Count('id', filter=Q(state='open')), unproven=Count('id', filter=Q(state='unproven')))
    found = CVEMatch.objects.aggregate(total=Count('id'), open=Count('id', filter=Q(remediation_status='open') & ~Q(ai_verdict='not_affected')),
                                       kev=Count('id', filter=Q(remediation_status='open', cve_entry__kev=True) & ~Q(ai_verdict='not_affected')))
    return {'ports open': ports['open'], 'ports unproven': ports['unproven'], 'matches': found['total'], 'matches open': found['open'], 'kev open': found['kev'],
            'hygiene open': HygieneFinding.objects.filter(status='open', remediation_status='open').count(),
            'triage pending': Triage.objects.filter(status='pending').count(), 'ai jobs': AIJob.objects.count()}


class UpgradeRun(Shape):
    def step(self, label, run):
        before, started = counts(), time.monotonic()
        out = run()
        took, after = time.monotonic() - started, counts()
        moved = {k: f'{before[k]} to {after[k]}' for k in before if before[k] != after[k]}
        if moved or took > 1 or label in NEW or label.startswith(('migrate', '*')):
            print(f'RS2-UP {label}: {took:.1f}s {moved or "no change"} {out if isinstance(out, dict) else ""}', flush=True)
        return took

    def drive(self, names):
        slow, turns = 0, 0
        while turns < 200:
            turns += 1
            todo = upgrade_backfills.pending()
            if not todo:
                break
            result = {}
            slow = max(slow, self.step(todo[0], lambda: result.update(upgrade_backfills.run_next()) or None))
            if result['state'] != 'done':
                print('RS2-UP state', result, flush=True)
        return slow, turns

    def test_a_server_on_the_version_before(self):
        print('RS2-UP seeded', counts(), flush=True)
        for name in upgrade_backfills.BACKFILLS:
            if name not in NEW:
                BackgroundCursor.objects.create(lane=('bf:' + name)[:32])
        self.assertEqual(upgrade_backfills.pending(), list(NEW))
        with mock.patch('cveFeed.tasks.run_upgrade_backfills.apply_async'), self.captureOnCommitCallbacks(execute=False):
            self.step('migrate (post_migrate settle)', port_trim.settle)
            slow, turns = self.drive(NEW)
        print('RS2-UP end', counts(), 'turns', turns, flush=True)
        print('RS2-UP feed', list(AgentActivity.objects.order_by('id').values_list('message', flat=True))[-14:], flush=True)
        self.assertFalse(AgentActivity.objects.filter(status='failed').exists(), list(AgentActivity.objects.filter(status='failed').values_list('message', flat=True)))

    def test_a_server_that_runs_every_step(self):
        with mock.patch('cveFeed.tasks.run_upgrade_backfills.apply_async'), self.captureOnCommitCallbacks(execute=False):
            self.step('migrate (post_migrate settle)', port_trim.settle)
            slow, turns = self.drive(upgrade_backfills.BACKFILLS)
            print('RS2-UP every step, turns', turns, 'slowest', round(slow, 1), counts(), flush=True)
            again = counts()
            for name in NEW:  # a second time finds nothing
                upgrade_backfills.run_one(name)
        self.assertEqual(counts(), again)
        failed = list(AgentActivity.objects.filter(status='failed').values_list('message', flat=True))
        print('RS2-UP failed', failed, flush=True)
        self.assertEqual(failed, [])
