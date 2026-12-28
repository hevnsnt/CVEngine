"""The scan state a server reports in its health document (cveFeed/scan_state.py, ``manage.py scan_state``)."""
import io
import json
from datetime import datetime, timedelta, timezone as dt_timezone

from django.core.management import call_command
from django.test import TestCase

from cveFeed import scan_control
from cveFeed.models import ScanControl, WatchdogState
from cveFeed.scan_state import reason_token, scan_state
from tests.test_watchdog import T0, WatchdogCase

OFF = {'paused': False, 'pause_reason': None, 'paused_since': None}


class ScanStateTests(TestCase):
    def test_no_pause_reports_not_paused(self):
        self.assertEqual(scan_state(), OFF)

    def test_an_operators_pause_is_not_the_watchdogs(self):
        ScanControl.objects.update_or_create(pk=1, defaults={'paused': True, 'paused_by_update': False, 'reason': 'maintenance window'})
        self.assertEqual(scan_state(), OFF)

    def test_an_updates_pause_is_not_the_watchdogs(self):
        ScanControl.objects.update_or_create(pk=1, defaults={'paused': True, 'paused_by_update': True, 'reason': 'An update is being applied'})
        self.assertEqual(scan_state(), OFF)

    def test_a_lifted_watchdog_pause_is_not_reported_even_with_a_stale_record(self):
        scan_control.request_pressure_pause('memory nearly full')
        WatchdogState.objects.create(rule='R7', data={'paused_at': '2026-12-26T09:00:00+00:00', 'paused_for': 'memory nearly full'})
        scan_control.release_pressure_pause()
        self.assertEqual(scan_state(), OFF)

    def test_the_watchdogs_memory_pause_is_reported_with_its_reason_and_start(self):
        scan_control.request_pressure_pause('memory nearly full')
        WatchdogState.objects.create(rule='R7', data={'paused_at': '2026-12-26T09:00:00+00:00', 'paused_for': 'memory nearly full'})
        self.assertEqual(scan_state(), {'paused': True, 'pause_reason': 'memory', 'paused_since': '2026-12-26T09:00:00Z'})

    def test_a_disk_pause_says_disk(self):
        scan_control.request_pressure_pause('disk nearly full')
        WatchdogState.objects.create(rule='R7', data={'paused_at': '2026-12-26T09:00:00+00:00', 'paused_for': 'disk nearly full'})
        self.assertEqual(scan_state()['pause_reason'], 'disk')

    def test_without_the_record_the_pause_row_gives_the_reason_and_its_change_time(self):
        scan_control.request_pressure_pause('memory nearly full')
        changed = datetime.now(dt_timezone.utc) - timedelta(hours=37)
        ScanControl.objects.filter(pk=1).update(changed_at=changed)
        state = scan_state()
        self.assertEqual((state['paused'], state['pause_reason']), (True, 'memory'))
        self.assertEqual(state['paused_since'], changed.strftime('%Y-%m-%dT%H:%M:%SZ'))

    def test_a_record_time_that_is_not_a_time_falls_back_to_the_pause_row(self):
        scan_control.request_pressure_pause('memory nearly full')
        WatchdogState.objects.create(rule='R7', data={'paused_at': 'yesterday', 'paused_for': 'memory nearly full'})
        changed = ScanControl.objects.get(pk=1).changed_at
        self.assertEqual(scan_state()['paused_since'], changed.astimezone(dt_timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))

    def test_the_reason_token_is_only_the_words_the_watchdog_says(self):
        self.assertEqual(reason_token('memory nearly full'), 'memory')
        self.assertEqual(reason_token('disk nearly full'), 'disk')
        self.assertIsNone(reason_token('Something else entirely'))
        self.assertIsNone(reason_token(None))

    def test_the_command_prints_one_json_line_with_the_same_object(self):
        scan_control.request_pressure_pause('memory nearly full')
        WatchdogState.objects.create(rule='R7', data={'paused_at': '2026-12-26T09:00:00+00:00', 'paused_for': 'memory nearly full'})
        out = io.StringIO()
        call_command('scan_state', stdout=out)
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0]), scan_state())


class ScanStateFromTheWatchdogTests(WatchdogCase):
    def test_the_watchdogs_real_memory_pause_is_what_the_health_document_reports(self):
        self.probes.data['memory'] = [{'host': 'celery', 'used_pct': 96.0}]
        self.tick()
        self.tick(121)
        self.assertEqual(scan_state(), {'paused': True, 'pause_reason': 'memory', 'paused_since': T0.replace(second=1, minute=2).strftime('%Y-%m-%dT%H:%M:%SZ')})
