"""What the secrets scan's stage line says, and where the WordPress token goes."""
from unittest import mock

from django.test import SimpleTestCase, TestCase

from agentapi import sentinel_dispatch
from cveFeed import ai_value, discovery
from cvengine.resources import ScannerUnavailable
from tests.test_kept_findings import KeptBase


class StageLineTests(KeptBase):
    def line(self, tried):
        with self.assertLogs('cveFeed.discovery', level='WARNING'):
            return discovery._waiting_for_scanner(self.scan, 'Secrets scan', ScannerUnavailable('secrets_scan', 'x'), {'hosts': 0}, tried=tried)['skipped']

    def test_a_task_that_failed_is_not_called_work_nobody_took(self):
        self.assertIn('a scanner took this work and did not finish it', self.line(True))
        self.assertIn('no scanner could take this work', self.line(False))


class TokenTests(SimpleTestCase):
    def test_the_token_travels_beside_the_hosts_and_never_among_them(self):
        with mock.patch.object(sentinel_dispatch, 'prefetch') as sent:
            sentinel_dispatch.prefetch_wpscan(None, None, ['https://wiki.corp.example/'], 'the-api-token', internal=True)
        self.assertEqual(sent.call_args.kwargs['shared'], {'token': 'the-api-token'})
        self.assertEqual(sent.call_args.args[2], [({'url': 'https://wiki.corp.example/'}, 'wiki.corp.example', ['wiki.corp.example'])])


class PrefetchTests(TestCase):
    def test_the_task_and_its_key_hold_the_whole_target(self):
        """The loop's own call makes its key from the whole target: with another key the site would be scanned twice."""
        keys, made = [], []
        run = mock.Mock()
        run.group.return_value = {}
        run.work.return_value = None
        dispatched = mock.Mock(answered=False)
        with mock.patch('agentapi.stage_runs.current', return_value=run), \
                mock.patch('agentapi.stage_runs.task_key', side_effect=lambda kind, target, *a: keys.append(target) or 'k'), \
                mock.patch('agentapi.sentinel_broker.capacity_state', return_value={'state': 'free', 'free': 1}), \
                mock.patch.object(sentinel_dispatch, '_Dispatch', side_effect=lambda project, kind, target, *a, **kw: made.append(target) or dispatched):
            sentinel_dispatch.prefetch_wpscan(None, None, ['https://a.example/'], 'the-api-token')
        whole = {'url': 'https://a.example/', 'token': 'the-api-token'}
        self.assertEqual((keys, made), ([whole], [whole]))


class RoomTests(SimpleTestCase):
    def test_the_last_places_of_a_day_are_for_kev_matches(self):
        self.assertEqual([ai_value.room(worth, 9, 10) for worth in (ai_value.KEV, ai_value.EXPLOIT, ai_value.REST)], [True, False, False])
        self.assertEqual([ai_value.room(worth, 8, 10) for worth in (ai_value.KEV, ai_value.EXPLOIT, ai_value.REST)], [True, True, False])
