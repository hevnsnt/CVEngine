"""A stage whose Sentinel task was handed back says the Sentinel's reason, not that the Sentinel did not answer in time.

A scan whose lookups a scope check in front of the Sentinel refused ended as "DNS could not answer any lookup (waiting for a scanner (the
Sentinel did not return a result in time))", which sent the reader to look for a slow or missing scanner instead of the refusal.
"""
from unittest import mock

from django.test import SimpleTestCase

from agentapi import sentinel_broker, sentinel_dispatch
from agentapi.models import SentinelTask
from cvengine.resources import ScannerUnavailable


def dispatch(status, error, never_claimed=False):
    d = sentinel_dispatch._Dispatch.__new__(sentinel_dispatch._Dispatch)
    d.task = SentinelTask(kind='dns_resolve', status=status, error=error)
    d.kind, d.internal, d.never_claimed, d.vanished = 'dns_resolve', False, never_claimed, False
    return d


class ReleasedTaskReasonTests(SimpleTestCase):
    def why(self, d):
        with self.assertRaises(ScannerUnavailable) as caught:
            d.no_local()
        return caught.exception

    def test_a_refusal_is_named_not_reported_as_a_timeout(self):
        exc = self.why(dispatch('expired', sentinel_broker.release_reason('cvENGINE fleet: refused (out_of_scope)')))
        self.assertEqual(exc.why, 'the Sentinel handed it back: cvENGINE fleet: refused (out_of_scope)')
        self.assertNotIn('in time', str(exc))
        self.assertFalse(exc.waiting)

    def test_a_scope_refusal_does_not_queue_the_hosts_again_for_a_scanner(self):
        # the Sentinel will refuse the target again, so a re-test that waits for a scanner would only be refused again, every few minutes
        for reason in ('cvENGINE fleet: refused (out_of_scope)', 'cvENGINE fleet: Not in what we may scan right now: 192.0.2.7 is not in your list'):
            with mock.patch('cveFeed.scanner_wait.noted') as noted:
                self.why(dispatch('expired', sentinel_broker.release_reason(reason)))
            noted.assert_not_called()
        with mock.patch('cveFeed.scanner_wait.noted') as noted:  # any other hand-back still waits for a scanner as before
            self.why(dispatch('expired', sentinel_broker.release_reason('busy')))
        noted.assert_called_once_with('dns_resolve')

    def test_scope_refused(self):
        self.assertTrue(sentinel_dispatch.scope_refused('cvENGINE fleet: refused (out_of_scope)'))
        self.assertTrue(sentinel_dispatch.scope_refused('the Sentinel handed it back: Not in what we may scan right now: 192.0.2.7'))
        self.assertFalse(sentinel_dispatch.scope_refused('busy'))
        self.assertFalse(sentinel_dispatch.scope_refused(None))

    def test_a_udp_address_the_sentinel_refuses_as_out_of_scope_is_a_failure_of_the_address(self):
        from cveFeed.udp_scan import UdpScanError
        refused = ScannerUnavailable('nmap_udp', 'the Sentinel handed it back: cvENGINE fleet: refused (out_of_scope)')
        with mock.patch.object(sentinel_dispatch, 'any_scanner_for', return_value=True), \
                mock.patch.object(sentinel_dispatch, 'dispatch_or_none', side_effect=refused):
            with self.assertRaises(UdpScanError) as caught:
                sentinel_dispatch.try_nmap_udp(object(), '192.0.2.7')
        self.assertIn('outside the scope the Sentinel may scan', str(caught.exception))
        waiting = ScannerUnavailable('nmap_udp', 'no Sentinel is live for this project', waiting=True)
        with mock.patch.object(sentinel_dispatch, 'any_scanner_for', return_value=True), \
                mock.patch.object(sentinel_dispatch, 'dispatch_or_none', side_effect=waiting):
            with self.assertRaises(ScannerUnavailable):  # a missing scanner is still a wait, not an address failure
                sentinel_dispatch.try_nmap_udp(object(), '192.0.2.7')

    def test_a_release_without_a_reason_says_so(self):
        exc = self.why(dispatch('expired', sentinel_broker.release_reason('')))
        self.assertEqual(exc.why, 'the Sentinel handed it back without a reason')

    def test_a_task_nobody_claimed_still_reads_as_a_wait(self):
        exc = self.why(dispatch('expired', 'no Sentinel claimed the task in time; the targets stay due', never_claimed=True))
        self.assertEqual(exc.why, 'the queue did not return a result in time')
        self.assertTrue(exc.waiting)

    def test_a_failure_keeps_its_own_words(self):
        exc = self.why(dispatch('failed', 'timed out'))
        self.assertEqual(exc.why, 'the Sentinel reported it failed: timed out')

    def test_released_reason(self):
        self.assertEqual(sentinel_dispatch.released_reason(SentinelTask(status='expired', error='released by the Sentinel: busy')), 'busy')
        self.assertEqual(sentinel_dispatch.released_reason(SentinelTask(status='expired', error='released by the Sentinel')), '')
        self.assertIsNone(sentinel_dispatch.released_reason(SentinelTask(status='expired', error='the dispatch wait timed out')))
        self.assertIsNone(sentinel_dispatch.released_reason(SentinelTask(status='done', error='released by the Sentinel: x')))
