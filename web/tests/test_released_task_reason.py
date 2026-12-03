"""A stage whose Sentinel task was handed back says the Sentinel's reason, not that the Sentinel did not answer in time.

A scan whose lookups a scope check in front of the Sentinel refused ended as "DNS could not answer any lookup (waiting for a scanner (the
Sentinel did not return a result in time))", which sent the reader to look for a slow or missing scanner instead of the refusal.
"""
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
