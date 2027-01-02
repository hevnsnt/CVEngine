"""The holds and the retries with the claim wait servers really use (``CVENGINE_SENTINEL_CLAIM_TIMEOUT``: 30 on the hosted ones, 120 as a longer one). A task that
waits for its target has its own time, so the scenarios of ``tests.test_busy_target`` end the same."""
import os
from unittest import mock

from tests.test_busy_target import BoundsTests, HandedBackTests, StoppedTests

CHOSEN = ('test_every_scan_of_the_staging_run_gets_its_turn_one_at_a_time', 'test_a_target_another_customer_holds_is_asked_again_after_a_pause_and_not_for_ever',
          'test_what_a_stopped_worker_held_runs_after_its_restart', 'test_a_sentinel_that_never_comes_back_is_not_waited_for_all_day')


class ClaimWait30Tests(StoppedTests, BoundsTests, HandedBackTests):
    SECONDS = 30

    def setUp(self):
        super().setUp()
        patcher = mock.patch.dict(os.environ, {'CVENGINE_SENTINEL_CLAIM_TIMEOUT': str(self.SECONDS)})
        patcher.start()
        self.addCleanup(patcher.stop)


class ClaimWait120Tests(ClaimWait30Tests):
    SECONDS = 120


for name in [n for n in dir(ClaimWait30Tests) if n.startswith('test_') and n not in CHOSEN]:
    setattr(ClaimWait30Tests, name, None)
del BoundsTests, HandedBackTests, StoppedTests
