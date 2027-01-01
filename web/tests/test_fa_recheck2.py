"""Recheck, part 1 (de2c0ca6): the WPScan token never reaches a log or a stored reason, and what a re-test of a MySQL finding says."""
import logging
from unittest import mock

from cveFeed import safe_tools, validation, wpscan_scan
from tests.test_proof_path import Base
from tests.test_safe_tools import Shipped

TOKEN = 'FAKEtokenFAKEtokenFAKEtokenFAKEtoken123'


class TokenTests(Shipped, Base):
    def test_no_form_of_a_failure_shows_it(self):
        seen, records = [], []

        class Keep(logging.Handler):
            def emit(self, record):
                records.append(self.format(record))
        handler = Keep()
        logging.getLogger().addHandler(handler)
        self.addCleanup(logging.getLogger().removeHandler, handler)
        for pad in ('', 'x' * 170, 'x' * 195, 'x' * 300):
            for words in ('Scan Aborted: ', 'Update required ', 'Max Scan Duration Reached ', 'The target seems to be down (', 'status: 403 ', ''):
                line = f'{words}{pad} {TOKEN} {pad})'
                for report, err in (({'scan_aborted': line}, ''), (None, line), ({}, line), ({'scan_aborted': line}, line)):
                    try:
                        wpscan_scan._classify(report, 4, err, TOKEN)
                    except Exception as exc:  # noqa: BLE001
                        reason, diagnostic = wpscan_scan._failed_reason('WordPress scan on x', exc, TOKEN)
                        seen += [reason, diagnostic, str(exc), str(getattr(exc, 'reason', ''))]
                    reason, diagnostic = wpscan_scan._failed_reason('WordPress scan on x', ValueError(line), TOKEN)
                    seen += [reason, diagnostic]
        print('FR token', len(seen), 'texts', len(records), 'log lines')
        self.assertGreater(len(seen), 100)  # control
        self.assertEqual([s for s in seen + records if TOKEN[:12] in s], [])


class MysqlRetestTests(Shipped, Base):
    def test_a_retest_says_that_the_check_is_off(self):
        check = {'kind': 'db_probe', 'params': {'ip': '192.0.2.10', 'port': 3306, 'db': 'mysql', 'project_id': self.project.pk}}
        with mock.patch('agentapi.sentinel_dispatch.dispatch_or_none', return_value=None) as sent:
            result = validation.run_db_probe(check)
        print('FR mysql retest', sent.called, result)
        self.assertIn(safe_tools.MYSQL, str(result))
