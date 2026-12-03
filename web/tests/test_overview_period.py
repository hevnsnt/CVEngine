"""The Overview's date ranges ("This week's threats" subtitle): seven calendar days ending today, written "Nov 27 to Dec 3" with no en or em dash."""
from datetime import date, datetime, timezone as dt_timezone
from unittest import mock

from django.test import SimpleTestCase

from cveFeed import overview

NOW = datetime(2026, 12, 3, 15, 54, tzinfo=dt_timezone.utc)
DASHES = ('\u2013', '\u2014', '-' * 2)  # en dash, em dash, double hyphen


def strings(value):
    """Every string inside a payload (dict values, list items), to check none carries a dash."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from strings(item)


class ThreatsPeriodTests(SimpleTestCase):
    def test_the_window_is_seven_calendar_days_ending_today(self):
        start, last = overview.threats_window(NOW)
        self.assertEqual(start, datetime(2026, 11, 27, tzinfo=dt_timezone.utc))
        self.assertEqual(last, date(2026, 12, 3))
        self.assertEqual((last - start.date()).days + 1, overview.WINDOW_DAYS)

    def test_the_period_reads_with_to_and_no_dash(self):
        self.assertEqual(overview.period_text(date(2026, 11, 27), date(2026, 12, 3)), 'Nov 27 to Dec 3')

    def test_the_threats_payload_names_seven_days_and_asks_for_them(self):
        with mock.patch.object(overview.report_threats, 'top', return_value=([], '')) as top:
            payload = overview._threats([1], 'Acme', {}, NOW)
        self.assertEqual(payload['period'], 'Nov 27 to Dec 3')
        start, end = top.call_args.args[1:3]
        self.assertEqual(start.date(), date(2026, 11, 27))
        self.assertEqual(start.time().hour, 0)
        # the query ends after today, so KEV additions dated Nov 27 to Dec 3 count: seven dates, never the eighth (Nov 26)
        self.assertEqual((end.date() - start.date()).days, overview.WINDOW_DAYS)

    def test_dashboard_date_ranges_contain_no_en_or_em_dash(self):
        with mock.patch.object(overview.report_threats, 'top', return_value=([], '')):
            ok = overview._threats([1], 'Acme', {}, NOW)
        with mock.patch.object(overview.report_threats, 'top', side_effect=RuntimeError('down')), self.assertLogs('cveFeed.overview', 'WARNING'):
            failed = overview._threats([1], 'Acme', {}, NOW)
        for payload in (ok, failed):
            for text in strings(payload):
                for dash in DASHES:
                    self.assertNotIn(dash, text, f'a dash in {text!r}')
        for day in range(1, 32):  # every period the helper can write in a month
            text = overview.period_text(date(2026, 12, day), date(2027, 1, 1))
            self.assertFalse(any(d in text for d in DASHES), text)
