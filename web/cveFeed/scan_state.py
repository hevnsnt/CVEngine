"""The scan state a server reports to cvengine.live: the ``scans`` object of its GET /_cvl-health document.

The overlay's health script reads it with ``manage.py scan_state`` (one JSON line, the last line of its output) and adds it to the document as
``scans``. It says whether the watchdog has paused the automatic starting of scans for lack of memory or disk (cveFeed.watchdog R7), and since
when. The watchdog's own record (WatchdogState rule R7: ``paused_at``, ``paused_for``) is checked against the pause itself (ScanControl), so a
pause that was lifted, and an operator's or an update's pause, are never reported as the watchdog's. An operator's pause reports
``paused: false``: it is not a safety pause, and cvengine.live's stall rule still flags a server whose scans have stopped.

``schedule_hours`` is left out: this product has no maximum gap between scan tasks to report. The conductor's ``work_min_gap_hours`` is a
minimum gap before a target is scanned again, so it cannot bound a stall; cvengine.live then keeps its own default.
"""
from datetime import datetime, timezone as dt_timezone

from cveFeed import scan_control

PAUSE_REASON_TOKENS = ('memory', 'disk')  # the words the watchdog's pressure pause says (cveFeed.watchdog.act_pressure)


def reason_token(paused_for):
    """The short reason of a watchdog pause: ``'memory nearly full'`` gives ``'memory'``; None when the text names neither."""
    text = str(paused_for or '')
    for token in PAUSE_REASON_TOKENS:
        if text.startswith(token):
            return token
    return None


def _utc_seconds(moment):
    """``moment`` as UTC ISO 8601 with whole seconds, ``2026-12-26T09:00:00Z``."""
    return moment.astimezone(dt_timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _moment(text):
    """The aware datetime an ISO 8601 text names (a naive one is taken as UTC); None when it is not one."""
    try:
        moment = datetime.fromisoformat(str(text))
    except (TypeError, ValueError):
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=dt_timezone.utc)


def scan_state():
    """The ``scans`` object: ``{paused, pause_reason, paused_since}``. ``pause_reason`` and ``paused_since`` are None unless paused."""
    from cveFeed.models import ScanControl, WatchdogState

    row = ScanControl.objects.filter(pk=1).first()
    if scan_control.pause_owner(row) != scan_control.OWNER_WATCHDOG:
        return {'paused': False, 'pause_reason': None, 'paused_since': None}
    record = WatchdogState.objects.filter(rule='R7').first()
    data = (record.data if record else None) or {}
    since = _moment(data.get('paused_at')) or row.changed_at
    text = data.get('paused_for') or row.reason.removeprefix(scan_control.WATCHDOG_PAUSE_REASON)
    return {'paused': True, 'pause_reason': reason_token(text), 'paused_since': _utc_seconds(since)}
