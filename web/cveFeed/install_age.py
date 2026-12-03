"""How long ago this install was set up, read from the database itself: the time its first migration was applied.

A brand new server is busy in ways a settled one is not (the CVE catalog fills in for hours, the first discovery and AI reviews run over every host at
once), so a few notices word their state as a new server's status while it lasts, and stay ordinary notices after. Nothing is stored for this: the
migration table already says when the database was made, and a restored backup keeps the original time.
"""
import threading
import time
from datetime import timedelta

NEW_FOR = timedelta(days=7)  # how long an install reads as new
_CACHE_SECONDS = 3600
_lock = threading.Lock()
_cache = {}


def clear_cache():
    with _lock:
        _cache.clear()


def started_at():
    """When the first migration of this database was applied (an aware datetime), or None when it cannot be read. Kept in this process an hour."""
    with _lock:
        hit = _cache.get('started')
        if hit and hit[0] > time.monotonic():
            return hit[1]
    value = None
    try:
        from django.db import connection
        with connection.cursor() as cursor:
            cursor.execute('SELECT min(applied) FROM django_migrations')
            value = cursor.fetchone()[0]
        if value is not None and value.tzinfo is None:
            from datetime import timezone as dt_timezone
            value = value.replace(tzinfo=dt_timezone.utc)
    except Exception:  # noqa: BLE001 - an unreadable start is "not known to be new", never an error on a status page
        value = None
    with _lock:
        _cache['started'] = (time.monotonic() + _CACHE_SECONDS, value)
    return value


def is_new(now=None):
    """Whether this install was set up less than ``NEW_FOR`` ago. False when the start cannot be read."""
    from django.utils import timezone
    start = started_at()
    return start is not None and (now or timezone.now()) - start < NEW_FOR
