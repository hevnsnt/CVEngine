"""The read limit of an API token: how many reads one key may make over REST (``GET`` and ``HEAD`` on ``/api/v1/``) and MCP (each call of a
tool that does not write) in a short window and in a day.

Why: every read that returns findings is bounded per page (``services.PAGE_SIZE_MAX``), but nothing bounded how many pages one key could read,
so a script could walk every finding of every project it sees, OpenVAS NVT text included, and keep it. The limit is generous for a person's
agent or a script that syncs findings (600 reads in 10 minutes is one a second, sustained) and stops a bulk copy.

What is counted: every read of a key of scope ``full``, whatever the path, so a new route or tool that returns finding text is covered the day it
lands. Not counted: the web interface (a signed-in session, no token), a Sentinel's and the AI reviewer's own keys (scopes ``sentinel`` and
``reviewer``, which reach only their own loop, ``auth.request_allowed``), an inventory key (it may only post) and the agent heartbeats.

How: two fixed-window counters per key in the shared cache (Redis), keyed on part of the key's hash (never its id, which a fresh database
reuses). A cache that cannot answer lets the read through (fail open): the limit protects the data from a bulk copy, it is not what keeps a
caller out, and authentication has already run and been decided before this is asked, so a cache fault never lets a bad key in.
A refused read is answered 429 with ``Retry-After``, the seconds until its window ends.
"""
import logging
import time

from django.conf import settings
from django.core.cache import cache

logger = logging.getLogger(__name__)

DEFAULT_WINDOW_LIMIT = 600
DEFAULT_WINDOW_SECONDS = 600
DEFAULT_DAILY_LIMIT = 20_000
COUNTED_SCOPES = ('full',)
UNCOUNTED_TOOLS = frozenset(('agent_heartbeat', 'sentinel_heartbeat'))  # change nothing, return nothing, and an agent sends one a minute
READ_METHODS = ('GET', 'HEAD')
MESSAGE = ('this API key made too many reads: at most {limit} in {span}. Wait {wait} seconds and try again, '
           'or ask an administrator to raise CVENGINE_TOKEN_READ_LIMIT or CVENGINE_TOKEN_DAILY_READ_LIMIT')
_last_warning = [0.0]


def limits():
    """``(window_limit, window_seconds, daily_limit)`` from settings; a limit of 0 turns that counter off."""
    def number(name, default, low):
        try:
            return max(low, int(getattr(settings, name, default)))
        except (TypeError, ValueError):
            return default
    return (number('CVENGINE_TOKEN_READ_LIMIT', DEFAULT_WINDOW_LIMIT, 0),
            number('CVENGINE_TOKEN_READ_WINDOW_SECONDS', DEFAULT_WINDOW_SECONDS, 1),
            number('CVENGINE_TOKEN_DAILY_READ_LIMIT', DEFAULT_DAILY_LIMIT, 0))


def counted(token):
    return token is not None and getattr(token, 'scope', None) in COUNTED_SCOPES


def counts_rest(token, request):
    return counted(token) and request.method in READ_METHODS and request.path.startswith('/api/v1/')


def counts_tool(token, tool, writes):
    return counted(token) and not writes and tool not in UNCOUNTED_TOOLS


def _bump(key, ttl):
    cache.add(key, 0, ttl)
    try:
        return cache.incr(key)
    except ValueError:  # it expired between the two calls
        cache.add(key, 1, ttl)
        return 1


def check(token, now=None):
    """Count one read of ``token``. Returns None when it may go ahead, or ``(retry_after_seconds, message)`` when it is over a limit.
    A refused read in the short window is not added to the daily count, so a client that hammers through a refusal does not spend its day."""
    window_limit, window_seconds, daily_limit = limits()
    if not (window_limit or daily_limit):
        return None
    now = time.time() if now is None else now
    tag = f'cve:tokread:{str(token.key_hash)[:24]}'
    try:
        if window_limit:
            slot = int(now // window_seconds)
            if _bump(f'{tag}:w{window_seconds}:{slot}', window_seconds + 60) > window_limit:
                wait = max(1, int((slot + 1) * window_seconds - now) + 1)
                return wait, MESSAGE.format(limit=window_limit, span=f'{window_seconds} seconds', wait=wait)
        if daily_limit:
            day = int(now // 86400)
            if _bump(f'{tag}:d:{day}', 86400 + 3600) > daily_limit:
                wait = max(1, int((day + 1) * 86400 - now) + 1)
                return wait, MESSAGE.format(limit=daily_limit, span='a day (UTC)', wait=wait)
    except Exception:  # noqa: BLE001 - fail open: the cache is down, the read goes ahead (authentication was already decided)
        if time.monotonic() - _last_warning[0] > 60:
            _last_warning[0] = time.monotonic()
            logger.warning('token read limit: the cache could not count a read; reads are not limited until it answers', exc_info=True)
    return None
