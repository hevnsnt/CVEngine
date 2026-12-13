"""Community templates the Sentinels refuse, remembered by hash for ``WINDOW_DAYS`` so the server stops sending them.

A Sentinel applies its own content rules to the file it reads before running a template check (``nuclei_validate``). When those rules refuse a
community template (for example a key the Sentinel's allowlist does not know), the failed task's ``error`` starts with ``CONTENT_PREFIX`` and its
``target`` names the template's sha256. The refusal depends on the bytes of the template and the Sentinel's rules, not on the host, so sending
the same template to the next host is refused the same way: one server sent one refused template 316 times in a week. ``hashes()`` lists the
template hashes refused that way in the last ``WINDOW_DAYS``; ``validation.resolve_template`` and ``templategen._run_on_scanner`` skip them. The
memory ends by itself: a refusal older than the window is not counted, so a newer template release or a newer Sentinel is tried again.

One query over the finished task index (``sentineltask_finished_idx``) per ``CACHE_SECONDS``, shared by every process through the cache.
"""
import logging
from datetime import timedelta

logger = logging.getLogger(__name__)

WINDOW_DAYS = 7
CACHE_SECONDS = 300
CACHE_KEY = 'cvengine:refused-templates:v1'
CONTENT_PREFIX = 'refused: template not validated'
KIND = 'nuclei_validate'
SKIP_REASON = (f'template skipped: the Sentinels refused this template in the last {WINDOW_DAYS} days because their content rules do not allow it, '
               'so it is not sent again until then')


def _read(now=None):
    from django.db.models.fields.json import KT
    from django.utils import timezone

    from agentapi.models import SentinelTask
    since = (now or timezone.now()) - timedelta(days=WINDOW_DAYS)
    rows = (SentinelTask.objects.filter(kind=KIND, status='failed', finished_at__gte=since, error__startswith=CONTENT_PREFIX)
            .annotate(sha=KT('target__template_sha256')).values_list('sha', flat=True).distinct())
    return sorted({str(sha).lower() for sha in rows if sha})


def hashes(now=None):
    """The sha256 values (lowercase hex) of the templates a Sentinel refused for their content in the last ``WINDOW_DAYS``, as a frozenset."""
    from django.core.cache import cache
    try:
        cached = cache.get(CACHE_KEY)
    except Exception:  # noqa: BLE001 - a cache outage reads the table instead
        cached = None
    if cached is None:
        try:
            cached = _read(now)
        except Exception:  # noqa: BLE001 - never stop a check over this memory: an unreadable table remembers nothing
            logger.warning('refused template memory could not be read', exc_info=True)
            return frozenset()
        try:
            cache.set(CACHE_KEY, cached, CACHE_SECONDS)
        except Exception:  # noqa: BLE001 - the next call reads again
            pass
    return frozenset(cached)


def refused(sha256):
    """Whether the template with ``sha256`` was refused for its content in the last ``WINDOW_DAYS``."""
    return bool(sha256) and str(sha256).lower() in hashes()


def forget():
    """Drop the cached list (tests, and after a person wants a refused template tried again at once)."""
    from django.core.cache import cache
    try:
        cache.delete(CACHE_KEY)
    except Exception:  # noqa: BLE001
        pass
