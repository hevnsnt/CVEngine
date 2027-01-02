"""Community templates the Sentinels refuse, remembered by hash for ``WINDOW_DAYS`` so the server stops sending them.

A Sentinel applies its own content rules to the file it reads before running a template check (``nuclei_validate``). When those rules refuse a
community template (for example a key the Sentinel's allowlist does not know), the failed task's ``error`` starts with ``CONTENT_PREFIX`` and its
``target`` names the template's sha256. The refusal depends on the bytes of the template and the Sentinel's rules, not on the host, so sending
the same template to the next host is refused the same way: one server sent one refused template 316 times in a week. ``hashes()`` lists the
template hashes refused that way in the last ``WINDOW_DAYS``; ``validation.resolve_template`` and ``templategen._run_on_scanner`` skip them. The
memory ends by itself: a refusal older than the window is not counted, so a newer template release or a newer Sentinel is tried again.

A Sentinel belongs to one customer, so its refusal counts for its own organization. For the whole server it takes the built-in scanner, the Sentinels of two
organizations, or a server on which only one organization has projects (one that was left empty has no Sentinel that could ever say a second "no").

One query over the finished task index (``sentineltask_finished_idx``) per ``CACHE_SECONDS``, shared by every process through the cache.
"""
import logging
from datetime import timedelta

logger = logging.getLogger(__name__)

WINDOW_DAYS = 7
CACHE_SECONDS = 300
CACHE_KEY = 'cvengine:refused-templates:v2'
CONTENT_PREFIX = 'refused: template not validated'
KIND = 'nuclei_validate'
SKIP_REASON = (f'template skipped: the Sentinels refused this template in the last {WINDOW_DAYS} days because their content rules do not allow it, '
               'so it is not sent again until then')
ORG_REASON = (f"template skipped: this organization's Sentinels refused the installed check in the last {WINDOW_DAYS} days because their content rules do not allow it, "
              "so it is not sent to this organization's hosts until then. An update of the Sentinel can change that")


def _read(now=None):
    """``{'all': [sha], 'orgs': {organization id as text: [sha]}}``: what counts for the whole server, and what for one organization."""
    from django.db.models.fields.json import KT
    from django.utils import timezone

    from agentapi import sentinel_broker
    from agentapi.models import SentinelTask
    from dashboard.models import Project
    since = (now or timezone.now()) - timedelta(days=WINDOW_DAYS)
    rows = (SentinelTask.objects.filter(kind=KIND, status='failed', finished_at__gte=since, error__startswith=CONTENT_PREFIX)
            .annotate(sha=KT('target__template_sha256')).values_list('sha', 'project__org_id', 'agent_id').distinct())
    by, server, orgs = {}, set(), {}
    for sha, org, agent in rows:
        if sha:
            by.setdefault(str(sha).lower(), set()).add((org, agent))
    if by:
        builtin, one = sentinel_broker.builtin_pk(), Project.objects.order_by().values('org_id').distinct().count() < 2
        for sha, sources in by.items():
            by_org = {org for org, _agent in sources}
            if one or len(by_org) > 1 or any(builtin is not None and agent == builtin for _org, agent in sources):
                server.add(sha)
            for org in by_org:
                orgs.setdefault(str(org), set()).add(sha)
    return {'all': sorted(server), 'orgs': {org: sorted(found) for org, found in orgs.items()}}


def hashes(now=None, project=None):
    """The sha256 values (lowercase hex) of the templates a Sentinel refused for their content in the last ``WINDOW_DAYS``, as a frozenset: those that count for
    the whole server, and with ``project`` also those the Sentinels of its own organization refused."""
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
    return frozenset([*cached['all'], *(cached['orgs'].get(str(_org_of(project)), []) if project is not None else [])])


def _org_of(project):
    """The id of the organization of ``project`` (a ``Project`` or its id), or None."""
    if not isinstance(project, int):
        return project.org_id
    from dashboard.models import Project
    return Project.objects.filter(pk=project).values_list('org_id', flat=True).first()


def refused(sha256, project=None):
    """Whether the template with ``sha256`` was refused for its content in the last ``WINDOW_DAYS``, for the whole server or for the organization of ``project``."""
    return bool(sha256) and str(sha256).lower() in hashes(project=project)


def forget():
    """Drop the cached list (tests, and after a person wants a refused template tried again at once)."""
    from django.core.cache import cache
    try:
        cache.delete(CACHE_KEY)
    except Exception:  # noqa: BLE001
        pass
