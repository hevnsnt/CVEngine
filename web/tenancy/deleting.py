"""The projects being deleted in the background (cveFeed.tenant_delete), kept in the cache so every request leaves them out without a query.

``roles.allowed_project_ids`` takes these ids out of every user's set, App Admins included (whose set is otherwise "everything"), so a project
an administrator deleted leaves every page, count and All projects view at once, while its rows are still being removed. The list is written
when a deletion starts and when it ends, and again at the start of every run of the job, so a cache that was cleared is filled again within
minutes. Until then a cleared cache shows the rows that are left and lets the sweeps queue work for them again; project reads through
``dashboard.models.LiveProjectManager`` (Sentinel scopes, pickers) leave them out either way. The sweeps skip every id here through
``cveFeed.conductor.bounty_blocked_projects``.
"""
import logging

from django.core.cache import cache

logger = logging.getLogger(__name__)

KEY = 'cvengine:deleting-projects'


def ids():
    """The ids of the projects being deleted (a frozenset; empty when there are none, or the cache cannot be read)."""
    try:
        found = cache.get(KEY)
    except Exception:  # noqa: BLE001 - a display filter: the pages still open when the cache is down
        logger.warning('could not read the projects being deleted', exc_info=True)
        return frozenset()
    return frozenset(found or ())


def refresh():
    """Read the projects being deleted from the database and keep them in the cache. Returns the ids."""
    from dashboard.models import Project
    found = sorted(Project.all_objects.filter(deleting_at__isnull=False).values_list('pk', flat=True))
    try:
        if found:
            cache.set(KEY, found, timeout=None)
        else:
            cache.delete(KEY)
    except Exception:  # noqa: BLE001
        logger.warning('could not keep the projects being deleted in the cache', exc_info=True)
    return found
