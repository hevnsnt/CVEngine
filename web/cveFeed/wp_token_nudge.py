"""The token reminder of the WordPress scan: a short notice in the status strip when WordPress sites were found and no vulnerability data token
(``api_credentials`` service of the WordPress scan, ``wpscan_scan.TOKEN_SERVICE``) is set.

Without a token the WordPress scan still finds the sites and lists their core, plugins and themes, but it cannot check them against known
vulnerabilities (``wpscan_scan.NO_TOKEN``); on a hosted license-safe install the scan does not run at all (``cveFeed.license_safe``). The reminder says
so once, gently, to the people who can fix it:

- only a person who can set the token sees it: an App Admin, or an Org Admin for the projects of the organizations they administer (the same
  people ``agentapi.services._api_key_project`` and ``admin_api.org_api_credential_set`` let save a key); never an API token or an MCP call;
- only while one of those projects has WordPress sites and neither the project nor its organization has a token;
- at most once a day per person (the first page of the day, which posts ``seen``; ``UserProfile.nudges['wordpress_token']['shown_on']``), and not at all for 30 days
  after they press "Hide for 30 days" (``dismissed_until``);
- it never blocks anything, and it is gone for good once a token is saved, which also queues the sites for a check (``wpscan_scan.queue_after_token``).

Cost: the person's profile row is already read for the page (``tenancy.mfa_nag``), and the count is kept in the cache for ``CACHE_SECONDS`` per
person, so a page normally adds no query and never writes.
"""
from datetime import timedelta

from django.core.cache import cache
from django.utils import timezone

KEY = 'wordpress_token'
DISMISS_DAYS = 30
CACHE_SECONDS = 600
GENERATION = 'cvengine:wp-token-nudge:generation'  # changed by ``forget``: every cached count is then stale
APP_SETTINGS_URL = '/cve/settings/#keys'  # Settings, API keys (App Admins)
ORG_SETTINGS_URL = '/cve/admin/'  # Administration, the organization's API keys (Org Admins)
# The Settings page itself (where the token is entered) shows no reminder about it
EXEMPT_PAGES = frozenset({'settings'})
POST_URL = '/cve/nudges/wordpress-token/'  # action=seen (the page that showed it) or action=hide (Hide for 30 days)


def text(count):
    """The reminder's sentence for ``count`` WordPress sites (``wpscan_scan.NUDGE_TEXT``)."""
    from cveFeed import wpscan_scan
    return wpscan_scan.NUDGE_TEXT[1] if count == 1 else wpscan_scan.NUDGE_TEXT[0].format(n=count)


def admin_project_ids(user):
    """The ids of the projects whose keys ``user`` may set: every project for an App Admin, else those of the organizations they administer."""
    from dashboard.models import Project
    from tenancy.roles import managed_org_ids
    if user.is_superuser:
        return set(Project.objects.values_list('id', flat=True))
    orgs = managed_org_ids(user)
    return set(Project.objects.filter(org_id__in=orgs).values_list('id', flat=True)) if orgs else set()


def projects_without_token(project_ids):
    """The ids of ``project_ids`` with no token of their own and none from their organization."""
    from django.db.models import Q

    from cveFeed import wpscan_scan
    from dashboard.models import ApiCredential, Project
    if not project_ids:
        return set()
    rows = ApiCredential.objects.filter(service=wpscan_scan.TOKEN_SERVICE).values_list('project_id', 'org_id')
    projects = {p for p, _ in rows if p}
    orgs = {o for _, o in rows if o}
    covered = set(Project.objects.filter(Q(id__in=projects) | Q(org_id__in=orgs), id__in=project_ids).values_list('id', flat=True)) if (projects or orgs) else set()
    return set(project_ids) - covered


def wordpress_sites(user):
    """How many WordPress sites the projects ``user`` may set a token for have, counting only projects with no token (one count, from
    ``wpscan_scan.status_counts_by_project``, the source of the system status line). Kept in the cache for ``CACHE_SECONDS``."""
    key = f'cvengine:wp-token-nudge:{cache.get(GENERATION) or 0}:{user.pk}'
    found = cache.get(key)
    if found is not None:
        return found
    from cveFeed import wpscan_scan
    todo = projects_without_token(admin_project_ids(user))
    found = sum(c['hosts'] for c in wpscan_scan.status_counts_by_project(sorted(todo)).values()) if todo else 0
    cache.set(key, found, CACHE_SECONDS)
    return found


def forget():
    """Drop every cached count (a token was saved or removed): the next page counts again."""
    import secrets
    cache.set(GENERATION, secrets.token_hex(4), None)


def _state(profile):
    nudges = profile.nudges if profile is not None and isinstance(profile.nudges, dict) else {}
    state = nudges.get(KEY)
    return state if isinstance(state, dict) else {}


def _save(profile, state):
    nudges = dict(profile.nudges) if isinstance(profile.nudges, dict) else {}
    nudges[KEY] = state
    profile.nudges = nudges
    profile.save(update_fields=['nudges'])


def for_request(request, is_admin, active=''):
    """The reminder's context for this page, or None when it is not shown. ``is_admin`` is ``roles.is_admin_anywhere(user)``, which the shell has
    already computed. A page never writes: the page that shows it posts ``seen`` (``seen``), so the next page of the same day shows none."""
    user = getattr(request, 'user', None)
    if not (user is not None and user.is_authenticated and is_admin) or active in EXEMPT_PAGES or getattr(request, 'api_token', None):
        return None
    profile = getattr(user, 'tenancy_profile', None)
    if profile is None:
        return None
    state = _state(profile)
    now = timezone.now()
    today = timezone.localdate().isoformat()
    if state.get('shown_on') == today or (state.get('dismissed_until') or '') > now.isoformat():
        return None
    count = wordpress_sites(user)
    if not count:
        return None
    from cveFeed import wpscan_scan
    lead = wpscan_scan.NUDGE_LEAD[1] if count == 1 else wpscan_scan.NUDGE_LEAD[0].format(n=count)
    return {'count': count, 'text': text(count), 'lead': lead, 'register_url': wpscan_scan.REGISTER_URL,
            'settings_url': APP_SETTINGS_URL if user.is_superuser else ORG_SETTINGS_URL,
            'post_url': POST_URL, 'next': request.get_full_path()}


def seen(user):
    """Record that ``user`` was shown the reminder today: no other page shows it until tomorrow."""
    profile = getattr(user, 'tenancy_profile', None)
    if profile is None:
        return False
    _save(profile, {**_state(profile), 'shown_on': timezone.localdate().isoformat()})
    return True


def dismiss(user):
    """Hide the reminder for ``user`` for ``DISMISS_DAYS`` days."""
    profile = getattr(user, 'tenancy_profile', None)
    if profile is None:
        return False
    _save(profile, {**_state(profile), 'dismissed_until': (timezone.now() + timedelta(days=DISMISS_DAYS)).isoformat()})
    return True


def token_changed(project_ids, saved):
    """A token was saved (``saved``) or removed for ``project_ids``: every cached count is dropped, and on a save each WordPress site of those
    projects that was not checked for want of a token is queued for a check at once (``wpscan_scan.queue_after_token``). Never raises: the key is
    stored whatever happens here, and the next scan checks the sites anyway. Returns how many sites were queued."""
    import logging
    forget()
    if not saved or not project_ids:
        return 0
    try:
        from cveFeed import wpscan_scan
        return wpscan_scan.queue_after_token(sorted(project_ids))
    except Exception:  # noqa: BLE001 - the token is saved; the next scan of each project checks its sites
        logging.getLogger(__name__).exception('could not queue the WordPress sites after a vulnerability data token was saved')
        return 0


def is_token_service(service):
    """Whether ``service`` (a key of ``api_credentials.SERVICES``) is the WordPress scan's token."""
    from cveFeed import wpscan_scan
    return service == wpscan_scan.TOKEN_SERVICE
