"""One read-only snapshot of the instance for the REST API and MCP: is it healthy, what is queued and running, how much memory
and disk is left, and how big the inventory is.

Anyone may read the inventory part (their own projects' targets, hosts, scans and open findings) and whether scanning is paused
or an update is running. The infrastructure part
(database and broker, queue depths, workers, schedules, memory, disk, feeds, AI budget) belongs to an App Admin: it describes the
whole server, not a project, so for anyone else it is left out and ``system_note`` says so.

Every probe runs under a deadline of its own and the whole answer under a budget (``agentapi.status_probes``), so one that fails or times out
turns into ``{"error": ...}`` and a line in ``problems`` (``<probe>: timed out after 5 s``) instead of holding the whole answer; an App Admin gets
``system.timings``, the seconds each probe took. Nothing here returns an address, credential, command line or task argument."""
import json
import logging
import os
import re
import shutil
import time
from datetime import datetime, timedelta

from django.conf import settings
from django.utils import timezone

from agentapi import status_probes
from agentapi.status_probes import Probe

logger = logging.getLogger(__name__)

QUEUES = ('discovery_queue', 'cve_feed_queue', 'validation_priority_queue', 'api_queue', 'wpscan_queue', 'testssl_queue', 'bucketscan_queue', 'vhost_queue', 'udp_queue', 'openvas_queue', 'supplier_queue', 'ctwatch_queue', 'live_cache_queue', 'screenshot_queue', 'report_queue', 'planner_queue', 'celery')
PRIORITY_SUFFIXES = ('', '\x06\x163', '\x06\x166', '\x06\x169')  # kombu's Redis priority steps share one queue name
MAX_PROJECTS = 100
DISK_LOW_PERCENT = 10
FEED_STALE_HOURS = 48
MEMORY_REPORT_STALE_SECONDS = 180
MEMORY_CRITICAL_MB, MEMORY_CRITICAL_SHARE = 150, 0.03  # a worker container with less free than this (or 3% of its memory, the larger) is a problem
CT_BACKLOG_WARN = 5000  # lookups waiting in ctwatch_queue before status says so; the reaper stops recovering orphans past broker_recovery.MAX_QUEUE_SCAN


def _iso(value):
    return value.isoformat() if value else None


def _version():
    return getattr(settings, 'CVENGINE_CURRENT_VERSION', None)


def _scanning():
    from cveFeed.models import ScanControl
    from cveFeed import scan_control
    row = ScanControl.current()
    owner = scan_control.pause_owner(row)  # the watchdog's pause for disk or memory is its own, not the update's
    return {'paused': bool(row.paused), 'paused_by_update': owner == scan_control.OWNER_UPDATE, 'paused_by': owner, 'reason': row.reason or None,
            'by': row.actor or None, 'changed_at': _iso(row.changed_at), 'last_error': row.last_error or None}


def _scanner(admin):
    """The derived "scanner offline" state (``agentapi.scanner_state``): the kinds that have no live scanner, the ones no
    scanner ever registered for, and the wording the interface shows. Read only; nothing is paused or failed by it."""
    from agentapi import scanner_state
    return scanner_state.status(admin=admin)


BUILTIN_ENROLL_GRACE = timedelta(minutes=10)  # a freshly switched-on scanner needs a beat run, the blob and its own start; longer than this is a problem


def _builtin_scanner(admin, problems):
    """The built-in scanner's own block (``agentapi.builtin_scanner.status``: enabled, enrolled, live, last_seen, agent_id, name), ``{'enabled': False}``
    while the switch is off (no query). With it on and nothing enrolled, the age is that of the one enrollment the server is holding for it (the
    unredeemed ``SentinelEnrollment``: ``ensure_builtin_scanner`` keeps at most one), the only timestamp there is; with none written yet nothing is
    claimed. An App Admin gets the problem lines; anyone else gets only whether it is enabled, enrolled and live."""
    from agentapi import builtin_scanner
    out = builtin_scanner.status()
    if not out.get('enabled'):
        return out
    now = timezone.now()
    if admin and not out.get('enrolled'):
        from agentapi.models import SentinelEnrollment
        since = SentinelEnrollment.objects.filter(builtin=True, used_at__isnull=True).order_by('created_at').values_list('created_at', flat=True).first()
        if since and now - since > BUILTIN_ENROLL_GRACE:
            problems.append(f'built-in scanner: switched on but not enrolled after {int((now - since).total_seconds() // 60)} minutes; check that '
                            'COMPOSE_PROFILES includes builtin-scanner and read the scanner container log (docker compose logs scanner)')
    elif admin and not out.get('live'):
        seen = datetime.fromisoformat(out['last_seen']) if out.get('last_seen') else None
        heard = f'last heard from {int((now - seen).total_seconds() // 60)} minutes ago' if seen else 'never heard from'
        problems.append(f'built-in scanner: enrolled but not checking in ({heard}); check the scanner container (docker compose ps scanner)')
    if admin and out.get('enrolled') and out.get('contract_state') == 'unsupported':
        problems.append(f'built-in scanner: {out["contract_note"]}; the Scanner update keeps the previous image and says why (docs/BUILTIN-SCANNER.md)')
    if not admin:  # the agent's id and name describe the server, not the caller's projects
        out = {k: out[k] for k in ('enabled', 'enrolled', 'live') if k in out}
    return out


def _update():
    from cveFeed import updater
    phase = updater.shown_phase()  # a failure whose approval is gone is the last attempt, not a retry that is pending
    return {'phase': phase.get('phase'), 'detail': phase.get('detail') or None,
            'scans_running': phase.get('scans_running'), 'changed_at': phase.get('changed_at'), 'last_attempt': phase.get('last_attempt')}


STATUS_CACHE_SECONDS = 60  # CVENGINE_STATUS_CACHE_SECONDS: a project's counts are reused this long (0 turns the cache off)


def _cache_seconds():
    try:
        return max(0, int(os.environ.get('CVENGINE_STATUS_CACHE_SECONDS', STATUS_CACHE_SECONDS)))
    except ValueError:
        return STATUS_CACHE_SECONDS


def _shared_inputs(project_ids):
    """What every project's row needs that has the same shape for all of them, read once for all projects as grouped reads: the host and exposed-host counts
    (one read of the instance's hosts, ``cveFeed.inventory_counts``), the web hosts, the finding counts, the targets, the scans running, queued and stalled, the WordPress,
    subdirectory and screenshot counts. ``None`` when it cannot be read: each row then counts for itself (``_project_row`` without ``shared``)."""
    from django.db.models import Count

    from cveFeed import counts, inventory_counts, stats_history, subdir_apps, web_shot, wpscan_scan
    from targetApp.models import Domain
    try:
        ids = list(project_ids)
        current = inventory_counts.current_rows()  # the current inventory, worked out once and used by the host counts and the CVE match counts
        names = {}  # (project id, name) -> the host key of the Hosts page's fold, from the host counts' own collapse
        shared = {**stats_history.shared_host_counts(current, names_out=names), 'web_hosts': web_shot.web_hosts_by_project(),
                  'findings': stats_history.shared_finding_counts(ids, [row[0] for row in current])}
        # the distinct issues of the open findings: the CVE matches grouped as the Findings list groups them, the hosts read from the same collapse
        shared['issues'] = stats_history.match_issue_counts(ids, [row[0] for row in current],
                                                            site_of=lambda project_id, name: names.get((project_id, name)))
        shared['targets'] = {row['project_id']: row['n'] for row in Domain.objects.filter(project_id__in=ids).values('project_id').annotate(n=Count('id')).order_by()}
        window = counts.running_window()
        for name, scans in (('running', counts.running_scans(window=window)), ('queued', counts.queued_scans()), ('stalled', counts.stalled_scans())):
            shared['scans_' + name] = {row['domain__project_id']: row['n'] for row in scans.filter(domain__project_id__in=ids).values('domain__project_id').annotate(n=Count('id')).order_by()}
        shared['wordpress'] = wpscan_scan.status_counts_by_project(ids)
        shared['web_discovery'] = subdir_apps.status_counts_by_project(ids)
        try:
            shared['screenshots'] = web_shot.status_counts_by_project(ids, shared['web_hosts'])
        except Exception as exc:  # noqa: BLE001 - counts only: a row is shown without them rather than not at all
            shared['screenshots'] = {pid: {'error': type(exc).__name__} for pid in ids}
        return shared
    except Exception:  # noqa: BLE001
        logger.info('status: the shared counts could not be read, each project counts for itself', exc_info=True)
        return None


def _scoped_shared_inputs(project_ids):
    """``_shared_inputs`` of these projects, read under a tenancy scope of exactly them (``tenancy.scope``), so the reads that are instance wide when
    nothing scopes them (``inventory_counts.current_rows``: every finished scan, every target and every current host; the web hosts of every project) read
    these projects' rows only. A project's numbers are its own rows' in either case: the rows are shared by every caller who may see the project, whatever
    scope counted them. The scope is narrowed, never widened: ``project_ids`` are among the projects the caller may see."""
    from tenancy import scope
    ids = set(project_ids)
    current = scope.current_allowed()
    tokens = scope.set_scope(ids if current is None else ids & set(current), scope.current_user())
    try:
        return _shared_inputs(sorted(ids))
    finally:
        scope.reset_scope(tokens)


def _uncached_ids(projects, seconds):
    """The ids of ``projects`` (the first is the one being counted) whose row is not in the cache: those the shared numbers are read for. A row that a
    renewal would keep is counted with them too (one more project in the grouped reads, never a missing one)."""
    from django.core.cache import cache
    ids = {projects[0].id}
    for project in projects[1:]:
        try:
            held = cache.get(_row_keys(project)[0]) if seconds else None
        except Exception:  # noqa: BLE001 - a cache outage only means counting it
            held = None
        if held is None:
            ids.add(project.id)
    return ids


def _project_row(project, shared=None):
    from cveFeed import counts, subdir_apps, wpscan_scan
    from cveFeed.stats_history import compute_snapshot
    from startScan.models import ScanHistory
    from targetApp.models import Domain
    snap = compute_snapshot(project, with_fixed=False, shared=shared)  # the live counts only; never stored
    open_total = sum(snap['open_findings'].values())
    if shared is not None and 'issues' in shared:
        matched, issues = shared['issues'].get(project.id, (0, 0))
        open_issues = open_total - matched + issues  # counts.distinct_issues, from the shared grouped read
    else:
        from cveFeed.stats_history import open_issues as issues_of
        open_issues = issues_of(project, open_total)
    if shared is not None and 'scans_running' in shared:
        pid = project.id
        targets = shared['targets'].get(pid, 0)
        scans = {'running': shared['scans_running'].get(pid, 0), 'queued': shared['scans_queued'].get(pid, 0), 'stalled': shared['scans_stalled'].get(pid, 0)}
        wordpress, web_discovery, screenshots = shared['wordpress'][pid], shared['web_discovery'][pid], shared['screenshots'][pid]
    else:
        scan_rows = ScanHistory.objects.filter(domain__project=project)
        targets = Domain.objects.filter(project=project).count()
        scans = {'running': counts.running_scans(scan_rows).count(), 'queued': counts.queued_scans(scan_rows).count(), 'stalled': counts.stalled_scans(scan_rows).count()}
        wordpress, web_discovery, screenshots = wpscan_scan.status_counts([project.id]), subdir_apps.status_counts([project.id]), _screenshots_of(project, shared)
    return {
        'slug': project.slug, 'name': project.name,
        'targets': targets,
        'hosts': snap['hosts'], 'exposed_hosts': snap['exposed_hosts'],
        'scans': scans,
        'open_findings': snap['open_findings'], 'open_findings_total': open_total,
        # the same open findings as distinct issues: version-only CVE matches on one product and version of a host are one fix (cveFeed.counts.match_issues)
        'open_issues': open_issues,
        'cve_matches': snap['cve_matches'],
        # WordPress hosts: how many, how many the WordPress scan has covered, and why the rest were not (blocked by an edge, failed, waiting)
        'wordpress': wordpress,
        # other sites on shared addresses and applications under subdirectories (the slow vhost_queue sweeps)
        'web_discovery': web_discovery,
        # web screenshots (cveFeed.web_shot): hosts with a picture of how many have a web page, what waits, what failed, and the last capture error
        'screenshots': screenshots,
    }


def _screenshots_of(project, shared=None):
    from cveFeed import web_shot
    try:
        return web_shot.status_counts([project.id], web_hosts=None if shared is None else shared['web_hosts'].get(project.id, 0))
    except Exception as exc:  # noqa: BLE001 - counts only: the row is shown without them rather than not at all
        return {'error': type(exc).__name__}


def _screenshots(problems, notes):
    """The web screenshots: switched on, what waits (cveFeed.web_shot) and what the last scanner result said of the browser sandbox on the Sentinel that
    took the pictures. This server runs no browser. A sandbox that did not engage is a problem worth seeing: that scanner takes no picture."""
    from cveFeed import web_shot
    from cveFeed.models import HostScreenshot
    sandbox = web_shot.sandbox_status()
    out = {'enabled': web_shot.enabled(), 'queued': HostScreenshot.objects.filter(outcome='queued').count(), 'sandbox': sandbox}
    reason = web_shot.unavailable_reason()
    if web_shot.enabled() and sandbox['state'] == 'failed':
        problems.append(f"screenshots: {sandbox['reason']}")  # a scanner whose browser could not be sandboxed opened no page
    elif reason:
        notes.append(f'screenshots: {reason}')
    return out


INVENTORY_SECONDS = 6  # the inventory's own deadline inside the status budget; a cold project row is worked out in the background past it
INVENTORY_MARGIN = 1.0  # the inventory stops starting rows this long before its deadline, so it answers with what it has
LAST_ROW_SECONDS = 24 * 3600  # the last row worked out per project is kept this long, to be shown (marked stale) while a new one is being counted
WARM_LOCK = 'sysstatus:warming'
WARM_MAX_SECONDS = 600  # the task's own time limit, and how long the lock holds if it dies


def _row_keys(project):
    return f'sysstatus:project:{project.id}', f'sysstatus:project:last:{project.id}'


# A counted row that has expired is renewed, not counted again, when nothing it reads has been written since it was counted. What it reads is the tables of
# ``row_fingerprint_tables`` (PostgreSQL's own insert/update/delete counters, ``snapshot_cache.table_fingerprint``: one cheap read, no scan) and the browser sandbox's
# last result (kept in the cache, not a table) and the switches a row shows. A renewal gives the same row another ``CVENGINE_STATUS_CACHE_SECONDS`` and never moves when it was counted
# (``computed_at``): after ``ROW_RENEWAL_SECONDS`` the row is counted again whatever the counters say, . The only numbers that come from the clock are the scans (a scan marked running
# for longer than the running window moves to ``stalled`` with no write): a row with any running, queued or stalled scan is never renewed, so those are never older than
# ``CVENGINE_STATUS_CACHE_SECONDS`` (a row with none cannot change that way). Without the counters (``track_counts`` off, not PostgreSQL) a row is
# counted each time it expires, as before. ``tests/test_status_row_renewal.py`` fails when the counts read a table that is not listed.
ROW_RENEWAL_SECONDS = 300


def row_fingerprint_tables():
    """The database tables the project rows (``_shared_inputs`` and ``_project_row``) are counted from."""
    from cveFeed.models import CVEEntry, CVEMatch, HostScreenshot, HostState, HygieneFinding, ProbeObservation, Triage, TunableSettings
    from dashboard.models import Project, SystemTimings
    from startScan.models import IpAddress, Port, ScanHistory, Subdomain, Vulnerability, VulnerabilityTags
    from targetApp.models import Domain
    # HostState: an archived host is not counted (cveFeed.counts.archived_host_q); a scanner finding's tags: one the false-positive screen could not
    # check is in the review queue and not counted (cveFeed.counts.held_q)
    models = (CVEEntry, CVEMatch, Domain, HostScreenshot, HostState, HygieneFinding, IpAddress, IpAddress.ports.through, Port, ProbeObservation, Project, ScanHistory,
              Subdomain, Subdomain.ip_addresses.through, SystemTimings, Triage, TunableSettings, Vulnerability, VulnerabilityTags, Vulnerability.tags.through)
    return sorted({m._meta.db_table for m in models})


def _row_fingerprint():
    """What the rows are counted from, as one string that changes when any of it does, or None when it cannot be read (never "unchanged")."""
    from cveFeed import snapshot_cache, subdir_apps, vhost_scan, web_shot
    fp = snapshot_cache.table_fingerprint(*row_fingerprint_tables())
    if fp is None:
        return None
    # not tables: the browser sandbox's last result (kept in the cache) and the three switches a row shows (read from the environment, which a restart can change
    # while a row the earlier process counted is still held)
    return fp + '|' + json.dumps([web_shot.sandbox_state(), web_shot.enabled(), vhost_scan.enabled(), subdir_apps.enabled()], sort_keys=True, default=str)


def _fingerprint_key(project):
    return f'sysstatus:project:fp:{project.id}'


def _renewed_row(project, now_fp, seconds):
    """The last counted row of ``project`` stored again for ``seconds`` when its inputs are those it was counted from (and it was counted less than
    ``ROW_RENEWAL_SECONDS`` ago), else None. ``now_fp`` returns the inputs' fingerprint (read once per call by the caller)."""
    from django.core.cache import cache
    try:
        held = cache.get(_fingerprint_key(project))
        last = cache.get(_row_keys(project)[1])
        if not (seconds and isinstance(held, dict) and held.get('fp') is not None and isinstance(last, dict)):
            return None
        if any((last.get('scans') or {}).get(k) for k in ('running', 'queued', 'stalled')):
            return None  # a scan marked running passes the running window with no write: such a row is counted each time it expires
        if time.time() - held['computed_at'] >= ROW_RENEWAL_SECONDS or now_fp() != held['fp']:
            return None
        cache.set(_row_keys(project)[0], last, seconds)
        return last
    except Exception:  # noqa: BLE001 - a cache or counters that do not answer only mean counting it
        return None


def _keep_row(project, row, seconds, fp):
    """Store a row just counted (``fp``: the inputs' fingerprint read before the count started, so a write during it makes the next look find a change)."""
    from django.core.cache import cache
    key, last_key = _row_keys(project)
    cache.set(last_key, row, LAST_ROW_SECONDS)
    if seconds:
        cache.set(key, row, seconds)
        cache.set(_fingerprint_key(project), {'fp': fp, 'computed_at': time.time()}, LAST_ROW_SECONDS)


def _projects_partial(ctx, deadline=None):
    """``(rows, waiting)``: one row per project the caller may see, and the slugs of the projects whose row is not counted yet. A row costs several
    whole-project counts and agents poll this, so a row is kept for ``CVENGINE_STATUS_CACHE_SECONDS`` (60) per project: the counts may be up to that
    old. The row is the project's, the same for everyone who may see it (which projects are listed is still decided per caller), so every caller shares
    one. Cold, after a restart or a cache that is off, a row is counted here only while ``deadline`` (a ``time.monotonic`` time) has not passed and each
    of its statements may take only the time that is left; a project that does not fit gets its last known row (``stale: True``) or none, and is
    counted by the ``status_warm_rows`` Celery task (``_warm_rows``) so the next call finds it cached, instead of fifteen rows in
    a row inside one request."""
    from django.core.cache import cache
    from django.db import connection, transaction

    from agentapi.services import _allowed_ids
    from dashboard.models import Project

    outer_atomic = connection.in_atomic_block  # a SET LOCAL inside a caller's transaction would outlive the count, so none is set there
    seconds, rows, waiting, shared, shared_ids = _cache_seconds(), [], [], False, set()
    projects = list(Project.objects.filter(id__in=list(_allowed_ids(ctx.user))).order_by('name')[:MAX_PROJECTS])
    fingerprint = []  # read at most once per call, and before the first count of it

    def now_fp():
        if not fingerprint:
            fingerprint.append(_row_fingerprint())
        return fingerprint[0]
    for index, project in enumerate(projects):
        key, last_key = _row_keys(project)
        row = None
        if seconds:
            try:
                row = cache.get(key)
            except Exception:  # noqa: BLE001 - a cache outage only means computing it
                row = None
            if row is None:
                row = _renewed_row(project, now_fp, seconds)
        if row is None:
            left = None if deadline is None else deadline - time.monotonic()
            if left is not None and left <= 0:
                waiting.append(project)
                continue
            try:
                # The count runs in a transaction (a savepoint inside a caller's) of its own: a count the time left cuts off rolls back only
                # itself, so the statements after it still run, and the time limit is SET LOCAL, so it ends with the count instead of staying on
                # the connection for every later statement of this request and of the next requests a kept connection serves.
                with transaction.atomic():
                    if left is not None and not outer_atomic:
                        _bound_transaction(left)
                    before = now_fp() if seconds else None  # the inputs as they are before this count starts
                    if shared is False:  # the first project that is not cached: the numbers the projects share are read once, for every one still to count
                        shared_ids = _uncached_ids(projects[index:], seconds)
                        shared = _scoped_shared_inputs(shared_ids)
                    row = _project_row(project, shared if project.id in shared_ids else None)
            except Exception:  # noqa: BLE001 - a row that does not fit the time left is counted in the background, the rest still answer
                if deadline is None:
                    raise
                logger.info('status: the counts of project %s did not finish in time', project.slug, exc_info=True)
                waiting.append(project)
                continue
            try:
                _keep_row(project, row, seconds, before)
            except Exception:  # noqa: BLE001
                pass
        rows.append(row)
    for project in waiting:
        try:
            last = cache.get(_row_keys(project)[1])
        except Exception:  # noqa: BLE001
            last = None
        if isinstance(last, dict):
            rows.append({**last, 'stale': True})
    if waiting:
        _warm_rows([p.id for p in waiting])
    return rows, [p.slug for p in waiting]


def _bound_transaction(limit):
    """No statement or lock wait longer than ``limit`` seconds until the current transaction ends (``SET LOCAL``, never the session)."""
    from django.db import connection
    if connection.vendor != 'postgresql':
        return
    ms = max(200, int(limit * 1000))
    with connection.cursor() as cursor:
        cursor.execute('SET LOCAL statement_timeout = %s', [ms])
        cursor.execute('SET LOCAL lock_timeout = %s', [ms])


def _projects(ctx):
    """The rows of ``_projects_partial`` without a deadline: every project is counted here."""
    return _projects_partial(ctx)[0]


WARM_STATEMENT_MS = 30000  # no statement of the warm-up runs longer than this (the thread it replaced had the same limit)
WARM_DISPATCH_TIMEOUT = 1  # seconds each step of handing the task to the broker may take (connect, each reply): about three steps, so the status waits about three seconds at most


def _warm_lock_client():
    from cvengine import resources
    return resources.redis_client()


def _short_transaction(fn):
    """``fn()`` in a transaction of its own with a 30 second ``SET LOCAL statement_timeout``: it is open for one unit of work at most and its timeout ends it."""
    from django.db import connection, transaction
    with transaction.atomic():
        if connection.vendor == 'postgresql':
            with connection.cursor() as cursor:
                cursor.execute('SET LOCAL statement_timeout = %s', [WARM_STATEMENT_MS])
        return fn()


def warm_project_rows(project_ids, token=None):
    """Count the rows of these projects and keep them, so the next status call finds them cached. Runs as the ``status_warm_rows`` Celery task
    (``cveFeed.tasks``), never in the web process or in the status call. No transaction is held across the task: the shared counts and each project's row run in
    a transaction of their own (``_short_transaction``, a 30 second statement timeout each). A row that fails (a statement cancelled by its timeout) is logged
    by name and the others are still kept; if the shared counts fail, each row counts for itself (slower, but a row that counts alone does not depend on
    them) instead of stopping, so a server on which the shared read does not fit in 30 s still warms. The single-flight lock (``token``) is released only if
    this run still holds it."""

    from dashboard.models import Project
    from cvengine import resources
    seconds = _cache_seconds()
    try:
        before = _row_fingerprint() if seconds else None  # the inputs as they are before the counts start
        try:
            shared = _short_transaction(lambda: _scoped_shared_inputs(project_ids))
        except Exception:  # noqa: BLE001
            logger.warning('status: the shared counts could not be read in the warm-up; each project counts for itself', exc_info=True)
            shared = None
        for project in list(Project.objects.filter(id__in=project_ids).order_by('name')):
            try:
                row = _short_transaction(lambda: _project_row(project, shared))
            except Exception:  # noqa: BLE001 - one row failing keeps the others
                logger.warning('status: the warm-up could not count project %s', project.slug, exc_info=True)
                continue
            _keep_row(project, row, seconds, before)
    finally:
        try:
            client = _warm_lock_client()
            if client is not None and token:
                resources.claim_release(client, WARM_LOCK, token)
        except Exception:  # noqa: BLE001 - the lock expires by itself
            pass


def _warm_rows(project_ids):
    """Hand the projects that did not fit the status's time to the ``status_warm_rows`` task, one run at a time (a Redis lock the run releases only while it
    still holds it); not inside a transaction, where a task could not see the rows either. It was a background thread of the calling process, which in a
    Celery lane is a greenlet that held the lane for minutes and in a web worker took the interpreter's lock from requests. The broker gets
    ``WARM_DISPATCH_TIMEOUT`` seconds to take the message (no retries), so a broker that does not answer costs the status that much at most and the message is
    simply not sent: the next call asks again."""
    import uuid

    from django.db import connection
    if connection.in_atomic_block:
        return
    client, token = None, uuid.uuid4().hex
    try:
        client = _warm_lock_client()
        if client is not None and not client.set(WARM_LOCK, token, nx=True, ex=WARM_MAX_SECONDS + 60):
            return
        from cveFeed.tasks import status_warm_rows
        from cvengine.celery import app
        options = {'socket_timeout': WARM_DISPATCH_TIMEOUT, 'socket_connect_timeout': WARM_DISPATCH_TIMEOUT}
        with app.connection_for_write(transport_options=options, connect_timeout=WARM_DISPATCH_TIMEOUT) as broker:
            status_warm_rows.apply_async(args=[list(project_ids), token], queue='cve_feed_queue', expires=WARM_MAX_SECONDS, connection=broker, retry=False)
    except Exception:  # noqa: BLE001 - the next call asks again
        logger.info('status: could not queue the counting of the projects', exc_info=True)
        try:
            if client is not None:
                from cvengine import resources
                resources.claim_release(client, WARM_LOCK, token)
        except Exception:  # noqa: BLE001
            pass


def _inventory(ctx, problems):
    """``{'rows': [...], 'pending': n}``: the projects' rows within the inventory's deadline, and how many projects are still being counted (a line
    for ``problems`` says so)."""
    rows, waiting = _projects_partial(ctx, time.monotonic() + INVENTORY_SECONDS - INVENTORY_MARGIN)
    if waiting:
        total = len(rows) - sum(1 for r in rows if r.get('stale')) + len(waiting)  # the stale rows stand for projects that are in ``waiting``
        problems.append(f'inventory: {len(waiting)} of {total} project(s) could not be counted '
                        f'within {INVENTORY_SECONDS} s (a cold start or a slow database); they are being counted in the background and show their last counts '
                        '(stale) or none until then, so ask again in a minute')
    return {'rows': rows, 'pending': len(waiting)}


def _totals(rows):
    total = {'projects': len(rows), 'targets': 0, 'hosts': 0, 'exposed_hosts': 0, 'open_findings': 0, 'open_issues': 0,
             'scans_running': 0, 'scans_queued': 0, 'scans_stalled': 0}
    for row in rows:
        if total['open_issues'] is not None:  # a row counted before the figure existed has none: the total then says nothing rather than a wrong sum
            total['open_issues'] = None if row.get('open_issues') is None else total['open_issues'] + row['open_issues']
        total['targets'] += row['targets']
        total['hosts'] += row['hosts']
        total['exposed_hosts'] += row['exposed_hosts']
        total['open_findings'] += row['open_findings_total']
        total['scans_running'] += row['scans']['running']
        total['scans_queued'] += row['scans']['queued']
        total['scans_stalled'] += row['scans']['stalled']
    return total


# --- infrastructure (App Admin only) -------------------------------------------------------------

def _database():
    from django.db import connection
    started = time.monotonic()
    with connection.cursor() as cursor:
        cursor.execute('SELECT 1')
        cursor.fetchone()
    return {'ok': True, 'latency_ms': int((time.monotonic() - started) * 1000)}


def _broker_client():
    """The Redis client of the broker, with socket timeouts (``resources.redis_client``: 2 s to connect, 3 s a read, one client per URL). The client of
    Celery's own connection has none, and each call of it opened a connection that nothing closed; it is only the fallback for a broker that is not Redis."""
    from cvengine import resources
    client = resources.redis_client()
    if client is not None:
        return client
    from cvengine.celery import app
    return app.connection_for_read().default_channel.client


def _broker():
    started = time.monotonic()
    client = _broker_client()
    client.ping()
    return {'ok': True, 'latency_ms': int((time.monotonic() - started) * 1000)}


def _queues():
    """Messages waiting in each Celery queue, plus those a worker has taken but not yet acknowledged."""
    client = _broker_client()
    pipe = client.pipeline(transaction=False)  # 17 queues x 4 priority steps and the unacked count: 69 reads in ONE round trip (it was 69 round trips in a row)
    for name in QUEUES:
        for suffix in PRIORITY_SUFFIXES:
            pipe.llen(name + suffix)
    pipe.hlen('unacked')
    lengths = pipe.execute()
    step = len(PRIORITY_SUFFIXES)
    waiting = {name: sum(lengths[i * step:(i + 1) * step]) for i, name in enumerate(QUEUES)}
    from cveFeed import ct_queue
    from cveFeed.broker_recovery import MAX_QUEUE_SCAN
    ct = waiting.get('ctwatch_queue', 0)
    try:  # the cap the sweep itself works to: it is never below one sweep's batch
        from dashboard.models import SystemTimings
        batch = max(1, SystemTimings.current().ct_watch_minutes * 60 // 3)
    except Exception:  # noqa: BLE001
        batch = 0
    return {'waiting': waiting, 'waiting_total': sum(waiting.values()), 'unacknowledged': lengths[-1],
            'ct_backlog': {'waiting': ct, 'cap': ct_queue.backlog_max(batch), 'warn_at': CT_BACKLOG_WARN, 'scan_limit': MAX_QUEUE_SCAN}}


def _ct_backlog_problem(queues):
    """A line for ``problems`` when the certificate lookups wait in a line long enough to threaten the reaper, else None."""
    info = queues.get('ct_backlog') if isinstance(queues, dict) else None
    if not isinstance(info, dict) or info.get('waiting', 0) <= info.get('warn_at', CT_BACKLOG_WARN):
        return None
    waiting, limit = info['waiting'], info['scan_limit']
    if waiting > limit:
        tail = f"above {limit}: the reaper's orphan recovery (redispatch of queued scans, expiry of orphaned running scans) has stopped"
    elif waiting >= limit * 0.75:
        tail = f"close to {limit}, above which the reaper's orphan recovery stops"
    else:
        tail = f"it would stop the reaper's orphan recovery above {limit}"
    return (f"queues: {waiting} certificate lookups are waiting in ctwatch_queue (cap {info['cap']}); {tail}. "
            'The sweep adds no more while it is at the cap; the queue can be purged, the sweep re-derives the work from the ledger.')


def _workers_and_jobs(user):
    from cveFeed import admin_api
    return admin_api.scheduler_health(None, user)  # the App Admin check there is the one system_status already made


def schedule_label(name):
    """A schedule's name as words: the product prefix and the dashes dropped (``cvengine-cve-sync`` reads ``cve sync``)."""
    text = re.sub(r'^cvengine[-_]', '', str(name or ''))
    return re.sub(r'[-_]+', ' ', text).strip() or str(name)


OVERDUE_NAMED = 3  # the overdue schedules a status line names; the rest are counted


def overdue_schedules_text(names):
    """One short line for the overdue schedules: how many, the first few by name, and how many more."""
    names = list(names or [])
    shown = [schedule_label(n) for n in names[:OVERDUE_NAMED]]
    more = len(names) - len(shown)
    listed = ', '.join(shown) + (f' and {more} more' if more > 0 else '')
    return f"schedules: {len(names)} scheduled job{'s are' if len(names) != 1 else ' is'} overdue ({listed})"


def _schedules(health):
    past_due = [s['name'] for s in health.get('schedules', []) if s.get('next_due_state') == 'past_due_unconfirmed']
    return {'enabled': len(health.get('schedules', [])), 'past_due': past_due,
            'note': health.get('scheduler_note')}


def _critical_mb(total_mb):
    """The free memory below which a worker container is a problem: what the removed memory gate called its critical level."""
    return int(max(MEMORY_CRITICAL_MB, total_mb * MEMORY_CRITICAL_SHARE)) if total_mb else None


def _memory():
    from cvengine import resources
    snap = resources.cluster_snapshot()
    containers = []
    for c in snap.get('containers', []):
        mem = c.get('memory') or {}
        containers.append({
            'host': c.get('host'), 'total_mb': mem.get('total_mb'), 'used_mb': mem.get('used_mb'),
            'available_mb': mem.get('available_mb'), 'limit_mb': mem.get('limit_mb'), 'report_age_seconds': c.get('age_seconds'),
        })
    from cvengine import lane_memory
    return {'store': snap.get('store'), 'containers': containers, 'lanes': lane_memory.report()}


def _disk():
    import os
    path = settings.CVENGINE_RESULTS if os.path.isdir(settings.CVENGINE_RESULTS) else settings.CVENGINE_HOME
    usage = shutil.disk_usage(path)
    mb = 1 << 20
    return {'path': 'scan results' if path == settings.CVENGINE_RESULTS else 'application', 'total_mb': usage.total // mb,
            'used_mb': usage.used // mb, 'free_mb': usage.free // mb,
            'free_percent': round(usage.free * 100 / usage.total, 1) if usage.total else None}


def _certificate():
    """The web interface certificate: ``known``, ``not_after``, ``days_left``, ``state`` (``ok``, ``expiring`` under 30 days, ``expired``,
    ``unknown``), when it was last checked and renewed, the last renewal error and a ``problem`` sentence. Reported by the host's renewal
    check (scripts/renew-certs.sh); ``known`` is False where nothing reports (the bundled certificate authority is not used)."""
    from cveFeed import updater
    return updater.certificate()


def _feeds():
    """The CVE feeds: when each last ran and succeeded, the coverage watermark, each threat-intelligence source (cveFeed.feed_health). Only
    small reads: the detection-guidance progress (a pass over the whole catalog, which ran past the probe's 5 s) is what the authoring task
    last cached, None before its first run."""
    from django.core.cache import cache
    from django_celery_beat.models import PeriodicTask

    from cveFeed import feed_health
    from cveFeed.models import CVEEntry
    last = PeriodicTask.objects.filter(task='sync_cve_now_feed').values_list('last_run_at', flat=True).first()
    newest = CVEEntry.objects.order_by('-published_at').values_list('published_at', flat=True).first()
    guidance = cache.get('cvengine:cve-guidance-progress')
    try:
        health = feed_health.status()
    except Exception as exc:  # noqa: BLE001 - status must not fail on a counting problem
        health = {'feeds': None, 'intel': None, 'watermark': None, 'problems': [f'feeds: health not read ({type(exc).__name__})']}
    cve_entries = guidance['cves'] if guidance else CVEEntry.objects.count()
    return {'cve_entries': cve_entries, 'newest_cve_published': _iso(newest), 'last_feed_dispatch': _iso(last),
            'cve_feed_watermark': health['watermark'], 'cve_guidance': guidance, 'health': health['feeds'], 'intel_sources': health['intel'],
            'problems': health['problems'], 'notes': health.get('notes') or []}


def _os_detection():
    """Whether the operating system guesses nmap makes from this server can be believed, why not, and what to do about it (cveFeed.os_detection)."""
    from cveFeed import os_detection
    return os_detection.status()


def _ai(problems=None):
    from cveFeed import ai_jobs, autotune, tunables
    from cveFeed.models import ValidationBudget
    from dashboard.models import AIProviderSettings
    cfg = AIProviderSettings.objects.first()
    today = {row.scope: row.reserved for row in ValidationBudget.objects.filter(day=timezone.localdate())}
    return {'provider_enabled': bool(cfg and cfg.enabled), 'provider': cfg.provider if cfg and cfg.enabled else None,
            'validation_attempts_today': today,
            'autotune_advisor_today': {'used': autotune.advisor_calls_today(), 'cap': tunables.value('autotune_ai_max_per_day'),
                                       'since': 'UTC midnight'},
            'jobs': _ai_jobs(problems, ai_jobs), 'last_finding_review_at': _last_finding_review()}


def _last_finding_review():
    """When the finding reviewer last wrote a review (its own rows, refusals included; a host review's verdicts are not its work): a date
    that stops moving while reviews are on and due means the reviews are not getting their turn."""
    from cveFeed.models import FindingReview
    return _iso(FindingReview.objects.filter(host_review__isnull=True).order_by('-created_at').values_list('created_at', flat=True).first())


def _ai_jobs(problems, ai_jobs):
    """The pipeline's AI jobs, which the AI reviewer container answers (docs/AI-REVIEWER.md): a problem when they wait for it."""
    state = ai_jobs.waiting()
    if state['waiting_for_reviewer'] and problems is not None:
        problems.append('ai: ' + ai_jobs.waiting_message(state))
    return state


def _autotune():
    """Auto-tuning (cveFeed.autotune): the mode, the last run and what it did, why each setting was not raised, and the last decisions."""
    from cveFeed import autotune
    full = autotune.status()
    last = full.get('last_run') or {}
    not_raised = {key: info.get('why_not_raised') for key, info in (last.get('settings') or {}).items() if info.get('why_not_raised')}
    return {'mode': full['mode'], 'effective_mode': full['effective_mode'], 'killed': full['killed'],
            'advisor': {k: full['advisor'].get(k) for k in ('enabled', 'provider', 'used_today', 'cap', 'last_error')},
            'last_run_at': last.get('at'), 'held': last.get('held'), 'changes_last_run': last.get('changes') or [],
            'sized_for': last.get('sized_for'), 'targets': {key: info.get('target') for key, info in (last.get('settings') or {}).items() if info.get('target') is not None},
            'why_not_raised': not_raised, 'pinned': [p['setting'] for p in full['pinned']], 'discovery_pin': full.get('discovery_pin'),
            'last_decisions': [{k: d[k] for k in ('at', 'setting', 'old_value', 'new_value', 'source', 'action', 'applied', 'reason')}
                               for d in full['recent_decisions'][:5]]}


def _ai_pipeline(notes):
    """The AI pipeline and CVE loop health (``cveFeed.pipeline_health``, cached two minutes): per AI kind the jobs waiting, the oldest, the answers
    and the provider rate limits, the Sentinel kinds paused after refusals, each stage's backlog and the KEV times to the first record, match and
    check. Each condition that raises a notice is also a note here."""
    from cveFeed import pipeline_health
    value = pipeline_health.summary()
    notes.extend(f'ai pipeline: {line}' for line in pipeline_health.notes(value))
    return value


def _tools():
    """What the nuclei templates the Sentinels run are: this server keeps no copy of them and runs no scan tool. The release and size of the template
    index of the Sentinel library this server installed (``cvengine_scanner.template_index``), which is the release the Sentinel image pins; what a
    Sentinel runs is in its own ``info.tool_versions`` (the Sentinels page)."""
    try:
        from cvengine_scanner import template_index
        index = template_index.load()
    except ImportError:
        index = {'nuclei_templates': '', 'templates': {}}
    return {'nuclei_templates': {'release': index['nuclei_templates'] or None, 'templates': len(index['templates']),
                                 'source': 'the template index of the Sentinel library'}}


def _template_problem(templates):
    """The status line when the installed Sentinel library has no template index (no nuclei work can be planned without it), or ''."""
    return '' if templates.get('templates') else 'nuclei templates: the installed Sentinel library has no template index'


def _runzero(problems):
    """Each project that has a runZero token: when it last synced and how it went. A failing sync is a problem worth seeing here."""
    from cveFeed import runzero_sync
    from dashboard.models import Project
    rows = []
    for project in Project.objects.filter(pk__in=runzero_sync.configured_project_ids()).order_by('slug')[:MAX_PROJECTS]:
        s = runzero_sync.status(project)
        rows.append({'project': project.slug, 'state': s['state'], 'last_sync_at': s['last_sync_at'], 'last_error': s['last_error'],
                     'import_enabled': s['import_enabled'], 'assets': (s['counts'] or {}).get('assets')})
        if s['state'] == 'error':
            problems.append(f"runZero: the sync of {project.slug} is failing: {s['last_error']}")
    return {'interval_hours': runzero_sync.interval_hours(), 'projects': rows}


def _udp_scan(problems):
    """The background UDP sweep: on or off, whether the worker can run it (a worker without raw sockets says so), and what it holds."""
    from cveFeed import udp_scan
    return udp_scan.status(problems)


def _live_cache(notes):
    """The Live screen's snapshot cache (``cveFeed.snapshot_cache``, ``cveFeed.live_refresh``): whether the refresher is on and running, how many
    scopes are hot, and how this hour's and the last hour's polls were answered (served from the cache fresh or stale, computed by the request,
    waited for another request's answer; ``refreshed`` is the refresher's own work). A poll should almost never be a ``miss`` while the
    refresher runs."""
    from cveFeed import snapshot_cache
    from cvengine import livecache_config
    enabled, interval = livecache_config.refresh_enabled(), livecache_config.refresh_seconds()
    last = snapshot_cache.last_beat()
    out = {'refresher': 'off' if not enabled else ('running' if snapshot_cache.refresher_alive() else 'silent'),
           'interval_seconds': interval, 'hot_seconds': livecache_config.hot_seconds(),
           'auth_cache_seconds': livecache_config.auth_cache_seconds(),
           'hot_scopes': len(snapshot_cache.hot_recipes()),
           'last_run': None if not last else {'seconds_ago': round(snapshot_cache._clock() - last['at'], 1),
                                              **{k: last[k] for k in ('state', 'hot', 'refreshed', 'errors', 'seconds', 'overran', 'skipped') if k in last}},
           'polls': snapshot_cache.metrics()}
    if enabled and out['refresher'] == 'silent' and out['hot_scopes']:  # people are on the Live screen and nothing keeps it warm
        notes.append('the live cache refresher has not run lately (is celery beat running, and does the classic worker consume live_cache_queue?): the Live screen computes '
                     'its numbers on request until it does')
    return out


SENTINEL_RECENT_ERRORS = 10
SENTINEL_ERROR_RATE_PROBLEM = 0.5  # failed/expired share of the last day's finished tasks that counts as a problem, once there are enough to judge


def _sentinels(problems):
    """Registered Sentinels (scan-stage agents, ``Agent`` ``kind='scanner'``) and the scan-stage work they have taken off
    the queue: counts by registration status, how many are live (heartbeating within the agent live window), queue
    depth, the last day's completed/failed/expired ``SentinelTask``s, and a short sample of the most recent errors, so
    an admin (or an agent with only MCP access) can see Sentinel health and throughput without a separate query per
    Sentinel. A high failure/expiry share of the last day's finished work is a problem worth surfacing here."""
    from agentapi.agent_broker import LIVE_WINDOW
    from agentapi.models import Agent, SentinelTask
    from django.db.models import Count, Q
    now = timezone.now()
    day_ago = now - timedelta(days=1)
    agents = Agent.objects.filter(kind='scanner')
    by_status = {status: 0 for status in Agent.STATUSES}
    for row in agents.values('status').annotate(n=Count('id')):
        by_status[row['status']] = row['n']
    live = agents.filter(last_seen__gte=now - LIVE_WINDOW).count()
    tasks = SentinelTask.objects
    active = tasks.filter(status__in=('queued', 'claimed', 'running')).aggregate(**{s: Count('id', filter=Q(status=s)) for s in ('queued', 'claimed', 'running')})
    queue = {status: active[status] for status in ('queued', 'claimed', 'running')}
    from agentapi import sentinel_broker as _sb
    # The last day's finished tasks are read ONCE, every count below a filter of the same pass: a busy fleet finishes tens of thousands of tasks a
    # day, and eight passes over them (the error text matched in each) took the probe past its five second deadline.
    day = tasks.filter(finished_at__gte=day_ago).aggregate(
        done=Count('id', filter=Q(status='done')), failed=Count('id', filter=Q(status='failed')), expired=Count('id', filter=Q(status='expired')),
        # expired only because no slot was free, or handed back because the target was busy: the targets stay due, not a failure
        waiting=Count('id', filter=_sb.waiting_q() | _sb.busy_refusal_q()),
        # cut off by a restart of the server or of a Sentinel: not a fault of the task, counted apart
        cut=Count('id', filter=_sb.restart_cut_q()),
        # handed back as outside the scope the Sentinel may scan: a refusal, said on its own line and never counted as a Sentinel failure
        refused=Count('id', filter=_sb.scope_refusal_q() & ~_sb.waiting_q()),
        # handed back because the host limit was reached: the hosts past it are not scanned until it is raised, said on its own line, not a failure
        limited=Count('id', filter=_sb.limit_refusal_q()))
    finished_24h = {status: day[status] for status in ('done', 'failed', 'expired')}
    finished_total = sum(finished_24h.values())
    waiting, cut, refused, limited = day['waiting'], day['cut'], day['refused'], day['limited']
    finished_24h['waiting_for_slot'] = waiting
    finished_24h['cut_by_restart'] = cut
    finished_24h['refused_out_of_scope'] = refused
    finished_24h['refused_host_limit'] = limited
    bad = finished_24h['failed'] + finished_24h['expired'] - waiting - refused - cut - limited
    finished_total -= waiting + refused + cut + limited
    if finished_total >= 5 and bad / finished_total >= SENTINEL_ERROR_RATE_PROBLEM:
        problems.append(f"sentinels: {bad:,} of the last {finished_total:,} Sentinel tasks in 24 hours failed or stopped reporting")
    if refused >= 5:
        problems.append(f"sentinels: {refused:,} task{'s' if refused != 1 else ''} in 24 hours were refused by a Sentinel because the target is outside "
                        "the scope it may scan; that work was not done")
    if limited >= 5:
        problems.append(f"sentinels: {limited:,} task{'s' if limited != 1 else ''} in 24 hours were refused because the limit on how many hosts may be "
                        "scanned is reached; hosts already counted keep being scanned, new hosts wait until the limit is raised")
    recent_errors = list(tasks.filter(status__in=('failed', 'expired'), finished_at__gte=day_ago).exclude(_sb.waiting_q()).order_by('-finished_at')
                         .values('id', 'kind', 'error', 'finished_at', 'agent__name')[:SENTINEL_RECENT_ERRORS])
    from agentapi import sentinel_broker
    with sentinel_broker.memoised_rights():  # the live Sentinels' rights are built once for both answers below
        by_kind = sentinel_broker.kinds_overview(now)
        load = sentinel_broker.load_overview(now)
    from agentapi import stage_runs
    waiting_stages = stage_runs.metrics(now)
    # a stage whose task a live Sentinel is still running (an OpenVAS scan takes hours by design) is work in progress, not stuck
    stuck = (waiting_stages.get('oldest_stalled_seconds') or 0) > STAGE_RUN_OLD_SECONDS
    if stuck:
        problems.append(f"sentinels: a stage has waited on Sentinels for {waiting_stages['oldest_stalled_seconds'] // 60} minutes with no Sentinel "
                        f"working on it ({waiting_stages['waiting']} stage(s) waiting)")
    return {'registered': by_status, 'live': live, 'queue': queue, 'finished_24h': finished_24h,
           'stage_runs': waiting_stages,  # Q4: the stages waiting on Sentinels without a worker, by kind, the oldest wait, callback latency, worker slots freed
           'by_kind': by_kind,  # per kind: the live Sentinels offering it, the free slots under the per-kind caps, and why none does
           'load': load,  # how the live Sentinels share the work: each one's load now and utilisation, queue waits and tasks in the last hour; the queue depth and waits per kind
           'recent_errors': [{'task_id': r['id'], 'kind': r['kind'], 'sentinel': r['agent__name'], 'error': r['error'],
                              'at': _iso(r['finished_at'])} for r in recent_errors]}


STAGE_RUN_OLD_SECONDS = 4 * 3600  # a stage waiting longer than the longest completion budget (an hour) plus its queue wait is a problem worth a line


def _work():
    """What the work conductor (cveFeed.conductor) is doing: scans running and queued against the depth it keeps, and its last round."""
    from cveFeed import conductor
    from cveFeed.scan_control import pause_requested
    from targetApp.models import Domain
    out = conductor.status()
    out['paused'] = pause_requested(fail_closed=False)
    out['targets'] = Domain.objects.exclude(project=None).exists()
    return out


CONDUCTOR_STALE_SECONDS = 5 * 60  # the conductor is scheduled every minute: no round for five means its task is not running, whatever beat says


def _ago(seconds):
    """``seconds`` as a plain span, so no time zone is needed to read it."""
    if seconds is None:
        return 'never'
    minutes = seconds // 60
    if minutes < 1:
        return 'less than a minute ago'
    if minutes < 120:
        return f"{minutes} minute{'s' if minutes != 1 else ''} ago"
    return f'{minutes // 60} hours ago'


def _work_problem(work, beat_state=None):
    """The one sentence for a stuck work conductor, or None. Nothing running or queued is normal when no target is due (every target scanned inside the
    minimum gap, set to manual, excluded, ...): that is the conductor doing its job (``conductor.next_targets`` is the single definition of due). A
    problem is a target that is due while nothing runs or waits, a last round older than ``CONDUCTOR_STALE_SECONDS`` while beat is ticking (a silent beat
    has its own line), or a last round that ended in an error. Times are spans, not clock times: the server does not know the reader's time zone."""
    if not isinstance(work, dict) or 'error' in work or not work.get('wanted_depth') or work.get('paused'):
        return None
    last = work.get('last_round') or {}
    age = work.get('last_round_age_seconds')
    ran = f'the work conductor last ran {_ago(age)}' if last else 'the work conductor has not run yet'
    if last.get('error'):
        return f"work: the last round of the work conductor failed ({last['error']}); first check the worker's log for a line starting 'work conductor'"
    if work.get('targets') and work.get('due') and not work.get('running') and not work.get('queued'):
        return f'work: a target is due for a scan but nothing is running or queued; {ran}; first check that the celery worker for the cve_feed_queue is up and that celery beat is running'
    if age is not None and age > CONDUCTOR_STALE_SECONDS and beat_state != 'silent':
        return f'work: {ran}, though it is scheduled every minute; first check that the celery worker for the cve_feed_queue is consuming (docker compose logs celery)'
    return None


def _signals(queues):
    """The maintainer's measurements (``agentapi.maintainer_signals``): lane and container memory against limits, oom kills, restarts, queue ages, refused
    claims, database and Redis size, AI spend against its caps. Each is ``known``, ``partial`` or ``unknown`` and is never healthy by default."""
    from agentapi import maintainer_signals
    try:
        client = _broker_client()
    except Exception:  # noqa: BLE001 - the queue and Redis signals then say unknown
        client = None
    return maintainer_signals.collect(queues if isinstance(queues, dict) and 'error' not in queues else None, client)


def _probes(ctx, admin):
    """Every probe of the status with its name (the name ``problems`` and ``timings`` use), in the order they start. The first five are everyone's,
    the rest an App Admin's (``_system_probes``). Each takes ``(problems, notes, done)``: its own lists, merged into the answer only when it finished
    in time, and what the probes that ended before it found (``signals`` reads the queues)."""
    probes = [
        Probe('inventory', lambda p, n, d: _inventory(ctx, p), limit=INVENTORY_SECONDS),
        Probe('scan control', lambda p, n, d: _scanning()),
        Probe('scanner', lambda p, n, d: _scanner(admin)),
        Probe('built-in scanner', lambda p, n, d: _builtin_scanner(admin, p)),
        Probe('update', lambda p, n, d: _update(), db=False),
    ]
    return probes + _system_probes(ctx.user) if admin else probes


def _system_probes(user):
    return [
        Probe('database', lambda p, n, d: _database()),
        Probe('broker', lambda p, n, d: _broker(), db=False),
        Probe('queues', lambda p, n, d: _queues()),
        Probe('workers', lambda p, n, d: _workers_and_jobs(user)),
        Probe('work', lambda p, n, d: _work()),
        Probe('memory', lambda p, n, d: _memory(), db=False),
        Probe('certificate', lambda p, n, d: _certificate(), db=False),
        Probe('disk', lambda p, n, d: _disk(), db=False),
        Probe('feeds', lambda p, n, d: _feeds()),
        Probe('os_detection', lambda p, n, d: _os_detection(), db=False),
        Probe('ai', lambda p, n, d: _ai(p)),
        Probe('signals', lambda p, n, d: _signals(d.get('queues')), after='queues'),
        Probe('autotune', lambda p, n, d: _autotune()),
        Probe('ai_pipeline', lambda p, n, d: _ai_pipeline(n)),
        Probe('runzero', lambda p, n, d: _runzero(p)),
        Probe('udp_scan', lambda p, n, d: _udp_scan(p)),
        Probe('screenshots', lambda p, n, d: _screenshots(p, n)),
        Probe('sentinels', lambda p, n, d: _sentinels(p)),
        Probe('live_cache', lambda p, n, d: _live_cache(n), db=False),
        Probe('tools', lambda p, n, d: _tools()),
        Probe('finding_hosts', lambda p, n, d: _finding_hosts(p)),
        Probe('ct_watch', lambda p, n, d: _ct_watch()),
        Probe('client_address', lambda p, n, d: _client_address(n)),
    ]


def _ct_watch():
    """The certificate transparency watch per source (``cveFeed.ct_health``): today's lookups ok, failed and held back, the hosts they found,
    the last success and its source, and ``line``, the sentence the Timings page shows. A stall is the ``ct_watch_stalled`` notice, not a problem here."""
    from cveFeed import ct_health
    return ct_health.summary()


def _client_address(notes):
    """The open client address notice (``cveFeed.client_address``: a host proxy in front whose client address is not believed yet), as
    ``{notice}``; with a note when there is one. None when every check passed or nothing is in front of the bundled proxy."""
    from cveFeed import client_address
    found = client_address.notice()
    if found:
        notes.append(f"client address: {found['title']}. Settings, Updates shows the host nginx lines to install.")
    return {'notice': found}


def _finding_hosts(problems):
    """Open findings by whether their host is in the current inventory (``cveFeed.finding_hosts``, counted at most every half hour): a problem line when
    some point at hosts gone from the inventory or archived, so findings that outlive their host cannot creep back unseen."""
    from cveFeed import finding_hosts
    return finding_hosts.status_check(problems)


def _taker(run, problems, notes):
    """``take(name)``: the value of a probe of ``run``, with its own problems and notes merged in; one that did not finish gives ``{'error': ...}`` and its line."""
    def take(name):
        result = run.results[name]
        if result.state == 'ok':
            problems.extend(result.problems)
            notes.extend(result.notes)
            return result.value
        problems.append(result.line)
        return {'error': result.error or result.state}
    return take


def _system(user, problems, notes, run=None):
    """The App Admin's part: the infrastructure probes (``run``: the ``status_probes.Run`` of the whole status; they are run here when it is not given), their
    problem lines and notes, and ``timings``."""
    run = run or status_probes.run(_system_probes(user))
    take = _taker(run, problems, notes)
    out = {}
    out['database'] = take('database')
    out['broker'] = take('broker')
    out['queues'] = take('queues')
    health = take('workers')
    if 'error' in health:
        out['workers'] = health
    else:
        out['workers'] = {'state': health.get('workers_state'), 'note': health.get('worker_note'),
                          'consumers': health.get('workers')}
        out['jobs'] = health.get('jobs')
        out['schedules'] = _schedules(health)
        out['last_activity'] = health.get('last_activity')
        if health.get('workers_state') != 'responding':
            problems.append(f"workers: {health.get('worker_note')}")
        beat = health.get('beat') or {}
        out['schedules']['beat'] = beat
        if beat.get('state') == 'silent':
            problems.append(f"celery beat has not ticked for {beat.get('seconds_since_tick', 0) // 60} minutes; no schedule is being dispatched")
        elif out['schedules']['past_due']:
            problems.append(overdue_schedules_text(out['schedules']['past_due']))
    out['work'] = take('work')
    beat_state = ((out.get('schedules') or {}).get('beat') or {}).get('state')
    problem = _work_problem(out['work'], beat_state)
    if problem:
        problems.append(problem)
    out['memory'] = take('memory')
    if 'containers' in out['memory']:
        for c in out['memory']['containers']:
            critical = _critical_mb(c.get('total_mb'))
            if c['available_mb'] is not None and critical is not None and c['available_mb'] < critical:
                problems.append(f"memory: {c['host']} has {c['available_mb']} MB free, below its critical level")
            if (c['report_age_seconds'] or 0) > MEMORY_REPORT_STALE_SECONDS:
                problems.append(f"memory: {c['host']} has not reported for {c['report_age_seconds']} seconds")
    out['certificate'] = take('certificate')
    if isinstance(out['certificate'], dict) and out['certificate'].get('problem'):
        problems.append(f"certificate: {out['certificate']['problem']}")
    out['disk'] = take('disk')
    if out['disk'].get('free_percent') is not None and out['disk']['free_percent'] < DISK_LOW_PERCENT:
        problems.append(f"disk: only {out['disk']['free_percent']}% free ({out['disk']['free_mb']} MB)")
    out['feeds'] = take('feeds')
    problems.extend(out['feeds'].pop('problems', None) or [])  # each feed's failures and staleness (cveFeed.feed_health)
    notes.extend(out['feeds'].pop('notes', None) or [])  # a new server's first catalog load: its status, not a fault
    last = out['feeds'].get('last_feed_dispatch')
    if last:
        age = (timezone.now() - datetime.fromisoformat(last)).total_seconds() / 3600
        if age > FEED_STALE_HOURS:
            problems.append(f'feeds: the CVE feed has not been dispatched for {int(age)} hours')
    out['os_detection'] = take('os_detection')
    out['ai'] = take('ai')
    out['signals'] = take('signals')
    if isinstance(out['signals'], dict) and out['signals'].get('unknown'):
        notes.append('maintainer signals not fully known: ' + ', '.join(out['signals']['unknown']) + ' (see system.signals for why)')
    out['autotune'] = take('autotune')
    out['ai_pipeline'] = take('ai_pipeline')
    if (out['autotune'] or {}).get('discovery_pin'):
        notes.append(out['autotune']['discovery_pin']['text'])
    out['runzero'] = take('runzero')
    out['udp_scan'] = take('udp_scan')
    out['screenshots'] = take('screenshots')
    out['sentinels'] = take('sentinels')
    out['live_cache'] = take('live_cache')
    out['tools'] = take('tools')
    out['finding_hosts'] = take('finding_hosts')
    out['ct_watch'] = take('ct_watch')
    out['client_address'] = take('client_address')
    out['timings'] = run.timings()
    problem = _template_problem((out['tools'] or {}).get('nuclei_templates') or {})
    if problem:
        problems.append(problem)
    queues = out['queues']
    ct_problem = _ct_backlog_problem(queues)
    if ct_problem:
        problems.append(ct_problem)
    if isinstance(queues, dict) and queues.get('waiting_total'):
        notes.append(f"{queues['waiting_total']} message(s) waiting in the work queues")
    return out


def system_status(ctx):
    """The whole snapshot. Every probe runs under its own deadline and the answer under one budget (``status_probes``: 5 s a probe, 8 s in all unless
    ``CVENGINE_STATUS_PROBE_SECONDS`` / ``CVENGINE_STATUS_BUDGET_SECONDS`` say otherwise); a probe that does not finish is named in ``problems`` and the
    rest is still returned. An App Admin also gets ``system.timings``: the seconds each probe took."""
    problems, notes = [], []
    admin = ctx.user.is_superuser
    run = status_probes.run(_probes(ctx, admin))
    take = _taker(run, problems, notes)

    scanning = take('scan control')
    if scanning.get('paused'):
        notes.append('scanning is paused' + (f": {scanning['reason']}" if admin and scanning.get('reason') else ''))
    scanner = take('scanner')
    if scanner.get('message'):
        notes.append(scanner['message'])
    if admin and scanner.get('never_seen'):
        problems.append(scanner['never_seen_message'])
    scanning['scanner'] = scanner
    scanning['builtin_scanner'] = take('built-in scanner')
    update = take('update')
    if update.get('last_attempt'):
        notes.append('the last update did not finish and is not retried')
    elif update.get('phase') not in (None, 'idle', 'done'):
        notes.append(f"an update is in progress ({update['phase']})")
    if not admin:  # who paused, why, and what the whole instance is running describe the server, not the caller's projects
        scanning = {k: scanning.get(k) for k in ('paused', 'paused_by_update', 'error', 'scanner', 'builtin_scanner') if k in scanning}
        update = {k: update.get(k) for k in ('phase', 'error') if k in update}
    inventory = take('inventory')
    projects = inventory.get('rows') if 'rows' in inventory else inventory
    totals = _totals(projects) if isinstance(projects, list) else None
    if totals and inventory.get('pending'):
        totals['projects_pending'] = inventory['pending']
    if totals and totals['scans_stalled']:
        problems.append(f"{totals['scans_stalled']} scan(s) marked running for too long (stalled)")
    out = {'at': timezone.now().isoformat(), 'version': _version(), 'scanning': scanning, 'update': update,
           'totals': totals, 'projects': projects if isinstance(projects, list) else []}
    if admin:
        out['system'] = _system(ctx.user, problems, notes, run)
        out['scope'] = 'instance'
    else:
        out['system'] = None
        out['system_note'] = 'Server internals (queues, workers, memory, disk, feeds) are for an App Admin; this shows your projects only.'
        out['scope'] = 'projects'
    out['overall'] = 'degraded' if problems else 'ok'
    out['problems'] = problems
    out['notes'] = notes
    return out
