"""Fast, deterministic top-up of host-assessment coverage, with no model involved.

A project that just picked up dozens of new subdomains from one discovery run needs its first pass on every one of them within hours.
(The three-hourly AI assessment review that once offered a model one due host per project per window was far too slow for that, and is
retired: the AI reviewer's operations check, docs/AI-REVIEWER.md, watches coverage now.)

This module runs on a short interval (see the migration that schedules ``top_up_host_assessments``,
every TOPUP_INTERVAL_MINUTES) and queues host assessments directly, with no model call and no per-project
decision throttle: for every project with free host-assessment capacity, it enqueues the next due hosts
from the population ``host_coverage_due`` below looks at (missing core stage
coverage, no recent attempt, not excluded, not archived), up to that project's free capacity.

Interval and cap choice (see also docs/PIPELINE.md): a backlog the size of today's (roughly 80 hosts in
one project) needs to drain within hours, not days. A host assessment's own pipeline (nmap, the light
nuclei pass, CVE correlation, the targeted nuclei pass) typically finishes well inside this sweep's
interval, so throughput is bounded by the per-project queue slot (5) refilling as each assessment
finishes, not by how often this sweep runs. Every TOPUP_INTERVAL_MINUTES (5) is frequent enough that a
freed slot is refilled within minutes rather than sitting idle, while
staying far below the per-minute cadence of cveFeed.conductor's own work_conductor sweep. At the
project's cap of 5 concurrent assessments, draining an 80-host backlog takes roughly 80 / 5 = 16 rounds;
even at a generous 20 minutes per host assessment that is about 16 * 20 = 320 minutes, call it half a day
in the worst case, and considerably less in practice since most hosts resolve or fail fast. PROJECT_LIMIT
and MAX_ENQUEUED_PER_RUN bound a single run's cost: today's 8 projects and ~342 hosts are examined in a
few cheap, indexed queries per run (one active-count query per project, and the due-hosts query only for
a project that actually has free capacity), never a project's full host list when it has no free slot.

This module also holds backlog_exists(), the instance-wide gate cveFeed.fullscan and cveFeed.udp_scan check
before picking their next deep-scan target: first-pass coverage everywhere outranks any one address's full
port sweep or UDP exposure check. It reuses host_coverage_due() rather than a second query.
"""
import logging
import time
from datetime import timedelta

from django.core.cache import cache
from django.utils import timezone

logger = logging.getLogger(__name__)

# An empty answer ("nothing is due") that took ``IDLE_MIN_COST`` seconds or more to give is kept for ``IDLE_FACTOR`` times that, at most ``IDLE_CEILING`` seconds:
# four callers ask every minute (the Sentinel feed, the watchdog snapshot, the full-port and UDP gates) and each made the database evaluate every host of every
# project to say so again. A quick answer is not kept, so a small install behaves exactly as before.
IDLE_MIN_COST = 0.5
IDLE_FACTOR = 10
IDLE_CEILING = 60  # a host that becomes due without a new row (its retry window ends, it is restored) waits this long at most
_monotonic = time.monotonic


def _idle_key(kind, project):
    return f'cve:topup:idle:{kind}:{getattr(project, "pk", project)}'


def _inventory_token(project):
    """What the project's inventory looked like when an empty answer was given: its newest host row and how many of its scans finished. A host that is
    discovered adds a row, and a scan that finishes makes the hosts it holds current, so either one changes the token and the remembered answer is
    not used. Two small indexed reads, against the per-host stage checks the answer spares."""
    from django.db.models import Max
    from startScan.models import ScanHistory, Subdomain
    pk = getattr(project, 'pk', project)
    newest = Subdomain.objects.filter(target_domain__project_id=pk).aggregate(n=Max('id'))['n']
    finished = ScanHistory.objects.filter(domain__project_id=pk, scan_status=2).count()
    return f'{newest}:{finished}'


def _idle_known(kind, project):
    try:
        remembered = cache.get(_idle_key(kind, project))
        return remembered is not None and remembered == _inventory_token(project)  # nothing remembered: no statement at all
    except Exception:  # noqa: BLE001 - without the cache every call reads the database, as before
        return False


def _idle_remember(kind, project, took):
    """Keep an empty answer that took ``took`` seconds to give, when that was slow enough to be worth sparing the database the next ask, with the
    inventory token read now. A quick answer (a small install) reads nothing extra, so it stays one statement. A host that arrived while a slow read was
    running can be hidden for the memo's life (a minute at most); every later host or finished scan changes the token."""
    if took < IDLE_MIN_COST:
        return
    try:
        cache.set(_idle_key(kind, project), _inventory_token(project), int(min(IDLE_CEILING, IDLE_FACTOR * took)))
    except Exception:  # noqa: BLE001
        pass


PROJECT_LIMIT = 100          # projects examined per run; today's installations have under ten
MAX_ENQUEUED_PER_RUN = 20    # mirrors host_assessment's base global cap (it grows with the Sentinels' slots, see host_assessment.caps)
MAX_PER_RUN_BASE = MAX_ENQUEUED_PER_RUN
PER_PROJECT_LIMIT = 5        # mirrors host_assessment's per-project active cap


HOST_STAGES = ('nmap_scan', 'nuclei_light_scan', 'cve_correlation', 'nuclei_targeted_scan')
STAGE_KINDS = {'nmap_scan': 'nmap', 'nuclei_light_scan': 'nuclei_light', 'nuclei_targeted_scan': 'nuclei_targeted'}
SWEEP_TURN = 40 * 60  # seconds: while there is a backlog a deep sweep runs this often, about every fourth of its firings (``sweep_turn``)


def asked_stages():
    """Those of ``HOST_STAGES`` a first pass can have now. A stage whose kind a person switched off, or that no scanner has, will not run however often a host is
    assessed: counted as missing, it kept every host due each day and the full port and UDP sweeps standing still for good. It counts again once a scanner can
    do it."""
    from cveFeed.scanner_wait import not_offered
    off = not_offered(core=True)
    return tuple(stage for stage in HOST_STAGES if STAGE_KINDS.get(stage) not in off)


def sweep_turn(label, now=None):
    """Whether the deep sweep ``label``, which a backlog would defer, runs all the same: once every ``SWEEP_TURN`` seconds, counted from its first deferral. First
    passes go first and not alone: a server that is always behind would else never look at the other ports. Never raises."""
    from django.core.cache import cache
    key, at = f'cvengine:coverage-gate-turn:{label}', (now or timezone.now()).timestamp()
    try:
        last = cache.get(key)
        if last is not None and at - last < SWEEP_TURN:
            return False
        cache.set(key, at, 24 * 3600)
        return last is not None
    except Exception:  # noqa: BLE001 - without the cache the backlog goes first, as before
        return False


def host_coverage_due(project, at, limit=1, need_count=True, stages=HOST_STAGES):
    """Count every distinct current-inventory name missing a successful one of ``stages``; return up to ``limit`` due stored host
    ids, ordered by id so every caller (the top-up below, the deep-scan gate, the Sentinel feed) walks the same deterministic
    queue. A sweep passes ``asked_stages()``, which it reads once for all its projects.

    A recent attempt or active scan is deferred, not falsely counted as covered. This query
    evaluates the full project population in the database, including scanless CT hosts.

    ``need_count`` is on by default for the callers that report how big the backlog is, but a caller that only asks "is there
    at least one" (the top-up and the full-port/UDP sweep gate) passes ``need_count=False`` to skip the DISTINCT aggregate below: with
    it off, this is a single bounded ``LIMIT`` query.
    """
    if not need_count and _idle_known('due', project):  # nothing was due a moment ago, the inventory is as it was, and finding that out was slow: the same answer
        return None, []
    started = _monotonic()
    from django.db.models import Exists, OuterRef
    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import HostAssessment, HostExclusion, HostState
    from cveFeed.internal_scan import TASK_TAG as INTERNAL_PIPELINE_TASK
    from cveFeed.scanner_wait import unfinished_q
    from cveFeed.unresolved_archive import COUNTS_FOR
    from startScan.models import ScanActivity, Subdomain
    from targetApp.models import Domain

    completed = Subdomain.objects.filter(target_domain__project=project, name=OuterRef('name'),
                                         scan_history__scan_status=2)
    for index, stage in enumerate(stages):
        check = ScanActivity.objects.filter(scan_of_id=OuterRef('scan_history_id'), name=stage, status=2).exclude(unfinished_q())  # one no scanner did covers nothing
        key = f'stage_{index}'
        completed = completed.annotate(**{key: Exists(check)}).filter(**{key: True})
    from cveFeed.host_assessment import BATCH_STOPPED
    attempts = HostAssessment.objects.filter(project=project, host=OuterRef('name'),
                                             created_at__gte=at - timedelta(hours=24)).exclude(error=BATCH_STOPPED)  # a host caught in a batch someone stopped never had its turn
    active = Subdomain.objects.filter(target_domain__project=project, name=OuterRef('name'),
                                      scan_history__scan_status__in=(-1, 1))
    excluded = HostExclusion.objects.filter(org_id=project.org_id, host=OuterRef('name'))
    archived = HostState.objects.filter(project=project, host=OuterRef('name'), archived_at__isnull=False)
    # A host that has no scannable address (a dangling name, or one that points inside a private network) was tried and has nothing to scan: it is
    # not a first-pass backlog. Counting it kept the full-port and UDP sweeps waiting, and the project's few assessment slots busy, for ever.
    # unresolved_archive.recheck resolves it again every few hours and puts it back here the moment it has an address.
    no_address = HostState.objects.filter(project=project, host=OuterRef('name'), unresolved_checks__gte=1,
                                          unresolved_last_at__gte=at - COUNTS_FOR)
    # the current inventory only (one row per host, from the latest scan), not every scan's copy of every name: with a long history the
    # six correlated checks below ran once per host per scan, every minute for every project
    # Internal inventory has its own Sentinel-only scan cadence. A host assessment
    # here would try the external pipeline and cannot repair missing internal stages.
    refused = [] if need_count else list(_refused_lately(project, at))  # they are counted as a backlog, but never hold the front of the queue
    rows = (Subdomain.objects.filter(latest_scan_q()).filter(target_domain__project=project).exclude(pk__in=refused)
            .exclude(scan_history__tasks__contains=[INTERNAL_PIPELINE_TASK])
            .exclude(target_domain__discovery_mode=Domain.DISCOVERY_MANUAL)  # manual only: no automatic assessment, so it is no backlog either
            .annotate(covered=Exists(completed), recent_attempt=Exists(attempts), active_scan=Exists(active),
                      excluded_name=Exists(excluded), archived_name=Exists(archived), no_address=Exists(no_address))
            .filter(covered=False, recent_attempt=False, active_scan=False, excluded_name=False, archived_name=False, no_address=False))
    due_ids = list(rows.order_by('id').values_list('id', flat=True)[:limit]) if limit else []
    count = (rows.order_by().values('name').distinct().count()) if need_count else None
    if not need_count and limit and not due_ids:
        _idle_remember('due', project, _monotonic() - started)
    return count, due_ids


def top_up(now=None, only_sentinel_projects=False):
    """One sweep: enqueue due host assessments for every project with free capacity, bounded by the caps above (``host_assessment.caps``: they
    grow with the live Sentinels' slots, so a Sentinel keeps twice its capacity queued behind what it runs). Hosts with no scannable address are
    resolved again first (``unresolved_archive.recheck``, DNS only) and are not counted as work.

    ``only_sentinel_projects`` is the once-a-minute feed (``feed_sentinels``): only projects a live Sentinel covers.

    Returns a small summary dict; never raises for an ordinary gate (paused, bounty-blocked, at capacity) or for one
    project's enqueue failure, so one bad project never stops the rest of the sweep.
    """
    from agentapi import sentinel_broker
    with sentinel_broker.memoised_rights():  # the Sentinels' rights and slots are worked out once for the whole sweep, not once per project and per call
        return _top_up(now, only_sentinel_projects)


REFUSED_SECONDS = 3600  # a host a gate refused (excluded, outside the program's scope, manual only) is asked about again after this long
REFUSED_ROUNDS = 8      # how often one pass asks for more hosts because the ones it was given were refused; each round asks for more than the last
_NOT_REFUSED = ('already queued', 'broker enqueue failed', 'a batch holds')  # why ``enqueue_batch`` leaves out a host that no gate refused


def _refused_key(project):
    return f'cve:topup:refused:{project.pk}'


def _refused_lately(project, now):
    """``{Subdomain id: until}`` of the hosts a gate refused lately. A refused host never gets an assessment, so without this it stayed the first of the due
    hosts for ever, and enough of them took every free place."""
    try:
        return {pk: until for pk, until in (cache.get(_refused_key(project)) or {}).items() if until > now}
    except Exception:  # noqa: BLE001 - without the cache they are asked about again at once
        return {}


def _queue_due(project, now, places, size, due, source):
    """Queue up to ``places`` runs of ``size`` hosts from ``due(limit)``, which leaves out the hosts refused lately. The place of a refused host goes to the
    next one in the same pass. Returns ``(hosts queued, runs queued)``."""
    from cveFeed.host_assessment import batches, enqueue_batch
    hosts = runs = refused = 0
    for _round in range(REFUSED_ROUNDS):
        turned_down = {}
        for group in batches(due((places - runs) * size + 2 * refused), size):  # hosts of one target are one run: the Sentinel gets many targets per task
            if runs >= places:
                break
            try:
                jobs, skipped = enqueue_batch(project, group, source=source)
            except (ValueError, RuntimeError) as exc:
                logger.info('could not queue the due hosts %s of project %s: %s', [g.pk for g in group], project.pk, exc)
                continue
            if skipped:
                logger.info('project %s: the due hosts %s were not queued', project.pk, [sub.pk for sub, _why in skipped])
            turned_down.update({sub.pk: now + timedelta(seconds=REFUSED_SECONDS) for sub, why in skipped if not why.startswith(_NOT_REFUSED)})
            if jobs:
                hosts, runs = hosts + len(jobs), runs + 1
        if turned_down:
            refused += len(turned_down)
            try:
                cache.set(_refused_key(project), {**_refused_lately(project, now), **turned_down}, REFUSED_SECONDS)
            except Exception:  # noqa: BLE001 - not remembered, so the same hosts would only be refused again
                break
        if not turned_down or runs >= places:
            break
    return hosts, runs


CURSOR_KEY = 'cvengine:topup:cursor'  # the last project a sweep looked at: the next sweep carries on after it


def _projects(blocked):
    """The projects one sweep looks at: at most ``PROJECT_LIMIT``, starting after the one the last sweep ended on and wrapping round, so with more
    projects than that every one gets its turn, instead of the first hundred by id being the only ones ever topped up."""
    from django.core.cache import cache
    from dashboard.models import Project
    try:
        cursor = int(cache.get(CURSOR_KEY) or 0)
    except (TypeError, ValueError, OSError):
        cursor = 0
    base = Project.objects.exclude(pk__in=blocked).order_by('pk')
    rows = list(base.filter(pk__gt=cursor)[:PROJECT_LIMIT])
    if len(rows) < PROJECT_LIMIT:
        rows += list(base.filter(pk__lte=cursor)[:PROJECT_LIMIT - len(rows)])
    return rows


def _remember_cursor(pk):
    from django.core.cache import cache
    try:
        cache.set(CURSOR_KEY, pk, None)
    except Exception:  # noqa: BLE001 - without the cache every sweep starts at the first project, as before
        pass


def _top_up(now, only_sentinel_projects):
    from cveFeed.conductor import bounty_blocked_projects
    from cveFeed.host_assessment import active_slots, batch_size_for, caps, held
    from cveFeed.scan_control import pause_requested
    from cveFeed import unresolved_archive
    from startScan.models import Subdomain

    now = now or timezone.now()
    result = {'projects_checked': 0, 'hosts_queued': 0, 'batches_queued': 0, 'skipped': None}
    if pause_requested(fail_closed=True):
        result['skipped'] = 'paused'
        return result
    try:
        result['rechecked'] = unresolved_archive.recheck(now)
    except Exception:  # noqa: BLE001 - a DNS problem must never stop the feed
        logger.exception('coverage top-up: could not re-resolve hosts with no address')
    global_cap, _project_cap = caps()
    global_active = active_slots()  # the caps are in pipeline runs (worker slots): a batch of hosts is one, however many hosts it carries
    if global_active >= global_cap:
        result['skipped'] = 'global capacity'
        return result
    blocked = bounty_blocked_projects()
    budget = min(global_cap - global_active, MAX_PER_RUN_BASE + (global_cap - 20))  # runs this sweep may start
    from agentapi import sentinel_broker
    last, stages = None, asked_stages()
    for project in _projects(blocked):
        if budget <= 0:
            break
        last = project.pk
        if only_sentinel_projects and not sentinel_broker.project_slots(project):
            continue
        if held(project):  # no Sentinel took its last DNS lookup: its hosts stay due and are tried again after a rest
            continue
        result['projects_checked'] += 1
        free = min(caps(project)[1] - active_slots(project), budget)  # runs this project may start
        if free <= 0:
            continue
        size = batch_size_for(project)

        def due(limit, project=project):
            _, ids = host_coverage_due(project, now, limit=limit, need_count=False, stages=stages)
            subs = Subdomain.objects.select_related('target_domain').in_bulk(ids) if ids else {}
            return [subs[i] for i in ids if i in subs]
        hosts, runs = _queue_due(project, now, free, size, due, 'topup')
        result['hosts_queued'] += hosts
        result['batches_queued'] += runs
        budget -= runs
    if last is not None:
        _remember_cursor(last)
    if result['hosts_queued']:
        from cveFeed import activity
        activity.rollup('discovery', 'top-up', {'hosts': result['hosts_queued']},
                        lambda t: f"Coverage top-up queued {t['hosts']:,} host assessment{'s' if t['hosts'] != 1 else ''} in the last hour: their first pass was not complete")
    return result


REFRESH_GAP_DEFAULT_HOURS = 24  # the least time between two automatic assessments of a host; never less, whatever is saved (``tunables``: ``floor``)
REFRESH_PER_RUN = 20            # most assessments one refresh pass queues across all projects
DUE_PAGE = 200                  # hosts whose checks are read in one go (``check_coverage.load``)
DUE_LOOK = 2000                 # rested hosts one pass looks at per project; the next pass goes on after them
LOOKED_SECONDS = 3600           # a rested host with nothing due is looked at again after this long

# The checks an assessment runs, by their id in ``cveFeed.check_coverage``: one of them past its window is what makes a host due. The slow background sweeps
# (full port, UDP, TLS audit, OpenVAS, deep nuclei) and the per-target checks have their own schedule and are no reason to assess a host.
ASSESSED_CHECKS = frozenset(('nmap', 'rdp-screenshot', 'ssh-inspection', 'java-runtime', 'version-sources', 'db-exposure', 'nuclei-tech', 'nuclei-netdetect', 'nuclei',
                             'waf', 'web-routes', 'secrets-scan', 'version-probes', 'wp-detect', 'wpscan', 'node2shell', 'cve-correlation'))


def refresh_gap():
    """How long a host rests between two automatic assessments (what an App Admin saved on Settings, configMaxxing, else
    ``CVENGINE_SENTINEL_REFRESH_GAP_HOURS``, default 24 and never less; ``0`` turns repeat assessments off). Read on every pass (``cveFeed.tunables``)."""
    from cveFeed import tunables
    hours = float(tunables.value('sentinel_refresh_gap_hours', REFRESH_GAP_DEFAULT_HOURS))
    return None if hours <= 0 else timedelta(hours=max(24.0, hours))


def rested_hosts(project, now, gap):
    """``[(last assessment or None, Subdomain id, host name)]`` of ``project``'s current inventory, one per host name, never assessed first and then the longest ago:
    the hosts not assessed inside ``gap``. Hosts that are archived, or that were found to have no address lately, are left out.

    Plain reads joined here, not one query. The single query (a correlated "last assessment of this host name" sub-select, a ``Lower(name)`` anti-join
    for archived hosts and a sort on the sub-select) took 129 seconds for a project of 12,700 host rows on the VPS, because every outer row scanned the
    project's assessments again. The CVE-feed lane ran it for every project every minute and could do nothing else while it ran (11/10)."""
    from django.db.models import Max, Q

    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import HostAssessment, HostState
    from cveFeed.unresolved_archive import COUNTS_FOR
    from startScan.models import Subdomain
    from targetApp.models import Domain

    current = (Subdomain.objects.filter(latest_scan_q(), target_domain__project=project)
               .exclude(target_domain__discovery_mode=Domain.DISCOVERY_MANUAL)  # manual only: never assessed on its own (host_assessment._admit refuses it too)
               .order_by('id').values_list('id', 'name'))
    last = dict(HostAssessment._base_manager.filter(project=project).order_by().values('host').annotate(at=Max('created_at')).values_list('host', 'at'))
    # An archived host is never assessed (host_assessment._admit refuses it), so it never gets a newer assessment and would stay the stalest for ever.
    out_of_it = set(HostState.objects.filter(project=project).filter(Q(archived_at__isnull=False) | Q(unresolved_checks__gte=1, unresolved_last_at__gte=now - COUNTS_FOR))
                    .values_list('host', flat=True))
    cutoff, epoch = now - gap, now.min.replace(tzinfo=now.tzinfo) if now.tzinfo else now.min
    seen, rows = set(), []
    for pk, name in current:
        lowered = name.lower()
        if lowered in out_of_it or lowered in seen:
            continue
        seen.add(lowered)
        at = last.get(lowered)
        if at is None or at < cutoff:
            rows.append((at is not None, at or epoch, pk, lowered))
    rows.sort()
    return [(at if assessed else None, pk, lowered) for assessed, at, pk, lowered in rows]


def _changed_since(project, hosts, now):
    """The hosts of ``{name: last assessment or None}`` whose evidence changed after that assessment (``cveFeed.changes``: the kinds a re-test reacts to). One indexed
    query, of the changes since the oldest of them, at most 30 days back."""
    from cveFeed.models import AssetChange
    from cveFeed.retest import TRIGGER_KINDS
    known = {name: at for name, at in hosts.items() if at is not None}
    if not known:
        return set()
    since = max(min(known.values()), now - timedelta(days=30))
    rows = AssetChange.objects.filter(project=project, host__in=list(known), detected_at__gt=since, kind__in=TRIGGER_KINDS).values_list('host', 'detected_at')
    return {host.lower() for host, at in rows if host.lower() in known and at > known[host.lower()]}


def why_due(project, rows, now):
    """``{Subdomain id: why}`` for the hosts of ``rows`` (``rested_hosts``) that have a reason to be assessed: a check an assessment runs is past its ledger window, never
    ran or failed last time (``check_coverage``, the same account the host page shows), or the host's evidence changed since its last assessment."""
    from cveFeed import check_coverage
    from startScan.models import Subdomain
    changed = _changed_since(project, {name: at for at, _pk, name in rows}, now)
    subs = list(Subdomain.objects.filter(pk__in=[pk for _at, pk, _name in rows]).select_related('target_domain', 'scan_history')
                .prefetch_related('ip_addresses__ports', 'technologies'))
    evidence = check_coverage.load([(sub, (), project.pk) for sub in subs], now=now)
    out = {}
    for sub in subs:
        if sub.name.lower() in changed:
            out[sub.pk] = 'its evidence changed'
            continue
        checks = check_coverage.coverage(evidence.facts[sub.pk], evidence)['checks']
        due = next((c['label'] for c in checks if c['id'] in ASSESSED_CHECKS and c['state'] == 'due'
                    and not check_coverage.waits_for_update(c['id'], project.pk, evidence)), None)  # an assessment can not end that wait
        if due:
            out[sub.pk] = f'{due} is due'
    return out


def due_hosts(project, now, limit, gap):
    """Up to ``limit`` ``Subdomain`` rows of ``project`` to assess again: rested for ``gap`` and with a reason (``why_due``). An empty answer is normal: a Sentinel with
    nothing to do is idle, and that is fine."""
    memo = f'due-again:{int(gap.total_seconds())}'
    if limit <= 0 or _idle_known(memo, project):  # nothing was due a moment ago, the inventory is as it was, and finding that out was slow: the same answer
        return []
    started = _monotonic()
    from startScan.models import Subdomain
    looked_key = f'cve:topup:looked:{project.pk}'  # hosts that had nothing due when they were looked at: not worked out again every minute
    try:
        looked = {pk: until for pk, until in (cache.get(looked_key) or {}).items() if until > now}
    except Exception:  # noqa: BLE001
        looked = {}
    refused = _refused_lately(project, now)
    rows = [row for row in rested_hosts(project, now, gap) if row[1] not in looked and row[1] not in refused][:DUE_LOOK]
    chosen = []
    for start in range(0, len(rows), DUE_PAGE):
        page = rows[start:start + DUE_PAGE]
        why = why_due(project, page, now)
        looked.update({pk: now + timedelta(seconds=LOOKED_SECONDS) for _at, pk, _name in page if pk not in why})
        chosen += [pk for _at, pk, _name in page if pk in why]
        if len(chosen) >= limit:
            break
    try:
        cache.set(looked_key, looked, LOOKED_SECONDS)
    except Exception:  # noqa: BLE001 - without the cache the next pass works it out again
        pass
    if not chosen:
        _idle_remember(memo, project, _monotonic() - started)
        return []
    found = Subdomain.objects.select_related('target_domain').in_bulk(chosen[:limit])
    return [found[pk] for pk in chosen[:limit] if pk in found]


def assess_due(now=None):
    """Assess again the hosts that are due (``due_hosts``), oldest first, for each project a live Sentinel covers and up to its assessment cap (``host_assessment.caps``).
    It never makes work to keep a Sentinel busy. The usual gates apply in ``host_assessment.enqueue`` (exclusions, archived hosts, bug bounty scope and its
    confirmation, internal hosts), and the run itself does only the stages that are due. Returns a summary; never raises for one project."""
    from agentapi import sentinel_broker
    from cveFeed.conductor import bounty_blocked_projects
    from cveFeed.host_assessment import active_slots, batch_size_for, caps, held
    from cveFeed.scan_control import pause_requested

    now = now or timezone.now()
    gap = refresh_gap()
    out = {'refreshed': 0, 'skipped': None}
    if gap is None:
        out['skipped'] = 'refresh is off'
        return out
    if pause_requested(fail_closed=True):
        out['skipped'] = 'paused'
        return out
    global_cap, _ = caps()
    budget = min(global_cap - active_slots(), REFRESH_PER_RUN)  # pipeline runs, as in the top-up
    if budget <= 0:
        out['skipped'] = 'global capacity'
        return out
    for project in _projects(bounty_blocked_projects()):
        if budget <= 0:
            break
        if not sentinel_broker.project_slots(project) or held(project):
            continue
        free = min(caps(project)[1] - active_slots(project), budget)
        if free <= 0:
            continue
        hosts, runs = _queue_due(project, now, free, batch_size_for(project), lambda limit, project=project: due_hosts(project, now, limit, gap), 'refresh')
        out['refreshed'] += hosts
        budget -= runs
    if out['refreshed']:
        from cveFeed import activity
        activity.rollup('discovery', 'due-hosts', {'hosts': out['refreshed']},
                        lambda t: f"Queued {t['hosts']:,} host assessment{'s' if t['hosts'] != 1 else ''} in the last hour: a check of each was due again")
    return out


def feed_sentinels(now=None):
    """Once a minute, hand the Sentinels the work that is due: first the hosts missing a first pass (``top_up`` over the projects they cover, with the
    Sentinel-scaled caps), then, with the pool still short of those caps, the hosts with a check past its window (``assess_due``). A Sentinel that
    works through its tasks has the next ones already waiting; one that has run out of due work is idle. Does nothing without a live Sentinel."""
    from agentapi import sentinel_broker
    with sentinel_broker.memoised_rights():  # top_up joins this block, so the rights built for the slot count are the ones it reuses
        slots = sentinel_broker.total_slots()
        if not slots:
            return {'skipped': 'no live Sentinel'}
        waiting = sentinel_broker.waiting_tasks(planner=False)  # the work planner's own low-priority backlog (cveFeed.work_planner) is not first-pass work
        wanted = 2 * slots
        if waiting >= wanted:
            return {'skipped': 'queue is deep enough', 'slots': slots, 'waiting': waiting}
        out = {**top_up(now, only_sentinel_projects=True), 'slots': slots, 'waiting': waiting, 'wanted': wanted}
        out['refresh'] = assess_due(now)
        return out


# ----------------------------------------------------------------------------- deep-scan coverage gate

GATE_PROJECT_LIMIT = 200  # projects walked per gate call before giving up and letting deep scans proceed; a cheap
                          # LIMIT-1-per-project check (no DISTINCT aggregate), so this affords a wider cap than
                          # PROJECT_LIMIT above


def backlog_exists(now=None):
    """True when any project, not bounty-blocked, still has a host missing core first-pass coverage: nmap_scan,
    nuclei_light_scan, cve_correlation, nuclei_targeted_scan (the same population host_coverage_due() looks at).

    cveFeed.fullscan and cveFeed.udp_scan check this before picking their next target, and skip the run while it
    is True: first-pass coverage everywhere outranks any one address's 65,535-port sweep or UDP exposure check.

    Deliberately a cheap existence check, not a count: each project is asked for at most one due host id (a single
    ``LIMIT 1`` query, ``need_count=False``, no DISTINCT aggregate), and the loop returns on the first project that
    has one. The only case that walks every project is the common, healthy one where nothing is due anywhere, and
    even that walk is bounded by GATE_PROJECT_LIMIT, so this never becomes an unbounded table scan.

    A bounty-blocked project's hosts never count: that backlog is intentionally deferred, not incomplete, and must
    not gate deep scanning forever (see cveFeed.conductor.bounty_blocked_projects). Nor does anything count while
    scanning is paused instance-wide: nothing, including this gate's own caller, is eligible to work on anything
    right now, so this returns False rather than making the full-port and UDP sweeps' own retry wait forever on a
    backlog that cannot currently shrink; both sweeps have their own pause gates and act on neither result while
    paused.
    """
    from cveFeed.conductor import bounty_blocked_projects
    from cveFeed.scan_control import pause_requested
    from dashboard.models import Project

    now = now or timezone.now()
    if pause_requested(fail_closed=True):
        return False
    blocked, stages = bounty_blocked_projects(), HOST_STAGES
    for project in Project.objects.exclude(pk__in=blocked).order_by('pk')[:GATE_PROJECT_LIMIT]:
        _, due_ids = host_coverage_due(project, now, limit=1, need_count=False, stages=stages)
        if due_ids and stages is HOST_STAGES:  # only now it matters what the scanners can do: on a healthy server that is never asked
            stages = asked_stages()
            if stages != HOST_STAGES:
                _, due_ids = host_coverage_due(project, now, limit=1, need_count=False, stages=stages)
        if due_ids:
            return True
    return False


def log_deferral(label, now=None):
    """Log one deferral line for a deep-scan sweep the gate just blocked, at most once every 30 minutes per
    ``label`` (cveFeed.ledger.sweep_claim), so a sweep that fires every few minutes does not fill the activity feed
    with the same note. ``label`` names the sweep in the message, e.g. "Full-port scan" or "UDP scan"."""
    from cveFeed import activity, ledger
    key = 'coverage-gate-note-' + label.lower().replace(' ', '-')
    if not ledger.sweep_claim(key, 30 * 60):
        return
    hosts, projects = backlog_summary(now)
    activity.log('run_check', f'{label} deferred: {hosts} host{"s" if hosts != 1 else ""} across {projects} '
                 f'project{"s" if projects != 1 else ""} still need a first pass')


def backlog_summary(now=None, limit=GATE_PROJECT_LIMIT):
    """How big the current gate-blocking backlog is: (hosts, projects). Only for the deferral log line, never on
    the hot gate-check path (backlog_exists already proved there is at least one due host before this runs), and
    the caller rate-limits how often it is actually computed (see cveFeed.ledger.sweep_claim)."""
    from cveFeed.conductor import bounty_blocked_projects
    from dashboard.models import Project

    now = now or timezone.now()
    blocked, stages = bounty_blocked_projects(), asked_stages()
    hosts, projects_with_backlog = 0, 0
    for project in Project.objects.exclude(pk__in=blocked).order_by('pk')[:limit]:
        count, _ = host_coverage_due(project, now, limit=1, stages=stages)
        if count:
            hosts += count
            projects_with_backlog += 1
    return hosts, projects_with_backlog
