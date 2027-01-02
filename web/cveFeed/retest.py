"""Re-test on change: a host that just changed is tested again now, not at the next scheduled scan.

When a scan's changes are recorded, the hosts whose exposure grew (a new or returned host, a port opened, a version changed, a
technology added, a route that became open, a zombie) go through the host pipeline once more, with the CVE checks forced: a
version bump must be tested even if that CVE was checked for the host yesterday. At most RETEST_MAX_HOSTS hosts per source scan,
equal evidence coalesces for 24 hours (new evidence can run sooner), and a re-test never triggers another because it is a partial scan.
"""
import logging
import os
import hashlib
import json
from collections import defaultdict
from datetime import timedelta

from django.db import models, transaction
from django.utils import timezone

logger = logging.getLogger(__name__)

RETEST_TASK = 'retest'  # marker in ScanHistory.tasks next to HOST_PIPELINE_TASK
RETEST_SERVICE = 'retest'  # equal evidence coalesces for CVENGINE_TTL_RETEST hours
DEFAULT_MAX_HOSTS = 25
DEFAULT_AGE_FIRST_HOURS = 2  # a re-test pending this long goes before any hotter, newer one, so a cold host is never left behind for good
DEFAULT_SWEEP_BATCHES = 4  # batches one sweep may send (CVENGINE_RETEST_SWEEP_BATCHES), while fewer than ``in_flight_cap()`` hosts are out
DEFAULT_SCANNER_WAIT_MAX_HOURS = 24  # a host queued again after a scanner wait that has not run in this long is closed (its target's own schedule scans it)
TRIGGER_KINDS = ('host_new', 'host_returned', 'port_opened', 'service_changed', 'tech_added', 'tech_version_changed', 'auth_changed',
                 'zombie_host')


def max_hosts():
    """Hosts re-tested per source scan (CVENGINE_RETEST_MAX_HOSTS)."""
    try:
        return max(1, int(os.environ.get('CVENGINE_RETEST_MAX_HOSTS', DEFAULT_MAX_HOSTS)))
    except ValueError:
        return DEFAULT_MAX_HOSTS


def _env_int(name, default, low=1):
    try:
        return max(low, int(os.environ.get(name, default)))
    except ValueError:
        return default


def age_first():
    """CVENGINE_RETEST_AGE_FIRST_HOURS: how long a re-test may wait before it is sent ahead of hotter, newer ones (default 2 hours)."""
    return timedelta(hours=_env_int('CVENGINE_RETEST_AGE_FIRST_HOURS', DEFAULT_AGE_FIRST_HOURS))


def sweep_batches():
    """CVENGINE_RETEST_SWEEP_BATCHES: batches one five-minute sweep may send (default 4)."""
    return _env_int('CVENGINE_RETEST_SWEEP_BATCHES', DEFAULT_SWEEP_BATCHES)


def in_flight_cap():
    """Hosts that may be out at once (dispatching, queued or running) before a sweep stops sending: four batches' worth."""
    return 4 * max_hosts()


def scanner_wait_max_age():
    """CVENGINE_SCANNER_REQUEUE_MAX_HOURS: how long a host queued again after a scanner wait may stay pending before it is closed (default 24 hours)."""
    return timedelta(hours=_env_int('CVENGINE_SCANNER_REQUEUE_MAX_HOURS', DEFAULT_SCANNER_WAIT_MAX_HOURS))


MAX_WAIT_STEP = timedelta(hours=4)

HAD_A_TURN = -1  # DeferredRetest.attempts of a host whose run found no scanner: no attempt is spent, and the hosts that had no turn yet go first
READ_AGAIN = 'read-again'  # DeferredRetest.signature of a host that changed inside the 24 hours of its last read: read when they are over (``queue_read_again``)
READ_AGAIN_MARGIN = timedelta(minutes=10)
WITHOUT_CHANGE = ('scanner-wait', READ_AGAIN)  # signatures of hosts that did not change: their run does only what is still due (``scanner_wait.SIGNATURE``)


def queue_read_again(scan):
    """Queue the hosts of ``scan`` with a check that is due because the host changed, and that was last read inside 24 hours, for the time those hours are over:
    the once-a-day guard answered the re-test with a read from before the change (``ledger.reads``). Without this they would wait for their next daily
    assessment, up to a day longer. Returns how many were queued; never raises."""
    from agentapi import once_a_day
    from cveFeed import ledger
    from cveFeed.models import DeferredRetest, ServiceRun
    from startScan.models import Subdomain
    now = timezone.now()
    try:
        rows = list(ServiceRun.objects.filter(project_id=scan.domain.project_id, status=ledger.DUE, service__in=ledger.GUARDED, finished_at__gt=now - once_a_day.WINDOW)
                    .values_list('asset', 'finished_at')[:20000])
        if not rows:
            return 0
        read = {}
        for asset, at in rows:
            for name in {once_a_day.host_in(asset.split('|', 1)[0]), *(once_a_day.host_in(part) for part in asset.split('|')[2:])}:
                read[name] = max(at, read.get(name, at))
        due = {}
        for name, address in Subdomain.objects.filter(scan_history=scan).values_list('name', 'ip_addresses__address'):
            at = max((read[n] for n in (name.lower(), (address or '').lower()) if n in read), default=None)
            if at is not None:
                due[name.lower()] = max(at, due.get(name.lower(), at))
        DeferredRetest.objects.bulk_create([DeferredRetest(project_id=scan.domain.project_id, domain=scan.domain, scan=scan, host=host, signature=READ_AGAIN,
                                                           next_attempt_at=at + once_a_day.WINDOW + READ_AGAIN_MARGIN) for host, at in due.items()], ignore_conflicts=True)
        return len(due)
    except Exception:  # noqa: BLE001 - the ledger still says due: the daily assessment reads them
        logger.exception('could not queue the changed hosts of scan %s to be read again', scan.pk)
        return 0


def next_wait(rows, now=None):
    """When hosts whose scanner was missing again are tried next: after half the time they have waited so far (at least ``scanner_wait.delay()``, at most
    ``MAX_WAIT_STEP``), so a long outage costs a few tries, not one every ten minutes."""
    from cveFeed import scanner_wait
    now = now or timezone.now()
    oldest = min((row.created_at for row in rows), default=now)
    return now + max(scanner_wait.delay(), min(MAX_WAIT_STEP, (now - oldest) / 2))


def _worth_it(row):
    """Whether one change row is a reason to test again."""
    before, after = row['before'] or {}, row['after'] or {}
    if row['kind'] == 'service_changed':
        return isinstance(after, dict) and after.get('version') != before.get('version')
    if row['kind'] == 'auth_changed':
        return after.get('auth_state') == 'open' and before.get('auth_state') != 'open'
    return True


def _changed_evidence(scan):
    """Group all relevant change rows; equal evidence coalesces across scans."""
    from cveFeed.models import AssetChange
    by_host = defaultdict(list)
    rows = AssetChange.objects.filter(scan=scan, kind__in=TRIGGER_KINDS).values('host', 'kind', 'before', 'after')
    for row in rows.iterator(chunk_size=500):
        if _worth_it(row):
            by_host[row['host'].lower()].append([row['kind'], row['before'], row['after']])
    return {host: hashlib.sha1(json.dumps(sorted(items, key=lambda x: json.dumps(x, sort_keys=True, default=str)),
                                        sort_keys=True, default=str).encode()).hexdigest()
            for host, items in by_host.items()}


def _next_project(due):
    """The project to serve next: of those with due re-tests, the one whose re-tests were dispatched longest ago (never first),
    so one tenant's large discovery cannot hold every other project's re-tests behind its batches."""
    from django.db.models import Max

    from cveFeed.models import DeferredRetest
    projects = sorted(set(due.values_list('project_id', flat=True)))
    if not projects:
        return None
    served = dict(DeferredRetest.objects.filter(project_id__in=projects).exclude(status='pending')
                  .values('project_id').annotate(at=Max('updated_at')).values_list('project_id', 'at'))
    return min(projects, key=lambda p: (p in served, served.get(p) or timezone.now(), p))


def close_stale_scanner_waits(now=None):
    """Close the hosts queued again after a scanner wait (``cveFeed.scanner_wait``) that are still pending after ``scanner_wait_max_age()``. Such a
    row only asks for an early scan once a scanner is back; a day later its target's own schedule (the work conductor) has scanned the host or will,
    so keeping the row only holds a place in the queue that can starve newer work. Closed rows are ``failed`` (no re-test ran) and one activity line
    per project says how many and why. Returns how many were closed."""
    from cveFeed import activity, scanner_wait
    from cveFeed.models import DeferredRetest
    now = now or timezone.now()
    stale = DeferredRetest.objects.filter(status='pending', signature=scanner_wait.SIGNATURE, created_at__lt=now - scanner_wait_max_age())
    by_project = {}
    for project_id, pk in stale.values_list('project_id', 'pk')[:5000]:
        by_project.setdefault(project_id, []).append(pk)
    closed = 0
    for project_id, pks in by_project.items():
        n = DeferredRetest.objects.filter(pk__in=pks, status='pending').update(status='failed', updated_at=now)
        closed += n
        if n:
            hours = int(scanner_wait_max_age().total_seconds() // 3600)
            activity.log('changes', f'Closed {n} early re-test(s) of hosts that waited for a scanner and could not run within {hours} hours; '
                         'the targets\' own schedule scans those hosts', project=project_id)
    return closed


def sweep(now=None):
    """The five-minute sweep: close stale scanner-wait rows, then send up to ``sweep_batches()`` batches while fewer than ``in_flight_cap()`` hosts are
    out. One batch per sweep (about twelve an hour) could not keep up with a busy project, so its oldest, coldest hosts waited for days."""
    from cveFeed.models import DeferredRetest
    closed = close_stale_scanner_waits(now)
    sent, hosts = 0, 0
    for _ in range(sweep_batches()):
        out = DeferredRetest.objects.filter(status__in=['dispatching', 'queued', 'running']).count()
        if out >= in_flight_cap():
            break
        result = dispatch_deferred_retests()
        if not result.get('queued'):
            break
        sent += 1
        hosts += result['queued']
    return {'batches': sent, 'queued': hosts, 'closed': closed}


def dispatch_deferred_retests(limit=None):
    """Send one bounded batch: the least recently served project's due re-tests of one scan. A re-test pending longer than ``age_first()`` goes first,
    oldest first; otherwise the hottest hosts go first. Broker rejection leaves rows pending."""
    from django.db.models import OuterRef, Subquery, Value
    from django.db.models.functions import Coalesce, Greatest

    from cveFeed.models import DeferredRetest, HostState
    from cveFeed.tasks import retest_hosts
    from cveFeed import ledger
    now = timezone.now()
    with transaction.atomic():
        # A publisher crash is retried quickly; a running scan gets its full bounded execution window.
        DeferredRetest.objects.filter(status='dispatching', updated_at__lt=now - timedelta(minutes=5)).update(
            status='pending', next_attempt_at=now, updated_at=now)
        DeferredRetest.objects.filter(status__in=['queued', 'running'], updated_at__lt=now - timedelta(hours=3)).update(
            status='pending', next_attempt_at=now + timedelta(minutes=5), updated_at=now)
        due = DeferredRetest.objects.filter(status='pending', next_attempt_at__lte=now)
        from cveFeed import scanner_wait
        if scanner_wait.held_back():  # hosts that waited for a scanner are not sent while one is still missing: they would only wait again
            due.filter(signature=scanner_wait.SIGNATURE).update(next_attempt_at=now + scanner_wait.delay(), updated_at=now)
            due = due.exclude(signature=scanner_wait.SIGNATURE)
        project = _next_project(due)
        if project is None:
            return {'queued': 0}
        # within the project, the hottest changed hosts go first (HostState.score), oldest first at equal heat
        heat = Coalesce(Subquery(HostState.objects.filter(project_id=OuterRef('project_id'), host=OuterRef('host'))
                                 .values('score')[:1]), Value(0))
        # a row that waited past age_first() goes first: heat alone let every newer, hotter row overtake a cold one for ever. Of those the ones never tried, then
        # the one whose turn came first. By age, the oldest hosts whose scanner was missing each time were tried all day long and the rest never
        tried = models.Case(models.When(attempts=0, then=0), default=1, output_field=models.IntegerField())
        chosen = list(due.select_for_update(skip_locked=True).filter(project_id=project, created_at__lt=now - age_first())
                      .annotate(tried=tried).order_by('tried', 'next_attempt_at', 'id')[:1])
        if not chosen:
            chosen = list(due.select_for_update(skip_locked=True).filter(project_id=project).annotate(heat=heat)
                          .order_by('-heat', 'created_at', 'id')[:1])
        if not chosen:
            return {'queued': 0}
        first = chosen[0]
        waited = models.Q(signature__in=WITHOUT_CHANGE)  # hosts that changed and hosts that only waited never share a run: only the first are forced
        batch = list(due.select_for_update(skip_locked=True).filter(waited if first.signature in WITHOUT_CHANGE else ~waited, domain_id=first.domain_id, scan_id=first.scan_id)
                     .annotate(heat=heat, tried=tried).order_by('tried', '-heat', 'created_at', 'id')[:min(limit or max_hosts(), max_hosts())])
        ids, names = [r.id for r in batch], [r.host for r in batch]
        # Commit this claim before publishing: a fast worker must be able to see it.
        DeferredRetest.objects.filter(pk__in=ids).update(status='dispatching', attempts=Greatest('attempts', 0) + 1,
                                                        updated_at=now)
    ledger.record(RETEST_SERVICE, names, first.project_id, first.scan_id, 'queued')
    try:
        retest_hosts.delay(first.domain_id, names, first.scan_id, ids)
    except Exception:
        logger.exception('retest broker rejected %s hosts', len(names))
        DeferredRetest.objects.filter(pk__in=ids, status='dispatching').update(
            status='pending', next_attempt_at=timezone.now() + timedelta(minutes=5), updated_at=timezone.now())
        ledger.record(RETEST_SERVICE, names, first.project_id, first.scan_id, 'failed')
        return {'queued': 0, 'error': 'broker unavailable'}
    DeferredRetest.objects.filter(pk__in=ids, status='dispatching').update(status='queued', updated_at=timezone.now())
    return {'queued': len(names), 'hosts': names}


def queue_retests(scan):
    """Queue one re-test of the hosts that changed in ``scan``. Guards, in order: a partial scan (a new-hosts pipeline, and a
    re-test itself) never queues one, which is what stops a loop; a scan with nothing to re-test queues nothing. Active work
    and recent terminal episodes coalesce equal evidence; a later recurrence gets a new row and its own retry budget."""
    from cveFeed import activity, discovery, ledger
    from cveFeed.models import DeferredRetest
    from dashboard.models import Project
    if discovery.HOST_PIPELINE_TASK in (scan.tasks or []) or RETEST_TASK in (scan.tasks or []):
        return {'queued': 0, 'reason': 'partial scan'}
    evidence = _changed_evidence(scan)
    if not evidence:
        return {'queued': 0, 'reason': 'nothing changed'}
    domain, project = scan.domain, scan.domain.project_id
    with transaction.atomic():
        # Serialize producers even when no episode exists yet. A fast worker may finish between two producers;
        # the second must see that terminal episode before deciding whether it is time for another one.
        Project.objects.select_for_update().get(pk=project)
        prior_rows = DeferredRetest.objects.filter(project_id=project, host__in=evidence)
        known_hosts = set(prior_rows.values_list('host', flat=True).distinct())
        cutoff = min(timezone.now() - timedelta(seconds=ledger.ttl(RETEST_SERVICE)), scan.start_scan_date)
        prior = set(prior_rows.filter(
            models.Q(status__in=['pending', 'dispatching', 'queued', 'running']) |
            models.Q(updated_at__gte=cutoff) | models.Q(scan=scan)
        ).values_list('host', 'signature'))
        # Keep legacy coverage and source-scan replay protection. A delayed scan that began before the last
        # episode finished is still part of that episode, even if its callback arrives after the TTL.
        legacy_fresh = ledger.fresh(RETEST_SERVICE, evidence, project)
        to_add = [DeferredRetest(project_id=project, domain=domain, scan=scan, host=host, signature=sig)
                  for host, sig in evidence.items()
                  if (host, sig) not in prior and not (host in legacy_fresh and host not in known_hosts)]
        DeferredRetest.objects.bulk_create(to_add, ignore_conflicts=True)
    dispatched = dispatch_deferred_retests()
    if dispatched['queued']:
        names = dispatched['hosts']
        activity.log('changes', f'Re-testing {len(names)} changed host(s) of {domain.name}: {", ".join(names[:3])}'
                     f'{", ..." if len(names) > 3 else ""}', project=project, scan_id=scan.id)
    return dispatched if dispatched['queued'] or dispatched.get('error') else {
        'queued': 0, 'reason': 'nothing changed' if not to_add else 'deferred'}
