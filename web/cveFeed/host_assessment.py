"""Scoped, deduplicated assessments of individual inventoried hosts.

Every host has its own ``HostAssessment`` row (status, history, the Overview, the API), but the feed does not run one pipeline per host: hosts of one
target that are due together are carried through one pipeline run (``enqueue_batch`` / ``execute_batch``), so each Sentinel stage is handed many
targets at once instead of one tiny task per host that the pipeline then waits for. ``CVENGINE_ASSESS_BATCH`` sets how many (default 8, 1 to 64;
1 is one pipeline per host, as before)."""
import logging
import os
import uuid

from django.db import IntegrityError, transaction
from django.db.models import Q
from django.utils import timezone
from datetime import timedelta

from cveFeed.models import HostAssessment

logger = logging.getLogger(__name__)

# Host assessments and discovery scans share one queue (``discovery_queue``) and, by default, one priority, so a few hundred assessments queued by
# the top-up wait in front of every scan queued after them, and a scan can sit for hours behind them. The broker serves a lower number first (the
# Redis transport keeps one list per step, 0 3 6 9): assessments go to the last step, scans and everything else keep the first.
ASSESS_PRIORITY = 9
# A person's own request (Rescan host, the REST and MCP calls) goes to the first step instead: in front of every assessment the top-up queued, never
# refused for capacity, and never put off for the scans' share (``tasks.assess_host``). Its pipeline's Sentinel tasks are lifted the same way
# (``agentapi.sentinel_dispatch.PERSON_PRIORITY``).
PERSON_PRIORITY = 0
ACTIVE = ('queued', 'running')


def serialize(job):
    from cveFeed import scanner_wait
    from startScan.models import ScanActivity

    stages = []
    if job.scan_id:
        stages = list(ScanActivity.objects.filter(scan_of_id=job.scan_id).order_by('id').values(
            'name', 'title', 'status', 'error_message', 'time'))
        for stage in stages:
            stage['time'] = stage['time'].isoformat() if stage['time'] else None
            stage['not_finished'] = scanner_wait.unfinished_text(stage['error_message'])  # the code says finished; no scanner did its work
    return {'id': job.id, 'host': job.host, 'status': job.status, 'source': job.source,
            'scan_id': job.scan_id, 'front': job.front, 'stages': stages, 'result': job.result, 'error': job.error,
            # the run looked at no host: why, with when it was last scanned, and whether that is because nothing was due
            'note': str((job.result or {}).get('note') or ''), 'nothing_due': bool((job.result or {}).get('nothing_due')),
            'not_finished': (job.result or {}).get('not_finished') or [],  # the stages no scanner did: stage, title, kind, why, retry
            'created_at': job.created_at.isoformat(),
            'started_at': job.started_at.isoformat() if job.started_at else None,
            'finished_at': job.finished_at.isoformat() if job.finished_at else None}


ORPHAN_AFTER_MINUTES = 10  # a queued row older than this whose Celery task no longer exists does not count toward the caps


def active_count(project=None):
    """Host assessments occupying a slot: queued or running, not counting a row that has waited ``ORPHAN_AFTER_MINUTES`` for a task that
    no longer exists in any queue or worker (a restart took it; cveFeed.reaper queues such a row again, but until then it would
    hold a slot nothing will ever free). The broker is never asked from here (that takes seconds, and this runs on web requests and every minute):
    the answer is the last one the reaper's own probe stored (``broker_recovery.live_snapshot``), and it is only held against a row that already
    existed when it was taken. With no recent answer every active row counts."""
    rows = HostAssessment._base_manager.filter(status__in=ACTIVE)
    if project is not None:
        rows = rows.filter(project=project)
    total = rows.count()
    old = list(rows.filter(status='queued', created_at__lt=timezone.now() - timedelta(minutes=ORPHAN_AFTER_MINUTES))
               .values_list('celery_id', 'created_at')[:100])
    if not old:
        return total
    from cveFeed import broker_recovery
    snapshot = broker_recovery.live_snapshot()
    if snapshot is None:
        return total
    live, taken_at = snapshot
    return total - sum(1 for task_id, created in old if created < taken_at and (not task_id or task_id not in live))


BATCH_ENV = 'CVENGINE_ASSESS_BATCH'
DEFAULT_BATCH, MAX_BATCH = 8, 64  # 64 is what one dispatched nmap/naabu task takes (agentapi.sentinel_broker.MAX_ADDRESSES)


def batch_size():
    """Most hosts of one target carried through one assessment pipeline run (``CVENGINE_ASSESS_BATCH``, default 8, held to 1..64; 1 runs
    every host on its own, exactly as before batching). An unreadable value is the default. A value saved on Settings, configMaxxing wins over
    the environment (see ``cveFeed.scan_concurrency``); when it cannot be read, the environment decides."""
    try:
        from cveFeed import scan_concurrency
        got = scan_concurrency.resolve('assess_batch')
        if got['source'] in ('admin', 'auto'):  # saved by a person, or chosen by the auto-tuner (cveFeed.autotune)
            return got['value']
    except Exception:  # noqa: BLE001 - the saved copy is a cache: without it the environment decides
        logger.debug('assessment batch: the saved size could not be read', exc_info=False)
    try:
        wanted = int(str(os.environ.get(BATCH_ENV, '')).strip())
    except ValueError:
        wanted = DEFAULT_BATCH
    return max(1, min(MAX_BATCH, wanted))


SHARE_DEFER_LIMIT = 40  # after this many looks (an hour at 90 seconds) an assessment held back by the share limit runs anyway: it must not wait for ever behind a gate that stays shut, and the reaper only fails a queued row after twelve hours
SHARE_DEFER_SECONDS = 90  # an assessment held back by the share limit is looked at again after this long (queued again with a delay; its row stays queued)


def share_limit():
    """The most discovery-pool slots host assessments may hold while a scan waits (``assess_share_percent`` of ``discovery_concurrency``, at least 1), or None when
    the limit is off (100)."""
    from cveFeed import scan_concurrency
    percent = scan_concurrency.resolve('assess_share_percent')['value']
    if percent >= 100:
        return None
    return max(1, int(scan_concurrency.resolve('discovery_concurrency')['value'] * percent // 100))


def slots_held():
    """How many discovery-pool slots the running assessments hold: one per running TASK. The rows of one batch share a ``celery_id`` and are one task; every other running row
    is a task of its own (a project no live Sentinel covers, or one a host-narrowed Sentinel covers, runs one host per task, and so does a person's single request). FC-2:
    this used to be rows divided by the batch size, which counted eight single-host tasks in a pool of eight as one slot."""
    rows = list(HostAssessment.objects.filter(status='running').values_list('celery_id', flat=True))
    return len({c for c in rows if c}) + sum(1 for c in rows if not c)


def deferral_count(task_id):
    """How many times this task has been put off by the share limit (a Redis counter that outlives the re-queued copies and expires after six hours). 0 when it cannot be read."""
    try:
        from cvengine import resources
        client = resources.redis_client()
        if client is None or not task_id:
            return 0
        key = f'cvengine:assess_deferred:{task_id}'
        n = int(client.incr(key))
        client.expire(key, 6 * 3600)
        return n
    except Exception:  # noqa: BLE001
        return 0


def still_queued(ids):
    """Whether any of these assessment rows is still waiting to start. A message for rows that ended meanwhile (stopped, failed by the reaper, finished, deleted) is not put off again."""
    return HostAssessment.objects.filter(pk__in=ids, status='queued').exists()


def over_share():
    """Whether a queued assessment must wait now: a discovery scan is waiting for a slot AND the running assessments already hold their share of the pool
    (``share_limit``). With no scan waiting assessments may use the whole pool, so an instance that is not starved is not slowed. Never raises: a count that
    cannot be read means no limit."""
    try:
        limit = share_limit()
        if limit is None or slots_held() < limit:
            return False
        from cveFeed import counts
        return counts.waiting_scans().exists()  # a queued row nothing will start (counts.stuck_queued_q) waits for no slot
    except Exception:  # noqa: BLE001
        logger.debug('assessment share: could not be checked, so not limited', exc_info=False)
        return False


def batch_size_for(project):
    """``batch_size()``, except 1 where batching would do harm:

    * a project a host-narrowed Sentinel covers (``agentapi.sentinel_broker.host_narrowed``): a task naming many hosts can be claimed by a Sentinel
      that only some of them are in the scope of, so those hosts keep one pipeline run, and one task, each;
    * a project no live Sentinel covers (``project_slots`` is 0): the work waits for a Sentinel, and a big batch would only grow what one late
      or expired task leaves undone."""
    size = batch_size()
    if size > 1:
        try:
            from agentapi import sentinel_broker
            if not sentinel_broker.project_slots(project) or sentinel_broker.host_narrowed(project):
                return 1
        except Exception:  # noqa: BLE001 - when it cannot be told, the safe answer is no batching
            logger.exception('could not tell how project %s is covered by Sentinels', project.pk)
            return 1
    return size


def _live_rows(project=None):
    """``[(celery_id, ...)]`` of the active rows that count: ``active_count``'s rule, row by row (a queued row older than ``ORPHAN_AFTER_MINUTES``
    that the reaper's last broker snapshot says has no task is left out)."""
    rows = HostAssessment._base_manager.filter(status__in=ACTIVE)
    if project is not None:
        rows = rows.filter(project=project)
    rows = list(rows.values_list('celery_id', 'status', 'created_at'))
    cutoff = timezone.now() - timedelta(minutes=ORPHAN_AFTER_MINUTES)
    if any(status == 'queued' and created < cutoff for _, status, created in rows):
        from cveFeed import broker_recovery
        snapshot = broker_recovery.live_snapshot()
        if snapshot is not None:
            live, taken_at = snapshot
            rows = [r for r in rows if not (r[1] == 'queued' and r[2] < cutoff and r[2] < taken_at and (not r[0] or r[0] not in live))]
    return rows


def active_slots(project=None):
    """Pipeline runs occupying a worker slot: the rows of a batch count once, since a batch is one Celery task, one worker slot and one stream of
    Sentinel tasks however many hosts it carries (its rows share a Celery task id); a row with no task id yet is a run of its own. Counted from the
    rows that count (``_live_rows``, so an orphaned batch holds no slot), never as ``active_count`` less something. The caps below are in these
    slots; the hosts in flight are bounded by them times the batch size, and ``active_count`` still counts every host."""
    if batch_size() <= 1:  # no batches are made: one row, one run, exactly as before (a batch still queued from before is counted by host: the safe side)
        return active_count(project)
    rows = _live_rows(project)
    return len({celery_id for celery_id, _, _ in rows if celery_id}) + sum(1 for celery_id, _, _ in rows if not celery_id)


def batches(subs, size=None):
    """``subs`` (``Subdomain`` rows, in order) grouped into lists of at most ``size`` hosts that may share one pipeline run: the same target of the
    same project (the stages, the Sentinels' rights and the gates are the target's), never a host-scoped target or an address typed as a host
    (those have their own address rules: ``is_scannable_ip`` is asked per project for them), which each run alone."""
    from targetApp.target_types import classify_target, IP
    size = batch_size() if size is None else size
    groups, order = {}, []
    for sub in subs:
        domain = sub.target_domain
        alone = size <= 1 or domain.is_host_scoped() or classify_target(sub.name) == IP
        key = ('alone', sub.pk) if alone else (domain.project_id, domain.pk)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(sub)
    out = []
    for key in order:
        rows = groups[key]
        out.extend(rows[i:i + size] for i in range(0, len(rows), max(1, size)))
    return out


BASE_GLOBAL_CAP, BASE_PROJECT_CAP = 20, 5
SENTINEL_QUEUE_FACTOR = 3  # assessments in flight per Sentinel slot: the slots working, plus twice as many waiting behind them


def caps(project=None):
    """``(global cap, per-project cap)`` of host assessments in flight. 20 and 5 on their own; with live Sentinels the work is mostly theirs to do
    (an assessment waits on one for most of its stages), so more may be in flight: ``SENTINEL_QUEUE_FACTOR`` times the slots, so a Sentinel always has
    twice its capacity queued behind what it is running, instead of idling between the few assessments a small cap lets through."""
    try:
        from agentapi import sentinel_broker
        total = sentinel_broker.total_slots()
        mine = sentinel_broker.project_slots(project) if project is not None else 0
    except Exception:  # noqa: BLE001 - the base caps are always safe
        return BASE_GLOBAL_CAP, BASE_PROJECT_CAP
    return (max(BASE_GLOBAL_CAP, BASE_GLOBAL_CAP + SENTINEL_QUEUE_FACTOR * total),
            max(BASE_PROJECT_CAP, SENTINEL_QUEUE_FACTOR * mine))


class _Gates:
    """What every host of one project is held to, read once for a whole batch (``enqueue_batch``): the bug bounty gate, the declared internal networks, the
    excluded names and which of the batch's hosts are archived. ``_admit`` asked for each of them again for every host: 11 statements a host, 2,100 for a
    top-up that queues 190 hosts."""

    def __init__(self, project, hosts):
        from cveFeed.bounty_gate import Gate
        from cveFeed.exclusions import excluded_names
        from cveFeed.models import HostState
        from targetApp.target_types import internal_networks
        self.gate = Gate()
        self.networks = internal_networks(project.pk)
        self.excluded = excluded_names(project.pk)
        self.archived = set(HostState.objects.filter(project=project, host__in=hosts, archived_at__isnull=False).values_list('host', flat=True))
        self.active = set(HostAssessment.objects.filter(project=project, host__in=hosts, status__in=ACTIVE).values_list('host', flat=True))


def _admit(project, sub, unattended=True, gates=None):
    """``(target domain, host name)`` for a stored host owned by this project that may be assessed, else ``ValueError``. ``gates``: what a batch read once
    for all of its hosts (``_Gates``)."""
    from cveFeed.exclusions import is_excluded, normalize
    from cveFeed.models import HostState
    from targetApp.models import Domain
    from targetApp.target_types import sentinel_only_target

    domain = sub.target_domain
    host = sub.name.lower().rstrip('.')
    if not domain or domain.project_id != project.pk or not (host == domain.name.lower() or
            (not domain.is_host_scoped() and host.endswith('.' + domain.name.lower()))):
        raise ValueError('host is outside its stored target scope')
    if sentinel_only_target(host, project.pk, None if gates is None else gates.networks):
        raise ValueError('internal hosts are assessed by an internal Sentinel scan')
    if unattended and domain.discovery_mode == Domain.DISCOVERY_MANUAL:  # "just add them, do not scan yet": only a person's request assesses its hosts
        from cveFeed.manual_only import other_holder
        domain = other_holder(project.pk, host)  # unless a target that is not manual only holds the host too: then it is that target's
        if domain is None:
            raise ValueError('the target is set to manual only; assess its hosts yourself, or pick a discovery mode for it')
    if (bool(normalize(host)) and normalize(host) in gates.excluded) if gates is not None else is_excluded(project.pk, host):
        raise ValueError('host is excluded')
    from cveFeed.bounty_gate import Gate
    why = (gates.gate if gates is not None else Gate()).refusal(project.pk, host, unattended=unattended)  # no person behind it: a bug bounty project must have confirmed automated testing; any caller: the host must be in scope
    if why:
        raise ValueError(f'host is not scanned: {why}')
    if (host in gates.archived) if gates is not None else HostState.objects.filter(project=project, host=host, archived_at__isnull=False).exists():
        raise ValueError('host is archived; restore it before scanning')
    return domain, host


def _require_capacity(project):
    """``RuntimeError`` when the queue is at capacity. The global caps count every project: _base_manager is not narrowed to the caller's projects
    by the tenancy scope, which inside a request would make "20 at once across the installation" mean 20 per user. They are counted in worker
    slots (``active_slots``: a batch is one)."""
    from startScan.models import ScanHistory
    active_scans = ScanHistory._base_manager.filter(Q(scan_status=-1) | Q(scan_status=1,
                                                                          start_scan_date__gte=timezone.now() - timedelta(hours=11)))
    global_cap, project_cap = caps(project)
    held, mine, scans = active_slots(), active_slots(project), active_scans.count()
    if held >= global_cap or mine >= project_cap or scans >= max(20, global_cap):
        raise RuntimeError(capacity_message(held, global_cap, mine, project_cap, scans))


def capacity_message(held, global_cap, mine, project_cap, scans):
    """Which limit refused the host, with its numbers, and what an administrator can do about it. It starts with the sentence callers have always
    matched on. It used to say only "retry later" while the Sentinels showed nothing waiting: a limit that is hit with idle Sentinels is a pool of
    discovery workers too small to start the work that is queued (``DISCOVERY_CONCURRENCY``), and the text says so when that is the case."""
    if held >= global_cap:
        which = f'{held} host assessments are queued or running across the installation (limit {global_cap})'
    elif mine >= project_cap:
        which = f'{mine} host assessments of this project are queued or running (limit {project_cap})'
    else:
        which = f'{scans} scans are running or starting across the installation (limit {max(20, global_cap)})'
    text = f'host assessment queue is at capacity: {which}. Retry when some finish.'
    try:
        from cveFeed import autotune
        pin = autotune.discovery_pin()
    except Exception:  # noqa: BLE001 - the message is never worth a failed request
        pin = None
    if pin:
        text += (f' Only {pin["value"]} can run at once because {pin["env"]} is set in the environment (.env), so the queue drains slowly even when the '
                 'Sentinels are idle: remove that line, or set it to 4 or more, and restart.')
    return text


def enqueue(project, sub, *, source='manual', user=None, unattended=None):
    """Accept only a stored host owned by this project; a model cannot supply a new target.

    A person's own request (``user`` given, not ``unattended``) is never refused for capacity: it goes to the front of the queue
    (``PERSON_PRIORITY``). When the host already waits in the queue (the top-up queued it, alone or in a batch), that row is moved to the front
    instead of a second one being made (``_to_front``); a row already running is returned as it is. Unattended callers keep the caps (a token
    start of the AI host review keeps its user on the record, ``requested_by``, but is not a person's request: it is not ``front``)."""
    unattended = (user is None) if unattended is None else unattended
    person = user is not None and not unattended
    domain, host = _admit(project, sub, unattended=unattended)
    existing = HostAssessment.objects.filter(project=project, host=host, status__in=ACTIVE).order_by('id').first()
    if existing:
        if person and existing.status == 'queued' and not existing.front:
            _to_front(existing, user)
            existing.refresh_from_db()
        return existing, False
    if not person:
        _require_capacity(project)
    try:
        with transaction.atomic():
            job = HostAssessment.objects.create(project=project, domain=domain, host=host, source=source, requested_by=user, front=person)
    except IntegrityError:
        return HostAssessment.objects.get(project=project, host=host, status__in=ACTIVE), False
    from cveFeed.tasks import assess_host
    try:
        task = _publish(assess_host, job.pk, person)
        HostAssessment.objects.filter(pk=job.pk, status='queued').update(celery_id=task.id)
        if user is not None:  # what a sweep queues is one line of the sweep's (``coverage_topup``)
            from cveFeed import activity
            activity.log('discovery', f'Host assessment #{job.pk} queued for {host}{" at the front of the queue" if person else ""}', project=project.pk,
                         status='queued')
    except Exception as exc:
        logger.exception('could not enqueue host assessment %s', job.pk)
        HostAssessment.objects.filter(pk=job.pk).update(status='failed', finished_at=timezone.now(),
                                                         error=f'broker enqueue failed: {type(exc).__name__}')
        job.refresh_from_db()
        return job, True
    job.refresh_from_db()
    return job, True


def _publish(assess_host, job_id, person):
    """Send ``assess_host`` for one row: a person's at the front of the discovery queue, and marked so it is never put off for the scans' share."""
    if person:
        return assess_host.apply_async(args=[job_id], kwargs={'front': True}, queue='discovery_queue', priority=PERSON_PRIORITY)
    return assess_host.apply_async(args=[job_id], queue='discovery_queue', priority=ASSESS_PRIORITY)


def _to_front(job, user):
    """Move a queued assessment to the front because a person asked for this host: a fresh message at ``PERSON_PRIORITY`` that becomes the row's
    task, and the row becomes the person's (``requested_by`` and ``front``, so its pipeline runs as a person's and its Sentinel tasks are lifted too). A row of a
    batch leaves the batch: it now has its own task id, so it holds its own slot. The old message is left where it is: whichever runs first takes
    the row (``execute`` claims it only while it is queued) and the other finds it no longer queued and does nothing. ``created_at`` restarts, so
    the row is not taken for an orphan of a task the broker no longer holds. Nothing when it already started."""
    from cveFeed.tasks import assess_host
    if not HostAssessment.objects.filter(pk=job.pk, status='queued').update(requested_by=user, front=True, created_at=timezone.now()):
        return
    try:
        task = _publish(assess_host, job.pk, True)
    except Exception:  # noqa: BLE001 - its old message still holds it: it runs in its turn
        logger.exception('could not move host assessment %s to the front', job.pk)
        return
    HostAssessment.objects.filter(pk=job.pk, status='queued').update(celery_id=task.id)
    from cveFeed import activity
    activity.log('discovery', f'Host assessment #{job.pk} for {job.host} moved to the front of the queue', project=job.project_id, status='queued')


def enqueue_batch(project, subs, *, source='topup'):
    """Queue ``subs`` (hosts of one target of ``project``, from ``batches``) as ONE pipeline run with a row per host. Returns ``(jobs, skipped)``:
    the rows queued, and ``[(sub, reason)]`` for each host that was not (a gate refused it, or it already has an active assessment). Every host
    passes the same gates as ``enqueue`` (scope, internal ranges, exclusions, bug bounty confirmation and scope, archive, no second active row); a
    host refused is left out and the others go on. ``RuntimeError`` when the queue is at capacity. A single host is exactly ``enqueue``."""
    subs = list(subs)
    if len(subs) == 1:
        try:
            job, created = enqueue(project, subs[0], source=source)
        except ValueError as exc:
            return [], [(subs[0], str(exc))]
        if created and job.status == 'queued':
            return [job], []
        return [], [(subs[0], 'already queued' if not created else job.error or job.status)]
    admitted, skipped, domain = [], [], None
    gates = _Gates(project, {s.name.lower().rstrip('.') for s in subs})
    for sub in subs:
        try:
            sub_domain, host = _admit(project, sub, gates=gates)
        except ValueError as exc:
            skipped.append((sub, str(exc)))
            continue
        if domain is not None and sub_domain.pk != domain.pk:
            skipped.append((sub, 'a batch holds the hosts of one target'))
            continue
        if host in gates.active:
            skipped.append((sub, 'already queued'))
            continue
        domain = sub_domain
        admitted.append((sub, host))
    if not admitted:
        return [], skipped
    _require_capacity(project)
    created = []  # (sub, row)
    try:  # one INSERT for the batch
        with transaction.atomic():
            rows = HostAssessment.objects.bulk_create([HostAssessment(project=project, domain=domain, host=host, source=source) for _, host in admitted])
        created = [(sub, row) for (sub, _host), row in zip(admitted, rows)]
    except IntegrityError:  # a second sweep queued one of them between the check and now: one by one, so only that host is left out
        for sub, host in admitted:
            try:
                with transaction.atomic():
                    created.append((sub, HostAssessment.objects.create(project=project, domain=domain, host=host, source=source)))
            except IntegrityError:
                skipped.append((sub, 'already queued'))
    jobs = [job for _, job in created]
    if not jobs:
        return [], skipped
    task_id = str(uuid.uuid4())  # the rows share it: a batch is one Celery task (the reaper and ``active_slots`` read the group from it)
    ids = [job.pk for job in jobs]
    HostAssessment.objects.filter(pk__in=ids).update(celery_id=task_id)
    from cveFeed.tasks import assess_hosts
    try:
        assess_hosts.apply_async(args=[ids], task_id=task_id, queue='discovery_queue', priority=ASSESS_PRIORITY)
    except Exception as exc:
        logger.exception('could not enqueue host assessment batch %s', ids)
        HostAssessment.objects.filter(pk__in=ids).update(status='failed', finished_at=timezone.now(),
                                                         error=f'broker enqueue failed: {type(exc).__name__}')
        return [], skipped + [(sub, f'broker enqueue failed: {type(exc).__name__}') for sub, _ in created]
    return list(HostAssessment.objects.filter(pk__in=ids).order_by('pk')), skipped


def _unassessable(job):
    """Whether the host may no longer be assessed now: it is gone from the inventory, internal, excluded, archived, outside its target, or
    scanning is paused, or the program's scope or confirmation changed while it queued (re-read here: that is the point of use)."""
    from cveFeed.bounty_gate import Gate
    from cveFeed.exclusions import is_excluded
    from cveFeed.models import HostState
    from cveFeed.scan_control import pause_requested
    from startScan.models import Subdomain
    from targetApp.models import Domain
    from targetApp.target_types import sentinel_only_target

    current = Subdomain.objects.filter(target_domain=job.domain, name=job.host).exists()
    return bool(not current or sentinel_only_target(job.host, job.project_id) or is_excluded(job.project_id, job.host) or
                (job.requested_by_id is None and job.domain.discovery_mode == Domain.DISCOVERY_MANUAL) or
                HostState.objects.filter(project_id=job.project_id, host=job.host, archived_at__isnull=False).exists() or
                (job.domain.is_host_scoped() and job.host != job.domain.name.lower()) or pause_requested() or
                Gate().refusal(job.project_id, job.host, unattended=job.requested_by_id is None))


BATCH_STOPPED = 'Stopped with the run it was part of: another host of that run was stopped by a person'  # see agentapi.services.stop_host_assessment


REFUSED = {'status': 'inconclusive', 'error': 'host is absent, excluded, outside scope, or scanning is paused'}


OUTCOMES = ('completed', 'inconclusive', 'failed', 'stopped')


def _outcome_text(totals):
    n = sum(totals.values())
    return f'Assessed {n:,} host{"s" if n != 1 else ""} in the last hour: ' + ', '.join(f'{totals[k]:,} {k}' for k in OUTCOMES if totals.get(k))


def _finish(job, result):
    """Store one host's outcome: its status, its streak of attempts with no scannable address, and the activity: a line of its own for a person's request and for
    a failure, a count on the project's hourly line for every automatic one."""
    from cveFeed import activity
    from cveFeed.unresolved_archive import record_attempt
    state = result.get('status')
    # a stage that failed leaves the assessment incomplete even though the scan (and the inventory it found) stands
    # and one that no scanner did leaves it incomplete too: it is asked again (``scanner_wait``), and the host check never reads as completed without it
    status = (('failed' if result.get('failed_stages') else 'inconclusive' if result.get('not_finished') else 'completed') if state == 2 else 'stopped' if state == 'aborted' else
              'inconclusive' if state in ('empty', 'inconclusive') else 'failed')
    record_attempt(job.project, job.domain, job.host, result)
    said = '. '.join(filter(None, [str(result.get('error') or ''), str(result.get('not_finished_text') or '')]))
    HostAssessment.objects.filter(pk=job.pk, status='running').update(status=status, result=result, error=said[:300], finished_at=timezone.now())
    if job.requested_by_id is None:
        activity.rollup('discovery', 'assessments', {status: 1}, _outcome_text, project=job.project_id)
        if status != 'failed':
            return status
    activity.log('discovery', f'Host assessment #{job.pk} {status} for {job.host}' +
                 (f': {said[:300]}' if said else ''),
                 project=job.project_id, status='failed' if status == 'failed' else 'done', scan_id=result.get('scan_id'))
    return status


def _diagnosed(job, result):
    """A failed run reports the exception text of whatever stopped it; every other state carries the pipeline's own explanation
    ("Failed stages: nmap_scan", "stopped", why it was inconclusive), which stays."""
    from cveFeed import activity
    from cveFeed.discovery import FAILED
    if result.get('error') and result.get('status') == FAILED:
        return {**result, 'error': activity.diagnostic(f'Host assessment #{job.pk}', result['error'])}
    return result


def _failed(job, exc):
    from cveFeed import activity
    return {'status': 'failed', 'error': activity.diagnostic(f'Host assessment #{job.pk}', f'{type(exc).__name__}: {exc}', type(exc).__name__)}


HOLD_KEY = 'cve:assess:hold:'
HOLD_FIRST, HOLD_MAX = 10 * 60, 6 * 3600  # seconds a project's automatic assessments rest after a DNS lookup no Sentinel took; doubles each time


def held(project):
    """Whether the automatic assessments of this project rest now, because no Sentinel took the last DNS lookup (``_not_run``). The rest ends with the outage: a
    Sentinel that has a free slot for the lookups leaves only its first ten minutes, so a new host is assessed as soon as a scanner is there."""
    from django.core.cache import cache
    from agentapi import sentinel_broker
    try:
        now, state = timezone.now(), cache.get(f'{HOLD_KEY}{project.pk}')
        if not state or state['until'] <= now:
            return False
        return not (_first_rest_over(state, now) and sentinel_broker.capacity_state(project, 'dns_resolve')['state'] == 'free')
    except Exception:  # noqa: BLE001 - without the cache there is no rest
        return False


def _first_rest_over(state, now):
    return now >= state['until'] - timedelta(seconds=state['seconds']) + timedelta(seconds=HOLD_FIRST)


def _not_run(jobs):
    """No Sentinel took the DNS lookup of these automatic assessments: nothing ran, so their rows go away instead of reading ``inconclusive`` (the hosts stay
    due), and the project's next automatic assessment waits: ten minutes, then twice as long each time, at most six hours. One line says so."""
    from django.core.cache import cache
    from cveFeed import activity
    project_id, now = jobs[0].project_id, timezone.now()
    HostAssessment.objects.filter(pk__in=[job.pk for job in jobs], status='running').delete()
    key = f'{HOLD_KEY}{project_id}'
    try:
        state = cache.get(key) or {'seconds': 0, 'until': now}
        if state['until'] <= now or _first_rest_over(state, now):  # a second batch that was already on its way does not lengthen the rest
            seconds = min(HOLD_MAX, state['seconds'] * 2 or HOLD_FIRST)
            state = {'seconds': seconds, 'until': now + timedelta(seconds=seconds)}
            cache.set(key, state, 2 * HOLD_MAX)
            activity.log('discovery', f'No Sentinel took the DNS lookups of the hosts that are due; they stay due and are tried again when one is free, in {seconds // 60} minutes at the latest',
                         project=project_id, status='waiting')
    except Exception:  # noqa: BLE001
        logger.exception('could not set the rest of the assessments of project %s', project_id)
    return {'status': 'not_run', 'hosts': len(jobs)}


def _ran(project_id):
    """A lookup was answered: the project's automatic assessments no longer rest."""
    from django.core.cache import cache
    try:
        cache.delete(f'{HOLD_KEY}{project_id}')
    except Exception:  # noqa: BLE001
        pass


def execute(job_id, celery_id=None):
    from cveFeed.discovery import NOT_RUN, run_host_pipeline

    now = timezone.now()
    if not HostAssessment.objects.filter(pk=job_id, status='queued').update(status='running', started_at=now):
        return {'status': 'stopped_or_already_started'}
    job = HostAssessment.objects.select_related('domain', 'project').get(pk=job_id)
    from cveFeed import activity
    if job.requested_by_id is not None:  # an automatic one is counted when it ends (``_finish``)
        activity.log('discovery', f'Host assessment #{job.pk} started for {job.host}', project=job.project_id, status='running')
    try:
        if _unassessable(job):
            result = dict(REFUSED)
        else:
            # only a person's own request (``front``) bypasses the ledger's freshness windows; an automatic one runs the stages that are due
            outcome = run_host_pipeline(job.domain_id, [job.host], celery_id=celery_id, retest=job.front, force=job.front, hygiene=True,
                                        assessment_id=job_id, by_person=job.requested_by_id is not None, initiated_by_id=job.requested_by_id if job.front else None,
                                        then=('host_assessment.one', {'job_id': job_id}))
            if outcome.get('status') != NOT_RUN:
                _ran(job.project_id)
            from agentapi import stage_runs
            if stage_runs.is_waiting(outcome):  # its stages wait on Sentinels without this worker: the callback finishes the assessment
                return outcome
            if outcome.get('status') == NOT_RUN:
                return _not_run([job])
            result = _diagnosed(job, outcome)
    except Exception as exc:
        logger.exception('host assessment %s failed', job_id)
        result = _failed(job, exc)
    _finish(job, result)
    return result


def _finish_one(result, job_id):
    """The continuation of an assessment whose stages waited on Sentinels (``agentapi.stage_runs``): what ``execute`` does with the result."""
    job = HostAssessment.objects.select_related('domain', 'project').filter(pk=job_id).first()
    if job is not None:
        _finish(job, _diagnosed(job, result))


def _settle_batch(eligible, outcome, statuses):
    """Give each host of a batch run its own outcome: the one the pipeline named for it, else the run's."""
    own = outcome.pop('per_host', {}) if isinstance(outcome, dict) else {}
    for job in eligible:
        if job.host in own:
            result = own[job.host]
        else:  # the host went through the stages: the run's result, with this host's own count of what resolved
            result = {**outcome, 'batch_hosts': len(eligible), **({'resolved': 1} if 'resolved' in outcome else {})}
        status = _finish(job, _diagnosed(job, result))
        statuses[status] = statuses.get(status, 0) + 1


def _finish_batch(result, job_ids):
    """The continuation of a batch whose stages waited on Sentinels: what ``execute_batch`` does with the run's result."""
    jobs = list(HostAssessment.objects.select_related('domain', 'project').filter(pk__in=job_ids, status='running').order_by('pk'))
    if jobs:
        _settle_batch(jobs, dict(result or {}), {})


def _register():
    from agentapi import stage_runs
    stage_runs.continuation('host_assessment.one')(_finish_one)
    stage_runs.continuation('host_assessment.batch')(_finish_batch)


def execute_batch(job_ids, celery_id=None):
    """Run the queued assessments ``job_ids`` (hosts of one target, from ``enqueue_batch``) as one pipeline run, then settle each host on its own.

    A row stopped while it waited is skipped. Each host is checked again at the point of use (``_unassessable``) and one that no longer passes is
    ``inconclusive`` alone; the others go on. The pipeline names the hosts that did not reach the stages (no answer from DNS, no scannable
    address, dropped by a gate): each gets its own outcome and the rest the run's. A stage that failed is every host's, as the scan is shared,
    and a run that is stopped (the scan, or a pause) stops them all. Returns ``{'hosts': n, 'statuses': {status: count}}``."""
    from cveFeed import activity
    from cveFeed.discovery import NOT_RUN, run_host_pipeline

    claimed = []
    for pk in dict.fromkeys(job_ids):
        if HostAssessment.objects.filter(pk=pk, status='queued').update(status='running', started_at=timezone.now()):
            claimed.append(pk)
    if not claimed:
        return {'status': 'stopped_or_already_started'}
    jobs = list(HostAssessment.objects.select_related('domain', 'project').filter(pk__in=claimed).order_by('pk'))
    groups = {}
    for job in jobs:  # enqueue_batch makes one target; a row that is not is still never run with another target's
        groups.setdefault((job.domain_id, job.requested_by_id, job.front), []).append(job)
    statuses = {}
    for (domain_id, requested_by, front), group in groups.items():
        if requested_by is not None:
            activity.log('discovery', f'Host assessments #{group[0].pk} to #{group[-1].pk} started as one run for {len(group)} host'
                         f'{"s" if len(group) != 1 else ""} of {group[0].domain.name}', project=group[0].project_id, status='running')
        try:
            eligible = []
            for job in group:
                if _unassessable(job):
                    status = _finish(job, dict(REFUSED))
                    statuses[status] = statuses.get(status, 0) + 1
                else:
                    eligible.append(job)
            if not eligible:
                continue
            outcome = run_host_pipeline(domain_id, [job.host for job in eligible], celery_id=celery_id, retest=front, force=front, hygiene=True,
                                        assessment_ids=[job.pk for job in eligible], by_person=requested_by is not None,
                                        initiated_by_id=requested_by if front else None,
                                        then=('host_assessment.batch', {'job_ids': [job.pk for job in eligible]}))
            if outcome.get('status') != NOT_RUN:
                _ran(group[0].project_id)
            from agentapi import stage_runs
            if stage_runs.is_waiting(outcome):  # the stages wait on Sentinels without this worker: the callback settles these hosts
                statuses['waiting'] = statuses.get('waiting', 0) + len(eligible)
                continue
            if outcome.get('status') == NOT_RUN:
                _not_run(eligible)
                statuses[NOT_RUN] = statuses.get(NOT_RUN, 0) + len(eligible)
                continue
            _settle_batch(eligible, outcome, statuses)
        except Exception as exc:
            logger.exception('host assessment batch %s failed', [job.pk for job in group])
            for job in group:
                if HostAssessment.objects.filter(pk=job.pk, status='running').exists():
                    status = _finish(job, _failed(job, exc))
                    statuses[status] = statuses.get(status, 0) + 1
    return {'hosts': len(jobs), 'statuses': statuses}


_register()
