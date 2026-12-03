"""Deleting a project or an organization in the background, in small batches that any server can take.

A request only marks the project (``Project.deleting_at``) or the organization and its projects (``Org.deleting_at``) and answers 202 at once.
From that moment ``Project.objects`` no longer returns the project (``dashboard.models.LiveProjectManager``): it leaves every list, picker and page,
and no Sentinel claims, accepts or reports its work, because a Sentinel's projects are read through that manager. The rows under it are then
removed by a Celery job (``cveFeed.tasks.delete_tenant``), bottom-up:

* every table the project's delete cascades to (``bounded_delete.plan``), children before parents, each one read by its own primary key a batch at
  a time, and each batch deleted with one ``DELETE ... WHERE id IN (...)`` on that table alone. Django's collector is not used: it read a whole
  batch's related rows in one pass and let one statement run as long as the batch made it, which is how a 2,000 row batch of activity rows hit the
  web statement timeout on a busy host. Here, before a batch of rows goes, its many-to-many link rows are deleted by their key, the rows of other
  tables that point at it with ``SET_NULL`` are cleared by their key, and any row that still cascades from it by another key is deleted first the
  same way. A model with delete signal receivers (screenshot files, cache drops) gets them for each row, as Django's delete sends them;
* each batch is its own transaction with a statement limit (``STATEMENT_MS``) and a lock limit (``LOCK_MS``), so it never holds a lock a Sentinel
  claim waits on for long. The batch size adapts to keep a batch under ``STEP_SECONDS``: it halves when a batch is slow, quarters when a statement
  is cut off (and the batch is read again), and grows again when batches are quick. The job pauses ``PAUSE`` seconds between batches;
* a run lasts at most ``SLICE_SECONDS`` and then queues the next one. A lost run (a worker restart, a timeout) is picked up again by
  ``resume`` (called every 15 minutes by ``reap_stuck_jobs``) once its lock has expired. Every committed batch stays done, so a run that stops
  anywhere, and a project an older release deleted part way, is finished by the next run;
* the project row goes last, with its memberships, in one short transaction that also writes the audit row of the finish. Rows a running scan
  wrote meanwhile are caught by repeating the pass until a whole pass finds nothing.

The audit log records the start (``project.delete.start``, ``org.delete.start``) when the request is made and the finish (``project.delete``,
``org.delete``) when the last row is gone.
"""
import logging
import time
import uuid

from django.core.cache import cache
from django.db import IntegrityError, OperationalError, models, transaction
from django.db.models import signals
from django.utils import timezone

logger = logging.getLogger(__name__)

STEP_SECONDS = 2.0  # a batch should take less than this
STATEMENT_MS = 10000  # a statement past this is cut off by Postgres, and its batch is tried again smaller
LOCK_MS = 3000  # a batch never waits longer than this for a row lock: it gives way and is tried again
PAUSE = 0.25  # between two batches, so the job never takes the database for itself
FIRST_BATCH = 200
MIN_BATCH = 5
MAX_BATCH = 1000
SLICE_SECONDS = 240  # one Celery run; the next one is queued when it ends
GIVE_UP_AFTER = 8  # cut-off batches in a row at the smallest size: the run ends and the next one tries later
LOCK_KEY = 'cvengine:tenant-delete:{kind}:{pk}'
PROGRESS_KEY = 'cvengine:tenant-delete-rows:{kind}:{pk}'


class Stopped(Exception):
    """The run's time is up, or the database keeps cutting the smallest batch off: the next run carries on."""


def _clock():
    return time.monotonic()


def _sleep(seconds):
    time.sleep(seconds)


# --- the shape of a delete -------------------------------------------------------------------------------------------------------------------

_shapes = {}


class Shape:
    """What deleting rows of ``model`` touches besides the rows themselves: link tables, ``SET_NULL`` keys, ``CASCADE`` keys, protecting keys."""

    def __init__(self, model):
        self.model = model
        self.cascade, self.set_null, self.protect, self.links = [], [], [], []
        for rel in model._meta.get_fields(include_hidden=True):
            if not (rel.auto_created and not rel.concrete and (rel.one_to_many or rel.one_to_one)):
                continue
            other, field = rel.related_model, rel.field
            if other._meta.auto_created:  # an automatic many-to-many link table: listed below
                continue
            how = rel.on_delete
            if how is models.CASCADE:
                self.cascade.append((other, field.name))
            elif how is models.SET_NULL:
                self.set_null.append((other, field.name, None))
            elif how is models.SET_DEFAULT:
                self.set_null.append((other, field.name, field.get_default()))
            elif how is models.DO_NOTHING:
                continue
            elif how in (models.PROTECT, models.RESTRICT):
                self.protect.append((other, field.name))
            else:  # models.SET(...): a value Django computes per delete; no model here uses it
                raise NotImplementedError(f'{other._meta.label}.{field.name} uses an on_delete rule tenant_delete does not handle')
        from django.apps import apps
        for through in apps.get_models(include_auto_created=True):
            if not through._meta.auto_created:
                continue
            for field in through._meta.concrete_fields:
                if field.is_relation and field.related_model is model:
                    self.links.append((through, field.name))
        self.signals = signals.pre_delete.has_listeners(model) or signals.post_delete.has_listeners(model)


def shape(model):
    found = _shapes.get(model)
    if found is None:
        found = _shapes[model] = Shape(model)
    return found


def _ids(qs, limit):
    """Up to ``limit`` primary keys of ``qs``, in no particular order: rows a batch deleted are gone, so the next read finds the next ones, and the
    database stops at ``limit`` rows instead of sorting every row of the project for each batch."""
    return list(qs.order_by().values_list('pk', flat=True)[:limit])


def delete_rows(model, ids):
    """Delete the ``model`` rows ``ids`` (a batch) and what Django's delete would take or change with them, each table by its own key. Runs in
    the caller's transaction. Returns ``{model label: rows deleted}``."""
    ids = list(ids)
    counts = {}
    if not ids:
        return counts
    form = shape(model)
    for other, field in form.protect:
        if other._base_manager.filter(**{f'{field}__in': ids}).exists():
            raise models.ProtectedError(f'{other._meta.label}.{field} still points at a {model._meta.label} row being deleted', set())
    for other, field in form.cascade:  # rows that cascade from these by a key the plan did not reach them through (normally none)
        while True:
            stray = _ids(other._base_manager.filter(**{f'{field}__in': ids}), MAX_BATCH)
            if not stray:
                break
            for label, n in delete_rows(other, stray).items():
                counts[label] = counts.get(label, 0) + n
    for through, field in form.links:
        n = through._base_manager.filter(**{f'{field}__in': ids})._raw_delete(through._base_manager.db)
        if n:
            counts[through._meta.label] = counts.get(through._meta.label, 0) + n
    for other, field, value in form.set_null:
        other._base_manager.filter(**{f'{field}__in': ids}).update(**{field: value})
    rows = list(model._base_manager.filter(pk__in=ids)) if form.signals else ()
    using = model._base_manager.db
    for row in rows:
        signals.pre_delete.send(sender=model, instance=row, using=using, origin=row)
    n = model._base_manager.filter(pk__in=ids)._raw_delete(using)
    for row in rows:
        signals.post_delete.send(sender=model, instance=row, using=using, origin=row)
    counts[model._meta.label] = counts.get(model._meta.label, 0) + n
    return counts


# --- one job ---------------------------------------------------------------------------------------------------------------------------------

class Run:
    """One run of a deletion: batches until everything is gone or the run's time is up."""

    def __init__(self, deadline=None):
        self.deadline = deadline
        self.batch = FIRST_BATCH
        self.counts = {}
        self.cut_off = 0

    def _tick(self):
        if self.deadline is not None and _clock() > self.deadline:
            raise Stopped('time is up')

    def _batch(self, model, qs):
        """Delete one batch of ``qs``; returns how many rows of ``model`` it took (0: none left)."""
        from agentapi import db_timeout
        while True:
            self._tick()
            started = _clock()
            try:
                with db_timeout.bounded(STATEMENT_MS):
                    from django.db import connection
                    with connection.cursor() as cursor:
                        cursor.execute('SET LOCAL lock_timeout = %s', [LOCK_MS])
                    ids = _ids(qs, self.batch)
                    done = delete_rows(model, ids) if ids else {}
            except (OperationalError, IntegrityError) as exc:
                # cut off (57014), a lock it would have waited on (55P03), or a row a scan pointed at one of these meanwhile: read the batch again smaller
                if not (isinstance(exc, IntegrityError) or db_timeout.hit(exc) or getattr(getattr(exc, '__cause__', None), 'pgcode', None) == '55P03'):
                    raise
                self.cut_off += 1
                if self.batch <= MIN_BATCH and self.cut_off >= GIVE_UP_AFTER:
                    raise Stopped(f'{model._meta.label}: {type(exc).__name__}: {str(exc).strip()[:200]}')
                self.batch = max(MIN_BATCH, self.batch // 4)
                logger.info('tenant delete: a batch of %s was cut off (%s); trying %s rows', model._meta.label, type(exc).__name__, self.batch)
                _sleep(PAUSE)
                continue
            took = _clock() - started
            self.cut_off = 0
            if took > STEP_SECONDS:
                self.batch = max(MIN_BATCH, self.batch // 2)
            elif took < STEP_SECONDS / 4:
                self.batch = min(MAX_BATCH, self.batch * 2)
            for label, n in done.items():
                self.counts[label] = self.counts.get(label, 0) + n
            if ids:
                _sleep(PAUSE)
            return len(ids)

    def drain(self, model, qs):
        """Every row of ``qs`` (rows of ``model``), a batch per transaction. Returns the rows deleted."""
        total = 0
        while True:
            n = self._batch(model, qs)
            total += n
            if not n:
                return total

    def project_rows(self, pk):
        """One pass over every table under the project ``pk``, children first. Returns the rows it deleted."""
        from cveFeed import bounded_delete
        from dashboard.models import Project
        found = 0
        for child, path in bounded_delete.plan(Project):
            found += self.drain(child, child._base_manager.filter(**{f'{path}__in': [pk]}))
        return found


def _lock(kind, pk):
    token = uuid.uuid4().hex
    return token if cache.add(LOCK_KEY.format(kind=kind, pk=pk), token, timeout=SLICE_SECONDS + 300) else None


def _unlock(kind, pk, token):
    key = LOCK_KEY.format(kind=kind, pk=pk)
    if cache.get(key) == token:
        cache.delete(key)


def _add_progress(kind, pk, counts):
    if not counts:
        return
    key = PROGRESS_KEY.format(kind=kind, pk=pk)
    try:
        total = cache.get(key) or {}
        for label, n in counts.items():
            total[label] = total.get(label, 0) + n
        cache.set(key, total, timeout=30 * 86400)
    except Exception:  # noqa: BLE001 - the row counts are for the audit entry only; the deletion does not depend on them
        logger.warning('could not keep the row counts of a deletion', exc_info=True)


def _progress(kind, pk):
    try:
        return cache.get(PROGRESS_KEY.format(kind=kind, pk=pk)) or {}
    except Exception:  # noqa: BLE001
        return {}


def _starter(action, key, pk):
    """Who started the deletion: the actor of its start audit entry."""
    from dashboard.models import AuditLog
    return AuditLog.objects.filter(action=action, **{f'detail__{key}': pk}).order_by('-id').first()


def _audit_finish(start, action, target, audit_org, **detail):
    from dashboard.models import AuditLog
    AuditLog.objects.create(actor_id=getattr(start, 'actor_id', None), actor_name=getattr(start, 'actor_name', '') or 'system', action=action,
                            target=target[:300], org_id=audit_org, detail=detail)


def _finish_project(run, project, org_id=None, audit=True):
    """The project row and its memberships (and whatever a scan wrote since the last pass), in one short transaction with its audit entry."""
    from cveFeed import snapshot_cache
    from dashboard.models import Org, Project
    from tenancy import deleting
    with transaction.atomic():
        counts = delete_rows(Project, [project.pk])
        if org_id is None and project.org_id and Org.objects.filter(pk=project.org_id).exists():
            org_id = project.org_id
        if audit:
            start = _starter('project.delete.start', 'project_id', project.pk)
            rows = _progress('project', project.pk)
            for label, n in {**run.counts}.items():
                rows[label] = rows.get(label, 0) + n
            for label, n in counts.items():
                rows[label] = rows.get(label, 0) + n
            _audit_finish(start, 'project.delete', project.name, org_id, project_id=project.pk, finished=True, rows=sum(rows.values()))
        snapshot_cache.bump_on_commit()
        transaction.on_commit(deleting.refresh)
    cache.delete(PROGRESS_KEY.format(kind='project', pk=project.pk))


def _project(run, pk, audit=True):
    """Delete everything of the project ``pk`` and then the project. Raises Stopped when the run's time is up first."""
    from dashboard.models import Project
    project = Project.all_objects.filter(pk=pk).first()
    if project is None:
        return
    try:
        while run.project_rows(pk):  # rows a scan wrote during a pass are caught by the next one; a pass that finds nothing ends it
            pass
    finally:
        if audit:
            _add_progress('project', pk, run.counts)
            run.counts = {}
    _finish_project(run, project, audit=audit)


def run_project(pk, slice_seconds=None):
    """One run of the deletion of project ``pk``. Returns ``'done'``, ``'busy'`` (another run holds it) or ``'more'`` (time is up; queue another)."""
    token = _lock('project', pk)
    if token is None:
        return 'busy'
    run = Run(None if slice_seconds is None else _clock() + slice_seconds)
    try:
        _project(run, pk)
        return 'done'
    except Stopped as why:
        logger.info('deletion of project %s continues in the next run (%s)', pk, why)
        return 'more'
    finally:
        _unlock('project', pk, token)


def run_org(pk, slice_seconds=None):
    """One run of the deletion of organization ``pk``: each of its projects (a project another run is deleting is left to that run), then the
    organization's own rows and the organization."""
    from cveFeed import bounded_delete, snapshot_cache
    from dashboard.models import Org, Project
    org = Org.objects.filter(pk=pk).first()
    if org is None:
        return 'done'
    token = _lock('org', pk)
    if token is None:
        return 'busy'
    run = Run(None if slice_seconds is None else _clock() + slice_seconds)
    try:
        for project_id in list(Project.all_objects.filter(org_id=pk).order_by('pk').values_list('pk', flat=True)):
            inner = _lock('project', project_id)
            if inner is None:
                return 'more'
            try:
                _project(run, project_id, audit=False)
            finally:
                _unlock('project', project_id, inner)
        if Project.all_objects.filter(org_id=pk).exists():  # a project moved into it meanwhile
            return 'more'
        for child, path in bounded_delete.plan(Org):
            run.drain(child, child._base_manager.filter(**{f'{path}__in': [pk]}))
        with transaction.atomic():
            delete_rows(Org, [pk])
            start = _starter('org.delete.start', 'org_id', pk)
            _audit_finish(start, 'org.delete', org.name, None, org_id=pk, finished=True,
                          projects=(start.detail or {}).get('projects', 0) if start else 0)
            snapshot_cache.bump_on_commit()
        return 'done'
    except Stopped as why:
        logger.info('deletion of organization %s continues in the next run (%s)', pk, why)
        return 'more'
    finally:
        _unlock('org', pk, token)


def run(kind, pk, slice_seconds=SLICE_SECONDS):
    from tenancy import deleting
    deleting.refresh()  # the pages leave the project out by this list: a cache that was cleared gets it back here
    return (run_org if kind == 'org' else run_project)(pk, slice_seconds)


# --- starting and resuming -------------------------------------------------------------------------------------------------------------------

def enqueue(kind, pk, countdown=0):
    """Queue a run of the job. A queue that cannot be reached is not an error here: ``resume`` queues it again within 15 minutes."""
    from cveFeed import tasks
    try:
        tasks.delete_tenant.apply_async((kind, pk), countdown=countdown)
    except Exception:  # noqa: BLE001 - picked up by resume()
        logger.warning('could not queue the deletion of %s %s; it is picked up again by the next resume', kind, pk, exc_info=True)


def _forget_scopes():
    """A bulk update sends no save signal: drop every user's cached set of project ids as a saved project would (tenancy.signals)."""
    from dashboard.models import Project
    from tenancy.signals import forget_cached_scopes
    forget_cached_scopes(sender=Project)


def start_project(actor, project):
    """Mark ``project`` as being deleted, record who asked, and queue the job once this commits. Idempotent: a project already being deleted
    is queued again (which finishes a deletion an older run left part way) without a second start entry."""
    from cveFeed import snapshot_cache
    from dashboard.models import AuditLog, Project
    from tenancy import audit as audit_trail, deleting
    with transaction.atomic():
        first = Project.all_objects.filter(pk=project.pk, deleting_at__isnull=True).update(deleting_at=timezone.now())
        if first:
            AuditLog.objects.create(actor=actor if getattr(actor, 'pk', None) else None, actor_name=actor.username, action='project.delete.start',
                                    target=project.name[:300], org_id=project.org_id,
                                    detail={'project_id': project.pk, **audit_trail.token_detail()})
        snapshot_cache.bump_on_commit()  # an All projects view counted it
        transaction.on_commit(deleting.refresh)  # before the scope caches are dropped below, so no poll caches the old list again
        _forget_scopes()
        transaction.on_commit(lambda: enqueue('project', project.pk))
    return bool(first)


def start_org(actor, org):
    from cveFeed import snapshot_cache
    from dashboard.models import AuditLog, Org, Project
    from tenancy import audit as audit_trail, deleting
    now = timezone.now()
    with transaction.atomic():
        projects = Project.all_objects.filter(org_id=org.pk).count()
        first = Org.objects.filter(pk=org.pk, deleting_at__isnull=True).update(deleting_at=now)
        Project.all_objects.filter(org_id=org.pk, deleting_at__isnull=True).update(deleting_at=now)
        if first:
            AuditLog.objects.create(actor=actor if getattr(actor, 'pk', None) else None, actor_name=actor.username, action='org.delete.start',
                                    target=org.name[:300], org_id=org.pk,
                                    detail={'org_id': org.pk, 'projects': projects, **audit_trail.token_detail()})
        snapshot_cache.bump_on_commit()
        transaction.on_commit(deleting.refresh)
        _forget_scopes()
        transaction.on_commit(lambda: enqueue('org', org.pk))
    return projects


def pending():
    """``[(kind, pk)]`` of every deletion not finished: organizations first, then projects outside them."""
    from dashboard.models import Org, Project
    orgs = list(Org.objects.filter(deleting_at__isnull=False).values_list('pk', flat=True))
    projects = list(Project.all_objects.filter(deleting_at__isnull=False).exclude(org_id__in=orgs).values_list('pk', flat=True))
    return [('org', pk) for pk in orgs] + [('project', pk) for pk in projects]


def resume():
    """Queue a run for every deletion no run holds now (a worker restarted, a run timed out, the queue was down). Returns how many it queued."""
    queued = 0
    for kind, pk in pending():
        if cache.get(LOCK_KEY.format(kind=kind, pk=pk)) is None:
            enqueue(kind, pk)
            queued += 1
    return queued
