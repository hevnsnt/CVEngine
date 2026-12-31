"""Once a day: no automatic scanner run repeats work a scanner finished in the last 24 hours (docs/SENTINELS.md, "Once a day").

One guard, asked at the one place a task is made (``sentinel_dispatch._Dispatch``, and ``cveFeed.openvas_scan`` which makes its own task). It knows the
scanner kinds (``KINDS``) and compares *units of work*:

    owner | kind | scope | unit

* ``unit``: one address of an nmap, naabu, full port, UDP or OpenVAS scan; one address and port of an ``nmap_verify``; one target of a nuclei pass with the
  service class it is scanned as; one host a named template is tested on; one site or endpoint of WPScan, testssl, the WAF and the node2shell check.
* ``scope``: what makes the run a different run on that unit: the tags, severities, template policy and options of a nuclei pass, the template's hash, the
  intensity and scripts of an ``nmap_verify``. So a check for another CVE, another template or other ports is other work and is sent. Budgets, time
  limits and tokens are not part of it.
* ``owner``: the organization for a scan of an address (its projects share one port inventory), the project for everything else and for internal work.

An automatic task loses the units that are done, and is not made at all when all of them are: its caller is given the stored result (``Plan.reused``).
A unit whose same work is queued or running now is not sent a second time, and work nobody took, or that failed, rests before it is sent again
(``REST``, doubling up to ``REST_MAX``): the caller is told to wait, as when no scanner is free. A person's own request is never held back (``person``,
``ScanHistory.initiated_by``, ``SentinelTask.created_by``), and what it did counts for the automatic runs after it.

The state is one small row per unit (``agentapi.ScannerWork``), read by its unique key and written by the task that holds it. ``SentinelTask`` itself is only
read by primary key. When the guard cannot read its rows the work is sent: a bookkeeping fault never stops scanning.
"""
import contextlib
import contextvars
import functools
import hashlib
import json
import logging
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

logger = logging.getLogger(__name__)

WINDOW = timedelta(hours=24)
REST = timedelta(minutes=15)      # after the first time nobody took the work, or it failed; doubles each time
REST_MAX = timedelta(hours=12)
KEEP = timedelta(days=7)          # a row nothing touched for this long is deleted by the weekly cleanup

NUCLEI = ('nuclei_light', 'nuclei_targeted', 'nuclei_deep')
ADDRESSES = ('nmap', 'naabu')                       # {'addresses': [...]}
ONE_ADDRESS = ('nmap_full', 'nmap_udp')             # {'address': ...}
SITES = {'wpscan': ('url',), 'wpscan_thorough': ('url',), 'testssl': ('host', 'ip', 'port', 'starttls'),
         'waf': ('host', 'ip', 'port', 'scheme'), 'node2shell': ('host', 'ip', 'port', 'scheme', 'url')}
KINDS = (*ADDRESSES, *ONE_ADDRESS, 'nmap_verify', *NUCLEI, 'nuclei_validate', 'openvas', *SITES)
BY_ORG = (*ADDRESSES, *ONE_ADDRESS, 'nmap_verify')
SINGLE = (*ONE_ADDRESS, 'nmap_verify', *SITES)      # one task is one thing: the same thing under way is waited for, not started twice
ACTIVE = ('queued', 'claimed', 'running')

_person = contextvars.ContextVar('cvengine_person_request', default=False)


@contextlib.contextmanager
def person(asked=True):
    """The scanner work inside is a person's own request (Validate now, Retest): never held back. ``asked`` False leaves the setting as it is."""
    token = _person.set(bool(asked) or _person.get())
    try:
        yield
    finally:
        _person.reset(token)


def attended(func):
    """Decorator for a function with an ``unattended`` keyword (default True): called with ``unattended=False`` it is a person's own request."""
    @functools.wraps(func)
    def inner(*args, **kwargs):
        with person(kwargs.get('unattended', True) is False):
            return func(*args, **kwargs)
    return inner


PERSON_TASK = 'person'  # in ScanHistory.tasks: a host run a person asked for that has no user on it


def asked_by_person(scan=None, created_by=None):
    return bool(_person.get() or created_by is not None or getattr(scan, 'initiated_by_id', None) or PERSON_TASK in (getattr(scan, 'tasks', None) or ()))


# --- what is the same work -------------------------------------------------------------------------------------------------------------------

def _text(value):
    return str(value if value is not None else '').strip().lower()


def units_of(kind, target):
    """``[(unit, item)]``: the units of a task's target, and the entry of the target's list each stands for (None for a kind with no list)."""
    if kind in ADDRESSES:
        return [(_text(a), a) for a in target.get('addresses') or ()]
    if kind in ONE_ADDRESS:
        return [(_text(target.get('address')), None)]
    if kind == 'nmap_verify':
        return [(f"{_text(target.get('address'))}:{port}", port) for port in target.get('ports') or ()]
    if kind in NUCLEI:
        services = target.get('services') or {}
        return [(f"{_text(t)}|{services.get(t) or ''}", t) for t in target.get('targets') or ()]
    if kind == 'nuclei_validate':
        return [(_text(t), t) for t in target.get('targets') or ()] if target.get('mode') == 'test' else []
    if kind == 'openvas':
        return [(_text(a), a) for a in target.get('hosts') or ()]
    if kind in SITES:
        unit = '|'.join(_text(target.get(name)) for name in SITES[kind])
        return [(unit, None)] if unit.strip('|') else []  # a target that names no site cannot be told from another
    return []


def scope_of(kind, target, secret_ref=None):
    """What makes a run of ``kind`` other work on the same unit, as a short hash."""
    if kind in NUCLEI:
        policy = target.get('template_policy') or {}
        said = [sorted(target.get(k) or ()) for k in ('tags', 'severities', 'etags')] + [
            policy.get('rev'), bool(target.get('network_detection')), bool(target.get('allow_credential_checks'))]
    elif kind == 'nmap_verify':
        said = [bool(target.get('version_all')), target.get('version_intensity'), sorted(target.get('scripts') or ())]
    elif kind == 'nuclei_validate':
        said = [target.get('template_sha256')]
    elif kind in ('wpscan', 'wpscan_thorough'):
        said = [bool(target.get('token'))]  # with a token the scanner also names the known vulnerabilities
    else:
        said = []
    return hashlib.sha256(json.dumps([said, secret_ref or ''], sort_keys=True, default=str).encode()).hexdigest()[:16]


def owner_of(project, kind, internal=False):
    org = getattr(project, 'org_id', None)
    if kind in BY_ORG and org and not internal:
        return f'o{org}'
    return f"p{getattr(project, 'pk', project)}{'i' if internal else ''}"  # the same internal address in two projects may be two machines


MAX_KEY = 1000  # ``ScannerWork.key``; a unit is a host name, an address or a site's root, far below it


def _key(owner, kind, scope, unit):
    return f'{owner}|{kind}|{scope}|{unit}'


# --- the decision ----------------------------------------------------------------------------------------------------------------------------

class Plan:
    """What to send. ``target`` and ``ips`` without the units that are done, ``reused`` (``{task id: [items]}``: whose stored result answers them), ``held``
    (why nothing may be sent now, or '') and ``rows`` (key, unit) of what the task that is made will do."""

    def __init__(self, kind, target, ips):
        self.kind, self.target, self.ips = kind, target, ips
        self.reused, self.held, self.rows = {}, '', []

    @property
    def nothing_to_send(self):
        return bool(self.held or (self.reused and not self.rows))


def plan(project, kind, target, ips=None, scan=None, created_by=None, internal=False, secret_ref=None):
    """The ``Plan`` of one task about to be made. Never raises: a fault here sends the work as it was asked for."""
    out = Plan(kind, target, ips)
    if kind not in KINDS or not isinstance(target, dict) or project is None:
        return out
    try:
        units = units_of(kind, target)
        if units:
            with transaction.atomic():
                _decide(out, project, units, asked_by_person(scan, created_by), internal, secret_ref)
    except Exception:  # noqa: BLE001
        logger.exception('once a day: could not judge a %s task, so it is sent', kind)
        out = Plan(kind, target, ips)
    return out


def _decide(out, project, units, by_person, internal, secret_ref):
    from agentapi.models import ScannerWork, SentinelTask
    kind, now = out.kind, timezone.now()
    owner, scope = owner_of(project, kind, internal), scope_of(kind, out.target, secret_ref)
    keyed = [(_key(owner, kind, scope, unit), unit, item) for unit, item in units]
    if any(len(key) > MAX_KEY for key, _unit, _item in keyed):
        return  # cannot be kept: the task is sent and not remembered
    out.rows = [(key, unit) for key, unit, _item in keyed]
    if by_person:
        return
    rows = ScannerWork.objects.in_bulk([key for key, _u, _i in keyed], field_name='key')
    if not rows:
        return
    done = {key: row.task_id for key, row in rows.items() if row.task_id and row.finished_at and row.finished_at > now - WINDOW}
    left = [(key, unit, item) for key, unit, item in keyed if key not in done]
    for key, _unit, item in keyed:
        if key in done:
            out.reused.setdefault(done[key], []).append(item)
    out.rows = [(key, unit) for key, unit, _item in left]
    if not left:
        return
    known = [rows.get(key) for key, _u, _i in left]
    if kind in SINGLE and all(row is not None and row.open_task for row in known):
        busy = set(SentinelTask._base_manager.filter(pk__in={row.open_task for row in known}, status__in=ACTIVE).values_list('pk', flat=True))
        if all(row.open_task in busy for row in known):
            out.held = 'the same check is already under way'
            return
    if all(row is not None and row.retry_at and row.retry_at > now for row in known):
        until = min(row.retry_at for row in known)
        out.held = f'the same work was not finished a short while ago; it is tried again after {until:%Y-%m-%d %H:%M} UTC'
        return
    if done:
        _narrow(out, [item for _k, _u, item in left])


def _narrow(out, items):
    """Leave only ``items`` in the target."""
    name = {'nmap_verify': 'ports', 'openvas': 'hosts'}.get(out.kind, 'addresses' if out.kind in ADDRESSES else 'targets')
    target = {**out.target, name: {a: out.target['hosts'][a] for a in items} if name == 'hosts' else items}
    if isinstance(target.get('services'), dict):
        target['services'] = {t: s for t, s in target['services'].items() if t in set(items)}
        if not target['services']:
            target.pop('services')
    if name in ('addresses', 'hosts') and out.ips:
        keep = {_text(i) for i in items}
        out.ips = [ip for ip in out.ips if _text(ip) in keep]
    out.target = target


# --- what a task did -------------------------------------------------------------------------------------------------------------------------

def opened(task, made):
    """``task`` was made for ``made`` (a ``Plan``): its units are under way."""
    if not made.rows:
        return
    from agentapi.models import ScannerWork
    try:
        now = timezone.now()
        rows = {key: ScannerWork(key=key, kind=made.kind, unit=unit[:255], open_task=task.pk, updated_at=now) for key, unit in made.rows}
        with transaction.atomic():
            ScannerWork.objects.bulk_create([rows[k] for k in sorted(rows)], update_conflicts=True, unique_fields=['key'],
                                            update_fields=['open_task', 'updated_at'])  # in key order: two tasks never wait on each other's rows
    except Exception:  # noqa: BLE001
        logger.exception('once a day: could not note task %s', task.pk)


def dropped(task_id):
    """The task was taken back by its own stage (a stop, a pause): it says nothing about the work."""
    from agentapi.models import ScannerWork
    try:
        with transaction.atomic():
            ScannerWork.objects.filter(open_task=task_id).update(open_task=None, updated_at=timezone.now())
    except Exception:  # noqa: BLE001
        logger.exception('once a day: could not clear task %s', task_id)


def ended(task_ids):
    """The tasks ended (``sentinel_broker._ended``). A finished one makes its units done for a day; one that failed or that nobody finished lets them rest."""
    from agentapi.models import ScannerWork, SentinelTask
    try:
        with transaction.atomic():
            rows = {}
            for row in ScannerWork.objects.select_for_update().filter(open_task__in=list(task_ids)).order_by('key'):
                rows.setdefault(row.open_task, []).append(row)
            if not rows:
                return
            now = timezone.now()
            changed = []
            for task in SentinelTask._base_manager.filter(pk__in=rows).exclude(status__in=ACTIVE).only('pk', 'status', 'kind', 'ips', 'finished_at', 'result'):
                worked = task.status == 'done' and not _reached_nothing(task)
                for row in rows[task.pk]:
                    row.open_task, row.updated_at = None, now
                    if worked:
                        row.task_id, row.finished_at, row.misses, row.retry_at = task.pk, task.finished_at or now, 0, None
                    elif task.status != 'done':
                        row.misses = min(row.misses + 1, 30)
                        row.retry_at = now + min(REST_MAX, REST * 2 ** min(row.misses - 1, 10))
                    changed.append(row)
            ScannerWork.objects.bulk_update(sorted(changed, key=lambda r: r.key), ['open_task', 'updated_at', 'task', 'finished_at', 'misses', 'retry_at'])
    except Exception:  # noqa: BLE001 - a report must never be lost to this
        logger.exception('once a day: could not note the end of tasks %s', list(task_ids)[:5])


def _reached_nothing(task):
    """A UDP scan by a Sentinel with no IPv6 route sent nothing: another Sentinel may still do it."""
    if task.kind != 'nmap_udp':
        return False
    from cveFeed.udp_scan import NoIpv6Route, host_from_report
    try:
        host_from_report((task.result or {}).get('xml') or '', (task.ips or [''])[0])
    except NoIpv6Route:
        return True
    except Exception:  # noqa: BLE001 - an unreadable report of a scan that ran: it ran
        return False
    return False


def stored(reused):
    """``[(items, result, agent id, task id)]`` of ``Plan.reused``, from the task rows by primary key. A row that is gone gives an empty result."""
    from agentapi.models import SentinelTask
    ids = [int(pk) for pk in reused]
    rows = {t.pk: t for t in SentinelTask._base_manager.filter(pk__in=ids).only('pk', 'result', 'agent_id')} if ids else {}
    out = []
    for pk, items in reused.items():
        row = rows.get(int(pk))
        out.append((items, (row.result or {}) if row else {}, row.agent_id if row else None, int(pk)))
    return out


def prune(now=None):
    """Delete the rows nothing touched for ``KEEP`` (the weekly cleanup)."""
    from agentapi.models import ScannerWork
    return ScannerWork.objects.filter(updated_at__lt=(now or timezone.now()) - KEEP).delete()[0]
