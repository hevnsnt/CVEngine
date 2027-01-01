"""Once a day: no automatic scanner run repeats work a scanner finished in the last 24 hours (docs/SENTINELS.md, "Once a day").

One guard, asked at the one place a task is made (``sentinel_dispatch._Dispatch``, and ``cveFeed.openvas_scan`` which makes its own task). It knows the
scanner kinds (``KINDS``) and compares *units of work*:

    owner | kind | scope | unit

* ``unit``: one address of an nmap, naabu, full port or UDP scan; one address and the host name it is scanned for of an OpenVAS scan; one address and port
  of an ``nmap_verify``; one target of a nuclei pass with the service class it is scanned as and the addresses its host has now; one host a named template
  is tested on, with its addresses; one site or endpoint of WPScan, testssl, the WAF and the node2shell check. So a host that moved is other work.
* ``scope``: what makes the run a different run on that unit: the tags, severities, template policy and options of a nuclei pass, the template's hash, the
  intensity and scripts of an ``nmap_verify``. So a check for another CVE, another template or other ports is other work and is sent. Budgets, time
  limits and tokens are not part of it.
* ``owner``: the organization for a scan of an address (its projects share one port inventory), the project for everything else and for internal work.

An automatic task loses the units that are done, and is not made at all when all of them are: its caller is given the stored result (``Plan.reused``).

A result is never lost. A finished task says only that a Sentinel answered, so the readers that store a result once (``CONFIRMED``) leave an earlier one
out only when its stage said that it reached the store (``confirm``, ``ScannerWork.stored_task``). Until then the stored result is handed over as if it had
just come in (``Plan.again``): a pass that failed, waited or was stopped between the report and the storing loses nothing. A result no stage came back for
is filed by ``file_left``. A target the scanner could not reach, that ended with an error or that ran out of time is not done: whoever asks next has it
sent once more, and after that it rests (``LATER``, doubling) while the earlier answer stands.

A unit whose same work is queued or running now is not sent a second time, and work nobody took, or that failed, rests before it is sent again
(``REST``, doubling up to ``REST_MAX``): the caller is told to wait, as when no scanner is free, for the whole task or for those entries of it
(``Plan.waiting``). The long rest of work nobody took ends as soon as a Sentinel has a free slot. A person's own request is never held back (``person``,
``ScanHistory.initiated_by``, ``SentinelTask.created_by``), and what it did counts for the automatic runs after it.

The state is one small row per unit (``agentapi.ScannerWork``), read by its unique key and written by the task that holds it. ``SentinelTask`` itself is only
read by primary key. When the guard cannot read its rows the work is sent: a bookkeeping fault never stops scanning.
"""
import contextlib
import contextvars
import functools
import hashlib
import ipaddress
import json
import logging
import re
from collections import namedtuple
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

logger = logging.getLogger(__name__)

WINDOW = timedelta(hours=24)
REST = timedelta(minutes=15)      # after the first time nobody took the work, or it failed; doubles each time
REST_MAX = timedelta(hours=12)
LATER = timedelta(hours=3)        # after the second time a target was not reached or not finished; doubles, at most ``REST_MAX``
LEFT_AFTER = timedelta(hours=1)   # a result no stage has stored this long after it came in is filed by ``file_left``
LEFT_PER_ROUND, LEFT_KEY = 50, 'cve:once-a-day:left'  # how many one round files, and where the last round stopped
KEEP = timedelta(days=7)          # a row nothing touched for this long is deleted by the weekly cleanup

NUCLEI = ('nuclei_light', 'nuclei_targeted', 'nuclei_deep')
ADDRESSES = ('nmap', 'naabu')                       # {'addresses': [...]}
ONE_ADDRESS = ('nmap_full', 'nmap_udp')             # {'address': ...}
SITES = {'wpscan': ('url',), 'wpscan_thorough': ('url',), 'testssl': ('host', 'ip', 'port', 'starttls'),
         'waf': ('host', 'ip', 'port', 'scheme'), 'node2shell': ('host', 'ip', 'port', 'scheme', 'url')}
KINDS = (*ADDRESSES, *ONE_ADDRESS, 'nmap_verify', *NUCLEI, 'nuclei_validate', 'openvas', *SITES)
BY_ORG = (*ADDRESSES, *ONE_ADDRESS, 'nmap_verify')
SINGLE = (*ONE_ADDRESS, 'nmap_verify', *SITES)      # its caller reads one answer for the whole task: all of it waits, or none
BY_NAME = (*NUCLEI, 'nuclei_validate')              # work on host names: the unit says which addresses the name has
CONFIRMED = (*ADDRESSES, *NUCLEI, 'openvas')        # the stage stores the result once and says so (``confirm``); every other reader is given it each time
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


def host_in(item):
    """The host name or address inside a target: a bare one, ``host:port`` or a URL."""
    text = _text(item)
    if '://' in text:
        text = text.split('://', 1)[1].split('/', 1)[0].rsplit('@', 1)[-1]
    if text.startswith('['):
        return text[1:].split(']', 1)[0]
    return text.rsplit(':', 1)[0] if text.count(':') == 1 else text


def _is_address(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def addresses_of(project, kind, target, scan=None):
    """``{host name: its addresses as one word}`` for the names of a ``BY_NAME`` task: those of the scan's own host rows, else of the project's newest."""
    if kind not in BY_NAME:
        return {}
    names = {h for h in map(host_in, target.get('targets') or ()) if h and not _is_address(h)}
    if not names:
        return {}
    from startScan.models import Subdomain
    rows = Subdomain.objects.filter(target_domain__project=project, name__in=names)
    rows = rows.filter(scan_history=scan) if scan is not None else rows.order_by('name', '-id').distinct('name')
    found = {}
    for name, address in Subdomain.objects.filter(pk__in=rows.values('pk'), ip_addresses__address__isnull=False).values_list('name', 'ip_addresses__address'):
        found.setdefault(_text(name), set()).add(_text(address))
    joined = {name: ','.join(sorted(addresses)) for name, addresses in found.items()}
    return {name: text if len(text) <= 100 else hashlib.sha256(text.encode()).hexdigest()[:32] for name, text in joined.items()}


def units_of(kind, target, addresses=None):
    """``[(unit, item)]``: the units of a task's target, and the entry of the target's list each stands for (None for a kind with no list). The unit of an
    item is the item itself or begins with it (``item|...``). ``addresses``: ``addresses_of``."""
    where = addresses or {}
    if kind in ADDRESSES:
        return [(_text(a), a) for a in target.get('addresses') or ()]
    if kind in ONE_ADDRESS:
        return [(_text(target.get('address')), None)]
    if kind == 'nmap_verify':
        return [(f"{_text(target.get('address'))}:{port}", port) for port in target.get('ports') or ()]
    if kind in NUCLEI:
        services = target.get('services') or {}
        return [(f"{_text(t)}|{services.get(t) or ''}|{where.get(host_in(t), '')}", t) for t in target.get('targets') or ()]
    if kind == 'nuclei_validate':
        return [(f"{_text(t)}|{where.get(host_in(t), '')}", t) for t in target.get('targets') or ()] if target.get('mode') == 'test' else []
    if kind == 'openvas':  # the scan is of the address, but what it finds is filed under the names the address had then: a name that came later has nothing
        return [(f'{_text(a)}|{_text(name)}', a) for a, name in (target.get('hosts') or {}).items()]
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
        if policy.get('reviewed'):  # which templates may run: an owner's switch changes it on the same day, and the morning's answer has nothing about the others
            said.append(hashlib.sha256(json.dumps(policy['reviewed'], sort_keys=True, default=str).encode()).hexdigest())
    elif kind == 'nmap_verify':
        said = [bool(target.get('version_all')), target.get('version_intensity'), sorted(target.get('scripts') or ())]
    elif kind == 'nuclei_validate':
        said = [target.get('template_sha256')]
    elif kind in ('wpscan', 'wpscan_thorough'):
        said = [bool(target.get('token'))]  # with a token the scanner also names the known vulnerabilities
    else:
        said = []
    from cveFeed import safe_tools
    said += safe_tools.options_in(kind, target)  # a result without the risky part does not answer for it; with every switch off the hash is what it always was
    return hashlib.sha256(json.dumps([said, secret_ref or ''], sort_keys=True, default=str).encode()).hexdigest()[:16]


def owner_of(project, kind, internal=False):
    org = getattr(project, 'org_id', None)
    if kind in BY_ORG and org and not internal:
        return f'o{org}'
    return f"p{getattr(project, 'pk', project)}{'i' if internal else ''}"  # the same internal address in two projects may be two machines


MAX_KEY = 1000  # ``ScannerWork.key``; a unit is a host name, an address or a site's root, far below it


def _key(owner, kind, scope, unit):
    return f'{owner}|{kind}|{scope}|{unit}'


def _stands_for(key, items):
    """Whether the row ``key`` is the unit of one of ``items`` (lower case)."""
    unit = key.split('|', 3)[3]
    return unit in items or unit.split('|', 1)[0] in items


# --- the decision ----------------------------------------------------------------------------------------------------------------------------

class Plan:
    """What to send. ``target`` and ``ips`` without the units that are done, ``reused`` (``{task id: [items]}``: whose stored result answers them), ``again``
    (those of the items whose stored result never reached the store: to be stored now), ``waiting`` (the items neither sent nor answered: the same work is
    under way, or rests), ``held`` (why nothing may be sent now, or '') and ``rows`` (key, unit) of what the task that is made will do."""

    def __init__(self, kind, target, ips):
        self.kind, self.target, self.ips = kind, target, ips
        self.reused, self.again, self.waiting, self.held, self.rows = {}, [], [], '', []

    @property
    def nothing_to_send(self):
        return bool(self.held or (self.reused and not self.rows))


def plan(project, kind, target, ips=None, scan=None, created_by=None, internal=False, secret_ref=None, free=False):
    """The ``Plan`` of one task about to be made. ``free``: a Sentinel has a free slot for it now. Never raises: a fault here sends the work as it was
    asked for."""
    out = Plan(kind, target, ips)
    if kind not in KINDS or not isinstance(target, dict) or project is None:
        return out
    try:
        with transaction.atomic():
            units = units_of(kind, target, addresses_of(project, kind, target, scan))
            if units:
                _decide(out, project, units, asked_by_person(scan, created_by), internal, secret_ref, free)
    except Exception:  # noqa: BLE001
        logger.exception('once a day: could not judge a %s task, so it is sent', kind)
        out = Plan(kind, target, ips)
    return out


def _rest(misses, first=REST):
    return min(REST_MAX, first * 2 ** min(max(misses, 1) - 1, 10))


def _answers(row, kind, now):
    """Whether the last finished task of this unit answers it now: inside the window, and settled or resting after it was not reached."""
    if not row.task_id or not row.finished_at or row.finished_at <= now - WINDOW or (row.retry_at and row.retry_at <= now):
        return False
    return kind != 'openvas' or row.stored_task == row.task_id  # its import is the only reader: a result that was not imported is asked for again


def _rests(row, now, free):
    """Whether the unit rests now. The long rest of work no Sentinel took ends with the outage: a free slot leaves only the first ``REST`` of it."""
    if not row.retry_at or row.retry_at <= now:
        return False
    return not (free and not row.broke and now >= row.retry_at - _rest(row.misses) + REST)


def _decide(out, project, units, by_person, internal, secret_ref, free=False):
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
    left = []
    for key, unit, item in keyed:
        row = rows.get(key)
        if row is None or not _answers(row, kind, now):
            left.append((key, unit, item, row))
            continue
        out.reused.setdefault(row.task_id, []).append(item)
        if row.stored_task != row.task_id:
            out.again.append(item)
    out.rows = [(key, unit) for key, unit, _item, _row in left]
    if not left:
        return
    tasks = {row.open_task for _k, _u, _i, row in left if row is not None and row.open_task}
    busy = set(SentinelTask._base_manager.filter(pk__in=tasks, status__in=ACTIVE).values_list('pk', flat=True)) if tasks else set()
    send, under_way, resting = [], [], []
    for entry in left:
        row = entry[3]
        (under_way if row is not None and row.open_task in busy else resting if row is not None and _rests(row, now, free) else send).append(entry)
    if not send and (kind in SINGLE or not out.reused):
        out.held = ('the same check is already under way' if under_way else 'the same work was not finished a short while ago; it is tried again after '
                    f'{min(row.retry_at for _k, _u, _i, row in resting):%Y-%m-%d %H:%M} UTC')
        return
    if kind in SINGLE:
        send = left  # one answer is read for all of it: what would wait goes with the rest
    else:
        out.waiting = [item for _k, _u, item, _row in under_way + resting]
    out.rows = [(key, unit) for key, unit, _item, _row in send]
    if send and len(send) < len(keyed):
        _narrow(out, [item for _k, _u, item, _row in send])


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
    """The tasks ended (``sentinel_broker._ended``). A finished one answers its units for a day, except those it did not settle (``_not_settled``); one that
    failed or that nobody finished lets them rest. Whether an answer reached the store is said by its stage (``confirm``), never here."""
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
            for task in SentinelTask._base_manager.filter(pk__in=rows).exclude(status__in=ACTIVE).only(
                    'pk', 'status', 'kind', 'ips', 'finished_at', 'result', 'target', 'last_holder'):
                done = task.status == 'done'
                nothing = done and _reached_nothing(task)
                missed = _not_settled(task) if done and not nothing else ()
                for row in rows[task.pk]:
                    row.open_task, row.updated_at = None, now
                    changed.append(row)
                    if nothing:
                        continue
                    if done:
                        row.task_id, row.finished_at = task.pk, task.finished_at or now
                        if missed is ALL or _stands_for(row.key, missed):
                            row.misses, row.broke = min(row.misses + 1, 30), True
                            row.retry_at = now if row.misses == 1 else now + _rest(row.misses - 1, LATER)  # once more for whoever asks next, then it rests
                        else:
                            row.misses, row.retry_at, row.broke = 0, None, False
                    elif row.retry_at is not None or not _answers(row, task.kind, now):  # else: a person's extra run failed, and today's answer stands
                        row.misses = min(row.misses + 1, 30)
                        row.retry_at, row.broke = now + _rest(row.misses), task.status == 'failed' or task.last_holder is not None
            ScannerWork.objects.bulk_update(sorted(changed, key=lambda r: r.key), ['open_task', 'updated_at', 'task', 'finished_at', 'misses', 'retry_at', 'broke'])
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


ALL = object()  # ``_not_settled``: nothing the task was asked for
_GAVE_UP = re.compile(r'<host\b[^>]*\btimedout="true"')


def _not_settled(task):
    """The items (lower case) of a finished task that ended with an error, were not reached or ran out of time, or ``ALL``: they are not done."""
    kind, target, result = task.kind, task.target or {}, task.result or {}
    try:
        if kind == 'nmap':
            return {_text(a) for a in target.get('addresses') or ()} - {_text(h.get('ip')) for h in result.get('hosts') or () if not h.get('timed_out')}
        if kind == 'naabu':
            return {_text(a) for a in result.get('unfinished') or ()} if result.get('incomplete') else set()
        if kind in ('nmap_full', 'nmap_udp', 'nmap_verify'):
            return ALL if _GAVE_UP.search(result.get('xml') or '') else set()
        if kind in NUCLEI:
            from agentapi import sentinel_dispatch
            return {_text(t) for t in sentinel_dispatch.not_finished(result, target.get('targets') or ())}
        if kind == 'nuclei_validate':
            return {_text(o.get('host')) for o in result.get('outcomes') or () if o.get('error')}
        if kind in ('wpscan', 'wpscan_thorough'):
            return ALL if _wpscan_cut(result) else set()
        if kind == 'testssl':
            return ALL if any(str(i.get('id')) in ('scanProblem', 'engine_problem') for i in result.get('items') or () if isinstance(i, dict)) else set()
        if kind == 'node2shell':
            return ALL if result.get('vulnerable') is None else set()
    except Exception:  # noqa: BLE001 - a result that cannot be judged: it ran
        logger.exception('once a day: could not read what task %s left open', task.pk)
    return set()


def _wpscan_cut(result):
    """Whether a WordPress scan found the site down or did not finish."""
    from cveFeed import wpscan_scan
    try:
        return bool(wpscan_scan._classify(result.get('report'), result.get('returncode', 1), result.get('stderr_tail', '')).get('cvengine_partial'))
    except (wpscan_scan.SiteUnreachable, wpscan_scan.ToolFailure):
        return True
    except Exception:  # noqa: BLE001 - not WordPress, blocked, redirected: an answer
        return False


def confirm(handed):
    """``[(task id, items or None)]`` of results a stage was given and has stored: those units are done (None: all of the task's). Called after the storing
    and before the ledger is written; when it cannot be noted the result is only stored a second time. Never raises."""
    from django.db.models import Q
    from agentapi.models import ScannerWork
    for task_id, items in handed:
        try:
            with transaction.atomic():
                rows = ScannerWork.objects.select_for_update().filter(Q(task_id=task_id) | Q(open_task=task_id)).order_by('key').values_list('pk', 'key')
                wanted = None if items is None else {_text(i) for i in items}
                ids = [pk for pk, key in rows if wanted is None or _stands_for(key, wanted)]
                if ids:
                    ScannerWork.objects.filter(pk__in=ids).update(stored_task=task_id, updated_at=timezone.now())
        except Exception:  # noqa: BLE001
            logger.exception('once a day: could not note that the result of task %s was stored', task_id)


def file_left(now=None):
    """File the results no stage came back for: their pass failed or was stopped after the report, and nothing asked again within ``LEFT_AFTER``. Each goes
    through the persistence its stage uses (``sentinel_adopt``), so it reaches the store even when the rest of its pass never finishes. Signed-in work (its
    lines are redacted by its own stage) and OpenVAS (imported by its own sweep) are not filed here. Each round goes on after the last one, so results that
    cannot be filed never hold back the others. Returns how many were filed; never raises."""
    from django.core.cache import cache
    from django.db.models import F
    from agentapi import sentinel_adopt
    from agentapi.models import ScannerWork, SentinelTask
    now, filed = now or timezone.now(), 0
    try:
        rows = ScannerWork.objects.filter(kind__in=(*ADDRESSES, *NUCLEI), task__isnull=False, finished_at__lt=now - LEFT_AFTER, finished_at__gt=now - WINDOW)
        left = sorted(set(rows.exclude(stored_task=F('task_id'), stored_task__isnull=False).values_list('task_id', flat=True)))
        if not left:
            return 0
        after = cache.get(LEFT_KEY) or 0
        ids = ([pk for pk in left if pk > after] or left)[:LEFT_PER_ROUND]
        cache.set(LEFT_KEY, ids[-1], None)
        for task in SentinelTask._base_manager.filter(pk__in=ids, status='done', secret_ref__isnull=True).select_related('project', 'agent', 'scan__domain'):
            if not sentinel_adopt.covered_by_stage_run(task) and sentinel_adopt.adopt(task, task.result or {}, task.agent).get('adopted'):
                filed += 1
    except Exception:  # noqa: BLE001 - tried again at the next round
        logger.exception('once a day: could not file the results no stage stored')
    return filed


# What an earlier task answers: ``items`` of the task asked for now, its result, and whether that result is in the store already (``known``). ``others``:
# the entries of that earlier task which are not asked for here.
Part = namedtuple('Part', 'items data agent_id task_id project_id known others')


def _ledger_names(kind, target, items):
    """How the stages name ``items`` of a task in the service ledger: the target itself, the host of a site, the address and port of a version scan."""
    if kind == 'nmap_verify':
        return [f"{target.get('address')}:{port}" for port in items]
    if kind in SITES:
        return [host_in(target.get('url')) if target.get('url') else target.get('host')]
    if kind in ONE_ADDRESS:
        return [target.get('address')]
    return [*items, *(host_in(i) for i in items if kind == 'nuclei_validate')]


def stored(reused, again=()):
    """``[Part]`` of ``Plan.reused``, from the task rows by primary key. A row that is gone gives an empty result. The ledger is told which targets were
    answered this way (``cveFeed.ledger.answered_earlier``): when a host changed since, that is not a new read of it."""
    from agentapi.models import SentinelTask
    from cveFeed import ledger
    ids, again = [int(pk) for pk in reused], set(again)
    rows = {t.pk: t for t in SentinelTask._base_manager.filter(pk__in=ids).only('pk', 'kind', 'target', 'result', 'agent_id', 'project_id', 'finished_at')} if ids else {}
    out = []
    for pk, items in reused.items():
        row = rows.get(int(pk))
        if row is not None:
            ledger.answered_earlier(_ledger_names(row.kind, row.target or {}, items), row.finished_at)
        for known in (True, False):
            mine = [i for i in items if (i in again) != known]
            if not mine:
                continue
            others = [i for _u, i in units_of(row.kind, row.target or {}) if i is not None and i not in mine] if row else []
            out.append(Part(mine, (row.result or {}) if row else {}, row.agent_id if row else None, int(pk), row.project_id if row else None, known, others))
    return out


def prune(now=None):
    """Delete the rows nothing touched for ``KEEP`` (the weekly cleanup)."""
    from agentapi.models import ScannerWork
    return ScannerWork.objects.filter(updated_at__lt=(now or timezone.now()) - KEEP).delete()[0]
