"""A scan whose target is busy waits for it and is not lost (docs/SENTINELS.md, "One heavy scan per target").

The hosted scanners run one heavy scan per address at a time. A task whose address is taken is kept there for 90 seconds and then handed back with
``refused (per_target)``. The server used to end a task that was handed back, so the port scan and the nuclei passes of a host never ran while a longer
scan held the host. Two rules replace that:

* ``send_back``: a task handed back because its target was busy, or because the Sentinel stopped, is queued again. It waits at most ``limit`` seconds
  and is handed out at most ``MAX_RETURNS`` times more.
* ``Holds``: a heavy task whose address one of this server's own tasks holds stays in the queue, and with it the order: when the address is free the
  work of the highest priority is next. Only for a Sentinel that keeps the rule (it said so with a ``per_target`` refusal), so a Sentinel that runs two
  scans of a host side by side goes on as before, and no host is ever scanned harder than it was. A sweep's scan (``EXTRAS``) also stays in the queue while a run a person asked for works on
  its host, and while a stage of any scan is queued for its host: the stages of a run come first, whichever was queued earlier.

The wait is kept in the task itself (``SentinelTask.result['target_wait']``, a field a task without a result leaves empty): ``since`` and ``until`` (seconds
since the epoch), ``returns`` (how often it was handed back) and ``why``. A report replaces it.
"""
import logging
import os
import re
from datetime import timedelta

from django.utils import timezone

logger = logging.getLogger(__name__)

KEY = 'target_wait'
# the kinds of which a hosted scanner runs one per address at a time (cvengine-fleet, ``cvlfleet.tasks.HEAVY_KINDS``)
HEAVY = frozenset(('nmap', 'nmap_full', 'nmap_udp', 'naabu', 'nuclei_light', 'nuclei_targeted', 'nuclei_deep', 'testssl', 'openvas', 'bbot_discovery',
                   'secrets_scan', 'web_screenshot', 'node2shell', 'source_scan'))
# the sweeps that go over the whole inventory on their own schedule: an extra next to the stages of a host's run, and the longest scans there are
EXTRAS = frozenset(('nmap_full', 'nmap_udp', 'nuclei_deep', 'openvas'))
ASKED_FOR = timedelta(hours=3)  # a person's run older than this no longer holds the sweeps back: something else is wrong with it
DEFAULT_LIMIT = 2700  # seconds: a full port scan, the longest ordinary one, has 30 minutes to finish, and its report and the next poll need some more
MAX_RETURNS = 10
MAX_STOPS = 3  # a task whose Sentinel stopped under it is started again this often: a fourth stop may be the task's own doing
RESTART = 600  # seconds a task waits for a Sentinel to come back after one stopped, while none is live
BACKOFF = 30  # seconds before a task is offered again when no task of this server explains why its target was busy, or when a Sentinel stopped
LOOK_EVERY = 5  # seconds between two looks of a Sentinel's long poll while a task waits for its target
KNOWN_FOR = 30 * 24 * 3600
TARGET, NET, DISCOVERY, STOPPED, AFTER_RUN = 'per_target', 'per_net', 'discovery_busy', 'stopped', 'after_run'
_REFUSED = re.compile(r'refused \((per_target|per_net|discovery_busy)\)')
# the words of a Sentinel, and the codes the hosted gateway gives for the state of its node (``Enforcer.claim_refusal``): neither is about the task
_STOPPED = re.compile(r'worker[ _]stopped|shutting down|is draining|lease left by a restart|not running the task|'
                      r'\b(?:node_draining|node_standby|worker_not_ready|global_pause|server_paused|heartbeat_stale|scope_unknown)\b', re.I)
GAVE_UP = 'the target stayed busy with another scan'  # how the error of a task starts whose wait ended without a turn (``sentinel_broker.WAITING_ERRORS``)


def limit(task):
    """``CVENGINE_TARGET_BUSY_SECONDS``: how long a task may wait for its target in all (default 2700). A background sweep that belongs to no scan waits as long
    as it would for a free slot: it holds the turn of every other address, and comes back by itself."""
    try:
        seconds = max(60, int(os.environ.get('CVENGINE_TARGET_BUSY_SECONDS', DEFAULT_LIMIT)))
    except ValueError:
        seconds = DEFAULT_LIMIT
    if task.scan_id is None and task.kind in ('nmap_full', 'nmap_udp'):
        from agentapi import sentinel_dispatch
        return min(seconds, sentinel_dispatch._queue_timeout(task.kind))
    return seconds


def mark_of(task):
    mark = task.result.get(KEY) if isinstance(task.result, dict) else None
    return mark if isinstance(mark, dict) and mark.get('until') else None


def _marked(task, why, now, returns=None, afresh=False):
    """``task.result`` with its wait written down. The clock starts at the first wait; ``afresh`` starts it again (the task ran since)."""
    old = None if afresh else mark_of(task)
    since = old['since'] if old else round(now.timestamp(), 3)
    last = mark_of(task) or {}
    mark = {'since': since, 'until': since + limit(task), 'returns': last.get('returns', 0) if returns is None else returns, 'why': why}
    if why == STOPPED:
        mark.update(stops=last.get('stops', 0) + 1, stopped_at=round(now.timestamp(), 3))
    elif last.get('stops'):
        mark.update(stops=last['stops'], stopped_at=last.get('stopped_at'))
    return {**(task.result if isinstance(task.result, dict) else {}), KEY: mark}


def code_of(reason):
    """Why a Sentinel handed a task back, when that says nothing about the task or its target: one of ``TARGET``, ``NET``, ``DISCOVERY``, ``STOPPED``, or ''."""
    text = str(reason or '')
    found = _REFUSED.search(text)
    return found.group(1) if found else STOPPED if _STOPPED.search(text) else ''


def _repeatable(task):
    """Whether the whole task may be handed out once more. Not one that read its stored credential (it is read once), not a streamed run whose first results
    are stored, and not a running OpenVAS scan, which its own sweep starts again."""
    from agentapi import sentinel_contract
    if task.secret_read_at is not None:
        return False
    return task.status != 'running' or not (task.kind == 'openvas' or (task.kind in sentinel_contract.STREAMED and task.partial_seq))


def send_back(task, reason, actor=None):
    """Put ``task`` (claimed or running) back in the queue after a Sentinel handed it back with ``reason``. Returns whether it did: False for any other reason
    (it ends, as before), and when the task was handed back too often or its wait is over."""
    from agentapi import sentinel_broker, sentinel_notify
    from agentapi.models import SentinelTask
    code = code_of(reason)
    if not code or task.status not in ('claimed', 'running'):
        return False
    if code == TARGET:
        learn(task.agent_id)
    now = timezone.now()
    result = _marked(task, code, now, returns=(mark_of(task) or {}).get('returns', 0) + 1, afresh=task.status == 'running')
    if result[KEY]['returns'] > MAX_RETURNS or result[KEY].get('stops', 0) > MAX_STOPS or result[KEY]['until'] <= now.timestamp() or not _repeatable(task):
        return False
    agent_id, error = task.agent_id, sentinel_broker.release_reason(reason)[:300]
    wait = None if code == TARGET and Holds(agent_id, now, [task]).why(task) else now + timedelta(seconds=BACKOFF)
    moved = sentinel_broker._move_task(SentinelTask._base_manager.filter(pk=task.pk, agent_id=agent_id), 'queued', only_from=('claimed', 'running'), agent=None,
                                       lease_expires_at=None, claimed_at=None, accepted_at=None, not_before=wait, result=result, error=error)
    if not moved:
        return False
    from tenancy import audit
    audit.record(actor, 'sentinel.task.requeue', sentinel_broker._target(task), org=task.project.org_id, task_id=task.pk, agent_id=agent_id,
                 trace_id=task.trace_id, reason=error, returns=result[KEY]['returns'])
    task.refresh_from_db()
    sentinel_notify.task_changed(task, agent_id)  # its stage, and the slot it held
    sentinel_notify.task_queued(task)
    return True


# --- which Sentinels keep the rule -----------------------------------------------------------------------------------------------------------

def _known_key(agent_id):
    return f'cvengine:sentinel:one-per-target:{agent_id}'


def learn(agent_id):
    """This Sentinel refused a task because its address was taken: from now on the server waits for the address itself."""
    from django.core.cache import cache
    try:
        cache.set(_known_key(agent_id), 1, KNOWN_FOR)
    except Exception:  # noqa: BLE001 - without the cache it hands the next one back too, and that one waits all the same
        logger.debug('could not keep that Sentinel %s runs one heavy scan per target', agent_id, exc_info=True)


def keeps_rule(agent_id):
    from django.core.cache import cache
    try:
        return bool(agent_id and cache.get(_known_key(agent_id)))
    except Exception:  # noqa: BLE001
        return False


# --- what is busy now ------------------------------------------------------------------------------------------------------------------------

def _placed(project, names):
    """``{name: addresses}``: where the inventory says each of ``names`` is now. An address it left is not its target any more and holds nothing."""
    from cveFeed.exclusions import _placed_addresses
    return {name: {str(ip) for ip, now in found if now} for name, found in _placed_addresses(project, names).items()}


def _named(tasks):
    """``{task id: what it scans}``: the addresses and host names each task names, and the addresses of those names on record (those of the scan's own host rows,
    else the project's). At most one query for the scans of all the tasks and one per project for the rest."""
    from agentapi import sentinel_broker
    from startScan.models import Subdomain
    out, names = {}, {}
    for task in tasks:
        found, ips = sentinel_broker.task_hosts(task)
        out[task.pk], names[task.pk] = {*found, *ips}, set(found)
    scans = {t.scan_id for t in tasks if t.scan_id and names[t.pk]}
    on_scan = {}
    if scans:
        wanted = set().union(*(names[t.pk] for t in tasks))
        for scan_id, name, address in (Subdomain.objects.filter(scan_history_id__in=scans, name__in=wanted, ip_addresses__address__isnull=False)
                                       .values_list('scan_history_id', 'name', 'ip_addresses__address')):
            on_scan.setdefault((scan_id, name.lower()), set()).add(sentinel_broker._address(address) or address)
    left = {}
    for task in tasks:
        for name in names[task.pk]:
            if (task.scan_id, name) in on_scan:
                out[task.pk] |= on_scan[(task.scan_id, name)]
            else:
                left.setdefault(task.project_id, set()).add(name)
    stored = {project: _placed(project, wanted) for project, wanted in left.items()}
    for task in tasks:
        for name in names[task.pk]:
            out[task.pk] |= stored.get(task.project_id, {}).get(name, set())
    return out


class Holds:
    """What keeps the heavy tasks among ``tasks`` in the queue when Sentinel ``agent_id`` asks for work. Nothing is read before a task needs it."""

    def __init__(self, agent_id, now, tasks):
        self.agent_id, self.now, self.tasks = agent_id, now, list(tasks)
        self._rule = self._busy = self._names = self._asked = None

    def _applies(self):
        if self._rule is None:
            self._rule = keeps_rule(self.agent_id)
        return self._rule

    def _load(self):
        from agentapi.models import SentinelTask
        held = list(SentinelTask._base_manager.filter(status__in=('claimed', 'running'), kind__in=HEAVY, lease_expires_at__gt=self.now)
                    .only('pk', 'kind', 'target', 'host', 'ips', 'scan_id', 'project_id'))
        heavy = [t for t in self.tasks if t.kind in HEAVY]
        self._names = _named([*held, *heavy])
        self._busy = {t.pk: self._names[t.pk] for t in held}

    def _after_run(self, task, mine):
        """Whether the sweep's ``task`` lets the stages of a run go first: a person's run is open on its host, or a stage of a scan is queued for it."""
        from agentapi import sentinel_dispatch
        if task.kind not in EXTRAS or task.priority >= sentinel_dispatch.PERSON_PRIORITY:
            return False
        if any(t.scan_id and t.kind in HEAVY and t.kind not in EXTRAS and mine & self._names.get(t.pk, set()) for t in self.tasks if t.pk != task.pk):
            return True
        if self._asked is None:
            self._asked = _asked_hosts(self.now)
        return bool(mine & self._asked.get(task.project_id, set()))

    def why(self, task):
        """Why ``task`` has to wait (``TARGET`` or ``AFTER_RUN``), or ''."""
        if task.kind not in HEAVY or not (self._applies() or task.kind in EXTRAS):
            return ''
        if self._busy is None:
            self._load()
        mine = self._names.get(task.pk) or set()
        if self._applies() and any(mine & theirs for pk, theirs in self._busy.items() if pk != task.pk):
            return TARGET
        return AFTER_RUN if self._after_run(task, mine) else ''


def _asked_hosts(now):
    """``{project id: names and addresses}`` of the host runs people asked for that are open now: a Rescan host that waits or runs, and a host run marked as
    a person's. A full discovery a person started is not one of them: it can hold thousands of hosts for hours."""
    from agentapi import once_a_day, sentinel_broker
    from cveFeed.discovery import HOST_PIPELINE_TASK
    from cveFeed.models import HostAssessment
    from django.db.models import Q
    from startScan.models import ScanHistory, Subdomain
    out = {}
    for project, host in HostAssessment._base_manager.filter(front=True, status__in=('queued', 'running'), created_at__gt=now - ASKED_FOR).values_list('project_id', 'host'):
        out.setdefault(project, set()).add(host.lower())
    scans = (ScanHistory.objects.filter(Q(initiated_by__isnull=False) | Q(tasks__contains=[once_a_day.PERSON_TASK]), scan_status=1, tasks__contains=[HOST_PIPELINE_TASK],
                                        start_scan_date__gt=now - ASKED_FOR).order_by())
    for project, name, address in Subdomain.objects.filter(scan_history__in=scans).values_list('scan_history__domain__project_id', 'name', 'ip_addresses__address'):
        out.setdefault(project, set()).update(v for v in (name.lower(), sentinel_broker._address(address) if address else None) if v)
    for project, names in out.items():
        names |= set().union(*_placed(project, set(names)).values())
    return out


def note_waiting(task, why, now):
    """Write down, once, that the queued ``task`` waits for its target, so its stage and the reaper give it that time. Returns whether it is written."""
    from agentapi.models import SentinelTask
    if mark_of(task):
        return True
    result = _marked(task, why, now)
    if SentinelTask._base_manager.filter(pk=task.pk, status='queued').update(result=result):
        task.result = result
        return True
    return False


def busy_now(task, now=None):
    """Whether the queued ``task`` is not taken because its target is busy, asked by the stage that waits for it: one of this server's own heavy tasks holds the
    address. Asked of every Sentinel, also of one not known to keep the rule yet: with two tasks parked a hosted scanner asks for no heavy work at all, and the
    stage would give up after the few seconds a claim may take. It only waits longer, so nothing is scanned harder. Never raises."""
    if task.kind not in HEAVY:
        return False
    try:
        now = now or timezone.now()
        holds = Holds(None, now, [task])
        holds._rule = True
        why = holds.why(task)
        return bool(why) and note_waiting(task, why, now)
    except Exception:  # noqa: BLE001 - the stage gives the task up as it did before
        logger.exception('could not tell whether the target of sentinel task %s is busy', task.pk)
    return False


def seconds_left(task, wall):
    """Seconds a queued task may go on waiting for its target at the wall clock time ``wall``: 0 when its time is over, None when it does not wait for it."""
    mark = mark_of(task)
    return None if mark is None or task.status != 'queued' else max(0.0, mark['until'] - wall)


def restarting(task, wall):
    """Whether the Sentinel that held the queued ``task`` stopped less than ``RESTART`` seconds ago: with no Sentinel live, its restart is waited for."""
    stopped = (mark_of(task) or {}).get('stopped_at')
    return bool(stopped) and wall - stopped < RESTART
