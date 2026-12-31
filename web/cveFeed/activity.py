"""The AI activity feed: one place every automated step reports what it is doing.

``log`` records a finished fact; ``step`` records a running step and settles it
as done or failed with its duration. Logging never raises: telemetry must not
break the work it describes.

The feed is for what happened. Lines that say nothing happened (waiting for a scanner, skipped, nothing due, no check worth writing) and the "Sentinel X finished
..." line of every single task are folded: one line per project, kind of line and hour, with a count and the last of them (``_fold_of``, ``_fold``). An error,
a finding and any line that carries a refused address are never folded.
"""
import contextlib
import contextvars
import logging
import re

from django.utils import timezone

logger = logging.getLogger(__name__)
REPEAT_WINDOW = 600  # seconds: the same line again within this long counts as a repeat of the newest one, not a new entry


FOLD_SECONDS = 3600  # the folded lines of one hour are one row
# The lines that are folded, whole and as the stages write them. A line is never folded for a word in it: one that says which ports were not checked, which pass a
# policy left out or what was found is not in this list, and a new line is kept until it is added here.
_NO_SCANNER = r'no scanner could take this work \(\w+\)(?:[;:] [^;]+)?(?:; the rest is checked on the next scan)?'
_STAGE = r'(?!.*\b[1-9][\d,]* (?:of \d+ service|finding|secret|exposure))[^;:]{1,80} (?:for|of|on) \S+'  # and a stage that found something before it had to wait keeps its line
_FOLDS = (  # (name, the whole lines, how the folded line begins)
    ('waiting', re.compile('|'.join((
        rf'{_STAGE} is waiting: {_NO_SCANNER}',
        rf'{_STAGE} is waiting: no scanner could run \w+ work.*; it stays due until one can',
        r'.{1,300} is waiting for (?:a free Sentinel(?: slot)?|a Sentinel to pick it up)(?:; [^;]+)?',
        r'port discovery for \d+ address(?:es)? is waiting: ' + _NO_SCANNER,
        r'Hygiene check of \S+: waiting for a scanner, the target stays due',
        r'TLS audit of \S+ (?:did not finish on a scanner|stopped before it finished \(\w+\)); the target stays due',
        r'\d+ host\(s\) of \S+ waited for a scanner \([\w, ]+\); they are scanned again once one is back',
        r'No Sentinel took the DNS lookups of the hosts that are due; they stay due and are tried again .+',
        r'DNS lookups for \S+ are waiting for a free Sentinel; those hosts are looked up again later'))), 'steps waited for a scanner in the last hour'),
    ('no_check', re.compile(r'Not writing a nuclei check for CVE-[\d-]+: .+', re.S), 'CVEs needed no new check in the last hour'),
    ('skipped', re.compile('|'.join((
        r'Skipped a second discovery of \S+: scan #\d+ is already running',
        r'\S+ is already being discovered \(scan #\d+\); not starting another',
        r'(?:Nuclei|Nuclei technology pass|Targeted nuclei|the port scan) skipped for \S+: discovery found (?:nothing|no IPs) to scan',
        r'(?:Nuclei|the port scan) skipped for \S+: all .+ were (?:scanned|fingerprinted) in the last [^;:]+',
        r'Nuclei skipped for \S+: its targets are being scanned by another scan',
        r'Authenticated nuclei skipped for \S+: its signed-in hosts were checked in the last [^;:]+',
        r'Targeted nuclei on \S+: \d+ host\(s\) with nothing identified to aim at, left to the CVE checks',
        r'Web route check skipped for \S+: no web services found',
        r'Secrets scan skipped for \S+: no web host is due'))), 'steps were skipped or had nothing due in the last hour'),
)
_TASK_DONE = re.compile(r'^((?:A Sentinel|Sentinel .+?) finished (.+?)) for (.+)$', re.S)
# the AI steps inside one validation request, by what their running line says: the request's own line tells how it ended, and the hour's line
# (cveFeed.ai_outcomes) what was decided, so these are counted, not listed
_AI_STEP = re.compile(r'^(?:Validation request|Automatic validation) #\d+: (?:choosing permitted checks|reviewing observations|AI review started)')
_NO_PLAN = re.compile(r': (?:No usable AI plan|(.{1,200}?)[;:] generic external checks deferred)')  # how ``validation_plan`` says it, and why
_NEVER_FOLDED = ('failed', 'notice', 'running', 'queued')

_muted = contextvars.ContextVar('cvengine_activity_muted', default=False)


@contextlib.contextmanager
def muted():
    """No line is written inside (except a failure): for a look before the work, which is only worth a line when the work follows."""
    token = _muted.set(True)
    try:
        yield
    finally:
        _muted.reset(token)


def _fold_of(message, status, detail):
    """``(key, how the folded line begins, what the last one was)`` of a line that is folded, else None."""
    if status in _NEVER_FOLDED or detail.get('address_excluded') or detail.get('rollup'):
        return None
    for name, pattern, text in _FOLDS:
        if pattern.fullmatch(message):
            # what waited is part of the key: each stage keeps a line of its own, which names the scanner it waited for
            what = ':' + re.sub(r'\d+ ', '', re.split(r' (?:for|of|on) ', message, maxsplit=1)[0]) if name == 'waiting' else ''
            return name + what, text, message
    done = _TASK_DONE.match(message)
    return (done.group(1), f'times in the last hour: {done.group(1)}', done.group(3)) if done else None


def _cache_key(project_id, kind, key):
    return f'cve:activity:fold:{project_id}:{kind}:{key[:80]}'


def _open_fold(project_id, kind, key):
    """The row this hour's lines of ``key`` are folded into, locked, or None. Asked inside a transaction."""
    from django.core.cache import cache
    from cveFeed.models import AgentActivity
    pk = cache.get(_cache_key(project_id, kind, key))
    row = AgentActivity.objects.select_for_update().filter(pk=pk, project_id=project_id, kind=kind).first() if pk else None
    return row if row is not None and (row.detail or {}).get('fold') == key[:80] else None


def _remember_fold(row, key):
    from django.core.cache import cache
    cache.set(_cache_key(row.project_id, row.kind, key), row.pk, FOLD_SECONDS)


def _fold(kind, project_id, fold, detail):
    """Count one more line of ``fold`` on this hour's row and return it, or None when there is no row yet (the caller writes the line as it is)."""
    from django.db import transaction
    key, text, last = fold
    with transaction.atomic():
        row = _open_fold(project_id, kind, key)
        if row is None:
            return None
        count = int((row.detail or {}).get('count') or 1) + 1
        row.message, row.finished_at = f'{count:,} {text}; last: {last}'[:500], timezone.now()
        row.detail = {**(row.detail or {}), **detail, 'fold': key[:80], 'count': count}
        row.save(update_fields=['message', 'detail', 'finished_at'])
        return row


def rollup(kind, key, counts, text, project=None):
    """Add ``counts`` (``{name: number}``) to this hour's one line ``key`` of ``project`` and write it again with ``text(totals)``. For a pass whose per-host
    outcomes are counted, not listed. Never raises."""
    try:
        from django.db import transaction
        from cveFeed.models import AgentActivity
        project_id, key = _project_id(project), f'rollup:{key}'
        with transaction.atomic():
            row = _open_fold(project_id, kind, key)
            totals = dict((row.detail or {}).get('rollup') or {}) if row is not None else {}
            for name, number in counts.items():
                totals[name] = totals.get(name, 0) + number
            now, message, detail = timezone.now(), text(totals)[:500], {'fold': key[:80], 'rollup': totals}
            if row is not None:
                AgentActivity.objects.filter(pk=row.pk).update(message=message, detail=detail, finished_at=now)
                return row
            row = AgentActivity.objects.create(kind=kind, message=message, status='done', project_id=project_id, detail=detail, finished_at=now)
        _remember_fold(row, key)
        return row
    except Exception:  # noqa: BLE001
        logger.warning('could not record a %s activity total', kind, exc_info=True)
        return None


def _project_id(project):
    return getattr(project, 'pk', project)


def diagnostic(what, raw, kind=''):
    """A failure line safe to store and show to project members: what failed, the exception type, and a diagnostic id. The raw
    text (an exception message can carry paths, addresses or provider replies) goes to the worker log under that id only."""
    import hashlib

    from cveFeed.secret_redaction import redact_text
    raw = redact_text(str(raw or ''))  # a provider reply or a failed signed-in request can echo a key, token or password: the log gets it masked
    stamp = hashlib.sha256(f'{what}:{raw}:{timezone.now().isoformat()}'.encode()).hexdigest()[:12]
    logger.warning('%s failed (diagnostic %s): %s', what, stamp, raw[:2000])
    return f'{what} failed{f" ({kind})" if kind else ""}; diagnostic {stamp} is in the worker log'


def discard(entry):
    """Drop an entry that turned out to be nothing worth showing (a "running" line whose step found nothing to report)."""
    if entry is None:
        return
    try:
        entry.delete()
    except Exception:  # noqa: BLE001
        logger.warning('could not discard AI activity', exc_info=True)


def _repeat_of(kind, message, project_id, scan_id, status):
    """The newest entry of this project (and scan) when it says exactly this and is recent enough to be the same line again."""
    from datetime import timedelta
    from cveFeed.models import AgentActivity
    if status == 'running':
        return None  # a running step is settled later by its own row
    newest = AgentActivity.objects.filter(project_id=project_id).order_by('-id').first()
    if newest and newest.kind == kind and newest.message == message and newest.status == status \
            and (newest.detail or {}).get('scan_id') == scan_id \
            and newest.created_at >= timezone.now() - timedelta(seconds=REPEAT_WINDOW):
        return newest
    return None


def log(kind, message, project=None, cve_id='', status='done', **detail):
    """Record one activity entry and return it (None if it could not be written). The same line again, right after itself and
    within ten minutes, does not add a row: the newest one gets a fresh timestamp and its ``repeat`` count goes up."""
    try:
        from django.db.models import F
        from cveFeed.models import AgentActivity
        message = message[:500]
        if status != 'failed' and _muted.get():
            return None
        from agentapi import stage_runs
        run = stage_runs.current()
        if run is not None:  # a stage continued by a later pass says again what its first pass said: the line it wrote then stands
            earlier = run.repeated_activity(kind, message, _project_id(project), detail.get('scan_id'), status)
            if earlier is not None:
                return earlier
        same = _repeat_of(kind, message, _project_id(project), detail.get('scan_id'), status)
        if same is not None:
            AgentActivity.objects.filter(pk=same.pk).update(repeat=F('repeat') + 1, created_at=timezone.now(), finished_at=timezone.now())
            same.refresh_from_db()
            return same
        fold = _fold_of(message, status, detail)
        folded = _fold(kind, _project_id(project), fold, detail) if fold else None
        if folded is not None:
            return folded
        entry = AgentActivity.objects.create(
            kind=kind, message=message, status=status, project_id=_project_id(project),
            cve_id=cve_id or '', detail={**detail, 'fold': fold[0][:80]} if fold else detail,
            finished_at=None if status == 'running' else timezone.now())
        if fold:
            _remember_fold(entry, fold[0])
        if run is not None:
            run.note_activity(entry)
        return entry
    except Exception:  # noqa: BLE001
        logger.warning('could not record %s activity', kind, exc_info=True)  # the message is not logged: it may name what a scan found
        return None


def settle(entry, status='done', message=None, **detail):
    if entry is None:
        return
    try:
        ai_step = bool(_AI_STEP.match(entry.message)) and status not in _NEVER_FOLDED
        if message:
            entry.message = message[:500]
        fold = _fold_of(entry.message, status, detail) if message and entry.status == 'running' else None
        if ai_step and entry.status == 'running':
            # a step whose plan was refused or never came is folded with its like only: under the lines that worked, its reason was overwritten
            no_plan = _NO_PLAN.search(entry.message)
            fold = ((f'ai_step:{no_plan.group(1)}', 'validations went on without an AI plan in the last hour', entry.message) if no_plan else
                    ('ai_step', 'AI steps of validations in the last hour', entry.message))
        if fold:
            if _fold(entry.kind, entry.project_id, fold, {**(entry.detail or {}), **detail}) is not None:  # the last line's own scan and task, as its text is quoted
                discard(entry)
                return
            detail = {**detail, 'fold': fold[0][:80]}
            _remember_fold(entry, fold[0])
        entry.status = status
        entry.detail = {**(entry.detail or {}), **detail}
        entry.finished_at = timezone.now()
        entry.save(update_fields=['message', 'status', 'detail', 'finished_at'])
    except Exception:  # noqa: BLE001
        logger.warning('could not settle AI activity', exc_info=True)


def settle_waiting(entry, message, scan_id=None, **detail):
    """Settle ``entry`` as ``waiting``: back-pressure (every Sentinel slot was taken), not a failure. The same line for the same scan right before it counts up
    (``repeat``) on that row and ``entry`` is dropped, so a scan whose hundred hosts all waited shows one line, not a hundred. Never raises."""
    if entry is None:
        return None
    try:
        from datetime import timedelta
        from django.db.models import F
        from cveFeed.models import AgentActivity
        same = (AgentActivity.objects.filter(project_id=entry.project_id, kind=entry.kind, message=message[:500], status='waiting',
                                             detail__scan_id=scan_id, created_at__gte=timezone.now() - timedelta(seconds=REPEAT_WINDOW))
                .exclude(pk=entry.pk).order_by('-id').first())
        if same is not None:
            AgentActivity.objects.filter(pk=same.pk).update(repeat=F('repeat') + 1, created_at=timezone.now(), finished_at=timezone.now())
            discard(entry)
            same.refresh_from_db()
            return same
        settle(entry, 'waiting', message=message, **detail)
        return entry
    except Exception:  # noqa: BLE001
        logger.warning('could not settle waiting activity', exc_info=True)
        return None


@contextlib.contextmanager
def step(kind, message, project=None, cve_id='', **detail):
    """Show ``message`` as running, then done (or failed if the block raises). Yields a handle whose
    ``.done_message`` / ``.detail`` the block may set to describe the outcome."""
    class Handle:
        done_message = None
        extra = {}
    handle = Handle()
    handle.extra = {}
    entry = log(kind, message, project=project, cve_id=cve_id, status='running', **detail)
    try:
        yield handle
    except Exception as exc:
        settle(entry, 'failed', message=f'{message}: {exc}'[:500])
        raise
    settle(entry, 'done', message=handle.done_message, **handle.extra)
