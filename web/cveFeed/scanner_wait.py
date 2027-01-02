"""Work that waited for a scanner is scanned again once one is back, after a delay, instead of waiting for the target's next scheduled scan.

When a stage cannot run because no scanner took its kind and the kind may not run on this server (``sentinel_dispatch._no_local`` raises
``resources.ScannerUnavailable``), the stage waits: nothing is marked failed and nothing is recorded in the ledger, so its targets stay due. That alone
leaves them for the work conductor, which comes back to a target only after its minimum gap and behind every more overdue one. So a scan or host run
during which any stage waited (``requeues``) queues its hosts once more as a deferred re-test (``cveFeed.retest``, signature ``scanner-wait``), due
``CVENGINE_SCANNER_REQUEUE_MINUTES`` (default 10) later. The re-test dispatcher holds those rows back for as long as a scanner is still missing
(``agentapi.scanner_state.waiting_kinds``) and sends them through the host pipeline once none is: a scanner restart costs a delay, never a failed scan.
Nothing here runs a tool or writes ``ScanControl``.
"""
import contextvars
import functools
import logging
import os
from contextlib import contextmanager
from datetime import timedelta

from django.utils import timezone

logger = logging.getLogger(__name__)

SIGNATURE = 'scanner-wait'  # DeferredRetest.signature of a host queued again because its stages waited for a scanner
DEFAULT_DELAY_MINUTES = 10
MAX_HOSTS = 500  # hosts of one run queued again; a larger run's remaining hosts wait for the conductor as before

_waited = contextvars.ContextVar('cvengine_scanner_waited', default=None)

# A stage that could not do its work returns as if all were well (nothing failed, its targets stay due), so its row and its scan read as finished. These words
# in front of the row's, the scan's and the host check's text say otherwise; nothing else tells such a stage from one that ran, so every reader that takes a
# finished stage for a check that was made asks ``unfinished_q`` or ``unfinished_text``.
UNFINISHED = 'Not finished: '
NOT_OFFERED = 'Not run: '  # no scanner of this install has the tool, or it is switched off: a choice and no fault, so the run is finished without it
CORE = frozenset(('nmap', 'naabu', 'nuclei_light', 'nuclei_targeted'))  # without these a host check is none: always missing when nobody did them, whatever the reason
QUEUED_AGAIN = 'The missing checks are queued again.'
TEXT_MAX = 290

_stage_missed = contextvars.ContextVar('cvengine_stage_missed', default=None)
_run_missed = contextvars.ContextVar('cvengine_run_missed', default=None)


def delay():
    """CVENGINE_SCANNER_REQUEUE_MINUTES: how long after the wait the hosts are tried again (default 10, at least 1)."""
    try:
        return timedelta(minutes=max(1, int(os.environ.get('CVENGINE_SCANNER_REQUEUE_MINUTES', DEFAULT_DELAY_MINUTES))))
    except ValueError:
        return timedelta(minutes=DEFAULT_DELAY_MINUTES)


def noted(kind):
    """Called where a stage waits for a scanner: remembers ``kind`` for the run in this context (a pipeline wrapped by ``requeues``); a no-op outside one."""
    kinds = _waited.get()
    if kinds is not None:
        kinds.add(kind)


def missed(kind, why, retry=True):
    """Called where the stage in this context found nobody who did its ``kind`` work: remembers why. ``retry`` is False when asking again would only be refused
    again. A no-op outside a stage."""
    found = _stage_missed.get()
    if found is not None:
        found.append({'kind': kind, 'why': str(why or 'no scanner took it')[:200], 'retry': bool(retry)})


def missed_now():
    """What the stage in this context missed so far, [] outside one."""
    return _stage_missed.get() or []


def missed_again(entries):
    """Say once more what an earlier pass of the stage missed (``stage_runs.once``)."""
    found = _stage_missed.get()
    if found is not None and entries:
        found.extend(entries)


@contextmanager
def stage_watch():
    """Collects what the stage run inside it missed (``missed``)."""
    found = []
    token = _stage_missed.set(found)
    try:
        yield found
    finally:
        _stage_missed.reset(token)


@contextmanager
def run_watch():
    """Collects, per stage, what the stages of one run missed (``note_stage``): ``{stage: {'title', 'missed'}}``."""
    found = {}
    token = _run_missed.set(found)
    try:
        yield found
    finally:
        _run_missed.reset(token)


def run_missed():
    return _run_missed.get() or {}


def not_offered(core=False):
    """The kinds no scanner of this install can take because none has the tool or a person switched it off: waiting for one would never end. Empty while no
    scanner was ever there: then everything waits for the first. Without ``core`` never one of ``CORE``: a run that lacks one is unfinished, whatever the reason.
    With it also those, for the question whether asking again is of any use: one that is switched off, or that nobody has although a scanner does other core work."""
    try:
        from agentapi import scanner_state, sentinel_dispatch
        from agentapi.models import Agent
        from cveFeed import license_safe
        snapshot = scanner_state.state()
        if not snapshot.get('kinds') and not sentinel_dispatch.builtin_scanner_enrolled() and Agent.objects.filter(kind='scanner', status='active').exists():
            snapshot = scanner_state._compute(timezone.now())  # only Sentinels of its own: the page's state says nothing then, this asks what they have
        never, off = set(snapshot.get('never_seen', ())), set(snapshot.get('disabled', ()))
        useless = CORE & (off | (never if CORE - set(snapshot.get('kinds', ())) else set())) if core else set()
        return {*never, *off, *license_safe.denied_kinds()} - CORE | useless
    except Exception:  # noqa: BLE001 - then every kind counts as one that will come back
        logger.warning('could not tell which kinds no scanner offers', exc_info=True)
        return set()


def settle_stage(result, found):
    """Write what a stage missed into its ``result`` and return the text for its row, or None. One entry per kind, the last reason wins."""
    if not found:
        return None
    from agentapi import sentinel_policy
    off, useless = not_offered(), not_offered(core=True)
    by_kind = {entry['kind']: {**entry, 'retry': entry['retry'] and entry['kind'] not in useless} for entry in found}
    missing = [entry for kind, entry in by_kind.items() if kind not in off]
    words = '; '.join(f'{sentinel_policy.label(e["kind"])}: {e["why"]}' for e in (missing or by_kind.values()))
    if not missing:
        return (NOT_OFFERED + words)[:TEXT_MAX]
    result['not_finished'] = missing
    return (UNFINISHED + words)[:TEXT_MAX]


def note_stage(name, title, result):
    """Tell the run in this context what its stage ``name`` missed, also when the stage ended in an earlier pass and only its result is read again."""
    found = _run_missed.get()
    if found is not None and isinstance(result, dict) and result.get('not_finished'):
        found[name] = {'title': title, 'missed': result['not_finished']}


def settle_run(found, result):
    """Put what the run's stages missed (``run_watch``) into its ``result`` and return the sentence for the scan's row, '' when every stage was done:
    ``not_finished`` (one entry per stage and kind), ``not_finished_text``, and ``scanner_waited`` (the kinds to ask for again)."""
    if not found:
        return ''
    rows = [{'stage': name, 'title': stage['title'], **entry} for name, stage in found.items() for entry in stage['missed']]
    kinds = sorted({row['kind'] for row in rows if row['retry']})
    end = f'. {QUEUED_AGAIN}' if kinds else '.'
    text = UNFINISHED + ', '.join(f'{stage["title"]} ({"; ".join(dict.fromkeys(e["why"] for e in stage["missed"]))})' for stage in found.values()) + end
    if len(text) > TEXT_MAX:  # many stages: their names, and each stage's row says why
        text = UNFINISHED + ', '.join(stage['title'] for stage in found.values())
        text = (text if len(text) + len(end) <= TEXT_MAX else text[:TEXT_MAX - len(end) - 3] + '...') + end
    result['not_finished'], result['not_finished_text'] = rows, text
    if kinds:
        result['scanner_waited'] = kinds
    return text


def unfinished_text(text):
    """The part of a scan's or a stage's stored text that says what was not finished, or ''."""
    at = (text or '').find(UNFINISHED)
    return text[at:] if at >= 0 else ''


def unfinished_q(field='error_message'):
    """A ``Q`` for the stage rows that ended without doing their work although their status says finished."""
    from django.db.models import Q
    return Q(**{f'{field}__startswith': UNFINISHED})


def requeues(names_of):
    """Decorator for a pipeline entry point that returns a dict with ``scan_id``: the stages it ran are watched, and when any waited for a scanner the run's
    hosts are queued again (``queue``). ``names_of(result, args, kwargs)`` gives the host names, or ``None`` for every host the scan recorded."""
    def wrap(func):
        @functools.wraps(func)
        def inner(*args, **kwargs):
            kinds = set()
            token = _waited.set(kinds)
            try:
                result = func(*args, **kwargs)
            finally:
                _waited.reset(token)
            if not isinstance(result, dict) or result.get('status') in ('waiting', 'aborted'):
                return result  # its stages go on in a callback, which is wrapped too; and a run a person stopped is not started again
            kinds |= set(result.get('scanner_waited') or ())  # what the stages say themselves, also those that ended in an earlier pass (``settle_run``)
            if kinds:
                kinds -= not_offered(core=True)  # no scanner will ever take these: the hosts would be queued again for ever
            if kinds:
                result['scanner_waited'] = sorted(kinds)  # a re-test that waited again stays pending (cveFeed.tasks.retest_hosts)
            if kinds and result.get('scan_id'):
                try:
                    queue(result['scan_id'], kinds, names_of(result, args, kwargs))
                except Exception:  # noqa: BLE001 - a re-queue that could not be written leaves the hosts to the conductor, as before
                    logger.exception('could not queue the hosts of scan %s again after waiting for a scanner', result.get('scan_id'))
            return result
        return inner
    return wrap


def queue(scan_id, kinds, names=None):
    """Queue the hosts of scan ``scan_id`` (or ``names``) to be tried again once a scanner for ``kinds`` is back. Returns how many were queued.
    Active rows coalesce (one waiting row per project, host and this signature at a time)."""
    from cveFeed import activity
    from cveFeed.models import DeferredRetest
    from startScan.models import ScanHistory, Subdomain
    scan = ScanHistory.objects.select_related('domain').filter(pk=scan_id).first()
    if scan is None or scan.domain is None or scan.domain.project_id is None:
        return 0
    if names is None:
        names = Subdomain.objects.filter(scan_history=scan).order_by('id').values_list('name', flat=True)[:MAX_HOSTS]
    hosts = list(dict.fromkeys(n.strip().lower().rstrip('.') for n in names if n and n.strip()))[:MAX_HOSTS]
    if not hosts:
        return 0
    due = timezone.now() + delay()
    DeferredRetest.objects.bulk_create([DeferredRetest(project_id=scan.domain.project_id, domain=scan.domain, scan=scan, host=host,
                                                       signature=SIGNATURE, next_attempt_at=due) for host in hosts], ignore_conflicts=True)
    activity.log('run_check', f'{len(hosts)} host(s) of {scan.domain.name} waited for a scanner ({", ".join(sorted(kinds))}); they are scanned '
                 'again once one is back', project=scan.domain.project_id, scan_id=scan.id)
    return len(hosts)


def persons_scan(row_ids):
    """The scan of a person's own request that queued these waiting rows, or None. The rows of one batch belong to one scan (``retest.dispatch_deferred_retests``)."""
    from agentapi import once_a_day
    from cveFeed.models import DeferredRetest
    row = DeferredRetest.objects.filter(pk__in=row_ids or (), signature=SIGNATURE, scan__isnull=False).select_related('scan').first()
    return row.scan if row is not None and once_a_day.asked_by_person(row.scan) else None


def held_back():
    """Whether the waiting re-tests must stay pending: some kind is still waiting for a scanner. A reading that fails holds them back too (they are
    tried at the next round)."""
    try:
        from agentapi import scanner_state
        return bool(set(scanner_state.waiting_kinds()) - not_offered(core=True))  # a tool nobody has, or that is switched off, is not waited for
    except Exception:  # noqa: BLE001
        return True
