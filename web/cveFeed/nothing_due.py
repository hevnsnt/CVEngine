"""A host run in which no stage had anything due: every check of the hosts was done inside its window (``cveFeed.ledger``) or the once-a-day guard
(``agentapi.once_a_day``) had its answer, so no scanner looked at them. It ends like any other run, and it must not read like one: the scan row says so, with
when the hosts were last scanned.

The words are kept in the scan's own text (``ScanHistory.error_message``, which a successful run otherwise leaves empty) behind ``PREFIX``, so no column is
needed and an older release shows them as they are. ``note_of`` and ``error_of`` are how the rest of the code reads that text.
"""
import logging
import re
from datetime import timezone as dt_timezone

from django.db.models import Q

logger = logging.getLogger(__name__)

PREFIX = 'Nothing was due: '
WAITS = 'Nothing was scanned: what is due waits for a scanner. '  # the other run that looks at no host: no stage found a scanner for what was due
PAUSED = 'Nothing was scanned: scanning is paused. '
FAILED = 'Nothing was scanned: no scanner finished its work. '
_LEADS = (PREFIX, WAITS, PAUSED, FAILED)
_WAITED = re.compile(r'\bscanner\b|\bstopped\b|\bwait|\bnot scanned\b', re.I)  # why a stage did not run although something was due
_WORK = ('queued', 'tls_hosts')  # counts of work a stage starts that is no Sentinel task of the scan: pages to photograph, TLS reads


def note_of(scan):
    """What to tell a person about a finished run that looked at no host, or ''."""
    text = scan.error_message or ''
    return text if scan.scan_status == 2 and text.startswith(_LEADS) else ''


def is_idle(scan):
    """Whether nothing was due in a finished run."""
    return note_of(scan).startswith(PREFIX)


def error_of(scan):
    """The scan's error, which the words of ``note_of`` are not."""
    return None if note_of(scan) else scan.error_message


def last_scanned(project, hosts):
    """``{host: when a scanner last finished on it}`` for ``hosts`` (``{name: its addresses}``) that have such a run: the checks a person's rescan would run
    again, of this project, and the port scans of its organization. A run with nothing to do stamps what it was answered with its own time, so its rows do not count. One statement per 200 hosts. Never raises."""
    from cveFeed import ledger
    from cveFeed.models import ServiceRun
    which = Q(service__in=ledger.RESCANNED)
    for prefix in ledger.RESCANNED_PREFIXES:
        which |= Q(service__startswith=prefix)
    mine = Q(project=project) | Q(project__isnull=True, scan__domain__project__org_id=project.org_id)
    found, names = {}, sorted(hosts)
    try:
        for start in range(0, len(names), 200):
            owners = {}  # an address several of the names share is the last scan of each
            for name in names[start:start + 200]:
                for asset in (name, *hosts[name]):
                    owners.setdefault(ledger._norm(asset), set()).add(name)
            pattern = r'^(https?://)?\[?(' + '|'.join(re.escape(a) for a in sorted(owners, key=len, reverse=True)) + r')\]?([:/|@?#]|$)'
            for asset, at in ServiceRun.objects.filter(which, mine, status='done', asset__regex=pattern).exclude(scan__error_message__startswith=PREFIX).order_by().values_list('asset', 'finished_at'):
                part = re.match(pattern, asset)
                for name in owners.get(part.group(2), ()) if part else ():
                    found[name] = max(filter(None, (found.get(name), at)))
    except Exception:  # noqa: BLE001 - the run goes on, and says that nothing was due without the time
        logger.exception('the last scan of %d host(s) could not be read', len(names))
    return found


def when(at):
    return at.astimezone(dt_timezone.utc).strftime('%Y-%m-%d %H:%M UTC')


def sentence(hosts, scanned):
    """When the hosts were last scanned, behind either of the two. ``hosts``: how many the run had. ``scanned``: ``last_scanned`` of them, before the run."""
    if not scanned:
        return 'no earlier scan of this host is on record.' if hosts == 1 else f'no earlier scan of these {hosts} hosts is on record.'
    first, last = min(scanned.values()), max(scanned.values())
    if hosts == 1:
        return f'this host was scanned at {when(last)}.'
    said = f'at {when(last)}' if when(first) == when(last) else f'between {when(first)} and {when(last)}'
    return f'{"these" if len(scanned) == hosts else f"{len(scanned)} of these"} {hosts} hosts {"was" if len(scanned) == 1 else "were"} scanned {said}.'


def of(scan, results):
    """``PREFIX``, ``WAITS``, ``PAUSED`` or ``FAILED`` for a run that looked at no host, '' for any other. No stage sent a scanner to the hosts (the DNS lookup every run starts with looks
    at no host) or queued a page to photograph, none failed, and no address was left out by the do-not-scan list. It is ``WAITS`` when a stage had something due
    and found no scanner for it, ``PAUSED`` when scanning was paused, and ``FAILED`` when every task a scanner got ended without a result. ``results``: what the stages returned."""
    from agentapi.models import SentinelTask
    from cveFeed.models import AgentActivity
    waits = paused = False
    for result in results:
        if not isinstance(result, dict):
            continue
        if result.get('error') or any(result.get(key) for key in _WORK):
            return ''
        skipped = result.get('skipped')
        paused |= isinstance(skipped, str) and 'paused' in skipped.lower()
        waits |= bool(result.get('waiting') or (isinstance(skipped, str) and _WAITED.search(skipped)))
    sent = set(SentinelTask.objects.filter(scan=scan).exclude(kind='dns_resolve').values_list('status', flat=True))
    if sent - {'failed', 'expired'}:
        return ''
    if AgentActivity.objects.filter(created_at__gte=scan.start_scan_date, detail__scan_id=scan.pk, detail__address_excluded=True).exists():
        return ''
    return FAILED if sent else PAUSED if paused else WAITS if waits else PREFIX
