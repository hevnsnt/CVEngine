"""Service ledger: which scanner already ran on which asset, so each runs once per asset, not once per scan.

``fresh`` says which assets a scanner covered within its TTL, ``claim``/``claim_many`` keep two pipelines from scanning the
same asset at the same moment (Redis), and ``record`` stores the outcome. Every function is non-fatal: when the database
or Redis is unavailable the caller simply scans.

Scoping: nmap rows are global (project None, the IP's ports are a public fact); nuclei and bbot rows are per project.
"""
import contextvars
import functools
import hashlib
import logging
import os
import re
import socket
import threading
import uuid
from contextlib import contextmanager
from datetime import timedelta

from django.utils import timezone

logger = logging.getLogger(__name__)



DEFAULT_TTL_HOURS = {'wafw00f': 7 * 24, 'source-scan': 7 * 24, 'nmap-fast': 7 * 24, 'nmap-full': 14 * 24, 'naabu': 7 * 24, 'nuclei': 24,
                     'nuclei-deep-target': 7 * 24, 'nuclei-deep-host': 7 * 24, 'bbot': 7 * 24,
                     'ct-watch': 24, 'ct-watch-failed': 6, 'hygiene': 24, 'bbot-deep': 7 * 24, 'route-auth': 7 * 24, 'retest': 24, 'validate': 24, 'archive-urls': 7 * 24,
                     'wpscan': 7 * 24, 'wpscan-partial': 24, 'wpscan-redirected': 6, 'wpscan-not-scannable': 24, 'wpscan-thorough': 30 * 24, 'wpscan-thorough-partial': 24, 'wp-probe': 24, 'probe': 72, 'service-features': 7 * 24,
                     'testssl': 14 * 24, 'testssl-failed': 3 * 24, 'buckets': 7 * 24, 'buckets-failed': 24, 'vhost': 7 * 24, 'vhost-ip': 3 * 24, 'subapp': 7 * 24,
                     'nuclei-nocheck': 7 * 24, 'nuclei-failed': 24, 'nuclei-auth': 24, 'nuclei-auth-refused': 24, 'route-auth-signed': 24, 'udp-scan': 7 * 24, 'udp-scan-failed': 24, 'udp-scan-noipv6': 24,
                     'openvas': 7 * 24, 'openvas-failed': 3 * 24, 'supplier': 7 * 24, 'supplier-failed': 24,
                     'secrets-scan': 7 * 24, 'secrets-scan-failed': 24, 'secrets-validate': 7 * 24, 'ssh-probe': 7 * 24, 'ssh-probe-failed': 24, 'java-runtime': 7 * 24, 'java-runtime-failed': 24,
                     'version-source': 7 * 24, 'version-source-failed': 24, 'web-identity': 7 * 24, 'web-identity-failed': 24, 'web-static': 7 * 24,
                     'nuclei-netdetect': 7 * 24, 'nuclei-netdetect-failed': 24, 'nuclei-netdetect-nocheck': 7 * 24,  # cveFeed.network_detection
                     # kinds that always ran on the 24 hour default; listed so the check coverage registry (cveFeed.check_coverage) can see them
                     'nuclei-light': 24, 'nuclei-cve': 24, 'rdp-shot': 24, 'node2shell': 24}
CLAIM_TTL = 180  # seconds; refreshed while held, so a crashed worker frees its assets within minutes
CHUNK = 500
KEY_PREFIX = 'cvengine:svc'


def nuclei_tag_service(tags):
    """Service name for a tech-tagged nuclei pass: ``nuclei:<sorted tags>``, hashed when long."""
    joined = ','.join(sorted(set(tags)))
    if len(joined) > 40:
        joined = hashlib.sha1(joined.encode()).hexdigest()[:16]
    return f'nuclei:{joined}'


def failed_service(service):
    """The ledger key under which a target that was only partly checked is remembered, for the same run (``nuclei:<tags>`` becomes ``nuclei-failed:<tags>``): a row
    there that is younger than its TTL (``nuclei-failed``, 24 h) means the target is asked again tomorrow, not at the next scan."""
    base, colon, rest = service.partition(':')
    return f'{base}-failed{colon}{rest}'


def allowlist_release():
    """A short name for which service classes the Sentinel library's service-port allowlist has a template for (``cvengine_scanner.nuclei_allowlist``): it changes
    exactly when a class gains or loses its first template, which is when a port that had no check may have one."""
    try:
        import hashlib
        from cvengine_scanner import nuclei_allowlist
        classes = sorted({k for e in nuclei_allowlist.load_allowlist()['templates'].values() if isinstance(e, dict) for k in (e.get('classes') or ())})
        return hashlib.sha1(','.join(classes).encode()).hexdigest()[:8]
    except Exception:  # noqa: BLE001 - a library without the list: one fixed name, so the 7 day window alone decides
        return '00000000'


def nocheck_service(service, release=None):
    """The ledger key under which a target that no check exists for is remembered (``nuclei:<tags>`` becomes ``nuclei-nocheck:<release>:<tags>``): a port of a
    service no template speaks to (postgres) is not failed and not covered, and is not asked again before the row's TTL (``nuclei-nocheck``, 7 days) is over or
    the allowlist's classes change (``allowlist_release``: a check may exist now). ``release`` defaults to the library in use."""
    base, _colon, rest = service.partition(':')
    return f'{base}-nocheck:{release or allowlist_release()}' + (f':{rest}' if rest else '')


def ttl(service):
    """Seconds a finished run of ``service`` stays fresh. Override with CVENGINE_TTL_<SERVICE> in hours."""
    base = service.split(':')[0]
    name = 'CVENGINE_TTL_' + base.upper().replace('-', '_')
    try:
        hours = float(os.environ.get(name, ''))
    except ValueError:
        hours = DEFAULT_TTL_HOURS.get(base, 24)
    return int(hours * 3600)


def ttl_label(service):
    """The TTL as people say it: ``24h``, ``7 days``."""
    hours = ttl(service) / 3600
    return f'{round(hours / 24)} days' if hours >= 48 else f'{round(hours)}h'


def _norm(asset):
    return str(asset).strip().lower()[:255]


def _pk(obj):
    return getattr(obj, 'pk', obj)


def _chunks(items, size=CHUNK):
    items = list(items)
    for i in range(0, len(items), size):
        yield items[i:i + size]


# --- a host that changed: read again, and never recorded as read before it was -------------------------------------------------------------------

DUE = 'due'  # ServiceRun.status: the run ``finished_at`` tells of was before the host changed (or before a person asked): not fresh, so read again as soon as it can be
# what a re-test of a changed host reads again (``discovery._run_stages``), by service name; ``READ_AGAIN_PREFIXES`` for the names that carry more
READ_AGAIN = ('rdp-shot', 'wafw00f', 'route-auth', 'route-auth-signed', 'secrets-scan', 'ssh-probe', 'ssh-probe-failed', 'probe', 'service-features',
              'wp-probe', 'wpscan', 'wpscan-partial', 'wpscan-redirected', 'wpscan-not-scannable', 'java-runtime', 'java-runtime-failed',
              'version-source', 'version-source-failed', 'web-identity', 'web-identity-failed', 'web-static', 'secrets-scan-failed', 'node2shell')
READ_AGAIN_PREFIXES = ('nuclei-netdetect', 'nuclei-cve:')
# Every other service the ledger holds, with the reason a re-test of a changed host leaves its row alone. A service in neither list fails
# tests.test_changed_host_services: a read that is forgotten here is one a changed host goes without until its window is over, seven days for most.
_OWN_SWEEP = 'a background sweep of its own reads it by its own window; no re-test runs it, so there is no try that a missing scanner could lose'
_BY_NAME = 'about the name, the target or the organization, not about what runs on the host'
NOT_READ_AGAIN = {
    'nmap-fast': "a re-test runs the port stage by its window; a person's Rescan reads it again (RESCANNED)", 'naabu': 'as nmap-fast', 'nmap-full': _OWN_SWEEP,
    'nuclei': "the tag passes run by a window of one day; a person's Rescan runs them again (RESCANNED_PREFIXES)",
    'nuclei-failed': 'as nuclei', 'nuclei-nocheck': 'as nuclei', 'nuclei-light': 'as nuclei', 'nuclei-auth': 'as nuclei', 'nuclei-auth-refused': 'as nuclei',
    'nuclei-deep-target': _OWN_SWEEP, 'nuclei-deep-host': _OWN_SWEEP, 'testssl': _OWN_SWEEP, 'testssl-failed': _OWN_SWEEP,
    'udp-scan': _OWN_SWEEP, 'udp-scan-failed': _OWN_SWEEP, 'udp-scan-noipv6': _OWN_SWEEP, 'openvas': _OWN_SWEEP, 'openvas-failed': _OWN_SWEEP,
    'wpscan-thorough': _OWN_SWEEP, 'wpscan-thorough-partial': _OWN_SWEEP, 'vhost': _OWN_SWEEP, 'vhost-ip': _OWN_SWEEP, 'subapp': _OWN_SWEEP,
    'source-scan': 'about a source repository, not about a host', 'supplier': 'about a supplier, not about a host', 'supplier-failed': 'as supplier',
    'bbot': _BY_NAME, 'bbot-deep': _BY_NAME, 'ct-watch': _BY_NAME, 'ct-watch-failed': _BY_NAME, 'archive-urls': _BY_NAME,
    'buckets': _BY_NAME, 'buckets-failed': _BY_NAME,
    'looked': 'the last good run of another service (``LOOKED``): what it saw and did not see stays true when a later try fails or is still due',
    'hygiene': 'recorded for a whole target; the hygiene checks of one host do not ask the ledger',
    'retest': 'the re-test itself: its row keeps one change from being tested twice',
    'validate': 'a validation is keyed by the evidence of its finding, so changed evidence is another row',
    'secrets-validate': 'whether a stored credential still works, asked by its own window; the read of the host itself is secrets-scan',
}
# The services whose run names the products of a host. Their own row keeps the last state only: a try that failed, or a host that is due again, takes the place of the
# run before it. What that run did not see is still gone, so its last good run is kept beside it, under ``looked:<service>`` (``late_facts``).
NAMES_PRODUCTS = ('nuclei-light', 'wafw00f', 'wpscan', 'route-auth', 'bbot')
LOOKED = 'looked:'
GUARDED = ('wafw00f', 'probe', 'wpscan', 'wpscan-partial', 'wpscan-redirected', 'wpscan-not-scannable', 'node2shell', 'nuclei-netdetect')  # of those, the ones
# the once-a-day guard may answer from an earlier run (a CVE check's own window is a day already)
# and what a person's own Rescan does besides (``everything``)
RESCANNED = (*READ_AGAIN, 'nmap-fast', 'naabu')
RESCANNED_PREFIXES = ('nuclei-netdetect', 'nuclei-cve:', 'nuclei-light', 'nuclei:', 'nuclei-failed', 'nuclei-nocheck', 'nuclei-auth')
# services no guard in front of the Sentinels holds back: a run that only finishes what waited for a scanner leaves a failed try of the last day alone
TRIED = ('rdp-shot', 'route-auth', 'route-auth-signed', 'secrets-scan', 'probe', 'service-features', 'wp-probe')

_answers = contextvars.ContextVar('cvengine_ledger_answers', default=None)  # what the stage in this context was answered from an earlier run (``_Answers``)
_only_due = contextvars.ContextVar('cvengine_ledger_only_due', default=False)


class _Answers:
    def __init__(self, forced, scan=None):
        self.forced, self.names, self.read_at = forced, set(), None  # ``read_at``: when the oldest of those runs finished
        self._scan, self._began = scan, timezone.now()

    @property
    def began(self):
        """When the scan of the stage started. Not when this call did: a stage that waited on Sentinels runs again from its start (``agentapi.stage_runs``), and what
        it was sent for itself in the first round is no earlier run."""
        if self._scan is not None:
            from startScan.models import ScanHistory
            scan, self._scan = self._scan, None
            at = ScanHistory.objects.filter(pk=_pk(scan)).values_list('start_scan_date', flat=True).first()
            self._began = min(self._began, at) if at else self._began
        return self._began

    def holds(self, asset):
        """Whether the ledger asset (``host``, ``host:port``, ``host|probe|address:port``, ``url@sign-in``) is one an earlier run answered."""
        return asset in self.names or asset.rsplit('@', 1)[0] in self.names or any(part in self.names for part in asset.split('|')[1:])


def reads(func):
    """Decorator of a stage that asks the once-a-day guard for work and records it here. What the guard answers from a run of the last 24 hours is noted
    (``answered_earlier``), and ``record`` then does not call it a new read when the host changed since: in a run with ``force`` (a re-test of a
    changed host), and in any later run while the row still says ``DUE``. The host stays due and is read once the 24 hours are over."""
    @functools.wraps(func)
    def inner(*args, **kwargs):
        token = _answers.set(_Answers(bool(kwargs.get('force')), args[0] if args else kwargs.get('scan_id') or kwargs.get('scan')))
        try:
            return func(*args, **kwargs)
        finally:
            _answers.reset(token)
    return inner


def answered_earlier(names, finished_at=None):
    """The guard answered ``names`` (ledger assets, or the part of one that names the target) from a run of the last 24 hours (``once_a_day.stored``). A run made
    since the scan of this stage started (two names on one address) is not an earlier one."""
    context = _answers.get()
    if context is not None and not (finished_at and finished_at >= context.began):
        context.names.update(_norm(n) for n in names if n)
        context.read_at = min(filter(None, (context.read_at, finished_at)), default=None)


@contextmanager
def answers():
    """Yields what the guard answers from an earlier run inside the block (``read_at`` is None when every answer is from now)."""
    context = _Answers(False)
    token = _answers.set(context)
    try:
        yield context
    finally:
        _answers.reset(token)


@contextmanager
def only_due(on=True):
    """The run inside only does what is still due: a failed try of the last 24 hours of a ``TRIED`` service is not repeated."""
    token = _only_due.set(bool(on))
    try:
        yield
    finally:
        _only_due.reset(token)


def only_due_now():
    return _only_due.get()


def reopen(scan, since, everything=False):
    """The hosts of ``scan`` changed (or a person asked for them, ``everything``): what was read of them before ``since`` is ``DUE`` again. Written before the
    stages run, so a stage that has to wait for a scanner, is stopped or fails leaves its hosts due, and the next try does only what is left. Returns the
    number of rows; never raises."""
    from django.db.models import Q
    from cveFeed.models import ServiceRun
    from startScan.models import Subdomain
    try:
        names = set()
        for name, address in Subdomain.objects.filter(scan_history=scan).values_list('name', 'ip_addresses__address'):
            names.update(_norm(n) for n in (name, address) if n)
        which = Q(service__in=RESCANNED if everything else READ_AGAIN)
        for prefix in RESCANNED_PREFIXES if everything else READ_AGAIN_PREFIXES:
            which |= Q(service__startswith=prefix)
        rows = ServiceRun.objects.filter(which, project_id=scan.domain.project_id, finished_at__lt=since)
        changed = 0
        for part in _chunks(sorted(names), 200):
            mine = rows.filter(asset__regex=r'^(https?://)?\[?(' + '|'.join(re.escape(n) for n in part) + r')\]?([:/|@?#]|$)')
            changed += mine.filter(status='done').update(status=DUE)
            mine.filter(status='failed', service__in=TRIED).delete()  # a try from before the change says nothing about the host now (``only_due``)
        return changed
    except Exception:  # noqa: BLE001 - the run itself ignores the ledger; only a wait for a scanner would find the old row
        logger.exception('ledger: could not reopen the hosts of scan %s', _pk(scan))
        return 0


def still_due(service, assets, project=None):
    """The subset of ``assets`` that is ``DUE``: read before, and the host changed since."""
    from cveFeed.models import ServiceRun
    found = set()
    for part in _chunks({_norm(a) for a in assets}):
        found.update(ServiceRun.objects.filter(service=service, project_id=_pk(project), asset__in=part, status=DUE).values_list('asset', flat=True))
    return found


def _not_read(service, names, project):
    """Those of ``names`` an earlier run answered although the host changed after it (see ``reads``)."""
    context = _answers.get()
    if context is None or not context.names:
        return set()
    earlier = {n for n in names if context.holds(n)}
    return earlier if context.forced or not earlier else still_due(service, earlier, project)


def fresh(service, assets, project=None):
    """The subset of ``assets`` with a ``done`` run of ``service`` newer than its TTL, in the same project (global rows
    use project None)."""
    from django.db.models import Q
    from cveFeed.models import ServiceRun
    wanted = {_norm(a) for a in assets}
    found = set()
    now = timezone.now()
    covered = Q(status='done', finished_at__gte=now - timedelta(seconds=ttl(service)))
    if _only_due.get() and service in TRIED:
        covered |= Q(status='failed', finished_at__gte=now - timedelta(hours=24))
    try:
        for part in _chunks(wanted):
            found.update(ServiceRun.objects.filter(covered, service=service, project_id=_pk(project), asset__in=part).values_list('asset', flat=True))
    except Exception:  # noqa: BLE001 - a ledger failure means "scan it again"
        logger.exception('ledger: could not read %s', service)
        return set()
    return found


def last_run(service, assets, project=None):
    """``{asset: when its latest run of ``service`` finished}`` (any status) for the assets that have one: to run the never-run and the
    longest-waiting first when a cap cuts the list."""
    from cveFeed.models import ServiceRun
    found = {}
    try:
        for part in _chunks({_norm(a) for a in assets}):
            found.update(ServiceRun.objects.filter(service=service, project_id=_pk(project), asset__in=part).values_list('asset', 'finished_at'))
    except Exception:  # noqa: BLE001 - a ledger failure means "no history": every asset reads as never run
        logger.exception('ledger: could not read %s', service)
    return found


def record(service, assets, project=None, scan=None, status='done', at=None):
    """Upsert one row per asset with the outcome of this run, finished now or ``at``. An asset the once-a-day guard answered with a run from before its host changed was not read:
    its row says ``DUE`` and keeps the time of that run (``reads``). Returns those assets."""
    from cveFeed.models import ServiceRun
    names = {_norm(a) for a in assets}
    now, not_read = at or timezone.now(), set()
    try:
        if status == 'done':
            not_read = _not_read(service, names, project)
            names -= not_read
        for part in _chunks(not_read):
            rows = ServiceRun.objects.filter(service=service, project_id=_pk(project), asset__in=part)
            known = set(rows.values_list('asset', flat=True))
            read_at = _answers.get().read_at or now  # no row of its own yet: the time of the run that answered
            ServiceRun.objects.bulk_create([ServiceRun(service=service, asset=a, project_id=_pk(project), scan_id=_pk(scan), status=DUE, finished_at=read_at)
                                            for a in part if a not in known], ignore_conflicts=True)
            rows.filter(asset__in=known).update(scan_id=_pk(scan), status=DUE)
        _write(service, names, project, scan, status, now)
        if status == 'done' and service in NAMES_PRODUCTS:
            _write(LOOKED + service, names, project, scan, status, now)
    except Exception:  # noqa: BLE001
        logger.exception('ledger: could not record %s', service)
    return not_read


def looked(service, assets, project, scan, at):
    """A good run of ``service`` (``NAMES_PRODUCTS``) whose result was filed long after it read ``assets`` at ``at``: what it did not see is gone. The service's own row
    stays as it is, and a later good run is not replaced. Never raises."""
    from cveFeed.models import ServiceRun
    names = {_norm(a) for a in assets}
    try:
        for part in _chunks(names):
            names -= set(ServiceRun.objects.filter(service=LOOKED + service, project_id=_pk(project), asset__in=part, finished_at__gt=at).values_list('asset', flat=True))
        _write(LOOKED + service, names, project, scan, 'done', at)
    except Exception:  # noqa: BLE001 - the product stays until the next run
        logger.exception('ledger: could not note the good run of %s', service)


def _write(service, names, project, scan, status, now):
    """One row per asset of ``names``."""
    from cveFeed.models import ServiceRun
    for part in _chunks(names):
        mine = ServiceRun.objects.filter(service=service, project_id=_pk(project), asset__in=part)
        existing = set(mine.values_list('asset', flat=True))
        ServiceRun.objects.bulk_create([ServiceRun(service=service, asset=a, project_id=_pk(project), scan_id=_pk(scan), status=status, finished_at=now)
                                        for a in part if a not in existing], ignore_conflicts=True)
        mine.update(scan_id=_pk(scan), status=status, finished_at=now)


def stale_first(service, domains):
    """The ``(domain_id, name, project_id)`` rows of ``domains`` with no fresh ``done`` run of ``service``, never-run first,
    then oldest run first. A ledger failure means "everything is due"."""
    from cveFeed.models import ServiceRun
    rows = list(domains)
    cutoff = timezone.now() - timedelta(seconds=ttl(service))
    last = {}
    try:
        by_project = {}
        for row in rows:
            by_project.setdefault(row[2], set()).add(_norm(row[1]))
        for project_id, names in by_project.items():
            for part in _chunks(names):
                for asset, finished, status in ServiceRun.objects.filter(
                        service=service, project_id=project_id, asset__in=part).values_list('asset', 'finished_at', 'status'):
                    last[(project_id, asset)] = finished if status == 'done' else None
    except Exception:  # noqa: BLE001
        logger.exception('ledger: could not read %s', service)
        return rows
    epoch = timezone.now() - timedelta(days=36500)
    due = [r for r in rows if not (last.get((r[2], _norm(r[1]))) or epoch) >= cutoff]
    return sorted(due, key=lambda r: last.get((r[2], _norm(r[1]))) or epoch)


def sweep_claim(name, seconds):
    """Take the right to run the ``name`` sweep for the next ``seconds``. False when another sweep holds it. The key is
    left to expire, not released, so a sweep that is still working through what it queued is never doubled."""
    from cvengine import resources
    client = getattr(resources.get_store(), 'r', None)
    if client is None:
        return True
    try:
        return bool(client.set(f'cvengine:sweep:{name}', _owner(), nx=True, ex=max(60, int(seconds))))
    except Exception:  # noqa: BLE001
        return True


def sweep_claim_renew(name, seconds):
    """Take the ``name`` sweep's claim for the next ``seconds`` whoever held it (a run that must not wait for it). Never raises."""
    from cvengine import resources
    client = getattr(resources.get_store(), 'r', None)
    if client is None:
        return
    try:
        client.set(f'cvengine:sweep:{name}', _owner(), ex=max(60, int(seconds)))
    except Exception:  # noqa: BLE001
        pass


def _key(service, asset):
    return f'{KEY_PREFIX}:{service}:{_norm(asset)}'


def _owner():
    return f'{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}'


@contextmanager
def claim(service, asset):
    """Hold the right to run ``service`` on ``asset``. Yields True when this caller won it (or Redis is unavailable), False
    when another pipeline is running it right now."""
    from cvengine import resources
    from agentapi import stage_runs
    run = stage_runs.current()  # inside a StageRun the claim belongs to the run: held while it waits, taken back by its next pass
    owner = run.claim_owner(service) if run is not None else _owner()
    with resources.redis_claim(_key(service, asset), owner, CLAIM_TTL, adopt=run is not None, hold=run is not None) as holder:
        yield holder is True


@contextmanager
def claim_many(service, assets):
    """Claim every asset it can. Yields the list this caller won, and releases them on exit. One thread keeps them all alive."""
    from cvengine import resources
    assets = sorted({_norm(a) for a in assets})
    client = getattr(resources.get_store(), 'r', None)
    if client is None:
        yield assets
        return
    from agentapi import stage_runs
    run = stage_runs.current()
    # Inside a StageRun (agentapi.stage_runs) the claims belong to the run, not to this worker: they are held while the run waits for its
    # Sentinels and taken back by the pass that continues it, so another scan cannot start the same work in between.
    owner = run.claim_owner(service) if run is not None else _owner()
    won = []
    try:
        for part in _chunks(assets):  # one round trip per chunk: a stage can claim tens of thousands of assets
            pipe = client.pipeline(transaction=False)
            for a in part:
                pipe.set(_key(service, a), owner, nx=True, ex=CLAIM_TTL)
                if run is not None:  # a run takes back what it already holds (its earlier pass's claim)
                    pipe.get(_key(service, a))
            got = iter(pipe.execute())
            for a in part:
                taken = next(got)
                holder = next(got) if run is not None else None
                if taken or (run is not None and holder == owner):
                    won.append(a)
    except Exception:  # noqa: BLE001 - never block scanning because the claim is unavailable
        logger.exception('ledger: Redis claim failed for %s', service)
        yield assets  # unknown state: scan everything; any keys already set expire on their own
        return
    stop = threading.Event()

    def keep_alive():
        while not stop.wait(CLAIM_TTL / 6):
            try:
                held = list(won)
                results = resources.claim_refresh_many(client, [(_key(service, a), owner) for a in held], CLAIM_TTL)
                for a, result in zip(held, results):
                    if result == 'lost':
                        logger.warning('ledger: the %s claim on %s was taken over by another job', service, a)
                        won.remove(a)  # not ours any more: neither refreshed nor deleted on exit
            except Exception:  # noqa: BLE001
                pass
    if won:
        threading.Thread(target=keep_alive, name='ledger-claim', daemon=True).start()
    suspending = False
    try:
        yield won
    except stage_runs.Suspend:
        suspending = True
        raise
    finally:
        stop.set()
        try:
            pairs = [(_key(service, a), owner) for a in won]
            if suspending:  # the run waits: the claims outlive this pass, kept alive by the run's drive
                resources.claim_refresh_many(client, pairs, stage_runs.HOLD_SECONDS)
                for key, holder in pairs:
                    run.hold_claim(key, holder)
            else:
                resources.claim_release_many(client, pairs)
        except Exception:  # noqa: BLE001
            pass
