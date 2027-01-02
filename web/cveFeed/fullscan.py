"""Background full port scan: an always-on, slow sweep of all 65,535 TCP ports of ONE in-scope IP at a time.

A celery-beat task (``background_full_scan``) fires every few minutes. Each firing takes a Redis claim (one sweep across all
workers), picks the IP most worth sweeping next (never swept first, then the oldest sweep; among equally stale ones the IP with
the most open ports), sweeps it on a scanner (it waits behind everything else, so discovery is never
starved), and writes the open ports into the same per-IP inventory the pipeline fills. A port open now that was not open before is
new surface: it is fingerprinted, and the hosts on that IP go through the re-test pipeline (see ``investigate``). The pipeline's own
fingerprint pass stays the top 1000 plus EXTRA_PORTS; this task is the only ``-p-`` sweep.

A failed or timed-out sweep records its attempt in ``full_scan_started_at`` but does not advance
``full_scanned_at``: only successful coverage is fresh. The in-flight lease delays retries of a stuck host, and an IP whose
sweeps keep failing backs off (``full_scan_retry_at``: a day after the first failure, doubling, at most 7 days) and goes
behind the clean never-swept IPs, so a few dead addresses cannot hold the one sweep slot. Waiting too long for memory or a
pause is not the address's failure and does not count.

Before picking a target, each firing also defers entirely, instance-wide, while any project (not bounty-blocked) still has a
host missing core first-pass coverage (see ``cveFeed.coverage_topup.backlog_exists``): a full 65,535-port sweep of one address
is never worth more than a first pass over every host. The next firing checks again.
"""
import logging
import os

from django.utils import timezone

logger = logging.getLogger(__name__)

CLAIM_KEY = 'cvengine:fullscan'
CLAIM_TTL = 3 * 3600  # must exceed the memory wait (WAIT_SECONDS) so the single-sweep claim never lapses mid-sweep; a crashed worker's claim still expires
WAIT_SECONDS = 2 * 3600  # the longest a sweep waits for memory before it gives up (and still advances the rotation)
IN_FLIGHT_SECONDS = WAIT_SECONDS + 3600  # a sweep whose start is more recent than this, and not yet finished, is still running:
# never pick that IP again (this, not the global claim, is what stops the same host being swept twice if the claim lapses)
MAX_CANDIDATES = 500  # IPs looked at per pick: the scope checks resolve names, so they are bounded
MAX_NAMES_CHECKED = 5  # hostnames of one IP resolved to see that none points somewhere a scanner must not touch
FAILURE_BACKOFF_HOURS = 24  # after the first failed sweep; doubles per further failure
MAX_BACKOFF_HOURS = 7 * 24
DEFAULT_INVESTIGATE_MAX = 50
# the default intensity 7, as the pipeline's fingerprint pass (cvengine_scanner.flags): 5 left out the rarer probes that name a less
# common service. A port named by an early probe costs the same; one that cannot be named is sent 48 probes instead of 27 (rarity 7 or less)
FINGERPRINT_FLAGS = ['-sV', '--version-intensity', '7', '-Pn', '-T4']
OPEN = ('', 'open')


def _truthy(value):
    return str(value).strip().lower() not in ('0', 'false', 'no', 'off')


def enabled():
    """CVENGINE_FULLSCAN: on unless it is 0/false/no/off."""
    return _truthy(os.environ.get('CVENGINE_FULLSCAN', '1'))


def _int_env(name, default, low=1, high=1000):
    try:
        return min(high, max(low, int(os.environ.get(name, default))))
    except ValueError:
        return default


def batch_size():
    return _int_env('CVENGINE_FULLSCAN_BATCH', 1, 1, 20)


def investigate_max():
    return _int_env('CVENGINE_FULLSCAN_INVESTIGATE_MAX', DEFAULT_INVESTIGATE_MAX, 1, 1000)


# ----------------------------------------------------------------------------- selection

def active_attached(ip):
    """Stored host rows on this IP that are still in active project scope: not archived, and not under a target set to manual only ("just
    add them, do not scan yet"), whose addresses no automatic sweep (the full port sweep, the UDP sweep) is ever aimed at."""
    from django.db.models import Exists, OuterRef
    from cveFeed.models import HostState
    from startScan.models import Subdomain
    from targetApp.models import Domain, in_target_scope_q
    archived = HostState.objects.filter(project_id=OuterRef('target_domain__project_id'), host=OuterRef('name'),
                                        archived_at__isnull=False)
    return (Subdomain.objects.filter(ip_addresses=ip, target_domain__project__isnull=False).filter(~Exists(archived))
            .filter(in_target_scope_q())  # a name kept under a target that is now exactly one host does not hold its address in scope
            .exclude(target_domain__discovery_mode=Domain.DISCOVERY_MANUAL))

def candidates():
    """In-scope IpAddress rows, in sweep order: ``full_scanned_at`` oldest first with never-swept first, then the fewest failed
    sweeps, then the most open ports, then id; an IP swept inside its window (``ledger`` kind ``nmap-full``) is not due, and one backing off after failures is left out until its retry time. In scope
    means attached to a Subdomain of a target that belongs to a project, and not a CDN address."""
    from datetime import timedelta

    from django.db.models import Count, Exists, F, OuterRef, Q
    from startScan.models import IpAddress
    from cveFeed import ledger
    from cveFeed.conductor import bounty_blocked_projects
    covered = timezone.now() - timedelta(seconds=max(24 * 3600, ledger.ttl('nmap-full')))  # swept inside its window (14 days, never less than one): not due
    attached = active_attached(OuterRef('pk')).exclude(target_domain__project_id__in=bounty_blocked_projects())  # a bug bounty project that has not confirmed automated testing is never swept
    # a sweep is in flight when it started after its last finish (or was never finished) and that start is recent
    in_flight = (Q(full_scan_started_at__isnull=False) & Q(full_scan_started_at__gte=timezone.now() - timedelta(seconds=IN_FLIGHT_SECONDS))
                 & (Q(full_scanned_at__isnull=True) | Q(full_scanned_at__lt=F('full_scan_started_at'))))
    return (IpAddress.objects.filter(Exists(attached), is_cdn=False, address__isnull=False).exclude(in_flight)
            .exclude(full_scan_retry_at__gt=timezone.now()).exclude(full_scanned_at__gt=covered)
            .annotate(open_count=Count('ports', filter=Q(ports__state__in=OPEN), distinct=True))
            .order_by(F('full_scanned_at').asc(nulls_first=True), 'full_scan_failures', '-open_count', 'id'))


def in_scope(ip, *, strict=False):
    """Whether a scanner may be pointed at ``ip``: a scannable address (private ones only with CVENGINE_ALLOW_PRIVATE_TARGETS), and
    at least one of the in-scope names on it that does not resolve anywhere blocked."""
    from targetApp import target_types
    address = (ip.address or '').strip()
    if not address or ip.is_cdn:
        return False
    rows = None
    if not target_types.is_scannable_ip(address):  # an internal address passes only as the tailnet device of one of the projects it belongs to
        rows = list(active_attached(ip).values_list('name', 'target_domain__project_id').distinct()[:MAX_NAMES_CHECKED])
        if not any(target_types.is_scannable_ip(address, project=project) for _name, project in rows):
            return False
    from cveFeed import hosting
    shared = hosting.shared_by_address([address])
    if shared:  # a shared platform's edge (Netlify, Vercel, a CDN): other customers answer here. Flag it so the queue skips it for good.
        hosting.mark_shared(shared)
        return False
    from cveFeed.exclusions import excluded_names
    from cveFeed.archive_rediscovery import archived_names
    if rows is None:
        rows = list(active_attached(ip).values_list('name', 'target_domain__project_id').distinct()[:MAX_NAMES_CHECKED])
    banned = {}  # project id -> the names its organization excluded for good: such a name does not make the address in scope
    for _name, project in rows:
        if project not in banned:
            if strict:
                # Admission is an authorization boundary: a failed lookup must prevent process creation.
                banned[project] = excluded_names(project, strict=True)
            else:
                banned[project] = excluded_names(project)
            banned[project] = banned[project] | archived_names(project)
    from cveFeed.bounty_gate import Gate
    gate = Gate()  # the project's bug bounty confirmation, and the program's scope for each name on the address
    names = [(name, project) for name, project in rows if name.lower().rstrip('.') not in banned[project] and gate.allows(project, name)]
    def blocked(name, project):  # an address is judged as that address (its project may authorise a tailnet device); a name by the Sentinel that sweeps it
        return target_types.blocked_address(name, project=project)
    return any(not blocked(name, project) for name, project in names)


def pick():
    """The next IpAddress to sweep, or None when nothing in scope is left to look at."""
    for ip in candidates()[:MAX_CANDIDATES]:
        try:
            if in_scope(ip):
                return ip
        except Exception:  # noqa: BLE001 - one odd row must not stop the rotation
            logger.warning('full scan: could not check %s', ip.address, exc_info=True)
    return None


# ----------------------------------------------------------------------------- the sweep

def _open_tcp(host):
    return sorted({r['number'] for r in host.get('ports', []) if r.get('number') and r.get('state', 'open') in OPEN
                   and r.get('protocol', 'tcp') in ('', 'tcp')})


def _project_of(ip):
    return active_attached(ip).values_list(
        'target_domain__project_id', flat=True).first()


def _claim_ip(ip):
    """Atomically mark this IP's sweep as started, so no other firing (even across workers or after the global claim lapses) sweeps
    it at the same time. Returns True when this caller won the claim. A stale in-flight mark (older than IN_FLIGHT_SECONDS, a crashed
    sweep) can be taken over."""
    from datetime import timedelta

    from django.db.models import F, Q
    from startScan.models import IpAddress
    now = timezone.now()
    stale = now - timedelta(seconds=IN_FLIGHT_SECONDS)
    free = (Q(full_scan_started_at__isnull=True) | Q(full_scan_started_at__lt=stale)
            | (Q(full_scanned_at__isnull=False) & Q(full_scanned_at__gte=F('full_scan_started_at'))))
    return IpAddress.objects.filter(pk=ip.pk).filter(free).update(full_scan_started_at=now) == 1


def sweep_ip(ip, pipeline=None):
    """Sweep every TCP port of one IpAddress on a scanner and record it. Returns the result dict (``ok`` False with an ``error`` on a failed
    or timed-out sweep; ``full_scanned_at`` advances only on success). ``pipeline(domain_id, names)`` runs the re-test of the hosts on this IP.
    Nothing runs on this server: with no scanner able to take the sweep it waits and the address is swept later."""
    from agentapi import sentinel_dispatch
    from cveFeed import activity, port_ask, port_inventory, port_stage
    from cvengine.resources import ScannerUnavailable
    address = ip.address
    project = _project_of(ip)
    before = set(port_stage.known_open_ports([address], ip.org_id).get(address, []))
    running = activity.log('run_check', f'Background full port scan of {address} (all 65,535 TCP ports; this can take a while)',
                           project=project, status='running')
    try:
        hosts = _sentinel_sweep(ip, project)
        port_inventory.persist_inventory(hosts, org_id=ip.org_id)
    except ScannerUnavailable as exc:  # no scanner could take it: not the address's failure, it is swept later
        activity.settle(running, 'done', message=f'Background full port scan of {address} is waiting: no scanner could take this work ({exc.kind})')
        return {'ip': address, 'ok': False, 'error': 'ScannerUnavailable'}
    except Exception as exc:  # noqa: BLE001 - failure remains visible and retryable after the in-flight lease or the backoff
        from cvengine.resources import MemoryBusy, ScanAborted
        logger.warning('background full scan of %s failed', address, exc_info=True)
        retry = None if isinstance(exc, (MemoryBusy, ScanAborted)) else _back_off(ip)
        activity.settle(running, 'failed', message=activity.diagnostic(f'Background full port scan of {address}',
                                                                       f'{type(exc).__name__}: {exc}', type(exc).__name__)
                        + (f'; next try after {retry:%Y-%m-%d %H:%M} UTC' if retry else ''))
        return {'ip': address, 'ok': False, 'error': type(exc).__name__}
    found, timedout, flooded = set(), False, 0
    for host in hosts:
        if host.get('ip') == address:
            found.update(_open_tcp(host))
            timedout = timedout or bool(host.get('timedout'))
            if host.get('port_list_truncated'):
                flooded = max(flooded, int(host.get('open_ports_seen') or 0))
    if timedout:  # --host-timeout cut the sweep short: the ports above are a partial answer, not a clean sweep of 65,535
        retry = _back_off(ip)
        activity.settle(running, 'failed', message=f'Background full port scan of {address}: the scanner gave up on the host at its time limit '
                        f'({len(found)} open port(s) so far); next try after {retry:%Y-%m-%d %H:%M} UTC')
        return {'ip': address, 'ok': False, 'error': 'HostTimeout'}
    _advance(ip, len(found))
    new = sorted(found - before)
    gone = sorted(before - found)
    if flooded:  # a tarpit or a filtering device: a result (the list is cut and one info note stands for it), never a failure, and nothing to investigate
        activity.settle(running, 'done', message=(
            f'Background full port scan of {address}: {sentinel_dispatch.TARPIT_NOTE}; '
            f'{flooded} open ports seen, the first {len(found)} kept'), open_ports=len(found), port_list_truncated=True)
        return {'ip': address, 'ok': True, 'open': len(found), 'new': [], 'closed': [], 'port_list_truncated': True, 'open_ports_seen': flooded}
    activity.settle(running, 'done', message=(
        f'Background full port scan of {address}: {len(found)} open port(s)'
        + (f', {len(new)} new ({", ".join(map(str, new[:10]))})' if new else '')
        + (f', {len(gone)} closed' if gone else '')), open_ports=len(found), new_ports=len(new))
    result = {'ip': address, 'ok': True, 'open': len(found), 'new': new, 'closed': gone}
    if new:
        try:
            result['investigation'] = investigate(ip, new, project, pipeline=pipeline)
        except Exception:  # noqa: BLE001 - never lets the investigation undo the sweep or stop the rotation
            logger.exception('background full scan: investigating %s failed', address)
            result['investigation'] = {'error': 'investigation failed'}
    # known ports no service probe ever asked: "known" says nothing about what runs there. What was just investigated is not asked twice
    port_ask.after_sweep(ip, project, found - set((result.get('investigation') or {}).get('ports') or ()))
    return result


def _back_off(ip):
    """Count a failed sweep of ``ip`` and set when it may be picked again. Returns that time."""
    from datetime import timedelta

    from django.db.models import F
    from startScan.models import IpAddress
    failures = (IpAddress.objects.filter(pk=ip.pk).values_list('full_scan_failures', flat=True).first() or 0) + 1
    retry = timezone.now() + timedelta(hours=min(MAX_BACKOFF_HOURS, FAILURE_BACKOFF_HOURS * 2 ** min(failures - 1, 10)))
    IpAddress.objects.filter(pk=ip.pk).update(full_scan_failures=F('full_scan_failures') + 1, full_scan_retry_at=retry)
    return retry


def _advance(ip, ports):
    from startScan.models import IpAddress
    fields = {'full_scanned_at': timezone.now(), 'full_scan_failures': 0, 'full_scan_retry_at': None}
    if ports is not None:
        fields['full_scan_ports'] = ports
    IpAddress.objects.filter(pk=ip.pk).update(**fields)


def _sentinel_sweep(ip, project_id):
    """The host records of a sweep of ``ip`` on a scanner (``sentinel_dispatch.try_nmap_full``). The address's scope is read again first."""
    from agentapi import sentinel_dispatch
    _require_current_scope([ip.address], ip.org_id)
    return sentinel_dispatch.try_nmap_full(sentinel_dispatch._project_of(project_id), ip.address)


def _sentinel_fingerprint(ip, project_id, ports):
    """The host records of the -sV pass on ``ports`` of ``ip`` on a scanner (``nmap_verify`` at the intensity of ``FINGERPRINT_FLAGS``)."""
    from agentapi import sentinel_dispatch
    _require_current_scope([ip.address], ip.org_id)
    target = sentinel_dispatch.nmap_verify_target(ip.address, ports, intensity=int(FINGERPRINT_FLAGS[FINGERPRINT_FLAGS.index('--version-intensity') + 1]),
                                                  host_timeout=240)  # port_ask.BATCH ports that all hold the line take about 165 seconds, the default is 90
    return sentinel_dispatch.try_nmap_verify(sentinel_dispatch._project_of(project_id), target)


def _require_current_scope(targets, org_id=None):
    """Re-read inventory and exclusions after a resource wait; never use the IP instance captured by pick(). ``org_id`` is the
    organization of the row being swept: the same address in another organization is a different row."""
    from startScan.models import IpAddress
    for address in targets:
        ip = IpAddress.objects.filter(address=address, org_id=org_id).first()
        if ip is None or not in_scope(ip, strict=True):
            raise ValueError('background scan target is no longer in scope')


# ----------------------------------------------------------------------------- new ports

def investigate(ip, new_ports, project, pipeline=None):
    """Look into ports that were not open on ``ip`` before this sweep, bounded by CVENGINE_FULLSCAN_INVESTIGATE_MAX ports:

    1. ``-sV`` on just those ports, on a scanner (``persist_inventory`` stores it as for every fingerprint pass), so product, version, CPE and
       distro land on the port rows.
    2. The hosts on this IP go through the re-test host pipeline (cveFeed.retest, ``run_host_pipeline(retest=True)``), once per
       target. It is the one path that already runs the database exposure check, the light and targeted nuclei passes, CVE
       correlation, triage and validation, and the asset change diff (which writes one ``port_opened`` AssetChange per new port per
       host and feeds the score, exactly like a port the pipeline found). Its ScanHistory is tagged ``host_pipeline`` + ``retest``,
       so findings have a scan to hang on, the per-scan dedupe works, and none of it passes for a full discovery. The re-test ledger
       (one per host per 24 hours) keeps a host that was just tested from being tested again.
    ``pipeline(domain_id, names)`` replaces the queueing of that task (tests run the pipeline inline)."""
    from cveFeed import activity, ledger, port_ask, port_inventory, retest
    from cveFeed.models import ServiceRun
    from datetime import timedelta
    ports = sorted(set(new_ports))[:investigate_max()]
    out = {'ports': ports, 'capped': len(set(new_ports)) > len(ports)}
    asked = [p for p in ports if not port_ask.never_asked(p)]
    for start in range(0, len(asked), port_ask.BATCH):  # no more at once than a task can finish when they all hold the line
        batch = asked[start:start + port_ask.BATCH]
        try:
            hosts = _sentinel_fingerprint(ip, project, batch)
            out['fingerprinted'] = out.get('fingerprinted', 0) + port_inventory.persist_inventory(hosts, org_id=ip.org_id).get('ports', 0)
        except Exception as exc:  # noqa: BLE001 - the ports are recorded; their versions arrive with the next fingerprint
            logger.warning('could not fingerprint new ports %s on %s', batch, ip.address, exc_info=True)
            out['fingerprint_error'] = str(exc)[:200]
    rows = active_attached(ip).values_list(
        'target_domain_id', 'name', 'target_domain__project_id')
    by_domain, projects = {}, {}
    for domain_id, name, project_id in rows:
        by_domain.setdefault(domain_id, set()).add(name.lower())
        projects[domain_id] = project_id
    queued = []
    for domain_id in list(by_domain)[:retest.max_hosts()]:
        names = sorted(by_domain[domain_id])
        recent = ledger.fresh(retest.RETEST_SERVICE, names, projects[domain_id])
        queued_recent = set(ServiceRun.objects.filter(service=retest.RETEST_SERVICE, project_id=projects[domain_id],
                         asset__in=names, status='queued', finished_at__gte=timezone.now() - timedelta(minutes=30))
                     .values_list('asset', flat=True))
        names = [n for n in names if n not in recent and n not in queued_recent][:retest.max_hosts()]
        if not names:
            continue
        try:
            if pipeline:
                pipeline(domain_id, names)
                ledger.record(retest.RETEST_SERVICE, names, projects[domain_id])
            else:
                from cveFeed.tasks import retest_hosts
                retest_hosts.delay(domain_id, names)
                ledger.record(retest.RETEST_SERVICE, names, projects[domain_id], status='queued')
            queued.extend(names)
        except Exception:  # noqa: BLE001
            logger.exception('could not re-test %s after a new port on %s', names, ip.address)
    out['retested'] = queued
    if queued:
        activity.log('changes', f'New open port(s) {", ".join(map(str, ports[:8]))} on {ip.address}: re-testing '
                     f'{", ".join(queued[:3])}{", ..." if len(queued) > 3 else ""}', project=project)
    return out


# ----------------------------------------------------------------------------- the task body

def run(pipeline=None):
    """One firing of the background sweep: up to CVENGINE_FULLSCAN_BATCH IPs, one at a time, under one Redis claim.

    Skips the whole firing, instance-wide, while any project (not bounty-blocked) still has a host missing core
    first-pass coverage (see cveFeed.coverage_topup.backlog_exists, and sweep_turn for the share it keeps): every host gets a first look before any one
    address gets a full 65,535-port sweep. The next firing checks again.
    """
    from cveFeed import coverage_topup
    from cvengine import resources
    if not enabled():
        return {'skipped': 'CVENGINE_FULLSCAN is off'}
    if coverage_topup.backlog_exists() and not coverage_topup.sweep_turn('full-port'):
        coverage_topup.log_deferral('Full-port scan')
        return {'skipped': 'coverage backlog: first-pass hosts are still outstanding'}
    if resources.global_pause_requested(fail_closed=True):  # a paused firing would claim an IP and fail a feed row for no work
        return {'skipped': 'scanning is paused'}
    swept = []
    with resources.redis_claim(CLAIM_KEY, f'fullscan-{os.getpid()}', CLAIM_TTL) as held:
        if held is not True:
            return {'skipped': f'another background sweep is running ({held})'}
        looked = 0
        while len(swept) < batch_size() and looked < MAX_CANDIDATES:
            ip = pick()
            if ip is None:
                break
            looked += 1
            if not _claim_ip(ip):
                continue  # another firing is already sweeping this IP; never run a second sweep of the same host
            swept.append(sweep_ip(ip, pipeline=pipeline))
    return {'swept': swept}
