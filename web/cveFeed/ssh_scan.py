"""Inspection of the SSH services a scan already found open (task kind ``ssh_probe``, contract version 3).

A Sentinel runs the inspection (``cvengine_scanner.probes.ssh_probe``: one ``sshamble scan``). As shipped it is eight checks: the server's host key against
the badkeys blocklist, and seven that ask for a session without a valid sign-in. They present no password. What they send in the name of ``root``: a "none" sign-in, an
empty or malformed one, and the offer of a throwaway public key, unsigned. A sound server refuses all of it, and may log it. Where one opens a
session, that is the finding: the check types nothing into it and closes it.

Four more checks are off, because they send random passwords for ``root``, ``core`` and ``operator`` (``vuln-sshhole``, ``vuln-coreos-pam-permit``) or run a command
where the flaw lets them in (those two, ``vuln-mikrotik-preauth-rekey`` and ``vuln-mikrotik-fd2-inject``). ``CVENGINE_SSH_LOGIN_CHECKS=1`` brings them back
(``cveFeed.safe_tools``). A finding one of them proved stays open while it is off.

This server installs and runs no SSH tool and opens no connection: it chooses which endpoints to ask, builds the task and its
scope policy (``cveFeed.probe_scope.for_ssh``), validates what comes back (``agentapi.probe_results.clean_ssh_probe``) and stores it.

Which endpoints. After the port stage: every open TCP port of the scan that is port 22 or whose detected service, product or banner is SSH
(``is_ssh_port``). One endpoint is one (address, port), however many names point at it. Nothing else is asked, and an address the organization
excluded, a bug bounty program's scope or the address rules refuse is never sent.

How often. An endpoint is inspected once a week (``ledger`` service ``ssh-probe``), sooner when the banner or software version the port stage read for the port
changed since the last inspection (a fingerprint kept with the stored banner observation), and again a day later when the inspection could not be
completed (service ``ssh-probe-failed``: the host was not reached, or the blocklist check could not run). A retest or a forced stage asks again now.

What is stored.

* **Inventory facts** (the banner and software version, host key algorithms and sizes, offered authentication methods, algorithm lists, extensions) are
  ``ProbeObservation`` rows of kind ``ssh``, one per host name, port and observation id (the dedupe key), outcome ``found``. They are facts, not findings: weak
  algorithms and password authentication are classes the template checks already report. An observation the Sentinel could not verify is stored with outcome
  ``unverified`` (never ``found``, never clean) and shows as such.
* **A compromised host key** (the host key is on the badkeys blocklist) is one finding per host name and endpoint, severity high, set here: the severity a
  Sentinel reports is never used. A later complete inspection that finds the key off the blocklist closes it.
* **An authentication bypass** (contract 12: sshamble's pre-authentication bypass checks opened a session without valid credentials, check hit
  ``auth-bypass`` with what the server printed as proof) is one finding per host name and endpoint, severity critical. A later inspection whose
  verified ``ssh_auth_bypass_clear`` observation says every bypass check ran and none opened a session closes it; a Sentinel that does not run the
  checks sends no such observation and closes nothing.

An endpoint the Sentinel did not answer, a task that failed and a host that was not reached are never read as clean: nothing is recorded as done, the endpoint
stays due, and with no scanner able to take the kind the stage waits (``ScannerUnavailable``; the kind is in ``sentinel_dispatch.NEVER_LOCAL``).
"""
import hashlib
import logging
import os
import re

from django.utils import timezone

logger = logging.getLogger(__name__)

KIND = 'ssh_probe'  # the Sentinel task kind
SERVICE = 'ssh-probe'  # the ledger service: one row per ``address:port``, a week
FAILED_SERVICE = 'ssh-probe-failed'  # an endpoint that could not be inspected completely: asked again after a day
PROBE = 'ssh-probe'  # ProbeObservation.probe
OBS_KIND = 'ssh'  # ProbeObservation.kind
SOURCE = 'ssh-probe'  # Vulnerability.source
TEMPLATE_ID = 'ssh-badkeys-blocklist'
FINDING_NAME = 'SSH host key is on the badkeys compromised-key blocklist'
HIT_ID = 'badkeys_blocklist_hit'  # the observation ids the Sentinel's parser writes for the one verdict
CLEAR_ID = 'badkeys_blocklist_clear'
BYPASS_CHECK = 'auth-bypass'  # the check hit of sshamble's pre-authentication bypass checks (contract 12)
BYPASS_CLEAR_ID = 'ssh_auth_bypass_clear'  # the verified observation that every bypass check ran and none opened a session
BYPASS_TEMPLATE_ID = 'ssh-auth-bypass'
BYPASS_NAME = 'SSH server opens a session without valid credentials'
# the checks that send passwords or run a command, off unless CVENGINE_SSH_LOGIN_CHECKS=1 (cvengine_scanner.probes.ssh_probe.LOGIN_CHECKS)
LOGIN_CHECKS = frozenset({'vuln-mikrotik-preauth-rekey', 'vuln-mikrotik-fd2-inject', 'vuln-sshhole', 'vuln-coreos-pam-permit'})
BANNER_ID = 'ssh_banner'
MAX_TARGETS_PER_TASK = 25  # the contract's bound (cvengine_scanner.probes.ssh_probe.MAX_TARGETS)
MAX_PER_SCAN = 100  # endpoints one scan sends (four tasks); the rest are due on the next scan
SEVERITY_CRITICAL = 4
SEVERITY_HIGH = 3  # the scale of scanner findings: 0 info, 1 low, 2 medium, 3 high, 4 critical (the severity a Sentinel reports is never used)
UNVERIFIED = 'unverified'  # the ProbeObservation outcome of an observation that was not verified

_SSH_NAME = re.compile(r'(?:^|[^a-z0-9])ssh(?:$|[^a-z0-9])')


def enabled():
    return os.environ.get('CVENGINE_SSH_PROBE', '1').strip().lower() not in ('0', 'false', 'no', 'off')


def max_per_scan():
    try:
        return max(1, int(os.environ.get('CVENGINE_SSH_PROBE_MAX_ENDPOINTS', MAX_PER_SCAN)))
    except ValueError:
        return MAX_PER_SCAN


def is_ssh_port(port):
    """Whether an open TCP port row is an SSH endpoint: port 22, or a detected service name, product or banner that says SSH. Reads attributes
    tolerantly (a stored ``Port`` or a plain object); a UDP port is never one."""
    if (getattr(port, 'protocol', 'tcp') or 'tcp') not in ('tcp', 'tcp6'):
        return False
    if getattr(port, 'number', 0) == 22:
        return True
    service = (getattr(port, 'service_name', '') or '').lower()
    product = (getattr(port, 'product', '') or '').lower()
    banner = (getattr(port, 'banner', '') or '')[:16].lstrip()
    return bool(_SSH_NAME.search(service)) or 'openssh' in product or 'dropbear' in product or banner.startswith('SSH-')


def fingerprint(port):
    """A short digest of what the port stage read for the port (banner, product and version): when it changes the endpoint is due again before its week is up.
    Empty when nothing was read (an unknown fingerprint is never a change)."""
    parts = [(getattr(port, 'banner', '') or '').strip()[:255], (getattr(port, 'product', '') or '').strip(), (getattr(port, 'version', '') or '').strip()]
    if not any(parts):
        return ''
    return hashlib.sha256('|'.join(parts).encode('utf-8', 'replace')).hexdigest()[:12]


def candidates(scan):
    """``{(address, port): {'subs': [Subdomain], 'fp': fingerprint}}`` for the SSH endpoints of this scan's open ports, leaving out the hosts the
    organization excluded, what a bug bounty program's scope does not name and the addresses a scanner may not reach. Every name that answers at an
    address is listed with it."""
    from startScan.models import Subdomain
    return _candidates(scan.domain.project_id, Subdomain.objects.filter(scan_history=scan).prefetch_related('ip_addresses__ports'))


def candidates_for_hosts(project_id, names):
    """``candidates`` for the current inventory rows (``correlation.latest_scan_q``, one per host) of the named hosts of a project, for the work planner,
    which inspects endpoints without a scan of its own. Each ``subs`` entry is a stored row, so ``sub.scan_history`` is the scan that found it."""
    from cveFeed.correlation import latest_scan_q
    from startScan.models import Subdomain
    rows = (Subdomain.objects.filter(latest_scan_q(), target_domain__project_id=project_id, name__in=sorted({n.lower().rstrip('.') for n in names}))
            .select_related('scan_history', 'target_domain').prefetch_related('ip_addresses__ports'))
    return _candidates(project_id, rows)


def _candidates(project, subdomains):
    from cveFeed import safe_tools
    from cveFeed.bounty_gate import Gate
    from cveFeed.exclusions import excluded_names, normalize
    from startScan.models import open_ports
    from targetApp.target_types import is_scannable_ip
    banned = excluded_names(project, strict=True)  # an authorization check fails closed
    gate = Gate(blocked=())
    out = {}
    for sub in subdomains:
        if normalize(sub.name) in banned or gate.refusal(project, sub.name, unattended=False):
            continue
        for ip in sub.ip_addresses.all():
            if not is_scannable_ip(ip.address, project=project) or gate.refusal(project, ip.address, unattended=False, derived=True):
                continue
            for port in open_ports(ip):
                if not is_ssh_port(port) or safe_tools.syn_only(port.number):
                    continue
                entry = out.setdefault((ip.address, port.number), {'subs': [], 'fp': ''})
                if sub.pk not in {s.pk for s in entry['subs']}:
                    entry['subs'].append(sub)
                entry['fp'] = entry['fp'] or fingerprint(port)
    return out


def asset(address, port):
    return f'{address}:{port}'


def stored_fingerprints(project_id, hosts):
    """``{(host, port): fingerprint}`` kept with the stored banner observations of ``hosts``: what the port stage read when the endpoint was last inspected."""
    from cveFeed.models import ProbeObservation
    out = {}
    for host, port, evidence in ProbeObservation.objects.filter(project_id=project_id, host__in=list(hosts), probe=PROBE, kind=OBS_KIND,
                                                                product=BANNER_ID).values_list('host', 'port', 'evidence'):
        out[(host, port)] = (evidence or {}).get('port_fp', '')
    return out


def due(project_id, found, force=False):
    """The endpoints of ``found`` (``candidates``) to ask now, in a stable order, at most ``max_per_scan``: those with no inspection inside the week, no
    incomplete one inside the day, or whose banner changed since the last. ``force`` (a retest) asks every one."""
    from cveFeed import ledger, safe_tools
    keys = sorted(found)
    if not keys:
        return []
    if force:
        return keys[:max_per_scan()]
    assets = [asset(*k) for k in keys]
    done = ledger.fresh(SERVICE, assets, project_id)
    with_logins = safe_tools.done_with(SERVICE, KIND)
    if with_logins:  # the owner switched the login checks on: an inspection without them is not a whole one
        done &= ledger.fresh(with_logins, assets, project_id)
    retry_later = ledger.fresh(FAILED_SERVICE, assets, project_id)
    known = stored_fingerprints(project_id, {s.name.lower() for k in keys for s in found[k]['subs']})
    out = []
    for key in keys:
        name = ledger._norm(asset(*key))
        fp = found[key]['fp']
        changed = bool(fp) and any(known.get((s.name.lower(), key[1]), fp) != fp for s in found[key]['subs'])
        if changed or (name not in done and name not in retry_later):
            out.append(key)
    return out[:max_per_scan()]


def build_target(keys, project_id):
    """The ``ssh_probe`` target of one task: the endpoints (an address, asked as itself, and its port) and the scope policy."""
    from cveFeed import probe_scope
    return {'targets': [{'address': a, 'port': p} for a, p in keys], 'scope': probe_scope.for_ssh(project_id, [a for a, _p in keys])}


def _dispatch(project, keys, scan):
    from agentapi import probe_dispatch
    return probe_dispatch.try_ssh_probe(project, keys, scan=scan)


def run_for_scan(scan_id, force=False, dispatch=None):
    """Inspect the SSH endpoints of this scan's open ports on a Sentinel and file what comes back. Returns ``{'endpoints', 'inspected', 'incomplete',
    'findings', 'waiting'}``. ``dispatch(project, keys, scan)`` replaces ``probe_dispatch.try_ssh_probe`` in tests: it returns ``{(address, port): row}``.
    Raises ``ScannerUnavailable`` when no scanner can take the kind, and after the answered endpoints are stored when a task ended without an answer:
    those endpoints stay due and the stage waits (nothing runs on this server)."""
    from agentapi import sentinel_dispatch
    from cveFeed import activity
    from cvengine.resources import ScannerUnavailable
    from startScan.models import ScanHistory
    scan = ScanHistory.objects.select_related('domain__project').get(pk=scan_id)
    project = scan.domain.project
    summary = {'endpoints': 0, 'inspected': 0, 'incomplete': 0, 'findings': 0, 'waiting': 0}
    if not enabled():
        return {**summary, 'skipped': 'disabled'}
    found = candidates(scan)
    keys = due(project.pk, found, force=force)
    summary['endpoints'] = len(found)
    if not keys:
        return summary
    if dispatch is None:
        sentinel_dispatch.scanner_or_local(project, KIND)  # raises ScannerUnavailable when none can take it: the kind has no local path
        dispatch = _dispatch
    _inspect(project, keys, found, lambda key: scan, lambda project_, chunk: dispatch(project_, chunk, scan), summary)
    activity.log('run_check', f'SSH inspection of {summary["inspected"]} of {len(keys)} endpoint(s) of {scan.domain.name}: {summary["findings"]} compromised host key(s)'
                 + (f'; {summary["incomplete"]} could not be inspected completely' if summary['incomplete'] else '')
                 + (f'; {summary["waiting"]} wait for a scanner' if summary['waiting'] else ''), project=project.pk, scan_id=scan.id)
    if summary['waiting']:
        raise ScannerUnavailable(KIND, f'a Sentinel returned no result for {summary["waiting"]} SSH endpoint(s): they stay due')
    return summary


def _inspect(project, keys, found, scan_for, send, summary):
    """Claim ``keys`` (the endpoints to ask), send them in tasks of ``MAX_TARGETS_PER_TASK`` through ``send(project, chunk)`` and file every answer under
    ``scan_for(key)`` (the scan a finding and the ledger row belong to). Adds to ``summary``; what no Sentinel answered is counted as waiting."""
    from cveFeed import ledger, safe_tools
    with ledger.claim_many(f'{SERVICE}@{project.pk}', [asset(*k) for k in keys]) as won:
        won = set(won)
        keys = [k for k in keys if ledger._norm(asset(*k)) in won]
        for start in range(0, len(keys), MAX_TARGETS_PER_TASK):
            chunk = keys[start:start + MAX_TARGETS_PER_TASK]
            chunk = [k for k in chunk if _still_allowed(project.pk, found[k]['subs'])]  # excluded since the plan was made: not sent
            if not chunk:
                continue
            answered = send(project, chunk)
            for key in chunk:
                row = (answered or {}).get(key)
                if row is None:  # no answer for this endpoint: unknown, due again, nothing recorded
                    summary['waiting'] += 1
                    continue
                subs = _allowed_subs(project.pk, found[key]['subs'])
                scan = scan_for(key)
                complete, filed = store_row(project.pk, scan, subs, key[0], key[1], row, found[key]['fp'])
                summary['findings'] += filed
                if complete:
                    summary['inspected'] += 1
                    ledger.record(SERVICE, [asset(*key)], project.pk, scan)
                    if safe_tools.done_with(SERVICE, KIND):
                        ledger.record(safe_tools.done_with(SERVICE, KIND), [asset(*key)], project.pk, scan)
                else:
                    summary['incomplete'] += 1
                    ledger.record(FAILED_SERVICE, [asset(*key)], project.pk, scan)
    if summary['inspected'] or summary['incomplete']:  # the SSH key exchange readings feed the crypto readiness finding (one per server)
        from cveFeed import crypto_readiness
        crypto_readiness.refresh_quietly(project.pk)


def run_for_hosts(project, host_names, keys=None, dispatch=None, priority=1):
    """Inspect the SSH endpoints of the named hosts' current inventory rows on a Sentinel and file what comes back: the work planner's entry
    (``cveFeed.work_planner``), the same plan, scope gates, ledger and storage as ``run_for_scan`` with no scan of its own. ``keys`` narrows it to the
    endpoints the planner chose; what is not due (a fresh ledger row, a changed banner aside) is not sent. ``dispatch(project, chunk)`` replaces the
    Sentinel call in tests. Returns the summary of ``run_for_scan``; raises ``ScannerUnavailable`` as it does, after filing the answered endpoints."""
    from agentapi import probe_dispatch, sentinel_dispatch
    from cvengine.resources import ScannerUnavailable
    summary = {'endpoints': 0, 'inspected': 0, 'incomplete': 0, 'findings': 0, 'waiting': 0}
    if not enabled():
        return {**summary, 'skipped': 'disabled'}
    found = candidates_for_hosts(project.pk, host_names)
    if keys is not None:
        wanted = {(a, int(p)) for a, p in keys}
        found = {k: v for k, v in found.items() if k in wanted}
    todo = due(project.pk, found)
    summary['endpoints'] = len(found)
    if not todo:
        return summary
    if dispatch is None:
        sentinel_dispatch.scanner_or_local(project, KIND)  # raises ScannerUnavailable when none can take it
        dispatch = lambda project_, chunk: probe_dispatch.try_ssh_probe(project_, chunk, priority=priority)  # noqa: E731
    _inspect(project, todo, found, lambda key: found[key]['subs'][0].scan_history, dispatch, summary)
    if summary['waiting']:
        raise ScannerUnavailable(KIND, f'a Sentinel returned no result for {summary["waiting"]} SSH endpoint(s): they stay due')
    return summary


def _allowed_subs(project_id, subs):
    from cveFeed.exclusions import excluded_names, normalize
    banned = excluded_names(project_id, strict=True)
    return [s for s in subs if normalize(s.name) not in banned]


def _still_allowed(project_id, subs):
    return bool(_allowed_subs(project_id, subs))


def _has_verified(row, ident):
    return any(o['id'] == ident and o['verified'] for o in row['observations'])


def _badkeys_hits(row):
    return [h for h in row['check_hits'] if h.get('check', 'badkeys-blocklist') == 'badkeys-blocklist']


def bypass_hits(row):
    """The pre-authentication bypass hits of a reached host (check ``auth-bypass``): each carries the check that opened a session and its proof."""
    return [h for h in row['check_hits'] if h.get('check') == BYPASS_CHECK] if row['reached'] else []


def bypass_clear(row):
    """Whether every bypass check the Sentinel ran opened no session (its verified clear observation, and no hit). Which ones ran: ``checks_run``."""
    return bool(row['reached'] and _has_verified(row, BYPASS_CLEAR_ID) and not bypass_hits(row))


def checks_run(row):
    """The names of the bypass checks the clear observation says it ran ("checks run: skip-auth, ..."), as a set."""
    said = next((o['evidence'] for o in row['observations'] if o['id'] == BYPASS_CLEAR_ID and o['verified']), '')
    return {name.strip() for name in said.partition(':')[2].split(',') if name.strip()}


def compromised(row):
    """Whether a host entry says the host key is on the blocklist: the host was reached and a check hit or the verified verdict observation says so."""
    return bool(row['reached'] and (_badkeys_hits(row) or _has_verified(row, HIT_ID)))


def key_checked(row):
    """Whether the host key was checked against the blocklist and read clean: reached, and the verified clear verdict is there. Anything else (the data
    missing on the Sentinel, no key read) is unknown, never clean."""
    return bool(row['reached'] and _has_verified(row, CLEAR_ID) and not compromised(row))


def store_row(project_id, scan, subs, address, port, row, fp=''):
    """File one cleaned host entry for every name in ``subs``. Returns ``(complete, findings)``: ``complete`` is true when the host was reached and the
    blocklist check ran (so the weekly window applies); anything less is asked again after a day."""
    from cveFeed import kept_findings
    from cveFeed.models import ProbeObservation
    now = timezone.now()
    verdict = compromised(row) or key_checked(row)
    filed = 0
    for sub in subs:
        host = sub.name.lower().rstrip('.')
        seen = []
        for obs in row['observations']:
            evidence = {'id': obs['id'], 'title': obs['title'], 'evidence': obs['evidence'], 'verified': obs['verified'], 'address': address}
            if obs['id'] == BANNER_ID and obs['verified'] and fp:
                evidence['port_fp'] = fp
            seen.append(obs['id'])
            ProbeObservation.objects.update_or_create(
                project_id=project_id, host=host, probe=PROBE, port=port, kind=OBS_KIND, product=obs['id'][:120],
                defaults={'domain_id': scan.domain_id, 'version': '', 'variant': '', 'url': '', 'outcome': 'found' if obs['verified'] else UNVERIFIED,
                          'confidence': 1.0 if obs['verified'] else 0.0, 'source': 'sshamble', 'evidence': evidence, 'observed_at': now})
        if row['reached']:  # a complete picture of the endpoint: a fact it no longer reports (or an earlier "could not be inspected") is gone
            ProbeObservation.objects.filter(project_id=project_id, host=host, probe=PROBE, port=port, kind=OBS_KIND).exclude(product__in=seen).delete()
            _store_banner(sub, port, row)
        if compromised(row):
            filed += _file_finding(scan, sub, address, port, row)
        elif key_checked(row):
            _close_finding(scan, sub, address, port)
        if bypass_hits(row):
            filed += _file_bypass(scan, sub, address, port, row)
        elif bypass_clear(row):
            _close_finding(scan, sub, address, port, BYPASS_TEMPLATE_ID, ran=checks_run(row))
            # proven by a check that is off: it stays open, and on the host of this scan
            kept_findings.carry(scan, [sub], (SOURCE,), here=True, wanted=lambda v: v.template_id == BYPASS_TEMPLATE_ID and v.http_url == f'ssh://{address}:{port}')
    _store_features(project_id, subs, address, row)
    return bool(row['reached'] and verdict), filed


def _store_features(project_id, subs, address, row):
    """The service feature readings of the endpoint (Terrapin, CBC and AES-GCM from the KEXINIT lists, the authentication methods: the result's
    ``service_features``, kept with the row by ``probe_dispatch.try_ssh_probe``), stored for every name in ``subs`` (``cveFeed.address_features``).
    Never fatal."""
    items = row.get('service_features') or []
    if not items or not row.get('reached'):
        return
    try:
        from cveFeed import address_features
        names = [sub.name.lower().rstrip('.') for sub in subs]
        address_features.store(project_id, [{**i, 'host': str(address).lower()} for i in items], KIND, {str(address).lower(): names},
                               address_features.SSH_PROBE_FEATURES)
    except Exception:  # noqa: BLE001 - the inspection's own observations stand without the readings
        logger.exception('could not store the service feature readings of an SSH inspection')


def _store_banner(sub, port, row):
    """The products and versions the verified SSH banner states, as first-party readings (``source_versions.store_ssh``, probe ``vsrc:ssh``):
    searched and matched like the port scan's, never over what the port row states. Never fatal."""
    banner = next((o['evidence'] for o in row['observations'] if o['id'] == BANNER_ID and o['verified']), '')
    try:
        from cveFeed import probes, source_versions
        if source_versions.store_ssh(sub, port, banner):
            probes.recorrelate(sub)
    except Exception:  # noqa: BLE001 - the inspection's own observations and finding stand without the readings
        logger.exception('could not store the SSH banner readings of %s:%s', getattr(sub, 'name', ''), port)


def _file_finding(scan, sub, address, port, row):
    """The one finding of the kind: the host key is on the badkeys blocklist. High severity, decided here. One row per host name and endpoint: a rescan
    updates it."""
    from cvengine.tasks import save_vulnerability
    proof = '; '.join(f"{h['id']}{(' ' + h['proof']) if h['proof'] else ''}" for h in _badkeys_hits(row)[:5])
    if not proof:
        proof = '; '.join(o['evidence'] for o in row['observations'] if o['id'] == HIT_ID and o['verified'])[:300]
    banner = next((o['evidence'] for o in row['observations'] if o['id'] == BANNER_ID and o['verified']), '')
    _vuln, created = save_vulnerability(
        target_domain=scan.domain, scan_history=scan, subdomain=sub, source=SOURCE, template_id=TEMPLATE_ID, name=FINDING_NAME,
        severity=SEVERITY_HIGH, http_url=f'ssh://{address}:{port}', type='ssh',
        request=f'SSH key exchange with {address}:{port} (no sign-in), host key compared with the badkeys blocklist',
        response='\n'.join(part for part in (f'Banner: {banner}' if banner else '', f'Blocklist hit: {proof}' if proof else '') if part) or None,
        description=f'A Sentinel read the SSH host key of {address}:{port} and it is on the badkeys blocklist of compromised or weak keys ({proof}). '
                    'Anyone who holds the published private key can impersonate this server to the people and systems that trust it.',
        impact='The server cannot prove its identity: a person in the network path can pose as it and read or change what its users send.',
        remediation='Generate new SSH host keys on this server (ssh-keygen -A after removing the old ones), restart sshd, and tell the people and systems that '
                    'trust the old fingerprint. Find out why a blocklisted key was installed (a cloned image or a weak random source).',
        extracted_results=[proof] if proof else [], tags=['ssh', 'host-key'])
    return 1 if created else 0


def _check_of(line):
    """The check a stored proof line names (``_file_bypass``: ``vuln-sshhole: <what it printed>``)."""
    return str(line).partition(':')[0].strip()


def _open_rows(scan, sub, address, port, template_id):
    from startScan.models import Vulnerability
    return Vulnerability.objects.filter(target_domain__project_id=scan.domain.project_id, subdomain__name=sub.name, source=SOURCE, template_id=template_id,
                                        http_url=f'ssh://{address}:{port}', open_status=True)


def _proved_by_login_checks(scan, sub, address, port, hit):
    """The stored proof lines of the login checks that are not in ``hit`` while those checks are off: nobody looked again, so the proof stays with the finding."""
    from cveFeed import safe_tools
    if safe_tools.allowed(safe_tools.SSH):
        return []
    lines = [line for v in _open_rows(scan, sub, address, port, BYPASS_TEMPLATE_ID).only('extracted_results') for line in v.extracted_results or ()]
    return [line for line in dict.fromkeys(lines) if _check_of(line) in LOGIN_CHECKS - hit][:5]


def _file_bypass(scan, sub, address, port, row):
    """The SSH authentication bypass finding: a Sentinel's bypass check opened a session without valid credentials. Critical, decided here; the
    proof is what the check recorded (the session's printed text, or the vuln check's own proof)."""
    from cvengine.tasks import save_vulnerability
    hits = bypass_hits(row)[:5]
    lines = [f"{h['id']}: {h['proof']}" if h['proof'] else h['id'] for h in hits]
    lines += _proved_by_login_checks(scan, sub, address, port, {h['id'] for h in bypass_hits(row)})
    refs = [h['ref'] for h in hits if h.get('ref', '').startswith('http')]
    _vuln, created = save_vulnerability(
        target_domain=scan.domain, scan_history=scan, subdomain=sub, source=SOURCE, template_id=BYPASS_TEMPLATE_ID, name=BYPASS_NAME,
        severity=SEVERITY_CRITICAL, http_url=f'ssh://{address}:{port}', type='ssh',
        description=f'A Sentinel opened a session on the SSH server at {address}:{port} without valid credentials ({"; ".join(h["id"] for h in hits)}). '
                    + ('The check stopped at the session and typed nothing; anyone who repeats it gets the same access.' if not {h['id'] for h in hits} & LOGIN_CHECKS else
                       'The check ran one command that only reads, as proof; anyone who repeats it gets the same access.'),
        impact='Anyone on the internet can open a session on this server without a password or key: full access as the account the session runs as.',
        remediation='Take the SSH service off the internet now, then update the SSH server or device firmware to a release that fixes the bypass (RouterOS '
                    '7.24.2, 7.23.4 or 6.49.21 for the RouterOS checks; OpenSSH 10.6p2 or a patched musl build for sshhole), and review the server for '
                    'signs of use.',
        extracted_results=lines, references=refs, tags=['ssh', 'auth-bypass'],
        request=f'SSH pre-authentication bypass checks against {address}:{port}' + ('' if {h['id'] for h in hits} & LOGIN_CHECKS else ' (session opened, nothing typed)'),
        response='\n'.join(lines)[:5000] or None)
    return 1 if created else 0


def _close_finding(scan, sub, address, port, template_id=None, ran=None):
    """A complete inspection that read the key as not on the blocklist: the finding of an earlier inspection is gone, whatever its remediation status
    (one a person is working on is gone too once the key is replaced). Only the liveness field changes, as ``openvas_scan.resolve_missing`` does: the
    status a person set is theirs and is kept. ``ran`` (an authentication bypass): the checks that ran now. A finding of a check that did not run, because it
    is off by default (``cveFeed.safe_tools``), was not looked at and stays open."""
    from startScan.models import Vulnerability
    rows = _open_rows(scan, sub, address, port, template_id or TEMPLATE_ID)
    if ran is not None:  # each proof line starts with the check that opened the session (``_file_bypass``)
        rows = [v.pk for v in rows.only('pk', 'extracted_results') if not {_check_of(line) for line in v.extracted_results or ()} & (LOGIN_CHECKS - ran)]
        rows = Vulnerability.objects.filter(pk__in=rows)
    rows.update(open_status=False)
