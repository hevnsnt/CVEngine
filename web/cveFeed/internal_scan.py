"""Scanning the targets a project declared internal (``cveFeed.models.InternalRange``): only ever through a Sentinel deployed inside
that network, never from this server.

An internal target is a Domain whose name is an address inside a declared range that this server may not scan itself
(``targetApp.target_types.sentinel_only_target``). The normal pipeline never touches it: its local stages all refuse the address, and
most of them (route checks, probes, hygiene, database exposure, screenshots) have no Sentinel path at all. This driver is the one
pipeline for such a target, and every step in it is a ``SentinelTask`` for a Sentinel that declares ``network:internal`` (an outside
Sentinel cannot reach the address and would report an empty result as clean). There is no local fallback anywhere: when no such
Sentinel answers, the step fails and the scan says so, and the next sweep tries again.

What it runs: the host record for the address (no network access), an nmap fingerprint, a TLS audit of each TLS port nmap found, the nuclei
technology pass, CVE correlation, then the AI-targeted nuclei pass. Each stage is the external pipeline's own function (same
parsing, same persistence); only the execution seam differs. ``internal_scope`` makes the stages treat the address as a target; this
server runs no scan tool of its own, so no stage can reach the address from here. Stages that run from this server directly (route checks,
probes, hygiene, database exposure, screenshots) have no Sentinel path and are not run. The WordPress scan runs through a Sentinel on the sites the Sentinel-run technology
pass tagged as WordPress (this server sends no probe of its own), and OpenVAS has its own opt-in sweep (``cveFeed.openvas_scan.internal_batch``).
"""
import logging
import os
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from cvengine.state_machines import SCAN

logger = logging.getLogger(__name__)

TASK_TAG = 'internal_pipeline'  # ScanHistory.tasks marks a scan that belongs to this driver
SWEEP_MAX = 20  # targets one sweep queues (CVENGINE_INTERNAL_SCAN_MAX)
FAILURE_RETRY = timedelta(hours=1)  # avoid repeatedly queueing a failed target when a sweep is retried


def cadence():
    """How long a target is left alone after a scan before the sweep queues it again (CVENGINE_INTERNAL_SCAN_DAYS, default 7)."""
    try:
        return timedelta(days=max(1, int(os.environ.get('CVENGINE_INTERNAL_SCAN_DAYS', '7'))))
    except ValueError:
        return timedelta(days=7)


def start(domain, initiated_by=None):
    """Queue an internal scan of ``domain`` and return its ``ScanHistory``; one already queued or running is returned instead of a second."""
    from cveFeed.discovery import QUEUED, _active_filter, pick_engine
    from cveFeed.bounty_gate import Gate
    from cveFeed.exclusions import is_excluded
    from cveFeed.tasks import run_internal_scan
    from startScan.models import ScanHistory
    from targetApp.target_types import sentinel_only_target
    if not sentinel_only_target(domain.name, domain.project_id):
        raise ValueError(f'{domain.name} is not inside an internal range of its project')
    if is_excluded(domain.project_id, domain.name):
        raise ValueError(f'{domain.name} is excluded for this organization')
    why = Gate().refusal(domain.project_id, domain.name, unattended=initiated_by is None)
    if why:
        raise ValueError(f'{domain.name} is not scanned: {why}')
    active = ScanHistory.objects.filter(_active_filter(), domain=domain, tasks__contains=[TASK_TAG]).order_by('id').first()
    if active:
        return active
    engine = pick_engine()
    if engine is None:
        raise RuntimeError('no scan engine is configured')
    scan = ScanHistory.objects.create(domain=domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=QUEUED,
                                      results_dir='/usr/src/scan_results', initiated_by=initiated_by, tasks=[TASK_TAG])
    run_internal_scan.delay(scan.id)
    return scan


def due_targets(limit=SWEEP_MAX, now=None):
    """Internal targets to scan now, oldest scan first: not scanned inside the cadence, none with a scan going, none set to passive or manual only, and only in a project
    where a live ``network:internal`` Sentinel could take the work (a scan nobody can run would only fail)."""
    from django.db.models import Exists, F, OuterRef, Q, Subquery
    from django.db.models.functions import Coalesce
    from agentapi import sentinel_broker
    from cveFeed.bounty_gate import Gate
    from cveFeed.discovery import SUCCESS, FAILED, _active_filter
    from cveFeed.exclusions import excluded_names
    from dashboard.models import Project
    from startScan.models import ScanActivity, ScanHistory
    from targetApp.models import Domain
    from targetApp.target_types import internal_networks, sentinel_only_target
    now = now or timezone.now()
    cutoff = now - cadence()
    retry_cutoff = now - FAILURE_RETRY
    busy = set(ScanHistory.objects.filter(_active_filter(), tasks__contains=[TASK_TAG]).values_list('domain_id', flat=True))
    from cveFeed.models import InternalRange
    chosen = []
    gate = Gate()
    failed_stage = ScanActivity.objects.filter(scan_of_id=OuterRef('pk'), status=FAILED)
    attempts = (ScanHistory.objects.filter(domain_id=OuterRef('pk'), tasks__contains=[TASK_TAG])
                .annotate(stage_failed=Exists(failed_stage), completed_at=Coalesce('stop_scan_date', 'start_scan_date')))
    last_success = (attempts.filter(scan_status=SUCCESS, stage_failed=False)
                    .order_by('-completed_at').values('completed_at')[:1])
    last_failure = (attempts.filter(Q(scan_status=FAILED) | Q(scan_status=SUCCESS, stage_failed=True))
                    .order_by('-completed_at').values('completed_at')[:1])
    for project in Project.objects.filter(pk__in=InternalRange.objects.values('project_id')).select_related('org'):
        if len(chosen) >= limit:
            break
        if not sentinel_broker.any_scanner_for(project, 'nmap', internal=True):
            continue
        nets = internal_networks(project.id)
        banned = excluded_names(project.id)
        # a target set to manual only ("just add them, do not scan yet") or passive (public sources only) is never scanned on a schedule: an internal
        # scan is nmap and nuclei through a Sentinel, which neither mode allows. A person's Scan or Discover still starts one.
        rows = (Domain.objects.filter(project=project).exclude(discovery_mode__in=(Domain.DISCOVERY_MANUAL, Domain.DISCOVERY_PASSIVE))
                .annotate(last_success=Subquery(last_success), last_failure=Subquery(last_failure))
                .order_by(F('last_success').asc(nulls_first=True), 'id'))
        for domain in rows:
            if len(chosen) >= limit:
                break
            recent_failure = domain.last_failure and (not domain.last_success or domain.last_failure > domain.last_success)
            if (domain.id in busy
                    or (recent_failure and domain.last_failure >= retry_cutoff)
                    or (not recent_failure and domain.last_success and domain.last_success >= cutoff)
                    or not sentinel_only_target(domain.name, project.id, nets)
                    or domain.name.lower().rstrip('.') in banned or gate.refusal(project.id, domain.name)):
                continue
            chosen.append(domain)
    return chosen


def sweep():
    """One round of the scheduled sweep: queue the due internal targets. Returns how many."""
    from cveFeed.scan_control import pause_requested
    if pause_requested():
        return {'started': 0, 'skipped': 'paused'}
    try:
        limit = max(1, int(os.environ.get('CVENGINE_INTERNAL_SCAN_MAX', str(SWEEP_MAX))))
    except ValueError:
        limit = SWEEP_MAX
    started = 0
    for domain in due_targets(limit):
        try:
            start(domain)
            started += 1
        except ValueError:  # policy or range changed after due_targets selected it
            continue
        except Exception:  # noqa: BLE001 - one target's trouble must not stop the round
            logger.exception('internal scan sweep: could not queue %s', domain.name)
    return {'started': started}


def _nmap(scan, project, ip, org_id, dispatch):
    """Fingerprint ``ip`` through an internal Sentinel and store what it found; an ``error`` when none answered."""
    from cveFeed import ledger
    from cveFeed.port_inventory import persist_inventory
    result = dispatch(project, 'nmap', {'addresses': [ip]}, host=ip, ips=[ip], scan=scan, internal=True)
    if result is None:
        return {'error': 'no Sentinel inside the network answered (one must declare network:internal and cover this project)'}
    inventory = [{'ip': h['ip'], 'os_guess': h.get('os_guess', ''), 'os_accuracy': None, 'ports': h.get('ports', []), 'service_probe': True}
                 for h in result.get('hosts', []) if h.get('ip') == ip]
    if not inventory:
        return {'error': 'the Sentinel reported nothing for the address'}
    totals = persist_inventory(inventory, org_id=org_id, os_reliable=result.get('os_reliable') is not False)  # the Sentinel's own network, unless it says it sits behind Docker Desktop's
    from agentapi import once_a_day, sentinel_dispatch
    once_a_day.confirm(sentinel_dispatch.handed_of(result))  # in the inventory now
    ledger.record('nmap-fast', [ip], project.id, scan)  # what the check coverage of the host reads
    from cveFeed import host_names
    evidence = host_names.mark_printer(project, ip, inventory[0]['ports'], inventory[0]['os_guess'])
    return {'hosts': len(inventory), **totals, **({'printer': '; '.join(evidence)} if evidence else {})}


def _testssl(scan, project, domain, ip, org_id, dispatch):
    """A TLS audit of each TLS port nmap found open on ``ip``, through an internal Sentinel; findings and CVE evidence are stored by the
    same functions the external sweep uses."""
    from cveFeed import ledger, tls_audit
    from startScan.models import IpAddress, Subdomain, open_ports
    sub = Subdomain.objects.filter(scan_history=scan, name=ip).select_related('target_domain').first()
    ip_obj = IpAddress.objects.filter(address=ip, org_id=org_id).first()
    ports = {p.number: p for p in open_ports(ip_obj)} if ip_obj else {}
    tested = failed = issues = 0
    for number, starttls in tls_audit.tls_ports(ports):
        where = f'{ip}:{number}'
        result = dispatch(project, 'testssl', {'host': ip, 'ip': ip, 'port': number, 'starttls': starttls or ''}, host=ip, ips=[ip],
                          scan=scan, internal=True)
        evaluated = tls_audit.evaluate((result or {}).get('items') or [], where) if result is not None else None
        if evaluated is None or not evaluated.tested:
            if result is not None:  # a Sentinel answered and the test did not complete: a failed run; no answer at all is not a run
                ledger.record(tls_audit.FAILED_SERVICE, [where], project.id, scan)
            failed += 1
            continue
        tls_audit.record_observations(project.id, domain.id, ip, number, evaluated, ip, items=(result or {}).get('items') or [],
                                      key_exchange=(result or {}).get('key_exchange'))
        tls_audit.store(domain, ip, number, evaluated, where)
        if sub is not None:
            tls_audit.run_for_host(sub)
            tls_audit.store_banners(sub, number, (result or {}).get('items') or [])
        ledger.record(tls_audit.SERVICE, [where], project.id, scan)
        tested += 1
        issues += len(evaluated.findings)
    out = {'tested': tested, 'failed': failed, 'issues': issues}
    if failed and not tested:
        out['error'] = 'no TLS test completed'
    if tested:
        from cveFeed import crypto_readiness
        crypto_readiness.refresh_quietly(project.id)  # an internal endpoint is in the view; it never gets the internet-facing finding
    return out


def _udp(scan, project, ip, org_id, dispatch):
    """The UDP exposure sweep of ``ip`` through an internal Sentinel; the raw report is parsed and stored by the external sweep's own functions."""
    from cveFeed import ledger, port_inventory, udp_scan
    from startScan.models import IpAddress
    result = dispatch(project, 'nmap_udp', {'address': ip}, host=ip, ips=[ip], scan=scan, internal=True)
    if result is None:
        return {'error': 'no Sentinel inside the network answered'}
    host = next((h for h in port_inventory.parse_xml(result.get('xml') or '') if h.get('ip') == ip), None)
    ip_obj = IpAddress.objects.filter(address=ip, org_id=org_id).first()
    if host is None or ip_obj is None:
        if ip_obj is not None:
            ledger.record(udp_scan.FAILED_SERVICE, [udp_scan.asset_of(ip_obj)])
        return {'error': 'the Sentinel reported nothing for the address'}
    outcome = udp_scan.record_run(ip_obj, host)
    ledger.record(udp_scan.SERVICE, [udp_scan.asset_of(ip_obj)])
    return {'open': len(outcome['open']), 'changed': len(outcome['changed'])}


# The gentle profile of a printer (``Domain.printer``, set from its fingerprint by ``cveFeed.host_names.mark_printer``). A printer prints what
# reaches its raw print ports and many embedded web servers fall over under a long TLS audit, so after the fingerprint (which never touches
# 515 or 9100 to 9107: cvengine_scanner.printers) it gets only the nuclei technology pass, held to its web ports and to read-only HTTP
# templates; its certificate is the one the fingerprint's ssl-cert script read. No TLS audit (testssl), no UDP sweep, no WordPress scan,
# no AI-targeted pass, and the OpenVAS sweep leaves it out (``cveFeed.openvas_scan``).
PRINTER_WEB_PORTS = (80, 443, 631)
PRINTER_STAGE = 'Printer: scanned gently'
PRINTER_SKIPPED = ('internal_testssl', 'internal_udp_scan', 'internal_wpscan', 'nuclei_targeted_scan')


def _gentle(scan, project, ip, nuclei_stream, provider):
    """The printer's stages: the light nuclei pass on its web ports only (``nuclei_scan.run_light_nuclei`` with ``printer_ports``), then CVE
    correlation. Each skipped stage is recorded as skipped with the reason, so the scan page says the printer was scanned gently."""
    from agentapi import sentinel_dispatch
    from cveFeed import activity, nuclei_scan
    from cveFeed.discovery import _stage
    from cveFeed.tasks import correlate_cves

    def stream(kind):
        return nuclei_stream(kind) if nuclei_stream else sentinel_dispatch.wrap_nuclei_stream(scan, kind, internal=True)
    activity.log('run_check', f'{PRINTER_STAGE}: {ip} is a printer, so only read-only web checks on ports '
                 f'{", ".join(map(str, PRINTER_WEB_PORTS))} run; no TLS audit, UDP sweep, targeted pass or OpenVAS, and never its print ports',
                 project=project.id, status='skipped', scan_id=scan.id)
    _stage(scan, f'{PRINTER_STAGE}: Nuclei read-only web pass (internal Sentinel)', 'nuclei_light_scan',
           lambda: nuclei_scan.run_light_nuclei(scan.id, stream=stream('nuclei_light'), printer_ports=PRINTER_WEB_PORTS),
           fallback={'targets': 0, 'techs': {}})
    _stage(scan, 'CVE correlation', 'cve_correlation', lambda: correlate_cves(scan_history_id=scan.id), fallback={'subdomains': 0, 'matches': 0})


def run(scan_id, dispatch=None, nuclei_stream=None, provider=False, wp_runner=None):
    """Run the internal pipeline for one queued scan. ``dispatch`` replaces ``sentinel_dispatch.dispatch_or_none`` in tests, ``nuclei_stream``
    (``kind -> stream``) replaces the Sentinel nuclei streams, and ``provider`` (``False`` = the configured AI, ``None`` = none) the AI planner.

    Every stage of it waits on a Sentinel inside the network: without injected seams it does so without holding its worker (``agentapi.stage_runs``),
    and returns the ``waiting`` marker while it does; the callback (``_resume``) runs it again from where it stopped."""
    if dispatch is not None or nuclei_stream is not None or wp_runner is not None:
        return _run(scan_id, dispatch, nuclei_stream, provider, wp_runner)
    from agentapi import stage_runs
    from startScan.models import ScanHistory
    project_id = ScanHistory.objects.filter(pk=scan_id).values_list('domain__project_id', flat=True).first()
    return stage_runs.run('pipeline.internal', {'scan_id': scan_id, 'provider': provider}, first=lambda: _run(scan_id, None, None, provider, None),
                          project=project_id, scan=scan_id)


def _resume_internal(context):
    """The completion callback of an internal scan: the same pipeline again, from where it stopped."""
    scan_id = context['scan_id']
    try:
        return _run(scan_id, None, None, context.get('provider', False), None)
    except Exception as exc:  # noqa: BLE001 - the scan must end in a visible state
        from cveFeed.discovery import FAILED
        from startScan.models import ScanHistory
        logger.exception('internal scan %s failed in its callback', scan_id)
        SCAN.move(ScanHistory.objects.filter(pk=scan_id), FAILED, stop_scan_date=timezone.now(), error_message=str(exc)[:290])
        return {'scan_id': scan_id, 'status': FAILED, 'error': str(exc)[:290]}


def _run(scan_id, dispatch=None, nuclei_stream=None, provider=False, wp_runner=None):
    from agentapi import sentinel_dispatch
    from cveFeed import activity
    from cveFeed.discovery import FAILED, SUCCESS, _stage, mark_running
    from cveFeed.bounty_gate import Gate
    from cveFeed.exclusions import is_excluded
    from cvengine.tasks import persist_bbot_result
    from cvengine import discovery_events as bbot_lib
    from startScan.ip_rows import org_id_of_project
    from startScan.models import ScanActivity, ScanHistory
    from targetApp.target_types import sentinel_only_target
    dispatch = dispatch or sentinel_dispatch.dispatch_or_none
    mark_running(scan_id)
    scan = ScanHistory.objects.select_related('domain__project__org').get(pk=scan_id)
    domain, project = scan.domain, scan.domain.project
    ip = domain.name
    if scan.scan_status == 3:
        return {'scan_id': scan_id, 'status': 'aborted'}
    if scan.scan_status in (FAILED, SUCCESS):  # a second message for a scan that already ended (a redelivery, the reaper) runs nothing
        return {'scan_id': scan_id, 'status': 'finished'}
    if not sentinel_only_target(ip, project.id):  # the range was removed (or the operator now allows private targets) since it was queued
        message = f'{ip} is no longer inside an internal range of this project; nothing was scanned'
        SCAN.move(ScanHistory.objects.filter(pk=scan_id), FAILED, stop_scan_date=timezone.now(), error_message=message)
        return {'scan_id': scan_id, 'status': FAILED, 'error': message}
    if is_excluded(project.id, ip):
        message = f'{ip} is excluded for this organization and is not scanned'
        SCAN.move(ScanHistory.objects.filter(pk=scan_id), FAILED, stop_scan_date=timezone.now(), error_message=message)
        return {'scan_id': scan_id, 'status': FAILED, 'error': message}
    why = Gate().refusal(project.id, ip, unattended=scan.initiated_by_id is None)
    if why:
        message = f'{ip} is not scanned: {why}'
        SCAN.move(ScanHistory.objects.filter(pk=scan_id), FAILED, stop_scan_date=timezone.now(), error_message=message[:290])
        return {'scan_id': scan_id, 'status': FAILED, 'error': message}
    running = activity.log('run_check', f'Internal scan of {ip}: a Sentinel inside the network does the scanning, never this server',
                           project=project.id, status='running', scan_id=scan.id)
    org_id = org_id_of_project(project.id)
    from agentapi import stage_runs
    stage_runs.once('persist_address', lambda: (persist_bbot_result(bbot_lib.BbotResult(subdomains={ip}, resolutions={(ip, ip)}), ctx={
        'scan_history_id': scan.id, 'domain_id': domain.id, 'subdomain_id': None, 'subscan_id': None}), None)[1])
    from cveFeed import nuclei_scan, wpscan_scan
    from targetApp.target_types import internal_scope
    from cveFeed import scanner_wait
    with internal_scope(), scanner_wait.run_watch() as missed:
        nmap = _stage(scan, 'nmap scan (internal Sentinel)', 'nmap_scan', lambda: _nmap(scan, project, ip, org_id, dispatch), fallback={'hosts': 0})
        from cveFeed import host_names
        if not nmap.get('error') and host_names.is_printer(project.id, ip):
            _gentle(scan, project, ip, nuclei_stream, provider)
        elif not nmap.get('error'):
            def stream(kind):
                return nuclei_stream(kind) if nuclei_stream else sentinel_dispatch.wrap_nuclei_stream(scan, kind, internal=True)
            _stage(scan, 'TLS audit (internal Sentinel)', 'internal_testssl', lambda: _testssl(scan, project, domain, ip, org_id, dispatch), fallback={'tested': 0})
            _stage(scan, 'UDP exposure sweep (internal Sentinel)', 'internal_udp_scan', lambda: _udp(scan, project, ip, org_id, dispatch), fallback={'open': 0})
            _stage(scan, 'Nuclei HTTP and technology pass (internal Sentinel)', 'nuclei_light_scan',
                   lambda: nuclei_scan.run_light_nuclei(scan.id, stream=stream('nuclei_light')), fallback={'targets': 0, 'techs': {}})
            _stage(scan, 'WordPress scan of WordPress sites (internal Sentinel)', 'internal_wpscan',
                   lambda: wpscan_scan.run_wpscan(scan.id, runner=wp_runner, internal=True), fallback={'sites': 0})
            from cveFeed import late_facts
            from cveFeed.tasks import correlate_cves
            late_facts.for_scan(scan)  # as in an outside scan (``discovery``)
            _stage(scan, 'CVE correlation', 'cve_correlation', lambda: correlate_cves(scan_history_id=scan.id),
                   fallback={'subdomains': 0, 'matches': 0})
            _stage(scan, 'Nuclei targeted pass (internal Sentinel)', 'nuclei_targeted_scan',
                   lambda: nuclei_scan.run_targeted_nuclei(scan.id, stream=stream('nuclei_targeted'), provider=provider), fallback={'targets': 0})
    failed_names = list(ScanActivity.objects.filter(scan_of=scan, status=FAILED).order_by('id').values_list('name', flat=True))
    status = FAILED if nmap.get('error') else SUCCESS
    error = nmap.get('error') or (('Failed stages: ' + ', '.join(failed_names)) if failed_names else '')
    # never queued again through the host pipeline, which is for hosts outside: an internal target has its own cadence
    unfinished = scanner_wait.settle_run(missed, {}).replace(f' {scanner_wait.QUEUED_AGAIN}', '') if status == SUCCESS else ''
    error = '. '.join(filter(None, [error, unfinished]))
    from cveFeed import kept_findings
    with transaction.atomic():  # what no check looked for again moves as the scan ends (``kept_findings``)
        ended = SCAN.move(ScanHistory.objects.filter(pk=scan_id), status, stop_scan_date=timezone.now(), error_message=(error or '')[:290] or None)
        if ended and status == SUCCESS:
            kept_findings.carry(scan)
    if not ended:
        # a person stopped it while a stage ran (the stop is final: cvengine.state_machines.SCAN); say so instead of a result it no longer has
        activity.settle(running, 'skipped', message=f'Internal scan of {ip} was stopped')
        return {'scan_id': scan_id, 'status': 'aborted'}
    activity.settle(running, 'done' if status == SUCCESS else 'failed',
                    message=(f'Internal scan of {ip} finished: {nmap.get("ports", 0)} service(s) found{("; " + error) if error else ""}' if status == SUCCESS
                             else f'Internal scan of {ip} failed: {error}'))
    return {'scan_id': scan_id, 'status': status, 'error': error or '', 'failed_stages': failed_names, 'nmap': nmap}


def _register():
    from agentapi import stage_runs
    stage_runs.adapter('pipeline.internal', queue='discovery_queue')(_resume_internal)


_register()
