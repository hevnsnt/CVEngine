"""The template passes over everything discovery found, info severity included, streamed into the findings table.

Targets are every discovered host plus its IPs, and host:port for each open port discovery reported on a
non-default port, so every service is probed rather than just the front door. Nothing here runs a scan tool: every pass takes a ``stream``
(``agentapi.sentinel_dispatch.wrap_nuclei_stream``) that hands the targets to a Sentinel, and with no scanner able to take the work the stream
raises ``ScannerUnavailable`` and the targets stay due. This module builds the target list, names the template policy in force, and turns the lines a
Sentinel reported into findings. The server keeps no copy of the templates: the Sentinel builds the approved set from its own baked templates and the
template index of the scanner library (``cvengine_scanner.template_index``), which is also what this server reads about them.
"""
import hashlib
import logging
import os
import re
import tempfile
from urllib.parse import urlparse

from cvengine_scanner.flags import NUCLEI_DEFAULT_PORTS, host_of

from cveFeed import ledger, safe_tools, tech_links

logger = logging.getLogger(__name__)

NUCLEI_CHUNK = 100  # targets handed to a stream per call: the ledger is written after each call, so a failure part way marks only the later ones
# A run's flags and the ports a bare host is probed on are the scanner library's (cvengine_scanner.flags), shared with every Sentinel.
TEMPLATE_POLICY_REV = 'readonly-5'  # readonly-5 also reads a pw field, a multipart password part, a body written inside a string and a URL-encoded field name; readonly-3 also refused a template that sends a credential of its own (a fixed Authorization or Cookie header, a user name in a URL)
ALL_TEMPLATES_REV = 'all-5'  # all-5 also reads a pw field, a multipart password part, a body written inside a string and a URL-encoded field name, and (with credential checks off) leaves out a template it cannot parse; all-1 ran default-login and bruteforce templates; all-2 left them out unless a person allowed them; all-3 also left out a fixed credential header or user name in a URL; all-4 also a fixed password in a body, a placeholder over a fixed value, and the default-login and bruteforce tags themselves (``all-4-cred`` lifts all of it)


def policy_rev():
    """The template policy in force: part of every coverage key, so changing the setting makes hosts due for the other set."""
    from cveFeed import validation
    if validation.all_templates_allowed():
        return f'{ALL_TEMPLATES_REV}-cred' if validation.credential_checks_allowed() else ALL_TEMPLATES_REV
    return TEMPLATE_POLICY_REV


def policy_flags():
    """``(read_only, allow_credentials)`` of the policy in force, as the template index reads them (``cvengine_scanner.template_index.policy_problem``)."""
    from cveFeed import validation
    return not validation.all_templates_allowed(), validation.credential_checks_allowed()


def approved_revision():
    """A short name of the approved template set in force: the policy and the template index it is read from (a new release, a new rule or another policy
    is another set, so the hosts are due for it). Raises ``RuntimeError`` when the installed scanner library has no template index: no nuclei work can be
    planned without one, and nothing falls back to a set this server would have to keep."""
    from cvengine_scanner import template_index
    index = template_index.load()
    if not index['templates']:
        raise RuntimeError('the installed Sentinel library has no nuclei template index')
    from cveFeed import held_templates, outside_checks
    # what was judged and what the owner allows are part of the set (cveFeed.held_templates)
    allowed = (f':{held_templates.revision()}' + (':owner' if outside_checks.owner_allows() else '') + (':unjudged' if outside_checks.unjudged_allowed() else '')
               + (':logins' if held_templates.logins_allowed() else ''))
    return hashlib.sha256(f'{policy_rev()}:{index["sha256"]}{allowed}'.encode()).hexdigest()[:12]


SMALL_SET = 'small'  # the end of a coverage key: the pass ran the read-only set an older Sentinel can follow, not the full judged one


def full_set(project):
    """Whether the weekly pass of ``project`` is sent with the full judged set now: a Sentinel that would take it can be told which templates to leave out
    (``sentinel_broker.reviewed_scanner``), or the owner allowed every template."""
    from agentapi import sentinel_dispatch
    from cveFeed import outside_checks
    return outside_checks.unjudged_allowed() or sentinel_dispatch._knows_reviewed(project, 'nuclei_deep')


def cve_service(cve_id):
    """Coverage key changes when this CVE's selected template or execution policy changes."""
    from cveFeed.validation import resolve_template, template_fingerprint
    template_path, _ = resolve_template(cve_id)
    revision = hashlib.sha256(policy_rev().encode() + template_fingerprint(template_path).encode()).hexdigest()[:10]
    return f'nuclei-cve:{cve_id}:{revision}'[:64]


def build_targets(hostnames, ips, ports):
    """Pure: the target list of a template pass. ``ports`` is an iterable of (host, port)."""
    targets = []
    seen = set()

    def add(t):
        if t and t not in seen:
            seen.add(t)
            targets.append(t)
    for h in sorted(hostnames):
        add(h)
    for ip in sorted(ips):
        add(ip)
    for host, port in sorted(ports):
        if port not in NUCLEI_DEFAULT_PORTS:
            add(f'{host}:{port}')
    return targets


def scan_targets(scan):
    """Hostnames, IPs and (host, port) pairs discovered for ``scan``."""
    from startScan.models import Subdomain, open_ports
    from targetApp.target_types import blocked_address, internal_scope_active, is_scannable_ip, sentinel_only_target
    from cveFeed.exclusions import excluded_names, normalize
    hostnames, ips, ports = set(), set(), set()
    internal = internal_scope_active()  # an internal scan (cveFeed.internal_scan) may target the project's own internal addresses: its stream is a Sentinel's
    banned = excluded_names(scan.domain.project_id)  # hosts the organization excluded for good: never a target
    from cveFeed.archive_rediscovery import archived_names
    banned = banned | archived_names(scan.domain.project_id)
    from cveFeed.bounty_gate import Gate
    gate, project = Gate(blocked=()), scan.domain.project_id  # a bug bounty program's scope: a host it does not name, or an address it excludes, is never a target of any stage
    subs = [s for s in Subdomain.objects.filter(scan_history=scan).prefetch_related('ip_addresses__ports')
            if not (banned and normalize(s.name) in banned) and gate.allows(project, s.name, unattended=False)
            and (not scan.domain.exact_host_only() or scan.domain.includes_host(s.name))]  # =example.com: only that host is ever a target
    # a discovered name is attacker-controlled DNS, and this server looks none up: the Sentinel judges every address a name resolves to when it runs, and an
    # outside pass is sent as external work (``sentinel_dispatch._nuclei_target``), so a name that points inside is refused there and named, never scanned
    for sub in subs:
        if blocked_address(sub.name, project=scan.domain.project_id) and not (internal and sentinel_only_target(sub.name, scan.domain.project_id)):
            continue  # a host named by an address is judged as that address (no lookup: a name is judged by the Sentinel)
        hostnames.add(sub.name)
        for ip in sub.ip_addresses.all():
            if gate.refusal(project, ip.address, unattended=False, derived=True):
                continue
            if ip.is_cdn:  # a shared edge address belongs to the platform and its other customers: the sweeps never aim at it either
                continue
            if not is_scannable_ip(ip.address, project=scan.domain.project_id) and not (
                    internal and sentinel_only_target(ip.address, scan.domain.project_id)):
                continue
            ips.add(ip.address)
            for port in open_ports(ip):
                if not safe_tools.syn_only(port.number):  # an industrial controller gets no request of any template either
                    ports.add((sub.name, port.number))
    return hostnames, ips, ports


def reuse_findings(scan, project, targets):
    """Move this project's existing findings for the hosts of ``targets`` (scanned recently by another scan) onto ``scan``, so the scan's findings
    page is complete and each finding stays one row. The newest row of each finding (``finding_lifecycle.IDENTITY`` on one host) is re-pointed at
    this scan, the way a scan that sees the finding again moves it: its id, status, history, links, comments and AI triage stay with it, and a
    closed finding stays closed. A reuse is not a new sighting, so ``seen_again`` is not called. Older copies of the same finding are left for
    ``manage.py dedupe_findings``. Returns (findings moved, hosts they were on)."""
    from django.db import IntegrityError, transaction
    from cveFeed import not_seen
    from cveFeed.finding_lifecycle import IDENTITY
    from startScan.models import Subdomain, Vulnerability
    hosts = {host_of({'host': t}) for t in targets}
    hosts.discard('')
    if not hosts:
        return 0, 0
    mine = {s.name: s for s in Subdomain.objects.filter(scan_history=scan, name__in=hosts)}

    def key(row):
        return (row['subdomain__name'] or '',) + tuple(row[k] or '' for k in IDENTITY)

    rows = Vulnerability.objects
    have = {key(r) for r in rows.filter(scan_history=scan).values('subdomain__name', *IDENTITY)}
    # every scan used to store its own copy of a finding, so the newest row comes first and older ones are skipped. One a newer scan holds stays there
    source = rows.filter(target_domain__project_id=project, subdomain__name__in=hosts).exclude(scan_history=scan).exclude(scan_history_id__gt=scan.pk).exclude(not_seen.q()) \
        .order_by('-id').values('id', 'subdomain__name', *IDENTITY)
    moved, moved_hosts = 0, set()
    for row in source.iterator(chunk_size=500):
        if key(row) in have:
            continue
        have.add(key(row))
        host = row['subdomain__name']
        try:
            with transaction.atomic():
                rows.filter(pk=row['id']).update(scan_history=scan, target_domain=scan.domain, subdomain=mine.get(host), endpoint=None)
        except IntegrityError:  # this scan filed the same finding meanwhile
            continue
        moved += 1
        moved_hosts.add(host)
    return moved, len(moved_hosts)


def _shown_here(scan, project, targets):
    """``reuse_findings`` for a scan that has finished (the weekly pass files on one). The pages read finished scans only, so a running one moves nothing: its
    findings follow in the transaction that ends it (``cveFeed.kept_findings``), and a scan that is stopped takes none off the host. Returns what it says either
    way: (findings, hosts they are on)."""
    from cvengine.state_machines import SUCCESS
    from startScan.models import ScanHistory, Vulnerability
    if ScanHistory._base_manager.filter(pk=scan.pk, scan_status=SUCCESS).exists():
        return reuse_findings(scan, project, targets)
    from cveFeed import not_seen
    hosts = {host_of({'host': t}) for t in targets} - {''}
    names = list(Vulnerability.objects.filter(target_domain__project_id=project, subdomain__name__in=hosts, source='nuclei', open_status=True,
                                              scan_history_id__lt=scan.pk).exclude(not_seen.q()).values_list('subdomain__name', flat=True))
    return len(names), len(set(names))


def _looked_at(chunk, stream):
    """The targets of ``chunk`` this very run looked at, as ``record_reached`` counts them (asked before it: that empties ``stream.not_checked``). One answered by
    an earlier run is not among them: what that run did not see was noted then."""
    partly = {str(row.get('target') or '').strip().lower() for row in getattr(stream, 'not_checked', ()) if isinstance(row, dict)}
    other = set().union(*(getattr(stream, name, None) or () for name in ('unreached', 'waiting', 'known', 'refused')))
    return [t for t in chunk if t not in other and t.strip().lower() not in partly]


def _not_seen_again(scan, project, looked_at, stream, reported, tags, severities):
    """Note the findings a pass over ``looked_at`` asked for and did not report (``cveFeed.not_seen``)."""
    from cveFeed import not_seen, nuclei_services
    if looked_at:
        not_seen.after_pass(project, looked_at, reported, tags, severities, getattr(stream, 'reviewed', False) is True, nuclei_services.labels_for(scan, looked_at),
                            answered=getattr(stream, 'answered', None) or (), callbacks=getattr(stream, 'callbacks', None) or ())


def _waiting_message(exc, left):
    """What a template stage says when no scanner could take its work: it names the scanner kind, never memory, and that the targets stay due. A task this
    server ended itself says why instead."""
    from agentapi.sentinel_dispatch import CANCELED
    left_due = f'the {left} target{"s" if left != 1 else ""} stay{"" if left != 1 else "s"} due until one can'
    if str(getattr(exc, 'why', '') or '').startswith(CANCELED):
        return f'{exc.why}; {left_due[:-len(" until one can")]}'
    return f'no scanner could take this work ({exc.kind}); {left_due}'


def _echo_ports(subs):
    """``{(name or address, port)}`` of the ports the port scan named ``echo`` on ``subs``' addresses: a protocol template that matched one of them
    matched its own payload (cveFeed.nuclei_fp)."""
    from startScan.models import IpAddress
    ids = {ip.pk for sub in subs for ip in sub.ip_addresses.all()}
    if not ids:
        return set()
    rows = set(IpAddress.objects.filter(pk__in=ids, ports__service_name__iexact='echo').values_list('address', 'ports__number'))
    out = {(address, number) for address, number in rows if address and number}
    for sub in subs:
        out |= {(sub.name, number) for ip in sub.ip_addresses.all() for address, number in rows if address == ip.address and number}
    return out


def backed_off(service, targets, project):
    """The targets of ``targets`` a Sentinel only partly checked within the last day (``ledger.failed_service``): not asked again before that day is over."""
    from cveFeed import ledger
    return set(ledger.fresh(ledger.failed_service(service), targets, project))


def no_check_held(service, targets, project):
    """The targets of ``targets`` a Sentinel answered "no check exists for this service" for within the last week (``ledger.nocheck_service``): not asked again before then."""
    from cveFeed import ledger
    return set(ledger.fresh(ledger.nocheck_service(service), targets, project))


def _is_no_check(row):
    from agentapi.sentinel_dispatch import NO_CHECK_REASON
    return isinstance(row, dict) and str(row.get('reason') or '').strip().lower() == NO_CHECK_REASON


def record_reached(service, chunk, project, scan, stream):
    """Write the ledger for one chunk the stream returned from, once everything it yielded is stored: the targets it reached as done, the ones it could not (a name that did not resolve, a host
    the Sentinel could not connect to: ``stream.unreached``, and a port it only partly checked: ``stream.not_checked``) as failed. A pass that finds nothing on a host it never reached is not a clean host."""
    from cveFeed import ledger
    if getattr(stream, 'stored', None):
        stream.stored()  # the caller has stored what the stream yielded (that is when it calls this): the once-a-day guard may count the work as done
    waiting = getattr(stream, 'waiting', None)  # the same work is under way elsewhere: neither done nor failed, it stays due
    if isinstance(waiting, set) and waiting:
        chunk = [t for t in chunk if t not in waiting]
    # a port the Sentinel only partly checked (``stream.not_checked``: out of time part way, some template runs failed) was not scanned either: it stays due
    rows = [row for row in getattr(stream, 'not_checked', ()) if isinstance(row, dict)]
    # a port of a service no allowlisted template speaks to (postgres, ldap...) was not checked because nothing can check it, not because a check failed: it is
    # not failed and not covered, and it is held for a week under its own key. The library before that fix also names it in ``unreached``: that does not fail it.
    no_check = {str(row.get('target') or '').strip().lower() for row in rows if _is_no_check(row)}
    partly = {str(row.get('target') or '').strip().lower() for row in rows} - no_check
    unreached = {t for t in chunk if (t in getattr(stream, 'unreached', ()) or t.strip().lower() in partly) and t.strip().lower() not in no_check}
    held_back = [t for t in chunk if t.strip().lower() in no_check]
    ledger.record(service, [t for t in chunk if t not in unreached and t not in held_back], project, scan)
    if held_back:
        ledger.record(ledger.nocheck_service(service), held_back, project, scan)
        from cveFeed import activity
        shown = '; '.join(held_back[:5]) + (f' and {len(held_back) - 5} more' if len(held_back) > 5 else '')
        activity.log('run_check', f'No nuclei check exists for the service on {len(held_back)} port(s): {shown}. They are not counted as checked by nuclei and are not asked again for '
                     f'{ledger.ttl_label(ledger.nocheck_service(service))}.', project=getattr(project, 'pk', project), scan_id=getattr(scan, 'pk', scan), status='done')
        stream.not_checked = [row for row in getattr(stream, 'not_checked', ()) if not (isinstance(row, dict) and str(row.get('target') or '').strip().lower() in no_check and _is_no_check(row))]
    if unreached:
        ledger.record(service, sorted(unreached), project, scan, 'failed')
    retry_later = sorted(t for t in chunk if t.strip().lower() in partly)
    if retry_later:  # only partly checked: due again, but not before a day has gone by (the ledger's failed-row back-off, ``nuclei-failed``), however many scans ask
        ledger.record(ledger.failed_service(service), retry_later, project, scan)
    _report_not_checked(stream, chunk, project, scan)
    refused = sorted(t for t in unreached if t in getattr(stream, 'refused', ()))
    if refused:  # a name that now points at an address no scanner may touch: say so, or the host reads as a scan that failed for no reason
        from cveFeed import activity
        shown = ', '.join(refused[:5]) + (f' and {len(refused) - 5} more' if len(refused) > 5 else '')
        activity.log('run_check', f'Not scanned: resolves to a refused address ({shown}). The name now points at an address that is never scanned '
                     '(this computer, a private network or a cloud metadata address); fix its DNS record or exclude the host.',
                     project=getattr(project, 'pk', project), scan_id=getattr(scan, 'pk', scan))
    return unreached


def _report_not_checked(stream, chunk, project, scan):
    """Say in the activity feed which ports of ``chunk`` the scanner did not fully check and why (``stream.not_checked``, from the Sentinel's result): a port\
    nuclei skipped is never skipped in silence. Each is written once."""
    from cveFeed import activity
    rows = [row for row in getattr(stream, 'not_checked', ()) if row.get('target') in chunk]
    if not rows:
        return
    shown = '; '.join(f"{row['target']} ({row.get('reason') or 'not fully checked'})" for row in rows[:5])
    more = f' and {len(rows) - 5} more' if len(rows) > 5 else ''
    activity.log('run_check', f'Nuclei did not fully check {len(rows)} port(s): {shown}{more}. They stay due and are scanned again on the next run.', project=project,\
                 scan_id=getattr(scan, 'id', None), status='done')
    stream.not_checked = [row for row in stream.not_checked if row not in rows]


def _chunk_size(stream, total):
    """Targets handed to ``stream`` per call: ``NUCLEI_CHUNK`` at a time. The Sentinel wrapper (``agentapi.sentinel_dispatch.wrap_nuclei_stream``)
    splits each call into 64-target chunk tasks and runs them side by side, so it is handed enough to fill its window (``MAX_ADDRESSES`` times
    ``CVENGINE_STAGE_PARALLEL``, 256 by default) and no more: the ledger is written after each call, so a failure part way marks only the targets
    of the calls that did not finish. ``CVENGINE_STAGE_PARALLEL=1`` keeps the serial, 100 at a time, behaviour exactly."""
    if getattr(stream, 'chunks_itself', False):
        from agentapi import stage_runs
        if stage_runs.current() is not None:
            # the stage waits on Sentinels without its worker (agentapi.stage_runs): one call takes every target, the wrapper sends them in
            # windows across its passes and the findings are saved once, when every chunk is in
            return max(1, total)
        from agentapi.sentinel_dispatch import MAX_ADDRESSES, stage_parallel
        if stage_parallel() > 1:
            return max(NUCLEI_CHUNK, MAX_ADDRESSES * stage_parallel())
    return NUCLEI_CHUNK


@ledger.reads
def _run_nuclei(scan_id, stream, tags=None, targets=None, severities=None, service_override=None, force=False):
    """Run the template pass over the scan's discovered assets (through ``stream``, a Sentinel) and persist every result. Returns a summary dict.
    ``tags`` narrows the template set to a focused pass (see cveFeed.nuclei_templates); omitted, this
    is the blanket info-severity-and-up pass over every default template. Targets this project's pass already covered
    inside the TTL are not scanned again (see cveFeed.ledger): their existing findings are copied into this scan instead.
    ``targets`` replaces the scan's whole target list (the targeted pass runs one group of hosts at a time) and
    ``severities`` narrows what is reported."""
    from cveFeed import activity, ledger, nuclei_fp, template_gates
    from cveFeed.models import DiscoveryEvent
    from cvengine.resources import ScannerUnavailable
    from cvengine.definitions import NUCLEI_SEVERITY_MAP
    from cvengine.tasks import parse_nuclei_result, save_vulnerability
    from startScan.models import ScanHistory, Subdomain

    scan = ScanHistory.objects.select_related('domain').get(pk=scan_id)
    domain, project = scan.domain, scan.domain.project_id
    targets = list(targets) if targets is not None else build_targets(*scan_targets(scan))
    if not targets:
        activity.log('run_check', f'Nuclei skipped for {domain.name}: discovery found nothing to scan', project=project)
        return {'targets': 0, 'findings': 0}
    service = service_override or (ledger.nuclei_tag_service(tags) if tags else 'nuclei')
    covered = set() if force else ledger.fresh(service, targets, project)
    held = set() if force else backed_off(service, [t for t in targets if t not in covered], project)
    nothing = set() if force else no_check_held(service, [t for t in targets if t not in covered and t not in held], project)  # no check exists for them: asked again after a week
    todo = [t for t in targets if t not in covered and t not in held and t not in nothing]
    if held:
        activity.log('run_check', f'Nuclei on {domain.name}: {len(held)} target(s) were only partly checked in the last {ledger.ttl_label(ledger.failed_service(service))} '
                     'and are asked again after that', project=project, scan_id=scan.id)
    counts = {name: 0 for name in ('info', 'low', 'medium', 'high', 'critical', 'unknown')}
    new = 0
    reused = hosts_reused = 0
    if covered:
        reused, hosts_reused = _shown_here(scan, project, [t for t in targets if t in covered])
        if reused:
            activity.log('run_check', f'Nuclei on {domain.name}: reused {reused} finding(s) on {hosts_reused} host(s) scanned in '
                         f'the last {ledger.ttl_label(service)}', project=project, scan_id=scan.id)
    if not todo:
        activity.log('run_check', f'Nuclei skipped for {domain.name}: all {len(targets)} targets were scanned in the last '
                     f'{ledger.ttl_label(service)}' + (f' (or only partly checked, and asked again after a day)' if held else ''), project=project, scan_id=scan.id)
        return {'targets': len(targets), 'findings': 0, 'reused': reused, **counts}

    # one lookup table per run instead of two queries per result line
    subs = list(Subdomain.objects.filter(scan_history=scan).prefetch_related('ip_addresses'))
    by_name, by_ip = {}, {}
    for sub in subs:
        by_name.setdefault(sub.name, sub)
        for ip in sub.ip_addresses.all():
            by_ip.setdefault(ip.address, sub)
    screen = nuclei_fp.RunScreen(echo_ports=_echo_ports(subs), project=project, scan=scan)
    from cveFeed.panel_versions import Collector
    panels = Collector()  # an info-level panel hit's extracted version is a version reading of the host too (cveFeed.panel_versions)
    from cveFeed import stored_pages
    seen_pages = stored_pages.Collector()  # when the page of each finding was read, so a decision can read a version from it
    reported = set()  # the findings this pass reported: any other one it asked for was not seen again (``_not_seen_again``)

    def save(line):
        nonlocal new
        try:
            data = parse_nuclei_result(line)
        except (KeyError, TypeError):
            return
        if screen.is_unscreened(line):  # its control read could not be made: kept, and not claimed to be a real answer rather than a catch-all page
            data['tags'] = [*(data.get('tags') or []), nuclei_fp.UNSCREENED_TAG]
        host = host_of(line)
        sub = by_name.get(host) or by_ip.get(host)
        if template_gates.held_back(line, sub):
            return  # a template that matches patched releases too, on a host whose release is patched
        vuln, created = save_vulnerability(
            target_domain=domain, scan_history=scan, subdomain=sub,
            http_url=line.get('matched-at') or line.get('host') or host, **data)
        reported.add(vuln.pk)
        if not created and not screen.is_unscreened(line):
            nuclei_fp.screened(vuln)  # a hit an earlier run could not screen passed the screen now: it leaves the review queue
        panels.offer(line, sub)
        seen_pages.offer(line, sub, vuln)
        sev = line.get('info', {}).get('severity', 'unknown')
        counts[sev if sev in counts else 'unknown'] += 1
        if created:
            new += 1
            DiscoveryEvent.objects.create(scan=scan, domain=domain, type='FINDING', label=f"{data['name']} ({sev})",
                                          host=host, module='nuclei')
            if NUCLEI_SEVERITY_MAP.get(sev, -1) >= 2:  # medium and up deserve a line in the AI feed
                activity.log('validate', f"Nuclei confirmed {data['name']} ({sev}) on {host}",
                             project=project, severity=sev)

    scanned = []
    # a target another pipeline of this project is scanning right now is left to it
    with ledger.claim_many(f'{service}@{project}', todo) as won:
        won_targets = [t for t in todo if t in set(won)]
        if not won_targets:
            activity.log('run_check', f'Nuclei skipped for {domain.name}: its targets are being scanned by another scan',
                         project=project, scan_id=scan.id)
            return {'targets': len(targets), 'findings': 0, 'reused': reused, **counts}
        message = (f'Nuclei is running a focused pass for {domain.name} ({", ".join(sorted(tags))}), scan #{scan.id}' if tags else
                   f'Nuclei is scanning {len(won_targets)} targets for {domain.name}, info severity and up, scan #{scan.id}')
        if covered:
            message += f' ({len(covered)} already scanned in the last {ledger.ttl_label(service)})'
        running = activity.log('run_check', message, project=project, status='running', scan_id=scan.id)
        chunk_size = _chunk_size(stream, len(won_targets))
        try:
            for start in range(0, len(won_targets), chunk_size):
                chunk = won_targets[start:start + chunk_size]
                with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as f:
                    f.write('\n'.join(chunk) + '\n')
                    path = f.name
                try:
                    kwargs = ({'tags': tags} if tags else {})
                    if severities:
                        kwargs['severities'] = severities
                    screen.reset()  # a retried chunk sends its protocol matches again
                    lines = [line for line in stream(path, **kwargs) if isinstance(line, dict)]
                    screen.prefetch(lines)  # the control reads the chunk's error pages need, by a Sentinel (ScannerUnavailable: the chunk stays due)
                    for line in lines:
                        if screen.offer(line) == 'keep':  # an echo or a catch-all answer is set aside (cveFeed.nuclei_fp)
                            save(line)
                    for line in screen.release():  # protocol matches, judged with the chunk's other matches on their port
                        save(line)
                    panels.flush()  # the chunk's panel versions, stored and their hosts correlated again
                    seen_pages.flush()
                    known = getattr(stream, 'known', None)
                    if known:  # answered by a run of the last day that stored its findings: they are shown on this scan too, as for the ledger's own
                        again = _shown_here(scan, project, known)
                        reused, hosts_reused = reused + again[0], hosts_reused + again[1]
                finally:
                    os.unlink(path)
                looked_at = _looked_at(chunk, stream)
                record_reached(service, chunk, project, scan, stream)
                _not_seen_again(scan, project, looked_at, stream, reported, tags, severities)
                scanned += chunk
        except ScannerUnavailable as exc:  # no scanner could take it and this kind may not run here: not the targets' failure, they stay due
            logger.warning('nuclei for scan %s is waiting for a scanner: %s', scan_id, exc)
            message = _waiting_message(exc, len([t for t in won_targets if t not in set(scanned)]))
            activity.settle(running, 'done', message=f'Nuclei for {domain.name} is waiting: {message}')
            return {'targets': len(targets), 'findings': new, 'reused': reused, 'skipped': message, **counts}
        except Exception as exc:  # noqa: BLE001
            logger.exception('nuclei failed for scan %s', scan_id)
            ledger.record(service, [t for t in won_targets if t not in set(scanned)], project, scan, 'failed')
            activity.settle(running, 'failed', message=f'Nuclei failed for {domain.name}: {exc}')
            return {'targets': len(targets), 'findings': new, 'reused': reused, 'error': str(exc)}
    set_aside = screen.summary()
    activity.settle(running, 'done', message=(
        f"Nuclei finished {domain.name}: {new} finding{'s' if new != 1 else ''} "
        f"({counts['critical']} critical, {counts['high']} high, {counts['medium']} medium, "
        f"{counts['low']} low, {counts['info']} info)" + (f'; set aside as scanner artifacts: {set_aside}' if set_aside else '')
        + (f'; {screen.unscreened} kept unscreened (the control read for a catch-all page could not be made)' if screen.unscreened else '')), **counts)
    out = {'targets': len(targets), 'findings': new, 'reused': reused, **counts}
    if screen.dropped:
        out['set_aside'] = dict(screen.dropped)
    if screen.unscreened:
        out['unscreened'] = screen.unscreened
    return out


def _without_credential_tags(scan_id, tags):
    """``(tags, skip)``: a focused pass never names a credential tag (``nuclei_templates.refused_tags``) while credential checks are off. ``skip`` is True when the
    pass asked for nothing else: it must not fall back to every template, so it does not run."""
    if not tags:
        return tags, False
    from cveFeed import activity
    from cveFeed.nuclei_templates import refused_tags
    refused = refused_tags()
    kept = [t for t in tags if t not in refused]
    if len(kept) == len(tags):
        return tags, False
    if not kept:
        from startScan.models import ScanHistory
        scan = ScanHistory.objects.select_related('domain').get(pk=scan_id)
        activity.log('run_check', f'Nuclei focused pass skipped for {scan.domain.name}: it asked only for checks that send credentials ({", ".join(sorted(tags))}), '
                     'which are off (Settings > Scan policy)', project=scan.domain.project_id, scan_id=scan.id)
        return kept, True
    return kept, False


def run_nuclei(scan_id, stream, tags=None, targets=None, severities=None, service_override=None, force=False):
    """``_run_nuclei``, then, when the scan's target has a stored sign-in (cveFeed.auth_checks), the same selection again for the hosts that
    sign-in covers, on the built-in scanner only (cveFeed.auth_nuclei). A target with none runs exactly as before."""
    from cveFeed import auth_nuclei, ledger
    tags, skip = _without_credential_tags(scan_id, tags)
    if skip:
        return {'targets': 0, 'findings': 0}
    scope = auth_nuclei.scope_for_scan(scan_id)
    if scope is None:
        return _run_nuclei(scan_id, stream, tags, targets, severities, service_override, force=force)
    from startScan.models import ScanHistory
    scan = ScanHistory.objects.select_related('domain').get(pk=scan_id)
    targets = list(targets) if targets is not None else build_targets(*scan_targets(scan))
    out = _run_nuclei(scan_id, stream, tags, targets, severities, service_override, force=force)
    out['authenticated'] = auth_nuclei.run_authenticated(scan, scope, targets, stream, tags=tags, severities=severities,
                                                         service=service_override or (ledger.nuclei_tag_service(tags) if tags else 'nuclei'), force=force)
    return out


LIGHT_SERVICE = 'nuclei-light'


# Templates that name the product in the matcher, not in the template: the template's own name ("WAF Detection", "Favicon Detection") says what
# kind of fact it is, and the vendor or product is the matcher that fired. Their extracted value is not a version (a favicon template extracts
# the icon's hash), so none is appended.
MATCHER_NAMED = re.compile(r'(^|-)(waf-detect|waf-detection|favicon-detect|favicon-detection)$')


def tech_name_from(line):
    """The technology a ``http/technologies`` result names. The tech-detect template reports it as the matcher; the others
    are named for it ("Nginx version", "Apache detect"), with an extracted version appended as ``Name:1.2``. The WAF and favicon
    templates name the product by matcher (a result without one names nothing: "WAF" alone says that something blocks, not what)."""
    info = line.get('info') or {}
    template = str(line.get('template-id') or '')
    matcher = str(line.get('matcher-name') or '').strip()
    if MATCHER_NAMED.search(template):
        return matcher[:100]
    if template == 'tech-detect' and matcher:
        name = matcher
    else:
        name = re.sub(r'\s+(version|detect|detected|detection|server|fingerprint)$', '', (info.get('name') or '').strip(), flags=re.I)
        for _ in range(3):  # "Microsoft IIS version detect": the template words left before the last one ("Server" only ever as the last)
            stripped = re.sub(r'[\s:–-]+(version|detect|detected|detection|fingerprint)$', '', name, flags=re.I).strip()
            if stripped == name or not stripped:
                break
            name = stripped
        name = re.sub(r'[\s:–-]+$', '', name)  # "AWS Service - Detection" leaves a dangling dash
    from cveFeed.correlation import stored_technology_name
    name = (name or '').strip()[:100]
    if stored_technology_name(name) != name:  # a Server-header token ("nginx/1.28.3") is the product and the version it states
        from cveFeed import js_libraries
        return js_libraries.unversioned(stored_technology_name(name))
    # every version the template extracted, read the same way each run: nuclei hands several back in no fixed order, and taking the first
    # made the stored version flip between runs. The highest is kept (the conservative reading: it matches the fewest advisories). A value that
    # is not a bare version ("nginx/1.18.0", "OpenSSL/1.0.2k", "Cleo VLTrader/5.8.0.21", a whole Server header a kval extractor returned) is read
    # for the version that follows the product's own name in it (network_detection.versions_of), never another product's version
    values = [str(v or '').strip() for v in line.get('extracted-results') or []]
    found = {v.lstrip('vV')[:30] for v in values if re.match(r'[vV]?\d', v)}
    named = [v for v in values if v and not re.match(r'[vV]?\d', v)]
    if name and named:
        from cveFeed import network_detection
        found |= {v[:30] for v in network_detection.versions_of({'template-id': template, 'info': {'name': name}, 'extracted-results': named}, name)}
    version = max(found, key=_version_order) if found else ''
    if name and version:
        from cveFeed import js_libraries
        # a JavaScript library's version is read from its own file (cveFeed.js_libraries), never from what a page template extracted
        return js_libraries.unversioned(f'{name}:{version}')
    return name


TECH_SOURCE = tech_links.NUCLEI  # SubdomainTechnology.source of a technology the technology templates named


def tech_cpe_from(line, index=None):
    """The CPE prefix the template of a ``http/technologies`` result names for the technology it reports (``cpe:2.3:a:apache:tomcat``), or '': its
    ``info.metadata`` vendor and product, else its ``classification.cpe``, else those of the installed template of that id
    (``nuclei_templates.technology_products``: a Sentinel's line carries no metadata). A template that names the product by its matcher
    (``tech-detect``, the WAF and favicon templates) names many products, so its metadata says nothing about the one that fired: none (the server
    may derive one from the name: ``TechLinks``, ``tech_links.derived_cpe``)."""
    from cveFeed import nuclei_templates
    template = str(line.get('template-id') or '')
    if not template or matcher_named(template):
        return ''
    if index is None:
        index = nuclei_templates.technology_products()
    vendor, product, part = nuclei_templates.line_metadata(line, index)
    return nuclei_templates.cpe_prefix(vendor, product, part)


def matcher_named(template):
    """Whether a template names the product by the matcher that fired (``tech-detect``, the WAF and favicon templates) rather than in its metadata."""
    return template == 'tech-detect' or bool(MATCHER_NAMED.search(template or ''))


def link_technologies(links, source=TECH_SOURCE, now=None):
    """Write host technology links ``{(subdomain id, technology id): cpe}`` with their ``source`` and ``observed_at`` (``tech_links.link``: a stated
    CPE is written also when the host already had the technology from elsewhere; a link that names none never clears one)."""
    return tech_links.link(links, source, now=now)


def favicon_port(line):
    """The web port whose favicon a ``favicon-detect`` result line is about (its ``matched-at`` URL), or 0 for any other line."""
    if not str(line.get('template-id') or '').startswith('favicon-detect'):
        return 0
    try:
        url = urlparse(str(line.get('matched-at') or ''))
        return (url.port or {'http': 80, 'https': 443}.get(url.scheme, 0)) if url.hostname else 0
    except ValueError:  # a port that is no number
        return 0


class TechLinks:
    """The technology links of the light pass's result lines, written when a chunk is in (``flush``); the stage and an adopted Sentinel result
    (``agentapi.sentinel_adopt``) both read their lines through it. Each line names a technology (``tech_name_from``) with the CPE its template
    states (``tech_cpe_from``, source ``nuclei``); a template that names products by matcher states none, and the CPE the server derives from the
    name (``tech_links.derived_cpe``) is written under ``nuclei:derived``, never over a stated one. ``found`` is ``{host name: {technology names}}``."""

    def __init__(self, products=None):
        from cveFeed import nuclei_templates
        self.products = nuclei_templates.technology_products() if products is None else products
        self.rows, self.derived_of = {}, {}  # one Technology lookup and one derivation per name per pass
        self.stated, self.derived = {}, {}  # {(host id, technology id): cpe}, by source
        self.icons = {}  # {(host id, web port): (host row, {product names its favicon matched})}
        self.found = {}

    def offer(self, line, sub):
        """Take one result line of host row ``sub``; returns the technology name it gave, or ''."""
        from cveFeed import tech_rows
        name = tech_name_from(line)
        if not (name and sub is not None):
            return ''
        if name not in self.rows:
            self.rows[name] = tech_rows.technology(name)  # one row per spelling (cveFeed.tech_rows)
        key = (sub.pk, self.rows[name].pk)
        self.found.setdefault(sub.name, set()).add(name)
        port = favicon_port(line)
        if port:
            self.icons.setdefault((sub.pk, port), (sub, set()))[1].add(name)
        cpe = tech_cpe_from(line, self.products)
        if not cpe and matcher_named(str(line.get('template-id') or '')) and not self.stated.get(key):
            if name not in self.derived_of:
                self.derived_of[name] = tech_links.derived_cpe(name)
            if self.derived_of[name]:
                self.derived[key] = self.derived_of[name]
                self.stated.pop(key, None)  # a derived CPE says more than none
                return name
        if cpe or key not in self.derived:
            self.stated[key] = self.stated.get(key) or cpe  # the CPE the template names (one with a CPE wins)
        if cpe:
            self.derived.pop(key, None)  # a stated CPE outranks a derived one
        return name

    def flush(self):
        if self.stated:
            tech_links.link(self.stated, tech_links.NUCLEI)
        if self.derived:
            tech_links.link(self.derived, tech_links.NUCLEI_DERIVED)
        self.stated.clear()
        self.derived.clear()
        self.store_icons()

    def store_icons(self):
        """Keep each favicon match on the port that served the icon (``vsrc:favicon``), for its service record: the technology link names the host only. An
        icon that two products share names neither, and a name with no CPE (a vendor, a framework, "possibly-dvr") is no product. Never a version."""
        from cveFeed import source_versions
        for (_pk, port), (sub, names) in self.icons.items():
            products = {tech_links.derived_cpe(n) for n in names}
            if len(products) != 1 or not any(products):
                continue
            name = sorted(names)[0]
            reading = source_versions.identity_reading(name, 'favicon-detect', evidence=f'favicon hash of {name}', url='/favicon.ico')
            source_versions.store_port(sub, source_versions.FAVICON_PROBE, port, [reading])
        self.icons.clear()

    def techs(self):
        return {h: sorted(v) for h, v in self.found.items()}


def _version_order(text):
    """A sort key for an extracted version string: its numeric parts, then the text (so equal numbers still order one way every run)."""
    return ([int(p) for p in re.findall(r'\d+', text)[:8]], text)


def reuse_technologies(scan, project, hosts, here=False):
    """Carry the technologies the light pass's last run found on ``hosts`` (``{ledger target: host}``, or host names) onto this scan's rows for
    them: what the rows lack, even when another source already gave them some (``tech_carry.carry``, ``here`` too). Returns how many hosts got any."""
    from cveFeed import tech_carry
    assets = hosts if isinstance(hosts, dict) else {h: h for h in hosts}
    return len(tech_carry.carry(scan, project, assets, LIGHT_SERVICE, here=here))


def keep_last_read(scan, targets=None):
    """The light pass did not read ``targets`` of ``scan`` (all of them when None: no scanner takes the pass): the technologies its last run found at the same
    address stay on the new rows, or their open matches would read as resolved although nobody looked."""
    targets = build_targets(*scan_targets(scan)) if targets is None else list(targets)
    if targets:
        reuse_technologies(scan, scan.domain.project_id, {t: host_of({'host': t}) for t in targets}, here=True)


def printer_targets(targets, ports):
    """The targets of a printer's gentle pass (``cveFeed.internal_scan``): the bare host (nuclei's web templates on 80 and 443) and an http(s) URL
    for each of ``ports`` the scan found, never a ``host:port`` of another port, so no target is ever a raw tcp one."""
    from cvengine_scanner import printers
    out = []
    for target in targets:
        if '://' in target:
            port = urlparse(target).port
            if port is None or (port in ports and not printers.is_print_port(port)):
                out.append(target)
        elif target.count(':') == 1:
            host, _, port = target.partition(':')
            if port.isdigit() and int(port) in ports and int(port) not in (80, 443) and not printers.is_print_port(port):
                out.append(f'http://{host}:{port}')
        else:
            out.append(target)
    return list(dict.fromkeys(out))


@ledger.reads
def run_light_nuclei(scan_id, stream, force=False, printer_ports=None):
    """The light pass: the HTTP and technology templates over every discovered host, quick and low on memory. Each
    technology it detects is stored on the host, with the same Technology rows discovery fills, so search, the CVE correlation
    and the AI see them. Hosts this project's light pass covered inside the TTL are not scanned again: they take the
    technologies recorded then. Returns ``{'targets', 'technologies', 'hosts', 'techs': {host: [names]}}``.

    ``printer_ports`` (a printer's gentle profile) keeps only web targets on those ports (``printer_targets``) and asks the Sentinel for the
    read-only template set with no service label (``printer=True`` on the stream)."""
    from cveFeed import activity, ledger
    from cvengine.resources import ScannerUnavailable
    from startScan.models import ScanHistory, Subdomain
    scan = ScanHistory.objects.select_related('domain').get(pk=scan_id)
    domain, project = scan.domain, scan.domain.project_id
    targets = build_targets(*scan_targets(scan))
    stream_kwargs = {}
    if printer_ports is not None:
        targets = printer_targets(targets, tuple(printer_ports))
        stream_kwargs['printer'] = True
    if not targets:
        activity.log('run_check', f'Nuclei technology pass skipped for {domain.name}: discovery found nothing to scan',
                     project=project, scan_id=scan.id)
        return {'targets': 0, 'technologies': 0, 'hosts': 0, 'techs': {}}
    service = LIGHT_SERVICE
    covered = set() if force else ledger.fresh(service, targets, project)
    held = set() if force else backed_off(service, [t for t in targets if t not in covered], project)  # only partly checked within the day: asked again after it
    todo = [t for t in targets if t not in covered and t not in held]
    reused = reuse_technologies(scan, project, {t: host_of({'host': t}) for t in covered}) if covered else 0
    by_name = {s.name: s for s in Subdomain.objects.filter(scan_history=scan).prefetch_related('ip_addresses')}  # one read of the addresses, not one per host
    by_ip = {}
    for sub in by_name.values():
        for ip in sub.ip_addresses.all():
            by_ip.setdefault(ip.address, sub)
    scanned = []
    links = TechLinks()  # the host links are written once per chunk
    found = links.found
    with ledger.claim_many(f'{service}@{project}', todo) as won:
        won_targets = [t for t in todo if t in set(won)]
        keep_last_read(scan, set(todo) - set(won_targets))  # another scan reads them now, for its own rows
        if not won_targets:
            activity.log('run_check', f'Nuclei technology pass for {domain.name}: ' + (
                f'all {len(targets)} targets were scanned in the last {ledger.ttl_label(service)}' + (' or only partly checked' if held else '') if not todo else
                'its targets are being scanned by another scan') + (f', {reused} host(s) reused' if reused else ''),
                project=project, scan_id=scan.id)
            return {'targets': len(targets), 'technologies': 0, 'hosts': 0, 'techs': {}, 'reused': reused}
        message = f'Nuclei is fingerprinting {len(won_targets)} targets for {domain.name}, HTTP and technology templates, scan #{scan.id}'
        if covered:
            message += f' ({len(covered)} already scanned in the last {ledger.ttl_label(service)})'
        running = activity.log('run_check', message, project=project, status='running', scan_id=scan.id)
        chunk_size = _chunk_size(stream, len(won_targets))
        try:
            for start in range(0, len(won_targets), chunk_size):
                chunk = won_targets[start:start + chunk_size]
                with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as f:
                    f.write('\n'.join(chunk) + '\n')
                    path = f.name
                try:
                    for line in stream(path, **stream_kwargs):
                        links.offer(line, by_name.get(host_of(line)) or by_ip.get(host_of(line)))
                finally:
                    os.unlink(path)
                    links.flush()  # what a killed chunk already saw is kept
                elsewhere = getattr(stream, 'waiting', None)  # this part of the chunk is under way in another task, or rests
                record_reached(service, chunk, project, scan, stream)
                keep_last_read(scan, set(elsewhere) if isinstance(elsewhere, set) else ())
                scanned += chunk
        except ScannerUnavailable as exc:  # no scanner could take it and this kind may not run here: not the targets' failure, they stay due
            logger.warning('nuclei technology pass for scan %s is waiting for a scanner: %s', scan_id, exc)
            keep_last_read(scan, set(won_targets) - set(scanned))
            message = _waiting_message(exc, len([t for t in won_targets if t not in set(scanned)]))
            activity.settle(running, 'done', message=f'Nuclei technology pass for {domain.name} is waiting: {message}')
            return {'targets': len(targets), 'technologies': sum(len(v) for v in found.values()), 'hosts': len(found),
                    'techs': {h: sorted(v) for h, v in found.items()}, 'reused': reused, 'skipped': message}
        except Exception as exc:  # noqa: BLE001 - the pass is best effort, the pipeline carries on
            logger.exception('nuclei technology pass failed for scan %s', scan_id)
            keep_last_read(scan, set(won_targets) - set(scanned))
            ledger.record(service, [t for t in won_targets if t not in set(scanned)], project, scan, 'failed')
            activity.settle(running, 'failed', message=f'Nuclei technology pass failed for {domain.name}: {exc}')
            return {'targets': len(targets), 'technologies': sum(len(v) for v in found.values()), 'hosts': len(found),
                    'techs': {h: sorted(v) for h, v in found.items()}, 'reused': reused, 'error': str(exc)}
    n = sum(len(v) for v in found.values())
    activity.settle(running, 'done', message=(
        f'Nuclei technology pass on {domain.name}: {n} technolog{"ies" if n != 1 else "y"} on {len(found)} host(s)'
        + (f', {reused} host(s) reused' if reused else '')), technologies=n, hosts=len(found))
    return {'targets': len(targets), 'technologies': n, 'hosts': len(found),
            'techs': {h: sorted(v) for h, v in found.items()}, 'reused': reused}


def _target_strings(sub):
    """The nuclei targets for one host: its name, plus host:port for each open port off the web defaults."""
    from startScan.models import open_ports
    out = [sub.name]
    for ip in sub.ip_addresses.all():
        out += [f'{sub.name}:{p.number}' for p in open_ports(ip) if p.number not in NUCLEI_DEFAULT_PORTS and not safe_tools.syn_only(p.number)]
    return list(dict.fromkeys(out))


@ledger.reads
def run_cve_checks(scan, subs, ai=False, cve_runner=None, force=False):
    """For each host of the scan with CVE matches, run the CVE's template (installed, or AI-written and validated) against it.
    Only fire and smoke CVEs, at most MAX_CVES_PER_HOST per host, and a host this project already checked for that CVE inside
    the TTL is left out (unless ``force``: a re-test after a change). ``ai`` is what ``templategen.run_cve_tests`` takes: whether an AI reviewer job may be
    queued for a CVE with no safe installed template (the reviewer container writes the draft; nothing here holds a provider). Every CVE is its own non-fatal step. Returns ``{'cves': n, 'hosts': n, 'vulnerable': [...]}``."""
    from cveFeed import ledger
    from cveFeed.autofire import HOT_TIERS
    from cveFeed.nuclei_templates import MAX_CVES_PER_HOST
    from cveFeed.models import CVEMatch
    from cveFeed.threat import HEAT_RANK
    if cve_runner is None:
        from cveFeed.templategen import run_cve_tests as cve_runner
    project = scan.domain.project_id
    wanted = {}  # cve -> hosts
    per_host = {}
    for m in CVEMatch.objects.filter(subdomain__in=subs).exclude(ai_verdict='not_affected').exclude(distro_status='patched') \
            .select_related('cve_entry', 'subdomain'):
        tier = m.cve_entry.attention_tier  # what is tested follows KEV, exploit, CVSS and EPSS under either heat policy
        if tier in HOT_TIERS:
            # at equal heat a match whose version is in the affected range outranks one with no version to check
            per_host.setdefault(m.subdomain.name, []).append(
                (HEAT_RANK.get(tier, 0), m.version_in_range is True, m.cve_entry.cvss or 0, m.cve_entry))
    for host, items in per_host.items():
        for _rank, _in_range, _cvss, cve in sorted(items, key=lambda i: i[:3], reverse=True)[:MAX_CVES_PER_HOST]:
            wanted.setdefault(cve, []).append(host)
    vulnerable, tested, not_tested = [], set(), set()
    for cve, hosts in wanted.items():
        service = cve_service(cve.cve_id)
        done = set() if force else set(ledger.fresh(service, hosts, project))  # one query per CVE, not one per host
        todo = list(hosts) if force else [h for h in hosts if h not in done]
        if not todo:
            continue
        try:
            outcome = cve_runner(cve, todo, ai=ai, project=project)
        except Exception:  # noqa: BLE001 - one CVE failing must not stop the rest
            logger.exception('CVE check %s failed for scan %s', cve.cve_id, scan.id)
            ledger.record(service, todo, project, scan, 'failed')
            not_tested.update(todo)
            continue
        rows = outcome.get('results', []) if isinstance(outcome, dict) else []
        results = {r.get('host'): r for r in rows if isinstance(r, dict) and r.get('host') in todo}
        done_hosts = [h for h in todo if h in results and not results[h].get('error')]
        failed_hosts = [h for h in todo if h not in results or results[h].get('error')]
        if done_hosts:
            ledger.record(service, done_hosts, project, scan)
        if failed_hosts:
            ledger.record(service, failed_hosts, project, scan, 'failed')
            not_tested.update(failed_hosts)
        tested.update(done_hosts)
        from cveFeed.templategen import is_confirmed
        vulnerable += [(cve.cve_id, h) for h in done_hosts if is_confirmed(results[h])]  # a version-class hit confirms nothing
    return {'cves': len(wanted), 'hosts': len(tested), 'not_tested': len(not_tested), 'vulnerable': vulnerable}


def run_targeted_nuclei(scan_id, stream, provider=False, light_techs=None, cve_runner=None,
                        force_cve_checks=False, force=False):
    """The AI-targeted pass. A profile is built for each host from everything gathered (discovered technologies, port-scan services,
    the database exposure check, the light pass, CVE matches). The AI picks nuclei tags and severities from the tags the
    installed templates use (the static table is the fallback), hosts that share a choice are scanned together so nuclei
    runs once per group, and each CVE matched to a host gets its own template test. Whatever the ledger says was covered
    recently is not run again, except the CVE checks when ``force_cve_checks`` is set (a re-test after a change). ``provider=False``
    means "the AI if one is configured" (its questions are AI jobs for the reviewer container: the pass does not wait for them); None means
    no AI."""
    from cveFeed import activity
    from cveFeed.nuclei_templates import host_profile, plan_targeting, profile_sources
    from startScan.models import ScanHistory, Subdomain
    scan = ScanHistory.objects.select_related('domain').get(pk=scan_id)
    domain, project = scan.domain, scan.domain.project_id
    from cveFeed import ai_jobs
    try:
        ai = provider is not None and ai_jobs.ai_on()
    except Exception:  # noqa: BLE001 - a misconfigured provider means the static table, not a failed scan
        logger.warning('AI settings could not be read for the targeted nuclei pass', exc_info=True)
        ai = False
    hostnames, _ips, _ports = scan_targets(scan)  # the same filter as every other stage: nothing that resolves inside
    subs = [sub for sub in Subdomain.objects.filter(scan_history=scan).prefetch_related(
        'technologies', 'ip_addresses__ports', 'vulnerability_set', 'cve_matches__cve_entry') if sub.name in hostnames]
    if not subs:
        activity.log('run_check', f'Targeted nuclei skipped for {domain.name}: discovery found nothing to scan',
                     project=project, scan_id=scan.id)
        return {'targets': 0, 'findings': 0, 'groups': 0, 'hosts': 0, 'skipped': 0, 'cves': 0}
    by_host = {sub.name: sub for sub in subs}
    light = light_techs or {}
    profiles = {sub.name: host_profile(sub, light.get(sub.name, ())) for sub in subs}
    from agentapi import stage_runs
    # asked once: when the pass waits on Sentinels and a later pass continues it (agentapi.stage_runs), the plan is the one the AI gave first
    ai_notes = []
    groups, skipped = stage_runs.once('targeting_plan', lambda: plan_targeting(profiles, ai, notes=ai_notes, project=project))
    for note in ai_notes[:1]:  # asked once, so said once: a later pass of the run has no notes
        activity.log('run_check', (f'AI nuclei targeting for {domain.name}: {note}' if note.startswith('the AI reviewer container was asked') else
                                   f'AI nuclei targeting for {domain.name} gave no answer: {note}; the scan used the standard templates'),
                     project=project, scan_id=scan.id)
    result = {'targets': 0, 'findings': 0, 'groups': len(groups), 'hosts': len(profiles) - len(skipped), 'skipped': len(skipped),
              'reused': 0}
    errors = []
    if skipped:
        activity.log('run_check', f'Targeted nuclei on {domain.name}: {len(skipped)} host(s) with nothing identified to aim at, '
                     f'left to the CVE checks', project=project, scan_id=scan.id)
    for number, group in enumerate(groups):
        for host in group['hosts'][:5]:
            sources = ', '.join(profile_sources(profiles[host]))
            activity.log('run_check', f'nuclei targeted scan of {host}: {", ".join(group["tags"][:8])}' +
                         (f' (from {sources})' if sources else ''), project=project, scan_id=scan.id)
        if len(group['hosts']) > 5:
            activity.log('run_check', f'nuclei targeted scan of {len(group["hosts"]) - 5} more host(s) with the same tags',
                         project=project, scan_id=scan.id)
        targets = [t for host in group['hosts'] for t in _target_strings(by_host[host])]
        try:
            out = stage_runs.once(f'targeted_group:{number}', lambda: run_nuclei(  # a group a later pass finds done keeps its own counts
                scan_id, stream=stream, tags=group['tags'], targets=targets, severities=list(group['severities']) or None,
                **({'force': True} if force else {})))
        except Exception as exc:  # noqa: BLE001 - one group failing must not stop the others
            logger.exception('targeted nuclei group failed for scan %s', scan_id)
            errors.append(str(exc))
            continue
        result['findings'] += out.get('findings', 0)
        result['reused'] += out.get('reused', 0)
        if out.get('skipped'):  # no scanner could take this group: it was not scanned and stays due
            result['skipped'] = out['skipped']
            continue
        result['targets'] += out.get('targets', 0)
        if out.get('error'):
            errors.append(out['error'])
    try:
        # provider=None is "no AI" for the whole pass; the draft itself is the reviewer container's
        checks = run_cve_checks(scan, subs, ai, cve_runner, force=force_cve_checks)
    except Exception as exc:  # noqa: BLE001
        logger.exception('CVE checks failed for scan %s', scan_id)
        checks = {'cves': 0, 'hosts': 0, 'vulnerable': []}
        errors.append(str(exc))
    result.update(cves=checks['cves'], cve_hosts=checks['hosts'], vulnerable=checks['vulnerable'])
    if errors:
        result['error'] = errors[0][:290]
    return result
