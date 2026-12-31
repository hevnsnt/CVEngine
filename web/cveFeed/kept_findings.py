"""A finding one of our own checks proved stays on its host while nobody looks for it again.

Every scan makes new host rows, and the host page, the heat and the score read those only. A finding reaches the new row when a check reports it again. The checks
of ``SOURCES`` do not always do that: one can be off (``cveFeed.safe_tools``), be done for the week, or have found no Sentinel. What it proved before is then still
the last thing anyone knows, so the open finding is moved onto the new host row (the same row, as when it is seen again: its status, note and assignee stay), and
its description says on which day it was proven, that nobody tested it since, and whether the check is off. The next time the check reports it the sentence is gone.

Not kept: a finding whose address, port or service is gone from the host (``_there``), and one that was tested again and not seen. The SSH inspection, OpenVAS
and node2shell close that one themselves; for WPScan ``_answered`` decides.
"""
import logging
import re
from urllib.parse import urlsplit

from django.db.models import Q

logger = logging.getLogger(__name__)

NODE2SHELL, SSH, WPSCAN, OPENVAS = 'node2shell', 'ssh-probe', 'wpscan', 'openvas'  # Vulnerability.source
SOURCES = (NODE2SHELL, SSH, WPSCAN, OPENVAS)
NOTE = re.compile(r'^Proven on (\d{4}-\d{2}-\d{2})\. ([^\n]+)(?:\n\n|$)')
_PORT = re.compile(r':(\d{1,5})/(tcp|udp)$')
IDENTITY = ('source', 'template_id', 'name', 'http_url', 'matcher_name')


def note_of(description):
    """``{'proven_at', 'why'}`` of a finding that was kept, or None: what the host page says beside it."""
    found = NOTE.match(description or '')
    return {'proven_at': found.group(1), 'why': found.group(2)} if found else None


def _off(row, observation):
    """The switch that is off and keeps the check that proved ``row`` from running, or ''."""
    from cveFeed import openvas_scan, safe_tools, ssh_scan, wpscan_scan
    if row.source == NODE2SHELL:
        switch, needs = safe_tools.NODE2SHELL, True
    elif row.source == SSH:
        switch, needs = safe_tools.SSH, bool({ssh_scan._check_of(line) for line in row.extracted_results or ()} & ssh_scan.LOGIN_CHECKS)
    elif row.source == WPSCAN:
        switch, needs = safe_tools.WPSCAN, wpscan_scan.kind_of(row) in wpscan_scan.ACTIVE_ONLY
    else:
        switch, needs = safe_tools.OPENVAS, observation is not None and openvas_scan.not_run({}, observation.evidence or {})
    return switch if needs and not safe_tools.allowed(switch) else ''


def _describe(row, observation):
    earlier = NOTE.match(row.description or '')
    if earlier:
        day, text = earlier.group(1), row.description[earlier.end():]
    else:
        started = row.scan_history.start_scan_date if row.scan_history_id else None
        when = observation.observed_at if observation is not None else max((d for d in (row.discovered_date, started) if d), default=None)
        day, text = when.date().isoformat() if when else '', row.description or ''
    if not day:
        return row.description
    switch = _off(row, observation)
    why = f'The check that proved it is off now ({switch}=1 switches it on), so it was not tested again since.' if switch else 'It was not tested again since.'
    return f'Proven on {day}. {why}\n\n{text}'


def _endpoint(row):
    """``(address, port, protocol)`` a finding names: the address is '' for one filed under the host name, the port None for one of the host as a whole."""
    url = row.http_url or ''
    if url.startswith('ssh://'):
        address, _colon, number = url[len('ssh://'):].rpartition(':')
        return address, int(number) if number.isdigit() else None, 'tcp'
    if '://' in url:
        try:
            parts = urlsplit(url)
            return '', parts.port or (80 if parts.scheme == 'http' else 443), 'tcp'
        except ValueError:
            return '', None, 'tcp'
    found = _PORT.search(url)
    return ('', int(found.group(1)), found.group(2)) if found else ('', None, 'tcp')


def _there(row, sub):
    """Whether what ``row`` is about is still on the host ``sub``: its address, its open port and, for SSH, the service. A port nobody read is not gone."""
    address, number, protocol = _endpoint(row)
    addresses = [ip for ip in sub.ip_addresses.all() if not address or ip.address == address]
    if not addresses:
        return not address and bool(sub.http_status)
    ports = [p for ip in addresses for p in ip.ports.all() if (p.protocol or 'tcp').startswith(protocol)]
    if number is None or not ports:
        return True
    found = [p for p in ports if p.number == number and p.state == 'open']
    if row.source != SSH:
        return bool(found)
    return any(not _other_service(p) for p in found)


def _other_service(port):
    """Whether a service probe named something else than SSH on ``port``. A name guessed from the port number, or none at all, says nothing."""
    from types import SimpleNamespace

    from cveFeed import ssh_scan
    name = (port.service_name or '').lower()
    if name in ('', 'unknown', 'tcpwrapped') or (port.extra or {}).get('method') != 'probed':
        return False
    return not ssh_scan.is_ssh_port(SimpleNamespace(number=0, service_name=name, product=port.product, banner=port.banner))  # 0: port 22 alone is no answer


def _answered(row, runs, states):
    """Whether a finished WordPress scan after the proof of ``row`` looked for the same thing (and did not report it, or the row would be on its scan)."""
    from cveFeed import safe_tools, wpscan_scan
    state, scan_id = states.get(row.subdomain.name.lower()) or {}, runs.get(row.subdomain.name.lower())
    if state.get('state') == 'not_wordpress':
        return True
    if not scan_id or scan_id < row.scan_history_id or (scan_id == row.scan_history_id and not NOTE.match(row.description or '')):
        return False
    kind = wpscan_scan.kind_of(row)
    if kind in wpscan_scan.ACTIVE_ONLY:
        return safe_tools.allowed(safe_tools.WPSCAN)
    if kind == 'timthumb':  # only the thorough pass looks for these scripts
        return False
    # a component: with vulnerability data the scan asks for every plugin and theme known to be vulnerable, without it only for what the pages name
    return kind in ('config_backup', 'db_export') or state.get('vulnerability_data') == wpscan_scan.VULN_DATA['checked']


def _wordpress(project_id, hosts):
    from cveFeed import ledger, wpscan_scan
    from cveFeed.models import ProbeObservation, ServiceRun
    runs = dict(ServiceRun.objects.filter(service=wpscan_scan.SERVICE, status='done', project_id=project_id, asset__in=[ledger._norm(h) for h in hosts], scan__isnull=False)
                .values_list('asset', 'scan_id'))
    states = {host.lower(): evidence or {} for host, evidence in ProbeObservation.objects.filter(project_id=project_id, host__in=hosts, probe='wpscan', kind='wordpress')
              .values_list('host', 'evidence')}
    return runs, states


def _observations(project_id, hosts):
    """``{(host, template id, address): observation}`` of what OpenVAS found on ``hosts``: when it did, and the family of the test."""
    from cveFeed import openvas_scan
    from cveFeed.models import ProbeObservation
    rows = ProbeObservation.objects.filter(project_id=project_id, host__in=hosts, probe=openvas_scan.PROBE, kind=openvas_scan.OBS_KIND, outcome='found')
    return {(o.host, f'openvas:{(o.evidence or {}).get("oid")}', f'{o.host}:{(o.evidence or {}).get("port")}'): o for o in rows}


def carry(scan, subs=None, sources=SOURCES, here=False, wanted=None):
    """Move the open findings of ``sources`` that an earlier scan holds onto the host rows of ``scan`` (``subs``, default all of them). ``here``: the check just ran
    without its risky part, or is off, so a finding already on this scan's row that is ``wanted`` gets the day too. ``wanted(row)`` narrows the findings.
    Returns how many were kept. Never raises: a scan does not fail for it."""
    try:
        return _carry(scan, subs, sources, here, wanted)
    except Exception:  # noqa: BLE001
        logger.exception('could not keep the proven findings of earlier scans on scan %s', getattr(scan, 'pk', None))
        return 0


def _carry(scan, subs, sources, here, wanted):
    from cveFeed import finding_lifecycle
    from startScan.models import Subdomain, Vulnerability
    if subs is None:
        subs = Subdomain.objects.filter(scan_history=scan).prefetch_related('ip_addresses__ports')
    by_name = {s.name.lower(): s for s in subs}
    if not by_name or scan.domain is None:
        return 0
    project = scan.domain.project_id
    scope = Q(target_domain__project_id=project) if project else Q(target_domain=scan.domain)
    names = [s.name for s in by_name.values()]
    rows = list(Vulnerability._base_manager.filter(scope, source__in=sources, open_status=True, subdomain__name__in=names, scan_history_id__lte=scan.pk)
                .select_related('subdomain', 'scan_history').order_by('-scan_history_id', '-id'))
    if not here:
        filed = {_key(r) for r in rows if r.scan_history_id == scan.pk}
        rows = [r for r in rows if r.scan_history_id != scan.pk]
    else:
        filed = set()
    if not rows:
        return 0
    lower = sorted(by_name)
    runs, states = _wordpress(project, lower) if any(r.source == WPSCAN for r in rows) else ({}, {})
    seen_by_openvas = _observations(project, lower) if any(r.source == OPENVAS for r in rows) else {}
    kept = 0
    for row in rows:
        sub, key = by_name.get(row.subdomain.name.lower()), _key(row)
        if sub is None or key in filed or finding_lifecycle.engine_fixed(row) or (wanted is not None and not wanted(row)):
            continue
        filed.add(key)
        if not _there(row, sub) or (row.source == WPSCAN and _answered(row, runs, states)):
            continue
        description = _describe(row, seen_by_openvas.get((sub.name.lower(), row.template_id, row.http_url)))
        if row.scan_history_id == scan.pk:
            Vulnerability._base_manager.filter(pk=row.pk).update(description=description)
            kept += 1
        else:
            where = {'target_domain': sub.target_domain, 'scan_history': scan, 'subdomain': sub, 'endpoint': None}
            kept += finding_lifecycle.move_onto(row, where, {'description': description})
    return kept


def _key(row):
    return (row.subdomain.name.lower() if row.subdomain_id else '', *(getattr(row, name) or '' for name in IDENTITY))
