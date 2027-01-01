"""A finding one of our own checks made stays on its host while nobody looks for it again.

Every scan makes new host rows, and the host page, the heat and the score read those only. A finding reaches the new row when a check reports it again. The checks
of ``SOURCES`` do not always do that: one can be off (``cveFeed.safe_tools``), be done for the week, or have found no Sentinel. What it found before is then still
the last thing anyone knows, so the open finding is moved onto the new host row (the same row, as when it is seen again: its status, note and assignee stay), and
its description says on which day it was proven or last seen, that nobody tested it since, and whether the check is off. The next time the check reports it the
sentence is gone.

"Proven on" is said only of what ``cveFeed.proof.finding_shown`` calls proven, on an address the host still has. A version in an advisory's range, or a proof
made on a server the name no longer points to, is "Last seen on". For OpenVAS the sentence also is the record: the match that holds its evidence is not made
again after ``openvas_scan.FRESH_DAYS``, and ``proof.finding_shown_q`` reads ``PROVEN`` then.

When: the pages read finished scans only, so a row is moved in the transaction that marks its scan finished (``discovery``, ``internal_scan``). Until then
``carry`` moves nothing, and the triage of the running scan reads the rows as they will be (``waiting``).

Not kept: a finding whose address, port or service is gone from the host (``_there``), and one that was tested again and not seen. The SSH inspection, OpenVAS
and node2shell close that one themselves; for WPScan ``_answered`` decides.
"""
import logging
import re
from collections import namedtuple
from urllib.parse import urlsplit

from django.db import IntegrityError, transaction
from django.db.models import Case, Q, TextField, Value, When

logger = logging.getLogger(__name__)

NODE2SHELL, SSH, WPSCAN, OPENVAS, DATABASE = 'node2shell', 'ssh-probe', 'wpscan', 'openvas', 'db_exposure'  # Vulnerability.source
SOURCES = (NODE2SHELL, SSH, WPSCAN, OPENVAS, DATABASE)
MYSQL_TEMPLATE = 'db-exposure-mysql'  # the one finding of the database check that is kept: every scan asks the other databases again
NOTE = re.compile(r'^(Proven|Last seen) on (\d{4}-\d{2}-\d{2})\. ([^\n]+)(?:\n\n|$)')
PROVEN = r'^Proven on [0-9]{4}-[0-9]{2}-[0-9]{2}\. '  # the same, for PostgreSQL
_PORT = re.compile(r':(\d{1,5})/(tcp|udp)$')
IDENTITY = ('source', 'template_id', 'name', 'http_url', 'matcher_name')
BATCH = 200  # rows one statement moves
Kept = namedtuple('Kept', 'row sub description address')  # a finding, the host row it goes to, its new description, and the address it was found on when that is news


def note_of(description):
    """``{'proven', 'proven_at', 'why'}`` of a finding that was kept, or None: what the host page says beside it. ``proven_at`` is the day it was last seen when
    ``proven`` is False."""
    found = NOTE.match(description or '')
    return {'proven': found.group(1) == 'Proven', 'proven_at': found.group(2), 'why': found.group(3)} if found else None


def _off(row, observation):
    """The switch that is off and keeps the check that proved ``row`` from running, or ''."""
    from cveFeed import openvas_scan, safe_tools, ssh_scan, wpscan_scan
    if row.source == NODE2SHELL:
        switch, needs = safe_tools.NODE2SHELL, True
    elif row.source == SSH:
        switch, needs = safe_tools.SSH, bool({ssh_scan._check_of(line) for line in row.extracted_results or ()} & ssh_scan.LOGIN_CHECKS)
    elif row.source == WPSCAN:
        switch, needs = safe_tools.WPSCAN, wpscan_scan.kind_of(row) in wpscan_scan.ACTIVE_ONLY
    elif row.source == DATABASE:
        switch, needs = safe_tools.MYSQL, True
    else:
        return next((switch for switch in (openvas_scan.needs(observation.evidence or {}) if observation is not None else ()) if not safe_tools.allowed(switch)), '')
    return switch if needs and not safe_tools.allowed(switch) else ''


def _describe(row, observation):
    from cveFeed import proof
    earlier = NOTE.match(row.description or '')
    if earlier:
        day, text = earlier.group(2), row.description[earlier.end():]
    else:
        started = row.scan_history.start_scan_date if row.scan_history_id else None
        when = observation.observed_at if observation is not None else max((d for d in (row.discovered_date, started) if d), default=None)
        day, text = when.date().isoformat() if when else '', row.description or ''
    if not day:
        return row.description
    proven, switch = proof.finding_shown(row), _off(row, observation)  # ``_select`` put the answer on the row
    why = (f'The check that {"proved" if proven else "found"} it is off now ({switch}=1 switches it on), so it was not tested again since.' if switch
           else 'It was not tested again since.')
    return f'{"Proven" if proven else "Last seen"} on {day}. {why}\n\n{text}'


def _endpoint(row):
    """``(address, port, protocol)`` a finding names: the address is '' for one filed under the host name, the port None for one of the host as a whole."""
    url = row.http_url or ''
    if url.startswith(('ssh://', 'mysql://')):
        address, _colon, number = url.partition('://')[2].rpartition(':')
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
    """Move the open findings of ``sources`` that an earlier scan holds onto the host rows of ``scan`` (``subs``, default all of them). Nothing is moved while
    ``scan`` has not finished: whoever marks it finished calls this in the same transaction. ``here``: the check just ran without its risky part, or is off, so
    a finding already on this scan's row that is ``wanted`` gets the day too, at once. ``wanted(row)`` narrows the findings. Returns how many were kept. Never
    raises: a scan does not fail for it."""
    try:
        with transaction.atomic():  # an error undoes this step and not the end of the scan around it
            return _carry(scan, subs, sources, here, wanted)
    except Exception:  # noqa: BLE001
        logger.exception('could not keep the findings of earlier scans on scan %s', getattr(scan, 'pk', None))
        return 0


def waiting(scan):
    """The findings ``carry`` will move onto ``scan`` when it finishes, read as they will be then: on the host row of this scan, with the new description.
    Nothing is written. For the triage of the running scan. Never raises."""
    from cveFeed import triage
    from startScan.models import Vulnerability
    try:
        kept = {k.row.pk: k for k in _select(scan, None, SOURCES, False, None) if k.row.scan_history_id != scan.pk}
        rows = triage.vulnerabilities(Vulnerability.objects.filter(pk__in=list(kept))) if kept else []
    except Exception:  # noqa: BLE001
        logger.exception('could not read the findings that scan %s keeps', getattr(scan, 'pk', None))
        return []
    for row in rows:
        row.subdomain, row.description = kept[row.pk].sub, kept[row.pk].description
    return rows


def _finished(scan):
    from cvengine.state_machines import SUCCESS
    from startScan.models import ScanHistory
    return ScanHistory._base_manager.filter(pk=scan.pk, scan_status=SUCCESS).exists()  # asked: the object may be older than the row


def _carry(scan, subs, sources, here, wanted):
    from startScan.models import Vulnerability
    kept = _select(scan, subs, sources, here, wanted)
    count = 0
    for k in kept:
        if k.row.scan_history_id == scan.pk:
            count += Vulnerability._base_manager.filter(pk=k.row.pk, open_status=True).update(description=k.description)
    moves = [k for k in kept if k.row.scan_history_id != scan.pk]
    if not moves or not _finished(scan):
        return count
    for start in range(0, len(moves), BATCH):
        batch = moves[start:start + BATCH]
        try:
            with transaction.atomic():
                count += _move(scan, batch)
        except IntegrityError:  # one of them was filed on this scan meanwhile: the others still go
            for one in batch:
                try:
                    with transaction.atomic():
                        count += _move(scan, [one])
                except IntegrityError:
                    pass
    return count


def _move(scan, batch):
    """Write only what moves. A row somebody closed, or that a check moved, since it was read is left as it is, and a person's decision is never written over."""
    from cveFeed import finding_lifecycle
    from startScan.models import Vulnerability
    count, by_host = 0, {}
    for k in batch:
        by_host.setdefault((k.sub.pk, k.row.scan_history_id), []).append(k)
    for (sub_id, before), rows in by_host.items():
        mine = Vulnerability._base_manager.filter(open_status=True, scan_history_id=before)
        for k in rows:
            status = k.row.remediation_status
            changed = finding_lifecycle.seen_again(k.row)  # closed only because its host was archived, which it is not any more
            if changed:
                mine.filter(pk=k.row.pk, remediation_status=status).update(**{name: getattr(k.row, name) for name in changed})
        moved = [k for k in rows if k.address]
        for k in moved:
            mine.filter(pk=k.row.pk).update(ip_address=k.address)
        text = Case(*(When(pk=k.row.pk, then=Value(k.description)) for k in rows), output_field=TextField())
        count += mine.filter(pk__in=[k.row.pk for k in rows]).update(target_domain=rows[0].sub.target_domain_id, scan_history=scan.pk, subdomain=sub_id, endpoint=None,
                                                                     description=text)
    return count


def _rank(row, scan):
    """Which copy of a finding speaks for it: one on this scan, then the one a person decided on, then the newest (``finding_lifecycle.earlier_copy``)."""
    return row.scan_history_id == scan.pk, row.remediation_status != 'open', row.scan_history_id, row.pk


def _addresses(sub):
    return {ip.address for ip in sub.ip_addresses.all()}


def _select(scan, subs, sources, here, wanted):
    """The findings ``carry`` keeps, as ``Kept``. Reads only."""
    from cveFeed import finding_lifecycle, proof, safe_tools
    from startScan.models import Subdomain, Vulnerability
    if subs is None:
        subs = Subdomain.objects.filter(scan_history=scan).prefetch_related('ip_addresses__ports')
    by_name = {s.name.lower(): s for s in subs}
    if not by_name or scan.domain is None:
        return []
    project = scan.domain.project_id
    scope = Q(target_domain__project_id=project) if project else Q(target_domain=scan.domain)
    names = [s.name for s in by_name.values()]
    rows = list(Vulnerability._base_manager.filter(scope, source__in=sources, open_status=True, subdomain__name__in=names, scan_history_id__lte=scan.pk)
                .select_related('subdomain', 'scan_history').prefetch_related('subdomain__ip_addresses'))
    rows.sort(key=lambda row: _rank(row, scan), reverse=True)
    if not here:
        filed = {_key(r) for r in rows if r.scan_history_id == scan.pk}
        rows = [r for r in rows if r.scan_history_id != scan.pk]
    else:
        filed = set()
    if not rows:
        return []
    lower = sorted(by_name)
    runs, states = _wordpress(project, lower) if any(r.source == WPSCAN for r in rows) else ({}, {})
    seen_by_openvas = _observations(project, lower) if any(r.source == OPENVAS for r in rows) else {}
    shown = proof.findings_shown_among([r.pk for r in rows])
    kept = []
    for row in rows:
        sub, key = by_name.get(row.subdomain.name.lower()), _key(row)
        if sub is None or key in filed or finding_lifecycle.engine_fixed(row) or (wanted is not None and not wanted(row)):
            continue
        filed.add(key)
        if not _there(row, sub) or (row.source == WPSCAN and _answered(row, runs, states)):
            continue
        if row.source == DATABASE and (row.template_id != MYSQL_TEMPLATE or safe_tools.allowed(safe_tools.MYSQL)):
            continue
        # a proof is about the server that answered: when the name points to another one now, nobody tested that one
        before, now = {row.ip_address} if row.ip_address else _addresses(row.subdomain), _addresses(sub)
        left = bool(before and now and not before & now)
        row.__dict__['_shown'] = row.pk in shown and not left  # what ``proof.finding_shown`` keeps on the object
        description = _describe(row, seen_by_openvas.get((sub.name.lower(), row.template_id, row.http_url)))
        kept.append(Kept(row, sub, description, min(before) if left and not row.ip_address else ''))
    return kept


def _key(row):
    return (row.subdomain.name.lower() if row.subdomain_id else '', *(getattr(row, name) or '' for name in IDENTITY))
