"""A finding one of our own checks made stays on its host until somebody looked for it again and did not see it.

Every scan makes new host rows, and the host page, the heat and the score read those only. A finding reaches the new row when a check reports it again. The checks
of ``SOURCES`` do not always do that: one can be off (``cveFeed.safe_tools``), be done for the week, have asked other templates, or have found no Sentinel. What it
found before is then still the last thing anyone knows, so the open finding is moved onto the new host row (the same row, as when it is seen again: its status, note
and assignee stay), and its description says on which day it was proven or last seen, that nobody tested it since, and whether the check is off. The next time the
check reports it the sentence is gone.

"Proven on" is said only of what ``cveFeed.proof.finding_shown`` calls proven, on an address the host still has. A version in an advisory's range, or a proof
made on a server the name no longer points to, is "Last seen on". For OpenVAS the sentence also is the record: the match that holds its evidence is not made
again after ``openvas_scan.FRESH_DAYS``, and ``proof.finding_shown_q`` reads ``PROVEN`` then.

When: the pages read finished scans only, so a row is moved in the transaction that marks its scan finished (``discovery``, ``internal_scan``). Until then
``carry`` moves nothing, and the triage of the running scan reads the rows as they will be (``waiting``). When the move fails it is tried once more, finding by
finding, and what is left then is queued (``cveFeed.tasks.keep_findings``).

Not kept: a finding whose address, port or service is gone from the host (``_there``), and one that was tested again and not seen. The SSH inspection, OpenVAS
and node2shell close that one themselves; for WPScan ``_answered`` decides; the nuclei passes, the check of one CVE and the database check note it on the finding
(``cveFeed.not_seen``). A finding of the check of one CVE also ends when its service runs a version outside the range of the CVE now (``cveFeed.cve_fixed``).
"""
import logging
import re
from collections import namedtuple
from urllib.parse import urlsplit

from django.db import IntegrityError, transaction
from django.db.models import Case, F, Q, TextField, Value, When

logger = logging.getLogger(__name__)

NODE2SHELL, SSH, WPSCAN, OPENVAS, DATABASE = 'node2shell', 'ssh-probe', 'wpscan', 'openvas', 'db_exposure'  # Vulnerability.source
NUCLEI, NUCLEI_CVE = 'nuclei', 'nuclei-cve'
SOURCES = (NODE2SHELL, SSH, WPSCAN, OPENVAS, DATABASE, NUCLEI, NUCLEI_CVE)
MYSQL_TEMPLATE = 'db-exposure-mysql'  # the one finding of the database check whose check is off as shipped
HTTP_DATABASES = ('elasticsearch', 'couchdb')  # a probe that names HTTP on their port has not named another service
NOTE = re.compile(r'^(Proven|Last seen) on (\d{4}-\d{2}-\d{2})\. ([^\n]+)(?:\n\n|$)')
PROVEN = r'^Proven on [0-9]{4}-[0-9]{2}-[0-9]{2}\. '  # the same, for PostgreSQL
_PORT = re.compile(r':(\d{1,5})(?:/(tcp|udp))?$')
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
        switch, needs = safe_tools.MYSQL, row.template_id == MYSQL_TEMPLATE
    elif row.source in (NUCLEI, NUCLEI_CVE):
        return ''  # many templates, each with its own reason: the page of the check says it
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
    if row.source == OPENVAS and observation is not None:
        from cveFeed import openvas_scan
        why = openvas_scan.why_kept(observation.evidence or {}) or why  # its test can have run and still not be able to answer
    return f'{"Proven" if proven else "Last seen"} on {day}. {why}\n\n{text}'


def _endpoint(row):
    """``(address, port, protocol)`` a finding names: the address is '' for one filed under the host name, the port None for one of the host as a whole."""
    url = row.http_url or ''
    if url.startswith('ssh://') or row.source == DATABASE and '://' in url:
        address, _colon, number = url.partition('://')[2].rpartition(':')
        return address, int(number) if number.isdigit() else None, 'tcp'
    if '://' in url:
        try:
            parts = urlsplit(url)
            return '', parts.port or (80 if parts.scheme == 'http' else 443), 'tcp'
        except ValueError:
            return '', None, 'tcp'
    found = _PORT.search(url) if url.count(':') < 2 or ']' in url else None  # a bare IPv6 address has no port
    return ('', int(found.group(1)), found.group(2) or 'tcp') if found else ('', None, 'tcp')


def port_of(url):
    """The port a finding's ``url`` names, or None for the host as a whole."""
    from types import SimpleNamespace
    return _endpoint(SimpleNamespace(http_url=url, source=NUCLEI))[1]


def _there(row, sub):
    """Whether what ``row`` is about is still on the host ``sub``: its address, its open port and, for SSH, the service. A port nobody read is not gone."""
    address, number, protocol = _endpoint(row)
    addresses = [ip for ip in sub.ip_addresses.all() if not address or ip.address == address]
    if not addresses:  # a host no scan ever read an address of is not one that lost it
        return not address and (bool(sub.http_status) or not _addresses(row.subdomain))
    ports = [p for ip in addresses for p in ip.ports.all() if (p.protocol or 'tcp').startswith(protocol)]
    if number is None or not ports:
        return True
    found = [p for p in ports if p.number == number]
    if row.source == OPENVAS and not found:  # OpenVAS looks at ports the port scan never asked: one without a row was not read, and is not gone
        return True
    found = [p for p in found if p.state == 'open']
    if row.source == DATABASE:
        return any(not _other_database(row, p) for p in found)
    if row.source != SSH:
        return bool(found)
    return any(not _other_service(p) for p in found)


def _other_database(row, port):
    """Whether a service probe made after ``row`` was found named something else than its database on ``port``. A name guessed from the port number says nothing,
    nor does plain HTTP where the database itself speaks it (Elasticsearch, CouchDB)."""
    from cveFeed import db_exposure
    from cveFeed.source_versions import text_date
    name, label = (port.service_name or '').lower(), (row.template_id or '').removeprefix('db-exposure-')
    if name in ('', 'unknown', 'tcpwrapped') or (port.extra or {}).get('method') != 'probed' or label in f'{name} {port.product or ""}'.lower():
        return False
    if (db_exposure.checker_for(port) or '').lower() == label or (label in HTTP_DATABASES and name.startswith('http')):
        return False
    read = text_date(port)
    return not (read and row.discovered_date and read < row.discovered_date)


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
    raises: a scan does not fail for it. A move that fails is made once more, finding by finding, and then queued."""
    for one_by_one in (False, True):
        try:
            with transaction.atomic():  # an error undoes this step and not the end of the scan around it
                return _carry(scan, subs, sources, here, wanted, one_by_one)
        except Exception:  # noqa: BLE001
            logger.exception('could not keep the findings of earlier scans on scan %s%s', getattr(scan, 'pk', None), ', also not one by one' if one_by_one else '')
    if not here and subs is None:
        queue(scan)
    return 0


def queue(scan, delay=60):
    """Have a worker move the findings of ``scan`` a little later. Never raises."""
    from cveFeed.tasks import keep_findings

    def send(pk=scan.pk):
        try:
            keep_findings.apply_async((pk,), countdown=delay)
        except Exception:  # noqa: BLE001 - no broker: the next scan of the host moves them
            logger.exception('could not queue the findings of scan %s', pk)
    transaction.on_commit(send)


def keep_now(scan):
    """``carry`` for the queued try: raises when it fails, so the task knows to come back."""
    with transaction.atomic():
        return _carry(scan, None, SOURCES, False, None)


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


def _carry(scan, subs, sources, here, wanted, one_by_one=False):
    from cveFeed import not_seen
    from startScan.models import Vulnerability
    ended, missed = {}, []
    kept = _select(scan, subs, sources, here, wanted, ended, missed)
    if missed and _finished(scan):
        not_seen.note(missed, not_seen.AGAIN)
    if ended and _finished(scan):
        for why in dict.fromkeys(ended.values()):
            not_seen.mark([pk for pk, said in ended.items() if said == why], why)
    count = 0
    for k in kept:
        if k.row.scan_history_id == scan.pk:
            count += Vulnerability._base_manager.filter(pk=k.row.pk, open_status=True).update(description=k.description)
    # by host and the scan they come from: ``_move`` writes one statement for each such group of a batch
    moves = sorted((k for k in kept if k.row.scan_history_id != scan.pk), key=lambda k: (k.sub.pk, k.row.scan_history_id, k.row.pk))
    if not moves or not _finished(scan):
        return count
    if one_by_one:
        return count + _move_singly(scan, moves)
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


def _still(scan, before):
    """The open findings that may still move onto ``scan``: where they were read (``before``), or on a scan between the two that ended meanwhile and took them
    along. One a check filed on ``scan`` or a later scan has gone further already."""
    from startScan.models import Vulnerability
    return Vulnerability._base_manager.filter(open_status=True, scan_history_id__gte=before, scan_history_id__lt=scan.pk)


def _move_singly(scan, moves):
    """The second try after an error: each finding by itself in one plain statement, so one that cannot move does not hold the others. The last of them is
    raised when none moved."""
    count, error = 0, None
    for k in moves:
        try:
            with transaction.atomic():
                count += _still(scan, k.row.scan_history_id).filter(pk=k.row.pk).update(
                    target_domain=k.sub.target_domain_id, scan_history=scan.pk, subdomain=k.sub.pk, endpoint=None, description=k.description,
                    **({'ip_address': k.address} if k.address else {}))
        except IntegrityError:  # filed on this scan meanwhile
            pass
        except Exception as exc:  # noqa: BLE001
            logger.exception('could not keep finding %s on scan %s', k.row.pk, scan.pk)
            error = exc
    if error is not None:
        if not count:
            raise error
        queue(scan)
    return count


def _move(scan, batch):
    """Write only what moves. A row somebody closed, or that a check moved, since it was read is left as it is, and a person's decision is never written over."""
    from cveFeed import finding_lifecycle
    count, by_host = 0, {}
    for k in batch:
        by_host.setdefault((k.sub.pk, k.row.scan_history_id), []).append(k)
    for (sub_id, before), rows in by_host.items():
        mine = _still(scan, before)
        for k in rows:
            status = k.row.remediation_status
            changed = finding_lifecycle.seen_again(k.row)  # closed only because its host was archived, which it is not any more
            if changed:
                mine.filter(pk=k.row.pk, remediation_status=status).update(**{name: getattr(k.row, name) for name in changed})
        moved = [k for k in rows if k.address]
        for k in moved:
            mine.filter(pk=k.row.pk).update(ip_address=k.address)
        # the sentence only where the text is still the one it was made from: a check of the scan between may have reported it again
        text = Case(*(When(pk=k.row.pk, description=k.row.description, then=Value(k.description)) for k in rows), default=F('description'), output_field=TextField())
        count += mine.filter(pk__in=[k.row.pk for k in rows]).update(target_domain=rows[0].sub.target_domain_id, scan_history=scan.pk, subdomain=sub_id, endpoint=None,
                                                                     description=text)
    return count


def _rank(row, scan):
    """Which copy of a finding speaks for it: one on this scan, then the one a person decided on, then the newest (``finding_lifecycle.earlier_copy``)."""
    return row.scan_history_id == scan.pk, row.remediation_status != 'open', row.scan_history_id, row.pk


def _addresses(sub):
    return {ip.address for ip in sub.ip_addresses.all()}


def _select(scan, subs, sources, here, wanted, ended=None, missed=None):
    """The findings ``carry`` keeps, as ``Kept``. Reads only. ``ended``: a dict that gets ``{finding id: why}`` of the ones a version read since ends.
    ``missed``: a list that gets the ids of the WordPress findings a later scan looked for and did not report."""
    from cveFeed import cve_fixed, finding_lifecycle, not_seen, proof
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
                .exclude(not_seen.q()).defer('request', 'response', 'curl_command')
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
    # a finding of the single CVE check whose service was updated since: its check is not sent to this host any more, so the version ends it
    updated = cve_fixed.fixed([r for r in rows if r.source == NUCLEI_CVE], by_name) if any(r.source == NUCLEI_CVE for r in rows) else {}
    if ended is not None:
        ended.update(updated)
    kept = []
    for row in rows:
        sub, key = by_name.get(row.subdomain.name.lower()), _key(row)
        if sub is None or key in filed or row.pk in updated or finding_lifecycle.engine_fixed(row) or (wanted is not None and not wanted(row)):
            continue
        filed.add(key)
        if not _there(row, sub):
            continue
        if row.source == WPSCAN and _answered(row, runs, states):
            if missed is not None and (states.get(row.subdomain.name.lower()) or {}).get('state') != 'not_wordpress':
                missed.append(row.pk)
            continue
        # a proof is about the server that answered: when the name points to another one now, nobody tested that one. When nobody stored which of several
        # addresses answered and one of them is gone, it may have been that one
        before, now = {row.ip_address} if row.ip_address else _addresses(row.subdomain), _addresses(sub)
        left = bool(before and now and before - now)
        row.__dict__['_shown'] = row.pk in shown and not left  # what ``proof.finding_shown`` keeps on the object
        description = _describe(row, seen_by_openvas.get((sub.name.lower(), row.template_id, row.http_url)))
        kept.append(Kept(row, sub, description, min(before - now) if left and not row.ip_address else ''))
    return kept


def _key(row):
    return (row.subdomain.name.lower() if row.subdomain_id else '', *(getattr(row, name) or '' for name in IDENTITY))
