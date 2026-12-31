"""Cut the stored port list of an address that answers on almost every port to the number the product keeps.

A Sentinel's full-port report is cut to ``TARPIT_PORTS`` open ports for an address like that (a tarpit, a load balancer or a filtering device,
``agentapi.sentinel_dispatch``): more says something about the address, not about a service on it, and ``port_flood`` files that as one finding. Lists
stored before the cut (or by a path that did not apply it) stayed whole: on the production VPS 45 addresses, mostly cloud load balancers, held 605,829 of
the 612,846 stored ports, 65,535 rows each. Every task that read a host pointing at one of them loaded all of its rows into Python: the work planner's
census alone grew a worker by 1.3 GB per run and the lanes sat at the container's memory ceiling (11/10). This keeps every proven service of
such an address (``port_flood.proven``) and the ports nobody asked yet, then its lowest other open TCP ports, ``TARPIT_PORTS`` in all, and removes the
rest (``surplus_ids``). The finding still stands (it fires from ``THRESHOLD`` ports).

``settle`` stores what ``port_flood.sort_ports`` decides: the ports of an address that accepts everything that were asked and said nothing go to state
``unproven`` (and back to ``open`` when something is read or the address stops accepting everything). The port writers call it for the addresses a report
changed, ``cveFeed.port_ask`` once a day for the whole inventory, and the upgrade step ``settle_unproven_ports`` once after the update.

Before a port is set aside, everything stored about it is read (``_read_elsewhere``). Any answer a check kept proves the port. So does an open finding of
severity medium or higher, or of unknown severity: it stays open, and its port stays a service, so that the scans keep testing it and the finding
closes only the way every finding does. What does close, with the reason in its note, is an open finding of low or no severity with no evidence of its
own, on a port nothing was ever read from: a version match, a cleartext service or a TLS listener that was guessed from the port. A scanner's own
finding (``Vulnerability``) never closes here, whatever its severity or source: a check that matched had an answer to match.
"""
import logging
import re
from collections import defaultdict
from datetime import UTC
from urllib.parse import urlsplit

from django.db import transaction
from django.db.models import BigIntegerField, Count, F, Func, JSONField, Q, Value
from django.db.models.expressions import CombinedExpression
from django.db.models.functions import Cast, Coalesce, Extract
from django.utils import timezone

logger = logging.getLogger(__name__)

DELETE_BATCH = 2000
SETTLE_CHUNK = 50  # addresses judged and written per transaction
CLOSED_NOTE = 'Closed automatically: this address accepts connections on every port and nothing was ever read from port {ports}, so no service is known to be there.'
BY = 'unproven_port'  # the ``by`` of the audit events
OUTCOME = ('addresses', 'unproven', 'services', 'set_aside', 'restored', 'kept', 'closed')  # what ``settle`` counts
MEDIUM = 2  # HygieneFinding.severity: from here a finding never closes in this step
# a CVE match below medium: a stated score under 4 on a CVE nobody is known to exploit. No score is unknown, never low
_LOW_MATCH = Q(cve_entry__cvss__gt=0, cve_entry__cvss__lt=4) & (Q(cve_entry__kev=False) | Q(cve_entry__kev__isnull=True))
_OWN_EVIDENCE = ('verified', 'verified_by', 'identified', 'banner')  # keys of a cleartext finding's evidence that hold what the service answered


def keep_count():
    from agentapi.sentinel_dispatch import TARPIT_PORTS
    return TARPIT_PORTS


def flooded_ips(keep=None):
    """``{ipaddress_id: open TCP port count}`` for every address holding more than ``keep`` open TCP ports."""
    from startScan.models import LISTENING_STATES, TCP_PROTOCOLS, IpAddress
    keep = keep_count() if keep is None else keep
    through = IpAddress.ports.through
    rows = (through.objects.filter(port__state__in=LISTENING_STATES, port__protocol__in=TCP_PROTOCOLS)
            .order_by().values('ipaddress_id').annotate(n=Count('port_id')).filter(n__gt=keep))
    return {r['ipaddress_id']: r['n'] for r in rows}


def surplus_ids(ip_id, keep=None):
    """The ids of the open TCP ports of address ``ip_id`` beyond ``keep``: its proven services stay, and so do the ports nobody asked yet (they may be
    services). Of the ones that were asked and said nothing the lowest stay, up to ``keep`` ports in all. More than ``MAX_OPEN_PER_IP`` ports nobody asked
    are no result, as for port discovery, which stores none of such a list: then the ports nobody asked are cut to ``keep`` too."""
    from cveFeed.port_stage import MAX_OPEN_PER_IP
    from cveFeed.port_flood import asked, proven
    from startScan.models import LISTENING_STATES, TCP_PROTOCOLS, Port
    keep = keep_count() if keep is None else keep
    rows = Port.objects.filter(ports__id=ip_id, state__in=LISTENING_STATES, protocol__in=TCP_PROTOCOLS).order_by('number', 'id')
    services, waiting, silent = 0, [], []
    for port in rows.defer('description').iterator(chunk_size=2000):
        if proven(port):
            services += 1
        else:
            (silent if asked(port) else waiting).append(port.pk)
    room = max(0, keep - services)
    if len(waiting) > MAX_OPEN_PER_IP:
        return (waiting + silent)[room:]
    return silent[max(0, room - len(waiting)):]


def trim(apply=False, keep=None):
    """Trim every flooded address. ``apply`` False is a dry run. Returns ``{'addresses': n, 'ports_before': n, 'removed': n}``; idempotent."""
    from startScan.models import Port
    keep = keep_count() if keep is None else keep
    flooded = flooded_ips(keep)
    out = {'addresses': len(flooded), 'ports_before': sum(flooded.values()), 'removed': 0}
    for ip_id, seen in sorted(flooded.items()):
        ids = surplus_ids(ip_id, keep)
        if not ids:  # that many proven services: nothing to cut
            out['addresses'] -= 1
            out['ports_before'] -= seen
            continue
        if apply:
            for start in range(0, len(ids), DELETE_BATCH):
                Port.objects.filter(pk__in=ids[start:start + DELETE_BATCH]).delete()
        out['removed'] += len(ids)
        logger.info('port trim: address %s had %s open ports, %s %s', ip_id, seen, 'removed' if apply else 'would remove', len(ids))
    return out


# ----------------------------------------------------------------------------- unproven ports

def candidates(ip_ids=None):
    """The ids of the addresses worth judging (among ``ip_ids`` when given), in order: enough open TCP ports with no banner and no product, or a port
    set aside before. One pass over the ports, in the database."""
    from cveFeed.port_flood import WRAPPED_PORTS
    from startScan.models import LISTENING_STATES, TCP_PROTOCOLS, UNPROVEN, IpAddress
    rows = (IpAddress.ports.through.objects.filter(port__state__in=LISTENING_STATES, port__protocol__in=TCP_PROTOCOLS, port__banner='', port__product='')
            .order_by().values('ipaddress_id').annotate(n=Count('port_id'), aside=Count('port_id', filter=Q(port__state=UNPROVEN)))
            .filter(Q(n__gte=WRAPPED_PORTS) | Q(aside__gt=0)))
    if ip_ids is not None:
        rows = rows.filter(ipaddress_id__in=sorted(ip_ids))
    return sorted(r['ipaddress_id'] for r in rows)


def unsettled(ports):
    """Whether the stored states of one address's ``ports`` differ from what the rule says of them."""
    from cveFeed.port_flood import sort_ports
    from startScan.models import UNPROVEN
    services, aside = sort_ports(ports, fresh=True)
    return any(p.state == UNPROVEN for p in services) or any(p.state != UNPROVEN for p in aside)


def settle(ip_ids=None, apply=True):
    """Store the state of every port of these addresses (default: ``candidates``) as the rule has it, and close what rests on an unproven port alone (see
    the module text for what that is, and what never closes). ``apply`` False rolls each chunk back (a dry run). Idempotent. Returns ``{'addresses',
    'unproven', 'services', 'set_aside', 'restored', 'kept', 'closed'}``: the addresses that accept everything, their unproven ports and services, the
    rows whose state changed, the ports found to be services by evidence stored apart from their row, and the findings closed."""
    ids = _loops_off(candidates) if ip_ids is None else sorted(set(ip_ids))
    out = dict.fromkeys(OUTCOME, 0)
    for start in range(0, len(ids), SETTLE_CHUNK):
        chunk = ids[start:start + SETTLE_CHUNK]
        with transaction.atomic():
            for key, n in (_loops_off(lambda chunk=chunk: _settle_chunk(chunk)) if ip_ids is None else _settle_chunk(chunk)).items():
                out[key] += n
            if not apply:
                transaction.set_rollback(True)
    return out


def _loops_off(read):
    """``read()`` with the database's nested loop joins switched off, for a settle of the whole inventory. When the port table was analyzed while a large
    import was not committed yet, the planner expects one row where there are hundreds of thousands and joins them one by one: the settle of 87,101 ports took
    over 90 seconds, and 6 this way. A settle of a few addresses keeps them: there a loop over an index is the right join."""
    from django.db import connection
    if connection.vendor != 'postgresql':
        return read()
    with transaction.atomic(), connection.cursor() as cursor:
        cursor.execute("SELECT current_setting('enable_nestloop')")
        (before,) = cursor.fetchone()
        cursor.execute('SET LOCAL enable_nestloop = off')
        result = read()
        cursor.execute("SELECT set_config('enable_nestloop', %s, true)", [before])  # an outer transaction goes on with what it had
        return result


def _settle_chunk(ip_ids):
    from cveFeed.port_flood import _ports_of, asked_at, proven, sort_ports
    from startScan.models import OPEN_PORT_STATES, TCP_PROTOCOLS, UNPROVEN, IpAddress, Port, Subdomain
    ports = defaultdict(list)
    for ip_id, port in _ports_of(ip_ids):
        ports[ip_id].append(port)
    aside = {ip_id: found for ip_id, rows in ports.items() if (found := sort_ports(rows, fresh=True)[1])}
    hosts = list(Subdomain._base_manager.filter(ip_addresses__in=sorted(aside), target_domain__project__isnull=False)
                 .values_list('ip_addresses', 'name', 'target_domain__project_id')) if aside else []
    out = dict.fromkeys(OUTCOME, 0)
    wanted = defaultdict(list)
    for ip_id, name, project in hosts:
        for port in aside[ip_id]:
            wanted[(project, name.lower(), port.number)].append(port)
    if wanted:
        for key, what in _read_elsewhere(wanted, {name for _ip, name, _project in hosts}).items():
            for port in wanted[key]:  # a check read this port and stored it apart from the row: say so on the row, and it is proven
                if not (port.extra or {}).get('read_by'):
                    port.extra = {**(port.extra or {}), 'read_by': what}
                    _add_extra([port.pk], 'read_by', Value(what))
                    out['kept'] += 1
    judged = {ip_id: sort_ports(rows, fresh=True) for ip_id, rows in ports.items()}
    hide = [p for _services, unproven in judged.values() for p in unproven if p.state != UNPROVEN]
    if hide:
        # a row that is also the port of an address where it is a service (older code linked one row to several addresses) keeps its state
        set_aside = {(ip_id, p.pk) for ip_id, (_services, unproven) in judged.items() for p in unproven}
        links = IpAddress.ports.through.objects
        service_of_another = {port_id for start in range(0, len(hide), DELETE_BATCH)
                              for ip_id, port_id in links.filter(port_id__in=[p.pk for p in hide[start:start + DELETE_BATCH]]).values_list('ipaddress_id', 'port_id')
                              if (ip_id, port_id) not in set_aside}
        hide = _still_silent(judged, [p for p in hide if p.pk not in service_of_another])
    show = [p.pk for services, _unproven in judged.values() for p in services if p.state == UNPROVEN]
    left = {}
    for ip_id, (services, unproven) in judged.items():
        if unproven:
            left[ip_id] = {p.number for p in unproven}
            out['addresses'] += 1
            out['unproven'] += len(unproven)
            out['services'] += sum(p.protocol in TCP_PROTOCOLS and proven(p) for p in services)
    # asked before the time was kept: when it was last seen is the latest it can have been, and it is asked again from there
    undated, told = [p.pk for p in hide if not asked_at(p)], int(timezone.now().timestamp())
    _add_extra(undated, 'asked', Coalesce(Cast(Extract('last_seen', 'epoch', tzinfo=UTC), BigIntegerField()), Value(told, BigIntegerField())))
    for state, pks, now_in in ((UNPROVEN, [p.pk for p in hide], OPEN_PORT_STATES), ('open', show, (UNPROVEN,))):  # one that closed meanwhile stays closed
        for start in range(0, len(pks), DELETE_BATCH):
            Port.objects.filter(pk__in=pks[start:start + DELETE_BATCH], state__in=now_in).update(state=state)
    out['set_aside'], out['restored'] = len(hide), len(show)
    changed = {p.pk for p in hide}
    touched = {ip_id for ip_id in left if any(p.pk in changed for p in ports[ip_id])}
    if touched:
        out['closed'] = _forget(touched, left, [h for h in hosts if h[0] in touched])
    if hide or show:
        from cveFeed import snapshot_cache
        snapshot_cache.bump_on_commit()  # the port counts on the live screens change with this commit
    return out


def _still_silent(judged, hide):
    """``hide`` without the ports a scan read, or that closed, since they were judged. Takes them out of ``judged`` too, so that no finding on one closes.
    The rows of the addresses about to change stay locked until the commit: a scan that stores a port now waits, and then puts it back itself
    (``port_inventory._persist_ports``)."""
    from cveFeed.port_flood import proven
    from startScan.models import LISTENING_STATES, Port
    going = {p.pk for p in hide}
    pks = sorted({p.pk for _services, unproven in judged.values() if any(p.pk in going for p in unproven) for p in unproven})
    spoke = set()
    for start in range(0, len(pks), DELETE_BATCH):
        rows = Port.objects.select_for_update().filter(pk__in=pks[start:start + DELETE_BATCH]).order_by('pk').defer('description')
        spoke |= {p.pk for p in rows if proven(p) or p.state not in LISTENING_STATES}
    for ip_id, (services, unproven) in judged.items():
        judged[ip_id] = (services, [p for p in unproven if p.pk not in spoke])
    return [p for p in hide if p.pk not in spoke]


def _add_extra(pks, key, value):
    """Write ``extra[key]`` of these ports in the database, so that what a scan stores in ``extra`` at the same moment is not overwritten."""
    from startScan.models import Port
    added = Func(Value(key), value, function='jsonb_build_object', output_field=JSONField())
    for start in range(0, len(pks), DELETE_BATCH):
        Port.objects.filter(pk__in=pks[start:start + DELETE_BATCH]).update(
            extra=CombinedExpression(Coalesce(F('extra'), Value({}, JSONField())), '||', added, output_field=JSONField()))


def _port_of(url, port=None):
    """The port a stored answer or finding is about: ``port`` when it has one, else the one its URL (or ``host:port``) names, 80 or 443 for a web URL
    that names none, or None."""
    if port:
        return port
    url = url or ''
    try:
        parts = urlsplit(url if '://' in url else f'//{url}')
        return parts.port or {'http': 80, 'https': 443}.get(parts.scheme.lower())
    except ValueError:
        return None


def _read_elsewhere(wanted, names):
    """``{(project, host, port): what}`` of the ports in ``wanted`` that count as services although their row says nothing, because of what is stored
    apart from it (``names``: the hosts' names as they are stored). An answer some check kept: a certificate, a service feature, an answered route or page
    (a web port may answer only when it is asked by host name, which the port scan does not do), a screenshot, a version or runtime reading, a secret, any
    scanner finding, a check that proved a CVE match, a cleartext service's greeting. Or an open finding of severity medium or higher (or of unknown
    severity) on the port: this step does not close it, so its port is not hidden either."""
    from cveFeed.models import (
        CVEMatch,
        HostScreenshot,
        HygieneFinding,
        JavaRuntime,
        ProbeObservation,
        RdpScreenshot,
        RouteAuth,
        SecretOccurrence,
        ServiceFeature,
        TlsCertificate,
        Triage,
    )
    from cveFeed.tls_audit import NO_HANDSHAKE
    from startScan.models import EndPoint, Subdomain, Vulnerability
    projects, numbers = {k[0] for k in wanted}, {k[2] for k in wanted}
    names = sorted(names | {n.lower() for n in names})
    by_name = {'subdomain__target_domain__project_id__in': projects, 'subdomain__name__in': names}
    out = {}

    def note(what, rows):  # rows: (project, host, port)
        for project, host, port in rows:
            key = (project, (host or '').lower().rstrip('.'), port)
            if key in wanted:
                out.setdefault(key, what)

    def at_url(what, rows):  # rows: (project, host, url) or (project, host, url, port)
        note(what, ((project, host, _port_of(url, *port)) for project, host, url, *port in rows.distinct().iterator(chunk_size=2000)))

    for what, rows in (('certificate', TlsCertificate.objects.all()),
                       ('service feature', ServiceFeature.objects.filter(transport='tcp').exclude(feature='slp', value='no'))):  # an SLP "no" is a refused connection
        note(what, rows.filter(domain__project_id__in=projects, host__in=names, port__in=numbers).values_list('domain__project_id', 'host', 'port'))
    for what, rows in (('screenshot', HostScreenshot.objects.filter(Q(http_status__isnull=False) | ~Q(image_path=''))),
                       ('screenshot', RdpScreenshot.objects.exclude(image_path='')),
                       ('version reading', ProbeObservation.objects.exclude(outcome='absent')),
                       ('Java runtime', JavaRuntime.objects.all())):
        note(what, rows.filter(project_id__in=projects, host__in=names, port__in=numbers).values_list('project_id', 'host', 'port'))
    at_url('web route', RouteAuth.objects.filter(project_id__in=projects, host__in=names, http_status__isnull=False).values_list('project_id', 'host', 'url'))
    at_url('secret', SecretOccurrence.objects.filter(project_id__in=projects, host__in=names).values_list('project_id', 'host', 'url'))
    at_url('web page', EndPoint.objects.filter(**by_name, http_status__gt=0).values_list('subdomain__target_domain__project_id', 'subdomain__name', 'http_url'))
    at_url('web page', Subdomain._base_manager.filter(target_domain__project_id__in=projects, name__in=names, http_status__gt=0).exclude(http_url='')
           .values_list('target_domain__project_id', 'name', 'http_url'))
    # every scanner finding on the port, open or closed, whatever kept its response: a template matches only what a service answered
    at_url('scanner finding', Vulnerability._base_manager.filter(**by_name)
           .values_list('subdomain__target_domain__project_id', 'subdomain__name', 'http_url', 'port'))
    for project, url, port in (Vulnerability._base_manager.filter(subdomain__isnull=True, target_domain__project_id__in=projects)
                               .values_list('target_domain__project_id', 'http_url', 'port').distinct().iterator(chunk_size=2000)):  # filed against the bare host
        try:
            host = urlsplit(url if '://' in (url or '') else f'//{url or ""}').hostname
        except ValueError:
            continue
        note('scanner finding', [(project, host, _port_of(url, port))])
    matches = CVEMatch._base_manager.filter(**by_name)
    port_of_match = ('subdomain__target_domain__project_id', 'subdomain__name', 'evidence__port')
    note('proven check', matches.filter(Q(template_result__in=('vulnerable', 'version_only')) | Q(triage__validation_status='hit')).values_list(*port_of_match))
    for project, host, steps in Triage.objects.filter(project_id__in=projects, host__in=names, validation_status='hit').values_list('project_id', 'host', 'validation_steps'):
        note('proven check', [(project, host, _port_of(str(step.get('target') or ''))) for step in steps or () if isinstance(step, dict) and step.get('result') == 'hit'])
    note('open finding', _live('match', matches.filter(source='port')).exclude(_LOW_MATCH).values_list(*port_of_match))
    hygiene = HygieneFinding.objects.filter(domain__project_id__in=projects)
    for project, host, severity, evidence in _live('hygiene', hygiene.filter(host__in=names, check_name__startswith='cleartext_')).values_list(
            'domain__project_id', 'host', 'severity', 'evidence'):
        if severity >= MEDIUM or _own_evidence(evidence):
            note('open finding', [(project, host, port) for port in _cleartext_ports(evidence)])
    where = re.compile(r'^(.+):([0-9]{1,5})$')
    for project, host, severity, check in _live('hygiene', hygiene.filter(host__contains=':')).values_list('domain__project_id', 'host', 'severity', 'check_name'):
        if (at := where.match(host)) and (check != NO_HANDSHAKE or severity >= MEDIUM):  # a TLS audit's finding on host:port read the handshake
            note('open finding', [(project, at.group(1), int(at.group(2)))])
    return out


def _cleartext_ports(evidence):
    evidence = evidence if isinstance(evidence, dict) else {}
    return evidence.get('ports') or [evidence.get('port')]


def _own_evidence(evidence):
    """Whether a cleartext finding's evidence holds what the service itself answered."""
    return isinstance(evidence, dict) and any(evidence.get(key) for key in _OWN_EVIDENCE)


def _live(kind, rows):
    from cveFeed.archive_closure import _live as live
    return live(kind, rows)


def _forget(ip_ids, left, hosts):
    """Take the unproven ports of these addresses out of what else is stored about their ``hosts`` (``[(address id, name, project)]``): the change
    snapshots (so that no port is reported as closed) and the open findings that rest on such a port alone. Only findings below medium that hold no evidence of
    their own are looked at (the module text says what the others do), and never a scanner's. Returns how many findings closed."""
    from cveFeed import activity, archive_closure, changes
    from cveFeed.models import CVEMatch, HostState, HygieneFinding
    from cveFeed.tls_audit import NO_HANDSHAKE
    from startScan.models import OPEN_PORT_STATES, IpAddress, Subdomain
    address = dict(IpAddress.objects.filter(pk__in=ip_ids).values_list('pk', 'address'))
    by_project = defaultdict(lambda: defaultdict(dict))  # {project: {host: {address: unproven numbers}}}
    stored = defaultdict(set)  # {project: the host names as they are stored}
    for ip_id, name, project in hosts:
        by_project[project][name.lower()][address[ip_id]] = left[ip_id]
        stored[project] |= {name, name.lower()}
    closed = 0
    for project, names in by_project.items():
        for row in HostState.objects.filter(project_id=project, host__in=sorted(names)):
            before = changes.fingerprint(row.state or {})
            for ip, numbers in names[row.host.lower()].items():
                known = ((row.state or {}).get('ips') or {}).get(ip)
                if isinstance(known, dict):
                    known['ports'] = {k: v for k, v in (known.get('ports') or {}).items() if not (k.endswith('/tcp') and changes._port_number(k) in numbers)}
                    known['accepts_all'] = True
            after = changes.fingerprint(row.state or {})
            if after != before:
                HostState.objects.filter(pk=row.pk).update(state=row.state, fingerprint=after)
        # a port number is unproven for a host when no address of it has a service there
        served = defaultdict(set)
        for name, number in (Subdomain._base_manager.filter(target_domain__project_id=project, name__in=sorted(stored[project]),
                                                            ip_addresses__ports__state__in=OPEN_PORT_STATES)
                             .values_list('name', 'ip_addresses__ports__number').distinct()):
            served[name.lower()].add(number)
        gone = {name: set().union(*found.values()) - served[name] for name, found in names.items()}
        rest = defaultdict(list)  # {(kind, port): [finding ids]}
        matches = _live('match', CVEMatch._base_manager.filter(_LOW_MATCH, subdomain__target_domain__project_id=project, source='port'))
        for pk, name, evidence in matches.filter(subdomain__name__in=sorted(stored[project])).values_list('pk', 'subdomain__name', 'evidence'):
            number = evidence.get('port') if isinstance(evidence, dict) else None
            if number in gone[name.lower()]:
                rest[('match', number)].append(pk)
        hygiene = _live('hygiene', HygieneFinding.objects.filter(domain__project_id=project, severity__lt=MEDIUM))
        for pk, name, evidence in hygiene.filter(host__in=sorted(stored[project]), check_name__startswith='cleartext_').values_list('pk', 'host', 'evidence'):
            ports = _cleartext_ports(evidence)
            if not _own_evidence(evidence) and all(n in gone[name.lower()] for n in ports):
                rest[('hygiene', ', '.join(map(str, ports)))].append(pk)
        for pk, where in hygiene.filter(check_name=NO_HANDSHAKE).values_list('pk', 'host'):
            name, _, number = where.lower().rpartition(':')
            if number.isdigit() and int(number) in gone.get(name, ()):
                rest[('hygiene', number)].append(pk)
        models = {'hygiene': hygiene, 'match': matches}
        n, now = 0, timezone.now()
        for (kind, number), pks in rest.items():
            n += archive_closure._close_kind(kind, models[kind].filter(pk__in=pks), project, CLOSED_NOTE.format(ports=number), BY, None, now)
        if n:
            archive_closure._after_write(project, sorted(names))
            activity.log('remediation', f'{n} open finding{"s" if n != 1 else ""} closed: nothing was ever read from the port{"s" if n != 1 else ""} '
                         f'{"they rest" if n != 1 else "it rests"} on, and the address accepts connections on every port', project=project)
        closed += n
    return closed
