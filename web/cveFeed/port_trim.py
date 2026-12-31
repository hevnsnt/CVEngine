"""Cut the stored port list of an address that answers on almost every port to the number the product keeps.

A Sentinel's full-port report is cut to ``TARPIT_PORTS`` open ports for an address like that (a tarpit, a load balancer or a filtering device,
``agentapi.sentinel_dispatch``): more says something about the address, not about a service on it, and ``port_flood`` files that as one finding. Lists
stored before the cut (or by a path that did not apply it) stayed whole: on the production VPS 45 addresses, mostly cloud load balancers, held 605,829 of
the 612,846 stored ports, 65,535 rows each. Every task that read a host pointing at one of them loaded all of its rows into Python: the work planner's
census alone grew a worker by 1.3 GB per run and the lanes sat at the container's memory ceiling (11/10). This keeps every proven service of
such an address (``port_flood.proven``) and its lowest other open TCP ports, ``TARPIT_PORTS`` in all, and removes the rest. The finding still stands (it
fires from ``THRESHOLD`` ports).

``settle`` stores what ``port_flood.sort_ports`` decides: the ports of an address that accepts everything on which nothing was ever read go to state
``unproven`` (and back to ``open`` when something is read or the address stops accepting everything), and the findings that rest on nothing but such a
port close. The port writers call it for the addresses a report changed; the upgrade step ``settle_unproven_ports`` runs it once over the inventory.
"""
import logging
from collections import defaultdict
from urllib.parse import urlsplit

from django.db import transaction
from django.db.models import Count, Q

logger = logging.getLogger(__name__)

DELETE_BATCH = 2000
SETTLE_CHUNK = 50  # addresses judged and written per transaction
CLOSED_NOTE = 'Closed automatically: this address accepts connections on every port and nothing was ever read from port {ports}, so no service is known to be there.'
BY = 'unproven_port'  # the ``by`` of the audit events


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
    """The ids of the open TCP ports of address ``ip_id`` beyond ``keep``: its proven services all stay, then its lowest other ports (by number, then id)."""
    from cveFeed.port_flood import proven
    from startScan.models import LISTENING_STATES, TCP_PROTOCOLS, Port
    keep = keep_count() if keep is None else keep
    rows = Port.objects.filter(ports__id=ip_id, state__in=LISTENING_STATES, protocol__in=TCP_PROTOCOLS).order_by('number', 'id')
    total, silent = 0, []
    for port in rows.defer('description').iterator(chunk_size=2000):
        total += 1
        if not proven(port):
            silent.append(port.pk)
    return silent[max(0, keep - (total - len(silent))):]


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
    """Store the state of every port of these addresses (default: ``candidates``) as the rule has it, and close what rests on an unproven port alone.
    ``apply`` False rolls each chunk back (a dry run). Idempotent. Returns ``{'addresses', 'unproven', 'services', 'set_aside', 'restored', 'closed'}``:
    the addresses that accept everything, their unproven ports and services, the rows whose state changed, and the findings closed."""
    ids = candidates() if ip_ids is None else sorted(set(ip_ids))
    out = dict.fromkeys(('addresses', 'unproven', 'services', 'set_aside', 'restored', 'closed'), 0)
    for start in range(0, len(ids), SETTLE_CHUNK):
        with transaction.atomic():
            for key, n in _settle_chunk(ids[start:start + SETTLE_CHUNK]).items():
                out[key] += n
            if not apply:
                transaction.set_rollback(True)
    return out


def _settle_chunk(ip_ids):
    from cveFeed.port_flood import _ports_of, sort_ports
    from startScan.models import TCP_PROTOCOLS, UNPROVEN, Port, Subdomain
    ports = defaultdict(list)
    for ip_id, port in _ports_of(ip_ids):
        ports[ip_id].append(port)
    aside = {ip_id: found for ip_id, rows in ports.items() if (found := sort_ports(rows, fresh=True)[1])}
    hosts = list(Subdomain._base_manager.filter(ip_addresses__in=sorted(aside), target_domain__project__isnull=False)
                 .values_list('ip_addresses', 'name', 'target_domain__project_id')) if aside else []
    wanted = {(project, name.lower(), port.number): [] for ip_id, name, project in hosts for port in aside[ip_id]}
    if wanted:
        for ip_id, name, project in hosts:
            for port in aside[ip_id]:
                wanted[(project, name.lower(), port.number)].append(port)
        for key, what in _read_elsewhere(wanted).items():
            for port in wanted[key]:  # a check read this port and stored it apart from the row: say so on the row, and it is proven
                if not (port.extra or {}).get('read_by'):
                    port.extra = {**(port.extra or {}), 'read_by': what}
                    port.save(update_fields=['extra'])
    out = dict.fromkeys(('addresses', 'unproven', 'services', 'set_aside', 'restored', 'closed'), 0)
    hide, show, left = [], [], {}
    for ip_id, rows in ports.items():
        services, unproven = sort_ports(rows, fresh=True)
        hide += [p.pk for p in unproven if p.state != UNPROVEN]
        show += [p.pk for p in services if p.state == UNPROVEN]
        if unproven:
            left[ip_id] = {p.number for p in unproven}
            out['addresses'] += 1
            out['unproven'] += len(unproven)
            out['services'] += sum(p.protocol in TCP_PROTOCOLS for p in services)
    for state, pks in ((UNPROVEN, hide), ('open', show)):
        for start in range(0, len(pks), DELETE_BATCH):
            Port.objects.filter(pk__in=pks[start:start + DELETE_BATCH]).update(state=state)
    out['set_aside'], out['restored'] = len(hide), len(show)
    changed = set(hide)
    touched = {ip_id for ip_id in left if any(p.pk in changed for p in ports[ip_id])}
    if touched:
        out['closed'] = _forget(touched, left, [h for h in hosts if h[0] in touched])
    if hide or show:
        from cveFeed import snapshot_cache
        snapshot_cache.bump_on_commit()  # the port counts on the live screens change with this commit
    return out


def _port_of(row):
    """The port a scanner finding (``port``, ``http_url``) is about, or None."""
    if row['port']:
        return row['port']
    url = row['http_url'] or ''
    try:
        return urlsplit(url if '://' in url else f'//{url}').port
    except ValueError:
        return None


def _read_elsewhere(wanted):
    """``{(project, host, port): what}`` of the ports in ``wanted`` that a check read although the port row says nothing: a stored certificate, a service
    feature reading, or a scanner finding that keeps the answer it rests on."""
    from cveFeed.models import ServiceFeature, TlsCertificate
    from cvengine.definitions import NUCLEI
    projects, names = {k[0] for k in wanted}, sorted({k[1] for k in wanted})
    numbers = {k[2] for k in wanted}
    out = {}
    for model, what in ((TlsCertificate, 'certificate'), (ServiceFeature, 'service feature')):
        rows = model.objects.filter(domain__project_id__in=projects, host__in=names, port__in=numbers)
        if model is ServiceFeature:
            rows = rows.filter(transport='tcp').exclude(feature='slp', value='no')  # an SLP "no" is a refused connection
        for project, host, port in rows.values_list('domain__project_id', 'host', 'port'):
            if (project, host.lower(), port) in wanted:
                out[(project, host.lower(), port)] = what
    rows = _scanner_rows(projects, names).filter(~Q(response='') & Q(response__isnull=False) | Q(extracted_results__len__gt=0) | Q(oast_interaction__isnull=False)
                                                 | ~Q(source=NUCLEI) & Q(source__isnull=False))
    for row in rows.values('subdomain__name', 'subdomain__target_domain__project_id', 'port', 'http_url').iterator(chunk_size=2000):
        key = (row['subdomain__target_domain__project_id'], row['subdomain__name'].lower(), _port_of(row))
        if key in wanted:
            out[key] = 'scanner finding'
    return out


def _scanner_rows(projects, names):
    from cveFeed.archive_closure import _live
    from startScan.models import Vulnerability
    return _live('vulnerability', Vulnerability._base_manager.filter(subdomain__target_domain__project_id__in=projects, subdomain__name__in=names))


def _forget(ip_ids, left, hosts):
    """Take the unproven ports of these addresses out of what else is stored about their ``hosts`` (``[(address id, name, project)]``): the change
    snapshots (so that no port is reported as closed) and the open findings that rest on such a port alone. Returns how many findings closed."""
    from cveFeed import activity, archive_closure, changes
    from cveFeed.models import CVEMatch, HostState, HygieneFinding
    from cveFeed.tls_audit import NO_HANDSHAKE
    from django.utils import timezone
    from startScan.models import OPEN_PORT_STATES, IpAddress, Subdomain
    address = dict(IpAddress.objects.filter(pk__in=ip_ids).values_list('pk', 'address'))
    by_project = defaultdict(lambda: defaultdict(dict))  # {project: {host: {address: unproven numbers}}}
    for ip_id, name, project in hosts:
        by_project[project][name.lower()][address[ip_id]] = left[ip_id]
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
        for name, number in (Subdomain._base_manager.filter(target_domain__project_id=project, name__in=sorted(names), ip_addresses__ports__state__in=OPEN_PORT_STATES)
                             .values_list('name', 'ip_addresses__ports__number').distinct()):
            served[name.lower()].add(number)
        gone = {name: set().union(*found.values()) - served[name] for name, found in names.items()}
        rest = defaultdict(list)  # {(kind, port): [finding ids]}
        for row in _scanner_rows([project], sorted(names)).values('pk', 'subdomain__name', 'port', 'http_url').iterator(chunk_size=2000):
            if (number := _port_of(row)) in gone[row['subdomain__name'].lower()]:
                rest[('vulnerability', number)].append(row['pk'])
        for pk, name, evidence in (archive_closure._live('match', CVEMatch._base_manager.filter(
                subdomain__target_domain__project_id=project, subdomain__name__in=sorted(names), source='port')).values_list('pk', 'subdomain__name', 'evidence')):
            number = evidence.get('port') if isinstance(evidence, dict) else None
            if number in gone[name.lower()]:
                rest[('match', number)].append(pk)
        hygiene = archive_closure._live('hygiene', HygieneFinding.objects.filter(domain__project_id=project))
        for pk, name, evidence in hygiene.filter(host__in=sorted(names), check_name__startswith='cleartext_').values_list('pk', 'host', 'evidence'):
            ports = (evidence or {}).get('ports') or [(evidence or {}).get('port')]
            if ports and all(n in gone[name.lower()] for n in ports):
                rest[('hygiene', ', '.join(map(str, ports)))].append(pk)
        for pk, where in hygiene.filter(check_name=NO_HANDSHAKE).values_list('pk', 'host'):
            name, _, number = where.lower().rpartition(':')
            if number.isdigit() and int(number) in gone.get(name, ()):
                rest[('hygiene', number)].append(pk)
        models = {'vulnerability': _scanner_rows([project], sorted(names)), 'hygiene': hygiene,
                  'match': archive_closure._live('match', CVEMatch._base_manager.filter(subdomain__target_domain__project_id=project))}
        n, now = 0, timezone.now()
        for (kind, number), pks in rest.items():
            n += archive_closure._close_kind(kind, models[kind].filter(pk__in=pks), project, CLOSED_NOTE.format(ports=number), BY, None, now)
        if n:
            archive_closure._after_write(project, sorted(names))
            activity.log('remediation', f'{n} open finding{"s" if n != 1 else ""} closed: nothing was ever read from the port{"s" if n != 1 else ""} '
                         f'{"they rest" if n != 1 else "it rests"} on, and the address accepts connections on every port', project=project)
        closed += n
    return closed
