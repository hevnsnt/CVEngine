"""Which open ports are real services, and the note for a host that answers on an unusually large number of ports (a tarpit, or a firewall or CDN
edge that accepts everything).

The rule (``sort_ports``) is the only place that decides whether an open TCP port is a service, and when in doubt a port is one. Accepting a
connection proves nothing: a cloud load balancer accepts one on every port. What is known of a port is one of three things:

* **proven** (``proven``): something was read from it, a banner, a product, version or CPE, a TLS certificate or handshake, an HTTP answer, script
  output, or a service the port scan named from an answer (method ``probed``; ``tcpwrapped`` and ``unknown`` name nothing, and a name with method
  ``table`` is a guess from the port number). Evidence stored apart from the row counts too (``read_by``, written by ``port_trim.settle``).
* **unasked** (``unasked``): nothing was read, and no service probe ever asked it. Port discovery and the full sweep store numbers only, so every port
  starts here. An unasked port is a service candidate on any address: listed, counted, scanned, a change when it is new, and asked soon
  (``cveFeed.port_ask``).
* **silent**: a service probe (a version scan of the port) asked it, and it gave nothing.

An address **accepts everything** (``accepts_everything``) when at least ``WRAPPED_PORTS`` of its ports were asked and found ``tcpwrapped`` (they accept
and close without a word) and its silent ports are at least ``SILENT_PER_SERVICE`` times the proven ones. Only there are the silent ports set aside,
and never an unasked one: on any other address a quiet port stays an open port, is listed and is scanned. A set aside port keeps its row in state
``startScan.models.UNPROVEN`` (``cveFeed.port_trim.settle`` writes it), so every reader of open ports, in Python or SQL, leaves it out and the raw count
stays available. It is asked again every ``port_ask.ASK_AGAIN_DAYS`` days, and is a service again the moment it says something.

The full-port sweep keeps at most ``agentapi.sentinel_dispatch.TARPIT_PORTS`` open ports of such an address (a Sentinel cuts its report, and the
server cuts any report that is longer), so the Services tab shows a short list instead of tens of thousands of rows. This module is the one note
that stands for the rest: one info finding per host (check ``portflood_many_ports``), derived from the ports already stored, never from a new probe. It
follows the same rule, so a server with many ports nobody asked yet has no such note.
Info findings carry no score points (the host score reads hygiene findings of severity low or worse). The finding resolves when a later sweep no
longer shows that many open ports. ``CVENGINE_HYGIENE_PORTFLOOD=0`` turns it off.
"""
import logging
import os
from types import SimpleNamespace

from cveFeed.hygiene import INFO, Finding

logger = logging.getLogger(__name__)

CHECK = 'portflood_many_ports'
PREFIX = 'portflood_'
THRESHOLD = 100  # open TCP ports on one address; agentapi.sentinel_dispatch.TARPIT_PORTS is the number a sweep keeps, so a cut list reaches it exactly
NOTE = 'port list truncated: this host answers on an unusually large number of ports (tarpit or filtering device)'
FIX = ('Nothing to fix on your side if this is a CDN edge or a filtering device. If the address is yours, check the firewall rule that answers for '
       'closed ports (a SYN-ACK for everything hides which services are really there) and a tarpit such as LaBrea or portspoof.')


WRAPPED_PORTS = 25  # ports of one address a service probe asked and that closed without a word: from here it may accept everything (measured: about 500 each)
SILENT_PER_SERVICE = 4  # and the silent ports are at least this many times the proven ones: 60 real services beside 100 quiet ports are a real server
NAMELESS = ('', 'unknown', 'tcpwrapped')
# what a check or a script read from the port, kept in Port.extra (``tunnel``: the TLS handshake the port scan made; ``read_by``: see port_trim.settle)
_READ = ('tunnel', 'hostname', 'devicetype', 'version_scripts', 'servicefp', 'db', 'nuclei_detect', 'host_reported', 'read_by')
READ_CHUNK = 5000  # port rows per read (``_ports_of``)
OPEN_PORT_ROW = ('ipaddress_id', 'port_id', 'port__service_name')  # what open_port_ids reads of an address to port link


def _extra(port):
    extra = getattr(port, 'extra', None)
    return extra if isinstance(extra, dict) else {}


def _name(port):
    return (getattr(port, 'service_name', None) or '').strip().lower()


def proven(port):
    """Whether something was read from ``port`` (a ``startScan.models.Port`` row), so that a service is known to be there."""
    if any(getattr(port, field, None) for field in ('product', 'version', 'cpe', 'banner', 'service_extra', 'http', 'tls')):
        return True
    extra = _extra(port)
    if any(extra.get(key) for key in _READ):
        return True
    scripts = extra.get('scripts')
    if isinstance(scripts, dict) and any(str(text).strip() and not str(text).strip().startswith('ERROR') for text in scripts.values()):
        return True
    name = _name(port)
    return name.startswith('ssl/') or (extra.get('method') == 'probed' and name not in NAMELESS)


def proven_record(record):
    """``proven`` for a port record of a scan report (the form ``port_inventory.persist_inventory`` reads), before it is a row."""
    return proven(SimpleNamespace(**{**record, 'extra': record}))


def asked(port):
    """Whether a service probe ever asked ``port`` what runs there: the time is on the row (``extra['asked']``, written by ``port_inventory``) or, on a
    row from before that mark, it says something only a service probe says. A name looked up by port number is no such sign."""
    extra = _extra(port)
    return bool(extra.get('asked')) or extra.get('method') == 'probed' or _name(port) == 'tcpwrapped'


def asked_at(port):
    """When a service probe last asked ``port`` (seconds since 1970), 0 when no time was kept."""
    at = _extra(port).get('asked')
    return at if isinstance(at, int) and not isinstance(at, bool) else 0


def unasked(port):
    """Whether nothing is known of ``port`` because nobody asked: it counts as a service until it is asked."""
    return not asked(port) and not proven(port)


def accepts_everything(services, silent):
    """Whether an address with ``services`` proven ports and the ``silent`` ports (rows that were asked) accepts connections on every port."""
    return sum(_name(p) == 'tcpwrapped' for p in silent) >= WRAPPED_PORTS and len(silent) >= SILENT_PER_SERVICE * services


def sort_ports(ports, fresh=False):
    """``(services, unproven)`` of one address's port rows: the open ports that count as services (any protocol; proven, or not asked yet), and the TCP
    ports that were asked and said nothing, on an address that accepts everything. Closed and filtered rows are in neither. A row already set aside
    stays so until something is read from it or ``port_trim.settle`` finds that the address no longer accepts everything (``fresh``: judge the address
    from its rows alone)."""
    from startScan.models import LISTENING_STATES, TCP_PROTOCOLS, UNPROVEN
    listening = [p for p in ports if p.state in LISTENING_STATES]
    if len(listening) < WRAPPED_PORTS and not any(p.state == UNPROVEN for p in listening):
        return listening, []
    services, silent = 0, []
    for port in listening:
        if port.protocol in TCP_PROTOCOLS:
            if proven(port):
                services += 1
            elif asked(port):
                silent.append(port)
    aside = silent
    if not accepts_everything(services, silent):
        aside = [] if fresh else [p for p in silent if p.state == UNPROVEN]
    left_out = {id(p) for p in aside}
    return [p for p in listening if id(p) not in left_out], aside


def accepting(ip_ids):
    """``{address id: {'services': proven ports, 'aside': silent ports, 'unasked': ports nobody asked}}`` of the addresses among ``ip_ids`` that accept
    everything, by the one rule (``sort_ports``). A port nobody asked is counted apart and never makes an address one of these. For the checks that trust
    no port of such an address (``cleartext``) and for the note about it (``findings_for``)."""
    from django.db.models import Count, Q

    from startScan.models import LISTENING_STATES, TCP_PROTOCOLS, UNPROVEN, IpAddress
    if not ip_ids:
        return {}
    crowded = list(IpAddress.ports.through.objects.filter(ipaddress_id__in=sorted(ip_ids), port__state__in=LISTENING_STATES, port__protocol__in=TCP_PROTOCOLS)
                   .order_by().values('ipaddress_id').annotate(n=Count('port_id'), aside=Count('port_id', filter=Q(port__state=UNPROVEN)))
                   .filter(Q(n__gte=WRAPPED_PORTS) | Q(aside__gt=0)).values_list('ipaddress_id', flat=True))
    rows, out = {}, {}
    for ip_id, port in _ports_of(crowded) if crowded else ():
        rows.setdefault(ip_id, []).append(port)
    for ip_id, ports in rows.items():
        services, aside = sort_ports(ports)
        if aside:
            waiting = sum(map(unasked, services))
            out[ip_id] = {'services': len(services) - waiting, 'aside': len(aside), 'unasked': waiting}
    return out


def open_port_ids(rows):
    """``{address id: {port id}}`` of the ports that count as services, for the counters that read ids and never the rows. ``rows``: ``(address id, port
    id, service name)`` of the ports in an open state (``OPEN_PORT_ROW``). The stored state says it once ``port_trim.settle`` has judged an address. One
    that is not settled yet (an update whose step has not run) is read and judged here, so a count is right before the step as well: one more read,
    only when there is such an address."""
    out, wrapped, unsettled = {}, {}, {}
    for ip_id, port_id, name in rows:
        out.setdefault(ip_id, set()).add(port_id)
        if name == 'tcpwrapped':
            wrapped[ip_id] = wrapped.get(ip_id, 0) + 1
    if crowded := [ip_id for ip_id, n in wrapped.items() if n >= WRAPPED_PORTS]:
        for ip_id, port in _ports_of(crowded):
            unsettled.setdefault(ip_id, []).append(port)
    for ip_id, ports in unsettled.items():
        out[ip_id] -= {p.pk for p in sort_ports(ports)[1]}
    return out


def note_for(ports):
    """The one line that stands for the unproven ports of an address, or '' when it has none."""
    from startScan.models import TCP_PROTOCOLS
    services, aside = sort_ports(ports)
    if not aside:
        return ''
    tcp = [p for p in services if p.protocol in TCP_PROTOCOLS]
    waiting = sum(map(unasked, tcp))
    n = len(tcp) - waiting
    line = f'This address accepts connections on every port, {n or "no"} real service{"" if n == 1 else "s"} found.'
    if waiting:
        line += f' {waiting} more port{" is" if waiting == 1 else "s are"} not asked yet and count{"s" if waiting == 1 else ""} as open until then.'
    return line


def enabled():
    return os.environ.get('CVENGINE_HYGIENE_PORTFLOOD', '1').strip().lower() not in ('0', 'false', 'no', 'off')


def _ports_of(ip_ids):
    """``[(address id, Port)]`` of the listening TCP ports of these addresses, by number. Two reads by key, in bounded pieces: as one join the database read
    both tables whole for 50 addresses when its statistics were behind (100 seconds of a settle of 300,000 ports)."""
    from startScan.models import LISTENING_STATES, TCP_PROTOCOLS, IpAddress, Port
    links = list(IpAddress.ports.through.objects.filter(ipaddress_id__in=sorted(ip_ids)).values_list('ipaddress_id', 'port_id'))
    pks, ports = sorted({port_id for _ip_id, port_id in links}), {}
    for start in range(0, len(pks), READ_CHUNK):
        ports.update({port.pk: port for port in Port.objects.filter(pk__in=pks[start:start + READ_CHUNK], state__in=LISTENING_STATES, protocol__in=TCP_PROTOCOLS)})
    return sorted(((ip_id, ports[pk]) for ip_id, pk in links if pk in ports), key=lambda row: (row[1].number, row[1].pk))


def evaluate(name, counts, services=None):
    """The finding of host ``name`` (or None): ``counts`` is ``{address: open TCP ports stored and asked}``, ``services`` how many of them are proven."""
    flooded = {a: n for a, n in counts.items() if n >= THRESHOLD}
    if not flooded:
        return None
    addresses = sorted(flooded)
    seen = max(flooded.values())
    evidence = {'source': 'port sweep', 'addresses': addresses[:10], 'open_ports_kept': seen, 'port_list_truncated': True,
                'severity_basis': 'rated info: a list of this length says something about the host, not about a service on it', 'remediation': FIX}
    if services is not None:
        evidence['real_services'] = services
    return Finding(CHECK, INFO, f'{name}: answers on every port, so open ports here are not trusted ({seen}+ open)',
                   f'This address answers on every port, so open ports here are not trusted: a port number says nothing about what runs there, and '
                   f'no service on it is reported unless it answered with its own greeting on its own port. {NOTE}. The ports '
                   f'shown are the first {seen}; the rest are not stored. Fix: {FIX}', name, evidence)


def findings_for(domain, hosts=None):
    """The port-flood finding of each host of ``domain`` (limited to ``hosts`` when given), from the stored ports."""
    if not enabled() or not domain.project_id:
        return []
    from cveFeed.cleartext import _allowed, _newest_rows, _scope
    from startScan.models import Port, Subdomain
    wanted, banned = _scope(domain, hosts)
    # Only this domain's own addresses are read, once: each host then reads its own from this map. Counting the ports of every address in the database for
    # each domain's check read the whole port table (612,846 rows on the VPS, 1.0 second) once per call, and hygiene calls this once per scan.
    found = accepting(set(Subdomain.objects.filter(target_domain=domain, ip_addresses__isnull=False).order_by().values_list('ip_addresses', flat=True).distinct()))
    services = {ip_id: row['services'] for ip_id, row in found.items()}
    # of the ports that were asked: many ports nobody asked yet are a server not read yet, and no reason to distrust one of them
    crowded_counts = {ip_id: n for ip_id, row in found.items() if (n := row['services'] + row['aside']) >= THRESHOLD}
    if not crowded_counts:
        return []
    from cveFeed import host_resolver
    current = host_resolver.current_target_names(domain)  # a name gone from the latest full scan keeps its old, stale ports
    names = {n for n in Subdomain.objects.filter(target_domain=domain, ip_addresses__in=sorted(crowded_counts)).order_by().values_list('name', flat=True).distinct()
             if _allowed(n, wanted, banned) and host_resolver.normalize(n) in current}
    if not names:
        return []
    out = []
    for sub in _newest_rows(domain, names, Port.objects.none()):
        counts = {ip.address: crowded_counts[ip.pk] for ip in sub.ip_addresses.all() if ip.pk in crowded_counts}
        finding = evaluate(sub.name, counts, sum(services[ip.pk] for ip in sub.ip_addresses.all() if ip.pk in crowded_counts))
        if finding:
            out.append(finding)
    return out
