"""Which open ports are real services, and the note for a host that answers on an unusually large number of ports (a tarpit, or a firewall or CDN
edge that accepts everything).

The rule (``sort_ports``) is the only place that decides whether an open TCP port is a service. Accepting a connection proves nothing: a cloud load
balancer accepts one on every port. A port is **proven** when something was read from it (``proven``): a banner, a product, version or CPE, a TLS
certificate or handshake, an HTTP answer, script output, or a service the port scan named from an answer (method ``probed``; ``tcpwrapped`` and ``unknown`` name
nothing, and a name with method ``table`` is a guess from the port number). Any other open port is **silent**. An address **accepts everything**
(``accepts_everything``) when its silent ports outnumber the proven ones by ``SILENT_PER_SERVICE`` to 1 and there are at least ``SILENT_PORTS`` of
them, or at least ``WRAPPED_PORTS`` that the port scan asked and found ``tcpwrapped``. Only there are the silent ports set aside: on any other address a
quiet port stays an open port, is listed and is scanned. A set aside port keeps its row in state ``startScan.models.UNPROVEN``
(``cveFeed.port_trim.settle`` writes it), so every reader of open ports, in Python or SQL, leaves it out and the raw count stays available.

The full-port sweep keeps at most ``agentapi.sentinel_dispatch.TARPIT_PORTS`` open ports of such an address (a Sentinel cuts its report, and the
server cuts any report that is longer), so the Services tab shows a short list instead of tens of thousands of rows. This module is the one note
that stands for the rest: one info finding per host (check ``portflood_many_ports``), derived from the ports already stored, never from a new probe.
Info findings carry no score points (the host score reads hygiene findings of severity low or worse). The finding resolves when a later sweep no
longer shows that many open ports. ``CVENGINE_HYGIENE_PORTFLOOD=0`` turns it off.
"""
import logging
import os

from cveFeed.hygiene import INFO, Finding

logger = logging.getLogger(__name__)

CHECK = 'portflood_many_ports'
PREFIX = 'portflood_'
THRESHOLD = 100  # open TCP ports on one address; agentapi.sentinel_dispatch.TARPIT_PORTS is the number a sweep keeps, so a cut list reaches it exactly
NOTE = 'port list truncated: this host answers on an unusually large number of ports (tarpit or filtering device)'
FIX = ('Nothing to fix on your side if this is a CDN edge or a filtering device. If the address is yours, check the firewall rule that answers for '
       'closed ports (a SYN-ACK for everything hides which services are really there) and a tarpit such as LaBrea or portspoof.')


SILENT_PORTS = 50  # silent open TCP ports of one address from which it may be one that accepts everything (measured: every such front end had more than 50 open)
WRAPPED_PORTS = 25  # the same, for ports the port scan asked and that closed the connection without a word
SILENT_PER_SERVICE = 4  # and the silent ports are at least this many times the proven ones: 60 real services beside 100 quiet ports are a real server
NAMELESS = ('', 'unknown', 'tcpwrapped')
# what a check or a script read from the port, kept in Port.extra (``tunnel``: the TLS handshake the port scan made; ``read_by``: see port_trim.settle)
_READ = ('tunnel', 'hostname', 'devicetype', 'version_scripts', 'servicefp', 'db', 'nuclei_detect', 'host_reported', 'read_by')


def proven(port):
    """Whether something was read from ``port`` (a ``startScan.models.Port`` row), so that a service is known to be there."""
    if any(getattr(port, field, None) for field in ('product', 'version', 'cpe', 'banner', 'service_extra', 'http', 'tls')):
        return True
    extra = getattr(port, 'extra', None)
    extra = extra if isinstance(extra, dict) else {}
    if any(extra.get(key) for key in _READ):
        return True
    scripts = extra.get('scripts')
    if isinstance(scripts, dict) and any(str(text).strip() and not str(text).strip().startswith('ERROR') for text in scripts.values()):
        return True
    name = (getattr(port, 'service_name', None) or '').strip().lower()
    return name.startswith('ssl/') or (extra.get('method') == 'probed' and name not in NAMELESS)


def accepts_everything(services, silent):
    """Whether an address with ``services`` proven ports and the ``silent`` ports (rows) accepts connections on every port."""
    if len(silent) < max(WRAPPED_PORTS, SILENT_PER_SERVICE * services):
        return False
    return len(silent) >= SILENT_PORTS or sum((p.service_name or '').strip().lower() == 'tcpwrapped' for p in silent) >= WRAPPED_PORTS


def sort_ports(ports, fresh=False):
    """``(services, unproven)`` of one address's port rows: the open ports that count as services (any protocol), and the TCP ports that only accept a
    connection on an address that accepts everything. Closed and filtered rows are in neither. A row already set aside stays so until something is
    read from it or ``port_trim.settle`` finds that the address no longer accepts everything (``fresh``: judge the address from its rows alone)."""
    from startScan.models import LISTENING_STATES, TCP_PROTOCOLS, UNPROVEN
    listening = [p for p in ports if p.state in LISTENING_STATES]
    if len(listening) < WRAPPED_PORTS and not any(p.state == UNPROVEN for p in listening):
        return listening, []
    silent = [p for p in listening if p.protocol in TCP_PROTOCOLS and not proven(p)]
    aside = silent
    if not accepts_everything(sum(p.protocol in TCP_PROTOCOLS for p in listening) - len(silent), silent):
        aside = [] if fresh else [p for p in silent if p.state == UNPROVEN]
    left_out = {id(p) for p in aside}
    return [p for p in listening if id(p) not in left_out], aside


def note_for(ports):
    """The one line that stands for the unproven ports of an address, or '' when it has none."""
    from startScan.models import TCP_PROTOCOLS
    services, unproven = sort_ports(ports)
    if not unproven:
        return ''
    n = sum(p.protocol in TCP_PROTOCOLS for p in services)
    return f'This address accepts connections on every port, {n or "no"} real service{"" if n == 1 else "s"} found.'


def enabled():
    return os.environ.get('CVENGINE_HYGIENE_PORTFLOOD', '1').strip().lower() not in ('0', 'false', 'no', 'off')


def _ports_of(ip_ids):
    """``[(address id, Port)]`` of the listening TCP ports of these addresses, one read."""
    from startScan.models import LISTENING_STATES, TCP_PROTOCOLS, IpAddress
    links = IpAddress.ports.through.objects.filter(ipaddress_id__in=sorted(ip_ids), port__state__in=LISTENING_STATES, port__protocol__in=TCP_PROTOCOLS)
    return [(link.ipaddress_id, link.port) for link in links.select_related('port').order_by('port__number', 'port_id')]


def evaluate(name, counts, services=None):
    """The finding of host ``name`` (or None): ``counts`` is ``{address: open TCP ports stored}``, ``services`` how many of them are proven."""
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
    from django.db.models import Count, Q

    from cveFeed.cleartext import _allowed, _newest_rows, _scope
    from startScan.models import LISTENING_STATES, TCP_PROTOCOLS, IpAddress, Port, Subdomain
    wanted, banned = _scope(domain, hosts)
    # Only this domain's own addresses are counted. Counting the ports of every address in the database for each domain's check read the whole port table
    # (612,846 rows on the VPS, 1.0 second) once per call, and hygiene calls this once per scan. The subquery keeps the count per address exact:
    # a join through the hosts would count each port once per host that shares the address.
    own = Subdomain.objects.filter(target_domain=domain).order_by().values('ip_addresses')
    crowded = (IpAddress.objects.filter(pk__in=own)
               .annotate(n=Count('ports', filter=Q(ports__state__in=LISTENING_STATES, ports__protocol__in=TCP_PROTOCOLS)))
               .filter(n__gte=THRESHOLD))
    # The crowded addresses are counted once: each host then reads its own from this map instead of running the count again per host.
    crowded_counts = dict(crowded.values_list('pk', 'n'))
    if not crowded_counts:
        return []
    rows = {}
    for ip_id, port in _ports_of(crowded_counts):
        rows.setdefault(ip_id, []).append(port)
    services = {}
    for ip_id in list(crowded_counts):
        real, unproven = sort_ports(rows.get(ip_id, ()))
        if unproven:
            services[ip_id] = sum(p.protocol in TCP_PROTOCOLS for p in real)
        else:
            del crowded_counts[ip_id]  # that many services that each said something: a busy server, not an address that accepts everything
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
