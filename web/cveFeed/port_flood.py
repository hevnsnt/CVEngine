"""A host that answers on an unusually large number of ports (a tarpit, or a firewall or CDN edge that accepts everything).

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


def enabled():
    return os.environ.get('CVENGINE_HYGIENE_PORTFLOOD', '1').strip().lower() not in ('0', 'false', 'no', 'off')


def evaluate(name, counts):
    """The finding of host ``name`` (or None): ``counts`` is ``{address: open TCP ports stored}``."""
    flooded = {a: n for a, n in counts.items() if n >= THRESHOLD}
    if not flooded:
        return None
    addresses = sorted(flooded)
    seen = max(flooded.values())
    evidence = {'source': 'port sweep', 'addresses': addresses[:10], 'open_ports_kept': seen, 'port_list_truncated': True,
                'severity_basis': 'rated info: a list of this length says something about the host, not about a service on it', 'remediation': FIX}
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
    from startScan.models import OPEN_PORT_STATES, TCP_PROTOCOLS, IpAddress, Port, Subdomain
    wanted, banned = _scope(domain, hosts)
    # Only this domain's own addresses are counted. Counting the ports of every address in the database for each domain's check read the whole port table
    # (612,846 rows on the VPS, 1.0 second) once per call, and hygiene calls this once per scan. The subquery keeps the count per address exact:
    # a join through the hosts would count each port once per host that shares the address.
    own = Subdomain.objects.filter(target_domain=domain).order_by().values('ip_addresses')
    crowded = (IpAddress.objects.filter(pk__in=own)
               .annotate(n=Count('ports', filter=Q(ports__state__in=OPEN_PORT_STATES, ports__protocol__in=TCP_PROTOCOLS)))
               .filter(n__gte=THRESHOLD))
    # The crowded addresses are counted once: each host then reads its own from this map instead of running the count again per host.
    crowded_counts = dict(crowded.values_list('pk', 'n'))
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
        finding = evaluate(sub.name, counts)
        if finding:
            out.append(finding)
    return out
