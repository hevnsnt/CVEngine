"""Background UDP exposure sweep: a slow, polite look at a short list of UDP ports of ONE in-scope IP at a time, run by a Sentinel.

The TCP sweep (cveFeed.fullscan) never touches UDP, and the services that matter most for exposure there (DNS, NTP, SNMP, IKE, IPMI,
SSDP, memcached) all speak it. A scanner scans a small curated list (``DEFAULT_PORTS``, the scanner library's) at a low rate, one IP at a time, each
IP at most once a week (the ledger service ``udp-scan``). It rides the same celery-beat firing as the TCP sweep (``background_full_scan`` calls
``kick``) but runs on a queue of its own (``udp_queue``), and has its own switch (``CVENGINE_UDPSCAN``, on by default). Like the other slow sweeps it
stops while scanning is paused, scans no address an organization excluded or that is not scannable, and skips a project whose bug bounty
engagement has not confirmed automated testing. Like the TCP full-port sweep, it also defers its whole firing, instance-wide,
while any project still has a host missing core first-pass coverage (see cveFeed.coverage_topup.backlog_exists): a deep UDP
sweep of one address is never worth more than a first pass over every host.

Nothing runs on this server. Each address goes to a live, eligible Sentinel (``agentapi.sentinel_dispatch.try_nmap_udp``); with none able to take it
the address stays due (``ScannerUnavailable``) and is never scanned here. A Sentinel's UDP report travels as the scanner's own raw XML, not pre-parsed
JSON: UDP's state vocabulary and script output are read correctly only by the scanner library's ``parse_xml`` (``cveFeed.port_inventory.parse_xml``),
so that one function, hardened against hostile XML, is the sole place a report is ever turned into a record.

What a UDP answer means. UDP has no handshake: a port that replies is ``open``; one that sends an ICMP port-unreachable is ``closed``;
silence is ``open|filtered`` (open but quiet, or dropped by a firewall), which a scanner cannot tell apart. ``-sV`` sends its service
probes to the ``open|filtered`` ports and promotes the ones that answer to ``open``, so only a port that answered is ever stored as
``open`` (and so in the exposure, the heat, the CVE evidence and the search). A port that stayed silent is stored as ``open|filtered``
only on a host that answered other probes with a port-unreachable (so the silence is selective, not a firewall dropping everything),
and is never counted as open anywhere (``startScan.models.OPEN_PORT_STATES``). A port that was open and goes silent keeps its state
for ``UNANSWERED_LIMIT`` sweeps, because one lost datagram is not a closed port.

What it records: the open UDP ports and their service, product and version (the same ``Port`` rows and the same CVE correlation as
TCP services, keyed by number and protocol, so UDP 161 and TCP 161 are two rows); product and version a script proved when ``-sV``
named none (SNMP sysDescr, SSDP server string, NTP readvar); and findings for the services that should not answer the internet
(memcached, SNMP with the public community, NTP control queries, SSDP, IPMI). Findings are derived from the stored ports of each
host, never from one run, so a host with two addresses keeps what the other address showed. What an SNMP agent's sysDescr states (a
Cisco, Juniper, Aruba or Ubiquiti release, an APC card's firmware, a Windows build, a Linux kernel) is also stored as a version reading of
each host on the address (``cveFeed.version_sources.refresh_snmp``, probe ``vsrc:snmp``), and dropped when a later sweep no longer reads it.
"""
import json
import logging
import os
import re
import time
from datetime import timedelta

from django.utils import timezone

from cvengine_scanner import flags as scan_flags

logger = logging.getLogger(__name__)

SERVICE = 'udp-scan'  # ledger: one sweep per IP per week (CVENGINE_TTL_UDP_SCAN, hours)
FAILED_SERVICE = 'udp-scan-failed'  # an IP whose sweep failed is asked again tomorrow, not at the next firing
NO_IPV6_SERVICE = 'udp-scan-noipv6'  # an IPv6 address every live Sentinel of its tenant had no route to: not scanned, not failed (asked again after a day)
NO_IPV6_KEY = 'cvengine:udpscan:noipv6'  # prefix of the per Sentinel flags (``:agent:<id>``, ``:last:<id>``, ``:addr:<id>:<digest>``), each held for a day
NO_IPV6_TTL = 24 * 3600
QUEUE = 'udp_queue'
CLAIM_KEY = 'cvengine:udpscan'
CLAIM_TTL = 3 * 3600
STATUS_KEY = 'cvengine:udpscan:status'
STATUS_TTL = 30 * 24 * 3600
RUN_BUDGET_SECONDS = 8 * 60  # a firing starts no new IP after this, so it ends before the next one
MAX_ELIGIBLE = 5000  # in-scope addresses looked at per pick
MAX_CHECKED = 50  # scope checks (they resolve names) per pick
MAX_PAGES = 40  # pages of MAX_ELIGIBLE addresses one pick may read while it looks for due ones (200,000 addresses)
MAX_EMPTY_PER_DAY = 3  # times in 24 hours a scanner may return an unusable report for one address before it is asked again tomorrow
EMPTY_TTL = 24 * 3600
EMPTY_KEY = 'cvengine:udpscan:empty:'
MAX_WAITING = 3  # addresses no scanner could take that end a firing: a scanner that is offline is offline for the rest too
MAX_FINDING_HOSTS = 10  # names of one address that get its findings
MAX_PORTS = 64
UNANSWERED_LIMIT = 2  # sweeps in a row a port that was open may stay silent before it is no longer called open
OPEN_FILTERED = 'open|filtered'

# The curated list: what matters for exposure, not what is common (the scanner library's UDP_PORTS; each is documented in docs/PIPELINE.md).
DEFAULT_PORTS = scan_flags.UDP_PORTS
PORT_NOTES = {
    53: 'DNS', 67: 'DHCP server', 68: 'DHCP client', 69: 'TFTP', 123: 'NTP', 137: 'NetBIOS name service', 161: 'SNMP',
    500: 'IKE (IPsec VPN)', 514: 'syslog', 623: 'IPMI (BMC)', 1194: 'OpenVPN', 1812: 'RADIUS authentication',
    1813: 'RADIUS accounting', 1900: 'SSDP (UPnP)', 4500: 'IPsec NAT-T', 5060: 'SIP', 5353: 'mDNS', 11211: 'memcached',
    111: 'rpcbind (portmapper)', 3671: 'KNX/IP (building automation)', 9600: 'Omron FINS (PLC)', 44818: 'EtherNet/IP (industrial)',
    47808: 'BACnet (building automation)',
}
INFO, LOW, MEDIUM, HIGH, CRITICAL = 0, 1, 2, 3, 4

# Findings: check name -> (port, severity, what it is, why it is that severity, the fix, the script that proves it or '').
# A finding with a script needs that script's answer on the port, otherwise the answer alone (state ``open``: a reply came back).
RISKY = {
    'udp_memcached': (11211, HIGH, 'memcached answers on UDP',
                      'memcached answers any UDP datagram without authentication: it can be used to reflect and amplify a flood '
                      'at a victim (amplification of tens of thousands of times), and to read or change the cache.',
                      'Do not expose memcached. Bind it to localhost or a private interface, disable UDP (-U 0), and firewall '
                      'port 11211 from the internet.', ''),
    'udp_snmp_public': (161, HIGH, 'SNMP answers the default "public" community',
                        'The device handed its system description to the default read community, so anyone can read its '
                        'configuration and network details, and the same community is often accepted for more.',
                        'Disable SNMPv1 and v2c, or change the community to a long secret and restrict it to the management '
                        'network. Use SNMPv3 with authentication and encryption, and firewall UDP 161 from the internet.',
                        'snmp-sysdescr'),
    'udp_ntp_readvar': (123, LOW, 'NTP answers control queries (readvar)',
                        'The server answers NTP mode 6 control queries from any source: it discloses its version, system and '
                        'configuration, and can be used to reflect a flood at a victim.',
                        'Restrict control queries (restrict ... noquery in ntp.conf, or the equivalent) and update ntpd. A public '
                        'time server should answer time requests only.', 'ntp-info'),
    'udp_ssdp': (1900, MEDIUM, 'SSDP (UPnP discovery) answers',
                 'A UPnP discovery service answers the internet: it describes the device, can be used to reflect and amplify a '
                 'flood, and often fronts a UPnP control interface that lets software open ports in the firewall.',
                 'Disable UPnP on internet-facing interfaces and block UDP 1900 at the border.', ''),
    'udp_ipmi': (623, HIGH, 'IPMI (the server management controller) answers',
                 'The baseboard management controller answers the internet. IPMI 2.0 discloses password hashes to anyone who asks '
                 '(RAKP, CVE-2013-4786) and the controller gives full control of the machine.',
                 'Put the management interface on a separate management network, never on a public address, and block UDP 623.', 'ipmi-version'),
    'udp_dns_open_resolver': (53, HIGH, 'DNS server is an open resolver',
                              'The server resolved a name it is not authoritative for, for anyone (nmap dns-recursion): it can be used to '
                              'reflect and amplify a flood at a victim, and to poison or snoop on its cache.',
                              'Allow recursion only for your own networks (allow-recursion in BIND, access-control in Unbound), or turn it '
                              'off on an authoritative server.', 'dns-recursion'),
    'udp_bacnet': (47808, CRITICAL, 'BACnet building controller answers the internet',
                   'A BACnet device handed its identity (vendor, model, firmware) to an anonymous Read Property request. BACnet has no '
                   'authentication: anyone who reaches it can read and write the building\'s HVAC, access control and lighting points.',
                   'Take building automation off the internet: put it on a separate network reached only through a VPN, and block UDP 47808.',
                   'bacnet-info'),
    'udp_knx': (3671, CRITICAL, 'KNX/IP building automation gateway answers the internet',
                'A KNX/IP gateway described itself to an anonymous request. KNX has no authentication on most installations: anyone who '
                'reaches the gateway can switch the building\'s lights, blinds, heating and locks.',
                'Keep KNX/IP gateways off the internet (VPN only), enable KNX Secure where the devices support it, and block UDP 3671.',
                'knx-gateway-info'),
    'udp_enip': (44818, CRITICAL, 'EtherNet/IP industrial device answers the internet',
                 'An EtherNet/IP (CIP) device returned its identity (vendor, product, revision, serial) over UDP. CIP has no '
                 'authentication of its own: anyone who reaches it can read and, with the controller\'s commands, change the process.',
                 'Take the controller off the internet: separate OT network, VPN only, block UDP and TCP 44818 at the border.', 'enip-info'),
    'udp_omron': (9600, CRITICAL, 'Omron FINS controller answers the internet',
                  'An Omron PLC returned its controller data to an anonymous FINS request over UDP. FINS has no authentication: anyone who '
                  'reaches it can read and write the controller\'s memory and stop it.',
                  'Take the controller off the internet: separate OT network, VPN only, block UDP and TCP 9600 at the border.', 'omron-info'),
}
SEVERITY_WORDS = {INFO: 'info', LOW: 'low', MEDIUM: 'medium', HIGH: 'high', CRITICAL: 'critical'}


_last_status = {}
_empty_local = {}
_ipv6_local = {}


class UdpScanError(RuntimeError):
    """The sweep of one address produced no usable result."""


class NoIpv6Route(UdpScanError):
    """The Sentinel had no route to an IPv6 address: nmap finished and scanned no host. Not a failed scan of the address, and not yet proof that the
    Sentinel has no IPv6 at all: ``scan_ip`` records the address against ``agent_id`` (the Sentinel that said so, set by ``try_nmap_udp``), and only
    two different global addresses in a row make it a Sentinel that is skipped for IPv6 work. Other Sentinels are unaffected."""
    agent_id = None


# ----------------------------------------------------------------------------- settings

def _truthy(value):
    return str(value).strip().lower() not in ('0', 'false', 'no', 'off')


def enabled():
    """CVENGINE_UDPSCAN: on unless it is 0/false/no/off."""
    return _truthy(os.environ.get('CVENGINE_UDPSCAN', '1'))


def ports():
    """The UDP ports a scanner sweeps now: the scanner library's curated list (``DEFAULT_PORTS``), with SNMP and the industrial ports only while the owner of the
    server allows them (``safe_tools``), whether or not the pinned library still lists them."""
    from cveFeed import safe_tools
    return sorted({*DEFAULT_PORTS, safe_tools.SNMP_PORT, *safe_tools.INDUSTRIAL_UDP_PORTS} - safe_tools.udp_left_out())


def _store():
    from cvengine import resources
    return getattr(resources.get_store(), 'r', None)


def record_status(state, reason='', **extra):
    """Remember what the last firing found out (``ok``, ``unavailable`` with the reason, ``paused``) where the web container can read it:
    the capability belongs to the worker container, so only the worker can say. Never fatal."""
    value = {'state': state, 'reason': reason, 'at': timezone.now().isoformat(), **extra}
    _last_status.update(value=value)  # this process's own copy, for a store that cannot be reached
    try:
        client = _store()
        if client is not None:
            client.set(STATUS_KEY, json.dumps(value), ex=STATUS_TTL)
    except Exception:  # noqa: BLE001
        logger.warning('could not record the UDP sweep status', exc_info=True)
    return value


def recorded_status():
    try:
        client = _store()
        raw = client.get(STATUS_KEY) if client is not None else None
        return json.loads(raw) if raw else _last_status.get('value')
    except Exception:  # noqa: BLE001
        return _last_status.get('value')


def status(problems=None):
    """For the system status: whether the sweep is on and able to run, the last thing it said, and what it holds. ``problems`` (a list)
    receives a line when the sweep cannot run."""
    from cveFeed import ledger
    from startScan.models import Port
    last = recorded_status() or {}
    if not enabled():
        state, reason = 'off', 'CVENGINE_UDPSCAN is off'
    else:
        state, reason = last.get('state') or 'waiting', last.get('reason') or ''
    if state == 'unavailable' and problems is not None:
        problems.append(f'udp scan: {reason}')
    cutoff = timezone.now() - timedelta(seconds=ledger.ttl(SERVICE))
    from django.db.models import Count, Q

    from cveFeed.models import ServiceRun
    udp = Port.objects.filter(protocol='udp').aggregate(open=Count('id', filter=Q(state='open')), unanswered=Count('id', filter=Q(state=OPEN_FILTERED)))  # one pass over the ports, not two
    return {'enabled': enabled(), 'state': state, 'reason': reason, 'last_firing_at': last.get('at'),
            'ports': ports(), 'ips_covered': ServiceRun.objects.filter(service=SERVICE, status='done', finished_at__gte=cutoff).count(),
            'open_udp_ports': udp['open'], 'unanswered_udp_ports': udp['unanswered']}


# ----------------------------------------------------------------------------- choosing the address

def asset_of(ip):
    """The ledger key of one IpAddress row: the same address in two organizations is two rows, so two assets."""
    address = (ip.address or '').strip().lower()
    return f'{address}@{ip.org_id}' if ip.org_id else address


def due(limit=MAX_ELIGIBLE, want=MAX_CHECKED):
    """In-scope addresses whose last sweep is older than the TTL, never-swept first, then the longest waiting, minus the ones that
    failed recently. In scope is the TCP sweep's: attached to an active host of a project, not a CDN. A project whose bug bounty
    engagement has not confirmed automated testing does not count (the helper the conductor and the bucket sweep use), so an address
    reached only through such a project is never scanned.

    The addresses are read ``limit`` at a time in id order and the next page is read only while fewer than ``want`` due addresses have been
    found, so an install whose first ``limit`` addresses are all freshly swept still reaches the ones after them (a single page cut the list
    at the first ``limit`` ids for good), and one whose first page has enough stops after it."""
    from django.db.models import Exists, OuterRef
    from cveFeed import fullscan, ledger
    from cveFeed.conductor import bounty_blocked_projects
    from startScan.models import IpAddress
    attached = fullscan.active_attached(OuterRef('pk')).exclude(target_domain__project_id__in=bounty_blocked_projects())
    base = IpAddress.objects.filter(Exists(attached), is_cdn=False, address__isnull=False).exclude(address='')
    epoch = timezone.now() - timedelta(days=36500)
    wanted, after = [], 0
    for _page in range(MAX_PAGES):
        rows = list(base.filter(id__gt=after).order_by('id')[:limit])  # keyset, not OFFSET: each page starts where the last ended
        if not rows:
            break
        after = rows[-1].id
        assets = {asset_of(ip): ip for ip in rows}
        fresh = ledger.fresh(SERVICE, assets)
        failed = ledger.fresh(FAILED_SERVICE, assets) | ledger.fresh(NO_IPV6_SERVICE, assets)  # an IPv6 address a Sentinel had no route to waits out its day too
        last = ledger.last_run(SERVICE, assets)
        wanted += [(last.get(asset) or epoch, ip.id, ip) for asset, ip in assets.items() if asset not in fresh and asset not in failed]
        if len(wanted) >= want or len(rows) < limit:
            break
    return [ip for _when, _pk, ip in sorted(wanted, key=lambda item: item[:2])]


def pick(skip=()):
    """The next IpAddress to scan, or None. The gate is the TCP sweep's own (``fullscan.in_scope``): a scannable address, a name that
    is not excluded or archived and does not resolve anywhere blocked, never a shared platform's edge. ``skip`` holds ids this firing
    already found no scanner for."""
    from cveFeed import fullscan
    for ip in due()[:MAX_CHECKED]:
        if ip.pk in skip:
            continue
        try:
            if fullscan.in_scope(ip):
                return ip
        except Exception:  # noqa: BLE001 - one odd row must not stop the rotation
            logger.warning('udp scan: could not check %s', ip.address, exc_info=True)
    return None


# ----------------------------------------------------------------------------- the address, and what a report says about it

def normalize_address(value):
    """One spelling of an IP address, for comparing the server's string with the one a scanner's report carries: nmap prints an IPv6 address
    in its own compressed form (``2600:1900::1a0:0``), the database may hold ``2600:1900:0:0::1a0:0``, ``...::`` with a trailing ``::``,
    upper case, ``[brackets]`` or a ``%zone``. IPv4 and anything that is not an address come back stripped and lower-cased."""
    import ipaddress
    text = str(value or '').strip().lower()
    if text.startswith('[') and text.endswith(']'):
        text = text[1:-1]
    text = text.split('%', 1)[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text


MAX_TAG = 2000  # the most of a start tag read after its name: nmap's <finished .../> and <hosts .../> are a few hundred characters
_COUNT = {k: re.compile(rf'(?:^|\s){k}="(\d{{1,9}})"') for k in ('up', 'down', 'total')}


def _tags(text, name):
    """The attributes of each start tag ``<name ...>`` of ``text`` (the text up to its ``>``, or ``MAX_TAG`` characters when there is none), in order.
    Linear: a tag name is found with ``str.find``, only a bounded slice after it is looked at, and the next search starts where that slice ended, so no
    character is read more than twice. A report of a million ``<hosts`` with no ``>`` costs one pass, never one pass per position (the regexes this
    replaced, ``<hosts\\b[^>]*>`` and ``<finished\\b[^>]*\\bexit="success"``, took 27 seconds on 200 KB a Sentinel could send)."""
    opening = f'<{name}'
    at = text.find(opening)
    while at != -1:
        start = end = at + len(opening)
        if start == len(text) or text[start] in ' \t\r\n/>':  # the whole name, not <hostsx
            close = text.find('>', start, start + MAX_TAG)
            end = close if close != -1 else start + MAX_TAG
            yield text[start:end]
        at = text.find(opening, end)


def report_counts(xml_text):
    """``(up, down, total)`` hosts nmap says it scanned, or None when the report has no ``finished ... exit="success"`` marker (cut short or
    not nmap's). Read with ``_tags``, in time linear in the report's length whatever a Sentinel sends."""
    xml_text = xml_text or ''
    if not any(re.search(r'(?:^|\s)exit="success"', tag) for tag in _tags(xml_text, 'finished')):
        return None
    found = next(_tags(xml_text, 'hosts'), None)
    if found is None:
        return None
    values = {}
    for key, pattern in _COUNT.items():
        match = pattern.search(found)
        if not match:
            return None
        values[key] = int(match.group(1))
    return values['up'], values['down'], values['total']


def host_from_report(xml_text, address):
    """The parsed host record of ``address`` in a Sentinel's raw ``-sU`` XML. The one reader, used by ``agentapi.sentinel_dispatch.try_nmap_udp``.

    - the host is in the report (compared by ``normalize_address`` on both sides): its record.
    - nmap finished and counted the address as scanned but wrote no host element (a host that did not answer on its own link: nmap leaves
      a down host out): a clean record, ``{'ip', 'status': 'down', 'ports': []}``, so the sweep completes with no open ports.
    - nmap finished but scanned nothing (``total`` 0: no route to the address, e.g. a Sentinel with no IPv6, or a name it could not
      resolve): ``UdpScanError``. Nothing was sent, so this is not a result and not a wait: the address is asked again tomorrow.
    - an empty, cut short, or other-addresses-only report: ``ScannerReportedNothing`` (counted, see ``MAX_EMPTY_PER_DAY``).
    """
    from cveFeed.port_inventory import parse_xml
    from cvengine.resources import ScannerReportedNothing
    want = normalize_address(address)
    hosts = parse_xml(xml_text or '')
    host = next((h for h in hosts if normalize_address(h.get('ip')) == want), None)
    if host is not None:
        return host
    counts = report_counts(xml_text)
    if counts is None:
        raise ScannerReportedNothing('nmap_udp', 'a Sentinel returned an empty or unfinished report for the address')
    up, down, total = counts
    if hosts:
        named = ', '.join(sorted({str(h.get('ip')) for h in hosts})[:3])
        raise ScannerReportedNothing('nmap_udp', f'a Sentinel\'s report named other addresses only ({named})')
    if total == 0 and _is_ipv6(want):
        raise NoIpv6Route(f'nmap scanned no host for {address}: the Sentinel has no route to IPv6 addresses')
    if total == 0:
        raise UdpScanError(f'nmap scanned no host for {address}: the Sentinel could not reach it (no route to the address, or a name it could not resolve)')
    return {'ip': want, 'status': 'down', 'ports': [], 'extraports': [], 'scanned_udp': set()}


def _is_ipv6(address):
    import ipaddress
    try:
        return ipaddress.ip_address(normalize_address(address)).version == 6
    except ValueError:
        return False


def _flag_key(*parts):
    return ':'.join((NO_IPV6_KEY,) + tuple(str(p) for p in parts))


def _flag_set(key, value='1'):
    """Remember ``key`` for a day: in this process always, and in Redis when it is there (so every worker sees it)."""
    _ipv6_local[key] = (value, time.time())
    try:
        client = _store()
        if client is not None:
            client.set(key, value, ex=NO_IPV6_TTL)
    except Exception:  # noqa: BLE001 - a flag that cannot be written must not stop the sweep
        logger.warning('could not set the no-IPv6 flag %s', key, exc_info=True)


def _flag_get(key, now=None):
    """The value of ``key`` if it was set within the last day (Redis, else this process), else None."""
    try:
        client = _store()
        if client is not None:
            value = client.get(key)
            return None if value is None else (value.decode() if isinstance(value, bytes) else str(value))
    except Exception:  # noqa: BLE001 - a flag that cannot be read must not stop the sweep
        logger.warning('could not read the no-IPv6 flag %s', key, exc_info=True)
    now = time.time() if now is None else now
    held = _ipv6_local.get(key)
    return held[0] if held and now - held[1] < NO_IPV6_TTL else None


def _flag_del(*keys):
    for key in keys:
        _ipv6_local.pop(key, None)
    try:
        client = _store()
        if client is not None and keys:
            client.delete(*keys)
    except Exception:  # noqa: BLE001
        pass


def forget_ipv6_state():
    """Drop every per-Sentinel IPv6 flag (tests, and nothing else)."""
    prefix = NO_IPV6_KEY + ':'
    keys = [k for k in _ipv6_local if k.startswith(prefix)]
    _ipv6_local.clear()
    try:
        client = _store()
        if client is not None:
            keys += [k.decode() if isinstance(k, bytes) else k for k in client.scan_iter(prefix + '*')]
            if keys:
                client.delete(*keys)
    except Exception:  # noqa: BLE001
        pass


def _addr_digest(address):
    """The part of a stored flag's key that names the address: a lookup key, not a protection. Another digest loses the stored flags (each is held for a day)."""
    import hashlib
    return hashlib.sha256(normalize_address(address).encode()).hexdigest()[:20]


def _is_global_unicast(address):
    """An address in the global unicast block 2000::/3. Link-local, unique-local, loopback, multicast, unspecified and mapped addresses are not: nmap
    reports 'no route' for those on a Sentinel that has IPv6 perfectly well, so they say nothing about the Sentinel."""
    import ipaddress
    try:
        ip = ipaddress.ip_address(normalize_address(address))
    except ValueError:
        return False
    return ip.version == 6 and ip in ipaddress.ip_network('2000::/3')


def sentinel_cannot_ipv6(agent_id):
    """Whether Sentinel ``agent_id`` reported, within the last day, that it has no IPv6 route at all (two different global addresses in a row)."""
    return agent_id is not None and _flag_get(_flag_key('agent', agent_id)) is not None


def sentinel_no_route_to(agent_id, address):
    """Whether Sentinel ``agent_id`` is skipped for ``address``: it cannot reach IPv6 at all, or it said within the day it has no route to this one."""
    if agent_id is None:
        return False
    return sentinel_cannot_ipv6(agent_id) or _flag_get(_flag_key('addr', agent_id, _addr_digest(address))) is not None


def claim_skips(agent_id, task):
    """Whether Sentinel ``agent_id`` must not be handed this queued ``nmap_udp`` task: an IPv6 address it has no route to. Any other Sentinel may take it."""
    try:
        address = (task.target or {}).get('address') if isinstance(task.target, dict) else None
        return bool(address) and _is_ipv6(address) and sentinel_no_route_to(agent_id, address)
    except Exception:  # noqa: BLE001 - a flag that cannot be read never withholds work
        return False


def live_sentinel_ids(project):
    """Ids of the live Sentinels of ``project``'s own tenant that can take UDP work (the same rule dispatch uses): another tenant's Sentinel is never here."""
    from agentapi import sentinel_broker
    return {e.agent.pk for e in sentinel_broker.eligible_sentinels(project, 'nmap_udp', live_only=True)}


def _no_route_note(agent_id, address):
    """Record that Sentinel ``agent_id`` had no route to ``address`` and whether that makes it a Sentinel with no IPv6 at all. Returns True when it does."""
    if agent_id is None:
        return False
    now_global = _is_global_unicast(address)
    _flag_set(_flag_key('addr', agent_id, _addr_digest(address)))
    if not now_global:  # an unroutable kind of address says nothing about the Sentinel
        return False
    last = _flag_get(_flag_key('last', agent_id))
    _flag_set(_flag_key('last', agent_id), normalize_address(address))
    if last is not None and last != normalize_address(address):  # two different global addresses in a row
        _flag_set(_flag_key('agent', agent_id))
        return True
    return sentinel_cannot_ipv6(agent_id)


def _ipv6_reached(agent_id, address):
    """A Sentinel scanned an IPv6 address: it has IPv6, and what was held against it no longer holds."""
    if agent_id is not None:
        _flag_del(_flag_key('agent', agent_id), _flag_key('last', agent_id), _flag_key('addr', agent_id, _addr_digest(address)))


def _empty_count(asset, now=None):
    """Count one unusable report for ``asset`` today and return how many there have been in the last 24 hours (Redis, else this process)."""
    key = EMPTY_KEY + asset
    try:
        client = _store()
        if client is not None:
            count = int(client.incr(key))
            if count == 1:
                client.expire(key, EMPTY_TTL)
            return count
    except Exception:  # noqa: BLE001 - a counter that cannot be read must not stop the sweep
        logger.warning('could not count an empty UDP report', exc_info=True)
    now = time.time() if now is None else now
    stamps = [t for t in _empty_local.get(asset, []) if now - t < EMPTY_TTL] + [now]
    _empty_local[asset] = stamps
    return len(stamps)


def _empty_reset(asset):
    _empty_local.pop(asset, None)
    try:
        client = _store()
        if client is not None:
            client.delete(EMPTY_KEY + asset)
    except Exception:  # noqa: BLE001
        pass


# ----------------------------------------------------------------------------- reading the answer

_SYSDESCR = (
    (re.compile(r'Cisco IOS XE Software.*?Version\s+(\d+(?:\.\d+)+[\w.]*)', re.I | re.S), 'Cisco IOS XE'),
    (re.compile(r'Cisco IOS Software.*?Version\s+(\d+\.\d+\([\w.]+\)[\w]*)', re.I | re.S), 'Cisco IOS'),
    (re.compile(r'JUNOS\s+(\d+\.\d+[\w.\-]*)', re.I), 'Junos OS'),
)
_UPNP = (
    (re.compile(r'MiniUPnPd/(\d+(?:\.\d+)+)', re.I), 'MiniUPnPd'),
    (re.compile(r'Portable SDK for UPnP devices/(\d+(?:\.\d+)+)', re.I), 'libupnp'),
)
_NTP = re.compile(r'ntpd\s+(\d+\.\d+\.\d+(?:p\d+)?)', re.I)


def identify(rec):
    """``(product, version, cpe)`` a script proved for an open UDP service when ``-sV`` named no product, or None. Only a few
    patterns whose product and version are stated outright: SNMP sysDescr of Cisco IOS, IOS XE and Junos, the SSDP server string of
    MiniUPnPd and the portable UPnP SDK, and the NTP readvar version. A guess from a kernel string is not evidence."""
    scripts = rec.get('scripts') or {}
    if rec['number'] == 161 and scripts.get('snmp-sysdescr'):
        for pattern, product in _SYSDESCR:
            found = pattern.search(scripts['snmp-sysdescr'])
            if found:
                return product, found.group(1)[:60], ''
    if rec['number'] == 1900:
        text = ' '.join([scripts.get('upnp-info') or '', rec.get('banner') or '', rec.get('service_extra') or ''])
        for pattern, product in _UPNP:
            found = pattern.search(text)
            if found:
                return product, found.group(1), ''
    if rec['number'] == 123 and scripts.get('ntp-info'):
        found = _NTP.search(scripts['ntp-info'])
        if found:
            return 'NTP', found.group(1), f'cpe:/a:ntp:ntp:{found.group(1)}'
    return None


def classify(host):
    """What one UDP scan report says per UDP port: ``{number: state}`` for every port the run probed (a port the scanner summarised in
    ``extraports`` takes that state), and whether the host answered anything (an ``open`` reply or a ``closed`` port-unreachable)."""
    states = {r['number']: r.get('state') or '' for r in host.get('ports', []) if r.get('protocol') == 'udp' and r.get('number')}
    summarised = [s for s in (host.get('extraports') or ()) if s]
    if len(summarised) == 1:
        for number in (host.get('scanned_udp') or set()) - set(states):
            states[number] = summarised[0]
    answered = any(state in ('open', 'closed') for state in states.values())
    return states, answered


def _signature(ip):
    return {p.number: (p.product, p.version) for p in ip.ports.filter(protocol='udp', state='open')}


def record_run(ip, host, now=None):
    """Store one UDP scan report for ``ip``. Returns ``{'open': [...], 'unanswered': [...], 'closed': [...], 'changed': [...]}`` (port
    numbers; ``changed`` are open ports that are new or whose product or version changed). A silent port gets a row only when it has
    none and the host answered something else (see the module note); an existing row is judged by the rules below."""
    from cveFeed import port_inventory
    if host.get('status') == 'down' and not host.get('ports'):  # the address did not answer at all: a finished sweep with nothing to store
        return {'open': [], 'closed': [], 'unanswered': [], 'changed': [], 'down': True}
    now = now or timezone.now()
    states, answered = classify(host)
    existing = {p.number: p for p in ip.ports.filter(protocol='udp')}
    before = _signature(ip)
    keep = []
    for rec in host.get('ports', []):
        if rec.get('protocol') != 'udp' or not rec.get('number'):
            continue
        rec = {**rec, 'scripts': scan_flags.reviewed_scripts(rec.get('scripts'))}
        if rec.get('state') == 'open':
            if not rec.get('product'):
                proved = identify(rec)
                if proved:
                    rec.update(product=proved[0], version=proved[1], method='probed', **({'cpe': proved[2], 'cpes': [proved[2]]} if proved[2] else {}))
            keep.append(rec)
        elif rec.get('state') == OPEN_FILTERED and answered and rec['number'] not in existing:
            keep.append({**rec, 'scripts': {}, 'banner': '', 'product': '', 'version': ''})
    port_inventory.persist_inventory([{**host, 'ports': keep, 'scanned': None, 'scanned_udp': None, 'os_guess': ''}], org_id=ip.org_id)
    stored = {p.number: p for p in ip.ports.filter(protocol='udp')}
    open_now = []
    for number, port in stored.items():
        state = states.get(number)
        if state is None:  # not probed this run: unchanged
            continue
        extra = dict(port.extra or {})
        fields = []
        if state == 'open':
            extra.pop('udp_unanswered', None)
            extra['udp_scanned_at'] = now.isoformat()
            rec = next(r for r in keep if r['number'] == number and r.get('state') == 'open')
            if not rec['scripts']:  # this run is the whole truth: a script that no longer answers is no longer evidence
                extra.pop('scripts', None)
                extra.pop('script_text', None)
            open_now.append(number)
        elif state == 'closed':
            extra.pop('udp_unanswered', None)
            if port.state != 'closed':
                port.state = 'closed'
                fields.append('state')
        elif port.state == 'open' and state in (OPEN_FILTERED, 'filtered'):
            silent = int(extra.get('udp_unanswered') or 0) + 1
            extra['udp_unanswered'] = silent
            if silent >= UNANSWERED_LIMIT:
                port.state = OPEN_FILTERED
                fields.append('state')
        elif port.state == 'closed' and state == OPEN_FILTERED and answered:
            port.state = OPEN_FILTERED
            fields.append('state')
        if extra != (port.extra or {}):
            port.extra = extra
            fields.append('extra')
        if fields:
            port.save(update_fields=sorted(set(fields)))
    after = _signature(ip)
    return {'open': sorted(open_now), 'closed': sorted(n for n, s in states.items() if s == 'closed'),
            'unanswered': sorted(n for n, s in states.items() if s in (OPEN_FILTERED, 'filtered')),
            'changed': sorted(n for n, sig in after.items() if before.get(n) != sig)}


# ----------------------------------------------------------------------------- findings

def evaluate(name, ports_):
    """The findings of one host from its stored UDP ports (``Port`` rows of every address it has): a list of ``hygiene.Finding``. Only a
    port that answered (state ``open``) counts, and a finding that needs a script needs that script's output on the port."""
    from cveFeed.hygiene import Finding
    found = {}
    for port in ports_:
        if port.protocol != 'udp' or port.state != 'open':
            continue
        scripts = (port.extra or {}).get('scripts') or {}
        for check, (number, severity, what, why, fix, script) in RISKY.items():
            if port.number != number or (script and not scripts.get(script)):
                continue
            row = found.setdefault(check, {'severity': severity, 'what': what, 'why': why, 'fix': fix, 'ports': [], 'seen': {}})
            row['ports'].append(port)
            if script:
                row['seen'][port.id] = str(scripts[script])[:200]
    out = []
    for check, row in found.items():
        addresses = sorted({a for p in row['ports'] for a in p.ports.values_list('address', flat=True)})
        evidence = {'source': 'nmap -sU', 'protocol': 'udp', 'port': row['ports'][0].number, 'addresses': addresses[:10],
                    'service': row['ports'][0].service_name or '', 'product': row['ports'][0].product or '',
                    'version': row['ports'][0].version or '', 'severity_basis': row['why'], 'remediation': row['fix']}
        if row['seen']:
            evidence['answer'] = next(iter(row['seen'].values()))
        out.append(Finding(check, row['severity'], f'{name}: {row["what"]} ({row["ports"][0].number}/udp)',
                           f'{row["why"]} Fix: {row["fix"]}', name, evidence))
    return out


def finding_hosts(ip):
    """``[(domain, name)]`` of the active hosts on ``ip`` that may carry its findings: not excluded and not archived."""
    from cveFeed import fullscan
    from cveFeed.archive_rediscovery import archived_names
    from cveFeed.exclusions import excluded_names
    from targetApp.models import Domain
    rows = list(fullscan.active_attached(ip).values_list('name', 'target_domain_id', 'target_domain__project_id').distinct()[:MAX_FINDING_HOSTS * 3])
    banned, out, seen = {}, [], set()
    domains = {d.pk: d for d in Domain.objects.filter(pk__in={r[1] for r in rows})}
    for name, domain_id, project in rows:
        if project not in banned:
            banned[project] = excluded_names(project) | archived_names(project)
        key = (domain_id, name.lower())
        if name.lower().rstrip('.') in banned[project] or key in seen:
            continue
        seen.add(key)
        out.append((domains[domain_id], name))
    return out[:MAX_FINDING_HOSTS]


def host_udp_ports(domain, name):
    """The UDP ``Port`` rows on every address the named host has (any scan of that target)."""
    from startScan.models import IpAddress, Port
    ips = IpAddress.objects.filter(ip_addresses__target_domain=domain, ip_addresses__name=name)
    return list(Port.objects.filter(ports__in=ips, protocol='udp').distinct())


def store_findings(ip):
    """Make the UDP findings of every host on ``ip`` agree with the stored ports: record what they show, resolve what they no longer
    do. Returns the number of findings now open. Never fatal."""
    from cveFeed import hygiene
    total, by_domain = 0, {}
    try:
        for domain, name in finding_hosts(ip):
            found = evaluate(name, host_udp_ports(domain, name))
            total += len(found)
            hygiene.store_findings(domain, found, hosts={name}, owns=lambda check: check.startswith('udp_'))
            by_domain[domain.pk] = domain
        for domain_id in by_domain:
            try:  # the medium and worse findings are triaged (impact and a fix), as after every hygiene check
                from cveFeed import triage
                triage.triage_hygiene(domain_id)
            except Exception:  # noqa: BLE001
                logger.exception('could not triage the UDP findings of target %s', domain_id)
    except Exception:  # noqa: BLE001
        logger.exception('could not store the UDP findings of %s', ip.address)
    return total


# ----------------------------------------------------------------------------- the sweep

def queue_retests(ip, numbers, project, pipeline=None):
    """The hosts on ``ip`` go through the re-test pipeline (cveFeed.retest) once after a UDP service appeared or changed, so the new
    evidence is correlated, triaged and diffed like a TCP one. One re-test per host per day (the retest ledger). Returns the names."""
    from cveFeed import fullscan, ledger, retest
    queued = []
    by_domain = {}
    for domain_id, name, project_id in fullscan.active_attached(ip).values_list('target_domain_id', 'name', 'target_domain__project_id'):
        by_domain.setdefault((domain_id, project_id), set()).add(name.lower())
    for (domain_id, project_id), names in list(by_domain.items())[:retest.max_hosts()]:
        fresh = ledger.fresh(retest.RETEST_SERVICE, names, project_id)  # one ledger read for the names, not one per name
        names = [n for n in sorted(names) if n not in fresh][:retest.max_hosts()]
        if not names:
            continue
        try:
            if pipeline:
                pipeline(domain_id, names)
                ledger.record(retest.RETEST_SERVICE, names, project_id)
            else:
                from cveFeed.tasks import retest_hosts
                retest_hosts.delay(domain_id, names)
                ledger.record(retest.RETEST_SERVICE, names, project_id, status='queued')
            queued.extend(names)
        except Exception:  # noqa: BLE001
            logger.exception('could not re-test %s after a UDP service on %s', names, ip.address)
    return queued


def scan_ip(ip, pipeline=None):
    """Scan one IpAddress on a scanner and record it. Returns the result dict (``ok`` False with an ``error`` when the scan failed).
    ``pipeline(domain_id, names)`` runs the re-test inline. Nothing runs on this server: with no scanner able to take it the address stays due."""
    from cveFeed import activity, fullscan, ledger
    from cvengine.resources import MemoryBusy, ScanAborted, ScannerReportedNothing, ScannerUnavailable
    address, asset = ip.address, asset_of(ip)
    from cveFeed.conductor import bounty_blocked_projects
    project = fullscan.active_attached(ip).exclude(target_domain__project_id__in=bounty_blocked_projects()).values_list(
        'target_domain__project_id', flat=True).first()
    if _is_ipv6(address):  # every live Sentinel of this tenant already said it has no route to it: recorded as not scanned, silently
        try:
            from dashboard.models import Project
            quiet = Project.objects.filter(pk=project).first() if project else None
            live = live_sentinel_ids(quiet) if quiet is not None else set()
        except Exception:  # noqa: BLE001 - not knowing the Sentinels must not stop the scan
            live = set()
        if live and all(sentinel_no_route_to(agent, address) for agent in live):
            ledger.record(NO_IPV6_SERVICE, [asset])
            return {'ip': address, 'ok': False, 'error': 'NoIpv6Route', 'unreachable': 'ipv6', 'quiet': True}
    running = activity.log('run_check', f'Background UDP scan of {address} ({len(ports())} ports: DNS, NTP, IKE and the like)',
                           project=project, status='running')
    try:
        from agentapi import sentinel_dispatch
        from dashboard.models import Project
        project_obj = Project.objects.filter(pk=project).first() if project else None
        if project_obj is None:  # an address no project scans has no scanner to take it
            raise ScannerUnavailable('nmap_udp', 'the address is attached to no project a scanner could take it for')
        host = sentinel_dispatch.try_nmap_udp(project_obj, address)
        outcome = record_run(ip, host)
    except ScannerReportedNothing as exc:  # a Sentinel finished but the report is unusable: asked again a few times a day, then tomorrow
        count = _empty_count(asset)
        if count >= MAX_EMPTY_PER_DAY:
            logger.warning('background UDP scan of %s: a scanner returned an unusable report %d times today (%s); asking again tomorrow', address, count, exc.why)
            ledger.record(FAILED_SERVICE, [asset])
            activity.settle(running, 'failed', message=activity.diagnostic(
                f'Background UDP scan of {address}', f'a scanner returned an unusable report {count} times today ({exc.why}); the address is asked again tomorrow',
                'ScannerReportedNothing'))
            return {'ip': address, 'ok': False, 'error': 'ScannerReportedNothing', 'parked': True}
        logger.warning('background UDP scan of %s is waiting for a scanner: %s', address, exc)
        activity.settle(running, 'done', message=f'Background UDP scan of {address} is waiting: a scanner returned an unusable report ({exc.why}); '
                        f'asked again ({count} of {MAX_EMPTY_PER_DAY} today)')
        return {'ip': address, 'ok': False, 'error': type(exc).__name__, 'waiting': True}
    except ScannerUnavailable as exc:  # no scanner could take it and it never runs here: not the address's failure, and it stays due
        logger.warning('background UDP scan of %s is waiting for a scanner: %s', address, exc)
        activity.settle(running, 'done', message=f'Background UDP scan of {address} is waiting: no scanner could take this work ({exc.kind}); '
                        'the address stays due until one can')
        return {'ip': address, 'ok': False, 'error': type(exc).__name__, 'waiting': True}
    except NoIpv6Route as exc:  # one Sentinel had no route to this address: held against that Sentinel only, any other may still take it
        agent = exc.agent_id
        again = sentinel_no_route_to(agent, address)  # it already said no to this address: it was handed it despite the skip, so nobody else is asked
        wide = _no_route_note(agent, address)
        try:
            live = live_sentinel_ids(project_obj) if project_obj is not None else set()
        except Exception:  # noqa: BLE001
            live = set()
        others = [a for a in live if a != agent and not sentinel_no_route_to(a, address)] if agent is not None and not again else []  # each retry adds one Sentinel that said no: at most one attempt per live Sentinel
        logger.info('background UDP scan of %s not run by Sentinel %s: %s', address, agent, exc)
        if others:  # still due: the next pass hands it to a Sentinel that has not said no (this one is skipped for it)
            activity.settle(running, 'done', message=(
                f'Background UDP scan of {address}: one Sentinel has no IPv6 route to it' + ('' if not wide else ' and none to any IPv6 address (it is skipped for IPv6 work for a day)')
                + '; another Sentinel will try it'))
            return {'ip': address, 'ok': False, 'error': type(exc).__name__, 'retry_elsewhere': True}
        ledger.record(NO_IPV6_SERVICE, [asset])  # every live Sentinel of the tenant said no (or there is no other): not scanned, asked again after a day
        activity.settle(running, 'done', message=(
            f'Background UDP scan of {address} not run: this Sentinel cannot reach IPv6 addresses (it has no IPv6 route). IPv6 addresses are not scanned '
            'for UDP by it until tomorrow; a Sentinel with IPv6 would take them' if wide else
            f'Background UDP scan of {address} not run: no Sentinel has an IPv6 route to this address; asked again tomorrow'))
        return {'ip': address, 'ok': False, 'error': type(exc).__name__, 'unreachable': 'ipv6'}
    except Exception as exc:  # noqa: BLE001 - failure stays visible, and the address is asked again tomorrow
        logger.warning('background UDP scan of %s failed: %s', address, exc, exc_info=not isinstance(exc, UdpScanError))  # a UdpScanError says all there is
        if not isinstance(exc, (MemoryBusy, ScanAborted)):
            ledger.record(FAILED_SERVICE, [asset])
        activity.settle(running, 'failed', message=activity.diagnostic(f'Background UDP scan of {address}', f'{type(exc).__name__}: {exc}',
                                                                      type(exc).__name__))
        return {'ip': address, 'ok': False, 'error': type(exc).__name__}
    ledger.record(SERVICE, [asset])
    _empty_reset(asset)
    if _is_ipv6(address):  # a Sentinel did reach an IPv6 address: what was held against it no longer holds
        _ipv6_reached(host.get('sentinel'), address)
    if outcome.get('down'):
        activity.settle(running, 'done', message=f'Background UDP scan of {address}: the host did not answer, so no open UDP ports; asked again next week')
        return {'ip': address, 'ok': True, **outcome, 'findings': 0}
    findings = store_findings(ip)
    from cveFeed import version_sources
    snmp = version_sources.refresh_snmp(ip)  # the release an SNMP agent's sysDescr states, as a version reading of each host on the address
    activity.settle(running, 'done', message=(
        f'Background UDP scan of {address}: {len(outcome["open"])} port(s) answered'
        + (f' ({", ".join(map(str, outcome["open"]))})' if outcome['open'] else '')
        + (f', {len(outcome["unanswered"])} silent (open or filtered)' if outcome['unanswered'] else '')
        + (f', {findings} finding(s)' if findings else '')), open_ports=len(outcome['open']), findings=findings)
    result = {'ip': address, 'ok': True, **outcome, 'findings': findings, 'snmp_readings': snmp}
    if outcome['changed']:
        try:
            result['retested'] = queue_retests(ip, outcome['changed'], project, pipeline)
        except Exception:  # noqa: BLE001 - never lets the follow-up undo the scan
            logger.exception('UDP scan: re-testing hosts on %s failed', address)
    return result


def run(pipeline=None, clock=time.monotonic):
    """One firing: IPs one at a time until the time budget is spent, under one Redis claim, never while scanning is paused.

    Also skips the whole firing, instance-wide, while any project (not bounty-blocked) still has a host missing
    core first-pass coverage (see cveFeed.coverage_topup.backlog_exists): every host gets a first look before any
    one address gets a UDP exposure sweep. The next firing checks again.
    """
    from cveFeed import coverage_topup
    from cvengine import resources
    if not enabled():
        return {'skipped': 'CVENGINE_UDPSCAN is off'}
    from agentapi import scanner_state
    waiting = scanner_state.skip_note('nmap_udp')  # no scanner can run it and this server never does: nothing is dispatched, raised or logged
    if waiting:
        return {'skipped': waiting}
    if coverage_topup.backlog_exists() and not coverage_topup.sweep_turn('udp'):
        coverage_topup.log_deferral('UDP scan')
        return {'skipped': 'coverage backlog: first-pass hosts are still outstanding'}
    if resources.global_pause_requested(fail_closed=True):
        return {'skipped': 'scanning is paused'}
    from agentapi import stage_runs
    if pipeline is None:
        # an address a Sentinel scans is waited for without holding the worker (agentapi.stage_runs): the callback goes on with the next one
        if stage_runs.enabled() and stage_runs.busy('sweep.udp'):
            return {'skipped': 'another UDP sweep is running (it waits on a Sentinel)'}
        return stage_runs.run('sweep.udp', {}, first=lambda: _sweep(None, clock))
    return _sweep(pipeline, clock)


def _resume_sweep(context):
    return _sweep(None, time.monotonic)


def _sweep(pipeline, clock):
    from agentapi import stage_runs
    from cvengine import resources
    from startScan.models import IpAddress
    in_run = stage_runs.current() is not None
    if in_run:  # the passes of one firing share its time budget, its place and the addresses it found no scanner for
        clock = time.time
        started = stage_runs.once('udp:started', time.time)
    else:
        started = clock()
    scanned, waiting = [], set(stage_runs.recall('udp:waiting', []))
    claim = stage_runs.claim_kwargs('udp-sweep', f'udpscan-{os.getpid()}')
    with resources.redis_claim(CLAIM_KEY, claim.pop('owner'), CLAIM_TTL, **claim) as held:
        if held is not True:
            return {'skipped': f'another UDP sweep is running ({held})'}
        record_status('ok')
        while clock() - started < RUN_BUDGET_SECONDS:
            if resources.global_pause_requested(fail_closed=True):
                scanned.append({'skipped': 'scanning is paused'})
                break
            current = stage_runs.recall('udp:current')
            ip = IpAddress.objects.filter(pk=current).first() if current else None
            ip = ip or (pick(waiting) if waiting else pick())
            if ip is None:
                break
            stage_runs.remember('udp:current', ip.pk)  # the address a later pass continues with, if this one waits on a Sentinel
            outcome = scan_ip(ip, pipeline=pipeline)
            stage_runs.remember('udp:current', None)
            scanned.append(outcome)
            if outcome.get('waiting'):  # no scanner could take it, so it is still due: not picked again by this firing (it would fail at once, over and over)
                waiting.add(ip.pk)
                stage_runs.remember('udp:waiting', sorted(waiting))
                if len(waiting) >= MAX_WAITING:  # a scanner that is down is down for everyone: the next firing asks again
                    break
    return {'scanned': scanned}


def kick():
    """Called by every firing of the TCP sweep's beat task: queue one UDP sweep on ``udp_queue``. At most one is queued per five
    minutes, and a queued one that nobody picks up expires, so a stopped worker cannot pile them up. Returns whether one was queued."""
    from cveFeed import ledger
    if not enabled() or not ledger.sweep_claim('udp-kick', 5 * 60):
        return False
    try:
        from cveFeed.tasks import udp_scan_sweep
        udp_scan_sweep.apply_async(expires=15 * 60)
        return True
    except Exception:  # noqa: BLE001 - the TCP sweep's firing must never fail because of this
        logger.warning('could not queue the UDP sweep', exc_info=True)
        return False


def _register():
    from agentapi import stage_runs
    stage_runs.adapter('sweep.udp', queue='udp_queue')(_resume_sweep)


_register()
