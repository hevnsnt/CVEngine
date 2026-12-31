"""Every open port is asked what runs there, and a port that was set aside is asked again.

Port discovery and the full sweep only learn that a port is open. ``cveFeed.port_flood`` counts such a port as a service until a service probe (a
version scan of the port) asked it, so somebody has to ask. Three ways, in the order a new port meets them:

* **The fingerprint pass** (``pass_ports``). The scan's own pass asks the usual thousand ports. When its addresses have open ports outside those,
  the task names them too, next to the usual thousand, so one pass asks both. At most ``PASS_PER_ADDRESS`` more per address and ``PASS_EXTRA`` per task.
* **The full sweep** (``after_sweep``). What a sweep saw open and nobody asked yet is asked right after it, ``SWEEP_BATCHES`` batches at most.
* **The background run** (``run``, queued by every firing of the full sweep's beat task). What is left: ports nobody asked, in batches of ``BATCH`` ports
  of one address, and every port set aside whose last answer is older than ``ASK_AGAIN_DAYS`` days, so a real service that appears behind an address
  that accepts everything is found. A run is bounded (``RUN_BATCHES`` batches, ``PER_ADDRESS`` of one address, ``RUN_SECONDS`` seconds), ports nobody
  asked first. Once a day it also has ``port_trim.settle`` judge the whole inventory again: an answer a check kept elsewhere since (a route or a page
  read by host name) brings its port back.

A port that a batch got no word about (the scanner gave up on the host, or a filter dropped the probes) was not asked: it stays a service, and is tried
again in a smaller batch after a day, then two, then four, at most seven (``extra['ask']``: how often, and when next). Nothing is closed or hidden because
of silence here: only an open port that answered or stayed silent under the probe, and a closed one the host itself refused, are written.

The scope of an address is read again before each batch (``fullscan._require_current_scope``). A raw print port is never asked: it prints what it is sent.
``CVENGINE_PORT_ASK=0`` turns the background run off.
"""
import logging
import os
import time
from collections import defaultdict
from datetime import timedelta

from cvengine_scanner.printers import PRINT_PORTS, is_print_port
from django.utils import timezone

logger = logging.getLogger(__name__)

ASK_AGAIN_DAYS = 7      # a port set aside is asked again when its last answer is this old (the fingerprint pass asks the usual thousand as often)
BATCH = 50              # ports of one address per task (a task names at most 64)
RETRY_BATCH = 10        # of ports an earlier batch got no word about: fewer at a time, so one slow port does not cost the others their answer
RUN_BATCHES = 20
PER_ADDRESS = 2         # batches of one address per run
RUN_SECONDS = 8 * 60
SWEEP_BATCHES = 2
LOOKED_AT = 5000        # due ports read per run
SETTLED_FOR = timedelta(hours=1)  # a port seen a moment ago is left to the fingerprint pass of the scan that found it
RETRY_DAYS_MAX = 7
NO_SCANNER_SECONDS = 3600
PASS_PER_ADDRESS = 100
PASS_EXTRA = 1000       # ports beyond the usual ones in one fingerprint task: never more than doubles it (the contract allows 4096 in all)
CLAIM_KEY = 'cvengine:port-ask'
CLAIM_TTL = 1800
DAY = 24 * 3600

# The thousand most common ports, as the port scan's own report names them (``scaninfo``): what the fingerprint pass covers when a task names no ports.
_USUAL = (
    '1,3-4,6-7,9,13,17,19-26,30,32-33,37,42-43,49,53,70,79-85,88-90,99-100,106,109-111,113,119,125,135,139,143-144,146,161,163,179,199,211-212,222,'
    '254-256,259,264,280,301,306,311,340,366,389,406-407,416-417,425,427,443-445,458,464-465,481,497,500,512-515,524,541,543-545,548,554-555,563,587,593,'
    '616-617,625,631,636,646,648,666-668,683,687,691,700,705,711,714,720,722,726,749,765,777,783,787,800-801,808,843,873,880,888,898,900-903,911-912,981,'
    '987,990,992-993,995,999-1002,1007,1009-1011,1021-1100,1102,1104-1108,1110-1114,1117,1119,1121-1124,1126,1130-1132,1137-1138,1141,1145,1147-1149,'
    '1151-1152,1154,1163-1166,1169,1174-1175,1183,1185-1187,1192,1198-1199,1201,1213,1216-1218,1233-1234,1236,1244,1247-1248,1259,1271-1272,1277,1287,1296,'
    '1300-1301,1309-1311,1322,1328,1334,1352,1417,1433-1434,1443,1455,1461,1494,1500-1501,1503,1521,1524,1533,1556,1580,1583,1594,1600,1641,1658,1666,'
    '1687-1688,1700,1717-1721,1723,1755,1761,1782-1783,1801,1805,1812,1839-1840,1862-1864,1875,1900,1914,1935,1947,1971-1972,1974,1984,1998-2010,2013,'
    '2020-2022,2030,2033-2035,2038,2040-2043,2045-2049,2065,2068,2099-2100,2103,2105-2107,2111,2119,2121,2126,2135,2144,2160-2161,2170,2179,2190-2191,2196,'
    '2200,2222,2251,2260,2288,2301,2323,2366,2381-2383,2393-2394,2399,2401,2492,2500,2522,2525,2557,2601-2602,2604-2605,2607-2608,2638,2701-2702,2710,'
    '2717-2718,2725,2800,2809,2811,2869,2875,2909-2910,2920,2967-2968,2998,3000-3001,3003,3005-3007,3011,3013,3017,3030-3031,3052,3071,3077,3128,3168,3211,'
    '3221,3260-3261,3268-3269,3283,3300-3301,3306,3322-3325,3333,3351,3367,3369-3372,3389-3390,3404,3476,3493,3517,3527,3546,3551,3580,3659,3689-3690,3703,'
    '3737,3766,3784,3800-3801,3809,3814,3826-3828,3851,3869,3871,3878,3880,3889,3905,3914,3918,3920,3945,3971,3986,3995,3998,4000-4006,4045,4111,4125-4126,'
    '4129,4224,4242,4279,4321,4343,4443-4446,4449,4550,4567,4662,4848,4899-4900,4998,5000-5004,5009,5030,5033,5050-5051,5054,5060-5061,5080,5087,5100-5102,'
    '5120,5190,5200,5214,5221-5222,5225-5226,5269,5280,5298,5357,5405,5414,5431-5432,5440,5500,5510,5544,5550,5555,5560,5566,5631,5633,5666,5678-5679,5718,'
    '5730,5800-5802,5810-5811,5815,5822,5825,5850,5859,5862,5877,5900-5904,5906-5907,5910-5911,5915,5922,5925,5950,5952,5959-5963,5987-5989,5998-6007,6009,'
    '6025,6059,6100-6101,6106,6112,6123,6129,6156,6346,6389,6502,6510,6543,6547,6565-6567,6580,6646,6666-6669,6689,6692,6699,6779,6788-6789,6792,6839,6881,'
    '6901,6969,7000-7002,7004,7007,7019,7025,7070,7100,7103,7106,7200-7201,7402,7435,7443,7496,7512,7625,7627,7676,7741,7777-7778,7800,7911,7920-7921,'
    '7937-7938,7999-8002,8007-8011,8021-8022,8031,8042,8045,8080-8090,8093,8099-8100,8180-8181,8192-8194,8200,8222,8254,8290-8292,8300,8333,8383,8400,8402,'
    '8443,8500,8600,8649,8651-8652,8654,8701,8800,8873,8888,8899,8994,9000-9003,9009-9011,9040,9050,9071,9080-9081,9090-9091,9099-9103,9110-9111,9200,9207,'
    '9220,9290,9415,9418,9485,9500,9502-9503,9535,9575,9593-9595,9618,9666,9876-9878,9898,9900,9917,9929,9943-9944,9968,9998-10004,10009-10010,10012,'
    '10024-10025,10082,10180,10215,10243,10566,10616-10617,10621,10626,10628-10629,10778,11110-11111,11967,12000,12174,12265,12345,13456,13722,13782-13783,'
    '14000,14238,14441-14442,15000,15002-15004,15660,15742,16000-16001,16012,16016,16018,16080,16113,16992-16993,17877,17988,18040,18101,18988,19101,19283,'
    '19315,19350,19780,19801,19842,20000,20005,20031,20221-20222,20828,21571,22939,23502,24444,24800,25734-25735,26214,27000,27352-27353,27355-27356,27715,'
    '28201,30000,30718,30951,31038,31337,32768-32785,33354,33899,34571-34573,35500,38292,40193,40911,41511,42510,44176,44442-44443,44501,45100,48080,'
    '49152-49161,49163,49165,49167,49175-49176,49400,49999-50003,50006,50300,50389,50500,50636,50800,51103,51493,52673,52822,52848,52869,54045,54328,'
    '55055-55056,55555,55600,56737-56738,57294,57797,58080,60020,60443,61532,61900,62078,63331,64623,64680,65000,65129,65389')


def _numbers(text):
    spans = (part.partition('-') for part in text.split(','))
    return frozenset(n for low, _, high in spans for n in range(int(low), int(high or low) + 1))


USUAL_PORTS = _numbers(_USUAL)


def enabled():
    return os.environ.get('CVENGINE_PORT_ASK', '1').strip().lower() not in ('0', 'false', 'no', 'off')


# ----------------------------------------------------------------------------- the fingerprint pass

def pass_ports(project, addresses):
    """The ports the fingerprint pass of these addresses asks, or None for the usual thousand alone: the usual ones, and every open port of the addresses
    outside them, ports nobody asked first. A port set aside is only among them when it is due again. Never raises: without the list the pass asks what it
    always did."""
    try:
        extra = _extra_ports(project, addresses)
    except Exception:  # noqa: BLE001 - the pass itself matters more than the ports it is also told
        logger.exception('could not read the open ports of %d address(es) for their fingerprint pass', len(addresses))
        return None
    return sorted(USUAL_PORTS | extra) if extra else None


def _extra_ports(project, addresses):
    from cveFeed.port_flood import asked_at, unasked
    from startScan.ip_rows import org_id_of_project
    from startScan.models import LISTENING_STATES, TCP_PROTOCOLS, UNPROVEN, IpAddress
    links = IpAddress.ports.through.objects.filter(
        ipaddress__org_id=org_id_of_project(getattr(project, 'pk', project)), ipaddress__address__in=[str(a) for a in addresses],
        port__state__in=LISTENING_STATES, port__protocol__in=TCP_PROTOCOLS).exclude(port__number__in=USUAL_PORTS | PRINT_PORTS)
    again = int(timezone.now().timestamp()) - ASK_AGAIN_DAYS * DAY
    by_ip = defaultdict(list)
    for link in links.select_related('port').order_by('ipaddress_id', 'port__number'):
        if link.port.state != UNPROVEN or asked_at(link.port) <= again:
            by_ip[link.ipaddress_id].append((not unasked(link.port), link.port.number))
    chosen = [number for ports in by_ip.values() for number in sorted(ports)[:PASS_PER_ADDRESS]]
    return {number for _known, number in sorted(chosen)[:PASS_EXTRA]}


# ----------------------------------------------------------------------------- asking

def _tries(port):
    """``(how often a batch got no word about the port, when it may be tried again)``."""
    row = (port.extra or {}).get('ask') if isinstance(port.extra, dict) else None
    row = row if isinstance(row, dict) else {}
    return int(row.get('n') or 0), int(row.get('next') or 0)


def ask(ip, project, ports):
    """Ask ``ports`` of ``ip`` (an ``IpAddress``) what runs there, in one task on a scanner, and store what came back. Returns the numbers the task got an
    answer about (open, silent or not, or closed); the others wait for another try. Raises ``ScannerUnavailable`` when no scanner can take it, and
    ``ScanAborted`` when scanning was stopped: neither is a try."""
    from cveFeed import fullscan, port_inventory
    from cvengine import resources
    wanted = {int(n) for n in ports if not is_print_port(n)}
    if not wanted:
        return set()
    try:
        hosts = fullscan._sentinel_fingerprint(ip, project, sorted(wanted))
    except resources.AddressExcluded:  # on the do-not-scan list: never asked while it is there, and no reason to hold up any other address
        hosts = []
    except (resources.ScanAborted, resources.ScannerUnavailable):
        raise
    except Exception:  # noqa: BLE001 - out of scope by now, on the do-not-scan list, an unreadable report: tried again later, never at once
        logger.warning('could not ask %d port(s) of %s', len(wanted), ip.address, exc_info=True)
        hosts = []
    heard, records = set(), []
    for host in hosts:
        if host.get('timedout'):  # the scanner gave up on the host: what it lists is not the answer of a finished probe
            continue
        rows = [r for r in host.get('ports') or [] if r.get('number') in wanted and r.get('state') in ('open', 'closed')]
        heard |= {r['number'] for r in rows}
        # ``scanned`` None: a port this small run does not list is not closed by it, the sweeps decide that
        records.append({'ip': ip.address, 'os_guess': '', 'ports': rows, 'service_probe': True, 'scanned': None})
    if heard:
        port_inventory.persist_inventory(records, org_id=ip.org_id)
    _try_again_later(ip, wanted - heard)
    return heard


def _try_again_later(ip, numbers, wait=None):
    """Put these ports of ``ip`` back: after a try that got no word, a day, then two, four, at most seven. ``wait`` (seconds): no try was made."""
    from startScan.models import LISTENING_STATES, TCP_PROTOCOLS, Port
    if not numbers:
        return
    now, rows = int(timezone.now().timestamp()), []
    for port in ip.ports.filter(number__in=numbers, state__in=LISTENING_STATES, protocol__in=TCP_PROTOCOLS):
        tries = _tries(port)[0]
        row = {'n': tries, 'next': now + wait} if wait else {'n': tries + 1, 'next': now + min(RETRY_DAYS_MAX, 2 ** min(tries, 5)) * DAY}
        port.extra = {**(port.extra or {}), 'ask': row}
        rows.append(port)
    Port.objects.bulk_update(rows, ['extra'], batch_size=500)


def after_sweep(ip, project, found):
    """After a full sweep of ``ip`` that saw the ports ``found`` open: ask the ones nobody asked yet, a bounded number of them (the background run asks the
    rest). Never raises: the sweep is stored."""
    from cveFeed.port_flood import unasked
    from startScan.models import OPEN_PORT_STATES, TCP_PROTOCOLS
    asked = 0
    try:
        now = timezone.now().timestamp()
        waiting = [p.number for p in ip.ports.filter(number__in=found, state__in=OPEN_PORT_STATES, protocol__in=TCP_PROTOCOLS).order_by('number')
                   if unasked(p) and _tries(p)[1] <= now and not is_print_port(p.number)]
        for start in range(0, min(len(waiting), SWEEP_BATCHES * BATCH), BATCH):
            asked += len(ask(ip, project, waiting[start:start + BATCH]))
    except Exception:  # noqa: BLE001 - no scanner, a stop, a fault: the ports stay due for the background run
        logger.info('the ports of %s nobody asked yet wait for the background run', ip.address, exc_info=True)
    return asked


# ----------------------------------------------------------------------------- the background run

def due(limit=LOOKED_AT):
    """``[(address id, [port numbers])]``: the batches to ask, in order. Ports nobody asked first, then the ones set aside whose last answer is older than
    ``ASK_AGAIN_DAYS``, of addresses an active host of a project points at (never a shared edge, or a bug bounty project that did not allow scanning)."""
    from django.db.models import Case, Exists, IntegerField, OuterRef, Q, Value, When

    from cveFeed import fullscan
    from cveFeed.conductor import bounty_blocked_projects
    from startScan.models import OPEN_PORT_STATES, TCP_PROTOCOLS, UNPROVEN, IpAddress
    now = timezone.now()
    at = int(now.timestamp())
    never = (Q(port__state__in=OPEN_PORT_STATES, port__banner='', port__product='', port__version='', port__cpe='', port__service_extra='', port__http={},
               port__tls={}, port__extra__asked__isnull=True)
             & (Q(port__extra__method__isnull=True) | ~Q(port__extra__method='probed')) & (Q(port__service_name__isnull=True) | ~Q(port__service_name='tcpwrapped'))
             & (Q(port__last_seen__isnull=True) | Q(port__last_seen__lt=now - SETTLED_FOR)))
    again = Q(port__state=UNPROVEN) & (Q(port__extra__asked__isnull=True) | Q(port__extra__asked__lte=at - ASK_AGAIN_DAYS * DAY))
    active = fullscan.active_attached(OuterRef('ipaddress_id')).exclude(target_domain__project_id__in=bounty_blocked_projects())
    links = (IpAddress.ports.through.objects.filter(never | again, Q(port__extra__ask__next__isnull=True) | Q(port__extra__ask__next__lte=at),
                                                    port__protocol__in=TCP_PROTOCOLS, ipaddress__is_cdn=False, ipaddress__address__isnull=False)
             .exclude(port__number__in=PRINT_PORTS).filter(Exists(active))
             .annotate(later=Case(When(port__state=UNPROVEN, then=Value(1)), default=Value(0), output_field=IntegerField()))
             .select_related('port').order_by('later', 'ipaddress_id', 'port__number'))
    from cveFeed.port_flood import proven
    fresh, tried = defaultdict(list), defaultdict(list)
    for link in links[:limit]:
        if not proven(link.port):  # evidence the query does not know (a script's output, a decoded fingerprint)
            (tried if _tries(link.port)[0] else fresh)[link.ipaddress_id].append(link.port.number)
    batches = []
    for ip_id in dict.fromkeys([*fresh, *tried]):
        mine = [(ip_id, ports[start:start + size]) for ports, size in ((fresh.get(ip_id, []), BATCH), (tried.get(ip_id, []), RETRY_BATCH))
                for start in range(0, len(ports), size)]
        batches += mine[:PER_ADDRESS]
    return batches[:RUN_BATCHES]


def run():
    """One background run (see the module text). Returns what it did."""
    from cveFeed import activity, fullscan, ledger, port_trim
    from cvengine import resources
    from startScan.models import IpAddress
    if not enabled():
        return {'skipped': 'CVENGINE_PORT_ASK is off'}
    if resources.global_pause_requested(fail_closed=True):
        return {'skipped': 'scanning is paused'}
    out = {'batches': 0, 'ports': 0, 'answered': 0, 'waiting': 0}
    with resources.redis_claim(CLAIM_KEY, f'port-ask-{os.getpid()}', CLAIM_TTL) as held:
        if held is not True:
            return {'skipped': f'another run is going ({held})'}
        if ledger.sweep_claim('ports-settle', DAY - 1800):
            port_trim.settle()
        batches = due()
        rows = IpAddress.objects.in_bulk({ip_id for ip_id, _ports in batches})
        end, no_scanner, asked = time.monotonic() + RUN_SECONDS, set(), set()
        for ip_id, ports in batches:
            ip = rows.get(ip_id)
            if ip is None:
                continue
            if time.monotonic() >= end:
                break
            project = fullscan._project_of(ip)
            try:
                if project not in no_scanner:
                    heard = ask(ip, project, ports)
            except resources.ScanAborted:
                break
            except resources.ScannerUnavailable:
                no_scanner.add(project)
            if project in no_scanner:  # nothing was asked: due again in an hour, so a project with no scanner does not hold up the others
                _try_again_later(ip, ports, wait=NO_SCANNER_SECONDS)
                out['waiting'] += len(ports)
                continue
            asked.add(ip_id)
            out['batches'] += 1
            out['ports'] += len(ports)
            out['answered'] += len(heard)
    if out['batches']:
        activity.log('run_check', f'Asked {out["ports"]} open port{"s" if out["ports"] != 1 else ""} on {len(asked)} address{"es" if len(asked) != 1 else ""} '
                     f'what runs there, and got a result for {out["answered"]}', status='done')
    return out


def kick():
    """Called by every firing of the full sweep's beat task: queue one run. At most one per five minutes, and one that nobody picks up expires. Returns
    whether one was queued."""
    from cveFeed import ledger
    if not enabled() or not ledger.sweep_claim('port-ask-kick', 5 * 60):
        return False
    try:
        from cveFeed.tasks import ask_open_ports
        ask_open_ports.apply_async(expires=15 * 60)
        return True
    except Exception:  # noqa: BLE001 - the sweep's firing must never fail because of this
        logger.warning('could not queue the run that asks open ports', exc_info=True)
        return False
