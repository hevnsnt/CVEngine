"""Every open port is asked what runs there, and a port that said nothing is asked again.

Port discovery and the full sweep only learn that a port is open. ``cveFeed.port_flood`` counts such a port as a service until a service probe (a
version scan of the port) asked it, so somebody has to ask. Three ways:

* **The fingerprint pass** of a scan asks the usual thousand ports of an address, and nothing else. It is never told more ports: the scanner gives an
  address up after 8 minutes and then lists nothing at all for it, so ports that accept and hold the line would cost the address its SSH and its web
  server too (measured: one SSH service and 64 such ports, 480 seconds, nothing listed).
* **The full sweep** (``after_sweep``). What a sweep saw open and nobody asked yet is asked right after it, ``SWEEP_BATCHES`` batches at most.
* **The background run** (``run``, queued by every firing of the full sweep's beat task). Everything else: every open port nobody asked, and every port
  that said nothing the last time, set aside or not, when that is ``ASK_AGAIN_DAYS`` days ago, so a real service that appears there is found. One of
  the usual ports is left to the fingerprint pass, which asks it as often, and taken here only when the pass did not (``PASS_GRACE``). A run is bounded
  (``RUN_BATCHES`` batches, ``PER_ADDRESS`` of one address, ``RUN_SECONDS`` seconds): ports nobody asked first, and addresses with few of them first, so
  a front end with hundreds of silent ports does not hold up the servers. Once a day it also has ``port_trim.settle`` judge the whole inventory again:
  an answer a check kept elsewhere since (a route or a page read by host name) brings its port back.

A task names ``BATCH`` ports of one address and no other's, so what one batch costs, no other pays. The size is measured, see there. A port that a batch
got no word about (the scanner gave up on the host, the task failed or was handed back, a filter dropped the probes) was not asked: it stays a service,
and is tried again in a smaller batch after a day, then two, then four, at most seven (``extra['ask']``: how often, and when next). That is a try of
that batch only, and the run goes on with the next. No free scanner, or none at all, is no try: the ports are due again in an hour. Nothing is closed or
hidden because of silence here: only an open port that answered or stayed silent under the probe, and a closed one the host itself refused, are written.

The scope of an address is read again before each batch (``fullscan._require_current_scope``). A raw print port is never asked: it prints what it is sent.
Nor is a port of industrial controllers, until the owner of the server allows it (``cveFeed.safe_tools``): a fragile controller can hang on the question.
``CVENGINE_PORT_ASK=0`` turns the background run off.
"""
import logging
import os
import time
from collections import defaultdict
from datetime import timedelta

from cvengine_scanner.printers import PRINT_PORTS, is_print_port
from django.utils import timezone

from cveFeed import safe_tools

logger = logging.getLogger(__name__)

ASK_AGAIN_DAYS = 7      # a port that said nothing is asked again when that is this long ago (the fingerprint pass asks the usual thousand as often)
PASS_GRACE = timedelta(days=2)  # how much longer one of the usual ports waits for that pass before it is asked here
# Ports of one address per task. The scanner probes about 20 ports at a time, and a port that accepts and holds the line takes the whole probe list: 20 of
# them end in about 165 seconds, 30 pass the 240 second limit of the task, and then nothing is listed for any port of the batch.
BATCH = 20
RETRY_BATCH = 10        # of ports an earlier batch got no word about: fewer at a time, so one slow port does not cost the others their answer
RUN_BATCHES = 20
PER_ADDRESS = 2         # batches of one address per run
RUN_SECONDS = 8 * 60
SWEEP_BATCHES = 2
SETTLED_FOR = timedelta(hours=1)  # a usual port seen a moment ago is left to the fingerprint pass of the scan that found it
RETRY_DAYS_MAX = 7
NO_SCANNER_SECONDS = 3600
PAGE = 50               # addresses whose due ports are read at once
LINKS = 5000            # ports whose addresses are read at once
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


# ----------------------------------------------------------------------------- asking

def never_asked(number):
    """A port that gets no service probe: a raw print port, and an industrial one while the owner of the server has not allowed it (``safe_tools``)."""
    return is_print_port(number) or safe_tools.syn_only(number)


def _tries(port):
    """``(how often a batch got no word about the port, when it may be tried again)``."""
    row = (port.extra or {}).get('ask') if isinstance(port.extra, dict) else None
    row = row if isinstance(row, dict) else {}
    return int(row.get('n') or 0), int(row.get('next') or 0)


def ask(ip, project, ports):
    """Ask ``ports`` of ``ip`` (an ``IpAddress``) what runs there, in one task on a scanner, and store what came back. Returns the numbers the task got an
    answer about (open, silent or not, or closed); the others wait for another try, and so does the whole batch when its task failed. Raises
    ``ScannerUnavailable`` only when nothing was tried (no scanner, or none free), and ``ScanAborted`` when scanning was stopped."""
    from cveFeed import fullscan, port_inventory
    from cveFeed.port_flood import proven_record
    from cvengine import resources
    wanted = {int(n) for n in ports if not never_asked(n)}
    if not wanted:
        return set()
    hosts = []
    try:
        hosts = fullscan._sentinel_fingerprint(ip, project, sorted(wanted))
    except resources.ScanAborted:
        raise
    except resources.ScannerUnavailable as exc:
        if exc.no_scanner or exc.waiting:
            raise
        # a scanner took it and failed, handed it back or never reported, or the address is on the do-not-scan list: this batch's own try, nobody else's
        logger.info('asking %d port(s) of %s ended without an answer: %s', len(wanted), ip.address, exc.why)
    except Exception:  # noqa: BLE001 - out of scope by now, an unreadable report: tried again later, never at once
        logger.warning('could not ask %d port(s) of %s', len(wanted), ip.address, exc_info=True)
    heard, records = set(), []
    for host in hosts:
        gave_up = bool(host.get('timedout'))  # then what it lists is no finished probe: only a port that said something was asked
        rows = [r for r in host.get('ports') or [] if r.get('number') in wanted and r.get('state') in ('open', 'closed') and (not gave_up or proven_record(r))]
        heard |= {r['number'] for r in rows}
        # ``scanned`` None: a port this small run does not list is not closed by it, the sweeps decide that
        records.append({'ip': ip.address, 'os_guess': '', 'ports': rows, 'service_probe': True, 'timedout': gave_up, 'scanned': None})
    if heard:
        try:
            port_inventory.persist_inventory(records, org_id=ip.org_id)
        except Exception:  # noqa: BLE001 - this address's answer could not be stored: its own try, asked again later, and the run goes on with the next address
            logger.exception('the answer about %d port(s) of %s could not be stored', len(heard), ip.address)
            heard = set()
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
                   if unasked(p) and _tries(p)[1] <= now and not never_asked(p.number)]
        for start in range(0, min(len(waiting), SWEEP_BATCHES * BATCH), BATCH):
            asked += len(ask(ip, project, waiting[start:start + BATCH]))
    except Exception:  # noqa: BLE001 - no scanner, a stop, a fault: the ports stay due for the background run
        logger.info('the ports of %s nobody asked yet wait for the background run', ip.address, exc_info=True)
    return asked


# ----------------------------------------------------------------------------- the background run

def _due_ports():
    """The port rows to ask now, with ``later`` (0 nobody asked the port, 1 it was asked and said nothing). Of the port table alone: which addresses they
    belong to, and which of those may be asked (``_in_scope``), are reads of their own. As one statement the database cannot tell how many rows the
    conditions on ``extra`` leave, and joined them row by row: minutes for 300,000 ports."""
    from django.db.models import Case, IntegerField, Q, Value, When

    from cveFeed.port_flood import NAMELESS
    from startScan.models import LISTENING_STATES, OPEN_PORT_STATES, TCP_PROTOCOLS, Port
    now = timezone.now()
    at = int(now.timestamp())
    again = at - ASK_AGAIN_DAYS * DAY
    # nothing was read from it, as far as a query can tell (``due`` asks port_flood.proven about the rest)
    silent = (Q(banner='', product='', version='', cpe='', service_extra='', http={}, tls={},
                extra__read_by__isnull=True)
              & (Q(extra__method__isnull=True) | ~Q(extra__method='probed') | Q(service_name__isnull=True) | Q(service_name__in=NAMELESS)))
    undated = Q(extra__asked__isnull=True)
    asked = Q(extra__asked__isnull=False) | Q(extra__method='probed') | Q(service_name='tcpwrapped')  # port_flood.asked
    other = ~Q(number__in=USUAL_PORTS) & (undated | Q(extra__asked__lte=again))
    usual = (Q(number__in=USUAL_PORTS)
             & (Q(extra__asked__lte=again - int(PASS_GRACE.total_seconds()))
                | (undated & Q(state__in=OPEN_PORT_STATES) & (Q(last_seen__isnull=True) | Q(last_seen__lt=now - SETTLED_FOR)))))
    return (Port.objects.filter(silent, other | usual, Q(extra__ask__next__isnull=True) | Q(extra__ask__next__lte=at),
                                state__in=LISTENING_STATES, protocol__in=TCP_PROTOCOLS)
            .exclude(number__in=[*PRINT_PORTS, *(p for p in safe_tools.INDUSTRIAL_PORTS if safe_tools.syn_only(p))])
            .annotate(later=Case(When(asked, then=Value(1)), default=Value(0), output_field=IntegerField())))


def _in_scope(ip_ids):
    """The ones of these addresses an active host of a project points at: never a shared edge, or a bug bounty project that did not allow scanning."""
    from django.db.models import Exists, OuterRef

    from cveFeed import fullscan
    from cveFeed.conductor import bounty_blocked_projects
    from startScan.models import IpAddress
    active = fullscan.active_attached(OuterRef('pk')).exclude(target_domain__project_id__in=bounty_blocked_projects())
    return set(IpAddress.objects.filter(pk__in=ip_ids, is_cdn=False, address__isnull=False).filter(Exists(active)).values_list('pk', flat=True))


def due(limit=RUN_BATCHES):
    """``[(address id, [port numbers])]``: the next ``limit`` batches, in order. Ports nobody asked first, and among those the addresses with the fewest;
    then the ports that said nothing ``ASK_AGAIN_DAYS`` days ago, the same way."""
    from cveFeed.port_flood import proven
    from startScan.models import IpAddress, Port
    later = dict(_due_ports().values_list('pk', 'later'))
    pks, of = list(later), defaultdict(list)  # of: {address id: [port ids]}
    for start in range(0, len(pks), LINKS):
        for ip_id, pk in IpAddress.ports.through.objects.filter(port_id__in=pks[start:start + LINKS]).values_list('ipaddress_id', 'port_id'):
            of[ip_id].append(pk)
    unasked = {ip_id: sum(not later[pk] for pk in mine) for ip_id, mine in of.items()}
    order = sorted(of, key=lambda ip_id: (not unasked[ip_id], unasked[ip_id] or len(of[ip_id]), ip_id))
    batches = []
    for start in range(0, len(order), PAGE):
        fresh, tried = defaultdict(list), defaultdict(list)
        page = order[start:start + PAGE]
        allowed = _in_scope(page)
        rows = Port.objects.defer('description').in_bulk({pk for ip_id in allowed for pk in of[ip_id]})
        for ip_id in allowed:
            for port in sorted((rows[pk] for pk in of[ip_id] if pk in rows), key=lambda port: (later[port.pk], port.number)):
                if not proven(port):  # evidence the query does not know (a script's output, a decoded fingerprint)
                    (tried if _tries(port)[0] else fresh)[ip_id].append(port.number)
        for ip_id in page:
            mine = [(ip_id, ports[at:at + size]) for ports, size in ((fresh.get(ip_id, []), BATCH), (tried.get(ip_id, []), RETRY_BATCH))
                    for at in range(0, len(ports), size)]
            batches += mine[:PER_ADDRESS]
        if len(batches) >= limit:
            break
    return batches[:limit]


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
        batches = due(10 * RUN_BATCHES)  # more than one run asks: the batches of a project with no scanner cost nothing and take nobody's place
        rows = IpAddress.objects.in_bulk({ip_id for ip_id, _ports in batches})
        end, no_scanner, asked = time.monotonic() + RUN_SECONDS, set(), set()
        for ip_id, ports in batches:
            ip = rows.get(ip_id)
            if ip is None:
                continue
            if out['batches'] >= RUN_BATCHES or time.monotonic() >= end:
                break
            project, heard = fullscan._project_of(ip), None
            if project not in no_scanner:
                try:
                    heard = ask(ip, project, ports)
                except resources.ScanAborted:
                    break
                except resources.ScannerUnavailable as exc:
                    if exc.no_scanner:
                        no_scanner.add(project)
            if heard is None:  # nothing was tried: due again in an hour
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
