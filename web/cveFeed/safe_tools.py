"""What the scanner tools leave out until the owner of the server switches it on, and which Sentinel can be told.

The rule: as shipped, nothing cvENGINE runs by itself may change something on a target host, lock an account there, or be able to crash a service. The nuclei
templates have their own rule (``cveFeed.held_templates``); this module is for every other tool, and it holds the switch of the templates that sign in. Each
switch is one environment variable, off as shipped, and nothing here ever sets one.

Two ways a switch reaches the scanner:

* The server alone decides: the node2shell check and the MySQL sign-in are tasks it does not make, the bbot modules are names in the task, and so are the
  templates. Every Sentinel follows, however old.
* The Sentinel builds the command: WPScan, the SSH inspection, nmap's scripts, the UDP sweep and the OpenVAS configuration. A Sentinel that says ``FEATURE`` by
  name (and contract 16) leaves the risky part out unless the task carries the switch (``task_options``). Any other cannot be told, so it is not given that work
  at all (``withheld``) while the switch is off: the hosts stay due, with the reason. nmap is the exception (``FOLLOWS_WITHOUT_BEING_TOLD``): without it an older
  Sentinel would read no ports.

What a check that is off proved before stays open and on the host, with the day it was proven (``cveFeed.kept_findings``).
"""
import os
from urllib.parse import urlsplit

SINCE = 16  # the Sentinel contract whose tasks can carry the switches
FEATURE = 'safe_tools'  # what a Sentinel that leaves these out by itself says in its ``info.features``: a build can say contract 16 and not have them
# the further name a kind needs. ``safe_openvas``, which two test builds said, let some tests that attack run
KIND_FEATURES = {'openvas': 'openvas_reads_only'}

NODE2SHELL = 'CVENGINE_NODE2SHELL'
WPSCAN = 'CVENGINE_WPSCAN_ACTIVE'
SSH = 'CVENGINE_SSH_LOGIN_CHECKS'
BBOT_SERVICES = 'CVENGINE_BBOT_SERVICE_PROBES'
BBOT_PARAMETERS = 'CVENGINE_BBOT_PARAMETER_TESTS'
BBOT_FOLDERS = 'CVENGINE_BBOT_FOLDER_GUESSES'
NMAP_INDUSTRIAL = 'CVENGINE_NMAP_INDUSTRIAL_SCRIPTS'
SNMP = 'CVENGINE_SNMP_PUBLIC'
OPENVAS = 'CVENGINE_OPENVAS_LOGINS_AND_WRITES'
TEMPLATE_LOGINS = 'CVENGINE_TEMPLATE_LOGINS'
MYSQL = 'CVENGINE_MYSQL_EMPTY_ROOT'

# what each switch lets a tool do, in plain words (docs/CONFIGURATION.md says the same)
DOES = {
    NODE2SHELL: 'sends the input that triggers the flaw of CVE-2026-111497: a host that has the flaw can crash or hang',
    WPSCAN: 'lets WPScan call wp-cron.php, which starts the scheduled jobs of the site, and try one wrong password for every user name it finds',
    SSH: 'lets the SSH inspection try random passwords for root, core and operator, and run a command where a flaw lets it in',
    BBOT_SERVICES: 'lets discovery send data of many protocols to every open port, and web requests to every port that Shodan or Censys lists for a host, which '
                   'can make a printer print or hang a controller',
    BBOT_PARAMETERS: 'lets discovery send made-up values to the forms, parameters, headers and cookies of a site, and a made-up secret to its sign-in service',
    BBOT_FOLDERS: 'lets the deep discovery ask every site for about 1,000 guessed folders, such as /cron, /update and /install, which can start a job',
    NMAP_INDUSTRIAL: 'lets nmap, OpenVAS and the nuclei templates send requests to the ports of industrial and building controllers, the UDP sweep included, and lets nmap '
                     'run four scripts that nmap itself files as intrusive: a fragile controller can hang',
    SNMP: 'lets the UDP sweep and OpenVAS ask SNMP with the community name "public", which is a default password',
    OPENVAS: 'lets OpenVAS try known passwords, write test files and change settings on the hosts it scans, and run tests that can crash a service; with '
             f'{SNMP} on too, it also tries a list of default SNMP community names',
    TEMPLATE_LOGINS: 'lets nuclei templates sign in with the passwords vendors ship and with built-in accounts, and hand made-up names and passwords to sign-in forms',
    MYSQL: 'lets the database check sign in to MySQL and MariaDB as root with an empty password, which counts as a failed sign-in of root',
}
# the task kinds whose command the Sentinel builds with a risky part in it: each switch that allows such a part, and the field of the task that says so
_SWITCHES = {
    'wpscan': ((WPSCAN, 'active_checks'),), 'wpscan_thorough': ((WPSCAN, 'active_checks'),), 'ssh_probe': ((SSH, 'login_checks'),),
    'nmap': ((NMAP_INDUSTRIAL, 'industrial_scripts'),),
    'openvas': ((OPENVAS, 'login_and_write_checks'), (SNMP, 'snmp_public'), (NMAP_INDUSTRIAL, 'industrial_scripts')),
    'nmap_udp': ((SNMP, 'snmp_public'), (NMAP_INDUSTRIAL, 'industrial_scripts')),
}
FOLLOWS_WITHOUT_BEING_TOLD = ('nmap',)  # an older Sentinel still probes industrial ports: only its update ends that
_WORDS = {('nmap_udp', NMAP_INDUSTRIAL): 'lets the UDP sweep send requests to industrial and building controllers, which can hang a fragile one',  # DOES, of one kind
          ('nmap_udp', SNMP): 'lets the UDP sweep ask SNMP with the community "public", which is a default password',
          ('openvas', SNMP): 'lets OpenVAS ask SNMP with the community name "public", which is a default password',
          ('openvas', NMAP_INDUSTRIAL): 'lets OpenVAS scan the ports of industrial and building controllers, which can hang a fragile one'}

NMAP_NOTE = ('This Sentinel is too old to leave industrial controllers alone: it sends them service probes and runs four nmap scripts that can hang a fragile one. '
             'Update it.')
NODE2SHELL_CVE = 'CVE-2026-111497'
NODE2SHELL_OFF = (f'the active check for {NODE2SHELL_CVE} is off, because it triggers the flaw and can crash or hang a host that has it '
                  f'({NODE2SHELL}=1 switches it on)')
SSH_OFF = f'the active check for it is off, because it tries passwords or runs a command on the host ({SSH}=1 switches it on)'
MYSQL_OFF = f'MySQL is not asked, because that takes a sign-in as root with an empty password ({MYSQL}=1 allows it)'
# the CVEs whose only active check is off as shipped: (the switch, the sentence)
_ONLY_CHECK = {NODE2SHELL_CVE: (NODE2SHELL, NODE2SHELL_OFF), 'CVE-2016-4455': (SSH, SSH_OFF), 'CVE-2026-67279': (SSH, SSH_OFF), 'CVE-2026-86060': (SSH, SSH_OFF)}

# The ports of industrial and building controllers: the one list of this repository. The scanner library has its own (cvengine_scanner.flags, the same two names),
# because it builds the command, and tests.test_safe_tools holds the two equal.
# TCP: Siemens S7 and IEC 61850, Modbus, Niagara Fox (1911, and 4911 over TLS), PC Worx, IEC 60870-5-104, HART-IP, Omron FINS, DNP3, EtherNet/IP. 9600 is an
# ordinary web port on some hosts: the port scan does not name or read such a page while the switch is off.
INDUSTRIAL_PORTS = frozenset((102, 502, 1911, 1962, 2404, 4911, 5094, 9600, 20000, 44818))
# UDP: KNX/IP, Omron FINS, EtherNet/IP, BACnet. UDP has no SYN, so the sweep can see such a port only by sending it a request: they are out of it whole.
INDUSTRIAL_UDP_PORTS = frozenset((3671, 9600, 44818, 47808))
SNMP_PORT = 161

# what a check that did run left out while its switch is off, for the coverage table
_PARTS_OFF = {
    'ssh_probe': ((SSH, 'the checks that try passwords or run a command'),),
    'wpscan': ((WPSCAN, 'the active search for user names, debug logs, open registration and folder listings'),),
    'openvas': ((OPENVAS, 'the tests that attack, sign in, write or can crash a service'), (SNMP, f'SNMP on port {SNMP_PORT}'),
                (NMAP_INDUSTRIAL, 'the ports of industrial and building controllers')),
    'db_probe': ((MYSQL, 'MySQL, which only a sign-in as root can ask'),),
    'nmap_udp': ((SNMP, f'SNMP on port {SNMP_PORT}'),
                 (NMAP_INDUSTRIAL, 'industrial and building controllers on ports ' + ', '.join(map(str, sorted(INDUSTRIAL_UDP_PORTS))))),
}


def allowed(switch):
    """Whether the owner of the server switched ``switch`` on. Only a plain yes counts: anything else is off."""
    return os.environ.get(switch, '').strip().lower() in ('1', 'true', 'yes', 'on')


def off_for_cve(cve_id):
    """Why cvENGINE's own active check of ``cve_id`` does not run, or '' (it runs, or there is none)."""
    switch, why = _ONLY_CHECK.get(str(cve_id or '').upper(), ('', ''))
    return why if switch and not allowed(switch) else ''


def part_off(kind):
    """What the check ``kind`` leaves out now, for the coverage table, or ''."""
    off = [f'{what} ({switch} is off)' for switch, what in _PARTS_OFF.get(kind, ()) if not allowed(switch)]
    return f'Not looked at: {"; ".join(off)}.' if off else ''


INDUSTRIAL_OFF = (f'this is a port of industrial controllers, and a fragile one can hang on a service probe: it is only looked at for being open '
                  f'({NMAP_INDUSTRIAL}=1 allows the probe)')


def syn_only(port):
    """Whether TCP ``port`` is only looked at for being open: no service probe, no script and no template is sent to it."""
    return str(port).isdigit() and int(port) in INDUSTRIAL_PORTS and not allowed(NMAP_INDUSTRIAL)


def url_port(where):
    """The TCP port a request to ``where`` goes to: a URL, ``host:port`` or a name by itself. None when it names none and has no scheme, or is not readable."""
    text = str(where or '').strip()
    try:
        if '://' in text:
            parts = urlsplit(text)
            return parts.port or {'http': 80, 'https': 443}.get(parts.scheme)
        from cvengine_scanner import flags
        key = flags.nuclei_label_key(text)
        return key[1] if key else None
    except ValueError:
        return None


def left_alone(where):
    """``syn_only`` for a stored address: a page found on such a port before this rule is still a request to the port."""
    return syn_only(url_port(where))


def udp_left_out():
    """The UDP ports the sweep does not ask now."""
    return (frozenset() if allowed(SNMP) else frozenset((SNMP_PORT,))) | (frozenset() if allowed(NMAP_INDUSTRIAL) else INDUSTRIAL_UDP_PORTS)


def reported(info):
    """The contract version a Sentinel declared (its ``info``), or 0."""
    version = info.get('contract_version') if isinstance(info, dict) else None
    return version if isinstance(version, int) and not isinstance(version, bool) else 0


def can_be_told(info, kind=''):
    """Whether a Sentinel with this ``info`` leaves the risky parts of ``kind`` out by itself: it says so by name and knows the fields of the task. The number
    alone is not enough: a test build said contract 16 before it had the switches."""
    features = info.get('features') if isinstance(info, dict) else None
    return (reported(info) >= SINCE and isinstance(features, (list, tuple)) and FEATURE in features
            and (kind not in KIND_FEATURES or KIND_FEATURES[kind] in features))


def withheld(info):
    """The task kinds a Sentinel with this ``info`` is not given: it cannot leave the risky parts out, and the owner did not allow each of them."""
    return frozenset(kind for kind in _SWITCHES if kind not in FOLLOWS_WITHOUT_BEING_TOLD and _not_allowed(kind) and not can_be_told(info, kind))


def _not_allowed(kind):
    return [switch for switch, _field in _SWITCHES.get(kind, ()) if not allowed(switch)]


def withheld_reason(kind):
    """Why a Sentinel that is too old is not given ``kind``, for a sentence that names the Sentinel."""
    old = 'cannot leave out, or cannot say that it left out, ' if kind == 'openvas' else 'is too old to leave out '  # one build of 1.5.3 does the first
    return old + ', and '.join(f'the part that {_WORDS.get((kind, switch), DOES[switch])}' for switch in _not_allowed(kind))


def task_options(kind):
    """The fields a task of ``kind`` carries: ``{}`` as shipped, or each switch the owner turned on. An older Sentinel ignores the field, and does that part."""
    return {field: True for switch, field in _SWITCHES.get(kind, ()) if allowed(switch)}


def carries(kind, target, switch):
    """Whether the task ``target`` of ``kind`` carries ``switch``."""
    return any(name == switch and target.get(field) is True for name, field in _SWITCHES.get(kind, ()))


def options_in(kind, target):
    """The switches the task ``target`` of ``kind`` carries, by name, or ``[]``: work with a risky part is other work than the same without it."""
    return [field for _switch, field in _SWITCHES.get(kind, ()) if isinstance(target, dict) and target.get(field) is True]


def done_with(service, kind):
    """The ledger service that remembers the runs of ``kind`` made with its switch on, or '' while the switch is off. While it is on, only such a run counts as
    done, so a switch that was just turned on is not answered by last week's run without the risky part."""
    return ':'.join((service, *task_options(kind))) if task_options(kind) else ''


# the kinds whose ports are only looked at for being open, or left out by the Sentinel itself
_LISTS_PORTS = ('nmap', 'naabu', 'nmap_full', 'nmap_udp', 'nmap_verify', 'openvas', 'bbot_discovery', 'discover')
_ADDRESSES = ('url', 'urls', 'script_urls', 'base', 'bases', 'targets')


def _asks_left_alone(part):
    """Whether a task's target, or anything in it, names a port that gets no request: as ``port``, or in an address (``_ADDRESSES``)."""
    if isinstance(part, (list, tuple)):
        return any(_asks_left_alone(one) for one in part)
    if not isinstance(part, dict):
        return False
    for key, value in part.items():
        if key == 'port' and syn_only(value):
            return True
        if key in _ADDRESSES and any(left_alone(one) for one in (value if isinstance(value, (list, tuple)) else (value,)) if isinstance(one, str)):
            return True
    return any(_asks_left_alone(value) for value in part.values())


def no_longer_allowed(kind, target):
    """Why a queued task may not be handed out as it is, or '': it was made before an update, or while a switch was on that is off now."""
    target = target if isinstance(target, dict) else {}
    if kind == 'node2shell' and not allowed(NODE2SHELL):
        return NODE2SHELL_OFF
    if kind == 'db_probe' and ((target.get('db') == 'mysql' and not allowed(MYSQL)) or syn_only(target.get('port'))):
        return MYSQL_OFF if target.get('db') == 'mysql' and not allowed(MYSQL) else INDUSTRIAL_OFF
    for switch, field in _SWITCHES.get(kind, ()):
        if target.get(field) and not allowed(switch):
            return f'{switch} is off now'
    if kind == 'nmap_verify' and any(syn_only(port) for port in target.get('ports') or ()) or kind not in _LISTS_PORTS and _asks_left_alone(target):
        return INDUSTRIAL_OFF
    if kind == 'bbot_discovery':
        presets, runs = set(target.get('presets') or ()), set(target.get('modules') or ())
        if 'kitchen-sink' in presets:
            runs |= {*PARAMETER_MODULES, *FOLDER_MODULES}
        if presets and 'passive' not in (target.get('require_flags') or ()):
            runs |= {*SIGN_IN_MODULES, *PORT_LIST_MODULES}
        if runs & set(bbot_left_out('deep')) - set(target.get('exclude_modules') or ()):
            return 'it would run a discovery module that is off'
    return ''


def bbot_left_out(mode):
    """The bbot modules a discovery of ``mode`` leaves out, by name. The parameter and folder modules are in no preset but the deep one's, and a passive
    discovery has none of them."""
    if mode == 'passive':
        return []
    out = [] if allowed(BBOT_SERVICES) else ['fingerprintx', *PORT_LIST_MODULES]
    out += [] if allowed(BBOT_PARAMETERS) else [*SIGN_IN_MODULES, *(PARAMETER_MODULES if mode == 'deep' else ())]
    return out + (list(FOLDER_MODULES) if mode == 'deep' and not allowed(BBOT_FOLDERS) else [])


# bbot 3.1.1, read in its source. These three report every port that Shodan or Censys lists for an address as an open port, and bbot's own ``http`` module then asks
# http:// and https:// on each (``http.py`` ``make_url_metadata``): a request and a TLS hello to a controller on 502 or a printer on 9100. No option of bbot keeps
# a port from ``http``, so the modules are left out. A passive discovery sends nothing to a host, so it keeps them.
PORT_LIST_MODULES = ('shodan_idb', 'shodan_enterprise', 'censys_ip')
# reflected_parameters sends a random value for every parameter it learns of, and for the field of a form with method POST that is
# a POST to the form's address. The three paramminer modules guess names (5,289 parameters, among them delete, reboot, reset and install; 435 headers, among
# them the method overrides; 557 cookies) on every page.
PARAMETER_MODULES = ('reflected_parameters', 'paramminer_getparams', 'paramminer_headers', 'paramminer_cookies')
# oauth hands a made-up client secret to every token address it finds, which the server counts as a failed sign-in
SIGN_IN_MODULES = ('oauth',)
# webbrute asks every site for the first 1,000 names of a list of folders, among them cron, update, upgrade, install, setup, import and logout. iis_shortnames
# asks with POST, DEBUG and TRACE, and webbrute_shortnames guesses the rest of the names it found.
FOLDER_MODULES = ('webbrute', 'webbrute_shortnames', 'iis_shortnames')
