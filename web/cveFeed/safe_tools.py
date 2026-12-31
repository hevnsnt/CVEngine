"""What the scanner tools leave out until the owner of the server switches it on, and which Sentinel can be told.

The rule: as shipped, nothing cvENGINE runs by itself may change something on a target host, lock an account there, or be able to crash a service. The nuclei
templates have their own rule (``cveFeed.held_templates``); this module is for every other tool. Each switch is one environment variable, off as shipped, and
nothing here ever sets one.

Two ways a switch reaches the scanner:

* The server alone decides: the node2shell check is a task it does not make, and the bbot modules are names in the task. Every Sentinel follows, however old.
* The Sentinel builds the command: WPScan, the SSH inspection, nmap's scripts and the OpenVAS configuration. From contract 16 it leaves the risky part out unless
  the task carries the switch (``task_options``). An older Sentinel cannot be told, so it is not given that work at all (``withheld``) while the switch is off:
  the hosts stay due, with the reason. nmap is the exception (``FOLLOWS_WITHOUT_BEING_TOLD``): without it an older Sentinel would read no ports.
"""
import os

SINCE = 16  # the Sentinel contract that leaves these out by itself and knows the switches in a task

NODE2SHELL = 'CVENGINE_NODE2SHELL'
WPSCAN = 'CVENGINE_WPSCAN_ACTIVE'
SSH = 'CVENGINE_SSH_LOGIN_CHECKS'
BBOT_SERVICES = 'CVENGINE_BBOT_SERVICE_PROBES'
BBOT_PARAMETERS = 'CVENGINE_BBOT_PARAMETER_TESTS'
NMAP_INDUSTRIAL = 'CVENGINE_NMAP_INDUSTRIAL_SCRIPTS'
OPENVAS = 'CVENGINE_OPENVAS_LOGINS_AND_WRITES'

# what each switch lets a tool do, in plain words (docs/CONFIGURATION.md says the same)
DOES = {
    NODE2SHELL: 'sends the input that triggers the flaw of CVE-2026-111497: a host that has the flaw can crash or hang',
    WPSCAN: 'lets WPScan call wp-cron.php, which starts the scheduled jobs of the site, and try one wrong password for every user name it finds',
    SSH: 'lets the SSH inspection try random passwords for root, core and operator, and run a command where a flaw lets it in',
    BBOT_SERVICES: 'lets discovery send data of many protocols to every open port, which can make a printer print',
    BBOT_PARAMETERS: 'lets the deep discovery send made-up values to the forms, parameters, headers and cookies of a site',
    NMAP_INDUSTRIAL: 'lets nmap ask industrial controllers with four scripts that nmap itself files as intrusive: a fragile controller can hang',
    OPENVAS: 'lets OpenVAS try default passwords and write test files to web servers',
}
# the task kinds whose command a Sentinel older than SINCE builds with the risky part in it, and the switch that allows it
_OLD_BUILDS = {'wpscan': WPSCAN, 'wpscan_thorough': WPSCAN, 'ssh_probe': SSH, 'openvas': OPENVAS}
FOLLOWS_WITHOUT_BEING_TOLD = ('nmap',)  # an older Sentinel still runs the four industrial scripts: only its update ends that
_OPTION = {'wpscan': 'active_checks', 'wpscan_thorough': 'active_checks', 'ssh_probe': 'login_checks', 'nmap': 'industrial_scripts', 'openvas': 'login_and_write_checks'}
_SWITCH = {**_OLD_BUILDS, 'nmap': NMAP_INDUSTRIAL}

NMAP_NOTE = (f'This Sentinel is too old to leave out four nmap scripts that can hang a fragile industrial controller (contract {SINCE}). Update it.')
NODE2SHELL_CVE = 'CVE-2026-111497'
NODE2SHELL_OFF = (f'the active check for {NODE2SHELL_CVE} is off, because it triggers the flaw and can crash or hang a host that has it '
                  f'({NODE2SHELL}=1 switches it on)')


def allowed(switch):
    """Whether the owner of the server switched ``switch`` on. Only a plain yes counts: anything else is off."""
    return os.environ.get(switch, '').strip().lower() in ('1', 'true', 'yes', 'on')


def off_for_cve(cve_id):
    """Why cvENGINE's own active check of ``cve_id`` does not run, or '' (it runs, or there is none)."""
    return NODE2SHELL_OFF if str(cve_id or '').upper() == NODE2SHELL_CVE and not allowed(NODE2SHELL) else ''


def reported(info):
    """The contract version a Sentinel declared (its ``info``), or 0."""
    version = info.get('contract_version') if isinstance(info, dict) else None
    return version if isinstance(version, int) and not isinstance(version, bool) else 0


def withheld(info):
    """The task kinds a Sentinel with this ``info`` is not given: it is too old to leave the risky part out, and the owner did not allow that part."""
    return frozenset() if reported(info) >= SINCE else frozenset(kind for kind, switch in _OLD_BUILDS.items() if not allowed(switch))


def withheld_reason(kind):
    """Why a Sentinel that is too old is not given ``kind``, for a sentence that names the Sentinel."""
    return f'is too old to leave out the part that {DOES[_OLD_BUILDS[kind]].removeprefix("lets ")} (contract {SINCE})'


def task_options(kind):
    """The fields a task of ``kind`` carries: ``{}`` as shipped, or the one switch the owner turned on. An older Sentinel ignores the field, and does that part."""
    switch = _SWITCH.get(kind)
    return {_OPTION[kind]: True} if switch and allowed(switch) else {}


def no_longer_allowed(kind, target):
    """Why a queued task may not be handed out as it is, or '': it was made before an update, or while a switch was on that is off now."""
    target = target if isinstance(target, dict) else {}
    if kind == 'node2shell' and not allowed(NODE2SHELL):
        return NODE2SHELL_OFF
    switch = _SWITCH.get(kind)
    if switch and target.get(_OPTION[kind]) and not allowed(switch):
        return f'{switch} is off now'
    if kind == 'bbot_discovery':
        runs = set(target.get('modules') or ()) | (set(PARAMETER_MODULES) if 'kitchen-sink' in (target.get('presets') or ()) else set())
        if runs & set(bbot_left_out('deep')) - set(target.get('exclude_modules') or ()):
            return 'it would run a discovery module that is off'
    return ''


def bbot_left_out(mode):
    """The bbot modules a discovery of ``mode`` leaves out, by name. The parameter modules are in no preset but the deep one's, and a passive discovery has
    none of them."""
    out = [] if mode == 'passive' or allowed(BBOT_SERVICES) else ['fingerprintx']
    return out + (list(PARAMETER_MODULES) if mode == 'deep' and not allowed(BBOT_PARAMETERS) else [])


# bbot 3.1.1, read in its source. reflected_parameters sends a random value for every parameter it learns of, and for the field of a form with method POST that is
# a POST to the form's address. The three paramminer modules guess names (5,289 parameters, among them delete, reboot, reset and install; 435 headers, among
# them the method overrides; 557 cookies) on every page.
PARAMETER_MODULES = ('reflected_parameters', 'paramminer_getparams', 'paramminer_headers', 'paramminer_cookies')
