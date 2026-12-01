"""Findings that the Sentinel's industrial, medical and exposure scripts prove, read from the script output the fingerprint pass stored.

The Sentinel's fingerprint pass runs these scripts on the ports whose service matches (``cvengine_scanner.flags.OT_NSE_SCRIPTS``,
``DICOM_NSE_SCRIPTS`` and ``EXPOSURE_NSE_SCRIPTS``); each one only reads what the service says about itself. A finding needs the script's own
answer, never the open port alone or a service name, so every rule below matches a line that only a device that answered can produce:

* an industrial controller that answered with its identity (Modbus, Siemens S7, EtherNet/IP, Niagara Fox, Omron FINS, PC Worx, IEC 60870-5-104,
  IEC 61850 MMS, HART-IP): critical, because a controller reachable from the internet can be stopped or reprogrammed by anyone who reaches it;
* a DICOM (medical imaging) server that accepted an association from an unknown calling AE title: critical, patient images and records;
* an X server that grants access, a VNC server that offers the "None" security type or falls to the RealVNC bypass: critical, remote control;
* NFS exports that rpc mountd lists to anyone: high;
* a Java RMI registry that lists its objects without authentication: high (deserialisation and JMX attacks start there);
* an LDAP directory that answers the anonymous root DSE: low, it names the directory's domain and naming contexts (a domain controller facing
  the internet).

Everything here reads stored output; nothing connects to a host.
"""
import re

CRITICAL, HIGH, MEDIUM, LOW = 4, 3, 2, 1
MAX_EVIDENCE_LINES = 20
LINE_LEN = 200

OT_SCRIPTS = {
    'modbus-discover': 'Modbus', 's7-info': 'Siemens S7', 'enip-info': 'EtherNet/IP', 'fox-info': 'Niagara Fox', 'omron-info': 'Omron FINS',
    'pcworx-info': 'Phoenix Contact PC Worx', 'iec-identify': 'IEC 60870-5-104', 'iec61850-mms': 'IEC 61850 MMS', 'hartip-info': 'HART-IP',
}
# a "key: value" line an industrial script prints only from the device's own answer (an error line is not one)
_FIELD = re.compile(r'^\s*([A-Za-z][A-Za-z0-9 _/().-]{1,60}):\s*(\S.*)$')
_ERRORISH = re.compile(r'error|fail|timeout|timed out|no response|not respond', re.I)
_DICOM_OK = re.compile(r'DICOM Service Provider discovered|Accepted SOP Classes|^\s*Implementation:', re.I | re.M)
_X11_OK = re.compile(r'X server access is granted', re.I)
_VNC_NONE = re.compile(r'^\s*None\b(\s*\(1\))?\s*$', re.I | re.M)
_VULNERABLE = re.compile(r'State:\s*VULNERABLE', re.I)
_EXPORT = re.compile(r'^\s*(/\S*)(\s+.*)?$')
_LDAP_CONTEXT = re.compile(r'^\s*(namingContexts|defaultNamingContext|dnsHostName|ldapServiceName|serverName|domainFunctionality)\s*:\s*(\S.*)$',
                           re.I | re.M)


class Proof:
    """One finding an exposure script proved on one port: ``check`` (the template id), severity, name, what it is, the fix and the lines that
    prove it."""

    def __init__(self, check, severity, name, description, remediation, lines, tags):
        self.check, self.severity, self.name = check, severity, name
        self.description, self.remediation = description, remediation
        self.lines = [str(line).strip()[:LINE_LEN] for line in lines if str(line).strip()][:MAX_EVIDENCE_LINES]
        self.tags = list(tags)

    def __repr__(self):
        return f'Proof({self.check!r}, {self.severity})'


def _fields(text):
    out = []
    for raw in str(text or '').splitlines():
        match = _FIELD.match(raw)
        if match and not _ERRORISH.search(raw):
            out.append(f'{match.group(1).strip()}: {match.group(2).strip()}')
    return out


def industrial(script, text):
    """The identity lines an industrial script read from a controller, or ``None`` when it did not answer with one."""
    if script not in OT_SCRIPTS:
        return None
    lines = _fields(text)
    return lines or None


def dicom(text):
    if not text or not _DICOM_OK.search(str(text)):
        return None
    return [line for line in str(text).splitlines() if line.strip()]


def x11(text):
    return [str(text).strip()] if text and _X11_OK.search(str(text)) else None


def vnc_without_password(text):
    """The vnc-info lines when the server offers security type None (no password at all)."""
    text = str(text or '')
    if 'Security types' not in text or not _VNC_NONE.search(text.split('Security types', 1)[1]):
        return None
    return [line for line in text.splitlines() if line.strip()]


def vulnerable(text):
    return [line for line in str(text).splitlines() if line.strip()] if text and _VULNERABLE.search(str(text)) else None


def nfs_exports(text):
    lines = [line.strip() for line in str(text or '').splitlines() if _EXPORT.match(line)]
    return lines or None


def rmi_objects(text):
    """The names a Java RMI registry listed (the first, least indented line of each entry)."""
    text = str(text or '')
    if not text.strip() or _ERRORISH.search(text.splitlines()[0] if text.splitlines() else ''):
        return None
    lines = [line for line in text.splitlines() if line.strip()]
    return lines if any('.' in line or '@' in line for line in lines) else None


def ldap_root(text):
    found = [f'{m.group(1)}: {m.group(2).strip()}' for m in _LDAP_CONTEXT.finditer(str(text or ''))]
    return found or None


def proofs(scripts, port_number=None):
    """The findings one port's stored script output (``{script id: output}``) proves, as ``Proof`` objects."""
    scripts = scripts or {}
    where = f' on port {port_number}' if port_number else ''
    out = []
    for script, label in OT_SCRIPTS.items():
        lines = industrial(script, scripts.get(script))
        if lines:
            out.append(Proof(script, CRITICAL, f'Industrial controller exposed to the internet ({label})',
                             f'A {label} device answered{where} with its own identity. Industrial protocols have no authentication of their own: '
                             f'anyone who can reach the port can read the controller and, with the protocol\'s write and control commands, change '
                             f'or stop the process it runs.',
                             'Take the controller off the internet: put it behind a firewall on a separate OT network, reached only through a VPN '
                             'or a jump host, and block the port at the border.', lines, ['ics', 'ot', 'exposure']))
    for script in ('dicom-info', 'dicom-ping'):
        lines = dicom(scripts.get(script))
        if lines:
            out.append(Proof('dicom-exposed', CRITICAL, 'Medical imaging (DICOM) server accepts connections from the internet',
                             f'A DICOM server{where} accepted an association from an unknown calling application entity. DICOM servers hold '
                             'patient images and records, and many answer queries and accept or send studies to any peer.',
                             'Keep PACS and modality DICOM ports off the internet, behind a VPN, and enforce a calling AE title allow list with '
                             'TLS (DICOM over TLS) on the server.', lines, ['dicom', 'medical', 'exposure']))
            break
    lines = x11(scripts.get('x11-access'))
    if lines:
        out.append(Proof('x11-access', CRITICAL, 'X server grants access to anyone',
                         f'The X server{where} lets any client connect: anyone can capture the screen, read keystrokes and type into the session.',
                         'Disable TCP listening on the X server (-nolisten tcp), and never expose ports 6000 to 6063.', lines, ['x11', 'exposure']))
    lines = vnc_without_password(scripts.get('vnc-info'))
    if lines:
        out.append(Proof('vnc-no-auth', CRITICAL, 'VNC server requires no password',
                         f'The VNC server{where} offers the "None" security type: anyone who reaches it gets the desktop without a password.',
                         'Require VNC authentication (or better, tunnel VNC over SSH or a VPN) and block VNC ports at the border.', lines,
                         ['vnc', 'exposure']))
    lines = vulnerable(scripts.get('realvnc-auth-bypass'))
    if lines:
        out.append(Proof('realvnc-auth-bypass', CRITICAL, 'RealVNC authentication bypass (CVE-2006-2369)',
                         f'The VNC server{where} accepted the "None" security type it did not offer: anyone gets the desktop without a password.',
                         'Upgrade RealVNC, require authentication, and keep VNC off the internet.', lines, ['vnc', 'cve']))
    lines = nfs_exports(scripts.get('nfs-showmount'))
    if lines:
        out.append(Proof('nfs-showmount', HIGH, 'NFS exports are listed to anyone',
                         f'rpc mountd{where} lists the filesystems this host exports and who may mount them. An export open to the internet, '
                         'or to a range an attacker controls, gives its files away.',
                         'Do not expose NFS (111, 2049) to the internet; restrict exports to the hosts that need them.', lines, ['nfs', 'exposure']))
    lines = rmi_objects(scripts.get('rmi-dumpregistry'))
    if lines:
        out.append(Proof('rmi-dumpregistry', HIGH, 'Java RMI registry lists its objects without authentication',
                         f'The Java RMI registry{where} hands its object list to anyone. RMI endpoints (JMX among them) are a common path to '
                         'remote code execution through Java deserialisation.',
                         'Keep RMI and JMX off the internet, require authentication and TLS for JMX, and apply JEP 290 deserialisation filters.',
                         lines, ['java', 'rmi', 'exposure']))
    lines = ldap_root(scripts.get('ldap-rootdse'))
    if lines:
        out.append(Proof('ldap-rootdse', LOW, 'LDAP directory answers anonymous queries from the internet',
                         f'The directory{where} answered an anonymous root DSE query with its naming contexts. It names the directory\'s domain '
                         'and, for Active Directory, marks a domain controller that faces the internet.',
                         'Keep domain controllers and LDAP off the internet; if LDAP must be reachable, allow LDAPS from known peers only.',
                         lines, ['ldap', 'exposure']))
    return out
