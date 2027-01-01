"""What nmap's scripts say beyond product and version, kept as host facts and findings.

* ``rdp-ntlm-info`` and ``smb-os-discovery`` name the Windows build, computer name and domain without logging in. They become
  ``IpAddress.fingerprint['facts']`` and, when nmap's own OS guess is empty, the OS shown for the address. Where no script names the
  system, the distribution or OS CPE the services report does (cveFeed.os_detection.from_services).
* ``ftp-anon`` says whether the FTP server lets anyone sign in. That is a finding, with the top-level listing nmap read as the
  evidence.
* The industrial (Modbus, S7, EtherNet/IP ...), medical (DICOM) and exposure scripts (X11, VNC, NFS, Java RMI, LDAP root DSE) prove the
  findings ``cveFeed.exposure_scripts`` lists, each with the lines nmap read as evidence.

Everything here reads output already stored by the nmap stage; nothing connects to a host.
"""
import logging
import re

logger = logging.getLogger(__name__)

# Windows builds as the NTLM challenge and SMB report them. Server and client builds share numbers, so both are named.
WINDOWS_BUILDS = {
    '10.0.26100': 'Windows Server 2025 / Windows 11 24H2', '10.0.22631': 'Windows 11 23H2', '10.0.22621': 'Windows 11 22H2',
    '10.0.22000': 'Windows 11 21H2', '10.0.20348': 'Windows Server 2022', '10.0.19045': 'Windows 10 22H2',
    '10.0.19044': 'Windows 10 21H2', '10.0.19042': 'Windows 10 20H2', '10.0.19041': 'Windows 10 2004',
    '10.0.18363': 'Windows 10 1909', '10.0.17763': 'Windows Server 2019 / Windows 10 1809', '10.0.14393': 'Windows Server 2016',
    '6.3.9600': 'Windows Server 2012 R2 / Windows 8.1', '6.2.9200': 'Windows Server 2012 / Windows 8',
    '6.1.7601': 'Windows Server 2008 R2 / Windows 7', '6.0.6002': 'Windows Server 2008 / Windows Vista',
}
RDP_FIELDS = {'NetBIOS_Domain_Name': 'domain', 'NetBIOS_Computer_Name': 'computer_name', 'DNS_Domain_Name': 'dns_domain',
              'DNS_Computer_Name': 'fqdn', 'Product_Version': 'build'}
LINE = re.compile(r'^\s*([A-Za-z_ ]+?):\s*(.+?)\s*$')
ANON_OK = re.compile(r'anonymous ftp login allowed', re.I)
MAX_LISTING = 20


def _field_lines(text):
    for raw in str(text or '').splitlines():
        match = LINE.match(raw)
        if match:
            yield match.group(1).strip(), match.group(2).strip()


def parse_rdp_ntlm(text):
    """``{computer_name, domain, fqdn, dns_domain, build, os}`` from rdp-ntlm-info output, only the fields present."""
    facts = {}
    for key, value in _field_lines(text):
        if key in RDP_FIELDS:
            facts[RDP_FIELDS[key]] = value[:200]
    build = facts.get('build', '')
    if build:
        facts['os'] = WINDOWS_BUILDS.get('.'.join(build.split('.')[:3]), f'Windows (build {build})')
    return facts


def parse_smb_os(text):
    """``{os, computer_name, domain, fqdn}`` from smb-os-discovery output, only the fields present."""
    facts = {}
    names = {'OS': 'os_detail', 'Computer name': 'computer_name', 'NetBIOS computer name': 'computer_name',
             'Domain name': 'dns_domain', 'FQDN': 'fqdn', 'Workgroup': 'domain'}
    for key, value in _field_lines(text):
        if key in names:
            facts.setdefault(names[key], re.sub(r'\\x00.*', '', value)[:200])
    detail = facts.pop('os_detail', '')
    if detail:
        facts['os'] = re.split(r'\s*\(', detail, 1)[0][:200]
    return facts


def host_facts(ip_obj):
    """Facts for one address from the stored script output of its ports and the host scripts, ``{}`` when there are none."""
    facts = {}
    smb = ((ip_obj.fingerprint or {}).get('scripts') or {}).get('smb-os-discovery')
    if smb:
        facts.update({**parse_smb_os(smb), 'source': 'smb-os-discovery'})
    for port in ip_obj.ports.all():
        if port.state in ('', 'open') and 'rdp-ntlm-info' in ((port.extra or {}).get('scripts') or {}):
            for key, value in parse_rdp_ntlm(port.extra['scripts']['rdp-ntlm-info']).items():
                facts.setdefault(key, value)  # SMB's answer wins where both say the same thing
            if facts:
                facts.setdefault('source', 'rdp-ntlm-info')
    if not facts.get('os'):
        # no script named the system: what the services say about it (a distribution in a banner, the OS CPE). This is what still
        # identifies a host when the network the scans run on makes nmap's packet guess meaningless (cveFeed.os_detection)
        from cveFeed import os_detection
        for key, value in os_detection.from_services(ip_obj.ports.all()).items():
            facts.setdefault(key, value)
    return facts


def apply_host_facts(ip_obj):
    """Store the address's facts on ``fingerprint['facts']`` and fill an empty OS guess from them. True when anything changed."""
    facts = host_facts(ip_obj)
    if not facts:
        return False
    changed = []
    fingerprint = dict(ip_obj.fingerprint or {})
    previous = (fingerprint.get('facts') or {}).get('os')
    if fingerprint.get('facts') != facts:
        fingerprint['facts'] = facts
        ip_obj.fingerprint = fingerprint
        changed.append('fingerprint')
    # an empty OS, or the one these facts gave last time (a host that was upgraded or reinstalled); never a guess another source made
    if facts.get('os') and (not ip_obj.os_guess or (previous and ip_obj.os_guess == previous and previous != facts['os'])):
        ip_obj.os_guess = facts['os']
        changed.append('os_guess')
    if changed:
        ip_obj.save(update_fields=changed)
    return bool(changed)


def _script_text(port, name):
    """The output nmap's ``name`` script wrote for ``port``, as stored: the proof of a finding it raised (``None`` when there is none)."""
    return (((port.extra or {}).get('scripts') or {}).get(name) or '')[:5000] or None


def anonymous_ftp(port):
    """The listing lines nmap read when this FTP port lets anyone in, ``None`` when it does not (or nmap did not say)."""
    text = ((port.extra or {}).get('scripts') or {}).get('ftp-anon', '')
    if not ANON_OK.search(text):
        return None
    lines = [line.strip()[:200] for line in text.splitlines()[1:] if line.strip()]
    return lines[:MAX_LISTING]


WEAK_RDP_LAYERS = ('Native RDP', 'RDP', 'SSL')  # accepted without CredSSP: the login screen is reachable before anyone authenticates


def is_rdp_port(port):
    """Whether a Port looks like RDP, by number or by service name (nmap's own guess when the port is not 3389)."""
    return port.number == 3389 or 'wbt' in (port.service_name or '')


def rdp_without_nla(port):
    """The security layers a server accepts that do not require Network Level Authentication, from rdp-enum-encryption. ``None``
    when the script did not run or the server insists on CredSSP."""
    text = ((port.extra or {}).get('scripts') or {}).get('rdp-enum-encryption', '')
    accepted = []
    for key, value in _field_lines(text):
        if value.upper().startswith('SUCCESS') and key in WEAK_RDP_LAYERS:
            accepted.append(key)
    return accepted or None


def rdp_requires_nla(port):
    """True when nmap's rdp-enum-encryption ran and the server accepts only CredSSP (Network Level Authentication): it sends no screen of its own
    before someone signs in, so there is nothing to capture. False when the script did not run (nothing is known) or a connection without NLA is
    accepted (``rdp_without_nla``)."""
    text = ((port.extra or {}).get('scripts') or {}).get('rdp-enum-encryption', '')
    if not text or rdp_without_nla(port):
        return False
    return any(value.upper().startswith('SUCCESS') and key.startswith('CredSSP') for key, value in _field_lines(text))


def record_service_findings(scan):
    """Findings the scan's stored script output proves. Returns how many were new. Idempotent: a finding is one row per host and
    port, and a port that stopped allowing anonymous sign-in is simply no longer reported."""
    from cveFeed import db_intel
    from cvengine.tasks import save_vulnerability
    from startScan.models import Subdomain, open_ports
    new = 0
    for sub in Subdomain.objects.filter(scan_history=scan).prefetch_related('ip_addresses__ports'):
        for ip in sub.ip_addresses.all():
            apply_host_facts(ip)
            db_intel.apply_mssql_host_facts(ip)
            for port in open_ports(ip):
                db_intel.apply_db_facts(port)
                layers = rdp_without_nla(port) if is_rdp_port(port) else None
                if layers:
                    _vuln, created = save_vulnerability(
                        target_domain=scan.domain, scan_history=scan, subdomain=sub, http_url=f'rdp://{ip.address}:{port.number}',
                        name='RDP does not require Network Level Authentication', severity=2, source='nmap',
                        template_id='rdp-enum-encryption', type='rdp',
                        description=('The Remote Desktop service accepts connections that skip Network Level Authentication, so the login '
                                     'screen and the pre-authentication protocol are exposed to anyone who can reach the port. Security '
                                     'layers accepted without CredSSP: ' + ', '.join(layers) + '.'),
                        remediation='Require Network Level Authentication, and keep RDP off the internet behind a VPN or gateway.',
                        extracted_results=[f'{name}: SUCCESS' for name in layers], tags=['rdp', 'misconfiguration'],
                        request=f'nmap rdp-enum-encryption against {ip.address}:{port.number}', response=_script_text(port, 'rdp-enum-encryption'))
                    new += int(created)
                new += _record_exposures(scan, sub, ip, port)
                listing = anonymous_ftp(port) if port.number == 21 or (port.service_name or '') == 'ftp' else None
                if listing is None:
                    continue
                _vuln, created = save_vulnerability(
                    target_domain=scan.domain, scan_history=scan, subdomain=sub, http_url=f'ftp://{ip.address}:{port.number}',
                    name='Anonymous FTP login allowed', severity=2, source='nmap', template_id='ftp-anon', type='ftp',
                    description=('The FTP server accepts the anonymous account, so anyone on the internet can read what it serves '
                                 'and may be able to write to it. nmap signed in without credentials and listed the top level.'),
                    remediation='Disable anonymous access, or serve only files that are meant to be public from a read-only area.',
                    extracted_results=listing, tags=['ftp', 'misconfiguration'],
                    request=f'nmap ftp-anon against {ip.address}:{port.number}: USER anonymous, then a listing of the top level',
                    response=_script_text(port, 'ftp-anon') or '\n'.join(listing)[:5000])
                new += int(created)
    return new


_SCHEMES = {'dicom-exposed': 'dicom', 'x11-access': 'x11', 'vnc-no-auth': 'vnc', 'realvnc-auth-bypass': 'vnc', 'nfs-showmount': 'nfs',
            'rmi-dumpregistry': 'rmi', 'ldap-rootdse': 'ldap'}


def _not_asked(port, scan):
    """What to say before a finding that rests on the stored answer of a controller, or '': its port is not asked now (``safe_tools.syn_only``), and the answer is
    from before this scan. An older Sentinel still asks, and then the answer is this scan's. In the words the host page reads (``kept_findings.NOTE``)."""
    from django.utils.dateparse import parse_datetime
    from cveFeed import safe_tools
    if not safe_tools.syn_only(port.number):
        return ''
    held = (port.extra or {}).get('text_at')
    stamp = held.get('scripts') if isinstance(held, dict) else None
    read_at = parse_datetime(stamp) if isinstance(stamp, str) else None
    if read_at is not None and scan.start_scan_date and read_at >= scan.start_scan_date:
        return ''
    why = f'Nothing was asked in the newest scan: {safe_tools.INDUSTRIAL_OFF}. The finding is the answer that is stored.'
    return (f'Last seen on {read_at.date().isoformat()}. ' if read_at is not None else '') + why + '\n\n'


def _record_exposures(scan, sub, ip, port):
    """The findings the industrial, medical and exposure scripts proved on one port (``cveFeed.exposure_scripts``). Returns how many were new."""
    from cveFeed import exposure_scripts
    from cvengine.tasks import save_vulnerability
    new = 0
    for proof in exposure_scripts.proofs((port.extra or {}).get('scripts'), port.number):
        scheme = _SCHEMES.get(proof.check, 'tcp')
        _vuln, created = save_vulnerability(
            target_domain=scan.domain, scan_history=scan, subdomain=sub, http_url=f'{scheme}://{ip.address}:{port.number}',
            name=proof.name, severity=proof.severity, source='nmap', template_id=proof.check, type=scheme,
            description=_not_asked(port, scan) + proof.description + ' nmap read: ' + '; '.join(proof.lines[:3]), remediation=proof.remediation,
            extracted_results=proof.lines, tags=proof.tags,
            request=f'nmap exposure scripts against {ip.address}:{port.number} (check {proof.check})',
            response='\n'.join(proof.lines)[:5000] or None)
        new += int(created)
    return new


def run_nmap_stage(scan_id, run=None, **kwargs):
    """The nmap stage plus what its script output proves. Never lets the extras fail the stage."""
    from cveFeed import port_stage
    from startScan.models import ScanHistory
    result = (run or port_stage.run_for_scan)(scan_id, **kwargs)
    try:
        scan = ScanHistory.objects.select_related('domain').get(pk=scan_id)
        found = record_service_findings(scan)
        if found:
            result['service_findings'] = found
    except Exception:  # noqa: BLE001
        logger.exception('service findings failed for scan %s', scan_id)
    return result
