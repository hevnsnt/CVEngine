"""Crypto readiness: which services use cryptography that is broken today, which use only classical (quantum-vulnerable) key exchange, and which
already negotiate a post-quantum hybrid key exchange. The design, the rules, their urgency and the sources are in docs/CRYPTO-READINESS.md.

Nothing here scans. It reads what the TLS audit (``cveFeed.tls_audit``, the Sentinel's TLS probe) and the SSH inspection (``cveFeed.ssh_scan``) already
stored, and the hygiene findings those checks filed:

* a TLS endpoint's reading is kept on its ``tls-audit`` observation (``crypto`` in its evidence, written by ``reading``): the key exchange group the
  server selected for a client that offered ``X25519MLKEM768`` first, as current browsers do (the Sentinel's ``key_exchange`` handshake), the hybrid
  groups the TLS probe found supported (``FS_KEMs``), the classical curves, and the certificate's key and signature;
* an SSH endpoint's reading is its ``ssh-probe`` observations: the key exchange and host key algorithm lists the server offered.

**Key exchange state** of one endpoint (``tls_kex_state``, ``ssh_kex_state``):

* ``ready``: the server selected an ML-KEM hybrid group (TLS), or offers a post-quantum hybrid key exchange (SSH: ``mlkem768x25519-sha256``,
  ``sntrup761x25519-sha512``; an SSH client picks the first of its own list the server offers, and OpenSSH clients list those first);
* ``supported``: the TLS probe found a hybrid group supported, and no Sentinel has measured yet which group a browser gets (a server can support
  ``X25519MLKEM768`` and still prefer ``X25519``);
* ``classical``: the server selected a classical group although the client offered the hybrid one first (the Sentinel's own handshake), or the
  SSH server offers no post-quantum key exchange;
* ``not_measured``: nothing above was recorded (a Sentinel too old to make the handshake, even when its TLS probe reports ``No KEMs offered``; a
  handshake that did not complete; an endpoint audited before this was recorded). Never read as classical.

**Broken today** (``broken`` reasons): an open hygiene finding of a check in ``BROKEN_CHECKS`` on the endpoint (TLS 1.0 or 1.1, SSLv2 or SSLv3, NULL,
anonymous, export, low-strength, RC4 or 3DES ciphers, weak Diffie-Hellman, an RSA key under 2048 bits, an MD5 or SHA-1 signed certificate, and the
named attacks on them), or what the stored reading itself shows (those protocols offered, that key or signature, an SSH key exchange or host key
algorithm that relies on SHA-1). These keep the severities their own checks gave them; this module changes none.

**One finding per TLS terminator** (``refresh_findings``): an internet-facing endpoint whose key exchange is ``classical`` gets ONE low hygiene finding
(``pqc_kex_classical``) per terminator, not per name: the names that resolve to the same address and port are one fix. It is a planning item
(``cveFeed.counts.PLANNING_CHECKS``): it never counts as actionable, never ranks in Fix first, Situations or Needs you now, never raises a host's
score and reaches the weekly email only through the one quiet line ``digest_line`` writes when something is broken today. An internal host, a
``supported`` or ``not_measured`` endpoint and an endpoint already ``ready`` get no finding.

Certificates and host keys (RSA, ECDSA, Ed25519 signatures) are one informational roll-up (``signatures``): no per-host alert, because no
post-quantum certificate can be bought for the public web yet.
"""
import csv
import io
import ipaddress
import re
import uuid
from collections import Counter, defaultdict
from datetime import timedelta

from django.utils import timezone

CHECK = 'pqc_kex_classical'  # the one finding this module files (HygieneFinding.check_name)
SEVERITY = 1  # low: a long-horizon planning risk, with the deadlines in its text
FRESH_DAYS = 45  # an observation older than this is not part of the view (the TLS audit retests every 14 days)
MAX_ENDPOINTS = 5000  # endpoints read per view; an install has a few hundred TLS and SSH endpoints

# The groups the Sentinel's handshake offers (cvengine_scanner.probes.key_exchange.OFFERED), shown in the evidence
OFFERED = ('X25519MLKEM768', 'X25519', 'secp256r1', 'secp384r1')
# The standardized ML-KEM groups (IANA TLS Supported Groups 0x11EB, 0x11EC, 0x11ED, 0x0200 to 0x0202). The withdrawn draft X25519Kyber768Draft00 is not
# counted: it is not FIPS 203 and browsers have removed it.
HYBRID_GROUPS = frozenset({'X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'MLKEM512', 'MLKEM768', 'MLKEM1024'})
_HYBRID_LOWER = {g.lower() for g in HYBRID_GROUPS}
# SSH key exchange methods that resist a quantum computer (OpenSSH 9.0 and later offer sntrup761x25519 by default, 10.0 and later prefer mlkem768x25519)
SSH_PQ_KEX = frozenset({'mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com', 'mlkem768nistp256-sha256',
                        'mlkem1024nistp384-sha384'})
# SSH methods that are broken today: SHA-1 key exchange hashes and the 1024-bit group, and host key signatures over SHA-1 (ssh-rsa, ssh-dss)
SSH_WEAK_KEX = frozenset({'diffie-hellman-group1-sha1', 'diffie-hellman-group14-sha1', 'diffie-hellman-group-exchange-sha1', 'rsa1024-sha1'})
SSH_WEAK_HOSTKEY = frozenset({'ssh-rsa', 'ssh-dss'})
SSH_KEX_ID, SSH_HOSTKEY_ALGOS_ID, SSH_HOSTKEYS_ID = 'ssh_algorithms_kexalgos', 'ssh_algorithms_hostkeyalgos', 'ssh_hostkeys'

# Hygiene checks whose open finding means the endpoint's cryptography is broken today (their own severities stand)
BROKEN_CHECKS = {
    'tls_legacy_protocol': 'accepts TLS 1.0 or 1.1', 'tls_weak_key': 'RSA key under 2048 bits', 'tls_weak_signature': 'certificate signed with MD5 or SHA-1',
    'tlsa_sslv2': 'offers SSLv2', 'tlsa_sslv3': 'offers SSLv3', 'tlsa_cipherlist_null': 'offers NULL ciphers', 'tlsa_cipherlist_anull': 'offers anonymous ciphers',
    'tlsa_cipherlist_export': 'offers export ciphers', 'tlsa_cipherlist_low': 'offers low-strength ciphers', 'tlsa_cipherlist_3des_idea': 'offers 3DES or IDEA ciphers',
    'tlsa_dh_groups': 'weak Diffie-Hellman parameters', 'tlsa_cert_signaturealgorithm': 'certificate signed with MD5 or SHA-1', 'tlsa_rc4': 'offers RC4',
    'tlsa_sweet32': 'SWEET32 (64-bit block ciphers)', 'tlsa_freak': 'FREAK (export RSA)', 'tlsa_logjam': 'Logjam (weak Diffie-Hellman)', 'tlsa_drown': 'DROWN (SSLv2)',
    'tlsa_poodle_ssl': 'POODLE (SSLv3)', 'tlsa_robot': 'ROBOT (RSA key exchange oracle)',
}
LEGACY_PROTOCOLS = {'SSLv2': 'offers SSLv2', 'SSLv3': 'offers SSLv3', 'TLS1': 'offers TLS 1.0', 'TLS1_1': 'offers TLS 1.1'}

STATES = ('broken', 'classical', 'supported', 'ready', 'not_measured')  # an endpoint's overall state, worst first
STATE_LABEL = {'broken': 'Broken today', 'classical': 'Classical only', 'supported': 'Hybrid supported, choice not measured', 'ready': 'Post-quantum ready',
               'not_measured': 'Not measured'}
KEX_STATES = ('ready', 'supported', 'classical', 'not_measured')

# The dates the view and the finding text cite (docs/CRYPTO-READINESS.md has the sources)
DATES = (
    {'date': '2030-01-02', 'what': 'US federal agencies must support TLS 1.3 or a successor', 'source': 'OMB M-26-15 (consistent with EO 14306)'},
    {'date': '2030-12-31', 'what': 'Post-quantum key establishment for US federal high value assets and high impact systems; covered federal contractors comply with FIPS including the post-quantum algorithms', 'source': 'EO 14412'},
    {'date': '2031-12-31', 'what': 'Post-quantum digital signatures for the same federal systems', 'source': 'EO 14412'},
    {'date': '2030', 'what': 'NIST deprecates quantum-vulnerable key establishment and signatures (RSA, DH, ECDH, ECDSA, EdDSA) after 2030', 'source': 'NIST IR 8547'},
    {'date': '2035', 'what': 'NIST disallows them after 2035', 'source': 'NIST IR 8547'},
)
TLS_FIX = ('Enable the hybrid group X25519MLKEM768 on the TLS terminator that serves these names, once, and let it prefer that group (OpenSSL 3.5 and '
           'later, BoringSSL and Go 1.24 and later offer it; nginx and HAProxy built on OpenSSL 3.5 take it in their groups setting). Cloudflare and '
           'Amazon CloudFront offer it to browsers, and so does Azure Front Door under its default Standard key exchange policy; an AWS Application or '
           'Network Load Balancer needs a post-quantum TLS security policy on the listener.')
SSH_FIX = ('Upgrade OpenSSH to 10.0 or later, whose default key exchange is mlkem768x25519-sha256 (9.0 and later offer sntrup761x25519-sha512 by default), '
           'or add one of them to KexAlgorithms.')
WHY = ('Someone who records this traffic today could decrypt it once a cryptographically relevant quantum computer exists (harvest now, decrypt later). '
       'This is a planning item, not an emergency: NIST deprecates classical key establishment after 2030 and disallows it after 2035 (NIST IR 8547), and '
       'US federal high value assets must use post-quantum key establishment by December 31, 2030 (EO 14412).')


# ----------------------------------------------------------------------------- readings (pure)

def is_hybrid(group):
    return str(group or '').strip().lower() in _HYBRID_LOWER


def _base_id(test_id):
    return re.sub(r'\s*<[^>]*>\s*$', '', str(test_id or ''))


def clean_key_exchange(value):
    """A Sentinel's ``key_exchange`` object, bounded and typed, or None. ``hybrid`` is decided here from the group's name, never taken from the
    Sentinel. A reading with an ``error`` has no group: the endpoint was not measured."""
    if not isinstance(value, dict):
        return None

    def text(key, limit):
        v = value.get(key)
        return ' '.join(v.split())[:limit] if isinstance(v, str) else ''
    out = {'offered': [str(g)[:40] for g in (value.get('offered') or []) if isinstance(g, str)][:8]}
    if text('error', 200):
        out['error'] = text('error', 200)
        return out
    out.update(protocol=text('protocol', 20), cipher=text('cipher', 100), group=text('group', 60), signature_type=text('signature_type', 80))
    out['hybrid'] = is_hybrid(out['group'])
    out['lines'] = [' '.join(str(line).split())[:200] for line in (value.get('lines') or []) if isinstance(line, str)][:12]
    return out


def reading(items, key_exchange=None):
    """The crypto reading of one TLS endpoint from the TLS probe's stored report (``items``: id, severity, finding) and the Sentinel's ``key_exchange``
    handshake: ``{kems, curves, cert_keys, cert_signatures, key_exchange}``. ``kems`` is None when the report has no ``FS_KEMs`` item (a TLS probe
    that does not test them), [] for ``No KEMs offered``."""
    kems = curves = None
    keys, sigs = [], []
    for item in items or []:
        test_id, text = _base_id(item.get('id')), ' '.join(str(item.get('finding') or '').split())
        level = str(item.get('severity') or '').upper()
        if level in ('WARN', 'FATAL', 'DEBUG'):
            continue
        if test_id == 'FS_KEMs' and text:
            kems = [] if text.lower().startswith('no kem') else [g for g in text.split() if re.fullmatch(r'[A-Za-z0-9_]{3,40}', g)][:12]
        elif test_id == 'FS_ECDHE_curves' and text:
            curves = [g for g in text.split() if re.fullmatch(r'[A-Za-z0-9_.-]{2,40}', g)][:16]
        elif test_id == 'cert_keySize' and text:
            keys.append(text[:80])
        elif test_id == 'cert_signatureAlgorithm' and text:
            sigs.append(text[:80])
    return {'kems': kems, 'curves': curves, 'cert_keys': keys[:4], 'cert_signatures': sigs[:4], 'key_exchange': clean_key_exchange(key_exchange)}


def tls_kex_state(crypto):
    """``(state, group, why)`` of one TLS endpoint's stored reading (``reading``); see the module docstring for the states."""
    crypto = crypto or {}
    kx = crypto.get('key_exchange') or {}
    kems = crypto.get('kems')
    supported = [g for g in (kems or []) if is_hybrid(g)]
    if kx and not kx.get('error') and kx.get('group'):
        if kx.get('hybrid') or is_hybrid(kx['group']):
            return 'ready', kx['group'], f'the server selected {kx["group"]} when a client offered X25519MLKEM768 first'
        if supported:
            return 'classical', kx['group'], (f'the server supports {", ".join(supported)} but selected {kx["group"]} for a client that offered '
                                              'X25519MLKEM768 first, as browsers do')
        return 'classical', kx['group'], f'the server selected {kx["group"]} when a client offered X25519MLKEM768 first'
    if kx and not kx.get('error') and kx.get('protocol') and not kx.get('group'):
        return 'classical', 'RSA key transport', 'the server used RSA key transport (no key exchange group)'
    if supported:
        return 'supported', '', f'the TLS probe found {", ".join(supported)} supported; which group a browser gets is not measured yet'
    if kx.get('error'):
        return 'not_measured', '', 'the key exchange handshake did not complete: ' + kx['error']
    if kems == []:  # the TLS probe's group list alone is not the measurement: only the Sentinel's own handshake says classical
        return 'not_measured', '', ('the TLS probe found no hybrid group, and the Sentinel that tested it does not measure which group a browser gets '
                                    '(a Sentinel update measures it)')
    return 'not_measured', '', 'not measured by the Sentinel that tested it (a Sentinel update measures it)'


def _split(text, sep=','):
    """The items of an sshamble list (``a, b, c``; the host keys are ``ecdsa-sha2-nistp256 256 bits; ssh-rsa 3072 bits``)."""
    return [p.strip() for p in str(text or '').split(sep) if p.strip()]


def ssh_kex_state(kex_list):
    """``(state, group, why)`` of one SSH endpoint from the key exchange methods it offered (None: not read)."""
    if kex_list is None:
        return 'not_measured', '', 'the SSH key exchange list was not read'
    pq = [k for k in kex_list if k in SSH_PQ_KEX]
    if pq:
        return 'ready', pq[0], f'the server offers {", ".join(pq)}'
    return 'classical', (kex_list[0] if kex_list else ''), 'the server offers no post-quantum key exchange'


def tls_broken(crypto, protocols):
    """The broken-today reasons a TLS endpoint's own reading shows: legacy protocols offered, an RSA key under 2048 bits, an MD5 or SHA-1 signature."""
    out = [why for pid, why in LEGACY_PROTOCOLS.items() if (protocols or {}).get(pid) == 'offered']
    for key in (crypto or {}).get('cert_keys') or []:
        m = re.match(r'RSA (\d+)', key)
        if m and int(m.group(1)) < 2048:
            out.append(f'RSA key of {m.group(1)} bits')
    for sig in (crypto or {}).get('cert_signatures') or []:
        if re.search(r'\b(md5|sha1)\b', sig, re.I):
            out.append(f'certificate signed with {sig}')
    return out


def ssh_broken(kex_list, hostkey_algos):
    out = [f'SHA-1 key exchange {k}' for k in (kex_list or []) if k in SSH_WEAK_KEX or (k.startswith('gss-') and 'sha1' in k)]
    out += [f'host key signature {a} (SHA-1)' if a == 'ssh-rsa' else f'host key algorithm {a}' for a in (hostkey_algos or []) if a in SSH_WEAK_HOSTKEY]
    return out


def overall(kex_state, broken):
    return 'broken' if broken else kex_state


# ----------------------------------------------------------------------------- reading the stored data

# Addresses no one on the internet can reach: private, shared (carrier-grade NAT), loopback and link-local ranges
_LOCAL_NETS = tuple(ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
                                                      'fc00::/7', 'fe80::/10', '::1/128'))


def _declared_internal(project_id, name):
    from cveFeed import internal_view
    return internal_view.is_internal(project_id, name)


def _internet_facing(project_id, name, ip, internal=_declared_internal):
    """Whether an endpoint answers on the internet: not inside a network its project declared internal (``internal(project_id, name)``), and not
    on a private address."""
    if internal(project_id, name) or (ip and internal(project_id, ip)):
        return False
    try:
        address = ipaddress.ip_address(ip) if ip else None
    except ValueError:
        return True
    return address is None or not any(address in net for net in _LOCAL_NETS if net.version == address.version)


def _endpoint_key(project_id, service, ip, name, port):
    return (project_id, service, ip or name, port)


def _open_broken(project_ids):
    """``{(project_id, 'name:port' or 'name'): [reason, ...]}`` from the open, not closed hygiene findings of ``BROKEN_CHECKS``."""
    from cveFeed import counts
    from cveFeed.models import HygieneFinding
    out = defaultdict(list)
    rows = (counts.actionable_hygiene(HygieneFinding.objects.filter(domain__project_id__in=project_ids, check_name__in=list(BROKEN_CHECKS)))
            .values_list('domain__project_id', 'host', 'check_name', 'id').order_by('id'))
    for pid, host, check, pk in rows[:MAX_ENDPOINTS * 4]:
        out[(pid, host.lower())].append({'reason': BROKEN_CHECKS[check], 'check': check, 'finding_id': pk})
    return out


def endpoints(project_ids, now=None):
    """Every TLS and SSH endpoint of ``project_ids`` seen in the last ``FRESH_DAYS`` days, grouped by terminator (project, service, address, port and
    the same key exchange reading): ``[{service, ip, port, names, project_id, domain_ids, internet, kex_state, group, why, broken, state, ...}]``,
    worst state first."""
    from cveFeed import tls_audit, ssh_scan
    from cveFeed.models import ProbeObservation
    now = now or timezone.now()
    since = now - timedelta(days=FRESH_DAYS)
    project_ids = list(project_ids)
    broken_rows = _open_broken(project_ids)
    singles = []
    tls = (ProbeObservation.objects.filter(project_id__in=project_ids, probe=tls_audit.PROBE, kind=tls_audit.OBS_AUDIT, observed_at__gte=since)
           .order_by('host', 'port').values('project_id', 'domain_id', 'host', 'port', 'evidence', 'observed_at')[:MAX_ENDPOINTS])
    for row in tls:
        ev = row['evidence'] or {}
        crypto = ev.get('crypto') or {}
        state, group, why = tls_kex_state(crypto)
        broken = tls_broken(crypto, ev.get('protocols'))
        found = broken_rows.get((row['project_id'], f'{row["host"]}:{row["port"]}'), [])
        singles.append({'service': 'tls', 'name': row['host'], 'port': row['port'], 'ip': str(ev.get('ip') or ''), 'project_id': row['project_id'],
                        'domain_id': row['domain_id'], 'kex_state': state, 'group': group, 'why': why, 'crypto': crypto,
                        'broken': broken + [f['reason'] for f in found], 'broken_findings': [f['finding_id'] for f in found],
                        'observed_at': row['observed_at']})
    ssh = defaultdict(dict)
    for row in (ProbeObservation.objects.filter(project_id__in=project_ids, probe=ssh_scan.PROBE, kind=ssh_scan.OBS_KIND, observed_at__gte=since,
                                                product__in=(SSH_KEX_ID, SSH_HOSTKEY_ALGOS_ID, SSH_HOSTKEYS_ID))
                .order_by('host', 'port').values('project_id', 'domain_id', 'host', 'port', 'product', 'evidence', 'observed_at', 'outcome')[:MAX_ENDPOINTS * 3]):
        entry = ssh[(row['project_id'], row['host'], row['port'])]
        entry.setdefault('domain_id', row['domain_id'])
        entry['observed_at'] = max(entry.get('observed_at') or row['observed_at'], row['observed_at'])
        ev = row['evidence'] or {}
        entry['ip'] = entry.get('ip') or str(ev.get('address') or '')
        if row['outcome'] == 'found':
            entry[row['product']] = _split(ev.get('evidence'), ';' if row['product'] == SSH_HOSTKEYS_ID else ',')
    for (pid, host, port), entry in ssh.items():
        kex = entry.get(SSH_KEX_ID)
        state, group, why = ssh_kex_state(kex)
        broken = ssh_broken(kex, entry.get(SSH_HOSTKEY_ALGOS_ID))
        singles.append({'service': 'ssh', 'name': host, 'port': port, 'ip': entry['ip'], 'project_id': pid, 'domain_id': entry['domain_id'],
                        'kex_state': state, 'group': group, 'why': why, 'crypto': {'kex': kex or [], 'host_key_algorithms': entry.get(SSH_HOSTKEY_ALGOS_ID) or [],
                                                                                   'host_keys': entry.get(SSH_HOSTKEYS_ID) or []},
                        'broken': broken, 'broken_findings': [], 'observed_at': entry['observed_at']})
    # a broken finding on an endpoint the TLS audit has not read (the certificate check of port 443 alone) is an endpoint too: broken, key exchange not measured
    seen = {(s['project_id'], f'{s["name"]}:{s["port"]}') for s in singles}
    for (pid, host), found in broken_rows.items():
        if (pid, host) in seen or ':' not in host:
            continue
        name, _, port = host.rpartition(':')
        if not port.isdigit():
            continue
        singles.append({'service': 'tls', 'name': name, 'port': int(port), 'ip': '', 'project_id': pid, 'domain_id': None, 'kex_state': 'not_measured',
                        'group': '', 'why': 'the TLS audit has not read this endpoint yet', 'crypto': {}, 'broken': [f['reason'] for f in found],
                        'broken_findings': [f['finding_id'] for f in found], 'observed_at': None})
    return group_endpoints(singles)


def group_endpoints(singles, internal=_declared_internal):
    """One row per terminator: the endpoints of one project, service, address and port with the same key exchange reading are one fix. The pure half
    of ``endpoints`` (tests feed it directly, with ``internal`` standing in for the declared internal networks)."""
    groups = {}
    for s in singles:
        key = (*_endpoint_key(s['project_id'], s['service'], s['ip'], s['name'], s['port']), s['kex_state'], s['group'])
        g = groups.get(key)
        if g is None:
            g = groups[key] = {'service': s['service'], 'ip': s['ip'], 'port': s['port'], 'project_id': s['project_id'], 'names': [], 'domain_ids': {},
                               'kex_state': s['kex_state'], 'group': s['group'], 'why': s['why'], 'crypto': s['crypto'], 'broken': [],
                               'broken_findings': [], 'observed_at': s['observed_at']}
        g['names'].append(s['name'])
        if s.get('domain_id'):
            g['domain_ids'].setdefault(s['domain_id'], []).append(s['name'])
        g['broken'] += [b for b in s['broken'] if b not in g['broken']]
        g['broken_findings'] += s['broken_findings']
        if s['observed_at'] and (g['observed_at'] is None or s['observed_at'] > g['observed_at']):
            g['observed_at'] = s['observed_at']
    out = []
    for g in groups.values():
        g['names'] = sorted(set(g['names']))
        g['state'] = overall(g['kex_state'], g['broken'])
        g['internet'] = _internet_facing(g['project_id'], g['names'][0], g['ip'], internal) if g['names'] else False
        out.append(g)
    out.sort(key=lambda g: (STATES.index(g['state']), not g['internet'], -len(g['names']), g['names'][0] if g['names'] else '', g['port']))
    return out


def label(g, limit=None):
    """``www.example.com:443 (203.0.113.10)``, plus ``and N other names`` for a shared terminator: the name first, the address in parentheses."""
    first = g['names'][0] if g['names'] else (g['ip'] or '?')
    text = f'{first}:{g["port"]}' + (f' ({g["ip"]})' if g['ip'] and g['ip'] != first else '')
    names = g['names'] if limit is None else limit
    others = len(names) - 1
    return text + (f' and {others} other name{"s" if others != 1 else ""}' if others > 0 else '')


def signatures(rows):
    """The informational roll-up of certificate and host key algorithms: counts by family. No per-host alert: no post-quantum certificate can be
    bought for the public web yet, and NIST's signature dates (2031 for federal systems, 2035 disallowed) are further out than key exchange."""
    certs, keys = Counter(), Counter()
    for g in rows:
        if g['service'] == 'tls':
            for key in g['crypto'].get('cert_keys') or []:
                family = key.split()[0].upper() if key else 'unknown'
                certs[{'EC': 'ECDSA'}.get(family, family)] += 1
        else:
            for key in g['crypto'].get('host_keys') or []:
                family = key.split()[0] if key else 'unknown'
                keys[{'ecdsa-sha2-nistp256': 'ECDSA', 'ecdsa-sha2-nistp384': 'ECDSA', 'ecdsa-sha2-nistp521': 'ECDSA', 'ssh-ed25519': 'Ed25519',
                      'ssh-rsa': 'RSA', 'ssh-dss': 'DSA'}.get(family, family)] += 1
    return {'tls_certificates': dict(sorted(certs.items())), 'ssh_host_keys': dict(sorted(keys.items())),
            'note': ('Every certificate and host key here is RSA, ECDSA or EdDSA: quantum-vulnerable, like every public certificate today. NIST deprecates '
                     'them after 2030 and disallows them after 2035 (NIST IR 8547); US federal high value assets must sign with post-quantum algorithms by '
                     'December 31, 2031 (EO 14412). Nothing to fix per host yet: plan for ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) certificates once '
                     'certificate authorities and browsers support them.')}


def summary(project_ids, now=None, rows=None):
    """The Crypto readiness view: counts of services by state (and of host names), the dates, the signature roll-up and the rows."""
    rows = endpoints(project_ids, now=now) if rows is None else rows
    services = Counter(g['state'] for g in rows)
    hosts = Counter()
    for g in rows:
        hosts[g['state']] += len(g['names'])
    kex = Counter(g['kex_state'] for g in rows)
    return {'counts': {s: services.get(s, 0) for s in STATES}, 'names': {s: hosts.get(s, 0) for s in STATES}, 'services': len(rows),
            'key_exchange': {s: kex.get(s, 0) for s in KEX_STATES}, 'labels': STATE_LABEL, 'dates': list(DATES), 'signatures': signatures(rows),
            'sentence': sentence(services, len(rows)), 'rows': rows}


def sentence(services, total):
    if not total:
        return 'No TLS or SSH service has been audited in the last 45 days: the TLS audit and the SSH inspection fill this in.'
    parts = [f'{services.get(s, 0)} {STATE_LABEL[s].lower()}' for s in STATES if services.get(s)]
    return f'{total} service{"s" if total != 1 else ""}: ' + ', '.join(parts) + '.'


# ----------------------------------------------------------------------------- the Overview's row

KEX_CONTRACT = 15  # the Sentinel result contract whose TLS audit result carries the ``key_exchange`` handshake
OVERVIEW_COUNTS = ('ready', 'supported', 'classical', 'broken', 'not_measured')  # the count line, best first
OVERVIEW_GROUPS = ('broken', 'classical', 'supported', 'ready', 'not_measured')  # the host lists: broken today, then the migration work
OVERVIEW_LABEL = {'ready': 'Post-quantum ready', 'supported': 'Hybrid supported', 'classical': 'Classical only', 'broken': 'Broken today',
                  'not_measured': 'Not measured'}
OVERVIEW_HELP = {
    'ready': 'The server selected a hybrid ML-KEM key exchange when a client offered X25519MLKEM768 first, as current browsers do.',
    'supported': 'The TLS probe found X25519MLKEM768 supported; which group a browser gets is measured by the next audit of a current Sentinel.',
    'classical': 'The server selected a classical key exchange for a client that offered the hybrid group first. This is the migration work: '
                 'a planning item that never counts as actionable.',
    'broken': 'Cryptography that is broken today, such as TLS 1.0 or 1.1, weak ciphers or a SHA-1 signature. Each one is a finding of its own '
              'check, with its own severity, already counted with your other findings.',
    'not_measured': 'No key exchange reading yet. It is never read as classical.',
}
OVERVIEW_ROWS = 10  # hosts listed per state; the rest are one "and N more" link to the Crypto readiness page filtered to that state
DOCS_URL = 'https://github.com/hevnsnt/CVEngine/blob/HEAD/docs/CRYPTO-READINESS.md'


def older_sentinels(project_ids, now=None):
    """How many Sentinels that ran a TLS audit for ``project_ids`` in the last ``FRESH_DAYS`` days speak a contract older than ``KEX_CONTRACT``
    (or never said which), so they cannot measure the key exchange. Read from the Sentinel's own reported contract (``Agent.info``)."""
    from agentapi.models import Agent, SentinelTask
    from cveFeed import tls_audit
    since = (now or timezone.now()) - timedelta(days=FRESH_DAYS)
    agent_ids = list(SentinelTask.objects.filter(project_id__in=list(project_ids), kind=tls_audit.PROBE, finished_at__gte=since, agent__isnull=False)
                     .order_by().values_list('agent_id', flat=True).distinct()[:500])
    if not agent_ids:
        return 0
    versions = [(info or {}).get('contract_version') for info in Agent.objects.filter(pk__in=agent_ids).values_list('info', flat=True)]
    return sum(1 for v in versions if not isinstance(v, int) or isinstance(v, bool) or v < KEX_CONTRACT)


def _measured_text(g):
    text = ', '.join(g['broken']) if g['state'] == 'broken' else g['why']
    return text[:1].upper() + text[1:] if text else ''


def overview(project_ids, now=None, rows=None, slugs=None):
    """The Overview's Post-quantum readiness row: the internet-facing TLS terminators of ``project_ids`` by state. ``counts`` adds up to
    ``total``; ``groups`` lists the hosts of each state (broken today first, then classical only), each with its port, what was measured and when.
    It reads what the TLS audit stored and files nothing: the planning finding stays out of every actionable count (``counts.PLANNING_CHECKS``).
    The return value is plain JSON (it is shared through the Overview's cache)."""
    from cveFeed.models import HygieneFinding
    from dashboard.models import Project
    project_ids = sorted(set(project_ids))
    rows = endpoints(project_ids, now=now) if rows is None else rows
    tls = [g for g in rows if g['service'] == 'tls' and g['internet']]
    found = Counter(g['state'] for g in tls)
    counts = {s: found.get(s, 0) for s in OVERVIEW_COUNTS}
    total = len(tls)
    measured = total - counts['not_measured']
    if slugs is None:
        slugs = dict(Project._base_manager.filter(id__in=project_ids).values_list('id', 'slug'))
    page_slug = slugs.get(project_ids[0], '') if len(project_ids) == 1 else '_all'
    page = f'/cve/{page_slug}/crypto/' if page_slug else ''
    planning = {(pid, host.lower()): pk for pk, pid, host in HygieneFinding.objects.filter(domain__project_id__in=project_ids, check_name=CHECK, status='open')
                .values_list('id', 'domain__project_id', 'host')}

    def item(g):
        slug = slugs.get(g['project_id'], '')
        if g['state'] == 'broken' and g['broken_findings']:
            href = f'/cve/{slug}/vulns/#hygiene-{g["broken_findings"][0]}'
        else:
            pk = next((planning[(g['project_id'], f'{n}:{g["port"]}'.lower())] for n in g['names'] if (g['project_id'], f'{n}:{g["port"]}'.lower()) in planning), None)
            href = f'/cve/{slug}/vulns/#hygiene-{pk}' if pk else ''
        return {'host': label(g), 'port': g['port'], 'service': 'TLS', 'measured': _measured_text(g),
                'measured_at': g['observed_at'].isoformat() if g['observed_at'] else None, 'href': href if slug else ''}
    groups = []
    for state in OVERVIEW_GROUPS:
        members = [g for g in tls if g['state'] == state]
        if not members:
            continue
        more = max(0, len(members) - OVERVIEW_ROWS)
        groups.append({'state': state, 'label': OVERVIEW_LABEL[state], 'help': OVERVIEW_HELP[state], 'n': len(members),
                       'rows': [item(g) for g in members[:OVERVIEW_ROWS]], 'more': more,
                       'more_href': f'{page}?state={state}' if more and page else ''})
    old = older_sentinels(project_ids, now=now) if counts['not_measured'] or not measured else 0
    update = ' Update your Sentinels to measure them.' if old else ''
    if not measured:
        empty = ('Nothing is measured yet, because the Sentinels that ran the TLS audit here are older than the key exchange probe, so update your '
                 'Sentinels.' if old else 'Not measured yet, because no TLS audit in the last 45 days has measured the key exchange of a host here.')
    else:
        empty = ''
    note = ''
    if measured and counts['not_measured'] and old:
        n = counts['not_measured']
        note = (f'{n} terminator{"s are" if n != 1 else " is"} not measured because {"they were" if n != 1 else "it was"} audited by a Sentinel older '
                f'than the key exchange probe.{update}')
    parts = [f'{counts[s]:,} {OVERVIEW_LABEL[s].lower()}' for s in OVERVIEW_COUNTS]
    sentence = (f'{total:,} internet-facing TLS terminator{"s" if total != 1 else ""}: ' + ', '.join(parts) + '.') if total else ''
    return {'total': total, 'measured': measured, 'counts': counts, 'order': list(OVERVIEW_COUNTS), 'labels': OVERVIEW_LABEL, 'help': OVERVIEW_HELP,
            'sentence': sentence, 'groups': groups, 'empty': empty, 'note': note, 'older_sentinels': old, 'why': WHY, 'docs_url': DOCS_URL,
            'page_href': page}


# ----------------------------------------------------------------------------- the finding

def finding_for(g, names=None):
    """The ``pqc_kex_classical`` finding of one classical, internet-facing terminator (``g`` a row of ``endpoints``) for the names of one target, or
    None when the row does not qualify."""
    from cveFeed.hygiene import Finding
    if g['kex_state'] != 'classical' or not g['internet']:
        return None
    names = sorted(names or g['names'])
    where = f'{names[0]}:{g["port"]}'
    shown = dict(g, names=names)
    service = 'TLS' if g['service'] == 'tls' else 'SSH'
    title = f'Key exchange is not post-quantum on {label(shown, g["names"])}: traffic recorded today can be decrypted later'
    lead = f'{service} on {label(shown, g["names"])}: {g["why"]}.'
    if len(g['names']) > 1:
        lead += f' The same {"TLS terminator" if g["service"] == "tls" else "server"} serves {len(g["names"])} names, so this is one fix.'
    detail = f'{lead} {WHY} Fix: {TLS_FIX if g["service"] == "tls" else SSH_FIX}'
    kx = g['crypto'].get('key_exchange') or {}
    evidence = {'source': 'Sentinel key exchange handshake' if g['service'] == 'tls' else 'sshamble',
                'service': g['service'], 'ip': g['ip'], 'port': g['port'], 'names': g['names'][:200], 'names_total': len(g['names']), 'group': g['group'],
                'why': g['why'], 'planning': True}
    if g['service'] == 'tls':
        evidence.update(offered=list(OFFERED), supported_hybrid_groups=[k for k in (g['crypto'].get('kems') or []) if is_hybrid(k)],
                        lines=kx.get('lines') or [])
    else:
        evidence['kex'] = g['crypto'].get('kex') or []
    return Finding(CHECK, SEVERITY, title[:300], detail, where, evidence)


def refresh_findings(project_id, rows=None):
    """File one ``pqc_kex_classical`` finding per classical, internet-facing terminator and target of ``project_id``, and resolve the ones that no
    longer qualify (the terminator now negotiates a hybrid group, or is gone). Returns ``{'open', 'resolved'}``. Never fatal to a caller."""
    from targetApp.models import Domain
    from cveFeed.hygiene import store_findings
    from cveFeed.models import HygieneFinding
    rows = endpoints([project_id]) if rows is None else rows
    per_domain = defaultdict(list)
    for g in rows:
        for domain_id, names in g['domain_ids'].items():
            f = finding_for(g, names)
            if f is not None:
                per_domain[domain_id].append(f)
    touched = set(per_domain) | set(HygieneFinding.objects.filter(domain__project_id=project_id, check_name=CHECK, status='open')
                                    .values_list('domain_id', flat=True).distinct())
    out = {'open': 0, 'resolved': 0}
    for domain in Domain.objects.filter(pk__in=touched, project_id=project_id):
        resolved = store_findings(domain, per_domain.get(domain.pk, []), owns=lambda check: check == CHECK)
        out['open'] += len(per_domain.get(domain.pk, []))
        out['resolved'] += len(resolved or [])
    return out


def refresh_quietly(project_id):
    """``refresh_findings`` for the end of a TLS audit or SSH inspection run: a failure is logged, never raised into the run that called it."""
    import logging
    try:
        return refresh_findings(project_id)
    except Exception:  # noqa: BLE001 - the audit's own results stand without the readiness finding
        logging.getLogger(__name__).exception('could not refresh the crypto readiness findings of project %s', project_id)
        return None


# ----------------------------------------------------------------------------- the weekly email

def digest_line(project_ids, link=''):
    """One quiet sentence for the weekly email when a service uses cryptography that is broken today, else ''. The classical-only key exchange is
    never mentioned there: it is a planning item, on the Crypto readiness page."""
    rows = [g for g in endpoints(project_ids) if g['state'] == 'broken']
    if not rows:
        return ''
    reasons = Counter(r for g in rows for r in g['broken'])
    top = ', '.join(r for r, _ in reasons.most_common(3))
    n = len(rows)
    return (f'Crypto readiness: {n} service{"s" if n != 1 else ""} use{"s" if n == 1 else ""} cryptography that is broken today ({top}).'
            + (f' {link}' if link else ''))


# ----------------------------------------------------------------------------- exports

CSV_FIELDS = ('project', 'service', 'state', 'key_exchange', 'group', 'why', 'address', 'port', 'names', 'internet_facing', 'broken', 'certificate_keys',
              'certificate_signatures', 'ssh_kex', 'observed_at')


def _row_out(g, slugs):
    c = g['crypto']
    return {'project': slugs.get(g['project_id'], ''), 'service': g['service'], 'state': g['state'], 'key_exchange': g['kex_state'], 'group': g['group'],
            'why': g['why'], 'address': g['ip'], 'port': g['port'], 'names': g['names'], 'internet_facing': g['internet'], 'broken': g['broken'],
            'certificate_keys': c.get('cert_keys') or [], 'certificate_signatures': c.get('cert_signatures') or [], 'ssh_kex': c.get('kex') or [],
            'host_key_algorithms': c.get('host_key_algorithms') or [], 'host_keys': c.get('host_keys') or [],
            'key_exchange_handshake': {k: v for k, v in (c.get('key_exchange') or {}).items() if k != 'lines'},
            'hybrid_groups_supported': [k for k in (c.get('kems') or []) if is_hybrid(k)], 'observed_at': g['observed_at'].isoformat() if g['observed_at'] else None}


def rows_out(rows, slugs):
    return [_row_out(g, slugs) for g in rows]


def to_csv(rows, slugs):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_FIELDS)
    for r in rows_out(rows, slugs):
        w.writerow([_csv_safe('; '.join(r[f]) if isinstance(r[f], list) else ('yes' if r[f] is True else 'no' if r[f] is False else r[f] if r[f] is not None else ''))
                    for f in CSV_FIELDS])
    return buf.getvalue()


def _csv_safe(value):
    text = str(value)
    return "'" + text if text[:1] in ('=', '+', '-', '@', '\t', '\r') else text  # a spreadsheet never runs a host's text as a formula


# CycloneDX 1.6 cryptographic asset properties (https://cyclonedx.org/docs/1.6/json/#components_items_cryptoProperties)
_ALGORITHMS = {
    'X25519MLKEM768': ('key-agree', 'X25519MLKEM768', 'kem', 3), 'SecP256r1MLKEM768': ('key-agree', 'SecP256r1MLKEM768', 'kem', 3),
    'SecP384r1MLKEM1024': ('key-agree', 'SecP384r1MLKEM1024', 'kem', 5), 'X25519': ('key-agree', 'X25519', 'key-agree', 0),
    'secp256r1': ('key-agree', 'ECDH P-256', 'key-agree', 0), 'prime256v1': ('key-agree', 'ECDH P-256', 'key-agree', 0),
    'secp384r1': ('key-agree', 'ECDH P-384', 'key-agree', 0), 'secp521r1': ('key-agree', 'ECDH P-521', 'key-agree', 0),
}


def _algorithm(name, primitive, quantum_level, functions, ref):
    return {'type': 'cryptographic-asset', 'bom-ref': ref, 'name': name,
            'cryptoProperties': {'assetType': 'algorithm', 'algorithmProperties': {'primitive': primitive, 'cryptoFunctions': functions,
                                                                                    'nistQuantumSecurityLevel': quantum_level}}}


def to_cbom(rows, slugs, label_text, now=None):
    """The algorithms observed per service as a CycloneDX 1.6 CBOM (JSON): one ``cryptographic-asset`` component per algorithm observed (key
    exchange groups, SSH key exchange methods, certificate key and signature algorithms, TLS protocols), and one service per endpoint whose
    ``dependsOn`` lists them. ``nistQuantumSecurityLevel`` is 0 for a quantum-vulnerable algorithm."""
    now = now or timezone.now()
    components, deps, services = {}, [], []

    def component(kind, name):
        ref = f'crypto/{kind}/{name}'
        if ref in components:
            return ref
        if kind == 'protocol':
            components[ref] = {'type': 'cryptographic-asset', 'bom-ref': ref, 'name': name,
                               'cryptoProperties': {'assetType': 'protocol', 'protocolProperties': {'type': 'tls' if name.upper().startswith(('TLS', 'SSL')) else 'ssh',
                                                                                                    'version': name}}}
        elif kind == 'group':
            primitive, display, prim, level = _ALGORITHMS.get(name, ('key-agree', name, 'kem' if is_hybrid(name) else 'key-agree', 3 if is_hybrid(name) else 0))
            components[ref] = _algorithm(display, prim, level, ['keygen', 'encapsulate', 'decapsulate'] if prim == 'kem' else ['keygen'], ref)
        elif kind == 'ssh-kex':
            pq = name in SSH_PQ_KEX
            components[ref] = _algorithm(name, 'kem' if pq else 'key-agree', 3 if pq else 0, ['keygen'], ref)
        elif kind == 'cert-key':
            components[ref] = _algorithm(name, 'pke' if name.upper().startswith('RSA') else 'signature', 0, ['sign', 'verify'], ref)
        else:  # signature
            components[ref] = _algorithm(name, 'signature', 0, ['sign', 'verify'], ref)
        return ref
    for g in rows:
        c = g['crypto']
        refs = []
        if g['service'] == 'tls':
            kx = c.get('key_exchange') or {}
            if kx.get('protocol'):
                refs.append(component('protocol', kx['protocol']))
            if g['group'] and g['group'] != 'RSA key transport':
                refs.append(component('group', g['group']))
            for k in c.get('kems') or []:
                refs.append(component('group', k))
            for k in c.get('cert_keys') or []:
                refs.append(component('cert-key', re.sub(r'\s*\(.*\)$', '', k)))
            for s in c.get('cert_signatures') or []:
                refs.append(component('signature', s))
        else:
            for k in c.get('kex') or []:
                if not k.startswith(('ext-info', 'kex-strict')):  # protocol extension markers, not key exchange methods
                    refs.append(component('ssh-kex', k))
            for a in c.get('host_key_algorithms') or []:
                refs.append(component('signature', a))
        ref = f'service/{g["service"]}/{g["ip"] or g["names"][0]}:{g["port"]}/{len(services)}'
        services.append({'bom-ref': ref, 'name': label(g), 'endpoints': [f'{g["service"]}://{n}:{g["port"]}' for n in g['names'][:200]],
                         'properties': [{'name': 'cvengine:state', 'value': g['state']}, {'name': 'cvengine:key_exchange', 'value': g['kex_state']},
                                        {'name': 'cvengine:project', 'value': slugs.get(g['project_id'], '')}]
                         + [{'name': 'cvengine:broken', 'value': b} for b in g['broken']]})
        deps.append({'ref': ref, 'dependsOn': sorted(set(refs))})
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'serialNumber': f'urn:uuid:{uuid.uuid4()}', 'version': 1,
            'metadata': {'timestamp': now.isoformat(), 'tools': {'components': [{'type': 'application', 'name': 'cvENGINE'}]},
                         'component': {'type': 'application', 'bom-ref': 'scope', 'name': label_text}},
            'components': sorted(components.values(), key=lambda c: c['bom-ref']), 'services': services, 'dependencies': deps}
