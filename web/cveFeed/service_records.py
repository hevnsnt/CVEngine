"""One service record per host, port and transport: what runs there, which version, who says so and when, or why it cannot be known.

Every stage that reads something from a port writes it where it always did: the port scan onto ``Port``, the version probes, the version
sources, Recog, the SSH inspection, the database probe and the web identity read as ``ProbeObservation`` rows, the web route check as the front
page's ``RouteAuth`` row, the technology templates as technology links. Nothing put those side by side: the inventory showed the port row alone,
so a version four other reads had stated was missing from it. This module is that one place. The record is worked out from the stored
rows when it is read, never stored itself, so no stage can forget to feed it and it cannot go stale.

``merge`` is pure. Its rules:

* the best evidence wins: a version the service stated before one inferred, then the newest read. Every other version read for the same product is
  a **conflict**, kept and shown with its source and date;
* the newest answer decides what is there: a version not read again for ``UNSAID_AFTER`` while newer answers name the same product without it is
  ``earlier``, not the version, and a server not read again for so long while newer answers name another one was replaced and is left out;
* a reading belongs to the port it was read from. One that names no port, or that was read by a name which several of its addresses answer on that
  port, is **unplaced**: it never leads a record and never gives its version, and ``reason`` says that it exists;
* a version is never guessed: a range stays a range, a release line stays a line, a protocol's number is no version;
* a third party's report (Shodan, runZero) is never evidence here (``cveFeed.source_versions``);
* what a proxy passes on is told apart from the proxy: the software in front and the software behind it are both listed (``components``).

Every record has one ``outcome`` (``OUTCOMES``) and, unless the version is known, a ``reason`` and the ``next_check`` that could change it.
``coverage`` counts the outcomes of a project over its distinct services (address, port, transport).
"""
import functools
import re
from datetime import timedelta

from django.utils import timezone

STALE_DAYS = 90   # a reading not seen again for this long is history (version_sources.STALE_DAYS)
UNSAID_AFTER = timedelta(days=14)  # two weekly rounds (web_identity.UNSAID_AFTER)

OUTCOMES = {
    'version': 'Version known',
    'range': 'Version range known',
    'hidden': 'Product known, version hidden by the service',
    'pending': 'Product known, version not read yet',
    'edge': 'Only a CDN or load balancer answers',
    'unidentified': 'Not identified yet',
}
_BEST = {name: rank for rank, name in enumerate(('version', 'range', 'hidden', 'pending', 'edge', 'unidentified'))}

# ----------------------------------------------------------------------------- products: one name per product, whoever read it

# (pattern of the names readers give it, key, name, vendor, CPE vendor:product, role). A role says what the product is on the port: ``edge`` answers for
# someone else's server, ``server`` is the software that listens, ``framework``, ``runtime`` and ``module`` run inside it. First match wins.
_KNOWN = tuple((re.compile(pattern, re.I), key, name, vendor, cpe, role) for pattern, key, name, vendor, cpe, role in (
    (r'^cloudflare\b', 'cloudflare', 'Cloudflare', 'Cloudflare', '', 'edge'),
    (r'^(?:amazon )?cloudfront\b', 'cloudfront', 'Amazon CloudFront', 'Amazon', '', 'edge'),
    (r'^akamai', 'akamai', 'Akamai', 'Akamai', '', 'edge'), (r'^fastly\b', 'fastly', 'Fastly', 'Fastly', '', 'edge'),
    (r'^(?:aws ?elb|aws elastic load balancing|awselb|amazon elb)\b', 'awselb', 'AWS Elastic Load Balancing', 'Amazon', '', 'edge'),
    (r'^azure front door\b', 'azurefrontdoor', 'Azure Front Door', 'Microsoft', '', 'edge'),
    (r'^(?:microsoft[- ])?azure[- ]application[- ]gateway\b', 'azureappgateway', 'Azure Application Gateway', 'Microsoft', '', 'edge'),
    (r'^(?:sucuri|imperva|incapsula)\b', '', '', '', '', 'edge'),
    (r'^google (?:front ?end|web server)\b|^gws\b', 'gfe', 'Google Front End', 'Google', '', 'edge'),
    (r'^(?:google cloud storage|uploadserver)\b', 'gcs', 'Google Cloud Storage', 'Google', '', 'edge'),
    (r'^(?:salesforce|sfdcedge)\b', 'salesforce', 'Salesforce', 'Salesforce', '', 'edge'),
    (r'^istio[- ]?(?:envoy|proxy)\b|^envoy\b', 'envoy', 'Envoy', 'Envoy', 'envoyproxy:envoy', 'edge'),
    (r'^(?:netlify|vercel|github pages|heroku|wix)\b', '', '', '', '', 'edge'),
    (r'^haproxy\b', 'haproxy', 'HAProxy', 'HAProxy', 'haproxy:haproxy', 'edge'),
    (r'^(?:f5 )?big-?ip\b', 'bigip', 'F5 BIG-IP', 'F5', 'f5:big-ip', 'edge'),
    (r'^varnish\b', 'varnish', 'Varnish', 'Varnish Software', 'varnish-software:varnish_cache', 'edge'),
    (r'^openresty\b', 'openresty', 'OpenResty', 'OpenResty', 'openresty:openresty', 'server'),
    (r'^nginx(?: web server| httpd| http server| reverse proxy)?$', 'nginx', 'nginx', 'F5', 'f5:nginx', 'server'),
    (r'^apache (?:tomcat|coyote)|^(?:apache-)?coyote\b|^tomcat\b', 'tomcat', 'Apache Tomcat', 'Apache Software Foundation', 'apache:tomcat', 'server'),
    (r'^(?:apache(?: http(?:d| server))?|httpd|http server)$', 'apachehttpd', 'Apache HTTP Server', 'Apache Software Foundation', 'apache:http_server',
     'server'),
    (r'^(?:microsoft[ -])?iis\b|^(?:microsoft )?internet information s', 'iis', 'Microsoft IIS', 'Microsoft', 'microsoft:internet_information_services',
     'server'),
    (r'^microsoft[ -]http\.?(?:api|sys)', 'httpsys', 'Microsoft HTTP.sys', 'Microsoft', '', 'server'),
    (r'^(?:microsoft )?(?:ms )?exchange\b.{0,24}\b(?:smtpd|imapd|pop3d|pop3|imap)\b', 'exchangemail', 'Microsoft Exchange', 'Microsoft',
     'microsoft:exchange_server', 'server'),
    (r'^microsoft exchange\b', 'exchange', 'Microsoft Exchange Server', 'Microsoft', 'microsoft:exchange_server', 'app'),
    (r'^openssh\b', 'openssh', 'OpenSSH', 'OpenBSD', 'openbsd:openssh', 'server'), (r'^caddy\b', 'caddy', 'Caddy', 'Caddy', 'caddyserver:caddy', 'server'),
    (r'^(?:eclipse )?jetty\b', 'jetty', 'Jetty', 'Eclipse Foundation', 'eclipse:jetty', 'server'),
    (r'^lighttpd\b', 'lighttpd', 'lighttpd', 'lighttpd', 'lighttpd:lighttpd', 'server'),
    (r'^litespeed\b', 'litespeed', 'LiteSpeed', 'LiteSpeed Technologies', 'litespeedtech:litespeed_web_server', 'server'),
    (r'^(?:traefik|kong gateway)\b', '', '', '', '', 'server'),
    (r'^(?:exim)\b', 'exim', 'Exim', 'Exim', 'exim:exim', 'server'), (r'^postfix\b', 'postfix', 'Postfix', 'Postfix', 'postfix:postfix', 'server'),
    (r'^dovecot\b', 'dovecot', 'Dovecot', 'Dovecot', 'dovecot:dovecot', 'server'), (r'^proftpd\b', 'proftpd', 'ProFTPD', 'ProFTPD', 'proftpd:proftpd', 'server'),
    (r'^pure-?ftpd\b', 'pureftpd', 'Pure-FTPd', 'Pure-FTPd', 'pureftpd:pure-ftpd', 'server'), (r'^vsftpd\b', 'vsftpd', 'vsftpd', 'vsftpd', 'vsftpd_project:vsftpd', 'server'),
    (r'^mariadb\b', 'mariadb', 'MariaDB', 'MariaDB', 'mariadb:mariadb', 'server'), (r'^mysql\b', 'mysql', 'MySQL', 'Oracle', 'oracle:mysql', 'server'),
    (r'^postgresql\b', 'postgresql', 'PostgreSQL', 'PostgreSQL', 'postgresql:postgresql', 'server'),
    (r'^redis\b', 'redis', 'Redis', 'Redis', 'redis:redis', 'server'), (r'^mongodb\b', 'mongodb', 'MongoDB', 'MongoDB', 'mongodb:mongodb', 'server'),
    (r'^(?:php|python|perl|ruby|node\.?js|\.net framework(?: clr)?|asp\.net(?: mvc)?|java runtime|go|erlang/otp)$', '', '', '', '', 'runtime'),
    (r'^(?:openssl|mod_[a-z0-9_]+|modsecurity|phusion passenger|proxy_html)$', '', '', '', '', 'module'),
    (r'^(?:next\.js|express|nuxt\.js|laravel|django|spring boot|werkzeug|gunicorn|kestrel)$', '', '', '', '', 'framework'),
    (r'^(?:cisco adaptive security appliance(?: software)?|cisco asa)\b', 'ciscoasa', 'Cisco Adaptive Security Appliance Software', 'Cisco',
     'cisco:adaptive_security_appliance_software', 'app'),
    (r'^vmware esxi?\b', 'esxi', 'VMware ESXi', 'VMware', '', 'server'),  # nmap's "VMware ESXi SOAP API" and vmware-version's "VMware ESXi" are one
    (r'^vmware (?:vcenter|virtualcenter)\b', 'vcenter', 'VMware vCenter Server', 'VMware', 'vmware:vcenter_server', 'server'),
    # products a host-wide technology may name: only these are ever taken from a reading that names no port
    (r'^(?:wordpress|drupal|joomla!?|magento|grafana|kibana|jenkins|gitlab|gitea|forgejo|jira|confluence|bitbucket|sonarqube|nexus repository manager'
     r'|artifactory|vault|consul|keycloak|(?:citrix )?netscaler(?: adc)?|fortinet fortigate|fortios|pan-os|connect secure|pulse connect secure)$',
     '', '', '', '', 'app'),
))
_SERVICE_WORDS = re.compile(r'\s+(?:smtpd|imapd|pop3d|ftpd|sshd|telnetd|httpd|named|smbd|nmbd|winbindd|slapd|snmpd|ntpd|mysqld|mongod|dnsd|rpcbind|http proxy|http accelerator'
                            r'|web server|admin httpd|db|server|key-value store|rest api)$', re.I)
_ROLE_ORDER = {'server': 0, 'app': 1, 'service': 1, 'framework': 2, 'edge': 3, 'runtime': 4, 'module': 5}


@functools.lru_cache(maxsize=4096)
def identify(name):
    """``(key, name, vendor, 'vendor:product' of its CPE, role)`` of a product name as any reader spells it."""
    from cveFeed.correlation import _norm
    text = re.sub(r'\s+', ' ', str(name or '')).strip()
    for pattern, key, label, vendor, cpe, role in _KNOWN:
        if pattern.search(text):
            return key or _norm(text), label if key else text, vendor, cpe, role
    plain = _SERVICE_WORDS.sub('', text)
    return _norm(plain) or plain.lower(), text, '', '', 'service'


def _stated(product, version):
    """``(version, whether it is only a range)``: a protocol's number is no version, and nmap's "9.6.0 or later" is a range kept in its own words."""
    from cveFeed.correlation import OPEN_VERSION_RE, stated_version
    version = str(version or '').strip()
    if not version[:1].isdigit():
        return '', False
    if OPEN_VERSION_RE.search(version):
        return version, True
    from cveFeed import version_spans
    line = version_spans.line_of(product, version)
    if line is not None:
        return line.text, True  # "2.4" of Apache is every 2.4 release
    return stated_version(product, version), False


def _versionless(role, key):
    """Whether what a reader calls this product's version is its own service's number (awselb/2.0, a gateway's v2), never a release of software."""
    return role == 'edge' and key not in ('haproxy', 'bigip', 'varnish', 'envoy')


def _cpe_of(prefix, version, stated):
    """The record's CPE: the one a source stated for this product, else the product's own with the version read."""
    if stated:
        return stated
    if not prefix:
        return ''
    clean = re.sub(r'[^A-Za-z0-9._-]', '', version or '')
    return f'cpe:2.3:a:{prefix}:{clean or "*"}:*:*:*:*:*:*:*'


# ----------------------------------------------------------------------------- facts

def fact(product, version='', source='', read_at=None, confidence=0.5, said='', cpe='', where='', line_only=False, reading_range=None, port_bound=True,
         since=None):
    """One thing one source read about a port. ``port_bound`` False: a reading that does not say which port it came from (``_unplaced``). ``since``: when the
    source first read it."""
    key, name, vendor, prefix, role = identify(product)
    version, is_range = ('', False) if _versionless(role, key) else _stated(product, version)
    line_only = line_only or is_range
    return {'key': key, 'product': name, 'vendor': vendor, 'cpe_prefix': prefix, 'role': role, 'version': version, 'source': source,
            'read_at': read_at, 'confidence': round(float(confidence), 2), 'said': str(said or '')[:300], 'cpe': str(cpe or '')[:255], 'where': where,
            'line_only': bool(line_only), 'range': reading_range, 'port_bound': bool(port_bound), 'since': since}


def _unplaced(f):
    """``f`` as a reading of no known port: it names a product, and its version is only told in words (``merge``'s reason)."""
    return {**f, 'version': '', 'cpe': '', 'range': None, 'port_bound': False, 'elsewhere': f['version']}


SOURCE_LABELS = {'nmap': 'port scan', 'nmap-probe': 'full port version scan', 'nmap_verify': 'port version scan', 'sentinel': 'port scan'}
PROBE_LABELS = {
    'vsrc:web-identity': 'web identity read', 'headers-root': 'front page headers', 'error-page': 'server error page', 'nmap-version-all': 'full port version scan',
    'vsrc:nmap': 'port scan output', 'vsrc:webserver': 'stored Server header', 'vsrc:recog': 'banner fingerprint (Recog)', 'vsrc:ssh': 'SSH inspection',
    'vsrc:testssl': 'TLS audit', 'vsrc:db-probe': 'database greeting', 'vsrc:panel': 'panel template', 'vsrc:nuclei': 'network detection template',
    'vsrc:favicon': 'favicon hash', 'vsrc:openvas': 'OpenVAS', 'vsrc:wpscan': 'WordPress scan', 'vsrc:passive': 'stored headers',
    'vsrc:snmp': 'SNMP agent', 'wordpress-detect': 'WordPress probe'}


def _probe_label(probe):
    if probe in PROBE_LABELS:
        return PROBE_LABELS[probe]
    from cveFeed import version_catalogue
    source = version_catalogue.BY_ID.get(probe[5:]) if probe.startswith('vsrc:') else None
    return source.label if source else probe.replace('-', ' ')


def _port_facts(port):
    """What the port row states: the port scan's product and version (or one a detection template filled in) and its CPEs."""
    from cveFeed.correlation import split_port_product
    if not (port.product or '').strip():
        return []
    extra = port.extra if isinstance(port.extra, dict) else {}
    product, version, _rest = split_port_product(port.product, port.version)
    version = version or (port.version or '').strip()  # a range (``_stated``) is no version to correlation, and is kept here as the range it is
    probed = extra.get('method') != 'table'
    source = 'network detection template' if isinstance(extra.get('nuclei_detect'), dict) else SOURCE_LABELS.get(port.source or 'nmap', 'port scan')
    omitted = extra.get('version_omitted') if isinstance(extra.get('version_omitted'), dict) else None
    from django.utils.dateparse import parse_datetime
    from cveFeed.source_versions import text_date
    # when the product line was read, never when the port was last seen open: a scan that names nothing leaves the last line in place
    read_at = (parse_datetime(str(omitted.get('read_at') or '')) if omitted and version else None) or text_date(port)
    out = fact(product, version if probed else '', source, read_at, 0.9 if probed else 0.4,
               ' '.join(x for x in (port.product, port.version, f'({port.service_extra})' if port.service_extra else '') if x), port.cpe if port.version else '',
               where='banner')
    if omitted and version:
        out['omitted_at'] = str(omitted.get('at') or '')
    return [out]


def _is_library(name):
    from cveFeed import js_libraries
    return js_libraries.is_library(name)


def _row_facts(row):
    """The facts of one ``ProbeObservation`` row, or []. A third party's report, a component the vendor bundles, a JavaScript library and an operating
    system hint are not what listens on the port."""
    ev = row.evidence if isinstance(row.evidence, dict) else {}
    if row.kind == 'edge':
        return [fact(row.product, '', _probe_label(row.probe), row.observed_at, 0.8, 'the edge answered', where=row.url)] if row.product else []
    if row.kind == 'wordpress':
        if row.outcome != 'found' or row.probe not in ('wordpress-detect', 'wpscan'):
            return []
        return [fact('WordPress', row.version, _probe_label(row.probe), row.observed_at, 0.9, row.source, where=row.url)]
    if row.kind not in ('version', 'runtime', 'hint') or row.outcome not in ('found', 'hidden', 'range'):
        return []
    if ev.get('bundled') or ev.get('library') or ev.get('release_only') or ev.get('reported') or _is_library(row.product):
        return []
    if row.kind == 'hint' and row.probe != 'vsrc:web-identity' and not isinstance(ev.get('range'), dict):
        return []
    out = fact(row.product, row.version, _probe_label(row.probe), row.observed_at, max(row.confidence, 0.5) if row.kind == 'hint' else row.confidence or 0.7,
               ev.get('said') or '', ev.get('cpe') or '', where=row.url, line_only=ev.get('line_only'),
               reading_range=ev['range'] if isinstance(ev.get('range'), dict) else None, since=row.first_seen)
    if ev.get('replaced') and not row.version:
        return []  # what another product took the place of is not on the port (``web_identity.retire_older``)
    earlier = ev.get('earlier')
    if isinstance(earlier, dict) and earlier.get('version') and not row.version:
        out['earlier'] = {'version': str(earlier['version']), 'read_at': str(earlier.get('read_at') or ''), 'omitted_at': str(earlier.get('omitted_at') or '')}
    also = ev.get('also') if row.version and isinstance(ev.get('also'), list) else []  # another version of it the same port stated: PHP in two headers
    return [out, *(fact(row.product, str(v), _probe_label(row.probe), row.observed_at, max(out['confidence'] - 0.05, 0.5), ev.get('said') or '', where=row.url)
                   for v in also)]


def _route_facts(route):
    """What the web route check's front page answer of one port states: its headers, and a load balancer's cookie name."""
    from cvengine_scanner import versions
    ev = route.evidence if isinstance(route.evidence, dict) else {}
    headers = dict(ev.get('headers') or {}) if isinstance(ev.get('headers'), dict) else {}
    headers.setdefault('server', ev.get('server') or '')
    headers.setdefault('x-powered-by', ev.get('powered_by') or '')
    headers = {k: v for k, v in headers.items() if v}
    out = []
    for item in versions.parse_headers(headers):
        name, _, version = item['name'].partition(':')
        header = item['source'].partition(':')[2]
        out.append(fact(name, version, 'web route check', route.checked_at, 0.9, f'{header}: {headers.get(header, "")}', where='/'))
    for provider in versions.edges_from_headers(headers):
        out.append(fact(provider, '', 'web route check', route.checked_at, 0.8, 'response headers of the edge', where='/'))
    if any(str(c).lower().startswith('bigipserver') for c in ev.get('cookies') or []):
        out.append(fact('F5 BIG-IP', '', 'web route check', route.checked_at, 0.8, 'load balancing cookie BIGipServer', where='/'))
    return out


def _technology_facts(links):
    """Host-wide technologies that name what listens or runs there (``_KNOWN``), read by a template or by discovery, which record no port. A technology a
    probe, a version source or the route check linked is left out: its own row says which port it was read on."""
    from cveFeed import tech_links
    from cveFeed.correlation import read_technology
    out = []
    for link in links:
        if link.get('source') in (tech_links.PROBE, tech_links.VERSION_SOURCE, tech_links.ROUTE, tech_links.WPSCAN, tech_links.WAF):
            continue
        name, version = read_technology(link['name'])
        key, _label, _vendor, _cpe, role = identify(name)
        if role == 'service' or _is_library(name):
            continue
        out.append(fact(name, version, 'technology detection', link.get('observed_at'), 0.6, link['name'], link.get('cpe') if version else '', port_bound=False))
    return out


# ----------------------------------------------------------------------------- the merge (pure)

def _compatible(a, b):
    """Whether two versions are one release told in more or less detail: 1.24 and 1.24.0, 8.9p1 and 8.9p1-3ubuntu0.6."""
    a, b = sorted((a.lower(), b.lower()), key=len)
    return a == b or (b.startswith(a) and not b[len(a)].isdigit())


def _when(value):
    return value.timestamp() if hasattr(value, 'timestamp') else 0.0


def _strength(f):
    """How a fact ranks among those of its product: stated by the port itself, then stated and dated last."""
    tier = 0 if f['confidence'] >= 0.8 else 1 if f['confidence'] >= 0.5 else 2
    return (not f['port_bound'], tier, -_when(f['read_at']), -f['confidence'])


def _product(facts):
    """One product's facts merged: its version, what else was read for it, and where."""
    facts = sorted(facts, key=_strength)
    exact = [f for f in facts if f['version'] and not f['line_only']]
    # a newer answer that names the product and states no version takes back what nothing repeated for two weekly rounds
    unsaid = max((_when(f['read_at']) for f in facts if not f['version'] and not f['range'] and f['port_bound'] and f['confidence'] >= 0.8), default=0.0)
    old = [f for f in exact if f['read_at'] and _when(f['read_at']) < unsaid - UNSAID_AFTER.total_seconds()]
    exact = [f for f in exact if f not in old]
    facts = [f for f in facts if f not in old] + old
    best = exact[0] if exact else None
    version, conflicts = '', []
    if best:
        same = [f for f in exact if _compatible(f['version'], best['version'])]
        version = max((f['version'] for f in same if _strength(f)[:2] == _strength(best)[:2]), key=len)
        seen = set()
        for f in exact:
            if f not in same and f['version'] not in seen:
                seen.add(f['version'])
                conflicts.append(f)
    line = next((f for f in facts if f['version'] and f['line_only']), None)
    ranged = next((f for f in facts if f['range']), None)
    lead = best or ranged or line or facts[0]
    earlier = next((f['earlier'] for f in facts if f.get('earlier')), None)
    if old and not earlier:
        earlier = {'version': old[0]['version'], 'read_at': _iso(old[0]['read_at']),
                   'omitted_at': _iso(max((f['read_at'] for f in facts if f['read_at'] and not f['version']), key=_when))}
    return {'key': lead['key'], 'product': lead['product'], 'vendor': lead['vendor'], 'role': lead['role'], 'version': version, 'line': line['version'] if line else '',
            'range': ranged['range'] if ranged and not version else None, 'conflicts': conflicts, 'lead': lead, 'facts': facts,
            'earlier': None if version else earlier, 'port_bound': any(f['port_bound'] for f in facts),
            'seen': max((_when(f['read_at']) for f in facts if f['port_bound']), default=0.0),
            'unplaced': next((f for f in facts if f.get('elsewhere')), None),
            'cpe': _cpe_of(lead['cpe_prefix'], version, next((f['cpe'] for f in facts if f['cpe'] and version and _compatible(f['version'] or version, version)), ''))}


def _order(p):
    known = bool(p['version'] or p['range'] or p['line'])
    listens = p['role'] in ('server', 'app', 'service')
    # of two servers with a version, the one the port's own Server header names listens there: nginx 1.25.3 in front of the Apache whose error page comes through
    fronts = any(f['said'].lower().startswith('server: ') for f in p['facts'])
    return (not p['port_bound'], not listens, not (known and listens), _ROLE_ORDER.get(p['role'], 9), not fronts, _strength(p['lead']))


def _iso(value):
    return value.isoformat() if hasattr(value, 'isoformat') else (value or None)


def _public(f):
    return {'product': f['product'], 'version': f['version'], 'source': f['source'], 'where': f['where'], 'read_at': _iso(f['read_at']),
            'confidence': f['confidence'], 'said': f['said']}


def merge(facts, asked=None, fronted='', distribution=None, raw=''):
    """The service record of one port from its ``facts`` (``fact``). ``asked``: what was tried (``_asked``); ``fronted``: the provider that answers for the host
    when its DNS says so; ``distribution``: what the banner says of the operating system and package. Pure."""
    asked = asked or {}
    products = {}
    for f in facts:
        products.setdefault(f['key'], []).append(f)
    merged = sorted((_product(group) for group in products.values()), key=_order)
    # a server or an application nothing read again for two weekly rounds, while newer answers name another product on the port, was replaced: history, not
    # what is there now. What ran inside a server that is gone, its PHP or its modules, went with it
    newest, old = max((p['seen'] for p in merged if p['role'] in ('server', 'edge', 'app')), default=0.0), UNSAID_AFTER.total_seconds()
    replaced = [p for p in merged if p['role'] in ('server', 'app', 'service') and p['port_bound'] and 0 < p['seen'] < newest - old]
    if any(p['role'] == 'server' for p in replaced):
        replaced += [p for p in merged if p['role'] in ('runtime', 'module', 'framework') and p['port_bound'] and 0 < p['seen'] < newest - old]
    merged = [p for p in merged if p not in replaced]
    # HTTP.sys is the API under IIS, and an error page's shape is shared by the servers built from Apache: the more specific name speaks
    if len(merged) > 1 and merged[0]['key'] == 'httpsys' and merged[1]['role'] == 'server':
        merged.append(merged.pop(0))
    main = merged[0] if merged and merged[0]['port_bound'] else None  # a reading of no known port never leads
    record = {'outcome': 'unidentified', 'product': '', 'version': '', 'range': None, 'range_text': '', 'line': '', 'vendor': '', 'cpe': '', 'edge': '', 'os': (distribution or {}).get('os', ''),
              'package': (distribution or {}).get('package', ''), 'confidence': 0.0, 'read_at': None, 'read_by': '', 'components': [], 'conflicts': [], 'evidence': [],
              'earlier': None, 'raw': raw}
    edges = [p for p in merged if p['role'] == 'edge']
    record['edge'] = edges[0]['product'] if edges else fronted
    others = merged[1:] if main else merged
    record['components'] = [{'product': p['product'], 'version': p['version'], 'role': p['role'], 'source': p['lead']['source'],
                             'read_at': _iso(p['lead']['read_at']),
                             # one version, stated by the service on this very port, and no other reading beside it
                             'certain': bool(p['version'] and p['port_bound'] and not p['conflicts'] and p['lead']['confidence'] >= 0.8)} for p in others[:11]]
    record['evidence'] = [_public(f) for p in (*merged, *replaced) for f in p['facts']][:20]
    if main:
        lead = main['lead']
        record.update(product=main['product'], version=main['version'], range=main['range'], line='' if main['version'] else main['line'], vendor=main['vendor'],
                      cpe=main['cpe'], confidence=lead['confidence'], read_at=_iso(lead['read_at']), read_by=lead['source'], earlier=main['earlier'],
                      conflicts=[_public(f) for f in main['conflicts']])
        if lead.get('omitted_at'):
            record['omitted_at'] = lead['omitted_at']
        if main['version']:
            record['outcome'] = 'version'
        elif main['range'] or main['line']:
            record['outcome'] = 'range'
            record['range_text'] = _range_words(main['range']) or main['line']
        elif main['role'] == 'edge' and (fronted or _versionless(main['role'], main['key'])):
            record['outcome'] = 'edge'  # someone else's; a BIG-IP or HAProxy on the host's own address is its owner's to patch, like any server
        else:
            record['outcome'] = 'hidden' if (asked.get('complete') and not asked.get('own_read')) or main['key'] == 'httpsys' else 'pending'
    elif fronted:
        record['outcome'] = 'edge'
    record['label'] = OUTCOMES[record['outcome']]
    record['reason'], record['next_check'] = _why(record, asked)
    elsewhere = next((p['unplaced'] for p in ([main] if main else []) + others if p['unplaced']), None)
    if elsewhere and not record['version'] and record['outcome'] != 'range':
        where = 'the name has several addresses with this port, and the answer does not say which one gave it' if asked.get('addresses', 1) > 1 \
            else 'the reading does not say which port it came from'
        record['reason'] = f'{record["reason"]} {elsewhere["product"]} {elsewhere["elsewhere"]} was read ({elsewhere["source"]}), but {where}.'.strip()
    return record


def _range_words(rng):
    """A range in words: the releases or spans its build table names (``edge_builds``), or ''."""
    from cveFeed.triage import range_text
    rng = rng if isinstance(rng, dict) else {}
    named = [str(c) for c in rng.get('candidates') or []] or [range_text(r) for r in rng.get('ranges') or []]
    return ', '.join(n for n in named if n)[:300]


def _why(record, asked):
    """``(reason, next check or None)``: why the version is not known, and what would tell."""
    outcome, product = record['outcome'], record['product']
    again = {'id': 'version-sources', 'text': 'The next weekly read asks again.'}
    if outcome == 'version':
        if record.get('omitted_at'):
            return f'The newest answer left the version out; {record["version"]} is what it stated before.', again
        return '', None
    if outcome == 'range':
        return 'The service states no version. What it serves is known to come from these releases only.', None
    if outcome == 'edge':
        return (f'{record["edge"] or product} answers here for the server behind it, whose software cannot be read from outside.',
                {'id': 'inventory-reporter', 'text': 'Install the host inventory reporter on the server behind it, or name the origin address as a target.'})
    if outcome == 'hidden':
        if record['earlier']:
            return f'{product} states no version now. It stated {record["earlier"]["version"]} on {record["earlier"]["read_at"][:10]}.', again
        why = 'HTTP.sys states the version of its API (2.0), the same on every Windows release.' if product == 'Microsoft HTTP.sys' else \
            f'{product} answered every read of this port and states no version.'
        return why, {'id': 'inventory-reporter', 'text': 'Only the host itself can tell: install the host inventory reporter.'}
    if asked.get('unplaced'):
        return ('The scanner that read this port follows a redirect and does not say which port answered in the end, so no version is taken from it.',
                {'id': 'web-identity', 'text': 'Update the Sentinel, or wait for the web route check: it sees whether the port answers for itself.'})
    if asked.get('own_read'):
        return f'The product was seen, and the read that states its version ({asked["own_read"]}) was not made yet.', again
    if asked.get('web') and not asked.get('web_answered'):
        if not asked.get('web_asked'):
            text = 'Ask the port who it is by the host\'s own name: front page and error page.'
            return ('The product was seen, and no version read of this port was made yet.' if product else 'The port has not been asked by the host\'s own name yet.',
                    {'id': 'web-identity', 'text': text})
        return ('A scanner got no HTTP answer from this port by the host\'s name.',
                {'id': 'nmap-version-all', 'text': 'A full version scan of the port (nmap, every probe).'} if not asked.get('full_scan') else again)
    if asked.get('wrapped'):
        return 'The port accepts a connection and closes it without a word: an access list or a proxy decides who may talk to it.', again
    if not asked.get('full_scan'):
        return ('The product was seen, and its version was not read yet.' if product else 'The port answered nothing that names its software.',
                {'id': 'nmap-version-all', 'text': 'A full version scan of the port (nmap, every probe).'})
    return 'Every read of this port was made and nothing in the answers names its software.', again


# ----------------------------------------------------------------------------- from stored rows

def services_of(ip):
    """The open ports of a stored address that are services, by the one rule there is (``cveFeed.port_flood.sort_ports``): on an address that accepts a
    connection on every port the ports a service probe asked and that said nothing are left out, and a port nobody asked yet is listed until it is."""
    from startScan.models import open_services
    return open_services(ip)


_COOKIE = re.compile(r'(?i)(set-cookie\s*:(?:\\x20|[ \t])*)([^=;\s\\]{0,200}=)?(?:[^;\n\\]|\\(?![rn]))*')  # also as nmap's fingerprint escapes it
_INTERNAL = re.compile(r'(?<![\d.])(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2}|'
                       r'127(?:\.\d{1,3}){3})(?![\d.])')


def without_cookies(text):
    """``text`` a port sent without the values of the cookies it set: one may open someone's session. The name and what the header says of it stay."""
    return _COOKIE.sub(lambda m: f'{m.group(1)}{m.group(2) or ""}[hidden]', str(text or ''))


def masked(text):
    """``without_cookies``, and without the internal addresses a header gives away."""
    return _INTERNAL.sub('[internal address]', without_cookies(text))


def _raw(port, answer, route):
    """``_raw_text``, ``masked``."""
    return masked(_raw_text(port, answer, route))


def _raw_text(port, answer, route):
    """What the port itself said, as text: the web identity read's answer, else the banner, else a decoded service fingerprint, else the stored headers."""
    ev = answer.evidence if answer is not None and isinstance(answer.evidence, dict) else {}
    if ev.get('raw') and answer.outcome == 'found':
        return str(ev['raw'])[:1500]
    extra = port.extra if isinstance(port.extra, dict) else {}
    if port.banner and not port.banner.startswith('SF-Port'):
        return port.banner[:1500]
    if extra.get('servicefp'):
        return str(extra['servicefp'])[:1500]
    scripts = extra.get('scripts') if isinstance(extra.get('scripts'), dict) else {}
    if scripts.get('http-headers'):
        return str(scripts['http-headers']).strip()[:1500]
    headers = (route.evidence or {}).get('headers') if route is not None and isinstance(route.evidence, dict) else None
    if isinstance(headers, dict) and headers:
        return '\n'.join([f'HTTP {route.http_status}'] * bool(route.http_status) + [f'{k}: {v}' for k, v in headers.items()])[:1500]
    return ''


def _distribution(port, facts):
    """``{'os', 'package'}`` the port's own answers state: the distribution and the exact package build, kept whole (2.4.41-4ubuntu3.14)."""
    from cveFeed.distro import NAMES, os_of
    if port.distro:
        family, name = os_of(f'{port.version} {port.service_extra}')  # a rebuild's own name: "rhel" is the family it is judged by
        return {'os': ' '.join(x for x in (name if family == port.distro else NAMES.get(port.distro, port.distro), port.distro_release) if x),
                'package': port.package_release or ''}
    for f in facts:
        comment = re.search(r'\(([^()]{2,60})\)', f['said'])
        name = os_of(comment.group(1))[1] if comment and f['port_bound'] else ''
        if name:
            return {'os': name, 'package': ''}
    extra = port.extra if isinstance(port.extra, dict) else {}
    return {'os': str(extra.get('ostype') or ''), 'package': ''}


_WEB_FULL_READS = ('error-page', 'headers-root')
# services that speak first, or answer a client they refuse with their own words: the stored greeting is all a plain connection tells
_GREETS = re.compile(r'^(?:ssl/)?(?:smtps?|submission|pop3s?|imaps?|ftps?|ssh|telnet|vnc|rsync|mysql)$')


def _asked(port, web, rows, answer):
    """What was tried on the port: ``web`` (it is a web port), ``web_asked`` and ``web_answered`` (by the host's name), ``full_scan`` (nmap with every probe),
    ``wrapped`` (it closes every connection) and ``complete`` (nothing a scanner may send is left for the version)."""
    extra = port.extra if isinstance(port.extra, dict) else {}
    scripts = extra.get('scripts') if isinstance(extra.get('scripts'), dict) else {}
    full = port.source == 'nmap-probe' or any(r.probe == 'nmap-version-all' for r in rows)
    answered = (answer is not None and answer.outcome == 'found') or any(r.probe in _WEB_FULL_READS for r in rows)
    out = {'web': web, 'web_asked': answer is not None or answered, 'web_answered': answered, 'full_scan': full,
           'wrapped': (port.service_name or '').lower() == 'tcpwrapped',
           'unplaced': answer is not None and isinstance(answer.evidence, dict) and bool(answer.evidence.get('unplaced'))}
    if web:  # a port that answers no one by the host's name but gave its page to the port scan was read there
        out['complete'] = answered or (answer is not None and extra.get('method') == 'probed' and bool(
            scripts.get('http-title') or scripts.get('http-server-header') or port.banner.startswith('SF-Port')))
    else:
        greeted = bool(port.banner) and not port.banner.startswith('SF-Port') and bool(_GREETS.match((port.service_name or '').lower()))
        out['complete'] = full or extra.get('method') == 'probed' or greeted
    return out


@functools.lru_cache(maxsize=1024)
def _own_read(product, number, web):
    """The label of the version source entry that asks ``product`` for its version (``version_catalogue``) on a port ``number``, or '': an entry asks web pages,
    so for a port that serves none (``web``) only one that names the port itself."""
    from cveFeed import version_catalogue
    for source in version_catalogue.SOURCES:
        lead = None if source.discovered or not source.leads else source.lead_re()
        if lead is not None and (web or number in source.ports) and lead.search(product):
            return source.label
    return ''


def _own_text_facts(port):
    """What the text the port scan stored on this very port says (``source_versions.port_readings``): for a name with several addresses, whose stored rows
    are kept by port number and do not say which address they came from."""
    from cveFeed import source_versions, version_sources
    out = []
    for r in source_versions.port_readings(port):
        if r['kind'] == 'java' or r.get('bundled') or r.get('release_only') or _is_library(r['label']):
            continue
        out.append(fact(r['label'], r['version'], PROBE_LABELS['vsrc:nmap'], r.get('read_at') or port.last_seen,
                        version_sources.CONFIDENCE_SCORE.get(r['confidence'], 0.3), r['evidence'], r.get('cpe') or '', where=r['url'], line_only=r['line_only'],
                        reading_range=r['range'] if isinstance(r.get('range'), dict) else None))
    return out


def for_host(sub, ips, rows=(), routes=(), links=(), fronted='', now=None, read_at=None):
    """``{(address, port number, protocol): record}`` of one host. ``ips``: its stored addresses (``ports`` prefetched), ``rows`` its ``ProbeObservation`` rows,
    ``routes`` its front page ``RouteAuth`` rows, ``links`` ``[{'name', 'cpe', 'source', 'observed_at'}]`` of its technologies, ``fronted`` the provider its DNS
    names, ``read_at`` when its version source entries were last asked."""
    from cveFeed import route_auth, web_identity
    from cveFeed.probes import _port_of_base
    from startScan.models import TCP_PROTOCOLS
    cutoff = (now or timezone.now()) - timedelta(days=STALE_DAYS)
    here = {ip.address for ip in ips if ip.address}  # a fact read on an address the name no longer points to is another server's
    rows = [r for r in rows if r.observed_at and r.observed_at >= cutoff and (not r.address or not here or r.address in here)]
    web = [_port_of_base(b) for b in route_auth.web_bases(sub, limit=None)]
    first = web[0] if web else 0
    answers = {r.port: r for r in rows if r.probe == web_identity.ANSWER_PROBE}
    by_port, by_route = {}, {}
    for r in rows:
        if r.probe != web_identity.ANSWER_PROBE:
            by_port.setdefault(r.port or first, []).append(r)  # of no port: a component of the first web port, never what leads its record
    for route in routes:
        number = _port_of_base(route.url)
        if route.checked_at and route.checked_at >= cutoff and (number not in by_route or route.checked_at > by_route[number].checked_at):
            by_route[number] = route
    host_wide = _technology_facts(link for link in links if not link.get('observed_at') or link['observed_at'] >= cutoff) if first else []
    host_wide = [_unplaced(f) for f in host_wide]
    unplaced = {r.pk for r in rows if not r.port}
    services = [(ip, port) for ip in ips for port in services_of(ip)]
    addresses = {}
    for ip, port in services:
        if port.protocol in TCP_PROTOCOLS:
            addresses.setdefault(port.number, set()).add(ip.address)
    out = {}
    for ip, port in services:
        tcp = port.protocol in TCP_PROTOCOLS
        mine = by_port.get(port.number, []) if tcp else [r for r in by_port.get(port.number, []) if r.probe == 'vsrc:snmp']
        answer, route = (answers.get(port.number), by_route.get(port.number)) if tcp else (None, None)
        shared = len(addresses.get(port.number, ())) if tcp else 1  # how many addresses of the name answer on this port: a read by name reached one of them
        by_name = [(r.pk in unplaced or shared > 1, f) for r in mine for f in _row_facts(r)] + [(shared > 1, f) for f in (_route_facts(route) if route else [])]
        facts = _port_facts(port) + [_unplaced(f) if away else f for away, f in by_name] + (_own_text_facts(port) if shared > 1 else [])
        if tcp and port.number == first:
            held = {f['key'] for f in facts}
            facts += [f for f in host_wide if f['key'] in held or f['role'] != 'runtime' or not held]
        is_web = tcp and port.number in web
        asked = {**_asked(port, is_web, mine, answer), 'addresses': shared}
        rest = (fronted if is_web else '', _distribution(port, facts), _raw(port, answer if shared == 1 else None, route if shared == 1 else None))
        record = merge(facts, asked, *rest)
        if record['outcome'] == 'hidden':  # the product has a read of its own that states its version, and it was not made since the product was seen
            key = identify(record['product'])[0]
            seen = min((f['since'] for f in facts if f['key'] == key and f['since']), default=None)
            own = _own_read(record['product'], port.number, is_web) if read_at is None or (seen is not None and read_at < seen) else ''
            if own:
                record = merge(facts, {**asked, 'own_read': own}, *rest)
        earlier = (port.extra or {}).get('earlier_version') if isinstance(port.extra, dict) else None
        if not record['version'] and not record['earlier'] and isinstance(earlier, dict) and earlier.get('version'):
            record['earlier'] = {k: str(earlier.get(k) or '') for k in ('version', 'read_at', 'omitted_at')}
            if record['outcome'] == 'hidden':
                record['reason'], record['next_check'] = _why(record, {})
        record['seen_at'] = _iso(port.last_seen)
        out[(ip.address, port.number, port.protocol or 'tcp')] = record
    return out


# ----------------------------------------------------------------------------- a project's coverage

CHUNK = 1000  # hosts read at a time


def _fronted(sub):
    """The provider the host's own DNS or address names as answering for it, or ''. A response header alone is the host's say-so."""
    from cveFeed import hosting
    info = hosting.classify(name=sub.name, cname=sub.cname or '', webserver='', reverse_pointers=[], cdn_name=sub.cdn_name or '', is_cdn=bool(sub.is_cdn))
    if info['shared_ip'] and info['provider']:
        return info['provider']
    for ip in sub.ip_addresses.all():
        found = hosting.provider_range(ip.address or '') or hosting.vendor_range(ip.address or '')
        if found:
            return found[0]
    return ''


def last_asked(projects, names):
    """``{(project id, host): when its version source entries were last asked and answered}``, one query."""
    from cveFeed import version_sources
    from cveFeed.models import ServiceRun
    return {(project_id, host): at for project_id, host, at in ServiceRun.objects.filter(
        service=version_sources.SERVICE, status='done', project_id__in=projects, asset__in={n[:255] for n in names}).values_list('project_id', 'asset', 'finished_at')}


def load(subs):
    """``{Subdomain id: record map}`` (``for_host``) of ``subs`` (rows with ``ip_addresses__ports`` prefetched), three queries for all of them."""
    from cveFeed.models import ProbeObservation, RouteAuth
    from startScan.models import SubdomainTechnology
    subs = [s for s in subs if s.target_domain_id is not None]
    names = {s.name.lower().rstrip('.') for s in subs}
    projects = {s.target_domain.project_id for s in subs}
    rows, routes, links = {}, {}, {}
    asked = last_asked(projects, names)
    for r in ProbeObservation.objects.filter(project_id__in=projects, host__in=names,
                                             kind__in=('version', 'runtime', 'hint', 'edge', 'wordpress', 'banner')):
        rows.setdefault((r.project_id, r.host), []).append(r)
    for r in RouteAuth.objects.filter(project_id__in=projects, host__in=names, path='/', retired_at__isnull=True).only(
            'project_id', 'host', 'url', 'http_status', 'checked_at', 'evidence'):
        routes.setdefault((r.project_id, r.host), []).append(r)
    for sub_id, name, cpe, source, seen in SubdomainTechnology.objects.filter(subdomain_id__in=[s.pk for s in subs]).values_list(
            'subdomain_id', 'technology__name', 'cpe', 'source', 'observed_at'):
        links.setdefault(sub_id, []).append({'name': name or '', 'cpe': cpe, 'source': source, 'observed_at': seen})
    out = {}
    for sub in subs:
        key = (sub.target_domain.project_id, sub.name.lower().rstrip('.'))
        out[sub.pk] = for_host(sub, list(sub.ip_addresses.all()), rows.get(key, ()), routes.get(key, ()), links.get(sub.pk, ()), _fronted(sub),
                               read_at=asked.get(key))
    return out


def project_services(host_ids):
    """``[{'host', 'host_id', 'address', 'port', 'protocol', 'record'}]``, one per distinct (project, address, port, transport) of the hosts ``host_ids``: where
    several names share an address, the name that says most speaks for the port."""
    from startScan.models import Subdomain
    best = {}
    ids = list(host_ids)
    for start in range(0, len(ids), CHUNK):
        subs = list(Subdomain.objects.filter(pk__in=ids[start:start + CHUNK]).select_related('target_domain').prefetch_related('ip_addresses__ports'))
        by_id = {s.pk: s for s in subs}
        for sub_id, records in load(subs).items():
            sub = by_id[sub_id]
            for (address, number, protocol), record in records.items():
                key = (sub.target_domain.project_id, address, number, protocol)
                held = best.get(key)
                if held is None or (_BEST[record['outcome']], sub.name) < (_BEST[held['record']['outcome']], held['host']):
                    best[key] = {'host': sub.name, 'host_id': sub.pk, 'address': address, 'port': number, 'protocol': protocol, 'record': record}
    return sorted(best.values(), key=lambda s: (s['host'], s['address'], s['port'], s['protocol']))


def coverage(services):
    """The project's measure over ``project_services``: how many services there are, and how many are identified, state a version, hide it, sit behind an edge
    or are not identified yet; the same per product. ``disclosed_rate`` is the share with a version among the services that are not hidden, not an edge."""
    outcomes, products = {name: 0 for name in OUTCOMES}, {}
    for service in services:
        record = service['record']
        outcomes[record['outcome']] += 1
        if record['product']:
            row = products.setdefault(record['product'], {'product': record['product'], 'services': 0, 'version': 0, 'range': 0, 'hidden': 0, 'pending': 0, 'edge': 0})
            row['services'] += 1
            row[record['outcome']] += 1
    total = len(services)
    known = outcomes['version'] + outcomes['range']
    open_question = known + outcomes['pending'] + outcomes['unidentified']
    return {'services': total, 'identified': total - outcomes['unidentified'], 'with_version': outcomes['version'], 'version_range': outcomes['range'],
            'hidden_by_service': outcomes['hidden'], 'version_not_read_yet': outcomes['pending'], 'edge_only': outcomes['edge'],
            'not_identified': outcomes['unidentified'], 'identified_rate': round((total - outcomes['unidentified']) / total, 3) if total else None,
            'disclosed_rate': round(known / open_question, 3) if open_question else None,
            'products': sorted(products.values(), key=lambda p: (-p['services'], p['product']))[:50]}
