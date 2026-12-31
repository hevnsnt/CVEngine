"""The web identity read: what answers on every web port of a host, asked by the host's own name.

Why. The port scan asks an address, so a web server that chooses its site by name (SNI, the Host header) answers it with a default page, a
refused handshake or nothing: a port named ``https`` with no product. The version probes (``cveFeed.probes``) ask by name, but only a host
that already shows a product, only its first web base, and they keep the products they know, never the header itself. So a Tomcat that sends
no Server header, or a server on a second port, was never asked the one question that names it.

What is asked. Two anonymous GETs for each web port of the host, once a week with the host's other version source reads: the front page and a
path no site serves (the server's own error page). They are a ``version_read`` task entry (contract 7), so every Sentinel in service can take
it: the request carries the host's name in SNI and Host, and only six named headers and the first 1,024 characters of each answer come back.

What is kept. ``web-answer`` rows (``ProbeObservation``, kind ``banner``): the status, the headers and the start of the error page as they
were sent, so the host page shows what the port said even when nothing in it names a product. ``vsrc:web-identity`` rows: the readings
``read`` makes of them. A version is read only where the answer states one. A page's shape (Apache's error page with no footer) names a
product and never a version.
"""
import re

from django.utils import timezone

from cveFeed import version_catalogue as catalogue

ID = 'web-identity'
PROBE = f'vsrc:{ID}'
ANSWER_PROBE = 'web-answer'      # the raw answer of a port: evidence for the service record, never a reading
ANSWER_KIND = 'banner'
ERROR_PATH = '/.cvengine-probe/404'  # the path the error-page probe asks too (cveFeed.probes.PROBE_PATH)
MAX_BASES = 8                    # web ports of one host asked
FLOOD = 50                       # an address with more open TCP ports than this answers on every port: only 80 and 443 are asked there
FRONT_HEADERS = ('server', 'x-powered-by', 'via', 'x-generator', 'x-aspnet-version', 'x-jenkins')
ERROR_HEADERS = ('server', 'cf-ray', 'x-amz-cf-id', 'x-azure-ref', 'x-owa-version', 'microsoftsharepointteamservices')
SOURCE = catalogue.Source(
    ID, 'Web server identity (front page and error page, by host name)', 'product',
    (catalogue.Request('/', read='text', headers=FRONT_HEADERS), catalogue.Request(ERROR_PATH, read='text', headers=ERROR_HEADERS)),
    lambda answers: read(answers),
    verified='https://www.rfc-editor.org/rfc/rfc9110#name-server (the Server header); each error page signature names its origin beside its pattern')

# (pattern, product, version group or None): what an answer's first 1,024 characters name. Whitespace is collapsed by the Sentinel. A
# signature with no version group names the product and says that the page states no version. The first match of a product wins.
_V = r'(\d{1,4}(?:\.\d{1,6}){1,3}[0-9A-Za-z.+~_-]{0,40})'
SIGNATURES = tuple((re.compile(pattern), product, group) for pattern, product, group in (
    # nginx src/http/ngx_http_special_response.c: the tail names the release unless server_tokens is off
    (rf'<hr><center>nginx/{_V}(?: \([^<>()]{{1,60}}\))?</center>', 'nginx', 1), (r'<hr><center>nginx</center>', 'nginx', None),
    (r'<title>Welcome to nginx!</title>', 'nginx', None),
    (rf'<hr><center>openresty/{_V}</center>', 'OpenResty', 1), (r'<hr><center>openresty</center>', 'OpenResty', None),
    (rf'<hr><center>tengine/{_V}</center>', 'Tengine', 1), (r'<center>tengine</center>', 'Tengine', None),
    # Apache server/core.c ap_psignature (ServerSignature On), then the page without it (modules/http/http_protocol.c)
    (rf'<address>Apache/{_V} [^<>]{{0,300}}Server at ', 'Apache HTTP Server', 1),
    (r'<address>Apache(?: \([^<>()]{1,40}\))? Server at ', 'Apache HTTP Server', None),
    (r'^<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2\.0//EN"> ?<html><head> ?<title>404 Not Found</title> ?</head><body> ?<h1>Not Found</h1> ?'
     r'<p>The requested URL .{0,220}was not found on this server\.', 'Apache HTTP Server', None),
    # Tomcat org.apache.catalina.valves.ErrorReportValve: showServerInfo prints the release
    (rf'<h3>Apache Tomcat/{_V}</h3>', 'Apache Tomcat', 1),
    (r'<title>HTTP Status 404 [^<>]{1,40}</title><style type="text/css">', 'Apache Tomcat', None),
    (rf'<h3>JBoss ?Web/{_V}</h3>', 'JBoss Web', 1),
    (rf'Powered by Jetty:// {_V}', 'Jetty', 1), (r'Powered by Jetty://', 'Jetty', None),
    (r'<title>IIS (?:7|8|8\.5|Windows(?: Server)?)</title>', 'Microsoft IIS', None),
    (r'<title>404 - File or directory not found\.</title>', 'Microsoft IIS', None),
    # HTTP.sys answers itself when no site takes the name: the server API, not IIS
    (r'<h2>(?:Not Found|Bad Request - Invalid Hostname|Service Unavailable)</h2> ?<hr><p>HTTP Error \d{3}\.', 'Microsoft HTTP.sys', None),
    (r'Proudly powered by LiteSpeed Web Server', 'LiteSpeed', None),
    (r'<p>XID: \d+</p> ?<hr> ?<p>Varnish cache server</p>', 'Varnish', None),
    (r'<h1>503 Service Unavailable</h1> ?No server is available to handle this request\.', 'HAProxy', None),
    (r'The requested URL was rejected\. Please consult with your administrator\..{0,80}support ID is', 'F5 BIG-IP', None),
    (r'<h1>Whitelabel Error Page</h1>', 'Spring Boot', None),
    (r'<pre>Cannot GET /', 'Express', None),
    (r'(?:id="__NEXT_DATA__"|/_next/static/)', 'Next.js', None),
    (r'<title>404 Not Found</title> ?<h1>Not Found</h1> ?<p>The requested URL was not found on the server\. If you entered the URL manually',
     'Werkzeug', None),
    (r'<meta name="application-name" content="JIRA" data-name="jira" data-version="(\d{1,2}\.\d{1,3}\.\d{1,3})"', 'Jira', 1),
    (r'content="GitLab"', 'GitLab', None),
    # edges: what answers is the provider's own page
    (r'<TITLE>ERROR: The request could not be satisfied</TITLE>', 'Amazon CloudFront', None),
    (r'Fastly error: unknown domain', 'Fastly', None),
    (r'<TITLE>(?:Access Denied|Invalid URL)</TITLE>.{0,300}Reference&#32;&#35;', 'Akamai', None),
))
# Server header names the shared parser (cvengine_scanner.versions.SERVER_PRODUCTS) does not hold, with the product each is and whether the
# header states the product's own version: a gateway's "v2" is its SKU, HTTPAPI's 2.0 is the API's.
SERVER_NAMES = (
    (re.compile(r'^Microsoft-HTTPAPI/', re.I), 'Microsoft HTTP.sys', False),
    (re.compile(r'^Microsoft-Azure-Application-Gateway', re.I), 'Azure Application Gateway', False),
    (re.compile(r'^(?:BigIP|BIG-IP)\b', re.I), 'F5 BIG-IP', False),
    (re.compile(r'^x{8}-x{5}$'), 'Fortinet FortiGate', False),
    (re.compile(r'^Pepyaka\b', re.I), 'Wix', False),
    (re.compile(r'^AkamaiNetStorage', re.I), 'Akamai', False),
    (re.compile(r'^(?:sffe|ESF|GSE|Google Frontend)\b'), 'Google Front End', False),
    (re.compile(r'^kong/(\d{1,2}\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)', re.I), 'Kong Gateway', True),
    (re.compile(r'^IBM_HTTP_Server(?:/(\d{1,2}(?:\.\d{1,3}){1,3}))?', re.I), 'IBM HTTP Server', True),
    (re.compile(r'^Oracle-HTTP-Server', re.I), 'Oracle HTTP Server', False),
    (re.compile(r'^WebLogic', re.I), 'Oracle WebLogic Server', False),
    (re.compile(r'^MiniServ/(\d\.\d{3})', re.I), 'Webmin MiniServ', True),
)
# "Name/1.2.3" from a server no table knows: its own statement, kept as a hint (shown and searched, never matched to a CVE by name)
_STATED = re.compile(r'^([A-Za-z][A-Za-z0-9._+-]{1,40}(?: [A-Z][A-Za-z0-9._+-]{1,20}){0,3})'
                     r'(?:/[vV]?(\d{1,5}(?:\.\d{1,6}){1,3}[0-9A-Za-z.+~_-]{0,30}))?(?=$|[\s(;,])')
_NOT_A_NAME = frozenset({'server', 'web', 'webserver', 'web server', 'http', 'httpd', 'https', 'http server', 'none', 'unknown', 'null', 'hidden',
                         'secure', 'localhost', 'private', 'undisclosed', 'protected', 'redacted'})


# ----------------------------------------------------------------------------- reading an answer (pure)

def _usable(answer):
    return isinstance(answer, dict) and not answer.get('error') and bool(answer.get('status'))


def _own_words(server, url):
    """The reading of a Server header the shared parser does not know: a name of ``SERVER_NAMES``, else the header's own ``Name/version``."""
    from cveFeed import identity_readings, source_versions
    from cveFeed.correlation import stated_version
    said = f'Server: {server}'
    for pattern, product, states in SERVER_NAMES:
        found = pattern.match(server)
        if not found:
            continue
        version = (found.group(1) or '') if states else ''
        if version:
            return source_versions.product_reading(product, version, ID, evidence=said, url=url)
        return identity_readings.reading(product, ID, evidence=said, url=url)
    found = _STATED.match(server)
    if not found or found.group(1).lower() in _NOT_A_NAME or re.search(r'\.[a-z]{2,}$', found.group(1), re.I):
        return None  # a word that names nothing, or a host name
    name, version = found.group(1), stated_version(found.group(1), found.group(2) or '')
    if not version:
        return identity_readings.reading(name, ID, evidence=said, url=url)
    return catalogue.reading(source_versions._component(name), name, version, evidence=said, url=url, source=ID, confidence='weak')


def _server_readings(server, url):
    """A Server header the shared parser names nothing in: this module's names first, then Recog's, then the header's own words."""
    from cveFeed import recog, source_versions
    own = _own_words(server, url)
    if own and any(pattern.match(server) for pattern, _product, _states in SERVER_NAMES):
        return [own]
    params = recog.match('http_header.server', server) or {}
    description = params.get('fingerprint.description') or ''
    known = [source_versions._recog_reading(r, 'http_header.server', f'Server: {server}', description) for r in recog.results(params)] if params else []
    known = [{**r, 'source': ID} for r in known if r]
    if own and (not known or (own['version'] and not any(r['version'] for r in known))):
        return [own]
    return known


def _header_readings(headers, url):
    """Everything one answer's headers state: versions, runtimes and names with no version."""
    from cvengine_scanner import versions

    from cveFeed import identity_readings, source_versions
    headers = {str(k).lower(): catalogue.clip(v, 300) for k, v in (headers or {}).items() if v}
    out = source_versions.header_readings(headers, ID, url=url)
    named = {source_versions._component(r['label']) for r in out}
    parsed = versions.parse_headers(headers)
    for item in parsed:
        name, _, version = item['name'].partition(':')
        if version or name == versions.ASP_NET_RUNTIME or source_versions._component(name) in named:
            continue
        header = item['source'].partition(':')[2]
        out.append(identity_readings.reading(name, ID, evidence=f'{header}: {headers.get(header, "")}', url=url))
    if headers.get('server') and not any(item['source'] == 'header:server' for item in parsed):
        out += _server_readings(headers['server'], url)
    for provider in versions.edges_from_headers(headers):
        out.append(identity_readings.reading(provider, ID, evidence='response headers of the edge', url=url))
    return [r for r in out if r]


def _page_readings(text, url):
    from cveFeed import identity_readings, source_versions
    out, seen = [], set()
    for pattern, product, group in SIGNATURES:
        found = None if product in seen else pattern.search(text or '')
        if not found:
            continue
        seen.add(product)
        said = 'page: ' + (catalogue.clip(re.sub(r'<[^<>]{0,200}>', ' ', found.group(0)), 160) or product)
        out.append(source_versions.product_reading(product, found.group(group), ID, evidence=said, url=url) if group
                   else identity_readings.reading(product, ID, evidence=said, url=url))
    return [r for r in out if r]


def read(answers):
    """The readings of one port's answers (front page, error page), a stated version before a bare name. When the two answers state different
    versions of one product, the first stays: the front page is the site's own answer."""
    found = []
    for answer, request in zip(answers, SOURCE.requests):
        if _usable(answer):
            found += _header_readings(answer.get('headers'), request.path) + _page_readings(answer.get('text'), request.path)
    versioned = {r['component'] for r in found if r['version']}
    out, seen = [], set()
    for r in found:
        key = (r['component'], r['kind'])
        if key in seen or (not r['version'] and r['component'] in versioned):
            continue
        seen.add(key)
        out.append(r)
    return out


# ----------------------------------------------------------------------------- which ports

_DEFAULT_PORT = re.compile(r'^https?://(?:\[[^\]]+\]|[^:/\[\]]+)/?$')


def bases(sub):
    """The web bases of ``sub`` to ask: every open web port by the host's name, 443 and 80 first, at most ``MAX_BASES``. Where an address
    answers on more than ``FLOOD`` ports only 80 and 443 are asked: the other ports there are not services."""
    from cveFeed import route_auth
    from startScan.models import open_ports
    every = route_auth.web_bases(sub, limit=None)
    if any(len(open_ports(ip)) > FLOOD for ip in sub.ip_addresses.all()):
        every = [b for b in every if _DEFAULT_PORT.match(b)]
    return every[:MAX_BASES]


def reads(sub):
    """``[(SOURCE, base)]`` for the host's version source plan (``version_sources.plan``)."""
    return [(SOURCE, base.rstrip('/')) for base in bases(sub)]


# ----------------------------------------------------------------------------- storing

def raw_text(answers):
    """The answers as a person reads a banner: status line, the headers returned and the words of the error page."""
    out = []
    for answer, request in zip(answers, SOURCE.requests):
        if not isinstance(answer, dict):
            continue
        if not _usable(answer):
            out.append(f'GET {request.path}: {catalogue.clip(answer.get("error"), 40) or "no answer"}')
            continue
        out.append(f'GET {request.path}: HTTP {answer["status"]}')
        out += [f'{name}: {catalogue.clip(value, 200)}' for name, value in (answer.get('headers') or {}).items() if value]
        if request.path == ERROR_PATH and answer.get('text'):
            words = re.sub(r'<style\b.{0,2000}?</style>', ' ', answer['text'])
            words = catalogue.clip(re.sub(r'<[^<>]{0,300}>', ' ', words), 300)
            if words:
                out.append(words)
    return '\n'.join(out)[:1500]


def store(sub, port, answers, now=None):
    """Store one port's answers: the raw row, then the readings (``read``). Readings are replaced only by an answer: when neither request got
    one, what an earlier read found stays and keeps its own date. Returns ``(readings stored, whether a reading moved)``."""
    from cveFeed import probes, source_versions
    now = now or timezone.now()
    answers = [a for a in answers[:len(SOURCE.requests)]]
    answered = any(_usable(a) for a in answers)
    challenged = any(isinstance(a, dict) and a.get('error') == 'challenged' for a in answers)
    evidence = {'raw': raw_text(answers), 'status': [a.get('status') or 0 for a in answers if isinstance(a, dict)], **({'challenged': True} if challenged else {})}
    probes.record(sub.target_domain.project_id, sub.target_domain_id, sub.name.rstrip('.'), ANSWER_PROBE,
                  [probes._observation(ANSWER_KIND, 'http', outcome='found' if answered else 'absent', source=ID, port=port, url='/', evidence=evidence)], now=now)
    if not answered:
        return 0, False
    found = read(answers)
    return len(found), source_versions.store_port(sub, PROBE, port, found, now=now)
