"""The web identity read: what answers on every web port of a host, asked by the host's own name.

Why. The port scan asks an address, so a web server that chooses its site by name (SNI, the Host header) answers it with a default page, a
refused handshake or nothing: a port named ``https`` with no product. The version probes (``cveFeed.probes``) ask by name, but only a host
that already shows a product, only its first web base, and they keep the products they know, never the header itself. So a Tomcat that sends
no Server header, or a server on a second port, was never asked the one question that names it.

What is asked. Two anonymous GETs for each web port of the host, once a week: the front page and a path no site serves (the server's own error
page). They are a ``version_read`` task entry (contract 7), so every Sentinel in service can take it: the request carries the host's name in
SNI and Host, and only six named headers and the first 1,024 characters of each answer come back. Every port has a ledger row of its own
(``SERVICE``, asset ``host|base``), so a port found today is asked today whatever the host's other reads did this week, and neither the limit of
hosts a scan sends nor the limit of probes a host takes holds it back (``version_sources``). A page another check asked of the port in the last
day is not asked again: its answer is used (``cveFeed.web_answers``).

What is kept. ``web-answer`` rows (``ProbeObservation``, kind ``banner``): the status, the headers and the start of the error page as they
were sent, so the host page shows what the port said even when nothing in it names a product. ``vsrc:web-identity`` rows: the readings
``read`` makes of them. A version is read only where the answer states one. A page's shape (Apache's error page with no footer) names a
product and never a version. An error page's words are read from an error answer only: a site that answers every path with its own page may write about any
server. A page the read limit cut loses its last word (``cveFeed.whole_text``).

An answer that cannot be placed is not read. A port that sends everyone to another port is not asked (``web_answers.leads_away``), and where a Sentinel does
not say that it stayed on the port, only the web route check can vouch for it (``web_answers.placed``): else the row says ``unplaced`` and keeps no reading.
"""
import re
from dataclasses import replace
from datetime import timedelta

from django.utils import timezone

from cveFeed import service_signatures, version_catalogue as catalogue, web_answers, whole_text

ID = 'web-identity'
SERVICE = 'web-identity'         # the ledger service: one row per host and web base, a week
FAILED_SERVICE = 'web-identity-failed'  # a port that answered nothing the first time: asked again after a day, then weekly (``settled``)
PROBE = f'vsrc:{ID}'
ANSWER_PROBE = 'web-answer'      # the raw answer of a port: evidence for the service record, never a reading
ANSWER_KIND = 'banner'
ERROR_PATH = '/.cvengine-probe/404'  # the path the error-page probe asks too (cveFeed.probes.PROBE_PATH)
MAX_BASES = 50                   # web ports of one host asked at most, 443 and 80 first
FRONT_HEADERS = ('server', 'x-powered-by', 'via', 'x-generator', 'x-aspnet-version', 'x-jenkins')
ERROR_HEADERS = ('server', 'cf-ray', 'x-amz-cf-id', 'x-azure-ref', 'x-owa-version', 'microsoftsharepointteamservices')
SOURCE = catalogue.Source(
    ID, 'Web server identity (front page and error page, by host name)', 'product',
    (catalogue.Request('/', read='text', headers=FRONT_HEADERS), catalogue.Request(ERROR_PATH, read='text', headers=ERROR_HEADERS)),
    lambda answers: read(answers),
    verified='https://www.rfc-editor.org/rfc/rfc9110#name-server (the Server header); each error page signature names its origin beside its pattern')
ERROR_ONLY = replace(SOURCE, requests=SOURCE.requests[1:])  # another check asked the front page today
NOTHING = replace(SOURCE, requests=())  # the port sends everyone to another one: its own answer is the redirect the route check saw
# a web port that answered and named nothing: the ETag of a static file has the shape its server gives it (service_signatures.etag_readings). It has a ledger
# row of its own per port: on the host's weekly row it held back the reads of a service found the next day
STATIC_SERVICE = 'web-static'
STATIC = catalogue.Source(
    'static-file', 'A static file of a web port that names no server (the shape of its ETag)', 'product',
    (catalogue.Request('/favicon.ico', read='headers', headers=('server', 'etag', 'last-modified', 'content-type', 'x-powered-by', 'via')),),
    lambda answers: service_signatures.etag_readings(answers[0].get('headers'), 'static-file', '/favicon.ico') if answers and _usable(answers[0]) else [],
    verified='https://github.com/nginx/nginx/blob/master/src/http/ngx_http_core_module.c (ngx_http_set_etag); '
             'https://httpd.apache.org/docs/2.4/mod/core.html#fileetag')

# (pattern, product, version group or None): what an answer's first 1,024 characters name. Whitespace is collapsed by the Sentinel. A
# signature with no version group names the product and says that the page states no version. The first match of a product wins. ``SIGNATURES`` are the
# servers' own error pages, read from an answer that is no success; ``PAGE_SIGNATURES`` a default page or an application's own markup, read from any.
_V = r'(\d{1,4}(?:\.\d{1,6}){1,3}[0-9A-Za-z.+~_-]{0,40})'
SIGNATURES = tuple((re.compile(pattern), product, group) for pattern, product, group in (
    # nginx src/http/ngx_http_special_response.c: the tail names the release unless server_tokens is off
    (rf'<hr><center>nginx/{_V}(?: \([^<>()]{{1,60}}\))?</center>', 'nginx', 1), (r'<hr><center>nginx</center>', 'nginx', None),
    (rf'<hr><center>openresty/{_V}</center>', 'OpenResty', 1), (r'<hr><center>openresty</center>', 'OpenResty', None),
    (rf'<hr><center>tengine/{_V}</center>', 'Tengine', 1), (r'<center>tengine</center>', 'Tengine', None),
    # Apache server/core.c ap_psignature (ServerSignature On), then the page without it (modules/http/http_protocol.c)
    (rf'<address>Apache/{_V} [^<>]{{0,300}}Server at [^<>]{{1,255}} Port \d', 'Apache HTTP Server', 1),
    (r'<address>Apache(?: \([^<>()]{1,40}\))? Server at [^<>]{1,255} Port \d', 'Apache HTTP Server', None),
    (r'^<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2\.0//EN"> ?<html><head> ?<title>404 Not Found</title> ?</head><body> ?<h1>Not Found</h1> ?'
     r'<p>The requested URL .{0,220}was not found on this server\.', 'Apache HTTP Server', None),
    # Tomcat org.apache.catalina.valves.ErrorReportValve: showServerInfo prints the release
    (rf'(?i)<hr(?: class="line"| size="1" noshade="noshade") ?/?><h3>Apache Tomcat/{_V}</h3>', 'Apache Tomcat', 1),
    (r'<title>HTTP Status 404 [^<>]{1,40}</title><style type="text/css">', 'Apache Tomcat', None),
    (rf'(?i)<hr(?: class="line"| size="1" noshade="noshade") ?/?><h3>JBoss ?Web/{_V}</h3>', 'JBoss Web', 1),
    # jetty-server ErrorHandler: the version stands in a link to the project, and an older release writes the name alone, in small italics
    (rf'<a href="https?://(?:www\.)?(?:eclipse\.(?:org|dev)/jetty|jetty\.(?:org|eclipse\.org|mortbay\.org))/?">Powered by Jetty:// {_V}</a>', 'Jetty', 1),
    (r'<i><small>Powered by Jetty://</small></i>', 'Jetty', None),
    (r'<title>404 - File or directory not found\.</title>', 'Microsoft IIS', None),
    # HTTP.sys answers itself when no site takes the name: the server API, not IIS
    (r'<h2>(?:Not Found|Bad Request - Invalid Hostname|Service Unavailable)</h2> ?<hr><p>HTTP Error \d{3}\.', 'Microsoft HTTP.sys', None),
    (r'Proudly powered by LiteSpeed Web Server', 'LiteSpeed', None),
    (r'<p>XID: \d+</p> ?<hr> ?<p>Varnish cache server</p>', 'Varnish', None),
    (r'<h1>503 Service Unavailable</h1> ?No server is available to handle this request\.', 'HAProxy', None),
    (r'<h1>400 Bad request</h1> ?Your browser sent an invalid request\.', 'HAProxy', None),  # haproxy src/http.c http_err_msgs
    (r'<h1>Whitelabel Error Page</h1>', 'Spring Boot', None),
    (r'<pre>Cannot GET /', 'Express', None),
    (r'<title>404 Not Found</title> ?<h1>Not Found</h1> ?<p>The requested URL was not found on the server\. If you entered the URL manually',
     'Werkzeug', None),
    # edges: what answers is the provider's own page
    (r'<TITLE>ERROR: The request could not be satisfied</TITLE>', 'Amazon CloudFront', None),
    (r'Fastly error: unknown domain', 'Fastly', None),
    (r'<TITLE>(?:Access Denied|Invalid URL)</TITLE>.{0,300}Reference&#32;&#35;', 'Akamai', None),
))
PAGE_SIGNATURES = tuple((re.compile(pattern), product, group) for pattern, product, group in (
    (r'<title>Welcome to nginx!</title>', 'nginx', None), (r'<title>IIS (?:7|8|8\.5|Windows(?: Server)?)</title>', 'Microsoft IIS', None),
    (r'The requested URL was rejected\. Please consult with your administrator\..{0,80}support ID is', 'F5 BIG-IP', None),  # answered 200
    (r'(?:id="__NEXT_DATA__"|/_next/static/)', 'Next.js', None),
    # the web VPN of an ASA sends a visitor to its own logon page from a script
    (r'location(?:\.replace\(|\.href ?= ?|=)["\']/\+CSCOE\+/', 'Cisco Adaptive Security Appliance Software', None),
    (r'<meta name="application-name" content="JIRA" data-name="jira" data-version="(\d{1,2}\.\d{1,3}\.\d{1,3})"', 'Jira', 1),
    (r'content="GitLab"', 'GitLab', None),
))
# a directory listing is a success that ends in the server's own signature: Apache's mod_autoindex, Tomcat's DefaultServlet
_LISTING = re.compile(r'<title>(?:Index of /|Directory Listing For )')
_LISTING_SIGNED = ('Apache HTTP Server', 'Apache Tomcat')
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
    (re.compile(r'^UploadServer\b'), 'Google Cloud Storage', False), (re.compile(r'^sfdcedge\b', re.I), 'Salesforce', False),
    (re.compile(r'^istio-envoy\b', re.I), 'Envoy', False), (re.compile(r'^SonicWALL\b', re.I), 'SonicOS', False),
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


def _own_words(server, url, source):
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
            return source_versions.product_reading(product, version, source, evidence=said, url=url)
        return identity_readings.reading(product, source, evidence=said, url=url)
    found = _STATED.match(server)
    if not found or found.group(1).lower() in _NOT_A_NAME or re.search(r'\.[a-z]{2,}$', found.group(1), re.I):
        return None  # a word that names nothing, or a host name
    name, version = found.group(1), stated_version(found.group(1), found.group(2) or '')
    if not version:
        return identity_readings.reading(name, source, evidence=said, url=url)
    return catalogue.reading(source_versions._component(name), name, version, evidence=said, url=url, source=source, confidence='weak')


def _server_readings(server, url, source):
    """A Server header the shared parser names nothing in: this module's names first, then Recog's, then the header's own words."""
    from cveFeed import recog, source_versions
    own = _own_words(server, url, source)
    if own and any(pattern.match(server) for pattern, _product, _states in SERVER_NAMES):
        return [own]
    params = recog.match('http_header.server', server) or {}
    description = params.get('fingerprint.description') or ''
    known = [source_versions._recog_reading(r, 'http_header.server', f'Server: {server}', description) for r in recog.results(params)] if params else []
    known = [{**r, 'source': source} for r in known if r]
    if own and (not known or (own['version'] and not any(r['version'] for r in known))):
        return [own]
    return known


def header_statements(headers, url, source=ID, limit=whole_text.HEADER):
    """Everything one answer's headers state: versions, runtimes and names with no version. ``source`` says who read them: the header text the port scan's
    scripts stored is read by the same rules (``source_versions.script_readings``). ``limit``: a value this long was cut where it was read, and its last word
    is not (``cveFeed.whole_text``)."""
    from cvengine_scanner import versions

    from cveFeed import identity_readings, source_versions
    headers = {str(k).lower(): whole_text.whole(catalogue.clip(v, limit), limit) for k, v in (headers or {}).items() if v}
    out = source_versions.header_readings(headers, source, url=url)
    named = {source_versions._component(r['label']) for r in out}
    parsed = versions.parse_headers(headers)
    for item in parsed:
        name, _, version = item['name'].partition(':')
        if version or name == versions.ASP_NET_RUNTIME or source_versions._component(name) in named:
            continue
        header = item['source'].partition(':')[2]
        out.append(identity_readings.reading(name, source, evidence=f'{header}: {headers.get(header, "")}', url=url))
    if headers.get('server') and not any(item['source'] == 'header:server' for item in parsed):
        out += _server_readings(headers['server'], url, source)
    for provider in versions.edges_from_headers(headers):
        out.append(identity_readings.reading(provider, source, evidence='response headers of the edge', url=url))
    return [r for r in out if r]


def page_statements(text, url, source=ID, status=0):
    """What the markup of an answer names: a server's own page (``SIGNATURES``, never in an answer whose ``status`` is a success, a signed directory listing
    apart; ``PAGE_SIGNATURES``), then its title or a bare refusal (``cveFeed.service_signatures``)."""
    from cveFeed import identity_readings, source_versions
    out, seen, text = [], set(), text or ''
    signatures = SIGNATURES
    if 200 <= (status or 0) < 300:
        signatures = [s for s in SIGNATURES if s[1] in _LISTING_SIGNED and s[2]] if _LISTING.search(text) else []
    for pattern, product, group in (*signatures, *PAGE_SIGNATURES):
        found = None if product in seen else pattern.search(text)
        if not found:
            continue
        seen.add(product)
        said = 'page: ' + (catalogue.clip(re.sub(r'<[^<>]{0,200}>', ' ', found.group(0)), 160) or product)
        out.append(source_versions.product_reading(product, found.group(group), source, evidence=said, url=url) if group
                   else identity_readings.reading(product, source, evidence=said, url=url))
    out += service_signatures.title_readings(service_signatures.title_of(text), source, url, page=text)
    out += service_signatures.body_readings(text, source, url)
    return [r for r in out if r]


def read(answers):
    """The readings of one port's answers (front page, error page), a stated version before a bare name. When the two answers state different
    versions of one product, the first stays: the front page is the site's own answer."""
    found = []
    for answer, request in zip(map(whole_text.answer, answers), SOURCE.requests):
        if _usable(answer):
            found += header_statements(answer.get('headers'), request.path) + page_statements(answer.get('text'), request.path, status=answer.get('status'))
    versioned = {r['component'] for r in found if r['version']}
    lined = {r['component'] for r in found if r.get('range')} - versioned  # a release line says more than the bare name
    out, seen = [], {}
    for r in found:
        key = (r['component'], r['kind'])
        if key in seen and r['version'] and r['version'] not in (seen[key]['version'], *seen[key].get('also', ())):
            seen[key]['also'] = [*seen[key].get('also', ()), r['version']][:4]  # PHP 5.4.16 in the server, 7.4.33 ran the page: both are told
        if key in seen or (not r['version'] and r['component'] in versioned) or (r['component'] in lined and not r.get('range')):
            continue
        seen[key] = r = dict(r)
        out.append(r)
    return out


# ----------------------------------------------------------------------------- which ports

def bases(sub):
    """The web bases of ``sub`` to ask: every web port by the host's name that counts as a service (``route_auth.web_bases``, which leaves out the ports
    ``cveFeed.port_flood`` set aside), 443 and 80 first, at most ``MAX_BASES``. The number of open ports of an address says nothing: 60 web services on one
    server are 60 services."""
    from cveFeed import route_auth
    return route_auth.web_bases(sub, limit=MAX_BASES)


def asset(host, base):
    """The ledger asset of one web port's identity read."""
    return f"{host.lower().rstrip('.')}|{base.rstrip('/')}"


def reads(sub):
    """``[(source, base)]`` of the host's web ports for its version source plan (``version_sources.plan``): ``SOURCE``, without the front page where another
    check asked it in the last day (``web_answers.front_page``, ``front_asked``), and ``NOTHING`` to ask of a port that sends everyone to another one."""
    return [(NOTHING if web_answers.leads_away(sub, base) else ERROR_ONLY if web_answers.front_page(sub, base) or web_answers.front_asked(sub, base) else SOURCE,
             base.rstrip('/')) for base in bases(sub)]


def follow_ups(sub):
    """``[(STATIC, base)]`` for each web port whose own pages named nothing and that no scan put a product on."""
    from cveFeed.probes import _port_of_base
    from startScan.models import open_ports
    unnamed = {number for number, row in web_answers.stored(sub).items() if row.outcome == 'found' and (row.evidence or {}).get('unnamed')}
    if not unnamed:
        return []
    named = {p.number for ip in sub.ip_addresses.all() for p in open_ports(ip) if (p.product or '').strip()}
    return [(STATIC, base.rstrip('/')) for base in bases(sub) if _port_of_base(base) in unnamed - named]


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
        out.append(f'GET {request.path}: HTTP {answer["status"]}' + (f' (read by the {answer["shared"]})' if answer.get('shared') else ''))
        out += [f'{name}: {catalogue.clip(value, 200)}' for name, value in (answer.get('headers') or {}).items() if value]
        if request.path == ERROR_PATH and answer.get('text'):
            words = re.sub(r'<style\b.{0,2000}?</style>', ' ', answer['text'])
            words = catalogue.clip(re.sub(r'<[^<>]{0,300}>', ' ', words), 300)
            if words:
                out.append(words)
    return '\n'.join(out)[:1500]


def settled(sub, port):
    """Whether the last read of ``port`` stands for a week: it was answered, the port stayed silent twice, or no scanner in service can say which port answered."""
    row = web_answers.stored(sub).get(port)
    return row is not None and (row.outcome != 'absent' or bool((row.evidence or {}).get('silent') or (row.evidence or {}).get('unplaced')))


def _wanted_fronts():
    """The port numbers on which an entry of the version source catalogue asks the front page too: only there is the page kept for it (``held_answer``)."""
    return {number for source in catalogue.SOURCES for number in source.ports if any(r.path == '/' for r in source.requests)}


def _kept(answer):
    return {'status': answer['status'], 'headers': answer.get('headers') or {}, 'text': str(answer.get('text') or ''), **({'cut': True} if answer.get('cut') else {})}


def store(sub, port, answers, now=None, source=SOURCE, own_port=True):
    """Store one port's answers: the raw row, then the readings (``read``). ``source``: the entry as it was planned (``reads``), whose front page another
    check may have read (``web_answers.front_page``). ``own_port`` False: nothing says that the port asked is the one that answered, so no answer is read
    and the row says ``unplaced``. Readings are replaced only by an answer: when no page got one, what an earlier read found stays and keeps its own
    date. Returns ``(readings stored, whether a reading moved)``."""
    from cveFeed import probes, source_versions
    now = now or timezone.now()
    answers = [whole_text.answer(a) for a in answers]
    given = {r.path: a for r, a in zip(source.requests, answers)}
    given.update({a['path']: a for a in answers if isinstance(a, dict) and a.get('path') in ('/', ERROR_PATH)})  # the answer's own word for its page
    unplaced = not own_port and any(_usable(a) for a in given.values())
    if unplaced:
        given = {path: {'path': path, 'status': 0, 'error': NOT_PLACED} for path in given}
    before = web_answers.stored(sub).get(port)
    base = next((b for b in bases(sub) if probes._port_of_base(b) == port), '')
    front = web_answers.front_page(sub, base) if base and '/' not in given else None
    answers = [given.get('/', front), given.get(ERROR_PATH)]
    answered = any(_usable(a) for a in answers)
    found = read(answers)
    evidence = {'raw': raw_text(answers), 'status': [a.get('status') or 0 for a in answers if isinstance(a, dict)]}
    if unplaced:
        evidence['unplaced'] = True
    if base and web_answers.leads_away(sub, base):
        evidence['leads_away'] = True  # what every page of the port says is another port's
    if not answered and before is not None and before.outcome == 'absent':
        evidence['silent'] = True  # no answer this time and none the last
    if any(isinstance(a, dict) and a.get('error') == 'challenged' for a in answers):
        evidence['challenged'] = True
    if answered and not found:
        evidence['unnamed'] = True
    server = next((a['headers']['server'] for a in answers if _usable(a) and (a.get('headers') or {}).get('server')), '')
    if server:
        evidence['server'] = whole_text.whole(server, whole_text.HEADER)
    if _usable(given.get(ERROR_PATH)):  # kept for the error page probe, which does not ask the page again today
        evidence['error_page'] = _kept(given[ERROR_PATH])
    if _usable(given.get('/')):  # and the front page for an entry or a probe that wants it today
        kept = _kept(given['/'])
        evidence['front'] = kept if port in _wanted_fronts() else {**kept, 'text': '', 'cut': True}
    elif '/' in given:
        evidence['front'] = {'status': 0}  # asked today, and nothing to read in the answer
    rows = probes.record(sub.target_domain.project_id, sub.target_domain_id, sub.name.rstrip('.'), ANSWER_PROBE,
                         [probes._observation(ANSWER_KIND, 'http', outcome='found' if answered else 'absent', source=ID, port=port, url='/', evidence=evidence)], now=now)
    web_answers.stored(sub)[port] = rows[0]
    if not answered:
        return 0, False
    moved = source_versions.store_port(sub, PROBE, port, found, now=now)
    moved = retire_older(sub, port, found, now) or moved
    if base and _usable(given.get(ERROR_PATH)):
        probes.read_error_page(sub, base, given[ERROR_PATH], sub.scan_history)  # the error page probe's rules, on the same answer
    return len(found), moved


NOT_PLACED = 'which port answered is not known'
RETIRE_AFTER = timedelta(days=1)   # a server read on the port before that, and not since the one that answers today was first seen there, was replaced
UNSAID_AFTER = timedelta(days=14)  # a version no read of two weekly rounds repeated, on a port that names the same product without it


def retire_older(sub, port, found, now):
    """What an earlier read of ``port`` said and today's answer takes back, by one rule for every kind of product. The answer names what answers there
    (``found``: its server, and the application of the page).

    * Another server, or another application, read there before is gone. So is a version of the same product, or an application no read names any more,
      that nothing repeated for two weekly rounds.
    * What ran inside a server that was replaced (its PHP, its modules) goes with it.
    * The port scan's own product goes when that scan asked the port again and could not repeat it, or its text is two rounds old (``_retire_port``).

    Each row keeps its version and dates as ``earlier`` (as ``probes.record`` does for a row's own next read), and the technology it gave the host goes with
    it. Rows worked out from the port scan's stored text follow the port row (``version_sources._store_derived``). Returns whether a row moved."""
    from cveFeed import service_records, tech_links, version_sources
    from cveFeed.models import ProbeObservation
    said, roles = {}, set()
    for r in found:
        key, _name, _vendor, _cpe, role = service_records.identify(r['label'])
        if role == 'app' or (role == 'server' and r['kind'] == 'product'):
            said[key] = said.get(key) or r['version']
            roles.add(role)
    named = {service_records.identify(r['label'])[0] for r in found}
    if not said:
        return False
    rows = list(ProbeObservation.objects.filter(project_id=sub.target_domain.project_id, host=sub.name.lower().rstrip('.'), port=port, kind__in=('version', 'runtime')))
    known = [(row, service_records.identify(row.product)) for row in rows]
    # what answers today was first read here then
    since = {role: min((row.first_seen for row, names in known if names[0] in said and names[4] == role), default=now) for role in ('server', 'app')}
    held = [(row, names) for row, names in known if row.version and row.outcome == 'found' and row.probe != PROBE and row.probe not in version_sources.derived_probes()
            and row.observed_at < now - RETIRE_AFTER]
    gone, replaced = [], _retire_port(sub, port, said, roles, now)

    def take(row, other):
        gone.append((row.product, row.version))
        row.evidence = {**(row.evidence if isinstance(row.evidence, dict) else {}),
                        'earlier': {'version': row.version, 'read_at': row.observed_at.isoformat(), 'omitted_at': now.isoformat()}, 'replaced': other}
        row.version, row.outcome = '', 'hidden'
        row.save(update_fields=['version', 'outcome', 'evidence'])
    for row, (key, _name, _vendor, _cpe, role) in held:
        if role not in ('server', 'app', 'service'):
            continue
        # read lately: gone only where another product of its kind answers that was not beside it: Tomcat stands behind the nginx that speaks for it
        lately = row.observed_at >= now - UNSAID_AFTER
        if lately and (key in said or role not in roles or since.get(role, now) <= row.observed_at):
            continue
        replaced = replaced or (role == 'server' and key not in said)
        take(row, key not in said)
    for row, (key, _name, _vendor, _cpe, role) in held if replaced else ():
        if role in ('runtime', 'module', 'framework') and row.outcome == 'found' and key not in named and row.observed_at < since['server']:
            if row.kind == 'runtime':
                gone.append((row.product, row.version))
                row.delete()  # a runtime row with no version says that the runtime is there
            else:
                take(row, True)
    tech_links.drop_unstated(sub, gone)
    return bool(gone) or replaced


def _retire_port(sub, port, said, roles, now):
    """Take the port scan's product off the port row when the port answers as another one (``said``) and the scan does not contradict it: it asked again after
    that text and got no name, or nothing repeated the text for two weekly rounds. A scan that names nothing leaves the last text in place
    (``port_inventory._persist_ports``), so an nginx 1.18.0 replaced by an Apache nmap cannot name stayed for good, dated today. Only where one address of the
    name has the port: an answer by name does not say which of several gave it. Returns whether a product went."""
    from cveFeed import port_inventory, service_records, source_versions
    from cveFeed.correlation import split_port_product
    from startScan.models import open_ports
    rows = [p for ip in sub.ip_addresses.all() for p in open_ports(ip) if p.number == port]
    if len(rows) != 1 or not (rows[0].product or '').strip():
        return False
    row = rows[0]
    product, version, _rest = split_port_product(row.product, row.version)
    key, _name, _vendor, _cpe, role = service_records.identify(product)
    if role not in roles or key in said:
        return False
    read_at, extra = source_versions.text_date(row), row.extra if isinstance(row.extra, dict) else {}
    asked = extra.get('asked')
    again = isinstance(asked, (int, float)) and read_at is not None and asked > (read_at + RETIRE_AFTER).timestamp()
    if read_at is None or not (again or read_at < now - UNSAID_AFTER):
        return False
    port_inventory.forget_product(row, {'product': product, 'version': version, 'read_at': read_at.isoformat(), 'replaced_at': now.isoformat()})
    return True
