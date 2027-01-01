"""Auth state per web route: how a route answers an anonymous request (and, when the owner stored a sign-in for the target, how it answers
signed in: see cveFeed.auth_routes).

For each web host a handful of common routes (``/``, ``/login``, ``/admin``, ``/api`` ...) and the paths a discovery saw are asked
once with a plain GET and classified as open, a login page, a session requirement, single sign-on, a redirect or not found.
The anonymous probe is deliberately small: no credentials, no cookies, redirects are never followed, and at most ROUTE_SAMPLE_BYTES of
each body are read. ``classify`` and the planning helpers are pure functions so every rule is unit tested; the requests themselves are a
Sentinel's (``route_probe`` and ``http_probe`` tasks): this module sends nothing.
"""
import logging
import re
from urllib.parse import urljoin, urlparse

from cvengine_scanner import fingerprint, soft404

from cveFeed import js_libraries, php_tells

logger = logging.getLogger(__name__)

SERVICE = 'route-auth'
COMMON_PATHS = ('/', '/login', '/admin', '/admin/', '/api', '/api/', '/dashboard', '/wp-login.php', '/actuator/health',
                '/swagger/index.html')
WEB_PORTS = {80: 'http', 443: 'https', 8080: 'http', 8443: 'https', 8000: 'http', 8008: 'http', 8081: 'http', 8888: 'http',
             9443: 'https', 3000: 'http'}
HTTP_SERVICE_NAMES = ('http', 'https', 'http-proxy', 'http-alt', 'https-alt', 'ssl/http', 'ssl/https')
MAX_BASES_PER_HOST = 2  # prefer 443 then 80, then other web ports by number
MAX_ENDPOINT_PATHS = 12  # EndPoint paths per host, static assets excluded
MAX_URLS_PER_HOST = 20
MAX_URLS_PER_SCAN = 1500
PER_REQUEST_GAP = 0.2  # seconds between two requests to the same host
ROUTE_SAMPLE_BYTES = 64 * 1024
MAX_READ_BYTES = 300 * 1024  # the most any probe reads of one decoded body: a library file (cveFeed.js_libraries.MAX_SCRIPT_BYTES)
# a front page is read further than another route: the script tags of a large WordPress page (the theme's and plugins' scripts sit in its
# footer, 230 KB in) decide which libraries the host serves; a page still longer than this is marked truncated and proves no absence
ROOT_READ_BYTES = MAX_READ_BYTES
MAX_PATH_LENGTH = 200
CHUNK = 500
STATIC_EXT = ('.js', '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.woff', '.woff2', '.map', '.pdf', '.xml', '.txt')
STORED_FIELDS = ('domain_id', 'host', 'path', 'auth_state', 'http_status', 'redirect_to', 'provider', 'title', 'evidence',
                 'checked_at', 'sensitive', 'sensitive_items', 'sensitive_score', 'content_type', 'retired_at', 'zombie_since', 'previous_state')

# (host regex, vendor label, optional path regex that must also match)
SSO_PROVIDERS = (
    (re.compile(r'^(login\.microsoftonline\.com|login\.microsoft\.com|[^.]+\.b2clogin\.com)$', re.I), 'Entra ID', None),
    (re.compile(r'^accounts\.google\.com$', re.I), 'Google', None),
    (re.compile(r'(^|\.)(okta\.com|oktapreview\.com|okta-emea\.com)$', re.I), 'Okta', None),
    (re.compile(r'(^|\.)auth0\.com$', re.I), 'Auth0', None),
    (re.compile(r'(^|\.)onelogin\.com$', re.I), 'OneLogin', None),
    (re.compile(r'(^|\.)(pingidentity\.com|pingone\.com)$', re.I), 'Ping', None),
    (re.compile(r'(^|\.)duosecurity\.com$', re.I), 'Duo', None),
    (re.compile(r'(^|\.)cloudflareaccess\.com$', re.I), 'Cloudflare Access', None),
    (re.compile(r'^login\.salesforce\.com$', re.I), 'Salesforce', None),
    (re.compile(r'^github\.com$', re.I), 'GitHub', re.compile(r'^/login/oauth', re.I)),
)
SSO_PATH_RE = re.compile(r'/(adfs/ls|saml2?|sso|oauth2?/authorize|openid-connect/auth|auth/realms/|connect/authorize)', re.I)
LOGIN_PATH_RE = re.compile(r'(?:^|[/_-])(login|log-in|signin|sign-in|logon|session/new|wp-login\.php|account/login|user/login|auth)'
                           r'(/|\.|\?|$)', re.I)
# '[^<>]' stops each scan at the next tag, so a body of repeated '<input ' / '<meta ' with no '>' is read in linear time
PASSWORD_INPUT_RE = re.compile(r'<input\b[^<>]{0,1000}?type=["\']?password', re.I)
LOGIN_TITLE_RE = re.compile(r'\b(sign in|log in|login|logon|anmelden|connexion)\b', re.I)
SSO_BODY_RE = re.compile(r'(okta-sign-in|auth0|keycloak|SAMLRequest|microsoftonline|Sign in with (Microsoft|Google|Okta)|'
                         r'login\.microsoftonline)', re.I)
SSO_BODY_PROVIDER = (('okta', 'Okta'), ('auth0', 'Auth0'), ('keycloak', 'Keycloak'), ('samlrequest', 'SAML'),
                     ('microsoft', 'Entra ID'), ('google', 'Google'))
META_REFRESH_RE = re.compile(r'<meta\b[^<>]{0,1000}?http-equiv=["\']?refresh[^<>]{0,1000}?content=["\'][^"\'<>]{0,1000}?url=([^"\'<>\s]+)', re.I)


def page_title(text):
    """The first <title> of ``text``, whitespace collapsed and clipped. Found with plain string searches (one pass, no backtracking):
    a body of repeated '<title' with no '>' or '</title>' cost a regex quadratic time."""
    lowered = text.lower()
    start = lowered.find('<title')
    while start != -1:
        after = start + len('<title')
        if after < len(lowered) and lowered[after] not in '> \t\r\n/':  # <titles>, not <title>
            start = lowered.find('<title', after)
            continue
        open_end = lowered.find('>', after)
        if open_end == -1:
            return ''
        close = lowered.find('</title', open_end + 1)
        if close == -1:
            return ''
        return re.sub(r'\s+', ' ', text[open_end + 1:close]).strip()[:300]
    return ''


# ----------------------------------------------------------------------------- planning (pure)

def _is_ipv6(host):
    return ':' in host


def _base(scheme, host, port):
    default = 443 if scheme == 'https' else 80
    name = f'[{host}]' if _is_ipv6(host) else host
    return f'{scheme}://{name}' + ('' if port == default else f':{port}')


def web_bases(sub, limit=MAX_BASES_PER_HOST):
    """Base URLs (scheme, host name, port) a prefetched Subdomain (``ip_addresses__ports``) serves web pages on: from its
    ``http_url`` and from every open port that looks like HTTP. The URL carries the hostname (virtual hosts), not the IP. At
    most ``limit`` (MAX_BASES_PER_HOST; None for all of them), 443 first, then 80, then the other web ports by number."""
    host = (sub.name or '').strip().lower()
    if not host:
        return []
    found = set()
    if sub.http_url:
        parsed = urlparse(sub.http_url)
        if parsed.scheme in ('http', 'https') and parsed.hostname:
            found.add((parsed.scheme, parsed.port or (443 if parsed.scheme == 'https' else 80)))
    from startScan.models import open_services

    from cveFeed import safe_tools
    for ip in sub.ip_addresses.all():
        for port in open_services(ip):
            if (getattr(port, 'protocol', '') or '') not in ('', 'tcp'):  # a web service is open TCP
                continue
            service, product = (port.service_name or '').lower(), (port.product or '').lower()
            if port.number in WEB_PORTS or service in HTTP_SERVICE_NAMES or 'http' in product:
                # nmap names a TLS web service "http" with tunnel="ssl", so the service name alone sends 8444 or 10443 a plain-HTTP request
                https = ('https' in service or 'ssl' in service or WEB_PORTS.get(port.number) == 'https'
                         or (getattr(port, 'extra', None) or {}).get('tunnel') == 'ssl')
                found.add(('https' if https else 'http', port.number))
    found = {(scheme, number) for scheme, number in found if not safe_tools.syn_only(number)}  # an industrial port gets no request, whatever answered there before
    order = sorted(found, key=lambda sp: (0 if sp[1] == 443 else 1 if sp[1] == 80 else 2, sp[1], sp[0]))
    return [_base(scheme, host, port) for scheme, port in order[:limit]]


def set_aside_roots(sub):
    """The front pages of a host's web ports (``WEB_PORTS``) that were set aside (cveFeed.port_flood): the port scan asked them by address and heard
    nothing, but a site behind a load balancer may answer only when it is asked by its host name."""
    from cveFeed.port_flood import sort_ports
    host = (sub.name or '').strip().lower()
    if not host:
        return []
    numbers = {p.number for ip in sub.ip_addresses.all() for p in sort_ports(ip.ports.all())[1] if p.number in WEB_PORTS}
    asked = set(web_bases(sub, limit=None))
    return [base + '/' for n in sorted(numbers) if (base := _base(WEB_PORTS[n], host, n)) not in asked]


def _clean_path(url):
    path = urlparse(url).path or '/'
    if len(path) > MAX_PATH_LENGTH or path.lower().endswith(STATIC_EXT):
        return None
    return path


def route_paths(endpoint_urls, priority_paths=()):
    """The common paths plus up to MAX_ENDPOINT_PATHS distinct paths from a host's EndPoint URLs: static assets and very long
    paths dropped, query strings dropped. ``priority_paths`` (paths a discovery once saw gone, to see whether they answer again) come
    first among them."""
    paths = list(COMMON_PATHS)
    seen, extra = set(paths), []
    for url in list(priority_paths) + list(endpoint_urls):
        path = _clean_path(url)
        if path and path not in seen:
            seen.add(path)
            extra.append(path)
            if len(extra) >= MAX_ENDPOINT_PATHS:
                break
    return paths + extra


def host_urls(bases, paths, limit=MAX_URLS_PER_HOST):
    """Every path on every base, path-major so a cap drops the least common paths first."""
    out = []
    for path in paths:
        for base in bases:
            out.append(base + path)
            if len(out) >= limit:
                return out
    return out


# ----------------------------------------------------------------------------- classification (pure)

def sso_provider(location, base_url=''):
    """The identity provider label when ``location`` (absolute or relative to ``base_url``) points at a known one, or an
    empty string."""
    parsed = urlparse(urljoin(base_url, location))
    host, path = (parsed.hostname or '').lower(), parsed.path or ''
    for host_re, label, path_re in SSO_PROVIDERS:
        if host_re.search(host) and (path_re is None or path_re.search(path)):
            return label
    return ''


def _redirect_state(location, base_url):
    """(state, provider) for a redirect target: single sign-on, a login page, or just a redirect."""
    provider = sso_provider(location, base_url)
    if provider:
        return 'sso', provider
    path = urlparse(urljoin(base_url, location)).path or ''
    if SSO_PATH_RE.search(path):
        return 'sso', ''
    if LOGIN_PATH_RE.search(path):
        return 'session_required', ''
    return 'redirect', ''


def _truncated(probe):
    """Whether the body of a probe answer stopped at the read limit (a page longer than what was read)."""
    if 'truncated' in probe:
        return bool(probe['truncated'])
    size = probe.get('bytes')
    if size is None:
        size = len((probe.get('body') or '').encode('utf-8', 'ignore'))
    return size >= int(probe.get('read_limit') or ROUTE_SAMPLE_BYTES)


_STUB_TITLE_RE = re.compile(r'maintenance|under construction|coming soon|cookie|consent|privacy preferences|just a moment|redirect|loading',
                            re.I)
_JS_REDIRECT_RE = re.compile(r'(?:window|document|top|self)\.location(?:\.href)?\s{0,4}=|location\.(?:replace|assign)\(', re.I)


def _stub_page(body, title, page_scripts):
    """Whether a front page is a stand-in rather than the site: a meta refresh or script redirect, a maintenance, consent or loading page,
    or a page that loads no script of its own. Such a page proves nothing about which libraries the site loads."""
    if META_REFRESH_RE.search(body or '') or _STUB_TITLE_RE.search(title or ''):
        return True
    if not any(entry.get('url') for entry in page_scripts):
        return True
    return len(body or '') < 4096 and bool(_JS_REDIRECT_RE.search(body or ''))


def classify(probe):
    """``(state, evidence)`` for one probe (the dict a Sentinel's route probe returns: status, location, www_authenticate, cookies,
    content_type, body, title, url). ``evidence`` carries the markers matched, the bytes sampled and the cookie names; it
    never carries the body."""
    status = probe.get('status') or 0
    body = probe.get('body') or ''
    evidence = {'markers': [], 'bytes': probe.get('bytes', len(body)), 'cookies': sorted(probe.get('cookies') or [])}
    markers = evidence['markers']
    # what the response says it runs: kept (headers cut short, never the body) so the host record can show it
    for key, field in (('server', 'server'), ('powered_by', 'powered_by')):
        if probe.get(field):
            evidence[key] = str(probe[field])[:100]
    page_url = probe.get('url', '')
    root = (urlparse(page_url).path or '/') == '/'
    scripts = js_libraries.script_sources(body, page_url)[0] if root else []
    # the script names are hints only (a library and a version a file name carries, never a query string); _read_scripts replaces them
    # with what the files themselves state
    found = fingerprint.from_response(probe.get('server', ''), probe.get('powered_by', ''), body, probe.get('content_type', ''),
                                      from_scripts=js_libraries.script_fingerprints(scripts),
                                      headers=probe.get('headers'))
    if probe.get('headers') and root:
        evidence['headers'] = probe['headers']  # the root page's kept response headers: host metadata for the AI and the host page
    # a front page's scripts are the host's: its own page (2xx) or the page it serves for "/" when that is missing (a hosted site's 404
    # still loads its scripts); never an edge's challenge, a redirect or an error
    from cveFeed.probes import challenge_of
    script_root = root and js_libraries.page_status(probe.get('status')) and not challenge_of(probe)
    page_scripts = js_libraries.parse_page(body, page_url) if script_root else []
    if any(entry['url'] for entry in page_scripts):
        evidence['page_scripts'] = {'page': page_url, 'scripts': page_scripts}  # read by _read_scripts, which removes it before anything is stored
    if script_root:
        # the front page was parsed for its scripts: a library no script of it is cannot be this page's, and a ?ver= string a theme's or
        # plugin's script carries is that script's cache-buster (cveFeed.js_libraries.HostLibraries.judge). Only a complete page that is
        # the site itself proves an absence: one cut at the read limit, a redirect stub or a page that loads no script at all does not
        evidence['script_page'] = {**js_libraries.script_page(page_scripts), 'truncated': _truncated(probe),
                                   'stub': _stub_page(body, probe.get('title') or '', page_scripts)}
    if found:
        evidence['fingerprints'] = found
        evidence['fingerprint_names'] = [f['name'] for f in found]  # flat text for search: the dicts also hold the word "source"
        # a link to a .php URL is no evidence of PHP: one elsewhere is dropped, a same-origin one is a lead unless the server confirms PHP (cveFeed.php_tells)
        php_tells.judge_evidence(evidence, probe.get('final_url') or page_url, body)

    def done(state, provider='', redirect_to=''):
        evidence['provider'] = provider
        evidence['redirect_to'] = redirect_to
        return state, evidence

    if status == 401:
        header = (probe.get('www_authenticate') or '').strip()
        scheme = header.split(' ', 1)[0] if header else ''
        evidence['www_authenticate'] = scheme
        if scheme.lower() in ('negotiate', 'ntlm'):
            return done('sso', 'Windows integrated')
        markers.append('401')
        return done('session_required')
    if status == 403:
        markers.append('forbidden')
        evidence['reason'] = 'forbidden'
        return done('session_required')
    if 300 <= status < 400:
        location = (probe.get('location') or '').strip()
        if not location:
            return done('redirect')
        state, provider = _redirect_state(location, probe.get('url', ''))
        markers.append('redirect')
        return done(state, provider, location[:2000])
    if status in (404, 410):
        return done('not_found')
    if 200 <= status < 300 or status == 405:
        title = probe.get('title') or ''
        state, provider = 'open', ''
        if PASSWORD_INPUT_RE.search(body):
            markers.append('password_input')
            state = 'login'
        elif title and LOGIN_TITLE_RE.search(title):
            markers.append('login_title')
            state = 'login'
        match = SSO_BODY_RE.search(body)
        if match:
            markers.append('sso_marker')
            state = 'sso'
            lowered = match.group(0).lower()
            provider = next((label for key, label in SSO_BODY_PROVIDER if key in lowered), '')
        if state == 'open':
            refresh = META_REFRESH_RE.search(body)
            if refresh:
                target, found = refresh.group(1), _redirect_state(refresh.group(1), probe.get('url', ''))
                markers.append('meta_refresh')
                if found[0] != 'redirect':
                    return done(found[0], found[1], target[:2000])
                return done('open')
        return done(state, provider)
    return done('error')


def analyse(result):
    """Everything kept from one probe response: its state and evidence, and the kinds of sensitive data in it (counts and masked
    samples only). The body is read here and dropped, so a 64 KB page is not held until the stage ends."""
    from cveFeed import secrets_catalog, sensitive
    state, evidence = classify(result)
    content_type = (result.get('content_type') or '')[:100]
    body = result.get('body') or ''
    found = sensitive.scan_text(body) if sensitive.is_text(content_type) else {}
    credentials = sensitive.credential_values(body) if any(t in found for t in sensitive.CREDENTIAL_TYPES) else []
    # per credential, its line and the text around it with the value masked (cut here, while the body is in hand): what the secret's detail view shows
    contexts = [secrets_catalog.context_snippet(body, value, secrets_catalog.classify(f'route:{name}', value).kind) for name, value in credentials]
    return {'credentials': credentials,  # raw values for the secrets inventory (_persist), held in memory, never stored
            'credential_context': contexts,
            'status': result.get('status'), 'title': (result.get('title') or '')[:300], 'content_type': content_type,
            'state': state, 'evidence': evidence, 'sensitive': found, 'sensitive_score': sensitive.sensitive_score(found),
            # what the page was, for comparing it with the answer to a path that cannot exist (cvengine_scanner.soft404); held in memory, never stored
            # the front page is never compared with a path that cannot exist (_against_missing_page): no fingerprint, so a 300 KB page is not
            # normalised for nothing
            'fp': (None if (urlparse(result.get('url') or '').path or '/') == '/' else
                   soft404.fingerprint(result, urlparse(result.get('url') or '').path)), 'bytes': result.get('bytes', len(body))}


CATCH_ALL = 'catch_all'  # answers as the server answers for a path that does not exist: no evidence that the route is there


# ----------------------------------------------------------------------------- the stage

def _chunks(items, size=CHUNK):
    items = list(items)
    for i in range(0, len(items), size):
        yield items[i:i + size]


def host_allowed(host, project=None):
    """The SSRF gate: an IP must be one a scanner may touch (``project`` may authorise a tailnet device of its own). A name is not looked up here: the
    Sentinel that runs the probe judges every address it resolves to when it connects (``target_types.blocked_address``)."""
    from targetApp.target_types import IP, classify_target, is_scannable_ip
    if classify_target(host) == IP:
        return is_scannable_ip(host, project=project)
    return bool(str(host or '').strip())


def _retired_endpoints(scan):
    """``{(host, path): (status, scan_id)}`` for the paths an earlier scan of this project saw answer 404 or 410 (newest first,
    at most 5,000 rows): documented as gone, so worth asking again."""
    from startScan.models import EndPoint
    out = {}
    rows = EndPoint.objects.filter(target_domain__project_id=scan.domain.project_id, http_status__in=(404, 410)) \
        .exclude(scan_history=scan).order_by('-id').values_list('subdomain__name', 'http_url', 'http_status', 'scan_history_id')
    for host, url, status, scan_id in rows[:5000]:
        path = _clean_path(url)
        if host and path:
            out.setdefault(((host or '').lower(), path), (status, scan_id))
    return out


def _plan(scan, retired=None):
    """{host: [urls]} for the scan's hosts, in name order, within MAX_URLS_PER_HOST (and the front pages of ``set_aside_roots``) and MAX_URLS_PER_SCAN."""
    from datetime import timedelta

    from django.utils import timezone

    from cveFeed import ledger
    from startScan.models import EndPoint, Subdomain
    endpoints, priority = {}, {}
    for host, url in EndPoint.objects.filter(scan_history=scan).values_list('subdomain__name', 'http_url')[:5000]:
        endpoints.setdefault((host or '').lower(), []).append(url)
    for (host, path) in (retired or {}):
        priority.setdefault(host, []).append(path)
    from cveFeed.exclusions import excluded_names
    banned = excluded_names(scan.domain.project_id)  # hosts the organization excluded for good are never probed
    plan, total = {}, 0
    from cveFeed.bounty_gate import Gate
    gate = Gate(blocked=())  # a bug bounty program's scope: a host it does not name is never probed
    subs = Subdomain.objects.filter(scan_history=scan).prefetch_related('ip_addresses__ports').order_by('name')
    for sub in subs.iterator(chunk_size=CHUNK):
        host = (sub.name or '').strip().lower()
        if not host or host in plan or host.rstrip('.') in banned or gate.refusal(scan.domain.project_id, host, unattended=False):
            continue
        bases, aside = web_bases(sub), set_aside_roots(sub)
        if aside:  # one request each, once per window whether it answered or not: an answer makes the port a service again (port_trim.settle)
            last, due_from = ledger.last_run(SERVICE, aside, scan.domain.project_id), timezone.now() - timedelta(seconds=ledger.ttl(SERVICE))
            aside = [url for url in aside if (at := last.get(ledger._norm(url))) is None or at < due_from]
        if not bases and not aside:
            continue
        urls = (host_urls(bases, route_paths(endpoints.get(host, []), priority.get(host, ()))) + aside)[:max(0, MAX_URLS_PER_SCAN - total)]
        if not urls:
            break
        plan[host] = urls
        total += len(urls)
        if total >= MAX_URLS_PER_SCAN:
            break
    return plan


def _legacy_root_urls(project, urls):
    """The ledger keys of the fresh root routes whose stored evidence names libraries by their script URLs only (recorded before the files
    themselves were read), or that name a library but were read before the page's scripts were recorded (``script_page``, 1.3.3): checked
    again now, inside their window, so the version comes from the file and the page's own scripts are known. Once each."""
    from cveFeed import ledger
    from cveFeed.models import RouteAuth
    roots = [u for u in urls if (urlparse(u).path or '/') == '/']
    if not roots:
        return set()
    rows = RouteAuth.objects.filter(project_id=project, url__in=roots).values_list('url', 'evidence', 'http_status')
    return {ledger._norm(url) for url, evidence, status in rows
            if js_libraries.legacy_roots(evidence) or js_libraries.unrecorded_page(evidence, status)}


def run_route_auth(scan_id, force=False):
    """``_run_route_auth``, then, when the scan's target has a stored sign-in, the routes it covers once more signed in (cveFeed.auth_routes: on the
    built-in scanner, or an external Sentinel the owner allowed, never from this server), recorded beside the anonymous answer in each route's evidence. A target with none runs exactly as before."""
    from cveFeed import auth_routes
    out = _run_route_auth(scan_id, force)
    signed = auth_routes.run_signed_in(scan_id, force)
    if signed is not None:
        out['signed_in'] = signed
    return out


def _run_route_auth(scan_id, force=False):
    """Check how the scan's web routes answer an anonymous GET, on a Sentinel (``route_probe``), and store the result per project route. This server
    sends nothing: with no Sentinel able to take the work the routes stay due. Routes checked inside the TTL (7 days, CVENGINE_TTL_ROUTE_AUTH) are
    not asked again. Returns ``{'routes', 'hosts', 'by_state', 'reused', 'errors'}``. ``force`` (a re-test of changed hosts) ignores the TTL: a
    version or service change on an existing web port must not be judged against yesterday's auth state. The plan is the re-tested hosts' routes
    only, so it stays as bounded as the re-test itself."""
    from django.utils import timezone

    from cveFeed import activity, ledger, scoring
    from cvengine import resources
    from startScan.models import ScanHistory
    scan = ScanHistory.objects.select_related('domain').get(pk=scan_id)
    domain, project = scan.domain, scan.domain.project_id
    empty = {'routes': 0, 'hosts': 0, 'by_state': {}, 'reused': 0, 'errors': 0}
    retired = _retired_endpoints(scan)
    plan = _plan(scan, retired)
    if not plan:
        activity.log('run_check', f'Web route check skipped for {domain.name}: no web services found', project=project, scan_id=scan.id)
        return empty
    host_of = {url: host for host, urls in plan.items() for url in urls}
    all_urls = list(host_of)
    fresh = set() if force else ledger.fresh(SERVICE, all_urls, project)
    fresh -= _legacy_root_urls(project, [u for u in all_urls if ledger._norm(u) in fresh])  # front pages read before 1.3.2: their scripts are read now
    todo = [u for u in all_urls if ledger._norm(u) not in fresh]
    with ledger.claim_many(f'{SERVICE}@{project}', todo) as won:
        won_set = set(won)
        won_urls = [u for u in todo if ledger._norm(u) in won_set]
        if not won_urls:
            activity.log('run_check', f'Web route check for {domain.name}: all {len(all_urls)} routes were checked in the last '
                         f'{ledger.ttl_label(SERVICE)}' if not todo else
                         f'Web route check for {domain.name}: its routes are being checked by another scan',
                         project=project, scan_id=scan.id)
            return {**empty, 'reused': len(fresh)}
        by_host = {}
        for url in won_urls:
            by_host.setdefault(host_of[url], []).append(url)
        probed, errors = {}, {}
        try:
            answered = _remote_routes(scan, by_host)
        except resources.ScannerUnavailable as exc:  # no scanner takes it: nothing was asked, the routes stay due
            message = f'no scanner could take this work ({exc.kind}); the targets stay due until one can'
            logger.warning('route check of scan %s is waiting for a scanner: %s', scan.id, exc)
            activity.log('run_check', f'Web route check for {domain.name} is waiting: {message}', project=project, scan_id=scan.id)
            return {**empty, 'skipped': message}
        for url, result in answered.items():
            if isinstance(result, Exception):
                errors[url] = str(result)[:200]
            else:
                probed[url] = result
        running = activity.log('run_check', f'Checking {len(won_urls)} web routes on {len(by_host)} hosts of {domain.name}',
                               project=project, status='running', scan_id=scan.id)
        stored = _persist(scan, project, probed, now=timezone.now(), retired_endpoints=retired)
        ledger.record(SERVICE, list(probed), project, scan)
        scoring.rescore_quietly(project, list(by_host))
        if errors:
            ledger.record(SERVICE, list(errors), project, scan, status='failed')
        counts = stored['by_state']
        activity.settle(running, 'done', message=(
            f'Checked {len(probed)} web routes on {len(by_host)} hosts of {domain.name}: {counts.get("open", 0)} open, '
            f'{counts.get("login", 0)} login pages, {counts.get("sso", 0)} SSO, {counts.get("session_required", 0)} require a session'
            + (f'; {counts[CATCH_ALL]} answer like a page that does not exist' if counts.get(CATCH_ALL) else '')
            + (f'; {stored["sensitive"]} routes serve sensitive data' if stored['sensitive'] else '')
            + (f'; {len(errors)} could not be reached' if errors else '')), routes=len(probed))
        return {'routes': len(probed), 'hosts': len(by_host), 'by_state': counts, 'reused': len(fresh), 'errors': len(errors),
                'blocked': 0, 'sensitive': stored['sensitive']}


def _remote_routes(scan, by_host):
    """``{url: result or error}``: what a Sentinel's ``route_probe`` tasks answered for the planned routes (``{host: [urls]}``, see
    ``agentapi.probe_dispatch.try_routes``). Raises ``ScannerUnavailable`` when none can take it: this server never asks a route."""
    from agentapi import probe_dispatch
    return probe_dispatch.try_routes(scan.domain.project, scan, by_host)


def _persist(scan, project, probed, now, retired_endpoints=None):
    """Store each probed route (one row per project and URL) and report state flips as auth changes, a route that now says
    not found as retired, and a retired route (or one documented as gone) that answers again as a zombie."""
    from cveFeed import changes
    from cveFeed.models import RouteAuth
    previous = {}
    for part in _chunks(probed):
        previous.update({r.url: r for r in RouteAuth.objects.filter(project_id=project, url__in=part)})
    _judge_php_links(project, probed)
    new_rows, old_rows, by_state = [], [], {}
    for url, result in probed.items():
        from cveFeed import sensitive as sensitive_data
        state, evidence = result['state'], result['evidence']
        found, listed = sensitive_data.split_items(result['sensitive'])  # the values go to the encrypted column only
        host = urlparse(url).hostname or ''
        fields = {'domain_id': scan.domain_id, 'host': host.lower(), 'path': (urlparse(url).path or '/')[:500], 'auth_state': state,
                  'http_status': result.get('status'), 'redirect_to': evidence.get('redirect_to', '')[:2000],
                  'provider': evidence.get('provider', '')[:100], 'title': result['title'], 'evidence': evidence,
                  'checked_at': now, 'sensitive': found, 'sensitive_items': listed, 'sensitive_score': result['sensitive_score'],
                  'content_type': result['content_type']}
        row = previous.get(url)
        by_state[state] = by_state.get(state, 0) + 1
        status = result.get('status') or 0
        answers = 200 <= status < 300
        after = {'url': url, 'auth_state': state, 'http_status': status}
        if row is None:
            new_row = RouteAuth(project_id=project, url=url, **fields)
            gone = (retired_endpoints or {}).get((host.lower(), fields['path']))
            if gone and answers:
                new_row.zombie_since = now
                changes.record_route_change('zombie_route', project, scan.domain_id, scan.id, host.lower(),
                                            {'endpoint_status': gone[0], 'scan_id': gone[1]}, after)
            new_rows.append(new_row)
            continue
        was, was_sensitive = row.auth_state, set(row.sensitive or {})
        explained = False  # a retirement or a zombie says more than the plain state change would
        for key, value in fields.items():
            setattr(row, key, value)
        if set(found) - was_sensitive:
            changes.record_sensitive_change(project, scan.domain_id, scan.id, host.lower(), url, was_sensitive, found)
        if was not in ('not_found', 'error') and state == 'not_found':
            row.retired_at, row.previous_state, explained = now, was, True
            changes.record_route_change('route_retired', project, scan.domain_id, scan.id, host.lower(),
                                        {'auth_state': was, 'url': url}, after)
        elif row.retired_at is not None and answers:
            explained = True
            if row.zombie_since is None:
                row.zombie_since = now
                changes.record_route_change('zombie_route', project, scan.domain_id, scan.id, host.lower(),
                                            {'retired_at': row.retired_at.isoformat(), 'url': url}, after)
        elif row.zombie_since is not None and not answers:
            row.zombie_since = None
        old_rows.append(row)
        if was != state and not explained and state != CATCH_ALL:  # a reading corrected (the server answers every path alike), nothing changed on the server
            changes.record_auth_change(project, scan.domain_id, scan.id, host.lower(), url, was, state,
                                       {'http_status': result.get('status'), 'provider': evidence.get('provider', '')})
    for part in _chunks(new_rows):
        RouteAuth.objects.bulk_create(part, ignore_conflicts=True)
    for part in _chunks(old_rows):
        RouteAuth.objects.bulk_update(part, list(STORED_FIELDS), batch_size=CHUNK)
    link_technologies(scan, probed)
    _feed_inventory(scan, project, probed, now)
    return {'by_state': by_state, 'sensitive': sum(1 for r in probed.values() if r['sensitive_score'] > 0)}


def _feed_inventory(scan, project, probed, now):
    """The credentials each probed body served go to the secrets inventory (cveFeed.secrets_inventory), fingerprinted and masked there; a route read
    again that no longer serves one retires its route occurrence. The raw values are dropped from ``probed`` here, whatever happens."""
    from cveFeed import secrets_inventory
    seen = {}
    for url, result in probed.items():
        values = result.pop('credentials', None) or []
        contexts = result.pop('credential_context', None) or []
        seen[url] = set()
        try:
            seen[url].update(row.id for row in secrets_inventory.from_route(project, scan.domain_id, scan.id, url, values, now=now, contexts=contexts))
        except Exception:  # noqa: BLE001 - an inventory problem must not lose the route check
            logger.exception('could not file the credentials served on %s in the secrets inventory', url)
    try:
        secrets_inventory.retire_missing(project, 'route', seen, now=now)
    except Exception:  # noqa: BLE001
        logger.exception('could not retire route secrets of project %s', project)


def _judge_php_links(project, probed):
    """Apply ``cveFeed.php_tells`` to every answer's evidence before it is stored or read for technologies: a Sentinel reports PHP for any page that
    links to a ``.php`` URL (``page:.php link``), and the server keeps that as a lead unless the host confirms PHP itself, on one of the routes just
    checked or one stored for it (a 2xx answer, not a catch-all, with an X-Powered-By or Server header naming PHP or a PHPSESSID cookie)."""
    from cveFeed.models import RouteAuth
    hosts = {(urlparse(url).hostname or '').lower() for url, result in probed.items()
             if any(php_tells.is_link_tell(f.get('name'), f.get('source')) for f in (result.get('evidence') or {}).get('fingerprints') or [] if isinstance(f, dict))}
    hosts.discard('')
    if not hosts:
        return
    stored = [(row.url, {'status': row.http_status, 'state': row.auth_state, 'evidence': row.evidence or {}})
              for row in RouteAuth.objects.filter(project_id=project, host__in=sorted(hosts), retired_at__isnull=True).exclude(url__in=list(probed))]
    confirmed = php_tells.host_confirmation([*probed.items(), *stored])
    for url, result in probed.items():
        host = (urlparse(url).hostname or '').lower()
        if host in hosts and isinstance(result.get('evidence'), dict):
            php_tells.judge_evidence(result['evidence'], url, confirmed=confirmed.get(host, ''))


def link_technologies(scan, probed):
    """Record what each host's front page says it runs (see cvengine_scanner.fingerprint) as the host's technologies in this scan, so the
    correlation engine reads a PHP version from an X-Powered-By header like any other detected technology. Only the root page of a
    host speaks for the host; a name already on the host is confirmed (its link's time, source ``route``: cveFeed.tech_links). Returns the number of links added."""
    from cveFeed import tech_links, tech_rows
    from startScan.models import Subdomain, Technology
    names = {}
    for url, result in probed.items():
        parsed = urlparse(url)
        if (parsed.path or '/') != '/' or not parsed.hostname:
            continue
        for found in (result.get('evidence') or {}).get('fingerprints') or []:
            names.setdefault(parsed.hostname.lower(), set()).add(found['name'])
    if not names:
        return 0
    cache, added = {}, 0
    for sub in Subdomain.objects.filter(scan_history_id=scan.id, name__in=list(names)):
        techs = []
        for name in sorted(names.get(sub.name.lower(), ())):
            if name not in cache:
                cache[name] = Technology.objects.filter(name=name).first() or tech_rows.create(name)
            techs.append(cache[name])
        added += tech_links.link_host(sub, techs, tech_links.ROUTE)  # source route; a name the host already has is confirmed (its link's time)
    return added
