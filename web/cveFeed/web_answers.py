"""One answer of a web port for every check that wants the page: the once a day rule of ``cveFeed.web_identity``, whose answer it is, and the host's Server header.

The web route check asks the front page, the error page probe (``cveFeed.probes``) a path no site serves, and the web identity read both. Each kept its own
time, so one host could be asked the same page twice in a day. Now:

* the route check's front page (``RouteAuth``: status, kept headers, title) stands for the identity read's front page (``front_page``);
* a version probe that asks the front page of a port and the identity read never ask it on the same day: whoever is second leaves it out (``front_asked``,
  ``probes.without_shared_pages``). A Sentinel hands back what a probe's rules found and not the page, so its answer cannot stand for the page;
* a version source entry that wants the front page takes the identity read's answer of the same day (``held_answer``: the title of an AI server);
* the error page the identity read got is read by the error page probe's own rules (``probes.read_error_page``) and kept (``error_answer``), and the probe
  leaves the page to that read (``probes.without_shared_pages``);
* a port the error page probe asked itself in the last day waits for its identity read until that day is over (``asked_today``).

**Whose answer it is.** Port 80 often sends every visitor to 443. A Sentinel built before the ``own_port`` word follows that redirect and hands back what 443
said as the answer of port 80, and nothing in it says so. What the server itself knows is the route check, which follows no redirect: its front page says
whether a port answers for itself or leads away (``leads_away``). An answer without ``own_port`` is believed only for a port that answers for itself, page by
page (``placed_each``: port 80 may answer "/" for a health check and send every other path to 443), or where the port scan read the same application on
that port (``named_there``). A port that leads away is not asked at all: every page of it is another port's.

``fill_webserver`` writes the Server header into ``Subdomain.webserver``. The field was only ever written from the discovery scanner's HTTP_RESPONSE events,
and bbot leaves those out of its output by default (``omit_event_types``), so it was empty on every host.
"""
import html
import re
from datetime import timedelta
from functools import reduce
from operator import or_
from urllib.parse import urljoin, urlsplit

from django.utils import timezone

from cveFeed import whole_text

SHARED_FOR = timedelta(hours=24)  # a page read this recently, by any check, is not asked again
ROUTE_FOR = timedelta(days=8)     # how long the route check's front page says where a port leads: that check is weekly
PAGE = 200                        # hosts per query
SITE_PROBES = ('wordpress-detect', 'html-libraries')  # what these read belongs to the site of the name, not to a port (the Sentinel has the same list)


def _host(sub):
    return sub.name.lower().rstrip('.')


def front_probes():
    """The version probes that ask a port's front page."""
    from cveFeed.probes import PROBES
    return {p['id'] for p in PROBES if p['family'] == 'http' and any(path == '/' for _method, path in p['requests'])} | {'wordpress-detect'}


def prefetch(subs, now=None):
    """Give each of ``subs`` what the reads of its web ports left: its stored answers (``_web_answers``) and the route check's last front pages
    (``_front_routes``), both by port, and the ports whose error page or front page a probe asked in the last day (``_error_asked``, ``_front_asked``). Three
    queries for a page of hosts."""
    from django.db.models import Q

    from cveFeed.models import ProbeObservation, RouteAuth, ServiceRun
    from cveFeed.probes import SERVICE, _port_of_base
    from cveFeed.web_identity import ANSWER_PROBE
    now = now or timezone.now()
    fronted = front_probes()
    subs = [s for s in subs if getattr(s, 'target_domain_id', None) is not None]
    for start in range(0, len(subs), PAGE):
        page = subs[start:start + PAGE]
        projects, names = {s.target_domain.project_id for s in page}, {_host(s) for s in page}
        answers, routes, asked, front = {}, {}, {}, {}
        for row in ProbeObservation.objects.filter(project_id__in=projects, host__in=names, probe=ANSWER_PROBE):
            answers.setdefault((row.project_id, row.host), {})[row.port] = row
        for row in RouteAuth.objects.filter(project_id__in=projects, host__in=names, path='/', checked_at__gte=now - ROUTE_FOR, http_status__gt=0).only(
                'project_id', 'host', 'url', 'http_status', 'title', 'checked_at', 'evidence', 'redirect_to').order_by('checked_at', 'id'):
            routes.setdefault((row.project_id, row.host), {})[_port_of_base(row.url)] = row
        runs = ServiceRun.objects.filter(reduce(or_, (Q(asset__startswith=f'{name}|') for name in names)), service=SERVICE, project_id__in=projects,
                                         status='done', finished_at__gte=now - SHARED_FOR)
        for project_id, asset in runs.values_list('project_id', 'asset'):
            host, probe, base = (asset.split('|', 2) + ['', ''])[:3]
            held = asked if probe == 'error-page' else front if probe in fronted else None
            if held is not None:
                held.setdefault((project_id, host), set()).add(_port_of_base(base))
        for sub in page:
            key = (sub.target_domain.project_id, _host(sub))
            sub._web_answers, sub._front_routes = answers.get(key, {}), routes.get(key, {})
            sub._error_asked, sub._front_asked = asked.get(key, set()), front.get(key, set())


def stored(sub):
    """``{port: web-answer row}`` of a host."""
    if not hasattr(sub, '_web_answers'):
        sub._web_answers = {}
        prefetch([sub])
    return sub._web_answers


def _route(sub, base):
    """The route check's last front page of ``base`` (a ``RouteAuth`` row of the last ``ROUTE_FOR``), or None."""
    from cveFeed.probes import _port_of_base
    stored(sub)
    return getattr(sub, '_front_routes', {}).get(_port_of_base(base))


def route_headers(route):
    """The response headers a route check row keeps, each whole: its two fields of their own are cut shorter than the headers it lists."""
    ev = route.evidence if isinstance(route.evidence, dict) else {}
    headers = whole_text.headers(ev['headers']) if isinstance(ev.get('headers'), dict) else {}
    for name, key in (('server', 'server'), ('x-powered-by', 'powered_by')):
        if ev.get(key) and not headers.get(name):
            headers[name] = whole_text.whole(ev[key], whole_text.ROUTE_FIELD)
    return {k: v for k, v in headers.items() if v}


def front_page(sub, base):
    """The front page the web route check got from ``base`` in the last day, as an answer of the identity read (status, kept headers, title), or None. For a
    port that leads away its last look stands whatever its age: the port is not asked again (``web_identity.store``)."""
    route = _route(sub, base)
    if route is None or (route.checked_at < timezone.now() - SHARED_FOR and not leads_away(sub, base)):
        return None
    title = whole_text.whole(route.title, 300)
    return {'path': '/', 'status': route.http_status, 'headers': route_headers(route), 'shared': 'web route check',
            'text': f'<title>{html.escape(title)}</title>' if title else ''}


def _origin(url):
    parts = urlsplit(url)
    return parts.scheme, (parts.hostname or '').lower().rstrip('.'), parts.port or {'http': 80, 'https': 443}.get(parts.scheme)


def leads_away(sub, base):
    """Whether ``base`` answers its front page with a redirect to another scheme, host or port, as the web route check saw it: True, False, or None when it
    did not look or cannot say where the redirect goes."""
    route = _route(sub, base)
    if route is None:
        return None
    if not 300 <= (route.http_status or 0) < 400:
        return False
    target = route.redirect_to or (route.evidence.get('redirect_to') if isinstance(route.evidence, dict) else '') or ''
    if not target:
        return None
    try:
        return _origin(urljoin(base.rstrip('/') + '/', target)) != _origin(base)
    except ValueError:
        return None


def _others(sub, base):
    """The host's other web ports that a visitor of ``base`` could have been sent to: ``(any of them, one that speaks TLS)``."""
    from cveFeed import route_auth
    origin = _origin(base)
    others = [b for b in route_auth.web_bases(sub, limit=None) if _origin(b) != origin]
    return bool(others), any(b.startswith('https:') for b in others)


def stays(sub, base):
    """Whether every path of ``base`` answers for itself as far as the server can tell without the Sentinel's word: the web route check saw the port answer its
    front page itself, and there is no other web port it could send a path to. A TLS port is sent nowhere but to another TLS port: no server sends a visitor
    from https back to http."""
    if leads_away(sub, base) is not False:
        return False
    some, tls = _others(sub, base)
    return not some or (base.startswith('https:') and not tls)


def placed_each(sub, base, own_port=False, requests=(), answers=()):
    """For each of ``answers`` (to ``requests``) read from ``base``, whether it is that port's own. ``own_port``: the Sentinel said so. Without its word the route
    check must have seen the port answer for itself. An answer whose Server header is not the one it saw there came from somewhere else for all the server can
    tell. The front page with the same header is the port's own; a page the route check did not ask is, when the port has nowhere to send it (``stays``) or
    when the header they share names a release: a bare "nginx" on 80 and on 443 says nothing, and port 80 may answer "/" and send every other path to 443."""
    from cveFeed.version_catalogue import COMMON_HEADERS
    if own_port:
        return [True] * len(answers)
    if leads_away(sub, base) is not False:
        return [False] * len(answers)
    seen, fixed = route_headers(_route(sub, base)).get('server', ''), stays(sub, base)
    size = whole_text.ROUTE_FIELD // 2  # the two are cut at different lengths
    out = []
    for n, answer in enumerate(answers):
        request = requests[n] if n < len(requests) else None
        if not isinstance(answer, dict) or not answer.get('status') or answer.get('error'):
            out.append(True)  # nothing was read, so there is nothing to place
            continue
        asked = request is None or 'server' in (request.headers or COMMON_HEADERS)
        said = (answer.get('headers') or {}).get('server', '') if asked else ''
        same = said[:size] == seen[:size]
        if asked and said and not same:
            out.append(False)
        elif request is not None and request.path == '/' and asked:
            out.append(same)
        else:
            out.append(fixed or bool(asked and same and re.search(r'/\d', seen)))
    return out


def placed(sub, base, own_port=False, requests=(), answers=()):
    """Whether all of ``answers`` are the asked port's own (``placed_each``); with no answers given, whether its front page is."""
    if not answers:
        return own_port or leads_away(sub, base) is False
    return all(placed_each(sub, base, own_port, requests, answers))


def named_there(sub, base, label):
    """Whether the port scan itself read the application ``label`` on the port of ``base``, and on no other port of the host: what a Sentinel that follows
    redirects read of it (Docker's /version on 2375, Grafana's /api/health on 3000) is that port's. Never for a web server: every port may run one."""
    from cveFeed import service_records
    from cveFeed.probes import _port_of_base
    from startScan.models import open_ports
    key, _name, _vendor, _cpe, role = service_records.identify(label)
    if role in ('server', 'edge', 'runtime', 'module') or leads_away(sub, base):
        return False
    ports = {p.number for ip in sub.ip_addresses.all() for p in open_ports(ip)
             if (p.product or '').strip() and (p.extra or {}).get('method') != 'table' and service_records.identify(p.product)[0] == key}
    return ports == {_port_of_base(base)}


def asked_today(sub, base):
    """Whether the error page probe asked ``base`` for its error page in the last day."""
    from cveFeed.probes import _port_of_base
    stored(sub)
    return _port_of_base(base) in getattr(sub, '_error_asked', ())


def front_asked(sub, base):
    """Whether a version probe asked ``base`` for its front page in the last day."""
    from cveFeed.probes import _port_of_base
    stored(sub)
    return _port_of_base(base) in getattr(sub, '_front_asked', ())


def held_answer(sub, base, request):
    """The answer to ``request`` (``version_catalogue.Request``) of a version source entry when it wants the front page and the identity read asked ``base``
    for it in the last day: cut from the page it kept, or ``{'error': 'asked today'}`` where what it kept cannot tell (the page went on, or the request
    wants a header that read did not name). None: nobody asked it today, so the entry does."""
    from cveFeed.probes import _port_of_base
    from cveFeed.web_identity import FRONT_HEADERS
    row = stored(sub).get(_port_of_base(base)) if request.path == '/' else None
    front = row.evidence.get('front') if row is not None and isinstance(row.evidence, dict) and row.observed_at >= timezone.now() - SHARED_FOR else None
    if not isinstance(front, dict):
        return None
    unread = {'path': '/', 'status': 0, 'error': 'asked today'}
    if not front.get('status') or request.read not in ('text', 'headers') or set(request.headers) - set(FRONT_HEADERS):
        return unread
    text = str(front.get('text') or '')
    if request.read == 'text' and request.find:
        at = text.find(request.find)
        if at < 0 and front.get('cut'):
            return unread
        text = text[at:] if at >= 0 else ''
    return {'path': '/', 'status': front.get('status') or 0, 'content_type': 'text/html', 'headers': front.get('headers') or {}, 'text': text,
            **({'cut': True} if front.get('cut') else {})}


def error_answer(project_id, host, base, now=None):
    """The error page the identity read got from ``base`` in the last day (``{'path', 'status', 'headers', 'text'}``: the excerpt it kept), or None."""
    from cveFeed.models import ProbeObservation
    from cveFeed.probes import _port_of_base
    from cveFeed.web_identity import ANSWER_PROBE, ERROR_PATH
    row = ProbeObservation.objects.filter(project_id=project_id, host=host.lower().rstrip('.'), probe=ANSWER_PROBE, port=_port_of_base(base),
                                          observed_at__gte=(now or timezone.now()) - SHARED_FOR).first()
    held = row.evidence.get('error_page') if row is not None and isinstance(row.evidence, dict) else None
    if not isinstance(held, dict):
        return None
    return whole_text.answer({'path': ERROR_PATH, 'status': held.get('status') or 0, 'headers': held.get('headers') or {}, 'text': str(held.get('text') or ''),
                              **({'cut': True} if held.get('cut') else {})})


# ----------------------------------------------------------------------------- the host's Server header

_RAW_SERVER = re.compile(r'(?mi)^server: (.{1,300})$')


def _server_of(row):
    """The Server header a stored answer holds (an earlier build kept it in the raw text only)."""
    ev = row.evidence if isinstance(row.evidence, dict) else {}
    found = _RAW_SERVER.search(str(ev.get('raw') or ''))
    return whole_text.whole(str(ev.get('server') or '') or (found.group(1).strip() if found else ''), whole_text.HEADER)


def fill_webserver(subs, read=()):
    """Write the Server header of each host's first web port that sent one into ``webserver``, from the stored answers and the route check's front pages: a
    host row is new with every scan, so the field is filled again on each. ``read``: the names asked just now, whose value is replaced; any other host keeps
    the value it has. Returns how many rows changed."""
    from cveFeed.models import RouteAuth
    from cveFeed.probes import _port_of_base
    from cveFeed.web_identity import bases
    from startScan.models import Subdomain
    read, changed = {n.lower().rstrip('.') for n in read}, []
    subs = [s for s in subs if s.target_domain_id is not None and (not s.webserver or _host(s) in read)]
    prefetch([s for s in subs if not hasattr(s, '_web_answers')])
    for start in range(0, len(subs), PAGE):
        page, routes = subs[start:start + PAGE], {}
        for row in RouteAuth.objects.filter(project_id__in={s.target_domain.project_id for s in page}, host__in={_host(s) for s in page}, path='/',
                                            retired_at__isnull=True).only('project_id', 'host', 'url', 'evidence'):
            routes.setdefault((row.project_id, row.host), {})[_port_of_base(row.url)] = route_headers(row).get('server', '')
        for sub in page:
            answers, fronts = stored(sub), routes.get((sub.target_domain.project_id, _host(sub)), {})
            values = (v for n in map(_port_of_base, bases(sub)) for v in (_server_of(answers[n]) if n in answers else '', fronts.get(n, '')))
            value = next((v for v in values if v), '')[:1000]
            if value and value != sub.webserver:
                sub.webserver = value
                changed.append(sub)
    if changed:
        Subdomain.objects.bulk_update(changed, ['webserver'], batch_size=500)
    return len(changed)
