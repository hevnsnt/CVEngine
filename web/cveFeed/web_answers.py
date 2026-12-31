"""One answer of a web port for every check that wants the page: the once a day rule of ``cveFeed.web_identity``, and the host's Server header.

The web route check asks the front page, the error page probe (``cveFeed.probes``) a path no site serves, and the web identity read both. Each kept its own
time, so one host could be asked the same page twice in a day. Now:

* the route check's front page (``RouteAuth``: status, kept headers, title) stands for the identity read's front page (``front_page``);
* the error page the identity read got is read by the error page probe's own rules (``probes.read_error_page``) and kept (``error_answer``), and the probe
  leaves the page to that read (``probes.without_shared_pages``);
* a port the error page probe asked itself in the last day waits for its identity read until that day is over (``asked_today``): a Sentinel hands back what
  the probe's rules found and not the page, so its answer cannot stand for the page.

``fill_webserver`` writes the Server header into ``Subdomain.webserver``. The field was only ever written from the discovery scanner's HTTP_RESPONSE events,
and bbot leaves those out of its output by default (``omit_event_types``), so it was empty on every host.
"""
import html
import re
from datetime import timedelta
from functools import reduce
from operator import or_

from django.utils import timezone

SHARED_FOR = timedelta(hours=24)  # a page read this recently, by any check, is not asked again
TEXT_CUT = 1000                   # an excerpt this long was cut (the Sentinel hands back 1,024 characters of a page)
PAGE = 200                        # hosts per query


def _host(sub):
    return sub.name.lower().rstrip('.')


def prefetch(subs, now=None):
    """Give each of ``subs`` what the reads of its web ports left: its stored answers (``_web_answers``), the route check's front pages of the last day
    (``_front_pages``), both by port, and the ports the error page probe asked in the last day (``_error_asked``). Three queries for a page of hosts."""
    from django.db.models import Q

    from cveFeed.models import ProbeObservation, RouteAuth, ServiceRun
    from cveFeed.probes import SERVICE, _port_of_base
    from cveFeed.web_identity import ANSWER_PROBE
    since = (now or timezone.now()) - SHARED_FOR
    subs = [s for s in subs if getattr(s, 'target_domain_id', None) is not None]
    for start in range(0, len(subs), PAGE):
        page = subs[start:start + PAGE]
        projects, names = {s.target_domain.project_id for s in page}, {_host(s) for s in page}
        answers, fronts, asked = {}, {}, {}
        for row in ProbeObservation.objects.filter(project_id__in=projects, host__in=names, probe=ANSWER_PROBE):
            answers.setdefault((row.project_id, row.host), {})[row.port] = row
        for row in RouteAuth.objects.filter(project_id__in=projects, host__in=names, path='/', checked_at__gte=since, http_status__gt=0).only(
                'project_id', 'host', 'url', 'http_status', 'title', 'checked_at', 'evidence'):
            fronts.setdefault((row.project_id, row.host), {})[_port_of_base(row.url)] = row
        runs = ServiceRun.objects.filter(reduce(or_, (Q(asset__startswith=f'{name}|error-page|') for name in names)), service=SERVICE, project_id__in=projects,
                                         status='done', finished_at__gte=since)
        for project_id, asset in runs.values_list('project_id', 'asset'):
            host, _probe, base = asset.split('|', 2)
            asked.setdefault((project_id, host), set()).add(_port_of_base(base))
        for sub in page:
            key = (sub.target_domain.project_id, _host(sub))
            sub._web_answers, sub._front_pages, sub._error_asked = answers.get(key, {}), fronts.get(key, {}), asked.get(key, set())


def stored(sub):
    """``{port: web-answer row}`` of a host."""
    if not hasattr(sub, '_web_answers'):
        sub._web_answers = {}
        prefetch([sub])
    return sub._web_answers


def front_page(sub, base):
    """The front page the web route check got from ``base`` in the last day, as an answer of the identity read (status, kept headers, title), or None."""
    from cveFeed.probes import _port_of_base
    stored(sub)
    route = getattr(sub, '_front_pages', {}).get(_port_of_base(base))
    if route is None:
        return None
    ev = route.evidence if isinstance(route.evidence, dict) else {}
    headers = {k: v for k, v in ev['headers'].items() if isinstance(v, str)} if isinstance(ev.get('headers'), dict) else {}
    for name, key in (('server', 'server'), ('x-powered-by', 'powered_by')):
        if ev.get(key):
            headers.setdefault(name, str(ev[key]))
    return {'path': '/', 'status': route.http_status, 'headers': headers, 'shared': 'web route check',
            'text': f'<title>{html.escape(route.title)}</title>' if route.title else ''}


def asked_today(sub, base):
    """Whether the error page probe asked ``base`` for its error page in the last day."""
    from cveFeed.probes import _port_of_base
    stored(sub)
    return _port_of_base(base) in getattr(sub, '_error_asked', ())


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
    return {'path': ERROR_PATH, 'status': held.get('status') or 0, 'headers': held.get('headers') or {}, 'text': str(held.get('text') or '')}


# ----------------------------------------------------------------------------- the host's Server header

_RAW_SERVER = re.compile(r'(?mi)^server: (.{1,300})$')


def _server_of(row):
    """The Server header a stored answer holds (an earlier build kept it in the raw text only)."""
    ev = row.evidence if isinstance(row.evidence, dict) else {}
    found = _RAW_SERVER.search(str(ev.get('raw') or ''))
    return str(ev.get('server') or '') or (found.group(1).strip() if found else '')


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
            routes.setdefault((row.project_id, row.host), {})[_port_of_base(row.url)] = str((row.evidence or {}).get('server') or '')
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
