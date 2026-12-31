"""The service inventory over the REST API and MCP (cveFeed.service_records): how much of a project's exposed services is identified and versioned, and the
services themselves, each with why its version is or is not known and the next check that could tell.

Read-only, any member of the project. The records are worked out from stored rows. What every caller shares for ``FRESH`` seconds is small: the measure, and a
packed index of the services (where each is, its outcome, and the words a search looks at). The records of a page are worked out for that page, so a large
project's answer never holds, sends or caches every record."""
import base64
import json
import zlib

from agentapi import services as svc
from agentapi.services import ApiError

FRESH = 300  # seconds
FIELDS = ('outcome', 'product', 'version', 'range_text', 'vendor', 'cpe', 'edge', 'os', 'package', 'read_by', 'read_at', 'seen_at', 'reason', 'next_check')
PLACE = ('host', 'host_id', 'address', 'port', 'protocol')  # the index's first columns; then the outcome, and the words searched


def _current_ids(project):
    """The newest current row of every host name of the project (archived hosts left out, as on the Hosts page)."""
    from cveFeed.correlation import latest_scan_q
    from startScan.models import Subdomain
    qs = svc._archived_filter(svc._scoped(Subdomain.objects.all(), project, 'target_domain__project').filter(latest_scan_q()), svc.ARCHIVED_HIDE)
    newest = {}
    for pk, domain_id, name in qs.order_by('id').values_list('id', 'target_domain_id', 'name'):
        newest[(domain_id, (name or '').lower())] = pk
    return sorted(newest.values())


def _compute(project):
    """``{'coverage', 'index'}``: the measure, and the packed index of the services (``_unpack``)."""
    from cveFeed import service_records
    found = service_records.project_services(_current_ids(project))
    rows = [[*(s[k] for k in PLACE), s['record']['outcome'],
             ' '.join(str(s['record'].get(k) or '') for k in ('product', 'version', 'edge')).strip().lower()] for s in found]
    packed = zlib.compress(json.dumps(rows, separators=(',', ':')).encode(), 6)
    return {'coverage': service_records.coverage(found), 'index': base64.b64encode(packed).decode()}


def _unpack(index):
    return json.loads(zlib.decompress(base64.b64decode(index)))


def _records(rows):
    """The answer rows of one page of the index. A host or port that went since the index was made is left out."""
    from cveFeed import service_records
    from startScan.models import Subdomain
    subs = Subdomain.objects.filter(pk__in={r[1] for r in rows}).select_related('target_domain').prefetch_related('ip_addresses__ports')
    held, out = service_records.load(list(subs)), []
    for row in rows:
        place = dict(zip(PLACE, row))
        record = (held.get(place['host_id']) or {}).get((place['address'], place['port'], place['protocol']))
        if record is not None:
            out.append({**place, **{k: record.get(k) for k in FIELDS}, 'conflicts': len(record['conflicts'])})
    return out


def service_inventory(ctx, slug, params=None):
    """``{'coverage', 'outcomes', 'count', 'page', 'page_size', 'has_more', 'next_page', 'results'}``. ``outcome`` keeps one outcome, ``q`` the services whose host,
    address, product or version holds the text; ``page_size`` 0 answers the measure alone."""
    from cveFeed import service_records, snapshot_cache
    params = params or {}
    project, _role = svc.get_project(ctx, slug)
    outcome = str(params.get('outcome') or '').strip()
    if outcome and outcome not in service_records.OUTCOMES:
        raise ApiError(400, f'outcome must be one of: {", ".join(service_records.OUTCOMES)}')
    ids = sorted(project.ids) if svc._is_all(project) else [project.pk]
    held = snapshot_cache.snapshot('service-inventory', snapshot_cache.scope_hash('service-inventory', ids), lambda: _compute(project), FRESH)['payload']
    text = str(params.get('q') or '').strip().lower()
    page, size = svc.page_args(params, zero_ok=True)
    if not size and not outcome and not text:
        rows, count = [], held['coverage']['services']  # the measure alone: the index is not opened
    else:
        rows = _unpack(held['index'])
        if outcome:
            rows = [r for r in rows if r[5] == outcome]
        if text:
            rows = [r for r in rows if text in f'{r[0]} {r[2]} {r[3]} {r[6]}'.lower()]
        count = len(rows)
    start = (page - 1) * size
    more = bool(size) and start + size < count
    return {'coverage': held['coverage'], 'outcomes': service_records.OUTCOMES, 'count': count, 'page': page, 'page_size': size, 'has_more': more,
            'next_page': page + 1 if more else None, 'results': _records(rows[start:start + size]) if size else []}
