"""The service inventory over the REST API and MCP (cveFeed.service_records): how much of a project's exposed services is identified and versioned, and the
services themselves, each with why its version is or is not known and the next check that could tell.

Read-only, any member of the project. The records are worked out from stored rows; the answer is shared for ``FRESH`` seconds by the callers who may
see the same projects, so a page that polls it does not read the inventory again each time."""
from agentapi import services as svc
from agentapi.services import ApiError

FRESH = 300  # seconds
FIELDS = ('outcome', 'product', 'version', 'range', 'line', 'vendor', 'cpe', 'edge', 'os', 'package', 'read_by', 'read_at', 'seen_at', 'reason', 'next_check')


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
    from cveFeed import service_records
    found = service_records.project_services(_current_ids(project))
    rows = [{**{k: s[k] for k in ('host', 'host_id', 'address', 'port', 'protocol')}, **{k: s['record'].get(k) for k in FIELDS},
             'conflicts': len(s['record']['conflicts'])} for s in found]
    return {'coverage': service_records.coverage(found), 'services': rows}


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
    rows, text = held['services'], str(params.get('q') or '').strip().lower()
    if outcome:
        rows = [r for r in rows if r['outcome'] == outcome]
    if text:
        rows = [r for r in rows if text in ' '.join(str(r.get(k) or '') for k in ('host', 'address', 'port', 'product', 'version', 'edge')).lower()]
    page, size = svc.page_args(params, zero_ok=True)
    start = (page - 1) * size
    more = bool(size) and start + size < len(rows)
    return {'coverage': held['coverage'], 'outcomes': service_records.OUTCOMES, 'count': len(rows), 'page': page, 'page_size': size, 'has_more': more,
            'next_page': page + 1 if more else None, 'results': rows[start:start + size] if size else []}
