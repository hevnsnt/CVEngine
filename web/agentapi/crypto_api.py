"""Crypto readiness over REST and MCP (``cveFeed.crypto_readiness`` holds the rules; docs/CRYPTO-READINESS.md the design and sources).

* ``GET projects/{slug}/crypto-readiness``: the counts per state (services and host names), the key exchange counts, the dates, the signature
  roll-up and the rows (one per TLS terminator or SSH server), filtered by ``state``, ``service`` and ``q`` and paged. ``_all`` covers every
  project the caller can see.
* ``GET projects/{slug}/crypto-readiness/export?format=csv|json|cbom``: the same rows as a file; ``cbom`` is a CycloneDX 1.6 cryptographic bill of
  materials of the algorithms observed per service.
* MCP ``get_crypto_readiness``: the summary, or with ``format`` the same file as text.

Read-only: any role that can read the project. Nothing here scans or writes.
"""
import json
from urllib.parse import quote

from agentapi.services import ApiError, _is_all, _situation_ids, get_project, page_args

FORMATS = ('csv', 'json', 'cbom')
SERVICES = ('tls', 'ssh')
MCP_MAX_ROWS = 2000


def _slugs(project):
    from dashboard.models import Project
    if _is_all(project):
        return dict(Project.objects.filter(pk__in=list(project.ids)).values_list('id', 'slug'))
    return {project.pk: project.slug}


def _filtered(rows, params):
    from cveFeed import crypto_readiness as cr
    state = str(params.get('state') or '').strip().lower()
    if state and state not in cr.STATES:
        raise ApiError(400, f'state must be one of {", ".join(cr.STATES)}')
    service = str(params.get('service') or '').strip().lower()
    if service and service not in SERVICES:
        raise ApiError(400, 'service must be tls or ssh')
    q = str(params.get('q') or '').strip().lower()[:200]
    out = [g for g in rows if (not state or g['state'] == state) and (not service or g['service'] == service)]
    if q:
        out = [g for g in out if q in g['ip'].lower() or any(q in n for n in g['names'])]
    return out


def _finding_ids(project_ids):
    """``{(project id, 'name:port'): id}`` of the open planning findings, so a row links to its finding."""
    from cveFeed import crypto_readiness as cr
    from cveFeed.models import HygieneFinding
    return {(pid, host.lower()): pk for pk, pid, host in HygieneFinding.objects.filter(domain__project_id__in=project_ids, check_name=cr.CHECK, status='open')
            .values_list('id', 'domain__project_id', 'host')}


def _rows_out(rows, slugs, project_ids):
    from cveFeed import crypto_readiness as cr
    ids = _finding_ids(project_ids)
    out = []
    for g, r in zip(rows, cr.rows_out(rows, slugs)):
        slug = quote(slugs.get(g['project_id'], ''), safe='')
        finding = next((ids[(g['project_id'], f'{n}:{g["port"]}')] for n in g['names'] if (g['project_id'], f'{n}:{g["port"]}') in ids), None)
        r.update(label=cr.label(g), state_label=cr.STATE_LABEL[g['state']],
                 finding_link=f'/cve/{slug}/vulns/#hygiene-{finding}' if finding else None,
                 broken_links=[f'/cve/{slug}/vulns/#hygiene-{pk}' for pk in g['broken_findings'][:20]])
        out.append(r)
    return out


def readiness(ctx, slug, params):
    """``GET projects/{slug}/crypto-readiness``: the view's data."""
    from cveFeed import crypto_readiness as cr
    project, _ = get_project(ctx, slug)
    ids = _situation_ids(project)
    page, size = page_args(params, zero_ok=True)
    rows = cr.endpoints(ids)
    data = cr.summary(ids, rows=rows)
    chosen = _filtered(rows, params)
    start = (page - 1) * size
    data['rows'] = _rows_out(chosen[start:start + size], _slugs(project), ids)
    data.update(count=len(chosen), page=page, page_size=size,
                planning_note=('A key exchange that is not post-quantum is a planning item: one low finding per TLS terminator or SSH server, never in Fix '
                               'first, Situations, Needs you now or a host score. Broken cryptography keeps the severity of its own finding.'))
    return data


def _export(ctx, slug, params):
    from django.utils import timezone

    from cveFeed import crypto_readiness as cr
    fmt = str(params.get('format') or 'json').strip().lower()
    if fmt not in FORMATS:
        raise ApiError(400, 'format must be csv, json or cbom')
    project, _ = get_project(ctx, slug)
    ids = _situation_ids(project)
    rows = _filtered(cr.endpoints(ids), params)
    slugs = _slugs(project)
    name = 'all-projects' if _is_all(project) else project.slug
    stamp = timezone.now().strftime('%Y%m%d')
    if fmt == 'csv':
        return cr.to_csv(rows, slugs), 'text/csv; charset=utf-8', f'crypto-readiness-{name}-{stamp}.csv', len(rows)
    if fmt == 'cbom':
        doc = cr.to_cbom(rows, slugs, 'All projects' if _is_all(project) else project.name)
        return json.dumps(doc, indent=1), 'application/vnd.cyclonedx+json', f'crypto-cbom-{name}-{stamp}.cdx.json', len(rows)
    summary = cr.summary(ids, rows=rows)
    summary['rows'] = _rows_out(rows, slugs, ids)
    summary['schema'] = 'cvengine.crypto-readiness/1'
    return json.dumps(summary, indent=1, default=str), 'application/json', f'crypto-readiness-{name}-{stamp}.json', len(rows)


def export_response(ctx, slug, params):
    """``GET projects/{slug}/crypto-readiness/export``: the file, as an attachment."""
    from django.http import HttpResponse
    body, content_type, filename, n = _export(ctx, slug, params)
    out = HttpResponse(body, content_type=content_type)
    out['Content-Disposition'] = f'attachment; filename="{filename}"'
    out['Cache-Control'] = 'no-store'
    out['X-Export-Services'] = str(n)
    return out


def tool(ctx, args):
    """MCP ``get_crypto_readiness``: the view's data, or with ``format`` (csv, json, cbom) the export as text with its file name."""
    if args.get('format'):
        body, content_type, filename, n = _export(ctx, args.get('project'), args)
        return {'filename': filename, 'content_type': content_type, 'services': n, 'content': body}
    params = {k: args[k] for k in ('state', 'service', 'q', 'page') if args.get(k) is not None}
    params['page_size'] = min(int(args.get('page_size') or 200), MCP_MAX_ROWS) if str(args.get('page_size') or '200').isdigit() else 200
    return readiness(ctx, args.get('project'), params)
