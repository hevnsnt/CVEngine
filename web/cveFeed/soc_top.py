"""The SOC mode Top 10: the findings to fix first in the projects in view, for the wall display's second panel (``GET /cve/api/soc-top``).

The list is the first ``LIMIT`` Needs you entries of the brief (``report_brief.collect``), the same rows and the same order the weekly email, the
findings PDF and the Overview count: proven exploitable flaws and observed exposures first, then likely CVEs, each by its lead finding's risk. Settings
and hygiene, findings whose owner is not confirmed, and anything closed (fixed, false positive, accepted) are never in it, because the ranking
(``situations.ranked``) holds open findings only and the brief keeps the confirmed and likely classes only. A finding outside the caller's projects
is never read: the view runs inside ``project_scoped``.

Reads: the shared ranking snapshot, the brief's item read (one windowed query per source), the project names, and one query for the addresses of the
hosts shown. The view keeps the answer ``SECONDS`` per scope, so every open wall display of the same projects shares it.
"""
import re

from cveFeed import situations
from cveFeed.report_data import clean, finding_title

LIMIT = 10
SECONDS = 60  # how long one scope's Top 10 is shared; the panel asks for it once each time it comes up
_CVE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)


def _addresses(rep_ids):
    """``{host row id: first address}`` of the hosts shown: one query."""
    from startScan.models import Subdomain
    out = {}
    if not rep_ids:
        return out
    rows = Subdomain.objects.filter(pk__in=sorted(rep_ids), ip_addresses__isnull=False) \
        .values_list('pk', 'ip_addresses__address').order_by('pk', 'ip_addresses__address')
    for pk, address in rows:
        out.setdefault(pk, address or '')
    return out


def _subject(lead):
    """``(cve id or '', what it is)``: the CVE a row is about and the plain name of what is affected or found."""
    if lead['kind'] == 'match':
        what = clean(' '.join(x for x in (lead.get('product') or '', lead.get('version') or '') if x), 80)
        return lead['title'].upper(), what
    title = clean(finding_title(lead.get('title') or ''), 100) or 'Finding'
    found = _CVE.search(title)
    return (found.group(0).upper() if found else ''), title


def _row(rank, g, entry, slug, project, addresses):
    lead = entry['lead']
    cve, what = _subject(lead)
    rep = g.get('rep')
    host = clean((rep or {}).get('name') or g['name'], 120)
    address = addresses.get(rep['id'], '') if rep else ''
    others = sorted(set(entry['cves']) - {cve})
    return {
        'rank': rank, 'cve': cve, 'what': what, 'more': len(others), 'more_cves': others[:5],
        'host': host, 'address': address if address and address.lower() != host.lower() else '',
        'project': slug, 'project_name': clean(project, 80),
        'heat': situations.HEAT_NAMES.get(lead.get('heat_n') or 0, ''), 'kev': bool(lead.get('kev')),
        'sure': 'Confirmed' if entry['cls'] == situations.CONFIRMED_CLASS else 'Likely',
        'kind': lead['kind'], 'id': lead['id'], 'link': situations._link(slug, lead),
    }


def top(ids, limit=LIMIT):
    """``{items: [row], total}``: the first ``limit`` Needs you entries of the projects ``ids`` (see the module text). ``total`` is the
    number of entries in all, the brief's ``counts['needs']``. Each row: ``rank, cve, what, more, more_cves, host, address, project, project_name,
    heat, kev, sure, kind, id, link``."""
    from cveFeed import report_brief
    ids = sorted(ids)
    if not ids:
        return {'items': [], 'total': 0}
    entries = report_brief.collect(ids)[0]
    shown = entries[:limit]
    addresses = _addresses({g['rep']['id'] for g, _e, _s, _p in shown if g.get('rep')})
    items = [_row(n, g, e, slug, project, addresses) for n, (g, e, slug, project) in enumerate(shown, 1)]
    return {'items': items, 'total': len(entries)}
