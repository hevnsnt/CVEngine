"""The CVE catalog: search the whole CVE catalog (CVEEntry) by id, part of an id, or a technology, and say how many of the caller's own
hosts each CVE matches.

The catalog is shared by everyone; the host counts and the matching hosts come from CVEMatch, whose default manager is scoped to the
projects the caller may see (tenancy.scope), so nothing here filters by project itself.

A query that looks like a CVE id ("CVE-2024-6387", "2024-6387", "cve-2024", a bare number of 4+ digits) matches ``cve_id``. Anything else
matches the vendor, product and package names of ``affected`` and then the title, case-insensitive substring, so "ssh" finds OpenSSH and
"php" finds PHP. Ranked: the exact id, then ids ending in the fragment, then product hits, then title hits, newest first within each.
Migration 0147 adds trigram indexes over exactly the expressions below so a substring search stays fast on a large catalog.
"""
import re

from django.db.models import BooleanField, Case, Count, F, IntegerField, Q, Value, When
from django.db.models.expressions import RawSQL

from cveFeed.models import CVEEntry, CVEMatch
from cveFeed.threat import classify_threat_tier

PAGE_SIZE = 50
MAX_QUERY = 120
MAX_HOSTS = 200  # matching hosts listed in the detail panel; the row's count is still the full number
SEVERITIES = ('critical', 'high', 'medium', 'low')
_TABLE = '"cveFeed_cveentry"'

# The vendor, product and package names of every affected entry, as one upper-cased JSON text (never the version ranges). The trigram
# index of migration 0147 is built on this exact text: change one and you must change the other (tests/test_cve_explorer.py checks).
PRODUCTS_SQL = ("upper((jsonb_path_query_array(affected, '$[*].vendor') || jsonb_path_query_array(affected, '$[*].product')"
                " || jsonb_path_query_array(affected, '$[*].package'))::text)")
TITLE_SQL = 'upper(title)'

_ID_SHAPES = (
    re.compile(r'^CVE-?\d{0,4}(-\d*)?$'),  # cve, cve-, CVE-2024, CVE-2024-6387
    re.compile(r'^\d{4}-\d*$'),  # 2024-, 2024-6387
    re.compile(r'^\d{4,}$'),  # 6387, 63870 (a shorter number is too vague to be an id)
)
_FULL_ID = re.compile(r'^(?:CVE-)?(\d{4}-\d{4,})$')


def clean_query(raw):
    return ' '.join((raw or '').split())[:MAX_QUERY]


def looks_like_id(q):
    q = (q or '').strip().upper()
    return bool(q) and any(p.match(q) for p in _ID_SHAPES)


def severity_of(cvss):
    """The CVSS v3 band of a score, '' when there is none."""
    if cvss is None:
        return ''
    return 'critical' if cvss >= 9 else 'high' if cvss >= 7 else 'medium' if cvss >= 4 else 'low'


_SEVERITY_Q = {
    'critical': Q(cvss__gte=9),
    'high': Q(cvss__gte=7, cvss__lt=9),
    'medium': Q(cvss__gte=4, cvss__lt=7),
    'low': Q(cvss__lt=4),
}


def _like(q):
    """``%Q%`` for LIKE against an upper-cased column, with the caller's own % and _ taken literally."""
    return '%' + q.upper().replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'


def search(q='', severity='', kev=False):
    """CVEEntry rows for the explorer, ranked and ordered (not yet paged). ``severity`` must be '' or one of SEVERITIES."""
    q = clean_query(q)
    qs = CVEEntry.objects.all()
    if severity:
        qs = qs.filter(_SEVERITY_Q[severity])
    if kev:
        qs = qs.filter(kev=True)
    if not q:
        return qs.annotate(rank=Value(0, output_field=IntegerField())).order_by(F('published_at').desc(nulls_last=True), '-pk')
    if looks_like_id(q):
        frag = q.upper()
        full = _FULL_ID.match(frag)
        exact = f'CVE-{full.group(1)}' if full else ''
        qs = qs.filter(cve_id__icontains=frag).annotate(rank=Case(
            When(cve_id__iexact=exact, then=Value(0)), When(cve_id__iendswith=frag, then=Value(1)),
            default=Value(2), output_field=IntegerField()))
    else:
        pattern = _like(q)
        product = RawSQL(f"{PRODUCTS_SQL} LIKE %s", (pattern,), output_field=BooleanField())
        title = RawSQL(f"{TITLE_SQL} LIKE %s", (pattern,), output_field=BooleanField())
        qs = qs.filter(Q(product) | Q(title)).annotate(rank=Case(
            When(Q(product), then=Value(3)), default=Value(4), output_field=IntegerField()))
    return qs.order_by('rank', F('published_at').desc(nulls_last=True), '-pk')


def host_counts(entry_ids):
    """``{cve pk: distinct hosts}`` over the matches the caller may see, leaving out a match the reviewer ruled out."""
    return dict(CVEMatch.objects.filter(cve_entry__in=entry_ids).exclude(ai_verdict='not_affected')
                .order_by().values_list('cve_entry').annotate(n=Count('subdomain', distinct=True)))


def _epss(entry):
    epss = (entry.intel or {}).get('epss') if isinstance(entry.intel, dict) else None
    return epss if isinstance(epss, dict) else {}


def row(entry, hosts=0):
    epss = _epss(entry)
    return {
        'cve_id': entry.cve_id,
        'title': (entry.title or entry.original_description or '')[:200],
        'cvss': entry.cvss,
        'severity': severity_of(entry.cvss),
        'tier': classify_threat_tier(kev=entry.kev, epss_reached=entry.epss_reached, exploit_db=entry.exploit_db, cvss=entry.cvss),
        'kev': bool(entry.kev),
        'epss': bool(entry.epss_reached),
        'epss_score': epss.get('score'),
        'exploit_db': bool(entry.exploit_db),
        'published_at': entry.published_at.isoformat() if entry.published_at else None,
        'hosts': hosts,
    }


def page(q='', severity='', kev=False, number=1):
    qs = search(q, severity, kev)
    count = qs.count()
    start = (number - 1) * PAGE_SIZE
    entries = list(qs[start:start + PAGE_SIZE]) if start < count else []
    counts = host_counts([e.pk for e in entries]) if entries else {}
    return {'query': clean_query(q), 'severity': severity, 'kev': kev, 'page': number, 'page_size': PAGE_SIZE, 'count': count,
            'has_next': start + PAGE_SIZE < count, 'items': [row(e, counts.get(e.pk, 0)) for e in entries]}


def _affected(entry):
    out = []
    for a in entry.affected if isinstance(entry.affected, list) else []:
        if not isinstance(a, dict):
            continue
        ranges = [{k: str(r[k]) for k in ('introduced', 'fixed', 'lastAffected') if r.get(k)}
                  for r in (a.get('ranges') or []) if isinstance(r, dict)]
        out.append({'vendor': str(a.get('vendor') or ''), 'product': str(a.get('product') or ''), 'package': str(a.get('package') or ''),
                    'ranges': [r for r in ranges if r]})
    return out


def _references(entry):
    """``[{url, type}]``: the feed stores a bare URL or ``{url, type}``. Only http(s) links leave, so a page can link them as they are."""
    out = []
    for ref in entry.references if isinstance(entry.references, list) else []:
        url, kind = (ref, '') if isinstance(ref, str) else (ref.get('url'), ref.get('type') or '') if isinstance(ref, dict) else ('', '')
        if isinstance(url, str) and re.match(r'^https?://', url, re.I):
            out.append({'url': url, 'type': str(kind)})
    return out


def detail(cve_id):
    """Everything the detail panel shows, or None for an id the catalog does not have."""
    from cveFeed.threat import match_heat
    entry = CVEEntry.objects.filter(cve_id__iexact=(cve_id or '').strip()).first()
    if entry is None:
        return None
    matches = (CVEMatch.objects.filter(cve_entry=entry).exclude(ai_verdict='not_affected')
               .select_related('cve_entry', 'triage', 'subdomain__target_domain__project').order_by('subdomain__name', 'pk'))
    from cveFeed.openvas_scan import product_of
    hosts, seen = [], set()
    for m in matches:
        sub = m.subdomain
        project = sub.target_domain.project if sub.target_domain_id and sub.target_domain.project_id else None
        key = (project.pk if project else None, sub.pk)
        if key in seen:
            continue
        seen.add(key)
        if len(hosts) < MAX_HOSTS:
            hosts.append({'host': sub.name, 'project': project.slug if project else '', 'project_name': project.name if project else '',
                          'product': m.matched_product, 'product_name': product_of(m), 'version': m.matched_version, 'in_range': m.version_in_range,
                          'heat': match_heat(m), 'status': m.remediation_status, 'match_id': m.pk})
    epss = _epss(entry)
    return {**row(entry, len(seen)), 'title': entry.title or '', 'summary': entry.summary or '', 'description': entry.original_description or '',
            'cvss_vector': entry.cvss_vector or '', 'epss_percentile': epss.get('percentile'), 'status': entry.status or '',
            'affected': _affected(entry), 'references': _references(entry), 'host_count': len(seen), 'hosts': hosts,
            'coverage': coverage(entry, len(seen), unknown=sum(1 for m in matches if _patch_unknown(m))), 'decisions': decisions(entry)}


def decisions(entry):
    """What was decided about the CVE in each project the caller may read (cveFeed.cve_decision), the projects whose hosts run the product first."""
    from cveFeed import cve_decision
    from cveFeed.models import CVEDecision
    rows = CVEDecision.objects.filter(cve_entry=entry).select_related('project').order_by('-hosts', 'project__name')[:MAX_HOSTS]
    return [{'project': r.project.slug, 'project_name': r.project.name, **cve_decision.as_dict(r, reads=False)} for r in rows]


# --- how cvENGINE checks this CVE: a visible state, never a silent zero ------------------------------------------------------------------
# ``state``:
#   check        an approved check covers the CVE (an installed template, or an AI-written one that passed every gate)
#   waiting      a check was written and approved for the CVE and is stopped now (``validation.waits_for``): no check covers the CVE, and ``why`` says what it waits for
#   decidable    the detection record names a check from outside that can decide a match (a template, a request, a script)
#   outside_limit no safe check from outside can decide it: only a product, a version line or a banner can be read, never the installed
#                patch level or the setting the flaw needs (the record's ``remote_determinable`` partial or no). A match is at most likely.
#   unknown      the CVE has no detection record yet
# ``no_template``: set when the record reads only a version a banner shows (``detection.banner_only``), or names no request or template a check
# could be tested on (``detection.draft_decidable`` false): no AI scan template is drafted, because a version match is the check.
# ``drafted``: the newest AI-written check of the CVE (the catalog is shared, so is the check) with its status and reason; when there is none,
# ``draft_note`` says why. Nothing here names another organization's hosts or counts: host numbers are the caller's own (``detail``).
COVERAGE_STATES = ('check', 'waiting', 'decidable', 'outside_limit', 'unknown')


def _patch_unknown(match):
    from cveFeed import match_policy
    return match_policy.version_unknown(match)


def _approved_check(cve_id):
    from cveFeed.validation import resolve_template
    try:
        path, _reason = resolve_template(cve_id)
    except Exception:  # noqa: BLE001 - the template index unreadable: the panel says no check rather than failing
        return ''
    return path


def _waiting_check(written):
    """Why the newest of the CVE's ``written`` checks that passed every gate runs on no host now (``validation.waits_for``), or ''."""
    from cveFeed import validation
    row = next((r for r in written if r.status == r.STATUS_VALID), None)
    return validation.waits_for(row) if row is not None else ''


def name_mapping(entry):
    """The sentence the CVE page says when an accepted AI name mapping (``cveFeed.alias_author``) reads a scanned name as one of the CVE's products,
    '' when none does (one query)."""
    from cveFeed.alias_author import product_hash
    from cveFeed.models import ProductAlias
    hashes = {product_hash(item.get('vendor'), item.get('product')) for item in (entry.affected if isinstance(entry.affected, list) else []) if isinstance(item, dict) and item.get('product')}
    if not hashes:
        return ''
    rows = list(ProductAlias.objects.filter(product_hash__in=sorted(hashes)[:500], status='accepted', enabled=True).values_list('product', 'aliases')[:5])
    if not rows:
        return ''
    parts = []
    for product, aliases in rows:
        names = ', '.join(str(a.get('name') or '')[:80] for a in (aliases or [])[:4] if isinstance(a, dict))
        parts.append(f'{product[:120]} when they show {names}')
    return ('Name mapping written by AI, checked by rules: hosts are matched to ' + '; '.join(parts) + '. A match through it stays likely, '
            'because the version cannot be read from outside.')


def coverage(entry, host_count, unknown=0):
    """What the CVE page says about how this CVE is checked (see above). ``host_count`` is the caller's own matched hosts, ``unknown`` how many
    of them stand on a release or line whose patch level cannot be read from outside."""
    from cveFeed import templategen, upstream_templates, validation
    from cveFeed.detection import banner_only, draft_decidable
    from cveFeed.models import CVEDetection, GeneratedTemplate
    record = CVEDetection.objects.filter(cve_entry=entry).only('strategy', 'source', 'ai_model').first()
    strategy = (record.strategy if record is not None else None) or {}
    profile = strategy.get('validation') if isinstance(strategy, dict) and isinstance(strategy.get('validation'), dict) else {}
    decidable = str(profile.get('remote_determinable') or '')
    written = list(GeneratedTemplate.objects.filter(cve_entry=entry).order_by('-created_at', '-id').select_related('cve_entry')[:20])  # one query for both answers
    draft = written[0] if written else None
    approved = bool(_approved_check(entry.cve_id))  # only what ``resolve_template`` hands out covers the CVE: a check approved earlier can be stopped since
    waiting = '' if approved else _waiting_check(written)
    state = ('check' if approved else 'waiting' if waiting else 'unknown' if record is None or not decidable else 'decidable' if decidable == 'yes' else 'outside_limit')
    out = {'state': state, 'decidable': decidable, 'max_state': str(profile.get('max_remote_state') or ''),
           'needs': [str(n)[:240] for n in (profile.get('needs_validation_when') or [])[:4]], 'host_count': host_count, 'patch_unknown': unknown}
    if state == 'outside_limit':
        out['why'] = ('No safe check from outside can decide this CVE. What can be read from outside (the product, its version line, a banner) '
                      'never shows the installed patch level or the setting the flaw needs, so a match is at most likely, and the host\'s own '
                      'update history decides it.')
    elif state == 'check' and any(row.status == row.STATUS_VALID and row.upstream_path and not upstream_templates.tested(row) for row in written):
        out['why'] = ('The check upstream published covers this CVE. It was not tested on the answer of an affected host, so a hit says that the host may be affected and '
                      'is no proof, and a miss rules nothing out.')
    elif state == 'check':
        out['why'] = 'An approved check covers this CVE: a match it reproduces is confirmed on the host.'
    elif state == 'waiting':
        out['why'] = f'The check written for this CVE is waiting: {waiting}. Until then no check covers this CVE, and a match stays undecided.'
    elif state == 'decidable':
        out['why'] = 'A check from outside can decide a match of this CVE; it runs on the hosts that match.'
    else:
        out['why'] = 'This CVE has no detection record yet: it is written when the CVE is first matched or reviewed.'
    if record is not None and record.source == 'ai' and (record.ai_model or '').startswith('bank:'):
        # written by a model on another server and taken from the shared check bank (cveFeed.check_bank) after this server's own checks
        out['written_by'] = 'Written by AI on a shared bank, checked on import.'
    mapping = name_mapping(entry)
    if mapping:
        out['name_mapping'] = mapping
    if host_count and unknown:
        out['hosts_note'] = (f'{unknown} of your {host_count} matched host{"s" if host_count != 1 else ""} run a release whose patch level cannot be '
                             'read from outside: check the installed update on each (its update history, or the build the advisory names).')
    elif not host_count:
        out['hosts_note'] = ('No host in your projects matches this CVE\'s affected products. cvENGINE matches a CVE by the products and versions '
                             'its hosts show from outside; a product that shows nothing (no banner, header or page) cannot be matched.')
    if not approved and record is not None and banner_only(strategy):
        # the record reads only a version a banner shows, so no AI scan template is drafted (templategen.banner_only_reason): say so
        out['no_template'] = ('No template needed: a version match is the check, because the record reads only the version a banner shows '
                              'and no request an affected host answers differently, so the installed update on each matched host decides it.')
    elif not approved and record is not None and not draft_decidable(strategy):
        # the record names no request or template a check could be tested on (templategen.undecided_reason): no draft is asked, say why
        out['no_template'] = ('No template needed: a version match is the check, because the detection record names no request or template '
                              'whose answer an affected host changes, so the CVE data does not say what an affected host shows; the installed '
                              'update on each matched host decides it.')
    from cveFeed import held_templates
    held = '' if approved else held_templates.for_cve(entry.cve_id)
    if draft is not None:
        stopped = validation.waits_for(draft)
        out['drafted'] = {'status': 'waiting' if stopped else draft.status, 'reason': (stopped or templategen.in_todays_words(draft.validation_reason))[:300],
                          'at': draft.created_at.isoformat() if draft.created_at else None}
        if not approved and draft.status == GeneratedTemplate.STATUS_INVALID and draft.validation_reason == templategen.FIXTURE_UNKNOWN_REASON:
            out['drafted']['reason'] += '; it is asked again only when the CVE data, its references or its detection record change'
    if held:
        out['draft_note'] = f'The installed check is held: {held}. A match of this CVE stays open until another check or a person decides it.'
    elif draft is None and not approved and 'no_template' not in out:
        out['draft_note'] = ('No AI-written check was drafted. One is drafted when a host matches this CVE and no approved check covers it'
                             + (', and no host matches it.' if not host_count else '; it waits for the next automatic pass or a validation request.'))
    return out
