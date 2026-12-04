"""The content of an email report: what one weekly or monthly email says about a project or an organization, and how it is written.

``build`` reads stored results only (nothing here scans, probes or resolves a host) and filters by the scope's project ids explicitly, because it
runs in a worker with no request scope. It returns plain data: every string that came from a scanned host, a feed or a person goes through
``report_data.clean``, and the templates (``cveFeed/email/report_digest.html`` and ``.txt``) escape it again, so a hostile host name reaches the
inbox as inert text. Links start with ``mailer.base_url()`` (never a request's Host header) and slugs and ids are quoted.

``render`` turns the data into a subject, a plain-text part and an HTML part for one recipient. The HTML is table-based with inline styles, no
image, font or tracking pixel, and stays far under the 100 KB at which Gmail clips a message.

**At a glance** is calm by design: it opens with the Overview's own status sentence (``cveFeed.overview.status_block``, one implementation of the words), then four
tiles (hosts that need attention, hosts with open findings, new issues worth a look, fixed), then one quiet line with the big totals and the Fire / Smoke / Ice line
explained. The raw totals are never a headline.

The ``threats`` list ("This week's most important vulnerabilities") is filled by ``cveFeed.report_threats`` and holds only what affects the scope's own hosts
(``report_threats.affects``: an open match, or a host running the product a Zero Wire briefing with no CVE names), grouped by product the way the Overview's threat
cards are (``overview.threat_groups``), in the order of real risk, at most THREATS_SHOWN of them; ``threats_more`` counts the groups left out. Nothing about the
announcements that affect no host is said. With none, the section is ``threats_empty`` (``report_threats.empty_sentence``: "Nothing new this week affects your
hosts."), and the preheader leads with it. ``threats_note`` is its attribution footnote. An item leads with its hosts and what to do:
``{source, title, hosts: [{host, project}] (at most HOSTS_SHOWN), hosts_more, hosts_total, action, proven: hosts a check proved, unknown: hosts that run the product
with no version read, badges: [str], summary (one line), link, cves: [{id, link}], fixed_in: [str], tier}``.
"""
import logging
from datetime import datetime, timezone as dt_timezone
from urllib.parse import quote

from django.db.models import Count, F, IntegerField, Max, Min, Q
from django.db.models.functions import Coalesce
from django.template.loader import render_to_string
from django.urls import reverse

from agentapi import services as svc
from cveFeed import crypto_readiness, feed_notice, mailer, needs_now, overview, report_data, report_schedule, report_threats, situations
from cveFeed.report_data import HEAT_NAMES, clean

TOP_FINDINGS = 5  # grouped rows of the top findings
FINDING_HOSTS_SHOWN = 5  # host names listed under a grouped row
THREATS_SHOWN = 5  # vulnerability items in the email; the rest are "plus N more"
HOSTS_SHOWN = 5  # hosts named under a vulnerability item
NEW_HOSTS_SHOWN = 5
# the colours of the app's heat semantics (static/cve/cve.css), inlined because an email carries no stylesheet of ours
HEAT_COLOURS = {'fire': '#b3261e', 'smoke': '#b9822a', 'ice': '#7a8594'}
SOURCE_FIELD = {'cve': 'created_at', 'scanner': 'discovered_date', 'hygiene': 'first_seen'}  # when a finding of each kind first appeared
EPOCH = datetime(1970, 1, 1, tzinfo=dt_timezone.utc)
HASH_KIND = {'cve': 'match', 'scanner': 'vulnerability', 'hygiene': 'hygiene'}  # a finding's address on the Findings page
HEAT_LINE_LABEL = 'CVE matches and scanner findings by heat'  # what the heat line counts (cveFeed.counts.HEAT_KINDS), printed beside it


def _links(scope, base):
    """The addresses the email points at: the findings page, the Reporting page and the page that manages email reports."""
    if scope.kind == 'project':
        slug = quote(scope.project.slug, safe='')
        findings = f'{base}/cve/{slug}/vulns/'
        reporting = f'{base}{reverse("cve_reports")}?project={slug}'
    else:
        org = quote(scope.org.slug, safe='')
        findings = f'{base}/cve/_all/vulns/?org={org}'
        reporting = f'{base}{reverse("cve_reports")}?org={org}'
    overview_page = f'{base}{reverse("cve_dashboard")}' + (f'?project={slug}' if scope.kind == 'project' else '')
    crypto = f'{base}/cve/{slug}/crypto/' if scope.kind == 'project' else f'{base}/cve/_all/crypto/?org={org}'
    return {'open_app': findings, 'findings': findings, 'reporting': reporting, 'manage': f'{reporting}#email', 'overview': overview_page, 'crypto': crypto}


def _finding_link(base, scope, kind, obj_id, project):
    anchor = f'{HASH_KIND[kind]}-{obj_id}'
    if scope.kind == 'project':
        return f'{base}/cve/{quote(project.slug, safe="")}/vulns/#{anchor}'
    return f'{base}/cve/_all/vulns/?org={quote(scope.org.slug, safe="")}#{quote(project.slug, safe="")}:{anchor}'


def _previous(scope, start):
    """The latest snapshot of each scope project taken on or before ``start``'s date, summed; None unless every project has one (a partial sum would
    compare unlike things)."""
    from cveFeed.models import StatsSnapshot
    rows = list(StatsSnapshot._base_manager.filter(project_id__in=scope.ids, date__lte=start.date()).order_by('project_id', '-date').distinct('project_id'))
    if not scope.ids or len(rows) != len(scope.ids):
        return None
    return {'open_findings': sum(sum(r.open_findings.get(b, 0) for b in ('critical', 'high', 'medium', 'low')) for r in rows),
            'exposed_hosts': sum(r.exposed_hosts for r in rows), 'hosts': sum(r.hosts for r in rows),
            'needs': sum(r.needs_hosts for r in rows) if all(r.needs_hosts is not None for r in rows) else None}  # days before needs_hosts was recorded have none


def _current(scope):
    from cveFeed import stats_history
    total = {'open_findings': 0, 'exposed_hosts': 0, 'hosts': 0}
    for project in scope.projects:
        snap = stats_history.compute_snapshot(project, with_fixed=False)
        total['open_findings'] += sum(snap['open_findings'].get(b, 0) for b in ('critical', 'high', 'medium', 'low'))
        total['exposed_hosts'] += snap['exposed_hosts']
        total['hosts'] += snap['hosts']
    return total


def _in_period(qs, field, start, end):
    return qs.filter(**{f'{field}__gte': start, f'{field}__lt': end})


def _short_finding_title(title):
    """A finding's name as the email's row says it: ``report_data.finding_title``, the PDF's own (without the check's trailing "with known impact",
    which the Fire badge already says, and without a field label a discovery module left on the end of the name)."""
    return clean(report_data.finding_title(title), 160)


def _tier(kind, disputed):
    """The Situations tier of a CVE match or scanner finding row of the Findings page's set, in SQL: ``situations.finding_tier``, the rule the
    Situations page ranks by, over the Findings page's ``heat_rank``. Proven (a check or a template reproduced it, or for a scanner finding an
    exposure observed directly: an open database, a dangling record whose target anyone can claim), likely (Smoke or Fire the AI reviewer does not
    dispute, or a heat a person set), and for a scanner finding exposure. The top findings sort by it before heat, so a confirmed finding that is
    Ice (no known exploit) is listed first, as the status sentence counts it, and never pushed out by Smoke."""
    likely = Q(heat_rank__gte=situations.HEAT_RANK[situations.SMOKE])
    if disputed:
        likely &= ~Q(triage__id__in=list(disputed))
    return situations.finding_tier(kind, likely)


def _group_rows(qs, keys, host_expr, project_field, tier, kind):
    """The first groups of a finding queryset: ``keys`` (finding fields) plus the project, with the hosts they reach, the highest Situations tier
    (``_tier``) and urgency (``situations.urgency_expr``: a proven weak cipher ranks with hygiene, a likely KEV CVE above it), the hottest heat, the
    worst severity and the oldest date. One grouped query; the heat, severity and date are the Findings page's own (``heat_rank``, ``sev``,
    ``when``). Ties are cut by the fields the title starts with, and twice TOP_FINDINGS are read, so a tie at the cut is settled by
    ``report_data.risk_order_key`` in Python, as the PDF settles it."""
    return list(qs.order_by().annotate(g_row_tier=tier).annotate(g_row_urgency=situations.urgency_expr(kind, 'g_row_tier')).values(*keys, pid=F(project_field))
                .annotate(g_hosts=Count(host_expr, distinct=True), g_tier=Max('g_row_tier', output_field=IntegerField()),
                          g_urgency=Max('g_row_urgency', output_field=IntegerField()), g_heat=Max('heat_rank'), g_sev=Max('sev'), g_since=Min('when'))
                .order_by('-g_urgency', '-g_heat', '-g_sev', '-g_hosts', *keys)[:TOP_FINDINGS * 2])  # report_data.risk_sort_key, in SQL


def _hygiene_groups(scope, qs):
    """The hygiene findings of ``qs`` grouped as the PDF groups them (by check, and here also by project), each with the PDF's figures: the highest
    Situations tier (``situations.hygiene_tiers``, the PDF's ``report_data._risk_tiers``), the hottest heat, the worst severity, the hosts without a port
    (``report_data._host_key``) and the oldest date. Read in one query; hygiene findings are a few thousand at most."""
    tiers = situations.hygiene_tiers(scope.ids)
    groups = {}
    for r in qs.order_by().values('pk', 'check_name', 'host', 'title', 'heat_rank', 'sev', 'first_seen', pid=F('domain__project_id')):
        g = groups.setdefault((r['check_name'], r['pid']), {'pid': r['pid'], 'check': r['check_name'], 'g_tier': 0, 'g_urgency': 0, 'g_heat': 0, 'g_sev': 0,
                                                            'g_since': None, 'hosts': set(), 'rows': []})
        tier = tiers.get(r['pk'], 0) or 0
        g['g_tier'] = max(g['g_tier'], tier)
        g['g_urgency'] = max(g['g_urgency'], situations.row_urgency('hygiene', {**r, 'tier': tier}))
        g['g_heat'] = max(g['g_heat'], r['heat_rank'] or 0)
        g['g_sev'] = max(g['g_sev'], r['sev'] or 0)
        if r['first_seen'] and (g['g_since'] is None or r['first_seen'] < g['g_since']):
            g['g_since'] = r['first_seen']
        g['hosts'].add(report_data._host_key({'host': r['host']}))
        g['rows'].append(r)
    for g in groups.values():
        g['g_hosts'] = len(g['hosts'])
    return list(groups.values())


def _top_findings(scope, sources, base, now):
    """The first open findings, grouped: findings of one title in one project are one row ("Dangling NS records: 5 hosts in Endless") with the host names under it
    (``FINDING_HOSTS_SHOWN``, then "+N more"). At most TOP_FINDINGS rows, ordered by the Situations urgency (``situations.urgency``: proven
    exploitable flaws and observed exposures, then likely KEV CVEs, then proven configuration hygiene with high hygiene, then the rest), then by heat, then by severity, then by how many hosts (``report_data.risk_sort_key``, the PDF's order). ``proven`` marks a row a check confirmed
    or an exposure cvENGINE observed directly; ``risk`` is the PDF's priority word for the tier. CVE matches, scanner findings and hygiene findings
    compete for the same rows, as the PDF's issues do, so a public bucket or a CVE a TLS test confirmed is listed where the PDF and the Situations page
    put it."""
    disputed = situations.disputed_ids()
    everywhere = scope.kind == 'org'
    names = {p.pk: p.name for p in scope.projects}
    cve = sources['cve'].select_related('cve_entry', 'subdomain__target_domain__project')
    scanner = sources['scanner'].select_related('subdomain', 'target_domain__project')
    cve_host, scanner_host = F('subdomain__name'), Coalesce(F('subdomain__name'), F('target_domain__name'))
    groups = []
    for row in _group_rows(sources['cve'], ('cve_entry__cve_id', 'matched_product', 'matched_version', 'cve_entry_id'), cve_host, 'subdomain__target_domain__project_id',
                           _tier('cve', disputed), 'cve'):
        where = {'cve_entry_id': row['cve_entry_id'], 'matched_product': row['matched_product'], 'matched_version': row['matched_version'],
                 'subdomain__target_domain__project_id': row['pid']}
        product = ' '.join(x for x in (row['matched_product'], row['matched_version']) if x)
        row['sort_title'] = f"{row['cve_entry__cve_id']} in {product}" if product else row['cve_entry__cve_id']
        groups.append(('cve', row, cve.filter(**where), cve_host))
    for row in _group_rows(sources['scanner'], ('name',), scanner_host, 'target_domain__project_id', _tier('scanner', disputed), 'scanner'):
        row['sort_title'] = _short_finding_title(row['name'])
        groups.append(('scanner', row, scanner.filter(name=row['name'], target_domain__project_id=row['pid']), scanner_host))
    hygiene = sources['hygiene'].select_related('domain__project')
    for row in _hygiene_groups(scope, sources['hygiene']):
        row['sort_title'] = report_data._hygiene_title(row['check'], [r['title'] for r in row['rows']], [r['host'] for r in row['rows']])
        groups.append(('hygiene', row, hygiene.filter(pk__in=[r['pk'] for r in row['rows']]), F('host')))
    # the PDF's own order (report_data.risk_order_key), so the email's top findings and the PDF's issues come in the same order
    groups.sort(key=lambda g: report_data.risk_order_key(g[1]['g_urgency'], g[1]['g_heat'], g[1]['g_sev'], g[1]['g_hosts'], g[1]['sort_title']))
    out = []
    for kind, row, qs, host_expr in groups[:TOP_FINDINGS]:
        rep = qs.order_by('-heat_rank', '-sev', '-id').first()
        if rep is None:
            continue
        hosts = list(qs.order_by().annotate(host_label=host_expr).values_list('host_label', flat=True).distinct().order_by('host_label')[:FINDING_HOSTS_SHOWN])
        if kind == 'cve':
            product = ' '.join(x for x in (rep.matched_product, rep.matched_version) if x)
            title = f'{rep.cve_entry.cve_id} in {product}' if product else rep.cve_entry.cve_id
            project = rep.subdomain.target_domain.project
        elif kind == 'hygiene':
            # the PDF's issue title (``report_data._hygiene_title``), with a guessed bucket's ownership said as the PDF says it: context, not a lower rank
            title, project = report_data._ownership({'_obj': rep}, row['sort_title'])[0], rep.domain.project
        else:
            title, project = _short_finding_title(rep.name), rep.target_domain.project
        total = row['g_hosts']
        link = _finding_link(base, scope, kind, rep.pk, project)
        out.append({'heat': HEAT_NAMES.get(row['g_heat'], 'ice'), 'proven': row['g_tier'] == situations.PROVEN, 'tier': row['g_tier'],
                    'risk': report_data.RISK_LABELS.get(row['g_tier'], report_data.RISK_LABELS[0]), 'title': clean(title, 160), 'count': total, 'hosts': [clean(h, 120) for h in hosts],
                    'more': max(0, total - len(hosts)), 'host': clean(hosts[0], 120) if hosts else '', 'project': clean(names.get(row['pid'], project.name), 80) if everywhere else '',
                    'status': report_data._tracking(rep)['status'] if total == 1 else '',
                    'age_days': max(0, (now - row['g_since']).days) if row['g_since'] and total == 1 else None,
                    'link': link, 'more_link': _group_link(base, scope, kind, qs, project, link) if total > len(hosts) else ''})
    return out


def _group_link(base, scope, kind, qs, project, fallback):
    """A grouped row names FINDING_HOSTS_SHOWN hosts and counts the rest: its "+N more" opens the Findings list holding exactly the row's findings
    (``?ids=``, ``cveFeed.alert_links``), or the row's first finding when there are too many to name in one link."""
    from cveFeed import alert_links
    pks = list(qs.order_by().values_list('pk', flat=True)[:alert_links.MAX_KEYS + 1])
    value = alert_links.keys_value(**({'matches': pks} if kind == 'cve' else {'vulnerabilities': pks}))
    if not value:
        return fallback
    href = alert_links.findings_href(project.slug if scope.kind == 'project' else None, value)
    return f'{base}{href}' + (f'&org={quote(scope.org.slug, safe="")}' if scope.kind == 'org' else '')


def _hosts_link(base, scope, keys, label):
    """The Hosts page listing exactly the hosts ``keys`` ((project id, name) pairs) by name (``overview.hosts_href``), or '' when they cannot all be
    listed in one link."""
    slugs = {p.pk: p.slug for p in scope.projects}
    pids = {pid for pid, _host in keys}
    if not keys or not pids <= set(slugs):
        return ''
    one = len(pids) == 1
    names = sorted({host if one else f'{slugs[pid]}/{host}' for pid, host in keys})
    if len(names) > overview.LINK_NAMES or not all(overview._LINKABLE.match(host) for _pid, host in keys):
        return ''
    href = overview.hosts_href(slugs[next(iter(pids))] if one else overview.ALL_PROJECTS, names=','.join(names), label=clean(label, overview.LINK_LABEL))
    return f'{base}{href}' if len(href) <= overview.LINK_CHARS else ''


def _new_hosts(scope, start, end, base=''):
    from cveFeed.models import AssetChange
    new, gone = {}, set()
    labels = {p.pk: p.name for p in scope.projects}
    rows = AssetChange._base_manager.filter(project_id__in=scope.ids, kind__in=('host_new', 'host_retired'), detected_at__gte=start, detected_at__lt=end)
    for project_id, host, kind in rows.order_by('detected_at', 'id').values_list('project_id', 'host', 'kind'):
        key = (project_id, host.lower())
        if kind == 'host_new':
            new.setdefault(key, host)  # a name once per project, however many times it was found
        else:
            gone.add(key)
    gone -= set(new)  # a host that went away and came back in the same period is not "gone"
    ordered = sorted(new.items(), key=lambda kv: (kv[1].lower(), kv[0][0]))
    more = max(0, len(new) - NEW_HOSTS_SHOWN)
    return {'count': len(new), 'more': more, 'gone': len(gone),
            # the list names NEW_HOSTS_SHOWN: its "and N more" opens the Hosts page listing every new host
            'link': _hosts_link(base, scope, [(pid, host) for (pid, _), host in ordered], 'New hosts of the period') if more else '',
            'names': [{'host': clean(host, 120), 'project': clean(labels.get(pid, ''), 80) if scope.kind == 'org' else ''} for (pid, _), host in ordered[:NEW_HOSTS_SHOWN]]}


def _hygiene(scope, sources):
    from cveFeed import counts
    from cveFeed.models import TlsCertificate
    certs = counts.expiring_certificates(TlsCertificate._base_manager.filter(domain__project_id__in=scope.ids)).count()
    return {'open': sources['hygiene'].count(), 'certs_expiring': certs}




def _threat_item(group, base, monthly):
    """One email item from an ``overview.threat_groups`` group (see the module text)."""
    shown = group['hosts'][:HOSTS_SHOWN]
    total = group.get('affected') or group['matched']
    links = group.get('links') or {}
    hosts_href = ((links.get('matched') if group['matched'] else links.get('product_only')) or {}).get('href') or ''
    badges = [b['text'] for b in group['badges']]
    if group['confirmed']:
        badges.insert(1, f"Proven on {group['confirmed']:,} host{'' if group['confirmed'] == 1 else 's'}")
    ids = group['cve_ids']
    link = group['link'] or (f'{base}/cve/cves/?id={quote(ids[0], safe="")}' if len(ids) == 1 else '')
    summary = report_threats.one_line(group['summary'])  # one line: the hosts and the action come first, the vendor's text is not the point
    return {'source': 'zero_wire' if group['link'] else 'cve', 'title': clean(group['title'], 200), 'summary': summary.replace(' this week', ' this month') if monthly else summary,
            'link': link, 'badges': badges, 'cves': [{'id': c, 'link': f'{base}/cve/cves/?id={quote(c, safe="")}'} for c in ids[:12]], 'cve_ids': ids[:12],
            'fixed_in': [clean(v, 60) for v in group['fixed_in'][:4]], 'hosts': [{'host': h['host'], 'project': h['project']} for h in shown],
            'hosts_more': max(0, total - len(shown)), 'hosts_total': total, 'hosts_link': f'{base}{hosts_href}' if hosts_href else '', 'unknown': group['product_only'] if group['matched'] else 0,
            'proven': group['confirmed'], 'product': group['product'], 'action': group.get('action') or '', 'tier': group.get('tier') or ''}


def _threats(scope, start, end, base, monthly):
    """``(items, more, checked, note, ok)``: the vulnerabilities of the period that affect the scope's own hosts, grouped, at most THREATS_SHOWN; ``more`` the groups
    left out; ``checked`` how many announced items were looked at in all; ``ok`` False when the section could not be built."""
    stats = {}
    try:
        entries, note = report_threats.top(scope, start, end, limit=overview.THREAT_LIMIT, keep_hosts=True, with_hosts=True, stats=stats)
    except Exception:  # noqa: BLE001 - the section is a bonus: a failure in it never stops the email
        logging.getLogger(__name__).warning('could not build the most important vulnerabilities', exc_info=True)
        return [], 0, 0, '', False, []
    found = entries  # report_threats.top returns only what affects a host of the scope
    names = {p.pk: p.name for p in scope.projects}
    slugs = {p.pk: p.slug for p in scope.projects}

    def links(live):  # each group's exact hosts on the Hosts page, so its "+N more hosts" opens every one of them (overview.host_links)
        try:
            overview.host_links(live, scope.ids, slugs)
        except Exception:  # noqa: BLE001 - the item still shows its count, without the link
            logging.getLogger(__name__).warning('could not link the vulnerabilities of the email to their hosts', exc_info=True)
    groups, _ = overview.threat_groups(found, names, len(scope.ids) > 1, links=links)
    items = [_threat_item(g, base, monthly) for g in groups[:THREATS_SHOWN]]
    return items, max(0, len(groups) - THREATS_SHOWN), stats.get('checked', len(entries)), note if items else '', True, groups


def _status(scope, now, groups):
    """``(status, counts, ranking)`` from the Overview's own functions: the sentence of the top of the Overview, the hosts by what leads them, and the
    ranking both come from (``needs_now`` lists its hosts)."""
    ids = list(scope.ids)
    ranking, hosts = situations.ranked(ids)
    counts = overview.host_counts(ranking)
    lead = next((g for g in groups if g['matched']), None)
    status = overview.status_block(hosts, counts, situations.last_scan(ids) if hosts else None, now, lead, None)
    return status, counts, ranking


FIXED_HOW = (  # how a finding came to be fixed, in the words the Fixed tile says it, most deliberate first
    ('person', '{n:,} marked fixed by a person'),
    ('retest', '{n:,} confirmed fixed by a retest'),
    ('scan', '{n:,} found fixed by a later scan'),
    ('gone', '{n:,} closed because the host was archived or went away'),
)


def _fixed(closed, start, end):
    """``(total, {how: n})``: the findings marked fixed in the period (the Fixed tile), and how: a person marked it, a retest confirmed it, a scan or check
    found it fixed (``Closed automatically:``), or its host was archived or left the inventory (``archive_closure``). One grouped query per kind."""
    from cveFeed import archive_closure
    how = dict.fromkeys((k for k, _ in FIXED_HOW), 0)
    for key in SOURCE_FIELD:
        qs = _in_period(closed[key].filter(remediation_status='fixed'), 'remediation_updated_at', start, end)
        for row in qs.order_by().values('remediation_by_id', 'triage__retest_state', 'remediation_note').annotate(n=Count('id')):
            note = row['remediation_note'] or ''
            if note.startswith((archive_closure.ARCHIVED, archive_closure.GONE)):
                how['gone'] += row['n']
            elif row['triage__retest_state'] == 'verified_fixed':
                how['retest'] += row['n']
            elif row['remediation_by_id']:
                how['person'] += row['n']
            else:
                how['scan'] += row['n']
    return sum(how.values()), how


def fixed_note(how):
    """"54 found fixed by a later scan, 57 closed because the host was archived or went away": what the Fixed tile counts, in plain words; '' when nothing was fixed."""
    return ', '.join(text.format(n=how[key]) for key, text in FIXED_HOW if how.get(key))


def build(scope, start, end, cadence, now, tz='UTC'):
    """The digest of ``scope`` (an ``agentapi.report_scope.ReportScope``) for the period from ``start`` to ``end`` (aware datetimes). ``tz``: the
    zone the period and the "as of" line are written in."""
    base = mailer.base_url()
    sources, _ = report_data._sources(scope.svc_scope(), False)
    closed, _ = report_data._sources(scope.svc_scope(), True)
    new_findings = sum(_in_period(sources[key], field, start, end).count() for key, field in SOURCE_FIELD.items())
    fixed, fixed_how = _fixed(closed, start, end)
    monthly = cadence == 'monthly'
    threats, more, checked, note, ok, groups = _threats(scope, start, end, base, monthly)
    status, host_groups, ranking = _status(scope, now, groups)
    if monthly:
        status = {**status, 'headline': status['headline'].replace(' this week', ' this month'), 'sub': status['sub'].replace(' this week', ' this month')}
    now_numbers = _current(scope)
    # the heat line: open CVE matches and scanner findings by heat, the PDF report's own figure (report_data.open_counts) over the same sources
    opened = report_data.open_counts(sources)
    before = _previous(scope, start)
    local_end = end.astimezone(report_schedule.zone(tz))
    label = report_schedule.period_label(start, end, tz, monthly=monthly)
    hygiene = _hygiene(scope, sources)
    # the open findings above as distinct issues (cveFeed.counts.distinct_issues): the same actionable set compute_snapshot counted, the CVE matches grouped
    # by product and version as the Findings list groups them
    from cveFeed import counts
    open_issues = counts.distinct_issues(now_numbers['open_findings'],
                                         svc._finding_sources(scope.svc_scope(), {'status': 'actionable', 'type': 'cve'}, counting=True)['cve'])
    period_word = 'month' if monthly else 'week'
    headline = {'open_findings': now_numbers['open_findings'], 'open_issues': open_issues, 'exposed_hosts': now_numbers['exposed_hosts'], 'hosts': now_numbers['hosts'],
                'heat': opened['heat'], 'heat_kinds': opened['by_kind'], 'new_findings': new_findings, 'new_worth_a_look': situations.new_worth_a_look(scope.ids, start, end), 'fixed': fixed,
                'fixed_how': fixed_how, 'needs': host_groups['needs'], 'proven': host_groups['proven'], 'likely': host_groups['likely'], 'hygiene_high': host_groups['hygiene'],
                'hygiene_open': hygiene['open'], 'compared': before is not None, 'compared_note': '' if before is not None else 'First report: no comparison yet',
                'needs_prev': (before or {}).get('needs'), **{f'{k}_prev': (before or {}).get(k) for k in ('open_findings', 'exposed_hosts', 'hosts')}}
    return {
        'title': 'Monthly report' if monthly else 'Weekly report', 'cadence': cadence, 'scope_name': clean(scope.label, 120), 'scope_kind': scope.kind,
        'org_name': clean(scope.org.name if scope.kind == 'org' else (scope.project.org.name if scope.project.org_id else ''), 120),
        'project_names': [clean(n, 80) for n in sorted(p.name for p in scope.projects)],
        'period': {'start': start.isoformat(), 'end': end.isoformat(), 'label': label,
                   'short': label if label != report_schedule.period_label(start, end, tz) else report_schedule.short_label(start, end, tz)},
        'status': {k: clean(status[k], 400) for k in ('tone', 'pill', 'headline', 'sub', 'state')},
        # the hosts behind each count of the status sentence, from the same ranking and rule (cveFeed.needs_now)
        'needs_now': needs_now.build(scope.ids, base, ranking, org_slug=scope.org.slug if scope.kind == 'org' else None),
        'headline': headline, 'threats': threats, 'threats_more': more, 'threats_checked': checked, 'threats_note': note, 'threats_ok': ok,
        'threats_empty': '' if (threats or not ok) else report_threats.empty_sentence(period_word),
        'top_findings': _top_findings(scope, sources, base, now),
        'data_notices': feed_notice.notices_for(sources),  # the Greenbone Community Feed's ODbL notice when OpenVAS results are among the findings
        'new_hosts': _new_hosts(scope, start, end, base), 'hygiene': hygiene, 'links': _links(scope, base),
        # one quiet line, only when a service uses cryptography that is broken today (cveFeed.crypto_readiness); the classical-only key exchange never
        'crypto_line': clean(crypto_readiness.digest_line(scope.ids), 300),
        'instance': mailer._instance(mailer.row()), 'as_of': f'{local_end:%b} {local_end.day}, {local_end:%H:%M} ({tz})',
    }


# --- writing it ----------------------------------------------------------------------------------------------------------------

def _delta(now, before, unit, rise='bad'):
    """``(text, tone)`` for a figure: "▼ 4 since last week" and "▲ 3 since last week", a word as well as a colour so it reads without one. ``rise`` is the tone of a
    rise: ``'bad'`` (red; a fall is green) for a figure that is better when lower, ``'neutral'`` (grey either way) for one that is not news either way, such as the
    number of discovered hosts. Empty when there is nothing to compare with."""
    if before is None:
        return '', ''
    diff = now - before
    if diff == 0:
        return f'no change since {unit}', 'flat'
    if rise == 'neutral':
        return (f'▼ {-diff} since {unit}' if diff < 0 else f'▲ {diff} since {unit}'), 'neutral'
    return (f'▼ {-diff} since {unit}', 'good') if diff < 0 else (f'▲ {diff} since {unit}', 'bad')


def _tiles(digest):
    h = digest['headline']
    unit = 'last month' if digest['cadence'] == 'monthly' else 'last week'
    period = 'this month' if digest['cadence'] == 'monthly' else 'this week'
    needs, n_tone = _delta(h['needs'], h['needs_prev'], unit)
    facing, e_tone = _delta(h['exposed_hosts'], h['exposed_hosts_prev'], unit, rise='neutral')
    of_hosts = f"out of {h['hosts']:,} host{'' if h['hosts'] == 1 else 's'}" if h['hosts'] else ''
    return [{'label': 'Needs attention', 'value': f"{h['needs']:,}", 'delta': needs, 'tone': n_tone, 'note': f"host{'' if h['needs'] == 1 else 's'} to look at"},
            {'label': 'Hosts with open findings', 'value': f"{h['exposed_hosts']:,}", 'delta': facing, 'tone': e_tone, 'note': of_hosts},
            {'label': 'New issues worth a look', 'value': f"{h['new_worth_a_look']:,}", 'delta': '', 'tone': '', 'note': period},
            {'label': f'Fixed {period}', 'value': f"{h['fixed']:,}", 'delta': '', 'tone': '', 'note': fixed_note(h.get('fixed_how') or {})}]


def heat_line(digest):
    """``[{'heat', 'text', 'gloss'}]``: Fire, Smoke and Ice in words: "No Fire", "14 Smoke (worth a look)", "643 Ice (low priority)". The counts are the
    open CVE matches and scanner findings by heat (``HEAT_LINE_LABEL``), the PDF report's figure."""
    heat = digest['headline']['heat']
    spec = (('fire', 'Fire', 'needs action now'), ('smoke', 'Smoke', 'worth a look'), ('ice', 'Ice', 'low priority'))
    return [{'heat': key, 'text': f'{heat[key]:,} {name}' if heat[key] else f'No {name}', 'gloss': f'({gloss})' if heat[key] else ''} for key, name, gloss in spec]


def totals_parts(digest):
    """``(total, parts)``: the open items as the totals line says them, every part counted once: the CVE matches and scanner findings (the sum of the
    heat line below it, which splits them into Fire, Smoke and Ice) and the hygiene notes. ``total`` is the sum of the parts, so the sentence always
    adds up; it equals ``open_findings`` (the Overview's figure, ``tests/test_count_rules.py``)."""
    h = digest['headline']
    findings = sum(h['heat'][k] for k in ('fire', 'smoke', 'ice'))
    parts = []
    if findings:
        parts.append(f"{findings:,} CVE match{'' if findings == 1 else 'es'} and scanner finding{'' if findings == 1 else 's'}")
    if h['hygiene_open']:
        parts.append(f"{h['hygiene_open']:,} hygiene note{'' if h['hygiene_open'] == 1 else 's'}")
    return findings + h['hygiene_open'], parts


def totals_line(digest):
    """The big totals as one quiet sentence, never a tile: "1,246 items are tracked in cvENGINE: 884 CVE matches and scanner findings and
    362 hygiene notes." The parts add up to the total (``totals_parts``); "lower-priority items" when nothing needs a person."""
    h = digest['headline']
    total, parts = totals_parts(digest)
    if not total:
        return ''
    quiet = not (h['needs'] or h['heat']['fire'] or h['heat']['smoke'])
    return (f"{total:,} {'lower-priority ' if quiet else ''}item{'' if total == 1 else 's'} {'is' if total == 1 else 'are'} tracked in cvENGINE"
            + (f": {' and '.join(parts)}" if parts else '') + '.')


def issues_line(digest):
    """The same open items as distinct issues, the sentence after the totals line (which already gave their number, so it is not repeated): "They are
    883 distinct issues. Version-only matches on the same product and version of one host are one fix, so they count as one issue." Empty when nothing
    is open (or the digest predates the figure)."""
    from cveFeed import counts
    h = digest['headline']
    if not h.get('open_findings') or h.get('open_issues') is None:
        return ''
    issues = h['open_issues']
    return f"{'It is' if h['open_findings'] == 1 else 'They are'} {issues:,} distinct issue{'' if issues == 1 else 's'}. {counts.ISSUES_NOTE}"


def _preheader(digest):
    status = digest['status']['headline'].rstrip('.')
    if digest['threats']:
        n = len(digest['threats']) + digest['threats_more']
        return f"{digest['scope_name']}: {n} new vulnerabilit{'y' if n == 1 else 'ies'} affect{'s' if n == 1 else ''} your hosts. {status}."
    if digest['threats_empty']:  # the first words the inbox shows: nothing new reaches a host here
        return f"{digest['scope_name']}: {digest['threats_empty']} {status}."
    return f"{digest['scope_name']}: {status}."


def subject(digest):
    """The subject: the scope and period, then one calm clause that says what is true: fire, something proven, hosts worth a look or nothing."""
    h = digest['headline']
    text = f"cvENGINE {digest['cadence']} report: {digest['scope_name']} ({digest['period']['short']})"
    fire = h['heat']['fire']
    if fire:
        text += f': {fire} on fire'
    elif h['proven']:
        text += f": {h['proven']} proven"
    elif h['needs']:
        text += f": {h['needs']} host{'' if h['needs'] == 1 else 's'} worth a look"
    else:
        text += ': nothing needs you'
    return text if len(text) <= 120 else text[:119].rstrip() + '…'


def render(digest, sub=None, recipient='', unsubscribe_url='', attachment=None, owner_name=''):
    """``(subject, text, html)`` of the email for one recipient. ``sub``: the ReportSubscription (its name and owner go in the footer), None for a
    preview of unsaved settings. ``attachment``: how the full report went, ``{state: 'attached'|'too_large'|'failed', kind, filename, mb, limit_mb}``
    or None for none."""
    tiles = _tiles(digest)
    context = {'d': digest, 'tiles': tiles, 'tile_rows': [tiles[i:i + 2] for i in range(0, len(tiles), 2)], 'sub_name': clean(sub.name, 80) if sub is not None else digest['title'],
               'owner': clean(owner_name, 80), 'unsubscribe_url': unsubscribe_url, 'attachment': attachment, 'preheader': _preheader(digest),
               'heat_line': heat_line(digest), 'heat_label': HEAT_LINE_LABEL, 'totals_line': totals_line(digest), 'issues_line': issues_line(digest), 'colours': HEAT_COLOURS,
               'tone_colour': {'fire': HEAT_COLOURS['fire'], 'smoke': HEAT_COLOURS['smoke'], 'ok': '#2f6048'}.get(digest['status']['tone'], HEAT_COLOURS['ice']),
               'period_word': 'month' if digest['cadence'] == 'monthly' else 'week', 'cadence_upper': digest['cadence'].upper()}
    return (subject(digest), render_to_string('cveFeed/email/report_digest.txt', context), render_to_string('cveFeed/email/report_digest.html', context))
