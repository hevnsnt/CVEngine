"""CVEngine UI: dashboard + live CVE feed, onboarding, and the live asset graph.

Pages are server-rendered shells; the live parts poll the small JSON endpoints
below, so the UI updates on its own without a reload.
"""
import json
import logging
import re
import time
from urllib.parse import quote

from django.db.models import F
from django.db.models import Count
from django.http import JsonResponse
from django.http import Http404, HttpResponseBadRequest
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.views.decorators.http import require_GET, require_POST
from rolepermissions.decorators import has_permission_decorator

from cveFeed import feed_notice, port_flood, snapshot_cache
from cveFeed.discovery import NUCLEI_SCAN_ACTIVITY_NAMES
from cveFeed.models import (AgentActivity, AutoFireRun, CVEEntry, CVEMatch, DiscoveryEvent, GeneratedTemplate, HygieneFinding,
                            TlsCertificate)
from cveFeed.threat import FIRE, HEAT_RANK, ICE, SMOKE, classify_threat_tier, host_heat, match_heat
from startScan.models import OPEN_PORT_STATES, open_services
from targetApp.target_types import is_public_address
from cvengine.definitions import FOUR_OH_FOUR_URL, PERM_MODIFY_SYSTEM_CONFIGURATIONS

logger = logging.getLogger(__name__)

FEED_PAGE = 30
FEED_MAX = 100
ALL_PROJECTS = '_all'  # reserved slug of the read-only combined view (tenancy.roles.ALL_PROJECTS)
GRAPH_NODE_CAP = 1500


def _tier(entry):
    return classify_threat_tier(
        kev=entry.kev, epss_reached=entry.epss_reached,
        exploit_db=entry.exploit_db, cvss=entry.cvss)


def serialize_cve(entry, match_count=0):
    return {
        'id': entry.pk,
        'cve_id': entry.cve_id,
        'title': (entry.title or entry.original_description or '')[:140],
        'cvss': entry.cvss,
        'tier': _tier(entry),
        'kev': bool(entry.kev),
        'exploit_db': bool(entry.exploit_db),
        'epss': bool(entry.epss_reached),
        'published_at': entry.published_at.isoformat() if entry.published_at else None,
        'matches': match_count,
    }


def asset_status(sub, scanned_ids, vulnerable_ids, nuclei_done=()):
    """How far along a discovered host is, for the graph's colour coding.

    unscanned: known (from discovery or certificate transparency) but nuclei has not looked at it yet.
    scanned: nuclei has run over it (its scan's nuclei stage finished, or it has a nuclei finding) and flagged nothing worth acting on.
    vulnerable: an open, non-informational finding or a CVE match the AI has not ruled out.
    """
    if sub.pk in vulnerable_ids:
        return 'vulnerable'
    if sub.pk in scanned_ids or sub.scan_history_id in nuclei_done:
        return 'scanned'
    return 'unscanned'


_SEV_NAME = {4: 'critical', 3: 'high', 2: 'medium', 1: 'low', 0: 'info'}
TIER_RANK = {FIRE: 3, SMOKE: 2, ICE: 1}


SCORE_PARTS_MAX = 16


def score_part(line):
    """One stored score line as the dashboard and the host page read it: the label, the points, the plain sentence and the evidence it links to.
    A line stored before the sentences existed has only a label and points."""
    ref = line.get('ref')
    return {'label': str(line.get('label', ''))[:200], 'points': int(line.get('points') or 0), 'kind': str(line.get('kind') or '')[:30],
            'text': str(line.get('text') or '')[:600], 'ref': ref if isinstance(ref, dict) else None}


def _host_tip(sub, live_matches, severities, aliases=(), addresses=None):
    """A compact summary for the attack-surface hover card: no extra queries, only the prefetched matches/ips and the
    host's stored score reasons. Severities is the list of open-finding severities already gathered for this host. ``addresses``: the host's
    IP addresses when the caller already read them as values (else the prefetched ``ip_addresses``)."""
    worst = None
    for match in live_matches:
        tier = match_heat(match)
        if worst is None or TIER_RANK.get(tier, 0) > TIER_RANK.get(worst[1], 0):
            worst = (match.cve_entry.cve_id, tier)
    detail = sub.score_detail or [] if hasattr(sub, 'score_detail') else []
    reasons = [r.get('label', '') for r in detail][:3]
    # every line of the score, so the lines add up to the number on the tile (at most a dozen: one per component of cveFeed.scoring)
    score_parts = [score_part(r) for r in detail[:SCORE_PARTS_MAX]]
    return {
        'project': sub.target_domain.project.name if sub.target_domain_id and sub.target_domain.project_id else '',
        'org': (sub.target_domain.project.org.name if sub.target_domain_id and sub.target_domain.project_id
                and sub.target_domain.project.org_id else ''),
        'ips': len(set(addresses) if addresses is not None else {ip.address for ip in sub.ip_addresses.all()}),
        'cves': len(live_matches),
        'top_cve': worst[0] if worst else '',
        'top_tier': worst[1] if worst else '',
        'findings': len(severities),
        'max_sev': _SEV_NAME.get(max(severities), '') if severities else '',
        'reasons': [r for r in reasons if r],
        'score_parts': score_parts,
        'score_sum': sum(p['points'] for p in score_parts),
        'project_slug': sub.target_domain.project.slug if sub.target_domain_id and sub.target_domain.project_id else '',
        'aliases': list(aliases)[:12],
    }


# what graph_payload reads of a host row and its target, project and organization (the wide columns of a host are never loaded)
GRAPH_SUB_FIELDS = ('name', 'score', 'score_detail', 'scan_history', 'target_domain', 'target_domain__name', 'target_domain__alias', 'target_domain__note',
                    'target_domain__scope_mode', 'target_domain__project', 'target_domain__project__slug', 'target_domain__project__name',
                    'target_domain__project__org', 'target_domain__project__org__name')
# a match needs its CVE's tier fields only: never the prose columns
# (and what decides whether it is version-only: its source, evidence and Triage validation status, threat.match_heat)
GRAPH_MATCH_FIELDS = ('subdomain_id', 'ai_verdict', 'evidence', 'version_in_range', 'template_result', 'distro_status', 'source', 'cve_entry__cve_id',
                      'cve_entry__kev', 'cve_entry__epss_reached', 'cve_entry__exploit_db', 'cve_entry__cvss', 'remediation_status',
                      'triage__validation_status', 'triage__heat_override', 'triage__status', 'triage__classification')


def graph_payload(domain_id=None, scan_id=None):
    """Nodes/edges for the asset graph: domain > subdomain > ip, and subdomain > cve. Only live hosts are drawn (they resolved
    to an IP, or something saw them answer); names that never resolved are left out. Ports belong on the host's detail card.

    Every read is one statement over all the drawn hosts, never one per host: the hosts (only the columns drawn), their addresses (as
    plain values), the live CVE matches of the hosts and of their other names in one statement, the findings of both in one statement (whether
    each is open and actionable, and its heat, are worked out by the database in the same read), and the projects with their hygiene counts in one."""
    from django.db.models import BooleanField, Case, Exists, IntegerField, OuterRef, Q, Value, When
    from startScan.models import IpAddress, Subdomain, Vulnerability
    from cveFeed import internal_view
    from cveFeed.graph_overview import root_for

    subs = Subdomain.objects.all()
    if domain_id:
        subs = subs.filter(target_domain_id=domain_id)
    if scan_id:
        subs = subs.filter(scan_history_id=scan_id)  # one scan asked for by id: exactly its rows
    else:
        from cveFeed.counts import rep_ids, snapshot_rep_ids
        # otherwise each host once: the row the Hosts page shows. The collapse runs once; the drawn hosts and the per-project totals below read its ids
        subs = subs.filter(pk__in=snapshot_rep_ids() if not domain_id else rep_ids(domain_id))
    nodes, edges = {}, set()
    by_name = {}

    def node(node_id, kind, label, **extra):
        if len(nodes) < GRAPH_NODE_CAP or node_id in nodes:
            nodes.setdefault(node_id, {'id': node_id, 'kind': kind, 'label': label, **extra})
            return True
        return False

    from cveFeed.counts import CLOSED, LIVE_HOST_Q, RULED_OUT
    from django.db.models import F
    through = Subdomain.ip_addresses.through
    # LIVE_HOST_Q as an EXISTS: the same rows, each once, without joining every address row and then DISTINCT over every column of the host
    listed = subs.filter(Q(Exists(through.objects.filter(subdomain_id=OuterRef('pk')))) | Q(http_status__gt=0))
    # the riskiest hosts first, then by name: past the node cap the drawn hosts are the ones that matter, and the same ones on every poll
    sub_list = list(listed.select_related('target_domain__project__org').only(*GRAPH_SUB_FIELDS)
                    .order_by(F('score').desc(nulls_last=True), 'name', 'pk')[:GRAPH_NODE_CAP])
    sub_ids = [s.pk for s in sub_list]
    # each host's addresses, as values, in address id order: a join has no order of its own, so without it a host's addresses (and which of
    # them fit under the node cap) could come back in a different order on each read
    ips = {}
    for sub_id, ip_id, address in (IpAddress.objects.filter(ip_addresses__id__in=sub_ids).order_by('id')
                                   .values_list('ip_addresses__id', 'id', 'address')):
        ips.setdefault(sub_id, []).append((ip_id, address))

    # one host, several names: the evidence of the other names on the same addresses counts for the host drawn
    from cveFeed.counts import host_siblings
    siblings = host_siblings(sub_ids)
    sibling_ids = {i for rows in siblings.values() for i, _ in rows}  # never one of sub_ids (host_siblings leaves those out)
    wanted_ids = [*sub_ids, *sorted(sibling_ids)]

    # the live CVE matches (not ruled out, not closed: counts.match_is_live) of the drawn hosts and of their other names, in one statement and in
    # the model's order, which is the order each host's own list had when it was prefetched
    own_matches, sibling_matches = {}, {}
    for m in CVEMatch.objects.filter(subdomain_id__in=wanted_ids).exclude(ai_verdict=RULED_OUT).exclude(remediation_status__in=CLOSED) \
            .only(*GRAPH_MATCH_FIELDS).select_related('cve_entry', 'triage'):
        (sibling_matches if m.subdomain_id in sibling_ids else own_matches).setdefault(m.subdomain_id, []).append(m)

    # every finding of the drawn hosts and their other names in one statement. "scanned" = at least one finding exists at all, even an info-only one
    # (something looked); an open one of low or above that is not closed is actionable and makes the host "vulnerable". Each actionable finding's
    # severity (the tip) and heat (threat.finding_heat_rank_expr: under the KEV policy a finding that names CVEs follows the CVE rule, any other its
    # severity), worked out by the database for those rows only
    from cveFeed.threat import finding_heat_rank_expr
    heat_names = {rank: heat for heat, rank in HEAT_RANK.items()}
    actionable = Q(open_status=True, severity__gte=1) & ~Q(remediation_status__in=CLOSED)
    scanned_ids, vulnerable_ids = set(), set()
    severities, finding_heats, own_findings, sibling_findings = {}, {}, {}, {}
    for sub_id, severity, name, live, rank in Vulnerability.objects.filter(subdomain_id__in=wanted_ids).annotate(
            _graph_live=Case(When(actionable, then=Value(True)), default=Value(False), output_field=BooleanField()),
            _graph_heat=Case(When(actionable, then=finding_heat_rank_expr()), default=Value(None), output_field=IntegerField())) \
            .values_list('subdomain_id', 'severity', 'name', '_graph_live', '_graph_heat'):
        if sub_id in sibling_ids:
            if live:
                sibling_findings.setdefault(sub_id, []).append((severity, name, heat_names.get(rank)))
            continue
        scanned_ids.add(sub_id)
        if not live:
            continue
        vulnerable_ids.add(sub_id)
        severities.setdefault(sub_id, []).append(severity)
        if rank in heat_names:
            finding_heats.setdefault(sub_id, []).append(heat_names[rank])
        own_findings.setdefault(sub_id, set()).add((severity, name))
    vulnerable_ids |= set(own_matches)

    from startScan.models import ScanActivity
    nuclei_done = set(ScanActivity.objects.filter(scan_of_id__in={s.scan_history_id for s in sub_list if s.scan_history_id},
                                                  name__in=NUCLEI_SCAN_ACTIVITY_NAMES, status=2).values_list('scan_of_id', flat=True))
    # the alias and note a person gave each host (one query): the node's label stays the name, the tooltip and card add them
    from types import SimpleNamespace
    from agentapi.services import alias_and_note
    from cveFeed.models import HostProfile
    wanted = {s.name.lower() for s in sub_list} | {n.lower() for rows in siblings.values() for _, n in rows}
    tags = {(project_id, host): {'alias': alias, 'note': note}
            for project_id, host, alias, note in HostProfile.objects.filter(host__in=wanted).exclude(alias='', note='')
            .values_list('project_id', 'host', 'alias', 'note')}
    # an exposed secret's heat (cveFeed.secret_heat), read for every drawn host and its other names at once, as the host card reads it
    from cveFeed import secret_heat
    def _pid(s):
        return s.target_domain.project_id if s.target_domain_id else None
    secret_ranks = secret_heat.rank_for({(_pid(s), n.lower()) for s in sub_list if _pid(s) for n in [s.name, *(n for _, n in siblings.get(s.pk, []))]})
    secret_names = {r: t for t, r in secret_heat.RANK.items()}
    cut = False  # the node cap stopped the drawing before every host was in
    for sub in sub_list:
        sid = f'sub:{sub.pk}'
        status = asset_status(sub, scanned_ids, vulnerable_ids, nuclei_done)
        mine = own_matches.get(sub.pk, [])
        live = list(mine)
        sev = list(severities.get(sub.pk, []))
        temps = list(finding_heats.get(sub.pk, []))
        sibs = siblings.get(sub.pk, [])
        have = {m.cve_entry.cve_id for m in live}
        seen_findings = set(own_findings.get(sub.pk, ()))
        for other_id, _ in sibs:
            for m in sibling_matches.get(other_id, []):
                if m.cve_entry.cve_id not in have:
                    have.add(m.cve_entry.cve_id)
                    live.append(m)
            for severity, name, temp in sibling_findings.get(other_id, []):
                if (severity, name) not in seen_findings:
                    seen_findings.add((severity, name))
                    sev.append(severity)
                    if temp:
                        temps.append(temp)
        if status != 'vulnerable' and (live or sev):
            status = 'vulnerable'
        tiers = [match_heat(m) for m in live] + temps
        tiers += [secret_names[secret_ranks[(_pid(sub), n.lower())]] for n in [sub.name, *(n for _, n in sibs)] if (_pid(sub), n.lower()) in secret_ranks]
        heat = host_heat(status, tiers, [])
        given = alias_and_note(sub, [SimpleNamespace(name=n, target_domain=sub.target_domain) for _, n in sibs], tags)
        host_ips = ips.get(sub.pk, [])
        if not node(sid, 'subdomain', sub.name, target=sub.target_domain.name if sub.target_domain_id else '',
                    **{k: given[k] for k in ('alias', 'note') if given[k]},
                    project=sub.target_domain.project.slug if sub.target_domain_id and sub.target_domain.project_id else '',
                    status=status, heat=heat, score=sub.score,
                    info=_host_tip(sub, live, sev, [n for _, n in sibs if n.lower() != sub.name.lower()], addresses=[a for _, a in host_ips]),
                    internal=internal_view.is_internal(sub.target_domain.project_id if sub.target_domain_id else None, sub.name),
                    network=internal_view.network_of(sub.target_domain.project_id if sub.target_domain_id else None, sub.name)):
            cut = True
            break
        by_name[sub.name.lower()] = sid
        if sub.target_domain_id and node(f'dom:{sub.target_domain_id}', 'domain', sub.target_domain.name,
                **{k: getattr(sub.target_domain, k) for k in ('alias', 'note') if getattr(sub.target_domain, k)},
                project=sub.target_domain.project.slug if sub.target_domain.project_id else '',
                project_name=sub.target_domain.project.name if sub.target_domain.project_id else '',
                root=root_for(sub.target_domain)):
            edges.add((f'dom:{sub.target_domain_id}', sid))
        for ip_id, address in host_ips:
            if node(f'ip:{ip_id}', 'ip', address):
                edges.add((sid, f'ip:{ip_id}'))
        for match in mine:
            cve = match.cve_entry
            if node(f'cve:{cve.pk}', 'cve', cve.cve_id, tier=_tier(cve)):
                edges.add((sid, f'cve:{cve.pk}'))
    # the discovery's own relationships (which host revealed which); scoped the same as the node query above,
    # and otherwise spans every scan the caller can see so the whole project's history draws as one graph.
    events = DiscoveryEvent.objects.exclude(parent_host='')
    if scan_id:
        events = events.filter(scan_id=scan_id)
    elif domain_id:
        events = events.filter(domain_id=domain_id)  # includes CT-monitor finds, which have no scan
    # only an edge between two drawn hosts is ever kept, so read only those (a name in the case the host row spells it and lower case, which
    # is how the discovery reports it), in a fixed order: an arbitrary 1500 of every pair ever stored dropped edges of drawn hosts at random
    drawn = {n for s in sub_list for n in (s.name, s.name.lower())}
    events = events.filter(host__in=drawn, parent_host__in=drawn)
    for parent, host in events.values_list('parent_host', 'host').distinct().order_by('parent_host', 'host')[:GRAPH_NODE_CAP]:
        a, b = by_name.get((parent or '').lower()), by_name.get((host or '').lower())
        if a and b and a != b:
            edges.add((a, b))
    drawn_hosts = sum(1 for n in nodes.values() if n['kind'] == 'subdomain')
    capped = cut or len(sub_list) >= GRAPH_NODE_CAP  # counted only when the cap may have cut the list
    total_hosts, per_project = drawn_hosts, {}
    if capped:
        from django.db.models import Count
        # sorted by project: a GROUP BY with no ORDER BY comes back in whatever order the plan finds the groups, so the same data could draw
        # the project counts in a different order from one request to the next
        per_project = dict(sorted({slug or '': n for slug, n in subs.filter(LIVE_HOST_Q).distinct().order_by().values_list('target_domain__project__slug')
                                   .annotate(n=Count('pk', distinct=True))}.items()))
        total_hosts = max(sum(per_project.values()), drawn_hosts)
    return {'nodes': list(nodes.values()), 'edges': [{'from': a, 'to': b} for a, b in sorted(edges)],
            'hosts': {'drawn': drawn_hosts, 'total': total_hosts, 'projects': per_project},
            'projects': _graph_projects(domain_id, scan_id)}


def _graph_projects(domain_id=None, scan_id=None):
    """``{slug: {'name', 'hygiene'}}`` for every project the caller sees: its open, actionable hygiene findings (the dashboard's Hygiene
    tile), which the graph hangs off the project's cloud beside its fire, smoke and ice hosts. Hygiene findings belong to a target, not
    a host row, so they are counted here rather than from the drawn hosts. One query: each project with its count beside it (the hygiene rows are
    read through their own scoped manager, as before)."""
    from django.db.models import Count, IntegerField, OuterRef, Subquery, Value
    from django.db.models.functions import Coalesce
    from cveFeed import counts
    from dashboard.models import Project
    if scan_id:
        hygiene = Value(0)  # one scan's graph: its hosts only
    else:
        found = counts.actionable_hygiene(HygieneFinding.objects.filter(domain__project_id=OuterRef('pk')))
        if domain_id:
            found = found.filter(domain_id=domain_id)
        hygiene = Coalesce(Subquery(found.order_by().values('domain__project_id').annotate(n=Count('id')).values('n'), output_field=IntegerField()),
                           Value(0))
    return {slug: {'name': name, 'hygiene': n} for slug, name, n in Project.objects.annotate(_graph_hygiene=hygiene).values_list('slug', 'name', '_graph_hygiene')}


def _running_scans(ScanHistory):
    from cveFeed.counts import running_scans
    return running_scans(ScanHistory.objects.all())


TIER_COUNTS_SECONDS = 30  # the catalogue's tier counts are the same for every scope: one count of it is shared this long by all of them


def _catalog_counts():
    """``{'total', 'fire', 'hot'}`` over every stored CVE: one pass over the catalogue for the three counts.

    The catalogue belongs to no project, so the answer is the same for every scope, and the headline snapshot of each scope used to count it
    again (four whole-catalogue counts per scope every ten seconds). It is kept ``TIER_COUNTS_SECONDS`` under a key of the heat policy (which
    decides the tiers), the live screen's revision (``bump_stats_revision`` drops it with the snapshots) and the newest CVE id (a new CVE
    shows at once). Without a cache it is counted every time, as before."""
    from django.core.cache import cache
    from django.db.models import Count, Max
    from cveFeed.threat import fire_tier_q, heat_policy, hot_tier_q
    policy = heat_policy()

    def count():
        return CVEEntry.objects.aggregate(total=Count('id'), fire=Count('id', filter=fire_tier_q(policy=policy)),
                                          hot=Count('id', filter=hot_tier_q(policy=policy)))
    key = f"cve:catalog-counts:{policy}:{snapshot_cache.revision()}:{CVEEntry.objects.aggregate(m=Max('id'))['m']}"
    try:
        got = cache.get(key)
    except Exception:  # noqa: BLE001 - a cache outage counts directly
        return count()
    if got is None:
        got = count()
        try:
            cache.set(key, got, TIER_COUNTS_SECONDS)
        except Exception:  # noqa: BLE001
            pass
    return got


def tier_counts(catalog=None):
    """fire / smoke / ice over every stored CVE, counted by the database (see cveFeed.threat.classify_threat_tier). ``catalog``: what
    ``_catalog_counts`` returned, when the caller already read it."""
    got = catalog or _catalog_counts()
    return {FIRE: got['fire'], SMOKE: got['hot'] - got['fire'], ICE: got['total'] - got['hot']}


def live_scan_counts():
    """Running and queued scans, and the background jobs in progress under finished scan records, read fresh on every poll (they are cheap and
    the first thing a person watches). The running window (a settings lookup) is read once for all three."""
    from django.db.models import Count, Q
    from cveFeed import counts
    from startScan.models import ScanHistory
    window = counts.running_window()
    # running and queued in one read of ScanHistory, as counts.running_scans and counts.queued_scans define them
    scans = ScanHistory.objects.aggregate(running=Count('id', filter=Q(scan_status=1, start_scan_date__gte=timezone.now() - window)),
                                          queued=Count('id', filter=Q(scan_status=-1)))
    return {'scans_running': scans['running'], 'scans_queued': scans['queued'],
            'scans_background_running': counts.background_running(window=window).count()}


def stats_payload():
    """Every headline number, defined once in ``cveFeed.counts`` (what each one counts is in that module's docstring)."""
    from cveFeed import counts, internal_view
    from startScan.models import Vulnerability
    from targetApp.models import Domain
    catalog = _catalog_counts()
    tiers = tier_counts(catalog)
    # the inventory is collapsed to one row per host ONCE; the host counts, the exposed count and the internal share are all read from those ids
    # (each used to collapse it again). While a snapshot is being built the ids are shared with the other snapshots of the scope (counts.snapshot_rep_ids)
    reps = counts.reps_of(counts.snapshot_rep_ids())
    from django.db.models import Count
    host_counts = reps.aggregate(total=Count('pk', distinct=True), live=Count('pk', filter=counts.LIVE_HOST_Q, distinct=True))  # one pass over the hosts, not two
    # the exposed CVE matches and the distinct issues they are, from ONE grouped read (cveFeed.counts.match_issues): the count it replaces was a COUNT
    # over the same rows, so the number beside it costs no extra statement unless two names of one project share a product version
    matches, match_issues = counts.match_issues(counts.exposed_matches())
    return {
        'targets': Domain.objects.count(),
        'certs_expiring': counts.expiring_certificates(TlsCertificate.objects.all()).count(),
        'certs_total': TlsCertificate.objects.count(),
        'hygiene_open': counts.actionable_hygiene(HygieneFinding.objects.all()).count(),
        'hosts': host_counts['total'],
        'hosts_live': host_counts['live'],
        **live_scan_counts(),
        'tiers': {FIRE: tiers[FIRE], SMOKE: tiers[SMOKE], ICE: tiers[ICE]},
        'cves': catalog['total'],
        'matches': matches,
        # the same matches as the Findings list draws them grouped: one script on sibling hosts is one row (cveFeed.finding_groups).
        # 'matches' stays the per-host count it always was; this is the number beside it that says how many distinct findings that is
        **dict(zip(('match_groups', 'match_groups_truncated'), counts.match_group_count())),
        # the same matches as distinct issues, as the Findings list's default view (group=product) shows them: the version-only matches of one
        # product and version on one host are one fix (cveFeed.counts.match_issues). Part of this snapshot, so it is as fresh as 'matches' beside it
        'match_issues': match_issues,
        'scanner_findings': counts.actionable_findings(Vulnerability.objects.all()).count(),
        'exposed_hosts': counts.exposed_host_count(reps),
        'internal': internal_view.summary(reps),  # the declared internal networks and their share of the numbers above (cveFeed.internal_view)
        'autofire_runs': AutoFireRun.objects.count(),
        'templates': GeneratedTemplate.objects.filter(status=GeneratedTemplate.STATUS_VALID).count(),
        'templates_pending': GeneratedTemplate.objects.filter(status=GeneratedTemplate.STATUS_DRAFT).count(),
        'templates_rejected': GeneratedTemplate.objects.filter(status__in=(GeneratedTemplate.STATUS_INVALID, GeneratedTemplate.STATUS_EXPIRED)).count(),
    }


# --- pages -------------------------------------------------------------------

SECTIONS = {
    'targets': 'Targets',
    'scans': 'Scans',
    'hosts': 'Hosts',
    'changes': 'Changes',
    'activity': 'Activity',
    'vulns': 'Findings',
    'matches': 'CVE matches',
    'hygiene': 'Hygiene',
    'secrets': 'Secrets',
    'suppliers': 'Suppliers',
    'situations': 'Situations',
    'keys': 'API keys',
    'sentinels': 'Sentinels',
    'internal': 'Internal network',
    'crypto': 'Crypto readiness',
}

# The one plain sentence under each page title: what the page is for, in words a person who has never opened it can use.
SECTION_PURPOSE = {
    'targets': 'The domains and addresses this project looks at; add one to start a first look.',
    'scans': 'Every scan of this project, newest first, with its status and what it found.',
    'hosts': 'Every machine found for this project, with how exposed it is and what was found on it.',
    'changes': 'What changed since the last scan: new hosts, new findings and things that went away.',
    'activity': 'What the engine is doing right now and what it did recently.',
    'vulns': 'Everything found or matched, in one list that you can filter by type.',
    'matches': 'Known vulnerabilities whose product and version match a host, unless the AI has ruled them out.',
    'hygiene': 'Certificates, email settings and TLS configuration: problems that are usually quick to fix.',
    'secrets': 'API keys, tokens and private keys your websites and scripts give away, and where each one was seen.',
    'suppliers': 'Outside companies your hosts depend on and what each one shows to the internet; these are never your own hosts.',
    'situations': 'What needs you, one host at a time: what is proven, likely or exposed on each, with the first thing to do, most urgent first.',
    'internal': 'The hosts inside your internal networks, which only a Sentinel inside the network scans: what was found on them and what runs now.',
    'crypto': 'Which services use cryptography that is broken today, which use only classical key exchange, and which are already post-quantum ready.',
}
# The same sentences for the all-projects view, which has no single project to point at.
ALL_PROJECTS_PURPOSE = {
    'targets': 'The domains and addresses every project you can access looks at.',
    'scans': 'Every scan across your projects, newest first, with its status and what it found.',
    'hosts': 'Every machine found across your projects, with how exposed it is and what was found on it.',
    'changes': 'What changed since the last scan: new hosts, new findings and things that went away.',
    'activity': 'What the engine is doing right now and what it did recently.',
    'vulns': 'Everything found or matched across your projects, in one list that you can filter by type.',
    'matches': 'Known vulnerabilities whose product and version match a host, unless the AI has ruled them out.',
    'hygiene': 'Certificates, email settings and TLS configuration across your projects: problems that are usually quick to fix.',
    'secrets': 'API keys, tokens and private keys your websites and scripts give away, and where each one was seen.',
    'suppliers': 'Outside companies your hosts depend on and what each one shows to the internet; these are never your own hosts.',
    'situations': 'What needs you across your projects, one host at a time, with the first thing to do, most urgent first.',
    'internal': 'The hosts inside the internal networks of your projects, which only a Sentinel inside each network scans: what was found and what runs now.',
    'crypto': 'Which services across your projects use cryptography that is broken today, which use only classical key exchange, and which are post-quantum ready.',
}
SCAN_PURPOSE = 'What this one scan did and what it found.'


SCOPE_KEY = 'cve_scope'  # the session's last chosen project (or ALL_PROJECTS): pages with no project in their address keep it


def remembered_scope(request, visible):
    """The project (or ALL_PROJECTS) this session last chose, when the caller can still see it; otherwise None. ``visible`` is
    the slugs the caller can see."""
    want = request.session.get(SCOPE_KEY) if hasattr(request, 'session') else None
    if want == ALL_PROJECTS:
        return want if len(visible) >= 2 else None
    return want if want in visible else None


def remember_scope(request, slug):
    if slug and hasattr(request, 'session') and request.session.get(SCOPE_KEY) != slug:
        request.session[SCOPE_KEY] = slug


def ui_context(request, active, slug=None, remember=True):
    """Shell context shared by every UI page: active nav item and the project switcher. ``slug`` may be the reserved ``_all``
    (the read-only combined view): the switcher then marks "All projects" selected. That option is offered only to a caller who
    can see two or more projects; with one there is nothing to combine. A page that names a project remembers it for the
    session (unless ``remember`` is false: a page that fell back to a project nobody chose); a page that names none (Sentinels,
    Settings, About ...) shows the remembered one, so the switcher and the section links carry the choice everywhere."""
    from dashboard.models import Project
    projects = list(Project.objects.order_by('name').values('slug', 'name', org_slug=F('org__slug'), org_name=F('org__name')))  # scoped to the caller
    if slug:
        if remember:
            remember_scope(request, slug)
    else:
        slug = remembered_scope(request, [p['slug'] for p in projects]) or (ALL_PROJECTS if len(projects) >= 2 else None)
    current = slug or (projects[0]['slug'] if projects else None)
    # the organizations the caller's projects belong to; the switcher shows an organization choice only when there are two or more
    orgs = []
    for p in projects:
        p['org_slug'] = p['org_slug'] or ''
        if p['org_slug'] not in [o['slug'] for o in orgs]:
            orgs.append({'slug': p['org_slug'], 'name': p['org_name'] or 'No organization'})
    orgs.sort(key=lambda o: o['name'].lower())
    current_org = next((p['org_slug'] for p in projects if p['slug'] == current), '') if slug != ALL_PROJECTS else None
    # All projects narrowed to one organization (chosen in the switcher; ?org= names it and the session keeps it)
    scope_org = ''
    if slug == ALL_PROJECTS and len(orgs) >= 2:
        from tenancy.roles import SCOPE_ORG_KEY, scope_org as requested_org
        want = requested_org(request)
        scope_org = want if any(o['slug'] == want and want for o in orgs) else ''
        if remember and 'org' in request.GET and hasattr(request, 'session') and request.session.get(SCOPE_ORG_KEY, '') != scope_org:
            request.session[SCOPE_ORG_KEY] = scope_org
    in_scope = [p for p in projects if p['org_slug'] == scope_org] if scope_org else projects
    from tenancy.roles import is_admin_anywhere
    from dashboard.models import AIProviderSettings
    ai_cfg = AIProviderSettings.objects.first()
    ai_connected = bool(ai_cfg and ai_cfg.enabled)
    from agentapi.sentinel_broker import has_sentinels
    here = next((p for p in projects if p['slug'] == current), None) if slug != ALL_PROJECTS else None
    from cveFeed import nav as navmod
    bounty_on = _bounty_allowed(request.user)
    sentinels_on = bool(here and has_sentinels(here['slug'], here['org_slug']))
    from cveFeed import internal_page
    # the Internal network entry: the selected project, or every project of All projects (one organization when the switcher narrowed it)
    internal_on = internal_page.nav_visible([here] if here else (in_scope if slug == ALL_PROJECTS else []))
    nav = navmod.build(active, current, bounty_enabled=bounty_on, sentinels_enabled=sentinels_on, all_projects=slug == ALL_PROJECTS,
                       internal_enabled=internal_on)
    is_admin = is_admin_anywhere(request.user)
    from cveFeed import wp_token_nudge
    from tenancy import mfa_nag
    return {'nav': nav, 'active': active, 'slug': current, 'projects': projects, 'orgs': orgs if len(orgs) >= 2 else [], 'current_org': current_org, 'sections': SECTIONS, 'is_admin': is_admin,
            'is_app_admin': request.user.is_superuser,
            'mfa_nag': mfa_nag.for_request(request, is_admin, active),  # an administrator without two-step sign-in is reminded on every page
            'wp_token_nudge': wp_token_nudge.for_request(request, is_admin, active),  # WordPress sites found and no vulnerability data token: once a day at most
            'bounty_enabled': bounty_on,
            'sentinels_enabled': sentinels_on,
            'internal_enabled': internal_on,
            'ai_usage_connected': ai_connected,
            'ai_usage_provider': ai_cfg.provider if ai_connected else '',
            'ai_usage_model': ai_cfg.model if ai_connected else '',
            'all_projects': slug == ALL_PROJECTS, 'show_all_option': len(projects) >= 2,
            'scope_org': scope_org, 'scope_org_name': next((o['name'] for o in orgs if o['slug'] == scope_org), '') if scope_org else '',
            'scope_projects': len(in_scope),
            'here_name': here['name'] if here else '', 'here_org_name': (here['org_name'] or '') if here else ''}


def _bounty_allowed(user):
    from cveFeed.bounty_api import allowed
    return allowed(user)


def bounty_page(request):
    """The bug bounty page. The middleware has already refused users an App Admin has not authorized; the check here is the second layer.
    The project comes from ?project=, like the dashboard; the combined view has no meaning for engagements, so it falls back to the first project."""
    from django.core.exceptions import PermissionDenied

    from django.http import Http404

    from cveFeed import bounty_switch
    from dashboard.models import Project
    if not bounty_switch.enabled():
        raise Http404('bug bounty is turned off on this instance')
    if not _bounty_allowed(request.user):
        raise PermissionDenied
    projects = list(Project.objects.values_list('slug', flat=True))  # scoped to the caller
    want = request.GET.get('project') or ''
    if not (want in projects and want != ALL_PROJECTS):
        want = remembered_scope(request, projects) or ''
    chosen = want in projects and want != ALL_PROJECTS
    slug = want if chosen else (projects[0] if projects else None)
    return render(request, 'cveFeed/bounty.html', ui_context(request, 'bounty', slug, remember=chosen))


def dashboard(request):
    from cveFeed.welcome import needs_welcome
    from dashboard.models import AIProviderSettings, Project
    if needs_welcome(request.user) and request.GET.get('skip') != '1':
        return redirect('cve_welcome')  # first run: the guided setup
    from cveFeed.setup_questions import should_redirect
    if should_redirect(request):
        return redirect('cve_update_questions')  # an App Admin, once per session, while a question about an update has no answer (cveFeed.setup_questions)
    cfg = AIProviderSettings.objects.first()
    # The dashboard spans every project the viewer can see by default (the combined "All projects" view); a
    # ?project=<slug> they may see narrows every panel to that one. The switcher stays here when it changes.
    projects = list(Project.objects.values_list('slug', flat=True))  # scoped to the caller
    want = request.GET.get('project') or remembered_scope(request, projects) or ''  # no ?project: the session's last choice
    if want and want != ALL_PROJECTS and want in projects:
        slug = want
    elif len(projects) >= 2:
        slug = ALL_PROJECTS
    else:
        slug = projects[0] if projects else None
    shell = ui_context(request, 'dashboard', slug)
    return render(request, 'cveFeed/dashboard.html', {
        'ai_ready': bool(cfg and cfg.enabled), 'email_href': _email_report_href(slug, shell), **shell,
    })


def _email_report_href(slug, shell):
    """Where "Email this weekly" goes: the Reporting page on its Email tab with the scope the Overview shows preselected (the project, or the organization the
    All projects view is narrowed to; nothing when it spans every organization)."""
    from urllib.parse import urlencode
    base = reverse('cve_reports')
    if slug and slug != ALL_PROJECTS:
        return f"{base}?{urlencode({'project': slug})}#email"
    if shell.get('scope_org'):
        return f"{base}?{urlencode({'org': shell['scope_org']})}#email"
    return f'{base}#email'


def graph(request):
    from targetApp.models import Domain
    from dashboard.models import Project
    allowed = set(Project.objects.values_list('slug', flat=True))
    project = request.GET.get('project') or remembered_scope(request, allowed) or ''  # no ?project: the session's last choice
    selected = project if project in allowed else ALL_PROJECTS if len(allowed) > 1 else next(iter(allowed), None)
    shell = ui_context(request, 'graph', selected)
    domains = Domain.objects.select_related('project').order_by('name')
    if selected != ALL_PROJECTS:
        domains = domains.filter(project__slug=selected)
    elif shell['scope_org']:
        domains = domains.filter(project__org__slug=shell['scope_org'])
    return render(request, 'cveFeed/graph.html', {'domains': domains, **shell})


def scan_page(request, slug, scan_id):
    from dashboard.models import Project
    project = Project.objects.filter(slug=slug).first()
    if not project:
        raise Http404
    return render(request, 'cveFeed/section.html', {
        'section': 'scan', 'title': f'Scan #{scan_id}', 'purpose': SCAN_PURPOSE, 'project': project, 'scan_id': scan_id,
        **ui_context(request, 'scans', slug),
    })


def project_page(request, slug, section):
    """Targets, scans, hosts, vulnerabilities and matches: shells that the page script fills from /api/v1. The reserved slug
    ``_all`` is the same shell over every project the caller may see (read-only; the script reads /api/v1/projects/_all/...)."""
    from dashboard.models import Project
    if section == 'keys':
        # the keys now live in Settings > API keys (App Admins) and Administration (organization admins); an old link lands there
        from tenancy.roles import is_admin_anywhere
        if request.user.is_superuser:
            return redirect('/cve/settings/#keys')
        if is_admin_anywhere(request.user):
            return redirect('/cve/admin/')
        raise Http404
    if slug == ALL_PROJECTS:
        from tenancy.roles import user_best_role
        if not user_best_role(request.user):
            raise Http404  # no organization or project access: same answer as an unknown project
        project = {'slug': ALL_PROJECTS, 'name': 'All projects'}
    else:
        project = Project.objects.filter(slug=slug).first()
    if not project:
        raise Http404
    if section == 'internal':
        shell = ui_context(request, 'internal', slug)
        purpose = (ALL_PROJECTS_PURPOSE if slug == ALL_PROJECTS else SECTION_PURPOSE)[section]
        return render(request, 'cveFeed/internal.html', {'title': SECTIONS[section], 'project': project, 'purpose': purpose, **shell})
    if section == 'sentinels':
        if slug == ALL_PROJECTS:
            raise Http404  # a Sentinel's scope is per project; there is no combined view
        return render(request, 'cveFeed/project_sentinels.html', {'title': SECTIONS[section], 'project': project, **ui_context(request, 'project-sentinels', slug)})
    return render(request, 'cveFeed/section.html', {
        'section': section, 'title': SECTIONS[section], 'purpose': (ALL_PROJECTS_PURPOSE if slug == ALL_PROJECTS else SECTION_PURPOSE).get(section, ''), 'project': project, **ui_context(request, section, slug),
    })


def host_screenshot(request, slug, subdomain_id):
    """Serve a host's screenshot. The tenancy middleware already confirmed the caller may see ``slug``; this confirms the subdomain belongs to
    that project and then looks the picture up by the project and the host's name, never by a path the caller names.

    The browser's captures (``HostScreenshot``) come first (``?scheme=&port=`` picks one page, else the best one; ``?previous=1`` is the capture it
    replaced). Without one, the discovery screenshot of the newest same-name row that has one is served (a rescan writes a newer row without it).
    ``?row=1`` serves only the row's own discovery file, which the change history's before and after pictures name."""
    import os

    from django.conf import settings

    from cveFeed import shots, web_shot
    from cveFeed.models import HostScreenshot
    from dashboard.models import Project
    from startScan.models import Subdomain
    project = Project.objects.filter(slug=slug).first()
    if not project:
        raise Http404
    sub = Subdomain.objects.filter(pk=subdomain_id, scan_history__domain__project=project).first() or \
        Subdomain.objects.filter(pk=subdomain_id, target_domain__project=project).first()
    if not sub:
        raise Http404
    size = request.GET.get('size', 'full')
    if size not in ('full', 'thumb'):
        return HttpResponseBadRequest('size must be full or thumb')
    rel = thumb_rel = None
    if request.GET.get('row') != '1':
        rows = HostScreenshot.objects.filter(project=project, host=sub.name.lower().rstrip('.'))
        if request.GET.get('port') or request.GET.get('scheme'):
            try:
                port = int(request.GET.get('port', ''))
            except ValueError:
                return HttpResponseBadRequest('port must be a number')
            shot = rows.filter(port=port, scheme=request.GET.get('scheme', 'https')).first()
            if shot is None or not shot.image_path:
                raise Http404
        else:
            shot = web_shot.primary(list(rows))
        if shot is not None and request.GET.get('previous') == '1':
            rel, thumb_rel = shot.previous_image_path, None
            if not rel:
                raise Http404
        elif shot is not None:
            rel, thumb_rel = shot.image_path, shot.thumb_path
    if rel is None:
        rel = sub.screenshot_path
        if not rel and request.GET.get('row') != '1':
            legacy = Subdomain.objects.filter(target_domain__project=project, name=sub.name).exclude(screenshot_path__isnull=True) \
                .exclude(screenshot_path='').order_by('-id').values_list('screenshot_path', flat=True).first()
            rel = legacy
    if not rel:
        raise Http404
    media_root = os.path.realpath(settings.MEDIA_ROOT)
    path = os.path.realpath(os.path.join(media_root, rel))
    if not (path == media_root or path.startswith(media_root + os.sep)) or not os.path.isfile(path):
        raise Http404
    if size == 'thumb':
        thumb = os.path.realpath(os.path.join(media_root, thumb_rel)) if thumb_rel else ''
        if not (thumb and thumb.startswith(media_root + os.sep) and os.path.isfile(thumb)):
            thumb = shots.thumbnail_path(path)
        if thumb:
            return _cacheable_file(request, thumb)
    return _cacheable_file(request, path)


# Every picture this app serves itself (not through nginx's sandboxed /protected_media/) goes out with these: the browser must take it as the picture
# type its bytes are, never sniff it, never run it as a page, and never offer it as a download named by whoever wrote the file.
IMAGE_HEADERS = {'X-Content-Type-Options': 'nosniff', 'Content-Disposition': 'inline', 'Content-Security-Policy': "default-src 'none'; sandbox"}


def _cacheable_file(request, path):
    """A stored picture with an ETag (mtime and size) and a day of private caching, so a gallery grid revisits for a 304, not the bytes. Its type is
    read from its first bytes (``cveFeed.shots.file_image_type``: PNG or JPEG), never from its name, which a scanner or a Sentinel may have chosen; a file
    that is neither is a 404, so nothing else is ever served from here as if it were a page of this site."""
    import os

    from django.http import FileResponse, HttpResponseNotModified
    from django.utils.http import http_date

    from cveFeed import shots
    kind = shots.file_image_type(path)
    if kind not in shots.IMAGE_TYPES:
        raise Http404
    info = os.stat(path)
    etag = f'"{int(info.st_mtime)}-{info.st_size}"'
    if request.META.get('HTTP_IF_NONE_MATCH') == etag:
        response = HttpResponseNotModified()
    else:
        response = FileResponse(open(path, 'rb'), content_type=kind)
        response['Last-Modified'] = http_date(info.st_mtime)
    for header, value in IMAGE_HEADERS.items():
        response[header] = value
    response['ETag'] = etag
    response['Cache-Control'] = 'private, max-age=86400'
    return response


def host_rdp_screenshot(request, slug, subdomain_id, port):
    """Serve a stored RDP login-screen capture (cveFeed.rdp_shot). Same tenancy check as host_screenshot: the caller's
    access to ``slug`` is already confirmed, this only needs to confirm the subdomain belongs to that project."""
    import os

    from django.conf import settings

    from cveFeed.models import RdpScreenshot
    from dashboard.models import Project
    from startScan.models import Subdomain
    project = Project.objects.filter(slug=slug).first()
    if not project:
        raise Http404
    sub = Subdomain.objects.filter(pk=subdomain_id, scan_history__domain__project=project).first() or \
        Subdomain.objects.filter(pk=subdomain_id, target_domain__project=project).first()
    if not sub:
        raise Http404
    shot = RdpScreenshot.objects.filter(project=project, host=sub.name, port=port).first()
    if not shot or not shot.image_path:
        raise Http404
    media_root = os.path.realpath(settings.MEDIA_ROOT)
    path = os.path.realpath(os.path.join(media_root, shot.image_path))
    if not (path == media_root or path.startswith(media_root + os.sep)) or not os.path.isfile(path):
        raise Http404
    return _cacheable_file(request, path)  # served as the picture its bytes are, with the same headers as every other screenshot


def welcome_page(request):
    if not (request.user.is_authenticated and request.user.is_superuser):
        return redirect('cve_dashboard')  # the setup wizard is for the App Admin only
    from dashboard.models import SetupWizard
    row = SetupWizard.objects.order_by('id').first()
    if row is not None and row.completed_at and request.GET.get('again') != '1':
        return redirect('cve_dashboard')  # a finished wizard is not shown again as an empty Step 1; ?again=1 opens it on purpose
    return render(request, 'cveFeed/welcome.html', ui_context(request, 'welcome'))


def update_questions_page(request):
    """"A few questions about this update": what costs money or changes what is scanned stays off until an App Admin answers (cveFeed.setup_questions)."""
    if not (request.user.is_authenticated and request.user.is_superuser):
        return redirect('cve_dashboard')  # everyone else sees nothing and is not blocked
    return render(request, 'cveFeed/update_questions.html', ui_context(request, 'settings'))


def account_page(request):
    return render(request, 'cveFeed/account.html', ui_context(request, 'account'))


# The version this page's claims were last checked against. Bump it, after rereading cveFeed/how.html, whenever web/.version moves
# (tests/test_how_it_works.py fails until it matches, so a release cannot ship a stale page).
HOW_REVIEWED_VERSION = '1.5.6.2'


def how_page(request):
    return render(request, 'cveFeed/how.html', {**ui_context(request, 'about'), 'how_reviewed_version': HOW_REVIEWED_VERSION})


def about_page(request):
    from . import software
    groups = software.inventory()
    from agentapi import sentinel_source
    context = {'inventory': groups, 'inventory_count': sum(g['count'] for g in groups), 'source_groups': software.source_groups(),
               'sentinel_contract_line': sentinel_source.contract_line(), 'openvas_feed_notice': feed_notice.OPENVAS_ODBL_NOTICE}
    return render(request, 'cveFeed/about.html', {**ui_context(request, 'about'), **context, 'no_scanner_bar': True})  # reference text: no scanner status strip


def ai_data_page(request):
    """"AI and your data": what each AI job sends, what an MCP agent can read, and which jobs are on here (cveFeed.ai_disclosure). Every
    signed-in person may read it: they are the ones whose data it is about. The calls of each job are shown to App Admins only."""
    from cveFeed import ai_disclosure
    return render(request, 'cveFeed/ai_data.html', {**ui_context(request, 'ai'), **ai_disclosure.page_context(request.user), 'no_scanner_bar': True})


def mcp_page(request):
    """The MCP page: connect an agent (snippets that name this server's /mcp/ address), what to ask it, and the History of MCP tool calls made
    as the viewer (an App Admin sees everyone's). Every signed-in person may open it: the History is filtered to what they may read
    (``agentapi.mcp_log.visible_to``)."""
    from cveFeed import mcp_page as page
    from cvengine import public_url
    base = public_url.base_url()  # CVENGINE_PUBLIC_API_URL when set: the address agents are meant to use, not this origin's own name
    url = f'{base}/mcp/' if base else request.build_absolute_uri('/mcp/')
    return render(request, 'cveFeed/mcp.html', {**ui_context(request, 'mcp'), 'mcp_url': url, 'mcp_clients': page.clients(url),
                                                'mcp_examples': page.EXAMPLES, 'mcp_fix_loop': page.FIX_LOOP, **page.history(request),
                                                'no_scanner_bar': True})


def admin_page(request):
    from django.core.exceptions import PermissionDenied

    from tenancy.roles import is_admin_anywhere
    if not is_admin_anywhere(request.user):
        raise PermissionDenied
    from tenancy import mfa_nag
    return render(request, 'cveFeed/admin.html', {**ui_context(request, 'admin'), 'admins_without_mfa': mfa_nag.admins_without_mfa(request.user)})


def settings_page(request):
    return render(request, 'cveFeed/settings.html', ui_context(request, 'settings'))


def wp_token_nudge_post(request):
    """The WordPress token reminder's two POSTs (``cveFeed.wp_token_nudge``, a form or a fetch with the CSRF token, so a link can do neither):
    ``action=seen``, sent by the page that showed it (no other page shows it that day; answered 204), and ``action=hide``, "Hide for 30 days"
    (it goes back to the page it was pressed on)."""
    from django.http import HttpResponse, HttpResponseNotAllowed
    from django.utils.http import url_has_allowed_host_and_scheme

    from cveFeed import wp_token_nudge
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])
    if request.POST.get('action') == 'seen':
        wp_token_nudge.seen(request.user)
        return HttpResponse(status=204)
    wp_token_nudge.dismiss(request.user)
    target = request.POST.get('next', '')
    if url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
        return redirect(target)
    return redirect('/cve/')


def _public_host_context(request):
    """``host`` and ``api_origin`` for the API keys and Sentinels pages: CVENGINE_PUBLIC_API_URL when set, else this request's own host."""
    from cvengine import public_url
    base = public_url.base_url()
    if base:
        return {'host': public_url.host(), 'api_origin': base}
    return {'host': request.get_host(), 'api_origin': ''}


def agents_page(request):
    return render(request, 'cveFeed/agents.html', {**_public_host_context(request), **ui_context(request, 'agents')})


def sentinels_page(request):
    from dashboard.models import Org
    from tenancy import roles
    # the organizations this person may provision an organization-wide Sentinel for: the same check the enroll endpoint applies
    enroll_orgs = list(Org.objects.filter(pk__in=roles.managed_org_ids(request.user)).order_by('name').values('slug', 'name'))
    from agentapi import sentinel_source
    return render(request, 'cveFeed/sentinels.html', {**_public_host_context(request), 'enroll_orgs': enroll_orgs, 'sentinel_contract_line': sentinel_source.contract_line(),
                                                      **ui_context(request, 'sentinels')})


def scanners_page(request):
    """Scanners: whether the scanners are working, in one click (static/cve/scanners.js). The Sentinels, the workers and scheduler (App Admin) and the
    scan pause are read from the endpoints they already have; the Sentinels list and Provision form stay at /cve/sentinels/."""
    return render(request, 'cveFeed/scanners.html', ui_context(request, 'scanners'))


def reports_page(request):
    """Reporting: findings and hosts reports of a project or an organization, as a PDF or a CSV file (static/cve/reports.js). The scope picker reads
    /api/v1/reporting/scopes; ``?project=`` or ``?org=`` preselects it. A project the caller cannot see is a 404 before this runs (the tenancy
    middleware reads ``?project=``); one that is not a real project falls back to the remembered one."""
    from dashboard.models import Project
    visible = list(Project.objects.values_list('slug', flat=True))  # scoped to the caller
    want = request.GET.get('project') or ''
    chosen = want in visible and want != ALL_PROJECTS
    slug = want if chosen else remembered_scope(request, visible)
    ctx = ui_context(request, 'reports', slug, remember=chosen)
    initial_org = (request.GET.get('org') or '') or ctx['scope_org']
    return render(request, 'cveFeed/reports.html', {**ctx, 'initial_project': want if chosen else '', 'initial_org': initial_org[:80]})


def cve_explorer_page(request):
    """The CVE catalog: the whole catalog searched by id or technology (static/cve/explorer.js reads /cve/api/cves). ?q= is the search."""
    from cveFeed.cve_explorer import SEVERITIES, clean_query
    severity = request.GET.get('severity', '')
    return render(request, 'cveFeed/cve_explorer.html', {
        'q': clean_query(request.GET.get('q', '')), 'severity': severity if severity in SEVERITIES else '',
        'kev': request.GET.get('kev') == '1', 'severities': SEVERITIES, **ui_context(request, 'cves')})


@has_permission_decorator(PERM_MODIFY_SYSTEM_CONFIGURATIONS, redirect_url=FOUR_OH_FOUR_URL)
def onboarding(request):
    return render(request, 'cveFeed/onboarding.html', ui_context(request, 'setup'))


# --- JSON --------------------------------------------------------------------

def project_scoped(view):
    """``?project=<slug>`` narrows the request to that one project, so the dashboard shows what the Hosts page and the
    rest of the selected project show (without it, everything the caller may see). A slug the caller may not see is a 404,
    the same as a project that does not exist."""
    from functools import wraps

    @wraps(view)
    def wrapped(request, *args, **kwargs):
        slug = request.GET.get('project', '')
        from dashboard.models import Project
        from tenancy import roles, scope
        allowed = scope.current_allowed()
        if not slug or slug == ALL_PROJECTS:  # "_all": everything the caller may see, which is the default
            org = roles.scope_org(request)  # unless the switcher narrowed All projects to one organization
            ids = set(Project.objects.filter(org__slug=org).values_list('id', flat=True)) if org else set()
            if allowed is not None:
                ids &= set(allowed)
            request.live_org = org if ids else ''  # only an organization that narrowed the projects is part of a snapshot's scope (see _live_org)
            if not ids:
                return view(request, *args, **kwargs)
            tokens = scope.set_scope(ids, scope.current_user())
            try:
                return view(request, *args, **kwargs)
            finally:
                scope.reset_scope(tokens)
        project = Project.objects.filter(slug=slug).only('id').first()
        if not project or (allowed is not None and project.id not in allowed):
            return JsonResponse({'error': 'project not found'}, status=404)
        request.live_org = ''  # a named project ignores the organization
        tokens = scope.set_scope({project.id}, scope.current_user())
        try:
            return view(request, *args, **kwargs)
        finally:
            scope.reset_scope(tokens)
    return wrapped

@require_GET
def api_feed(request):
    """Newest CVEs; with ?after=<pk> only entries newer than that pk (for live polling)."""
    qs = CVEEntry.objects.order_by('-pk')
    after = request.GET.get('after', '')
    limit = FEED_PAGE
    if after.isdigit():
        qs, limit = qs.filter(pk__gt=int(after)), FEED_MAX
    entries = list(qs[:limit])
    counts = dict(
        CVEMatch.objects.filter(cve_entry__in=entries).exclude(ai_verdict='not_affected')
        .values_list('cve_entry').annotate(n=Count('id')))
    return JsonResponse({'items': [serialize_cve(e, counts.get(e.pk, 0)) for e in entries]})


@require_GET
@project_scoped
def api_cves(request):
    """Search the CVE catalog: ?q= an id, part of one, or a technology; ?severity=critical|high|medium|low; ?kev=1; ?page=. Fifty a page.
    The catalog is everyone's; each row's ``hosts`` counts only the caller's own hosts (?project= narrows to one project)."""
    from cveFeed import cve_explorer
    severity = request.GET.get('severity', '')
    if severity and severity not in cve_explorer.SEVERITIES:
        return JsonResponse({'error': f"severity must be one of {', '.join(cve_explorer.SEVERITIES)}"}, status=400)
    number = request.GET.get('page', '')
    number = int(number) if number.isdigit() and 0 < int(number) < 10000 else 1
    return JsonResponse(cve_explorer.page(request.GET.get('q', ''), severity, request.GET.get('kev') == '1', number))


@require_GET
@project_scoped
def api_cve_detail(request, cve_id):
    """One CVE for the explorer's detail panel: summary, CVSS, affected ranges, references, and the caller's hosts it matches."""
    from cveFeed import cve_explorer
    data = cve_explorer.detail(cve_id)
    if data is None:
        return JsonResponse({'error': 'CVE not found'}, status=404)
    return JsonResponse(data)

def _live_org(request):
    """The organization slug a snapshot's scope carries: the one ``project_scoped`` found to narrow the projects, else ''. A ``?org=`` that names
    nothing (or nothing of the caller's) never becomes a scope of its own, so a caller cannot mint scopes, and hot recipes, by varying it."""
    return getattr(request, 'live_org', '')


def _hot_check(domain_id=None, scan_id=None):
    """Whether a ``?domain=`` and ``?scan=`` of a poll name rows the caller may see (run inside ``project_scoped``, only when a scope is about to be
    registered as hot): a made-up id is answered as before but never refreshed in the background."""
    def check():
        from startScan.models import ScanHistory
        from targetApp.models import Domain
        try:
            return ((not domain_id or Domain.objects.filter(id=domain_id).exists())
                    and (not scan_id or ScanHistory.objects.filter(id=scan_id).exists()))
        except Exception:  # noqa: BLE001 - an id the database refuses (out of range) is not a scope
            return False
    return check


STATS_CACHE_SECONDS = 10  # how long a headline snapshot is fresh; it is kept three times as long to serve while one request refreshes it
STATS_REVISION_KEY = snapshot_cache.REVISION_KEY


def bump_stats_revision():
    """Make every dashboard snapshot (headline counts, discovery counts, the graph's version) stale in every web worker after a finding is
    closed: the next poll of each scope rebuilds it."""
    snapshot_cache.bump_revision()


def clear_stats_cache():
    """Make every shared live-screen snapshot stale (tests, and a factory reset): the next poll of each scope rebuilds its own. The hot scopes and the
    refresher's heartbeat are forgotten too, so nothing is served on the strength of a refresher that was running before."""
    snapshot_cache.bump_revision()
    snapshot_cache.reset_hot()


def cached_stats_snapshot(params=(), scope=None):
    """The headline counts snapshot (``{'payload', 'etag', ...}``) of the current scope, shared by every viewer of that scope in every worker for
    STATS_CACHE_SECONDS. Run it inside ``project_scoped``: ``scope_hash`` reads the scope the counts are filtered by, so the key is who may see
    the rows, not who asks."""
    return snapshot_cache.snapshot('stats', scope or snapshot_cache.scope_hash(*params), stats_payload, STATS_CACHE_SECONDS,
                                   hot={'params': params, 'args': {}})


@require_GET
def api_alive(request):
    """Answers for as long as the web service does, and touches nothing else: every page asks it now and then (static/cve/sitewatch.js)
    and covers itself with the rebuilding scene when it stops answering, during an update or a restart. It also says which build answers
    (``updater.build_id``, no query): a page rendered by another build reloads itself. Only to a signed-in caller: the exact commit of a
    public repository tells a stranger which fixes are missing."""
    from cveFeed import updater
    body = {'ok': True}
    if request.user.is_authenticated:
        body['build'] = updater.build_id()
    response = JsonResponse(body)
    response['Cache-Control'] = 'no-store'
    return response


def ai_budget_notice():
    """The AI money budget's line for the page's strip (an App Admin's only: it names amounts): ``ai_budget_message`` and ``ai_budget_level``
    ('reached' or 'warn'), or nothing when no budget is set or less than 80 percent of it is spent (``cveFeed.ai_budget.state``)."""
    from cveFeed import ai_budget
    try:
        current = ai_budget.state()
    except Exception:  # noqa: BLE001 - the strip never breaks a page; the queue holds the work when the ledger cannot be read
        return {}
    if not current['message']:
        return {}
    out = {'ai_budget_message': current['message'], 'ai_budget_level': 'reached' if current['reached'] else 'warn'}
    if current['reached'] and current.get('resumes'):  # a budget resets at 00:00 UTC on that date (cveFeed.ai_budget.period_starts)
        out['ai_budget_resumes_at'] = f"{current['resumes']}T00:00:00+00:00"
    return out


@require_GET
def api_scanner(request):
    """The derived "scanner offline" state for the page's strip (static/cve/scannerbar.js): which kinds are waiting for a scanner and the sentence to
    show, from ``agentapi.scanner_state`` (cached for 15 seconds, no query at all until the built-in scanner has enrolled). Read only. The sentence
    about a scanner that never registered names a server setting, so only an App Admin gets it."""
    from agentapi import scanner_state
    body = scanner_state.status(admin=request.user.is_superuser)
    if request.user.is_superuser:
        body = {**body, **ai_budget_notice()}
    response = JsonResponse(body)
    response['Cache-Control'] = 'no-store'
    return response


@require_GET
@project_scoped
def api_stats(request):
    snap = cached_stats_snapshot((request.GET.get('project', ''), _live_org(request)))
    live = live_scan_counts()  # fresh on every poll: five cheap counts, and the first thing a person watches
    # the ETag is the snapshot's (computed once, when it was built) and the live counts: a poll that finds both unchanged gets a 304 and no body
    return snapshot_cache.respond(request, snapshot_cache.token_of([snap['etag'], live]), lambda: {**snap['payload'], **live})


@require_GET
@project_scoped
def api_overview(request):
    """The Overview's summary (``cveFeed.overview``): the status sentences, the four tiles, this week's threats, Fix first and What changed, as JSON. Same scope and the
    same permission model as ``api_stats`` (``project_scoped``: ``?project=<slug>`` or ``_all``, narrowed to the caller's projects); shared for a minute by every viewer
    of the same projects. The Sentinel line is added for an App Admin only. A poll that finds nothing new gets a 304."""
    from cveFeed import overview
    from dashboard.models import Project
    ids = sorted(Project.objects.values_list('id', flat=True))  # scoped to the caller
    stats = cached_stats_snapshot((request.GET.get('project', ''), _live_org(request)))['payload']
    payload = overview.summary(ids, live={'hosts': stats.get('hosts'), 'exposed_hosts': stats.get('exposed_hosts')}, sentinels_too=request.user.is_superuser)
    # the ETag leaves out the build time: a summary that says the same again is a 304
    return snapshot_cache.respond_payload(request, payload, etag=snapshot_cache.token_of({k: v for k, v in payload.items() if k != 'updated_at'}))


@require_GET
@project_scoped
def api_internal(request):
    """The Internal network page's answer (``cveFeed.internal_page``): the four tiles, the internal networks, the open findings on internal hosts and the
    internal scan work, for ``?project=<slug>`` or ``_all`` (narrowed to the caller's projects by ``project_scoped``, and to one organization when the
    switcher chose one). Read only."""
    from agentapi.services import ApiError, Ctx
    from cveFeed import internal_page
    from tenancy.roles import scope_org
    slug = request.GET.get('project') or ALL_PROJECTS
    try:
        data = internal_page.payload(Ctx(user=request.user, org=scope_org(request) if slug == ALL_PROJECTS else ''), slug)
    except ApiError as e:
        return JsonResponse({'error': e.message}, status=e.status)
    response = JsonResponse(data)
    response['Cache-Control'] = 'no-store'
    return response


GRAPH_CACHE_SECONDS = 30
# A host node's ``info`` (its hover card and score lines) is sent only for a host that scores more than this. No page reads it now: the Overview's host map
# that drew it was removed, and both the Overview's live graph and the graph page ask with ``?info=0`` (tests/test_graph_payload_size.py). It stays in the
# answer of a caller that asks without ``info=0``, so the field is not taken from anyone who reads it.
GRAPH_INFO_SCORE_OVER = 40
GRAPH_JSON = {'separators': (',', ':')}  # the graph is the largest live answer: no blank after each comma and colon


def compact_graph(payload):
    """The graph as it is cached and sent: what ``graph_payload`` built, less what no page reads. A host's ``info`` (the hover card, up to 16 score
    lines of 600 characters each) only on a host that scores above ``GRAPH_INFO_SCORE_OVER``, and ``internal`` and ``network``
    only on an internal host (graph.js tests both for truth). The other keys and every node, edge and count are unchanged."""
    nodes = payload.get('nodes')
    if not nodes:
        return payload

    def lean(node):
        if node.get('kind') != 'subdomain':
            return node
        drop = {k for k in ('internal', 'network') if k in node and not node[k]}
        if 'info' in node and (node.get('score') or 0) <= GRAPH_INFO_SCORE_OVER:
            drop.add('info')
        return {k: v for k, v in node.items() if k not in drop} if drop else node
    return {**payload, 'nodes': [lean(n) for n in nodes]}


def without_info(payload):
    """``payload`` with no host ``info`` at all: what the graph page asks for (``?info=0``), which never reads it."""
    nodes = payload.get('nodes')
    if not nodes:
        return payload
    return {**payload, 'nodes': [{k: v for k, v in n.items() if k != 'info'} if 'info' in n else n for n in nodes]}
GRAPH_LIVE_SECONDS = 2  # how long what the running scans are doing is shared between tabs
GRAPH_VERSION_SECONDS = 5  # the version token is itself kept this long per scope: the 304 path of every open graph asked eight aggregate queries per poll
GRAPH_VERSION_WINDOW = 300  # a graph that "has not changed" is still re-sent this often: edits to existing rows move no id


def _label_version():
    """What the graph shows of the aliases and notes people gave hosts and targets, as a token: an edit moves no id, so the newest change of the
    host rows and the labelled targets' own text stand for them. The graph would otherwise show an old tooltip until the time window passes."""
    from django.contrib.postgres.aggregates import StringAgg
    from django.db.models import Count, Max
    from cveFeed.models import HostProfile
    from targetApp.models import Domain
    hosts = HostProfile.objects.aggregate(m=Max('updated_at'), n=Count('id'))
    targets = Domain.objects.exclude(alias='', note='').aggregate(a=StringAgg('alias', '\x1f', ordering='id'), n=StringAgg('note', '\x1f', ordering='id'))
    return hosts, targets


def graph_version(domain_id=None, scan_id=None):
    """A cheap token that changes when the graph's inputs do: the newest hosts, IPs, findings, scan steps, discovery events
    and CVE matches, plus when a match was last touched (an AI verdict rewrites a row without adding one). Queried
    through the tenancy-scoped managers, so it is per caller."""
    import hashlib
    from django.db.models import Max
    from startScan.models import ScanActivity, Subdomain, Vulnerability
    subs = Subdomain.objects.all()
    if domain_id:
        subs = subs.filter(target_domain_id=domain_id)
    if scan_id:
        subs = subs.filter(scan_history_id=scan_id)
    parts = [
        subs.aggregate(m=Max('id'), s=Max('scored_at')),
        Subdomain.ip_addresses.through.objects.filter(subdomain_id__in=subs.values('id')).aggregate(m=Max('id'))['m'],
        Vulnerability.objects.aggregate(m=Max('id'))['m'],
        ScanActivity.objects.aggregate(m=Max('id'), t=Max('time')),
        DiscoveryEvent.objects.aggregate(m=Max('id'))['m'],
        CVEMatch.objects.aggregate(m=Max('id'), u=Max('updated_at')),
        _label_version(),
        int(timezone.now().timestamp() // GRAPH_VERSION_WINDOW),
    ]
    return hashlib.sha1(repr(parts).encode()).hexdigest()[:16]


def graph_cache_key(scope, version):
    return f'cve-graph:{scope}:{snapshot_cache.revision()}:{version}'  # a revision bump (a finding was closed) drops it with the snapshots


GRAPH_LOCK_SECONDS = 45  # a builder that dies leaves its lock this long at most
GRAPH_WAIT_SECONDS = 10.0  # a viewer that finds the graph being built waits this long for it, then is served the last good graph (marked stale) if there is one
GRAPH_WAIT_STEP = 0.05
GRAPH_LAST_SECONDS = 3600  # the last good graph of a scope is kept this long as the answer for a viewer who cannot wait for a build


def cached_graph(scope, version, domain_id=None, scan_id=None, wait=True):
    """The graph payload of ``version`` for ``scope``: from the cache, else built by ONE caller. The key carries the version, which moves on every write
    during a scan, so every open graph of a scope finds its key empty at the same moment; each used to build the payload (1.2 s and 19 queries at 20,000
    hosts). The first takes a short lock (``cache.add``) and builds; the others wait for its answer while the lock is held. A build that takes longer than
    ``GRAPH_WAIT_SECONDS`` (the host collapse alone takes up to 10 s on a large install) does not turn the waiters into builders: they are served the
    last good graph of the scope with ``stale: true`` (its own ``version`` is the older one, so the page asks again on its next poll), and a viewer with
    no earlier graph keeps waiting. A lock nobody holds any more (the builder died; it expires after ``GRAPH_LOCK_SECONDS``) is taken over.

    ``wait=False`` is the refresher's: it never waits on the lock. When a request is building the graph it returns None (that request stores the payload).
    A cache that does not answer gives the graph, built here, as before."""
    import uuid

    from django.core.cache import cache
    key = graph_cache_key(scope, version)
    lock, last_key = f'{key}:lock', f'cve-graph-last:{scope}'
    token = uuid.uuid4().hex

    def stored():
        try:
            return cache.get(key)
        except Exception:  # noqa: BLE001 - the graph is computed when the cache is down
            return None

    def last_good():
        try:
            return cache.get(last_key)
        except Exception:  # noqa: BLE001
            return None

    def build():
        payload = {**compact_graph(graph_payload(domain_id, scan_id)), 'version': version}
        try:
            cache.set(key, payload, GRAPH_CACHE_SECONDS)
            cache.set(last_key, payload, GRAPH_LAST_SECONDS)
        except Exception:  # noqa: BLE001
            pass
        return payload

    def build_holding_lock():
        try:
            payload = stored()  # another caller may have stored it between the read above and winning the lock
            return payload if payload is not None else build()
        finally:
            try:
                if cache.get(lock) == token:  # not a later builder's lock, when this build outlived its own
                    cache.delete(lock)
            except Exception:  # noqa: BLE001
                pass
    payload = stored()
    if payload is not None:
        return payload
    try:
        won = cache.add(lock, token, GRAPH_LOCK_SECONDS)
    except Exception:  # noqa: BLE001
        return build()
    if won:
        return build_holding_lock()
    if not wait:
        return None
    deadline, gave_up = time.monotonic() + GRAPH_WAIT_SECONDS, False
    while True:
        time.sleep(GRAPH_WAIT_STEP)
        payload = stored()
        if payload is not None:
            return payload
        try:
            if cache.add(lock, token, GRAPH_LOCK_SECONDS):  # the builder let go without storing (it failed) or died: this caller builds
                return build_holding_lock()
        except Exception:  # noqa: BLE001
            return build()
        if not gave_up and time.monotonic() >= deadline:
            gave_up = True
            earlier = last_good()
            if earlier is not None:
                return {**earlier, 'stale': True}


@require_GET
@project_scoped
def api_graph(request):
    """The asset graph. ``?v=<version>`` equal to the current version answers 304, so the dashboard's poller costs a few
    aggregate queries when nothing changed; otherwise the payload is served from a short per-scope cache (shared by every viewer of the
    same projects). The version is itself a snapshot kept GRAPH_VERSION_SECONDS per scope, so a change shows within that many seconds (at once
    after ``bump_stats_revision``) and a poll in between costs no aggregate query at all. The payload is ``compact_graph``'s; ``?info=0`` (the graph
    page) leaves out every host's ``info`` too."""
    from django.http import HttpResponseNotModified
    domain, scan = request.GET.get('domain', ''), request.GET.get('scan', '')
    domain_id, scan_id = int(domain) if domain.isdigit() else None, int(scan) if scan.isdigit() else None
    params = (request.GET.get('project', ''), _live_org(request), domain_id, scan_id)
    scope = snapshot_cache.scope_hash(*params)
    version = snapshot_cache.snapshot('graph-version', scope, lambda: graph_version(domain_id, scan_id), GRAPH_VERSION_SECONDS,
                                      hot={'params': params, 'args': {'domain_id': domain_id, 'scan_id': scan_id}, 'check': _hot_check(domain_id, scan_id)})['payload']
    if request.GET.get('v') == version:
        return HttpResponseNotModified()
    payload = cached_graph(scope, version, domain_id, scan_id)  # one viewer builds a cold graph, the others wait for it
    if request.GET.get('info') == '0':  # the graph page and the Overview's live graph: they draw no hover card, so they are sent none
        payload = without_info(payload)
    return JsonResponse(payload, json_dumps_params=GRAPH_JSON)


@require_GET
@project_scoped
def api_graph_live(request):
    """Running scans, their current step and the hosts they are working on: what the graph pulses and SOC mode lists. A snapshot kept two seconds
    per scope (the page polls every three: every open tab of a project shares one set of queries), with an ETag of what the scans are doing, so
    an unchanged poll is a 304. ``elapsed`` and ``at`` move every second and are left out of the ETag: the page counts the time from ``started``."""
    from cveFeed import graph_live
    slug, domain = request.GET.get('project', ''), request.GET.get('domain', '')
    project = slug if slug and slug != ALL_PROJECTS else None
    domain_id = int(domain) if domain.isdigit() else None
    params = (slug, _live_org(request), domain_id)
    snap = snapshot_cache.snapshot('graph-live', snapshot_cache.scope_hash(*params),
                                   lambda: graph_live.live(project, domain_id), GRAPH_LIVE_SECONDS, etag_of=_graph_live_token,
                                   hot={'params': params, 'args': {'project': project, 'domain_id': domain_id}, 'check': _hot_check(domain_id)})
    return snapshot_cache.respond(request, snap['etag'], lambda: snap['payload'])


@require_GET
@project_scoped
def api_soc_top(request):
    """SOC mode's Top 10 to fix (``cveFeed.soc_top``): the first ten Needs you findings of the projects in view, in the order the weekly email and the
    Overview rank them. A snapshot kept ``soc_top.SECONDS`` per scope, so every wall display of the same projects shares one build, with an ETag of the
    list, so an unchanged answer is a 304."""
    from cveFeed import soc_top
    from dashboard.models import Project
    params = (request.GET.get('project', ''), _live_org(request))
    snap = snapshot_cache.snapshot('soc-top', snapshot_cache.scope_hash(*params),
                                   lambda: soc_top.top(Project.objects.values_list('id', flat=True)), soc_top.SECONDS)  # scoped to the caller
    return snapshot_cache.respond(request, snap['etag'], lambda: snap['payload'])


def _graph_live_token(payload):
    """What the running scans are doing, without the clock (``at``, and each scan's ``elapsed``), as an ETag."""
    return snapshot_cache.token_of({**{k: v for k, v in payload.items() if k != 'at'},
                                    'scans': [{k: v for k, v in s.items() if k != 'elapsed'} for s in payload['scans']]})


def _kv(*pairs):
    """Rows of a node's detail card. A value is text, or a list of ``(text, href)`` pairs: each item then links to its record."""
    rows = []
    for k, v in pairs:
        if v in (None, '', []):
            continue
        if isinstance(v, list):
            rows.append({'k': k, 'v': ', '.join(text for text, _ in v), 'links': [{'text': text, 'href': href} for text, href in v]})
        else:
            rows.append({'k': k, 'v': v})
    return rows


def _host_href(project_slug, name):
    return f'/cve/{quote(project_slug)}/hosts/?host={quote(name)}'


def _ip_href(project_slug, address):
    return f'/cve/{quote(project_slug)}/hosts/?q={quote("ip:" + address)}'


def _match_href(project_slug, match_id):
    return f'/cve/{quote(project_slug)}/matches/#{match_id}'


def _classification_suffix(match):
    """", confirmed" after a match's tier in the graph's node details; nothing when the match is not triaged."""
    from django.core.exceptions import ObjectDoesNotExist
    try:
        label = match.triage.classification
    except ObjectDoesNotExist:
        return ''
    return f', {label.replace("_", " ")}' if label else ''


def node_detail(node_id):
    """Details for one graph node, or None. Every lookup goes through the tenancy-scoped managers and ports/IPs
    are only reachable through a host the caller can see, so ids cannot be guessed across projects."""
    from startScan.models import IpAddress, Port, ScanHistory, Subdomain, Vulnerability
    from targetApp.models import Domain
    kind, _, rest = node_id.partition(':')
    if kind == 'dom' and rest.isdigit():
        d = Domain.objects.filter(pk=int(rest)).first()
        if not d:
            return None
        return {'kind': 'domain', 'title': d.name, 'rows': _kv(
            ('Alias', d.alias), ('Note', d.note),
            ('Hosts', Subdomain.objects.filter(target_domain=d).count()),
            ('Scans', ScanHistory.objects.filter(domain=d).count()),
            ('Findings', Vulnerability.objects.filter(target_domain=d).count()),
            ('Added', d.insert_date.strftime('%Y-%m-%d %H:%M') if d.insert_date else ''))}
    if kind == 'sub' and rest.isdigit():
        s = Subdomain.objects.filter(pk=int(rest)).select_related('target_domain').first()
        if not s:
            return None
        first = DiscoveryEvent.objects.filter(scan_id=s.scan_history_id, host__iexact=s.name).order_by('id').first()
        ports = [f'{p.number}{"/udp" if p.protocol == "udp" else ""} {p.product} {p.version}'.strip() for ip in s.ip_addresses.all() for p in open_services(ip)]
        matches = list(CVEMatch.objects.filter(subdomain=s).exclude(ai_verdict='not_affected').select_related('cve_entry', 'triage'))
        vulns = Vulnerability.objects.filter(subdomain=s).order_by('-severity')[:8]
        from agentapi.services import _host_heat_merged, _merge_group, _name_siblings, alias_and_note
        from cveFeed.models import HostProfile
        project = s.target_domain.project if s.target_domain else None
        mine = HostProfile.objects.filter(project=project, host=s.name.lower()).first() if project else None
        given = alias_and_note(s, [], {(project.id, s.name.lower()): {'alias': mine.alias, 'note': mine.note}} if mine else {})  # what a person calls it
        # why the host has its colour: the same reasons, over the same copies of the host, as its row on the Hosts page, hottest first
        others = _name_siblings(project, [s]).get(s.id, [])
        _, reasons, _, _ = _merge_group(s, others)
        return {'kind': 'host', 'title': s.name, 'heat': _host_heat_merged(s, others, reasons), 'project': project.slug if project else '',
                'reasons': [{**{k: r.get(k) for k in ('kind', 'label', 'description', 'detail', 'temp', 'finding', 'id')},
                             'classification': (r.get('classification') or '').replace('_', ' '),
                             'href': f'/cve/{quote(project.slug)}/vulns/#{r["finding"]}-{r["id"]}' if project else ''} for r in reasons[:12]],
                'reasons_total': len(reasons),
                'link': f'/cve/{project.slug}/hosts/?host={quote(s.name)}' if project else '', 'rows': _kv(
            ('Alias', given['alias']), ('Note', given['note']),
            ('Target', [(s.target_domain.name, _host_href(project.slug, s.target_domain.name))] if project else (s.target_domain.name if s.target_domain else '')),
            ('IP addresses', [(ip.address, _ip_href(project.slug, ip.address)) for ip in s.ip_addresses.all()] if project
             else ', '.join(ip.address for ip in s.ip_addresses.all())),
            ('Score', s.score),
            ('Open ports', ', '.join(ports)),
            ('Other open ports', ' '.join(dict.fromkeys(note for ip in s.ip_addresses.all() if (note := port_flood.note_for(ip.ports.all()))))),
            ('HTTP', f'{s.http_status} {s.page_title or ""}'.strip() if s.http_status else ''),
            ('Web server', s.webserver), ('CDN', s.cdn_name if s.is_cdn else ''),
            ('Technologies', ', '.join(t.name for t in s.technologies.all() if t.name)),
            ('Found by', f'{first.module} ({first.type.replace("_", " ").lower()})' if first else ''),
            ('CVE matches', [(f'{m.cve_entry.cve_id} ({_tier(m.cve_entry)}{_classification_suffix(m)})', _match_href(project.slug, m.id))
                             for m in matches] if project else
             ', '.join(f'{m.cve_entry.cve_id} ({_tier(m.cve_entry)}{_classification_suffix(m)})' for m in matches)),
            ('Findings', ', '.join(f'{v.name} [{SEVERITY_LABEL.get(v.severity, v.severity)}]' for v in vulns)))}
    if kind == 'ip' and rest.isdigit():
        ip = IpAddress.objects.filter(pk=int(rest)).first()
        hosts = Subdomain.objects.filter(ip_addresses=ip).select_related('target_domain__project') if ip else Subdomain.objects.none()
        if not ip or not hosts.exists():
            return None
        shown = list(hosts[:10])
        first = next((h.target_domain.project.slug for h in shown if h.target_domain_id and h.target_domain.project_id), '')
        return {'kind': 'ip', 'title': ip.address, 'link': _ip_href(first, ip.address) if first else '', 'rows': _kv(
            ('Hosts', [(h.name, _host_href(h.target_domain.project.slug, h.name)) if h.target_domain_id and h.target_domain.project_id
                       else (h.name, '') for h in shown]),
            ('Open ports', ', '.join(f'{p.number}{"/udp" if p.protocol == "udp" else ""} {p.product}'.strip() for p in open_services(ip))),
            ('Other open ports', port_flood.note_for(ip.ports.all())),
            ('OS guess', ip.os_guess), ('Reverse pointer', ip.reverse_pointer),
            ('Full port scan', f'{timezone.localtime(ip.full_scanned_at):%Y-%m-%d %H:%M} ({ip.full_scan_ports} open)'
             if ip.full_scanned_at else 'never'),
            ('CDN', 'yes' if ip.is_cdn else ''), ('Private range', 'yes' if ip.is_private or not is_public_address(ip.address) else ''))}
    if kind == 'port':
        parts = rest.split(':')
        if len(parts) == 2 and all(p.isdigit() for p in parts):
            ip = IpAddress.objects.filter(pk=int(parts[0])).first()
            port = Port.objects.filter(pk=int(parts[1])).first()
            if ip and port and Subdomain.objects.filter(ip_addresses=ip).exists() and ip.ports.filter(pk=port.pk).exists():
                return {'kind': 'port', 'title': f'{ip.address}:{port.number}', 'rows': _kv(
                    ('Service', port.service_name), ('Product', port.product), ('Version', port.version), ('CPE', port.cpe),
                    ('Banner', (port.banner or '')[:300]), ('Source', port.source),
                    ('Uncommon port', 'yes' if port.is_uncommon else ''))}
        return None
    if kind == 'cve' and rest.isdigit():
        c = CVEEntry.objects.filter(pk=int(rest)).first()
        if not c:
            return None
        matches = CVEMatch.objects.filter(cve_entry=c).exclude(ai_verdict='not_affected')
        # a CVE common enough can match thousands of hosts: the card lists the first NODE_CVE_HOSTS and says how many more the matches page holds
        hosts = list(matches.exclude(subdomain=None).select_related('subdomain__target_domain__project').order_by('id')[:NODE_CVE_HOSTS + 1])
        more = matches.exclude(subdomain=None).count() - NODE_CVE_HOSTS if len(hosts) > NODE_CVE_HOSTS else 0
        hosts = hosts[:NODE_CVE_HOSTS]
        slugs = sorted(set(matches.filter(subdomain__target_domain__project__isnull=False).order_by()
                           .values_list('subdomain__target_domain__project__slug', flat=True).distinct()))
        where = slugs[0] if len(slugs) == 1 else ALL_PROJECTS if slugs else ''
        return {'kind': 'cve', 'title': c.cve_id, 'link': f'/cve/{quote(where)}/matches/?cve={quote(c.cve_id)}' if where else '',
                'link_label': 'Open the matches', 'rows': _kv(
            ('Tier', _tier(c)), ('CVSS', c.cvss), ('Summary', (c.title or c.original_description or '')[:300]),
            ('Known exploited', 'yes' if c.kev else ''), ('Exploit-DB', 'yes' if c.exploit_db else ''),
            ('Matched hosts', [(m.subdomain.name, _host_href(m.subdomain.target_domain.project.slug, m.subdomain.name)
                                if m.subdomain.target_domain_id and m.subdomain.target_domain.project_id else '')
                               for m in hosts if m.subdomain]),
            ('More matched hosts', f'{more} more on the matches page' if more > 0 else ''))}
    return None


NODE_CVE_HOSTS = 50  # hosts a CVE node's card lists; the rest are on the matches page it links to


SEVERITY_LABEL = {-1: 'unknown', 0: 'info', 1: 'low', 2: 'medium', 3: 'high', 4: 'critical'}


@require_GET
def api_node(request):
    detail = node_detail(request.GET.get('id', ''))
    if detail is None:
        return JsonResponse({'error': 'not found'}, status=404)
    return JsonResponse(detail)


def _public_error(text):
    """The first line of a stored failure reason, clipped, for the live ticker: whatever follows (a traceback's frames, paths, a long chain) stays in the log."""
    first = (text or '').strip().splitlines()[:1]
    return first[0][:200] if first else ''


def _serialize_activity(a):
    return {'id': a.id, 'kind': a.kind, 'message': a.message, 'status': a.status, 'cve_id': a.cve_id,
            'project': a.project.slug if a.project_id else None,  # the project a line's hosts and CVEs link into
            'repeat': a.repeat, 'created': a.created_at.isoformat(),
            'finished': a.finished_at.isoformat() if a.finished_at else None}


def _backlog_note():
    """The feed's one plain line when every Sentinel slot is taken and many checks wait (``sentinel_broker.backlog``): the message and the counts, never a name; None when not."""
    try:
        from agentapi import sentinel_broker
        return sentinel_broker.backlog()
    except Exception:  # noqa: BLE001 - a note must never break the feed
        logger.warning('could not read the Sentinel backlog', exc_info=True)
        return None


@require_GET
@project_scoped
def api_activity(request):
    """The AI activity feed starts with the latest 100 rows. With ?after=<id>: newer rows, oldest first. Also returns
    entries that were running and have since settled (?since_running=<ids>) so spinners resolve."""
    after = request.GET.get('after', '')
    activity = AgentActivity.objects.select_related('project')
    qs = activity.order_by('-id')
    if after.isdigit() and int(after) > 0:
        items = list(activity.filter(id__gt=int(after)).order_by('id')[:100])  # the oldest above the cursor, so a client far behind catches up without gaps
    else:
        items = list(qs[:100])
        items.reverse()
    running_ids = [int(i) for i in request.GET.get('running', '').split(',') if i.isdigit()][:50]
    settled = list(activity.filter(id__in=running_ids).exclude(status='running')) if running_ids else []
    # a line reported again is the same row with a new time and a higher repeat count: send those the client already has
    bumped = []
    try:
        since = parse_datetime(request.GET.get('since', ''))
    except ValueError:  # an impossible date is no cursor, not a server error
        since = None
    if since and after.isdigit() and int(after) > 0:
        bumped = list(activity.filter(id__lte=int(after), repeat__gt=1, created_at__gt=since).order_by('id')[:50])
    body = {'items': [_serialize_activity(a) for a in items], 'settled': [_serialize_activity(a) for a in settled],
            'bumped': [_serialize_activity(a) for a in bumped], 'backlog': _backlog_note()}
    # the ETag is the lines themselves, never ``now``: a poll that finds the same lines gets a 304 (the page keeps its cursor, and asks again)
    return snapshot_cache.respond(request, snapshot_cache.token_of(body), lambda: {**body, 'now': timezone.now().isoformat()})


_COUNT_CHUNK = 5000  # ids per lookup below: a statement stays small however many hosts the caller can see


def _chunks(ids, size=_COUNT_CHUNK):
    ids = list(ids)
    for start in range(0, len(ids), size):
        yield ids[start:start + size]


def discovery_counts():
    """The three counts under the live ticker: live hosts, their IP addresses and open ports, over everything the caller can see.

    The live hosts are read once (the one expensive part: the current inventory collapsed to a row per host), and the addresses and ports
    are then looked up through the link tables by id. The three counts used to be three nested queries that each repeated the whole host walk
    inside it; the ports one took 6 to 18 s on a 4,000-scan install, and several of them ran at once whenever the snapshot went cold."""
    from cveFeed.counts import LIVE_HOST_Q, reps_of, snapshot_rep_ids
    from startScan.models import IpAddress, Subdomain
    live = set(reps_of(snapshot_rep_ids()).filter(LIVE_HOST_Q).values_list('pk', flat=True))  # the collapsed host list, shared with the other snapshots of the scope
    ips = set()
    for chunk in _chunks(sorted(live)):
        ips.update(Subdomain.ip_addresses.through.objects.filter(subdomain_id__in=chunk).values_list('ipaddress_id', flat=True))
    ports = set()
    for chunk in _chunks(sorted(ips)):
        rows = IpAddress.ports.through.objects.filter(ipaddress_id__in=chunk, port__state__in=OPEN_PORT_STATES).values_list(*port_flood.OPEN_PORT_ROW)
        ports.update(*port_flood.open_port_ids(rows).values())
    return {'hosts': len(live), 'ips': len(ips), 'ports': len(ports)}


def cached_discovery_counts(params=()):
    """``discovery_counts`` of the current scope from a snapshot shared by every viewer of that scope in every worker for STATS_CACHE_SECONDS:
    the dashboard polls the ticker every 2.5 s and the three distinct counts walk the caller's whole inventory. Dropped with the headline
    counts by ``bump_stats_revision``. Run it inside ``project_scoped``."""
    return snapshot_cache.snapshot('discovery-counts', snapshot_cache.scope_hash(*params), discovery_counts, STATS_CACHE_SECONDS,
                                   hot={'params': params, 'args': {}})['payload']


DISCOVERY_AFTER_MAX = 200


@require_GET
@project_scoped
def api_discovery(request):
    """Live discovery: the scan being followed (given, else the latest running, else the latest) and its new events."""
    from cveFeed.discovery import queue_position
    from startScan.models import ScanHistory
    scan_id = request.GET.get('scan', '')
    if scan_id.isdigit():
        scan = ScanHistory.objects.filter(id=int(scan_id)).select_related('domain__project', 'scan_type').first()
    else:
        qs = ScanHistory.objects.select_related('domain__project', 'scan_type')
        scan = _running_scans(qs.model).order_by('-id').first() or qs.order_by('-id').first()
    if not scan:
        return snapshot_cache.respond_payload(request, {'scan': None, 'events': [], 'counts': {}})
    after = request.GET.get('after', '')
    events = DiscoveryEvent.objects.filter(scan=scan)
    # after=0 is no cursor: the tail, not every event of the scan. A cursor gets at most DISCOVERY_AFTER_MAX of the newest events past it (a tab that slept
    # through a large scan used to be sent every event since): the ticker keeps only its last 100 lines, so what it draws is the same
    events = (events.filter(id__gt=int(after)).order_by('-id')[:DISCOVERY_AFTER_MAX] if after.isdigit() and int(after)
              else events.order_by('-id')[:60])
    events = sorted(events, key=lambda e: e.id)
    from cveFeed import nothing_due
    # The counts describe the same picture the graph above the ticker draws (every live host of the project, not only this
    # scan's own rows), so they read as a total of what's on screen rather than just this run's contribution.
    return snapshot_cache.respond_payload(request, {
        'scan': {'id': scan.id, 'target': scan.domain.name, 'project': scan.domain.project.slug if scan.domain.project else None,
                 'status': scan.scan_status, 'started': scan.start_scan_date.isoformat(), 'error': _public_error(nothing_due.error_of(scan)),
                 'queue_position': queue_position(scan.id) if scan.scan_status == -1 else None},
        'events': [{'id': e.id, 'type': e.type, 'label': e.label, 'host': e.host, 'module': e.module} for e in events],
        'counts': cached_discovery_counts((request.GET.get('project', ''), _live_org(request))),
    })


def _json_body(request):
    try:
        return json.loads(request.body or b'{}')
    except json.JSONDecodeError:
        return {}


@require_POST
@has_permission_decorator(PERM_MODIFY_SYSTEM_CONFIGURATIONS, redirect_url=FOUR_OH_FOUR_URL)
def api_detect(request):
    from cvengine.ai_providers import ambiguous_key, detect_provider
    key = _json_body(request).get('key')
    return JsonResponse({'provider': detect_provider(key), 'ambiguous': ambiguous_key(key)})  # ambiguous: an sk- key more than one vendor issues


@require_POST
@has_permission_decorator(PERM_MODIFY_SYSTEM_CONFIGURATIONS, redirect_url=FOUR_OH_FOUR_URL)
def api_onboarding_save(request):
    """Verify the key against the provider the user chose (or its unambiguous prefix names) with a live call, then save + enable it. A key
    whose vendor is not certain is never tried anywhere: the user is asked to pick the provider."""
    from dashboard.models import AIProviderSettings
    from cvengine import ai_prompts
    from cvengine.ai_providers import AIProviderError, detect_provider, get_provider, usage_stage

    body = _json_body(request)
    key = (body.get('key') or '').strip()
    previous = AIProviderSettings.objects.first()
    # A pasted key goes only to the provider the user picked or its prefix names; the connected provider is the fallback only when no key was
    # pasted (re-checking the stored one), never for a new key whose vendor is unknown.
    provider_name = body.get('provider') or detect_provider(key) or (previous.provider if not key and previous and previous.enabled else None)
    if not provider_name:
        return JsonResponse({'ok': False, 'error': 'This key does not say which vendor issued it (many do not). Pick the provider it belongs to; '
                                                   'nothing was sent anywhere.'}, status=400)
    model = (body.get('model') or '').strip()
    if not key and previous and previous.provider == provider_name:
        key = previous.api_key or ''
    from cvengine.ai_providers import SELECTABLE
    needs_model = provider_name in SELECTABLE and not model
    try:
        base_url = previous.base_url if previous and previous.provider == provider_name else None
        from cvengine.ai_profiles import AIRuntime
        provider = get_provider(provider_name, model=model or None, api_key=key or None, base_url=base_url,
                                runtime=AIRuntime.from_row(previous) if previous else None)  # the timeouts saved in Settings apply to the first check too
        with usage_stage('connection_test'):
            if needs_model:
                provider.list_models()  # OpenRouter/Ollama/vLLM/LM Studio: prove the connection, the user picks the model in Settings
            else:
                provider.complete(ai_prompts.CONNECTION_TEST_SYSTEM, ai_prompts.CONNECTION_TEST_USER)
    except AIProviderError as exc:
        logger.warning('AI provider connection test failed for %s: %s', provider_name, re.sub(r'//[^/@\s]+@', '//[redacted]@', str(exc)))  # never log URL credentials
        return JsonResponse({'ok': False, 'provider': provider_name, 'error': 'The connection test failed. Check the address, key and model; the details are in the server log.'}, status=400)
    cfg = previous or AIProviderSettings()
    if cfg.provider != provider_name:
        cfg.base_url = ''
    cfg.provider, cfg.model, cfg.enabled = provider_name, model, not needs_model
    cfg.verified_at, cfg.verified_provider, cfg.verified_model = timezone.now(), provider_name, provider.model if not needs_model else ''
    if key:
        cfg.api_key = key
    cfg.save()
    return JsonResponse({'ok': True, 'provider': provider_name, 'needs_model': needs_model})
