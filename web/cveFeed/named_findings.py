"""Scanner findings that name a CVE, as stored answers about the hosts of a project (``proof.cve_path``, ``cve_decision``).

A scanner can name a CVE on a host that has no match for it: a template whose product no reading shows, a CVE that arrived after the scan, a plugin. The
finding is an answer then, and it is said as what it is: proven by a check only when the rules that call any finding proven say so
(``proof.findings_shown_among``), else reported by the scanner it came from, which is no proof of the flaw itself.

A scanner finding stays on the host row of the scan that first reported it, so its host is looked up by name in the inventory of today
(``host_resolver.current_rows``). Everything here reads for many CVEs and hosts at once: the number of statements does not follow either.
"""
import re
from types import SimpleNamespace

from django.db.models import BooleanField, Case, Exists, F, Func, OuterRef, TextField, Value, When
from django.db.models.functions import Upper

LABELS = {'nuclei': 'nuclei', 'nuclei-cve': 'nuclei', 'wpscan': 'WPScan', 'nmap': 'Nmap', 'openvas': 'OpenVAS', 'node2shell': 'the node2shell check',
          'db_exposure': 'the database check', 'ssh-probe': 'the SSH inspection'}
SAID = 3  # the scanners one host names; the host counts once, however many findings it has


def label(source):
    """The scanner a finding came from, as a person reads it."""
    from cveFeed.match_explain import _plain
    return LABELS.get(source or '') or _plain(source, 40) or 'a scanner'


def _naming(names=None):
    """The scanner findings of a host that name a CVE, one row per CVE (``cve``, upper case as the catalog writes it): of ``names`` only, when given."""
    from cveFeed.proof import _any_text
    from cveFeed.threat import CVE_NAME_BLANKS
    from startScan.models import Vulnerability
    rows = Vulnerability.objects.filter(subdomain__isnull=False, target_domain__project__isnull=False).order_by().annotate(
        cve=Upper(Func(F('cve_ids__name'), Value(CVE_NAME_BLANKS), function='BTRIM', output_field=TextField()), output_field=TextField()))
    return rows.exclude(cve='').exclude(cve__isnull=True) if names is None else rows.filter(cve__in_array=_any_text(names))


def _current(hosts):
    """The ``(project id, lower case name)`` pairs of ``hosts`` (pairs as the findings write them) that count: hosts of the inventory of today that are not
    archived, not excluded and inside the scope of their target and of the project's bug bounty program. Two statements, and a few small ones per project."""
    from cveFeed import host_resolver
    from cveFeed.bounty_gate import Gate
    from cveFeed.exclusions import excluded_names
    from targetApp.models import in_target_scope_q
    wanted = {(project, name.lower()) for project, name in hosts}
    spelled = {name for _project, name in hosts} | {name for _project, name in wanted}
    projects = {project for project, _name in hosts}
    rows = host_resolver.current_rows(projects).filter(in_target_scope_q(), name__in=spelled)
    found = wanted & {(project, name.lower()) for project, name in rows.values_list('target_domain__project_id', 'name')}
    banned, gate = {project: excluded_names(project, names_only=True) for project in {p for p, _name in found}}, Gate(blocked=())
    return {(project, name) for project, name in found if name not in banned[project] and not gate.refusal(project, name, unattended=False, derived=_is_address(name))}


def _held():
    """The tag of the review queue on a finding, for ``Exists``: a join would give a finding once per tag."""
    from cveFeed.counts import UNSCREENED_TAG
    from startScan.models import VulnerabilityTags
    return VulnerabilityTags.objects.filter(vuln_tags=OuterRef('pk'), name=UNSCREENED_TAG)


def _is_address(name):
    from cveFeed import proof
    return proof._is_address(name)


class Reported(dict):
    """``{host (lower case): [finding, ...]}`` of one CVE in one project. ``left_out``: how many findings name the CVE there and do not count."""
    left_out = 0


def newest():
    """``{(project id, CVE id): when its newest finding was made}`` of every open finding that names a CVE, one statement. Its host may still not count (``of``)."""
    from django.db.models import Max

    from cveFeed import counts, not_seen
    rows = _naming().filter(counts.open_finding_q()).exclude(not_seen.q()).values_list('target_domain__project_id', 'cve').annotate(at=Max('discovered_date'))
    return {(project, cve): at for project, cve, at in rows}


def of(names, project_ids, proofs=True):
    """``{(project id, CVE id): Reported}`` of the findings that name one of the CVEs ``names`` in these projects. Open ones on a host that counts
    (``counts.open_finding_q``, ``_current``) are its hosts, the worst finding of a host first. A finding is a dict: ``source``, ``name``, ``port``, ``note`` (its
    check looked again and did not see it) and ``shown`` (proven, by the rules every list uses). A fixed number of statements for any number of CVEs and hosts.
    ``proofs=False``: for a caller that only asks which hosts count, ``shown`` is not worked out."""
    from agentapi.services import scanner_location
    from cveFeed import counts, not_seen, proof
    names = sorted({str(n).strip().upper() for n in names if n})
    rows = _naming(names).filter(target_domain__project_id__in=list(project_ids)).order_by('-severity', '-pk').annotate(
        is_open=Case(When(counts.open_finding_q() & ~not_seen.q(), then=Value(True)), default=Value(False), output_field=BooleanField()), held=Exists(_held()))
    rows = list(rows.values('pk', 'cve', 'is_open', 'source', 'name', 'http_url', 'port', 'not_seen_at', 'not_seen_why', 'template_id', 'ip_address', 'subdomain_id', 'held', project=F('target_domain__project_id'),
                            host=F('subdomain__name'))) if names else []
    if not rows:
        return {}
    current = _current({(r['project'], r['host']) for r in rows if r['is_open']})
    counted = [r for r in rows if r['is_open'] and (r['project'], r['host'].lower()) in current]
    shown, out = proof.findings_shown_among({r['pk'] for r in counted}) if proofs else set(), {}
    left, moved = _left(counted)
    shown -= left
    for r in rows:
        out.setdefault((r['project'], r['cve']), Reported()).left_out += 1
    for r in counted:
        port = r['port'] or scanner_location(SimpleNamespace(http_url=r['http_url']))[0]
        found = out[(r['project'], r['cve'])]
        found.left_out -= 1
        found.setdefault(r['host'].lower(), []).append(
            {'id': r['pk'], 'source': r['source'] or '', 'name': r['name'], 'port': port, 'note': not_seen.text_of(not_seen.note_of(r)), 'shown': r['pk'] in shown,
             'template': r['template_id'] or '', 'address': r['ip_address'] or '', 'weak': 'moved' if r['pk'] in moved else weak(r['source'], r['name'], r['held'])})
    return out


def stored(names=None):
    """``{(project id, CVE id): {text, ...}}``: what a decision makes of the open findings that name a CVE on a host that counts, one text per finding, for the mark
    of a decision (``decision_marks``). Of ``names`` only, when given. A fixed number of statements, and a few small ones per project."""
    from cveFeed import counts, decision_marks, host_resolver, not_seen
    rows = list(_naming(names).filter(counts.open_finding_q()).exclude(not_seen.q()).annotate(held=Exists(_held())).values_list(
        'target_domain__project_id', 'cve', 'subdomain__name', 'source', 'template_id', 'http_url', 'port', 'ip_address', 'severity', 'not_seen_at', 'held', 'triage__validated_at').distinct())
    current = _current({(row[0], row[2]) for row in rows}) if rows else set()
    if not current:
        return {}
    here, read_on, out = {}, {}, {}
    places = host_resolver.current_rows({project for project, _name in current}).filter(name__in={row[2] for row in rows} | {name for _project, name in current}, ip_addresses__address__isnull=False)
    for project, name, address in places.values_list('target_domain__project_id', 'name', 'ip_addresses__address').distinct():
        here.setdefault((project, name.lower()), set()).add(address)  # a proof is about the server that answered
    told = {(row[0], row[2].lower()) for row in rows if row[3] == 'openvas'} & current
    if told:
        mine = host_resolver.current_rows({project for project, _name in told}).filter(name__in={row[2] for row in rows if row[3] == 'openvas'})
        names = {pk: (project, name.lower()) for pk, project, name in mine.values_list('pk', 'target_domain__project_id', 'name')}
        for pk, read in decision_marks.ports_read(mine).values_list('pk', 'read'):
            read_on.setdefault(names.get(pk), set()).add(read)
    for project, cve, host, *said in rows:
        if (project, host.lower()) in current:
            # the ports only for OpenVAS, whose result a later reading replaces. The text of a finding must not depend on which other findings are asked for with it:
            # a decision is worked out in a batch and compared with the mark of all, and a mark that differs between the two is due in every run
            ports = sorted(read_on.get((project, host.lower()), ())) if said[0] == 'openvas' else ''
            out.setdefault((project, cve), set()).add(f'{host.lower()}|{said}|{sorted(here.get((project, host.lower()), ()))}|{ports}')
    return out


def _left(rows):
    """``(left, moved)``, the pks of the findings of ``rows`` that are about an address the host does not have now: a proof is about the server that answered (the rule of
    ``kept_findings``). ``left``: it may have been that one, so the finding is no proof. ``moved``: it was, because the host kept none of its addresses, so the finding
    says nothing of the server the name points to now. Two statements, and none for no row."""
    from cveFeed import host_resolver
    from startScan.models import Subdomain
    if not rows:
        return set(), set()
    then, now = {}, {}
    for sub, address in Subdomain.objects.filter(pk__in={r['subdomain_id'] for r in rows}, ip_addresses__address__isnull=False).values_list('pk', 'ip_addresses__address'):
        then.setdefault(sub, set()).add(address)
    here = host_resolver.current_rows({r['project'] for r in rows}).filter(name__in={name for r in rows for name in (r['host'], r['host'].lower())}, ip_addresses__address__isnull=False)
    for project, name, address in here.values_list('target_domain__project_id', 'name', 'ip_addresses__address'):
        now.setdefault((project, name.lower()), set()).add(address)
    left, moved = set(), set()
    for r in rows:
        has, was = now.get((r['project'], r['host'].lower()), set()), {r['ip_address']} if r['ip_address'] else then.get(r['subdomain_id'], set())
        if has and was - has:
            left.add(r['pk'])
            if not was & has:
                moved.add(r['pk'])
    return left, moved


def weak(source, name, unscreened):
    """Why an open finding says nothing of the host and the CVE yet, or '': ``unscreened``, a hit in the review queue (``counts.held_q``: whether the page answers every
    request alike could not be asked), or ``listed``, a test of OpenVAS that only lists the CVE as a reference. ``of`` adds ``moved``: the host has other addresses now."""
    from cveFeed import openvas_scan
    if unscreened:
        return 'unscreened'
    return 'listed' if source == openvas_scan.SOURCE and openvas_scan.reference_check(re.sub(r'^OpenVAS: ', '', name or ''), {}) else ''


def speaking(findings, has_match):
    """The findings of a host that answer for it. ``has_match``: OpenVAS has a match for the CVE there, which knows its quality, its versions and whether the test
    only lists the CVE: what the match says stands for its finding, unless the finding is proven. A weak one (``weak``) answers for none."""
    return [f for f in findings if f['shown'] or not f['weak'] and (f['source'] != 'openvas' or not has_match)]


def replaced(cve, project_id, told):
    """The ids of the OpenVAS findings of ``told`` (``of``, for one project) that a later reading of their port replaces, as it replaces a match
    (``proof.fixed_since``). OpenVAS's match is not made again after three weeks, and its finding stays. When it was seen last is in the stored
    observation only (a finding keeps its first day), so one without an observation stands. What the test names as fixed is in the observation too, else in the answer
    the finding keeps, else in its title ("nginx < 1.20.1"). Few statements, and none when OpenVAS reported nothing."""
    from cveFeed import host_resolver, openvas_scan, proof
    from cveFeed.models import ProbeObservation
    from startScan.models import Vulnerability
    mine = {f['id']: (host, f) for host, found in told.items() for f in found if f['source'] == openvas_scan.SOURCE and not f['shown']}
    if not mine:
        return set()
    hosts = {host for host, _f in mine.values()}
    subs = {s.name.lower(): s for s in host_resolver.current_rows([project_id]).filter(name__in=hosts | _spelled(project_id, hosts)).prefetch_related('ip_addresses__ports')}
    seen = {(o.host, str(o.evidence.get('oid')), str(o.evidence.get('port'))): o for o in ProbeObservation.objects.filter(
        project_id=project_id, host__in=hosts, probe=openvas_scan.PROBE, kind=openvas_scan.OBS_KIND) if isinstance(o.evidence, dict)}
    out = set()
    for pk, where, answer in Vulnerability.objects.filter(pk__in=list(mine)).values_list('pk', 'http_url', 'response'):
        host, found = mine[pk]
        port, title = (where or '').rpartition(':')[2], re.sub(r'^OpenVAS: ', '', found['name'] or '')
        stored_ = seen.get((host, found['template'].partition(':')[2], port))
        if stored_ is None:
            continue
        ev = {**openvas_scan.identified({'result': answer}), 'nvt': title, 'port': port, **{k: v for k, v in openvas_scan.identified(stored_.evidence).items() if v}}
        below = re.search(r'<\s*v?(\d[\w.]*)', title)
        fixed = ev['fixed_version'] or (below.group(1) if below else '')
        own = openvas_scan.shown_product(openvas_scan.SOURCE, '', ev, cve)
        if proof._read_fixed(subs.get(host), stored_.address or found['address'], port, own, fixed, stored_.observed_at):
            out.add(pk)
    return out


def _spelled(project_id, hosts):
    """How the inventory writes these lower case names."""
    from django.db.models.functions import Lower

    from startScan.models import Subdomain
    return set(Subdomain.objects.filter(target_domain__project_id=project_id).annotate(low=Lower('name')).filter(low__in=hosts).values_list('name', flat=True))


def _openvas_matches(cve_pks):
    """``{(CVE pk, project id, lower case host)}`` of the current matches OpenVAS made for these CVEs."""
    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import CVEMatch
    rows = CVEMatch.objects.filter(latest_scan_q('subdomain__'), source='openvas', cve_entry_id__in=list(cve_pks)).order_by()
    return {(pk, project, host.lower()) for pk, project, host in rows.values_list('cve_entry_id', 'subdomain__target_domain__project_id', 'subdomain__name')}


def unreported(matches):
    """The pks of the CVEs of ``matches`` (a CVEMatch queryset) with a host there that no scanner finding answers for: the ones a check may still be written for."""
    rows = set(matches.filter(subdomain__target_domain__project__isnull=False).order_by().values_list(
        'cve_entry_id', 'cve_entry__cve_id', 'subdomain__target_domain__project_id', 'subdomain__name'))
    told = of({cve for _pk, cve, _project, _host in rows}, {project for _pk, _cve, project, _host in rows}, proofs=False)
    held = _openvas_matches({pk for pk, _cve, _project, _host in rows}) if told else ()
    return {pk for pk, cve, project, host in rows if not speaking(told.get((project, cve.upper()), {}).get(host.lower(), ()), (pk, project, host.lower()) in held)}


def hosts_reported(cve, project_id):
    """The lower case names of the hosts of one project a scanner finding answers for ``cve`` on."""
    told = of([cve.cve_id], [project_id], proofs=False).get((project_id, cve.cve_id.upper()), {})
    held = _openvas_matches([cve.pk]) if told else ()
    return {host for host, rows in told.items() if speaking(rows, (cve.pk, project_id, host) in held)}


def not_counted(number):
    """Why ``number`` findings that name the CVE count for no host, in words, or '' for none."""
    if not number:
        return ''
    one = number == 1
    return (f"{number:,} scanner finding{'' if one else 's'} that name{'s' if one else ''} it {'does' if one else 'do'} not count: {'it is' if one else 'each is'} closed or dismissed, "
            'or its host is archived, excluded, outside the scope or gone from the inventory.')


def words(findings):
    """``(the scanners, what they said)`` of the findings of one host: one sentence per scanner, the worst finding of each."""
    from cveFeed.match_explain import _plain
    first = {}
    for found in findings:
        first.setdefault(label(found['source']), found)
    said = []
    for by, found in list(first.items())[:SAID]:
        title = _plain(re.sub(r'^OpenVAS: ', '', found['name'] or ''), 160) or 'a finding that names this CVE'
        said.append(f"{by[0].upper() + by[1:] if by.startswith('the ') else by} reported \"{title}\"" + (f" on port {found['port']}" if found['port'] else '')
                    + (f" ({found['note']})" if found['note'] else '') + '.')
    names = sorted(list(first)[:SAID], key=str.lower)  # one order, so the hosts of the same scanners are counted together
    return ' and '.join(filter(None, [', '.join(names[:-1]), names[-1]])), ' '.join(said)
