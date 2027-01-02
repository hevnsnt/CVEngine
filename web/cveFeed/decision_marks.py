"""What the stored decision of a CVE stands on, as one short mark per project and CVE, and the decisions whose mark is another one now.

The looks at what changed since a decision was worked out (``cve_decision.matches_changed``, ``reported``) go by times, and a time says little of evidence that only
becomes current: a match a stopped scan made first, a host that was away for one scan, a finding that is opened again or closed, a host that left the inventory. So
each decision keeps a mark of the evidence it was made from, and every run of five minutes compares it with the mark of what is stored now. Whatever changed, and by
whatever road, the decision is due; what stays the same makes nothing due, so it cannot go round in circles.

The mark is made of what the answer depends on, never of a row's number: the copy of a match in the next scan has the same mark. It reads the matches
``proof.cve_path`` reads. A fixed number of statements for any number of decisions, matches and hosts.
"""
import hashlib
from datetime import timedelta

from django.db.models import Aggregate, Case, CharField, Exists, F, Func, OuterRef, Q, Subquery, TextField, Value, When
from django.db.models.functions import Cast, Coalesce, Lower

KEY = 'stands_on'  # in the first step of a decision (``CVEDecision.steps``); ``cve_decision.as_dict`` leaves it out
SHOWN_KEY = 'cvengine:decision-marks:shown'
NONE = ''          # the mark of a CVE nothing names on a current host
AHEAD = timedelta(days=36500)  # how far before its time a decision is put whose facts changed (``at_once``)


def at_once(now):
    """The ``recheck_at`` of a decision whose facts changed: before every time the clock sets, so ``cve_decision.due`` takes it before the daily looks, and in the order
    the changes were seen."""
    return now - AHEAD


def waiting(now):
    """The decisions that are not marked as changed yet: also the ones the clock made due, because they would wait behind every other daily look."""
    from cveFeed.models import CVEDecision
    return CVEDecision.objects.filter(Q(recheck_at__isnull=True) | Q(recheck_at__gt=now - AHEAD / 2))


class _Sum(Aggregate):
    """One number for a set of texts, whatever their order."""
    template = "sum(('x' || substr(md5(%(expressions)s), 1, 15))::bit(60)::bigint)::text"
    output_field = TextField()


def _text(*fields):
    """The values of these fields as one text, in which an empty one keeps its place."""
    parts = [Coalesce(Cast(field, TextField()), Value('-'), output_field=TextField()) for field in fields]
    return Func(Value('|'), *parts, function='concat_ws', output_field=TextField())


def ports_read(rows):
    """What the ports of the host rows ``rows`` (Subdomain) say, as one text per row (``read``): a later reading may replace what OpenVAS reported (``proof.fixed_since``)."""
    at = 'ip_addresses__ports__'
    return rows.order_by().values('pk').annotate(read=_Sum(_text('ip_addresses__address', *(at + name for name in ('number', 'protocol', 'state', 'product', 'version', 'distro', 'extra__text_at',
                                                                                                                  'extra__version_omitted')))))


def _of_matches(cves):
    from cveFeed import proof
    from startScan.models import Subdomain
    rows = proof.current_matches().filter(subdomain__target_domain__project__isnull=False)
    if cves is not None:
        rows = rows.filter(cve_entry_id__in=list(cves))
    there = Subdomain.objects.filter(pk=OuterRef('subdomain_id'), ip_addresses__address=OuterRef('template_address'))
    rows = rows.order_by().annotate(moved=Case(When(template_address='', then=Value('')), When(Exists(there), then=Value('here')), default=Value('moved'), output_field=CharField()),
                                    ports=Case(When(source='openvas', then=Subquery(ports_read(Subdomain.objects.filter(pk=OuterRef('subdomain_id'))).values('read'))), default=Value(''),
                                               output_field=TextField()))
    what = _text(Lower('subdomain__name'), 'source', 'matched_product', 'matched_version', 'version_in_range', 'distro_status', 'ai_verdict', 'ai_reason', 'remediation_status', 'template_result',
                 'template_id', 'template_address', 'moved', 'ports', 'triage__validated_at', 'evidence')
    return {(project, cve): str(mark) for project, cve, mark in rows.values_list('subdomain__target_domain__project_id', 'cve_entry_id').annotate(mark=_Sum(what))}


def _of_findings(cves):
    """The open scanner findings that name a CVE, on the hosts that count (``named_findings.stored``)."""
    from cveFeed import named_findings
    from cveFeed.models import CVEEntry
    from cveFeed.proof import _any_text
    names = None if cves is None else list(CVEEntry.objects.filter(pk__in=list(cves)).values_list('cve_id', flat=True))
    found = named_findings.stored(names)
    pks = dict(CVEEntry.objects.filter(cve_id__in_array=_any_text({cve for _project, cve in found})).values_list('cve_id', 'pk')) if found else {}
    return {(project, pks[cve]): '\n'.join(sorted(said)) for (project, cve), said in found.items() if cve in pks}


def marks(cves=None):
    """``{(project id, CVE pk): mark}`` of every CVE something names on a current host, or of ``cves`` (pks) only."""
    matches, findings = _of_matches(cves), _of_findings(cves)
    return {key: hashlib.md5(f'{matches.get(key, "")}|{findings.get(key, "")}'.encode(), usedforsecurity=False).hexdigest()[:16] for key in matches.keys() | findings.keys()}


def keep(row, mark):
    """Write the mark on a decision that was worked out."""
    if row.steps:
        row.steps[0] = {**row.steps[0], KEY: mark}


def _shown():
    """``{project id: {"t" or "p" and the name: mark}}``: what the current hosts show, one mark per technology and port product, made of the hosts that show it and how."""
    from cveFeed import host_resolver
    from dashboard.models import Project
    rows = host_resolver.current_rows(Project.objects.values_list('id', flat=True)).order_by()
    out = {}
    techs = rows.filter(technologies__isnull=False).values_list('target_domain__project_id', 'technologies__name')
    for project, name, mark in techs.annotate(mark=_Sum(_text(Lower('name')))):
        out.setdefault(project, {})[f't{name}'] = mark
    at = 'ip_addresses__ports__'
    ports = rows.filter(**{at + 'state': 'open', at + 'product__gt': ''}).values_list(  # in one filter: an exclude would leave out a host for its other ports
        'target_domain__project_id', at + 'product')
    for project, name, mark in ports.annotate(mark=_Sum(_text(Lower('name'), *(at + field for field in ('number', 'version', 'cpe', 'distro', 'service_extra'))))):
        out.setdefault(project, {})[f'p{name}'] = mark
    return out


def inventory(now):
    """A host shows a product now, in another version, or not any more, and no match says so: one that is fixed, one that hides its version, one that was archived.
    The decisions of the CVEs that name the product are due. What the hosts showed is kept from run to run in the cache (without it this run only keeps it), and the
    list of CVEs is read only when something changed. Three statements, and three more then. Returns how many are due."""
    from django.core.cache import cache

    from cveFeed.correlation import _MIN_TOKEN, _match_candidates, _norm, build_product_index, cve_pool, named_ids, read_technology, split_port_product
    from cveFeed.models import CVEDecision
    is_now, was = _shown(), cache.get(SHOWN_KEY)
    if was == is_now:
        return 0
    names = {}  # {product name: the projects where it changed}
    for project in (is_now.keys() | was.keys() if was is not None else ()):
        new, old = is_now.get(project, {}), was.get(project, {})
        for key in new.keys() | old.keys():
            if new.get(key) != old.get(key):
                names.setdefault(read_technology(key[1:])[0] if key[0] == 't' else split_port_product(key[1:], '')[0], set()).add(project)
    due = 0
    if names:
        by_id, index = cve_pool()
        may = {name: named_ids(_norm(name), index) for name in names if len(_norm(name)) >= _MIN_TOKEN}
        rows = waiting(now).exclude(outcome='').filter(project_id__in=set().union(*names.values()), cve_entry_id__in=list(set().union(*may.values())))
        rows = list(rows.values_list('id', 'project_id', 'cve_entry_id'))
        cves, runs = {cve: by_id[cve] for _id, _project, cve in rows if cve in by_id}, {}
        small = build_product_index(cves.values())
        for name, ids in may.items():
            if not ids.isdisjoint(cves):
                for cve, _product, _in_range in _match_candidates(name, None, _norm(name), small, cves):
                    runs.setdefault(cve.pk, set()).update(names[name])
        pks = [pk for pk, project, cve in rows if project in runs.get(cve, ())]
        due = sum(CVEDecision.objects.filter(pk__in=pks[n:n + 5000]).update(recheck_at=at_once(now)) for n in range(0, len(pks), 5000))
    cache.set(SHOWN_KEY, is_now, None)  # after the work: an error leaves the change for the next run
    return due


def moved(now):
    """The decisions that were worked out from other evidence than what is stored now are due. A fixed number of statements (the scope of a host is read per project).
    Returns how many."""
    from cveFeed.models import CVEDecision
    rows = list(waiting(now).exclude(outcome='').filter(**{f'steps__0__{KEY}__isnull': False}).values_list('id', 'project_id', 'cve_entry_id', F(f'steps__0__{KEY}')))
    if not rows:
        return 0
    is_now = marks()
    due = [pk for pk, project, cve, mark in rows if is_now.get((project, cve), NONE) != mark]
    return sum(CVEDecision.objects.filter(pk__in=due[n:n + 5000]).update(recheck_at=at_once(now)) for n in range(0, len(due), 5000))
