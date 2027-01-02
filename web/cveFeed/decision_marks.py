"""What the stored decision of a CVE stands on, as one short mark per project and CVE, and the decisions whose mark is another one now.

The looks at what changed since a decision was worked out (``cve_decision.matches_changed``, ``reported``) go by times, and a time says little of evidence that only
becomes current: a match a stopped scan made first, a host that was away for one scan, a finding that is opened again or closed, a host that left the inventory. So
each decision keeps a mark of the evidence it was made from, and every run of five minutes compares it with the mark of what is stored now. Whatever changed, and by
whatever road, the decision is due; what stays the same makes nothing due, so it cannot go round in circles.

The mark is made of what the answer depends on, never of a row's number: the copy of a match in the next scan has the same mark. It reads the matches
``proof.cve_path`` reads. A fixed number of statements for any number of decisions, matches and hosts.
"""
import hashlib

from django.db.models import Aggregate, Case, CharField, Exists, F, Func, OuterRef, Subquery, TextField, Value, When
from django.db.models.functions import Cast, Coalesce, Lower

KEY = 'stands_on'  # in the first step of a decision (``CVEDecision.steps``); ``cve_decision.as_dict`` leaves it out
NONE = ''          # the mark of a CVE nothing names on a current host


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


def moved(now):
    """The decisions that were worked out from other evidence than what is stored now are due. A fixed number of statements (the scope of a host is read per project).
    Returns how many."""
    from cveFeed.models import CVEDecision
    waiting = CVEDecision.objects.exclude(outcome='').exclude(recheck_at__lte=now).filter(**{f'steps__0__{KEY}__isnull': False})
    rows = list(waiting.values_list('id', 'project_id', 'cve_entry_id', F(f'steps__0__{KEY}')))
    if not rows:
        return 0
    is_now = marks()
    due = [pk for pk, project, cve, mark in rows if is_now.get((project, cve), NONE) != mark]
    return sum(CVEDecision.objects.filter(pk__in=due[n:n + 5000]).update(recheck_at=now) for n in range(0, len(due), 5000))
