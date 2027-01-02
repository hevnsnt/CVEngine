"""From a CVE to the exact hosts it affects, and from a match to proof.

A CVE match ends in one of four states (``decide``), and the text beside it always says on what:

* ``proven``: a check showed the flaw itself on this host, at an address the host has now, and its answer is stored (``shown_q``). The proof record (``record``) keeps what was
  sent, what came back, why that proves it, when, on which address, by which check and version, and a command a person can run to repeat it. A version
  in the affected range is never proof, however well it was read, and a check that is not known to show the flaw proves nothing (``template_proof``).
* ``ruled_out``: a reading of the matched service itself says it is not affected (``ruled_q``): a version outside the range, a distribution's fixed
  build, a precondition that is off, or a person's decision. An absence (a product or a version that is gone, a page that no longer answers, a check
  that did not match), a reading of another port and a verdict of the model rule nothing out.
* ``needs_fact``: neither yet. ONE fact is named, with the check that would get it.
* ``not_from_outside``: the same, and no check from outside can settle it: it says so, and names what a person on the host runs.

``cve_path`` is the whole path of one CVE in one project: published, listed, matched, the hosts considered, and each host's decision with the hosts
that were ruled out before a match was ever made (a version outside the range) and the hosts that run the product and hide its version. ``chase`` is
what starts when a CVE arrives or joins the KEV: match it to the current hosts, ask the one missing version, and put its matches first in the queue.

Nothing here sends anything to a host: the reads go through ``cveFeed.kev_freshness`` and ``cveFeed.validation``, on a Sentinel.
"""
import ipaddress
import logging
import re
from datetime import timedelta

from django.db.models import Q
from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime

from cveFeed import check_outcome, outside_checks

logger = logging.getLogger(__name__)

PROVEN, RULED_OUT, NEEDS_FACT, NOT_FROM_OUTSIDE = 'proven', 'ruled_out', 'needs_fact', 'not_from_outside'
LABELS = {PROVEN: 'Proven', RULED_OUT: 'Ruled out', NEEDS_FACT: 'Might be affected', NOT_FROM_OUTSIDE: 'Might be affected'}
REQUEST_CAP, RESPONSE_CAP = 1500, 2000  # what a proof record shows of the exchange
CLOSED_AUTOMATICALLY = 'Closed automatically:'
VERSION_READS = ('nmap_sv', 'fact_probe', 'http_head', 'script_read')
# how long a candidate host may wait for its decision, from the moment the CVE could first be looked for
DECIDE_WITHIN = {'kev': timedelta(hours=24), 'exploit': timedelta(days=3), 'other': timedelta(days=7)}
CRITICAL = 9.0
MAX_PATH_HOSTS = 500
MAX_PATH_MATCHES = MAX_PATH_HOSTS * 4  # the matches one path decides
MAX_SURVEY_ROWS = 20000  # the product readings of each kind one survey looks at; past it the path says it is partial, never silently
VERSION_READ = 'A version read of the service or its page, on a Sentinel. The host is decided again when it answers.'


# ----------------------------------------------------------------------------- what was shown

def _clip(text, limit):
    from cveFeed.confirm_guide import _redact_request
    from cveFeed.finding_confirm import _block
    return _block(_redact_request(str(text or '')), limit)


# what OpenVAS calls a test that saw the flaw itself. Its other types read the installed package or the registry, or show that a product is there
PROVING_QOD = ('exploit', 'remote_vul')
PROVING_QOD_LEAST = 99  # the least quality of those two, for a result that names no type
# The closures of the engine that rest on a reading of the matched service itself. Every other one is an absence (the product is gone, a scan no longer
# reports it), a rule about the record, or a verdict of the model: it closes work and rules nothing out
NO_MATCH = 'Closed automatically: the host no longer matches this CVE'  # the product is gone from the row, or is there in another version: the row's products answer, not the match
READ_OUTSIDE = 'Closed automatically: a later reading of the matched service is outside the affected range'
RULING_CLOSURES = (READ_OUTSIDE, 'Closed automatically: fresh script read', 'Closed automatically: precondition not met',
                   'Closed automatically: a later testssl.sh test of this service no longer finds it vulnerable')
NAME_ANSWERS = timedelta(hours=1)  # as validation_gate.SAME_ANSWER: the readings of one lookup are written within moments of each other


def _text(field, *keys):
    """The text at ``keys`` of a JSON field, '' when it is not there (never NULL, so its opposite can be asked too)."""
    from django.db.models import TextField, Value
    from django.db.models.fields.json import KeyTextTransform, KeyTransform
    from django.db.models.functions import Coalesce
    value = field
    for key in keys[:-1]:
        value = KeyTransform(key, value)
    return Coalesce(KeyTextTransform(keys[-1], value), Value(''), output_field=TextField())


def _present(alias, finding=False):
    """Whether the address in ``alias`` is one the match's host has now: stored on its inventory row, and in the newest answer a Sentinel gave for its name
    when there is one (the database form of ``validation_gate.current_ips``). An address that is not known is not present. ``finding``: over scanner findings,
    which stay on the row of the scan that first reported them, so the newest row of the host is asked."""
    from django.db.models import DateTimeField, Exists, ExpressionWrapper, F, Max, OuterRef, Subquery
    from django.db.models.functions import Lower

    from agentapi.models import DnsReading
    from startScan.models import Subdomain
    if finding:
        from cveFeed.correlation import latest_scan_q
        stored = Subdomain.objects.filter(latest_scan_q(), name=OuterRef('subdomain__name'), target_domain_id=OuterRef('target_domain_id'), ip_addresses__address=OuterRef(alias))
    else:
        stored = Subdomain.ip_addresses.through.objects.filter(subdomain_id=OuterRef('subdomain_id'), ipaddress__address=OuterRef(alias))
    told = DnsReading.objects.filter(project_id=OuterRef('subdomain__target_domain__project_id'), name=Lower(OuterRef('subdomain__name')))
    newest = DnsReading.objects.filter(project_id=OuterRef('project_id'), name=OuterRef('name')).order_by().values('name').annotate(at=Max('last_seen')).values('at')
    answered = told.filter(address=OuterRef(alias)).annotate(newest=Subquery(newest)).filter(
        last_seen__gte=ExpressionWrapper(F('newest') - NAME_ANSWERS, output_field=DateTimeField()))
    return Exists(stored) & (~Exists(told) | Exists(answered))


def _one(prefix):
    """The match a row of another query stands for (``prefix`` reaches it), with what the rules below read of it."""
    from django.db.models import Case, DateTimeField, F, OuterRef, TextField, Value, When
    from django.db.models.functions import Cast, NullIf

    from cveFeed.models import CVEMatch
    text = TextField()
    own = Q(triage__validated_at__isnull=True) | Q(triage__validated_at__gte=F('created_at'))  # not a result carried over from an earlier scan's match
    return CVEMatch._base_manager.filter(pk=OuterRef(prefix + 'pk')).order_by().alias(
        made_on=Case(When(~Q(template_address=''), then=Cast('template_address', text)), default=_text('evidence', 'ip'), output_field=text),
        qod_type=_text('evidence', 'qod_type'),
        kept_on=_text('triage__validation_evidence', 'last_hit', 'address'), kept_by=_text('triage__validation_evidence', 'last_hit', 'check_id'),
        kept_answer=_text('triage__validation_evidence', 'last_hit', 'kept'), once_answer=_text('triage__validation_evidence', 'nuclei_template', 'response'),
        once_sent=_text('triage__validation_evidence', 'nuclei_template', 'request'),
        result=_text('evidence', 'result'),  # what OpenVAS and testssl.sh print is kept with the match
        once_by=_text('triage__validation_evidence', 'nuclei_template', 'check_id'),  # a hit from before ``last_hit`` was kept
        read_on=_text('triage__validation_evidence', 'ruled_out', 'ip'), read_version=_text('triage__validation_evidence', 'ruled_out', 'matched'),
        read_at=Cast(NullIf(_text('triage__validation_evidence', 'ruled_out', 'at'), Value('')), DateTimeField())).alias(
        hit_by=Case(When(~Q(kept_by=''), then=F('kept_by')), default=F('once_by'), output_field=text),
        hit_on=Case(When(~Q(kept_on=''), then=F('kept_on')), When(own, then=F('made_on')), default=Value(''), output_field=text))


def flagged_q(prefix=''):
    """The few rows a check confirmed, whatever it showed. The indexed fields are asked first; only these rows are looked at closely."""
    return Q(**{prefix + 'template_result': 'vulnerable'}) | Q(**{prefix + 'triage__validation_status': 'hit'})


class Known:
    """What the two costly rules answered for the matches of one list: the ids a check showed the flaw on (``shown``) and the ids a validation's reading rules
    out (``read``). A list ranks, filters and labels by both, and each copy of the rules in a statement costs planning time whatever the table holds."""

    def __init__(self, shown=(), read=()):
        self.shown, self.read = list(shown), list(read)


def known(matches):
    """``Known`` for a CVEMatch queryset. The rows a check or a reading wrote on are read first (few, and often none: then nothing else is asked), and
    the rules are asked for those alone."""
    from django.db.models import BooleanField, Case, Value, When

    def flag(q):
        return Case(When(q, then=Value(True)), default=Value(False), output_field=BooleanField())
    written = list(matches.order_by().filter(flagged_q('') | Q(triage__validation_evidence__has_key='ruled_out')).values_list('pk', flat=True))
    if not written:
        return Known()
    rows = list(matches.filter(_among('', written)).order_by().annotate(is_shown=flag(shown_q()), is_read=flag(_reading_q('')))
                .values_list('pk', 'is_shown', 'is_read'))
    return Known([pk for pk, shown, _read in rows if shown], [pk for pk, _shown, read in rows if read])


def shown_among(ids):
    """The ids of ``ids`` (matches a check confirmed) whose flaw a check showed (``shown_q``), as a set. No query for none."""
    from cveFeed.models import CVEMatch
    return set(CVEMatch._base_manager.filter(_among('', list(ids))).filter(shown_q()).order_by().values_list('pk', flat=True)) if ids else set()


def _any_text(values):
    """A list of texts as one array parameter, for the ``in_array`` lookup."""
    from django.contrib.postgres.fields import ArrayField
    from django.db.models import TextField
    from django.db.models.expressions import RawSQL

    import agentapi.services  # noqa: F401 - registers the lookup
    return RawSQL('%s::text[]', (list(values),), output_field=ArrayField(TextField()))


def _among(prefix, ids):
    """The rows with one of these match ids, as one array parameter."""
    from django.contrib.postgres.fields import ArrayField
    from django.db.models import BigIntegerField
    from django.db.models.expressions import RawSQL

    import agentapi.services  # noqa: F401 - registers the lookup
    return Q(**{prefix + 'id__in_array': RawSQL('%s::bigint[]', (ids,), output_field=ArrayField(BigIntegerField()))})


def shown_q(prefix='', known=None):
    """Whether a check showed the flaw itself on this host, at an address the host has now, over CVEMatch rows (``prefix`` reaches the match from another
    model). Not ``match_policy.has_hard_evidence``: a distribution's tracker, an inventory report, an installed package that was read and another tool's word
    are strong evidence that the version is affected, and none of them is the flaw answering. A hit does not count when its template is known to show no
    flaw (``template_proof``), when it is an OpenVAS result that compares a version, when the answer was not kept, or when the host left the address it was
    made on. A hit of a check nobody has judged, installed or AI-written (``GeneratedTemplate.shows_flaw``), counts only when the stored answer itself holds
    what only the flaw gives (``template_proof.answer_shows``: a callback, the output of the command that was sent, a system file)."""
    from django.db.models import Exists, F, OuterRef

    from cveFeed import template_proof
    from cveFeed.models import GeneratedTemplate
    from startScan.models import Vulnerability
    if known is not None:
        return _among(prefix, known.shown)
    filed = Exists(Vulnerability._base_manager.filter(source='nuclei-cve', template_id=OuterRef('template_id'), subdomain__name=OuterRef('subdomain__name'),
                                                      target_domain_id=OuterRef('subdomain__target_domain_id'), cve_ids__name__iexact=OuterRef('cve_entry__cve_id'))
                   .exclude(response__isnull=True).exclude(response=''))
    unfit, proving, unread = (_any_text(ids) for ids in (template_proof.never_proof_ids(), template_proof.proof_ids(), template_proof.unread_ids()))

    def judged(alias, kept):
        """The check by that id is known to show the flaw. One that is not on the list counts only when its text was judged as it ran, which keeps the address"""
        written = Exists(GeneratedTemplate.objects.filter(template_id=OuterRef(alias)).exclude(shows_flaw=True))  # an AI-written one that is not known to
        return ~written & ~Q(**{alias + '__in_array': unfit}) & ~Q(**{alias + '__in_array': unread}) & (~Q(**{alias + '__startswith': 'CVE-'}) | Q(**{alias + '__in_array': proving}) | ~Q(**{kept: ''}))

    def answered(alias):
        """The answer the finding of that check keeps shows the flaw by itself. A callback says nothing for a check a review called no proof."""
        kept = Vulnerability._base_manager.filter(source='nuclei-cve', template_id=OuterRef(alias), subdomain__name=OuterRef('subdomain__name'),
                                                  target_domain_id=OuterRef('subdomain__target_domain_id'), cve_ids__name__iexact=OuterRef('cve_entry__cve_id'))
        return Exists(kept.filter((Q(oast_interaction__has_key='protocol') & ~Q(template_id__in_array=unfit)) | template_proof.answer_q('request', 'response')))
    once = template_proof.answer_q('once_sent', 'once_answer')
    tested = ~Q(template_id__startswith='openvas:') | Q(qod_type__in=PROVING_QOD) | Q(qod_type='', evidence__qod__gte=PROVING_QOD_LEAST)
    by_check = Q(template_result='vulnerable') & tested & _present('made_on') \
        & ((judged('template_id', 'template_address') & (~Q(result='') | ~Q(once_answer='') | Q(filed))) | (Q(once_by=F('template_id')) & once) | answered('template_id'))
    by_validation = Q(triage__validation_status='hit') & _present('hit_on') \
        & ((judged('hit_by', 'kept_by') & (Q(kept_answer='true') | ~Q(once_answer=''))) | (Q(once_by=F('hit_by')) & once) | answered('hit_by'))
    return flagged_q(prefix) & Q(Exists(_one(prefix).filter(by_check | by_validation)))


def ssh_session_q():
    """The SSH inspection opened a session without a valid sign-in and kept what it saw. It names no CVE, so ``situations._observed_q`` asks this too."""
    from cveFeed.ssh_scan import BYPASS_TEMPLATE_ID
    return Q(source='ssh-probe', template_id=BYPASS_TEMPLATE_ID, extracted_results__len__gt=0)


def finding_shown_q():
    """``shown_q`` for scanner findings that name a CVE (``startScan.Vulnerability`` rows): the stored answer shows the flaw. A nuclei hit counts when its
    template is known to show the flaw and the answer is kept, when the answer itself holds what only the flaw gives (``template_proof.answer_shows``), or when
    the check was judged as it ran (its match keeps the address then). An OpenVAS result counts when its test saw the flaw, not a package or a version, and a
    check of cvENGINE's own when it kept its answer. Never one the catch-all screen could not rule out, or one made on an address the host left."""
    from django.db.models import Exists, OuterRef

    from cveFeed import template_proof
    from cveFeed.kept_findings import PROVEN
    from cveFeed.models import CVEMatch, GeneratedTemplate
    from cveFeed.threat import NUCLEI_SOURCES, OPENVAS_SOURCE, UNSCREENED_TAG
    from startScan.models import VulnerabilityTags
    unfit, proving, unread = (_any_text(ids) for ids in (template_proof.never_proof_ids(), template_proof.proof_ids(), template_proof.unread_ids()))
    confirmed = CVEMatch._base_manager.filter(subdomain_id=OuterRef('subdomain_id'), template_id=OuterRef('template_id'), template_result='vulnerable').order_by()
    unknown = Exists(GeneratedTemplate.objects.filter(template_id=OuterRef('template_id')).exclude(shows_flaw=True))
    lacks = Q(pk__in=[])
    for template_id, must in template_proof.marks().items():
        lacks |= Q(template_id=template_id) & ~Q(response__regex=must)
    kept = Q(response__gt='')
    ran = Q(source='nuclei-cve') & ~Q(template_id__in_array=unfit) & ~Q(template_id__in_array=unread) & ~unknown & Q(Exists(confirmed.exclude(template_address='')))
    nuclei = Q(source__in=NUCLEI_SOURCES) & ((kept & Q(template_id__in_array=proving) & ~lacks) | (kept & ran) | template_proof.answer_q('request', 'response')
                                             | (Q(oast_interaction__has_key='protocol') & ~Q(template_id__in_array=unfit)))
    saw = Q(evidence__qod_type__in=PROVING_QOD) | (Q(evidence__qod_type='') | ~Q(evidence__has_key='qod_type')) & Q(evidence__qod__gte=PROVING_QOD_LEAST)
    # an OpenVAS finding kept past the days its match is made again: what was proven then is written in it (``kept_findings.PROVEN``, set by nothing else)
    openvas = Q(source=OPENVAS_SOURCE) & (Q(Exists(confirmed.filter(saw))) | Q(description__regex=PROVEN))
    own = (Q(source='node2shell') & kept) | ssh_session_q() | Q(source='db_exposure')  # a database that let the attempt in, as ``situations._observed_q`` says
    screened = ~Q(Exists(VulnerabilityTags.objects.filter(vuln_tags=OuterRef('pk'), name=UNSCREENED_TAG)))
    here = Q(ip_address__isnull=True) | Q(ip_address='') | _present('ip_address', finding=True)
    return (nuclei | openvas | own) & screened & here


def finding_hit_q():
    """A scanner finding a validation confirmed, on an address the host has now: the one the finding names, or the one the hit was made on. Not one of a template
    that is known to show no flaw, or that nobody judged: that hit is asked for its answer (``finding_shown_q``) like any other."""
    from django.db.models import Exists, OuterRef

    from cveFeed import template_proof
    from cveFeed.threat import NUCLEI_SOURCES
    from startScan.models import Vulnerability
    weak = _any_text((*template_proof.never_proof_ids(), *template_proof.unread_ids()))
    here = Q(ip_address__isnull=True) | Q(ip_address='') | _present('ip_address', finding=True)
    there = Vulnerability._base_manager.filter(pk=OuterRef('pk')).order_by().alias(hit_on=_text('triage__validation_evidence', 'last_hit', 'address'))
    return Q(triage__validation_status='hit') & ~(Q(source__in=NUCLEI_SOURCES) & Q(template_id__in_array=weak)) & (here | Q(Exists(there.filter(_present('hit_on', finding=True)))))


def findings_shown_among(ids):
    """The ids of ``ids`` (scanner findings) a stored answer or a validation shows (``finding_shown_q``, ``finding_hit_q``), as a set. No query for none."""
    from startScan.models import Vulnerability
    return set(Vulnerability._base_manager.filter(_among('', list(ids))).filter(finding_shown_q() | finding_hit_q()).order_by().values_list('pk', flat=True)) if ids else set()


def finding_shown(vuln):
    """``findings_shown_among`` for one finding, kept on the object."""
    if not getattr(vuln, 'pk', None):
        return False
    if '_shown' not in vuln.__dict__:
        vuln.__dict__['_shown'] = bool(findings_shown_among([vuln.pk]))
    return vuln.__dict__['_shown']


def left_q(prefix=''):
    """A match a check confirmed on an address its host does not have now: nothing is shown, and the check is due again there. One whose address was not kept is
    not known to have moved, so it is not one of these."""
    from django.db.models import Exists
    return flagged_q(prefix) & Q(Exists(_one(prefix).filter((Q(template_result='vulnerable') & ~Q(made_on='') & ~_present('made_on'))
                                                           | (Q(triage__validation_status='hit') & ~Q(hit_on='') & ~_present('hit_on'))))) & ~shown_q(prefix)


def _reading_q(prefix):
    """Whether a reading a validation made rules the match out."""
    from django.db.models import Exists, F
    reading = Q(read_at__isnull=False) & Q(read_at__gte=F('created_at')) & Q(read_version=F('matched_version')) & _present('read_on')
    return Q(**{prefix + 'triage__validation_evidence__has_key': 'ruled_out'}) & Q(Exists(_one(prefix).filter(reading)))


def ruled_q(prefix='', known=None):
    """Whether a reading of the matched service itself, or a person, says the match is not affected. A reading a validation made counts while it is about this
    match (``matched_reading``: its port, not older than it, the version it was made for) and about an address the host has now."""
    closed = Q()
    for reason in RULING_CLOSURES:
        closed |= Q(**{prefix + 'ai_reason__startswith': reason})
    return (Q(**{prefix + 'distro_status': 'patched'}) | Q(**{prefix + 'version_in_range': False}) | (Q(**{prefix + 'ai_verdict': 'not_affected'}) & closed)
            | Q(**{prefix + 'remediation_status': 'false_positive', prefix + 'remediation_by__isnull': False})
            | (_reading_q(prefix) if known is None else _among(prefix, known.read)))


def facet_expr(prefix='', known=None):
    """The state of a match as a list filters it: one of ``FACETS``. Annotated as ``proof_facet`` on a list, so no row asks for it by itself."""
    from django.db.models import Case, CharField, Value, When
    return Case(When(shown_q(prefix, known), then=Value('proven')), When(ruled_q(prefix, known), then=Value('ruled_out')), default=Value('might_be_affected'),
                output_field=CharField())


def facet_of(match):
    """``facet_expr`` for one match. The database answers for a badge and for a filter alike, so the two can never disagree."""
    known = getattr(match, 'proof_facet', None)
    if known in FACETS:
        return known
    if not match.pk:
        return 'might_be_affected'
    return type(match)._base_manager.filter(pk=match.pk).order_by().annotate(f=facet_expr()).values_list('f', flat=True).first() or 'might_be_affected'


def flagged(match, row=None):
    """Whether a check wrote that it confirmed the match, whatever it showed."""
    return (getattr(match, 'template_result', '') or '') == 'vulnerable' or (getattr(row, 'validation_status', '') or '') == 'hit'


def record(match, row=None):
    """The proof record of a proven match, or None. ``complete``: the answer of the host is part of it."""
    if facet_of(match) != 'proven':
        return None
    return _exchange(match, row)


def _exchange(match, row):
    from cveFeed import finding_confirm, template_proof
    kept = (getattr(row, 'validation_evidence', None) or {}) if row is not None else {}
    steps = [s for s in (getattr(row, 'validation_steps', None) or []) if isinstance(s, dict) and s.get('result') == 'hit']
    step = steps[-1] if steps else {}
    kind = step.get('kind') or ('nuclei_template' if 'nuclei_template' in kept else '')
    seen = kept.get(kind) if isinstance(kept.get(kind), dict) else {}
    if not seen.get('response') and match.subdomain_id and match.template_id:
        from cveFeed.templategen import stored_hit
        project_id = match.subdomain.target_domain.project_id if match.subdomain.target_domain_id else None
        seen = {**(stored_hit(project_id, match.subdomain.name, match.cve_entry.cve_id, [match.template_id], [match.pk]) or {}),
                **{k: v for k, v in seen.items() if v}}
    check_id = str(seen.get('check_id') or match.template_id or kind or 'check')[:128]
    found = [str(x)[:200] for x in (seen.get('extracted_results') or [])[:5]]
    what = ', '.join(filter(None, [str(seen.get('matcher_name') or '')[:120], *[_clip(x, 200) for x in found]]))
    sent, back = _clip(seen.get('request'), REQUEST_CAP), _clip(seen.get('response') or seen.get('reply') or (match.evidence or {}).get('result'), RESPONSE_CAP)
    called = seen.get('interaction') if template_proof.called_back(seen.get('interaction')) else None
    if called:  # what came back is the callback itself: the page the host answered with beside it shows nothing
        back = _clip(f"{called['protocol']} call from {called.get('remote_address') or 'an address that was not kept'} at {called.get('timestamp') or 'an unknown time'}\n"
                     f"{called.get('raw_request') or ''}", RESPONSE_CAP)
    reason, shows = template_proof.reason_of(check_id), template_proof.answer_shows(seen.get('request'), seen.get('response'), called)
    if shows and not reason:
        why = f'What came back is {shows}. Only a host with the flaw gives it.'
    elif kind == 'db_probe':
        why = 'The database answered a request that carried no credentials.'
    elif reason:
        why = f'{reason} The check {check_id} matched' + (f' ({what}).' if what else '.')
    else:
        why = (f'The answer holds what the check {check_id} looks for' + (f' ({what})' if what else '')
               + ', which a host without the flaw does not send. The check read the flaw itself, not only a version.')
    when = step.get('ran_at') or (match.template_tested_at.isoformat() if match.template_tested_at else '')
    return {'sent': sent, 'came_back': back, 'matched_at': str(seen.get('matched_at') or step.get('target') or '')[:500], 'why': why, 'at': when,
            'check': {'kind': kind or 'nuclei_template', 'id': check_id, 'version': str(seen.get('check_version') or '')[:80]},
            'repeat': finding_confirm.repeat_command(seen.get('request'), seen.get('matched_at'))
            or (str(step.get('display') or '')[:600] if kind not in ('', 'nuclei_template') else ''),
            'address': str(seen.get('address') or match.template_address or '')[:64], 'complete': bool(back)}


# ----------------------------------------------------------------------------- the decision

def _state(state, summary, evidence=(), fact=None, check=None, proof=None, at=None):
    return {'state': state, 'label': LABELS[state], 'summary': summary, 'evidence': [e for e in evidence if e], 'fact': fact, 'check': check,
            'proof': proof, 'at': at}


def _port_in(target):
    """The port a step's target names (``192.0.2.1:443``, ``https://host:8443/#probe``, ``https://host/``), or None."""
    from urllib.parse import urlsplit
    target = str(target or '')
    try:
        parts = urlsplit(target if '://' in target else f'//{target}')
        return parts.port or {'https': 443, 'http': 80}.get(parts.scheme)
    except ValueError:
        return None


def matched_port(match):
    """The port of the service the match was made on, from its own evidence, or None when the evidence names none (a technology of some page of the host)."""
    evidence = match.evidence if isinstance(match.evidence, dict) else {}
    port = str(evidence.get('port') or '').partition('/')[0]
    if port.isdigit() and 0 < int(port) < 65536:
        return int(port)
    return _port_in(evidence['url']) if str(evidence.get('url') or '').startswith(('http://', 'https://')) else None


def _addresses(match):
    return {ip.address for ip in match.subdomain.ip_addresses.all() if ip.address} if match.subdomain_id else set()


def shown_before(match):
    """The newest earlier copy of ``match`` (an earlier scan of the same host, the same product and version) whose flaw a check showed at an address the host
    still has, or None. Another version is another question, and a finding a person marked fixed or ruled out is not shown by what came before that."""
    from cveFeed.models import CVEMatch
    if not match.subdomain_id or 'not_affected' == match.ai_verdict or match.version_in_range is False or match.remediation_status not in ('', 'open', 'in_progress'):
        return None
    earlier = CVEMatch.objects.filter(cve_entry_id=match.cve_entry_id, subdomain__name=match.subdomain.name, subdomain__target_domain_id=match.subdomain.target_domain_id,
                                      pk__lt=match.pk, source=match.source, matched_product=match.matched_product).order_by('-pk')
    newest = earlier.first()  # only the copy just before this one: an older proof that did not last is not dug out again
    if newest is None or newest.matched_version != match.matched_version or newest.remediation_status == 'fixed' or newest.template_result != 'vulnerable':
        return None
    if newest.template_id.startswith('openvas:') or newest.pk not in shown_among([newest.pk]):
        return None
    newest.template_address = newest.template_address or str((newest.evidence or {}).get('ip') or '')
    return newest if newest.template_address and newest.template_address in _addresses(match) else None


def _literal(text):
    """``text`` when it is an address (``[2001:db8::1]`` included), else ''."""
    import ipaddress
    try:
        return str(ipaddress.ip_address(str(text or '').strip('[]')))
    except ValueError:
        return ''


def named_ip(match):
    """The address the match's own evidence names, or ''. No query."""
    from urllib.parse import urlsplit
    evidence = match.evidence if isinstance(match.evidence, dict) else {}
    try:
        return _literal(evidence.get('ip')) or _literal(urlsplit(str(evidence.get('url') or '')).hostname)
    except ValueError:
        return ''


def matched_ip(match):
    """The address of the service the match was made on: the one its evidence names, else the host's only one. '' when it is not known."""
    stored = set() if named_ip(match) else _addresses(match)
    return named_ip(match) or (stored.pop() if len(stored) == 1 else '')


SAME_RUN = timedelta(days=1)  # two reads of one service this close disagree with each other; a later one replaces an older


def matched_reading(match, row):
    """The version reading among the row's steps that rules the match out, or None. Only the newest reading of the service the match was made on counts, its
    address and its port, and only when it is not older than the match. A fixed build on another address or port, or in front of the service, says nothing
    about it: with no reading of the matched service nothing is ruled out. While the newest reading of any service of the host is still in the range, the host
    has an affected copy, and nothing is ruled out either."""
    port, since = matched_port(match), match.created_at
    ip = matched_ip(match) if port is not None and since is not None else ''
    if not ip:
        return None
    places = {}
    for step in getattr(row, 'validation_steps', None) or []:
        if not isinstance(step, dict) or step.get('kind') not in VERSION_READS or step.get('result') not in ('reaffirmed', 'version_changed'):
            continue
        at, of = _when(step.get('ran_at')), _port_in(step.get('target'))
        if at is None or of is None or at < since:
            if step.get('result') == 'reaffirmed':
                return None  # an affected copy was read and it is not known where or when: in doubt, nothing is ruled out
            continue
        places.setdefault((_read_ip(step, match), of), []).append((at, step))
    for found in places.values():
        found.sort(key=lambda read: read[0])
        if any(step['result'] == 'reaffirmed' and (found[-1][1] is step or found[-1][0] - at < SAME_RUN) for at, step in found):
            return None
    return places[(ip, port)][-1][1] if (ip, port) in places else None


def note_reading(row, match=None):
    """Keep on the row (``validation_evidence['ruled_out']``, not saved here) the reading that rules its match out, or take away the one it held.
    ``ruled_q`` reads it: every list, count and badge follows what the validation read."""
    if not row.match_id:
        return
    match = match or row.match
    step = matched_reading(match, row)
    kept = {k: v for k, v in (row.validation_evidence or {}).items() if k != 'ruled_out'}
    if step is not None:
        kept['ruled_out'] = {'at': step['ran_at'], 'summary': str(step.get('summary') or '')[:300], 'target': str(step.get('target') or '')[:300],
                             'matched': match.matched_version, 'ip': _read_ip(step, match), 'version': (stated(step) or {}).get('version') or ''}
    row.validation_evidence = kept


def _step_ip(step):
    """The address a step says it read: the one kept with it, else the one its target names. '' when it says none. No query."""
    if 'ip' in step or step.get('shared'):
        return str(step.get('ip') or '')
    return _literal(str(step.get('target') or '').rpartition(':')[0])


def _read_ip(step, match):
    """The address a reading was made on: the one the step says, else the host's only address. '' when it is not known."""
    if 'ip' in step or step.get('shared') or _step_ip(step):
        return _step_ip(step)
    stored = _addresses(match)
    return stored.pop() if len(stored) == 1 else ''


# ----------------------------------------------------------------------------- what a version that was read says

# what the CVE's own affected entries say of a version (``correlation.judge_version``)
INSIDE, OUTSIDE, UNPLACED, NO_RANGE, OTHER_PRODUCT = 'inside', 'outside', 'unplaced', 'no_range', 'other_product'
RANGE_READS = ('nmap_sv', 'fact_probe', 'http_head')  # the reads a range is asked about here; a script read has its own judge (``validation.library_outcome``)
_NMAP_SAID = re.compile(r'^nmap reports (?P<product>[^\d;(][^;(]*?)[ /](?P<version>\d+(?:\.\d+)+[^\s;,()]*)')
_HTTP_SAID = re.compile(r'Server: (?P<product>[A-Za-z][A-Za-z0-9 _-]*)/(?P<version>\d+(?:\.\d+)+[^\s;,()]*)')


def stated(step):
    """``{product, version, verdict, range}``: the version a step read, or None. A step written before it was kept apart says it in its summary."""
    kept = step.get('read')
    if isinstance(kept, dict) and kept.get('version'):
        return kept
    found = {'nmap_sv': _NMAP_SAID, 'http_head': _HTTP_SAID}.get(step.get('kind'))
    found = found.search(str(step.get('summary') or '')) if found else None
    return {'product': found['product'].strip(), 'version': found['version'], 'verdict': '', 'range': {}} if found else None


def judged(match, read):
    """``read`` with what the CVE's own affected entries say of its version. A model's mapping of names never carries a version over."""
    from cveFeed import correlation
    evidence = match.evidence if isinstance(match.evidence, dict) else {}
    if evidence.get('name_mapping') == 'ai' or not correlation.same_product(read.get('product'), product_of(match)):
        return {**read, 'verdict': OTHER_PRODUCT, 'range': {}}
    verdict, held = correlation.judge_version(match.cve_entry, read['version'], [product_of(match), read['product']], stored=evidence.get('range'))
    return {**read, 'verdict': verdict, 'range': held}


def judge_again(row, match=None):
    """Judge every version the row's steps read against the ranges the CVE has now, and keep or take away the reading that rules the match out (not saved
    here). A CVE that gains a range decides what was read before it, and one whose range is widened takes a ruling back. Returns whether anything changed."""
    match = match or row.match
    before, steps = (row.validation_steps, (row.validation_evidence or {}).get('ruled_out')), []
    for step in row.validation_steps or []:
        read = stated(step) if isinstance(step, dict) and step.get('kind') in RANGE_READS and step.get('result') in ('observed', 'reaffirmed', 'version_changed') else None
        if read is not None:
            read = judged(match, read)
            step = {**step, 'read': read, 'ip': _read_ip(step, match), 'result': {INSIDE: 'reaffirmed', OUTSIDE: 'version_changed'}.get(read['verdict'], 'observed')}
        steps.append(step)
    row.validation_steps = steps
    note_reading(row, match)
    return (row.validation_steps, (row.validation_evidence or {}).get('ruled_out')) != before


def judge_readings(cves=None, project_id=None, apply=True):
    """``judge_again`` for the current CVE matches of ``cves`` (all without) whose validation read a version: after the ranges of a CVE changed, and once after the
    update for what an older release read and could not judge. Returns ``{'read', 'changed', 'ruled_out'}``."""
    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import Triage
    rows = Triage.objects.filter(kind='cve_match', match__isnull=False).filter(latest_scan_q('match__subdomain__'))
    rows = rows.filter(Q(*(('validation_steps__contains', [{'kind': kind}]) for kind in RANGE_READS), _connector=Q.OR))
    rows = rows if cves is None else rows.filter(match__cve_entry__in=cves)
    rows = rows if project_id is None else rows.filter(project_id=project_id)
    out, ids = {'read': 0, 'changed': 0, 'ruled_out': 0}, list(rows.order_by('pk').values_list('pk', flat=True))
    for start in range(0, len(ids), 200):
        for row in Triage.objects.filter(pk__in=ids[start:start + 200]).select_related('match__cve_entry', 'match__subdomain').prefetch_related('match__subdomain__ip_addresses'):
            if not any(isinstance(s, dict) and stated(s) for s in row.validation_steps or []):
                continue
            out['read'] += 1
            if judge_again(row):
                out['changed'] += 1
                if apply:
                    Triage.objects.filter(pk=row.pk).update(validation_steps=row.validation_steps, validation_evidence=row.validation_evidence)
            out['ruled_out'] += 'ruled_out' in (row.validation_evidence or {})
    return out


def version_read(match, row, light=False):
    """The version a validation read that says most about an undecided match: an affected copy anywhere on the host, else the newest reading of the matched
    service. ``{product, version, verdict, range, here, place, step}`` or None. No query (``light``: not even the CVE's ranges, for a list row)."""
    best, port = None, matched_port(match)
    for step in getattr(row, 'validation_steps', None) or []:
        if not isinstance(step, dict) or step.get('kind') not in RANGE_READS or step.get('result') not in ('observed', 'reaffirmed', 'version_changed'):
            continue
        read = stated(step)
        if read is None:
            continue
        read = read if read.get('verdict') or light else judged(match, read)
        ip, of = _step_ip(step), _port_in(step.get('target'))
        here = (port is None or of == port) and (not ip or not named_ip(match) or ip == named_ip(match))
        rank = (read['verdict'] == INSIDE, here, read['verdict'] != OTHER_PRODUCT, str(step.get('ran_at') or ''))
        if best is None or rank > best[0]:
            place = f'[{ip}]:{of}' if ':' in ip else f'{ip}:{of}'
            best = (rank, {**read, 'here': here, 'place': place if ip and of else str(step.get('target') or ''), 'step': step})
    return best[1] if best else None


def asked(row):
    """The version reads that ran on this finding and gave an answer about the host (a check that did not run is not one of them)."""
    return [s for s in (getattr(row, 'validation_steps', None) or []) if isinstance(s, dict) and s.get('kind') in VERSION_READS
            and s.get('result') not in ('failed', 'blocked')]


LIGHT = ('', 'light')  # ``decide(template=LIGHT)``: the state and the fact for a list row, with no template lookup, no exchange and no host command


def _on_host(match, light=False):
    """The first read-only command a person on the host runs to settle it, from the match's own explanation, or ''."""
    from cveFeed import match_explain
    if light:
        return ''
    try:
        steps = match_explain.explain(match).get('steps') or []
    except Exception:  # noqa: BLE001 - the state stands without the command
        logger.debug('no host command for match %s', match.pk, exc_info=True)
        return ''
    return next((s['command'] for s in steps if s.get('command')), '')


def product_of(match):
    """The product a match is about, as a person and a model read it. An OpenVAS match is keyed by the number of its test, which is no product."""
    from cveFeed import openvas_scan
    return openvas_scan.product_of(match) or 'the product'


def reported(match, read=None):
    """What an OpenVAS result says about the host, ``{kind, words, version, distro}``, or None when it says nothing that holds now. ``version``: the version it
    read is below the release it names as fixed. ``seen``: it reported the condition its test is about. Neither is proof of the flaw: that is ``facet_of``.
    ``listed``: its test reports a protocol, a cipher or an old release and only lists the CVE, which says nothing about this host and the CVE.
    ``distro``: the distribution the service was built by, which may have ported the fix back, so the version alone decides nothing."""
    from cveFeed import openvas_scan
    from cveFeed.match_explain import _plain
    ev = match.evidence if isinstance(match.evidence, dict) else {}
    if match.source != 'openvas' or not ev.get('nvt') or match.template_result == 'no_match' or match.remediation_status == 'fixed':
        return None
    reference = bool(ev.get('reference_check') or openvas_scan.reference_check(ev.get('nvt'), ev))
    if ev.get('generic_check') and not reference:
        return None  # a behavior several vendors share: whether the CVE's product runs here is the question
    if match.ai_verdict == 'not_affected' and (match.ai_reason or '').startswith(CLOSED_AUTOMATICALLY) or (read or {}).get('verdict') == OUTSIDE:
        return None
    if fixed_since(match):
        return None
    installed, fixed = ('' if reference else str(ev.get('installed_version') or '')[:100]), str(ev.get('fixed_version') or '')[:100]
    order = against(installed, fixed) if installed and fixed else None  # None: nothing can compare them, and the report itself stands
    if order is not None and order >= 0:
        return None  # its own two versions contradict it
    where, qod = _plain(ev.get('port'), 20), ev.get('qod')
    quality = f' (quality of detection {qod:g}%)' if isinstance(qod, (int, float)) and not isinstance(qod, bool) else ''
    where = f' on {where}' if where else ''
    if order is not None:
        return {'kind': 'version', 'by': 'OpenVAS', 'version': installed, 'distro': _built_by(match, ev, installed),
                'words': f'OpenVAS read {product_of(match)} {_plain(installed, 60)}{where}, which is below {_plain(fixed, 60)}, the release it names as fixed{quality}.'}
    what = 'It saw that condition, and its test lists this CVE as a reference.' if reference else 'It did not see the flaw itself.'
    return {'kind': 'listed' if reference else 'seen', 'by': 'OpenVAS', 'version': installed, 'distro': '' if reference else _built_by(match, ev, installed),
            'words': f'OpenVAS reported "{_plain(ev["nvt"], 160)}"{where}{quality}. {what}'}


def against(version, fixed):
    """-1, 0 or 1: a version beside the release a result names as fixed, None when nothing can tell. A text that names one fixed release per line
    ("7.4.21/8.0.8") is read by the line of the version: 8.0.3 is below 8.0.8, and 7.5.1 is between two lines, so nothing is known of it."""
    from cveFeed.correlation import parse_version
    from cveFeed.intel import _cmp
    try:
        named = [part for part in re.split(r'\s*(?:[/,;]|\band\b|\bor\b)\s*', fixed) if re.match(r'v?\d+\.', part, re.I)]
        if len(named) < 2:
            return _cmp(version, fixed)
        have, orders = parse_version(version, strict=True), [_cmp(version, part) for part in named]
        if have is None or None in orders:
            return None
        if len(set(orders)) == 1:
            return orders[0]  # below every one of them, or at or above every one
        own = [order for part, order in zip(named, orders) if parse_version(part, strict=True)[:2] == have[:2]]
        return own[0] if len(own) == 1 else None
    except Exception:  # noqa: BLE001 - a version text nothing can compare
        return None


def fixed_since(match):
    """The later reading that replaces an OpenVAS result (``_read_fixed``), or None."""
    ev = match.evidence if isinstance(match.evidence, dict) else {}
    if match.source != 'openvas' or not match.subdomain_id:
        return None
    return _read_fixed(match.subdomain, match.template_address or str(ev.get('ip') or ''), str(ev.get('port') or ''), product_of(match), str(ev.get('fixed_version') or '')[:100],
                       ev.get('tested_at') or match.template_tested_at or match.updated_at)


def _read_fixed(sub, address, where, own, fixed, then):
    """The version of the product ``own`` that was read on the port ``where`` ("443/tcp") of ``sub`` after ``then``, when it is not below the release a result names as
    ``fixed``: ``{product, version, port, at, fixed}``, or None. The result says nothing about the host as it is now then. It counts for the address that was tested
    (``address``) only, and when nobody wrote that down, every address of the host needs such a reading. A later reading without a version, one of another port or
    product, one whose date is not known, and a build of a distribution (its version says nothing of its patches) leave the result as it is."""
    from django.utils.dateparse import parse_datetime

    from cveFeed import port_inventory, version_spans
    from cveFeed.correlation import parse_version, port_distro, same_product, split_port_product
    from cveFeed.match_explain import family_of
    number, _slash, protocol = where.partition('/')
    then = parse_datetime(then) if isinstance(then, str) else then
    if not fixed or not number.isdigit() or not then or sub is None:
        return None
    protocols, newest = ('udp',) if protocol == 'udp' else ('', 'tcp'), None
    for ip in (ip for ip in sub.ip_addresses.all() if not address or ip.address == address):
        rows = [p for p in ip.ports.all() if p.number == int(number) and p.state == 'open' and p.protocol in protocols]
        if not rows:
            return None  # nobody read the port there again
        for port in rows:
            extra = port.extra if isinstance(port.extra, dict) else {}
            omitted = extra.get(port_inventory.OMITTED_KEY)  # the newest answer stated no version: the one kept was read before it
            stamp = omitted.get('read_at') if isinstance(omitted, dict) else (extra.get('text_at') or {}).get('product')
            at = parse_datetime(str(stamp or ''))  # when the product line was read, not when the port was last seen open
            name, version, _rest = split_port_product(port.product or '', port.version or '')
            if not at or at <= then or not same_product(name, own) or parse_version(version, strict=True) is None or version_spans.parse(version):
                return None
            order = against(version, fixed)
            if order is None or order < 0 or port_distro(port).get('distro') or family_of(version):
                return None
            newest = {'product': name, 'version': version, 'port': where, 'at': at, 'fixed': fixed}
    return newest


def _built_by(match, ev, version):
    """The distribution that built the service OpenVAS read a version of: named in that version, or by what the same port shows. A test that compared the
    installed package (``openvas_scan.confirmed``) knew the build, and nothing is left to ask."""
    from cveFeed import openvas_scan
    from cveFeed.correlation import port_distro
    from cveFeed.match_explain import family_of
    if str(ev.get('qod_type') or '').lower() in openvas_scan.HARD_QOD_TYPES:
        return ''
    number = matched_port(match)
    ports = [p for ip in match.subdomain.ip_addresses.all() for p in ip.ports.all() if p.number == number and p.state == 'open'] if number and match.subdomain_id else []
    return family_of(version) or next(filter(None, (port_distro(p).get('distro') for p in ports)), '')


def _missing_version(match):
    """``(key, text, from_outside)``: the version-shaped fact a match with no range result lacks, by why it has none."""
    evidence = match.evidence if isinstance(match.evidence, dict) else {}
    product = product_of(match)
    if isinstance(evidence.get('open_fix'), dict) and evidence['open_fix'].get('fixes'):
        return ('affected_versions', f'whether {product} {match.matched_version or "in this version"} is affected: the advisory names fixed releases for other '
                'release lines only', True)
    if evidence.get('unbounded') or evidence.get('open_fix'):
        return 'affected_versions', f'which {product} versions are affected: the advisory names no usable range', True
    if evidence.get('windows_patch_unknown'):
        return 'windows_build', 'the installed Windows update (the full build number): the release is known, its patch level is not', False
    if evidence.get('java_unknown'):
        return 'java_version', 'the version of the Java runtime', True
    if evidence.get('runtime_unknown'):
        return 'runtime_version', f'the version of {evidence.get("runtime") or product}', True
    if evidence.get('version_hidden'):
        from cveFeed import last_versions
        version, when = last_versions.last_known(match)
        return 'version', f'the {product} version now: it stated {version}' + (f' on {when}' if when else '') + ' and states none any more', True
    if evidence.get('range_read'):
        return 'exact_build', f'the exact {product} build: only a range of builds could be read', True
    if evidence.get('bundled_inferred'):
        return 'bundled_version', f'the version of the {product} copy this product ships', True
    return 'version', f'the {product} version', True


def _outside_never(match, light=False):
    """Why no check from outside can settle this CVE, or ''. ``light`` (a list row) leaves out the CVE's detection record, one more read per row: such a
    row says Might be affected either way, and the finding's own page says why no check can settle it."""
    from cveFeed.templategen import not_remote_reason
    from cveFeed.validation import local_component_only
    if local_component_only(match.cve_entry):
        return 'The flaw is in a kernel, driver or hardware part of the host, which no check from outside can read.'
    if light:
        return ''
    return 'No check from outside can decide it: the flaw is reached on the host itself.' if not_remote_reason(match.cve_entry) else ''


def decide(match, row=None, template=None):
    """The decision on one CVEMatch (its ``cve_entry`` and ``subdomain`` loaded) with its Triage ``row``. ``template`` is
    ``validation.resolve_template`` of the CVE, ``(path, why)``, when the caller has it for many hosts; asked for here otherwise."""
    from cveFeed import match_explain
    cve_id, product = match.cve_entry.cve_id, product_of(match)
    light = template is LIGHT
    facet = facet_of(match)
    if facet == 'proven':
        if light:
            return _state(PROVEN, f'A check showed {cve_id} on this host.')
        proof = _exchange(match, row)
        where = f" at {proof['address']}" if proof['address'] else ''
        return _state(PROVEN, f'A check showed {cve_id} on this host{where}.', [proof['why']], proof=proof, at=proof['at'] or None)
    if facet == 'ruled_out':
        return _ruled(match, row, product)
    if match.ai_verdict == 'not_affected' and (match.ai_reason or '').startswith(CLOSED_AUTOMATICALLY):
        # closed because something is gone or by a rule: the finding stays undecided, and it says why it was closed
        found = _undecided(match, row, template, light, product, cve_id, match_explain)
        return {**found, 'summary': f"{found['summary']} It was closed by a rule, which rules nothing out.", 'evidence': [*found['evidence'], match.ai_reason[:500]]}
    if flagged(match, row):
        return _not_shown(match, row, template, light, product, cve_id, match_explain)
    found = _undecided(match, row, template, light, product, cve_id, match_explain)
    return _not_judged(found, match.template_id) if match.template_result == 'presence' and (match.template_id in _unread() or (not light and _upstream_copy(match.template_id))) else found


def _ruled(match, row, product):
    """What says that a match is not affected (``ruled_q``), in the order it is asked."""
    if match.distro_status == 'patched':
        fixed = f' (fixed in {match.distro_fixed_version})' if match.distro_fixed_version else ''
        return _state(RULED_OUT, f'The distribution lists the installed {product} build as fixed{fixed}.',
                      [f'{product} {match.matched_version}'.strip()], at=_iso(match.updated_at))
    if match.ai_verdict == 'not_affected' and (match.ai_reason or '').startswith(RULING_CLOSURES):
        return _state(RULED_OUT, match.ai_reason[len(CLOSED_AUTOMATICALLY):].strip()[:500], [], at=_iso(match.updated_at))
    if match.remediation_status == 'false_positive' and match.remediation_by_id:
        return _state(RULED_OUT, 'A person marked it a false positive.', [match.remediation_note], at=_iso(match.remediation_updated_at))
    reading = ((getattr(row, 'validation_evidence', None) or {}) if row is not None else {}).get('ruled_out')
    if isinstance(reading, dict):
        return _state(RULED_OUT, 'The version read on the matched service now is outside the affected range.', [reading.get('summary')], at=reading.get('at'))
    return _state(RULED_OUT, f'{product} {match.matched_version} is outside the affected range.', [], at=_iso(match.updated_at))


def _not_shown(match, row, template, light, product, cve_id, match_explain):
    """A check wrote that it confirmed the match, and that is no proof now: the host left the address, the result compared a version, or the check is known
    to show no flaw. Undecided, with what is missing."""
    found = _undecided(match, row, template, light, product, cve_id, match_explain)
    name = str(match.template_id or '')
    kept = ((getattr(row, 'validation_evidence', None) or {}) if row is not None else {}).get('nuclei_template') or {}
    address = str((kept.get('address') if isinstance(kept, dict) else '') or match.template_address or '')
    if name in _unread() and (light or address in _addresses(match)):
        return _not_judged(found, name)
    if light:  # a list row: no query of its own, the finding's page says which of the reasons it is
        return {**found, 'summary': f"A check matched, and its answer does not show the flaw on the host as it is now. {found['summary']}"}
    known = _written_check(name)
    if name.startswith('openvas:') and str((match.evidence or {}).get('qod_type') or '').lower() not in PROVING_QOD:
        said = 'OpenVAS read the installed version or saw the product. It did not see the flaw itself.'
    elif name in _unfit() or known is False:
        said = f'The check {name} matched, and a patched host can give the same answer.'
    else:
        if address and address in _addresses(match):
            return _state(NEEDS_FACT, 'A check matched, and the answer of the host was not kept, so nothing shows the flaw.', [found['summary']],
                          {'key': 'flaw', 'text': 'what the host answers to the check'}, {'by': 'cvengine', 'text': 'The same check again, on a Sentinel.'})
        said = (f'A check matched at {address}, and the host moved since.' if address else 'A check matched, and the address it was made on was not kept.')
        return _state(NEEDS_FACT, f'{said} That proves nothing about the host as it is now.', [found['summary']],
                      {'key': 'address', 'text': 'whether the flaw answers at the address the host has now'},
                      {'by': 'cvengine', 'text': 'The same check again, at the address the host has now, on a Sentinel.'})
    return {**found, 'summary': f"{said} {found['summary']}"}


def _written_check(template_id):
    """Whether the AI-written check of that id shows the flaw: False when it is not known to, None when no such check is stored."""
    from cveFeed.models import GeneratedTemplate
    found = list(GeneratedTemplate.objects.filter(template_id=template_id).values_list('shows_flaw', flat=True)) if template_id else []
    return all(found) if found else None


def _upstream_copy(template_id):
    """Whether the check of that id is the copy of a file upstream published after the installed release: nobody judged what a hit of it shows."""
    from cveFeed.models import GeneratedTemplate
    return bool(template_id) and GeneratedTemplate.objects.filter(template_id=template_id, status=GeneratedTemplate.STATUS_VALID).exclude(upstream_path='').exists()


def version_hit(match, read, told=None):
    """Whether a check compared the version of a host whose version nothing else states (``read``: ``version_read``, ``told``: ``reported``), and it is inside the
    affected range (``templategen.hit_compared``, kept on the match). A check that compared none leaves the version not known. A version another reading states is
    the one that counts, and a hit on an address the host left says nothing about it."""
    from cveFeed.templategen import VERSION_READING
    reading = (match.evidence.get(VERSION_READING) if isinstance(match.evidence, dict) else None) or {}
    return (match.template_result == 'version_only' and bool(reading.get('compared')) and reading.get('check') == match.template_id
            and match.version_in_range is None and not read and not told
            and (not match.template_address or match.template_address in _addresses(match)))


def hit_distro(match):
    """The distribution that built the service a check read the version of (``version_hit``): what the inventory stored, what the answer of the check names
    (``templategen.answer_distro``), or what the matched port shows."""
    from cveFeed.templategen import VERSION_READING
    evidence = match.evidence if isinstance(match.evidence, dict) else {}
    return str((evidence.get('distro') or {}).get('distro') or (evidence.get(VERSION_READING) or {}).get('distro') or '') or _built_by(match, evidence, '')


def _unfit():
    from cveFeed import template_proof
    return template_proof.never_proof_ids()


def _unread():
    from cveFeed import template_proof
    return template_proof.unread_ids()


def _not_judged(found, name):
    """A check matched, and it is not known whether only the flaw gives that answer: undecided, with that as the missing fact."""
    return _state(NEEDS_FACT, f'The check {name} matched, and nobody has judged yet whether only the flaw gives that answer. It is not proof until then, and no reason to '
                              'close the finding.', [found['summary'], *found['evidence']],
                  {'key': 'check_unjudged', 'text': f'whether only the flaw gives the answer the check {name} matched'},
                  {'by': 'owner', 'text': 'Someone reads the answer the finding keeps. It is proof when a host without the flaw could not have sent it.'})


def _undecided(match, row, template, light, product, cve_id, match_explain):
    """``_missing_fact``, and whether the installed check of this CVE is held until the owner allows it (``cveFeed.held_templates``), with the reason. Held is
    not an answer: the finding stays undecided."""
    from cveFeed import held_templates, safe_tools, validation
    out = _missing_fact(match, row, template, light, product, cve_id, match_explain)
    held = '' if light else held_templates.for_cve(cve_id)  # a list row looks up no template
    if held and held not in out['summary'] and not (validation.resolve_template(cve_id) if template is None else template)[0]:
        out['summary'] = f"{out['summary']} The installed check is held: {held}."
    off = '' if light else safe_tools.off_for_cve(cve_id)
    if off:
        out['summary'] = f"{out['summary']} Not tested: {off}."
    return out


def _missing_fact(match, row, template, light, product, cve_id, match_explain):
    """The one fact that is missing, with the check that would get it."""
    since = fixed_since(match)
    if since:
        now_is = f"{since['product']} {since['version']}"
        return _state(NEEDS_FACT, f"{now_is} was read on {since['port']} on {since['at'].date()}, after OpenVAS reported this. That is not below {since['fixed'][:60]}, the release OpenVAS names as "
                      'fixed, so its result says nothing about the host as it is now.', [], {'key': 'openvas_again', 'text': f'whether OpenVAS still reports the host now that it runs {now_is}'},
                      {'by': 'owner', 'text': 'The next OpenVAS scan of the host answers it.'})
    never = _outside_never(match, light)
    if never and not light and _can_show(match, template):
        never = ''  # what the CVE's record says of checks from outside is an estimate, and here is one
    known = outside_checks.for_match(match)  # what an answer from outside can say about this CVE (cveFeed.outside_checks)
    branch = isinstance(match.evidence, dict) and bool(match.evidence.get('branch_unlisted'))
    if match.version_in_range is None and not branch:
        key, text, outside = _missing_version(match)
        fact = {'key': key, 'text': text}
        tried = asked(row)
        read = version_read(match, row, light)
        told = reported(match, read)
        if told and told['distro']:
            return _state(NOT_FROM_OUTSIDE, f"{told['words']} The service is a {told['distro']} build, and the distribution may have ported the fix back.", [],
                          {'key': 'distro_build', 'text': f"the {told['distro']} package build of {product}"},
                          {'by': 'host', 'text': 'Someone on the host compares the installed package with the advisory of the distribution.', 'command': _on_host(match, light)})
        if told and told['kind'] == 'listed':
            return _state(NEEDS_FACT, f"{told['words']} Whether the host is affected is not known.", [], _flaw(cve_id), {'by': 'owner', 'text': READ_ANSWER})
        if told:
            return _affected(match, row, f"{told['words']} That is not proof.", never, light, template, match_explain)
        if read and read['verdict'] == INSIDE:
            return _affected(match, row, f'{_read_words(read)}{_range_words(read)}. That is not proof.', never, light, template, match_explain)
        if read and read['here'] and read['verdict'] in (OUTSIDE, UNPLACED, NO_RANGE):
            return _unplaced(match, row, read, never, light, template)
        if version_hit(match, read):
            distro = hit_distro(match)
            if distro:
                return _state(NOT_FROM_OUTSIDE, f'The check {match.template_id} read a version inside the affected range. The service is a {distro} build, and the distribution may have ported the fix back.', [],
                              {'key': 'distro_build', 'text': f'the {distro} package build of {product}'},
                              {'by': 'host', 'text': 'Someone on the host compares the installed package with the advisory of the distribution.', 'command': _on_host(match, light)})
            return _affected(match, row, f'The check {match.template_id} read a {product} version inside the affected range. That is not proof.', never, light, template, match_explain)
        if known and not never and key in ('version', 'windows_build'):
            return _known_fact(match, row, known, fact, tried, template)
        if outside and not never and not (tried and key != 'affected_versions'):
            check = {'by': 'cvengine', 'text': 'The feed is read again for a range, and a check of the flaw needs none.' if key == 'affected_versions'
                     else VERSION_READ}
            return _state(NEEDS_FACT, f'It is not known yet: {text}.', [], fact, check)
        command = _on_host(match, light)
        said = never or _why_no_version(tried, read, match)
        return _state(NOT_FROM_OUTSIDE, f'It is not known: {text}. {said}', [s.get('summary') for s in tried[-2:]], fact,
                      {'by': 'host', 'text': 'Someone on the host reads it, or the host reports it itself (the inventory script).', 'command': command})

    return _affected(match, row, f'{product} {match.matched_version} is inside the affected range. That is not proof.', never, light, template, match_explain)


def _read_words(read):
    """``nginx 1.20.1 was read on 192.0.2.10:443``."""
    return f"{read['product']} {read['version']} was read on {read['place'][:120]}"


def _range_words(read):
    from cveFeed.triage import range_text
    span = range_text(read.get('range'))
    return ' and is inside the affected range' + (f' ({span})' if span else '')


def _why_no_version(tried, read, match):
    """Why the version of the matched service is not known after the reads in ``tried``. A host hides its version only when a read of it answered without one."""
    if read:
        if read['here']:
            return f"{_read_words(read)}, and it is not known how that version compares with {product_of(match)}."
        return f'{_read_words(read)}, which is not the service this was matched on. That one gave no version.'
    if not tried:
        return 'It cannot be read from outside.'
    if all(s.get('result') == 'no_match' for s in tried):
        return f'{len(tried)} version read(s) ran and the service did not answer.'
    return f'{len(tried)} version read(s) answered and none states it: the host hides it.'


def _unplaced(match, row, read, never, light, template):
    """The version was read and it settles nothing: the CVE names no range, its ranges cannot place that version, or it is outside and another reading holds
    the finding open. Said plainly, with the flaw's own answer as the missing fact when a check can ask for it."""
    product, seen = product_of(match), [read['step'].get('summary')]
    if read['verdict'] == OUTSIDE:
        return _state(NEEDS_FACT, f'{_read_words(read)} and is outside the affected range. Nothing is ruled out: another reading of the host disagrees, or it is not known '
                                  'that the host still has that address.', seen, {'key': 'version', 'text': f'the {product} version of the matched service now'},
                      {'by': 'cvengine', 'text': VERSION_READ})
    said = _read_words(read) + ('. The CVE names no affected range for it, so no version can decide this.' if read['verdict'] == NO_RANGE else
                                ", and the affected range of the CVE cannot place that version.")
    if not never and (light or _can_show(match, template)):
        return {**_flaw_fact(match, row, said, template), 'evidence': seen}
    return _state(NOT_FROM_OUTSIDE, f'{said} {never}'.strip(), seen,
                  {'key': 'affected_versions', 'text': f"which {product} versions are affected, and whether {read['version']} is one of them"},
                  {'by': 'host', 'text': "Someone compares the installed version with the vendor's advisory.", 'command': _on_host(match, light)})


def _affected(match, row, in_range, never, light, template, match_explain):
    """The version is known and affected. What is still missing is the flaw's own answer, or a fact the flaw needs."""
    product = product_of(match)
    if never:
        return _state(NOT_FROM_OUTSIDE, f'{in_range} {never}', [], {'key': 'installed_package', 'text': f'the installed {product} build on the host'},
                      {'by': 'host', 'text': 'Someone on the host checks the installed build against the advisory.', 'command': _on_host(match, light)})
    unknown = [p for p in match_explain.precondition_words(match) if p['state'] == 'unknown']
    if unknown:
        return _state(NEEDS_FACT, f'{in_range} The flaw also needs {unknown[0]["label"]}.', [],
                      {'key': 'feature', 'text': f'whether {unknown[0]["label"]} is on'},
                      {'by': 'cvengine', 'text': f'The service feature read for {unknown[0]["label"]}, on a Sentinel.'})
    return _flaw_fact(match, row, in_range, template)


def _can_show(match, template):
    """Whether a check that may run is there whose hit would be proof, for a CVE that is not about a kernel, driver or hardware part."""
    from cveFeed import templategen, validation
    if validation.local_component_only(match.cve_entry):
        return False
    path = (template if template is not None else validation.resolve_template(match.cve_entry.cve_id))[0]
    return bool(path) and not templategen.installed_shows_no_flaw(path)


def _host_check(known, text=''):
    return {'by': 'host', 'text': text or known['on_host']['text'], 'command': known['on_host']['command']}


def _known_fact(match, row, known, fact, tried, template):
    """The build is not known, and the check bank says what this product shows. A read-only check of the flaw needs no build, so it is asked first; then
    the read that states the build; with neither, the one sentence that says why, and what a person on the host runs."""
    lead = f"It is not known yet: {fact['text']}."
    if outside_checks.can_prove(known) and match.template_result != 'no_match':
        return _flaw_fact(match, row, lead, template)
    if known['read'] and fact['key'] == 'version' and not tried:
        return _state(NEEDS_FACT, lead, [], fact, {'by': 'cvengine', 'text': f"A read of {known['read_label']}, on a Sentinel. A fixed build rules the host out. "
                                                   'An affected one is not proof.'})
    read = version_read(match, row, template is LIGHT)
    why = _why_no_version(tried, read, match) if read else known['no_build'] or _why_no_version(tried, None, match)
    prove = '' if outside_checks.can_prove(known) else f" The flaw cannot be proven from outside either. {known['why']}"
    return _state(NOT_FROM_OUTSIDE, f"It is not known: {fact['text']}. {why}{prove}", [s.get('summary') for s in tried[-2:]], fact, _host_check(known))


def _flaw_fact(match, row, in_range, template):
    """The version is in range and only the flaw itself is unanswered: which check asks, or why none does."""
    from cveFeed import templategen, validation
    cve_id = match.cve_entry.cve_id
    light = template is LIGHT
    fact = {'key': 'flaw', 'text': f'whether the flaw answers on this host ({cve_id})'}
    known = outside_checks.for_match(match)
    hopeless = known is not None and not outside_checks.can_prove(known)
    if light and hopeless:
        return _unprovable(match, known, in_range)
    if light:
        return _state(NEEDS_FACT, in_range, [], fact, {'by': 'cvengine', 'text': 'A check of the flaw itself; the finding names it, or says that none exists yet.'})
    path, why = template if template is not None else validation.resolve_template(cve_id, match.subdomain.target_domain.project_id if match.subdomain_id and match.subdomain.target_domain_id else None)
    if hopeless and (not path or templategen.installed_version_only(path)):
        return _unprovable(match, known, in_range)
    weak = templategen.installed_shows_no_flaw(path) if path else ''
    if weak:  # its hit would say no more than the version does
        return _state(NOT_FROM_OUTSIDE, f"{in_range} The {templategen.publisher(path)} check {path.rsplit('/', 1)[-1]} cannot prove the flaw. {weak}", [],
                      {'key': 'installed_package', 'text': f'the installed {product_of(match)} build on the host'},
                      {'by': 'host', 'text': 'Someone on the host checks the installed build against the advisory.', 'command': _on_host(match, light)})
    if path:
        name = path.rsplit('/', 1)[-1]
        if match.template_result == 'no_match':
            return _state(NEEDS_FACT, f'{in_range} The check {name} ran and the flaw did not answer. A miss can be a firewall or another path, so it '
                                      'rules nothing out.', [f'last run {_iso(match.template_tested_at) or "earlier"}'],
                          {'key': 'installed_package', 'text': f'the installed {product_of(match)} build on the host'},
                          {'by': 'host', 'text': 'Someone on the host checks the installed build against the advisory.', 'command': _on_host(match, light)})
        return _state(NEEDS_FACT, in_range, [], fact, {'by': 'cvengine', 'text': f'The template check {name}, on a Sentinel.'})
    outcome = check_outcome.of(match.cve_entry, (path, why))
    held = why.startswith(validation.HELD_TEMPLATE)
    if outcome['code'] in (check_outcome.WAITS, check_outcome.WRITING) and (known or not held):
        return _state(NEEDS_FACT, f"{in_range} {outcome['text']}", [], fact,
                      {'by': 'setting' if outcome['code'] == check_outcome.WAITS else 'cvengine', 'text': 'Until it has run, someone on the host checks the installed '
                       'build against the advisory.', 'command': known['on_host']['command'] if known else _on_host(match, light)})
    if outcome['code'] == check_outcome.HELD and not held:
        return _state(NEEDS_FACT, f"{in_range} {outcome['text']}", [], fact,
                      {'by': 'owner', 'text': "The owner's decision to run the installed check. Until then, someone on the host checks the installed build against the advisory.",
                       'command': known['on_host']['command'] if known else _on_host(match, light)})
    if outcome['code'] == check_outcome.STOPPED and not held:
        return _state(NEEDS_FACT, f"{in_range} {outcome['text']}", [], fact,
                      {'by': 'host', 'text': 'Until then, someone on the host checks the installed build against the advisory.',
                       'command': known['on_host']['command'] if known else _on_host(match, light)})
    if held:
        return _state(NEEDS_FACT, f'{in_range} {why[0].upper() + why[1:]}.', [], fact,
                      {'by': 'owner', 'text': 'A read-only check for this CVE, or the owner\'s decision to run the installed one on the built-in scanner.'})
    return _state(NOT_FROM_OUTSIDE, f"{in_range} {outcome['text']}", [], {'key': 'installed_package', 'text': f'the installed {product_of(match)} build on the host'},
                  {'by': 'host', 'text': 'Someone on the host checks the installed build against the advisory.', 'command': _on_host(match, light)})


def _unprovable(match, known, in_range):
    return _state(NOT_FROM_OUTSIDE, f"{in_range} It cannot be proven from outside. {known['why']}", [],
                  {'key': 'installed_package', 'text': f"the installed {known['label']} build on the host"}, _host_check(known))


def _iso(value):
    return value.isoformat() if value else None


FACETS = ('proven', 'might_be_affected', 'ruled_out')  # the ``proof`` filter of the finding and match lists


def facet_q(name, prefix='', known=None):
    """The database form of a ``proof`` filter over CVEMatch rows: exactly the state each row shows (``facet_expr``)."""
    if name == 'proven':
        return shown_q(prefix, known)
    ruled = ruled_q(prefix, known)
    return ~shown_q(prefix, known) & (ruled if name == 'ruled_out' else ~ruled)


CRITICAL_SEVERITY = 4  # of a scanner finding


def lead_rank_expr(prefix='', known=None):
    """The first key of the default order of every finding list over CVEMatch rows: 2 for what a check proved, 1 for a known exploited CVE nothing has
    decided yet (it needs one fact, or someone on the host), 0 for the rest, and -1 for a match on a range of releases only (``match_policy.range_only_q``):
    whatever its severity it never lists above a match on a version that was read. A critical scanner finding has rank 1 too (``scanner_rank_expr``), so the page
    opens on Proven, and what is critical or known exploited and still needs a decision follows at once, the hottest first."""
    from django.db.models import Case, IntegerField, Value, When
    from cveFeed.match_policy import range_only_q
    return Case(When(shown_q(prefix, known), then=Value(2)), When(range_only_q(prefix), then=Value(-1)), When(Q(**{prefix + 'cve_entry__kev': True}) & ~ruled_q(prefix, known), then=Value(1)),
                default=Value(0), output_field=IntegerField())


def after_versions_expr(prefix=''):
    """1 for a match on a range of releases only, 0 for any other: the first key of a list that orders matches by their confidence."""
    from django.db.models import Case, IntegerField, Value, When

    from cveFeed.match_policy import range_only_q
    return Case(When(range_only_q(prefix), then=Value(1)), default=Value(0), output_field=IntegerField())


def scanner_rank_expr():
    """``lead_rank_expr`` over scanner findings: 1 for an open critical one, else 0."""
    from django.db.models import Case, IntegerField, Value, When
    return Case(When(severity=CRITICAL_SEVERITY, open_status=True, remediation_status='open', then=Value(1)), default=Value(0), output_field=IntegerField())


def row_state(match, row=None):
    """The ``proof`` of a list row: ``brief`` of the light decision. No query and no template lookup per row."""
    return brief(decide(match, row, LIGHT))


def brief(decision):
    """What a list row carries of a decision: the state and the one fact, never the exchange."""
    return {'state': decision['state'], 'label': decision['label'], 'summary': decision['summary'], 'fact': decision['fact'],
            'check': decision['check'], 'at': decision['at']}


# ----------------------------------------------------------------------------- the path of one CVE

def urgency(cve):
    """``kev``, ``exploit`` (critical with a public exploit) or ``other``: how soon the CVE's hosts must be decided (``DECIDE_WITHIN``)."""
    return 'kev' if cve.kev else 'exploit' if cve.exploit_db and (cve.cvss or 0) >= CRITICAL else 'other'


def _when(value):
    text = str(value or '')
    try:
        found = parse_datetime(text)
        if found is None:
            day = parse_date(text[:10])
            found = timezone.datetime(day.year, day.month, day.day) if day else None
    except ValueError:
        return None
    return timezone.make_aware(found, timezone.get_default_timezone()) if found is not None and timezone.is_naive(found) else found


def listed_at(cve):
    """When a KEV list first named the CVE (``intel['kev']``), or None."""
    kev = (cve.intel or {}).get('kev') if isinstance(cve.intel, dict) else None
    entries = list(kev.values()) + [kev] if isinstance(kev, dict) else []
    dates = [_when(e.get('added')) for e in entries if isinstance(e, dict) and e.get('added')]
    return min((d for d in dates if d), default=None)


class Survey(dict):
    """``survey``'s answer. ``cut``: the project holds more readings of the product than one survey looks at, so hosts may be missing from it. ``inside``:
    the ``unplaced`` hosts whose version is in the range and whose match waits for a fresh reading (``cveFeed.kev_freshness``)."""
    cut = False

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.inside = set()


# every product name a port reading holds, one index entry read per name (a loose scan of ``port_product_idx``): the cost follows the number of names
_PORT_PRODUCTS = '''WITH RECURSIVE names AS (
  (SELECT product FROM "startScan_port" WHERE product <> '' ORDER BY product LIMIT 1)
  UNION ALL
  SELECT (SELECT p.product FROM "startScan_port" p WHERE p.product <> '' AND p.product > names.product ORDER BY p.product LIMIT 1)
  FROM names WHERE names.product IS NOT NULL)
SELECT product FROM names WHERE product IS NOT NULL'''


def _named(index):
    """``(technology ids, port products)`` that can be a product of ``index``. Read from the two lists of names the server knows (a technology name is one
    row, a port product one index entry), never from the hosts that carry them."""
    from django.db import connection

    from cveFeed import correlation
    from startScan.models import Technology
    correlation.load_ai_aliases()
    known = {}

    def hit(name):
        token = correlation._norm(name)
        if token not in known:
            known[token] = len(token) >= correlation._MIN_TOKEN and bool(correlation._index_hit(token, index))
        return known[token]
    techs = [pk for pk, stored in Technology.objects.values_list('id', 'name') if stored and hit(correlation.read_technology(stored)[0])]
    with connection.cursor() as cursor:
        cursor.execute(_PORT_PRODUCTS)
        products = [row[0] for row in cursor.fetchall()]
    return techs, [product for product in products if hit(correlation.split_port_product(product)[0])]


def named_by(cves):
    """``{cve pk: (technology ids, port products)}`` of the names this server holds that can be a product of each CVE. One walk of the two lists of names
    for all of them, so a batch of new CVEs costs what one does."""
    from django.db import connection

    from cveFeed import correlation
    from startScan.models import Technology
    correlation.load_ai_aliases()
    cves = [correlation.mend_affected(c) for c in cves]
    index, by_id, hits = correlation.build_product_index(cves), {c.id: c for c in cves}, {}
    out = {c.id: (set(), set()) for c in cves}
    if not index:
        return out

    def hit(name):
        token = correlation._norm(name)
        if token not in hits:
            # with no version every CVE that names the product is a candidate, whatever its ranges
            hits[token] = {cve.id for cve, _product, _in in correlation._match_candidates(name, None, token, index, by_id)} \
                if len(token) >= correlation._MIN_TOKEN and correlation._index_hit(token, index) else ()
        return hits[token]
    for pk, stored in Technology.objects.values_list('id', 'name'):
        for cve_id in hit(correlation.read_technology(stored)[0]) if stored else ():
            out[cve_id][0].add(pk)
    with connection.cursor() as cursor:
        cursor.execute(_PORT_PRODUCTS)
        products = [row[0] for row in cursor.fetchall()]
    for product in products:
        for cve_id in hit(correlation.split_port_product(product)[0]):
            out[cve_id][1].add(product)
    return out


def projects_running(techs, products):
    """The ids of the projects with a host, in any scan, that carries one of these names: the ones ``survey`` is worth asking about."""
    from startScan.models import IpAddress, Port, Subdomain
    found = set()
    if techs:
        found |= set(Subdomain.technologies.through.objects.filter(technology_id__in=techs).order_by().values_list('subdomain__target_domain__project_id', flat=True).distinct())
    if products:
        links = IpAddress.ports.through.objects.filter(port__in=Port.objects.filter(product__in=products, state='open'))
        found |= set(Subdomain.ip_addresses.through.objects.filter(ipaddress_id__in=links.values('ipaddress_id')).order_by()
                     .values_list('subdomain__target_domain__project_id', flat=True).distinct())
    return found - {None}


def survey(cve, project_id, named=None):
    """``{host: (kind, product, version)}`` for the current hosts of a project that run a product ``cve`` names, read from the stored inventory:
    ``outside`` (a version outside the range), ``hidden`` (no version shown), ``unplaced`` (a version the advisory's ranges cannot place, or one in
    range whose match is not made yet), ``elsewhere`` (its own banner names a distribution the flaw does not reach). A copy of the product with
    no version comes before one that was read as fixed; most of these hosts have no match.

    The names are matched first (``_named``), and only the hosts that carry one of them are read, through the technology and product indexes: the cost is
    that of the hosts that run the product, not of the inventory. A fixed number of statements, at most ``MAX_SURVEY_ROWS`` readings of each kind.
    ``named``: the CVE's entry of ``named_by``, when the caller has it."""
    from cveFeed import correlation, host_resolver
    from startScan.models import IpAddress, Port, Subdomain
    index, by_id = correlation.build_product_index([correlation.mend_affected(cve)]), {cve.id: cve}
    out = Survey()
    if not index:
        return out
    techs, products = _named(index) if named is None else named
    rows, seen = host_resolver.current_rows([project_id]), {}
    if techs:
        carry = Subdomain.technologies.through.objects.filter(technology_id__in=techs, subdomain__target_domain__project_id=project_id)
        found = list(rows.filter(id__in=carry.values('subdomain_id'), technologies__in=techs).order_by('id')
                     .values_list('name', 'technologies__name')[:MAX_SURVEY_ROWS + 1])
        out.cut |= len(found) > MAX_SURVEY_ROWS
        for host, stored in found[:MAX_SURVEY_ROWS]:
            name, version = correlation.read_technology(stored)
            seen.setdefault((name, version or '', '', ''), set()).add(host)
    if products:
        links = IpAddress.ports.through.objects.filter(port__in=Port.objects.filter(product__in=products, state='open'))
        carry = Subdomain.ip_addresses.through.objects.filter(ipaddress_id__in=links.values('ipaddress_id'), subdomain__target_domain__project_id=project_id)
        found = list(rows.filter(id__in=carry.values('subdomain_id'), ip_addresses__ports__product__in=products, ip_addresses__ports__state='open').order_by('id')
                     .values_list('name', 'ip_addresses__ports__product', 'ip_addresses__ports__version', 'ip_addresses__ports__cpe', 'ip_addresses__ports__distro')[:MAX_SURVEY_ROWS + 1])
        out.cut |= len(found) > MAX_SURVEY_ROWS
        for host, product, version, cpe, distro in found[:MAX_SURVEY_ROWS]:
            name, version, _rest = correlation.split_port_product(product, version or '')
            seen.setdefault((name, version or '', cpe or '', outside_checks.elsewhere(cve.cve_id, {'distro': distro})), set()).add(host)
    rank = {'elsewhere': 0, 'outside': 0, 'hidden': 1, 'unplaced': 2}  # one copy that is fixed says nothing about another whose version is hidden
    for (name, version, cpe, distro), hosts in seen.items():
        token = correlation._norm(name)
        ver = correlation.parse_version(correlation.stated_version(name, version))
        for _cve, product, in_range in correlation._match_candidates(name, ver, token, index, by_id, cpe=cpe, raw=version or None):
            kind = 'elsewhere' if distro else 'hidden' if ver is None else 'outside' if in_range is False else 'unplaced'
            for host in hosts:
                if host not in out or rank[kind] > rank[out[host][0]]:
                    out[host] = (kind, product, distro or (version if ver is not None else ''))
                if kind == 'unplaced' and in_range:
                    out.inside.add(host)
    return out


def reads_outside(matches):
    """The pks of ``matches`` (closed because correlation does not make them any more) whose own service was read with a version outside the range: the
    address and port the match was made on, or the technology of a host with one address. Not one of a host that also runs a copy of the product with no
    version, or one that is not outside, and not one whose matched service was not read: a fixed copy on another address or port says nothing about it."""
    from cveFeed import correlation, js_libraries
    from cveFeed.models import CVEEntry
    from startScan.models import Subdomain
    # a script library is left out: a page can load another copy of it at run time, which no read of the page sees (``validation.library_outcome``)
    matches = [m for m in matches if _seen_on(m) in ('port', 'tech') and m.subdomain_id and not js_libraries.is_library(m.matched_product)]
    if not matches:
        return set()
    by_id = {c.pk: c for c in CVEEntry.objects.filter(pk__in={m.cve_entry_id for m in matches})}
    index = correlation.build_product_index(by_id.values())
    found, addresses = {}, {}  # found: (host, cve) -> [(source, address, port, outside)]
    for sub in Subdomain.objects.filter(pk__in={m.subdomain_id for m in matches}).prefetch_related('technologies', 'ip_addresses__ports'):
        addresses[sub.pk] = {ip.address for ip in sub.ip_addresses.all() if ip.address}
        reads = [('tech', '', None, *correlation.read_technology(t.name)[:2], '') for t in sub.technologies.all() if t.name]
        reads += [('port', ip.address, p.number, *correlation.split_port_product(p.product, p.version or '')[:2], p.cpe or '')
                  for ip in sub.ip_addresses.all() for p in ip.ports.all() if p.product and p.state == 'open']
        for source, ip, port, name, version, cpe in reads:
            ver = correlation.parse_version(correlation.stated_version(name, version or ''))
            for cve, _product, in_range in correlation._match_candidates(name, ver, correlation._norm(name), index, by_id, cpe=cpe, raw=version or None):
                found.setdefault((sub.pk, cve.pk), []).append((source, ip, port, ver is not None and in_range is False))
    out = set()
    for m in matches:
        rows, source = found.get((m.subdomain_id, m.cve_entry_id)) or [], _seen_on(m)
        here = addresses.get(m.subdomain_id) or set()
        place = (named_ip(m) or (next(iter(here)) if len(here) == 1 else ''), matched_port(m))
        # a technology names no address: on a host with several, nothing says which of them was read
        own = [r for r in rows if r[0] == source and (len(here) < 2 if source == 'tech' else all(place) and (r[1], r[2]) == place)]
        if own and all(r[3] for r in rows):
            out.add(m.pk)
    return out


def _seen_on(match):
    """``port`` or ``tech``: what the match was seen on. A product seen without a version keeps it in its evidence (``correlation._unversioned_rows``)."""
    from cveFeed.correlation import UNVERSIONED_SOURCE
    if match.source != UNVERSIONED_SOURCE:
        return match.source
    evidence = match.evidence if isinstance(match.evidence, dict) else {}
    return '' if evidence.get('name_mapping') == 'ai' else str(evidence.get('seen_source') or '')


def _surveyed(cve, kind, product, version, inside=False):
    """The decision on a host ``survey`` found that has no match. ``inside``: its version is in the range, and was read too long ago to raise a match on."""
    known = outside_checks.entry(cve.cve_id, product)
    if kind == 'elsewhere':
        return _state(RULED_OUT, outside_checks.elsewhere_text(cve.cve_id, version), [])
    if kind == 'hidden' and known and not known['read'] and not outside_checks.can_prove(known):
        return _state(NOT_FROM_OUTSIDE, f"It is not known: the {product} version. {known['no_build']} The flaw cannot be proven from outside either. {known['why']}", [],
                      {'key': 'version', 'text': f'the {product} version'}, _host_check(known))
    if kind == 'outside':
        return _state(RULED_OUT, f'{product} {version} is outside the affected range.', [f'{product} {version}'])
    if kind == 'hidden':
        return _state(NEEDS_FACT, f'It is not known yet: the {product} version.', [], {'key': 'version', 'text': f'the {product} version'},
                      {'by': 'cvengine', 'text': VERSION_READ})
    if inside:
        return _state(NEEDS_FACT, f'{product} {version} was read on an earlier day and is inside the affected range. It is read again before the host is reported.', [],
                      {'key': 'version', 'text': f'whether the host still runs {product} {version}'}, {'by': 'cvengine', 'text': VERSION_READ})
    return _state(NEEDS_FACT, f'{product} {version} was read, and the advisory names no range that places it.', [],
                  {'key': 'affected_versions', 'text': f'which {product} versions are affected'},
                  {'by': 'cvengine', 'text': 'The feed is read again for a range.'})


def _left_behind(old):
    """The decision on a host whose match hangs on the row of an older scan (``late_facts.left_behind``): nothing says that the product is gone, and nothing has read it since."""
    product = f"{old['product']} {old['version']}".strip()
    since = 'The host has another address since, and nothing says what runs there.' if old['moved'] else 'No scan since has read it, and none says that it is gone.'
    return _state(NEEDS_FACT, f"{product} was last read on this host on {old['seen_at'].date().isoformat()}. {since}", [],
                  {'key': 'still_runs', 'text': f"whether the host still runs {product}{', because it has another address since' if old['moved'] else ''}"},
                  {'by': 'cvengine', 'text': 'The next deep scan of the host looks for it again.'})


def _one_machine(names, project_id, spelled):
    """``[(address, name), ...]``: a host the inventory holds by its address and by a name that has this address now is one host, which keeps the name.
    ``names``: the hosts of one path. ``spelled``: how the path writes each name."""
    from cveFeed import host_resolver
    bare = {name for name in names if _is_address(name)}
    if not bare or len(bare) == len(names):
        return []
    links = host_resolver.current_rows([project_id]).filter(ip_addresses__address__in=bare).exclude(name__in=bare).order_by('name').values_list('ip_addresses__address', 'name')
    out = {}
    for address, name in links:
        name = spelled.get(name.lower(), name)
        if address in bare and name in names:
            out.setdefault(address, name)
    return list(out.items())


def _is_address(name):
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


READ_ANSWER = 'Someone reads the answer the finding keeps. It is proof when a host without the flaw could not have sent it.'


def _flaw(cve_id):
    return {'key': 'flaw', 'text': f'whether the flaw answers on this host ({cve_id})'}


def _with_weak(cve, host, have, findings):
    """The decision on ``host`` when the only scanner findings on it are weak ones (``named_findings.weak``): a hit nobody could screen, on a page that may answer
    everything alike, one of a server the name does not point to any more, or a test that only lists the CVE. None of
    them makes a host affected, and none stops a version read or a check. A hit that nobody screened leaves a host open that a reading rules out, until someone looks
    at it, and so does one of an address the host left, until its check ran on the new one: it had spoken against the same reading before. ``have``: as in ``_with_findings``."""
    from cveFeed import named_findings
    from cveFeed.correlation import clean_affected, product_name
    by, said = named_findings.words(findings)
    why = ('The page may answer every request alike, and nobody has screened that.' if any(f['weak'] == 'unscreened' for f in findings) else
           'The host has another address now.' if any(f['weak'] == 'moved' for f in findings) else f'The test of {by} only lists the CVE.')
    said = f'{said} {why}'
    ruled = have is not None and have['state'] == RULED_OUT
    if ruled and have.get('ported'):
        ruled = any(not f['port'] or str(f['port']) != str(have.get('on_port') or '') for f in findings)
    if have is not None and not (ruled and any(f['weak'] in ('unscreened', 'moved') for f in findings)):
        return {**have, 'evidence': [*have['evidence'], said], 'also': ' '.join(filter(None, [have.get('also'), said]))}
    product = next(filter(None, map(product_name, clean_affected(cve.affected))), '') or 'the service that was tested'
    base = have or {'match_id': None, 'product': product, 'version': '', 'in_range': None, 'distro': '', 'tested': '', 'reported': None}
    return {**base, **_state(NEEDS_FACT, ' '.join(filter(None, [(have or {}).get('summary'), said])), [], _flaw(cve.cve_id), {'by': 'owner', 'text': READ_ANSWER}), 'also': said}


def _with_findings(cve, host, have, findings):
    """The decision on ``host`` with what scanners reported of the CVE on it (``named_findings.of``). ``have``: the decision its matches and its inventory gave, or
    None. A finding is proof only when the rules for findings call it that (``findings_shown_among``). A report never closes a host and never opens one that
    a distribution's build leaves as it is: it answers a host nothing else answers, and where a reading says "not affected" it says that the two disagree.
    ``also``: what the scanner said of a host whose answer is another one."""
    from cveFeed import named_findings
    from cveFeed.correlation import clean_affected, product_name
    shown = [f for f in findings if f['shown']]
    if have is not None and (have['distro'] or have.get('ported')) and have['state'] != PROVEN and not shown:
        # what a distribution did to its build of one service says nothing about the service on another port
        elsewhere = [f for f in findings if not f['port'] or str(f['port']) != str(have.get('on_port') or '')]
        if elsewhere:
            have, findings = {**have, 'ported': False, 'distro': '', 'in_range': None, 'reported': None}, elsewhere
    by, said = named_findings.words(shown or findings)
    if have is not None and have['state'] == PROVEN:
        return have
    product = next(filter(None, map(product_name, clean_affected(cve.affected))), '') or 'the service that was tested'
    base = have or {'match_id': None, 'product': product, 'version': '', 'in_range': None, 'distro': '', 'tested': '', 'reported': None}
    ruled = have is not None and have['state'] == RULED_OUT
    apart = f"On {host} the stored answer and the scanner disagree. {have['summary']} {said}" if ruled else ''
    if shown:
        return {**base, **_state(PROVEN, f'A check showed {cve.cve_id} on this host. {said}', [said, *([apart] if ruled else [])]), 'also': apart or said, 'disagrees': ruled}
    told = {'kind': 'seen', 'by': by, 'version': '', 'distro': '', 'words': said}
    if ruled and have.get('ported'):  # the distribution lists its build as fixed: a scanner that knows upstream's versions only reports such a host again and again
        return {**have, 'evidence': [*have['evidence'], said], 'also': f"{said} {have['summary']}"}
    if have is not None and not ruled and (have['distro'] or have['in_range'] is True or have['reported']):
        return {**have, 'evidence': [*have['evidence'], said], 'also': said, 'reported': have['reported'] or (told if have['distro'] else None)}
    lead = f'{apart} So the host is not ruled out.' if ruled else said
    return {**base, **_state(NEEDS_FACT, f'{lead} That is no proof of the flaw itself.', [], _flaw(cve.cve_id), {'by': 'owner', 'text': READ_ANSWER}),
            'reported': told, 'also': apart, 'disagrees': ruled}


def current_matches():
    """The matches a decision counts: on a host of the current inventory that is not archived."""
    from cveFeed.correlation import latest_scan_q
    from cveFeed.counts import archived_host_q
    from cveFeed.models import CVEMatch
    return CVEMatch.objects.filter(latest_scan_q('subdomain__')).filter(~archived_host_q('subdomain__'))


def cve_path(cve, project_id, now=None, named=None, limit=MAX_PATH_HOSTS, findings=None):
    """The whole path of ``cve`` in one project: when it was published, listed and matched, how long its hosts may wait, and one decision per host.
    ``named``: the CVE's entry of ``named_by``. ``limit``: how many hosts the answer lists, None for all of them. ``findings``: the CVE's entry of
    ``named_findings.of``, when the caller has it."""
    from cveFeed import named_findings, validation
    now = now or timezone.now()
    template = validation.resolve_template(cve.cve_id, project_id)
    matches = current_matches().filter(cve_entry=cve, subdomain__target_domain__project_id=project_id)
    # the two costly rules are asked for the rows a check or a reading wrote on, not inside the statement: there they were worked out for every match of the install
    matches = (matches.annotate(proof_facet=facet_expr(known=known(matches)))
               .select_related('subdomain__target_domain', 'triage')
               .prefetch_related('subdomain__technologies', 'subdomain__ip_addresses__ports')  # what the host command reads, not once per match
               .order_by('subdomain__name', '-confidence', '-id'))
    rank = {PROVEN: 3, NEEDS_FACT: 2, NOT_FROM_OUTSIDE: 1, RULED_OUT: 0}
    hosts, first, stamps, by_reading, spelled, by_openvas = {}, None, [], set(), {}, set()  # spelled: one host, however its rows write its name
    unproved = {}  # {host: the checks whose confirmation of a match there proves nothing now}

    def weight(row):  # an answer OpenVAS stored, then a version in the range, come before a fact another copy of the host still misses; one a later read replaced comes last
        if row.get('replaced') or row.get('listed') or row['distro'] or rank[row['state']] not in (1, 2):
            return -1 if row.get('replaced') or row.get('listed') else rank[row['state']]
        return 2.5 if row.get('reported') else 2.4 if row['in_range'] is True else rank[row['state']]
    loaded = list(matches[:MAX_PATH_MATCHES + 1])
    for match in loaded[:MAX_PATH_MATCHES]:
        match.cve_entry = cve  # one object for every match: what is read of the CVE (its detection record) is read once
        row = getattr(match, 'triage', None)
        first = min(filter(None, (first, match.created_at)))
        read = version_read(match, row) or {}
        told = reported(match, read)
        was = match.template_address or named_ip(match) if match.source == 'openvas' and told else ''
        if was and _addresses(match) and was not in _addresses(match):  # OpenVAS tested the server the name pointed to then
            told = {**told, 'kind': 'moved', 'words': f"{told['words']} The host has another address now."}
        listed, told = (told, None) if told and told['kind'] in ('listed', 'moved') else (None, told)
        evidence = match.evidence if isinstance(match.evidence, dict) else {}
        decision = {**decide(match, row, template), 'match_id': match.pk, 'product': product_of(match), 'version': (told or {}).get('version') or match.matched_version or read.get('version') or '',
                    'in_range': match.version_in_range if match.version_in_range is not None else True if read.get('verdict') == INSIDE or version_hit(match, read, told) else None,
                    'distro': '' if match.distro_status in ('patched', 'vulnerable') else str((evidence.get('distro') or {}).get('distro') or '') or (told or {}).get('distro') or (hit_distro(match) if version_hit(match, read, told) else ''),
                    'tested': match.template_result or '', 'tested_at': _iso(match.template_tested_at), 'reported': told, 'ported': match.distro_status == 'patched',
                    'on_port': matched_port(match), 'listed': bool(listed), 'also': (listed or {}).get('words', ''),
                    'build_judged': match.distro_status in ('patched', 'vulnerable'),
                    'replaced': bool(fixed_since(match))}
        if match.ai_verdict == 'not_affected' and (match.ai_reason or '').startswith(NO_MATCH) and match.source != 'openvas' and decision['state'] != PROVEN:
            continue
        if listed and listed['kind'] == 'moved' and decision['state'] != PROVEN:
            decision.update(_state(NEEDS_FACT, listed['words'], [], _flaw(cve.cve_id), {'by': 'owner', 'text': 'The next OpenVAS scan of the host answers it.'}), in_range=None, distro='')
        if decision['replaced'] and decision['state'] != PROVEN:
            decision['in_range'] = None
        else:
            decision['replaced'] = False
        name = spelled.setdefault(match.subdomain.name.lower(), match.subdomain.name)
        if match.source == 'openvas':
            by_openvas.add(name)
        if decision['state'] != PROVEN and flagged(match, row):  # its check confirmed it, and that is no proof now: the finding of the same check is none either
            unproved.setdefault(name, set()).add(match.template_id or '')
        if name not in hosts or weight(decision) > weight(hosts[name]):
            hosts[name] = decision
            by_reading.add(name) if decision['state'] == RULED_OUT and match.remediation_status != 'false_positive' else by_reading.discard(name)
        if row is not None and row.validated_at:
            stamps.append(row.validated_at)
    named = named or named_by([cve])[cve.pk]
    surveyed = survey(cve, project_id, named)
    partial = surveyed.cut or len(loaded) > MAX_PATH_MATCHES  # more than one answer reads: the counts are a floor then, and the answer says so
    for host, (found, product, version) in surveyed.items():
        name = spelled.setdefault(host.lower(), host)
        # a copy of the product with no version, beside the one a reading ruled out, leaves the host undecided
        if name not in hosts or hosts[name].get('replaced') or hosts[name].get('listed') or (found == 'hidden' and name in by_reading):
            inside = host in surveyed.inside
            hosts[name] = {**_surveyed(cve, found, product, version, inside), 'match_id': None, 'product': product, 'version': version,
                           'in_range': None, 'distro': '', 'tested': '', 'reported': None, 'ported': found == 'elsewhere'}
    if findings is None:
        findings = named_findings.of([cve.cve_id], [project_id]).get((project_id, cve.cve_id.upper()), named_findings.Reported())
    named_, past = {}, named_findings.replaced(cve, project_id, findings)  # what scanners reported, under the name the path gives each host
    for host, rows in findings.items():
        rows = [f for f in rows if f['id'] not in past]
        named_.setdefault(spelled.setdefault(host, host), []).extend(rows)
    for address, name in _one_machine(hosts.keys() | named_.keys(), project_id, spelled):  # the answer that weighs most stays, with the findings of both
        row = hosts.pop(address, None)
        if row is not None and (name not in hosts or weight(row) > weight(hosts[name])):
            hosts[name] = row
        if address in named_:
            named_[name] = [*named_.get(name, ()), *named_.pop(address)]
        if address in by_openvas:
            by_openvas.add(name)
    for name, rows in named_.items():
        rows = [{**f, 'shown': f['shown'] and f['template'] not in unproved.get(name, ())} for f in rows]
        weak = [f for f in rows if f['weak'] and not f['shown'] and not (f['weak'] == 'listed' and name in by_openvas)]
        rows = named_findings.speaking(rows, name in by_openvas)
        if rows:
            hosts[name] = _with_findings(cve, name, hosts.get(name), rows)
        if weak and (not rows or hosts[name]['state'] == RULED_OUT):  # a report on the port of a patched build does not hide a hit on another one
            hosts[name] = _with_weak(cve, name, hosts.get(name), weak)
    from cveFeed import late_facts
    for host, old in late_facts.left_behind(cve, project_id, {name.lower() for name in hosts}, named).items():
        hosts[host] = {**_left_behind(old), 'match_id': None, 'product': old['product'], 'version': '', 'in_range': None, 'distro': '', 'tested': '', 'reported': None}
    kind = urgency(cve)
    listed = listed_at(cve) if cve.kev else None
    since = max(filter(None, (cve.created_at, listed)))
    due = since + DECIDE_WITHIN[kind]
    rows = [{'host': name, **{k: v for k, v in decision.items() if k not in ('ported', 'replaced', 'on_port', 'listed')}} for name, decision in sorted(hosts.items(), key=lambda kv: (-rank[kv[1]['state']], kv[0]))]
    counts = {state: sum(r['state'] == state for r in rows) for state in LABELS}
    waiting = [r for r in rows if r['state'] == NEEDS_FACT and (r['check'] or {}).get('by') == 'cvengine']
    return {'cve_id': cve.cve_id, 'urgency': kind, 'published': _iso(cve.published_at), 'arrived': _iso(cve.created_at), 'kev_listed': _iso(listed),
            'matched': _iso(first), 'last_checked': _iso(max(stamps, default=None)), 'decide_by': _iso(due),
            'considered': len(rows), 'proven': counts[PROVEN], 'might_be_affected': counts[NEEDS_FACT] + counts[NOT_FROM_OUTSIDE],
            'ruled_out': counts[RULED_OUT], 'undecided': len(waiting), 'overdue': len(waiting) if now > due else 0,
            'check': check_outcome.of(cve, template), 'waiting_for_setting': check_outcome.waiting([project_id]),
            'hosts': rows[:limit], 'hosts_cut': max(0, len(rows) - limit) if limit is not None else 0, 'partial': partial,
            'findings_not_counted': findings.left_out}


# ----------------------------------------------------------------------------- what starts by itself

def ask_versions(cve):
    """Ask every host that runs a product ``cve`` names and hides its version: one version read per host for this CVE, kept on its decision (``cve_decision.ask_reads``, shared with
    every other CVE that waits for the host), after which the host is matched again; and, with auto-fire on, the CVE's own check when one may run, which needs no version. Returns the number of hosts asked
    for their version. Only for a CVE that is urgent (``urgency``)."""
    from cveFeed import autofire, cve_decision, host_resolver, named_findings, validation
    from cveFeed.models import CVEMatch
    from dashboard.models import AIProviderSettings, Project
    if urgency(cve) == 'other':
        return 0
    testable = AIProviderSettings.objects.filter(auto_fire=True).exists() and bool(validation.resolve_template(cve.cve_id)[0])
    asked_now = 0
    for project_id in Project.objects.order_by('id').values_list('id', flat=True):
        hidden = [host for host, (kind, _p, _v) in survey(cve, project_id).items() if kind == 'hidden']
        if hidden:  # what OpenVAS reported of the host is stored, and so is what another scanner did: nothing is read for it
            known_ = CVEMatch.objects.filter(cve_entry=cve, source='openvas', subdomain__in=host_resolver.current_rows([project_id]).filter(name__in=hidden))
            known_ = {m.subdomain.name for m in known_.select_related('subdomain').prefetch_related('subdomain__ip_addresses__ports') if (reported(m) or {}).get('kind') in ('version', 'seen')}
            named_ = named_findings.hosts_reported(cve, project_id)
            hidden = [host for host in hidden if host not in known_ and host.lower() not in named_]
        if not hidden:
            continue
        rows = host_resolver.current_rows([project_id]).filter(name__in=hidden)
        asked_now += cve_decision.ask_reads(cve_decision.open_for(cve, project_id), hidden)
        if testable:  # a host with a match is tested by its validation; one with none has only this
            matched = set(CVEMatch.objects.filter(cve_entry=cve, subdomain__in=rows).values_list('subdomain__name', flat=True))
            left = sorted(set(hidden) - matched)[:autofire.DEFAULT_MAX_HOSTS]
            if left:
                autofire.dispatch_template_test(cve.pk, left, project_id)
    return asked_now


def queue_matches(cve):
    """Put the undecided current matches of ``cve`` into the validation queue now, first in line, within the project caps. Returns how many."""
    from cveFeed import hot_validation, validation_gate
    if urgency(cve) == 'other':
        return 0
    step = hot_validation.PROOF_KEV if cve.kev else hot_validation.PROOF_EXPLOIT
    queued, ready = 0, {}
    for row in hot_validation._proof_rows(step).filter(match__cve_entry=cve)[:hot_validation.PAGE]:
        lane = hot_validation.tier_for(row)
        if row.project_id not in ready:
            ready[row.project_id] = validation_gate.scanner_ready(row.project_id)
        if lane and ready[row.project_id]:
            queued += hot_validation.enqueue(row, lane, first=True) == 'queued'
    return queued


def chase(cve_ids):
    """What follows when a CVE arrives already urgent, or a stored one joins the KEV or gains an exploit: it is matched to every current host again
    (a KEV listing alone makes a host with no readable version a candidate), its matches go first in the queue, and the hosts that hide the version
    are asked for it. Returns the counts."""
    from cveFeed import tasks
    from cveFeed.correlation import DEAD_STATUS_RE
    from cveFeed.models import CVEEntry
    out = {'cves': 0, 'queued': 0, 'versions_asked': 0}
    cves = [c for c in CVEEntry.objects.filter(pk__in=list(cve_ids)).exclude(local_only=True).order_by('id')
            if urgency(c) != 'other' and not re.search(DEAD_STATUS_RE, c.status or '', re.I)]
    cves.sort(key=lambda c: (urgency(c) != 'kev', c.pk))
    if cves:
        tasks.correlate_cve_rows(cves)
    for cve in cves:
        out['cves'] += 1
        out['queued'] += queue_matches(cve)
        out['versions_asked'] += ask_versions(cve)
    if out['versions_asked']:
        from cveFeed import cve_decision
        cve_decision.send_reads()
    return out


def check_work():
    """The two steps of the proof queue that work on checks and touch no host: refused drafts get another try first (``templatevalidate.repair_drafts``),
    then a CVE with an undecided host and no check gets a draft. Never fails the sweep it runs in."""
    from cveFeed import templatevalidate
    out = {'drafts_repaired': 0, 'checks_asked': 0, 'drafts_stored': 0}
    try:
        out['drafts_stored'] = store_bank_drafts()
        if templatevalidate.enabled():  # a draft nothing would judge is neither repaired nor asked for
            out['drafts_repaired'] = sum(templatevalidate.repair_drafts().values())
            out['checks_asked'] = 0 if out['drafts_repaired'] else fill_check_gaps()
    except Exception:  # noqa: BLE001 - the findings behind it still get their validation
        logger.exception('the check work of the proof queue failed')
    return out


def store_bank_drafts():
    """The read-only checks the release ships (``outside_checks``) become drafts for the CVEs that have a match here no scanner finding answers for. Costs no model
    call, so it does not wait for the setting that lets a draft be validated: the drafts do."""
    from cveFeed import named_findings
    from cveFeed.models import CVEEntry, CVEMatch
    cves = CVEEntry.objects.filter(cve_id__in=list(outside_checks.templates()))
    return outside_checks.ensure_drafts(cves.filter(pk__in=named_findings.unreported(CVEMatch.objects.filter(cve_entry__in=cves))))


def fill_check_gaps(limit=1):
    """An AI draft for the most urgent CVEs that have an undecided host and no check that could decide it. At most
    ``limit`` a call, within the template budget, and only for a CVE a check from outside can decide (``templategen.skip_draft_reason``) and that no scanner finding
    names on each of these hosts already."""
    from cveFeed import ai_jobs, hot_validation, named_findings, templatevalidate, templategen, validation
    from cveFeed.models import CVEEntry, CVEMatch
    from cvengine.resources import ScannerUnavailable
    if not ai_jobs.ai_on() or not templatevalidate.enabled():
        return 0  # a draft nothing would judge is not asked for
    asked_now = 0
    for step in hot_validation.PROOF_STEPS:
        ids = hot_validation._proof_rows(step).order_by().values_list('match__cve_entry_id', flat=True).distinct()
        for cve in CVEEntry.objects.filter(pk__in=list(ids)).select_related('detection').order_by('-published_at')[:200]:
            if asked_now >= limit:
                return asked_now
            if templategen.skip_draft_reason(cve) or validation.resolve_template(cve.cve_id)[0]:
                continue
            if not named_findings.unreported(CVEMatch.objects.filter(pk__in=hot_validation._proof_rows(step).filter(match__cve_entry=cve).order_by().values('match_id'))):
                continue
            try:
                templategen.generate_template(cve)
                asked_now += 1
            except templategen.TemplateBudgetExceeded as exc:
                if 'budget' in str(exc):
                    return asked_now
            except ScannerUnavailable:
                continue  # no Sentinel of a project with this CVE could check a draft now: the next sweep asks again
    return asked_now
