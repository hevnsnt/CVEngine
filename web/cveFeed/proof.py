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


def _present(alias):
    """Whether the address in ``alias`` is one the match's host has now: stored on its inventory row, and in the newest answer a Sentinel gave for its name
    when there is one (the database form of ``validation_gate.current_ips``). An address that is not known is not present."""
    from django.db.models import DateTimeField, Exists, ExpressionWrapper, F, Max, OuterRef, Subquery
    from django.db.models.functions import Lower

    from agentapi.models import DnsReading
    from startScan.models import Subdomain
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
    flaw (``template_proof``), when an AI-written check made it that is not known to show the flaw (``GeneratedTemplate.shows_flaw``), when it is an OpenVAS
    result that compares a version, when the answer was not kept, or when the host left the address it was made on."""
    from django.db.models import Exists, OuterRef

    from cveFeed import template_proof
    from cveFeed.models import GeneratedTemplate
    from startScan.models import Vulnerability
    if known is not None:
        return _among(prefix, known.shown)
    filed = Exists(Vulnerability._base_manager.filter(source='nuclei-cve', template_id=OuterRef('template_id'), subdomain__name=OuterRef('subdomain__name'),
                                                      target_domain_id=OuterRef('subdomain__target_domain_id'), cve_ids__name__iexact=OuterRef('cve_entry__cve_id'))
                   .exclude(response__isnull=True).exclude(response=''))

    def written(alias):  # the text of an AI-written check by that id is not known to show the flaw
        return Exists(GeneratedTemplate.objects.filter(template_id=OuterRef(alias)).exclude(shows_flaw=True))
    unfit, proving = _any_text(template_proof.never_proof_ids()), _any_text(template_proof.proof_ids())

    def judged(alias, kept):  # an installed template that is not on the list counts only when its text was judged as it ran, which keeps the address too
        return ~Q(**{alias + '__startswith': 'CVE-'}) | Q(**{alias + '__in_array': proving}) | ~Q(**{kept: ''})
    tested = ~Q(template_id__startswith='openvas:') | Q(qod_type__in=PROVING_QOD) | Q(qod_type='', evidence__qod__gte=PROVING_QOD_LEAST)
    by_check = Q(template_result='vulnerable') & ~Q(template_id__in_array=unfit) & judged('template_id', 'template_address') & ~written('template_id') & tested & _present('made_on') \
        & (~Q(result='') | ~Q(once_answer='') | Q(filed))
    by_validation = Q(triage__validation_status='hit') & ~Q(hit_by__in_array=unfit) & judged('hit_by', 'kept_by') & ~written('hit_by') & _present('hit_on') \
        & (Q(kept_answer='true') | ~Q(once_answer=''))
    return flagged_q(prefix) & Q(Exists(_one(prefix).filter(by_check | by_validation)))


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
    reason = template_proof.reason_of(check_id)
    if kind == 'db_probe':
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


def matched_reading(match, row):
    """The version reading among the row's steps that rules the match out, or None. Only the newest reading of the port the match was made on counts, and only
    when it is not older than the match. A fixed build on another port, or in front of the service, says nothing about it; and while the newest reading of any
    port of the host is still in the range, the host has an affected copy and nothing is ruled out."""
    port, since = matched_port(match), match.created_at
    if port is None or since is None:
        return None
    newest = {}
    for step in getattr(row, 'validation_steps', None) or []:
        if not isinstance(step, dict) or step.get('kind') not in VERSION_READS or step.get('result') not in ('reaffirmed', 'version_changed'):
            continue
        at, of = _when(step.get('ran_at')), _port_in(step.get('target'))
        if at is None or of is None or at < since:
            if step.get('result') == 'reaffirmed':
                return None  # an affected copy was read and it is not known where or when: in doubt, nothing is ruled out
            continue
        if of not in newest or at > newest[of][0]:
            newest[of] = (at, step)
    if any(step['result'] == 'reaffirmed' for _at, step in newest.values()):
        return None
    return newest[port][1] if port in newest else None


def note_reading(row):
    """Keep on the row (``validation_evidence['ruled_out']``, not saved here) the reading that rules its match out, or take away the one it held.
    ``ruled_q`` reads it: every list, count and badge follows what the validation read."""
    if not row.match_id:
        return
    step = matched_reading(row.match, row)
    kept = {k: v for k, v in (row.validation_evidence or {}).items() if k != 'ruled_out'}
    if step is not None:
        kept['ruled_out'] = {'at': step['ran_at'], 'summary': str(step.get('summary') or '')[:300], 'target': str(step.get('target') or '')[:300],
                             'matched': row.match.matched_version, 'ip': _read_ip(step, row.match)}
    row.validation_evidence = kept


def _read_ip(step, match):
    """The address a reading was made on: the one kept with it, the one its target names, else the host's only address. '' when it is not known."""
    import ipaddress
    if 'ip' in step or step.get('shared'):
        return str(step.get('ip') or '')
    target = str(step.get('target') or '')
    try:
        return str(ipaddress.ip_address(target.rpartition(':')[0].strip('[]')))
    except ValueError:
        stored = {ip.address for ip in match.subdomain.ip_addresses.all() if ip.address} if match.subdomain_id else set()
        return stored.pop() if len(stored) == 1 else ''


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


def _missing_version(match):
    """``(key, text, from_outside)``: the version-shaped fact a match with no range result lacks, by why it has none."""
    evidence = match.evidence if isinstance(match.evidence, dict) else {}
    product = match.matched_product or 'the product'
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
    cve_id, product = match.cve_entry.cve_id, match.matched_product or 'the product'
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
    return _undecided(match, row, template, light, product, cve_id, match_explain)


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
    if light:  # a list row: no query of its own, the finding's page says which of the reasons it is
        return {**found, 'summary': f"A check matched, and its answer does not show the flaw on the host as it is now. {found['summary']}"}
    known = _written_check(name)
    if name.startswith('openvas:') and str((match.evidence or {}).get('qod_type') or '').lower() not in PROVING_QOD:
        said = 'OpenVAS read the installed version or saw the product. It did not see the flaw itself.'
    elif name in _unfit() or known is False:
        said = f'The check {name} matched, and a patched host can give the same answer.'
    else:
        here = {ip.address for ip in match.subdomain.ip_addresses.all()} if match.subdomain_id and address else set()
        if address in here:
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


def _unfit():
    from cveFeed import template_proof
    return template_proof.never_proof_ids()


def _undecided(match, row, template, light, product, cve_id, match_explain):
    """``_missing_fact``, and whether the installed check of this CVE is held until the owner allows it (``cveFeed.held_templates``), with the reason. Held is
    not an answer: the finding stays undecided."""
    from cveFeed import held_templates, validation
    out = _missing_fact(match, row, template, light, product, cve_id, match_explain)
    held = '' if light else held_templates.for_cve(cve_id)  # a list row looks up no template
    if held and not (validation.resolve_template(cve_id) if template is None else template)[0]:
        out['summary'] = f"{out['summary']} The installed check is held: {held}."
    return out


def _missing_fact(match, row, template, light, product, cve_id, match_explain):
    """The one fact that is missing, with the check that would get it."""
    never = _outside_never(match, light)
    if never and not light and _can_show(match, template):
        never = ''  # what the CVE's record says of checks from outside is an estimate, and here is one
    known = outside_checks.for_match(match)  # what an answer from outside can say about this CVE (cveFeed.outside_checks)
    branch = isinstance(match.evidence, dict) and bool(match.evidence.get('branch_unlisted'))
    if match.version_in_range is None and not branch:
        key, text, outside = _missing_version(match)
        fact = {'key': key, 'text': text}
        tried = asked(row)
        if known and not never and key in ('version', 'windows_build'):
            return _known_fact(match, row, known, fact, tried, template)
        if outside and not never and not (tried and key != 'affected_versions'):
            check = {'by': 'cvengine', 'text': 'The feed is read again for a range, and a check of the flaw needs none.' if key == 'affected_versions'
                     else VERSION_READ}
            return _state(NEEDS_FACT, f'It is not known yet: {text}.', [], fact, check)
        command = _on_host(match, light)
        said = never or (f'{len(tried)} version read(s) answered and none states it: the host hides it.' if tried else
                         'It cannot be read from outside.')
        return _state(NOT_FROM_OUTSIDE, f'It is not known: {text}. {said}', [s.get('summary') for s in tried[-2:]], fact,
                      {'by': 'host', 'text': 'Someone on the host reads it, or the host reports it itself (the inventory script).', 'command': command})

    in_range = f'{product} {match.matched_version} is inside the affected range. That is not proof.'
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
    why = known['no_build'] or (f'{len(tried)} version read(s) answered and none states it: the host hides it.' if tried else 'It cannot be read from outside.')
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
    path, why = template if template is not None else validation.resolve_template(cve_id)
    if hopeless and (not path or templategen.installed_version_only(path)):
        return _unprovable(match, known, in_range)
    weak = templategen.installed_shows_no_flaw(path) if path else ''
    if weak:  # its hit would say no more than the version does
        return _state(NOT_FROM_OUTSIDE, f"{in_range} The installed check {path.rsplit('/', 1)[-1]} cannot prove the flaw. {weak}", [],
                      {'key': 'installed_package', 'text': f'the installed {match.matched_product} build on the host'},
                      {'by': 'host', 'text': 'Someone on the host checks the installed build against the advisory.', 'command': _on_host(match, light)})
    if path:
        name = path.rsplit('/', 1)[-1]
        if match.template_result == 'no_match':
            return _state(NEEDS_FACT, f'{in_range} The check {name} ran and the flaw did not answer. A miss can be a firewall or another path, so it '
                                      'rules nothing out.', [f'last run {_iso(match.template_tested_at) or "earlier"}'],
                          {'key': 'installed_package', 'text': f'the installed {match.matched_product} build on the host'},
                          {'by': 'host', 'text': 'Someone on the host checks the installed build against the advisory.', 'command': _on_host(match, light)})
        return _state(NEEDS_FACT, in_range, [], fact, {'by': 'cvengine', 'text': f'The template check {name}, on a Sentinel.'})
    outcome = check_outcome.of(match.cve_entry, (path, why))
    held = why.startswith(validation.HELD_TEMPLATE)
    if outcome['code'] in (check_outcome.WAITS, check_outcome.WRITING) and (known or not held):
        return _state(NEEDS_FACT, f"{in_range} {outcome['text']}", [], fact,
                      {'by': 'setting' if outcome['code'] == check_outcome.WAITS else 'cvengine', 'text': 'Until it has run, someone on the host checks the installed '
                       'build against the advisory.', 'command': known['on_host']['command'] if known else _on_host(match, light)})
    if held:
        return _state(NEEDS_FACT, f'{in_range} {why[0].upper() + why[1:]}.', [], fact,
                      {'by': 'owner', 'text': 'A read-only check for this CVE, or the owner\'s decision to run the installed one on the built-in scanner.'})
    return _state(NOT_FROM_OUTSIDE, f"{in_range} {outcome['text']}", [], {'key': 'installed_package', 'text': f'the installed {match.matched_product} build on the host'},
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
    """``survey``'s answer. ``cut``: the project holds more readings of the product than one survey looks at, so hosts may be missing from it."""
    cut = False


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


def survey(cve, project_id):
    """``{host: (kind, product, version)}`` for the current hosts of a project that run a product ``cve`` names, read from the stored inventory:
    ``outside`` (a version outside the range), ``hidden`` (no version shown), ``unplaced`` (a version the advisory's ranges cannot place, or one in
    range whose match is not made yet), ``elsewhere`` (its own banner names a distribution the flaw does not reach). A copy of the product with
    no version comes before one that was read as fixed; most of these hosts have no match.

    The names are matched first (``_named``), and only the hosts that carry one of them are read, through the technology and product indexes: the cost is
    that of the hosts that run the product, not of the inventory. A fixed number of statements, at most ``MAX_SURVEY_ROWS`` readings of each kind."""
    from cveFeed import correlation, host_resolver
    from startScan.models import IpAddress, Port, Subdomain
    index, by_id = correlation.build_product_index([cve]), {cve.id: cve}
    out = Survey()
    if not index:
        return out
    techs, products = _named(index)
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
    return out


def reads_outside(matches):
    """The pks of ``matches`` (closed because correlation does not make them any more) whose own service was read with a version outside the range: the
    port the match was made on, or the technology. Not one of a host that also runs a copy of the product with no version, or one that is not outside."""
    from cveFeed import correlation, js_libraries
    from cveFeed.models import CVEEntry
    from startScan.models import Subdomain
    # a script library is left out: a page can load another copy of it at run time, which no read of the page sees (``validation.library_outcome``)
    matches = [m for m in matches if m.source in ('port', 'tech') and m.subdomain_id and not js_libraries.is_library(m.matched_product)]
    if not matches:
        return set()
    by_id = {c.pk: c for c in CVEEntry.objects.filter(pk__in={m.cve_entry_id for m in matches})}
    index = correlation.build_product_index(by_id.values())
    found = {}  # (host, cve) -> [(source, port, outside)]
    for sub in Subdomain.objects.filter(pk__in={m.subdomain_id for m in matches}).prefetch_related('technologies', 'ip_addresses__ports'):
        reads = [('tech', None, *correlation.read_technology(t.name)[:2], '') for t in sub.technologies.all() if t.name]
        reads += [('port', p.number, *correlation.split_port_product(p.product, p.version or '')[:2], p.cpe or '')
                  for ip in sub.ip_addresses.all() for p in ip.ports.all() if p.product and p.state == 'open']
        for source, port, name, version, cpe in reads:
            ver = correlation.parse_version(correlation.stated_version(name, version or ''))
            for cve, _product, in_range in correlation._match_candidates(name, ver, correlation._norm(name), index, by_id, cpe=cpe, raw=version or None):
                found.setdefault((sub.pk, cve.pk), []).append((source, port, ver is not None and in_range is False))
    out = set()
    for m in matches:
        rows = found.get((m.subdomain_id, m.cve_entry_id)) or []
        port = matched_port(m)
        own = [r for r in rows if r[0] == m.source and (m.source == 'tech' or r[1] == port)]
        if own and all(r[2] for r in rows):
            out.add(m.pk)
    return out


def _surveyed(cve, kind, product, version):
    """The decision on a host ``survey`` found that has no match."""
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
    return _state(NEEDS_FACT, f'{product} {version} was read, and the advisory names no range that places it.', [],
                  {'key': 'affected_versions', 'text': f'which {product} versions are affected'},
                  {'by': 'cvengine', 'text': 'The feed is read again for a range.'})


def cve_path(cve, project_id, now=None):
    """The whole path of ``cve`` in one project: when it was published, listed and matched, how long its hosts may wait, and one decision per host."""
    from cveFeed import validation
    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import CVEMatch
    now = now or timezone.now()
    template = validation.resolve_template(cve.cve_id)
    matches = (CVEMatch.objects.filter(cve_entry=cve, subdomain__target_domain__project_id=project_id).filter(latest_scan_q('subdomain__')).annotate(proof_facet=facet_expr())
               .select_related('subdomain__target_domain', 'triage')
               .prefetch_related('subdomain__technologies', 'subdomain__ip_addresses__ports')  # what the host command reads, not once per match
               .order_by('subdomain__name', '-confidence', '-id'))
    rank = {PROVEN: 3, NEEDS_FACT: 2, NOT_FROM_OUTSIDE: 1, RULED_OUT: 0}
    hosts, first, stamps, by_reading = {}, None, [], set()
    loaded = list(matches[:MAX_PATH_MATCHES + 1])
    for match in loaded[:MAX_PATH_MATCHES]:
        match.cve_entry = cve  # one object for every match: what is read of the CVE (its detection record) is read once
        row = getattr(match, 'triage', None)
        first = min(filter(None, (first, match.created_at)))
        decision = {**decide(match, row, template), 'match_id': match.pk, 'product': match.matched_product, 'version': match.matched_version}
        name = match.subdomain.name
        if name not in hosts or rank[decision['state']] > rank[hosts[name]['state']]:
            hosts[name] = decision
            by_reading.add(name) if decision['state'] == RULED_OUT and match.remediation_status != 'false_positive' else by_reading.discard(name)
        if row is not None and row.validated_at:
            stamps.append(row.validated_at)
    surveyed = survey(cve, project_id)
    partial = surveyed.cut or len(loaded) > MAX_PATH_MATCHES  # more than one answer reads: the counts are a floor then, and the answer says so
    for name, (found, product, version) in surveyed.items():
        # a copy of the product with no version, beside the one a reading ruled out, leaves the host undecided
        if name not in hosts or (found == 'hidden' and name in by_reading):
            hosts[name] = {**_surveyed(cve, found, product, version), 'match_id': None, 'product': product, 'version': version}
    kind = urgency(cve)
    listed = listed_at(cve) if cve.kev else None
    since = max(filter(None, (cve.created_at, listed)))
    due = since + DECIDE_WITHIN[kind]
    rows = [{'host': name, **decision} for name, decision in sorted(hosts.items(), key=lambda kv: (-rank[kv[1]['state']], kv[0]))]
    counts = {state: sum(r['state'] == state for r in rows) for state in LABELS}
    waiting = [r for r in rows if r['state'] == NEEDS_FACT and (r['check'] or {}).get('by') == 'cvengine']
    return {'cve_id': cve.cve_id, 'urgency': kind, 'published': _iso(cve.published_at), 'arrived': _iso(cve.created_at), 'kev_listed': _iso(listed),
            'matched': _iso(first), 'last_checked': _iso(max(stamps, default=None)), 'decide_by': _iso(due),
            'considered': len(rows), 'proven': counts[PROVEN], 'might_be_affected': counts[NEEDS_FACT] + counts[NOT_FROM_OUTSIDE],
            'ruled_out': counts[RULED_OUT], 'undecided': len(waiting), 'overdue': len(waiting) if now > due else 0,
            'check': check_outcome.of(cve, template), 'waiting_for_setting': check_outcome.waiting([project_id]),
            'hosts': rows[:MAX_PATH_HOSTS], 'hosts_cut': max(0, len(rows) - MAX_PATH_HOSTS), 'partial': partial}


# ----------------------------------------------------------------------------- what starts by itself

def ask_versions(cve):
    """Ask every host that runs a product ``cve`` names and hides its version: one version read per host and day (``kev_freshness``), after which the
    host is matched again; and, with auto-fire on, the CVE's own check when one may run, which needs no version. Returns the number of hosts asked
    for their version. Only for a CVE that is urgent (``urgency``)."""
    from cveFeed import autofire, host_resolver, kev_freshness, validation
    from cveFeed.models import CVEMatch
    from dashboard.models import AIProviderSettings, Project
    if urgency(cve) == 'other':
        return 0
    testable = AIProviderSettings.objects.filter(auto_fire=True).exists() and bool(validation.resolve_template(cve.cve_id)[0])
    asked_now = 0
    for project_id in Project.objects.order_by('id').values_list('id', flat=True):
        hidden = [host for host, (kind, _p, _v) in survey(cve, project_id).items() if kind == 'hidden']
        if not hidden:
            continue
        rows = host_resolver.current_rows([project_id]).filter(name__in=hidden)
        asked_now += kev_freshness.request_reread(list(rows.values_list('id', flat=True)))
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
    """The read-only checks the release ships (``outside_checks``) become drafts for the CVEs that have a match here. Costs no model call, so it does not
    wait for the setting that lets a draft be validated: the drafts do."""
    from cveFeed.models import CVEEntry, CVEMatch
    cves = CVEEntry.objects.filter(cve_id__in=list(outside_checks.templates()))
    return outside_checks.ensure_drafts(cves.filter(pk__in=CVEMatch.objects.filter(cve_entry__in=cves).values('cve_entry_id')))


def fill_check_gaps(limit=1):
    """An AI draft for the most urgent CVEs that have an undecided host and no check that could decide it. At most
    ``limit`` a call, within the template budget, and only for a CVE a check from outside can decide (``templategen.skip_draft_reason``)."""
    from cveFeed import ai_jobs, hot_validation, templatevalidate, templategen, validation
    from cveFeed.models import CVEEntry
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
            try:
                templategen.generate_template(cve)
                asked_now += 1
            except templategen.TemplateBudgetExceeded as exc:
                if 'budget' in str(exc):
                    return asked_now
            except ScannerUnavailable:
                continue  # no Sentinel of a project with this CVE could check a draft now: the next sweep asks again
    return asked_now
