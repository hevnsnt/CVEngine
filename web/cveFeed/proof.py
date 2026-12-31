"""From a CVE to the exact hosts it affects, and from a match to proof.

A CVE match ends in one of four states (``decide``), and the text beside it always says on what:

* ``proven``: a check showed the flaw on this host. The proof record (``record``) keeps what was sent, what came back, why that proves it, when,
  by which check and version, and a command a person can run to repeat it. A version in the affected range is never proof, however well it was read.
* ``ruled_out``: something that was read says the host is not affected: a version outside the range, a distribution's fixed build, a precondition
  that is off, a person's decision. An absence (a page that no longer answers, a check that did not match) rules nothing out.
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

from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime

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
VERSION_READ = 'A version read of the service or its page, on a Sentinel. The host is decided again when it answers.'


# ----------------------------------------------------------------------------- what was shown

def _clip(text, limit):
    from cveFeed.confirm_guide import _redact_request
    from cveFeed.finding_confirm import _block
    return _block(_redact_request(str(text or '')), limit)


def shown(match, row=None):
    """Whether a check showed the flaw itself on this host. Not ``match_policy.has_hard_evidence``: a distribution's tracker, an inventory report and
    another tool's word are strong evidence that the version is affected, and none of them is the flaw answering."""
    return (getattr(match, 'template_result', '') or '') == 'vulnerable' or (getattr(row, 'validation_status', '') or '') == 'hit'


def shown_q(prefix=''):
    """The database form of ``shown`` over CVEMatch rows."""
    from django.db.models import Q
    return Q(**{prefix + 'template_result': 'vulnerable'}) | Q(**{prefix + 'triage__validation_status': 'hit'})


def record(match, row=None):
    """The proof record of a match a check confirmed, or None. ``complete`` is False when the exchange was not kept (a confirmation from before proof
    records, or from a tool that keeps none): it is still said which check confirmed it and when, and never dressed up as more."""
    if not shown(match, row):
        return None
    from cveFeed import finding_confirm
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
    sent, back = _clip(seen.get('request'), REQUEST_CAP), _clip(seen.get('response') or seen.get('reply'), RESPONSE_CAP)
    if kind == 'db_probe':
        why = 'The database answered a request that carried no credentials.'
    else:
        why = (f'The answer holds what the check {check_id} looks for' + (f' ({what})' if what else '')
               + ', which a host without the flaw does not send. The check read the flaw itself, not only a version.')
    when = step.get('ran_at') or (match.template_tested_at.isoformat() if match.template_tested_at else '')
    return {'sent': sent, 'came_back': back, 'matched_at': str(seen.get('matched_at') or step.get('target') or '')[:500], 'why': why, 'at': when,
            'check': {'kind': kind or 'nuclei_template', 'id': check_id, 'version': str(seen.get('check_version') or '')[:80]},
            'repeat': finding_confirm.repeat_command(seen.get('request'), seen.get('matched_at'))
            or (str(step.get('display') or '')[:600] if kind not in ('', 'nuclei_template') else ''),
            'complete': bool(back)}


# ----------------------------------------------------------------------------- the decision

def _state(state, summary, evidence=(), fact=None, check=None, proof=None, at=None):
    return {'state': state, 'label': LABELS[state], 'summary': summary, 'evidence': [e for e in evidence if e], 'fact': fact, 'check': check,
            'proof': proof, 'at': at}


def _last_reading(row):
    """The newest version reading among the row's steps that was placed against the range (``reaffirmed`` or ``version_changed``), or None."""
    read = [s for s in (getattr(row, 'validation_steps', None) or []) if isinstance(s, dict) and s.get('kind') in VERSION_READS
            and s.get('result') in ('reaffirmed', 'version_changed')]
    return max(read, key=lambda s: str(s.get('ran_at') or ''), default=None)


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
    if shown(match, row):
        if light:
            return _state(PROVEN, f'A check showed {cve_id} on this host.')
        proof = record(match, row)
        return _state(PROVEN, f'A check showed {cve_id} on this host.', [proof['why']], proof=proof, at=proof['at'] or None)
    if match.distro_status == 'patched':
        fixed = f' (fixed in {match.distro_fixed_version})' if match.distro_fixed_version else ''
        return _state(RULED_OUT, f'The distribution lists the installed {product} build as fixed{fixed}.',
                      [f'{product} {match.matched_version}'.strip()], at=_iso(match.updated_at))
    if match.ai_verdict == 'not_affected' and (match.ai_reason or '').startswith(CLOSED_AUTOMATICALLY):
        return _state(RULED_OUT, match.ai_reason[len(CLOSED_AUTOMATICALLY):].strip()[:500], [], at=_iso(match.updated_at))
    if match.remediation_status == 'false_positive' and match.remediation_by_id:
        return _state(RULED_OUT, 'A person marked it a false positive.', [match.remediation_note], at=_iso(match.remediation_updated_at))
    reading = _last_reading(row)
    if reading is not None and reading['result'] == 'version_changed':
        return _state(RULED_OUT, 'The version read on the host now is outside the affected range.', [reading.get('summary')], at=reading.get('ran_at'))
    if match.version_in_range is False:
        return _state(RULED_OUT, f'{product} {match.matched_version} is outside the affected range.', [], at=_iso(match.updated_at))

    never = _outside_never(match, light)
    branch = isinstance(match.evidence, dict) and bool(match.evidence.get('branch_unlisted'))
    if match.version_in_range is None and not branch:
        key, text, outside = _missing_version(match)
        fact = {'key': key, 'text': text}
        tried = asked(row)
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


def _flaw_fact(match, row, in_range, template):
    """The version is in range and only the flaw itself is unanswered: which check asks, or why none does."""
    from cveFeed import validation
    cve_id = match.cve_entry.cve_id
    light = template is LIGHT
    fact = {'key': 'flaw', 'text': f'whether the flaw answers on this host ({cve_id})'}
    if light:
        return _state(NEEDS_FACT, in_range, [], fact, {'by': 'cvengine', 'text': 'A check of the flaw itself; the finding names it, or says that none exists yet.'})
    path, why = template if template is not None else validation.resolve_template(cve_id)
    if path:
        name = path.rsplit('/', 1)[-1]
        if match.template_result == 'no_match':
            return _state(NEEDS_FACT, f'{in_range} The check {name} ran and the flaw did not answer. A miss can be a firewall or another path, so it '
                                      'rules nothing out.', [f'last run {_iso(match.template_tested_at) or "earlier"}'],
                          {'key': 'installed_package', 'text': f'the installed {match.matched_product} build on the host'},
                          {'by': 'host', 'text': 'Someone on the host checks the installed build against the advisory.', 'command': _on_host(match, light)})
        return _state(NEEDS_FACT, in_range, [], fact, {'by': 'cvengine', 'text': f'The template check {name}, on a Sentinel.'})
    if why.startswith(validation.HELD_TEMPLATE):
        return _state(NEEDS_FACT, f'{in_range} {why[0].upper() + why[1:]}.', [], fact,
                      {'by': 'owner', 'text': 'A read-only check for this CVE, or the owner\'s decision to run the installed one on the built-in scanner.'})
    return _state(NEEDS_FACT, f'{in_range} No check that shows this flaw exists on this server yet.', [], fact,
                  {'by': 'host', 'text': 'Until a check exists, someone on the host checks the installed build against the advisory.',
                   'command': _on_host(match, light)})


def _iso(value):
    return value.isoformat() if value else None


FACETS = ('proven', 'might_be_affected', 'ruled_out')  # the ``proof`` filter of the finding and match lists


def facet_q(name, prefix=''):
    """The database form of a ``proof`` filter over CVEMatch rows. ``ruled_out`` is what the row itself records; a reading that ruled a host out is
    written there by the validation that made it."""
    from django.db.models import Q
    out = (Q(**{prefix + 'distro_status': 'patched'}) | Q(**{prefix + 'version_in_range': False})
           | Q(**{prefix + 'ai_verdict': 'not_affected', prefix + 'ai_reason__startswith': CLOSED_AUTOMATICALLY})
           | Q(**{prefix + 'remediation_status': 'false_positive', prefix + 'remediation_by__isnull': False}))
    if name == 'proven':
        return shown_q(prefix)
    return ~shown_q(prefix) & (out if name == 'ruled_out' else ~out)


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


def survey(cve, project_id):
    """``{host: (kind, product, version)}`` for the current hosts of a project that run a product ``cve`` names, read from the stored inventory:
    ``outside`` (a version outside the range), ``hidden`` (no version shown), ``unplaced`` (a version the advisory's ranges cannot place, or one in
    range whose match is not made yet). A version that was read decides for its host, as correlation reads it; most of these hosts have no match."""
    from cveFeed import correlation, host_resolver
    from startScan.models import IpAddress, Subdomain
    index, by_id = correlation.build_product_index([cve]), {cve.id: cve}
    names = dict(host_resolver.current_rows([project_id]).values_list('id', 'name'))
    if not index or not names:
        return {}
    correlation.load_ai_aliases()
    seen, links = {}, {}
    tech = Subdomain.technologies.through.objects.filter(subdomain_id__in=list(names)).values_list('subdomain_id', 'technology__name')
    for sub_id, stored in tech.iterator():
        name, version = correlation.read_technology(stored)
        seen.setdefault((name, version or '', ''), set()).add(sub_id)
    for sub_id, ip_id in Subdomain.ip_addresses.through.objects.filter(subdomain_id__in=list(names)).values_list('subdomain_id', 'ipaddress_id'):
        links.setdefault(ip_id, set()).add(sub_id)
    ports = IpAddress.objects.filter(id__in=list(links), ports__state='open').values_list('id', 'ports__product', 'ports__version', 'ports__cpe')
    for ip_id, product, version, cpe in ports:
        if product:
            name, version, _rest = correlation.split_port_product(product, version or '')
            seen.setdefault((name, version or '', cpe or ''), set()).update(links[ip_id])
    rank = {'hidden': 0, 'outside': 1, 'unplaced': 2}
    out = {}
    for (name, version, cpe), subs in seen.items():
        token = correlation._norm(name)
        if len(token) < correlation._MIN_TOKEN or not correlation._index_hit(token, index):
            continue
        ver = correlation.parse_version(correlation.stated_version(name, version))
        for _cve, product, in_range in correlation._match_candidates(name, ver, token, index, by_id, cpe=cpe, raw=version or None):
            kind = 'hidden' if ver is None else 'outside' if in_range is False else 'unplaced'
            for host in {names[sub_id] for sub_id in subs}:
                if host not in out or rank[kind] > rank[out[host][0]]:
                    out[host] = (kind, product, version if ver is not None else '')
    return out


def _surveyed(kind, product, version):
    """The decision on a host ``survey`` found that has no match."""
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
    matches = (CVEMatch.objects.filter(cve_entry=cve, subdomain__target_domain__project_id=project_id).filter(latest_scan_q('subdomain__'))
               .select_related('cve_entry', 'subdomain__target_domain', 'triage').order_by('subdomain__name', '-confidence', '-id'))
    rank = {PROVEN: 3, NEEDS_FACT: 2, NOT_FROM_OUTSIDE: 1, RULED_OUT: 0}
    hosts, first, stamps = {}, None, []
    for match in matches[:MAX_PATH_HOSTS * 4]:
        row = getattr(match, 'triage', None)
        first = min(filter(None, (first, match.created_at)))
        decision = {**decide(match, row, template), 'match_id': match.pk, 'product': match.matched_product, 'version': match.matched_version}
        name = match.subdomain.name
        if name not in hosts or rank[decision['state']] > rank[hosts[name]['state']]:
            hosts[name] = decision
        if row is not None and row.validated_at:
            stamps.append(row.validated_at)
    for name, (found, product, version) in survey(cve, project_id).items():
        hosts.setdefault(name, {**_surveyed(found, product, version), 'match_id': None, 'product': product, 'version': version})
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
            'hosts': rows[:MAX_PATH_HOSTS], 'hosts_cut': max(0, len(rows) - MAX_PATH_HOSTS)}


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
    out = {'drafts_repaired': 0, 'checks_asked': 0}
    try:
        if templatevalidate.enabled():  # a draft nothing would judge is neither repaired nor asked for
            out['drafts_repaired'] = sum(templatevalidate.repair_drafts().values())
            out['checks_asked'] = 0 if out['drafts_repaired'] else fill_check_gaps()
    except Exception:  # noqa: BLE001 - the findings behind it still get their validation
        logger.exception('the check work of the proof queue failed')
    return out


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
