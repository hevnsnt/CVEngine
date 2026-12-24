"""Platform preconditions: the operating system a CVE List record says its flaw needs, read against the host's operating system.

An advisory can say that its flaw exists only on one operating system (``platforms: ["Windows"]``, or an operating system CPE such as
``cpe:2.3:o:microsoft:windows_10:...``) or only in one sub-component (``modules``). ``cveFeed.intel.convert_affected`` keeps those three fields
(``platforms``, ``modules``, ``cpes``) on each affected entry. Read against the host, they are deterministic preconditions, in the same way
as a service feature (``cveFeed.service_features``):

- ``exposed``: the host's operating system is the one the advisory names.
- ``ruled_out``: the advisory names one operating system family, and the host is confidently known to run another one.
- ``unknown``: anything else. A host whose operating system is not known, or known with low confidence, is unknown. A host that a CDN, WAF or
  shared edge fronts (``host_context.edge_for``) is unknown too: its guess describes the edge, not the origin. An advisory that names
  only modules is unknown too: a module cannot be read from outside the host.

Only ``ruled_out`` closes a match, and only through the path every deterministic rule-out uses (``correlation.invalid_identity_reason``
and ``close_invalid_correlation``). Closing is conservative by construction:

- An advisory that names more than one operating system family restricts nothing, and so does one that names an operating system this
  module does not recognise, or a CPE whose vendor and product are not known. Only one family can rule a host out.
- An architecture on its own (``x86_64``, ``all``) restricts nothing.
- Every affected entry of the CVE must be ruled out for the closure to hold. An entry with no platform fields applies on every system.
- Android folds into the Linux family (a Linux kernel), and macOS, iOS, iPadOS, tvOS and watchOS are not folded: an iOS host is unknown, since
  a guess cannot always tell it from macOS, and the scanner reads both as Darwin.
- The host's guess must come from a reading that can be believed (``os_detection.guess_believed``), at an accuracy of ``CONFIDENT`` or
  more, on every address the host has, and all of them must name the same family.

The closure is reversible. ``reopen`` clears it when the host's operating system is no longer ruled out (a new reading, a changed guess or
a guess that is no longer believed), and the periodic sweep (``tasks.reconcile_invalid_correlations``) calls it. A platform closure
never changes the confidence of a match, so a closed or reopened match keeps its own evidence.
"""
import logging
import re

logger = logging.getLogger(__name__)
CONFIDENT = 90  # the lowest OS guess accuracy (percent) that rules a host out: a guess at 96 does, a guess at 70 does not
CLOSED = 'Closed automatically: platform not affected'  # the lead of a platform closure (correlation.PLATFORM_CLOSED)
AUTOMATIC_MODEL = 'deterministic-correlation'  # what correlation.close_invalid_correlation writes
STATES = ('exposed', 'ruled_out', 'unknown')

# The operating system families and the words that name them. A string is read as the family whose words it contains; a string that
# contains words of two families (Windows Subsystem for Linux) names no single family and is unknown.
FAMILIES = (
    ('windows', re.compile(r'\bwindows\b|\bwin(?:32|64)\b')),
    ('macos', re.compile(r'\bmac\s?os\b|\bos\s?x\b|\bdarwin\b')),
    ('linux', re.compile(r'\blinux\b|\bubuntu\b|\bdebian\b|\brhel\b|\bred hat enterprise\b|\bcentos\b|\bfedora\b|\bopen\s?suse\b|\bsuse\b|'
                         r'\balpine\b|\bamazon linux\b|\brocky\b|\balma\s?linux\b|\boracle linux\b|\bandroid\b|\bchrome\s?os\b')),
    ('freebsd', re.compile(r'\bfreebsd\b')),
    ('openbsd', re.compile(r'\bopenbsd\b')),
    ('netbsd', re.compile(r'\bnetbsd\b')),
    ('solaris', re.compile(r'\bsolaris\b|\billumos\b|\bsunos\b')),
    ('aix', re.compile(r'\baix\b')),
    ('hpux', re.compile(r'\bhp-?ux\b')),
)
LABELS = {'windows': 'Windows', 'macos': 'macOS', 'linux': 'Linux', 'freebsd': 'FreeBSD', 'openbsd': 'OpenBSD', 'netbsd': 'NetBSD',
          'solaris': 'Solaris', 'aix': 'AIX', 'hpux': 'HP-UX'}
# architectures and placeholders: a platform that names only one of these restricts nothing
_ARCHITECTURE = re.compile(r'^(?:x86|x86[_-]?64|x64|amd64|i[3-6]86|arm|arm ?64|aarch64|ppc64le?|powerpc|s390x?|risc-?v|sparc|mips|'
                           r'32-?bit|64-?bit|all|any|multiple|other|n/?a|\*|-)$')
_NOT_SET = ('', '*', '-')  # a CPE component that names nothing


def fold(text):
    """The operating system family the words of ``text`` name (``'windows'``, ``'linux'``), or None when they name none or more than one."""
    low = re.sub(r'\s+', ' ', str(text or '').strip().lower())
    if not low:
        return None
    found = [family for family, pattern in FAMILIES if pattern.search(low)]
    return found[0] if len(found) == 1 else None


def is_architecture(text):
    return bool(_ARCHITECTURE.match(re.sub(r'\s+', ' ', str(text or '').strip().lower())))


def _cpe_parts(cpe):
    """``(part, vendor, product, target_sw)`` of a CPE 2.3 or 2.2 string, or None when it is not one."""
    text = str(cpe or '').strip().lower()
    if text.startswith('cpe:2.3:'):
        parts = text.split(':')[2:]
        if len(parts) < 5:
            return None
        target_sw = parts[8] if len(parts) > 8 else ''  # cpe:2.3 part, vendor, product, version, update, edition, language, sw_edition, target_sw
        return parts[0], parts[1], parts[2], target_sw
    if text.startswith('cpe:/'):
        parts = text[5:].split(':')
        if len(parts) < 3:
            return None
        return parts[0], parts[1], parts[2], ''
    return None


def statement(entry):
    """What one affected entry says about the operating system: ``{'families', 'modules', 'platforms', 'restricted'}``.

    ``families`` is the one family the entry names (a set of one), or the empty set when it names none, more than one, or an operating
    system this module does not know. ``restricted`` is True only for a statement that names exactly one family. ``None`` when the entry
    has no platform, CPE or module field at all."""
    if not isinstance(entry, dict):
        return None
    platforms = [p for p in entry.get('platforms') or [] if isinstance(p, str) and p.strip()]
    cpes = [c for c in entry.get('cpes') or [] if isinstance(c, str) and c.strip()]
    modules = [m for m in entry.get('modules') or [] if isinstance(m, str) and m.strip()]
    if not platforms and not cpes and not modules:
        return None
    names, unknown = set(), False
    for platform in platforms:
        if is_architecture(platform):
            continue
        family = fold(platform)
        if family is None:
            unknown = True  # an operating system this module does not read: the entry restricts nothing
        else:
            names.add(family)
    for cpe in cpes:
        parsed = _cpe_parts(cpe)
        if parsed is None:
            continue
        part, vendor, product, target_sw = parsed
        if part == 'o':  # an operating system CPE names the system itself
            family = fold(f'{vendor} {product}'.replace('_', ' '))
            if family is None:
                unknown = True
            else:
                names.add(family)
        elif part == 'a' and target_sw not in _NOT_SET:  # an application built for one operating system (target_sw)
            family = fold(target_sw.replace('_', ' '))
            if family is not None:
                names.add(family)
    families = set() if unknown or len(names) != 1 else names
    return {'families': sorted(families), 'modules': modules[:12], 'platforms': platforms[:6], 'restricted': bool(families)}


def assess(required, modules, host_family, host_detail, confident):
    """``{'state', 'detail', 'why', 'required'}`` for one affected entry, or None when it names no platform and no module.

    ``required`` is the set of families the entry names (empty when it restricts nothing); ``modules`` the sub-components it names. The
    host's family and the detail of its reading are ``host_family`` and ``host_detail``; ``confident`` says the reading is one a closure
    may rest on."""
    required = sorted(set(required or ()))
    if not required and not modules:
        return None
    named = ', '.join(LABELS.get(f, f) for f in required)
    if required:
        if not host_family or not confident:
            why = ('the host\'s operating system is not known with enough confidence to read the advisory\'s platform (' + named + ')'
                   if host_family else 'the host\'s operating system is not known')
            return {'state': 'unknown', 'detail': host_detail or '', 'why': why, 'required': required}
        if host_family in required:
            return {'state': 'exposed', 'detail': host_detail, 'why': f'the host runs {LABELS.get(host_family, host_family)}, which the advisory names',
                    'required': required}
        return {'state': 'ruled_out', 'detail': host_detail,
                'why': f'the advisory names {named} only, and the host runs {LABELS.get(host_family, host_family)}', 'required': required}
    return {'state': 'unknown', 'detail': host_detail or '', 'why': 'the advisory names only modules, which cannot be read from outside the host',
            'required': []}


def _fronted(sub):
    """True when a CDN, WAF or shared edge answers for the host, so its operating system guess describes the edge, not the origin
    (``host_context.edge_for``, as ``service_features`` reads it). A host whose edge cannot be read counts as fronted."""
    from cveFeed import host_context
    project_id = getattr(getattr(sub, 'target_domain', None), 'project_id', None)
    try:
        return bool(host_context.edge_for(sub, project_id)['fronted'])
    except Exception:  # noqa: BLE001 - an unreadable edge is unknown, never a closure
        logger.warning('could not read the edge of host %s', getattr(sub, 'pk', None), exc_info=True)
        return True


def host_os(sub):
    """``(family, detail, confident)`` of the host's operating system from the OS guesses its addresses carry: ``('', '', False)`` when
    no guess can be believed, when the guesses name more than one family, when one of them names none, or when the host is fronted by an
    edge (the guess is the edge's). Memoized on the Subdomain."""
    from cveFeed import os_detection
    memo = getattr(sub, '__dict__', {}).get('_platform_os') if sub is not None else None
    if memo is not None:
        return memo
    out = ('', '', False)
    if sub is not None and getattr(sub, 'pk', None) is not None:
        guesses = []
        for ip in sub.ip_addresses.all():
            if not ip.os_guess or not os_detection.guess_believed(ip):
                continue
            guesses.append((fold(ip.os_guess), ip.os_guess, ip.os_accuracy))
        families = {family for family, _text, _acc in guesses}
        if guesses and len(families) == 1 and None not in families and not _fronted(sub):
            family = families.pop()
            detail = '; '.join(sorted({str(text)[:80] for _f, text, _a in guesses}))[:200]
            confident = all(acc is not None and acc >= CONFIDENT for _f, _t, acc in guesses)
            out = (family, f'OS guess: {detail}' if detail else '', confident)
    if sub is not None:
        sub.__dict__['_platform_os'] = out
    return out


def states(cve, sub):
    """``(state, items)`` of a CVE on a host: ``items`` the assessment of each affected entry that names a platform or a module, and
    ``state`` one of ``STATES`` (``None`` when no entry names one). An entry with no platform field applies on every system, so the
    state is never ruled out while one such entry stands."""
    affected = getattr(cve, 'affected', None) or []
    found_all = [(entry, statement(entry)) for entry in affected]
    if all(found is None for _entry, found in found_all):  # nothing to read: the host's guesses are not looked at
        return None, []
    family, detail, confident = host_os(sub)
    items, open_entry = [], False
    for _entry, found in found_all:
        if found is None:
            open_entry = True
            continue
        item = assess(found['families'], found['modules'], family, detail, confident)
        if item is None:
            open_entry = True
            continue
        items.append({**item, 'platforms': found['platforms']})
    if not items:
        return None, []
    if any(i['state'] == 'exposed' for i in items):
        return 'exposed', items
    if open_entry or any(i['state'] != 'ruled_out' for i in items):
        return 'unknown', items
    return 'ruled_out', items


def evidence_for(cve, sub):
    """``{'platform': {state, detail, why, boost}}`` for ``evidence['preconditions']`` of a match, or {} when the CVE names no platform.
    The boost is always 0.0: a platform never raises or lowers a match's confidence."""
    if not getattr(cve, 'affected', None):
        return {}
    state, items = states(cve, sub)
    if state is None:
        return {}
    shown = next((i for i in items if i['state'] == state), items[0])
    return {'platform': {'state': state, 'detail': str(shown.get('detail') or '')[:200], 'why': str(shown.get('why') or '')[:300], 'boost': 0.0}}


def closure_reason(match):
    """The reason to close a match whose CVE names an operating system the host confidently is not, or '' (unknown never closes)."""
    cve, sub = getattr(match, 'cve_entry', None), getattr(match, 'subdomain', None)
    if cve is None or sub is None or not getattr(cve, 'affected', None):
        return ''
    state, items = states(cve, sub)
    if state != 'ruled_out':
        return ''
    named = sorted({LABELS.get(f, f) for i in items for f in i['required']})
    family, detail, _confident = host_os(sub)
    return (f'{CLOSED}: the host runs {LABELS.get(family, family)} ({detail}), and the advisory says the flaw exists only on {", ".join(named)}. '
            'This closes this candidate match only; a later reading of the host\'s operating system that matches reopens it.')


def is_closure(match):
    reason = getattr(match, 'ai_reason', '') or ''
    return (getattr(match, 'ai_verdict', '') == 'not_affected' and reason.startswith(CLOSED)
            and (getattr(match, 'ai_model', '') or '') == AUTOMATIC_MODEL)


def _with_platform(evidence, platform):
    """``evidence`` with ``preconditions.platform`` replaced by ``platform`` (the ``evidence_for`` answer, {} when the CVE names none). Other
    preconditions (the service features) stay as they are."""
    out = dict(evidence) if isinstance(evidence, dict) else {}
    pre = {k: v for k, v in (out.get('preconditions') or {}).items() if k != 'platform'} if isinstance(out.get('preconditions'), dict) else {}
    pre.update(platform or {})
    if pre:
        out['preconditions'] = pre
    else:
        out.pop('preconditions', None)
    return out


def reopen(match, now=None):
    """Reopen a platform closure that no longer holds (the host is not ruled out any more): the match goes back unjudged, its triage
    pending, its confidence is what correlation gives it, and its stored platform state is read again. Returns True when it reopened the
    match."""
    from django.utils import timezone

    from cveFeed import activity, scoring, service_features
    from cveFeed.models import CVEMatch, Triage
    if not is_closure(match) or closure_reason(match):
        return False
    now = now or timezone.now()
    confidence = service_features._base_confidence(match)  # the figure correlation gives a version-only match (service features use the same)
    evidence = _with_platform(match.evidence, evidence_for(match.cve_entry, match.subdomain))
    changed = CVEMatch.objects.filter(pk=match.pk, ai_verdict='not_affected', ai_reason__startswith=CLOSED).update(
        ai_verdict='', ai_reason='', ai_model='', confidence=confidence, evidence=evidence, updated_at=now)
    if not changed:
        return False
    row = Triage.objects.filter(match_id=match.pk, classification='not_applicable').first()
    if row is not None:
        Triage.objects.filter(pk=row.pk).update(verdict=None, status='pending', classification='', reason='', updated_at=now)
    match.ai_verdict, match.ai_reason, match.ai_model, match.confidence, match.evidence = '', '', '', confidence, evidence
    activity.log('confirm', f'{match.cve_entry.cve_id}: reopened for this asset (the host\'s operating system no longer rules it out)',
                 project=row.project_id if row is not None else None, cve_id=match.cve_entry.cve_id, match_id=match.pk,
                 decision='platform_reopened')
    scoring.rescore_for_matches([match])
    return True
