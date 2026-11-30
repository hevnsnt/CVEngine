"""Known false positives that cvENGINE closes by rule, with no AI: the CVE matches whose own evidence already says they are not real.

Three rules, each a fact the server holds about this host, never a model's opinion:

* ``distro_backport``: the distribution's security tracker lists the host's package build as fixed for its release
  (``distro_status`` patched). The upstream version is inside the affected range, but the fix was backported into the build the host
  runs.
* ``cdn_edge``: the version is the banner of web server software (nginx, Varnish, Envoy, the CDN's own server name ...) read over HTTP
  on a host whose DNS puts it behind a CDN, WAF or hosting edge (``host_context.edge_of`` ``verified``: its CNAME, its own name or a CDN
  flag on its address, never a response header). What answers there is the edge, so the banner is the edge's, not the host's software.
  A product the origin itself exposes through the edge (PHP, WordPress, a library) is not closed by this rule.
* ``not_reproduced``: the match rests on a version string alone and cvENGINE's own check for this CVE did not reproduce it on this host
  (a CVE template that tested the host and missed, ``template_result`` no_match, or a validation that came back clean).

A rule closes only a match nobody worked: still open, no person set its status, no assignee, no comment, no validation a person asked for,
the AI did not call it real, and no hard evidence about the host (a template hit, a tracker listing it vulnerable, the host's own report, runZero, a validation hit).
The closure is the finding's ordinary status ``false_positive`` with no user and a note that starts with "Closed automatically:" and
says why, plus an audit event (``by`` the rule) and one activity line per project, so it stays in the history and reads as automatic
(``closure.closure_of``).

Every closure can be undone:

* A person reopens it with the ordinary status change. Their status then carries their name, and no rule closes that match again.
* The engine reopens it by itself when its rule no longer holds (the tracker or the build changed, the host left the edge, new evidence
  arrived, the check was run again and its result is gone), with a "Reopened automatically:" line on top of the note.

``apply`` runs in the background (the ``apply_fp_rules`` task, ``apply_after_commit``) once the work that changed the evidence is committed:
after triage tracks matches (every scan and every re-correlation, ``triage.track``), a validation records a result or a CVE template's outcome
is recorded. Never inside the triage pass itself, so the AI triage of the same pass reads the rows unchanged.

Per tenant: a rule reads only the match's own row, its own host's DNS-level edge answer and its own Triage row, and writes only that match's
status, its audit event and its project's activity line. It writes no shared verdict (``MatchVerdict``, ``TriageVerdict``), so a closure in
one project can never close or seed anything in another; a person's or the AI's verdict reuse is unchanged. ``sweep`` is the one-time pass an update runs over the
current inventory (``manage.py close_known_false_positives``).
"""
import logging
import re

from django.utils import timezone

from cveFeed import closure, match_policy

logger = logging.getLogger(__name__)

DISTRO_BACKPORT, CDN_EDGE, NOT_REPRODUCED = 'distro_backport', 'cdn_edge', 'not_reproduced'
RULES = (DISTRO_BACKPORT, CDN_EDGE, NOT_REPRODUCED)  # the order a match is judged in: the first rule that holds names the closure
LABELS = {DISTRO_BACKPORT: 'fixed by distribution backport', CDN_EDGE: 'banner came from the CDN edge',
          NOT_REPRODUCED: 'not reproduced'}

# The first words of each rule's note: how the engine knows later which rule closed a match (to reopen it when that rule no longer holds)
PREFIX = {DISTRO_BACKPORT: f'{closure.AUTOMATIC} fixed by distribution backport.',
          CDN_EDGE: f'{closure.AUTOMATIC} banner came from the CDN edge.',
          NOT_REPRODUCED: f'{closure.AUTOMATIC} not reproduced.'}
REOPENED = 'Reopened automatically:'

# Web server software a CDN, WAF or hosting edge itself runs and names in its Server banner. A word, matched on word boundaries in the
# matched product's name, lower case.
EDGE_SERVER_WORDS = ('nginx', 'openresty', 'tengine', 'varnish', 'envoy', 'squid', 'haproxy', 'traffic server', 'trafficserver',
                     'cloudflare', 'akamaighost', 'akamai', 'cloudfront', 'fastly', 'gws', 'azure front door')
_EDGE_RE = re.compile(r'(?<![a-z0-9])(' + '|'.join(re.escape(w) for w in EDGE_SERVER_WORDS) + r')(?![a-z0-9])')

AUDIT_BY = 'fp_rule'
CHUNK = 500


def is_edge_server(product):
    """Whether ``product`` names web server software an edge answers with (``EDGE_SERVER_WORDS``)."""
    return bool(_EDGE_RE.search(' '.join(str(product or '').lower().replace('_', ' ').replace('/', ' ').split())))


def closed_by(match):
    """The rule that closed ``match`` (one of ``RULES``), or ''. Only a closure nobody set: status false_positive with no user."""
    if getattr(match, 'remediation_status', '') != 'false_positive' or getattr(match, 'remediation_by_id', None) is not None:
        return ''
    note = getattr(match, 'remediation_note', '') or ''
    return next((rule for rule in RULES if note.startswith(PREFIX[rule])), '')


def _hard(match, validation_status):
    return match_policy.has_hard_evidence(match.source, match.evidence, match.template_result or '', match.distro_status or '',
                                          validation_status)


def rule_for(match, validation_status='', edge=None):
    """``(rule, note)`` for the first rule that closes ``match``, or ``('', '')``. ``validation_status`` is its Triage row's;
    ``edge`` is a callable that returns the host's ``edge_of`` answer (only asked when the rest of the CDN rule holds). Pure apart from
    ``edge``: the caller has already checked that nobody worked the match (``judge``)."""
    if _hard(match, validation_status):
        return '', ''
    if match.ai_verdict == 'not_affected' and not closed_by(match):
        return '', ''  # another rule of the engine (or the AI) already ruled it out: nothing to close
    what = ' '.join(x for x in (match.matched_product, match.matched_version) if x) or 'this product'
    if (match.distro_status or '') == 'patched':
        distro = (match.evidence or {}).get('distro') if isinstance(match.evidence, dict) else None
        name = (distro or {}).get('distro') if isinstance(distro, dict) else ''
        fixed = f' {match.distro_fixed_version}' if match.distro_fixed_version else ''
        return DISTRO_BACKPORT, (f"{PREFIX[DISTRO_BACKPORT]} The {name or 'distribution'} security tracker lists the fix{fixed} for this "
                                 f"release, and the host's {what} build includes it. The upstream version number is inside the "
                                 "affected range, but the build is patched. Reopened by itself if the tracker or the build changes.")
    if is_edge_server(match.matched_product) and edge is not None:
        from cveFeed import triage
        if triage._web_evidence(match):
            info = edge() or {}
            if info.get('verified'):
                providers = ', '.join(info.get('providers') or []) or 'a CDN or hosting edge'
                return CDN_EDGE, (f'{PREFIX[CDN_EDGE]} The host answers through {providers} (its DNS says so), so the {what} banner was '
                                  "read from the edge's server, not from this host's own software. Reopened by itself if the host "
                                  'leaves the edge or other evidence arrives.')
    tested = match.template_result == 'no_match'
    if tested or validation_status == 'clean':
        check = f'the CVE template {match.template_id}' if tested and match.template_id else 'a CVE template' if tested else 'a validation check'
        return NOT_REPRODUCED, (f"{PREFIX[NOT_REPRODUCED]} cvENGINE's own check ({check}) tested this host and did not reproduce the "
                                f'flaw; the match rested on the {what} version string alone. Reopened by itself on new evidence.')
    return '', ''


def _validation_of(ids):
    from cveFeed.models import Triage
    return dict(Triage.objects.filter(match_id__in=list(ids)).values_list('match_id', 'validation_status'))


def _worked_on(ids):
    """The matches among ``ids`` a person worked without changing their status: a comment, or a validation they asked for (not the one running
    now), as ``match_policy.has_standing`` reads it."""
    from cveFeed.models import FindingComment, OnDemandValidation
    ids = list(ids)
    return (set(FindingComment.objects.filter(finding_kind='match', finding_id__in=ids).values_list('finding_id', flat=True))
            | set(OnDemandValidation.objects.filter(match_id__in=ids, source='manual').exclude(status='running').values_list('match_id', flat=True)))


class _Edges:
    """The host's edge answer, read once per host for every match of it (two small reads: its addresses and WAF rows)."""

    def __init__(self):
        self.memo = {}

    def __call__(self, match):
        def read():
            sub = match.subdomain
            if sub.pk not in self.memo:
                from cveFeed.triage import _CONTEXT_MEMO
                context = (_CONTEXT_MEMO.get() or {}).get(sub.pk)  # inside ``triage.track`` the host's context is already read
                if isinstance(context, dict) and isinstance(context.get('edge'), dict):
                    self.memo[sub.pk] = context['edge']
                    return context['edge']
                from cveFeed import host_context
                try:
                    self.memo[sub.pk] = host_context.edge_of(sub)
                except Exception:  # noqa: BLE001 - no answer: the CDN rule simply does not hold
                    logger.exception('could not read the edge of host %s', sub.pk)
                    self.memo[sub.pk] = {}
            return self.memo[sub.pk]
        return read if match.subdomain_id else None


def judge(matches, validation=None):
    """``(close, reopen)`` for ``matches`` (CVEMatch rows with ``subdomain`` loaded): ``close`` is ``[(match, rule, note)]`` for the open
    matches a rule closes, ``reopen`` is ``[(match, rule)]`` for the matches a rule closed that it no longer holds for. ``validation``:
    ``{match id: validation status}`` when the caller has the Triage rows (else read here). Writes nothing."""
    matches = [m for m in matches if m is not None and m.pk]
    candidates = [m for m in matches if getattr(m, 'remediation_by_id', None) is None and not getattr(m, 'assignee_id', None)
                  and (m.remediation_status == 'open' or closed_by(m))]
    if not candidates:
        return [], []
    if validation is None:
        validation = _validation_of([m.pk for m in candidates])
    edges = _Edges()
    close, reopen = [], []
    for m in candidates:
        was = closed_by(m)
        if m.ai_verdict == 'affected' and not was:
            continue  # the AI called it real: a person decides
        rule, note = rule_for(m, validation.get(m.pk, '') or '', edges(m))
        if was and not rule:
            reopen.append((m, was))
        elif rule and not was:
            close.append((m, rule, note))
    if close:  # a comment or a validation a person asked for is a person working the match: no rule closes it (read only for what would close)
        worked = _worked_on([m.pk for m, _r, _n in close])
        close = [(m, rule, note) for m, rule, note in close if m.pk not in worked]
    return close, reopen


def _project_of(match):
    sub = getattr(match, 'subdomain', None)
    domain = getattr(sub, 'target_domain', None) if sub is not None else None
    return getattr(domain, 'project_id', None)


def write(close, reopen, now=None):
    """Close and reopen what ``judge`` found, each through ``REMEDIATION.move`` from the status it read, so a person's change made in
    between stands. Writes the audit trail and one activity line per project and rule, and rescores the hosts. Returns
    ``{rule: closed count, 'reopened': count}``."""
    from django.db import transaction

    from cveFeed import activity, scoring
    from cveFeed.models import CVEMatch, FindingAuditEvent
    from cvengine.state_machines import REMEDIATION
    now = now or timezone.now()
    out = {rule: 0 for rule in RULES}
    out['reopened'] = 0
    moved, audit, lines = [], [], {}
    with transaction.atomic():
        for m, rule, note in close:
            note = closure.clip_note(closure.prepend_note(note, m.remediation_note or ''))
            if not REMEDIATION.move(CVEMatch._base_manager.filter(pk=m.pk, remediation_by__isnull=True, assignee__isnull=True), 'false_positive',
                                    only_from=('open',), remediation_note=note, remediation_updated_at=now):
                continue
            m.remediation_status, m.remediation_note, m.remediation_updated_at = 'false_positive', note, now
            out[rule] += 1
            moved.append(m)
            project = _project_of(m)
            if project:
                audit.append(FindingAuditEvent(project_id=project, finding_kind='match', finding_id=m.pk, event='status', actor=None,
                                               before={'status': 'open'},
                                               after={'status': 'false_positive', 'note': note, 'by': AUDIT_BY, 'rule': rule}))
                lines.setdefault((project, rule), []).append(m.pk)
        for m, rule in reopen:
            line = f'{REOPENED} the rule that closed it ({LABELS[rule]}) no longer holds for its current evidence.'
            note = closure.clip_note(closure.prepend_note(line, m.remediation_note or ''))
            if not REMEDIATION.move(CVEMatch._base_manager.filter(pk=m.pk, remediation_by__isnull=True), 'open', only_from=('false_positive',),
                                    remediation_note=note, remediation_updated_at=now):
                continue
            m.remediation_status, m.remediation_note, m.remediation_updated_at = 'open', note, now
            out['reopened'] += 1
            moved.append(m)
            project = _project_of(m)
            if project:
                audit.append(FindingAuditEvent(project_id=project, finding_kind='match', finding_id=m.pk, event='status', actor=None,
                                               before={'status': 'false_positive'},
                                               after={'status': 'open', 'note': note, 'by': AUDIT_BY, 'rule': rule}))
                lines.setdefault((project, 'reopened'), []).append(m.pk)
        if audit:
            FindingAuditEvent.objects.bulk_create(audit)
    for (project, rule), ids in lines.items():
        n = len(ids)
        if rule == 'reopened':
            message = (f'{n} CVE match{"es" if n != 1 else ""} reopened: the rule that closed '
                       f'{"them" if n != 1 else "it"} no longer holds')
        else:
            message = f'{n} CVE match{"es" if n != 1 else ""} closed automatically: {LABELS[rule]}'
        activity.log('confirm', message, project=project, match_id=ids[0], match_ids=ids[:20], count=n, decision=f'fp_rule_{rule}')
    if moved:
        scoring.rescore_for_matches(moved)
        try:
            from cveFeed.views import bump_stats_revision
            transaction.on_commit(bump_stats_revision)
        except Exception:  # noqa: BLE001 - the dashboards catch up at their next refresh
            logger.debug('could not bump the stats revision', exc_info=True)
    return out


def apply(matches, validation=None):
    """Judge ``matches`` and write the result (``judge`` then ``write``). Never raises: a failure is logged and the next pass catches up.
    Returns ``write``'s counts (all zero when nothing moved)."""
    try:
        close, reopen = judge(matches, validation)
        if not close and not reopen:
            return {**{rule: 0 for rule in RULES}, 'reopened': 0}
        return write(close, reopen)
    except Exception:  # noqa: BLE001 - never fatal to the caller: the next scan, validation or the sweep applies the rules again
        logger.exception('could not apply the false-positive rules to %d matches', len(matches or ()))
        return {**{rule: 0 for rule in RULES}, 'reopened': 0}


def apply_ids(ids):
    """``apply`` for the matches ``ids``."""
    from cveFeed.models import CVEMatch
    ids = [pk for pk in ids if pk]
    if not ids:
        return {**{rule: 0 for rule in RULES}, 'reopened': 0}
    rows = list(CVEMatch._base_manager.filter(pk__in=ids).select_related('subdomain__target_domain'))
    return apply(rows)


def apply_after_commit(ids):
    """Once the surrounding transaction commits, queue ``apply_fp_rules`` for the matches ``ids``: what a validation or a template outcome
    changed is judged in the background, so the check itself costs no more. A broker that is down loses nothing for good: the next triage
    pass of the host applies the rules too."""
    from django.db import transaction
    ids = sorted({int(pk) for pk in ids if pk})
    if not ids:
        return

    def queue():
        try:
            from cveFeed.tasks import apply_fp_rules
            for start in range(0, len(ids), CHUNK):
                apply_fp_rules.delay(ids[start:start + CHUNK])
        except Exception:  # noqa: BLE001 - the write is committed; the next triage pass applies the rules
            logger.warning('could not queue the false-positive rules for %d match(es)', len(ids), exc_info=True)
    transaction.on_commit(queue)


def sweep(apply_changes=False, project_ids=None, batch=CHUNK):
    """The one-time pass an update runs: every CVE match of the current inventory (``latest_scan_q``), in batches. Returns the counts per
    rule (what would close, or what closed with ``apply_changes``) and ``reopened``, plus ``matches`` (how many were read)."""
    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import CVEMatch
    base = (CVEMatch._base_manager.filter(latest_scan_q('subdomain__')).filter(remediation_by__isnull=True, assignee__isnull=True,
                                                                              remediation_status__in=('open', 'false_positive'))
            .select_related('subdomain__target_domain').order_by('pk'))
    if project_ids:
        base = base.filter(subdomain__target_domain__project_id__in=list(project_ids))
    out = {**{rule: 0 for rule in RULES}, 'reopened': 0, 'matches': 0}
    last = 0
    while True:
        rows = list(base.filter(pk__gt=last)[:batch])
        if not rows:
            break
        last = rows[-1].pk
        out['matches'] += len(rows)
        close, reopen = judge(rows)
        if apply_changes:
            done = write(close, reopen)
            for key, value in done.items():
                out[key] += value
        else:
            for _m, rule, _note in close:
                out[rule] += 1
            out['reopened'] += len(reopen)
    return out
