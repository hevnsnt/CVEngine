"""Bounded, durable validation dispatch: every CVE match, and the Fire/Smoke scanner findings.

The sweep only selects findings already in an owned inventory. The worker rechecks scope and
evidence before any check runs. Broker priority 0 (Fire) precedes 3 (manual), 6 (Smoke) and
9 (Ice, every other CVE match) on the reserved validation worker; a duplicate delivery after
promotion is harmless. A CVE match of any confidence is queued by itself, hottest first; the
per-sweep, per-project and per-day caps bound the work, and Ice only uses what Fire and Smoke leave. A CVE match's lane is its
``threat.validation_heat``, the heat it would have once proven: a known-exploited match whose version is not proven shows Smoke but is
still validated in the Fire lane, because a validation hit is the evidence that makes it Fire. Under the KEV heat policy a CVE that is
neither on the KEV nor exploited is Ice here too, whatever its CVSS: proving it would not change its heat.
"""
import os
from datetime import timedelta

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from cveFeed import activity, match_policy, stored_pages, triage, validation_gate
from cveFeed.correlation import latest_scan_q
from cveFeed.models import AutomaticValidation, HotValidationCursor, OnDemandValidation, Triage
from cveFeed.threat import FIRE, HEAT_RANK, ICE, LEGACY_POLICY, SMOKE, finding_heat, finding_heat_rank_expr, heat_policy, hot_q, validation_heat

PAGE = 100
MAX_ENQUEUE = 20
PROJECT_ACTIVE_CAP = 10
PROJECT_ICE_CAP = 5  # Ice stops here, so a project's cold matches cannot fill the slots a Fire or Smoke finding needs
PRIORITY = {FIRE: 0, SMOKE: 6, ICE: 9}  # Redis steps: 0 Fire, 3 manual, 6 Smoke, 9 Ice
HOST_REPORTED = 'host'  # CVEMatch.source of a match the host reported itself (cveFeed.inventory_match): no outside check can see what it rests on
MAX_ATTEMPTS = 7  # failed tries of the same evidence before it is left alone (a changed signature starts again)
MIN_GAP_HOURS = 12.0  # CVENGINE_VALIDATE_MIN_GAP_HOURS: between two automatic validations of one host, CVE, product and version


def validate_all_matches():
    """Whether every CVE match is validated automatically, not only the Fire and Smoke ones. On unless
    CVENGINE_AUTO_VALIDATE_ALL_MATCHES is 0, false, no or off."""
    return os.environ.get('CVENGINE_AUTO_VALIDATE_ALL_MATCHES', '1').strip().lower() not in ('0', 'false', 'no', 'off')


def min_gap_hours():
    """The least time between two automatic validations of the same host, CVE, product and version whose evidence did not change, from
    what an App Admin saved on Settings, configMaxxing, else CVENGINE_VALIDATE_MIN_GAP_HOURS (default 12; 0 or any negative number turns it off; a
    value that is not a number is the default), read on every use (``cveFeed.tunables``)."""
    from cveFeed import tunables
    return max(0.0, float(tunables.value('validate_min_gap_hours', MIN_GAP_HOURS)))


def line_status(job_failed, really_failed):
    """The status of a validation's activity line. The job is ``failed`` (and retried) also when it was only held: its checks were blocked by scope or
    policy, or the day's cap was reached. Neither is a failure of the scan, and the status check counts every ``failed`` line of a kind as one
    (``cveFeed.reviewer.ops_checks``, \"Scans and tasks are failing\"), so only a check or an AI review that really failed makes the line ``failed``."""
    return 'failed' if job_failed and really_failed else 'done'


def outcome_words(job_failed, really_failed, capped_only):
    """What the line says happened: ``failed``, ``deferred (daily cap reached, retried after the reset)``, ``held (nothing was run: blocked by scope or
    policy; retried later)`` or ``completed``."""
    if not job_failed:
        return 'completed'
    if really_failed:
        return 'failed'
    return 'deferred (daily cap reached, retried after the reset)' if capped_only else 'held (nothing was run: blocked by scope or policy; retried later)'


def line_outcome(checks, check_state, ai_state, capped_only):
    """``(status, words)`` of a validation's activity line. The AI step being put off (``deferred``, or ``queued`` for the reviewer container) after
    the checks ran and none failed or was blocked is not a failure of anything: the line is ``deferred`` and the status check does not count it. A check or an AI review that
    really failed is ``failed``, as before, whatever the AI step did; a blocked check is the ``held`` line it always was (policy, not a fault), never ``deferred``."""
    ai_failed = ai_state == 'failed'
    broken = bool(checks.get('failed') or checks.get('blocked'))  # a check that failed or was blocked is never "deferred", whatever the AI step does
    put_off = check_state == 'checked' and ai_state in ('deferred', 'queued') and not capped_only and not broken
    really = ai_failed or (bool(checks.get('failed')) and not put_off)
    if put_off:
        return 'deferred', 'is waiting on its AI step'
    job_failed = really or any(checks.get(key) for key in ('failed', 'blocked')) or capped_only
    return line_status(job_failed, really), outcome_words(job_failed, really, capped_only)


def retry_after(attempts, capped_only=False):
    """When a failed validation of the same evidence may be queued again. Stopped only by the per-day caps: once the caps reset,
    without spending an attempt. Otherwise an exponential backoff (5 min, doubling, at most 6 h), and None once MAX_ATTEMPTS
    tries are spent, which marks the evidence exhausted."""
    from cveFeed.validation import next_cap_reset
    if capped_only:
        return next_cap_reset()
    if attempts >= MAX_ATTEMPTS:
        return None
    return timezone.now() + timedelta(minutes=min(360, 5 * 2 ** max(0, attempts - 1)))


def next_attempt_number(previous, signature, signature_of):
    """The attempt number of a new job for this evidence: 1 for new evidence, the same number after a cap deferral, else one more."""
    if not previous or signature_of(previous) != signature:
        return 1
    if (previous.result or {}).get('deferred_by_cap'):
        return previous.attempts or 1
    return min((previous.attempts or 1) + 1, MAX_ATTEMPTS)


def tier_for(row):
    """The validation lane of a finding (fire, smoke or ice), or None when this finding is no longer current/open. For a CVE match it is
    ``threat.validation_heat``: the heat the match would have once proven, so KEV still decides how soon it is checked."""
    if row.kind == 'cve_match' and row.match_id:
        match = row.match
        if match.distro_status == 'patched' or not match.subdomain_id:
            return None
        if match.ai_verdict == 'not_affected' and ((match.ai_reason or '').startswith(CLOSED_BY_RULE) or not _urgent(match.cve_entry)):
            return None  # closed by the engine. A model's word rules nothing out: an urgent CVE is still checked
        # the validation lane, not the heat shown: a known-exploited match whose version is not proven shows smoke but is validated in the
        # fire lane, first, because a validation hit is how it earns fire
        return validation_heat(match)
    if row.vulnerability_id:
        vuln = row.vulnerability
        if not vuln.open_status:
            return None
        # its heat once confirmed (threat.finding_heat): its severity, or under the KEV policy, for a finding that names CVEs, the CVE rule
        # (hot is the fire lane; not hot is ice, and a scanner finding is never an ice job)
        heat = finding_heat(vuln, capped=False)
        return heat if heat in (FIRE, SMOKE) else None
    if row.hygiene_id:
        finding = row.hygiene
        if finding.status != 'open':
            return None
        return FIRE if finding.severity >= 3 else SMOKE if finding.severity == 2 else None
    if row.route_id and row.route.auth_state == 'open':
        return SMOKE if triage.describe_route(row.route)['severity'] >= 2 else None
    return None


def manual_eligible(row):
    """A manual request may review a lower-tier finding, but never a closed or detached one."""
    if row.match_id:
        return False  # CVE matches use the per-match on-demand request.
    if row.vulnerability_id:
        return bool(row.vulnerability.open_status and row.vulnerability.target_domain_id and
                    row.vulnerability.target_domain.project_id == row.project_id)
    if row.hygiene_id:
        return bool(row.hygiene.status == 'open' and row.hygiene.domain.project_id == row.project_id)
    if row.route_id:
        return bool(row.route.auth_state == 'open' and row.route.project_id == row.project_id)
    return False


PROOF_KEV, PROOF_EXPLOIT = 'proof-kev', 'proof-exploit'
PROOF_STEPS = (PROOF_KEV, PROOF_EXPLOIT)  # what every sweep looks at before the lanes: undecided KEV matches, then undecided critical ones with an exploit
CRITICAL = 9.0


CLOSED_BY_RULE = 'Closed automatically:'


def _urgent(cve):
    return bool(cve.kev or (cve.exploit_db and (cve.cvss or 0) >= CRITICAL))


def undecided_q(prefix='match__'):
    """The CVE matches nothing has decided yet: no check showed the flaw at an address the host has now (``proof.shown_q``: a hit on an address it left, or
    by a check that shows no flaw, is none), and nothing ruled the host out. A model's verdict of not affected is not a reading, so it decides nothing."""
    from cveFeed import proof
    return (~proof.shown_q(prefix) & ~Q(**{prefix + 'ai_verdict': 'not_affected', prefix + 'ai_reason__startswith': CLOSED_BY_RULE})
            & ~Q(**{prefix + 'distro_status': 'patched'}) & Q(**{prefix + 'remediation_status': 'open'}))


def _proof_rows(step):
    """The undecided current matches of one proof step. A match whose version is not known is one of them here (the lanes leave it out): the version
    is the fact that is missing, and the version read a validation plans is how it is found. Without that, 155 of 229 KEV matches of one server were
    never looked at by the sweep."""
    from targetApp.models import in_target_scope_q
    hot = (Q(match__cve_entry__kev=True) if step == PROOF_KEV
           else Q(match__cve_entry__exploit_db=True, match__cve_entry__cvss__gte=CRITICAL) & ~Q(match__cve_entry__kev=True))
    return (Triage.objects.filter(Q(match__isnull=False) & hot & undecided_q() & ~Q(match__source=HOST_REPORTED)
                                  & ~Q(match__cve_entry__local_only=True) & latest_scan_q('match__subdomain__') & in_target_scope_q('match__subdomain__'))
            .select_related('match__cve_entry', 'match__subdomain__target_domain').order_by('pk'))


def _candidate_rows(lane):
    if lane in PROOF_STEPS:
        return _proof_rows(lane)
    from targetApp.models import in_target_scope_q
    # a finding on a name kept under a target that is now exactly one host (=example.com) is never validated automatically through it
    match_scope, vuln_scope = in_target_scope_q('match__subdomain__'), in_target_scope_q('vulnerability__subdomain__')
    if heat_policy() == LEGACY_POLICY:
        cve_fire = (Q(match__cve_entry__kev=True) | Q(match__cve_entry__exploit_db=True)
                    | Q(match__cve_entry__cvss__gte=9)
                    | (Q(match__cve_entry__epss_reached=True) & Q(match__cve_entry__cvss__gte=7))
                    | (Q(match__ai_verdict='affected') & Q(match__cve_entry__cvss__gte=7)))
        cve_hot = cve_fire | Q(match__cve_entry__cvss__gte=7) | Q(match__cve_entry__epss_reached=True)
        cve_smoke = cve_hot
    else:
        # the KEV rule: a match's lane is its validation heat (tier_for), fire for a CVE on the KEV or with a known exploit and ice otherwise,
        # whatever its CVSS or EPSS; no CVE match is in the smoke lane (smoke is "hot, not proven", and proof is what validation adds)
        cve_fire = cve_hot = hot_q('match__cve_entry__')
        cve_smoke = Q(pk__in=[])
    # a heat a person set is the match's validation heat too (threat.match_heat, tier_for): it moves the match into that lane, and out of the others
    manual = ~Q(heat_override='')
    cve_fire = (cve_fire & ~manual) | Q(heat_override=FIRE)
    cve_smoke = (cve_smoke & ~manual) | Q(heat_override=SMOKE)
    cve_cold = (~cve_hot & ~manual) | Q(heat_override=ICE)
    unknown = match_policy.version_unknown_q('match__')  # waits for a person or a published range: never validated automatically
    if lane == ICE:
        # every other current CVE match, whatever its confidence or score (an unscored CVE too); one the AI ruled out or the distro
        # patched is not a finding to validate
        cold = (Q(match__isnull=False) & cve_cold & ~unknown & ~Q(match__ai_verdict='not_affected') & ~Q(match__distro_status='patched')
                & ~Q(match__source=HOST_REPORTED) & latest_scan_q('match__subdomain__') & match_scope)
        return Triage.objects.filter(cold).select_related('match__cve_entry', 'match__subdomain__target_domain').order_by('pk')
    severity = 3 if lane == FIRE else 2
    candidate = ((cve_fire if lane == FIRE else cve_smoke) & Q(match__isnull=False) & ~unknown & ~Q(match__source=HOST_REPORTED)
                 & latest_scan_q('match__subdomain__') & match_scope)
    # a scanner finding by its heat once confirmed (finding_heat_rank_expr, the form of tier_for): severity, or the CVE rule for one naming CVEs
    candidate |= Q(vulnerability__open_status=True, finding_rank__gte=HEAT_RANK[lane]) & vuln_scope
    candidate |= Q(hygiene__status='open', hygiene__severity__gte=severity)
    if lane == SMOKE:
        candidate |= Q(route__auth_state='open') & (Q(route__sensitive_score__gt=0)
                      | Q(route__path__iregex=triage.ADMIN_PATH.pattern))
    return Triage.objects.annotate(finding_rank=finding_heat_rank_expr(capped=False, prefix='vulnerability__')).filter(candidate).select_related(
        'match__cve_entry', 'match__subdomain__target_domain', 'vulnerability__subdomain',
        'vulnerability__target_domain', 'route__domain', 'hygiene__domain').order_by('pk')


def _active_count(project_id):
    return (OnDemandValidation.objects.filter(project_id=project_id, status__in=('queued', 'running')).count()
            + AutomaticValidation.objects.filter(project_id=project_id, status__in=('queued', 'running')).count())


def moved(rows):
    """The pks of the CVE match ``rows`` a check confirmed on an address the host does not have now (``proof.left_q``): they are due again there, whatever ran
    before the move. Asked only for the rows that hold a confirmation."""
    from cveFeed import proof
    ids = [row.pk for row in rows if row.match_id and (row.validation_status == 'hit' or row.match.template_result == 'vulnerable')]
    return set(Triage.objects.filter(pk__in=ids).filter(proof.left_q('match__')).values_list('pk', flat=True)) if ids else set()


def newly_checkable(rows, now=None):
    """The pks of the CVE match ``rows`` that no validation looked at since a file upstream published for the CVE may run: they are due for it, whatever ran
    before. Once: the next validation of the match, whatever it brings, is the one after it."""
    from cveFeed import upstream_templates
    since = upstream_templates.fresh_for([row.match.cve_entry_id for row in rows if row.match_id], now)
    rows = [row for row in rows if row.match_id and row.match.cve_entry_id in since]
    rows = [row for row in rows if not any(at and at >= since[row.match.cve_entry_id] for at in (row.validated_at, row.match.template_tested_at))]
    jobs = dict(OnDemandValidation.objects.filter(match_id__in=[row.match_id for row in rows]).order_by('created_at').values_list('match_id', 'created_at')) if rows else {}
    return {row.pk for row in rows if row.match_id not in jobs or jobs[row.match_id] < since[row.match.cve_entry_id]}


def _asked_lately(job, now):
    """Whether a job of the finding is waiting, running, or ended less than a day ago: a host that moved, or that a new check may ask, is checked again at most
    once a day."""
    return job is not None and (job.status in ('queued', 'running') or (job.finished_at or job.created_at) > now - timedelta(days=1))


def _recently_handled(job, signature, now):
    if not job or getattr(job, 'evidence_signature', getattr(job, 'signature', '')) != signature:
        return False
    return _job_current(job, now)


def _job_current(job, now):
    """Whether ``job``, taken to be about the same evidence, still stands for the finding: running, backing off after a failure,
    exhausted, skipped for a lasting reason, or finished inside the window (a day when the AI could not answer, else seven)."""
    if job.status in ('queued', 'running'):
        return True
    when = job.finished_at or job.created_at
    if job.status == 'failed':
        if getattr(job, 'attempts', 0) >= MAX_ATTEMPTS and not job.next_attempt_at:
            return True  # exhausted this evidence; a changed signature may be queued
        return ((job.next_attempt_at > now) if job.next_attempt_at else when > now - timedelta(minutes=5)) \
            if hasattr(job, 'next_attempt_at') else when > now - timedelta(minutes=5)
    if job.status == 'skipped':
        # Evidence changes get a new signature. Closure can be reversed without a
        # signature change, so a reopened eligible finding is allowed a new job.
        reason = (job.result or {}).get('reason')
        if reason in ('no_longer_eligible', 'historical'):
            return False  # a replaced match's job says nothing about the match that replaced it
        if reason in ('out_of_scope', 'host_only_scope', 'bounty_not_confirmed'):
            return when > now - timedelta(minutes=30)
        return True
    result = job.result or {}
    interval = timedelta(days=1) if result.get('ai_state') in ('unavailable', 'deferred', 'failed') else timedelta(days=7)
    return when > now - interval


CARRY_HOPS = 6  # a finding rescanned over and over: how many earlier matches of it are followed for a job


def _carried_job(row):
    """The newest validation job of an earlier match of this finding: a rescan makes a new match row, and with it a finding with no job of
    its own, so its history (a validation that failed for good, one that is backing off, one that finished a day ago) was lost and the
    work was queued again at attempt 1, every rescan (issue 206). The link is ``Triage.carried_from``, set when the row took its record
    from the one before it, and is followed back while the older matches have no job themselves."""
    seen, match_id = set(), row.carried_from
    for _ in range(CARRY_HOPS):
        if not match_id or match_id in seen:
            return None
        seen.add(match_id)
        job = OnDemandValidation.objects.filter(match_id=match_id).order_by('-id').first()
        if job:
            return job
        match_id = Triage.objects.filter(match_id=match_id).values_list('carried_from', flat=True).first()
    return None


def _inherited_fresh(row, now):
    """A rescan's new match row carries the validation its predecessor finished (cveFeed.triage._twins) but has no job of its own: a
    result younger than the usual window is as good as a job of its own. Without this every rescan queued every match again. The window is
    the one ``_job_current`` gives a job: a day when the AI could not answer (no provider, or its answer failed), else seven."""
    if row.validation_status not in ('hit', 'clean', 'observed', 'no_check') or not row.validated_at:
        return False
    return row.validated_at > now - timedelta(days=1 if row.status in ('not_triaged', 'error') else 7)


def match_is_current(match_id):
    """Whether the match is still part of its host's current inventory (``latest_scan_q``): a later scan's match replaced it otherwise, and a
    validation of it spends AI calls on a finding nobody sees any more."""
    from cveFeed.models import CVEMatch
    return CVEMatch.objects.filter(pk=match_id).filter(latest_scan_q('subdomain__')).exists()


def _inside_min_gap(row, now):
    """Whether a validation of the very same finding already finished inside the minimum gap: another match row of the same host, CVE,
    product and version (a rescan makes a new one each time) whose job recorded the same ``revalidation_key``, the evidence it answered
    for (which also carries the match's source, so a port match and a tech match are two findings). A changed key (a KEV listing, a new score, a new template result) is not inside it, and neither is a job that recorded no key
    (written before the gap existed) or one that failed (its own backoff governs the retry)."""
    hours = min_gap_hours()
    if not hours or not row.match_id:
        return False
    match, sub = row.match, row.match.subdomain
    results = OnDemandValidation.objects.filter(
        project_id=row.project_id, status='completed', finished_at__gte=now - timedelta(hours=hours),
        match__cve_entry_id=match.cve_entry_id, match__matched_product=match.matched_product, match__matched_version=match.matched_version,
        match__subdomain__target_domain_id=sub.target_domain_id, match__subdomain__name=sub.name,
    ).order_by('-id').values_list('result', flat=True)[:20]
    keys = {(result or {}).get('revalidation_key') for result in results} - {None, ''}
    return bool(keys) and triage.revalidation_key(triage.describe(match)) in keys


def current_signature(row):
    """The signature of the finding's evidence as it is now: the finding is described afresh and tracked (``triage.track``), so a row whose
    evidence changed since it was last tracked takes the new signature (and is reset or queued for a fresh review, as ``track`` decides) before a
    validation job is compared with it. The stored ``row.signature`` is only what the last ``track`` saw: comparing a finished job with it took a
    finding whose version, range result or distribution answer had moved for one already validated. ``None`` when the finding is gone."""
    findings = triage.load_findings([row])
    if not findings:
        return None
    pairs = triage.track(findings)
    return pairs[0][0].signature if pairs else None


def _changed_since(row, job):
    """Whether the CVE match behind ``row`` was written after ``job`` (finished or created): then its evidence may have moved without the row being
    tracked again, and the stored signature cannot say the job still stands (``enqueue`` describes it afresh)."""
    match = getattr(row, 'match', None) if row.match_id else None
    when = job.finished_at or job.created_at
    return bool(match is not None and match.updated_at and when and match.updated_at > when)


def _take_over(job, priority, source, requested_by):
    """Whether the queued ``job`` is sent once more for this request: it goes up in the queue, or a person now asks for what nobody had asked for, and the job
    becomes that person's. A job that is running is left alone."""
    from cveFeed.validation_authority import by_person
    claims = requested_by is not None and not by_person(job)
    if job.status != 'queued' or not (claims or job.priority > priority):
        return False
    fields = {'priority': min(job.priority, priority), **({'source': source, 'requested_by': requested_by} if claims else {})}
    if not type(job).objects.filter(pk=job.pk, status='queued').update(**fields):
        return False  # a worker started it in the meantime
    for name, value in fields.items():
        setattr(job, name, value)
    return True


def enqueue(row, lane, source='automatic', first=False, requested_by=None):
    """Idempotent dispatch of this persisted finding. No target argument reaches the broker. ``source`` is who asked: ``automatic`` (the sweep) or
    ``host_review`` (the AI host review's chosen step, ``cveFeed.host_actions``): neither is a person's work, and both run under the unattended gates,
    unless ``requested_by`` names the person who started the step (``validation_authority.by_person``).
    ``first``: proof work on a KEV or exploited CVE (``PROOF_STEPS``): it takes the first priority and the full project cap whatever its lane."""
    from cveFeed.tasks import automatic_validate_finding, validate_match_on_demand

    priority = PRIORITY[FIRE if first else lane]
    cap = PROJECT_ICE_CAP if lane == ICE and not first else PROJECT_ACTIVE_CAP
    now = timezone.now()
    if row.host and validation_gate.refusals(row.project_id, [row.host]):
        return 'held'  # scope, a narrowed target or an unconfirmed bug bounty: asked before a job exists, never by the job
    with transaction.atomic():
        row = Triage.objects.select_for_update(of=('self',)).select_related(
            'match__cve_entry', 'match__subdomain__target_domain', 'vulnerability', 'route', 'hygiene').get(pk=row.pk)
        if tier_for(row) != lane or (lane == ICE and not row.match_id):
            return 'stale'
        signature = current_signature(row)
        if signature is None:
            return 'stale'
        row.signature = signature  # every comparison below is with the evidence the finding has now, not the one last tracked
        if row.match_id:
            again = stored_pages.rows_again([row], now)
            left = bool(moved([row]) or newly_checkable([row], now) or again)
            previous = OnDemandValidation.objects.filter(match_id=row.match_id).order_by('-id').first()
            carried = _carried_job(row) if previous is None else None
            if previous and previous.status in ('queued', 'running'):
                if _take_over(previous, priority, source, requested_by):
                    job, task, promoted = previous, validate_match_on_demand, True
                else:
                    return 'inflight'
            elif (not again.get(row.pk) == 'person' and _asked_lately(previous, now)) if left else _recently_handled(previous, row.signature, now):
                return 'fresh'
            elif not left and carried is not None and carried.status not in ('queued', 'running') and _job_current(carried, now):
                return 'fresh'  # the finding's earlier match was handled, and that stands for this one (its evidence is the same)
            elif not left and previous is None and _inherited_fresh(row, now):
                # the row's own inherited validation is looked at whether or not an earlier match's job is known: that job may be a day
                # old (the AI could not answer) while the validation this row carries is minutes old (issue 338)
                return 'fresh'
            else:
                if not match_is_current(row.match_id):
                    return 'stale'  # a later scan replaced this match: nothing to validate
                if not left and _inside_min_gap(row, now):
                    return 'min_gap'
                if _active_count(row.project_id) >= cap:
                    return 'project_cap'
                if carried is not None:
                    # the attempt count and the backoff carry on from the earlier match's job: its evidence is this one's by construction
                    attempts = next_attempt_number(carried, row.signature, lambda j: row.signature)
                else:
                    attempts = next_attempt_number(previous, row.signature, lambda j: j.evidence_signature)
                job = OnDemandValidation.objects.create(match_id=row.match_id, project_id=row.project_id, source=source, requested_by=requested_by,
                    evidence_signature=row.signature, priority=priority, attempts=attempts)
                task, promoted = validate_match_on_demand, False
        else:
            previous = AutomaticValidation.objects.filter(triage=row).order_by('-id').first()
            if previous and previous.status in ('queued', 'running'):
                if _take_over(previous, priority, source, requested_by):
                    job, task, promoted = previous, automatic_validate_finding, True
                else:
                    return 'inflight'
            elif _recently_handled(previous, row.signature, now):
                return 'fresh'
            else:
                if _active_count(row.project_id) >= cap:
                    return 'project_cap'
                job = AutomaticValidation.objects.create(triage=row, project_id=row.project_id, source=source, requested_by=requested_by,
                    signature=row.signature, priority=priority,
                    attempts=next_attempt_number(previous, row.signature, lambda j: j.signature))
                task, promoted = automatic_validate_finding, False
    try:
        task.apply_async(args=[job.pk], priority=priority)
    except Exception:
        if not promoted:
            type(job).objects.filter(pk=job.pk, status='queued').update(
                status='failed', error='validation broker rejected the request', finished_at=timezone.now())
        activity.log('validate', f'{lane.title()} validation could not be queued for finding #{row.pk}',
                     project=row.project_id, status='failed', finding_id=row.pk, job_id=job.pk, stage='enqueue')
        return 'failed'
    activity.log('validate', f'{lane.title()} validation {"promoted" if promoted else "queued"} for finding #{row.pk}',
                 project=row.project_id, finding_id=row.pk, job_id=job.pk, priority=priority, queue='validation_priority_queue')
    return 'promoted' if promoted else 'queued'


def _backfill_projects(limit=2):
    """Advance project pages so old findings with no Triage row become eligible without a global burst."""
    from dashboard.models import Project

    with transaction.atomic():
        cursor, _ = HotValidationCursor.objects.select_for_update().get_or_create(lane='projects')
        ids = list(Project.objects.filter(pk__gt=cursor.last_pk).order_by('pk').values_list('pk', flat=True)[:limit])
        if not ids:
            cursor.last_pk = 0
            ids = list(Project.objects.order_by('pk').values_list('pk', flat=True)[:limit])
        if ids:
            cursor.last_pk = ids[-1]
        cursor.save(update_fields=['last_pk', 'updated_at'])
    for project_id in ids:
        if triage.backfill(project_id, limit=25):
            _ask_pending(project_id)
    return len(ids)


def _ask_pending(project_id):
    """The backfill just gave findings of this project their first Triage row (pending): queue the project's triage sweep now, within its caps,
    rather than leave them for the hourly sweep. At most once in ten minutes per project."""
    from django.core.cache import cache
    if not cache.add(f'cvengine:triage-pending-asked:{project_id}', 1, 600):
        return
    try:
        from cveFeed.tasks import triage_pending
        triage_pending.delay(project_id)
    except Exception:  # noqa: BLE001 - the hourly sweep asks them anyway
        import logging
        logging.getLogger(__name__).warning('could not queue the triage of project %s', project_id, exc_info=True)


def _active_counts():
    """``{project id: validations queued or running}``: the two tables ``_active_count`` reads for one project, counted for every project in two queries."""
    from django.db.models import Count
    counts = {}
    for model in (OnDemandValidation, AutomaticValidation):
        for project_id, n in model.objects.filter(status__in=('queued', 'running')).order_by().values_list('project_id').annotate(n=Count('id')):
            counts[project_id] = counts.get(project_id, 0) + n
    return counts


def _latest_jobs(rows):
    """``{row.pk: its newest validation job}`` for a page of candidate rows: one query for the CVE matches' jobs and one for the other findings', where
    ``enqueue`` looked each one up under a row lock."""
    out = {}
    matches = {row.match_id: row.pk for row in rows if row.match_id}
    if matches:
        for job in OnDemandValidation.objects.filter(match_id__in=matches).order_by('match_id', '-id').distinct('match_id'):
            out[matches[job.match_id]] = job
    others = [row.pk for row in rows if not row.match_id]
    if others:
        for job in AutomaticValidation.objects.filter(triage_id__in=others).order_by('triage_id', '-id').distinct('triage_id'):
            out[job.triage_id] = job
    return out


def _settled(row, lane, jobs, active, now, first=False, left=False, person=False):
    """The outcome label of a candidate that ``enqueue`` would only turn away, or None when it might queue or promote a job and must be looked at under
    its lock. Read from the page's jobs and the projects' active counts, so the many candidates a sweep turns away (a project at its cap, a finding whose
    validation is running or finished a day ago) cost no statement each."""
    job = jobs.get(row.pk)
    if job is not None and job.status in ('queued', 'running'):
        return None if job.status == 'queued' and job.priority > PRIORITY[FIRE if first else lane] else 'inflight'
    if job is not None and not person and (_asked_lately(job, now) if left else _recently_handled(job, row.signature, now) and not _changed_since(row, job)):
        return 'fresh'
    if active.get(row.project_id, 0) >= (PROJECT_ICE_CAP if lane == ICE and not first else PROJECT_ACTIVE_CAP):
        return 'project_cap'
    return None


def sweep(page=PAGE, max_jobs=MAX_ENQUEUE):
    """One pass of the ordered queue of proof work, at most ``max_jobs`` new validations: undecided KEV matches (``PROOF_KEV``), undecided critical
    matches with an exploit (``PROOF_EXPLOIT``), then the checks (refused drafts written again, CVEs with an undecided host and no check:
    ``cveFeed.proof.check_work``), then the lanes (Fire, Smoke, Ice: every other unproven finding). Nothing is queued for a host that may not be scanned
    (``held``) or in a project no live Sentinel can validate for (``no_scanner``)."""
    page = max(1, min(int(page), PAGE))
    max_jobs = max(1, min(int(max_jobs), MAX_ENQUEUE))
    stats = {'projects': _backfill_projects(), 'fire': 0, 'smoke': 0, 'ice': 0, 'promoted': 0,
             'fresh': 0, 'inflight': 0, 'project_cap': 0, 'failed': 0, 'stale': 0, 'min_gap': 0, 'held': 0, 'no_scanner': 0, 'proof': 0}
    active = _active_counts()
    now = timezone.now()
    ready, seen, holds = {}, set(), {}
    for lane in (*PROOF_STEPS, FIRE, SMOKE, ICE) if validate_all_matches() else (*PROOF_STEPS, FIRE, SMOKE):
        first = lane in PROOF_STEPS
        cursor, _ = HotValidationCursor.objects.get_or_create(lane=lane)
        base = _candidate_rows(lane)
        rows = list(base.filter(pk__gt=cursor.last_pk)[:page])
        if not rows:
            cursor.last_pk = 0
            rows = list(base[:page])
        jobs = _latest_jobs(rows)
        again = stored_pages.rows_again(rows, now)
        held, left = validation_gate.held_reasons(rows), moved(rows) | newly_checkable(rows, now) | set(again)
        last = None
        for row in rows:
            if stats[FIRE] + stats[SMOKE] + stats[ICE] >= max_jobs:
                break  # next sweep starts with the first deferred row
            last = row
            if row.pk in seen:
                continue  # a proof step looked at it a moment ago
            own = tier_for(row) if first else lane
            if first:
                seen.add(row.pk)
            if row.project_id not in ready:
                ready[row.project_id] = validation_gate.scanner_ready(row.project_id)
            if own is not None and (row.pk in held or not ready[row.project_id]):
                reason = held.get(row.pk) or validation_gate.NO_SCANNER
                holds.setdefault(row.project_id, {}).setdefault(reason, set()).add(row.pk)
            result = ('stale' if own is None else 'held' if row.pk in held else 'no_scanner' if not ready[row.project_id]
                      else _settled(row, own, jobs, active, now, first, row.pk in left, again.get(row.pk) == 'person') or enqueue(row, own, first=first))
            if result in stats:
                stats[result] += 1
            elif result == 'queued':
                stats[own] += 1
                stats['proof'] += int(first)
                active[row.project_id] = active.get(row.project_id, 0) + 1
        if lane == PROOF_EXPLOIT and stats['proof'] < max_jobs:  # the urgent matches left room: the checks they lack, before other findings
            from cveFeed import proof
            stats.update(proof.check_work())
        if last is not None:  # the cursor moves once per lane, to the last row looked at (it was moved after every row)
            HotValidationCursor.objects.filter(lane=lane).update(last_pk=last.pk, updated_at=timezone.now())
    validation_gate.say_held({pid: {reason: len(pks) for reason, pks in found.items()} for pid, found in holds.items()}, looked_at=ready)
    return stats
