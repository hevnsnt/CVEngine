"""Health of the AI pipeline and of the CVE loop, in numbers and plain words, from one short lived cached summary.

``summary()`` is what the AI usage page's "AI pipeline" panel, the system status (``get_system_status``: ``system.ai_pipeline``), the auto-tuning
advisor (``advisor_numbers``) and the alerts (``sync_alerts``) read. It holds:

* **Per AI job kind** (``AIJob``): the jobs waiting, the age of the oldest, the answers of the last hour and of the last 24 hours, when the last answer
  came, whether the kind is bulk work (``ai_jobs.BULK_PRIORITY``), and the provider rate limits (HTTP 429) its stages met in the last 24 hours
  (``AIUsage``). ``state`` is ``red`` for a stalled kind (jobs waiting for more than ``STALL`` with no answer in that time), ``amber`` when the
  oldest job waited more than ``SLOW`` or the provider rate limited it, else ``green``.
* **Sentinel kinds paused for refusals**: a kind auto-tuning paused on a Sentinel whose failures there were refusals (``refused:``), which is
  about the task more than the Sentinel.
* **The CVE loop**: the backlog of each stage (CVE guidance records and check drafts waiting for the model, template checks waiting for a
  Sentinel), and for the KEV CVEs published in the last ``KEV_DAYS`` days the time from ingest to the first detection record, the first match on a
  host and the first check (a template check that ran on a matched host, or an AI-written check that passed), plus the KEVs with a matched host and
  no check ``STALL`` after the first match.

Cost: about six grouped queries per build, at most once every ``CACHE_SECONDS`` and only when something reads it (the AI job table is the largest
read, one sequential pass over at most 30 days of jobs). No model call. ``sync_alerts`` runs with the half hourly operations checks
(``reviewer.run_ops_checks``) and keeps one admin notice per condition (``ALERT_CODES``): warnings only, never an emergency, and no email.
"""
import hashlib
import logging
from datetime import timedelta

from django.utils import timezone

logger = logging.getLogger(__name__)

CACHE_KEY = 'cvengine:pipeline-health:v1'
CACHE_SECONDS = 120
STALL = timedelta(hours=24)
SLOW = timedelta(hours=6)
KEV_DAYS = 30
WAITING_LISTED = 10   # KEVs named in the notice
REFUSAL_LOOKBACK = timedelta(hours=8)

KIND_WORDS = {
    'triage': 'Finding triage', 'local_checks': 'Commands to confirm a finding by hand', 'cve_detection': 'CVE guidance',
    'alias_mapping': 'Product name mappings', 'autotune_advice': 'Auto-tuning advice', 'rdp_screenshot': 'Remote desktop screen readings',
    'template_generation': 'Check drafts', 'template_validation': 'Check reviews', 'host_review': 'Host reviews',
    'validation_plan': 'Validation plans', 'nuclei_targeting': 'Template choice for technologies',
}

ALERT_STALLED = 'ai_kind_stalled'
ALERT_PAUSED = 'kind_paused_refusals'
ALERT_KEV = 'kev_no_check'
ALERT_CODES = (ALERT_STALLED, ALERT_PAUSED, ALERT_KEV)
PAGE_LINK = {'href': '/cve/setup/#ai-pipeline', 'label': 'Open the AI pipeline panel'}  # the AI usage page (views.onboarding)


def kind_words(kind):
    return KIND_WORDS.get(kind) or str(kind).replace('_', ' ').capitalize()


def span_words(seconds):
    """A wait in the largest whole unit: '12 minutes', '5 hours', '2 days'."""
    seconds = max(0, int(seconds or 0))
    for size, unit in ((86400, 'day'), (3600, 'hour'), (60, 'minute')):
        if seconds >= size:
            n = seconds // size
            return f'{n} {unit}{"s" if n != 1 else ""}'
    return 'under a minute'


def _hours(delta):
    return round(delta.total_seconds() / 3600, 1) if delta is not None else None


# --------------------------------------------------------------------------------------------------------------------------- the readings

def _ai_kinds(now):
    """One grouped pass over the AI job table, and one over the provider calls that were rate limited in the last day."""
    from django.db.models import Count, Max, Min, Q

    from cveFeed import ai_jobs
    from cveFeed.models import AIJob, AIUsage
    day, hour = now - timedelta(hours=24), now - timedelta(hours=1)
    rows = (AIJob.objects.order_by().values('kind', 'stage')
            .annotate(queued=Count('id', filter=Q(status='queued')), oldest=Min('created_at', filter=Q(status='queued')),
                      answered_hour=Count('id', filter=Q(answered_at__gte=hour)), answered_day=Count('id', filter=Q(answered_at__gte=day)),
                      last=Max('answered_at'), top=Max('priority')))
    limited = dict(AIUsage.objects.filter(started_at__gte=day, error_category='provider_rate_limit').order_by().values_list('stage')
                   .annotate(n=Count('id')))
    kinds = {}
    for r in rows:
        k = kinds.setdefault(r['kind'], {'kind': r['kind'], 'label': kind_words(r['kind']), 'queued': 0, 'oldest': None, 'answered_hour': 0,
                                         'answered_day': 0, 'last': None, 'bulk': False, 'rate_limited_day': 0, 'stages': set()})
        k['queued'] += r['queued']
        k['answered_hour'] += r['answered_hour']
        k['answered_day'] += r['answered_day']
        if r['oldest'] and (k['oldest'] is None or r['oldest'] < k['oldest']):
            k['oldest'] = r['oldest']
        if r['last'] and (k['last'] is None or r['last'] > k['last']):
            k['last'] = r['last']
        k['bulk'] = k['bulk'] or (r['top'] or 0) >= ai_jobs.BULK_PRIORITY
        k['stages'].add(r['stage'])
    out = []
    for k in kinds.values():
        k['rate_limited_day'] = sum(limited.get(stage, 0) for stage in k.pop('stages'))
        waited = now - k['oldest'] if k['oldest'] else None
        silent = now - k['last'] if k['last'] else None
        stalled = bool(k['queued'] and waited and waited > STALL and (silent is None or silent > STALL))
        state = 'red' if stalled else 'amber' if (waited and waited > SLOW) or k['rate_limited_day'] else 'green'
        if not k['queued'] and not k['answered_day']:
            continue  # nothing waits and nothing was answered today: not a row worth a line
        parts = [f"{k['queued']:,} waiting" + (f", oldest {span_words(waited.total_seconds())}" if waited else ''),
                 f"{k['answered_day']:,} answered in the last 24 hours"]
        if stalled:
            parts.append('no answer for ' + (span_words(silent.total_seconds()) if silent else 'as long as the jobs are kept'))
        if k['rate_limited_day']:
            parts.append(f"{k['rate_limited_day']:,} refused by the provider's rate limit")
        out.append({'kind': k['kind'], 'label': k['label'], 'queued': k['queued'], 'oldest_hours': _hours(waited),
                    'answered_last_hour': k['answered_hour'], 'answered_last_day': k['answered_day'],
                    'last_answer_hours_ago': _hours(silent), 'bulk': k['bulk'], 'rate_limited_last_day': k['rate_limited_day'],
                    'stalled': stalled, 'state': state, 'line': f"{k['label']}: " + ', '.join(parts)})
    order = {'red': 0, 'amber': 1, 'green': 2}
    out.sort(key=lambda r: (order[r['state']], -r['queued'], r['kind']))
    return out, sum(limited.values())


def _paused_for_refusals(now):
    """The Sentinel kinds auto-tuning paused that are still paused, where the failures on that Sentinel were refusals."""
    from django.db.models import Count

    from agentapi import sentinel_policy
    from agentapi.models import Agent, SentinelTask
    paused = []
    for agent in Agent.objects.filter(kind='scanner').only('id', 'name', 'managed_settings'):
        for kind, entry in sentinel_policy.active_pauses(agent, now).items():
            if str(entry.get('by') or '') == 'auto-tuning':
                paused.append((agent, kind, entry))
    if not paused:
        return []
    refused = {(a, k): n for a, k, n in SentinelTask.objects.filter(
        status='failed', error__startswith='refused:', finished_at__gte=now - REFUSAL_LOOKBACK,
        agent_id__in={a.pk for a, _k, _e in paused}).order_by().values_list('agent_id', 'kind').annotate(n=Count('id'))}
    out = []
    for agent, kind, entry in paused:
        n = refused.get((agent.pk, kind), 0)
        if n:
            out.append({'sentinel': agent.name, 'agent_id': agent.pk, 'kind': kind, 'label': sentinel_policy.label(kind), 'refusals': n,
                        'until': entry['until'].isoformat() if hasattr(entry.get('until'), 'isoformat') else str(entry.get('until') or '')})
    return out


def _median(values):
    values = sorted(v for v in values if v is not None)
    if not values:
        return None
    mid = len(values) // 2
    return round(values[mid] if len(values) % 2 else (values[mid - 1] + values[mid]) / 2, 1)


def _kev_loop(now):
    """The KEV CVEs published in the last ``KEV_DAYS`` days: one query with a subquery per stage (each by the CVE's own index)."""
    from django.db.models import Min, OuterRef, Subquery

    from cveFeed.models import CVEDetection, CVEEntry, CVEMatch, GeneratedTemplate

    def first(model, field, **where):
        return Subquery(model.objects.filter(cve_entry=OuterRef('pk'), **where).order_by().values('cve_entry')
                        .annotate(at=Min(field)).values('at')[:1])
    rows = list(CVEEntry.objects.filter(kev=True, published_at__gte=now - timedelta(days=KEV_DAYS)).order_by()
                .annotate(record=first(CVEDetection, 'created_at'), match=first(CVEMatch, 'created_at'),
                          tested=first(CVEMatch, 'template_tested_at'), passed=first(GeneratedTemplate, 'validated_at', status='valid'))
                .values('pk', 'cve_id', 'created_at', 'local_only', 'record', 'match', 'tested', 'passed'))

    def hours(start, end):
        return max(0.0, (end - start).total_seconds() / 3600) if start and end else None
    with_record = with_match = with_check = 0
    to_record, to_match, to_check, waiting = [], [], [], []
    for r in rows:
        check = min([t for t in (r['tested'], r['passed']) if t], default=None)
        with_record += bool(r['record'])
        with_match += bool(r['match'])
        with_check += bool(check)
        to_record.append(hours(r['created_at'], r['record']))
        to_match.append(hours(r['created_at'], r['match']))
        to_check.append(hours(r['created_at'], check))
        if r['match'] and not check and not r['local_only'] and now - r['match'] > STALL:
            waiting.append(r)
    waiting.sort(key=lambda r: r['match'])
    named, outside = _checkable(waiting)
    return {'days': KEV_DAYS, 'kev': len(rows), 'with_record': with_record, 'with_match': with_match, 'with_check': with_check,
            'median_hours_to_record': _median(to_record), 'median_hours_to_match': _median(to_match), 'median_hours_to_check': _median(to_check),
            'matched_without_check': [{'cve_id': r['cve_id'], 'matched_hours_ago': _hours(now - r['match'])} for r in named],
            'matched_without_check_count': len(named), 'not_checkable_from_outside': outside}


def _checkable(rows):
    """``rows`` split into the KEVs a check from outside could decide and the count of those whose record says it cannot (a version match is
    their check, ``templategen.skip_draft_reason``): those end as likely rows by design and are not a stall."""
    if not rows:
        return [], 0
    from cveFeed import outside_checks, templategen
    from cveFeed.models import CVEEntry
    by_pk = {e.pk: e for e in CVEEntry.objects.filter(pk__in=[r['pk'] for r in rows]).select_related('detection')}
    keep, outside = [], 0
    for r in rows:
        entry = by_pk.get(r['pk'])
        reason = templategen.skip_draft_reason(entry) if entry is not None else ''
        known = outside_checks.entry(entry.cve_id) if entry is not None else None
        if known and not outside_checks.can_prove(known):  # nothing outside can prove it, whatever its record says (the check bank)
            reason = known['why']
        if reason and reason != templategen.NO_RECORD_REASON:  # a KEV still waiting for its record is a stall, not a version match by design
            outside += 1
        else:
            keep.append(r)
    return keep, outside


def _stage_backlog(kinds):
    from agentapi.models import SentinelTask
    queued = {k['kind']: k['queued'] for k in kinds}
    return {'cve_guidance_waiting': queued.get('cve_detection', 0), 'check_drafts_waiting': queued.get('template_generation', 0),
            'check_reviews_waiting': queued.get('template_validation', 0),
            'template_checks_waiting': SentinelTask.objects.filter(kind='nuclei_validate', status='queued').count()}


def build(now=None):
    """The summary, read now (no cache)."""
    now = now or timezone.now()
    kinds, limited = _ai_kinds(now)
    paused = _paused_for_refusals(now)
    kev = _kev_loop(now)
    stages = _stage_backlog(kinds)
    stalled = [k for k in kinds if k['stalled'] and k['bulk']]
    if any(k['state'] == 'red' for k in kinds) or paused or kev['matched_without_check_count']:
        state = 'red'
    elif any(k['state'] == 'amber' for k in kinds):
        state = 'amber'
    else:
        state = 'green'
    kev_line = (f"KEVs of the last {KEV_DAYS} days: {kev['kev']:,}, {kev['with_match']:,} matched a host, {kev['with_check']:,} checked"
                + (f", median {span_words(kev['median_hours_to_check'] * 3600)} from ingest to the first check" if kev['median_hours_to_check'] is not None else '')
                + (f"; {kev['matched_without_check_count']:,} matched more than a day ago with no check yet" if kev['matched_without_check_count'] else ''))
    return {'at': now.isoformat(), 'state': state, 'kinds': kinds, 'rate_limited_last_day': limited, 'paused_for_refusals': paused,
            'stages': stages, 'kev': kev, 'kev_line': kev_line, 'stalled_bulk_kinds': [k['kind'] for k in stalled],
            'cache_seconds': CACHE_SECONDS}


def summary(now=None):
    """The cached summary (``CACHE_SECONDS``), built on the first read after it ran out. Never raises: an unreadable table gives ``{'error'}``."""
    from django.core.cache import cache
    try:
        cached = cache.get(CACHE_KEY)
    except Exception:  # noqa: BLE001 - a cache outage builds it again
        cached = None
    if cached is not None:
        return cached
    try:
        value = build(now)
    except Exception:  # noqa: BLE001 - a page or a status never fails for this panel
        logger.warning('AI pipeline health could not be read', exc_info=True)
        return {'error': 'the AI pipeline numbers could not be read', 'state': 'unknown', 'kinds': []}
    try:
        cache.set(CACHE_KEY, value, CACHE_SECONDS)
    except Exception:  # noqa: BLE001
        pass
    return value


def forget():
    from django.core.cache import cache
    try:
        cache.delete(CACHE_KEY)
    except Exception:  # noqa: BLE001
        pass


def advisor_numbers(value=None):
    """The summary in the few numbers the auto-tuning advisor reads (no names of hosts, only kinds and counts)."""
    value = value if value is not None else summary()
    if value.get('error'):
        return {'unknown': value['error']}
    kev = value.get('kev') or {}
    return {'kinds': {k['kind']: {'waiting': k['queued'], 'oldest_hours': k['oldest_hours'], 'answered_last_hour': k['answered_last_hour'],
                                  'answered_last_day': k['answered_last_day'], 'bulk': k['bulk'], 'rate_limited_last_day': k['rate_limited_last_day'],
                                  'stalled': k['stalled']} for k in value.get('kinds') or []},
            'rate_limited_last_day': value.get('rate_limited_last_day', 0), 'stages': value.get('stages') or {},
            'sentinel_kinds_paused_for_refusals': len(value.get('paused_for_refusals') or []),
            'kev': {k: kev.get(k) for k in ('kev', 'with_record', 'with_match', 'with_check', 'median_hours_to_record', 'median_hours_to_match',
                                            'median_hours_to_check', 'matched_without_check_count')}}


def notes(value=None):
    """The red conditions as plain lines for the system status notes."""
    value = value if value is not None else summary()
    return [text for _code, _title, text in _conditions(value)]


# --------------------------------------------------------------------------------------------------------------------------- the notices

def _conditions(value):
    """``[(code, title, detail)]`` for every condition that holds now."""
    out = []
    if value.get('error'):
        return out
    stalled = [k for k in value.get('kinds') or [] if k['stalled'] and k['bulk']]
    if stalled:
        out.append((ALERT_STALLED, 'AI work of a kind has had no answer for a day',
                    '; '.join(k['line'] for k in stalled[:6]) + '. The model answers the urgent kinds first; a kind with no answer for a day '
                    'means the share of each hand out kept for bulk work, a stage limit or the provider rate limit holds it back.'))
    paused = value.get('paused_for_refusals') or []
    if paused:
        out.append((ALERT_PAUSED, 'A Sentinel task kind is paused after refusals',
                    '; '.join(f"{p['label']} on {p['sentinel']} after {p['refusals']} refusals" for p in paused[:6])
                    + '. A refusal is usually about the task (a template the Sentinel rules do not allow), not the Sentinel: the pause ends by itself.'))
    kev = value.get('kev') or {}
    waiting = kev.get('matched_without_check') or []
    if kev.get('matched_without_check_count'):
        names = ', '.join(w['cve_id'] for w in waiting[:WAITING_LISTED])
        more = kev['matched_without_check_count'] - min(len(waiting), WAITING_LISTED)
        out.append((ALERT_KEV, 'A KEV CVE matched a host and has no check after a day',
                    f"{names}{f' and {more} more' if more > 0 else ''}: matched a host more than a day ago and no template check has run "
                    'and no AI-written check has passed yet. The CVE page shows what is waiting.'))
    return out


def sync_alerts(now=None, value=None):
    """Open, refresh or resolve one admin notice per condition (warnings only; shown in the status strip, never emailed). Returns the codes open."""
    try:
        from cveFeed import ai_jobs, reviewer
        from cveFeed.models import AdminAlert
        now = now or timezone.now()
        value = value if value is not None else summary(now)
        if value.get('error'):
            return []
        found = {code: (title, detail) for code, title, detail in _conditions(value)}
        if ALERT_STALLED in found and not ai_jobs.serving()[0]:
            found.pop(ALERT_STALLED)  # the queue is not served at all (off, the money limit): the AI notice already says why, once
        for code in ALERT_CODES:
            alert = AdminAlert.objects.filter(code=code, resolved_at__isnull=True).first()
            if code not in found:
                if alert is not None:
                    AdminAlert.objects.filter(pk=alert.pk).update(resolved_at=now)
                continue
            title, detail = found[code]
            digest = hashlib.sha1(f'{code}|{reviewer.plain_text(detail)}'.encode()).hexdigest()[:20]
            facts = {'link': PAGE_LINK}
            if alert is None:
                AdminAlert.objects.create(code=code, severity='warning', title=title, detail=detail[:4000], facts=facts, digest=digest,
                                          first_seen=now, last_seen=now, **reviewer.carried_dismissal(code, digest, 'warning', now))
            else:
                AdminAlert.objects.filter(pk=alert.pk).update(title=title, detail=detail[:4000], facts=facts, digest=digest, last_seen=now)
        return sorted(found)
    except Exception:  # noqa: BLE001 - the operations checks never fail for these notices
        logger.warning('AI pipeline notices could not be brought up to date', exc_info=True)
        return []
