"""What the AI work came to: decisions reached, and what each one cost (docs/AI-USAGE.md, "Effectiveness").

A call is activity. A flaw that was open and is now proven or ruled out is a result. ``settle`` keeps one row per flaw that was ever open: one CVE on one
host (``FindingDecision``, keyed by ``flaw_key``, so a rescan's new copy is the same row, and so is the same CVE read once from a port and once from a page) and
writes when it was decided. So:

* proven means what it means on every page: ``cveFeed.proof.shown_q``. A check's stored result is never read as proof here by itself;
* a proof read again tomorrow is not a second decision, and it stands when its check did not run again. It is taken back when the rule says that what the
  check stored shows no flaw now (the host left the address, the check only read a version);
* a match that was outside the range from the start was never an open question, and is never counted;
* the findings already decided when the counting began have no date and are in no window.

``effectiveness`` puts the AI calls of a project beside its decisions for the last 1, 7 and 30 days. ``hourly`` writes one line per project and hour
to the activity feed. Nothing here calls a model or a host.
"""
import logging
from collections import Counter
from datetime import timedelta
from decimal import Decimal

from django.utils import timezone

logger = logging.getLogger(__name__)

OPEN, PROVEN, RULED_OUT, BY_PERSON = 'open', 'proven', 'ruled_out', 'by_person'  # by_person: a person closed it, which is no result of the AI work
NOT_SHOWN = 'not_shown'    # open, and what a check stored shows no flaw on the host as it is now: a proof counted for it is taken back
FLAP = timedelta(days=7)   # a finding ruled out, open again and ruled out again within this is one decision, not two
PERIODS = (1, 7, 30)
KEEP = timedelta(days=60)  # a finding no scan reports any more is forgotten this long after its decision
FACTS_READ = 3000          # open findings whose missing fact is read at most, the KEV ones first
FRESH = 300                # seconds an answer is shared
HOUR_CLAIM = 3500          # seconds between two hourly passes
FACT_WORDS = {
    'version': 'the product version', 'affected_versions': 'which versions the advisory means', 'windows_build': 'the installed Windows update',
    'java_version': 'the Java version', 'runtime_version': 'the runtime version', 'exact_build': 'the exact build',
    'bundled_version': 'the version of a bundled component', 'installed_package': 'the package installed on the host',
    'feature': 'whether a feature is on', 'flaw': 'a check of the flaw itself',
}


# ------------------------------------------------------------------------------------------------------------- the decisions

def _current(project_id):
    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import CVEMatch
    return CVEMatch.objects.filter(subdomain__target_domain__project_id=project_id).exclude(finding_key='').filter(latest_scan_q('subdomain__'))


def flaw_key(project_id, host, cve_id):
    """One CVE on one host, as one key: what a person reads as one flaw. ``CVEMatch.finding_key`` also holds the source and the product, so a CVE seen on a
    port and in a page has two of those, and one decision about it was counted twice."""
    from cveFeed.finding_key import cve_key
    return cve_key(project_id, host, cve_id, '', '')


def _states(project_id):
    """``{flaw key: state}`` of the project's current CVE matches, by the rules of ``cveFeed.proof``. Of several matches of one flaw, a proof wins, then an
    open question: it is ruled out when none is left open."""
    from django.db.models import Case, CharField, Q, Value, When
    from cveFeed import proof, templategen
    known = proof.known(_current(project_id))
    # a finding the AI reviewer closed as a false positive is decided too (``proof.ruled_q`` counts only a person's); one a person closed is the person's
    false = Q(remediation_status='false_positive')
    by_person = false & Q(remediation_by__isnull=False)
    rank, found = {BY_PERSON: 0, RULED_OUT: 1, OPEN: 2, NOT_SHOWN: 3, PROVEN: 4}, {}
    rows = _current(project_id).annotate(decision=Case(
        When(proof.shown_q(known=known), then=Value(PROVEN)), When(by_person, then=Value(BY_PERSON)),
        When(proof.ruled_q(known=known) | false, then=Value(RULED_OUT)),
        When(proof.flagged_q() | Q(template_result__in=sorted(templategen.UNPROVEN_RESULTS.values())), then=Value(NOT_SHOWN)),
        default=Value(OPEN), output_field=CharField()))
    for host, cve_id, state in rows.order_by().values_list('subdomain__name', 'cve_entry__cve_id', 'decision').iterator(chunk_size=5000):
        key = flaw_key(project_id, host, cve_id)
        if key not in found or rank[state] > rank[found[key]]:
            found[key] = state
    return found


def settle(project_id, now=None):
    """Bring the decisions of one project up to date. Returns ``{'proven', 'ruled_out'}``: how many were reached since the last pass. A finding that
    opens again keeps the date it was ruled out, so ruling it out once more within ``FLAP`` is the same decision."""
    from cveFeed.models import FindingDecision
    now = now or timezone.now()
    current = _states(project_id)
    mine = FindingDecision.objects.filter(project_id=project_id)
    known = {key: (pk, state, at) for pk, key, state, at in mine.values_list('pk', 'key', 'state', 'decided_at').iterator(chunk_size=5000)}
    began = bool(known)  # the first pass only writes down how things stand
    new, moved, reached = [], {}, Counter()
    for key, state in current.items():
        if key not in known:
            state = OPEN if state == NOT_SHOWN else state
            if state in (OPEN, PROVEN):  # ruled out from the start: it never was a question
                at = now if began and state == PROVEN else None
                new.append(FindingDecision(project_id=project_id, key=key, state=state, decided_at=at))
                reached[state] += at is not None
            continue
        pk, before, at = known[key]
        if before == PROVEN and state == OPEN:  # a check that did not run again takes no proof back
            continue
        state = OPEN if state == NOT_SHOWN else state
        if state == before:
            continue
        again = state == RULED_OUT and before == OPEN and at is not None and now - at < FLAP
        moved.setdefault((state, again or state == OPEN), []).append(pk)
        reached[state] += state != OPEN and not again
    FindingDecision.objects.bulk_create(new, batch_size=2000, ignore_conflicts=True)
    for (state, keep_date), ids in moved.items():
        for start in range(0, len(ids), 2000):
            mine.filter(pk__in=ids[start:start + 2000]).update(state=state, **({} if keep_date else {'decided_at': now}))
    gone = [pk for key, (pk, _state, _at) in known.items() if key not in current]
    for start in range(0, len(gone), 2000):
        batch = mine.filter(pk__in=gone[start:start + 2000])
        batch.filter(state=OPEN).delete()
        batch.filter(decided_at__lt=now - KEEP).delete()
    return {PROVEN: reached[PROVEN], RULED_OUT: reached[RULED_OUT]}


def waiting(project_id):
    """What the open findings wait for: ``{'findings', 'read', 'facts': [{'fact', 'text', 'findings', 'by_a_person'}]}``, the most common fact first.
    The fact is the one the finding itself names (``proof.decide``). At most ``FACTS_READ`` are read, KEV first; ``findings`` counts all."""
    from django.db.models import Value
    from cveFeed import proof
    undecided = proof.facet_q('might_be_affected', known=proof.known(_current(project_id)))
    rows = _current(project_id).filter(undecided, remediation_status__in=('open', 'in_progress'))
    total = rows.count()
    rows = rows.annotate(proof_facet=Value('might_be_affected'))  # what the filter just said: no row asks the rule again for itself
    facts, on_host = Counter(), Counter()
    read = rows.select_related('cve_entry', 'subdomain__target_domain', 'triage').order_by('-cve_entry__kev', '-id')[:FACTS_READ]
    seen = 0
    for match in read:
        seen += 1
        state = proof.decide(match, getattr(match, 'triage', None), proof.LIGHT)
        if state['fact']:
            facts[state['fact']['key']] += 1
            on_host[state['fact']['key']] += (state['check'] or {}).get('by') == 'host'
    return {'findings': total, 'read': seen,
            'facts': [{'fact': key, 'text': FACT_WORDS.get(key, key.replace('_', ' ')), 'findings': n, 'by_a_person': on_host[key]}
                      for key, n in facts.most_common()]}


def versions_learned(project_id, since):
    """Service versions read for the first time since ``since``: distinct host, port and product."""
    from cveFeed.models import ProbeObservation
    return (ProbeObservation.objects.filter(project_id=project_id, first_seen__gte=since, outcome='found').exclude(version='')
            .order_by().values('host', 'port', 'product').distinct().count())


def checks_written(project_id, since):
    """The AI-written checks since ``since`` for the CVEs this project's current hosts have a match of: written, and what became of them. A check
    belongs to its CVE and serves every project, so the server's total would tell one organization how much another's hosts caused."""
    from django.db.models import Count, Q
    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import CVEMatch, GeneratedTemplate
    G, ended = GeneratedTemplate, Q(validated_at__gte=since)
    ours = CVEMatch.objects.filter(subdomain__target_domain__project_id=project_id).filter(latest_scan_q('subdomain__')).order_by()
    recent = list(G.objects.filter(Q(created_at__gte=since) | ended).values_list('cve_entry_id', flat=True).distinct())
    mine = set(ours.filter(cve_entry_id__in=recent).values_list('cve_entry_id', flat=True)) if recent else set()
    return G.objects.filter(cve_entry_id__in=mine).aggregate(
        written=Count('id', filter=Q(created_at__gte=since)), passed=Count('id', filter=ended & Q(status=G.STATUS_VALID)),
        refused=Count('id', filter=ended & Q(status=G.STATUS_INVALID)), expired=Count('id', filter=ended & Q(status=G.STATUS_EXPIRED)))


# ------------------------------------------------------------------------------------------------------------- the calls

def spend_by_stage(ledger, rates=None):
    """Calls, failed calls, tokens and list price of the ``AIUsage`` rows ``ledger``, one row per stage, the most calls first. ``usd`` is None when
    a model of the stage has no price on the usage page (nothing is guessed); ``unpriced_calls`` counts those calls."""
    from django.db.models import Count, Q, Sum
    from cveFeed import ai_usage
    from cveFeed.models import AIPriceRate
    if rates is None:
        rates = {(r.provider, r.model): r for r in AIPriceRate.objects.all()}
    flex = Q(service_tier='flex')
    grouped = ledger.order_by().values('stage', 'provider', 'model', 'actual_model').annotate(
        calls=Count('id'), failed=Count('id', filter=Q(status='failed')), flex_calls=Count('id', filter=flex),
        missing=Count('id', filter=Q(status='succeeded') & (Q(input_tokens__isnull=True) | Q(output_tokens__isnull=True))),
        **{name: Sum(f'{name}_tokens') for name in ('input', 'output', 'cache_read', 'cache_write')},
        **{f'flex_{name}': Sum(f'{name}_tokens', filter=flex) for name in ('input', 'output', 'cache_read', 'cache_write')})
    stages = {}
    for g in grouped:
        row = stages.setdefault(g['stage'], {'stage': g['stage'], 'calls': 0, 'failed': 0, 'tokens': 0, 'unpriced_calls': 0, 'cost': Decimal(0)})
        price = ai_usage._price_for(g['provider'], g['actual_model'] or g['model'], rates) or ai_usage._price_for(g['provider'], g['model'], rates)
        used = {name: g[name] or 0 for name in ('input', 'output', 'cache_read', 'cache_write')}
        listed = ai_usage.price_row(ai_usage._fresh_input(g['provider'], used), price) if any(used.values()) else '0'
        row['calls'] += g['calls']
        row['failed'] += g['failed']
        row['tokens'] += sum(used.values()) if g['provider'] == 'anthropic' else used['input'] + used['output']
        if listed is None:
            row['unpriced_calls'] += g['calls']
            continue
        row['unpriced_calls'] += g['missing']
        row['cost'] += Decimal(listed)
        if g['flex_calls']:
            half = {name: g[f'flex_{name}'] or 0 for name in used}
            row['cost'] -= Decimal(ai_usage.price_row(ai_usage._fresh_input(g['provider'], half), price) or 0) * (1 - ai_usage.FLEX_FACTOR)
    out = []
    for row in sorted(stages.values(), key=lambda r: (-r['calls'], r['stage'])):
        cost = row.pop('cost')
        out.append({**row, 'usd': None if row['unpriced_calls'] == row['calls'] else _usd(cost)})
    return out


def _usd(amount):
    return str(Decimal(amount).quantize(Decimal('0.0001')))


def _total(stages):
    """``(calls, usd or None, unpriced calls)`` of ``spend_by_stage`` rows."""
    calls, unpriced = sum(s['calls'] for s in stages), sum(s['unpriced_calls'] for s in stages)
    priced = [Decimal(s['usd']) for s in stages if s['usd'] is not None]
    return calls, _usd(sum(priced, Decimal(0))) if priced or not calls else None, unpriced


def repairs(project_id, since):
    """How often a host review had to be asked a second time, and why (``host_review.validate``'s fixed wording), and what was put right without
    a call. The number this shows is the one to watch when the prompt, the schema or the model changes."""
    from cveFeed.models import AIJob
    asked, again, reasons, adjusted = 0, 0, Counter(), Counter()
    rows = AIJob.objects.filter(kind='host_review', project_id=project_id, finished_at__gte=since, status__in=('applied', 'failed'))
    for attempt, context in rows.order_by('-id').values_list('attempt', 'context')[:5000]:
        asked += 1
        again += attempt > 1
        if (context or {}).get('repair_reason'):
            reasons[context['repair_reason']] += 1
        adjusted.update({k: v for k, v in ((context or {}).get('adjusted') or {}).items() if isinstance(v, int)})
    return {'host_reviews': asked, 'asked_twice': again, 'share': round(again / asked, 3) if asked else None,
            'reasons': [{'reason': r, 'count': n} for r, n in reasons.most_common(5)], 'put_right': dict(adjusted)}


# ------------------------------------------------------------------------------------------------------------- the measure

def effectiveness(project_id, now=None, shared=False):
    """The effectiveness of the AI work of one project (see the module docstring), shared for ``FRESH`` seconds. ``shared``: also the calls that belong
    to no project (a CVE's record serves all of them), for the administrator only: they say what the whole server spends."""
    from django.core.cache import cache
    key = f'cvengine:ai-effectiveness:{project_id}:{int(shared)}'
    held = cache.get(key) if now is None else None
    if held is None:
        held = _effectiveness(project_id, now or timezone.now(), shared)
        cache.set(key, held, FRESH)
    return held


def _effectiveness(project_id, now, shared):
    from django.db.models import Count, Min, Q
    from cveFeed.models import AIPriceRate, AIUsage, FindingDecision
    rates = {(r.provider, r.model): r for r in AIPriceRate.objects.all()}
    mine = FindingDecision.objects.filter(project_id=project_id)
    periods = []
    for days in PERIODS:
        since = now - timedelta(days=days)
        stages = spend_by_stage(AIUsage.objects.filter(project_id=project_id, started_at__gte=since), rates)
        calls, usd, unpriced = _total(stages)
        reached = mine.filter(decided_at__gte=since).aggregate(proven=Count('id', filter=Q(state=PROVEN)), ruled_out=Count('id', filter=Q(state=RULED_OUT)))
        decided = reached['proven'] + reached['ruled_out']
        row = {'days': days, 'calls': calls, 'usd': usd, 'unpriced_calls': unpriced, 'stages': stages, 'proven': reached['proven'],
               'ruled_out': reached['ruled_out'], 'decisions': decided, 'calls_per_decision': round(calls / decided, 1) if decided else None,
               # part of the calls has no price: the cost per decision would be too low by an amount nobody knows, so none is given
               'usd_per_decision': _usd(Decimal(usd) / decided) if decided and usd is not None and not unpriced else None,
               'versions_learned': versions_learned(project_id, since), 'repairs': repairs(project_id, since)}
        if shared:
            row['shared_stages'] = spend_by_stage(AIUsage.objects.filter(project__isnull=True, started_at__gte=since), rates)
        periods.append(row)
    since = mine.aggregate(at=Min('created_at'))['at']
    return {'counted_since': since.isoformat() if since else None, 'periods': periods, 'needs_a_fact': waiting(project_id),
            'note': 'A decision is a finding that was open and is now proven or ruled out, counted once; what a person closed is not one. Cost is the list price '
                    'of the calls made for this project; work every project shares (the record of a CVE) is not in it.'}


# ------------------------------------------------------------------------------------------------------------- the feed

def _many(n, one, more=None):
    return f'{n:,} {one if n == 1 else more or one + "s"}'


def line(counts, facts):
    """The one sentence of an hour: what was decided first, what is still missing last."""
    said = [_many(counts['proven'], 'finding') + ' proven', f'{counts["ruled_out"]:,} ruled out', _many(counts['versions'], 'version') + ' learned']
    text = 'Last hour: ' + ', '.join(said)
    checks = counts['checks']
    if any(checks[k] for k in ('written', 'passed', 'refused', 'expired')):
        text += f'; checks: {checks["written"]:,} written, {checks["passed"]:,} passed, {checks["refused"] + checks["expired"]:,} refused'
    if facts:
        text += '; still missing: ' + ', '.join(f'{f["text"]} ({f["findings"]:,})' for f in facts[:3])
    return f'{text}; {_many(counts["calls"], "AI call")}'


def hourly(now=None):
    """Settle every project and write its line for the last hour. A project where nothing was decided, learned or asked gets none."""
    from cveFeed import activity
    from cveFeed.models import AIUsage
    from dashboard.models import Project
    now = now or timezone.now()
    since, out = now - timedelta(hours=1), {'projects': 0, 'proven': 0, 'ruled_out': 0}
    for project_id in Project.objects.order_by('id').values_list('id', flat=True):
        try:
            reached = settle(project_id, now)
            checks = checks_written(project_id, since)
            counts = {**reached, 'versions': versions_learned(project_id, since), 'checks': checks,
                      'calls': AIUsage.objects.filter(project_id=project_id, started_at__gte=since).count()}
            out['proven'] += reached['proven']
            out['ruled_out'] += reached['ruled_out']
            if not (counts['proven'] or counts['ruled_out'] or counts['versions'] or counts['calls'] or any(checks.values())):
                continue
            needs = waiting(project_id)
            activity.log('confirm', line(counts, needs['facts']), project=project_id, rollup={**counts, 'needs_a_fact': needs['findings']}, ai_outcomes=True)
            out['projects'] += 1
        except Exception:  # noqa: BLE001 - one project must not cost the others their line
            logger.exception('AI outcomes: project %s could not be summed up', project_id)
    return out
