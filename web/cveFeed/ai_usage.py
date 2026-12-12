"""Read-only AI attempt accounting and operator supplied price estimates."""
from datetime import timedelta
from decimal import Decimal

from django.db.models import Avg, Count, Q, Sum
from django.db.models.functions import TruncDate
from django.utils import timezone


def plain_failure(category, stop_reason=''):
    from cvengine.ai_providers import plain_failure as say
    return say(category, stop_reason, fix=True)


def _iso(value):
    return value.isoformat() if value else None


def _estimate(row, rate):
    if not rate or row['input_sum'] is None or row['output_sum'] is None:
        return None
    cached = row['cache_read_sum'] or 0
    written = row['cache_write_sum'] or 0
    if cached and rate.cache_read_per_million_usd is None:
        return None
    if written and rate.cache_write_per_million_usd is None:
        return None
    # OpenAI's prompt_tokens includes cached tokens; Anthropic's input_tokens does not.
    ordinary = row['input_sum'] if row['provider'] == 'anthropic' else max(0, row['input_sum'] - cached)
    amount = (Decimal(ordinary) * rate.input_per_million_usd
              + Decimal(row['output_sum']) * rate.output_per_million_usd
              + Decimal(cached) * (rate.cache_read_per_million_usd or 0)
              + Decimal(written) * (rate.cache_write_per_million_usd or 0)) / Decimal(1_000_000)
    return str(amount.quantize(Decimal('0.000001')))


def _templates():
    """The AI-written checks by outcome, with the plain reasons of rejections (the system validates them itself: cveFeed.templatevalidate)."""
    from cveFeed import templatevalidate
    return templatevalidate.summary()


_MILLION = Decimal(1_000_000)


def _price_for(provider, model, db_rates):
    """One model's rates as ``{input, output, cache_read, cache_write}`` from a price entered on the usage page (``AIPriceRate``), or None. No
    price ships with the product: the operator enters their own, and an unpriced model shows tokens only."""
    rate = db_rates.get((provider, model))
    if rate is None:
        return None
    return {'input': rate.input_per_million_usd, 'output': rate.output_per_million_usd,
            'cache_read': rate.cache_read_per_million_usd, 'cache_write': rate.cache_write_per_million_usd}


def price_row(totals, price):
    """List-price USD (string, 6 places) of ``totals`` (``input``, ``output``, ``cache_read``, ``cache_write`` token sums) at ``price``, or None
    when there is no price, or cached tokens were used and the price has no cache rate. Anthropic's input_tokens excludes the cached ones."""
    if not price:
        return None
    read, wrote = totals['cache_read'] or 0, totals['cache_write'] or 0
    if (read and price['cache_read'] is None) or (wrote and price['cache_write'] is None):
        return None
    amount = (Decimal(totals['input'] or 0) * price['input'] + Decimal(totals['output'] or 0) * price['output']
              + Decimal(read) * (price['cache_read'] or 0) + Decimal(wrote) * (price['cache_write'] or 0)) / _MILLION
    return str(amount.quantize(Decimal('0.000001')))


def cache_read_share(totals):
    """Cached tokens read as a share of every prompt token (fresh input + cache read + cache write), 0 to 1, or None when there were none."""
    total = (totals['input'] or 0) + (totals['cache_read'] or 0) + (totals['cache_write'] or 0)
    return round((totals['cache_read'] or 0) / total, 4) if total else None


COST_ROWS_MAX = 1000  # rows of ``cost_by_stage_day`` the usage API sends at most (30 days of 13 stages and 2 models is about 320)


def _fresh_input(provider, totals):
    """``totals`` with ``input`` holding only the input that was not read from the cache: OpenAI's prompt_tokens counts the cached tokens too,
    Anthropic's input_tokens does not."""
    if provider == 'anthropic':
        return totals
    return {**totals, 'input': max(0, (totals['input'] or 0) - (totals['cache_read'] or 0))}


FLEX_FACTOR = Decimal('0.5')  # a call the provider billed at its Flex tier costs half the listed rates (OpenAI and Azure OpenAI)


def cost_by_stage_day(days=7, provider=None, rates=None, limit=None):
    """The cost view: one row per (day, stage, provider, model) of the ledger, newest day first: calls, failed calls, input, output, reasoning,
    cache-read and cache-write tokens, ``cache_read_share`` and ``list_usd`` at the price entered on the usage page (None when there is none),
    with a call the provider billed at its Flex tier priced at half. Every provider is shown (``provider`` limits it to one). Only calls with
    token counts are priced; ``unpriced_calls`` counts the rest. Read-only; one grouped query. ``rates``: every ``AIPriceRate`` by
    ``(provider, model)`` when the caller already read them. ``limit``: at most this many rows, the newest days first."""
    from cveFeed.models import AIPriceRate, AIUsage

    cutoff = timezone.now() - timedelta(days=days)
    if rates is None:
        stored = AIPriceRate.objects.all() if provider is None else AIPriceRate.objects.filter(provider=provider)
        rates = {(r.provider, r.model): r for r in stored}
    ledger = AIUsage.objects.filter(started_at__gte=cutoff)
    if provider is not None:
        ledger = ledger.filter(provider=provider)
    flex = Q(service_tier='flex')
    grouped = (ledger.annotate(day=TruncDate('started_at')).values('day', 'stage', 'provider', 'model', 'actual_model')
               .annotate(calls=Count('id'), failed=Count('id', filter=Q(status='failed')),
                         missing=Count('id', filter=Q(input_tokens__isnull=True) | Q(output_tokens__isnull=True)),
                         input=Sum('input_tokens'), output=Sum('output_tokens'), reasoning=Sum('reasoning_tokens'),
                         cache_read=Sum('cache_read_tokens'), cache_write=Sum('cache_write_tokens'),
                         flex_calls=Count('id', filter=flex), flex_input=Sum('input_tokens', filter=flex), flex_output=Sum('output_tokens', filter=flex),
                         flex_cache_read=Sum('cache_read_tokens', filter=flex), flex_cache_write=Sum('cache_write_tokens', filter=flex))
               .order_by('-day', 'stage', 'provider', 'model', 'actual_model'))
    if limit is not None:
        grouped = grouped[:limit]
    rows = []
    for g in grouped:
        model = g['actual_model'] or g['model']
        price = _price_for(g['provider'], model, rates) or (_price_for(g['provider'], g['model'], rates) if g['actual_model'] else None)
        listed = price_row(_fresh_input(g['provider'], g), price)
        if listed is not None and g['flex_calls']:
            flex_part = price_row(_fresh_input(g['provider'], {'input': g['flex_input'], 'output': g['flex_output'], 'cache_read': g['flex_cache_read'],
                                                               'cache_write': g['flex_cache_write']}), price) or '0'
            listed = str((Decimal(listed) - Decimal(flex_part) * (1 - FLEX_FACTOR)).quantize(Decimal('0.000001')))
        rows.append({'day': _iso(g['day']), 'stage': g['stage'], 'provider': g['provider'], 'model': model, 'calls': g['calls'], 'failed': g['failed'],
                     'input_tokens': g['input'] or 0, 'output_tokens': g['output'] or 0, 'reasoning_tokens': g['reasoning'] or 0,
                     'cache_read_tokens': g['cache_read'] or 0, 'cache_write_tokens': g['cache_write'] or 0, 'flex_calls': g['flex_calls'],
                     'cache_read_share': cache_read_share(g), 'list_usd': listed, 'unpriced_calls': g['missing']})
    return rows


def snapshot(days=7, with_cost=True):
    """What the AI usage page shows over the last ``days``. ``with_cost``: also ``cost_by_stage_day`` (at most ``COST_ROWS_MAX`` rows, newest days first,
    and ``cost_by_stage_day_has_more`` when there were more). The page never reads it and asks without it (``?cost=0``): two of the grouped reads,
    and most of the answer (35 KB of 55 at 7 days on the production install), are left out."""
    from dashboard.models import AIProviderSettings
    from cveFeed.models import AIPriceRate, AIUsage

    now = timezone.now()
    cutoff = now - timedelta(days=days)
    cfg = AIProviderSettings.objects.first()
    qs = AIUsage.objects.filter(started_at__gte=cutoff)
    aggregate = qs.aggregate(attempts=Count('id'), successes=Count('id', filter=Q(status='succeeded')),
                             errors=Count('id', filter=Q(status='failed')), avg_latency_ms=Avg('duration_ms'))
    rates = {(r.provider, r.model): r for r in AIPriceRate.objects.all()}
    models = []
    known_cost = Decimal(0)
    unknown_cost_attempts = 0
    priced_attempts = 0
    grouped = qs.values('provider', 'model', 'actual_model').annotate(
        attempts=Count('id'), successes=Count('id', filter=Q(status='succeeded')),
        errors=Count('id', filter=Q(status='failed')),
        input_sum=Sum('input_tokens', filter=Q(output_tokens__isnull=False)),
        output_sum=Sum('output_tokens', filter=Q(input_tokens__isnull=False)),
        cache_read_sum=Sum('cache_read_tokens', filter=Q(input_tokens__isnull=False, output_tokens__isnull=False)),
        cache_write_sum=Sum('cache_write_tokens', filter=Q(input_tokens__isnull=False, output_tokens__isnull=False)),
        missing_tokens=Count('id', filter=Q(input_tokens__isnull=True) | Q(output_tokens__isnull=True)),
        avg_latency_ms=Avg('duration_ms')).order_by('-attempts', 'provider', 'model', 'actual_model')[:100]  # ties in a fixed order
    for group in grouped:
        billed_model = group['actual_model'] or group['model']
        rate = rates.get((group['provider'], billed_model))
        cost = _estimate(group, rate)
        complete_attempts = group['attempts'] - group['missing_tokens']
        if cost is None:
            unknown_cost_attempts += group['attempts']
        else:
            known_cost += Decimal(cost)
            priced_attempts += complete_attempts
            unknown_cost_attempts += group['missing_tokens']
        models.append({**group, 'billed_model': billed_model, 'estimated_usd': cost,
                       'rate_source': rate.source_url if rate else None, 'rate_as_of': _iso(rate.as_of) if rate else None})
    # If >100 model groups exist, totals still include them; their cost remains unknown.
    accounted = sum(group['attempts'] for group in models)
    unknown_cost_attempts += max(0, aggregate['attempts'] - accounted)
    daily = list(qs.annotate(day=TruncDate('started_at')).values('day').annotate(
        attempts=Count('id'), errors=Count('id', filter=Q(status='failed'))).order_by('day'))
    stages = list(qs.values('stage').annotate(attempts=Count('id'), errors=Count('id', filter=Q(status='failed')))
                  .order_by('-attempts', 'stage')[:30])
    # which model answered each job: per stage, the models that gave an answer (and the ones that did not), by the model the provider named
    by_stage = {}
    for row in qs.filter(stage__in=[st['stage'] for st in stages]).values('stage', 'model', 'actual_model').annotate(
            attempts=Count('id'), successes=Count('id', filter=Q(status='succeeded'))):
        name = row['actual_model'] or row['model'] or 'unknown model'
        entry = by_stage.setdefault(row['stage'], {}).setdefault(name, {'model': name, 'attempts': 0, 'successes': 0})
        entry['attempts'] += row['attempts']
        entry['successes'] += row['successes']
    # why the failed attempts of each stage failed: category and stop reason, with the plain sentence; a cut-off that the automatic retry
    # answered is listed apart (``recovered``), it is not a failure
    failed_by_stage = {}
    for row in qs.filter(status='failed', stage__in=[st['stage'] for st in stages]).values('stage', 'error_category', 'stop_reason').annotate(n=Count('id')):
        failed_by_stage.setdefault(row['stage'], []).append({
            'category': row['error_category'] or 'unknown', 'stop_reason': row['stop_reason'], 'count': row['n'],
            'recovered': row['error_category'] == 'truncated_retried', 'reason': plain_failure(row['error_category'], row['stop_reason'])})
    for st in stages:
        st['failed_reasons'] = sorted(failed_by_stage.get(st['stage'], []), key=lambda e: (e['recovered'], -e['count'], e['category']))
        st['errors_final'] = sum(e['count'] for e in st['failed_reasons'] if not e['recovered'])
        used = sorted(by_stage.get(st['stage'], {}).values(), key=lambda e: (-e['successes'], -e['attempts'], e['model']))
        st['models'] = used
        st['answered_by'] = [e['model'] for e in used if e['successes']]
    recent = [{'at': _iso(r.started_at), 'provider': r.provider, 'model': r.model,
               'actual_model': r.actual_model, 'stage': r.stage, 'status': r.status,
               'error_category': r.error_category, 'stop_reason': r.stop_reason,
               'reason': plain_failure(r.error_category, r.stop_reason) if r.status == 'failed' else '', 'input_tokens': r.input_tokens,
               'output_tokens': r.output_tokens, 'cache_read_tokens': r.cache_read_tokens,
               'cache_write_tokens': r.cache_write_tokens, 'duration_ms': r.duration_ms}
              for r in qs.order_by('-started_at', '-id')[:50]]
    current = AIUsage.objects.filter(provider=cfg.provider) if cfg else AIUsage.objects.none()
    if cfg and cfg.model:
        current = current.filter(Q(model=cfg.model) | Q(actual_model=cfg.model))
    last_success = current.filter(status='succeeded').order_by('-started_at', '-id').first()
    last_error = current.filter(status='failed').order_by('-started_at').first()
    verified = bool(cfg and cfg.verified_at and cfg.verified_provider == cfg.provider and
                    (not cfg.model or cfg.verified_model == cfg.model))
    recent_cutoff = now - timedelta(hours=24)
    health = ('disabled' if not cfg or not cfg.enabled else
              'recent_error' if last_error and last_error.started_at >= recent_cutoff and
              (not last_success or last_error.started_at > last_success.started_at) else
              'responding' if last_success and last_success.started_at >= recent_cutoff else
              'last_verified_over_24h_ago' if verified and cfg.verified_at < recent_cutoff else
              'verified_at_setup' if verified else 'no_recent_activity')
    extra = {}
    try:
        from cveFeed import ai_budget
        current = ai_budget.state(now, row=cfg) if cfg else None
    except Exception:  # noqa: BLE001 - the usage page never breaks on the budget; the queue holds the work when the ledger cannot be read
        current = None
    # the spend against the AI money limits in force (Settings, AI model), in the words the page shows: ``ai_budget.state``, as the strip and the queue read it
    extra['budget'] = ({key: current.get(key) for key in ('monthly_usd', 'daily_usd', 'month_spent_usd', 'day_spent_usd', 'reached', 'warn', 'resumes', 'line',
                                                         'check_share', 'check_used_usd', 'check_line')}
                       if current and (current['line'] or current.get('check_line')) else None)
    if with_cost:
        rows = cost_by_stage_day(days, rates=rates, limit=COST_ROWS_MAX + 1)  # every provider: earlier versions left out OpenAI and gateway installs
        extra.update(cost_by_stage_day=rows[:COST_ROWS_MAX], cost_by_stage_day_has_more=len(rows) > COST_ROWS_MAX)
    return {'connected': bool(cfg and cfg.enabled), 'provider': cfg.provider if cfg else None,
            'configured_model': cfg.model or None if cfg else None,
            'verified_model': cfg.verified_model or None if verified else None,
            'verified_at': _iso(cfg.verified_at) if verified else None, 'health': health,
            'observed_model': (last_success.actual_model or last_success.model) if last_success else None,
            'last_success': _iso(last_success.started_at) if last_success else None,
            'last_error': {'at': _iso(last_error.started_at), 'category': last_error.error_category} if last_error else None,
            'period_days': days, 'attempts': aggregate['attempts'], 'successes': aggregate['successes'],
            'errors': aggregate['errors'], 'avg_latency_ms': aggregate['avg_latency_ms'],
            'transport_retries': 0,
            'known_estimated_usd': str(known_cost.quantize(Decimal('0.000001'))) if priced_attempts else None,
            'priced_attempts': priced_attempts,
            'unknown_cost_attempts': unknown_cost_attempts, 'models': models,
            'daily': [{'day': _iso(d['day']), 'attempts': d['attempts'], 'errors': d['errors']} for d in daily],
            'stages': stages, 'recent': recent, 'templates': _templates(), **extra,
            'rates': [{'provider': r.provider, 'model': r.model, 'input_per_million_usd': str(r.input_per_million_usd),
                       'output_per_million_usd': str(r.output_per_million_usd), 'cache_read_per_million_usd':
                       str(r.cache_read_per_million_usd) if r.cache_read_per_million_usd is not None else None,
                       'cache_write_per_million_usd': str(r.cache_write_per_million_usd) if r.cache_write_per_million_usd is not None else None,
                       'source_url': r.source_url, 'as_of': _iso(r.as_of)} for r in rates.values()],
            'coverage_note': 'Attempts before this usage ledger was installed are unavailable. Provider transport has no automatic retries; task retries are separate attempts. Provider token counts may be absent; estimates use operator supplied rates, not provider invoices.'}


def set_rate(data):
    from datetime import date
    from urllib.parse import urlsplit
    import re
    from cveFeed.models import AIPriceRate
    from dashboard.models import AIProviderSettings
    from cveFeed.settings_api import SettingsError

    provider = str(data.get('provider') or '')
    model = str(data.get('model') or '').strip()
    if provider not in dict(AIProviderSettings.PROVIDER_CHOICES) or not re.fullmatch(r'[A-Za-z0-9._:/-]{1,200}', model):
        raise SettingsError(400, 'choose an exact provider and model')
    def amount(key, optional=False):
        value = data.get(key)
        if optional and value in ('', None):
            return None
        try:
            result = Decimal(str(value))
        except Exception as exc:
            raise SettingsError(400, f'{key} must be a USD amount per million tokens') from exc
        if not result.is_finite() or result < 0 or result > 100000:
            raise SettingsError(400, f'{key} must be between 0 and 100000')
        return result.quantize(Decimal('0.000001'))
    source = str(data.get('source_url') or '').strip()
    try:
        url = urlsplit(source)
    except ValueError as exc:
        raise SettingsError(400, 'provide a public HTTPS pricing source URL') from exc
    if len(source) > 500 or url.scheme != 'https' or not url.hostname or url.username or url.password:
        raise SettingsError(400, 'provide a public HTTPS pricing source URL')
    try:
        as_of = date.fromisoformat(str(data.get('as_of') or ''))
    except ValueError as exc:
        raise SettingsError(400, 'as_of must be a YYYY-MM-DD date') from exc
    if as_of > date.today() or as_of.year < 2000:
        raise SettingsError(400, 'as_of must be a past or current pricing date')
    row, _ = AIPriceRate.objects.update_or_create(provider=provider, model=model, defaults={
        'input_per_million_usd': amount('input_per_million_usd'),
        'output_per_million_usd': amount('output_per_million_usd'),
        'cache_read_per_million_usd': amount('cache_read_per_million_usd', optional=True),
        'cache_write_per_million_usd': amount('cache_write_per_million_usd', optional=True),
        'source_url': source, 'as_of': as_of})
    return {'provider': row.provider, 'model': row.model, 'updated': _iso(row.updated_at)}
