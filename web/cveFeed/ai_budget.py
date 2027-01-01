"""The AI money budget: a monthly and an optional daily limit in US dollars that stops paid AI work when it is spent.

Spend is the AI usage ledger (``AIUsage``, one row per provider call the reviewer container made, whatever its outcome) priced at the rates
entered on the AI usage page (``AIPriceRate``), with cache reads and cache writes included. A model with no rate is counted at the most
expensive rate entered for any model, and with no rate entered at all at ``CEILING``, so an unpriced model can only stop the work early, never
late. Self-hosted servers (Ollama, vLLM, LM Studio) bill nobody and are not counted.

The limits come from Settings > AI model (``AIProviderSettings.monthly_budget_usd`` and ``daily_budget_usd``), else from the environment
(``CVENGINE_AI_MONTHLY_BUDGET_USD``, ``CVENGINE_AI_DAILY_BUDGET_USD``), else there is none. The page wins over the environment, like the other
layered AI settings. The month and the day are UTC calendar periods.

A share of the daily dollars (``check_share``: Settings > AI model ``check_writing_share``, else ``CVENGINE_AI_CHECK_WRITING_SHARE``, else 15
percent, at most 50 so finding review and triage keep half) is reserved for writing checks: the detection records and the scan template drafts
(``CHECK_WRITING_KINDS``). While such work is queued, other AI work stops at the daily limit less the part of the reserve not yet used
(``check_reserve``); from ``RELEASE_HOUR`` UTC, or when no check work waits, the unused reserve flows back to the other stages. The same share
(at least one slot in four) of every AI job hand-out goes to check writing first (``ai_jobs.next_jobs``). The daily and monthly limits stay hard
stops for every kind.

When a limit is reached the AI job queue hands out nothing (``ai_jobs.serving`` says why and ``next_jobs`` returns no job), and the finding
reviewer and the operations check stop (``reviewer.enabled``). Queued jobs stay queued and are handed out once the next UTC day or month
begins. The spend is one grouped query, kept in this process for ``CACHE_SECONDS`` and read again at once when the day changes.
"""
import os
import threading
import time
from datetime import datetime, timedelta, timezone as dt_timezone
from decimal import Decimal, InvalidOperation

from django.db.models import Q, Sum
from django.utils import timezone

MONTHLY_ENV = 'CVENGINE_AI_MONTHLY_BUDGET_USD'
DAILY_ENV = 'CVENGINE_AI_DAILY_BUDGET_USD'
LIMIT_MAX = Decimal('1000000')
WARN_SHARE = Decimal('0.8')
CACHE_SECONDS = 60
_MILLION = Decimal(1_000_000)
# USD per million tokens used for a model when no rate at all is entered: a top-tier model's list price, so the budget stops early, not late.
CEILING = {'input': Decimal('15'), 'output': Decimal('75'), 'cache_read': Decimal('1.5'), 'cache_write': Decimal('18.75')}

CHECK_SHARE_ENV = 'CVENGINE_AI_CHECK_WRITING_SHARE'
CHECK_SHARE_DEFAULT = 15
CHECK_SHARE_MAX = 50             # finding review and triage keep at least half of the day between them
CHECK_WRITING_KINDS = ('cve_detection', 'template_generation', 'alias_mapping')  # AIJob kinds, and the AIUsage stages they record
RELEASE_HOUR = 20                # UTC: from this hour the part of the reserve not used today flows back to the other stages

_lock = threading.Lock()
_cache = {}  # 'spend' -> (expires monotonic, (month start, day start), spend dict)


def clear_cache():
    with _lock:
        _cache.clear()


# ------------------------------------------------------------------------------------------------------------------------- limits

def clean_limit(value):
    """A dollar limit from a page or the environment: a Decimal from 0 to LIMIT_MAX (2 places), or None when unset or not a number."""
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip().lstrip('$').replace(',', '')
    if not text:
        return None
    try:
        amount = Decimal(text)
    except (InvalidOperation, ValueError):
        return None
    if not amount.is_finite() or amount < 0 or amount > LIMIT_MAX:
        return None
    return amount.quantize(Decimal('0.01'))


def limits(row=None):
    """``{'monthly': (Decimal or None, source), 'daily': (...)}``; source is 'setting', 'env' or 'none'."""
    if row is None:
        from dashboard.models import AIProviderSettings
        row = AIProviderSettings.objects.first()
    out = {}
    for name, env in (('monthly', MONTHLY_ENV), ('daily', DAILY_ENV)):
        saved = clean_limit(getattr(row, f'{name}_budget_usd', None)) if row is not None else None
        if saved is not None:
            out[name] = (saved, 'setting')
            continue
        value = clean_limit(os.environ.get(env, ''))
        out[name] = (value, 'env') if value is not None else (None, 'none')
    return out


def clean_share(value):
    """A reserved share from a page or the environment: a whole percent from 0 to CHECK_SHARE_MAX, or None when unset or not a number."""
    if value is None or isinstance(value, bool) or str(value).strip() == '':
        return None
    try:
        number = Decimal(str(value).strip().rstrip('%'))
    except (InvalidOperation, ValueError):
        return None
    if not number.is_finite() or number < 0 or number > CHECK_SHARE_MAX or number != number.to_integral_value():
        return None
    return int(number)


def check_share(row=None):
    """``(percent, source)``: the share of the daily dollars and of each hand-out reserved for writing checks. Source 'setting', 'env' or
    'default'; 0 turns the reservation off."""
    if row is None:
        from dashboard.models import AIProviderSettings
        row = AIProviderSettings.objects.first()
    saved = clean_share(getattr(row, 'check_writing_share', None)) if row is not None else None
    if saved is not None:
        return saved, 'setting'
    value = clean_share(os.environ.get(CHECK_SHARE_ENV, ''))
    return (value, 'env') if value is not None else (CHECK_SHARE_DEFAULT, 'default')


def check_share_line(share):
    """The plain sentence the Settings and AI usage pages show for the reserved share."""
    if not share:
        return 'Nothing is reserved for writing checks: detection records and scan template drafts wait their turn with other AI work.'
    return (f'{share} percent reserved for writing checks: that share of the daily AI budget and of every AI hand-out goes first to detection '
            f'records and scan template drafts while they wait, and what they leave unused goes back to other AI work from '
            f'{RELEASE_HOUR:02d}:00 UTC.')


# -------------------------------------------------------------------------------------------------------------------------- spend

def period_starts(now):
    now = now.astimezone(dt_timezone.utc)
    day = now.replace(hour=0, minute=0, second=0, microsecond=0)
    return day.replace(day=1), day


def _rate_dict(rate):
    return {'input': rate.input_per_million_usd, 'output': rate.output_per_million_usd,
            'cache_read': rate.cache_read_per_million_usd, 'cache_write': rate.cache_write_per_million_usd}


def fallback_rate(rates):
    """The rate of a model with no rate: each part the highest entered for any model (a missing cache rate counts as that model's input rate,
    and a cache write at 1.25 times it), else CEILING."""
    if not rates:
        return dict(CEILING)
    full = [complete_rate(r) for r in rates]
    return {part: max(r[part] for r in full) for part in CEILING}


def complete_rate(rate):
    """A rate with every part set: a cache read with no rate costs the input rate, a cache write 1.25 times it (never less than charged)."""
    out = dict(rate)
    if out.get('cache_read') is None:
        out['cache_read'] = out['input']
    if out.get('cache_write') is None:
        out['cache_write'] = out['input'] * Decimal('1.25')
    return out


def price(provider, totals, rate):
    """USD of ``totals`` (input, output, cache_read, cache_write token sums) at ``rate``. Anthropic's input count leaves the cached tokens out;
    an OpenAI style count includes them, so they are taken off before the input rate applies."""
    read, wrote, given = totals.get('cache_read') or 0, totals.get('cache_write') or 0, totals.get('input') or 0
    ordinary = given if provider == 'anthropic' else max(0, given - read)
    return (Decimal(ordinary) * rate['input'] + Decimal(totals.get('output') or 0) * rate['output']
            + Decimal(read) * rate['cache_read'] + Decimal(wrote) * rate['cache_write']) / _MILLION


def _billed_providers():
    from cvengine.ai_profiles import PROFILES
    return [name for name, profile in PROFILES.items() if not profile.needs_url]


def compute_spend(now):
    """``{'month': Decimal, 'day': Decimal, 'fallback_calls': int, 'fallback_models': [names]}`` since the start of the UTC month and day. One
    grouped query over the ledger, plus the price table."""
    from cveFeed.models import AIPriceRate, AIUsage
    month, day = period_starts(now)
    rates = {(r.provider, r.model): complete_rate(_rate_dict(r)) for r in AIPriceRate.objects.all()}
    fallback = fallback_rate(list(rates.values()))
    today = Q(started_at__gte=day)
    checks = today & Q(stage__in=CHECK_WRITING_KINDS)  # today's check writing (check_reserve)
    grouped = (AIUsage.objects.filter(started_at__gte=month, provider__in=_billed_providers())
               .values('provider', 'model', 'actual_model')
               .annotate(input=Sum('input_tokens'), output=Sum('output_tokens'), cache_read=Sum('cache_read_tokens'),
                         cache_write=Sum('cache_write_tokens'), d_input=Sum('input_tokens', filter=today),
                         d_output=Sum('output_tokens', filter=today), d_cache_read=Sum('cache_read_tokens', filter=today),
                         d_cache_write=Sum('cache_write_tokens', filter=today), c_input=Sum('input_tokens', filter=checks),
                         c_output=Sum('output_tokens', filter=checks), c_cache_read=Sum('cache_read_tokens', filter=checks),
                         c_cache_write=Sum('cache_write_tokens', filter=checks)).order_by())
    out = {'month': Decimal(0), 'day': Decimal(0), 'day_checks': Decimal(0), 'fallback_models': []}
    for g in grouped:
        model = g['actual_model'] or g['model']
        rate = rates.get((g['provider'], model))
        if rate is None:
            rate = fallback
            if any(g[k] for k in ('input', 'output', 'cache_read', 'cache_write')):
                out['fallback_models'].append(model or 'unnamed model')
        out['month'] += price(g['provider'], g, rate)
        out['day'] += price(g['provider'], {k: g[f'd_{k}'] for k in ('input', 'output', 'cache_read', 'cache_write')}, rate)
        out['day_checks'] += price(g['provider'], {k: g[f'c_{k}'] for k in ('input', 'output', 'cache_read', 'cache_write')}, rate)
    out['fallback_models'] = sorted(set(out['fallback_models']))
    out['no_rates'] = not rates
    return out


def spend(now=None):
    """``compute_spend`` kept for CACHE_SECONDS in this process; a new UTC day or month reads it again at once."""
    now = now or timezone.now()
    periods = period_starts(now)
    with _lock:
        hit = _cache.get('spend')
        if hit and hit[0] > time.monotonic() and hit[1] == periods:
            return hit[2]
    value = compute_spend(now)
    with _lock:
        _cache['spend'] = (time.monotonic() + CACHE_SECONDS, periods, value)
    return value


# ------------------------------------------------------------------------------------------------------------------ check reserve

def check_reserve(now=None, row=None, waiting=None):
    """The daily dollars reserved for writing checks: ``{'share', 'source', 'reserved_usd', 'used_usd', 'holding'}``. ``holding`` is true while
    other AI work must wait so the reserve stays for check writing, ``left`` while part of the reserve is unused: a daily limit is set, the share is above 0, it is before RELEASE_HOUR UTC, check
    work is queued (``waiting``: a callable, asked only when it matters), and the other stages have spent the daily limit less the unused reserve.
    The hard stops (``blocked``) are separate and unchanged."""
    now = now or timezone.now()
    row = _settings_row(row)
    share, source = check_share(row)
    daily = limits(row)['daily'][0]
    out = {'share': share, 'source': source, 'reserved_usd': None, 'used_usd': None, 'holding': False, 'left': False}
    if daily is None or not share:
        return out
    spent = spend(now)
    reserved = (daily * share / 100).quantize(Decimal('0.01'))
    used = spent.get('day_checks', Decimal(0))
    out.update(reserved_usd=str(reserved), used_usd=str(used.quantize(Decimal('0.01'))), left=used < reserved)
    if now.astimezone(dt_timezone.utc).hour >= RELEASE_HOUR:
        return out  # the end of the day: what check writing did not use flows back
    unused = max(Decimal(0), reserved - used)
    if spent['day'] - used < daily - unused:
        return out
    out['holding'] = bool(waiting()) if callable(waiting) else bool(waiting)
    return out


# -------------------------------------------------------------------------------------------------------------------- a short budget

MONTH_SHORT = Decimal('0.95')  # of the monthly limit: from here the work worth least waits, so the last of the month's money goes to what matters


def short(now=None, row=None):
    """Whether the AI money is running out. By the day: a daily limit is set, ``WARN_SHARE`` of it is spent and it is before ``RELEASE_HOUR`` UTC. By
    the month: ``MONTH_SHORT`` of the monthly limit is spent (until the evening of the month's last day). Then the work worth least gives way first
    (``ai_value.LOW`` and up stays queued), so what is left goes to undecided KEV and exploited findings, to what a person asked for and to the checks
    they need. It raises no limit; an unreadable ledger is ``blocked``'s to handle."""
    now = now or timezone.now()
    try:
        found = limits(_settings_row(row))
        daily, monthly = found['daily'][0], found['monthly'][0]
        evening = now.astimezone(dt_timezone.utc).hour >= RELEASE_HOUR
        if daily and not evening and spend(now)['day'] >= daily * WARN_SHARE:
            return True
        if not monthly or spend(now)['month'] < monthly * MONTH_SHORT:
            return False
        month_start, day_start = period_starts(now)
        return not (evening and day_start + timedelta(days=1) >= _next_month(month_start))
    except Exception:  # noqa: BLE001 - the hard stop reads the same ledger and holds everything when it cannot
        return False


# -------------------------------------------------------------------------------------------------------------------------- state

def _usd(amount):
    return f'${Decimal(amount).quantize(Decimal("0.01")):,}'


def _next_month(month_start):
    return (month_start + timedelta(days=32)).replace(day=1)


_NO_ROW = object()  # no AI settings row: every saved value reads as unset (limits, check_share)


def _settings_row(row):
    """``row``, else the saved AI settings read once (``_NO_ROW`` when there is none), so one call reads the table once."""
    if row is not None:
        return row
    from dashboard.models import AIProviderSettings
    found = AIProviderSettings.objects.first()
    return found if found is not None else _NO_ROW


def state(now=None, row=None):
    """What the pages and the queue need: the limits and their sources, the spend, ``reached`` ('month', 'day' or ''), ``warn`` (80 percent
    or more of a limit, not yet reached), ``resumes`` (ISO date, UTC), and one plain ``message`` ('' when there is nothing to say)."""
    now = now or timezone.now()
    row = _settings_row(row)
    lim = limits(row)
    monthly, daily = lim['monthly'][0], lim['daily'][0]
    out = {'monthly_usd': str(monthly) if monthly is not None else None, 'monthly_source': lim['monthly'][1],
           'daily_usd': str(daily) if daily is not None else None, 'daily_source': lim['daily'][1],
           'month_spent_usd': None, 'day_spent_usd': None, 'reached': '', 'warn': '', 'resumes': None, 'message': '',
           'fallback_models': [], 'no_rates': False, 'line': ''}
    share = check_share(row)[0]
    out.update(check_share=share, check_line=check_share_line(share))
    if monthly is None and daily is None:
        return out
    spent = spend(now)
    month_start, day_start = period_starts(now)
    out.update(month_spent_usd=str(spent['month'].quantize(Decimal('0.01'))), day_spent_usd=str(spent['day'].quantize(Decimal('0.01'))),
               fallback_models=spent['fallback_models'], no_rates=spent['no_rates'])
    if daily is not None and share:
        used = spent.get('day_checks', Decimal(0)).quantize(Decimal('0.01'))
        out['check_used_usd'] = str(used)
        out['check_line'] += f' Today {_usd(used)} of the {_usd(daily * share / 100)} reserve went to writing checks.'
    if monthly is not None and spent['month'] >= monthly:
        resume = _next_month(month_start)
        out.update(reached='month', resumes=resume.date().isoformat(),
                   message=f'AI is paused until {resume:%Y-%m-%d} (UTC): {_usd(spent["month"])} of the {_usd(monthly)} monthly AI limit is spent.')
    elif daily is not None and spent['day'] >= daily:
        resume = day_start + timedelta(days=1)
        out.update(reached='day', resumes=resume.date().isoformat(),
                   message=(f'AI is paused for the rest of today: {_usd(spent["day"])} of today\'s {_usd(daily)} AI limit is spent. '
                            f'It starts again at 00:00 UTC on {resume:%Y-%m-%d}.'))
    elif monthly is not None and monthly > 0 and spent['month'] >= monthly * WARN_SHARE:
        out.update(warn='month', message=f'AI spend is at {int(spent["month"] * 100 / monthly)} percent of the monthly budget: '
                                         f'{_usd(spent["month"])} of {_usd(monthly)} this month.')
    elif daily is not None and daily > 0 and spent['day'] >= daily * WARN_SHARE:
        out.update(warn='day', message=f'AI spend is at {int(spent["day"] * 100 / daily)} percent of the daily budget: '
                                       f'{_usd(spent["day"])} of {_usd(daily)} today.')
    out['line'] = spend_line(out)
    if out['message'] and spent['fallback_models']:
        out['message'] += (' Some models have no price on the AI usage page and are counted at the highest rate'
                           if not spent['no_rates'] else ' No price is entered on the AI usage page, so every call is counted at a top-tier rate') + '.'
    return out


def spend_line(current):
    """One plain sentence for the AI usage page: the spend against each limit in force, and when a limit is spent, that AI work is paused and when it
    starts again. '' when no limit is set. Made from ``state``'s own values, so the page, the strip and the queue never disagree."""
    monthly, daily = current.get('monthly_usd'), current.get('daily_usd')
    if monthly is None and daily is None or current.get('month_spent_usd') is None:
        return ''
    month = f'{_usd(current["month_spent_usd"])} of the {_usd(monthly)} monthly limit' if monthly is not None else ''
    if current['reached'] == 'month':
        return current['message']
    if current['reached'] == 'day':
        return current['message'] + (f' This month: {month}.' if month else '')
    parts = [f'today {_usd(current["day_spent_usd"])} of the {_usd(daily)} daily limit'] if daily is not None else []
    if month:
        parts.append(f'this month {month}')
    return 'AI spend: ' + ', '.join(parts) + '.'


def blocked(now=None, row=None):
    """``(True, message)`` while a budget is spent, else ``(False, '')``. Never raises: a budget that cannot be read stops the paid work."""
    try:
        current = state(now, row)
    except Exception:  # noqa: BLE001 - fail closed: an error must not let spending run on unseen
        import logging
        logging.getLogger(__name__).exception('AI budget: the spend could not be read; AI work is held')
        try:
            lim = limits(row)
        except Exception:  # noqa: BLE001
            return True, 'the AI budget could not be checked, so AI work is held'
        if lim['monthly'][0] is None and lim['daily'][0] is None:
            return False, ''
        return True, 'the AI budget could not be checked, so AI work is held'
    if current['reached']:
        return True, current['message']
    return False, ''
