"""Two levers the auto-tuning advisor may move for the AI pipeline, inside hard bounds: the share of every AI job hand out kept for bulk work, and
each stage's daily limit. Read with ``cveFeed.pipeline_health`` (``advisor_numbers``), which the advisor is given.

* ``ai:bulk_share``: the percent of each hand out (``ai_jobs.next_jobs``) kept for bulk kinds that have waited (CVE guidance, check drafts, template
  choice, host reviews), ``BULK_LOW`` to ``BULK_HIGH``; without the advisor it is ``BULK_DEFAULT`` (one slot in four), or
  ``CVENGINE_AI_BULK_SHARE`` when that is set, which pins it (the advisor is then not offered it).
* ``ai:cap:<tunable>``: the daily limit of one AI stage (``CAP_KEYS``: triage questions, validation checks, template drafts, template choice calls
  per day). The advisor may only lower it, to no less than ``CAP_FLOOR_PERCENT`` of the limit in force without it, and take it back up to that
  limit, never above: the limit a person saved, the environment or the default stays the ceiling, and a limit a person saved or the environment
  pins (``tunables.resolve`` source ``admin`` or a pinning ``environment``) is not offered at all. It never touches a dollar limit
  (``ai_budget``), which stays a hard stop for every stage.

The advisor's numbers live in ``AutoTuneSettings.meta['ai_levers']`` and apply only in mode Auto (Suggest records a recommendation, Off and the
kill switch drop them at once, like the tuned numbers). Every change is a ``TuningDecision`` (``setting`` is the key, ``layer='ai_lever'``), an audit
entry and an activity line, counts toward the advisor's ``autotune.MAX_AI_CHANGES_PER_DAY`` and is reverted with one click (``revert``), after which
the advisor leaves that lever alone for ``autotune.AI_HOLD_HOURS``. Readers use a copy shared through the cache for ``CACHE_SECONDS``.
"""
import logging
import os
from datetime import timedelta

logger = logging.getLogger(__name__)

PREFIX = 'ai:'
BULK_KEY = 'ai:bulk_share'
BULK_DEFAULT, BULK_LOW, BULK_HIGH, BULK_STEP = 25, 10, 50, 5
BULK_ENV = 'CVENGINE_AI_BULK_SHARE'
CAP_PREFIX = 'ai:cap:'
CAP_KEYS = ('triage_max_per_day', 'validate_max_per_day', 'template_gen_max_per_day', 'nuclei_ai_max_per_day')
CAP_FLOOR_PERCENT = 25
META_KEY = 'ai_levers'
CACHE_KEY = 'cvengine:ai-levers:v1'
CACHE_SECONDS = 60
LAYER = 'ai_lever'


def is_key(key):
    return isinstance(key, str) and (key == BULK_KEY or (key.startswith(CAP_PREFIX) and key[len(CAP_PREFIX):] in CAP_KEYS))


def keys():
    return (BULK_KEY,) + tuple(CAP_PREFIX + k for k in CAP_KEYS)


def label(key):
    if key == BULK_KEY:
        return 'Share of AI hand outs kept for bulk work'
    from cveFeed import tunables
    t = tunables.BY_KEY.get(key[len(CAP_PREFIX):]) if is_key(key) else None
    return f'{t.label} (AI advisor)' if t else key


def bulk_env():
    """``CVENGINE_AI_BULK_SHARE`` as a whole percent within the bounds, or None when unset or not a number."""
    raw = os.environ.get(BULK_ENV, '').strip()
    try:
        return max(BULK_LOW, min(BULK_HIGH, int(raw))) if raw else None
    except ValueError:
        return None


def base(key):
    """The number in force without the advisor, and what pins it (a text) or ''. For a stage limit: a person's saved value or a pinning environment
    value pins it; else the environment or the default is the ceiling the advisor may never pass."""
    if key == BULK_KEY:
        env = bulk_env()
        return (env, f'the environment ({BULK_ENV}={env})') if env is not None else (BULK_DEFAULT, '')
    from cveFeed import tunables
    got = tunables.resolve(key[len(CAP_PREFIX):], auto={}, levers=False)
    if got['source'] == 'admin':
        return got['value'], 'a value a person saved'
    t = tunables.BY_KEY[key[len(CAP_PREFIX):]]
    if tunables.env_pin(t):
        return got['value'], f'the environment ({t.env}={got["value"]})'
    return got['value'], ''


def bounds(key, base_value):
    if key == BULK_KEY:
        return BULK_LOW, BULK_HIGH
    from cveFeed import tunables
    t = tunables.BY_KEY[key[len(CAP_PREFIX):]]
    return max(t.low, base_value * CAP_FLOOR_PERCENT // 100), base_value


def _stored(row):
    raw = ((row.meta or {}).get(META_KEY)) if row is not None else None
    return {k: v for k, v in (raw or {}).items() if is_key(k) and isinstance(v, int) and not isinstance(v, bool)} if isinstance(raw, dict) else {}


def _read():
    from cveFeed import autotune
    row = autotune.settings_row()
    return _stored(row) if autotune.effective_mode(row) == 'auto' else {}


_memo = {'at': None, 'values': {}}
MEMO_SECONDS = 15  # each process keeps the copy this long: a stage limit is read on every AI question


def current():
    """The advisor's numbers that apply now (mode Auto only), from the copy shared through the cache (and kept ``MEMO_SECONDS`` in this process).
    Never raises: nothing applies when unreadable."""
    import time
    if _memo['at'] is not None and time.monotonic() - _memo['at'] < MEMO_SECONDS:
        return _memo['values']
    got = _shared()
    _memo.update(at=time.monotonic(), values=got)
    return got


def _shared():
    from django.core.cache import cache
    try:
        got = cache.get(CACHE_KEY)
    except Exception:  # noqa: BLE001
        got = None
    if got is None:
        try:
            got = _read()
        except Exception:  # noqa: BLE001 - a lever that cannot be read is no lever: the numbers without the advisor apply
            return {}
        try:
            cache.set(CACHE_KEY, got, CACHE_SECONDS)
        except Exception:  # noqa: BLE001
            pass
    return got


def forget():
    """Drop the shared and this process's copy (after a change, a revert, a mode change, and in tests)."""
    from django.core.cache import cache
    _memo.update(at=None, values={})
    try:
        cache.delete(CACHE_KEY)
    except Exception:  # noqa: BLE001
        pass


def bulk_share():
    """The percent of each AI hand out kept for bulk work now: the advisor's number in mode Auto unless the environment pins it, else the base."""
    number, pin = base(BULK_KEY)
    if pin:
        return number
    chosen = current().get(BULK_KEY)
    return max(BULK_LOW, min(BULK_HIGH, chosen)) if isinstance(chosen, int) else number


def cap(tunable_key, resolved):
    """A stage's daily limit after the advisor: ``resolved`` is ``tunables.resolve``; a saved or pinning value is returned as it is, else the lower
    of the advisor's number and the limit in force (never above it, never under the floor)."""
    key = CAP_PREFIX + tunable_key
    if resolved.get('source') == 'admin' or tunable_key not in CAP_KEYS:
        return resolved
    chosen = current().get(key)
    if not isinstance(chosen, int):
        return resolved
    from cveFeed import tunables
    if tunables.env_pin(tunables.BY_KEY[tunable_key]):
        return resolved
    lowest, highest = bounds(key, resolved['value'])
    value = max(lowest, min(highest, chosen))
    return {'value': value, 'source': 'auto'} if value != resolved['value'] else resolved


# --------------------------------------------------------------------------------------------------------------------------- the advisor

def offer(now_dt):
    """``{key: {'setting', 'value', 'baseline', 'range', 'target', 'controller'}}`` for the levers the advisor may move now (the shape
    ``autotune.ask_advisor`` and ``autotune_policy.validate_advice`` read), and ``{key: why}`` for the ones it may not."""
    from cveFeed import autotune
    from cveFeed.autotune_policy import Setting
    row = autotune.settings_row()
    stored = _stored(row)
    offered, held = {}, {}
    for key in keys():
        number, pin = base(key)
        if pin:
            held[key] = f'pinned by {pin}'
            continue
        if autotune._ai_held(key, now_dt):
            held[key] = f'a change of the AI was taken back in the last {autotune.AI_HOLD_HOURS} hours'
            continue
        lowest, highest = bounds(key, number)
        value = max(lowest, min(highest, stored.get(key, number)))
        if lowest == highest:
            held[key] = 'no number is left to choose'
            continue
        step = BULK_STEP if key == BULK_KEY else max(1, number // 10)
        setting = Setting(key, 'ai_lever', label(key), lowest, highest, step, 'more', number, number)
        offered[key] = {'setting': setting, 'value': value, 'baseline': number, 'range': (lowest, highest), 'target': highest,
                        'controller': ('the percent of each AI job hand out kept for bulk kinds that waited' if key == BULK_KEY
                                       else 'a daily limit of one AI stage: lower leaves more of the day for the other stages, never above the limit set')}
    return offered, held


def act(mode, offered, advice, now_dt):
    """Apply (Auto) or recommend (Suggest) the advisor's accepted numbers for the levers. Returns the changes made."""
    from django.db import transaction

    from cveFeed import autotune
    from cveFeed.models import AutoTuneSettings
    made = []
    for key, entry in offered.items():
        if key not in advice:
            continue
        new, old, reason = advice[key]['value'], entry['value'], advice[key]['reason']
        if new == old or mode not in ('auto', 'suggest'):
            continue
        if autotune.ai_changes_today(now_dt) >= autotune.MAX_AI_CHANGES_PER_DAY:
            break
        action = 'raise' if new > old else 'lower'
        signals = {'lever': key, 'range': list(entry['range']), 'baseline': entry['baseline']}
        if mode == 'suggest':
            decision = autotune.recommend(_managed(key, entry), old, new, mode=mode, source='ai', reason=reason, signals=signals)
            if decision is not None:
                made.append({'setting': key, 'from': old, 'to': new, 'source': 'ai', 'applied': False, 'id': decision.pk})
            continue
        with transaction.atomic():
            row = AutoTuneSettings.objects.select_for_update().get(pk=autotune.settings_row().pk)
            if autotune.effective_mode(row) != 'auto' or base(key)[1]:
                continue
            meta = dict(row.meta or {})
            levers = dict(meta.get(META_KEY) or {})
            before = levers.get(key)
            levers[key] = new
            meta[META_KEY] = levers
            row.meta = meta
            row.save(update_fields=['meta', 'updated_at'])
            decision = autotune._record(setting=key, old_value=old, new_value=new, mode=mode, source='ai', action=action, layer=LAYER,
                                        old_layer_value=before, applied=True, reason=reason[:300], signals=signals)
        forget()
        autotune._activity(f'Auto-tuning (AI advisor): {label(key)} {old} -> {new}. {reason}', setting=key, decision_id=decision.pk)
        autotune._audit(None, 'autotune.change', key, before=old, after=new, source='ai', reason=reason[:300], decision_id=decision.pk)
        made.append({'setting': key, 'from': old, 'to': new, 'source': 'ai', 'applied': True, 'id': decision.pk})
    return made


def _managed(key, entry):
    from cveFeed import autotune
    return autotune.Managed(key, LAYER, label(key), entry['setting'], BULK_ENV if key == BULK_KEY else '')


def revert(user, decision):
    """A person takes back the advisor's last change of a lever: the stored number goes back to what it was before (none: the base again), and the
    advisor leaves that lever alone for ``autotune.AI_HOLD_HOURS`` (``autotune._ai_held`` reads the reverted decision)."""
    from django.db import transaction

    from cveFeed import autotune
    from cveFeed.models import AutoTuneSettings, TuningDecision
    latest = TuningDecision.objects.filter(setting=decision.setting, applied=True).exclude(resolution='reverted').order_by('-created_at', '-id').first()
    if latest is None or latest.pk != decision.pk:
        raise autotune.TuningError(409, 'a later change of this setting exists: revert that one first')
    with transaction.atomic():
        row = AutoTuneSettings.objects.select_for_update().get(pk=autotune.settings_row().pk)
        meta = dict(row.meta or {})
        levers = dict(meta.get(META_KEY) or {})
        now_value = levers.get(decision.setting)
        if decision.old_layer_value is None:
            levers.pop(decision.setting, None)
        else:
            levers[decision.setting] = decision.old_layer_value
        meta[META_KEY] = levers
        row.meta = meta
        row.save(update_fields=['meta', 'updated_at'])
        done = autotune._record(setting=decision.setting, old_value=decision.new_value, new_value=decision.old_value, mode=autotune.effective_mode(row),
                                source='person', action='revert', layer=LAYER, old_layer_value=now_value, applied=True,
                                reason=f'{user.username} reverted the change of {decision.created_at.isoformat(timespec="minutes")}', signals={}, actor=user)
        TuningDecision.objects.filter(pk=decision.pk).update(resolution='reverted', resolved_at=autotune._now(), resolved_by=user.username)
    forget()
    autotune._activity(f'{user.username} reverted an auto-tuning change: {label(decision.setting)} back to {decision.old_value}', setting=decision.setting,
                       decision_id=done.pk)
    autotune._audit(user, 'autotune.revert', decision.setting, decision_id=decision.pk, before=decision.new_value, after=decision.old_value)
    return done


def apply_decision(user, decision):
    """A person applies a recommendation of the advisor for a lever (mode Suggest): it is stored as the advisor's number would be, in Auto only."""
    from cveFeed import autotune
    if autotune.effective_mode() != 'auto':
        raise autotune.TuningError(409, 'the AI levers apply in Auto mode only: turn auto-tuning to Auto first')
    number, pin = base(decision.setting)
    if pin:
        raise autotune.TuningError(409, f'{label(decision.setting)} is pinned by {pin}')
    lowest, highest = bounds(decision.setting, number)
    if not lowest <= decision.new_value <= highest:
        raise autotune.TuningError(409, f'{label(decision.setting)} may be {lowest} to {highest} now')
    offered = {decision.setting: {'value': decision.old_value, 'range': (lowest, highest), 'baseline': number}}
    made = act('auto', offered, {decision.setting: {'value': decision.new_value, 'reason': f'applied by {user.username}: {decision.reason}'}}, autotune._now())
    type(decision).objects.filter(pk=decision.pk).update(resolution='applied', resolved_at=autotune._now(), resolved_by=user.username)
    return made


def status():
    """For the tuning status: each lever's base, what pins it, the advisor's number, the range it may choose from and the number in force."""
    applied = current()
    out = {}
    for key in keys():
        number, pin = base(key)
        lowest, highest = bounds(key, number)
        if pin:
            in_force = number
        elif key == BULK_KEY:
            in_force = bulk_share()
        else:
            in_force = cap(key[len(CAP_PREFIX):], {'value': number, 'source': 'default'})['value']
        out[key] = {'label': label(key), 'base': number, 'pinned_by': pin or None, 'advisor': applied.get(key), 'range': [lowest, highest],
                    'in_force': in_force}
    return out
