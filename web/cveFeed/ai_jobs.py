"""The pipeline's model calls, made by the AI reviewer container (docs/AI-REVIEWER.md): the server makes none itself.

A stage that needs a model's answer (triage, validation planning, template tag targeting, ...) queues an ``AIJob`` instead of calling a provider,
and carries on. The container takes
jobs over ``/api/v1/reviewer/jobs/next`` (``next_jobs``), calls the model and posts the answer to ``/api/v1/reviewer/jobs/<id>/result``
(``submit``). A Celery task then continues the stage where it left off (``apply``): the answer is checked with the stage's own validator
and applied exactly as the stage applied it when it called the model itself, or the stage's one retry is queued, or the failure is handled
as a provider error was. The budgets, caps and ceilings stay with each stage: a stage reserves its budget when it queues a job, and a
stage may refuse to hand a job out on a day whose budget is spent (``admit``). A finished job keeps its counts only: its question and its
answer are dropped.

What a job carries (``packet``) is the stage's fixed system prompt and its parts in order: text cvENGINE wrote itself, and data that came
from a scanned host, a scanner or a feed, which the container puts between nonce markers (its ``guard.fence``). Every string is masked for
secrets before it is stored (``cveFeed.secret_redaction``), as every prompt was before 1.4, and so is the answer, unless the stage needs it
literal (a scanner template it drafted).

With no AI provider configured the stages do not queue anything (they behave as they always did without AI). With a provider but no
reviewer to serve the queue (``CVENGINE_REVIEWER=0``, the container down, scanning paused) jobs wait, and ``waiting`` says so for the UI.
A job never answered within ``TTL`` expires and its stage is told, so the work is asked again by the stage's own sweep.
"""
import hashlib
import itertools
import json
import logging
import os
import re
import secrets
from datetime import timedelta
from importlib import import_module

from django.db import IntegrityError, transaction
from django.utils import timezone

from cveFeed import ai_pause
from cvengine.state_machines import AI_ANSWERED, AI_APPLIED, AI_APPLYING, AI_EXPIRED, AI_FAILED, AI_JOB, AI_LEASED, AI_QUEUED

logger = logging.getLogger(__name__)

LEASE_MIN = 900                  # seconds a container holds a job at least
LEASE_MAX = 3 * 3600
MAX_LEASES = 3                   # a job handed out this often without an answer has failed (a container that dies on it)
TTL = timedelta(days=7)          # a job not answered in this long expires; its stage asks again
KEEP = timedelta(days=30)        # finished jobs are kept this long, for the counts
APPLY_GRACE = timedelta(minutes=2)
APPLY_STUCK = timedelta(minutes=30)
REPLY_MAX = 200_000              # characters of one answer
IMAGE_MAX = 6_000_000            # base64 characters of the one image a job may carry (the RDP reading)
PACKET_MAX = 1_000_000           # bytes of a job's packet without its image
BATCH_BYTES = 6_000_000          # bytes of jobs handed out in one answer
BATCH_MAX = 20
WINDOW = 200                     # queued jobs looked at per hand-out (some may wait for tomorrow's budget)
BULK_PRIORITY = 6                # jobs of this priority and above are bulk work (CVE guidance, templates, targeting, host reviews), see next_jobs
BULK_SHARE = 4                   # one slot in this many of a hand-out is kept for bulk work while urgent jobs are queued
BULK_WINDOW = 50                 # queued jobs of one bulk kind looked at per hand-out
BULK_AFTER = timedelta(minutes=2)  # bulk work that has waited this long gets its share of every hand-out
WAITING_AFTER = timedelta(minutes=15)  # a queued job older than this means the queue is not being served
CALLED_RECENTLY = timedelta(minutes=5)  # the container asks every 15 seconds while it has nothing (a minute's resolution on last_seen): a call this recent means it is serving
MEDIA_TYPES = ('image/png', 'image/jpeg', 'image/webp', 'image/gif')
MODEL_NAME = re.compile(r'^[A-Za-z0-9._:/@+\-]{0,200}$')
# What a failure may be called: the categories of the container's request layer (cvengine_reviewer.llm), which are the server's own from
# before 1.4, and two of the queue's.
CATEGORIES = frozenset(('provider_error', 'provider_auth', 'provider_rate_limit', 'provider_http', 'provider_connect_timeout',
                        'provider_timeout', 'provider_network', 'provider_json', 'provider_shape', 'output_truncated', 'empty_response', 'refused',
                        'unsupported', 'unexpected_error', 'malformed_job', 'lease_expired',
                        'truncated_retried'))  # the last is not a failure: a cut-off attempt that was asked again with more room (see below)

# kind -> the module that continues it. Each defines ``job_answer(job, text)`` (returns None, or a ``Retry``) and ``job_failure(job,
# category, detail)``; optionally ``job_admit(job)`` (False keeps it queued, 'drop' expires it) and ``job_expired(job)``.
HANDLERS = {
    'triage': 'cveFeed.triage',
    'local_checks': 'cveFeed.triage',
    'cve_detection': 'cveFeed.detection_author',
    'alias_mapping': 'cveFeed.alias_author',
    'autotune_advice': 'cveFeed.autotune',
    'rdp_screenshot': 'cveFeed.rdp_shot',
    'template_generation': 'cveFeed.templategen',
    'template_validation': 'cveFeed.templatevalidate',
    'host_review': 'cveFeed.host_review',
    'validation_plan': 'cveFeed.validation_plan',
    'nuclei_targeting': 'cveFeed.nuclei_templates',
}


class Retry:
    """What ``job_answer`` returns to ask once more: a new stage name and parts (the original question and why the answer was refused)."""

    def __init__(self, stage, parts):
        self.stage, self.parts = stage, parts


class JobError(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def text(value):
    """A part cvENGINE wrote itself."""
    return {'text': str(value)}


def fence(label, data):
    """A part that came from a scanned host, a scanner or a feed: fenced by the container."""
    return {'fence': re.sub(r'[^A-Z_]', '', str(label).upper())[:30] or 'DATA', 'data': data}


def _handler(kind):
    return import_module(HANDLERS[kind])


# ------------------------------------------------------------------------------------------------------------------------- state

def provider_row():
    """The configured AI provider, or None when AI is off or its settings cannot make a request (no key where one is needed, no server
    address for a self-hosted one): the stages then behave as they always did without AI."""
    from dashboard.models import AIProviderSettings
    from cvengine.ai_profiles import PROFILES
    row = AIProviderSettings.objects.filter(enabled=True).first()
    profile = PROFILES.get(getattr(row, 'provider', None))
    if row is None or profile is None:
        return None
    if profile.needs_key and not (row.api_key or '').strip():
        return None
    url = (row.base_url or '').strip()
    if (profile.needs_url and not url) or (url and not re.match(r'^https?://', url, re.I)):
        return None
    return row


def ai_on():
    return provider_row() is not None


def serving(row=None):
    """``(True, '')`` when the reviewer container may take jobs now, else ``(False, why)``."""
    from cveFeed import reviewer
    row = row if row is not None else provider_row()
    if not reviewer.env_enabled():
        return False, 'the AI reviewer container is turned off (CVENGINE_REVIEWER=0)'
    if row is None:
        return False, 'no AI provider is configured'
    if reviewer.paused():
        return False, 'scanning is paused'
    from cveFeed import ai_budget
    spent, why = ai_budget.blocked(row=row)
    if spent:  # the money budget is spent: nothing is handed out, the jobs stay queued until the next UTC day or month
        return False, why
    return True, ''


def runtime_block(row):
    """The operator's request settings as one request needs them, every layer resolved here (the Settings page, then the CVENGINE_AI_*
    variables of this server's .env, then nothing: the container falls back to the provider's own default)."""
    from cvengine.ai_profiles import AIRuntime
    from cvengine.ai_providers import _layered, reasoning_level, structured_mode
    runtime = AIRuntime.from_row(row)
    out = {name: _layered(name, runtime)[0] for name in ('request_timeout', 'connect_timeout', 'max_tokens', 'context_tokens')}
    out.update(structured_mode=structured_mode(runtime), reasoning=reasoning_level(runtime), keep_alive=runtime.keep_alive or '')
    return out


def provider_block(row):
    """The job block of the reviewer's configuration: the provider, its address and key, the model chosen (empty: the container picks the
    provider's default as the server used to), and the request settings."""
    from cvengine.ai_providers import reachable_url
    return {'provider': row.provider, 'base_url': reachable_url(row.base_url) if row.base_url else '', 'api_key': row.api_key or '',
            'model': row.model or '', 'runtime': runtime_block(row)}


def lease_seconds(row=None):
    row = row if row is not None else provider_row()
    timeout = (runtime_block(row)['request_timeout'] if row is not None else None) or 300
    return max(LEASE_MIN, min(LEASE_MAX, 3 * int(timeout) + 120))


# ----------------------------------------------------------------------------------------------------------------------- queueing

def _redact(value, depth=0):
    from cveFeed.secret_redaction import redact_text
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict) and depth < 12:
        return {k: _redact(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)) and depth < 12:
        return [_redact(v, depth + 1) for v in value]
    return value


def _clean_parts(parts):
    out = []
    for part in parts:
        if 'fence' in part:
            out.append({'fence': part['fence'], 'data': _redact(json.loads(json.dumps(part.get('data'), default=str)))})
        else:
            out.append({'text': _redact(str(part.get('text') or ''))})
    if not out or len(out) > 20:
        raise ValueError('a job has from 1 to 20 parts')
    return out


def enqueue(kind, stage, *, system, parts, schema=None, options=None, image=None, context=None, project=None, dedupe='', priority=5):
    """Queue one model call. Returns the job, or the open job already queued for the same ``(kind, dedupe)``."""
    from cveFeed import review_policy
    from cveFeed.models import AIJob
    if kind not in HANDLERS:
        raise ValueError(f'unknown AI job kind {kind!r}')
    project_id = getattr(project, 'pk', project)
    if stage in review_policy.POLICY_STAGES:  # the review policies of the project (issue 1159): appended in their own sections, hashes kept on the job
        from cvengine import ai_prompts
        system = ai_prompts.with_policies(system, review_policy.layers_for(project_id))
        context = {**dict(context or {}), 'policy': review_policy.hashes_for(project_id)}
    from cvengine.ai_profiles import STAGE_ANSWER_CAPS, stage_cache_ttl
    if stage not in STAGE_ANSWER_CAPS:  # tests/test_ai_truncation.py fails for a stage that is not in the table: a new stage must name its room
        logger.warning('AI job stage %r has no answer room in ai_profiles.STAGE_ANSWER_CAPS: it gets the default', stage)
    # every stage is sent with its own answer room and the one automatic retry of a cut-off reply (a stage may say ``retry_truncated: False``)
    # and the lifetime of Anthropic's prompt cache for its system prompt (``ai_profiles.STAGE_CACHE_TTL``; none when the stage or the switch
    # is off). The container marks the prompt only for Anthropic's own host and only when it is long enough to be cached.
    ttl = stage_cache_ttl(stage)
    options = {'max_tokens': STAGE_ANSWER_CAPS.get(stage), 'retry_truncated': True, 'cache_ttl': ttl if ttl in ('5m', '1h') else None,
               **dict(options or {})}
    options = {k: v for k, v in options.items() if v is not None}
    context = {'asked_with': asked_with(stage), **dict(context or {})}
    packet = {'system': str(system), 'parts': _clean_parts(parts), 'schema': schema, 'options': options}
    if len(json.dumps(packet, default=str)) > PACKET_MAX:
        raise ValueError('the job is too large')
    if image is not None:
        if image.get('media_type') not in MEDIA_TYPES or not isinstance(image.get('data'), str) or not 0 < len(image['data']) <= IMAGE_MAX:
            raise ValueError('the image is not one a job may carry')
        packet['image'] = {'media_type': image['media_type'], 'data': image['data']}
    try:
        with transaction.atomic():
            return AIJob.objects.create(kind=kind, stage=str(stage)[:40], project_id=project_id, dedupe=str(dedupe)[:80], priority=priority,
                                        packet=packet, context=json.loads(json.dumps(context or {}, default=str)))
    except IntegrityError:
        found = AIJob.objects.filter(kind=kind, dedupe=str(dedupe)[:80], status__in=AIJob.OPEN).first()
        if found is None:
            raise
        move_up(found.pk, priority)  # the same question, now asked by somebody who needs it sooner
        return found


def asked_with(stage, row=None):
    """Which model answers ``stage`` now, as one short key ('' with no usable provider). Kept with every job (``context['asked_with']``), so a question
    a model answered twice outside the schema is asked again when another model is configured."""
    from cvengine import ai_routing
    row = row or provider_row()
    if row is None:
        return ''
    # both the stage's own model (a bulk stage has one, ``ai_routing``) and the main one: when either changes the question is worth asking again
    model = f'{ai_routing.model_for_stage(stage, row)}|{row.model or ""}'
    return hashlib.sha256(f'{row.provider}|{row.base_url or ""}|{model}'.encode()).hexdigest()[:12]


REFUSED_FOR = timedelta(days=7)  # a question answered twice outside the schema is asked again after this, by the same model on the same evidence


def still_refused(asked, at, stage, now=None, current=None):
    """Whether a question that got two unusable answers stays unasked: the model it was asked with (``asked``) is still the one in use and ``at`` is
    less than ``REFUSED_FOR`` ago. An unknown model or time is no reason to hold it."""
    if not asked or at is None:
        return False
    current = asked_with(stage) if current is None else current
    return (not current or asked == current) and (now or timezone.now()) - at < REFUSED_FOR


def move_up(job_id, priority):
    """A queued question somebody now needs sooner goes out sooner (never later). True when it moved."""
    from cveFeed.models import AIJob
    return bool(AIJob.objects.filter(pk=job_id, status='queued', priority__gt=priority).update(priority=priority))


def remember(job, **facts):
    """Keep ``facts`` (counts and fixed wording, never a reply's text) on the job's context while its answer is applied. The context stays with the
    finished job for ``KEEP``, so what an answer needed (a repair and why, what was put right) can be counted."""
    from cveFeed.models import AIJob
    job.context = {**(job.context or {}), **facts}
    AIJob.objects.filter(pk=job.pk).update(context=job.context)


def _for_container(job, row=None):
    """The job as the container gets it. A high-volume stage is sent with the bulk model (``cvengine.ai_routing``), decided at hand-out so a
    change on the Settings page applies to the jobs already queued; a model the stage chose itself (the tag choice model) is kept."""
    from cvengine import ai_routing
    options = dict(job.packet.get('options') or {})
    if row is not None and not options.get('model'):
        routed = ai_routing.model_for_stage(job.stage, row)
        if routed:
            options['model'] = routed
    if row is not None and 'stage_reasoning' not in options:
        # the stage's own effort (``ai_profiles.STAGE_REASONING``) when the operator chose no Reasoning level: '' on the Settings page and nothing in
        # CVENGINE_AI_REASONING. ``default`` there means send nothing, so it sends no stage level either. The container applies it only to a model
        # whose effort is a request field, and an older container ignores it.
        from cvengine.ai_profiles import stage_reasoning
        level = stage_reasoning(job.stage, options.get('model') or getattr(row, 'model', ''))
        if level and getattr(row, 'reasoning', '') != 'default' and runtime_block(row).get('reasoning') is None:
            options['stage_reasoning'] = level
    if job.stage in FLEX_STAGES and flex_on() and 'service_tier' not in options:
        options['service_tier'] = 'flex'  # used only on an OpenAI provider; an older container ignores it
    out = {'id': job.pk, 'kind': job.kind, 'stage': job.stage, 'attempt': job.attempt, 'lease': job.lease,
           'system': job.packet.get('system') or '', 'parts': job.packet.get('parts') or [], 'schema': job.packet.get('schema'),
           'options': options}
    if job.packet.get('image'):
        out['image'] = job.packet['image']
    return out


def _admit(job):
    hook = getattr(_handler(job.kind), 'job_admit', None)
    if hook is None:
        return True
    try:
        answer = hook(job)
    except Exception:  # noqa: BLE001 - a stage that cannot decide keeps its job queued
        logger.exception('AI job %s: the admission check failed', job.pk)
        return False
    return 'drop' if answer == 'drop' else bool(answer)


def _expire(job, now, category='expired'):
    from cveFeed.models import AIJob
    if not AI_JOB.move(AIJob.objects.filter(pk=job.pk), AI_EXPIRED, only_from=(AI_QUEUED,), finished_at=now, error_category=category):
        return False
    hook = getattr(_handler(job.kind), 'job_expired', None)
    if hook is not None:
        try:
            hook(job)
        except Exception:  # noqa: BLE001
            logger.exception('AI job %s: its stage could not be told it expired', job.pk)
    return True


def give_way(kinds, project_id=None, now=None):
    """End the least valuable question of ``kinds`` (of one project, or of any) that is only queued, so that one about an undecided KEV or exploited match
    can have its place in a day's limit. No call was made for it, so its claim (``TriageCall``) goes too; its finding stays pending and is asked another
    day. What a person waits for, and a question the container already has, never gives way. True when a place was freed."""
    from cveFeed import ai_value
    from cveFeed.models import AIJob, TriageCall
    now = now or timezone.now()
    today = TriageCall.objects.filter(started_at__gte=now.replace(hour=0, minute=0, second=0, microsecond=0), status='running')
    rows = AIJob.objects.filter(kind__in=kinds, status='queued', attempt=1, priority__gt=ai_value.PERSON)
    if project_id is not None:
        rows = rows.filter(project_id=project_id)
    for job in rows.order_by('-priority', '-created_at', '-id').iterator(chunk_size=200):
        claim = today.filter(pk=(job.context or {}).get('claim')).first()
        if claim is not None and _expire(job, now, 'gave_way'):  # one queued on another day holds no place of today
            TriageCall.objects.filter(pk=claim.pk).delete()
            return True
    return False


_small_handouts = itertools.count()
_bulk_turns = itertools.count()  # where the next hand-out's bulk turn starts (next_jobs)
_check_handouts = itertools.count()  # the share of a hand-out reserved for writing checks (_check_slots)
CHECK_SLOT_FLOOR = 25  # percent: at least one slot in four goes to writing checks while the reservation is on


def _check_slots(limit, share):
    """How many of a hand-out of ``limit`` jobs go first to writing checks (``ai_budget.CHECK_WRITING_KINDS``) that have waited: ``share``
    percent of it, at least one slot in four, none when the share is 0. A part of a slot is served on that share of the hand-outs, so a container
    that asks for one job at a time still gets check work on one hand-out in four."""
    if not share:
        return 0
    whole, part = divmod(max(0, int(limit)) * max(int(share), CHECK_SLOT_FLOOR), 100)
    if not part:
        return whole
    n = next(_check_handouts)  # spread evenly: a quarter of a slot is one hand-out in four, never 25 in a row out of 100
    return whole + ((n + 1) * part // 100 - n * part // 100)


def _bulk_slots(limit, share=None):
    """How many of a hand-out of ``limit`` jobs are kept for bulk work (``BULK_PRIORITY``) that has waited: ``share`` percent of it
    (``ai_levers.bulk_share``: 25, one in ``BULK_SHARE``, unless the auto-tuning advisor moved it within 10 to 50 or the environment pins it). A
    part of a slot is served on that share of the hand-outs, spread evenly, so a rate limited container that asks for one job at a time still
    serves bulk work."""
    if share is None:
        from cveFeed import ai_levers
        share = ai_levers.bulk_share()
    whole, part = divmod(max(0, int(limit)) * max(0, int(share)), 100)
    if not part:
        return whole
    n = next(_small_handouts)
    return whole + ((n + 1) * part // 100 - n * part // 100)


def next_jobs(limit=8, now=None):
    """Up to ``limit`` jobs for the container, each leased to it for a while with a fresh lease token, oldest of the most urgent first.
    Nothing while the queue may not be served (``serving``).

    Priority is what the question is worth (``cveFeed.ai_value``, the order of the proof queue). Undecided KEV matches, critical ones with an exploit
    and what a person asked for go first, before any share below; while the day's budget is short (``ai_budget.short``) the work worth least is not
    handed out at all.

    Urgent kinds (priority under ``BULK_PRIORITY``: triage, validation planning, an administrator's guidance) go first, but they never take
    the whole hand-out while bulk work has waited ``BULK_AFTER``: ``_bulk_slots`` of it go to bulk kinds (CVE guidance, template drafts, tag
    targeting, host reviews), one kind after another in turn, each hand-out starting at the next kind, and any slot the urgent kinds leave
    empty goes to bulk work too. Strict priority
    order let a triage queue that never emptied hold every bulk job back for days. A kind whose stage holds its jobs back (``job_admit``) gives
    its turn to the next. Before both, ``_check_slots`` of the hand-out go to writing checks (detection records and template drafts) that have
    waited, and while the other stages have spent today's dollars less the unused check writing reserve (``ai_budget.check_reserve``), only
    check work, undecided KEV and exploited matches and what a person waits for go out. The reserved share is at most half, so the urgent kinds
    always keep at least one slot in four of a hand-out of four."""
    from django.db.models import Min, Q
    from cveFeed.models import AIJob
    row = provider_row()
    if not serving(row)[0]:
        return []
    now = now or timezone.now()
    release_expired(now)
    limit = max(1, min(int(limit or 1), BATCH_MAX))
    seconds = lease_seconds(row)
    taken, size = [], [0]

    def take(job):
        admitted = _admit(job) if job.attempt == 1 else True
        if admitted == 'drop':
            _expire(job, now, 'dropped')
            return False
        if not admitted:
            held.add(group(job))
            return False
        job.status, job.lease, job.lease_until, job.leases = 'leased', secrets.token_hex(12), now + timedelta(seconds=seconds), job.leases + 1
        job.save(update_fields=['status', 'lease', 'lease_until', 'leases', 'updated_at'])
        packet = _for_container(job, row)
        size[0] += len(json.dumps(packet, default=str))
        taken.append(((job.priority, job.created_at, job.pk), packet))
        return True

    def full():
        return len(taken) >= limit or size[0] > BATCH_BYTES

    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    # held: the groups whose limit is used up; their other jobs are passed over for the rest of this hand-out. A job queued today has its place in today's
    # limit already, so one from an earlier day that is refused says nothing about it
    held, tried = set(), set()

    def group(job):
        return job.kind, job.project_id, job.created_at < midnight

    def offers(rows, window=WINDOW):
        """The jobs of ``rows`` in order, a window at a time. What a stage would not ask today is stepped over with everything else of that kind,
        project and day, and the next window is read past it: a window full of one project's held questions hid the question of another."""
        while True:
            skip = Q()
            for kind, project_id, earlier in held:
                day = Q(created_at__lt=midnight) if earlier else Q(created_at__gte=midnight)
                skip |= day & (Q(kind=kind, project_id=project_id) if project_id is not None else Q(kind=kind, project_id__isnull=True))
            page = [job for job in (rows.exclude(skip) if held else rows)[:window] if job.pk not in tried]
            if not page:
                return
            for job in page:
                if group(job) not in held:
                    tried.add(job.pk)
                    yield job

    from cveFeed import ai_budget, ai_value
    checks = ai_budget.CHECK_WRITING_KINDS
    reserve = ai_budget.check_reserve(now, row, waiting=lambda: AIJob.objects.filter(status='queued', kind__in=checks).exists())
    # a short budget: what is worth least stays queued (a check writing job of any worth still has what is left of its own reserve)
    may_go = Q()
    if ai_budget.short(now, row):
        may_go = Q(priority__lt=ai_value.LOW) | (Q(kind__in=checks) if reserve['left'] else Q(pk__in=[]))
    with transaction.atomic():
        queued = AIJob.objects.select_for_update(skip_locked=True).filter(may_go, status='queued').order_by('priority', 'created_at', 'id')
        if reserve['holding']:
            # the other stages have spent today's limit less the part of the check writing reserve still unused: of the rest only undecided KEV and
            # exploited matches and what a person waits for still go (the hard stop, ``ai_budget.blocked``, is what ends those)
            queued = queued.filter(Q(kind__in=checks) | Q(priority__lte=ai_value.PERSON))
        for job in offers(queued.filter(priority__lte=ai_value.PERSON)):
            # undecided KEV matches, then critical ones with an exploit, then what a person waits for: before any reserved share. These are few
            # (each question is asked once), so they never hold the rest back for long
            if full():
                break
            take(job)
        waiting = AIJob.objects.filter(may_go, status='queued', priority__gte=BULK_PRIORITY)
        if reserve['holding']:
            waiting = waiting.filter(kind__in=checks)
        oldest = dict(waiting.order_by().values_list('kind').annotate(oldest=Min('created_at')))
        lanes = {kind: offers(queued.filter(kind=kind, priority__gte=BULK_PRIORITY), BULK_WINDOW) for kind in sorted(oldest)}

        def take_bulk(slots, kinds):
            kinds = [k for k in kinds if k in lanes]
            while slots > 0 and kinds and not full():
                for kind in list(kinds):  # one job of each bulk kind in turn
                    if slots <= 0 or full():
                        break
                    if next((j for j in lanes[kind] if take(j)), None) is None:
                        kinds.remove(kind)  # nothing more of this kind can go now
                        lanes.pop(kind)
                    else:
                        slots -= 1

        # each hand-out starts its turn at the next bulk kind: in name order the same one or two kinds took every bulk slot of every hand-out
        # while a triage backlog filled the rest, and the kinds named later (tag targeting, template drafts) were never served
        names = sorted(oldest)
        start = next(_bulk_turns) % len(names) if names else 0
        by_turn = names[start:] + names[:start]
        waited = [kind for kind in by_turn if oldest[kind] <= now - BULK_AFTER]
        # writing checks first: the reserved share of the hand-out (ai_budget.check_share), before the bulk turn and the urgent kinds
        writing = [kind for kind in waited if kind in checks]
        if writing and queued.filter(kind__in=checks, priority__lt=BULK_PRIORITY).exists():
            writing = []  # checks somebody needs wait too (a refused draft, a CVE with an undecided host): they are next in line below, before these
        room = limit - len(taken)
        take_bulk(_check_slots(room, reserve['share']) if writing and room else 0, writing)
        take_bulk(_bulk_slots(room) if waited and room else 0, [kind for kind in waited if kind in lanes])
        for job in offers(queued.filter(priority__lt=BULK_PRIORITY)):
            if full():
                break
            take(job)
        take_bulk(limit - len(taken), [kind for kind in by_turn if kind in lanes])  # what the urgent kinds left
    return [packet for _key, packet in sorted(taken, key=lambda item: item[0])]  # the most urgent first, as before


def release_expired(now=None):
    """Leases that ran out go back to the queue; a job handed out MAX_LEASES times without an answer fails."""
    from cveFeed.models import AIJob
    now = now or timezone.now()
    stale = list(AIJob.objects.filter(status='leased', lease_until__lt=now).values_list('pk', 'leases'))
    for pk, leases in stale:
        if leases >= MAX_LEASES:
            if AI_JOB.move(AIJob.objects.filter(pk=pk), AI_ANSWERED, only_from=(AI_LEASED,), result={'error': 'lease_expired'}, lease='',
                           error_category='lease_expired', answered_at=now):
                _schedule(pk)
        else:
            AI_JOB.move(AIJob.objects.filter(pk=pk, lease_until__lt=now), AI_QUEUED, only_from=(AI_LEASED,), lease='', lease_until=None)
    return len(stale)


# ------------------------------------------------------------------------------------------------------------------------- answers

def _count(value, high=10_000_000):
    if isinstance(value, bool):
        return None
    try:
        value = int(value)
    except (TypeError, ValueError):
        return None
    return value if 0 <= value <= high else None


def _finding_kind(job):
    """The finding kind a triage job asked about (``triage._ask`` puts it in the context), '' for any other job."""
    kind = (job.context or {}).get('finding_kind') if isinstance(job.context, dict) else ''
    return kind if isinstance(kind, str) and re.fullmatch(r'[a-z_]{1,16}', kind) else ''


# Stages whose answer nobody waits on (a queue works them in the background): sent at the provider's Flex tier, half price, when the provider is
# OpenAI or an OpenAI-compatible gateway in front of Azure OpenAI. The container asks again at the normal tier when Flex refuses (HTTP 429 or a
# model without Flex). CVENGINE_AI_FLEX=off sends every stage at the normal tier.
FLEX_STAGES = frozenset(('finding_triage', 'finding_triage_repair', 'validation_plan', 'cve_detection', 'local_check_suggestion',
                         'template_generation', 'template_validation'))


def flex_on():
    return os.environ.get('CVENGINE_AI_FLEX', '').strip().lower() not in ('off', '0', 'false', 'no')


def _record_calls(job, provider, calls, now):
    """One AIUsage row per call the container made for the job (at most eight): counts and outcome only, never text."""
    from cveFeed.models import AIUsage
    rows = []
    for call in calls[:8] if isinstance(calls, list) else []:
        if not isinstance(call, dict):
            continue
        status = 'succeeded' if call.get('status') == 'succeeded' else 'failed'
        category = call.get('category') if call.get('category') in CATEGORIES else ('' if status == 'succeeded' else 'unexpected_error')
        if call.get('retried') and category == 'output_truncated':
            category = 'truncated_retried'  # cut off and asked again with more room: only a cut-off that survives the retry is a failure
        stop = str(call.get('stop_reason') or '')
        model = str(call.get('model') or job.model or '')
        actual = str(call.get('actual_model') or '')
        duration = _count(call.get('duration_ms'), 24 * 3600 * 1000)
        rows.append(AIUsage(provider=provider, model=model[:200] if MODEL_NAME.match(model) else '', actual_model=actual[:200] if MODEL_NAME.match(actual) else '',
                            stage=job.stage, status=status, error_category=category, started_at=now - timedelta(milliseconds=duration or 0),
                            stop_reason=stop[:24] if re.fullmatch(r'[a-z_]{1,24}', stop) else '',
                            input_tokens=_count(call.get('input_tokens')), output_tokens=_count(call.get('output_tokens')),
                            cache_read_tokens=_count(call.get('cache_read_tokens')), cache_write_tokens=_count(call.get('cache_write_tokens')),
                            reasoning_tokens=_count(call.get('reasoning_tokens')), finding_kind=_finding_kind(job), project_id=job.project_id,
                            service_tier=tier if re.fullmatch(r'[a-z_]{1,16}', tier := str(call.get('service_tier') or '')) else '',
                            duration_ms=duration))
    AIUsage.objects.bulk_create(rows)
    return rows


def submit(job_id, body, now=None):
    """Take the container's answer for one job: ``{lease, text | error, provider, model, calls: [...], http_status?, stop_reason?}``.
    Refused (JobError) for an unknown job (404), a lease that is not the job's current one (409) or a malformed body (400). Returns
    ``{accepted: true}``; the stage continues in a Celery task."""
    from cveFeed.models import AIJob
    from cvengine.ai_profiles import PROFILES
    if not isinstance(body, dict):
        raise JobError('body must be a JSON object')
    has_text, error = isinstance(body.get('text'), str), body.get('error')
    if has_text == (error is not None):
        raise JobError('send either text or error')
    if has_text and len(body['text']) > REPLY_MAX:
        raise JobError('the answer is too long')
    if error is not None and error not in CATEGORIES:
        raise JobError('error must be one of the known categories')
    provider = body.get('provider') if body.get('provider') in PROFILES else ''
    model = str(body.get('model') or '')
    model = model if MODEL_NAME.match(model) else ''
    now = now or timezone.now()
    with transaction.atomic():
        job = AIJob.objects.select_for_update().filter(pk=job_id).first()
        if job is None:
            raise JobError('not found', 404)
        lease = body.get('lease')
        if job.status != 'leased' or not job.lease or not isinstance(lease, str) or not secrets.compare_digest(lease, job.lease):
            raise JobError('this job is no longer leased to you', 409)
        rows = _record_calls(job, provider, body.get('calls'), now)
        _count_retries(job, rows)
        if has_text:
            job.result = {'text': body['text']}
        else:
            message = str(body.get('provider_message') or '')[:300]
            usage_limit = bool(message) and ai_pause.is_usage_limit(message)
            job.result = {'error': error, **({'provider_message': message} if usage_limit else {}), **({'http_status': body['http_status']} if _count(body.get('http_status'), 999) else {}),
                          **({'stop_reason': str(body['stop_reason'])[:40]} if isinstance(body.get('stop_reason'), str) else {})}
            job.error_category = error
        job.status, job.lease, job.lease_until, job.answered_at = 'answered', '', None, now
        job.provider, job.model = provider, model
        job.input_tokens = job.input_tokens + sum(r.input_tokens or 0 for r in rows)
        job.output_tokens = job.output_tokens + sum(r.output_tokens or 0 for r in rows)
        job.save()
        pk = job.pk
        transaction.on_commit(lambda: _schedule(pk))
    if has_text:
        ai_pause.resolve_alert(now)
    elif usage_limit:
        ai_pause.raise_alert(message, now)
    return {'accepted': True}


def _count_retries(job, rows):
    """A cut-off reply asked again is one more billable request for the stage's own daily budget: a triage's retry is written to the triage
    ledger as a repair is, so ``TRIAGE_MAX_PER_DAY`` counts what was billed. The other stages' budgets (one template draft per CVE per
    week, ``TEMPLATE_GEN_MAX_PER_DAY`` a day with a draft's one repair round counted apart, one detection attempt per CVE per week, the
    planning budgets with their repair rows, the template tag targeting cap from the usage rows themselves) count jobs, and one attempt of a job makes at most
    two requests."""
    retried = sum(1 for r in rows if r.error_category == 'truncated_retried')
    if not retried or job.kind != 'triage':
        return
    try:
        from cveFeed import triage
        claim = triage._claim_of(job)
        for _ in range(retried if claim is not None else 0):
            triage._count_repair(claim, job.context.get('kind'))
    except Exception:  # noqa: BLE001 - accounting never changes an answer
        logger.warning('AI job %s: its retry could not be counted against the triage budget', job.pk, exc_info=True)


def _schedule(pk):
    try:
        from cveFeed.tasks import apply_ai_job
        apply_ai_job.apply_async(args=[pk])
    except Exception:  # noqa: BLE001 - the housekeeping pass applies an answer whose task was lost
        logger.warning('AI job %s: could not queue its continuation; the housekeeping pass will apply it', pk, exc_info=True)


def apply(job_id):
    """Continue the stage of one answered job: its ``job_answer`` (or ``job_failure``) runs once, outside any long transaction. A Retry
    queues the job again with its new parts; otherwise the raw answer is dropped and the job is finished."""
    from cveFeed.models import AIJob
    now = timezone.now()
    if not AI_JOB.move(AIJob.objects.filter(pk=job_id), AI_APPLYING, updated_at=now):
        return None
    job = AIJob.objects.get(pk=job_id)
    module = _handler(job.kind)
    outcome, status = None, AI_APPLIED
    try:
        if 'text' in job.result:
            from cveFeed.secret_redaction import redact_text
            answer = job.result['text']
            if (job.packet.get('options') or {}).get('redact_reply', True):  # a stage whose answer must stay literal (a template) opts out
                answer = redact_text(answer)
            outcome = module.job_answer(job, answer)
        else:
            status = AI_FAILED
            module.job_failure(job, job.result.get('error') or 'unexpected_error', job.result)
    except Exception:  # noqa: BLE001 - a continuation that breaks fails its job, never the worker
        logger.exception('AI job %s (%s): could not apply the answer', job.pk, job.kind)
        status, job.error_category = AI_FAILED, 'apply_error'
    # Each end is a move from applying only: the housekeeping pass may have given this job up as lost meanwhile (apply_lost, its stage already told),
    # and a continuation that finishes after that does not overwrite it.
    mine = AIJob.objects.filter(pk=job.pk)
    if isinstance(outcome, Retry):
        if not AI_JOB.move(mine, AI_QUEUED, only_from=(AI_APPLYING,), packet={**job.packet, 'parts': _clean_parts(outcome.parts)},
                           stage=str(outcome.stage)[:40], attempt=job.attempt + 1, result={}, leases=0, updated_at=timezone.now()):
            logger.warning('AI job %s: its retry came after the job was given up as lost; it is not asked again', job.pk)
            return 'lost'
        return 'retry'
    now = timezone.now()  # the question (and any reply in it) goes too
    if not AI_JOB.move(mine, status, only_from=(AI_APPLYING,), result={}, packet={}, finished_at=now, error_category=job.error_category, updated_at=now):
        logger.warning('AI job %s: it finished (%s) after it was given up as lost; it stays lost', job.pk, status)
        return 'lost'
    return status


def housekeeping(now=None):
    """Every few minutes: leases that ran out go back to the queue, answers whose Celery task was lost are applied, a continuation that
    died is failed, jobs never answered within TTL expire (their stage is told), and finished jobs past KEEP are deleted."""
    from cveFeed.models import AIJob
    now = now or timezone.now()
    out = {'released': release_expired(now), 'applied': 0, 'stuck': 0, 'expired': 0}
    for pk in AIJob.objects.filter(status='answered', answered_at__lt=now - APPLY_GRACE).values_list('pk', flat=True)[:200]:
        apply(pk)
        out['applied'] += 1
    # A continuation that died (its worker was killed mid-apply): the job fails and its stage is told, as a failed call would be, so a stage that
    # waits for the answer (a review, a template, a triage claim) does not wait for ever.
    for job in AIJob.objects.filter(status=AI_APPLYING, updated_at__lt=now - APPLY_STUCK)[:200]:
        if AI_JOB.move(AIJob.objects.filter(pk=job.pk, updated_at__lt=now - APPLY_STUCK), AI_FAILED, only_from=(AI_APPLYING,),
                       error_category='apply_lost', result={}, finished_at=now, updated_at=now):
            out['stuck'] += 1
            try:
                _handler(job.kind).job_failure(job, 'apply_lost', {})
            except Exception:  # noqa: BLE001 - a stage that cannot be told never stops the housekeeping
                logger.exception('AI job %s: its stage could not be told it was lost', job.pk)
    for job in AIJob.objects.filter(status='queued', created_at__lt=now - TTL)[:500]:
        out['expired'] += _expire(job, now)
    AIJob.objects.filter(status__in=(AI_APPLIED, AI_FAILED, AI_EXPIRED), finished_at__lt=now - KEEP).delete()
    return out


def waiting(now=None):
    """For the UI: ``{queued, oldest_minutes, serving, why, waiting_for_reviewer}``. ``waiting_for_reviewer`` is true when AI work is
    queued and the reviewer container is not taking it: turned off, never called in, or the oldest job has waited past WAITING_AFTER."""
    from cveFeed.models import AIJob
    now = now or timezone.now()
    queued = AIJob.objects.filter(status='queued')
    count = queued.count()
    oldest = queued.order_by('created_at').values_list('created_at', flat=True).first()
    ok, why = serving()
    minutes = int((now - oldest).total_seconds() // 60) if oldest else 0
    if ok and count:
        from agentapi import builtin_reviewer
        status = builtin_reviewer.status()
        if not status.get('token'):
            ok, why = False, 'the server has not handed the reviewer container its token yet'
        elif oldest and now - oldest > WAITING_AFTER:
            seen = _parsed(status.get('last_seen'))
            if seen is not None and now - seen <= CALLED_RECENTLY:
                # the container is asking and the jobs still wait: not counted as the container being down. The reason given is the one that
                # holds (``held_reason``): the provider rate limiting, a stage's daily limit really spent, or work not due yet.
                why = (f'{count} AI job(s) queued, the oldest for {minutes} minutes: the reviewer container is taking work (last call: '
                       f"{status.get('last_seen')}), and {held_reason(now)}")
            elif seen is None:
                # never heard from: say so, rather than a number of minutes that is really the age of the oldest job
                ok, why = False, 'the reviewer container has never asked this server for work since it was set up'
            else:
                silent = int(max(0, (now - seen).total_seconds()) // 60)
                ok, why = False, (f"the reviewer container last asked for work {silent} minute{'s' if silent != 1 else ''} ago "
                                  f"({seen.strftime('%Y-%m-%d %H:%M')} UTC) and has not asked since")
    # held by the AI money limit (``ai_budget``): the container is fine and the strip already says the limit, when it resumes and the spend, once.
    # Not reported again as waiting for the container (that repeated the budget sentence inside a second notice).
    budget = False
    if not ok:
        from cveFeed import ai_budget
        budget = bool(why) and why == ai_budget.blocked()[1]
    return {'queued': count, 'oldest_minutes': minutes, 'serving': ok, 'why': why, 'held_by_budget': budget,
            'waiting_for_reviewer': bool(count and not ok and not budget)}


RATE_LIMIT_WINDOW = timedelta(minutes=15)


def held_reason(now=None):
    """Why queued AI jobs wait while the reviewer container is taking work, in words for the reason that holds now: the provider refused calls with
    a rate limit lately (the container waits as the provider asks and the refused jobs are asked again), a stage's daily limit is really used up (the
    host review is the stage whose limit holds queued jobs back), or neither, and the jobs are simply not due yet."""
    from cveFeed.models import AIJob, AIUsage
    now = now or timezone.now()
    limited = AIUsage.objects.filter(started_at__gte=now - RATE_LIMIT_WINDOW, status='failed', error_category='provider_rate_limit').count()
    reasons = []
    if limited:
        reasons.append(f"the AI provider refused {limited} call{'s' if limited != 1 else ''} with a rate limit in the last 15 minutes, so the "
                       f"reviewer container waits as the provider asks and the refused jobs are asked again")
    from cveFeed import host_review
    ok, why = host_review.available(now)
    if not ok and 'limit' in why:
        held = AIJob.objects.filter(status='queued', kind='host_review').count()
        if held:
            reasons.append(f"{held} host review{'s' if held != 1 else ''} wait{'' if held != 1 else 's'} for tomorrow because "
                           f"{why}")
    backlog = AIJob.objects.filter(status='queued', created_at__lt=now - WAITING_AFTER).count()
    if backlog > BATCH_MAX:  # more than one hand-out has waited: a backlog the container works through, not jobs a stage holds back
        reasons.append(f"{backlog:,} of them wait their turn: the container answers the most urgent kinds first and keeps one slot in "
                       f"{BULK_SHARE} of every hand-out for bulk work such as CVE guidance")
    if not reasons:
        return 'these are held back by their stage until they are due (a retry waiting for its time)'
    return '; '.join(reasons)


def _parsed(value):
    """An ISO timestamp as an aware datetime, or None."""
    if not value:
        return None
    try:
        from django.utils.dateparse import parse_datetime
        stamp = parse_datetime(str(value))
    except (TypeError, ValueError):
        return None
    if stamp is not None and timezone.is_naive(stamp):
        from datetime import timezone as utc_zone
        stamp = stamp.replace(tzinfo=utc_zone.utc)
    return stamp


def waiting_message(state=None):
    """One plain sentence for a page, or '' when nothing waits."""
    state = state or waiting()
    if not state['waiting_for_reviewer']:
        return ''
    queued, minutes = state['queued'], state['oldest_minutes']
    return (f"AI is waiting for the reviewer container: {queued:,} AI job{'s' if queued != 1 else ''} queued, the oldest for {minutes} "
            f"minute{'s' if minutes != 1 else ''}, because {str(state['why']).rstrip('. ')}.")


def digest(text_value):
    """A short digest of an answer, for a diagnostic that must not hold its text."""
    return hashlib.sha256(str(text_value).encode()).hexdigest()[:12]
