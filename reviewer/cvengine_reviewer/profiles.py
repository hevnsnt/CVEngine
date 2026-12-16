"""What each AI provider can do: a copy of the server's table (web/cvengine/ai_profiles.py, the part that shapes a request), so the requests the
pipeline's AI jobs make from this container are the ones the server made itself before 1.4. Standard library only.

The server's test ``tests/test_ai_jobs.py`` compares this table with the server's, field by field, so the two cannot drift apart.
"""
import re
from dataclasses import dataclass

DEFAULT_REPLY_CAP = 2048  # the reply limit (tokens) of Anthropic and of a self-hosted server when nothing else is set
STAGE_REPLY_CAPS = {'triage': 400}  # a triage answer is a short JSON object: 300 cut off 14% of them on a local model (issue 209), 400 does not

REASONING_LEVELS = ('off', 'low', 'medium', 'high', 'max')  # CVENGINE_AI_REASONING; unset sends nothing
MECHANISMS = ('none', 'effort', 'toggle', 'budget', 'adaptive')
TRANSPORTS = ('anthropic', 'openai_chat', 'ollama')


# ----------------------------------------------------------------------------- reasoning: which mechanism a model has

_OPENAI_NO_EFFORT = re.compile(r'o1-mini|o1-preview|chat')  # o1-mini, o1-preview and the *-chat-latest aliases refuse reasoning_effort
_OPENAI_REASONING = re.compile(r'^(?:o\d+|gpt-5|gpt-6)(?:[.-]|$)')
# The effort that switches an OpenAI model's reasoning off: `none` from gpt-5.1 on and for the gpt-6 family, `minimal` for the first gpt-5
# models (gpt-5, gpt-5-mini, gpt-5-nano), which do not take `none`. Checked with real requests on 2026-12-05 (gpt-5-mini took `minimal`,
# gpt-5.4-nano and gpt-6-luna took `none`). The o-series cannot be switched off: None.
_OPENAI_NONE = re.compile(r'^(?:gpt-5\.[1-9]\d*|gpt-6)(?:[.-]|$)')
_OPENAI_MINIMAL = re.compile(r'^gpt-5(?:-|$)')



def _openai_reasoning(model):
    """OpenAI's o-series, gpt-5 and gpt-6 families take ``reasoning_effort`` (chat completions)."""
    name = (model or '').lower().removeprefix('openai/')
    return 'effort' if _OPENAI_REASONING.match(name) and not _OPENAI_NO_EFFORT.search(name) else 'none'


def openai_off_effort(model):
    """The ``reasoning_effort`` that switches this OpenAI model's reasoning off (``none`` or ``minimal``), or None when it has none."""
    name = (model or '').lower().removeprefix('openai/')
    if _OPENAI_NONE.match(name):
        return 'none'
    if _OPENAI_MINIMAL.match(name):
        return 'minimal'
    return None


_CLAUDE = re.compile(r'claude-(?:(opus|sonnet|haiku|fable|mythos)-(\d+)(?:-(\d{1,2}))?(?!\d)|(\d+)(?:-(\d{1,2}))?-(opus|sonnet|haiku)(?!\w))')


def claude_version(model):
    """``(family, major, minor)`` from a Claude model id (``claude-sonnet-4-5-20250929``, ``claude-3-7-sonnet-latest``, ``claude-opus-5``, a
    Bedrock or Vertex spelling of either), or None when it is not one."""
    match = _CLAUDE.search((model or '').lower())
    if not match:
        return None
    family, major, minor, old_major, old_minor, old_family = match.groups()
    if family:
        return family, int(major), int(minor or 0)
    return old_family, int(old_major), int(old_minor or 0)


# The shortest prompt Anthropic will cache, by model: a COPY of ``web/cvengine/ai_profiles.cache_min_tokens`` (this image cannot import the
# server). ``web/tests/test_ai_prompt_cache.py`` fails when the two differ. A shorter prefix marked for the cache is processed normally.
CACHE_MIN_DEFAULT = 4096


def cache_min_tokens(model):
    version = claude_version(model)
    if not version:
        return CACHE_MIN_DEFAULT
    family, major, minor = version
    if family in ('fable', 'mythos'):
        return 512
    if family == 'opus':
        return 512 if (major, minor) >= (5, 0) else 2048 if (major, minor) == (4, 7) else 4096 if (major, minor) in ((4, 5), (4, 6)) else 1024
    if family == 'sonnet':
        return 512 if (major, minor) >= (5, 5) else 1024
    if family == 'haiku':
        return 512 if (major, minor) >= (5, 5) else 4096 if (major, minor) >= (4, 5) else 2048
    return CACHE_MIN_DEFAULT


def _anthropic_reasoning(model):
    """``adaptive`` (``thinking: {"type": "adaptive"}`` plus ``output_config.effort``) from 4.6 on, and for every Fable and Mythos; ``budget``
    (``thinking: {"type": "enabled", "budget_tokens": N}``) from 3.7 up to 4.5; ``none`` before that (no extended thinking) and for a name that is
    not a Claude model."""
    version = claude_version(model)
    if not version:
        return 'none'
    family, major, minor = version
    if family in ('fable', 'mythos'):
        return 'adaptive' if major >= 5 else 'none'  # UNVERIFIED: there is no Fable or Mythos before 5; assumed adaptive for any
    if (major, minor) >= (4, 6):
        return 'adaptive'
    if (major, minor) >= (3, 7):
        return 'budget'
    return 'none'


# Models that think when `thinking` is left out and still take an explicit `{"type": "disabled"}`. Every other adaptive model either does not
# think unless asked (Opus 4.6 to 4.8, Sonnet 4.6: nothing needs sending to turn it off) or cannot have it turned off (Fable, Mythos, Opus 5.5,
# Sonnet 5.5: `disabled` is rejected with a 400), so "off" sends nothing for them.
# UNVERIFIED: read from Anthropic's model documentation, not from a request made for this table: Opus 5 and Haiku 5.5 accept `disabled`
# only at effort `high` or below (no effort is sent here, their default is at or below it); Sonnet 5.5 would need `between_tools`, left out.
_CAN_DISABLE = {('opus', 5, 0), ('sonnet', 5, 0), ('haiku', 5, 5)}


def anthropic_can_disable(model):
    version = claude_version(model)
    return bool(version) and _anthropic_reasoning(model) == 'adaptive' and version in _CAN_DISABLE


# A local model that reasons by default and has a switch. Matched on the model's name: the server does not say.
# UNVERIFIED: the families are the ones that ship a reasoning mode as of this writing; a new one is not recognised until it is added here.
_LOCAL_REASONING = re.compile(r'qwen3|r1|gpt-oss|magistral', re.I)


def _local_reasoning(model):
    return 'toggle' if _LOCAL_REASONING.search(model or '') else 'none'


def _no_reasoning(model):
    return 'none'


@dataclass(frozen=True)
class ProviderProfile:
    id: str
    label: str
    transport: str  # anthropic | openai_chat | ollama
    default_base: str  # the vendor's own address ('' when there is none: you run the server). Anthropic's is the whole messages URL.
    default_model: str  # '' when the user must choose one
    needs_key: bool  # False: the key is optional (vLLM, LM Studio) or unused (Ollama)
    needs_url: bool  # True: you run the server, so there is no default address
    port: int  # a self-hosted server's usual port, for the address hints (0 for a hosted one)
    token_param: str  # max_tokens | max_completion_tokens | num_predict. OpenAI's own host takes the second; any other address says max_tokens
    reply_cap: int  # the reply limit sent when the operator set none (0: none is sent)
    reply_cap_by_stage: bool  # True: a stage's own limit (STAGE_REPLY_CAPS) replaces reply_cap
    temperature_ok: bool  # a stage's pinned temperature is sent
    seed_ok: bool  # a stage's pinned seed is sent
    structured: tuple  # the structured-output ladder, best first ('none' last); () when the provider is never sent a schema
    structured_default: bool  # sent a schema without CVENGINE_AI_STRUCTURED=all
    reasoning_detect: object  # model name -> one of MECHANISMS
    reasoning_field: str  # the request field the opt-in setting uses: reasoning_effort | thinking | think | '' (set it on the server)


PROFILES = {p.id: p for p in (
    ProviderProfile(
        id='anthropic', label='Anthropic', transport='anthropic', default_base='https://api.anthropic.com/v1/messages', default_model='claude-haiku-5-5',
        needs_key=True, needs_url=False, port=0, token_param='max_tokens', reply_cap=DEFAULT_REPLY_CAP, reply_cap_by_stage=False,
        temperature_ok=False, seed_ok=False, structured=(), structured_default=False,
        reasoning_detect=_anthropic_reasoning, reasoning_field='thinking'),
    ProviderProfile(
        id='openai', label='OpenAI', transport='openai_chat', default_base='https://api.openai.com/v1', default_model='gpt-5.4-nano',
        needs_key=True, needs_url=False, port=0, token_param='max_completion_tokens', reply_cap=0, reply_cap_by_stage=False,
        temperature_ok=False, seed_ok=False, structured=('json_schema', 'json_object', 'none'), structured_default=False,
        reasoning_detect=_openai_reasoning, reasoning_field='reasoning_effort'),
    ProviderProfile(
        id='openrouter', label='OpenRouter', transport='openai_chat', default_base='https://openrouter.ai/api/v1', default_model='',
        needs_key=True, needs_url=False, port=0, token_param='max_tokens', reply_cap=0, reply_cap_by_stage=False,
        temperature_ok=False, seed_ok=False, structured=('json_schema', 'json_object', 'none'), structured_default=False,
        # UNVERIFIED: OpenRouter has its own `reasoning` object; it is not used yet, so a model behind it gets nothing
        reasoning_detect=_no_reasoning, reasoning_field=''),
    ProviderProfile(
        id='ollama', label='Ollama', transport='ollama', default_base='', default_model='',
        needs_key=False, needs_url=True, port=11434, token_param='num_predict', reply_cap=DEFAULT_REPLY_CAP, reply_cap_by_stage=True,
        temperature_ok=True, seed_ok=True, structured=('json_schema', 'json', 'none'), structured_default=True,
        reasoning_detect=_local_reasoning, reasoning_field='think'),
    ProviderProfile(
        id='vllm', label='vLLM', transport='openai_chat', default_base='', default_model='',
        needs_key=False, needs_url=True, port=8000, token_param='max_tokens', reply_cap=DEFAULT_REPLY_CAP, reply_cap_by_stage=True,
        temperature_ok=True, seed_ok=True, structured=('json_schema', 'json_object', 'none'), structured_default=True,
        reasoning_detect=_local_reasoning, reasoning_field=''),
    ProviderProfile(
        id='lmstudio', label='LM Studio', transport='openai_chat', default_base='', default_model='',
        needs_key=False, needs_url=True, port=1234, token_param='max_tokens', reply_cap=DEFAULT_REPLY_CAP, reply_cap_by_stage=True,
        temperature_ok=True, seed_ok=True, structured=('json_schema', 'json_object', 'none'), structured_default=True,
        reasoning_detect=_local_reasoning, reasoning_field=''),
)}


# ----------------------------------------------------------------------------- reasoning: the fields to send

# Tokens `thinking.budget_tokens` asks for on a budget-era Claude model, by level. Anthropic's minimum is 1024 and the budget must be below
# max_tokens, so the budget leaves ANSWER_ROOM tokens of the reply limit for the answer and a limit that cannot hold both ignores the setting.
_BUDGET = {'low': 1024, 'medium': 4096, 'high': 8192, 'max': 16384}
BUDGET_MINIMUM = 1024
ANSWER_ROOM = 1024
# OpenAI: `max` is sent as `high`; `off` is sent as the model's own off value (``openai_off_effort``: `none` or `minimal`), or not at all
# for a model that cannot be switched off (the o-series). `xhigh` is not used.
_OPENAI_EFFORT = {'low': 'low', 'medium': 'medium', 'high': 'high', 'max': 'high'}
_OLLAMA_LEVEL = {'low': 'low', 'medium': 'medium', 'high': 'high', 'max': 'high'}


def reasoning_mechanism(provider_id, model):
    """One of MECHANISMS for this provider and model name ('none' for a provider that is not in the table)."""
    profile = PROFILES.get(provider_id)
    return profile.reasoning_detect(model) if profile else 'none'


def reasoning_plan(provider_id, model, level, max_tokens=None):
    """``(fields, why)``: the top-level request fields that apply ``level`` (one of REASONING_LEVELS, or None for not set) to this provider and
    model, and ``why`` when nothing is sent for a level that was set (a sentence for the log), else ''. ``fields`` is {} whenever nothing is
    sent. ``max_tokens`` is the reply limit of the request (Anthropic's budget must stay below it). Pure."""
    if level not in REASONING_LEVELS:
        return {}, ''
    profile = PROFILES.get(provider_id)
    if profile is None:
        return {}, f'{provider_id} is not a known provider'
    mechanism = profile.reasoning_detect(model)
    if mechanism == 'none':
        return {}, f'{profile.label} {model or "(default model)"} has no reasoning control cvENGINE knows'
    if not profile.reasoning_field:
        return {}, f'{profile.label} is switched on the server (its own setting for the model), not by a request field'
    if profile.reasoning_field == 'reasoning_effort':  # OpenAI
        effort = openai_off_effort(model) if level == 'off' else _OPENAI_EFFORT.get(level)
        if effort is None:
            return {}, f'{profile.label} {model or "(default model)"} cannot have its reasoning switched off'
        return {'reasoning_effort': effort}, ''
    if profile.reasoning_field == 'think':  # Ollama
        name = (model or '').lower()
        if 'gpt-oss' in name:  # UNVERIFIED: gpt-oss takes a level ("low", "medium", "high") for `think` and ignores true and false
            if level == 'off':
                return {}, 'gpt-oss cannot be switched off'
            return {'think': _OLLAMA_LEVEL[level]}, ''
        return {'think': level != 'off'}, ''
    # anthropic
    if mechanism == 'adaptive':
        if level == 'off':
            if anthropic_can_disable(model):
                return {'thinking': {'type': 'disabled'}}, ''
            return {}, 'this model either does not think unless asked or cannot have thinking switched off; nothing is sent'
        return {'thinking': {'type': 'adaptive'}, 'output_config': {'effort': level}}, ''
    if level == 'off':  # a budget-era model does not think unless asked
        return {}, ''
    budget = min(_BUDGET[level], (max_tokens or 0) - ANSWER_ROOM)
    if budget < BUDGET_MINIMUM:
        return {}, f'the reply limit ({max_tokens}) leaves no room for a thinking budget of at least {BUDGET_MINIMUM} tokens: raise CVENGINE_AI_MAX_TOKENS'
    return {'thinking': {'type': 'enabled', 'budget_tokens': budget}}, ''


# ----------------------------------------------------------------------------- the reply limit: answer room, thinking room, retry

# Tokens the ANSWER of each pipeline stage needs, with headroom (a limit is a ceiling, not a price: only the tokens written are billed).
# Used when the operator set no limit of their own. A hosted model (Anthropic) is never sent less than DEFAULT_REPLY_CAP; a self-hosted
# server is sent exactly the stage's own (see ``reply_cap_by_stage``). A stage that is not listed gets DEFAULT_REPLY_CAP.
STAGE_ANSWER_CAPS = {
    'finding_triage': 400, 'finding_triage_repair': 400,  # a short JSON object
    'local_check_suggestion': 1024, 'rdp_screenshot': 1024, 'validation_plan': 1024, 'operations_check': 4000,
    'finding_review': 4000, 'host_review': 6000, 'host_review_repair': 6000, 'autotune_advisor': 2000, 'cve_detection': 8192, 'alias_mapping': 1500,
    'template_generation': 6144,  # a whole detection template (YAML with requests, matchers and extractors)
    'template_validation': 4096,  # the fixture (two short responses) or the critique of an AI-written template: a small JSON object
    'nuclei_targeting': 3000,  # up to 25 host numbers, each with its tags and severities (an AI job)
}
# The reasoning of a model (a thinking block, or a local model's reasoning) is paid from the reply limit on Anthropic and on the self-hosted
# servers. Without room of its own it can take the whole limit before the first word of the answer (stop reason max_tokens, no text), so
# the limit sent is the answer's room PLUS this reserve; the reserve follows the Reasoning setting and is 0 when no thinking can happen.
THINKING_RESERVE = {None: 2048, 'off': 0, 'low': 2048, 'medium': 4096, 'high': 8192, 'max': 16384}
REPLY_CEILING = 32768  # the largest reply limit ever sent: the Settings range's top
# A reply cut off at its limit is asked once more with RETRY_FACTOR times the answer room, never more than RETRY_CEILING tokens in all (the
# operator's own limit is the base, the retry may exceed it only up to this ceiling, and a limit already at it is not retried).
RETRY_FACTOR = 2
RETRY_CEILING = REPLY_CEILING


def thinking_reserve(provider_id, model, level):
    """Tokens of the reply limit to keep for the model's reasoning, apart from its answer: 0 for a provider that is sent no limit or a model
    that does not reason (or has reasoning switched off), else by the Reasoning setting (``level``; None is \"not set\": a model that thinks
    unless told not to is given the default). Pure."""
    profile = PROFILES.get(provider_id)
    if profile is None or not profile.reply_cap:
        return 0
    mechanism = profile.reasoning_detect(model)
    if mechanism == 'none':
        return 0
    if mechanism == 'budget':  # thinks only when asked: the budget is the reserve
        return _BUDGET.get(level, 0)
    if level == 'off':
        if provider_id == 'anthropic':
            return 0 if anthropic_can_disable(model) else THINKING_RESERVE[None]
        return 0 if profile.reasoning_field else THINKING_RESERVE[None]  # a switch that is not ours to flip: the model may still think
    return THINKING_RESERVE.get(level, THINKING_RESERVE[None])


def answer_room(profile, stage_cap=None):
    """The answer room (tokens) a request gets when the operator set none: the stage's own for a self-hosted server, at least
    DEFAULT_REPLY_CAP for a hosted one, 0 when the provider is sent no limit. Pure."""
    if not profile.reply_cap:
        return 0
    stage = stage_cap if isinstance(stage_cap, int) and not isinstance(stage_cap, bool) and stage_cap > 0 else 0
    if profile.reply_cap_by_stage:
        return stage or profile.reply_cap
    return max(stage, profile.reply_cap)


def reply_total(answer, reserve, factor=1):
    """The limit to send: ``factor`` times the answer room plus the thinking reserve, never more than REPLY_CEILING. Pure."""
    return min(REPLY_CEILING, int(answer) * int(factor or 1) + int(reserve or 0)) if answer else 0


def retry_total(answer, reserve, sent):
    """The limit of the one retry after a reply was cut off at ``sent``, or 0 when asking again with more room is not possible (nothing was
    sent, or ``sent`` is already at the ceiling). Pure."""
    bigger = min(RETRY_CEILING, reply_total(answer, reserve, RETRY_FACTOR))
    return bigger if bigger > (sent or 0) else 0

