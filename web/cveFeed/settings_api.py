"""Admin settings API behind the /cve/settings/ page.

Instance-wide configuration, so: superusers only (also enforced by the tenancy
middleware), session auth with CSRF, and deliberately NOT part of the agent
REST API or MCP. Secrets are write-only: responses say whether one is set,
never what it is, and an empty value on update keeps the stored one.
"""
import json
import re

from django.http import FileResponse, Http404, JsonResponse
from django.http.response import HttpResponseBase

from cveFeed import egress_proxy, mailer, openvas_admin, seed_admin, tailscale_admin
from cvengine import ai_prompts
from cvengine.ai_profiles import (KEEP_ALIVE_PATTERN, NUMBER_SETTINGS, REASONING_CHOICES, SETTING_APPLIES, SETTING_ENV, STRUCTURED_MODES, AIRuntime, same_service)
from dashboard.models import AIProviderSettings, ChaosAPIKey
from scanEngine.models import Notification, Proxy, VulnerabilityReportSetting



class SettingsError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status, self.message = status, message


METADATA_NAMES = frozenset({'metadata.google.internal', 'metadata', 'instance-data', 'instance-data.ec2.internal'})


def _link_local(ip):
    import ipaddress
    if getattr(ip, 'ipv4_mapped', None):
        ip = ip.ipv4_mapped
    return ip.is_link_local or ip in ipaddress.ip_network('fd00:ec2::/32')


def ai_url_blocked(url):
    """Whether an AI server URL points at a link-local or cloud metadata address, whether written as one (a literal address, a metadata
    name) or as a name that resolves to one (``169.254.169.254.nip.io``, the decimal form ``2852039166``). Local and private servers
    (LM Studio, Ollama, vLLM on this machine, the LAN or a tailnet) are allowed on purpose, but nothing legitimate listens on
    169.254.0.0/16 (the metadata services of the clouds) or fe80::/10, and a request there would hand out the host's cloud credentials.
    A name that does not resolve is not blocked (the request fails by itself). The name is looked up again when the request is made."""
    import ipaddress
    import socket
    from urllib.parse import urlsplit
    host = (urlsplit(url.strip()).hostname or '').lower().rstrip('.')
    if host in METADATA_NAMES:
        return True
    try:
        return _link_local(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        found = {info[4][0].split('%')[0] for info in socket.getaddrinfo(host, None)}
    except (OSError, UnicodeError):
        return False
    return any(_link_local(ipaddress.ip_address(a)) for a in found)


def _body(request):
    try:
        data = json.loads(request.body or b'{}')
    except ValueError:  # JSONDecodeError, and UnicodeDecodeError for a body that is not UTF-8
        raise SettingsError(400, 'body must be valid JSON')
    if not isinstance(data, dict):
        raise SettingsError(400, 'body must be a JSON object')
    return data


def _text(data, key, current='', secret=False, max_len=500):
    """Return the new value for a text field; None/'' on a secret keeps ``current``."""
    if key not in data:
        return current
    value = data[key]
    if value is None:
        return current
    value = str(value).strip()
    if secret and value == '':
        return current
    if len(value) > max_len:
        raise SettingsError(400, f'{key} is too long')
    return value


# --- AI -----------------------------------------------------------------------

GUIDANCE_PROGRESS_SECONDS = 30  # the AI tab's catalogue progress (five counts over the whole catalogue) is shared this long by every page load and save


def _guidance_progress():
    """``detection_author.progress()``, kept ``GUIDANCE_PROGRESS_SECONDS`` under a key of the daily budget (a save of it shows at once), the newest
    CVE and the newest detection record (a new one shows at once). The catalogue belongs to no project, so every admin is given the same numbers."""
    from django.core.cache import cache
    from django.db.models import Max

    from cveFeed import detection_author
    from cveFeed.models import CVEDetection, CVEEntry
    try:
        key = (f"cve:guidance-progress:{detection_author.daily_limit()}:{CVEEntry.objects.aggregate(m=Max('id'))['m']}"
               f":{CVEDetection.objects.aggregate(m=Max('id'))['m']}")
        try:
            got = cache.get(key)
        except Exception:  # noqa: BLE001 - a cache outage counts directly
            return detection_author.progress()
        if got is None:
            got = detection_author.progress()
            try:
                cache.set(key, got, GUIDANCE_PROGRESS_SECONDS)
            except Exception:  # noqa: BLE001
                pass
        return got
    except Exception:  # noqa: BLE001 - a counting problem must not break the settings page
        return None


def cve_guidance_run(request):
    from cveFeed.admin_api import audit
    from cveFeed.tasks import write_cve_guidance_now
    try:
        count = int(_body(request).get('count', 200))
    except (TypeError, ValueError):
        raise SettingsError(400, 'count must be a number')
    if not 1 <= count <= 5000:
        raise SettingsError(400, 'count must be between 1 and 5000')
    cfg = AIProviderSettings.objects.first()
    if not cfg or not cfg.enabled:
        raise SettingsError(409, 'turn on the AI model first (Settings > AI model)')
    write_cve_guidance_now.delay(count)
    audit(request.user, 'cve_guidance.write_now', str(count), count=count)
    return {'queued': count}


AI_RUNTIME_FIELDS = tuple(NUMBER_SETTINGS) + ('structured_mode', 'reasoning', 'keep_alive')


def _env_in_force():
    """The AI environment variables that are set (name, value), so the page can say what an empty setting follows. Numbers and levels only:
    none of them holds a secret."""
    import os
    return {name: os.environ.get(env_name, '').strip() for name, env_name in SETTING_ENV.items() if os.environ.get(env_name, '').strip()}


def _nuclei_in_force(cfg):
    """The model the Nuclei tag choice uses now, from what is known without asking the provider (the page asks for the list itself): a
    chosen model, else the cheapest haiku of a list read in the last ten minutes, else '' (the page says the default is found when it loads)."""
    if (cfg.nuclei_model or '').strip():
        return cfg.nuclei_model.strip()
    from cvengine import ai_nuclei_model
    from cvengine.ai_providers import get_provider
    try:
        return ai_nuclei_model.haiku_default(get_provider(cfg.provider, api_key=cfg.api_key or 'x', base_url=cfg.base_url or None), fetch=False) or ''
    except Exception:  # noqa: BLE001 - a stored provider this version does not know
        return ''


def _name_mappings():
    """The product name mappings written by AI (``cveFeed.alias_author.settings_summary``); None when the table cannot be read."""
    from cveFeed import alias_author
    try:
        return alias_author.settings_summary()
    except Exception:  # noqa: BLE001 - the page still loads
        return None


def _bulk_and_budget(cfg):
    """The bulk model and the AI money budget as the AI section shows them: what is saved, what is in force and where it comes from, and the
    spend of this month and today (``cveFeed.ai_budget.state``)."""
    from cveFeed import ai_budget
    from cvengine import ai_routing
    try:
        budget = ai_budget.state(row=cfg)
    except Exception:  # noqa: BLE001 - the page still loads when the ledger cannot be read; the queue holds the work meanwhile
        budget = {'message': 'the AI spend could not be read'}
    return {'bulk_model': cfg.bulk_model or '', 'use_bulk_model': bool(cfg.use_bulk_model),
            'bulk_model_in_force': ai_routing.bulk_model(cfg) if cfg.provider else '',
            'bulk_stages': sorted(stage for stage, kind in ai_routing.STAGE_MODEL.items() if kind == ai_routing.BULK),
            'main_stages': sorted(stage for stage, kind in ai_routing.STAGE_MODEL.items() if kind == ai_routing.MAIN),
            'monthly_budget_usd': str(cfg.monthly_budget_usd) if cfg.monthly_budget_usd is not None else None,
            'daily_budget_usd': str(cfg.daily_budget_usd) if cfg.daily_budget_usd is not None else None,
            'check_writing_share': cfg.check_writing_share, 'budget': budget}


def _budget_value(data, key):
    """A dollar budget from the page: None (empty: follow the environment, else no limit) or 0 to 1,000,000."""
    from cveFeed import ai_budget
    raw = data.get(key)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None
    value = ai_budget.clean_limit(raw)
    if value is None or isinstance(raw, bool):
        raise SettingsError(400, f'{key} must be an amount in US dollars from 0 to 1000000, or empty for none')
    return value


def ai_get(request):
    cfg = AIProviderSettings.objects.first() or AIProviderSettings()
    from cvengine.ai_providers import DEFAULT_MODELS, KEYLESS, SELECTABLE, SERVER_URL_PROVIDERS, effective_settings, provider_defaults
    out = {'provider': cfg.provider, 'model': cfg.model, 'base_url': cfg.base_url, 'enabled': cfg.enabled,
           'verified_at': cfg.verified_at.isoformat() if cfg.verified_at else None,
           'selectable': list(SELECTABLE), 'keyless': list(KEYLESS), 'needs_url': list(SERVER_URL_PROVIDERS),
           'has_key': bool(cfg.api_key), 'auto_fire': cfg.auto_fire,
           'auto_fire_max_scans': cfg.auto_fire_max_scans, 'plan_daily_total': cfg.plan_daily_total,
           'plan_daily_per_project': cfg.plan_daily_per_project, 'cve_guidance_daily': cfg.cve_guidance_daily,
           'alias_names_per_day': cfg.alias_names_per_day,
           'cve_guidance': _guidance_progress(), 'name_mappings': _name_mappings(), 'default_models': DEFAULT_MODELS, 'nuclei_model': cfg.nuclei_model,
           'nuclei_model_in_force': _nuclei_in_force(cfg),
           'providers': [p for p, _ in AIProviderSettings.PROVIDER_CHOICES]}
    out.update(_bulk_and_budget(cfg))
    # How a request is made. null / '' is "not set here": the request follows the environment, then the provider's default (see `env`,
    # `provider_defaults` and `effective`, which says where each value in force comes from).
    out.update({name: getattr(cfg, name) if name in NUMBER_SETTINGS else getattr(cfg, name) or '' for name in AI_RUNTIME_FIELDS})
    out['limits'] = {name: {'min': spec[0], 'max': spec[1], 'unit': spec[3]} for name, spec in NUMBER_SETTINGS.items()}
    out['choices'] = {'structured_mode': list(STRUCTURED_MODES), 'reasoning': list(REASONING_CHOICES)}
    out['applies_to'] = {name: list(providers) for name, providers in SETTING_APPLIES.items()}
    out['env'] = _env_in_force()
    out['provider_defaults'] = {name: provider_defaults(name) for name in DEFAULT_MODELS}
    out['effective'] = effective_settings(cfg.provider, cfg.model, AIRuntime.from_row(cfg)) if cfg.provider in DEFAULT_MODELS else {}  # a stored provider this version does not know: no defaults to show
    return out


def _ai_runtime_values(data):
    """The validated runtime settings in ``data``: ``{name: value}`` for the ones present (None or '' clears a number, '' clears the rest)."""
    out = {}
    for name, (low, high, _env, unit) in NUMBER_SETTINGS.items():
        if name not in data:
            continue
        raw = data[name]
        if raw is None or (isinstance(raw, str) and not raw.strip()):
            out[name] = None
            continue
        if isinstance(raw, bool) or not isinstance(raw, (int, str)) or not re.fullmatch(r'\d{1,9}', str(raw).strip()):
            raise SettingsError(400, f'{name} must be a whole number of {unit} between {low} and {high}, or empty to use the default')
        value = int(str(raw).strip())
        if not low <= value <= high:
            raise SettingsError(400, f'{name} must be between {low} and {high} {unit}, or empty to use the default')
        out[name] = value
    for name, allowed in (('structured_mode', STRUCTURED_MODES), ('reasoning', REASONING_CHOICES)):
        if name in data:
            raw = '' if data[name] is None else data[name]
            if not isinstance(raw, str) or (raw.strip().lower() not in allowed and raw.strip()):
                raise SettingsError(400, f'{name} must be one of {", ".join(allowed)}, or empty to follow the environment')
            out[name] = raw.strip().lower()
    if 'keep_alive' in data:
        raw = '' if data['keep_alive'] is None else data['keep_alive']
        if not isinstance(raw, str) or (raw.strip() and not KEEP_ALIVE_PATTERN.match(raw.strip().lower())):
            raise SettingsError(400, 'keep_alive must be a time such as 30m, 1h or 90s, 0 to unload the model at once, -1 to keep it loaded, or empty for the server default')
        out['keep_alive'] = raw.strip().lower()
    return out


def _nuclei_model_value(raw, cfg, old_connection, old_value):
    """The validated model for the Nuclei tag choice: '' (the default) or a model the provider lists. Checked against the provider's list
    only when it changes, so saving the rest of the page never fails because the provider is slow."""
    if raw is None:
        raw = ''
    if not isinstance(raw, str):
        raise SettingsError(400, 'nuclei_model must be a model name, or empty for the default')
    value = raw.strip()
    if value == (old_value or '') and (cfg.provider, cfg.base_url) == (old_connection[0], old_connection[2]):
        return value
    if not value:
        return ''
    if not MODEL_NAME.match(value):
        raise SettingsError(400, 'a model name is letters, digits and . _ : / @ + - (at most 100), or empty for the default')
    key = cfg.api_key if (cfg.api_key != old_connection[3] or same_service(old_connection[0], old_connection[2], cfg.provider, cfg.base_url)) else ''  # a stored key goes only where it was saved for
    try:
        listed = _models_hit(cfg.provider, (cfg.base_url or '').strip(), key or '')['models']
    except SettingsError as exc:
        raise SettingsError(400, f'could not check the Nuclei model against the provider\'s list: {exc}')
    if value not in {m['id'] for m in listed}:
        raise SettingsError(400, 'the Nuclei model must be one the provider lists: choose it from the list')
    return value


def ai_put(request):
    from cvengine.ai_providers import DEFAULT_MODELS, LOCAL_PORT, SERVER_URL_PROVIDERS
    data = _body(request)
    cfg = AIProviderSettings.objects.first() or AIProviderSettings()
    old_connection = (cfg.provider, cfg.model, cfg.base_url, cfg.api_key)
    provider = data.get('provider', cfg.provider)
    if not isinstance(provider, str) or provider not in DEFAULT_MODELS:
        raise SettingsError(400, 'unknown provider')
    cfg.provider = provider
    cfg.model = _text(data, 'model', cfg.model, max_len=200)
    cfg.base_url = _text(data, 'base_url', cfg.base_url)
    if cfg.base_url and not re.match(r'^https?://', cfg.base_url.strip(), re.I):
        raise SettingsError(400, 'the server URL must start with http:// or https://')
    if cfg.base_url and ai_url_blocked(cfg.base_url):
        raise SettingsError(400, 'that address is a link-local or cloud metadata address, which no AI server uses: enter the address of the server itself')
    if provider in SERVER_URL_PROVIDERS and data.get('enabled') and not cfg.base_url.strip():
        raise SettingsError(400, f'{provider} needs the server address (a Tailscale or remote address, or http://localhost:{LOCAL_PORT[provider]} if it runs on this server)')
    cfg.api_key = _text(data, 'api_key', cfg.api_key, secret=True)
    old_nuclei = cfg.nuclei_model
    if 'nuclei_model' in data:
        cfg.nuclei_model = _nuclei_model_value(data['nuclei_model'], cfg, old_connection, old_nuclei)
    elif (cfg.provider, cfg.base_url) != (old_connection[0], old_connection[2]):
        cfg.nuclei_model = ''  # a model belongs to the provider it was chosen from
    old_runtime = {name: getattr(cfg, name) for name in AI_RUNTIME_FIELDS}
    runtime_changes = _ai_runtime_values(data)  # validated before anything is stored
    for name, value in runtime_changes.items():
        setattr(cfg, name, value)
    if cfg.api_key == old_connection[3] and not same_service(old_connection[0], old_connection[2], cfg.provider, cfg.base_url):
        cfg.api_key = ''  # a stored key is never sent to a different service or host (for any provider, the vendor's own address included): type it again
    if (cfg.provider, cfg.model, cfg.base_url, cfg.api_key) != old_connection:
        cfg.verified_at, cfg.verified_provider, cfg.verified_model = None, '', ''
    if 'enabled' in data:
        cfg.enabled = bool(data['enabled'])
    if 'auto_fire' in data:
        cfg.auto_fire = bool(data['auto_fire'])
    if 'auto_fire_max_scans' in data:
        try:
            cfg.auto_fire_max_scans = max(1, min(int(data['auto_fire_max_scans']), 5000))
        except (TypeError, ValueError):
            raise SettingsError(400, 'auto_fire_max_scans must be a number')
    old_bulk = (cfg.bulk_model, cfg.use_bulk_model, cfg.monthly_budget_usd, cfg.daily_budget_usd, cfg.check_writing_share)
    if 'bulk_model' in data:
        raw = '' if data['bulk_model'] is None else data['bulk_model']
        if not isinstance(raw, str) or (raw.strip() and not MODEL_NAME.match(raw.strip())):
            raise SettingsError(400, 'bulk_model must be a model name, or empty for the provider\'s cheapest current model')
        cfg.bulk_model = raw.strip()
    elif (cfg.provider, cfg.base_url) != (old_connection[0], old_connection[2]):
        cfg.bulk_model = ''  # a model belongs to the provider it was chosen from
    if 'use_bulk_model' in data:
        cfg.use_bulk_model = bool(data['use_bulk_model'])
    for key in ('monthly_budget_usd', 'daily_budget_usd'):
        if key in data:
            setattr(cfg, key, _budget_value(data, key))
    if 'check_writing_share' in data:
        from cveFeed import ai_budget
        raw = data['check_writing_share']
        share = ai_budget.clean_share(raw)
        if share is None and not (raw is None or (isinstance(raw, str) and not raw.strip())):
            raise SettingsError(400, f'check_writing_share must be a whole percent from 0 to {ai_budget.CHECK_SHARE_MAX}, or empty for the default')
        cfg.check_writing_share = share
    if 'alias_names_per_day' in data:
        from cveFeed import alias_author
        try:
            value = int(data['alias_names_per_day'])
        except (TypeError, ValueError):
            raise SettingsError(400, 'alias_names_per_day must be a number')
        if not 0 <= value <= alias_author.DAILY_MAX:
            raise SettingsError(400, f'alias_names_per_day must be between 0 and {alias_author.DAILY_MAX}')
        cfg.alias_names_per_day = value
    for key in ('plan_daily_total', 'plan_daily_per_project', 'cve_guidance_daily'):
        if key in data:
            try:
                value = int(data[key])
            except (TypeError, ValueError):
                raise SettingsError(400, f'{key} must be a number')
            if not 0 <= value <= 100000:
                raise SettingsError(400, f'{key} must be between 0 and 100000')
            setattr(cfg, key, value)
    cfg.save()
    from cveFeed.admin_api import audit
    changed = [name for name in AI_RUNTIME_FIELDS if getattr(cfg, name) != old_runtime[name]]
    connection = [label for label, was, now in (('provider', old_connection[0], cfg.provider), ('model', old_connection[1], cfg.model),
                  ('base_url', old_connection[2], cfg.base_url), ('api_key', old_connection[3], cfg.api_key)) if was != now]
    nuclei = ['nuclei_model'] if cfg.nuclei_model != old_nuclei else []
    new_bulk = (cfg.bulk_model, cfg.use_bulk_model, cfg.monthly_budget_usd, cfg.daily_budget_usd, cfg.check_writing_share)
    if new_bulk != old_bulk:
        from cveFeed import ai_budget
        ai_budget.clear_cache()
        audit(request.user, 'ai.budget', cfg.provider, bulk_model=cfg.bulk_model or 'default', use_bulk_model=cfg.use_bulk_model,
              monthly_budget_usd=str(cfg.monthly_budget_usd) if cfg.monthly_budget_usd is not None else 'none',
              daily_budget_usd=str(cfg.daily_budget_usd) if cfg.daily_budget_usd is not None else 'none',
              check_writing_share=cfg.check_writing_share if cfg.check_writing_share is not None else 'default')
    if nuclei:
        audit(request.user, 'ai.nuclei_model', cfg.provider, changed=nuclei, nuclei_model=cfg.nuclei_model or 'default')  # a model name, never a key
    if changed or connection:  # names of what changed, and the new value of a setting that is a number or a word; never a key or an address
        audit(request.user, 'ai.settings', cfg.provider, changed=connection + changed, **{name: getattr(cfg, name) for name in changed})
    return ai_get(request)


# --- the CVE catalog seed (create, download, import: cveFeed.seed_admin) --------------------------

SEED_NAME = seed_admin.SEED_NAME
SEED_BUILDING = seed_admin.LOCK


def seed_dir():
    return seed_admin.seed_dir()


def cve_seed_get(request):
    """What the seed on disk holds (count, tiers, size, sha256, what the scrub dropped), when it is removed, and the running job's progress."""
    return seed_admin.status()


def cve_seed_build(request):
    from cveFeed.admin_api import audit
    from cveFeed.tasks import build_cve_seed
    if not seed_admin.begin('export', request.user):
        raise SettingsError(409, 'a seed file is already being created or imported')
    try:
        build_cve_seed.delay(request.user.pk)
    except Exception:
        seed_admin.finish(error='the job could not be queued')
        raise
    audit(request.user, 'cve_seed.build', SEED_NAME)
    return seed_admin.status()


def cve_seed_download(request, which):
    """The seed or its manifest as an attachment, streamed from the private folder. App Admin only (checked by ``dispatch``), GET only,
    a fixed file name (nothing in the request picks a path), and every download is audit-logged."""
    import os
    from cveFeed.admin_api import audit
    manifest, _ = seed_admin.built()
    if manifest is None:
        raise Http404('no seed has been created yet, or it was removed after 24 hours')
    path = seed_admin.manifest_path() if which == 'manifest' else seed_admin.seed_path()
    handle = open(path, 'rb')
    response = FileResponse(handle, as_attachment=True, filename=os.path.basename(path),
                            content_type='application/json' if which == 'manifest' else 'application/gzip')
    response['Cache-Control'] = 'no-store'
    response['X-Content-Type-Options'] = 'nosniff'
    audit(request.user, 'cve_seed.download', os.path.basename(path), file=which, bytes=os.path.getsize(path), sha256=manifest.get('sha256'))
    return response


def cve_seed_import(request):
    """Load a seed file uploaded by an App Admin. The file is the request body itself (``Content-Type: application/octet-stream``), read in
    blocks straight to the private folder and never held in memory or parsed as a form: Django's CSRF check would otherwise parse a
    multipart upload before this code could cap it. ``X-Seed-Manifest`` optionally carries the manifest's format, count, bytes and sha256
    as JSON; with it the file is checked (size, sha256, count) before anything is imported. A worker then imports it with the same validation
    as the command line (``seed.import_seed``)."""
    import os
    from cveFeed import seed
    from cveFeed.admin_api import audit
    from cveFeed.tasks import import_cve_seed_file
    try:
        declared = int(request.META.get('CONTENT_LENGTH') or 0)
    except ValueError:
        declared = 0
    if declared > seed_admin.MAX_UPLOAD:
        raise SettingsError(413, 'the file is larger than the %d MB limit' % (seed_admin.MAX_UPLOAD >> 20))
    if request.content_type != 'application/octet-stream' or declared <= 0:
        raise SettingsError(400, 'choose a seed file (cve-seed.jsonl.gz)')
    manifest = None
    raw_manifest = request.META.get('HTTP_X_SEED_MANIFEST')
    if raw_manifest:
        try:
            manifest = json.loads(raw_manifest) if len(raw_manifest) <= 4096 else None
        except ValueError:
            manifest = None
        if not isinstance(manifest, dict):
            raise SettingsError(400, 'the seed manifest is missing or not understood')
    name = re.sub(r'[^A-Za-z0-9._-]', '_', request.META.get('HTTP_X_SEED_NAME', '') or 'seed')[:120]
    if not seed_admin.begin('import', request.user):
        raise SettingsError(409, 'a seed file is already being created or imported')
    path = None
    try:
        path = seed_admin.save_stream(request, seed_admin.MAX_UPLOAD, 'incoming-seed')
        with open(path, 'rb') as f:
            if f.read(2) != b'\x1f\x8b':
                raise ValueError('that is not a gzip file; choose cve-seed.jsonl.gz')
        if manifest is not None:
            seed.verify_seed(path, manifest)
        else:
            for _ in seed.iter_lines(path):  # the first line must be a seed manifest (format 1); nothing else is read yet
                break
    except (ValueError, OSError, EOFError) as exc:
        seed_admin.finish(error=str(exc)[:300])
        if path:
            seed_admin._remove(path)
        raise SettingsError(400, str(exc)[:300] or 'that file could not be read')
    except BaseException:
        seed_admin.finish(error='the upload failed')
        if path:
            seed_admin._remove(path)
        raise
    verified = manifest is not None
    audit(request.user, 'cve_seed.import', name, bytes=os.path.getsize(path), verified=verified)
    try:
        import_cve_seed_file.delay(path, request.user.pk, verified)
    except Exception:
        seed_admin._remove(path)
        seed_admin.finish(error='the job could not be queued')
        raise
    return seed_admin.status()


def scan_policy_get(request):
    from dashboard.models import ScanPolicy
    from agentapi import sentinel_broker
    from cveFeed import held_templates
    row = ScanPolicy.current()
    return {'nuclei_all_templates': row.nuclei_all_templates, 'allow_credential_checks': row.allow_credential_checks,
            'templates': {**held_templates.counts(), 'old_sentinels': sentinel_broker.reviewed_missing()}}


def scan_policy_put(request):
    from cveFeed.admin_api import audit
    from dashboard.models import ScanPolicy
    data = _body(request)
    row = ScanPolicy.objects.first() or ScanPolicy()
    if 'nuclei_all_templates' in data:
        if not isinstance(data['nuclei_all_templates'], bool):
            raise SettingsError(400, 'nuclei_all_templates must be true or false')
        changed = row.nuclei_all_templates != data['nuclei_all_templates']
        row.nuclei_all_templates = data['nuclei_all_templates']
        row.save()
        if changed:
            audit(request.user, 'scan_policy.nuclei_all_templates', 'on' if row.nuclei_all_templates else 'off')
    if 'allow_credential_checks' in data:
        if not isinstance(data['allow_credential_checks'], bool):
            raise SettingsError(400, 'allow_credential_checks must be true or false')
        changed = row.allow_credential_checks != data['allow_credential_checks']
        row.allow_credential_checks = data['allow_credential_checks']
        row.save()
        if changed:
            audit(request.user, 'scan_policy.allow_credential_checks', 'on' if row.allow_credential_checks else 'off')
    return scan_policy_get(request)


MODELS_CACHE_SECONDS = 300  # a provider's model list changes a few times a year: five minutes is fresh enough and spares the provider
MODELS_FAIL_SECONDS = 30  # a failed list is remembered briefly, so a page that asks again and again does not hammer a server that is down
MODELS_MAX = 500  # models returned; a gateway can list thousands, and a drop-down of more than this is not a choice
MODELS_ID_MAX = 200

MODELS_FAIL_WORDS = {
    'provider_auth': 'the key was refused, or none was sent (check the API key, and for a gateway the address it expects; a saved key is only used for the address it was saved for)',
    'provider_rate_limit': 'the provider is rate limiting this key, so try again in a minute',
    'provider_timeout': 'it did not answer in time',
    'provider_connect_timeout': 'it did not accept a connection in time (check the address and the port)',
    'provider_network': 'nothing answered at that address (check the address and the port, and that the server is running)',
    'provider_http': 'it answered with an error (check the address: it may not offer a list of models)',
    'provider_json': 'it answered, but not with a list of models (check the address, often it ends in /v1)',
    'provider_redirect': 'redirected to an address this server will not call (use the final address of the server instead)',
    'provider_shape': 'it answered, but not with a list of models (check that the provider type matches the server)',
}


def _models_cache_key(provider, base_url, key):
    """The cache key of one list: provider, address and a hash of the key. The key itself is never part of it."""
    import hashlib
    from django.conf import settings
    # a slow, salted derivation (the server's secret is the salt): the entry names a key without a dump of Redis being a way to guess it
    digest = hashlib.pbkdf2_hmac('sha256', (key or '').encode(), f'cve-ai-models:{settings.SECRET_KEY}'.encode(), 20_000).hex()
    raw = hashlib.sha256(f'{provider}\0{(base_url or "").strip().rstrip("/").lower()}\0{digest}'.encode()).hexdigest()
    return f'cve:ai-models:{raw}'


def _clean_models(listed):
    out, seen = [], set()
    for m in listed or []:
        mid = m.get('id') if isinstance(m, dict) else None
        if not isinstance(mid, str) or not mid or len(mid) > MODELS_ID_MAX or mid in seen:
            continue
        seen.add(mid)
        price = m.get('price')
        price = float(price) if isinstance(price, (int, float)) and not isinstance(price, bool) and 0 <= price < 1e6 else None
        out.append({'id': mid, 'price': price})
        if len(out) >= MODELS_MAX:
            break
    return out


def _models_hit(provider, base_url, key, refresh=False):
    """The provider's model list as ``ai_models`` answers it (cached per provider, address and key hash): ``{models, recommended,
    nuclei_default}``. Raises SettingsError(400) with the plain reason when the list cannot be read."""
    from django.core.cache import cache
    from cvengine.ai_providers import SELECTABLE, AIProviderError, get_provider, pick_cheapest_newest
    cache_key = _models_cache_key(provider, base_url, key)
    hit = None
    if not refresh:
        try:
            hit = cache.get(cache_key)
        except Exception:  # noqa: BLE001 - a cache that is down is a miss, not a failed page
            hit = None
    if hit is None:
        try:
            raw = get_provider(provider, api_key=key or None, base_url=base_url or None).list_models()
            listed = _clean_models(raw)
            recommended = '' if provider in SELECTABLE else (pick_cheapest_newest(raw) or '')
            from cvengine import ai_nuclei_model
            haiku = ai_nuclei_model.remember(provider, base_url, raw)
            if provider not in SELECTABLE:  # the bulk model's default is the same cheapest current model (cvengine.ai_routing)
                from cvengine import ai_routing
                ai_routing.remember(provider, base_url, raw)
            hit = {'models': listed, 'recommended': recommended if any(m['id'] == recommended for m in listed) else '',
                   'nuclei_default': haiku if any(m['id'] == haiku for m in listed) else ''}
            ttl = MODELS_CACHE_SECONDS
        except AIProviderError as exc:
            words = MODELS_FAIL_WORDS.get(getattr(exc, 'category', ''))
            if words is None and 'requires an API key' in str(exc):  # no key typed, and the saved one belongs to another address
                words = 'there is no API key for this address: type one (a saved key is only used for the address it was saved for)'
            hit = {'error': words or 'it did not answer'}
            ttl = MODELS_FAIL_SECONDS
        except (AttributeError, KeyError, TypeError, ValueError):  # a shape the provider class did not expect: not a list of models
            hit = {'error': MODELS_FAIL_WORDS['provider_shape']}
            ttl = MODELS_FAIL_SECONDS
        try:
            cache.set(cache_key, hit, ttl)
        except Exception:  # noqa: BLE001
            pass
    if 'error' in hit:
        raise SettingsError(400, hit['error'])
    return hit


def ai_models(request):
    """The models the chosen provider offers, for the model drop-downs. Uses the key typed in the form, else the stored one (only when the
    provider and address are the one it was saved for, so a stored key is never sent to a different service); the page never receives a
    key. The answer is cached for a few minutes per provider, address and key hash (``refresh`` skips the cache), a failure for a few
    seconds. Nothing in the answer, the cache or the log holds a key or the provider's own words."""
    from cvengine.ai_providers import DEFAULT_MODELS, SERVER_URL_PROVIDERS
    data = _body(request)
    cfg = AIProviderSettings.objects.first() or AIProviderSettings()
    provider = data.get('provider') or cfg.provider
    if not isinstance(provider, str) or provider not in DEFAULT_MODELS:
        raise SettingsError(400, 'unknown provider')
    base_url = str(data.get('base_url') or '').strip() or (cfg.base_url if provider == cfg.provider else '')
    if base_url and not re.match(r'^https?://', base_url, re.I):
        raise SettingsError(400, 'the server URL must start with http:// or https://')
    if base_url and ai_url_blocked(base_url):
        raise SettingsError(400, 'that address is a link-local or cloud metadata address, which no AI server uses: enter the address of the server itself')
    if provider in SERVER_URL_PROVIDERS and not base_url:
        raise SettingsError(400, 'enter the address of the server first')
    key = str(data.get('api_key') or '').strip() or (cfg.api_key if same_service(cfg.provider, cfg.base_url, provider, base_url) else '')  # the stored key goes only where it was saved for
    hit = _models_hit(provider, base_url, key, refresh=data.get('refresh') is True)
    return {'models': hit['models'], 'recommended': hit['recommended'], 'nuclei_default': hit.get('nuclei_default', '')}


AI_ERROR_HINTS = {
    'provider_auth': 'the server refused the key (or this account may not use the model): check the API key, and for a gateway the address it expects',
    'provider_rate_limit': 'the provider is rate limiting this key: wait a moment, or check the plan behind the key',
    'provider_timeout': 'no answer in {timeout} seconds: a slow or still loading model needs a longer "Request timeout" (Settings, AI model, Request settings)',
    'provider_connect_timeout': 'the server did not accept a connection in {connect} seconds: check the address and the port, that the server is running and reachable from this machine, or raise "Connect timeout" (Settings, AI model, Request settings) if the route is slow',
    'provider_network': 'the server could not be reached: check the address and the port, that the server is running, and that this machine can reach it (inside Docker, localhost is the Docker host)',
    'provider_http': 'the server answered with an error: check the model name and the address (a model it does not serve, or the wrong path, shows up here)',
    'provider_json': 'the address answered, but not with an AI API: check that it is the server\'s API address (often ending in /v1)',
    'provider_redirect': 'redirected to an address this server will not call (use the final address of the server instead)',
    'provider_shape': 'the address answered, but not in the shape this provider type uses: check that the provider type matches the server',
    'output_truncated': 'the reply was cut off at the reply limit: raise "Reply limit" (a reasoning model spends part of it thinking)',
    'refused': 'the model declined to answer (stop reason: refusal): asking again does not change that; check the model and what it was asked',
    'empty_response': 'the model answered with nothing: a reasoning model may have used the whole reply limit thinking, so raise "Reply limit" or lower "Reasoning"',
}


TEST_TIMEOUT_CAP = 240  # seconds; the test runs inside the web request, which the web server ends at 300 (GUNICORN_TIMEOUT): longer shows as a 502, not as advice


def ai_error_hint(exc, timeout, connect=10, capped=False):
    """A sentence on what to change for a failed request, by the kind of failure; never anything the provider said. ``capped``: the test cut
    the request timeout down to TEST_TIMEOUT_CAP, which the sentence then says."""
    hint = AI_ERROR_HINTS.get(getattr(exc, 'category', ''), '').format(timeout=timeout, connect=connect)
    if hint and capped and exc.category == 'provider_timeout':
        hint += f'. The test waits at most {TEST_TIMEOUT_CAP} seconds (it runs inside a web request); your Request timeout is longer and applies to real requests'
    return hint


def ai_test(request):
    import dataclasses
    from cvengine.ai_providers import PROVIDERS, AIProviderError, connect_timeout, request_timeout
    cfg = AIProviderSettings.objects.first()
    if not cfg:
        raise SettingsError(400, 'save the AI settings first')
    if cfg.provider not in PROVIDERS:
        raise SettingsError(400, f'the saved provider "{cfg.provider}" is not one this version knows: choose a provider and save')
    runtime = AIRuntime.from_row(cfg)
    waits = request_timeout(PROVIDERS[cfg.provider].timeout, runtime)
    capped = waits > TEST_TIMEOUT_CAP
    if capped:
        runtime = dataclasses.replace(runtime, request_timeout=TEST_TIMEOUT_CAP)
        waits = TEST_TIMEOUT_CAP
    try:
        from cvengine.ai_providers import get_provider
        provider = get_provider(cfg.provider, model=cfg.model or None, api_key=cfg.api_key or None,
                                base_url=cfg.base_url or None, runtime=runtime)
        from cvengine.ai_providers import usage_stage
        with usage_stage('connection_test'):
            reply = provider.complete(ai_prompts.CONNECTION_TEST_SYSTEM, ai_prompts.CONNECTION_TEST_USER)
    except AIProviderError as exc:
        cfg.verified_at, cfg.verified_provider, cfg.verified_model = None, '', ''
        cfg.save(update_fields=['verified_at', 'verified_provider', 'verified_model'])
        hint = ai_error_hint(exc, waits, connect_timeout(runtime), capped)
        raise SettingsError(400, f'connection failed: {exc}' + (f'. {hint[0].upper()}{hint[1:]}' if hint else ''))
    from django.utils import timezone
    cfg.verified_at, cfg.verified_provider, cfg.verified_model = timezone.now(), cfg.provider, provider.model
    cfg.save(update_fields=['verified_at', 'verified_provider', 'verified_model'])
    out = {'ok': True, 'reply': reply[:80]}
    if capped:
        out['note'] = f'The test waits at most {TEST_TIMEOUT_CAP} seconds; your Request timeout is longer and applies to real requests.'
    return out


def ai_usage_get(request):
    from cveFeed.ai_usage import snapshot
    days = request.GET.get('days', '7')
    if days not in ('1', '7', '30'):
        raise SettingsError(400, 'days must be 1, 7, or 30')
    cost = request.GET.get('cost', '1')
    if cost not in ('0', '1'):
        raise SettingsError(400, 'cost must be 0 or 1')
    out = snapshot(int(days), with_cost=cost == '1')  # ?cost=0 (the usage page): without cost_by_stage_day, which the page does not show
    from cveFeed import pipeline_health
    out['pipeline'] = pipeline_health.summary()  # the AI pipeline panel: one cached summary (two minutes), shared with the system status
    out['effectiveness'] = _ai_effectiveness()
    return out


EFFECTIVENESS_PROJECTS = 25


def _ai_effectiveness():
    """What the AI work came to in each project (``ai_outcomes.effectiveness``, shared for five minutes), the projects with the most calls first."""
    from datetime import timedelta
    from django.db.models import Count
    from django.utils import timezone
    from cveFeed import ai_outcomes
    from cveFeed.models import AIUsage
    from dashboard.models import Project
    busiest = list(AIUsage.objects.filter(started_at__gte=timezone.now() - timedelta(days=30), project__isnull=False).order_by().values('project')
                   .annotate(n=Count('id')).order_by('-n', 'project').values_list('project', flat=True)[:EFFECTIVENESS_PROJECTS])
    names = Project.objects.in_bulk(busiest)
    return [{'project': names[pk].slug, 'name': names[pk].name, **ai_outcomes.effectiveness(pk, shared=True)} for pk in busiest if pk in names]


def ai_usage_rate_put(request):
    from cveFeed.ai_usage import set_rate
    return set_rate(_body(request))


# --- API vault ------------------------------------------------------------------

KEY_MODELS = {'chaos': ChaosAPIKey}  # the instance-wide Chaos fallback (cveFeed.api_credentials); the OpenAI, Netlas and HackerOne entries nothing read were dropped


def keys_get(request):
    return {name: {'has_key': model.objects.exclude(key='').exists()} for name, model in KEY_MODELS.items()}


def keys_put(request):
    data = _body(request)
    for name, model in KEY_MODELS.items():
        if name not in data:
            continue
        entry = data[name] or {}
        if not isinstance(entry, dict):
            raise SettingsError(400, f'{name} must be an object such as {{"key": "..."}} or {{"clear": true}}')
        if entry.get('clear'):
            model.objects.all().delete()
            continue
        row = model.objects.first() or model()
        row.key = _text(entry, 'key', row.key, secret=True)
        if row.key:
            row.save()
    return keys_get(request)


# --- notifications -----------------------------------------------------------------

NOTIFY_FLAGS = ('send_to_slack', 'send_to_lark', 'send_to_discord', 'send_to_telegram', 'send_scan_status_notif',
                'send_interesting_notif', 'send_vuln_notif', 'send_subdomain_changes_notif', 'send_scan_output_file',
                'send_scan_tracebacks')
NOTIFY_SECRETS = ('slack_hook_url', 'lark_hook_url', 'discord_hook_url', 'telegram_bot_token', 'telegram_bot_chat_id')
NOTIFY_URLS = ('slack_hook_url', 'lark_hook_url', 'discord_hook_url')


def notifications_get(request):
    row = Notification.objects.first() or Notification()
    out = {flag: bool(getattr(row, flag)) for flag in NOTIFY_FLAGS}
    out.update({f'has_{name}': bool(getattr(row, name)) for name in NOTIFY_SECRETS})
    return out


def notifications_put(request):
    data = _body(request)
    row = Notification.objects.first() or Notification()
    for flag in NOTIFY_FLAGS:
        if flag in data:
            setattr(row, flag, bool(data[flag]))
    for name in NOTIFY_SECRETS:
        if data.get(f'clear_{name}'):
            setattr(row, name, '')
        else:
            value = _text(data, name, getattr(row, name) or '', secret=True, max_len=200)
            if name in NOTIFY_URLS and value != (getattr(row, name) or ''):
                _check_hook_url(name, value)
            setattr(row, name, value)
    row.save()
    return notifications_get(request)


def _check_hook_url(name, url):
    """A webhook address must resolve to public addresses only (cvengine.hook_guard): the notification sender POSTs to it from the server,
    so a loopback, link local, metadata or private address would have the server send its scan messages inside its own network."""
    from cvengine.hook_guard import hook_refusal
    reason = hook_refusal(url)
    if reason:
        raise SettingsError(400, f'{name} {reason}. A webhook must be a public http or https address.')


# --- cve.now -------------------------------------------------------------------------

def _cve_now_payload(cfg=None):
    """What the Settings page shows of the cve.now key: whether one is in force, where it comes from, and the reach it gives. Never the key."""
    from cveFeed import cve_now
    from cveFeed.models import CveNowSettings
    cfg = cfg or CveNowSettings.current()
    environment = cve_now.environment_key()
    if environment:
        source, key_set = 'environment', True
    else:
        source, key_set = ('saved' if cfg.api_key else 'none'), bool(cfg.api_key)
    if source == 'environment':
        status = 'A key is set in the environment (CVENGINE_CVE_NOW_API_KEY), so the feed reaches back 90 days. A key saved here is not used.'
    elif source == 'saved':
        status = 'A key is saved here, so the feed reaches back 90 days.'
    else:
        status = 'No key: the feed reaches back 3 days. Without a key, a change older than 3 days is not read.'
    return {'key_set': key_set, 'source': source, 'reach_days': 90 if key_set else 3, 'status': status,
            'updated_at': cfg.updated_at.isoformat() if cfg.pk and cfg.updated_at else None}


def cve_now_get(request):
    return _cve_now_payload()


def cve_now_put(request):
    from cveFeed.admin_api import audit
    from cveFeed.models import CveNowSettings
    data = _body(request)
    cfg = CveNowSettings.current()
    if data.get('clear'):
        value = ''
    else:
        value = _text(data, 'api_key', cfg.api_key, secret=True, max_len=200)
    if value and (len(value) < 8 or any(ch.isspace() for ch in value)):
        raise SettingsError(400, 'a cve.now key is one line with no spaces: copy the whole key from cve.now (Settings, API keys)')
    cfg.api_key = value
    cfg.updated_by = request.user
    cfg.save()
    audit(request.user, 'cve_now.key', 'cve.now', key_set=bool(value))  # the key itself is never written to the audit log
    return _cve_now_payload(cfg)


# --- email -------------------------------------------------------------------------

def _email_payload(cfg):
    return {'enabled': cfg.enabled, 'host': cfg.host, 'port': cfg.port, 'security': cfg.security, 'username': cfg.username,
            'has_password': bool(cfg.password), 'from_address': cfg.from_address, 'from_name': cfg.from_name,
            'verify_certificate': cfg.verify_certificate, 'link_base': cfg.link_base, 'link_effective': mailer.base_url(cfg),
            'ready': mailer.ready(cfg), 'last_test': cfg.state or None}


def email_get(request):
    return _email_payload(mailer.row())


def email_put(request):
    from cveFeed.admin_api import audit
    data = _body(request)
    cfg = mailer.row()
    host = _text(data, 'host', cfg.host, max_len=253).lower()
    if host and not mailer.HOST_RE.match(host):
        raise SettingsError(400, 'the server name may hold only letters, digits, dots, dashes and colons')
    if host and ai_url_blocked(f'smtp://{host}'):
        raise SettingsError(400, 'that address is a link-local or cloud metadata address, which no mail server uses: enter the address of the server itself')
    try:
        port = int(data.get('port', cfg.port))
    except (TypeError, ValueError):
        raise SettingsError(400, 'the port must be a number')
    if not 1 <= port <= 65535:
        raise SettingsError(400, 'the port must be between 1 and 65535')
    security = data.get('security', cfg.security)
    if not isinstance(security, str) or security not in dict(cfg.SECURITY_CHOICES):
        raise SettingsError(400, 'Security must be STARTTLS, SSL/TLS or None')
    username = _text(data, 'username', cfg.username, max_len=255)
    from_address = _text(data, 'from_address', cfg.from_address, max_len=254)
    if from_address and not mailer.EMAIL_RE.match(from_address):
        raise SettingsError(400, 'the From address does not look like an email address')
    from_name = _text(data, 'from_name', cfg.from_name, max_len=100)
    link_base = _text(data, 'link_base', cfg.link_base, max_len=200).rstrip('/')
    if link_base and not mailer.LINK_BASE_RE.match(link_base):
        raise SettingsError(400, 'the link address must look like https://scanner.example.com, with no path')
    if any(ord(ch) < 32 or ch in '<>"' for ch in from_name + username):
        raise SettingsError(400, 'the names may not contain control characters, quotes or angle brackets')
    password = '' if data.get('clear_password') else _text(data, 'password', cfg.password or '', secret=True, max_len=500)
    if security == 'none' and (username or password):
        raise SettingsError(400, 'a user name and password would cross the network unencrypted; choose STARTTLS or SSL/TLS, or clear them')
    enabled = bool(data.get('enabled', cfg.enabled))
    if enabled and not (host and from_address):
        raise SettingsError(400, 'to turn outgoing mail on, enter the server and the From address')
    cfg.enabled, cfg.host, cfg.port, cfg.security, cfg.username, cfg.password = enabled, host, port, security, username, password
    cfg.from_address, cfg.from_name, cfg.link_base = from_address, from_name, link_base
    if 'verify_certificate' in data:
        cfg.verify_certificate = bool(data['verify_certificate'])
    cfg.updated_by = request.user
    cfg.save()
    audit(request.user, 'email.update', host, enabled=enabled, security=security, verify_certificate=cfg.verify_certificate)
    return _email_payload(cfg)


def email_test(request):
    """Send a test message through the saved settings, to the address given or else to the signed-in App Admin's own."""
    from django.utils import timezone

    from cveFeed.admin_api import audit
    cfg = mailer.row()
    if not (cfg.host and cfg.from_address):
        raise SettingsError(409, 'save the server and the From address first')
    to = str(_body(request).get('to') or request.user.email or '').strip()
    if not to:
        raise SettingsError(400, 'enter the address to send the test to (your account has none)')
    ok, error = mailer.send_test(to, request.user, cfg)
    cfg.state = {'at': timezone.now().isoformat(), 'ok': ok, 'to': to, 'error': error}
    cfg.save(update_fields=['state'])
    audit(request.user, 'email.test', cfg.host, ok=ok)
    return {'ok': ok, 'to': to, 'error': error, 'last_test': cfg.state}


# --- proxy -------------------------------------------------------------------------

_PROXY_USERINFO = re.compile(r'^([a-z0-9]+://)([^/\s]*)@(\S+)$', re.I)


def _mask_proxy(line):
    """A proxy URL with its password hidden: ``http://user:pass@host`` becomes ``http://user:***@host`` (a bare token before the @
    is hidden whole)."""
    m = _PROXY_USERINFO.match(line)
    if not m:
        return line
    scheme, userinfo, rest = m.groups()
    return f'{scheme}{userinfo.split(":", 1)[0]}:***@{rest}' if ':' in userinfo else f'{scheme}***@{rest}'


def proxy_get(request):
    row = Proxy.objects.first() or Proxy()
    lines = (row.proxies or '').splitlines()
    return {'use_proxy': bool(row.use_proxy), 'proxies': '\n'.join(_mask_proxy(ln) for ln in lines),
            'has_credentials': any(_mask_proxy(ln) != ln for ln in lines)}


def proxy_put(request):
    data = _body(request)
    row = Proxy.objects.first() or Proxy()
    if 'use_proxy' in data:
        row.use_proxy = bool(data['use_proxy'])
    if 'proxies' in data:
        lines = [ln.strip() for ln in str(data['proxies']).splitlines() if ln.strip()]
        bad = [ln for ln in lines if egress_proxy.parse(ln) is None]
        if bad:
            raise SettingsError(400, f'not a proxy URL (http, https, socks5 or socks5h, like http://host:8080): {_mask_proxy(bad[0])[:60]}')
        # the page shows passwords as ***: a line sent back unchanged keeps the stored password
        stored = {_mask_proxy(ln): ln for ln in (row.proxies or '').splitlines() if _mask_proxy(ln) != ln}
        kept = []
        for ln in lines:
            if ln in stored:
                ln = stored[ln]
            elif '***@' in ln.split('/', 3)[2]:
                raise SettingsError(400, 'a proxy password shown as *** is not stored: type the full proxy URL again')
            kept.append(ln)
        row.proxies = '\n'.join(kept)
    row.save()
    egress_proxy.reset_cache()  # this process applies the change at once; the other workers within a few seconds
    return proxy_get(request)


# --- reports -----------------------------------------------------------------------

REPORT_TEXT = {'company_name': 100, 'company_address': 200, 'company_email': 100, 'company_website': 100,
               'footer_text': 200, 'executive_summary_description': 5000}
REPORT_FLAGS = {'show_executive_summary': 'show_executive_summary', 'show_footer': 'show_footer', 'show_banner': 'show_cvengine_banner'}


def report_get(request):
    row = VulnerabilityReportSetting.objects.first() or VulnerabilityReportSetting()
    out = {k: getattr(row, k) or '' for k in REPORT_TEXT}
    out['primary_color'] = row.primary_color or '#FFB74D'
    out['secondary_color'] = row.secondary_color or '#212121'
    out.update({name: bool(getattr(row, field)) for name, field in REPORT_FLAGS.items()})
    return out


def report_put(request):
    data = _body(request)
    row = VulnerabilityReportSetting.objects.first() or VulnerabilityReportSetting()
    for key, limit in REPORT_TEXT.items():
        if key in data:
            value = str(data[key] or '')
            if len(value) > limit:
                raise SettingsError(400, f'{key.replace("_", " ")} is too long (at most {limit} characters)')
            setattr(row, key, value)
    for key in ('primary_color', 'secondary_color'):
        if key in data:
            if not re.fullmatch(r'#[0-9a-fA-F]{6}', str(data[key])):
                raise SettingsError(400, 'colors look like #FFB74D')
            setattr(row, key, data[key])
    for name, field in REPORT_FLAGS.items():
        if name in data:
            setattr(row, field, bool(data[name]))
    row.save()
    return report_get(request)


# --- ip allowlist ---------------------------------------------------------------

def _client_ip(request):
    from cvengine.client_ip import client_ip
    return client_ip(request)


def _valid_cidr(value):
    import ipaddress
    try:
        return str(ipaddress.ip_network((value or '').strip(), strict=False))
    except ValueError:
        raise SettingsError(400, f'not a valid IP or CIDR: {value!r}')


def _covers(ip_str, cidrs):
    import ipaddress
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            if ip in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def ip_allowlist_get(request):
    from dashboard.models import IpAccessControl, IpAllowlistEntry
    cfg = IpAccessControl.current()
    entries = IpAllowlistEntry.objects.order_by('id')
    return {'enabled': cfg.enabled, 'your_ip': _client_ip(request),
            'entries': [{'id': e.id, 'cidr': e.cidr, 'label': e.label, 'created_at': e.created_at} for e in entries]}


def ip_allowlist_put(request):
    from dashboard.models import IpAccessControl, IpAllowlistEntry
    from cvengine import ip_allowlist as ipa
    data = _body(request)
    cfg = IpAccessControl.current()
    if 'enabled' in data:
        want = bool(data['enabled'])
        if want:
            cidrs = list(IpAllowlistEntry.objects.values_list('cidr', flat=True))
            if not cidrs:
                raise SettingsError(400, 'add at least one allowed IP/CIDR before enabling')
            if not _covers(_client_ip(request), cidrs):
                raise SettingsError(400, f'your current IP ({_client_ip(request)}) is not on the allowlist; add it first or you will be locked out')
        cfg.enabled = want
        cfg.save()
        ipa.invalidate_cache()
    return ip_allowlist_get(request)


def ip_allowlist_entry_create(request):
    from dashboard.models import IpAllowlistEntry
    from cvengine import ip_allowlist as ipa
    data = _body(request)
    cidr = _valid_cidr(_text(data, 'cidr', max_len=64))
    label = _text(data, 'label', max_len=200)
    entry = IpAllowlistEntry.objects.create(cidr=cidr, label=label,
        created_by=request.user if request.user.is_authenticated else None)
    ipa.invalidate_cache()
    return {'id': entry.id, 'cidr': entry.cidr, 'label': entry.label, 'created_at': entry.created_at}, 201


def ip_allowlist_entry_delete(request, entry_id):
    from dashboard.models import IpAccessControl, IpAllowlistEntry
    from cvengine import ip_allowlist as ipa
    entry = IpAllowlistEntry.objects.filter(id=entry_id).first()
    if not entry:
        raise SettingsError(404, 'entry not found')
    cfg = IpAccessControl.current()
    if cfg.enabled:
        remaining = list(IpAllowlistEntry.objects.exclude(id=entry.id).values_list('cidr', flat=True))
        if not _covers(_client_ip(request), remaining):
            raise SettingsError(400, 'deleting this entry would lock your current IP out; disable the allowlist first')
    entry.delete()
    ipa.invalidate_cache()
    return {'deleted': True}


# --- address bans (the input guard's AbuseBan) ------------------------------------------

def ip_bans_get(request):
    """The address bans in force now (not lifted, not expired), newest first, with the address the caller is using."""
    from django.db.models import Q
    from django.utils import timezone
    from dashboard.models import AbuseBan
    rows = (AbuseBan.objects.filter(lifted=False).exclude(ip='').filter(Q(expires_at__isnull=True) | Q(expires_at__gt=timezone.now()))
            .order_by('-created_at', '-id')[:200])
    return {'your_ip': _client_ip(request),
            'bans': [{'id': b.id, 'ip': b.ip, 'reason': b.reason, 'username': b.username, 'created_at': b.created_at, 'expires_at': b.expires_at} for b in rows]}


def ip_ban_lift(request, ban_id):
    """Lift one ban at once (the address is let in again within seconds: the ban cache is reset). Audit logged."""
    from dashboard.models import AbuseBan, AuditLog
    from cvengine import input_guard
    ban = AbuseBan.objects.filter(id=ban_id, lifted=False).first()
    if ban is None:
        raise SettingsError(404, 'no ban in force with that id')
    AbuseBan.objects.filter(ip=ban.ip, lifted=False).update(lifted=True)  # every open ban of the address: lifting one must let it in
    input_guard.invalidate_cache()
    AuditLog.objects.create(actor=request.user if request.user.is_authenticated else None, actor_name=getattr(request.user, 'username', '') or '',
                            action='abuse.ban_lifted', target=ban.ip[:300], detail={'ban_id': ban.id, 'reason': ban.reason[:300]})
    return {'lifted': True, 'ip': ban.ip}


# --- resources -----------------------------------------------------------------------

def resources_get(request):
    from cvengine import resources
    return resources.cluster_snapshot()


# --- configMaxxing (advanced tunables) -----------------------------------------------

def config_maxxing_get(request):
    from cveFeed import config_maxxing
    return config_maxxing.listing()


def config_maxxing_reset(request):
    from cveFeed import config_maxxing
    cleared = config_maxxing.reset_all(request.user)
    return {'ok': True, 'cleared': {k: len(v) for k, v in cleared.items()}}


def scan_concurrency_get(request):
    from cveFeed import scan_concurrency
    return scan_concurrency.snapshot()


def scan_concurrency_put(request):
    """Save a partial change: {"values": {"discovery_concurrency": 12, "work_depth": null}}. A number sets a field, null puts it back to the default."""
    from cveFeed import scan_concurrency
    data = _body(request)
    values = data.get('values')
    if not isinstance(values, dict) or not values:
        raise SettingsError(400, 'values must be an object of setting: number (or null to reset)')
    try:
        scan_concurrency.update(values, request.user)
    except ValueError as exc:
        raise SettingsError(400, str(exc))
    return scan_concurrency.snapshot()


def tunables_get(request):
    from cveFeed import tunables
    return tunables.snapshot()


def tunables_put(request):
    """Save a partial change: {"values": {"triage_max_per_day": 1000, "stage_parallel": null}}. A number sets a tunable, null puts it back to the default."""
    from cveFeed import tunables
    data = _body(request)
    values = data.get('values')
    if not isinstance(values, dict) or not values:
        raise SettingsError(400, 'values must be an object of setting: number (or null to reset)')
    try:
        tunables.update(values, request.user)
    except ValueError as exc:
        raise SettingsError(400, str(exc))
    except PermissionError as exc:
        raise SettingsError(403, str(exc))
    return tunables.snapshot()


# --- auto-tuning (configMaxxing) -------------------------------------------------------

def _autotune(fn, *args):
    from cveFeed.autotune import TuningError
    try:
        return fn(*args)
    except TuningError as exc:
        raise SettingsError(exc.status, exc.message)
    except PermissionError as exc:
        raise SettingsError(403, str(exc))


def autotune_get(request):
    from cveFeed import autotune
    return {**autotune.status(), 'history': autotune.list_decisions(None, 30)['results']}


def autotune_put(request):
    """{"mode": "off" | "suggest" | "auto", "advisor": true | false, "agent_policy": "off" | "suggest" | "auto"}: any of them."""
    from cveFeed import autotune
    data = _body(request)
    if not data or set(data) - {'mode', 'advisor', 'agent_policy'}:
        raise SettingsError(400, 'send mode, advisor and/or agent_policy')
    _autotune(autotune.set_mode, request.user, data.get('mode'), data.get('advisor'), data.get('agent_policy'))
    return autotune_get(request)


def autotune_decisions(request):
    from cveFeed import autotune
    try:
        limit, offset = int(request.GET.get('limit', 50)), int(request.GET.get('offset', 0))
    except ValueError:
        raise SettingsError(400, 'limit and offset must be whole numbers')
    return autotune.list_decisions(request.GET.get('setting') or None, limit, offset)


def autotune_apply(request, decision_id):
    from cveFeed import autotune
    return _autotune(autotune.apply_decision, request.user, int(decision_id))


def autotune_revert(request, decision_id):
    from cveFeed import autotune
    return _autotune(autotune.revert, request.user, int(decision_id))


def autotune_release(request):
    from cveFeed import autotune
    setting = _body(request).get('setting')
    if not isinstance(setting, str) or not setting:
        raise SettingsError(400, 'setting is required')
    return _autotune(autotune.release, request.user, setting)


# --- updates -------------------------------------------------------------------------

def _update_row():
    from cveFeed.models import UpdateSettings
    return UpdateSettings.current()


def _updates_state(row):
    """The update state plus the question the Update button asks first (which scanners run) and what an unattended update left to say."""
    from cveFeed import autotune, client_address, scanner_plan, updater
    pin = autotune.discovery_pin()
    return {**updater.state(row), 'scanner_choice': scanner_plan.decision(), 'scanner_notice': scanner_plan.notice(),
            'discovery_pin_notice': pin['text'] if pin else None, 'client_address_notice': client_address.notice()}


def updates_get(request):
    return _updates_state(_update_row())


def updates_put(request):
    from cveFeed import updater
    data = _body(request)
    row = _update_row()
    repo = str(data.get('repo', row.repo)).strip()
    branch = str(data.get('branch', row.branch)).strip()
    if not updater.valid_repo(repo):
        raise SettingsError(400, 'repository must look like owner/name')
    if not updater.valid_branch(branch):
        raise SettingsError(400, 'that is not a valid branch name')
    if (repo, branch) != (row.repo, row.branch):  # a different source: forget what the old one said
        row.latest_sha = row.latest_message = row.latest_url = row.dismissed_sha = ''
        row.behind_by, row.commits, row.latest_date = None, [], None
        updater.cancel_approval(row)
    row.repo, row.branch = repo, branch
    if 'mode' in data:
        from cveFeed.admin_api import audit
        mode = str(data['mode'])
        if mode not in updater.MODES:
            raise SettingsError(400, 'updates are installed manually or automatically')
        if mode != updater.read_mode():
            updater.set_mode(mode)
            audit(request.user, 'update.mode_changed', mode)
            if mode == 'manual' and row.approved_by == 'automatic':
                updater.cancel_approval(row)  # an approval nobody gave is withdrawn when the administrator takes control back
    if 'wait_for_scans' in data:
        from cveFeed.admin_api import audit
        if not isinstance(data['wait_for_scans'], bool):
            raise SettingsError(400, 'wait_for_scans must be true or false')
        if data['wait_for_scans'] != updater.read_wait_scans():
            updater.set_wait_scans(data['wait_for_scans'])
            audit(request.user, 'update.wait_scans_changed', 'on' if data['wait_for_scans'] else 'off')
    row.token = _text(data, 'token', row.token, secret=True)
    if 'enabled' in data:
        row.enabled = bool(data['enabled'])
    row.save()
    return updater.state(row)


def updates_check(request):
    from cveFeed import updater
    row = _update_row()
    updater.check(row)
    if updater.auto_approve(row):
        from cveFeed.admin_api import audit
        audit(request.user, 'update.approved', row.latest_sha[:7], message=row.latest_message, behind_by=row.behind_by, mode='automatic',
              branch=row.branch, release_branch=not updater.branch_warning(row.branch))
    return updater.state(row)


def updates_approve(request):
    from cveFeed import updater
    from cveFeed.admin_api import audit
    row = _update_row()
    plan = _body(request).get('sentinels')
    try:
        updater.approve(row, request.user, plan)
    except updater.UpdateError as exc:
        raise SettingsError(400, str(exc))
    extra = {'sentinels': plan} if plan else {}
    audit(request.user, 'update.approved', row.latest_sha[:7], message=row.latest_message, behind_by=row.behind_by,
          branch=row.branch, release_branch=not updater.branch_warning(row.branch), **extra)
    return updater.state(row)


def scanner_plan_get(request):
    from cveFeed import scanner_plan
    return scanner_plan.state()


def scanner_plan_post(request):
    """Which scanners run, changed on its own (Settings > Sentinels): the host applies it within seconds (scripts/apply-scanner-plan.sh)."""
    from cveFeed import scanner_plan
    from cveFeed.admin_api import audit
    plan = _body(request).get('plan')
    try:
        scanner_plan.request(plan)
    except scanner_plan.PlanError as exc:
        raise SettingsError(400, str(exc))
    audit(request.user, 'scanner_plan.changed', plan, previous=scanner_plan.current_plan())
    return scanner_plan.state()


def updates_cancel(request):
    from cveFeed import updater
    from cveFeed.admin_api import audit
    row = _update_row()
    updater.cancel_approval(row)
    audit(request.user, 'update.approval_cancelled', row.latest_sha[:7])
    return updater.state(row)


def updates_dismiss(request):
    from cveFeed import updater
    row = _update_row()
    updater.dismiss(row)
    return updater.state(row)


# --- factory reset ------------------------------------------------------------------

RESET_MAX_FAILURES = 5
RESET_LOCK_SECONDS = 600


def factory_reset_get(request):
    from cveFeed import factory_reset
    return {'phrase': factory_reset.CONFIRM_PHRASE, **factory_reset.plan(request.user)}


def factory_reset_post(request):
    """Wipe the instance back to a new install. Needs the exact phrase and the administrator's password (a few wrong
    passwords lock the button for ten minutes), and refuses while scans are running unless told to go ahead."""
    from cveFeed import factory_reset
    from tenancy import throttle
    data = _body(request)
    if data.get('confirm') != factory_reset.CONFIRM_PHRASE:
        raise SettingsError(400, f'type {factory_reset.CONFIRM_PHRASE} exactly to confirm')
    key = f'factory-reset-fail:{request.user.pk}'
    if throttle.exceeded(key, RESET_MAX_FAILURES):
        raise SettingsError(429, 'too many wrong passwords; try again in a few minutes')
    if not request.user.check_password(str(data.get('password') or '')):
        throttle.count(key, RESET_LOCK_SECONDS)
        raise SettingsError(403, 'that is not your password')
    from cveFeed.models import LegalHold
    held = LegalHold.objects.filter(cleared_at__isnull=True).count()
    if held:  # a reset deletes every log row, which a legal hold must keep (cveFeed.legal_holds)
        raise SettingsError(409, f'{held} legal hold(s) are in force; a factory reset would delete the log rows they keep (manage.py legal_hold list)')
    running = factory_reset.running_scans()
    if running and not data.get('force'):
        raise SettingsError(409, f'{running} scan(s) are still running or queued; abort them first, or tick "reset anyway"')
    removed = factory_reset.reset(request.user, keep_session_key=request.session.session_key)
    return {'ok': True, 'removed': removed, 'redirect': '/cve/welcome/'}


# --- AI reviewer and admin alerts (docs/AI-REVIEWER.md) ---------------------------

MODEL_NAME = re.compile(r'^[A-Za-z0-9._:/@+-]{0,100}$')


def reviewer_get(request):
    from agentapi import builtin_reviewer
    from cveFeed import ai_jobs, host_review, review_policy, reviewer
    from dashboard.models import Project
    row, provider = reviewer.settings_row(), reviewer.provider_row()
    out = {'enabled': row.enabled, 'env_enabled': reviewer.env_enabled(), 'review_model': row.review_model, 'ops_model': row.ops_model,
           'auto_close': row.auto_close, 'review_daily_max': row.review_daily_max, 'ops_hours': reviewer.ops_hours(row),
           'template_validation_enabled': row.template_validation_enabled,
           'review_policy': row.review_policy, 'review_policy_hash': review_policy.text_hash(row.review_policy), 'review_policy_max': ai_prompts.POLICY_MAX,
           'host_review_enabled': row.host_review_enabled, 'host_review_auto_close': row.host_review_auto_close, 'host_review_daily_max': row.host_review_daily_max,
           'host_review_auto_per_project_day': row.host_review_auto_per_project_day, 'host_reviews_today': host_review.reviews_today(),
           'host_review_projects': [{'slug': p.slug, 'name': p.name, 'mode': mode} for p, mode in host_review.modes_of(Project.objects.order_by('name')[:500])],
           'default_ops_hours': list(reviewer.DEFAULT_OPS_HOURS), 'default_models': reviewer.DEFAULT_MODELS,
           'reviews_today': reviewer.reviews_today(), 'last_ops_at': row.last_ops_at.isoformat() if row.last_ops_at else None,
           'container': builtin_reviewer.status(), 'working': reviewer.enabled(row, provider)}
    jobs = ai_jobs.waiting()
    out['ai_jobs'] = {**jobs, 'message': ai_jobs.waiting_message(jobs)}
    from cvengine import ai_routing
    if provider is not None and provider.provider == 'anthropic' and ai_routing.routed(provider) and ai_routing.bulk_model(provider):
        # an empty review model is the bulk model while it is switched on (cvengine.ai_routing), so the picker's "Built-in" names that one
        out['default_models'] = {**reviewer.DEFAULT_MODELS, 'review': ai_routing.bulk_model(provider)}
    if provider is not None:
        out['models_in_force'] = {'review': reviewer.model_for('review', row, provider), 'ops': reviewer.model_for('ops', row, provider)}
    return out


def reviewer_put(request):
    from cveFeed import reviewer
    data = _body(request)
    row = reviewer.settings_row()
    fields = []
    for name in ('enabled', 'auto_close'):
        if name in data:
            if not isinstance(data[name], bool):
                raise SettingsError(400, f'{name} must be true or false')
            setattr(row, name, data[name])
            fields.append(name)
    for name in ('review_model', 'ops_model'):
        if name in data:
            value = str(data[name] or '').strip()
            if not MODEL_NAME.match(value):
                raise SettingsError(400, 'a model name is letters, digits and . _ : / @ + - (at most 100), or empty for the default')
            setattr(row, name, value)
            fields.append(name)
    if 'review_daily_max' in data:
        try:
            value = int(data['review_daily_max'])
        except (TypeError, ValueError):
            raise SettingsError(400, 'reviews per day must be a whole number')
        if not 0 <= value <= 20000:
            raise SettingsError(400, 'reviews per day must be between 0 and 20000')
        row.review_daily_max = value
        fields.append('review_daily_max')
    # the AI host review spends the provider's money on every host: a person switches it on and sets its caps in the web interface. An agent (the MCP
    # bridge marks its request) may switch it off or lower a cap, never turn it on or raise one
    via_agent = bool(getattr(request, 'via_agent', False))
    if 'host_review_enabled' in data:
        if not isinstance(data['host_review_enabled'], bool):
            raise SettingsError(400, 'host_review_enabled must be true or false')
        if data['host_review_enabled'] and via_agent:
            raise SettingsError(403, 'the AI host review is billed by the AI provider: only a person switches it on, in Settings in the web interface')
        row.host_review_enabled = data['host_review_enabled']
        fields.append('host_review_enabled')
    if 'template_validation_enabled' in data:
        if not isinstance(data['template_validation_enabled'], bool):
            raise SettingsError(400, 'template_validation_enabled must be true or false')
        if data['template_validation_enabled'] and via_agent:
            raise SettingsError(403, 'AI-written checks are validated with AI calls the provider bills, and then run on hosts: only a person switches that on, in Settings in the web interface')
        row.template_validation_enabled = data['template_validation_enabled']
        fields.append('template_validation_enabled')
    if 'review_policy' in data:  # the server's review policy (issue 1159): a person writes it; an agent is refused, whatever the text
        if via_agent:
            raise SettingsError(403, 'the AI review policy is written by a person, in Settings > AI reviewer in the web interface; an agent may not change it')
        from cveFeed import review_policy
        try:
            text = review_policy.validate(data['review_policy'])
        except ValueError as exc:
            raise SettingsError(400, str(exc)) from exc
        if via_agent and text != row.review_policy:
            raise SettingsError(403, 'the AI review policy is written by a person, in Settings > AI reviewer in the web interface; an agent may not change it')
        previous = review_policy.text_hash(row.review_policy)
        row.review_policy = text
        fields.append('review_policy')
    if 'host_review_auto_close' in data:
        if not isinstance(data['host_review_auto_close'], bool):
            raise SettingsError(400, 'host_review_auto_close must be true or false')
        if data['host_review_auto_close'] and via_agent:
            raise SettingsError(403, 'only a person lets the AI host review close findings by itself, in Settings in the web interface')
        row.host_review_auto_close = data['host_review_auto_close']
        fields.append('host_review_auto_close')
    for name, top in (('host_review_daily_max', 20000), ('host_review_auto_per_project_day', 20000)):
        if name in data:
            value = data[name]
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= top:
                raise SettingsError(400, f'{name} must be a whole number from 0 to {top}')
            if via_agent and value > getattr(row, name):
                raise SettingsError(403, 'an agent may lower this limit; only a person raises it, in Settings in the web interface')
            setattr(row, name, value)
            fields.append(name)
    modes = data.get('host_review_modes')  # {project slug: auto | recommend | off}: the same setting as the host page's, listed here so there is one obvious place
    if modes is not None:
        from cveFeed.models import ProjectSettings
        from dashboard.models import Project
        if not isinstance(modes, dict) or len(modes) > 500 or not all(isinstance(k, str) and v in ProjectSettings.HOST_REVIEW_MODES for k, v in modes.items()):
            raise SettingsError(400, 'host_review_modes is {project slug: auto, recommend or off}')
        projects = {p.slug: p for p in Project.objects.filter(slug__in=list(modes))}
        if set(modes) - set(projects):
            raise SettingsError(404, 'no such project: ' + ', '.join(sorted(set(modes) - set(projects))[:5]))
        from cveFeed import host_review
        if via_agent and any(host_review.MODE_RANK[mode] > host_review.MODE_RANK[host_review.mode_of(projects[slug])] for slug, mode in modes.items()):
            raise SettingsError(403, 'only a person raises the host review of a project, in Settings in the web interface; an agent may only lower it')
        for slug, mode in modes.items():
            ProjectSettings.objects.update_or_create(project=projects[slug], defaults={'host_review_mode': mode, 'updated_by': request.user})
        from cveFeed.admin_api import audit
        audit(request.user, 'settings.reviewer', 'AI host review mode per project', projects=sorted(modes))
    if 'ops_hours' in data:
        hours = data['ops_hours']
        if not isinstance(hours, list) or len(hours) > 24 or not all(isinstance(h, int) and not isinstance(h, bool) and 0 <= h <= 23 for h in hours):
            raise SettingsError(400, 'operations hours are a list of UTC hours from 0 to 23')
        if via_agent and not set(hours) <= set(reviewer.ops_hours(row)):  # each extra hour is a billed call: an agent may take hours away, never add one
            raise SettingsError(403, f'ops_hours: every hour is a paid call to the AI provider, so an agent may only take hours away (now {sorted(reviewer.ops_hours(row))}); a person adds them in the web interface')
        row.ops_hours = sorted(set(hours))
        fields.append('ops_hours')
    if fields:
        by_person = not getattr(request, 'via_agent', False)  # FB-12: an agent's save is not a person's choice, so it leaves the mark alone (the audit row says who made it)
        if by_person:
            row.updated_by = request.user
        row.save(update_fields=fields + (['updated_by'] if by_person else []) + ['updated_at'])
        from cveFeed.admin_api import audit
        audit(request.user, 'settings.reviewer', 'AI reviewer settings', fields=[f for f in fields if f != 'review_policy'])
        if 'review_policy' in fields:  # the new text's hash, never the text: the record says which policy a verdict was reached under
            from cveFeed import review_policy
            audit(request.user, 'settings.review_policy', 'server review policy', layer='server', policy_hash=review_policy.text_hash(row.review_policy),
                  previous_hash=previous, length=len(row.review_policy))
    return reviewer_get(request)


def alerts_get(request):
    from cveFeed import reviewer, setup_questions
    setup_questions.settle(request.user)  # an "inside only" answer that waited for the first Sentinel of your own is applied once one is live
    return {'alerts': reviewer.open_alerts(request.user), 'questions': setup_questions.reminder()}  # the reminder of the questions about an update, or None


def setup_questions_get(request):
    from cveFeed import setup_questions
    return setup_questions.snapshot()


def setup_questions_post(request):
    """Answer one question (``{key, answer}``: one of its choices, or ``later``), or leave them all for later (``{later: true}``). The answer is carried out
    through the Settings handler of the feature it is about, so its limits and its audit entry apply."""
    from cveFeed import setup_questions
    data = _body(request)
    try:
        if data.get('later') is True:
            return setup_questions.defer_all(request.user)
        if 'answers' in data:
            return setup_questions.answer_many(request.user, data['answers'])
        if not isinstance(data.get('key'), str) or not isinstance(data.get('answer'), str):
            raise SettingsError(400, 'send answers (a key and its choice for each question), or key and answer, or later: true')
        return setup_questions.answer(request.user, data['key'], data['answer'])
    except setup_questions.QuestionError as exc:
        raise SettingsError(exc.status, exc.message)


def client_address_snippet(request):
    """The lines a host nginx needs so the bundled proxy believes the client address it passes on (cveFeed.client_address.snippet), with this
    install's upstream secret in them. A person only: an agent's call (the settings bridge) or an API token is refused, the answer is never
    cached, and the reading is in the audit log."""
    from cveFeed import client_address
    from cveFeed.admin_api import audit
    if getattr(request, 'via_agent', False) or getattr(request, 'api_token', None) is not None:
        raise SettingsError(403, 'the host nginx lines hold the install\'s secret: a person reads them in the web interface')
    text = client_address.snippet()
    if not text:
        raise SettingsError(409, 'this install has no upstream secret yet (CVENGINE_UPSTREAM_SECRET); the next update generates it')
    audit(request.user, 'client_address.snippet_shown', 'host nginx lines')
    response = JsonResponse({'snippet': text})
    response['Cache-Control'] = 'no-store'
    return response


def client_address_recheck(request):
    """Check again now whether the client address arrives (cveFeed.client_address.recheck): clears the notice when it does, never opens one."""
    from cveFeed import client_address
    out = client_address.recheck()
    return {**out, 'notice': client_address.notice()}


def alert_dismiss(request, alert_id):
    from cveFeed import reviewer
    done = reviewer.dismiss_alert(int(alert_id), request.user)
    if done == 'live':
        raise SettingsError(409, 'This notice cannot be dismissed: it states a live fact and ' + reviewer.LIVE_FACT_NOTE[0].lower() + reviewer.LIVE_FACT_NOTE[1:])
    if not done:
        raise SettingsError(404, 'no such open alert')
    return {'ok': True}


# --- routing -----------------------------------------------------------------------

ROUTES = [
    ('GET', r'ai', lambda r, **k: ai_get(r)), ('PUT', r'ai', lambda r, **k: ai_put(r)),
    ('GET', r'ai/usage', lambda r, **k: ai_usage_get(r)),
    ('GET', r'reviewer', lambda r, **k: reviewer_get(r)), ('PUT', r'reviewer', lambda r, **k: reviewer_put(r)),
    ('GET', r'alerts', lambda r, **k: alerts_get(r)),
    ('GET', r'setup_questions', lambda r, **k: setup_questions_get(r)), ('POST', r'setup_questions', lambda r, **k: setup_questions_post(r)),
    ('POST', r'alerts/(?P<alert_id>\d{1,12})/dismiss', lambda r, alert_id, **k: alert_dismiss(r, alert_id)),
    ('GET', r'client_address/snippet', lambda r, **k: client_address_snippet(r)),
    ('POST', r'client_address/recheck', lambda r, **k: client_address_recheck(r)),
    ('PUT', r'ai/usage/rate', lambda r, **k: ai_usage_rate_put(r)),
    ('GET', r'scan_policy', lambda r, **k: scan_policy_get(r)), ('PUT', r'scan_policy', lambda r, **k: scan_policy_put(r)),
    ('POST', r'ai/test', lambda r, **k: ai_test(r)),
    ('POST', r'cve_guidance/run', lambda r, **k: cve_guidance_run(r)),
    ('GET', r'cve_seed', lambda r, **k: cve_seed_get(r)), ('POST', r'cve_seed/build', lambda r, **k: cve_seed_build(r)),
    ('POST', r'cve_seed/import', lambda r, **k: cve_seed_import(r)),
    ('GET', r'cve_seed/download/(?P<which>seed|manifest)', lambda r, which, **k: cve_seed_download(r, which)),
    ('POST', r'ai/models', lambda r, **k: ai_models(r)),
    ('GET', r'factory_reset', lambda r, **k: factory_reset_get(r)), ('POST', r'factory_reset', lambda r, **k: factory_reset_post(r)),
    ('GET', r'resources', lambda r, **k: resources_get(r)),
    ('GET', r'config_maxxing', lambda r, **k: config_maxxing_get(r)), ('POST', r'config_maxxing/reset', lambda r, **k: config_maxxing_reset(r)),
    ('GET', r'scan_concurrency', lambda r, **k: scan_concurrency_get(r)), ('PUT', r'scan_concurrency', lambda r, **k: scan_concurrency_put(r)),
    ('GET', r'tunables', lambda r, **k: tunables_get(r)), ('PUT', r'tunables', lambda r, **k: tunables_put(r)),
    ('GET', r'autotune', lambda r, **k: autotune_get(r)), ('PUT', r'autotune', lambda r, **k: autotune_put(r)),
    ('GET', r'autotune/decisions', lambda r, **k: autotune_decisions(r)),
    ('POST', r'autotune/decisions/(?P<decision_id>\d+)/apply', lambda r, decision_id, **k: autotune_apply(r, decision_id)),
    ('POST', r'autotune/decisions/(?P<decision_id>\d+)/revert', lambda r, decision_id, **k: autotune_revert(r, decision_id)),
    ('POST', r'autotune/release', lambda r, **k: autotune_release(r)),
    ('GET', r'updates', lambda r, **k: updates_get(r)), ('PUT', r'updates', lambda r, **k: updates_put(r)),
    ('GET', r'scanner_plan', lambda r, **k: scanner_plan_get(r)), ('POST', r'scanner_plan', lambda r, **k: scanner_plan_post(r)),
    ('POST', r'updates/check', lambda r, **k: updates_check(r)), ('POST', r'updates/approve', lambda r, **k: updates_approve(r)),
    ('POST', r'updates/cancel', lambda r, **k: updates_cancel(r)), ('POST', r'updates/dismiss', lambda r, **k: updates_dismiss(r)),
    ('GET', r'keys', lambda r, **k: keys_get(r)), ('PUT', r'keys', lambda r, **k: keys_put(r)),
    ('GET', r'notifications', lambda r, **k: notifications_get(r)),
    ('PUT', r'notifications', lambda r, **k: notifications_put(r)),
    ('GET', r'email', lambda r, **k: email_get(r)), ('PUT', r'email', lambda r, **k: email_put(r)),
    ('GET', r'cve-now', lambda r, **k: cve_now_get(r)), ('PUT', r'cve-now', lambda r, **k: cve_now_put(r)),
    ('POST', r'email/test', lambda r, **k: email_test(r)),
    ('GET', r'proxy', lambda r, **k: proxy_get(r)), ('PUT', r'proxy', lambda r, **k: proxy_put(r)),
    ('GET', r'reports', lambda r, **k: report_get(r)), ('PUT', r'reports', lambda r, **k: report_put(r)),
    ('GET', r'tailscale', lambda r, **k: tailscale_admin.tailscale_get(r)),
    ('PUT', r'tailscale/(?P<project_id>\d+)', lambda r, project_id, **k: tailscale_admin.tailscale_put(r, project_id)),
    ('DELETE', r'tailscale/(?P<project_id>\d+)', lambda r, project_id, **k: tailscale_admin.tailscale_delete(r, project_id)),
    ('POST', r'tailscale/(?P<project_id>\d+)/test', lambda r, project_id, **k: tailscale_admin.tailscale_test(r, project_id)),
    ('POST', r'tailscale/(?P<project_id>\d+)/sync', lambda r, project_id, **k: tailscale_admin.tailscale_sync_now(r, project_id)),
    ('GET', r'openvas', lambda r, **k: openvas_admin.openvas_get(r)), ('PUT', r'openvas', lambda r, **k: openvas_admin.openvas_put(r)),
    ('PUT', r'openvas/projects/(?P<project_id>\d+)', lambda r, project_id, **k: openvas_admin.project_put(r, project_id)),
    ('GET', r'openvas/projects/(?P<project_id>\d+)/queue', lambda r, project_id, **k: openvas_admin.project_queue(r, project_id)),
    ('DELETE', r'openvas/projects/(?P<project_id>\d+)', lambda r, project_id, **k: openvas_admin.project_delete(r, project_id)),
    ('GET', r'ip_allowlist', lambda r, **k: ip_allowlist_get(r)), ('PUT', r'ip_allowlist', lambda r, **k: ip_allowlist_put(r)),
    ('POST', r'ip_allowlist/entries', lambda r, **k: ip_allowlist_entry_create(r)),
    ('DELETE', r'ip_allowlist/entries/(?P<entry_id>\d+)', lambda r, entry_id, **k: ip_allowlist_entry_delete(r, int(entry_id))),
    ('GET', r'ip_bans', lambda r, **k: ip_bans_get(r)),
    ('POST', r'ip_bans/(?P<ban_id>\d{1,12})/lift', lambda r, ban_id, **k: ip_ban_lift(r, int(ban_id))),
]
COMPILED = [(m, re.compile(f'^{p}/?$'), fn) for m, p, fn in ROUTES]


def dispatch(request, path):
    if not (request.user.is_authenticated and request.user.is_superuser):
        return JsonResponse({'error': 'superuser only'}, status=403)
    path = path.strip('/')
    methods = []
    for method, regex, fn in COMPILED:
        match = regex.match(path)
        if not match:
            continue
        methods.append(method)
        if method != request.method:
            continue
        try:
            result = fn(request, **match.groupdict())
        except SettingsError as exc:
            return JsonResponse({'error': exc.message}, status=exc.status)
        if isinstance(result, HttpResponseBase):  # a download
            return result
        data, status = result if isinstance(result, tuple) else (result, 200)
        return JsonResponse(data, status=status)
    if methods:
        return JsonResponse({'error': 'method not allowed'}, status=405)
    return JsonResponse({'error': 'not found'}, status=404)
