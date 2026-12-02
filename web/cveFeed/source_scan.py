"""The source scan: one connected source (cveFeed.sources) read and scanned for secrets by Kingfisher on a Sentinel, the ``source_scan`` task kind
of the result contract (version 14, docs/SOURCES.md).

* **When.** A person asks for a scan (``scan_source``), or a source falls due (``ledger.ttl('source-scan')``, seven days, ``CVENGINE_TTL_SOURCE_SCAN``
  in hours). The beat row that deletes expired credentials (``expire_source_tokens``, every 15 minutes) calls ``sweep``, which hands each due source
  to a Sentinel once one takes the kind. One task per source at a time; nothing waits for it: the result is filed when the Sentinel reports it
  (``file_result``, called by ``sentinel_broker.report_result``), however long the run took.
* **What the Sentinel is told** (``build_target``): the source in the contract's own words, the caps, whether to validate (every project, except one
  with a bug bounty engagement, as for hosts), the instance's custom rules and skip lists, for a Git repository the head the last full read reached
  (``history.since_commit``), and for an uploaded archive its sha256 (the Sentinel fetches it from ``sentinel/tasks/<id>/upload``).
* **The credential** never travels in the task. The task names it (``secret_ref`` ``srccred:<source id>``) and the Sentinel reads it once through the
  single-use secure read (``sentinel_broker.read_secret``), answered ``{source_credential: {...}}`` by ``credential_payload``: a GitHub App
  installation token minted for the task, an AWS session of the source's role (``cveFeed.aws_role``, refused when the role may write), the stored
  token, SAS or service account. A task that names a credential goes to the built-in scanner or to any other Sentinel of contract 14 or later
  whose scope and policy cover the project, through the one gate ``agentapi.source_delivery`` (checked where the task is offered, claimed,
  counted and read); a source that needs none (a public repository, an uploaded archive) to any Sentinel that takes the kind.
* **What comes back** goes through the same filing as the secrets found on hosts (``secrets_inventory.record``): each value fingerprinted, masked
  and stored encrypted, validated and access-mapped by default, triaged (a restricted or dead credential closes as a false positive, an active one with
  broad access is Fire and sends the emergency email), with the place it was found (``locator``: repository, commit, file and line; image and path;
  bucket and key; issue; page; archive and path) on its occurrence. A complete read retires the occurrences of the source it no longer saw.
"""
import hashlib
import json
import logging
import os
import re
import secrets as _random
from urllib.parse import urlsplit

from django.utils import timezone

from cveFeed import sources
from cveFeed.sources import SourceError

logger = logging.getLogger(__name__)

KIND = 'source_scan'
SERVICE = 'source-scan'
REF_PREFIX = 'srccred:'  # a ``SentinelTask.secret_ref`` that names a connected source's credential: a reference, never a value
OPEN = ('queued', 'claimed', 'running')
MAX_FINDINGS = 500
MAX_REPOSITORIES = 500
MAX_LISTED = 2000
UPLOAD_MAX = 256 * 1024 * 1024  # an uploaded archive, at most (config/nginx/cvengine.conf lets this one route carry it)
UPLOAD_KINDS = ('archive',)
LIMITS = {'max_file_mb': 8, 'repo_clone_limit': 200, 'git_repo_timeout': 1800, 'max_results': 1000, 'object_budget_mb': 4096, 'timeout_seconds': 14400}
COMMIT_RE = re.compile(r'^[0-9a-f]{40}(?:[0-9a-f]{24})?$')
SHA256_RE = re.compile(r'^[0-9a-f]{64}$')
DEFAULT_JQL = 'ORDER BY updated DESC'
DEFAULT_CQL = 'type = page ORDER BY lastmodified DESC'
SWEEP_BATCH = 50


def ref_for(conn):
    return f'{REF_PREFIX}{int(getattr(conn, "pk", conn))}'


def connection_id(ref):
    """The source id a ``srccred:`` reference names, or ``None`` for any other reference."""
    tail = ref[len(REF_PREFIX):] if isinstance(ref, str) and ref.startswith(REF_PREFIX) else ''
    return int(tail) if tail.isdigit() and len(tail) <= 18 else None


def needs_credential(conn):
    return conn.auth not in ('none', 'upload')


def kind_known():
    """Whether the result contract this server installs has the kind: before it does, no Sentinel is offered a source scan."""
    from agentapi import sentinel_contract
    return KIND in sentinel_contract.KINDS


# ----------------------------------------------------------------------------- what the Sentinel is told

def source_fields(conn):
    """The contract's ``source`` object for ``conn``: the kind and its fields in the words the Sentinel's argv builder reads."""
    c = dict(conn.config or {})
    kind = conn.kind
    out = {'kind': kind}
    exclude = [x for x in c.get('exclude_repos') or [] if isinstance(x, str)][:100]
    if kind == 'github':
        owner_type = (getattr(conn.github_app, 'owner_type', '') or '').lower() if conn.github_app_id else ''
        out['user' if owner_type == 'user' else 'organization'] = c.get('organization', '')
        out['repo_type'] = 'all'
    elif kind == 'gitlab':
        out['group'] = c.get('group', '')
        out['include_subgroups'] = True
        out['include_snippets'] = True
        out['repo_type'] = 'all'
        if c.get('base_url') and c['base_url'].rstrip('/') != 'https://gitlab.com':
            out['api_url'] = c['base_url'].rstrip('/') + '/'
    elif kind == 'bitbucket':
        out['workspace'] = c.get('workspace', '')
        out['include_snippets'] = True
    elif kind == 'azure_repos':
        if c.get('devops_project'):
            out['projects'] = [f'{c.get("organization", "")}/{c["devops_project"]}']
        else:
            out['organization'] = c.get('organization', '')
    elif kind == 'gitea':
        out['organization'] = c.get('organization', '')
        out['api_url'] = c.get('base_url', '').rstrip('/') + '/api/v1/'
    elif kind == 'huggingface':
        owner = c.get('owner', '')
        mine = str((conn.identity or {}).get('name') or (conn.identity or {}).get('login') or '').lower() == owner.lower()
        out['user' if mine else 'organization'] = owner
    elif kind == 'docker':
        out['images'] = list(c.get('images') or [])[:20]
    elif kind == 'jira':
        out['url'] = c.get('base_url', '')
        out['jql'] = c.get('jql') or DEFAULT_JQL
        out['include_comments'] = True
        out['include_changelog'] = True
    elif kind == 'confluence':
        out['url'] = c.get('base_url', '')
        out['cql'] = c.get('cql') or DEFAULT_CQL
    elif kind in ('s3', 'gcs'):
        out['bucket'] = c.get('bucket', '')
        if c.get('prefix'):
            out['prefix'] = c['prefix']
    elif kind == 'azure_blob':
        out['container_url'] = f'https://{c.get("account", "")}.blob.core.windows.net/{c.get("container", "")}'
    elif kind == 'git_url':
        out['url'] = c.get('url', '')
        out['provider'] = None
    if exclude and kind in ('github', 'gitlab', 'bitbucket', 'azure_repos', 'gitea'):
        out['exclude'] = exclude
    return out


def build_target(conn, mode='scan'):
    """The ``source_scan`` target of one task for ``conn``. Every value is built here from the source's own record; never a credential."""
    from cveFeed import secret_rules, secrets_validation
    validate = secrets_validation.enabled_for(conn.project_id)
    fields = secrets_validation.target_fields(validate)
    rules = secret_rules.target_fields()
    target = {'source': source_fields(conn), 'mode': mode, 'credential': needs_credential(conn), 'limits': dict(LIMITS),
              'validate': bool(fields['validate']), 'validate_kingfisher': fields.get('validate_kingfisher'),
              'rules_bundle_sha256': rules.get('rules_bundle_sha256'), 'skip_words': list(rules.get('skip_words') or [])[:100]}
    if rules.get('skip_regex'):
        target['skip_regex'] = list(rules['skip_regex'])[:50]
    state = conn.scan_state or {}
    if conn.kind == 'git_url' and mode == 'scan':
        head = (state.get('heads') or {}).get(conn.config.get('url', ''))
        if isinstance(head, str) and COMMIT_RE.match(head):
            target['history'] = {'since_commit': head}
    if conn.kind in UPLOAD_KINDS:
        upload = state.get('upload') or {}
        if not SHA256_RE.match(str(upload.get('sha256') or '')):
            raise SourceError('upload the archive first')
        target['upload'] = {'sha256': upload['sha256'], 'name': str(upload.get('name') or 'archive')[:200]}
    return target


# ----------------------------------------------------------------------------- the credential, for the secure read

def credential_payload(conn, now=None):
    """The ``source_credential`` of one task on ``conn``, ``{field: value}`` in the fields the contract names for its kind (a GitHub App installation
    token minted now, an AWS session of the role, the stored token, SAS or key). Raises ``SourceError`` when there is none to give."""
    now = now or timezone.now()
    kind = conn.kind
    if conn.auth == 'github_app':
        from cveFeed import github_app
        return {'token': github_app.installation_token(conn)['token']}
    if conn.auth == 'aws_role':
        from cveFeed import aws_role
        session = aws_role.assume(conn)
        return {'access_key': session['access_key'], 'secret_key': session['secret_key'], 'session_token': session['session_token']}
    secret = sources.credential(conn, now)
    if not secret:
        raise SourceError('this source has no credential any more')
    config = conn.config or {}
    if kind == 'gcs':
        key = secret.get('key')
        return {'service_account': key if isinstance(key, str) else json.dumps(key, sort_keys=True)}
    if kind == 'azure_blob':
        sas = str(secret.get('sas') or '')
        return {'sas': urlsplit(sas).query if '://' in sas else sas.lstrip('?')}
    token = str(secret.get('token') or '')
    if not token:
        raise SourceError('this source has no credential any more')
    out = {'token': token}
    if kind in ('bitbucket', 'gitea', 'huggingface') and config.get('username'):
        out['username'] = config['username']
    if kind in ('jira', 'confluence') and config.get('username'):
        out['user'] = config['username']
    return out


# ----------------------------------------------------------------------------- uploads

def upload_dir():
    from django.conf import settings
    return os.path.join(settings.MEDIA_ROOT, 'source_uploads')


def upload_path(conn):
    """Where ``conn``'s uploaded archive is kept (inside the scan results volume, readable by the web process only), or ``None``."""
    sha = str(((conn.scan_state or {}).get('upload') or {}).get('sha256') or '')
    if not SHA256_RE.match(sha):
        return None
    return os.path.join(upload_dir(), str(int(conn.project_id)), f'{int(conn.pk)}-{sha}.bin')


def save_upload(conn, stream, declared, name):
    """Keep the archive ``stream`` sends (``declared`` bytes, at most ``UPLOAD_MAX``) as ``conn``'s upload, replacing an older one. Returns
    ``{sha256, name, size}``. ``ValueError`` when it is too large, empty or ends early."""
    if declared <= 0:
        raise ValueError('choose a file to upload')
    if declared > UPLOAD_MAX:
        raise ValueError(f'the file is larger than the {UPLOAD_MAX >> 20} MB limit')
    folder = os.path.join(upload_dir(), str(int(conn.project_id)))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    temp = os.path.join(folder, f'.incoming-{int(conn.pk)}-{_random.token_hex(8)}')
    digest, size = hashlib.sha256(), 0
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as out:
            while True:
                chunk = stream.read(1 << 20)
                if not chunk:
                    break
                size += len(chunk)
                if size > UPLOAD_MAX:
                    raise ValueError(f'the file is larger than the {UPLOAD_MAX >> 20} MB limit')
                digest.update(chunk)
                out.write(chunk)
        if size != declared:
            raise ValueError('the upload ended early; try again')
    except BaseException:
        _remove(temp)
        raise
    old = upload_path(conn)
    clean_name = re.sub(r'[^A-Za-z0-9._-]', '_', str(name or 'archive'))[:120] or 'archive'
    state = dict(conn.scan_state or {})
    state['upload'] = {'sha256': digest.hexdigest(), 'name': clean_name, 'size': size, 'at': timezone.now().isoformat()}
    conn.scan_state = state
    final = upload_path(conn)
    os.replace(temp, final)
    if old and old != final:
        _remove(old)
    conn.save(update_fields=['scan_state', 'updated_at'])
    return dict(state['upload'])


def forget_upload(conn):
    path = upload_path(conn)
    if path:
        _remove(path)


def _remove(path):
    try:
        os.unlink(path)
    except OSError:
        pass


# ----------------------------------------------------------------------------- handing a source to a Sentinel

def open_task(conn):
    """The task of ``conn`` that is still queued or running, or ``None``."""
    from agentapi.models import SentinelTask
    task_id = (conn.scan_state or {}).get('task_id')
    if not task_id:
        return None
    return SentinelTask.objects.filter(pk=task_id, project_id=conn.project_id, kind=KIND, status__in=OPEN).first()


def _note(conn, **fields):
    state = dict(conn.scan_state or {})
    state.update(fields)
    conn.scan_state = state
    conn.save(update_fields=['scan_state', 'updated_at'])


def queue(conn, user=None, now=None):
    """Hand ``conn`` to a Sentinel now: ``(task, '')``, or ``(None, why not)`` when it cannot go now (no Sentinel takes the kind, its credential
    is gone, a task of it is still open). Nothing waits for the task: ``file_result`` files what it reports."""
    from agentapi import sentinel_broker, sentinel_dispatch
    from agentapi.models import SentinelTask
    from cveFeed import activity
    from cvengine.resources import AddressExcluded
    now = now or timezone.now()
    if conn.status not in ('connected', 'pending') or (needs_credential(conn) and conn.auth not in ('github_app', 'aws_role')
                                                       and sources.credential(conn, now) is None):
        return None, 'the source has no credential any more: connect it again'
    if conn.auth == 'aws_role' and not conn.role_arn:
        return None, 'the S3 source has no role yet'
    held = open_task(conn)
    if held is not None:
        return held, ''
    if not kind_known():
        _note(conn, waiting='no Sentinel of this server takes source scans yet')
        return None, 'no Sentinel of this server takes source scans yet'
    try:
        target = build_target(conn)
    except SourceError as exc:
        _note(conn, waiting=str(exc))
        return None, str(exc)
    secret_ref = ref_for(conn) if needs_credential(conn) else None
    project = conn.project
    capacity = sentinel_broker.capacity_state(project, KIND, False, **sentinel_dispatch.capacity_flags(secret_ref))
    if capacity['state'] == 'none':
        why = ('no Sentinel online for this project may read the source\'s credential for a source scan' if secret_ref
               else 'no Sentinel that takes source scans is online for this project')
        _note(conn, waiting=why)
        return None, why
    try:
        sentinel_dispatch._refuse(project, KIND, target, '', None)
    except AddressExcluded as exc:
        _note(conn, waiting=str(exc)[:300])
        return None, str(exc)[:300]
    task = SentinelTask.objects.create(project=project, kind=KIND, target=target, host='', ips=[], created_by=user,
                                       priority=sentinel_dispatch.PERSON_PRIORITY if user is not None else 1, secret_ref=secret_ref)
    _note(conn, task_id=task.pk, queued_at=now.isoformat(), waiting='')
    activity.log('run_check', f'Handed source scan of {conn.label} to a Sentinel', project=project, status='running', sentinel_task_id=task.pk,
                 trace_id=task.trace_id)
    return task, ''


def due(conn, now=None):
    """Whether ``conn`` should be read now: a person asked since its last scan, or its last scan is older than the TTL."""
    from datetime import timedelta

    from cveFeed import ledger
    now = now or timezone.now()
    if conn.scan_requested_at and (conn.last_scan_at is None or conn.scan_requested_at > conn.last_scan_at):
        return True
    return conn.last_scan_at is None or conn.last_scan_at <= now - timedelta(seconds=ledger.ttl(SERVICE))


def sweep(now=None):
    """Hand every due source to a Sentinel (``queue``), at most ``SWEEP_BATCH`` a run. Returns how many tasks were made."""
    from cveFeed.models import SourceConnection
    if not kind_known():
        return 0
    now = now or timezone.now()
    made = 0
    rows = (SourceConnection.objects.filter(status__in=('connected', 'pending')).select_related('project', 'github_app')
            .order_by('last_scan_at', 'id'))
    for conn in rows[:SWEEP_BATCH * 4]:
        if made >= SWEEP_BATCH:
            break
        if conn.kind in UPLOAD_KINDS and not (conn.scan_state or {}).get('upload'):
            continue
        if not due(conn, now) or open_task(conn) is not None:
            continue
        try:
            task, _why = queue(conn, now=now)
        except Exception:  # noqa: BLE001 - one source that cannot be queued does not stop the others; it is tried again at the next run
            logger.exception('could not queue the scan of source %s', conn.pk)
            continue
        made += 1 if task is not None else 0
    return made


# ----------------------------------------------------------------------------- what comes back

def clean_result(body, task_target=None):
    """A Sentinel's ``source_scan`` report, typed and clipped to the contract's fields (``sentinel_broker`` registers it as the kind's cleaner):
    each finding with its value, validation outcome, allow-listed metadata, access summary and locator; the repository audit; the preview list."""
    from cveFeed import result_cuts, secret_triage
    from cveFeed import secrets_catalog as catalog
    from cveFeed import secrets_inventory
    cuts = result_cuts.clean(body.get('cuts'))
    findings = []
    asked = body.get('findings') or []
    result_cuts.add(cuts, 'findings', MAX_FINDINGS, max(0, len(asked) - MAX_FINDINGS))
    for item in asked[:MAX_FINDINGS]:
        if not isinstance(item, dict) or not catalog.rule_id_ok(item.get('rule_id')) or not isinstance(item.get('url'), str) or not item['url']:
            continue
        secret = item.get('secret')
        if not isinstance(secret, str) or not secrets_inventory.MIN_VALUE <= len(secret) <= secrets_inventory.MAX_VALUE:
            continue
        locator = contract_locator(item.get('locator'))
        if not locator.get('type'):
            continue
        line = item.get('line')
        outcome = (item.get('validation') or {}).get('outcome') if isinstance(item.get('validation'), dict) else None
        row = {'rule_id': item['rule_id'], 'rule_name': str(item.get('rule_name') or '')[:200], 'url': item['url'][:2000], 'secret': secret,
               'line': line if isinstance(line, int) and not isinstance(line, bool) and line >= 0 else None,
               'confidence': item.get('confidence') if item.get('confidence') in ('', 'low', 'medium', 'high') else '',
               'entropy': str(item.get('entropy') or '')[:20],
               'validation': {'outcome': outcome if outcome in catalog.OUTCOMES else 'not_attempted'}, 'locator': locator}
        meta = secrets_inventory.clean_meta(item.get('validation_meta'))
        if meta:
            row['validation_meta'] = meta
        access = secret_triage.clean_access(item.get('access'))
        if access:
            row['access'] = access
        findings.append(row)
    repositories = []
    for item in (body.get('repositories') or [])[:MAX_REPOSITORIES]:
        if not isinstance(item, dict) or not isinstance(item.get('url'), str) or not isinstance(item.get('status'), str):
            continue
        repo = {'url': item['url'][:2000], 'status': re.sub(r'[^a-z_]', '', item['status'])[:20]}
        if isinstance(item.get('head'), str) and COMMIT_RE.match(item['head']):
            repo['head'] = item['head']
        if isinstance(item.get('error'), str) and item['error']:
            repo['error'] = item['error'][:200]
        repositories.append(repo)
    listed = [str(x)[:2000] for x in (body.get('listed') or [])[:MAX_LISTED] if isinstance(x, str) and x]
    stats = body.get('stats') if isinstance(body.get('stats'), dict) else {}
    clean_stats = {k: stats[k] for k in ('files', 'blobs', 'bytes', 'findings', 'repositories', 'listed')
                   if isinstance(stats.get(k), int) and not isinstance(stats.get(k), bool) and stats[k] >= 0}
    clean_stats.update({k: stats[k] for k in ('truncated', 'validated', 'since_commit_missing', 'stopped') if isinstance(stats.get(k), bool)})
    if isinstance(stats.get('kingfisher_version'), str):
        clean_stats['kingfisher_version'] = stats['kingfisher_version'][:20]
    for key in ('kind', 'history'):
        if isinstance(stats.get(key), str):
            clean_stats[key] = stats[key][:20]
    out = {'mode': body.get('mode') if body.get('mode') in ('scan', 'list') else 'scan', 'findings': findings, 'repositories': repositories,
           'listed': listed}
    if cuts:
        out['cuts'] = cuts
    if isinstance(body.get('summary'), str):
        out['summary'] = body['summary'][:300]
    if clean_stats:
        out['stats'] = clean_stats
    return out


CONTRACT_LOCATOR = {'type': str, 'repository': str, 'commit': str, 'path': str, 'line': int, 'image': str, 'archive': str, 'bucket': str, 'key': str,
                    'issue': str, 'page': str, 'url': str}


def contract_locator(value):
    """A finding's locator in the contract's own fields, clipped (what the task row keeps, which stays in contract); filing turns it into the
    occurrence's locator (``sources.clean_locator``)."""
    if not isinstance(value, dict) or value.get('type') not in sources.LOCATOR_TYPES:
        return {}
    out = {}
    for key, kind in CONTRACT_LOCATOR.items():
        item = value.get(key)
        if kind is int:
            if isinstance(item, int) and not isinstance(item, bool) and item >= 0:
                out[key] = item
        elif isinstance(item, str) and item:
            limit = {'repository': 2000, 'url': 2000, 'path': 1000, 'key': 1024, 'image': 500, 'archive': 255, 'bucket': 255, 'page': 200,
                     'issue': 100}.get(key, 100)
            if key == 'commit' and not COMMIT_RE.match(item):
                continue
            out[key] = item[:limit]
    return out


def connection_of(task):
    """The source a ``source_scan`` task was made for (its ``scan_state`` names the task), or ``None``."""
    from cveFeed.models import SourceConnection
    return (SourceConnection.objects.filter(project_id=task.project_id, scan_state__task_id=task.pk).select_related('project', 'github_app')
            .first())


def file_result(task, result, status, now=None):
    """File what a ``source_scan`` task reported (``sentinel_broker.report_result`` calls it as the result is stored), then drop the values from the
    task row. Returns ``{'findings', 'secrets'}``; a failed task, or one whose source is gone, files nothing."""
    try:
        return _file(task, result, status, now=now)
    finally:
        from agentapi import sentinel_broker
        try:
            sentinel_broker.scrub_values(task.pk)
        except Exception:  # noqa: BLE001 - the reaper scrubs what this missed (``scrub_stale_values``)
            logger.exception('could not scrub the secret values of task %s', task.pk)


def _file(task, result, status, now=None):
    from cveFeed import activity, secrets_inventory, secrets_validation
    from cveFeed.models import SecretOccurrence
    now = now or timezone.now()
    conn = connection_of(task)
    if conn is None:
        return {'findings': 0, 'secrets': 0}
    state = dict(conn.scan_state or {})
    state['task_id'] = None
    if status != 'done' or not isinstance(result, dict) or result.get('values_scrubbed'):
        state.update(last_outcome='failed', last_error=str(task.error or (result or {}).get('error') or 'the scan failed')[:300], last_task_id=task.pk)
        conn.scan_state = state
        conn.save(update_fields=['scan_state', 'updated_at'])
        return {'findings': 0, 'secrets': 0}
    target = task.target if isinstance(task.target, dict) else {}
    validating = bool(target.get('validate')) and secrets_validation.ran_reviewed_version(target, result)
    from cveFeed.secrets_scan import AWS_KEY_RULE, _aws_pairs
    findings = list(result.get('findings') or [])
    pairs = _aws_pairs(findings)  # an AWS key ID in the same file as its secret key is one secret, filed on the secret half, as on hosts
    paired_keys = {id(k) for k in pairs.values()}
    filed, seen, turned_fire = {}, set(), {}
    for f in findings:
        if id(f) in paired_keys:
            continue
        key = pairs.get(id(f))
        judged = key or f
        outcome = secrets_validation.allowed_outcome(judged['rule_id'], (judged.get('validation') or {}).get('outcome'), validating)
        row = secrets_inventory.record(conn.project_id, host='', url=f['url'], source='kingfisher', rule_id=f['rule_id'], value=f['secret'],
                                       line=f.get('line'), confidence=f.get('confidence') or '', outcome=outcome, meta=judged.get('validation_meta'),
                                       now=now, access=judged.get('access'), source_connection_id=conn.pk, locator=f.get('locator'))
        if row is None:
            continue
        if key is not None and AWS_KEY_RULE not in row.rule_ids:
            row.rule_ids = [*row.rule_ids, AWS_KEY_RULE]
            row.save(update_fields=['rule_ids'])
        filed[row.pk] = row
        seen.add((row.pk, secrets_inventory.clean_url(f['url']) or f['url']))
        if outcome != 'not_attempted':
            secrets_validation.audit_result(conn.project, row, judged['rule_id'], outcome)
        if getattr(row, 'turned_fire', False):
            turned_fire[row.pk] = row
    complete = result.get('mode', 'scan') == 'scan' and not target.get('history') and not result.get('cuts')
    retired = 0
    if complete:  # a whole read: what this source no longer holds is gone from it
        stale = [o.pk for o in SecretOccurrence.objects.filter(source_connection=conn, retired_at__isnull=True).only('id', 'finding_id', 'url')
                 if (o.finding_id, o.url) not in seen]
        if stale:
            retired = secrets_inventory.retire_occurrences(conn.project_id, stale, now=now)
    heads = dict(state.get('heads') or {})
    for repo in result.get('repositories') or []:
        if repo.get('head') and repo.get('status') not in ('partial', 'failed', 'unknown', 'skipped'):
            heads[repo['url']] = repo['head']
    if conn.kind == 'git_url' and len(heads) > 1:  # one repository: its own head, under the address the source was added with
        heads = {conn.config.get('url', ''): next(iter(heads.values()))}
    elif conn.kind == 'git_url' and heads and conn.config.get('url', '') not in heads:
        heads = {conn.config.get('url', ''): next(iter(heads.values()))}
    state.update(heads=dict(list(heads.items())[:MAX_REPOSITORIES]), last_outcome='done', last_error='', last_task_id=task.pk,
                 last_findings=len(findings), last_secrets=len(filed), repositories=len(result.get('repositories') or []))
    conn.scan_state = state
    conn.last_scan_at = now
    conn.save(update_fields=['scan_state', 'last_scan_at', 'updated_at'])
    if turned_fire:  # an active credential with broad access: the emergency email (masked value and a link to the finding, never the value)
        from cveFeed import emergency_email
        emergency_email.record_secrets(conn.project_id, [(row, [conn.label]) for row in turned_fire.values()])
    activity.log('run_check', f'Source scan of {conn.label}: {len(filed)} secrets in {len(findings)} findings'
                 + (f'; {retired} places no longer hold a secret' if retired else ''), project=conn.project, status='done', sentinel_task_id=task.pk)
    return {'findings': len(findings), 'secrets': len(filed)}
