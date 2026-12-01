"""Connected sources over the API and MCP (cveFeed.sources, docs/SOURCES.md).

* ``list_sources`` and ``get_source``: anyone who can read the project. Never a credential: its mask, the identity and scopes the provider
  reported, the expiry and the state.
* ``add_source``: a write role. The credential (``token``, ``sas_url`` or ``key``) is write-only: it is checked with the provider first
  (cveFeed.source_checks), refused when it reports any write scope, stored encrypted, and never returned by any read. GitHub connects
  through the customer's own GitHub App (``github_app_start``); S3 through a role the customer creates from ``aws_template``.
* ``disconnect_source`` deletes the credential and keeps the record; ``remove_source`` deletes both. Secrets found in the source stay, with
  their place.
* ``scan_source``: a write role asks for a scan of the source now (``cveFeed.source_scan``); ``upload_archive`` takes the file of an
  uploaded archive source.
Every change is written to the audit log; no audit row holds a credential.
"""
from django.http import HttpResponseRedirect
from django.utils import timezone

from agentapi.services import ApiError, _iso, _user_brief, get_one_project
from cveFeed import sources
from cveFeed.sources import SourceError

CREDENTIAL_FIELDS = {'token': 'token', 'azure_sas': 'sas_url', 'gcp_key': 'key'}
MAX_PER_PROJECT = 200


def _audit(ctx, action, project, conn, **extra):
    from cveFeed.admin_api import audit
    audit(ctx.user, action, f'{project.slug}:{conn.kind}:{conn.pk}', org=project.org_id, label=conn.label, kind=conn.kind, **extra)


def _source(conn, counts=None):
    spec = sources.KINDS.get(conn.kind, {})
    identity = dict(conn.identity or {})
    reported = identity.pop('scopes_reported', True)
    out = {'id': conn.pk, 'kind': conn.kind, 'kind_label': spec.get('label', conn.kind), 'place': spec.get('place', ''), 'label': conn.label,
           'auth': conn.auth, 'config': conn.config or {}, 'masked': conn.masked, 'identity': identity, 'scopes': list(conn.scopes or []),
           'scopes_reported': bool(reported), 'expires_at': _iso(conn.expires_at), 'status': conn.status, 'status_reason': conn.status_reason,
           'has_credential': conn.token_deleted_at is None and conn.status in ('connected', 'pending'),
           'checked_at': _iso(conn.checked_at), 'credential_deleted_at': _iso(conn.token_deleted_at), 'created_by': _user_brief(conn.created_by),
           'created_at': _iso(conn.created_at), 'scan_requested_at': _iso(conn.scan_requested_at), 'last_scan_at': _iso(conn.last_scan_at),
           'secrets': (counts or {}).get(conn.pk, 0), 'scan': _scan_state(conn)}
    if conn.auth == 'aws_role':
        out.update({'role_arn': conn.role_arn, 'external_id': conn.external_id})
    if conn.auth == 'github_app' and conn.github_app_id:
        out['github_app'] = {'slug': conn.github_app.slug, 'owner': conn.github_app.owner_login, 'url': conn.github_app.html_url}
    return out


def _scan_state(conn):
    """What the source scan says about the source: the open task, the last outcome and its reason, why it waits, the uploaded archive."""
    state = conn.scan_state or {}
    upload = state.get('upload') or {}
    return {'task_id': state.get('task_id'), 'last_outcome': state.get('last_outcome', ''), 'last_error': state.get('last_error', ''),
            'waiting': state.get('waiting', ''), 'last_findings': state.get('last_findings'), 'last_secrets': state.get('last_secrets'),
            'repositories': state.get('repositories'),
            'upload': {k: upload.get(k) for k in ('sha256', 'name', 'size', 'at')} if upload else None}


def _secret_counts(project, ids):
    from django.db.models import Count
    from cveFeed import secrets_catalog as catalog
    from cveFeed.models import SecretOccurrence
    rows = (SecretOccurrence.objects.filter(project=project, source_connection_id__in=ids, retired_at__isnull=True)
            .exclude(finding__status__in=catalog.QUIET_STATUSES).values('source_connection_id').annotate(n=Count('finding_id', distinct=True)))
    return {r['source_connection_id']: r['n'] for r in rows}


def _row(ctx, slug, source_id, write=False):
    from cveFeed.models import SourceConnection
    project, _ = get_one_project(ctx, slug, write=write)
    try:
        source_id = int(source_id)
    except (TypeError, ValueError):
        raise ApiError(400, 'id must be an integer')
    conn = SourceConnection.objects.filter(project=project, pk=source_id).select_related('github_app', 'created_by').first()
    if conn is None:
        raise ApiError(404, 'source not found')
    return project, conn


def kinds():
    """What each kind needs: its fields, how it connects, and what the Secrets page calls a place of it."""
    return {'kinds': [{'kind': k, 'label': v['label'], 'auth': v['auth'], 'place': v['place'],
                       'credential': CREDENTIAL_FIELDS.get(v['auth']),
                       'fields': [{'name': n, 'required': r, 'label': what} for n, (r, what) in v['fields'].items()]}
                      for k, v in sources.KINDS.items()]}


def list_sources(ctx, slug, params=None):
    from cveFeed.models import SourceConnection
    project, _ = get_one_project(ctx, slug)
    sources.expire_due()
    qs = SourceConnection.objects.filter(project=project).select_related('github_app', 'created_by').order_by('kind', 'label', 'id')
    kind = (params or {}).get('kind')
    if kind:
        qs = qs.filter(kind=kind)
    rows = list(qs[:MAX_PER_PROJECT])
    counts = _secret_counts(project, [r.pk for r in rows])
    return {'count': len(rows), 'results': [_source(r, counts) for r in rows], **kinds()}


def get_source(ctx, slug, source_id):
    project, conn = _row(ctx, slug, source_id)
    sources.credential(conn)  # deletes an expired credential before it is shown as held
    return _source(conn, _secret_counts(project, [conn.pk]))


def add_source(ctx, slug, body):
    """Add a source: ``{kind, label?, <the kind's fields>, token | sas_url | key | role_arn}``. The credential is checked with the provider
    before anything is stored."""
    from cveFeed import source_checks
    from cveFeed.models import SourceConnection
    project, _ = get_one_project(ctx, slug, write=True)
    body = body if isinstance(body, dict) else {}
    try:
        kind = str(body.get('kind') or '')
        spec = sources.kind_spec(kind)
        if spec['auth'] == 'github_app':
            raise SourceError('GitHub connects through your own GitHub App: use Add source on the Targets page, or github_app_start')
        if SourceConnection.objects.filter(project=project).count() >= MAX_PER_PROJECT:
            raise SourceError(f'a project holds at most {MAX_PER_PROJECT} sources')
        config = sources.clean_config(kind, body)
        label = str(body.get('label') or '').strip()[:120] or sources.default_label(kind, config)
        conn = SourceConnection(project=project, kind=kind, auth=spec['auth'], label=label, config=config, created_by=ctx.user)
        if spec['auth'] in ('none', 'upload'):  # a public repository, read anonymously, or an archive uploaded next: no credential to check
            conn.status = 'connected'
            conn.status_reason = '' if spec['auth'] == 'none' else 'upload the archive to scan it'
            conn.identity = {'provider': kind}
        elif spec['auth'] == 'aws_role':
            conn.external_id = sources.new_external_id()
            conn.role_arn = sources.clean_role_arn(body['role_arn']) if body.get('role_arn') else ''
            conn.status = 'pending'
            conn.status_reason = ('waiting for the role: create it from the template and paste its RoleArn' if not conn.role_arn else
                                  'the role is assumed for the first scan, which checks it holds read access only')
            conn.identity = {'provider': 's3', 'account': conn.role_arn.split(':')[4] if conn.role_arn else '', 'bucket': config['bucket']}
        else:
            field = CREDENTIAL_FIELDS[spec['auth']]
            credential = body.get(field)
            if not credential or (isinstance(credential, str) and not credential.strip()):
                raise SourceError(f'{field} is required for {spec["label"]}')
            if isinstance(credential, str):
                credential = credential.strip()
                if len(credential) > 20000:
                    raise SourceError(f'{field} is too long')
            found = source_checks.check(kind, config, credential)
            conn.config = {**config, **found['config']}
            conn.identity = sources.safe_json({**found['identity'], 'scopes_reported': found['scopes_reported']})
            conn.scopes = found['scopes'][:200]
            conn.expires_at = found['expires_at']
            if conn.expires_at and conn.expires_at <= timezone.now():
                raise SourceError('this credential has already expired')
            conn.checked_at = timezone.now()
            if kind == 'gcs':
                credential = source_checks.clean_gcp_key(credential)
                conn.secret, conn.masked = {'key': credential}, sources.mask(credential.get('private_key_id', ''))
            elif kind == 'azure_blob':
                conn.secret, conn.masked = {'sas': credential}, f'SAS sp={found["scopes"][0].split("=", 1)[-1] if found["scopes"] else ""}'
            else:
                conn.secret, conn.masked = {'token': credential}, sources.mask(credential)
            conn.status = 'connected'
    except source_checks.Refused as exc:
        _refusal(ctx, project, body, str(exc))
        raise ApiError(400, str(exc), refused='write_scope')
    except SourceError as exc:
        raise ApiError(400, str(exc))
    conn.save()
    _audit(ctx, 'sources.add', project, conn, identity=conn.identity, scopes=conn.scopes[:50], expires_at=_iso(conn.expires_at))
    out = _source(conn)
    if conn.auth == 'aws_role':
        out['template'] = sources.aws_template(conn.external_id, str(body.get('trusted_principal') or ''), config['bucket'], config.get('prefix', ''))
    return out, 201


def _refusal(ctx, project, body, reason):
    from cveFeed.admin_api import audit
    audit(ctx.user, 'sources.refused', f'{project.slug}:{str(body.get("kind") or "")[:20]}', org=project.org_id, reason=reason[:300])


def aws_template(ctx, slug, source_id, params=None):
    """The CloudFormation template for an S3 source's role (``trusted_principal=`` fills the identity it trusts)."""
    _project, conn = _row(ctx, slug, source_id)
    if conn.auth != 'aws_role':
        raise ApiError(400, 'only an S3 source has a role template')
    principal = str((params or {}).get('trusted_principal') or '')[:300]
    return {'external_id': conn.external_id, 'template': sources.aws_template(conn.external_id, principal, conn.config.get('bucket', ''),
                                                                              conn.config.get('prefix', ''))}


def set_role(ctx, slug, source_id, body):
    """Give an S3 source the RoleArn of the role made from its template."""
    project, conn = _row(ctx, slug, source_id, write=True)
    if conn.auth != 'aws_role':
        raise ApiError(400, 'only an S3 source takes a role')
    try:
        conn.role_arn = sources.clean_role_arn((body or {}).get('role_arn'))
    except SourceError as exc:
        raise ApiError(400, str(exc))
    conn.status, conn.status_reason = 'pending', 'the role is assumed for the first scan, which checks it holds read access only'
    conn.identity = {**(conn.identity or {}), 'account': conn.role_arn.split(':')[4]}
    conn.token_deleted_at = None
    conn.save(update_fields=['role_arn', 'status', 'status_reason', 'identity', 'token_deleted_at', 'updated_at'])
    _audit(ctx, 'sources.role', project, conn, role_arn=conn.role_arn)
    return _source(conn)


def disconnect_source(ctx, slug, source_id):
    """Delete the source's credential now; the source and what was found in it stay."""
    project, conn = _row(ctx, slug, source_id, write=True)
    sources.forget(conn, 'disconnected', 'disconnected by a person: the credential was deleted')
    if conn.auth == 'aws_role':
        conn.role_arn = ''
        conn.save(update_fields=['role_arn'])
    _audit(ctx, 'sources.disconnect', project, conn)
    return _source(conn)


def remove_source(ctx, slug, source_id):
    """Delete the source with its credential. The secrets found in it stay in the inventory with the place they were found."""
    from cveFeed import source_scan
    project, conn = _row(ctx, slug, source_id, write=True)
    app = conn.github_app
    sources.forget(conn, 'disconnected', 'removed')
    source_scan.forget_upload(conn)
    _audit(ctx, 'sources.remove', project, conn)
    conn.delete()
    if app is not None:
        sources.forget_unused_app(app)
    return {'removed': True, 'id': int(source_id)}


def scan_source(ctx, slug, source_id):
    """Ask for a scan of the source now: it is handed to a Sentinel that takes source scans at once when one is there, else as soon as one is
    (``cveFeed.source_scan.sweep``). Answers what happened: ``task_id`` when a Sentinel was handed it, ``waiting`` (why not yet) otherwise."""
    from cveFeed import source_scan
    project, conn = _row(ctx, slug, source_id, write=True)
    if sources.credential(conn) is None and conn.auth not in ('github_app', 'aws_role'):
        raise ApiError(409, 'this source has no credential any more: connect it again first')
    if conn.auth == 'github_app' and (not conn.installation_id or conn.status != 'connected'):
        raise ApiError(409, 'this GitHub source is not installed any more: connect it again first')
    if conn.auth == 'aws_role' and not conn.role_arn:
        raise ApiError(409, 'this S3 source has no role yet: create it from the template and give its RoleArn')
    if conn.auth == 'upload' and not (conn.scan_state or {}).get('upload'):
        raise ApiError(409, 'upload the archive first')
    conn.scan_requested_at = timezone.now()
    conn.save(update_fields=['scan_requested_at', 'updated_at'])
    task, why = source_scan.queue(conn, user=ctx.user if getattr(ctx.user, 'pk', None) else None)
    conn.refresh_from_db()
    _audit(ctx, 'sources.scan', project, conn, task_id=getattr(task, 'pk', None))
    return {'queued': True, 'task_id': getattr(task, 'pk', None), 'waiting': '' if task is not None else why, 'source': _source(conn)}, 202


def upload_archive(request, ctx, slug, source_id):
    """Upload the archive of an ``archive`` source: the request body is the file itself (``Content-Type: application/octet-stream``, at most
    ``source_scan.UPLOAD_MAX``), streamed to disk and never held in memory. ``X-File-Name`` names it. Replaces an earlier upload."""
    from cveFeed import source_scan
    project, conn = _row(ctx, slug, source_id, write=True)
    if conn.auth != 'upload':
        raise ApiError(400, 'only an uploaded archive source takes a file')
    if request.content_type != 'application/octet-stream':
        raise ApiError(400, 'send the file as the body with Content-Type: application/octet-stream')
    try:
        declared = int(request.META.get('CONTENT_LENGTH') or 0)
    except ValueError:
        declared = 0
    try:
        upload = source_scan.save_upload(conn, request, declared, request.META.get('HTTP_X_FILE_NAME') or 'archive')
    except ValueError as exc:
        raise ApiError(413 if 'larger' in str(exc) else 400, str(exc))
    conn.status_reason = ''
    conn.save(update_fields=['status_reason', 'updated_at'])
    _audit(ctx, 'sources.upload', project, conn, sha256=upload['sha256'], size=upload['size'])
    return {'upload': upload, 'source': _source(conn)}, 201


# GitHub App manifest flow ---------------------------------------------------------------------------------------------------------------

def _base_url(request):
    from cvengine import public_url
    return public_url.base_url() or f'{request.scheme}://{request.get_host()}'


def github_app_start(request, ctx, slug, body):
    """``{action, manifest, state}``: post ``manifest`` in a form to ``action``; GitHub then creates the app under the organization."""
    from cveFeed import github_app
    project, _ = get_one_project(ctx, slug, write=True)
    body = body if isinstance(body, dict) else {}
    try:
        return github_app.start(project, ctx.user, body.get('organization'), body.get('account_type'), _base_url(request))
    except SourceError as exc:
        raise ApiError(400, str(exc))


def _back(slug, **params):
    from urllib.parse import urlencode
    return HttpResponseRedirect(f'/cve/{slug}/targets/?' + urlencode({'tab': 'sources', **params}))


def github_app_created(request, ctx, slug):
    """GitHub sends the browser here after the app is created: store it and go on to install it."""
    from cveFeed import github_app
    project, _ = get_one_project(ctx, slug, write=True)
    try:
        app, install_url = github_app.created(project, ctx.user, request.GET.get('code'), request.GET.get('state'))
    except SourceError as exc:
        _refusal(ctx, project, {'kind': 'github'}, str(exc))
        return _back(project.slug, source_error=str(exc)[:300])
    from cveFeed.admin_api import audit
    audit(ctx.user, 'sources.github_app.create', f'{project.slug}:github-app:{app.app_id}', org=project.org_id, app=app.slug,
          owner=app.owner_login, permissions=app.permissions)
    return HttpResponseRedirect(install_url)


def github_app_installed(request, ctx, slug):
    """GitHub sends the browser here after the app is installed: record the installation as a source."""
    from cveFeed import github_app
    project, _ = get_one_project(ctx, slug, write=True)
    try:
        conn = github_app.installed(project, ctx.user, request.GET.get('installation_id'), request.GET.get('state'))
    except SourceError as exc:
        _refusal(ctx, project, {'kind': 'github'}, str(exc))
        return _back(project.slug, source_error=str(exc)[:300])
    _audit(ctx, 'sources.add', project, conn, identity=conn.identity, scopes=conn.scopes)
    return _back(project.slug, connected=conn.pk)
