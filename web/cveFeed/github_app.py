"""The GitHub connection of a project: a GitHub App the customer creates from this server in one step (GitHub's App manifest flow), owned
by their own organization or account, with read access to repository contents and metadata and nothing else (docs/SOURCES.md).

1. ``start`` gives the page a manifest and the GitHub address to post it to; the person confirms the app on GitHub.
2. GitHub sends the browser back to ``created`` with a one-time code; the code is exchanged for the app's id, private key and secrets, which
   are stored encrypted (``GitHubAppRegistration``). An app that GitHub reports with any permission beyond read is refused and not stored.
3. The browser goes on to install the app on the organization; GitHub sends it back to ``installed`` with the installation id, which is
   checked with the app's own key (the account it is installed on, and read-only permissions) and becomes a connected source.
4. ``installation_token`` mints a token for one task: an hour long, limited to contents and metadata read.

Each step is tied to the person and project that started it by a single-use ``state`` kept for an hour in the cache.
"""
import json
import secrets as _random
import time

from django.core.cache import cache
from django.utils import timezone

from cveFeed import source_checks
from cveFeed.sources import SourceError

API = 'https://api.github.com'
WEB = 'https://github.com'
PERMISSIONS = {'contents': 'read', 'metadata': 'read'}
STATE_SECONDS = 3600
STATE_KEY = 'cve:ghapp:state:{}'
HEADERS = {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'}


def _remember(kind, payload):
    state = _random.token_urlsafe(24)
    cache.set(STATE_KEY.format(state), {'kind': kind, **payload}, STATE_SECONDS)
    return state


def _recall(state, kind, user, project):
    """The state's payload, once: a state another person or project started, or of another step, is refused."""
    if not isinstance(state, str) or not state or len(state) > 100:
        raise SourceError('the GitHub step is missing its state; start again from Add source')
    key = STATE_KEY.format(state)
    payload = cache.get(key)
    cache.delete(key)
    if not payload or payload.get('kind') != kind or payload.get('user_id') != user.pk or payload.get('project_id') != project.pk:
        raise SourceError('this GitHub step was not started here or has expired; start again from Add source')
    return payload


def manifest(base_url, project_slug, owner):
    """The App manifest: read access to contents and metadata, no webhook, private to its owner, and the two addresses GitHub sends the
    browser back to."""
    api = f'{base_url}/api/v1/projects/{project_slug}/sources/github-app'
    return {
        'name': f'cvENGINE {owner}'[:34] + f' {_random.token_hex(2)}',
        'url': base_url,
        'description': 'Reads repositories for the cvENGINE secrets scan. Read access to contents and metadata only.',
        'hook_attributes': {'url': f'{base_url}/', 'active': False},
        'redirect_url': f'{api}/created',
        'setup_url': f'{api}/installed',
        'setup_on_update': True,
        'public': False,
        'default_permissions': dict(PERMISSIONS),
        'default_events': [],
        'request_oauth_on_install': False,
    }


def start(project, user, owner, owner_type, base_url):
    """``{action, manifest, state}``: the page posts ``manifest`` (a JSON string) to ``action`` in a form, which opens GitHub's own screen
    to create the app under ``owner`` (an organization, or ``owner_type`` user for a personal account)."""
    owner = str(owner or '').strip()
    if not owner or len(owner) > 100 or not all(c.isalnum() or c in '-_.' for c in owner):
        raise SourceError('organization must be the GitHub organization (or account) name')
    state = _remember('create', {'user_id': user.pk, 'project_id': project.pk, 'owner': owner})
    if owner_type == 'user':
        action = f'{WEB}/settings/apps/new?state={state}'
    else:
        action = f'{WEB}/organizations/{owner}/settings/apps/new?state={state}'
    return {'action': action, 'manifest': json.dumps(manifest(base_url, project.slug, owner)), 'state': state}


def _read_only(permissions, what):
    extra = sorted(f'{k}:{v}' for k, v in (permissions or {}).items() if v != 'read')
    if extra:
        raise source_checks.Refused(f'{what} has permissions beyond read ({", ".join(extra)}); give it read access to contents and metadata only')


def created(project, user, code, state):
    """Exchange GitHub's one-time ``code`` for the new app, store it, and return the address that installs it."""
    from cveFeed.models import GitHubAppRegistration
    _recall(state, 'create', user, project)
    if not isinstance(code, str) or not code or len(code) > 100:
        raise SourceError('GitHub did not send a code')
    data = source_checks._ok(source_checks._send('POST', f'{API}/app-manifests/{code}/conversions', headers=HEADERS), 'GitHub')
    if not data.get('id') or not data.get('pem'):
        raise source_checks.CheckFailed('GitHub did not return the new app')
    _read_only(data.get('permissions'), 'the GitHub App')
    owner = data.get('owner') or {}
    app = GitHubAppRegistration.objects.create(
        project=project, app_id=int(data['id']), slug=str(data.get('slug') or '')[:120], name=str(data.get('name') or '')[:120],
        owner_login=str(owner.get('login') or '')[:120], owner_type=str(owner.get('type') or '')[:20], html_url=str(data.get('html_url') or '')[:300],
        client_id=str(data.get('client_id') or '')[:80], permissions=data.get('permissions') or {}, private_key=data['pem'],
        client_secret=data.get('client_secret'), webhook_secret=data.get('webhook_secret'), created_by=user)
    install_state = _remember('install', {'user_id': user.pk, 'project_id': project.pk, 'app': app.pk})
    return app, f'{app.html_url or WEB + "/apps/" + app.slug}/installations/new?state={install_state}'


def app_jwt(app):
    now = int(time.time())
    return source_checks.sign_rs256({'iat': now - 60, 'exp': now + 540, 'iss': str(app.app_id)}, app.private_key)


def installed(project, user, installation_id, state):
    """Record the installation GitHub sent back as a connected source, after asking GitHub (with the app's own key) where it is installed
    and checking it holds read permissions only."""
    from cveFeed.models import GitHubAppRegistration, SourceConnection
    payload = _recall(state, 'install', user, project)
    app = GitHubAppRegistration.objects.filter(pk=payload.get('app'), project=project).first()
    if app is None or not app.private_key:
        raise SourceError('the GitHub App of this step is gone; start again from Add source')
    try:
        installation_id = int(installation_id)
    except (TypeError, ValueError):
        raise SourceError('GitHub did not send an installation id')
    headers = {**HEADERS, 'Authorization': f'Bearer {app_jwt(app)}'}
    data = source_checks._ok(source_checks._send('GET', f'{API}/app/installations/{installation_id}', headers=headers), 'GitHub')
    _read_only(data.get('permissions'), 'this installation')
    account = data.get('account') or {}
    login = str(account.get('login') or '')
    existing = SourceConnection.objects.filter(project=project, github_app=app, installation_id=installation_id).first()
    conn = existing or SourceConnection(project=project, kind='github', auth='github_app', github_app=app, installation_id=installation_id,
                                        created_by=user)
    conn.label = conn.label or f'GitHub {login}'[:120]
    conn.config = {**(conn.config or {}), 'organization': login}
    conn.config.setdefault('exclude_repos', [])
    conn.identity = {'provider': 'github', 'account': login, 'account_type': account.get('type'), 'account_id': account.get('id'),
                     'app': app.slug, 'installation_id': installation_id, 'repository_selection': data.get('repository_selection')}
    conn.scopes = sorted(f'{k}:{v}' for k, v in (data.get('permissions') or {}).items())
    conn.status, conn.status_reason, conn.checked_at, conn.token_deleted_at = 'connected', '', timezone.now(), None
    conn.masked = f'App {app.slug}'[:80]
    conn.save()
    return conn


def installation_token(conn):
    """A token for one task on ``conn``: about an hour long, limited to reading contents and metadata. ``{token, expires_at}``."""
    app = conn.github_app
    if conn.auth != 'github_app' or app is None or not app.private_key or not conn.installation_id or conn.status != 'connected':
        raise SourceError('this GitHub source is not connected')
    headers = {**HEADERS, 'Authorization': f'Bearer {app_jwt(app)}'}
    data = source_checks._ok(source_checks._send('POST', f'{API}/app/installations/{conn.installation_id}/access_tokens', headers=headers,
                                                 json={'permissions': dict(PERMISSIONS)}), 'GitHub')
    _read_only(data.get('permissions'), 'the installation token')
    if not data.get('token'):
        raise source_checks.CheckFailed('GitHub did not issue an installation token')
    return {'token': data['token'], 'expires_at': data.get('expires_at')}
