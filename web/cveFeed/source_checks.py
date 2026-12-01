"""The one check a credential passes before a connected source stores it (cveFeed.sources, docs/SOURCES.md).

Each provider is asked, with the credential itself, who it belongs to and what it may do. The answer is kept beside the source (``identity``,
``scopes``, the expiry) and shown to the person who connected it. A credential that reports any write, admin, delete or manage scope is
refused and nothing is stored: the secrets scan only reads. When a provider does not report scopes at all (Azure DevOps personal access
tokens, an older Gitea) the source is stored with ``scopes_reported`` false and the page says so.

Every request goes to an ``https`` address that resolves only to public addresses, follows no redirect, and waits at most ``TIMEOUT``
seconds. Only read requests are sent (GET, plus the token exchanges that mint a read-only access token); no credential is ever written to a
log line or an error message.
"""
import base64
import datetime
import ipaddress
import json
import re
import socket
import time
from urllib.parse import parse_qs, quote, urlsplit

import requests

from cveFeed.sources import SourceError, kind_spec

TIMEOUT = 15
WRITE_WORDS = {'write', 'admin', 'delete', 'manage', 'push', 'sudo', 'god'}
GCP_READ_SCOPE = 'https://www.googleapis.com/auth/devstorage.read_only'
GCS_WRITE_PERMISSIONS = ('storage.objects.create', 'storage.objects.delete', 'storage.objects.update', 'storage.buckets.update',
                         'storage.buckets.setIamPolicy', 'storage.buckets.delete')
SAS_READ_LETTERS = set('rl')


class Refused(SourceError):
    """The credential may write: it is refused and not stored."""


class CheckFailed(SourceError):
    """The provider could not be asked, or did not accept the credential."""


def _public(host):
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except OSError:
        raise CheckFailed(f'{host} does not resolve')
    addresses = {info[4][0] for info in infos}
    for address in addresses:
        if not ipaddress.ip_address(str(address).split('%')[0]).is_global:
            raise CheckFailed(f'{host} resolves to an internal address, which this server does not connect to')
    return addresses


def _send(method, url, **kwargs):
    """One request to a provider: https only, public addresses only, no redirect, a short timeout."""
    parts = urlsplit(url)
    if parts.scheme != 'https' or not parts.hostname:
        raise CheckFailed('only https addresses are checked')
    _public(parts.hostname)
    try:
        return requests.request(method, url, timeout=TIMEOUT, allow_redirects=False, **kwargs)
    except requests.RequestException as exc:
        raise CheckFailed(f'{parts.hostname} did not answer ({type(exc).__name__})')


def _json(response):
    try:
        return response.json()
    except ValueError:
        return {}


def _ok(response, provider):
    if response.status_code in (401, 403):
        raise CheckFailed(f'{provider} did not accept the credential (HTTP {response.status_code})')
    if response.status_code >= 400:
        raise CheckFailed(f'{provider} answered HTTP {response.status_code}')
    return _json(response)


def _words(scope):
    return set(re.split(r'[:._\-/ ]+', str(scope).lower()))


def writes(scopes, extra=()):
    """The scopes of ``scopes`` that allow a change: any word of write, admin, delete, manage, push, sudo, or a name in ``extra``."""
    return sorted({s for s in scopes if _words(s) & WRITE_WORDS or str(s) in extra})


def _refuse_writes(provider, scopes, extra=()):
    found = writes(scopes, extra)
    if found:
        raise Refused(f'this {provider} credential has write access ({", ".join(found)}); create one with read scopes only')


def _parse_time(value):
    if not value:
        return None
    try:
        if isinstance(value, (int, float)):
            return datetime.datetime.fromtimestamp(value, tz=datetime.timezone.utc)
        text = str(value).strip().replace('Z', '+00:00')
        if len(text) == 10:
            text += 'T00:00:00+00:00'
        parsed = datetime.datetime.fromisoformat(text)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=datetime.timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _result(identity, scopes, reported=True, expires_at=None, config=None):
    return {'identity': {k: v for k, v in identity.items() if v not in (None, '')}, 'scopes': sorted({str(s) for s in scopes}),
            'scopes_reported': reported, 'expires_at': expires_at, 'config': config or {}}


# code hosts ----------------------------------------------------------------------------------------------------------------------------

def check_gitlab(config, token):
    base = config.get('base_url') or 'https://gitlab.com'
    headers = {'PRIVATE-TOKEN': token}
    me = _ok(_send('GET', f'{base}/api/v4/personal_access_tokens/self', headers=headers), 'GitLab')
    scopes = me.get('scopes') or []
    if me.get('revoked') or me.get('active') is False:
        raise CheckFailed('GitLab says this token is revoked or inactive')
    # every GitLab scope that is not a read_ scope can change something (api, write_repository, sudo, admin_mode, create_runner, k8s_proxy, ...)
    bad = sorted(s for s in scopes if not str(s).startswith('read_'))
    if bad:
        raise Refused(f'this GitLab token has scopes beyond reading ({", ".join(bad)}); create one with read_api and read_repository only')
    identity = {'provider': 'gitlab', 'token_name': me.get('name'), 'user_id': me.get('user_id')}
    if 'read_api' in scopes or 'read_user' in scopes:
        user = _json(_send('GET', f'{base}/api/v4/user', headers=headers))
        identity.update({'login': user.get('username'), 'name': user.get('name')})
    if 'read_api' in scopes:
        group = _send('GET', f'{base}/api/v4/groups/{quote(config["group"], safe="")}', headers=headers)
        if group.status_code == 404:
            raise CheckFailed(f'the token cannot see the GitLab group {config["group"]}')
        identity['group'] = _json(group).get('full_path') or config['group']
    return _result(identity, scopes, expires_at=_parse_time(me.get('expires_at')))


def check_bitbucket(config, token):
    if config.get('username'):
        auth = {'auth': (config['username'], token)}
    else:
        auth = {'headers': {'Authorization': f'Bearer {token}'}}
    response = _send('GET', f'https://api.bitbucket.org/2.0/workspaces/{quote(config["workspace"], safe="")}', **auth)
    data = _ok(response, 'Bitbucket')
    header = response.headers.get('X-OAuth-Scopes') or response.headers.get('x-oauth-scopes')
    scopes = [s.strip() for s in (header or '').split(',') if s.strip()]
    _refuse_writes('Bitbucket', scopes, extra=('webhook', 'pipeline:variable'))
    identity = {'provider': 'bitbucket', 'workspace': data.get('slug') or config['workspace'], 'workspace_uuid': data.get('uuid'),
                'credential_type': response.headers.get('X-Credential-Type'), 'login': config.get('username')}
    return _result(identity, scopes, reported=header is not None)


def check_azure_repos(config, token):
    org = quote(config['organization'], safe='')
    data = _ok(_send('GET', f'https://dev.azure.com/{org}/_apis/connectionData', auth=('', token)), 'Azure DevOps')
    user = data.get('authenticatedUser') or {}
    if not user or user.get('descriptor', '').startswith('System:PublicAccess'):
        raise CheckFailed('Azure DevOps did not accept the token')
    identity = {'provider': 'azure_repos', 'organization': config['organization'], 'name': user.get('providerDisplayName'),
                'user_id': user.get('id')}
    # Azure DevOps does not tell a token what scopes it holds; the page says so
    return _result(identity, [], reported=False)


def check_gitea(config, token):
    base = config['base_url']
    headers = {'Authorization': f'token {token}'}
    user = _ok(_send('GET', f'{base}/api/v1/user', headers=headers), 'Gitea')
    response = _send('GET', f'{base}/api/v1/token', headers=headers)  # the token's own scopes (newer Gitea and Forgejo)
    reported = response.status_code == 200
    scopes = (_json(response).get('scopes') or []) if reported else []
    _refuse_writes('Gitea', scopes, extra=('all',))
    identity = {'provider': 'gitea', 'login': user.get('login'), 'user_id': user.get('id'), 'site': urlsplit(base).hostname}
    return _result(identity, scopes, reported=reported)


def check_huggingface(config, token):
    data = _ok(_send('GET', 'https://huggingface.co/api/whoami-v2', headers={'Authorization': f'Bearer {token}'}), 'Hugging Face')
    access = ((data.get('auth') or {}).get('accessToken') or {})
    role = str(access.get('role') or '')
    scopes = [f'role:{role}'] if role else []
    fine = access.get('fineGrained') or {}
    for grant in fine.get('scoped') or []:
        entity = (grant.get('entity') or {})
        scopes += [f'{entity.get("type", "")}:{entity.get("name", "")}:{p}' for p in grant.get('permissions') or []]
    scopes += [f'global:{p}' for p in fine.get('global') or []]
    _refuse_writes('Hugging Face', scopes)
    identity = {'provider': 'huggingface', 'login': data.get('name'), 'name': data.get('fullname'), 'token_name': access.get('displayName')}
    return _result(identity, scopes, reported=bool(role), expires_at=_parse_time((data.get('auth') or {}).get('expiresAt')))


def _bearer_challenge(header):
    """``{realm, service}`` of a registry's ``WWW-Authenticate: Bearer realm=...,service=...`` answer."""
    return dict(re.findall(r'(\w+)="([^"]*)"', header or ''))


def _jwt_claims(token):
    try:
        part = token.split('.')[1]
        return json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
    except (IndexError, ValueError):
        return {}


def check_docker(config, token):
    """A registry that uses token auth is asked for pull and push on the first image; a credential that is granted push is refused."""
    base = config.get('base_url') or 'https://registry-1.docker.io'
    head, _, last = config['images'][0].split('@')[0].rpartition('/')
    image = f'{head}/{last.split(":")[0]}' if head else last.split(':')[0]
    if urlsplit(base).hostname == 'registry-1.docker.io' and '/' not in image:  # Docker Hub's official images live under library/
        image = f'library/{image}'
    user = config.get('username') or ''
    probe = _send('GET', f'{base}/v2/')
    challenge = _bearer_challenge(probe.headers.get('WWW-Authenticate', ''))
    if probe.status_code == 401 and challenge.get('realm'):
        realm = challenge['realm']
        params = {'service': challenge.get('service', ''), 'scope': f'repository:{image}:pull,push'}
        data = _ok(_send('GET', realm, params=params, auth=(user, token)), 'the registry')
        issued = data.get('token') or data.get('access_token') or ''
        granted = []
        for entry in _jwt_claims(issued).get('access') or []:
            granted += [f'{entry.get("name")}:{a}' for a in entry.get('actions') or []]
        pushes = sorted(g for g in granted if g.rsplit(':', 1)[-1] in ('push', 'delete', '*'))
        if pushes:
            raise Refused(f'this registry credential may push or delete ({", ".join(pushes)}); create one with pull access only')
        reported = bool(_jwt_claims(issued))
        if reported and not any(g.endswith(':pull') for g in granted):
            raise CheckFailed(f'the registry did not grant pull on {image}')
        identity = {'provider': 'docker', 'registry': urlsplit(base).hostname, 'login': user, 'image': image}
        return _result(identity, granted, reported=reported)
    response = _send('GET', f'{base}/v2/', auth=(user, token))
    _ok(response, 'the registry')
    return _result({'provider': 'docker', 'registry': urlsplit(base).hostname, 'login': user}, [], reported=False)


# trackers ------------------------------------------------------------------------------------------------------------------------------

JIRA_WRITE_PERMISSIONS = ('CREATE_ISSUES', 'EDIT_ISSUES', 'DELETE_ISSUES', 'ADD_COMMENTS', 'ADMINISTER_PROJECTS', 'ADMINISTER')


def check_jira(config, token):
    base, auth = config['base_url'], (config['username'], token)
    me = _ok(_send('GET', f'{base}/rest/api/3/myself', auth=auth), 'Jira')
    perms = _ok(_send('GET', f'{base}/rest/api/3/mypermissions', params={'permissions': ','.join(JIRA_WRITE_PERMISSIONS + ('BROWSE_PROJECTS',))},
                      auth=auth), 'Jira').get('permissions') or {}
    held = sorted(k for k, v in perms.items() if isinstance(v, dict) and v.get('havePermission'))
    found = [p for p in held if p in JIRA_WRITE_PERMISSIONS]
    if found:
        raise Refused(f'this Jira account can change issues ({", ".join(found)}); use an account with Browse projects only')
    identity = {'provider': 'jira', 'login': me.get('emailAddress') or config['username'], 'name': me.get('displayName'),
                'account_id': me.get('accountId'), 'site': urlsplit(base).hostname}
    return _result(identity, held)


def check_confluence(config, token):
    base, auth = config['base_url'], (config['username'], token)
    me = _ok(_send('GET', f'{base}/wiki/rest/api/user/current', auth=auth), 'Confluence')
    spaces = _ok(_send('GET', f'{base}/wiki/api/v2/spaces', params={'limit': 10}, auth=auth), 'Confluence').get('results') or []
    scopes = set()
    for space in spaces[:10]:
        ops = _json(_send('GET', f'{base}/wiki/api/v2/spaces/{quote(str(space.get("id")), safe="")}/operations', auth=auth))
        for op in ops.get('operations') or []:
            scopes.add(f'{op.get("operation")}:{op.get("targetType")}')
    found = sorted(s for s in scopes if not s.startswith('read:'))
    if found:
        raise Refused(f'this Confluence account can change content ({", ".join(found[:8])}); use an account that can only view')
    identity = {'provider': 'confluence', 'login': me.get('email') or config['username'], 'name': me.get('displayName'),
                'account_id': me.get('accountId'), 'site': urlsplit(base).hostname}
    return _result(identity, scopes)


# storage -------------------------------------------------------------------------------------------------------------------------------

def parse_sas(url):
    """``(account, container, sas_query, permissions, expiry)`` from an Azure container SAS URL. Refuses a SAS that allows more than read and
    list, one with no expiry, and one that is not for a container."""
    raw = str(url or '').strip()
    parts = urlsplit(raw)
    host = (parts.hostname or '').lower()
    if parts.scheme != 'https' or not host.endswith('.blob.core.windows.net'):
        raise SourceError('sas_url must be the https SAS URL of a container (https://ACCOUNT.blob.core.windows.net/CONTAINER?sv=...)')
    container = parts.path.strip('/').split('/')[0]
    if not container:
        raise SourceError('the SAS URL names no container')
    query = parse_qs(parts.query)
    perms = (query.get('sp') or [''])[0]
    if not perms or not query.get('sig'):
        raise SourceError('the SAS URL has no permissions (sp) or signature (sig)')
    extra = sorted(set(perms) - SAS_READ_LETTERS)
    if extra:
        raise Refused(f'this SAS allows more than read and list (sp={perms}); create one with sp=rl only')
    expiry = _parse_time((query.get('se') or [''])[0])
    if expiry is None:
        raise SourceError('the SAS has no expiry (se); create one with an expiry')
    return host.split('.')[0], container, parts.query, perms, expiry


def check_azure_blob(config, sas_url):
    account, container, query, perms, expiry = parse_sas(sas_url)
    url = f'https://{account}.blob.core.windows.net/{container}?restype=container&comp=list&maxresults=1&{query}'
    response = _send('GET', url)
    if response.status_code >= 400:
        raise CheckFailed(f'Azure did not accept the SAS (HTTP {response.status_code})')
    identity = {'provider': 'azure_blob', 'account': account, 'container': container}
    return _result(identity, [f'sp={perms}'], expires_at=expiry, config={'account': account, 'container': container})


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def sign_rs256(claims, pem, headers=None):
    """A JWT signed with RS256 by ``pem`` (a Google service account key, a GitHub App key)."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    key = serialization.load_pem_private_key(pem.encode() if isinstance(pem, str) else pem, password=None)
    head = _b64(json.dumps({'alg': 'RS256', 'typ': 'JWT', **(headers or {})}, separators=(',', ':')).encode())
    body = _b64(json.dumps(claims, separators=(',', ':')).encode())
    signature = key.sign(f'{head}.{body}'.encode(), padding.PKCS1v15(), hashes.SHA256())
    return f'{head}.{body}.{_b64(signature)}'


def clean_gcp_key(value):
    """The service account key JSON, as a dict, with the fields the token exchange needs."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            raise SourceError('key must be the JSON key file of a service account')
    if not isinstance(value, dict) or value.get('type') != 'service_account' or not value.get('private_key') or not value.get('client_email'):
        raise SourceError('key must be the JSON key file of a service account (type service_account, with client_email and private_key)')
    keep = ('type', 'project_id', 'private_key_id', 'private_key', 'client_email', 'client_id', 'token_uri')
    return {k: value[k] for k in keep if value.get(k)}


def gcp_access_token(key):
    """A one-hour access token limited to reading Cloud Storage, minted from the service account key."""
    now = int(time.time())
    assertion = sign_rs256({'iss': key['client_email'], 'scope': GCP_READ_SCOPE, 'aud': 'https://oauth2.googleapis.com/token',
                            'iat': now, 'exp': now + 3600}, key['private_key'], {'kid': key.get('private_key_id', '')})
    data = _ok(_send('POST', 'https://oauth2.googleapis.com/token',
                     data={'grant_type': 'urn:ietf:params:oauth:grant-type:jwt-bearer', 'assertion': assertion}), 'Google')
    if not data.get('access_token'):
        raise CheckFailed('Google did not issue an access token for the service account')
    return data['access_token']


def check_gcs(config, key):
    key = clean_gcp_key(key)
    access = gcp_access_token(key)
    bucket = quote(config['bucket'], safe='')
    params = [('permissions', p) for p in ('storage.objects.list', 'storage.objects.get') + GCS_WRITE_PERMISSIONS]
    data = _ok(_send('GET', f'https://storage.googleapis.com/storage/v1/b/{bucket}/iam/testPermissions', params=params,
                     headers={'Authorization': f'Bearer {access}'}), 'Google Cloud Storage')
    held = data.get('permissions') or []
    found = [p for p in held if p in GCS_WRITE_PERMISSIONS]
    if found:
        raise Refused(f'this service account can change the bucket ({", ".join(found)}); grant it Storage Object Viewer only')
    if 'storage.objects.list' not in held:
        raise CheckFailed(f'the service account cannot list gs://{config["bucket"]}; grant it Storage Object Viewer on the bucket')
    identity = {'provider': 'gcs', 'service_account': key['client_email'], 'project_id': key.get('project_id'), 'bucket': config['bucket']}
    return _result(identity, held)


TOKEN_CHECKS = {'gitlab': check_gitlab, 'bitbucket': check_bitbucket, 'azure_repos': check_azure_repos, 'gitea': check_gitea,
                'huggingface': check_huggingface, 'docker': check_docker, 'jira': check_jira, 'confluence': check_confluence}


def check(kind, config, credential):
    """Ask the provider about ``credential`` for a source of ``kind``: ``{identity, scopes, scopes_reported, expires_at, config}``. Raises
    ``Refused`` for a credential that may write and ``CheckFailed`` when the provider could not be asked or did not accept it."""
    spec = kind_spec(kind)
    if spec['auth'] == 'token':
        return TOKEN_CHECKS[kind](config, credential)
    if kind == 'azure_blob':
        return check_azure_blob(config, credential)
    if kind == 'gcs':
        return check_gcs(config, credential)
    raise SourceError(f'{spec["label"]} does not connect with a pasted credential')
