"""Connected sources: code hosts, issue trackers, model hubs, container registries and storage buckets a project connects so the secrets scan
can read them (docs/SOURCES.md).

Every connection belongs to the customer. GitHub uses a GitHub App the customer creates from this server (cveFeed.github_app); S3 uses a
role the customer creates from the CloudFormation template ``aws_template`` gives them, with an external ID; Google Cloud Storage uses a
service account key; Azure Blob uses a container SAS that allows read and list only, with an expiry; the other kinds use a pasted read-only
token. Before anything is stored the provider is asked what the credential is and what it may do (cveFeed.source_checks), and a credential
that reports any write scope is refused.

This module holds what does not talk to a provider: the kinds and their fields, the cleaning of what a person sends, the mask, where a
secret found in a source is (``clean_locator``, ``locator_url``, ``place_of``) and the deletion of a credential on disconnect, removal and
expiry.
"""
import json
import re
import secrets as _random
from urllib.parse import quote, urlsplit

from django.utils import timezone

MAX_TEXT = 200
MAX_LIST = 200
NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.\-/ ]{0,199}$')
IMAGE_RE = re.compile(r'^[a-z0-9][a-z0-9._\-/:@]{0,254}$')
BUCKET_RE = re.compile(r'^[a-z0-9][a-z0-9._\-]{1,221}[a-z0-9]$')

# kind: label, how it connects, what a place of it is called, and its fields (name: (required, what it is))
KINDS = {
    'github': {'label': 'GitHub', 'auth': 'github_app', 'place': 'repository',
               'fields': {'organization': (True, 'The organization or account the GitHub App is installed on'),
                          'exclude_repos': (False, 'Repositories to leave out')}},
    'gitlab': {'label': 'GitLab', 'auth': 'token', 'place': 'repository', 'default_base': 'https://gitlab.com',
               'fields': {'group': (True, 'The group to read, with its subgroups'), 'base_url': (False, 'A self-managed GitLab address'),
                          'exclude_repos': (False, 'Projects to leave out')}},
    'bitbucket': {'label': 'Bitbucket', 'auth': 'token', 'place': 'repository',
                  'fields': {'workspace': (True, 'The workspace to read'), 'username': (False, 'Your Atlassian account email, for an API token'),
                             'exclude_repos': (False, 'Repositories to leave out')}},
    'azure_repos': {'label': 'Azure Repos', 'auth': 'token', 'place': 'repository',
                    'fields': {'organization': (True, 'The Azure DevOps organization'), 'devops_project': (False, 'One project of it'),
                               'exclude_repos': (False, 'Repositories to leave out')}},
    'gitea': {'label': 'Gitea', 'auth': 'token', 'place': 'repository',
              'fields': {'base_url': (True, 'The Gitea address'), 'organization': (True, 'The organization or user to read'),
                         'exclude_repos': (False, 'Repositories to leave out')}},
    'huggingface': {'label': 'Hugging Face', 'auth': 'token', 'place': 'repository',
                    'fields': {'owner': (True, 'The user or organization whose models, datasets and spaces to read')}},
    'docker': {'label': 'Container registry', 'auth': 'token', 'place': 'image', 'default_base': 'https://registry-1.docker.io',
               'fields': {'images': (True, 'Image names (one per line)'), 'base_url': (False, 'The registry address'),
                          'username': (False, 'The registry user name')}},
    'jira': {'label': 'Jira', 'auth': 'token', 'place': 'issue',
             'fields': {'base_url': (True, 'The Jira site'), 'username': (True, 'The account email the token belongs to'),
                        'jql': (False, 'A JQL query that narrows what is read')}},
    'confluence': {'label': 'Confluence', 'auth': 'token', 'place': 'page',
                   'fields': {'base_url': (True, 'The Confluence site'), 'username': (True, 'The account email the token belongs to'),
                              'cql': (False, 'A CQL query that narrows what is read')}},
    's3': {'label': 'Amazon S3', 'auth': 'aws_role', 'place': 'bucket',
           'fields': {'bucket': (True, 'The bucket'), 'prefix': (False, 'Only keys under this prefix'), 'region': (False, 'The bucket region')}},
    'gcs': {'label': 'Google Cloud Storage', 'auth': 'gcp_key', 'place': 'bucket',
            'fields': {'bucket': (True, 'The bucket'), 'prefix': (False, 'Only objects under this prefix')}},
    'azure_blob': {'label': 'Azure Blob Storage', 'auth': 'azure_sas', 'place': 'bucket',
                   'fields': {'prefix': (False, 'Only blobs under this prefix')}},
    'git_url': {'label': 'Git repository', 'auth': 'none', 'place': 'repository',
                'fields': {'url': (True, 'The https address of one public repository; its whole history is read')}},
    'archive': {'label': 'Uploaded archive', 'auth': 'upload', 'place': 'file',
                'fields': {}},
}
PLACE_WORDS = {'host': 'Host', 'repository': 'Repository', 'image': 'Image', 'bucket': 'Bucket', 'issue': 'Issues', 'page': 'Pages', 'file': 'File'}
LIST_FIELDS = ('exclude_repos', 'images')
LOCATOR_KEYS = {'type': str, 'repo': str, 'commit': str, 'path': str, 'line': int, 'image': str, 'digest': str, 'layer': str, 'archive': str,
                'bucket': str, 'key': str, 'issue': str, 'field': str, 'page': str, 'url': str}
LOCATOR_ALIASES = {'repository': 'repo'}  # a Sentinel's locator (contract 14) names the repository ``repository``; it is kept as ``repo``
LOCATOR_TYPES = ('git', 'image', 'object', 'issue', 'page', 'file')


class SourceError(ValueError):
    """What a person sent cannot make a source; the message says why, in words they can act on."""


def kind_spec(kind):
    spec = KINDS.get(str(kind or ''))
    if spec is None:
        raise SourceError(f'kind must be one of {", ".join(KINDS)}')
    return spec


def clean_base_url(value):
    """An ``https`` address with a host and no user name, query or fragment; the path is kept (a Jira site under a path) without its last
    slash."""
    raw = str(value or '').strip().rstrip('/')
    try:
        parts = urlsplit(raw)
        parts.port
    except ValueError:
        raise SourceError('base_url is not a valid address')
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise SourceError('base_url must be an https address with no user name, query or fragment')
    if len(raw) > MAX_TEXT:
        raise SourceError(f'base_url is longer than {MAX_TEXT} characters')
    return raw


def clean_repo_url(value):
    """The ``https`` address of one Git repository: a host, a path naming the repository, no user name, password, query or fragment (a token
    in the address would be stored as a field; a repository that needs one is connected through its code host instead)."""
    raw = str(value or '').strip()
    try:
        parts = urlsplit(raw)
        parts.port
    except ValueError:
        raise SourceError('url is not a valid address')
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise SourceError('url must be an https address with no user name, password, query or fragment')
    if not parts.path.strip('/') or len(raw) > 500:
        raise SourceError('url must name one repository (https://host/owner/name), at most 500 characters')
    return raw


def _text(name, value):
    value = str(value or '').strip()
    if len(value) > MAX_TEXT:
        raise SourceError(f'{name} is longer than {MAX_TEXT} characters')
    return value


def _list(name, value, pattern):
    if isinstance(value, str):
        value = [v for v in re.split(r'[\s,]+', value) if v]
    if not isinstance(value, list):
        raise SourceError(f'{name} must be a list')
    out = []
    for item in value:
        item = str(item or '').strip()
        if not item:
            continue
        if not pattern.match(item):
            raise SourceError(f'{name}: "{item[:60]}" is not a valid name')
        if item not in out:
            out.append(item)
    if len(out) > MAX_LIST:
        raise SourceError(f'{name} holds at most {MAX_LIST} names')
    return out


def clean_config(kind, body):
    """The kind's own fields from ``body``, checked: required ones present, names and addresses well formed. Never a secret."""
    spec = kind_spec(kind)
    body = body if isinstance(body, dict) else {}
    out = {}
    for name, (required, _what) in spec['fields'].items():
        value = body.get(name)
        if name in LIST_FIELDS:
            cleaned = _list(name, value or [], IMAGE_RE if name == 'images' else NAME_RE)
        elif name == 'base_url':
            cleaned = clean_base_url(value) if str(value or '').strip() else ''
        elif name == 'url':
            cleaned = clean_repo_url(value) if str(value or '').strip() else ''
        elif name == 'bucket':
            cleaned = _text(name, value).lower()
            if cleaned and not BUCKET_RE.match(cleaned):
                raise SourceError('bucket is not a valid bucket name')
        elif name in ('jql', 'cql', 'prefix', 'username', 'region', 'devops_project'):
            cleaned = _text(name, value)
        else:
            cleaned = _text(name, value)
            if cleaned and not NAME_RE.match(cleaned):
                raise SourceError(f'{name} is not a valid name')
        if required and not cleaned:
            raise SourceError(f'{name} is required for {spec["label"]}: {_what.lower()}')
        if cleaned or cleaned == []:
            out[name] = cleaned
    if not out.get('base_url') and spec.get('default_base'):
        out['base_url'] = spec['default_base']
    return out


def default_label(kind, config):
    spec = kind_spec(kind)
    repo = urlsplit(config.get('url', '')).path.strip('/').removesuffix('.git') if config.get('url') else ''
    name = (config.get('organization') or config.get('group') or config.get('workspace') or config.get('owner') or config.get('bucket')
            or config.get('container') or (config.get('images') or [''])[0] or repo or urlsplit(config.get('base_url', '')).hostname or '')
    return f'{spec["label"]} {name}'.strip()[:120]


def mask(value):
    """The first four and the last four characters of a credential, or only the last four for a short one: enough to tell two apart."""
    value = str(value or '')
    if len(value) <= 8:
        return '****'
    if len(value) < 20:
        return f'****{value[-4:]}'
    return f'{value[:4]}…{value[-4:]}'


def new_external_id():
    """The external ID an AWS role's trust policy requires, made once per connection (AWS's guard against a confused deputy)."""
    return 'cvengine-' + _random.token_hex(16)


def aws_template(external_id, trusted_principal, bucket, prefix=''):
    """The CloudFormation template that creates the read-only role in the customer's own AWS account: it trusts ``trusted_principal`` (the
    identity the scanner runs as) only with ``external_id``, may list the bucket and read its objects (under ``prefix`` when given), and may
    ask IAM what it itself may do, so the connection can prove it holds no write access."""
    keys = f'arn:aws:s3:::{bucket}/{prefix.lstrip("/")}*' if prefix else f'arn:aws:s3:::{bucket}/*'
    return {
        'AWSTemplateFormatVersion': '2010-09-09',
        'Description': f'Read-only access to s3://{bucket} for the cvENGINE secrets scan',
        'Parameters': {'TrustedPrincipalArn': {'Type': 'String', 'Default': trusted_principal or '',
                                               'Description': 'The AWS identity the cvENGINE scanner runs as'}},
        'Resources': {'CvengineReadRole': {'Type': 'AWS::IAM::Role', 'Properties': {
            'Description': 'Lets cvENGINE list and read one bucket, nothing else',
            'MaxSessionDuration': 3600,
            'AssumeRolePolicyDocument': {'Version': '2012-10-17', 'Statement': [{
                'Effect': 'Allow', 'Principal': {'AWS': {'Ref': 'TrustedPrincipalArn'}}, 'Action': 'sts:AssumeRole',
                'Condition': {'StringEquals': {'sts:ExternalId': external_id}}}]},
            'Policies': [{'PolicyName': 'cvengine-read', 'PolicyDocument': {'Version': '2012-10-17', 'Statement': [
                {'Effect': 'Allow', 'Action': ['s3:ListBucket', 's3:GetBucketLocation'], 'Resource': f'arn:aws:s3:::{bucket}'},
                {'Effect': 'Allow', 'Action': ['s3:GetObject'], 'Resource': keys},
                {'Effect': 'Allow', 'Action': ['iam:SimulatePrincipalPolicy'], 'Resource': '*'}]}}]}}},
        'Outputs': {'RoleArn': {'Value': {'Fn::GetAtt': ['CvengineReadRole', 'Arn']}, 'Description': 'Paste this into cvENGINE'}},
    }


ROLE_ARN_RE = re.compile(r'^arn:aws[a-z\-]*:iam::\d{12}:role/[\w+=,.@\-/]{1,512}$')


def clean_role_arn(value):
    value = str(value or '').strip()
    if not ROLE_ARN_RE.match(value):
        raise SourceError('role_arn must be the ARN of an IAM role (arn:aws:iam::123456789012:role/name), the RoleArn output of the template')
    return value


# where a secret found in a source is ------------------------------------------------------------------------------------------------

def clean_locator(value):
    """The allow-listed keys of a locator, each a short string (``line`` a positive number). Anything else is dropped."""
    if not isinstance(value, dict):
        return {}
    value = {LOCATOR_ALIASES.get(k, k): v for k, v in value.items()}
    out = {}
    for key, kind in LOCATOR_KEYS.items():
        item = value.get(key)
        if item is None or item == '':
            continue
        if kind is int:
            try:
                item = int(item)
            except (TypeError, ValueError):
                continue
            if item > 0:
                out[key] = item
        elif key == 'type':
            if item in LOCATOR_TYPES:
                out[key] = item
        elif key == 'url':
            text = str(item)[:2000]
            if urlsplit(text).scheme in ('https', 'http', 's3', 'gs', 'docker'):
                out[key] = text
        else:
            out[key] = str(item)[:500]
    return out


def locator_url(kind, config, locator):
    """The address of the place a locator names, for a person to open (never a credential in it): the file at the commit and line on a code
    host, the issue or page, the object's own URI in a bucket, the image digest and layer."""
    loc = clean_locator(locator)
    base = (config or {}).get('base_url', '').rstrip('/')
    repo, commit, path, line = loc.get('repo', ''), loc.get('commit', ''), quote(loc.get('path', ''), safe='/'), loc.get('line')
    if kind == 'github':
        tail = f'#L{line}' if line else ''
        return f'https://github.com/{repo}/blob/{commit or "HEAD"}/{path}{tail}'
    if kind == 'gitlab':
        return f'{base or "https://gitlab.com"}/{repo}/-/blob/{commit or "HEAD"}/{path}' + (f'#L{line}' if line else '')
    if kind == 'bitbucket':
        return f'https://bitbucket.org/{repo}/src/{commit or "HEAD"}/{path}' + (f'#lines-{line}' if line else '')
    if kind == 'gitea':
        return f'{base}/{repo}/src/commit/{commit}/{path}' + (f'#L{line}' if line else '')
    if kind == 'azure_repos':
        org, _, name = repo.partition('/')
        return f'https://dev.azure.com/{org}/_git/{name}?path=/{path}&version=GC{commit}' + (f'&line={line}' if line else '')
    if kind == 'huggingface':
        return f'https://huggingface.co/{repo}/blob/{commit or "main"}/{path}'
    if kind == 'docker':
        return f'docker://{loc.get("image", "")}@{loc.get("digest", "")}' + (f'#layer={loc["layer"]}' if loc.get('layer') else '') + (f'/{path}' if path else '')
    if kind == 'jira':
        return f'{base}/browse/{loc.get("issue", "")}'
    if kind == 'confluence':
        return f'{base}/wiki/pages/viewpage.action?pageId={loc.get("page", "")}'
    if kind == 's3':
        return f's3://{loc.get("bucket", "")}/{loc.get("key", "")}'
    if kind == 'gcs':
        return f'gs://{loc.get("bucket", "")}/{loc.get("key", "")}'
    if kind == 'azure_blob':
        return f'https://{(config or {}).get("account", "")}.blob.core.windows.net/{loc.get("bucket", "")}/{loc.get("key", "")}'
    if kind == 'git_url':
        if loc.get('url'):
            return loc['url']
        url = (config or {}).get('url', '').removesuffix('.git').rstrip('/')
        if urlsplit(url).hostname in ('github.com', 'gitlab.com', 'huggingface.co') and commit and path:
            sep = '/-/blob/' if 'gitlab' in url else '/blob/'
            return f'{url}{sep}{commit}/{path}' + (f'#L{line}' if line else '')
        return url
    if kind == 'archive':
        return ''
    return loc.get('url', '')


def place_of(kind, label, locator, host=''):
    """``(type, name)``: what the Secrets page groups a secret under. A host's secret is under its host; a source's under its repository,
    image, bucket, or (issues and pages) under the source itself."""
    if not kind:
        return 'host', host or '(no host)'
    loc = locator or {}
    place = KINDS.get(kind, {}).get('place', 'repository')
    if place == 'repository':
        return place, loc.get('repo') or label
    if place == 'image':
        return place, loc.get('image') or label
    if place == 'bucket':
        return place, loc.get('bucket') or label
    if place == 'file':
        return place, loc.get('archive') or label
    return place, label


# deleting a credential ----------------------------------------------------------------------------------------------------------------

def forget(conn, status, reason, now=None):
    """Delete the stored credential of ``conn`` (the token, SAS or key; a GitHub App connection loses its installation and, once no other
    connection uses the app, the app's own keys), keep the record of what it was and whose, and set ``status``."""
    now = now or timezone.now()
    conn.secret = {}
    conn.token_deleted_at = conn.token_deleted_at or now
    conn.status = status
    conn.status_reason = reason[:300]
    app = conn.github_app
    if conn.auth == 'github_app':
        conn.installation_id = None
    conn.save(update_fields=['secret', 'token_deleted_at', 'status', 'status_reason', 'installation_id', 'updated_at'])
    if app is not None:
        forget_unused_app(app)


def forget_unused_app(app):
    """A GitHub App no connection can use any more loses its private key and secrets: nothing could mint a token with them."""
    from cveFeed.models import SourceConnection
    if not SourceConnection.objects.filter(github_app=app, installation_id__isnull=False).exists():
        app.private_key = None
        app.client_secret = None
        app.webhook_secret = None
        app.save(update_fields=['private_key', 'client_secret', 'webhook_secret'])


def expire_due(now=None):
    """Delete every stored credential whose expiry has passed. Run by the beat task ``expire_source_tokens`` and before any read of a
    credential, so an expired one is never handed out. Returns how many were deleted."""
    from cveFeed.models import SourceConnection
    now = now or timezone.now()
    count = 0
    for conn in SourceConnection.objects.filter(expires_at__lte=now, token_deleted_at__isnull=True).select_related('github_app')[:1000]:
        forget(conn, 'expired', 'the credential expired, so it was deleted', now=now)
        count += 1
    return count


def credential(conn, now=None):
    """The decrypted credential of ``conn`` for a task, or ``None`` when it is gone or has expired (an expired one is deleted here)."""
    now = now or timezone.now()
    if conn.expires_at and conn.expires_at <= now and conn.token_deleted_at is None:
        forget(conn, 'expired', 'the credential expired, so it was deleted', now=now)
        return None
    if conn.token_deleted_at is not None or conn.status not in ('connected', 'pending'):
        return None
    return dict(conn.secret or {})


def safe_json(value, limit=4000):
    """``value`` as JSON text no longer than ``limit`` (for the identity a provider returns), or an empty object."""
    text = json.dumps(value, sort_keys=True, default=str)
    return value if len(text) <= limit else {}
