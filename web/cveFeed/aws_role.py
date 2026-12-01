"""The S3 source's role (cveFeed.sources, docs/SOURCES.md): the customer creates a read-only role in their own AWS account from the template
``sources.aws_template`` gives them, trusting one AWS identity of theirs with a per-source external ID. For each scan this server assumes that role
with that identity (``CVENGINE_AWS_ACCESS_KEY_ID`` and ``CVENGINE_AWS_SECRET_ACCESS_KEY``, which the customer sets on their own server), asks IAM
what the role itself may do, and refuses it when it may write, delete or change anything. Only the short session (at most an hour) is handed to the
Sentinel that runs the scan, through the single-use secure read.

Signed with AWS Signature Version 4 over plain HTTPS (the STS and IAM query APIs): no AWS library is installed for two calls.
"""
import datetime
import hashlib
import hmac
import os
import re
from urllib.parse import quote
from xml.etree import ElementTree

from cveFeed.sources import SourceError

STS_HOST = 'sts.amazonaws.com'
IAM_HOST = 'iam.amazonaws.com'
REGION = 'us-east-1'  # the global STS and IAM endpoints sign in us-east-1
SESSION_SECONDS = 3600
TIMEOUT = 20
# What a read-only role must not be allowed to do on its bucket: any of these allowed is a refusal (``assume`` checks with IAM's policy simulator).
WRITE_ACTIONS = ('s3:PutObject', 's3:DeleteObject', 's3:PutObjectAcl', 's3:PutBucketPolicy', 's3:DeleteBucket', 's3:PutBucketAcl',
                 's3:PutLifecycleConfiguration', 's3:RestoreObject', 'iam:PassRole', 'iam:CreateAccessKey')
_NS = {'sts': 'https://sts.amazonaws.com/doc/2011-06-15/', 'iam': 'https://iam.amazonaws.com/doc/2010-05-08/'}
ACCESS_KEY_ENV = 'CVENGINE_AWS_ACCESS_KEY_ID'
SECRET_KEY_ENV = 'CVENGINE_AWS_SECRET_ACCESS_KEY'


class RoleRefused(SourceError):
    """The role may do more than read: it is never used."""


def server_identity():
    """``(access key id, secret key)`` of the AWS identity this server assumes customer roles with, or ``None`` when it is not set."""
    key, secret = os.environ.get(ACCESS_KEY_ENV, '').strip(), os.environ.get(SECRET_KEY_ENV, '').strip()
    return (key, secret) if key and secret else None


def _sign(key, msg):
    return hmac.new(key, msg.encode('utf-8'), hashlib.sha256).digest()


def signed_headers(host, service, body, access_key, secret_key, session_token=None, now=None):
    """The headers of one SigV4 signed ``POST /`` with a form ``body`` to ``host`` (``service`` sts or iam, region us-east-1)."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    amz_date, day = now.strftime('%Y%m%dT%H%M%SZ'), now.strftime('%Y%m%d')
    payload_hash = hashlib.sha256(body.encode('utf-8')).hexdigest()
    headers = {'content-type': 'application/x-www-form-urlencoded; charset=utf-8', 'host': host, 'x-amz-date': amz_date}
    if session_token:
        headers['x-amz-security-token'] = session_token
    names = sorted(headers)
    canonical = '\n'.join(['POST', '/', '', ''.join(f'{n}:{headers[n]}\n' for n in names), ';'.join(names), payload_hash])
    scope = f'{day}/{REGION}/{service}/aws4_request'
    to_sign = '\n'.join(['AWS4-HMAC-SHA256', amz_date, scope, hashlib.sha256(canonical.encode('utf-8')).hexdigest()])
    key = _sign(_sign(_sign(_sign(f'AWS4{secret_key}'.encode('utf-8'), day), REGION), service), 'aws4_request')
    signature = hmac.new(key, to_sign.encode('utf-8'), hashlib.sha256).hexdigest()
    headers['authorization'] = f'AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={";".join(names)}, Signature={signature}'
    return headers


def _form(params):
    return '&'.join(f'{quote(str(k), safe="-_.~")}={quote(str(v), safe="-_.~")}' for k, v in sorted(params.items()))


def _post(host, service, params, credentials, session_token=None):
    from cveFeed import source_checks
    body = _form(params)
    headers = signed_headers(host, service, body, credentials[0], credentials[1], session_token=session_token)
    response = source_checks._send('POST', f'https://{host}/', headers=headers, data=body.encode('utf-8'))
    try:
        root = ElementTree.fromstring(response.content or b'<x/>')
    except ElementTree.ParseError:
        root = None
    if response.status_code >= 400:
        code = ''
        if root is not None:
            found = root.find('.//{*}Code')
            code = (found.text or '') if found is not None else ''
        raise SourceError(f'AWS refused the request ({code or "HTTP " + str(response.status_code)})')
    if root is None:
        raise SourceError('AWS answered with something that is not XML')
    return root


def _text(root, path):
    found = root.find(path, _NS)
    return (found.text or '').strip() if found is not None and found.text else ''


def assume(conn, credentials=None):
    """Assume ``conn``'s role for one scan and prove it may only read: ``{access_key, secret_key, session_token, expires_at, role}``.
    Raises ``SourceError`` when this server has no AWS identity set or AWS refuses, and ``RoleRefused`` when the role may write."""
    credentials = credentials or server_identity()
    if credentials is None:
        raise SourceError(f'this server has no AWS identity to assume the role with: set {ACCESS_KEY_ENV} and {SECRET_KEY_ENV}')
    if not conn.role_arn or not conn.external_id:
        raise SourceError('this S3 source has no role yet')
    root = _post(STS_HOST, 'sts', {'Action': 'AssumeRole', 'Version': '2011-06-15', 'RoleArn': conn.role_arn, 'ExternalId': conn.external_id,
                                   'RoleSessionName': f'cvengine-source-{conn.pk}', 'DurationSeconds': SESSION_SECONDS}, credentials)
    creds = root.find('.//sts:Credentials', _NS)
    if creds is None:
        raise SourceError('AWS did not return a session for the role')
    session = {'access_key': _text(creds, 'sts:AccessKeyId'), 'secret_key': _text(creds, 'sts:SecretAccessKey'),
               'session_token': _text(creds, 'sts:SessionToken'), 'expires_at': _text(creds, 'sts:Expiration'), 'role': conn.role_arn}
    if not session['access_key'] or not session['secret_key'] or not session['session_token']:
        raise SourceError('AWS returned an incomplete session for the role')
    allowed = writes_allowed(conn, session)
    if allowed:
        raise RoleRefused(f'the role may write ({", ".join(allowed[:5])}): it is never used. Create it from the template, which allows reading only')
    return session


def writes_allowed(conn, session):
    """The write actions of ``WRITE_ACTIONS`` IAM's policy simulator says the role may take on its bucket (an empty list for a read-only role).
    The role asks about itself, which the template allows (``iam:SimulatePrincipalPolicy``)."""
    bucket = (conn.config or {}).get('bucket', '')
    params = {'Action': 'SimulatePrincipalPolicy', 'Version': '2010-05-08', 'PolicySourceArn': role_of(conn.role_arn)}
    for i, action in enumerate(WRITE_ACTIONS, 1):
        params[f'ActionNames.member.{i}'] = action
    params['ResourceArns.member.1'] = f'arn:aws:s3:::{bucket}/*'
    params['ResourceArns.member.2'] = f'arn:aws:s3:::{bucket}'
    root = _post(IAM_HOST, 'iam', params, (session['access_key'], session['secret_key']), session_token=session['session_token'])
    allowed = []
    for result in root.iter('{%s}member' % _NS['iam']):
        name, decision = _text(result, 'iam:EvalActionName'), _text(result, 'iam:EvalDecision')
        if name and decision == 'allowed' and name not in allowed:
            allowed.append(name)
    return allowed


def role_of(arn):
    """The role ARN itself (a session ARN ``arn:aws:sts::ACCOUNT:assumed-role/NAME/SESSION`` is turned back into ``arn:aws:iam::ACCOUNT:role/NAME``)."""
    found = re.match(r'^arn:(aws[a-z\-]*):sts::(\d{12}):assumed-role/([^/]+)/', arn or '')
    return f'arn:{found.group(1)}:iam::{found.group(2)}:role/{found.group(3)}' if found else arn
