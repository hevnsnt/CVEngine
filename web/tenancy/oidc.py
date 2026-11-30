"""Sign-in through any OpenID Connect provider (Google, Microsoft Entra ID, Okta, Keycloak, Authentik, a hosting provider's portal).

The authorization code flow with PKCE (S256), a state value bound to the browser's session and a nonce bound to the ID token. The provider is
read from its discovery document (``ISSUER/.well-known/openid-configuration``). The ID token is checked here: its signature against the provider's
published keys (JWKS, cached, fetched again when a token names a key the cache does not hold, so a key rotation needs no restart), the issuer,
the audience (and ``azp`` when there are several audiences), the expiry, the issue time and the nonce. Only asymmetric signatures are accepted
(RS, PS and ES families); ``none`` and the HMAC algorithms are refused, so a token can never be signed with the client secret or with nothing.
The signature check itself is done by ``cryptography`` (already a dependency); this module only parses the compact JWS form around it.

Every setting is an environment variable (docs/CONFIGURATION.md, docs/OIDC.md) and is read when it is used, so tests can change it.
"""
import base64
import hashlib
import json
import logging
import os
import secrets
import time
from urllib.parse import urlencode, urlsplit

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from django.core.cache import cache
from django.utils.crypto import constant_time_compare

logger = logging.getLogger(__name__)

HTTP_TIMEOUT = 10
DISCOVERY_TTL = 3600
JWKS_TTL = 3600
JWKS_REFRESH_GAP = 60  # the most often an unknown key id may make us fetch the key set again
LEEWAY = 60  # seconds of clock difference allowed on exp and iat
MAX_TOKEN_AGE = 600  # an ID token issued longer ago than this is refused even when it has not expired
MAX_DOCUMENT_BYTES = 512 * 1024

_HASHES = {'256': hashes.SHA256, '384': hashes.SHA384, '512': hashes.SHA512}
_CURVES = {'ES256': ('P-256', ec.SECP256R1, 32), 'ES384': ('P-384', ec.SECP384R1, 48), 'ES512': ('P-521', ec.SECP521R1, 66)}
ALLOWED_ALGS = ('RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512')


class OidcError(Exception):
    """A sign-in that must be refused. ``reason`` is a short code for the audit log and the tests; the person sees a plain message."""

    def __init__(self, reason, message='Single sign-on did not complete. Try again, or ask your administrator.'):
        super().__init__(reason)
        self.reason = reason
        self.message = message


# --- settings ----------------------------------------------------------------------------------------

def _env(name, default=''):
    return (os.environ.get(name) or default).strip()


def _flag(name, default=False):
    value = _env(name)
    if not value:
        return default
    return value.lower() in ('1', 'true', 'yes', 'on')


def issuer():
    return _env('CVENGINE_OIDC_ISSUER').rstrip('/')


def client_id():
    return _env('CVENGINE_OIDC_CLIENT_ID')


def client_secret():
    """The client secret from the file ``CVENGINE_OIDC_CLIENT_SECRET_FILE`` names (a Docker secret, a file only the server can read). Empty
    when unset: a public client then authenticates with PKCE alone, which providers allow for clients registered as public."""
    path = _env('CVENGINE_OIDC_CLIENT_SECRET_FILE')
    if not path:
        return ''
    try:
        with open(path, encoding='utf-8') as handle:
            return handle.read().strip()
    except OSError:
        logger.warning('oidc: the client secret file %s cannot be read', path)
        return ''


def enabled():
    """Single sign-on is on when an issuer and a client id are set. The issuer must be an https URL."""
    url = issuer()
    return bool(url and client_id() and urlsplit(url).scheme == 'https' and urlsplit(url).hostname)


def scopes():
    words = _env('CVENGINE_OIDC_SCOPES', 'openid email profile').replace(',', ' ').split()
    if 'openid' not in words:
        words.insert(0, 'openid')
    return ' '.join(dict.fromkeys(words))


def button_label():
    return _env('CVENGINE_OIDC_BUTTON_LABEL', 'Sign in with single sign-on')[:80]


def allowed_domains():
    return {d.strip().lower().lstrip('@') for d in _env('CVENGINE_OIDC_ALLOWED_DOMAINS').split(',') if d.strip()}


def match_by_email():
    return _flag('CVENGINE_OIDC_MATCH_EMAIL')


def create_users():
    return _flag('CVENGINE_OIDC_CREATE_USERS')


def hide_password_login():
    """Hide the password form. It stays reachable at /login/?password=1 for App Admins only (the break-glass sign-in)."""
    return enabled() and _flag('CVENGINE_OIDC_HIDE_PASSWORD_LOGIN')


def email_verified_claim():
    return _env('CVENGINE_OIDC_EMAIL_VERIFIED_CLAIM', 'email_verified')


def redirect_uri(request):
    from django.urls import reverse
    return _env('CVENGINE_OIDC_REDIRECT_URI') or request.build_absolute_uri(reverse('oidc_callback'))


# --- fetching ----------------------------------------------------------------------------------------

def _get_json(url):
    if urlsplit(url).scheme != 'https':
        raise OidcError('insecure_url')
    try:
        response = requests.get(url, timeout=HTTP_TIMEOUT, headers={'Accept': 'application/json'}, allow_redirects=False)
    except requests.RequestException as exc:
        logger.warning('oidc: fetching %s failed: %s', url, type(exc).__name__)
        raise OidcError('provider_unreachable') from exc
    if response.status_code != 200 or len(response.content) > MAX_DOCUMENT_BYTES:
        raise OidcError('provider_error')
    try:
        data = response.json()
    except ValueError as exc:
        raise OidcError('provider_error') from exc
    if not isinstance(data, dict):
        raise OidcError('provider_error')
    return data


def _cache_key(kind):
    return f'oidc:{kind}:' + hashlib.sha256(issuer().encode()).hexdigest()[:24]


def discovery():
    """The provider's discovery document, cached for an hour. Its ``issuer`` must equal the configured one exactly (OpenID Connect
    Discovery 4.3), so a document served for another tenant is refused."""
    key = _cache_key('discovery')
    doc = cache.get(key)
    if doc is None:
        doc = _get_json(issuer() + '/.well-known/openid-configuration')
        if doc.get('issuer', '').rstrip('/') != issuer():
            raise OidcError('issuer_mismatch')
        for field in ('authorization_endpoint', 'token_endpoint', 'jwks_uri'):
            if not isinstance(doc.get(field), str) or urlsplit(doc[field]).scheme != 'https':
                raise OidcError('discovery_incomplete')
        cache.set(key, doc, DISCOVERY_TTL)
    return doc


def _jwks(force=False):
    key = _cache_key('jwks')
    keys = None if force else cache.get(key)
    if keys is None:
        data = _get_json(discovery()['jwks_uri'])
        keys = [k for k in data.get('keys', []) if isinstance(k, dict)]
        cache.set(key, keys, JWKS_TTL)
    return keys


def _pick(keys, kid, alg):
    kty = 'EC' if alg.startswith('ES') else 'RSA'
    found = [k for k in keys if k.get('kty') == kty and k.get('use', 'sig') == 'sig' and k.get('alg', alg) == alg
             and (kid is None or k.get('kid') == kid)]
    if kid is None and len(found) != 1:  # without a key id, only an unambiguous key is used
        return None
    return found[0] if found else None


def signing_key(kid, alg):
    """The provider's key for ``kid``. A key id the cached set lacks means the provider rotated its keys: fetch the set again, at most
    once a minute, so a stream of forged key ids cannot make us hammer the provider."""
    jwk = _pick(_jwks(), kid, alg)
    if jwk is None and cache.add(_cache_key('jwks-refresh'), 1, JWKS_REFRESH_GAP):
        jwk = _pick(_jwks(force=True), kid, alg)
    if jwk is None:
        raise OidcError('unknown_key')
    return jwk


# --- the ID token ------------------------------------------------------------------------------------

def _b64(part):
    if not isinstance(part, str):
        raise OidcError('malformed_token')
    try:
        return base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))
    except (ValueError, TypeError) as exc:
        raise OidcError('malformed_token') from exc


def _int(value):
    return int.from_bytes(_b64(value), 'big')


def _verify_signature(jwk, alg, signed, signature):
    digest = _HASHES[alg[2:]]()
    try:
        if alg.startswith('ES'):
            crv, curve, size = _CURVES[alg]
            if jwk.get('crv') != crv or len(signature) != 2 * size:
                raise OidcError('bad_signature')
            key = ec.EllipticCurvePublicNumbers(_int(jwk['x']), _int(jwk['y']), curve()).public_key()
            der = encode_dss_signature(int.from_bytes(signature[:size], 'big'), int.from_bytes(signature[size:], 'big'))
            key.verify(der, signed, ec.ECDSA(digest))
            return
        key = rsa.RSAPublicNumbers(_int(jwk['e']), _int(jwk['n'])).public_key()
        if key.key_size < 2048:
            raise OidcError('weak_key')
        pad = padding.PKCS1v15() if alg.startswith('RS') else padding.PSS(mgf=padding.MGF1(digest), salt_length=digest.digest_size)
        key.verify(signature, signed, pad, digest)
    except InvalidSignature as exc:
        raise OidcError('bad_signature') from exc
    except (KeyError, ValueError, TypeError) as exc:
        raise OidcError('bad_key') from exc


def validate_id_token(token, nonce, now=None):
    """The claims of ``token`` once every check passes; OidcError otherwise."""
    now = time.time() if now is None else now
    parts = token.split('.') if isinstance(token, str) else []
    if len(parts) != 3:
        raise OidcError('malformed_token')
    try:
        header = json.loads(_b64(parts[0]))
        claims = json.loads(_b64(parts[1]))
    except ValueError as exc:
        raise OidcError('malformed_token') from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise OidcError('malformed_token')
    alg = header.get('alg')
    supported = discovery().get('id_token_signing_alg_values_supported') or ['RS256']
    if alg not in ALLOWED_ALGS or alg not in supported:
        raise OidcError('bad_algorithm')
    if 'crit' in header:
        raise OidcError('bad_algorithm')
    kid = header.get('kid')
    jwk = signing_key(kid if isinstance(kid, str) else None, alg)
    _verify_signature(jwk, alg, f'{parts[0]}.{parts[1]}'.encode('ascii'), _b64(parts[2]))

    if str(claims.get('iss', '')).rstrip('/') != issuer():
        raise OidcError('bad_issuer')
    aud = claims.get('aud')
    audiences = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
    if client_id() not in audiences:
        raise OidcError('bad_audience')
    if len(audiences) > 1 and claims.get('azp') != client_id():
        raise OidcError('bad_audience')
    exp, iat = claims.get('exp'), claims.get('iat')
    if type(exp) not in (int, float) or exp + LEEWAY < now:
        raise OidcError('expired')
    if type(iat) not in (int, float) or iat - LEEWAY > now or iat + MAX_TOKEN_AGE + LEEWAY < now:
        raise OidcError('bad_issued_at')
    if not isinstance(claims.get('nonce'), str) or not nonce or not constant_time_compare(claims['nonce'], nonce):
        raise OidcError('bad_nonce')
    if not isinstance(claims.get('sub'), str) or not claims['sub']:
        raise OidcError('no_subject')
    return claims


def verified_email(claims):
    """The token's email, lower case, when the provider says it verified it; OidcError otherwise. With ``CVENGINE_OIDC_ALLOWED_DOMAINS``
    set, the address must be in one of those domains (an exact domain match, never a suffix of some other domain)."""
    email = claims.get('email')
    if not isinstance(email, str) or email.count('@') != 1 or len(email) > 254:
        raise OidcError('no_email', 'Your provider did not send an email address. Ask your administrator to allow the email scope.')
    verified = claims.get(email_verified_claim())
    if verified is not True and str(verified).lower() != 'true':
        raise OidcError('email_not_verified', 'Your provider has not verified your email address, so it cannot be used to sign in here.')
    email = email.strip().lower()
    domains = allowed_domains()
    if domains and email.rsplit('@', 1)[1] not in domains:
        raise OidcError('domain_not_allowed', 'Accounts from your email domain cannot sign in here.')
    return email


# --- the flow ----------------------------------------------------------------------------------------

def new_flow(next_url):
    """The values one sign-in attempt keeps in the session: state, nonce and the PKCE verifier."""
    return {'state': secrets.token_urlsafe(32), 'nonce': secrets.token_urlsafe(32), 'verifier': secrets.token_urlsafe(48),
            'next': next_url, 'ts': time.time()}


def challenge(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode('ascii')).digest()).rstrip(b'=').decode('ascii')


def authorization_url(flow, request):
    doc = discovery()
    params = {'response_type': 'code', 'client_id': client_id(), 'redirect_uri': redirect_uri(request), 'scope': scopes(),
              'state': flow['state'], 'nonce': flow['nonce'], 'code_challenge': challenge(flow['verifier']), 'code_challenge_method': 'S256'}
    endpoint = doc['authorization_endpoint']
    return endpoint + ('&' if '?' in endpoint else '?') + urlencode(params)


def exchange_code(code, flow, request):
    """Trade the authorization code for tokens at the token endpoint; returns the ID token. The client secret goes in the Authorization
    header (client_secret_basic, the default), or in the body when the provider only offers client_secret_post."""
    doc = discovery()
    data = {'grant_type': 'authorization_code', 'code': code, 'redirect_uri': redirect_uri(request), 'code_verifier': flow['verifier']}
    auth = None
    secret = client_secret()
    methods = doc.get('token_endpoint_auth_methods_supported') or ['client_secret_basic']
    if secret and 'client_secret_basic' not in methods and 'client_secret_post' in methods:
        data.update(client_id=client_id(), client_secret=secret)
    elif secret:
        auth = (client_id(), secret)
    else:
        data['client_id'] = client_id()
    try:
        response = requests.post(doc['token_endpoint'], data=data, auth=auth, timeout=HTTP_TIMEOUT,
                                 headers={'Accept': 'application/json'}, allow_redirects=False)
    except requests.RequestException as exc:
        logger.warning('oidc: the token request failed: %s', type(exc).__name__)
        raise OidcError('provider_unreachable') from exc
    try:
        body = response.json()
    except ValueError:
        body = {}
    if response.status_code != 200 or not isinstance(body, dict) or not isinstance(body.get('id_token'), str):
        logger.warning('oidc: the token endpoint answered %s (%s)', response.status_code,
                       str(body.get('error', ''))[:60] if isinstance(body, dict) else '')
        raise OidcError('token_exchange_failed')
    return body['id_token']
