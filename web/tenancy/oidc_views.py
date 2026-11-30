"""Single sign-on views: /login/oidc/ sends the browser to the provider, /login/oidc/callback/ signs the person in (tenancy.oidc, docs/OIDC.md).

Who may sign in: a user already linked to the provider account (issuer and subject); else, with CVENGINE_OIDC_MATCH_EMAIL on, the one active
user whose email equals the provider's verified email, which links the two; else, with CVENGINE_OIDC_CREATE_USERS on, a new user with no
password and no access until an admin grants it. Nobody else. A sign-in through the provider does not ask for this server's two-step code:
the provider's own MFA protects it (docs/OIDC.md). Success, every link and every refusal after the state check are written to the audit log.
"""
import logging
import time

from django.conf import settings
from django.contrib.auth import login
from django.contrib.auth.models import User
from django.db import IntegrityError, transaction
from django.http import Http404
from django.shortcuts import redirect, render, resolve_url
from django.utils import timezone
from django.utils.crypto import constant_time_compare
from django.utils.http import url_has_allowed_host_and_scheme

from cvengine.client_ip import client_ip
from tenancy import audit, oidc, throttle

logger = logging.getLogger(__name__)

FLOW_KEY = 'oidc_flow'
AUTH_METHOD_KEY = 'auth_method'
FLOW_TTL = 600
FAILURES = 30  # refused callbacks per address per window; past it the callback is refused before the provider is asked anything
FAIL_WINDOW = 600
BACKEND = 'django.contrib.auth.backends.ModelBackend'


def signed_in_with_oidc(request):
    session = getattr(request, 'session', None)
    return bool(session is not None and session.get(AUTH_METHOD_KEY) == 'oidc')


def _failed(request, message, status=400):
    response = render(request, 'tenancy/oidc_failed.html', {'message': message}, status=status)
    response['Cache-Control'] = 'no-store'
    return response


def _fail_key(request):
    return f'oidc_fail:ip:{client_ip(request) or "unknown"}'


def _safe_next(request, target):
    if target and url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
        return target
    return resolve_url(settings.LOGIN_REDIRECT_URL)


def start(request):
    """Begin a sign-in: keep a fresh state, nonce and PKCE verifier in the session and send the browser to the provider. A GET, because
    it is a link; it writes only the session."""
    if not oidc.enabled():
        raise Http404
    if throttle.exceeded(_fail_key(request), FAILURES):
        return _failed(request, 'Too many failed sign-in attempts. Try again in a few minutes.', status=429)
    flow = oidc.new_flow(_safe_next(request, request.GET.get('next', '')))
    try:
        url = oidc.authorization_url(flow, request)
    except oidc.OidcError as exc:
        logger.warning('oidc: cannot start a sign-in: %s', exc.reason)
        return _failed(request, 'The single sign-on provider cannot be reached right now. Try again shortly.', status=502)
    request.session[FLOW_KEY] = flow
    return redirect(url)


def _refuse(request, exc, claims=None):
    throttle.count(_fail_key(request), FAIL_WINDOW)
    claims = claims or {}
    audit.record(None, 'account.oidc_refused', str(claims.get('email') or claims.get('sub') or '')[:300], reason=exc.reason,
                 issuer=oidc.issuer(), subject=str(claims.get('sub') or '')[:255], ip=client_ip(request) or '')
    return _failed(request, exc.message, status=403)


def _valid_flow(flow):
    return (isinstance(flow, dict) and all(isinstance(flow.get(k), str) and flow[k] for k in ('state', 'nonce', 'verifier', 'next'))
            and type(flow.get('ts')) in (int, float) and 0 <= time.time() - flow['ts'] <= FLOW_TTL)


def find_user(claims, email):
    """The user this provider account signs in as, linking or creating one as the settings allow. Returns ``(user, how)`` where ``how``
    is 'linked', 'email' or 'created'; raises OidcError when nobody may sign in."""
    from dashboard.models import OidcIdentity
    iss, sub = oidc.issuer(), claims['sub']
    identity = OidcIdentity.objects.select_related('user').filter(issuer=iss, subject=sub).first()
    if identity:
        return identity.user, 'linked'
    user, how = None, ''
    if oidc.match_by_email():
        matches = list(User.objects.filter(email__iexact=email)[:2])
        if len(matches) > 1:
            raise oidc.OidcError('ambiguous_email', 'More than one account here uses your email address. Ask an administrator to link yours.')
        if matches:
            user, how = matches[0], 'email'
    if user is None and oidc.create_users():
        if User.objects.filter(username__iexact=email).exists():
            raise oidc.OidcError('username_taken', 'An account with your email as its name already exists. Ask an administrator to link it.')
        user = User(username=email[:150], email=email)
        user.set_unusable_password()
        how = 'created'
    if user is None:
        raise oidc.OidcError('user_not_found', 'No account here matches your sign-in. Ask an administrator to add you.')
    try:
        with transaction.atomic():
            if how == 'created':
                user.save()
            OidcIdentity.objects.create(user=user, issuer=iss, subject=sub, email=email)
    except IntegrityError:  # a second tab linked the same account a moment ago: use that link
        identity = OidcIdentity.objects.select_related('user').filter(issuer=iss, subject=sub).first()
        if identity is None:
            raise oidc.OidcError('link_failed') from None
        return identity.user, 'linked'
    if how == 'created':
        audit.record_for_user(user, 'account.oidc_created', user, issuer=iss)
    audit.record_for_user(user, 'account.oidc_linked', user, issuer=iss, via=how)
    return user, how


def callback(request):
    """Where the provider sends the browser back. A GET by the OpenID Connect specification; it signs in only when the state matches the
    one this browser's own session holds, so another site cannot finish a sign-in in someone else's browser."""
    if not oidc.enabled():
        raise Http404
    key = _fail_key(request)
    if throttle.exceeded(key, FAILURES):
        return _failed(request, 'Too many failed sign-in attempts. Try again in a few minutes.', status=429)
    flow = request.session.pop(FLOW_KEY, None)
    state = request.GET.get('state', '')
    if not _valid_flow(flow) or not state or not constant_time_compare(state, flow['state']):
        throttle.count(key, FAIL_WINDOW)  # no audit row: anyone can open this address, and a row per visit would flood the log
        return _failed(request, 'This sign-in link has expired or was not started here. Start again from the sign-in page.')
    if request.GET.get('error'):
        return _failed(request, 'The sign-in was cancelled or refused at your provider.')
    code = request.GET.get('code', '')
    if not code:
        return _failed(request, 'Your provider did not return a sign-in code. Start again from the sign-in page.')
    claims = None
    try:
        claims = oidc.validate_id_token(oidc.exchange_code(code, flow, request), flow['nonce'])
        email = oidc.verified_email(claims)
        user, how = find_user(claims, email)
        if not user.is_active:
            raise oidc.OidcError('inactive', 'This account is disabled.')
    except oidc.OidcError as exc:
        return _refuse(request, exc, claims)
    from dashboard.models import OidcIdentity
    from tenancy.views import PENDING_KEY
    OidcIdentity.objects.filter(issuer=oidc.issuer(), subject=claims['sub']).update(last_login_at=timezone.now(), email=email)
    request.session.pop(PENDING_KEY, None)
    login(request, user, backend=BACKEND)
    request.session[AUTH_METHOD_KEY] = 'oidc'
    throttle.clear(key)
    audit.record_for_user(user, 'account.oidc_login', user, issuer=oidc.issuer(), ip=client_ip(request) or '', via=how)
    return redirect(_safe_next(request, flow['next']))
