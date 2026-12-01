"""Single sign-on through an OpenID Connect provider (tenancy/oidc.py, tenancy/oidc_views.py, docs/OIDC.md).

The provider is faked: its discovery document, key set and token endpoint are answers of a patched ``requests`` on tenancy.oidc, and the
ID tokens are signed here with real RSA and EC keys, so the signature check runs for real.
"""
import base64
import hashlib
import io
import json
import os
import tempfile
import time
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from django.contrib.auth.models import User
from django.core.cache import cache
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client, TestCase

from dashboard.models import AuditLog, OidcIdentity
from tenancy import oidc

ISSUER = 'https://idp.example.com'
CLIENT = 'cvengine-client'


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()


def uint(n, size=None):
    return b64(n.to_bytes(size or (n.bit_length() + 7) // 8, 'big'))


def rsa_key(kid):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()
    return key, {'kty': 'RSA', 'kid': kid, 'use': 'sig', 'alg': 'RS256', 'n': uint(pub.n), 'e': uint(pub.e)}


def ec_key(kid):
    key = ec.generate_private_key(ec.SECP256R1())
    pub = key.public_key().public_numbers()
    return key, {'kty': 'EC', 'kid': kid, 'use': 'sig', 'crv': 'P-256', 'x': uint(pub.x, 32), 'y': uint(pub.y, 32)}


def sign(key, claims, kid, alg='RS256'):
    header = b64(json.dumps({'alg': alg, 'kid': kid, 'typ': 'JWT'}).encode())
    body = b64(json.dumps(claims).encode())
    signed = f'{header}.{body}'.encode()
    if alg == 'ES256':
        r, s = decode_dss_signature(key.sign(signed, ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(32, 'big') + s.to_bytes(32, 'big')
    elif alg == 'PS256':
        sig = key.sign(signed, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    else:
        sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    return f'{header}.{body}.{b64(sig)}'


class Answer:
    def __init__(self, data, status=200):
        self.status_code = status
        self._data = data
        self.content = json.dumps(data).encode()

    def json(self):
        return self._data


class FakeProvider:
    """The provider's three endpoints. ``id_token`` is what the token endpoint returns next; ``keys`` the published key set."""

    def __init__(self):
        self.key, jwk = rsa_key('k1')
        self.keys = [jwk]
        self.id_token = None
        self.gets = []
        self.posts = []
        self.discovery = {'issuer': ISSUER, 'authorization_endpoint': ISSUER + '/authorize', 'token_endpoint': ISSUER + '/token',
                          'jwks_uri': ISSUER + '/jwks', 'id_token_signing_alg_values_supported': ['RS256', 'PS256', 'ES256']}

    def get(self, url, **kwargs):
        self.gets.append(url)
        if url == ISSUER + '/.well-known/openid-configuration':
            return Answer(self.discovery)
        if url == ISSUER + '/jwks':
            return Answer({'keys': list(self.keys)})
        return Answer({}, status=404)

    def post(self, url, data=None, auth=None, **kwargs):
        self.posts.append({'url': url, 'data': dict(data or {}), 'auth': auth})
        return Answer({'id_token': self.id_token, 'token_type': 'Bearer', 'access_token': 'at'})


ENV = {'CVENGINE_OIDC_ISSUER': ISSUER, 'CVENGINE_OIDC_CLIENT_ID': CLIENT, 'CVENGINE_OIDC_MATCH_EMAIL': '1'}


class OidcTestCase(TestCase):
    env = {}

    def setUp(self):
        cache.clear()
        self.provider = FakeProvider()
        secret = tempfile.NamedTemporaryFile('w', delete=False, suffix='.secret')
        secret.write('s3cr3t-fixture-oidc-client-value-0123456789abcdef\n')  # a fixture value used nowhere else
        secret.close()
        self.addCleanup(os.unlink, secret.name)
        patches = [mock.patch.dict(os.environ, {**ENV, 'CVENGINE_OIDC_CLIENT_SECRET_FILE': secret.name, **self.env}),
                   mock.patch('tenancy.oidc.requests.get', side_effect=self.provider.get),
                   mock.patch('tenancy.oidc.requests.post', side_effect=self.provider.post)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(cache.clear)
        self.user = User.objects.create_user('alice', email='Alice@Example.com', password='pw-alice-123')
        self.client = Client()

    def claims(self, flow_nonce, **over):
        now = int(time.time())
        base = {'iss': ISSUER, 'aud': CLIENT, 'sub': 'sub-alice', 'iat': now, 'exp': now + 300, 'nonce': flow_nonce,
                'email': 'alice@example.com', 'email_verified': True}
        base.update(over)
        return {k: v for k, v in base.items() if v is not None}

    def begin(self, next_url=''):
        response = self.client.get('/login/oidc/' + (f'?next={next_url}' if next_url else ''))
        self.assertEqual(response.status_code, 302)
        query = parse_qs(urlsplit(response['Location']).query)
        return {k: v[0] for k, v in query.items()}

    def finish(self, token=None, state=None, key=None, kid='k1', alg='RS256', **over):
        params = self.begin()
        self.provider.id_token = token or sign(key or self.provider.key, self.claims(params['nonce'], **over), kid, alg)
        return self.client.get('/login/oidc/callback/', {'state': params['state'] if state is None else state, 'code': 'the-code'})

    def signed_in(self):
        return self.client.session.get('_auth_user_id')

    def refused(self, reason):
        return AuditLog.objects.filter(action='account.oidc_refused', detail__reason=reason).exists()


class LoginTests(OidcTestCase):
    def test_a_valid_login_signs_the_matching_user_in_and_links_the_account(self):
        params = self.begin('/cve/settings/')
        self.assertEqual(params['code_challenge_method'], 'S256')
        self.assertEqual(params['client_id'], CLIENT)
        self.assertIn('openid', params['scope'].split())
        self.provider.id_token = sign(self.provider.key, self.claims(params['nonce']), 'k1')
        response = self.client.get('/login/oidc/callback/', {'state': params['state'], 'code': 'the-code'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response['Location'], '/cve/settings/')
        self.assertEqual(self.signed_in(), str(self.user.pk))
        self.assertEqual(self.client.session.get('auth_method'), 'oidc')
        identity = OidcIdentity.objects.get(user=self.user)
        self.assertEqual((identity.issuer, identity.subject), (ISSUER, 'sub-alice'))
        self.assertTrue(AuditLog.objects.filter(action='account.oidc_linked', target='alice', detail__via='email').exists())
        self.assertTrue(AuditLog.objects.filter(action='account.oidc_login', target='alice').exists())
        # PKCE: the verifier sent to the token endpoint hashes to the challenge sent to the browser, and the secret goes as basic auth
        post = self.provider.posts[-1]
        verifier = post['data']['code_verifier']
        self.assertEqual(b64(hashlib.sha256(verifier.encode()).digest()), params['code_challenge'])
        self.assertEqual(post['auth'], (CLIENT, 's3cr3t-fixture-oidc-client-value-0123456789abcdef'))
        self.assertEqual(post['data']['code'], 'the-code')

    def test_a_linked_account_signs_in_even_when_the_email_no_longer_matches(self):
        OidcIdentity.objects.create(user=self.user, issuer=ISSUER, subject='sub-alice')
        self.user.email = 'other@example.com'
        self.user.save()
        with mock.patch.dict(os.environ, {'CVENGINE_OIDC_MATCH_EMAIL': '0'}):
            self.finish()
        self.assertEqual(self.signed_in(), str(self.user.pk))

    def test_an_ec_signed_token_is_accepted(self):
        key, jwk = ec_key('ec1')
        self.provider.keys.append(jwk)
        self.finish(key=key, kid='ec1', alg='ES256')
        self.assertEqual(self.signed_in(), str(self.user.pk))

    def test_a_pss_signed_token_is_accepted(self):
        self.provider.keys[0] = {**self.provider.keys[0], 'alg': 'PS256'}
        self.finish(alg='PS256')
        self.assertEqual(self.signed_in(), str(self.user.pk))

    def test_the_session_flow_is_single_use(self):
        params = self.begin()
        self.provider.id_token = sign(self.provider.key, self.claims(params['nonce']), 'k1')
        self.client.get('/login/oidc/callback/', {'state': params['state'], 'code': 'c'})
        self.client.logout()
        again = self.client.get('/login/oidc/callback/', {'state': params['state'], 'code': 'c'})
        self.assertEqual(again.status_code, 400)
        self.assertIsNone(self.signed_in())

    def test_an_unsafe_next_falls_back_to_the_dashboard(self):
        params = self.begin('https://evil.example.net/')
        self.provider.id_token = sign(self.provider.key, self.claims(params['nonce']), 'k1')
        response = self.client.get('/login/oidc/callback/', {'state': params['state'], 'code': 'c'})
        self.assertNotIn('evil', response['Location'])


class RefusalTests(OidcTestCase):
    def test_bad_state_is_refused_without_asking_the_provider_or_writing_the_audit_log(self):
        response = self.finish(state='forged')
        self.assertEqual(response.status_code, 400)
        self.assertIsNone(self.signed_in())
        self.assertEqual(self.provider.posts, [])
        self.assertFalse(AuditLog.objects.filter(action__startswith='account.oidc').exists())

    def test_a_callback_with_no_flow_in_the_session_is_refused(self):
        response = self.client.get('/login/oidc/callback/', {'state': 'x', 'code': 'y'})
        self.assertEqual(response.status_code, 400)

    def test_bad_nonce(self):
        response = self.finish(nonce='another-nonce')
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(self.signed_in())
        self.assertTrue(self.refused('bad_nonce'))

    def test_a_non_ascii_nonce_is_refused_not_crashed(self):
        self.assertEqual(self.finish(nonce='n\u00f6nce').status_code, 403)
        self.assertTrue(self.refused('bad_nonce'))

    def test_wrong_audience(self):
        self.assertEqual(self.finish(aud='some-other-client').status_code, 403)
        self.assertIsNone(self.signed_in())
        self.assertTrue(self.refused('bad_audience'))

    def test_several_audiences_need_azp_to_be_this_client(self):
        self.finish(aud=[CLIENT, 'other'])
        self.assertTrue(self.refused('bad_audience'))
        self.client = Client()
        self.finish(aud=[CLIENT, 'other'], azp=CLIENT)
        self.assertEqual(self.signed_in(), str(self.user.pk))

    def test_wrong_issuer(self):
        self.finish(iss='https://evil.example.net')
        self.assertTrue(self.refused('bad_issuer'))

    def test_expired_token(self):
        past = int(time.time()) - 3600
        self.assertEqual(self.finish(iat=past - 300, exp=past).status_code, 403)
        self.assertIsNone(self.signed_in())
        self.assertTrue(self.refused('expired'))

    def test_a_token_issued_in_the_future_or_long_ago_is_refused(self):
        self.finish(iat=int(time.time()) + 3600, exp=int(time.time()) + 7200)
        self.assertTrue(self.refused('bad_issued_at'))

    def test_unverified_email(self):
        self.assertEqual(self.finish(email_verified=False).status_code, 403)
        self.assertIsNone(self.signed_in())
        self.assertTrue(self.refused('email_not_verified'))

    def test_a_missing_email_verified_claim_is_unverified(self):
        self.finish(email_verified=None)
        self.assertTrue(self.refused('email_not_verified'))

    def test_domain_not_allowed(self):
        with mock.patch.dict(os.environ, {'CVENGINE_OIDC_ALLOWED_DOMAINS': 'corp.example.org, example.org'}):
            self.assertEqual(self.finish().status_code, 403)
        self.assertIsNone(self.signed_in())
        self.assertTrue(self.refused('domain_not_allowed'))

    def test_an_allowed_domain_signs_in_and_a_suffix_is_not_a_match(self):
        with mock.patch.dict(os.environ, {'CVENGINE_OIDC_ALLOWED_DOMAINS': 'example.com'}):
            self.finish()
            self.assertEqual(self.signed_in(), str(self.user.pk))
            self.client = Client()
            self.finish(email='mallory@evilexample.com', sub='sub-m')
            self.assertTrue(self.refused('domain_not_allowed'))

    def test_user_not_found_with_jit_off(self):
        self.assertEqual(self.finish(email='bob@example.com', sub='sub-bob').status_code, 403)
        self.assertIsNone(self.signed_in())
        self.assertTrue(self.refused('user_not_found'))
        self.assertFalse(User.objects.filter(email__iexact='bob@example.com').exists())

    def test_email_matching_off_by_default(self):
        with mock.patch.dict(os.environ, {'CVENGINE_OIDC_MATCH_EMAIL': ''}):
            self.finish()
        self.assertIsNone(self.signed_in())
        self.assertTrue(self.refused('user_not_found'))
        self.assertFalse(OidcIdentity.objects.exists())

    def test_two_users_with_the_email_are_not_guessed_between(self):
        User.objects.create_user('alice2', email='alice@example.com')
        self.finish()
        self.assertIsNone(self.signed_in())
        self.assertTrue(self.refused('ambiguous_email'))

    def test_an_inactive_user_is_refused(self):
        self.user.is_active = False
        self.user.save()
        self.finish()
        self.assertIsNone(self.signed_in())
        self.assertTrue(self.refused('inactive'))

    def test_a_tampered_signature_is_refused(self):
        params = self.begin()
        good = sign(self.provider.key, self.claims(params['nonce']), 'k1')
        header, _body, sig = good.split('.')
        body = b64(json.dumps(self.claims(params['nonce'], sub='sub-admin')).encode())
        self.provider.id_token = f'{header}.{body}.{sig}'
        self.client.get('/login/oidc/callback/', {'state': params['state'], 'code': 'c'})
        self.assertIsNone(self.signed_in())
        self.assertTrue(self.refused('bad_signature'))

    def test_none_and_hmac_algorithms_are_refused(self):
        for alg in ('none', 'HS256'):
            params = self.begin()
            header = b64(json.dumps({'alg': alg, 'kid': 'k1'}).encode())
            body = b64(json.dumps(self.claims(params['nonce'])).encode())
            self.provider.id_token = f'{header}.{body}.'
            self.client.get('/login/oidc/callback/', {'state': params['state'], 'code': 'c'})
            self.assertIsNone(self.signed_in())
        self.assertEqual(AuditLog.objects.filter(action='account.oidc_refused', detail__reason='bad_algorithm').count(), 2)

    def test_a_cancelled_sign_in_is_refused(self):
        params = self.begin()
        response = self.client.get('/login/oidc/callback/', {'state': params['state'], 'error': 'access_denied'})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.provider.posts, [])

    def test_repeated_failures_from_one_address_are_throttled(self):
        from tenancy import oidc_views
        for _ in range(oidc_views.FAILURES):
            self.client.get('/login/oidc/callback/', {'state': 'x', 'code': 'y'})
        self.assertEqual(self.client.get('/login/oidc/').status_code, 429)

    def test_a_discovery_document_for_another_issuer_is_refused(self):
        self.provider.discovery['issuer'] = 'https://evil.example.net'
        self.assertEqual(self.client.get('/login/oidc/').status_code, 502)


class KeyRotationTests(OidcTestCase):
    def test_jwks_rotation_fetches_the_new_key_set_once(self):
        self.finish()  # caches the key set holding k1
        self.assertEqual(self.provider.gets.count(ISSUER + '/jwks'), 1)
        self.client.logout()
        new_key, new_jwk = rsa_key('k2')
        self.provider.keys = [new_jwk]  # the provider rotated: k1 is gone, k2 signs
        self.client = Client()
        self.finish(key=new_key, kid='k2')
        self.assertEqual(self.signed_in(), str(self.user.pk))
        self.assertEqual(self.provider.gets.count(ISSUER + '/jwks'), 2)

    def test_unknown_key_ids_cannot_make_the_server_refetch_more_than_once_a_minute(self):
        stranger, _ = rsa_key('nope')
        for _ in range(3):
            self.client = Client()
            self.finish(key=stranger, kid='nope')
        self.assertEqual(self.provider.gets.count(ISSUER + '/jwks'), 2)  # the first fill and one refresh
        self.assertEqual(AuditLog.objects.filter(action='account.oidc_refused', detail__reason='unknown_key').count(), 3)

    def test_the_cached_key_set_is_reused(self):
        self.finish()
        self.client = Client()
        self.finish()
        self.assertEqual(self.provider.gets.count(ISSUER + '/jwks'), 1)
        self.assertEqual(self.provider.gets.count(ISSUER + '/.well-known/openid-configuration'), 1)


class JitTests(OidcTestCase):
    env = {'CVENGINE_OIDC_CREATE_USERS': '1'}

    def test_a_new_person_gets_a_user_without_a_password_or_access(self):
        self.finish(email='bob@example.com', sub='sub-bob')
        bob = User.objects.get(username='bob@example.com')
        self.assertEqual(self.signed_in(), str(bob.pk))
        self.assertFalse(bob.has_usable_password())
        self.assertFalse(bob.is_staff or bob.is_superuser)
        self.assertTrue(AuditLog.objects.filter(action='account.oidc_created', target='bob@example.com').exists())
        self.assertTrue(OidcIdentity.objects.filter(user=bob, subject='sub-bob').exists())

    def test_jit_still_needs_a_verified_email_in_an_allowed_domain(self):
        with mock.patch.dict(os.environ, {'CVENGINE_OIDC_ALLOWED_DOMAINS': 'example.org'}):
            self.finish(email='bob@example.com', sub='sub-bob')
        self.assertFalse(User.objects.filter(username='bob@example.com').exists())


class LoginPageTests(OidcTestCase):
    def test_the_button_shows_beside_the_password_form(self):
        page = self.client.get('/login/')
        self.assertContains(page, 'href="/login/oidc/"')
        self.assertContains(page, 'Sign in with single sign-on')
        self.assertContains(page, 'name="password"')

    def test_the_button_label_is_a_setting(self):
        with mock.patch.dict(os.environ, {'CVENGINE_OIDC_BUTTON_LABEL': 'Sign in with Okta'}):
            self.assertContains(self.client.get('/login/'), 'Sign in with Okta')

    def test_without_settings_there_is_no_button_and_the_routes_are_404(self):
        with mock.patch.dict(os.environ, {'CVENGINE_OIDC_ISSUER': ''}):
            self.assertNotContains(self.client.get('/login/'), '/login/oidc/')
            self.assertEqual(self.client.get('/login/oidc/').status_code, 404)
            self.assertEqual(self.client.get('/login/oidc/callback/').status_code, 404)

    def test_an_http_issuer_does_not_turn_sign_on_on(self):
        with mock.patch.dict(os.environ, {'CVENGINE_OIDC_ISSUER': 'http://idp.example.com'}):
            self.assertFalse(oidc.enabled())


class HiddenPasswordTests(OidcTestCase):
    env = {'CVENGINE_OIDC_HIDE_PASSWORD_LOGIN': '1'}

    def test_the_form_is_hidden_and_kept_at_the_break_glass_address(self):
        self.assertNotContains(self.client.get('/login/'), 'name="password"')
        self.assertContains(self.client.get('/login/?password=1'), 'name="password"')

    def test_only_an_app_admin_may_sign_in_with_a_password(self):
        response = self.client.post('/login/', {'username': 'alice', 'password': 'pw-alice-123'})
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(self.signed_in())
        self.assertTrue(AuditLog.objects.filter(action='account.password_login_refused', target='alice').exists())
        User.objects.create_superuser('root', 'root@example.com', 'pw-root-123')
        response = self.client.post('/login/', {'username': 'root', 'password': 'pw-root-123'})
        self.assertEqual(response.status_code, 302)
        self.assertIsNotNone(self.signed_in())


class SessionTests(OidcTestCase):
    def test_a_single_sign_on_session_is_not_sent_to_enrol_totp_or_change_a_temporary_password(self):
        from dashboard.models import Org, OrgMembership, UserProfile
        org = Org.objects.create(name='Strict', slug='strict', require_mfa=True)
        OrgMembership.objects.create(user=self.user, org=org, role='audit')
        UserProfile.objects.update_or_create(user=self.user, defaults={'must_change_password': True, 'onboarded': True})
        password = Client()
        password.post('/login/', {'username': 'alice', 'password': 'pw-alice-123'})
        self.assertEqual(password.get('/cve/').status_code, 302)  # the password session is held to both rules as before
        self.finish()
        response = self.client.get('/cve/')
        self.assertNotIn('/cve/account', response.get('Location', ''))


class LinkCommandTests(OidcTestCase):
    def test_an_admin_links_lists_and_unlinks_a_provider_account(self):
        out = io.StringIO()
        call_command('oidc_link', 'alice', '--subject', 'sub-xyz', stdout=out)
        self.assertTrue(OidcIdentity.objects.filter(user=self.user, issuer=ISSUER, subject='sub-xyz').exists())
        self.assertTrue(AuditLog.objects.filter(action='account.oidc_linked', detail__via='admin').exists())
        with self.assertRaises(CommandError):
            call_command('oidc_link', 'alice', '--subject', 'sub-xyz', stdout=out)
        call_command('oidc_link', 'alice', '--list', stdout=out)
        self.assertIn('sub-xyz', out.getvalue())
        call_command('oidc_link', 'alice', '--unlink', '--subject', 'sub-xyz', stdout=out)
        self.assertFalse(OidcIdentity.objects.exists())
        self.assertTrue(AuditLog.objects.filter(action='account.oidc_unlinked').exists())

    def test_an_admin_link_signs_in_with_email_matching_off(self):
        call_command('oidc_link', 'alice', '--subject', 'sub-alice', stdout=io.StringIO())
        with mock.patch.dict(os.environ, {'CVENGINE_OIDC_MATCH_EMAIL': '0'}):
            self.finish(email='alice@another.example.com')
        self.assertEqual(self.signed_in(), str(self.user.pk))
