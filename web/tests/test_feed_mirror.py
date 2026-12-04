"""The feed mirror (cveFeed.feed_mirror): a file is taken from the mirror only when the signed manifest verifies, is current and the file's
size and sha256 match; anything else reads the original source (or nothing, with CVENGINE_FEED_MIRROR_ONLY) and opens one admin alert."""
import base64
import gzip
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone as dt_timezone
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from django.test import SimpleTestCase, TestCase

from cveFeed import feed_mirror, intel, seed
from cveFeed.models import AdminAlert

BASE = 'https://mirror.example.test/feed/'
KEV = json.dumps({'vulnerabilities': [{'cveID': 'CVE-2021-44228', 'vendorProject': 'Apache', 'product': 'Log4j2',
                                       'vulnerabilityName': 'Log4Shell', 'dateAdded': '2021-12-10'}]}).encode()
UPSTREAM_KEV = json.dumps({'vulnerabilities': [{'cveID': 'CVE-2099-0001', 'vendorProject': 'Acme', 'product': 'Widget',
                                                'vulnerabilityName': 'Widget', 'dateAdded': '2026-10-01'}]}).encode()


class Resp:
    def __init__(self, status=200, body=b'', headers=None):
        self.status_code, self.body, self.headers = status, body, headers or {}

    def iter_content(self, size):
        yield self.body

    def raise_for_status(self):
        if self.status_code != 200:
            raise OSError(f'HTTP {self.status_code}')

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Mirror:
    """A mirror and the original sources behind one fake ``get``; records every URL asked and the headers sent."""

    def __init__(self, files, key=None, age=timedelta(hours=1), sign_with=None, tamper=None):
        self.key = key or Ed25519PrivateKey.generate()
        self.objects, entries = {}, {}
        for name, body in files.items():
            digest = hashlib.sha256(body).hexdigest()
            self.objects['objects/' + digest] = body
            entries[name] = {'path': 'objects/' + digest, 'sha256': digest, 'bytes': len(body)}
        generated = (datetime.now(dt_timezone.utc) - age).isoformat()
        self.manifest = json.dumps({'format': 1, 'generated_at': generated, 'files': entries}).encode()
        self.sig = base64.b64encode((sign_with or self.key).sign(self.manifest))
        for name in tamper or ():
            self.objects[entries[name]['path']] = b'not what was signed'
        self.asked, self.sent = [], {}

    def public(self):
        return base64.b64encode(self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()

    def get(self, url, headers=None, **_kw):
        self.asked.append(url)
        self.sent[url] = headers or {}
        if url == BASE + 'manifest.json':
            return Resp(body=self.manifest)
        if url == BASE + 'manifest.sig':
            return Resp(body=self.sig)
        if url.startswith(BASE):
            path = url[len(BASE):]
            return Resp(body=self.objects[path]) if path in self.objects else Resp(status=404)
        if url == intel.SOURCES['cisa_kev']['url']:
            return Resp(body=UPSTREAM_KEV, headers={'ETag': '"up1"'})
        return Resp(status=404)


def env(mirror, **extra):
    return mock.patch.dict(os.environ, {'CVENGINE_FEED_MIRROR': BASE, 'CVENGINE_FEED_MIRROR_KEY': mirror.public(), **extra})


class MirrorSetup:
    def setUp(self):
        feed_mirror._cached.update(at=0.0, key=None, manifest=None)

    def open_alerts(self):
        return AdminAlert.objects.filter(code=feed_mirror.ALERT_CODE, resolved_at__isnull=True)


class IntelFromMirrorTests(MirrorSetup, TestCase):
    def test_a_signed_current_file_comes_from_the_mirror_and_the_source_is_not_asked(self):
        m = Mirror({'cisa_kev': KEV})
        with env(m):
            raw, etag, modified = intel.fetch_file('cisa_kev', get=m.get)
        self.assertEqual(raw, KEV)
        self.assertEqual(etag, 'mirror:' + hashlib.sha256(KEV).hexdigest())
        self.assertNotIn(intel.SOURCES['cisa_kev']['url'], m.asked)
        self.assertFalse(self.open_alerts().exists())

    def test_the_same_file_again_is_reported_unchanged_without_downloading_it(self):
        m = Mirror({'cisa_kev': KEV})
        with env(m):
            raw, etag, _ = intel.fetch_file('cisa_kev', etag='mirror:' + hashlib.sha256(KEV).hexdigest(), get=m.get)
        self.assertIsNone(raw)
        self.assertFalse([u for u in m.asked if '/objects/' in u])

    def check_falls_back(self, m, reason):
        with env(m):
            raw, etag, _ = intel.fetch_file('cisa_kev', etag='mirror:' + 'a' * 64, get=m.get)
        self.assertEqual(raw, UPSTREAM_KEV, reason)
        self.assertEqual(etag, '"up1"')
        self.assertNotIn('If-None-Match', m.sent[intel.SOURCES['cisa_kev']['url']], 'a mirror etag is never sent to the source')
        alert = self.open_alerts().get()
        self.assertIn(reason, alert.detail)
        self.assertIn('read from its original source', alert.detail)

    def test_a_manifest_signed_by_another_key_is_not_used(self):
        self.check_falls_back(Mirror({'cisa_kev': KEV}, sign_with=Ed25519PrivateKey.generate()), 'signature does not verify')

    def test_an_old_manifest_is_not_used(self):
        self.check_falls_back(Mirror({'cisa_kev': KEV}, age=timedelta(hours=40)), 'hours old')

    def test_a_file_that_does_not_match_the_signed_checksum_is_not_used(self):
        self.check_falls_back(Mirror({'cisa_kev': KEV}, tamper=['cisa_kev']), 'does not match the signed manifest')

    def test_a_file_the_mirror_does_not_carry_comes_from_the_source_with_no_alert(self):
        m = Mirror({'epss': gzip.compress(b'cve,epss,percentile\n')})
        with env(m):
            raw, etag, _ = intel.fetch_file('cisa_kev', get=m.get)
        self.assertEqual((raw, etag), (UPSTREAM_KEV, '"up1"'))
        self.assertFalse(self.open_alerts().exists(), 'a mirror may carry only some files')
        with env(m, CVENGINE_FEED_MIRROR_ONLY='1'), self.assertRaises(intel.SourceError):
            intel.fetch_file('cisa_kev', get=m.get)
        self.assertIn('does not carry cisa_kev', self.open_alerts().get().detail)

    def test_the_max_age_setting_is_read(self):
        m = Mirror({'cisa_kev': KEV}, age=timedelta(hours=40))
        with env(m, CVENGINE_FEED_MIRROR_MAX_AGE='48'):
            raw, _, _ = intel.fetch_file('cisa_kev', get=m.get)
        self.assertEqual(raw, KEV)

    def test_without_a_key_the_mirror_is_never_trusted(self):
        m = Mirror({'cisa_kev': KEV})
        with mock.patch.dict(os.environ, {'CVENGINE_FEED_MIRROR': BASE, 'CVENGINE_FEED_MIRROR_KEY': ''}):
            raw, _, _ = intel.fetch_file('cisa_kev', get=m.get)
        self.assertEqual(raw, UPSTREAM_KEV)
        self.assertIn('CVENGINE_FEED_MIRROR_KEY is not set', self.open_alerts().get().detail)

    def test_mirror_only_never_asks_the_original_source(self):
        m = Mirror({'cisa_kev': KEV}, tamper=['cisa_kev'])
        with env(m, CVENGINE_FEED_MIRROR_ONLY='1'), self.assertRaises(intel.SourceError):
            intel.fetch_file('cisa_kev', get=m.get)
        self.assertNotIn(intel.SOURCES['cisa_kev']['url'], m.asked)
        self.assertIn('not read from its original source either', self.open_alerts().get().detail)

    def test_the_next_good_read_resolves_the_alert(self):
        bad = Mirror({'cisa_kev': KEV}, tamper=['cisa_kev'])
        with env(bad):
            intel.fetch_file('cisa_kev', get=bad.get)
        self.assertTrue(self.open_alerts().exists())
        good = Mirror({'cisa_kev': KEV}, key=bad.key)
        with env(good):
            intel.fetch_file('cisa_kev', get=good.get)
        self.assertFalse(self.open_alerts().exists())

    def test_with_no_mirror_nothing_changes(self):
        m = Mirror({'cisa_kev': KEV})
        with mock.patch.dict(os.environ, {'CVENGINE_FEED_MIRROR': ''}):
            raw, etag, _ = intel.fetch_file('cisa_kev', get=m.get)
        self.assertEqual((raw, etag), (UPSTREAM_KEV, '"up1"'))
        self.assertFalse([u for u in m.asked if u.startswith(BASE)])


class SeedFromMirrorTests(MirrorSetup, TestCase):
    def seed_files(self, body=b'seed bytes', own_sha=None):
        own = json.dumps({'format': 1, 'sha256': own_sha or hashlib.sha256(body).hexdigest(), 'bytes': len(body), 'count': 0}).encode()
        return {'cve_seed': body, 'cve_seed_manifest': own}

    def fallback_session(self, body):
        manifest = {'format': 1, 'sha256': hashlib.sha256(body).hexdigest(), 'bytes': len(body)}
        return mock.Mock(get=lambda url, **kw: Resp(body=json.dumps(manifest).encode() if url.endswith('.manifest.json') else body))

    def test_the_signed_seed_is_used(self):
        m = Mirror(self.seed_files())
        with env(m), mock.patch('requests.get', m.get):
            path = seed.download_seed(session=self.fallback_session(b'upstream seed'))
        try:
            self.assertEqual(open(path, 'rb').read(), b'seed bytes')
        finally:
            os.unlink(path)
        self.assertFalse(self.open_alerts().exists())

    def test_a_seed_whose_own_manifest_disagrees_falls_back_to_the_seed_url(self):
        m = Mirror(self.seed_files(own_sha='0' * 64))
        with env(m), mock.patch('requests.get', m.get):
            path = seed.download_seed(session=self.fallback_session(b'upstream seed'))
        try:
            self.assertEqual(open(path, 'rb').read(), b'upstream seed')
        finally:
            os.unlink(path)
        self.assertIn('does not describe the signed seed', self.open_alerts().get().detail)

    def test_mirror_only_refuses_instead_of_falling_back(self):
        m = Mirror(self.seed_files(), age=timedelta(days=5))
        with env(m, CVENGINE_FEED_MIRROR_ONLY='1'), mock.patch('requests.get', m.get), self.assertRaises(ValueError):
            seed.download_seed(session=self.fallback_session(b'upstream seed'))

    def test_an_explicit_url_never_uses_the_mirror(self):
        m = Mirror(self.seed_files())
        with env(m), mock.patch('requests.get', m.get):
            path = seed.download_seed('https://example.test/cve-seed.jsonl.gz', session=self.fallback_session(b'upstream seed'))
        try:
            self.assertEqual(open(path, 'rb').read(), b'upstream seed')
        finally:
            os.unlink(path)
        self.assertFalse(m.asked)


class ManifestRulesTests(SimpleTestCase):
    def test_entries_with_an_unsafe_path_or_no_checksum_are_refused(self):
        key = Ed25519PrivateKey.generate()
        pub = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
        now = datetime.now(dt_timezone.utc).isoformat()
        for item in ({'path': '../etc/passwd', 'sha256': 'a' * 64, 'bytes': 1}, {'path': 'objects/x', 'sha256': 'nope', 'bytes': 1},
                     {'path': 'objects/x', 'sha256': 'a' * 64, 'bytes': 0}):
            body = json.dumps({'format': 1, 'generated_at': now, 'files': {'cisa_kev': item}}).encode()
            sig = base64.b64encode(key.sign(body))

            def get(url, **_kw):
                return Resp(body=body if url.endswith('manifest.json') else sig)
            with mock.patch.dict(os.environ, {'CVENGINE_FEED_MIRROR': BASE, 'CVENGINE_FEED_MIRROR_KEY': pub}):
                with self.assertRaises(feed_mirror.MirrorError):
                    feed_mirror.entry('cisa_kev', get=get)

    def test_a_manifest_dated_in_the_future_is_refused(self):
        key = Ed25519PrivateKey.generate()
        body = json.dumps({'format': 1, 'generated_at': (datetime.now(dt_timezone.utc) + timedelta(days=1)).isoformat(), 'files': {}}).encode()
        with mock.patch.dict(os.environ, {'CVENGINE_FEED_MIRROR': BASE}), self.assertRaises(feed_mirror.MirrorError):
            feed_mirror.verify_manifest(body, base64.b64encode(key.sign(body)).decode(), key.public_key())
