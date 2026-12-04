"""A signed mirror of the public data files cvENGINE downloads: the threat intelligence files and the CVE catalog seed.

An operator who runs many installs, or an install that may not reach the internet, points ``CVENGINE_FEED_MIRROR`` at one https location
that holds a copy of those files and ``CVENGINE_FEED_MIRROR_KEY`` at the mirror's Ed25519 public key. The mirror publishes:

- ``manifest.json``: ``{"format": 1, "generated_at": <ISO time>, "files": {<name>: {"path", "sha256", "bytes", ...}}}``, where a name is a
  threat intelligence source name (``cisa_kev``, ``epss``, ``metasploit``, ``exploit_db``, any file source in ``intel.SOURCES``) or
  ``cve_seed`` and ``cve_seed_manifest`` for the catalog seed and its manifest. ``path`` is relative to the mirror's base URL.
- ``manifest.sig``: the base64 Ed25519 signature of the exact bytes of ``manifest.json``.

A file is used only when the signature verifies with the configured key, the manifest is younger than ``CVENGINE_FEED_MIRROR_MAX_AGE`` hours
and the file's size and sha256 match its entry. A file the manifest does not list is read from its original source with no alert (a mirror
may carry only some files). Anything else (the mirror unreachable, a bad signature, an old manifest, a missing file or
a different checksum) means the file is read from its original source exactly as without a mirror, and one admin alert says the mirror was
not used and why; it is resolved by the next file the mirror serves. ``CVENGINE_FEED_MIRROR_ONLY=1`` never goes to the original sources for
these files (an install with no internet access): the failure is then the source's failure. Nothing is ever sent to the mirror.
"""
import base64
import binascii
import hashlib
import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone as dt_timezone

logger = logging.getLogger(__name__)

FORMAT = 1
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_SIG_BYTES = 4096
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_AGE_DEFAULT = 36
MANIFEST_TTL = 300  # seconds a verified manifest is reused within one process
ALERT_CODE = 'feed_mirror_unused'
ALERT_TITLE = 'The feed mirror was not used; files came from their original sources'
_NAME = re.compile(r'[a-z0-9_]{1,64}')
_PATH = re.compile(r'[A-Za-z0-9._/-]{1,300}')
_HEX = re.compile(r'[0-9a-f]{64}')

_lock = threading.Lock()
_cached = {'at': 0.0, 'key': None, 'manifest': None}


class MirrorError(Exception):
    """The mirror could not serve a file that can be trusted; the reason is safe to show an admin."""


class NotCarried(MirrorError):
    """The mirror's verified manifest does not list this file: a mirror may carry only some files, so this is not a fault of the mirror."""


def base_url():
    """The mirror's base URL (ending in ``/``), or '' when no mirror is configured."""
    url = os.environ.get('CVENGINE_FEED_MIRROR', '').strip()
    if not url:
        return ''
    return url if url.endswith('/') else url + '/'


def enabled():
    return bool(base_url())


def only():
    """``CVENGINE_FEED_MIRROR_ONLY``: never read these files from their original sources (only with a mirror configured)."""
    return enabled() and os.environ.get('CVENGINE_FEED_MIRROR_ONLY', '0').strip().lower() in ('1', 'on', 'true', 'yes')


def max_age():
    try:
        hours = int(os.environ.get('CVENGINE_FEED_MIRROR_MAX_AGE', MAX_AGE_DEFAULT))
    except ValueError:
        hours = MAX_AGE_DEFAULT
    return timedelta(hours=max(1, min(hours, 24 * 30)))


def public_key():
    """The configured Ed25519 public key; MirrorError when it is missing or not a raw 32 byte key in base64."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    raw = os.environ.get('CVENGINE_FEED_MIRROR_KEY', '').strip()
    if not raw:
        raise MirrorError('CVENGINE_FEED_MIRROR_KEY is not set, so the mirror cannot be verified')
    try:
        key = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        key = b''
    if len(key) != 32:
        raise MirrorError('CVENGINE_FEED_MIRROR_KEY is not a base64 Ed25519 public key (32 bytes)')
    return Ed25519PublicKey.from_public_bytes(key)


def _read(url, limit, get=None):
    import requests
    try:
        resp = (get or requests.get)(url, headers={'User-Agent': 'CVEngine feed mirror client (+https://github.com/hevnsnt/CVEngine)'},
                                     timeout=(10, 120), stream=True)
    except Exception as exc:  # noqa: BLE001 - any network failure is a mirror failure
        raise MirrorError(f'the mirror could not be reached ({type(exc).__name__})') from None
    try:
        if resp.status_code != 200:
            raise MirrorError(f'the mirror answered HTTP {resp.status_code} for {url.rsplit("/", 1)[-1]}')
        chunks, size = [], 0
        for chunk in resp.iter_content(1024 * 1024):
            size += len(chunk)
            if size > limit:
                raise MirrorError(f'{url.rsplit("/", 1)[-1]} on the mirror is larger than expected')
            chunks.append(chunk)
        return b''.join(chunks)
    except MirrorError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise MirrorError(f'the mirror read failed ({type(exc).__name__})') from None
    finally:
        resp.close()


def _parse_time(value):
    try:
        when = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=dt_timezone.utc)


def verify_manifest(body, signature, key, now=None):
    """The manifest object when ``signature`` (base64) is the key's signature of ``body`` and the manifest is current; MirrorError otherwise."""
    from cryptography.exceptions import InvalidSignature
    try:
        key.verify(base64.b64decode(signature.strip(), validate=True), body)
    except (InvalidSignature, binascii.Error, ValueError):
        raise MirrorError('the mirror manifest signature does not verify with CVENGINE_FEED_MIRROR_KEY') from None
    try:
        manifest = json.loads(body.decode('utf-8'))
    except ValueError:
        raise MirrorError('the mirror manifest is not JSON') from None
    if not isinstance(manifest, dict) or manifest.get('format') != FORMAT or not isinstance(manifest.get('files'), dict):
        raise MirrorError('the mirror manifest is not a format 1 manifest')
    generated = _parse_time(manifest.get('generated_at'))
    now = now or datetime.now(dt_timezone.utc)
    if generated is None:
        raise MirrorError('the mirror manifest states no time')
    if generated > now + timedelta(hours=1):
        raise MirrorError('the mirror manifest is dated in the future')
    if now - generated > max_age():
        hours = int((now - generated).total_seconds() // 3600)
        raise MirrorError(f'the mirror manifest is {hours} hours old (CVENGINE_FEED_MIRROR_MAX_AGE is {int(max_age().total_seconds() // 3600)})')
    return manifest


def manifest(get=None, now=None):
    """The mirror's verified, current manifest (reused for a few minutes in this process); MirrorError when there is none to trust."""
    base = base_url()
    if not base:
        raise MirrorError('no feed mirror is configured')
    key = public_key()
    with _lock:
        if get is None and _cached['manifest'] is not None and _cached['key'] == (base, os.environ.get('CVENGINE_FEED_MIRROR_KEY', '')) \
                and time.monotonic() - _cached['at'] < MANIFEST_TTL:
            found = _cached['manifest']
            verify_age = _parse_time(found.get('generated_at'))
            if verify_age and (now or datetime.now(dt_timezone.utc)) - verify_age <= max_age():
                return found
    body = _read(base + 'manifest.json', MAX_MANIFEST_BYTES, get)
    signature = _read(base + 'manifest.sig', MAX_SIG_BYTES, get).decode('ascii', errors='replace')
    found = verify_manifest(body, signature, key, now=now)
    if get is None:
        with _lock:
            _cached.update(at=time.monotonic(), key=(base, os.environ.get('CVENGINE_FEED_MIRROR_KEY', '')), manifest=found)
    return found


def entry(name, get=None, now=None):
    """The manifest entry for ``name``; MirrorError when the mirror does not carry it or the entry is not well formed."""
    files = manifest(get=get, now=now)['files']
    item = files.get(name)
    if not isinstance(item, dict):
        raise NotCarried(f'the mirror does not carry {name}')
    path, digest, size = item.get('path'), item.get('sha256'), item.get('bytes')
    if not (isinstance(path, str) and _PATH.fullmatch(path) and '..' not in path and not path.startswith('/')
            and isinstance(digest, str) and _HEX.fullmatch(digest) and isinstance(size, int) and 0 < size <= MAX_FILE_BYTES):
        raise MirrorError(f'the mirror entry for {name} is not well formed')
    return item


def fetch(name, have_sha256='', get=None, now=None):
    """``(bytes or None, sha256)`` of the mirror's copy of ``name``: None when it is the file whose sha256 the caller already has.
    MirrorError when the file cannot be trusted (signature, age, size or checksum)."""
    if not _NAME.fullmatch(name or ''):
        raise MirrorError('not a file name the mirror can carry')
    item = entry(name, get=get, now=now)
    if have_sha256 and have_sha256 == item['sha256']:
        return None, item['sha256']
    body = _read(base_url() + item['path'], item['bytes'], get)
    if len(body) != item['bytes'] or hashlib.sha256(body).hexdigest() != item['sha256']:
        raise MirrorError(f'{name} on the mirror does not match the signed manifest')
    return body, item['sha256']


def note_failure(name, reason, now=None):
    """Open (or refresh) the one admin alert that says the mirror was not used. A file the mirror does not carry is no failure unless
    ``CVENGINE_FEED_MIRROR_ONLY`` is on. Never raises."""
    if isinstance(reason, NotCarried) and not only():
        return None
    try:
        from django.utils import timezone

        from cveFeed import reviewer
        from cveFeed.models import AdminAlert
        now = now or timezone.now()
        detail = (f'The feed mirror at {base_url()} could not serve {name}: {str(reason)[:300]}. '
                  + ('CVENGINE_FEED_MIRROR_ONLY is on, so the file was not read from its original source either.' if only()
                     else 'The file was read from its original source instead, so nothing is missing; check that the mirror is being refreshed.'))
        digest = hashlib.sha1(f'{ALERT_CODE}|{name}|{reason}'.encode()).hexdigest()[:20]
        facts = {'file': name, 'reason': str(reason)[:300], 'mirror': base_url()}
        alert = AdminAlert.objects.filter(code=ALERT_CODE, resolved_at__isnull=True).first()
        if alert is None:
            return AdminAlert.objects.create(code=ALERT_CODE, severity='warning', title=ALERT_TITLE, detail=detail, facts=facts, digest=digest,
                                             first_seen=now, last_seen=now, **reviewer.carried_dismissal(ALERT_CODE, digest, 'warning', now))
        alert.detail, alert.facts, alert.digest, alert.last_seen = detail, facts, digest, now
        alert.save(update_fields=['detail', 'facts', 'digest', 'last_seen'])
        return alert
    except Exception:  # noqa: BLE001 - a report must not fail the feed
        logger.warning('feed mirror: could not record the alert', exc_info=True)
        return None


def note_success(now=None):
    """A file came from the mirror: resolve the alert. Never raises."""
    try:
        from django.utils import timezone

        from cveFeed.models import AdminAlert
        return AdminAlert.objects.filter(code=ALERT_CODE, resolved_at__isnull=True).update(resolved_at=now or timezone.now())
    except Exception:  # noqa: BLE001
        logger.warning('feed mirror: could not resolve the alert', exc_info=True)
        return 0
