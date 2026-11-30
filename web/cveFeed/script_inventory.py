"""The scripts each web page loads, by origin: a supply-chain inventory and an alert on a new third-party script source.

A Sentinel's screenshot browser (``web_screenshot``, contract 12) reports ``script_origins`` for each page: the ``scheme://host[:port]`` of every
script the page asked for, its own and third parties', whether or not the scope proxy then let the request through. This module keeps them as
``ProbeObservation`` rows (probe ``script-origins``, kind ``script-origin``, one per host, port and origin, with when it was first and last seen)
and raises ``HygieneFinding`` alerts:

* ``web_script_known_bad`` (high): a page loads script from a source known to have served malicious code to its users (the 2024 polyfill.io
  takeover and its sister CDNs).
* ``web_new_script_origin`` (medium): a page that already had an inventory started loading script from a third-party origin it never loaded
  before. A new script source is how a Magecart skimmer or a compromised tag manager arrives; a person confirms it was intended. The alert stays
  open for ``NEW_DAYS`` after the origin was first seen, then the origin is part of the page's baseline.

A page's first inventory is its baseline: nothing in it is \"new\". An origin is first party when its host is the page's host, one of the
project's target domains or under one, or shares the page host's last two labels. Nothing here connects anywhere.
"""
import logging
from datetime import timedelta
from urllib.parse import urlsplit

from django.utils import timezone

logger = logging.getLogger(__name__)

PROBE = 'script-origins'
KIND = 'script-origin'
NEW_DAYS = 14
MAX_ORIGINS = 60
# script sources known to have served malicious code to the sites that embed them (the polyfill.io takeover of June 2024 and the CDNs run by the
# same operator): any page still loading them is serving that code
KNOWN_BAD_HOSTS = ('polyfill.io', 'polyfill.com', 'bootcss.com', 'bootcdn.net', 'staticfile.org', 'staticfile.net', 'polyfill.cloud')


def origin_host(origin):
    try:
        return (urlsplit(str(origin)).hostname or '').lower().rstrip('.')
    except ValueError:
        return ''


def _under(host, base):
    return bool(base) and (host == base or host.endswith('.' + base))


def first_party(origin, page_host, domains=()):
    """Whether ``origin`` belongs to the page's own site: the same host, a project target domain or below it, or the same last two labels."""
    host = origin_host(origin)
    if not host:
        return False
    page_host = (page_host or '').lower().rstrip('.')
    if host == page_host or any(_under(host, d) for d in domains):
        return True
    return '.'.join(host.split('.')[-2:]) == '.'.join(page_host.split('.')[-2:])


def known_bad(origin):
    host = origin_host(origin)
    return any(_under(host, bad) for bad in KNOWN_BAD_HOSTS)


def clean(values):
    """The origins of a page result, kept as the contract states them (``http(s)://`` and at most 300 characters), at most ``MAX_ORIGINS``."""
    if not isinstance(values, list):
        return []
    out = []
    for value in values[:MAX_ORIGINS]:
        if isinstance(value, str) and value.startswith(('http://', 'https://')) and len(value) <= 300 and not any(c.isspace() for c in value) \
                and origin_host(value) and value.lower() not in out:
            out.append(value.lower())
    return out


def record(row, origins, now=None):
    """Store the script origins of one captured page (``row``: its HostScreenshot) and file or resolve the host's alerts. Returns the alerts open
    for the host. Never fatal."""
    from cveFeed import hygiene
    from cveFeed.models import ProbeObservation
    from targetApp.models import Domain
    now = now or timezone.now()
    try:
        origins = clean(origins)
        host = str(row.host).lower().rstrip('.')
        rows = ProbeObservation.objects.filter(project_id=row.project_id, host=host, probe=PROBE, kind=KIND, port=row.port)
        had_baseline = rows.exists()
        for origin in origins:
            obs = rows.filter(url=origin[:500]).first()
            if obs is None:
                ProbeObservation.objects.create(
                    project_id=row.project_id, domain_id=row.domain_id, host=host, probe=PROBE, kind=KIND, port=row.port, product=origin[:120],
                    url=origin[:500], outcome='found', confidence=1.0, source='sentinel:web_screenshot', first_seen=now, observed_at=now,
                    evidence={'origin': origin, 'baseline': not had_baseline, 'page': f'{row.scheme}://{host}:{row.port}'})
            else:
                ProbeObservation.objects.filter(pk=obs.pk).update(observed_at=now)
        domains = list(Domain.objects.filter(project_id=row.project_id).values_list('name', flat=True)[:500])
        current = list(ProbeObservation.objects.filter(project_id=row.project_id, host=host, probe=PROBE, kind=KIND, port=row.port, url__in=origins))
        found = evaluate(host, row.port, current, domains, now)
        domain = Domain.objects.get(pk=row.domain_id)
        hygiene.store_findings(domain, found, hosts={host}, owns=lambda check: check in ('web_new_script_origin', 'web_script_known_bad'))
        return len(found)
    except Exception:  # noqa: BLE001 - the picture stands without the inventory
        logger.exception('could not record the script origins of %s', getattr(row, 'host', row))
        return 0


def evaluate(host, port, observations, domains, now):
    """The alerts for one page from the origins it loads now (``observations``: their ProbeObservation rows)."""
    from cveFeed.hygiene import HIGH, MEDIUM, Finding
    bad = [o.url for o in observations if known_bad(o.url)]
    fresh = [o for o in observations if not (o.evidence or {}).get('baseline') and not first_party(o.url, host, domains)
             and o.first_seen >= now - timedelta(days=NEW_DAYS) and o.url not in bad]
    out = []
    where = f'{host}:{port}'
    if bad:
        out.append(Finding('web_script_known_bad', HIGH, f'{where} loads script from a source known to serve malicious code',
                           f'The page loads script from {", ".join(sorted(bad)[:5])}. That source served malicious code to the sites embedding it '
                           '(the polyfill.io takeover of 2024 and its sister CDNs). Remove the script tag, or self-host a reviewed copy.',
                           host, {'source': 'screenshot browser', 'origins': sorted(bad)[:20], 'page': where}))
    if fresh:
        names = sorted(o.url for o in fresh)
        out.append(Finding('web_new_script_origin', MEDIUM, f'{where} started loading script from a new third-party source',
                           f'The page now loads script from {", ".join(names[:5])}, which it did not load before. A new script source is how a '
                           'card skimmer or a compromised tag manager arrives: confirm the change was intended, and pin third-party scripts with '
                           'Subresource Integrity or a Content Security Policy.',
                           host, {'source': 'screenshot browser', 'origins': names[:20], 'page': where,
                                  'first_seen': min(o.first_seen for o in fresh).isoformat()}))
    return out
