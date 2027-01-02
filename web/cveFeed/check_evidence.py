"""What is publicly known of one CVE beyond the feed's own sentence: the evidence a written check is made from, tested on and judged by.

The feed's text of a known exploited CVE is often one line ("Incorrect Authorization vulnerability allows Forceful Browsing"). A model that is given
only that cannot say what an affected host answers, and every draft built on it was refused for that. This module collects what the vendor and the
finders published, as text, and keeps it with the CVE (``CVEEvidence``): one pack per CVE, shared by the detection record, the writer of a check, the
writer of its fixture and the second reading, so all four argue from the same facts.

Where it comes from, and nothing else:

* the CVE List record: solution, workaround, configuration and exploitation text the feed leaves out;
* the GitHub advisory of the CVE, and the repository advisory or fixing commit a reference names;
* the references of the CVE that are on ``HOSTS``, a fixed list of vendors and research teams;
* the upstream nuclei template, when one exists that may not run as it is (``cveFeed.upstream_templates``).

The addresses are fixed or checked against a pattern, https only, redirects are not followed, a page is cut at ``PAGE`` characters. The text is third
party text: every prompt that carries it fences it as data, and no answer built on it runs before the deterministic gates. Nothing here touches a host
of the inventory, and nothing about one is sent: the requests name the CVE and the public page.
"""
import hashlib
import html
import json
import logging
import re
import time
from datetime import timedelta
from urllib.parse import urlsplit

from django.utils import timezone

logger = logging.getLogger(__name__)

HOSTS = frozenset((
    # vendors' security pages
    'www.drupal.org', 'security.paloaltonetworks.com', 'fortiguard.fortinet.com', 'support.broadcom.com', 'httpd.apache.org', 'tomcat.apache.org', 'grafana.com',
    'liferay.dev', 'movabletype.org', 'www.sixapart.jp', 'www.papercut.com', 'www.jetbrains.com', 'trust.barracuda.com', 'www.veeam.com', 'helpx.adobe.com',
    'www.onlyoffice.com', 'support.claris.com', 'confluence.atlassian.com', 'jira.atlassian.com', 'www.zyxel.com', 'sec.cloudapps.cisco.com', 'nginx.org',
    'www.openssh.com', 'www.php.net', 'wordpress.org', 'about.gitlab.com', 'www.jenkins.io', 'www.mitel.com', 'psirt.global.sonicwall.com', 'support.citrix.com',
    'forums.ivanti.com', 'www.exim.org', 'www.openssl.org', 'openssl-library.org', 'community.progress.com', 'www.manageengine.com', 'www.solarwinds.com',
    'www.vmware.com', 'my.f5.com', 'support.trellix.com', 'www.quantum.com', 'jvn.jp',
    # teams that publish how a flaw shows itself
    'labs.watchtowr.com', 'horizon3.ai', 'www.rapid7.com', 'www.huntress.com', 'slcyber.io', 'projectdiscovery.io', 'attackerkb.com', 'www.vulncheck.com',
    'blog.sicuranext.com', 'www.assetnote.io', 'www.openwall.com', 'seclists.org',
))
PAGE, TOTAL, SOURCES = 6000, 18000, 6  # characters of one source and of the whole pack, and how many sources it holds
FRESH = timedelta(days=7)              # a pack is read again after this, when the CVE is still undecided
TRY_AGAIN = timedelta(hours=2)         # after a try in which nothing could be read
MAX_PAGE_BYTES = 3_000_000
SECONDS = 60                           # one CVE's reading stops asking for more after this
RECORD_KEYS = ('solutions', 'workarounds', 'configurations', 'exploits', 'impacts')
_REPO_ADVISORY = re.compile(r'https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})/security/advisories/(GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})')
_COMMIT = re.compile(r'https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})/commit/([0-9a-f]{40})')
_TAGS = re.compile(r'(?i)<(script|style|svg|noscript|nav|header|footer|form)\b|<!--')
_TAG_ENDS = {name: re.compile(rf'(?i)</{name}\s{{0,20}}>') for name in ('script', 'style', 'svg', 'noscript', 'nav', 'header', 'footer', 'form')} | {None: re.compile('--!?>')}
_BREAK = re.compile(r'(?i)<(?:br|/p|/li|/h[1-6]|/tr|/div|/pre)[^>]*>')
_TAG = re.compile(r'<[^>]{1,2000}>')
# a passage worth keeping when a page is longer than it may be: what one asks, and what comes back
_TELLING = re.compile(r'(?i)\b(?:GET|HEAD|POST) /|/[a-z0-9_.-]+(?:/[a-z0-9_.-]+)+|HTTP/|status(?: code)? \d{3}|\b[1-5]\d\d (?:OK|Forbidden|Unauthorized|Not Found)|'
                      r'respon[sd]|endpoint|header|unauthenticated|version|detect|indicator|patched|vulnerable|fixed|\.(?:php|jsp|aspx|cgi|html?|json|xml)\b')


def _without_blocks(raw):
    """``raw`` without its scripts, menus, forms and comments. A block nobody closes is looked for once, so a page cannot make this slow."""
    out, at, open_for_good = [], 0, set()
    for found in _TAGS.finditer(raw):
        name = (found.group(1) or '').lower() or None
        if found.start() < at or name in open_for_good:
            continue
        end = _TAG_ENDS[name].search(raw, found.end())
        if end is None:
            open_for_good.add(name)
            continue
        out.append(raw[at:found.start()])
        at = end.end()
    return ' '.join([*out, raw[at:]])


def plain(raw):
    """The text of an HTML page, one paragraph a line, without its scripts, menus and forms."""
    text = _TAG.sub(' ', _BREAK.sub('\n', _without_blocks(raw)))
    lines = (' '.join(html.unescape(line).split()) for line in text.splitlines())
    return '\n'.join(line for line in lines if len(line) > 2)


def telling(text, limit=PAGE):
    """``text`` within ``limit`` characters: whole when it fits, else its passages that say what a host is asked and what it answers, in their order."""
    if len(text) <= limit:
        return text
    lines = text.splitlines()
    score = {i: len(_TELLING.findall(line[:2000])) for i, line in enumerate(lines)}
    keep, size = set(range(min(3, len(lines)))), sum(len(line[:600]) + 1 for line in lines[:3])
    for i in sorted(score, key=lambda i: (-score[i], i)):
        if score[i] and i not in keep and size + len(lines[i][:600]) + 1 <= limit:
            keep.add(i)
            size += len(lines[i][:600]) + 1
    return '\n'.join(lines[i][:600] for i in sorted(keep))[:limit]


def _fetch(url, get, accept='text/html'):
    """The text of a fixed or checked address, or ''. Never a redirect, never more than ``MAX_PAGE_BYTES``, never an error to the caller. ``get`` is ``_until``'s:
    a request that got no answer, or was refused for now, is counted there (``get.failed``), and its deadline holds while a slow page arrives too."""
    from cveFeed.intel import USER_AGENT
    try:
        resp = get(url, headers={'User-Agent': USER_AGENT, 'Accept': accept}, timeout=(5, 20), stream=True, allow_redirects=False)
        try:
            if resp.status_code in (403, 408, 425, 429) or resp.status_code >= 500:
                get.failed.append(url)
                return ''
            if resp.status_code != 200 or not re.match(r'(?i)(?:text/|application/(?:json|xhtml|xml|vnd\.github))', resp.headers.get('Content-Type') or 'text/plain'):
                return ''
            raw = b''
            for chunk in resp.iter_content(8192):
                raw += chunk
                if len(raw) > MAX_PAGE_BYTES:
                    return ''
                get.in_time()
            return raw.decode('utf-8', 'replace').replace('\x00', '')
        finally:
            resp.close()
    except Exception as exc:  # noqa: BLE001 - a page that is away is one source less
        get.failed.append(url)
        logger.info('evidence page not read (%s)', type(exc).__name__)
        return ''


def _until(get, deadline):
    """``get`` that asks for nothing more once the time is up: what was read until then is the pack. ``in_time`` raises when it is, ``failed`` holds what could
    not be read."""
    import requests

    def in_time():
        if time.monotonic() > deadline:
            raise TimeoutError('the time for this CVE is up')

    def call(*args, **kwargs):
        in_time()
        return (get or requests.get)(*args, **kwargs)
    call.in_time, call.failed = in_time, []
    return call


def _json(text):
    try:
        return json.loads(text) if text else None
    except ValueError:
        return None


def _from_record(cve, get):
    """What the CVE List record says beyond its description, each passage with its kind."""
    from cveFeed.intel import cve5_url
    doc = _json(_fetch(cve5_url(cve.cve_id), get, 'application/json'))
    containers = (doc or {}).get('containers') if isinstance(doc, dict) else None
    out, refs = [], []
    for box in [(containers or {}).get('cna') or {}, *((containers or {}).get('adp') or [])] if isinstance(containers, dict) else []:
        if not isinstance(box, dict):
            continue
        for key in RECORD_KEYS:
            for item in box.get(key) or []:
                values = [item.get('value')] + [d.get('value') for d in item.get('descriptions') or [] if isinstance(d, dict)] if isinstance(item, dict) else []
                out += [f'{key[:-1]}: {plain(v) if "<" in v else v}' for v in values if isinstance(v, str) and len(v) > 20]
        refs += [r.get('url') for r in box.get('references') or [] if isinstance(r, dict) and isinstance(r.get('url'), str)]
    return '\n'.join(dict.fromkeys(out)), refs


def _from_github(cve, urls, get):
    """``[(name, text)]``: the reviewed advisory of the CVE, the repository advisory and the fixing change its references name."""
    out = []
    for item in _json(_fetch(f'https://api.github.com/advisories?cve_id={cve.cve_id}', get, 'application/vnd.github+json')) or []:
        if isinstance(item, dict) and isinstance(item.get('description'), str):
            out.append(('GitHub advisory', item['description']))
            break
    for url in urls:
        found = _REPO_ADVISORY.fullmatch(url)
        if found and not out:
            doc = _json(_fetch('https://api.github.com/repos/{}/{}/security-advisories/{}'.format(*found.groups()), get, 'application/vnd.github+json'))
            if isinstance(doc, dict) and isinstance(doc.get('description'), str):
                out.append(('repository advisory', doc['description']))
    for url in urls:
        found = _COMMIT.fullmatch(url)
        if found:
            diff = _fetch('https://github.com/{}/{}/commit/{}.diff'.format(*found.groups()), get, 'text/plain')
            changed = '\n'.join(line for line in diff.splitlines() if re.match(r'(?:diff |@@|[-+])', line) and not re.search(r'(?i)/(?:tests?|docs?)/|changelog', line))
            if changed:
                out.append(('fixing change', changed))
                break
    return out


def _allowed(url):
    try:
        parts = urlsplit(url)
        return parts.scheme == 'https' and parts.hostname in HOSTS and parts.port in (None, 443) and not parts.username and not parts.password
    except ValueError:
        return False


def read(cve, get=None, failed=None):
    """Read the sources of one CVE now: ``[{source, url, text}]``, the whole within ``TOTAL`` characters. ``failed``, a list, receives the addresses that gave
    no answer: what is missing then was not looked at, which is not the same as not published."""
    from cvengine.ai_providers import clean_text
    from cveFeed import upstream_templates
    get = _until(get, time.monotonic() + SECONDS)
    get.failed = failed if failed is not None else get.failed
    record, more = _from_record(cve, get)
    urls = [r.get('url') if isinstance(r, dict) else r for r in cve.references or []] + more
    urls = list(dict.fromkeys(u for u in urls if isinstance(u, str) and len(u) < 500))[:20]
    found = [('upstream check', row.path, row.text)] if (row := upstream_templates.for_cve(cve.cve_id)) is not None and row.text else []
    found += [(name, '', text) for name, text in _from_github(cve, urls, get)]
    if record:
        found.append(('CVE record', '', record))
    for url in [u for u in urls if _allowed(u)][:SOURCES]:
        text = plain(_fetch(url, get))
        if len(text) > 200:  # a page a browser has to build says nothing here
            found.append(('reference', url, text))
    out, left = [], TOTAL
    for source, url, text in found[:SOURCES]:
        text = clean_text(telling(text, min(PAGE, left)), PAGE)
        if text and left > 200:
            out.append({'source': source, 'url': url[:500], 'text': text})
            left -= len(text)
    return out


def digest(sources):
    return hashlib.sha256(json.dumps(sources, sort_keys=True).encode()).hexdigest()[:16] if sources else ''


def gather(cve, get=None, now=None):
    """The pack of a CVE, read now when it has none or an old one. Called by the worker that decides the CVE, never by a page. Returns the row, or None when
    nothing could be read: an outage is not kept as "nothing published", and the next try comes ``TRY_AGAIN`` later. A pack that misses a source that did not
    answer is read again a day later."""
    from django.core.cache import cache

    from cveFeed.models import CVEEvidence
    now = now or timezone.now()
    row = stored(cve)
    if row is not None and row.read_at > now - FRESH:
        return row
    from cveFeed import upstream_templates
    if not upstream_templates.enabled() or cache.get(f'cvengine:evidence-away:{cve.pk}'):
        return row
    failed = []
    sources = read(cve, get, failed)
    if failed and not sources:  # everything is away today: what was read before stands
        cache.set(f'cvengine:evidence-away:{cve.pk}', 1, int(TRY_AGAIN.total_seconds()))
        return row
    if not sources and row is not None:
        CVEEvidence.objects.filter(pk=row.pk).update(read_at=now)
        return row
    read_at = now - FRESH + timedelta(days=1) if failed else now
    row, _made = CVEEvidence.objects.update_or_create(cve_entry=cve, defaults={'sources': sources, 'digest': digest(sources), 'read_at': read_at})
    cve.evidence = row
    return row


def stored(cve):
    return getattr(cve, 'evidence', None)


def refresh_upstream(cve, row):
    """An upstream template arrived after the pack was read: it becomes its first source, so a check that is written next knows it."""
    from cvengine.ai_providers import clean_text
    from cveFeed.models import CVEEvidence
    pack = stored(cve)
    if not row.text:
        return
    mine = {'source': 'upstream check', 'url': row.path, 'text': clean_text(telling(row.text), PAGE)}
    sources = [mine, *[s for s in (pack.sources if pack is not None else []) if s.get('source') != 'upstream check']][:SOURCES]
    # a pack made here only is read in full by the next ``gather``
    CVEEvidence.objects.update_or_create(cve_entry=cve, defaults={'sources': sources, 'digest': digest(sources), 'read_at': pack.read_at if pack is not None else timezone.now() - FRESH})


def product_answers(cve):
    """What is known of how the product answers, from cvENGINE's own catalogs: where it states its version. Facts of the product, never of a host."""
    from cveFeed import outside_checks
    known = outside_checks.entry(cve.cve_id)
    out = []
    if known:
        out.append({'product': known['label'], 'states_its_version': known['read_label'] or known['no_build'], 'limits': known['why']})
    row = getattr(cve, 'detection', None)
    for check in ((row.strategy if row is not None else None) or {}).get('remote_checks') or []:
        if check.get('kind') in ('http_probe', 'version_banner', 'script_version'):
            out.append({'check': check.get('kind'), 'description': check.get('description'), 'params': check.get('params')})
    return out[:8]


def parts(cve, upstream=True):
    """The fenced parts every question about a check of this CVE carries after the CVE itself: the detection record's own words, the advisory texts and what is
    known of the product's answers. Empty for a CVE nothing was collected for. ``upstream`` False leaves the upstream template out: the question what the hosts
    answer must not hold the matchers of the very check that is tested on it."""
    from cveFeed import ai_jobs, templategen
    out, row, pack = [], getattr(cve, 'detection', None), stored(cve)
    strategy = (row.strategy if row is not None else None) or {}
    words = {k: strategy.get(k) for k in ('summary', 'identify', 'exploit_precondition', 'true_positive_signs', 'false_positive_signs') if strategy.get(k)}
    if words:
        out.append(ai_jobs.fence('DETECTION_RECORD', templategen._clean_value(words, 600)))
    sources = [s for s in (pack.sources if pack is not None else None) or [] if upstream or s.get('source') != 'upstream check']
    if sources:
        out.append(ai_jobs.fence('ADVISORY_TEXTS', templategen._clean_value(sources, PAGE)))
    answers = product_answers(cve)
    if answers:
        out.append(ai_jobs.fence('PRODUCT_ANSWERS', templategen._clean_value(answers, 400)))
    return out
