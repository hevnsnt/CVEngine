"""The pages of a host that are stored already, read for a version before anybody is asked for it.

A finding keeps the page that gave it (``Vulnerability.response``, its first 8 KB), and the identity read keeps the front page of each port. Such a page may state
the very version a decision misses: the login page of TeamCity names its build, and the panel template that found it reads the product only. Three parts:

* **When a page was read** (``Collector``). A finding is one row for as long as it lives, so nothing said how old its page is. Each template result leaves a small
  dated row per host, port and path (``ProbeObservation``, probe ``finding-page``): the finding, the sha256 of its page, the address, the time, and when what the
  page says last changed. The page itself stays where it is. A page that was replaced since has another sha256 and is not read.
* **Reading it** (``read``, asked by ``cve_decision`` for the hosts that hide a version). With the CVE's own template, upstream's signed one or the installed one,
  when no hit of it is possible without a version it compared: its extractors take the version, and every other condition of its matchers must hold, so the page of
  another product gives nothing. Whether the version is an affected one is not asked here. It is stored as a reading of the product (``vsrc:panel``, in place of
  the row that says the product hides it), with the page and the time it was read, so the matching judges it for every CVE of the product. It is a version the
  page stated: never proof of a flaw.
* **Running a check again** (``rows_again``, ``answers_outdated``). What a check said of a host is out of date when a person scanned the host again since, or when
  what the page it asks for says changed since. A person's scan gives each waiting check one fresh run. After a changed page the once-a-day rule holds.

Nothing here sends a request or asks a model. The pages are hostile input: at most 8 KB of one is read, each pattern runs in an interpreter of its own that is ended
at ``templatefixture.REGEX_SECONDS``, one call reads at most ``MAX_HOSTS`` hosts and stops after ``SECONDS``, and what a page gave is remembered.
"""
import hashlib
import json
import logging
import re
import time
from collections import namedtuple
from datetime import timedelta
from urllib.parse import urlsplit

from django.core.cache import cache
from django.db.models import Max, Q
from django.utils import timezone
from django.utils.dateparse import parse_datetime

logger = logging.getLogger(__name__)

PROBE, KIND = 'finding-page', 'banner'  # the dated note of a finding's page: evidence, never a reading
MAX_PATHS = 20                   # pages noted for one host in one pass
MAX_HOSTS, SECONDS = 200, 20     # hosts one call reads for a CVE, and when it starts no further one
MAX_AGE = timedelta(days=7)      # an older page says nothing of today
SAME_ROUND = timedelta(days=1)   # a hint that the product hides its version, this close to the page, comes from another template of the same round
RECENT = timedelta(hours=24)     # a person's scan asks the waiting checks again for this long. After that the once-a-day rule does not hold them back anyway
KEEP_TEXT = 30 * 86400           # how long the text of an installed template is kept after a Sentinel sent it back
_LIKE_VERSION = re.compile(r'\d{1,9}(?:\.\d{1,9}){1,5}')
_TITLE = re.compile(r'<title[^>]{0,200}>([^<]{0,300})', re.I)

Page = namedtuple('Page', 'host port path at address status headers body whole')


# ----------------------------------------------------------------------------- what a page is

def _answer(raw):
    """``(status, headers, body)`` of a stored response, or None when it does not begin as one."""
    head, _, body = str(raw or '').replace('\r\n', '\n').partition('\n\n')
    lines = head.split('\n')
    first = re.match(r'HTTP/[\d.]{1,4} (\d{3})\b', lines[0])
    if not first:
        return None
    headers = {}
    for line in lines[1:41]:
        name, colon, value = line.partition(':')
        if colon and re.fullmatch(r'[A-Za-z0-9-]{1,60}', name):
            headers[name] = value.strip()[:500]
    return int(first.group(1)), headers, body


def _sha(text):
    return hashlib.sha256(str(text or '').encode('utf-8', 'replace')).hexdigest()


def _says(raw):
    """What a page says as far as a version check cares: its status, its title and the numbers that look like a version. A token or a clock on it is no change."""
    answer = _answer(raw)
    if answer is None:
        return ''
    from cveFeed.panel_versions import AFTER, pre_release
    title, body = _TITLE.search(answer[2]), answer[2]
    numbers = {found.group(0) + (' before release' if pre_release(body[found.end():found.end() + AFTER]) else '') for found in _LIKE_VERSION.finditer(body)}
    return _sha(json.dumps([answer[0], title.group(1).strip() if title else '', sorted(numbers)[:50]]))[:32]


def _asked(line):
    """``(port, path)`` of the page a template result was read from, or None: a plain GET, answered by the host itself (the URL is the last one of a redirect)."""
    request = str(line.get('request') or '')
    try:
        url = urlsplit(str(line.get('matched-at') or ''))
        port = url.port or (443 if url.scheme == 'https' else 80)
    except ValueError:
        return None
    if url.scheme not in ('http', 'https') or url.query or not request.startswith('GET ') or len(url.path) > 120:
        return None
    return port, url.path or '/'


# ----------------------------------------------------------------------------- when it was read

class Collector:
    """The dated notes of the pages one template pass brought, written per host when a chunk is in (``flush``). Never fatal: the findings stand without it. ``at``:
    when the pages were read, for a result that is filed later; a line may carry its own time (``read-at``)."""

    def __init__(self, at=None):
        self.at, self.pending = at, {}

    def offer(self, line, sub, vuln):
        """``vuln``: the finding as it was stored, whose response is the page."""
        name = sub.name.lower().rstrip('.') if sub is not None and sub.name else ''
        place = _asked(line) if name and vuln is not None and vuln.response else None
        if place is None or (urlsplit(str(line['matched-at'])).hostname or '').rstrip('.') != name or _answer(vuln.response) is None:
            return
        pages = self.pending.setdefault(sub.pk, (sub, {}))[1]
        if place in pages or len(pages) < MAX_PATHS:
            held = pages.get(place)
            if held is None or len(held[1].response) <= len(vuln.response):  # two findings of one page: the longer excerpt
                pages[place] = (str(line.get('ip') or ''), vuln, line.get('read-at') or self.at)

    def flush(self):
        from django.db import transaction
        pending, self.pending = self.pending, {}
        for sub, pages in pending.values():
            try:
                with transaction.atomic():
                    _note(sub, pages)
            except Exception:  # noqa: BLE001
                logger.exception('the pages of host %s could not be noted', sub.pk)


def _note(sub, pages):
    from cveFeed import cve_decision, probes
    from cveFeed.models import ProbeObservation, sole_address
    now, project, host = timezone.now(), sub.target_domain.project_id, sub.name.lower().rstrip('.')
    held = {(row.port, row.product): row for row in ProbeObservation.objects.filter(project_id=project, host=host, probe=PROBE)}
    alone, by_address, changed = sole_address(sub), {}, False
    for (port, path), (ip, vuln, at) in pages.items():
        at, before, says = min(at or now, now), held.get((port, path)), _says(vuln.response)
        if before is not None and before.observed_at > at:
            continue  # a result that is filed hours later: what was read since stands
        was = before.evidence if before is not None and isinstance(before.evidence, dict) else {}
        same = was.get('says') == says
        changed = changed or not same
        evidence = {'finding': vuln.pk, 'sha256': _sha(vuln.response), 'says': says, 'changed_at': was.get('changed_at') if same else at.isoformat()}
        by_address.setdefault(ip or alone, []).append({**probes._observation(KIND, path, source='nuclei', port=port, url=path, evidence=evidence), 'observed_at': at})
    for address, notes in by_address.items():
        probes.record(project, sub.target_domain_id, host, PROBE, notes, now=now, existing=[row for row in held.values()], address=address)
    if changed:
        _read_again(sub)
        cve_decision.page_changed(project, host, now)


def _pages(project_id, hosts, paths):
    """``{host: [Page]}``, newest first: the stored pages of these hosts at one of ``paths``, each from the row it is stored in and only while that is the text the note
    was written for."""
    from agentapi import sentinel_broker
    from cveFeed import web_identity
    from cveFeed.models import ProbeObservation
    from cveFeed.nuclei_fp import MAX_EVIDENCE
    from startScan.models import Vulnerability
    since, out = timezone.now() - MAX_AGE, {}
    rows = ProbeObservation.objects.filter(project_id=project_id, host__in=list(hosts), observed_at__gte=since)
    notes = list(rows.filter(probe=PROBE, product__in=list(paths)))
    findings = Vulnerability._base_manager.in_bulk([n.evidence.get('finding') for n in notes if isinstance(n.evidence, dict) and n.evidence.get('finding')])
    for note in notes:
        found = findings.get(note.evidence.get('finding')) if isinstance(note.evidence, dict) else None
        if found is None or _sha(found.response) != note.evidence.get('sha256') or (found.not_seen_at and found.not_seen_at > note.observed_at):
            continue
        answer = _answer(found.response)
        if answer is not None:
            out.setdefault(note.host, []).append(Page(note.host, note.port, note.product, note.observed_at, note.address, *answer,
                                                          len(found.response) < min(MAX_EVIDENCE, sentinel_broker.MAX_EVIDENCE)))  # a Sentinel's result is cut earlier
    kept = {'/': 'front', web_identity.ERROR_PATH: 'error_page'}
    for row in rows.filter(probe=web_identity.ANSWER_PROBE) if set(paths) & set(kept) else ():
        evidence = row.evidence if isinstance(row.evidence, dict) else {}
        for path in set(paths) & set(kept) if not (evidence.get('leads_away') or evidence.get('unplaced')) else ():
            page = evidence.get(kept[path])
            if isinstance(page, dict) and page.get('status') and page.get('text'):
                headers = {str(k): str(v)[:500] for k, v in list((page.get('headers') or {}).items())[:30]}
                out.setdefault(row.host, []).append(Page(row.host, row.port, path, row.observed_at, row.address, int(page['status']), headers,
                                                         str(page['text'])[:MAX_EVIDENCE], not page.get('cut')))
    return {host: sorted(pages, key=lambda p: p.at, reverse=True) for host, pages in out.items()}


# ----------------------------------------------------------------------------- the template that reads it

def _text_key(sha256):
    return f'cvengine:installed-template:{sha256}'


def keep_text(sha256, text):
    """Keep the text of an installed template a Sentinel sent back with its result: this server holds no copy of the release. Only the very file of the index."""
    if text and len(text) <= 200_000 and hashlib.sha256(text.encode('utf-8')).hexdigest() == sha256:
        cache.set(_text_key(sha256), text, KEEP_TEXT)


def templates_of(cve, project_id):
    """``[(template id, text)]`` of the checks of the CVE whose every hit compares a version: the one that runs when it is upstream's or of the installed release, and
    a file upstream signed that is still being validated. An AI-written check is none: nobody but its writer says what its patterns read."""
    from cveFeed import templategen, upstream_templates, validation
    path, out = validation.resolve_template(cve.cve_id, project_id)[0], {}
    relative = templategen.installed_relative(path) if path else None
    if relative is not None:
        from cvengine_scanner import template_index
        text = cache.get(_text_key((template_index.entry_for(relative) or {}).get('sha256')))
        if text:
            out[cve.cve_id] = text
    copy = upstream_templates.copy_at(path)
    if copy is None:
        row = upstream_templates.for_cve(cve.cve_id)
        copy = row.draft if row is not None and row.draft is not None and row.draft.status == 'draft' else None
    if copy is not None and not upstream_templates.official_problem(copy):
        out[copy.template_id] = copy.yaml
    return [(name, text) for name, text in out.items() if templategen.version_compared(text)]


def _blocks(text):
    """``[(paths, block)]`` of the plain GET requests of a template below the address of the site."""
    from cveFeed.safeyaml import load_template
    doc = load_template(text)
    out = []
    for block in [b for key in ('http', 'requests') for b in (doc.get(key) or []) if isinstance(b, dict)]:
        if block.get('raw') or block.get('body') or str(block.get('method') or 'GET').upper() != 'GET':
            continue
        paths = [str(p).removeprefix('{{BaseURL}}') or '/' for p in block.get('path') or [] if str(p).startswith('{{BaseURL}}')]
        out.append(([p for p in paths if p.startswith('/') and not set('{}?#') & set(p)], block))
    return out


def paths_of(text):
    try:
        return {p for paths, _block in _blocks(text) for p in paths}
    except Exception:  # noqa: BLE001 - a shape this does not read asks for no page here
        return set()


def read_page(text, page):
    """What the template ``text`` reads on ``page``: ``{'version', 'distro'}``, ``{'version': ''}`` when everything but the version is there (``unsure``: a
    version is there, and which release it is cannot be said), or None when this is not the page it looks for, or nothing can be said."""
    from cveFeed import templatefixture, templategen
    from cveFeed.panel_versions import version_of
    key = f'cvengine:stored-page-2:{_sha(text)[:24]}:{_sha(json.dumps([page.path, page.status, page.headers, page.body, page.whole]))[:40]}'
    kept = cache.get(key)
    if kept is not None:
        return kept[0]
    answer, out = {'status': page.status, 'headers': page.headers, 'body': page.body}, None
    try:
        for paths, block in _blocks(text):
            if page.path in paths:
                out = _read_block(block, answer, templatefixture, templategen, version_of, page.whole)
                break
    except Exception as exc:  # noqa: BLE001 - a hostile page, or a field of an unexpected shape: nothing was read
        logger.debug('a stored page could not be read: %s', exc)
    if out is not None and not out['version'] and not out.get('unsure') and not page.whole:
        out = None  # the page went on: what is missing may stand further down
    cache.set(key, [out], int(MAX_AGE.total_seconds()))
    return out


def _in_part(value, after, whole):
    """Whether ``value``, which a pattern took from a page, is not the release it looks like: the page goes on with more of the version or with the mark of a build
    before the release (``panel_versions.goes_on``), or was cut so close behind it that such a mark may have stood there."""
    from cveFeed.panel_versions import AFTER, goes_on, pre_release
    number = re.match(r'\s*[vV]?\d+(?:\.\d+)*', value)
    rest = value[number.end():] if number else ''
    return (pre_release(rest + after) if rest else goes_on(after)) or (not whole and len(after) < min(AFTER, 40))


def _read_block(block, answer, templatefixture, templategen, version_of, whole=True):
    parts, names, taken = templatefixture._parts(answer), {}, {}
    for item in block.get('extractors') or []:
        name, group = item.get('name'), int(item.get('group') or 0)
        text = parts.get(str(item.get('part') or '').lower())
        if not isinstance(name, str) or item.get('type') != 'regex' or text is None:
            continue
        found = [hit for pattern in item.get('regex') or [] for hit in templatefixture.taken(str(pattern), text, group)]
        if str(item.get('part')).lower() == 'header':  # a header ends with its line, and the headers are never what was cut
            found = [[value, re.split(r'[\r\n]', after, maxsplit=1)[0] + '\n' + ' ' * 40] for value, after in found]
        names.setdefault(name, found[0][0] if found else '')
        taken.setdefault(name, []).extend(found)
    matchers = [m for m in block.get('matchers') or [] if isinstance(m, dict) and not m.get('internal')]
    compared = {name for m in matchers for e in m.get('dsl') or [] for call in re.findall(r'compare_versions\(([^,()]{1,120}),', str(e))
                for name in re.findall(r'[A-Za-z_]\w*', call)} & set(names)
    if len(compared) != 1 or not matchers:
        return None
    known = templatefixture._names([answer], answer, names)
    held = [templatefixture._dsl(m, known, {'compare_versions': lambda *_args: True}) if str(m.get('type', '')).lower() == 'dsl' else templatefixture._one(m, answer, parts)
            for m in matchers]
    if not (all(held) if str(block.get('matchers-condition', 'or')).lower() == 'and' else any(held)):
        return None
    found = taken[compared.pop()]
    if not found:
        return {'version': ''}
    versions = {version_of(value) for value, _after in found}
    if len(versions) != 1 or '' in versions or any(_in_part(value, after, whole) for value, after in found):
        return {'version': '', 'unsure': True}  # two versions on one page, a part of one, or a build before the release: which it is, is not known
    version = versions.pop()
    response = f"{parts['header']}\r\n{answer['body']}"
    return {'version': version, 'distro': templategen.answer_distro({'hit': {'response': response, 'extracted-results': [version]}})}


# ----------------------------------------------------------------------------- reading it

def read(cve, project_id, hosts, now=None, clock=time.monotonic):
    """Read the version of ``hosts``, which hide it from the decision on ``cve``, from the pages that are stored. Returns how many hosts have one now."""
    now, began = now or timezone.now(), clock()
    checks = [(name, text, paths_of(text)) for name, text in templates_of(cve, project_id)]
    paths = set().union(*(p for _name, _text, p in checks)) if checks else set()
    hosts = [h.lower().rstrip('.') for h in hosts][:MAX_HOSTS]
    pages = _pages(project_id, hosts, paths) if paths and hosts else {}
    if not pages:
        return 0
    from cveFeed.cve_decision import _current_ids
    from startScan.models import Subdomain
    done, ids = 0, _current_ids(project_id, set(pages))
    for sub in Subdomain.objects.filter(pk__in=ids.values()).select_related('target_domain', 'scan_history'):
        if clock() - began > SECONDS:
            break
        for page in pages.get(sub.name.lower().rstrip('.'), ()):
            name, got = next(((name, got) for name, text, wanted in checks if page.path in wanted for got in [read_page(text, page)] if got), ('', None))
            if got is None:
                continue
            if got['version'] and _keep(sub, cve, dict((n, t) for n, t, _p in checks)[name], name, page, got, now):
                done += 1
            break  # the newest page of the product speaks: an older one is not asked when that hides the version
    return done


def _product(cve, text):
    """``(name, CPE prefix, spellings)`` of the product a template reads, when the CVE names that product, or None."""
    from cveFeed import nuclei_templates
    from cveFeed.correlation import _norm, name_matches_token
    from cveFeed.cve_decision import _product_names
    from cveFeed.safeyaml import load_template
    vendor, product, part = nuclei_templates.line_metadata({'info': load_template(text).get('info') or {}}, index={})
    token = _norm(product.replace('_', ' '))
    name = next((n for n in _product_names(cve) if token and (_norm(n) == token or name_matches_token(_norm(n), token))), '')
    return (name, nuclei_templates.cpe_prefix(vendor, product, part) if part in ('', 'a') else '', {token, _norm(name)}) if name else None


def _names_it(page, tokens):
    """Whether the page names the product itself. A pattern such as "Version 1.2" alone also fits the page of another one."""
    said = re.sub(r'[^a-z0-9]+', '', f"{page.body} {' '.join(page.headers.values())}".lower())
    return any(word and word in said for word in (re.sub(r'[^a-z0-9]+', '', t.lower()) for t in tokens))


def _keep(sub, cve, text, check, page, got, now, again=False):
    """Store what ``page`` states as a reading of its port. Not when the page came from another address or port than the product, when a version was read there since,
    or when another source states one (``panel_versions.superseded``). ``again``: the page had a version before, and the newer one takes its place whatever others state."""
    from cveFeed import panel_versions, probes, source_versions, tech_links, version_sources
    from cveFeed.correlation import _norm
    from cveFeed.models import ProbeObservation
    from startScan.models import SubdomainTechnology
    product = _product(cve, text)
    if product is None or not page.address or page.address not in {ip.address for ip in sub.ip_addresses.all()}:
        return False
    name, cpe, tokens = product
    host = sub.name.lower().rstrip('.')
    rows = [row for row in ProbeObservation.objects.filter(project_id=sub.target_domain.project_id, host=host, kind='version', outcome__in=('found', 'hidden'))
            if panel_versions._same(_norm(row.product), tokens)]
    ports = {row.port for row in rows if row.port}
    here = [row for row in rows if row.port in (0, page.port)]
    if (ports and page.port not in ports) or any(row.observed_at > page.at + (timedelta(0) if row.version else SAME_ROUND) for row in here):
        return False
    if not _names_it(page, tokens):
        return False
    label = next((row.product for row in here if row.probe == source_versions.PANEL_PROBE), name)
    reading = source_versions.product_reading(label, got['version'], source_versions.PANEL_SOURCE, url=page.path, cpe=f"{cpe}:{got['version']}" if cpe else '',
                                              evidence=f"{page.path} states {got['version']}, read {page.at:%Y-%m-%d %H:%M} UTC with the pattern of {check}")
    if not reading or reading.get('kind') != 'product' or (not again and panel_versions.superseded(sub, reading)):
        return False
    reading.update(read_at=page.at, **({'distribution': got['distro']} if got.get('distro') else {}))
    version_sources.store_readings(sub, source_versions.PANEL_PROBE, [reading], port=page.port, now=now)
    _place(sub, label, page, {'path': page.path, 'check': check, 'cve': cve.cve_id})
    if not any(row.probe == source_versions.PANEL_PROBE and not row.version and row.port != page.port for row in rows):
        # the product without a version, which the panel template linked, is the one that has a version now: beside it, it would read as a second copy that hides
        SubdomainTechnology.objects.filter(subdomain=sub, source=tech_links.PANEL, technology__name__iexact=label).delete()
        tech_links.forget(sub)
    probes.recorrelate(sub)
    return True


def _place(sub, label, page, source):
    """Write on the reading where it came from: the address, and the page that is read again when it changes."""
    from cveFeed import source_versions
    from cveFeed.models import ProbeObservation
    for row in ProbeObservation.objects.filter(project_id=sub.target_domain.project_id, host=sub.name.lower().rstrip('.'), probe=source_versions.PANEL_PROBE, kind='version',
                                               port=page.port, product=label):
        row.address, row.evidence = page.address[:64], {**(row.evidence if isinstance(row.evidence, dict) else {}), 'page': source}
        row.save(update_fields=['address', 'evidence'])


def _read_again(sub):
    """A page of ``sub`` changed: the versions read from one of its pages are read again there, with the template that read it or the one of the CVE that reads
    this page now (a copy gives way to the file of the next release, under another name). Another version takes its place. The version is taken back
    (``evidence.earlier`` keeps it) when the page names the product and states no version any more, one that cannot be told (``read_page``, ``unsure``), or, with no
    template at hand, when the old version is not on it: an old version never stands beside a newer page that says something else. A page of another address,
    one that is not the product's now, and one that was cut before the version say neither."""
    from cveFeed import identity_readings, panel_versions, probes, source_versions, version_sources
    from cveFeed.correlation import _norm
    from cveFeed.models import CVEEntry, ProbeObservation
    project, host = sub.target_domain.project_id, sub.name.lower().rstrip('.')
    here = {ip.address for ip in sub.ip_addresses.all()}
    rows = [row for row in ProbeObservation.objects.filter(project_id=project, host=host, probe=source_versions.PANEL_PROBE, kind='version', outcome='found', evidence__has_key='page')
            if isinstance(row.evidence.get('page'), dict)]
    for row in rows:
        source = row.evidence['page']
        page = next((p for p in _pages(project, [host], {source.get('path')}).get(host, ()) if p.port == row.port and p.at > row.observed_at), None)
        if page is None or (page.address and page.address not in here):
            continue
        cve = CVEEntry.objects.filter(cve_id=source.get('cve')).first()
        texts = sorted([(name, text) for name, text in (templates_of(cve, project) if cve else []) if page.path in paths_of(text)], key=lambda t: t[0] != source.get('check'))
        name, text, got = next(((name, text, got) for name, text in texts for got in [read_page(text, page)] if got), ('', '', None))
        if got is not None and got['version'] and (got['version'] == row.version or _keep(sub, cve, text, name, page, got, timezone.now(), again=True)):
            continue
        if got is None and not (all(_states_none(text, page) for _name, text in texts) if texts else page.status == 200 and not _still_there(row.version, page)):
            continue  # nothing certain
        product = _product(cve, text) if text else None
        if not _names_it(page, product[2] if product else {_norm(row.product)}):
            continue
        hidden = identity_readings.reading(row.product, source_versions.PANEL_SOURCE, url=page.path, cpe=str(row.evidence.get('cpe') or '').rpartition(':')[0],
                                           evidence=f'{page.path} names the product and no version that can be told, read {page.at:%Y-%m-%d %H:%M} UTC')
        version_sources.store_readings(sub, source_versions.PANEL_PROBE, [{**hidden, 'read_at': page.at}], port=row.port)
        _place(sub, row.product, page, source)
        panel_versions.bare_technology(sub, hidden)
        probes.recorrelate(sub)


def _still_there(version, page):
    """Whether the kept part of ``page`` holds ``version`` as a whole one."""
    from cveFeed.panel_versions import goes_on
    said = f"{' '.join(page.headers.values())} {page.body}"
    return any(not goes_on(said[found.end():found.end() + 300]) for found in re.finditer(rf'(?<![\d.]){re.escape(version)}', said))


def readings(project_id, rows):
    """``{host: reading}`` of the hosts of ``rows`` (``proof.cve_path``) whose version was read from a stored page. A host a stored reading ruled out is one of them
    when the page names the product of its closed match: that match keeps the version it was made with, or none."""
    from cveFeed import panel_versions, proof, source_versions
    from cveFeed.correlation import _norm
    from cveFeed.models import ProbeObservation
    version = {r['host'].lower().rstrip('.'): r.get('version') for r in rows if r.get('version') or r.get('state') == proof.RULED_OUT}
    closed = {r['host'].lower().rstrip('.'): _norm(r.get('product') or '') for r in rows if r.get('state') == proof.RULED_OUT}
    found = ProbeObservation.objects.filter(project_id=project_id, host__in=list(version), probe=source_versions.PANEL_PROBE, kind='version', outcome='found',
                                            evidence__has_key='page').order_by('host', '-port') if version else ()
    return {row.host: row for row in found if row.version == version.get(row.host) or (closed.get(row.host) and panel_versions._same(_norm(row.product), {closed[row.host]}))}


def words(row):
    """What a decision says of such a version: the page and the time are its source."""
    at = row.observed_at
    return f'{row.host}: {row.url} states {row.product} {row.version}, read on {at:%B} {at.day}, {at.year} at {at:%H:%M} UTC.'


# ----------------------------------------------------------------------------- a check whose answer is out of date

def _person_scans(project_id, hosts, now):
    """``{host: when the newest scan a person asked for ended}``, of the last day."""
    from agentapi.once_a_day import PERSON_TASK
    from cveFeed.cve_decision import RUNNING
    from startScan.models import Subdomain
    rows = Subdomain.objects.filter(target_domain__project_id=project_id, name__in=list(hosts), scan_history__stop_scan_date__gt=now - RECENT).exclude(
        scan_history__scan_status__in=RUNNING).filter(Q(scan_history__initiated_by__isnull=False) | Q(scan_history__tasks__contains=[PERSON_TASK]))
    return {name.lower(): at for name, at in rows.order_by().values_list('name').annotate(at=Max('scan_history__stop_scan_date'))}


def _page_changes(project_id, hosts, paths):
    """``{host: when what one of these pages says last changed}``."""
    from cveFeed.models import ProbeObservation
    out = {}
    rows = ProbeObservation.objects.filter(project_id=project_id, host__in=[h.lower() for h in hosts], probe=PROBE, product__in=list(paths)) if paths else ()
    for row in rows:
        at = parse_datetime(str(row.evidence.get('changed_at') or '')) if isinstance(row.evidence, dict) else None
        if at and at > out.get(row.host, at - RECENT):
            out[row.host] = at
    return out


def answers_outdated(cve, project_id, tested, now=None):
    """``{host: 'person' | 'page'}`` of the hosts whose answer of the CVE's check is out of date. ``tested``: ``{host: when it was given}``."""
    tested = {host: at for host, at in tested.items() if at}
    if not tested:
        return {}
    person = _person_scans(project_id, tested, now or timezone.now())
    pages = _page_changes(project_id, tested, set().union(set(), *(paths_of(text) for _name, text in templates_of(cve, project_id))))
    out = {}
    for host, at in tested.items():
        if person.get(host.lower(), at) > at:
            out[host] = 'person'
        elif pages.get(host.lower(), at) > at:
            out[host] = 'page'
    return out


def rows_again(rows, now=None):
    """``{pk: 'person' | 'page'}`` of the findings of CVE matches whose check is due again (``answers_outdated``): only of a CVE whose decision still waits for
    something on the project's hosts, and not when a validation was queued after the person's scan."""
    from cveFeed.models import CVEDecision, OnDemandValidation
    rows = [row for row in rows if row.match_id and row.match.subdomain_id and row.match.template_tested_at]
    if not rows:
        return {}
    waiting = set(CVEDecision.objects.filter(project_id__in={r.project_id for r in rows}, cve_entry_id__in={r.match.cve_entry_id for r in rows}, unknown__gt=0)
                  .values_list('project_id', 'cve_entry_id'))
    groups, out = {}, {}
    for row in rows:
        if (row.project_id, row.match.cve_entry_id) in waiting:
            groups.setdefault((row.project_id, row.match.cve_entry_id), []).append(row)
    for (project, _cve), mine in groups.items():
        why = answers_outdated(mine[0].match.cve_entry, project, {r.match.subdomain.name: r.match.template_tested_at for r in mine}, now)
        out.update({r.pk: why[r.match.subdomain.name] for r in mine if r.match.subdomain.name in why})
    if 'person' in out.values():
        scans = {}
        asked = dict(OnDemandValidation.objects.filter(match_id__in=[r.match_id for r in rows if out.get(r.pk) == 'person']).order_by('created_at').values_list('match_id', 'created_at'))
        for row in rows:
            if row.match_id in asked and out.get(row.pk) == 'person':
                if row.project_id not in scans:
                    scans[row.project_id] = _person_scans(row.project_id, [r.match.subdomain.name for r in rows if r.project_id == row.project_id], now or timezone.now())
                if asked[row.match_id] > scans[row.project_id][row.match.subdomain.name.lower()]:
                    del out[row.pk]
    return out


def _states_none(text, page):
    """Whether the whole page is there and none of the template's patterns finds anything on it: what it stated before, it does not state now."""
    from cveFeed import templatefixture
    parts = templatefixture._parts({'status': page.status, 'headers': page.headers, 'body': page.body})
    if page.status != 200 or not page.whole:
        return False
    try:
        return not any(templatefixture.taken(str(pattern), parts.get(str(item.get('part') or '').lower()) or '', int(item.get('group') or 0))
                       for paths, block in _blocks(text) if page.path in paths for item in block.get('extractors') or [] if item.get('type') == 'regex'
                       for pattern in item.get('regex') or [])
    except Exception:  # noqa: BLE001 - not known: the version stays
        return False


def _run_key(project_id, host, path, at):
    return f"cvengine:person-check:{_sha(json.dumps([project_id, host.lower(), str(path), at.isoformat()]))[:40]}"


def person_wants(path, hosts, project_id, take=False):
    """The ``hosts`` a person scanned again in the last day on which the check at ``path`` has not run since, when a decision still waits for its CVE. ``take``: it
    runs there now, so the next run is not a person's any more."""
    import os

    from cveFeed import templategen
    from cveFeed.models import CVEDecision
    stem = os.path.splitext(os.path.basename(str(path or '')))[0]
    cve_id = (templategen.revision_base(stem) or stem).upper()
    if project_id is None or not hosts or not CVEDecision.objects.filter(project_id=project_id, cve_entry__cve_id=cve_id, unknown__gt=0).exists():
        return set()
    scans = _person_scans(project_id, hosts, timezone.now())
    out = set()
    for host in hosts:
        at = scans.get(host.lower())
        if at and (cache.add(_run_key(project_id, host, path, at), 1, int(2 * RECENT.total_seconds())) if take else cache.get(_run_key(project_id, host, path, at)) is None):
            out.add(host)
    return out
