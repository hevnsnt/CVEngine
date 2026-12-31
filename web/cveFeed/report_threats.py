"""This period's most important vulnerabilities, for an email report and for ``GET reporting/threats``: what was announced that reaches a host of the scope.

**Only what affects the scope is listed.** An item is kept when at least one current host of the scope's own projects is affected by it (``affects``); every
other announcement is left out, with no line about it, and a period where nothing is affected yields no items (each surface then says ``empty_sentence``).
Affected means:

- a CVE (a KEV addition or a new critical CVE): an open CVE match on the host (``matched``, which holds the ``confirmed`` ones). Correlation makes a match from
  a version inside the advisory's range, or, for a KEV CVE whose advisory has no version bound, from the product with a version read (a "version unknown"
  candidate); a check that reproduced it makes it confirmed. A host that runs the product with no version read (``product_only``) is a lead, never a match
  (``correlation``: naming a product says nothing about which of its advisories apply), so a CVE reached only that way is not listed;
- a Zero Wire briefing that names CVEs we hold: the same rule, through those CVEs;
- a Zero Wire briefing that names no CVE we hold: a host that runs a product its tags name (the only evidence such a briefing gives).

The items are ordered by real risk (``risk_key``): confirmed on a host by a check first, then a known exploited CVE with a match, then the other critical CVEs with a
match, then the briefings matched by product; more hosts first within each. Each item leads with its hosts (``hosts``, ``host_total``) and one plain sentence
of what to do (``action``); ``summary`` is one line, ``detail`` the longer text a page may fold away.

Two sources, both already stored (nothing is fetched or scanned here, and no AI model is asked anything):

1. **Zero Wire briefings** published in the period (``cveFeed.zero_wire``), newest first, when an App Admin has them on. Each shows the briefing's title (linked to
   it) and its own one-sentence summary, which is the action to take. The briefing's text is third-party data: it is clipped here and escaped where shown.
2. **CVEs** that CISA or VulnCheck added to their known exploited lists in the period, and CVEs published in the period with a CVSS of 9.0 or more and a public exploit or a
   high exploitation probability, that no briefing already covers. Their text is the stored summary, else the title and the start of the description.

Impact is two honest numbers, counted in distinct machines exactly as the Hosts page folds them (``counts.machines``: two names on the same addresses are one
host, and every copy of a name is the machine its chosen row is), so a card's number, the names its link lists and the Hosts page it opens agree:

- *N hosts match by version*: open CVE matches in the scope (not closed, not ruled out by the AI, not a false positive; ``confirmed`` of them reproduced by a check);
- *M more run <product>, version unknown*: hosts with a technology or open-port product the correlation machinery connects to the CVE (``tech_coverage.connect``) and
  no version read for it, that do not already match. A product with no version read can be neither ruled in nor out.

An archived host counts in neither: archiving closed its matches (``cveFeed.archive_closure``) and its products are not read (``counts.archived_host_q``).

A briefing that names CVEs we hold is counted through them (merged per host); one that names none is matched by its product tags, through the same product-name
aliases correlation uses, with a stop-list for class tags (RCE, Memory corruption, CMS, ...).

Everything filters by the scope's project ids explicitly, because it runs in a worker with no request scope.
"""
import os
import re
from collections import defaultdict
from datetime import datetime

from django.db.models import Q
from django.db.models.fields.json import KT

from cveFeed import closure, correlation, counts, kev_lists, mailer, report_data, tech_coverage
from cveFeed.report_data import clean
from cveFeed.source_versions import SHODAN_PROVIDER

TOP_DEFAULT, TOP_CEILING = 6, 12
HOSTS_KEPT = 25  # host names kept per entry (an email shows five); the entry's ``host_total`` is the real count
CANDIDATES = 200  # CVEs read for a period; every one is checked against the scope's hosts, so none that affects a host is missed for its rank
BRIEFINGS_READ = 50  # Zero Wire briefings of the period read (the feed publishes a few a week)
SUMMARY_LINE = 160  # characters of the one-line summary
TIERS = ('confirmed', 'kev', 'critical', 'product')  # the order of real risk (``risk_key``)
FALSE_POSITIVES = report_data.FALSE_POSITIVES
# tags of a briefing that name a kind of flaw, a layer or a family rather than a product: never matched against what runs on a host
STOP_TAGS = frozenset({
    'rce', 'remote code execution', 'memory corruption', 'use-after-free', 'heap overflow', 'buffer overflow', 'out-of-bounds', 'integer overflow', 'type confusion',
    'runtime', 'cms', 'web server', 'reverse proxy', 'proxy', 'http', 'http/2', 'http/3', 'tls', 'ssl', 'dns', 'rest api', 'api', 'sql injection', 'sqli', 'xss',
    'privilege escalation', 'authentication bypass', 'auth bypass', 'command injection', 'command execution', 'deserialization', 'sandbox escape', 'denial of service',
    'dos', 'information disclosure', 'path traversal', 'ssrf', 'csrf', 'supply chain', 'appliance', 'kernel', 'linux', 'windows', 'browser', 'library', 'framework',
    'language', 'database', 'cloud', 'container', 'vpn', 'firewall', 'zero-day', 'exploited', 'critical', 'patch', 'update'})
SENTENCE = re.compile(r'(?<=[.!?])\s+')


def top_limit():
    """How many entries an email's section holds (``CVENGINE_DIGEST_TOP_VULNS``, 1 to 12)."""
    try:
        return min(TOP_CEILING, max(1, int(os.environ.get('CVENGINE_DIGEST_TOP_VULNS', ''))))
    except ValueError:
        return TOP_DEFAULT


# --- what was announced ----------------------------------------------------------------------------------------------------------

def candidates(start, end):
    """The CVEs that are news in ``[start, end)``: CISA or VulnCheck added them to their lists in it, or they were published in it with a CVSS of 9.0 or more and a public
    exploit or a high exploitation probability. A CVE that only works from the host itself (``local_only``) is left out: it never matches a host from outside. KEV
    first, then CVSS, at most CANDIDATES."""
    from cveFeed.models import CVEEntry
    first, last = start.date().isoformat(), end.date().isoformat()
    qs = CVEEntry.objects.filter(local_only=False).annotate(cisa_added=KT('intel__kev__cisa_kev__added'), vulncheck_added=KT('intel__kev__vulncheck_kev__added'))
    added = Q(kev=True) & (Q(cisa_added__gte=first, cisa_added__lt=last) | Q(vulncheck_added__gte=first, vulncheck_added__lt=last))
    critical = Q(published_at__gte=start, published_at__lt=end, cvss__gte=9.0) & (Q(epss_reached=True) | Q(exploit_db=True))
    return list(qs.filter(added | critical).order_by('-kev', '-cvss', 'cve_id')[:CANDIDATES])


def _kev(cve):
    """The first KEV listing of ``cve`` that has detail: ``{added, ransomware, name, vendor, product}`` (empty when none)."""
    for entry in ((cve.intel or {}).get('kev') or {}).values():
        if isinstance(entry, dict):
            return entry
    return {}


def _kev_added(cve):
    added = [str(e.get('added') or '')[:10] for e in ((cve.intel or {}).get('kev') or {}).values() if isinstance(e, dict)]
    return max([a for a in added if a], default='')


def _short_date(iso):
    try:
        moment = datetime.strptime(iso[:10], '%Y-%m-%d')
    except ValueError:
        return ''
    return f'{moment:%b} {moment.day}'


# A sentence that only tells the reader to hurry (a feed's opening "Prioritize patching."), with nothing about the flaw: never shown as what a CVE is.
FILLER = re.compile(r'^\W*(prioriti[sz]e (patching|remediation|this|the (patch|update|fix))|patch (now|immediately|promptly|urgently|as soon as possible)'
                    r'|apply (the |all )?(available |latest )?(vendor\W?s? |security )?(patch(es)?|updates?|fix(es)?)( (now|immediately|promptly|urgently))?'
                    r'|update (now|immediately|promptly)|act (now|fast)|urgent( action)?( required)?|immediate action( is)? required|critical(ity)?: high)\W*$', re.I)
MIN_SENTENCE = 8  # characters a sentence has at least; a stub shorter than this says nothing


def plain_text(text, limit=320):
    """``text`` without its filler sentences (``FILLER``), at most ``limit`` characters; '' when nothing real is left, so a surface shows no box rather
    than a placeholder."""
    kept = [s.strip() for s in SENTENCE.split(clean(text or '', 2000)) if s.strip() and not FILLER.match(s.strip())]
    out = ' '.join(kept)
    return clean(out, limit) if len(out) >= MIN_SENTENCE else ''


def writeup(cve):
    """A short plain description of a CVE from what is stored: its summary, else the first two sentences of its title and description, at most 320 characters.
    Filler sentences are dropped (``plain_text``)."""
    if plain_text(cve.summary):
        return plain_text(cve.summary, 320)
    text = clean(f'{cve.title or ""}. {cve.original_description or ""}'.strip('. '), 2000)
    return plain_text(' '.join([s for s in SENTENCE.split(text) if not FILLER.match(s.strip())][:2]), 320)


def cve_title(cve):
    """The CVE's own plain title: its catalog title, else the name CISA gave it, else the first sentence of its description (never cut mid phrase)."""
    title = clean(cve.title or _kev(cve).get('name') or '', 200)
    if title and title.upper() != cve.cve_id.upper():
        return re.sub(r'^CVE-\d{4}-\d+:\s*', '', title)
    first = SENTENCE.split(clean(cve.original_description or '', 600))[0].strip()
    return clean(first, 200)


def cve_sentence(cve):
    """One plain sentence of what the flaw is, from cvENGINE's own CVE data (``writeup``), not repeating the title; '' when the catalog holds none."""
    title = cve_title(cve).rstrip('.').lower()
    for s in SENTENCE.split(writeup(cve)):
        s = s.strip()
        if s and s.rstrip('.').lower() != title and len(s) >= MIN_SENTENCE:
            s = clean(s, 240)
            return s if s[-1] in '.!?\u2026' else f'{s}.'

    return ''


def cve_info(cve):
    """What a surface prints about one CVE: ``{id, title, sentence, kev, exploit, remote_no_login, cvss}`` (``sentence`` '' when the catalog has none)."""
    return {'id': cve.cve_id, 'title': cve_title(cve), 'sentence': cve_sentence(cve), 'kev': bool(cve.kev), 'exploit': bool(cve.exploit_db),
            'remote_no_login': remote_no_login(cve.cvss_vector), 'cvss': cve.cvss}


def one_line(text, limit=SUMMARY_LINE):
    """The first sentence of ``text``, at most ``limit`` characters (cut at a word, with an ellipsis): the line a list shows before its reader opens the detail."""
    first = SENTENCE.split(clean(text or '', 1200))[0].strip()
    if len(first) > limit:
        first = first[:limit].rsplit(' ', 1)[0].rstrip(',;:(') + '\u2026'
    return first


def empty_sentence(period_word='week'):
    """What every surface says when nothing new in the period affects a host of the scope: one short true sentence, never a list of what does not."""
    return f'Nothing new this {period_word} affects your hosts.'


def _product(cve):
    kev = _kev(cve)
    if kev.get('product'):
        return clean(kev['product'], 40)
    for item in cve.affected or []:
        name = str(item.get('product') or item.get('package') or '').strip()
        if name:
            return clean(name, 40)
    return ''


# --- how many of your hosts ------------------------------------------------------------------------------------------------------

def _sightings(ids, machines=None):
    """``[(host key, normalised sighting)]``: every technology and open-port product of the scope's current hosts, each with the machine it was seen on
    (``machines``: ``counts.machines(ids)`` when the caller has it)."""
    from startScan.models import OPEN_PORT_STATES, Port, Subdomain
    machines = counts.machines(ids) if machines is None else machines
    current = (Subdomain._base_manager.filter(correlation.latest_scan_q()).filter(target_domain__project_id__in=list(ids))
               .filter(~counts.archived_host_q()).values('pk'))  # an archived host runs nothing anyone counts on
    seen, out = {}, []

    def add(sub_id, name, version, source, cpe):
        host = machines.of_row(sub_id)
        if host is None or not name:
            return
        key = (name, version, source, cpe)
        if key not in seen:
            seen[key] = tech_coverage.normalise_sighting(name, version, source=source, cpe=cpe)
        out.append((host, seen[key]))
    for sub_id, name, cpe in Subdomain.technologies.through.objects.filter(subdomain_id__in=current).values_list('subdomain_id', 'technology__name', 'cpe'):
        add(sub_id, name, '', 'tech', cpe or '')
    ports = Port.objects.filter(ports__ip_addresses__in=current, state__in=OPEN_PORT_STATES).exclude(product='').exclude(product__isnull=True)
    for sub_id, product, version, cpe in ports.values_list('ports__ip_addresses', 'product', 'version', 'cpe'):
        add(sub_id, product, version or '', 'port', cpe or '')
    return out


def impact(ids, cves, sightings=None, machines=None):
    """``{CVE id (the CVEEntry pk): {'matched': {host key}, 'confirmed': {host key}, 'product_only': {host key}}}`` for the scope's project ids (see the module text).
    A host key is a machine of ``counts.machines`` (``machines`` when the caller has it): the matches on two names of one machine, or on two copies of one name, are
    one host."""
    from cveFeed import proof
    from cveFeed.models import CVEMatch
    cves = list(cves)
    out = {c.id: {'matched': set(), 'confirmed': set(), 'product_only': set()} for c in cves}
    if not cves or not ids:
        return out
    rows = list(CVEMatch._base_manager.filter(cve_entry_id__in=list(out), subdomain__target_domain__project_id__in=list(ids)).filter(correlation.latest_scan_q('subdomain__'))
                .exclude(ai_verdict='not_affected').exclude(remediation_status__in=closure.CLOSED).exclude(triage__classification__in=FALSE_POSITIVES)
                .exclude(Q(evidence__has_key='reported_by') & Q(evidence__reported_by=SHODAN_PROVIDER))  # a Shodan InternetDB reading is a lead, never a host that matches (cveFeed.source_versions)
                .annotate(shown=proof.facet_expr())
                .values_list('cve_entry_id', 'subdomain_id', 'template_result', 'shown', 'id', 'evidence', 'version_in_range', 'distro_status',
                             'source', 'matched_product'))
    if machines is None and (rows or sightings is None):
        machines = counts.machines(ids)
    for cve_id, sub_id, result, shown, match_id, evidence, in_range, distro, source, product in rows:
        key = machines.of_row(sub_id)
        if key is None:
            continue
        out[cve_id]['matched'].add(key)
        proven = shown == 'proven'
        if proven:
            out[cve_id]['confirmed'].add(key)
        _note_match(out[cve_id].setdefault('detail', {}), key, match_id, proven, evidence, in_range, result, distro, source, product)
    index = correlation.build_product_index(cves)
    by_id = {c.id: c for c in cves}
    connected, unknown, versioned = {}, defaultdict(set), defaultdict(set)
    for host, s in (_sightings(ids, machines) if sightings is None else sightings):
        token = (s['name'], s['cpe'])
        if token not in connected:
            connected[token] = tech_coverage.connect(s['name'], s['cpe'], index, by_id)['cves']
        for cve_id in connected[token]:
            (versioned if s['version'] else unknown)[cve_id].add(host)
    for cve_id, row in out.items():
        row['product_only'] = unknown[cve_id] - versioned[cve_id] - row['matched']
    return out


MICROSOFT_WORDS = ('windows', '.net', 'iis', 'http.sys', 'microsoft', 'exchange', 'sharepoint')


def _note_match(detail, key, match_id, proven, evidence, in_range, result, distro, source, product):
    """Record one open match of a CVE on the machine ``key`` in ``detail`` (``{key: {ids, confirmed, likely, patch_unknown, microsoft}}``): the match ids
    a status control closes, whether a check proved it, whether it stands only on a version that cannot be read (``match_policy.is_version_unknown``,
    \"likely\") and whether only the patch level is unknown (``patch_level_unknown``), which a surface explains in one short sentence."""
    from cveFeed import match_policy
    row = detail.setdefault(key, {'ids': [], 'confirmed': False, 'likely': True, 'patch_unknown': True, 'microsoft': False})
    row['ids'].append(match_id)
    unknown = match_policy.is_version_unknown(evidence, in_range, result or '', distro or '')
    row['confirmed'] = row['confirmed'] or proven
    row['likely'] = row['likely'] and unknown and not proven
    row['patch_unknown'] = row['patch_unknown'] and unknown and match_policy.evidence_flag(evidence, match_policy.PATCH_FLAG)
    text = f'{source or ""} {product or ""}'.lower()
    row['microsoft'] = row['microsoft'] or source == 'windows' or any(w in text for w in MICROSOFT_WORDS)


def host_labels(ids, keys, raw=False, machines=None):
    """``{host key: {'host', 'project'}}`` for the host keys (machines of ``counts.machines``) that belong to the scope's projects ``ids``: the name the Hosts page
    shows for the machine (the target's own name, else the shortest of the names on its addresses) and its project's name. A key of another project is never
    labelled, whatever it says. ``raw`` adds ``name``: the name as stored, not clipped for display, for a link that must name the host exactly (the Overview's,
    ``cveFeed.overview.host_links``): one name per machine, the one the Hosts page lists it under, so the link opens as many hosts as the card counts."""
    from dashboard.models import Project
    allowed = {int(i) for i in ids}
    wanted = {}
    for key in keys:
        project, _, _rest = str(key).partition(':')
        if project.isdigit() and int(project) in allowed:
            wanted[key] = int(project)
    names = {}
    if wanted:
        machines = counts.machines(sorted(set(wanted.values()))) if machines is None else machines
        names = {k: machines.name(k) for k in wanted if machines.name(k)}
    projects = dict(Project._base_manager.filter(id__in=set(wanted.values())).values_list('id', 'name'))
    return {k: {'host': clean(names[k], 120), 'project': clean(projects.get(wanted[k], ''), 80), **({'name': names[k]} if raw else {})} for k in wanted if k in names}


def _entry_hosts(ids, entries, machines=None):
    """Give each entry ``hosts`` (at most HOSTS_KEPT of the hosts it affects, proven ones first, as ``{host, project, confirmed}``); ``host_total`` (how many) is set
    by ``top``."""
    picked = {}
    for e in entries:
        hosts = e['_hosts']
        found = hosts['affected']
        picked[id(e)] = (sorted(hosts['confirmed']) + sorted(found - hosts['confirmed']))[:HOSTS_KEPT]
    labels = host_labels(ids, {k for keys in picked.values() for k in keys}, machines=machines)
    for e in entries:
        confirmed = e['_hosts']['confirmed']
        rows = [{**labels[k], 'confirmed': k in confirmed} for k in picked[id(e)] if k in labels]
        e['hosts'] = sorted(rows, key=lambda r: (not r['confirmed'], r['project'].lower(), r['host'].lower()))


def _same_product(a, b):
    """Whether two product names are the same product: equal once normalised, or one is an alias of the other (``correlation.PRODUCT_ALIASES``)."""
    na, nb = correlation._norm(a), correlation._norm(b)
    if not na or not nb:
        return False
    return na == nb or nb in correlation.PRODUCT_ALIASES.get(na, ()) or na in correlation.PRODUCT_ALIASES.get(nb, ())


def category_products(categories):
    """The tags of a briefing that name a product, in order: every tag but the class tags of ``STOP_TAGS``."""
    return [c for c in categories or [] if c.strip().lower() not in STOP_TAGS]


def _plural(n, one, many):
    return f'{n} {one if n == 1 else many}'


def impact_line(matched, confirmed, product_only, product, scope_name=None):
    """The sentence under a threat, from the two counts: ``(sentence, 'matched' | 'product' | 'none')``. An item that reaches no host is never listed (``top``),
    so 'none' has no sentence."""
    product = product or 'the affected product'
    if matched:
        text = '1 of your hosts matches by version' if matched == 1 else f'{matched} of your hosts match by version'
        if confirmed:
            text += f' ({confirmed} confirmed by a check)'
        if product_only:
            text += f" · {product_only} more {'runs' if product_only == 1 else 'run'} {product}, version unknown"
        return text, 'matched'
    if product_only:
        return f"{product_only} of your hosts {'runs' if product_only == 1 else 'run'} {product}, version unknown", 'product'
    return '', 'none'


def _or_list(items):
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} or {items[-1]}"


def action(product, fixed_in, cve_ids, hosts, confirmed=0, briefing=False):
    """One plain sentence of what to do about an item on its ``hosts`` (how many): update to a fixed version when one is known, else apply the vendor's fix;
    a briefing matched by product only asks for the product to be checked against it."""
    where = 'this host' if hosts == 1 else f'these {hosts:,} hosts'
    if briefing:
        return f"Check the {product or 'product'} version on {where} against the briefing, and update it."
    if fixed_in and product:
        text = f'Update {product} to {_or_list(list(fixed_in)[:4])} on {where}'
    elif len(cve_ids) == 1:
        text = f"Apply the vendor's fix for {cve_ids[0]} on {where}"
    else:
        text = f"Apply the vendor's fixes{f' for {product}' if product else ''} on {where}"
    if 0 < confirmed < hosts:
        text += ', the confirmed one first' if confirmed == 1 else ', the confirmed ones first'
    return text + '.'


def tier(entry):
    """Where an item stands in the order of real risk (``TIERS``): proven on a host by a check, a known exploited CVE with a match, another critical CVE with a match,
    or a briefing matched by a product a host runs."""
    if entry['confirmed']:
        return 'confirmed'
    if entry['matched']:
        return 'kev' if entry.get('_kev') else 'critical'
    return 'product'


def risk_key(entry):
    """The sort key of an item: its tier, then more affected hosts first, then the higher CVSS (a stable sort keeps the feed's order for ties)."""
    return (TIERS.index(entry['tier']), -entry['host_total'], -(entry.get('cvss') or 0))


# --- the section -----------------------------------------------------------------------------------------------------------------

def _cve_badges(cve):
    badges = []
    kev = _kev(cve) if cve.kev else {}
    if cve.kev:  # the list that lists it (CISA, VulnCheck or EUVD) when one does, else known exploited: never CISA for another list
        added = _short_date(_kev_added(cve))
        label = kev_lists.badge(cve.intel, True)
        badges.append(f'{label}, added {added}' if added else label)
    if kev.get('ransomware'):
        badges.append('Ransomware use known')
    if cve.cvss is not None:
        badges.append(f'CVSS {cve.cvss:g}')
    if cve.epss_reached:
        badges.append('High exploitation probability (EPSS)')
    if cve.exploit_db:
        badges.append('Public exploit')
    return badges


def remote_no_login(vector):
    """Whether a CVSS vector says the flaw is reachable over the network with no privileges (``AV:N`` and ``PR:N``): the one claim of "Remote, no login" the
    stored data supports. A CVE with no vector says nothing."""
    parts = set(str(vector or '').split('/'))
    return 'AV:N' in parts and 'PR:N' in parts


def _cve_entry(cve, row, scope, base, source):
    from agentapi import services as svc
    product = _product(cve)
    line, tone = impact_line(len(row['matched']), len(row['confirmed']), len(row['product_only']), product, scope.label)
    fixed = [clean(v, 60) for v in svc._fixed_versions(cve, product)[:4]] if row['matched'] else []  # only an item that is listed needs its fix read
    detail = writeup(cve)
    return {'source': source, 'title': clean(f"{cve.cve_id}: {cve_title(cve)}".strip(': '), 200), 'summary': one_line(detail), 'detail': detail,
            'cves': [cve_info(cve)], '_per_cve': {cve.cve_id: dict(row.get('detail') or {})},
            'link': f'{base}/cve/cves/?id={cve.cve_id}', 'badges': _cve_badges(cve), 'cve_ids': [cve.cve_id], 'impact_line': line, 'impact': tone,
            'fixed_in': fixed, 'matched': len(row['matched']), 'confirmed': len(row['confirmed']),
            'product_only': len(row['product_only']), 'product': product, 'cvss': cve.cvss, 'kev_added': _kev_added(cve) or None,
            'remote_no_login': remote_no_login(cve.cvss_vector), '_kev': bool(cve.kev),
            '_hosts': {**{k: set(row[k]) for k in ('matched', 'confirmed', 'product_only')}, 'affected': set(row['matched']) | set(row['confirmed'])}}


def _briefing_entry(b, held, rows, sightings, scope, base):
    cves = [held[c] for c in b.cve_ids if c in held]
    matched, confirmed, product_only = set(), set(), set()
    for c in cves:
        matched |= rows[c.id]['matched']
        confirmed |= rows[c.id]['confirmed']
        product_only |= rows[c.id]['product_only']
    product_only -= matched
    product = (_product(cves[0]) if cves else '') or ''
    if not cves:  # it names no CVE we hold: match its product tags against what runs
        names = category_products(b.categories)
        product = names[0] if names else ''
        hosts = {h for h, s in sightings if any(_same_product(s['name'], n) for n in names)} if names else set()
        product_only, matched, confirmed = hosts, set(), set()
        affected = set(hosts)  # the only evidence a briefing with no CVE gives: a host runs a product it names
        if hosts:
            line, tone = f"{len(hosts)} of your hosts {'runs' if len(hosts) == 1 else 'run'} {product}", 'product'
        else:
            line, tone = '', 'none'
    else:
        affected = matched | confirmed  # through its CVEs: the same rule as a CVE of the list
        line, tone = impact_line(len(matched), len(confirmed), len(product_only), product, scope.label)
    badges = ['Cloudflare Zero Wire']
    known = [c for c in cves if c.kev]
    if known:
        badges.append(kev_lists.badge(known[0].intel, True) if len(known) == 1 else 'Known exploited')
    top = max((c.cvss for c in cves if c.cvss is not None), default=None)
    if top is not None:
        badges.append(f'CVSS {top:g}')
    if any(c.exploit_db for c in cves):
        badges.append('Public exploit')
    detail = plain_text(b.summary, 400)  # the feed's own text, without its "Prioritize patching." opener; '' when that is all it says
    return {'source': 'zero_wire', 'title': clean(b.title, 200), 'summary': one_line(detail) if detail else '', 'detail': detail, 'link': b.link, 'badges': badges,
            'cves': [cve_info(c) for c in cves[:8]], '_per_cve': {c.cve_id: dict(rows[c.id].get('detail') or {}) for c in cves[:8]},
            'cve_ids': list(b.cve_ids)[:8], 'impact_line': line, 'impact': tone, 'fixed_in': [], 'matched': len(matched), 'confirmed': len(confirmed),
            'product_only': len(product_only), 'product': product, 'published': b.published_at.isoformat(), 'categories': list(b.categories)[:8],
            'cvss': top, 'remote_no_login': bool(cves) and all(remote_no_login(c.cvss_vector) for c in cves), '_kev': any(c.kev for c in cves), '_briefing_by_tag': not cves,
            '_hosts': {'matched': set(matched), 'confirmed': set(confirmed), 'product_only': set(product_only), 'affected': affected}}


NOTE_ZERO_WIRE = "Briefings from Cloudflare Radar Zero Wire (radar.cloudflare.com/zero-wire); summaries quoted from the feed; host counts from cvENGINE's own scans."
NOTE_CVES = ("Picked from the CVEs that CISA or VulnCheck added to their known exploited lists this period and new critical CVEs with a public exploit or a high exploitation "
             "probability, and listed only when a host here has an open match for one. Host counts come from what scans identified.")


def affects(entry):
    """Whether an item reaches a host of the scope (see the module text): the one rule every surface lists by."""
    return bool(entry['_hosts']['affected'])


def top(scope, start, end, limit=None, keep_hosts=False, with_hosts=True, stats=None):
    """``(entries, note)`` for ``scope`` (an ``agentapi.report_scope.ReportScope``: anything with ``ids`` and ``label``) and the period ``[start, end)``: the Zero Wire
    briefings and the KEV and critical CVEs no briefing covers that affect a host of the scope (``affects``), in the order of real risk (``risk_key``), at most
    ``limit`` (``top_limit()`` by default). Nothing that affects no host is returned. ``note`` is the attribution and method footnote ('' when there are no
    entries). Each entry has ``tier``, ``host_total``, ``action`` and (``with_hosts``, on by default) ``hosts``: the names of the hosts it affects, from the
    scope's projects only (see ``_entry_hosts``). ``keep_hosts`` keeps each entry's ``_hosts`` (the host keys, ``{'matched', 'confirmed', 'product_only',
    'affected'}`` as sets) so a caller can count the hosts of several entries together; they are internal, never serialised, and left out otherwise.
    ``stats``, a dict when given, gets ``checked``: how many announced items were checked against the scope's hosts."""
    from cveFeed.models import CVEEntry, ReportingSettings, ZeroWireBriefing
    limit = limit or top_limit()
    base = mailer.base_url()
    from cveFeed import license_safe
    briefings = []
    if ReportingSettings.current().zero_wire_enabled and not license_safe.enabled():  # a hosted install names no CC BY-NC briefing
        briefings = list(ZeroWireBriefing.objects.filter(published_at__gte=start, published_at__lt=end).order_by('-published_at', '-id')[:BRIEFINGS_READ])
    covered = {c for b in briefings for c in b.cve_ids}
    held = {c.cve_id: c for c in CVEEntry.objects.filter(cve_id__in=covered)} if covered else {}
    news = [c for c in candidates(start, end) if c.cve_id not in covered]
    machines = counts.machines(scope.ids) if (briefings or news) else None  # one fold of the scope's hosts for every count and name below
    sightings = _sightings(scope.ids, machines) if (briefings or news) else []
    rows = impact(scope.ids, [*held.values(), *news], sightings=sightings, machines=machines)
    entries = [_briefing_entry(b, held, rows, sightings, scope, base) for b in briefings]
    first_day = start.date().isoformat()
    for c in news:
        if rows[c.id]['matched'] or rows[c.id]['confirmed']:  # the rest affects no host here: never built, never listed
            entries.append(_cve_entry(c, rows[c.id], scope, base, 'kev' if c.kev and _kev_added(c)[:10] >= first_day else 'critical'))
    if stats is not None:
        stats['checked'] = len(briefings) + len(news)
    entries = [e for e in entries if affects(e)]
    for e in entries:
        e['host_total'] = len(e['_hosts']['affected'])
        e['tier'] = tier(e)
        e['action'] = action(e['product'], e['fixed_in'], e['cve_ids'], e['host_total'], e['confirmed'], briefing=e.pop('_briefing_by_tag', False))
    entries.sort(key=risk_key)
    entries = entries[:limit]
    if with_hosts and entries:
        _entry_hosts(scope.ids, entries, machines)
    for e in entries:
        e.pop('_kev', None)
        if not keep_hosts:
            e.pop('_hosts', None)
            e.pop('_per_cve', None)
    note = ' '.join(n for n, on in ((NOTE_ZERO_WIRE, any(e['source'] == 'zero_wire' for e in entries)), (NOTE_CVES, any(e['source'] != 'zero_wire' for e in entries))) if on)
    return entries, note
