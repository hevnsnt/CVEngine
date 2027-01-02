"""The brief: what the weekly or monthly email and the findings PDF tell the reader first, built once and printed by both.

It answers one question, what needs me, in the order a person should act, and every item says four things in plain words: what it is, why it
matters to this company, what to do first, and how sure cvENGINE is (reproduced by a check, observed directly, a version match, a scanner sign).

The items come from the Situations ranking (``situations.ranked``) and each finding's class (``situations.row_class``), the same rule the Overview's
status sentence counts hosts by (``overview.host_class``):

- **Needs you** (``needs``): confirmed and likely findings on names the company runs, confirmed first, one item per real issue. The CVE matches of one
  product and version of a host are one item (one upgrade fixes them), and a scanner finding about a CVE the host already matches joins that item, so
  the same CVE is never listed twice. ``counts['needs']`` is the number of items, the figure the subject, the headline and the list all say.
- **Settings and hygiene** (``hygiene``): weak ciphers, old TLS versions, renegotiation, certificates, mail records. Grouped by the fix, so one action
  covers every host that needs it. Never counted as confirmed, never in the headline count.
- **Check whether this is yours** (``check_owner``): a finding on a vendor's shared platform (a SaaS, PaaS, CDN or storage name such as
  ``acme.atlassian.net``) or a bucket whose owner the bucket check only guessed. Never counted as confirmed or likely, never in the headline.

Reads: the ranking (shared), the listed hosts' items (one windowed query per source, ``situations._read_items``), and one query each for the CVE text
and the scanner finding text of the items printed. Every string that came from a scan goes through ``clean``.
"""
import re
from datetime import datetime, timedelta
from urllib.parse import quote

from cveFeed import situations
from cveFeed.report_data import clean, finding_title

NEEDS_SHOWN = 5  # items of Needs you printed; the rest are counted by kind with a link to Situations
HYGIENE_SHOWN = 4  # fixes of Settings and hygiene printed
OWNER_SHOWN = 3  # items of Check whether this is yours printed
HOSTS_NAMED = 3  # hosts named under one hygiene fix
_CVE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)
_DAYS_LEFT = re.compile(r'\((\d+) days? left\)', re.I)
CLASS_RANK = {situations.CONFIRMED_CLASS: 0, situations.LIKELY_CLASS: 1}

# why a setting matters, in one plain sentence, by the fix it needs (``situations.fix_label``)
HYGIENE_WHY = {
    'Disable 3DES': 'Old 64-bit ciphers let someone who records a long session recover parts of it, and audits flag them.',
    'Disable IDEA': 'Old 64-bit ciphers let someone who records a long session recover parts of it, and audits flag them.',
    'Disable 3DES and IDEA': 'Old 64-bit ciphers let someone who records a long session recover parts of it, and audits flag them.',
    'Disable renegotiation': 'Anyone can make the server redo costly handshakes and slow it down; it is a denial of service risk, not a data leak.',
    'Disable RC4': 'RC4 is broken, so traffic protected with it can be read.',
    'Disable export ciphers': 'Export-grade ciphers are weak enough to break, which lets an attacker on the path read traffic.',
    'Turn off SSL': 'SSL versions are broken and let an attacker on the path read traffic.',
    'Turn off TLS 1.0 and 1.1': 'Old TLS versions have known weaknesses, and browsers and auditors flag them.',
    'Disable CBC ciphers': 'Older CBC ciphers have timing weaknesses that audits flag.',
    'Disable HTTP compression': 'Compressed responses can leak secrets such as session tokens to an attacker on the path.',
    'Disable TLS compression': 'TLS compression can leak secrets such as session cookies to an attacker on the path.',
    'Disable HTTP TRACE': 'TRACE echoes requests back, which can expose cookies to a script on another site.',
    'Remove weak ciphers': 'Weak ciphers make it easier to read or tamper with traffic, and audits flag them.',
    'Renew the certificate': 'Visitors see a warning or cannot connect once the certificate expires.',
    'Publish SPF and DMARC': 'Without them anyone can send mail that looks like it comes from this domain.',
    'Revoke the secret': 'Anyone who finds a published secret can use it until it is revoked.',
    'Replace the certificate': 'Visitors see a warning, which teaches them to click through warnings.',
}
HYGIENE_WHY_DEFAULT = 'It is a setting that falls short of current practice; fixing it removes an easy finding for an attacker or an auditor.'


def _plural(n, one, many=None):
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def _sentence(text, limit=150):
    """The first sentence of ``text``, one line, at most ``limit`` characters (cut at a word), ending in a period; '' when there is none."""
    text = clean(text, 2000)
    if not text:
        return ''
    first = re.split(r'(?<=[.!?])\s+(?=[A-Z])', text, maxsplit=1)[0].strip()
    first = situations.shorten(first, limit).rstrip(' .') if len(first) > limit else first.rstrip(' .')
    first = first.rstrip('\u2026').rstrip(' ,;:')
    return f'{first[:1].upper()}{first[1:]}.' if first else ''


def _date(value):
    try:
        day = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return ''
    return f'{day:%b} {day.day}'


def _host_of(g):
    return clean(g['name'], 120)


def _link(base, slug, item):
    return f'{base}{situations._link(quote(slug, safe=""), item)}'


# ------------------------------------------------------------------------------------------------------------------------ needs you

def _merge(items):
    """``[entry]`` of one host's confirmed and likely items: the CVE matches of one product and version are one entry, a scanner finding that names a CVE
    the host matches joins that CVE's entry, anything else is its own. An entry keeps its members, its best class and its lead item."""
    entries, by_key, by_cve = [], {}, {}
    wanted = [i for i in items if i.get('cls') in CLASS_RANK]
    for i in sorted(wanted, key=lambda i: i['kind'] != 'match'):  # matches first, so a scanner finding can join one
        if i['kind'] == 'match':
            key = ('product', (i.get('product') or i['title']).lower(), (i.get('version') or '').lower())
        else:
            cves = {c.upper() for c in _CVE.findall(i.get('title') or '')}
            joined = next((by_cve[c] for c in sorted(cves) if c in by_cve), None)
            if joined is not None:
                joined['members'].append(i)
                continue
            key = (i['kind'], i['id'] if i['kind'] == 'secret' else ' '.join(finding_title(i['title']).lower().split()))
        entry = by_key.get(key)
        if entry is None:
            entry = by_key[key] = {'members': []}
            entries.append(entry)
        entry['members'].append(i)
        if i['kind'] == 'match':
            by_cve[i['title'].upper()] = entry
    for entry in entries:
        members = entry['members']
        members.sort(key=lambda i: (CLASS_RANK[i['cls']], i['kind'] != 'match', situations._item_key(i)))
        entry["cls"] = min((i["cls"] for i in members), key=lambda c: CLASS_RANK[c])
        entry['lead'] = next(i for i in members if i['cls'] == entry['cls'])
        entry['cves'] = sorted({i['title'].upper() for i in members if i['kind'] == 'match'})
    return entries


def _entry_key(e):
    lead = e['lead']
    return (CLASS_RANK[e['cls']], *situations._item_key(lead)[:3], -len(e['cves']))


def _texts(entries):
    """``({cve id: {summary, fixed}}, {scanner finding id: {description, remediation}})`` for the printed entries: two queries."""
    from cveFeed.models import CVEEntry
    from startScan.models import Vulnerability
    cves = sorted({c for e in entries for c in e['cves']})
    vulns = sorted({i['id'] for e in entries for i in e['members'] if i['kind'] == 'vulnerability'})
    cve_text = {}
    for cve_id, summary, title, affected in CVEEntry.objects.filter(cve_id__in=cves).values_list('cve_id', 'summary', 'title', 'affected') if cves else ():
        fixed = {}
        for a in affected or []:
            if isinstance(a, dict):
                product = str(a.get('product') or '').strip().lower()
                fixed.setdefault(product, set()).update(str(f) for r in (a.get('ranges') or []) if isinstance(r, dict) and r.get('fixed')
                                                        for f in (r['fixed'], *(r.get('fixes') or ())))
        plain = summary or (title if title and not _CVE.fullmatch((title or '').strip()) else '')
        cve_text[cve_id.upper()] = {'summary': plain, 'fixed': fixed}
    vuln_text = {pk: {'description': d, 'remediation': r} for pk, d, r in
                 Vulnerability.objects.filter(pk__in=vulns).values_list('pk', 'description', 'remediation')} if vulns else {}
    return cve_text, vuln_text


def _why_cve(lead, internal, summary):
    where = 'your internal network' if internal else 'the internet'
    if lead.get('kev'):
        return f'This flaw is known to be exploited in the wild, and this host can be reached from {where}.'
    if summary:
        return _sentence(summary, 140)
    sev = lead.get('severity_n') or 0
    if sev >= 4:
        return 'A flaw this severe can let an attacker take over the service or take it down.'
    if sev == 3:
        return 'It can let an attacker read data or disrupt the service.'
    return 'It weakens the service until it is patched.'


def _sure(entry):
    """``(word, sentence)``: how sure cvENGINE is about the entry, from its lead item's own evidence."""
    lead = entry['lead']
    if entry['cls'] == situations.CONFIRMED_CLASS:
        proof = lead.get('proof')
        if proof:
            when = _date(proof.get('at'))
            return 'Confirmed', f"Confirmed by a {clean(proof['check'], 60)}{f' on {when}' if when else ''}"
        if lead['kind'] == 'secret':
            return 'Confirmed', 'Confirmed: the key was tested and it works'
        if lead.get('what') in ('database', 'bucket', 'dns'):
            return 'Confirmed', 'Confirmed: cvENGINE observed it directly'
        return 'Confirmed', 'Confirmed: a check reproduced it on this host'
    if lead['kind'] == 'match':
        return 'Likely', 'Likely, version based: the version matches and the flaw itself was not tested'
    return 'Likely', 'Likely from a scanner sign that nothing has reproduced yet'


def _describe(entry, g, base, slug, project, cve_text, vuln_text):
    lead = entry['lead']
    host = _host_of(g)
    sure, sure_text = _sure(entry)
    if lead['kind'] == 'match':
        product = clean(' '.join(x for x in (lead.get('product') or '', lead.get('version') or '') if x), 80) or 'The software'
        n = len(entry['cves'])
        first = lead['title'].upper()
        flaws = f"a known security flaw ({first})" if n == 1 else f"{n} known security flaws, the worst {first}"
        what = f'{host} runs {product}, which has {flaws}.'
        text = cve_text.get(first, {})
        why = _why_cve(lead, g.get('internal'), text.get('summary'))
        from cveFeed.report_data import _fix_for
        # the fixed releases of the CVE's entry for this product only: another product's range says nothing about this one
        mine = (lead.get('product') or '').strip().lower()
        ranges = sorted({v for p, vs in (text.get('fixed') or {}).items() if p and mine and (p in mine or mine in p) for v in vs})
        fixed = _fix_for(lead.get('version') or '', ranges) if ranges else ''
        name = clean(lead.get('product') or '', 60) or 'the software'
        action = f'Upgrade {name} on {host} to {fixed} or later.' if fixed else f'Upgrade {name} on {host} to a fixed version.'
    elif lead['kind'] == 'secret':
        what = f'A working secret was found exposed on {host} ({clean(lead["title"], 80)}).'
        why = 'Anyone who finds it can use it with the access it grants.'
        action = 'Revoke the secret, issue a new one, and remove it from where it was found.'
    else:
        title = situations.fix_text(lead, host)[1].rstrip('.')
        what = f'{title} on {host}' if host.lower() not in title.lower() else title
        from cveFeed import not_seen
        missed = not_seen.text_of(lead.get('not_seen'))
        what = f'{clean(what, 180)} ({missed}).' if missed else f'{what}.'
        text = vuln_text.get(lead['id'], {}) if lead['kind'] == 'vulnerability' else {}
        why = _sentence(text.get('description'), 150) or _why_cve(lead, g.get('internal'), '')
        label = situations.fix_label(lead)
        action = _sentence(text.get('remediation'), 130) or (f'{label} on {host}.' if label != 'See how to fix' else 'Open the finding for the fix.')
    return {'cls': entry['cls'], 'host': host, 'project': clean(project, 80), 'what': clean(what, 220), 'why': clean(why, 200), 'action': clean(action, 200),
            'sure': sure, 'sure_text': clean(sure_text, 160), 'sure_rest': clean(sure_text, 160)[len(sure):], 'link': _link(base, slug, lead), 'kev': bool(lead.get('kev')), 'internal': bool(g.get('internal')),
            # every CVE the item covers (one upgrade fixes them all), so another list of the email does not name them again
            'cves': sorted(set(entry['cves']) | {c.upper() for i in entry['members'] for c in _CVE.findall(i.get('title') or '')})}


# ------------------------------------------------------------------------------------------------------------------------ settings and hygiene

def _renew_by(item, as_of):
    m = _DAYS_LEFT.search(item.get('title') or '')
    if not m or as_of is None:
        return ''
    day = as_of + timedelta(days=int(m.group(1)))
    return f'{day:%b} {day.day}'


def _hygiene(rows, base, as_of):
    """The settings to fix, one entry per fix (``situations.fix_label``) with every host it covers, most hosts first."""
    fixes = {}
    for g, item, slug in rows:
        label = situations.fix_label(item)
        if label == 'See how to fix':
            label = clean(situations.fix_text(item, g['name'])[0].rstrip('.'), 80)
        f = fixes.setdefault(label, {'label': label, 'hosts': [], 'items': [], 'first': (g, item, slug)})
        host = _host_of(g)
        if host not in f['hosts']:
            f['hosts'].append(host)
        f['items'].append(item)
    out = []
    for f in fixes.values():
        g, item, slug = f['first']
        n = len(f['hosts'])
        named = f['hosts'][:HOSTS_NAMED] + ([f'{n - HOSTS_NAMED} more'] if n > HOSTS_NAMED else [])
        hosts = named[0] if len(named) == 1 else f"{', '.join(named[:-1])} and {named[-1]}"
        by = _renew_by(item, as_of) if f['label'].startswith('Renew') and n == 1 else ''
        action = f"{f['label']} on {hosts}" + (f' before {by}' if by else '') + '.'
        out.append({'label': f['label'], 'action': clean(action, 260), 'why': HYGIENE_WHY.get(f['label'], HYGIENE_WHY_DEFAULT), 'hosts': n,
                    'findings': len(f['items']), 'sure': 'Setting observed by a check', 'link': _link(base, slug, item)})
    out.sort(key=lambda f: (-f['hosts'], f['label']))
    return out


# ------------------------------------------------------------------------------------------------------------------------ check whether this is yours

def _owner(g, item, base, slug, project):
    from cveFeed import hosting
    host = _host_of(g)
    provider = hosting.vendor_platform(item.get('on') or g['name']) or hosting.vendor_platform(g['name'])
    title = situations.fix_text(item, host)[1].rstrip('.')
    if item.get('guess') or not provider:
        what = f'{title}.'
        why = 'cvENGINE guessed this bucket from your domain name and found nothing of yours that points at it.'
        action = 'If it is yours, make it private; if not, mark the finding not applicable.'
    else:
        what = f'{title} on {host}, an address {provider} runs.'
        why = f'{provider} runs this service for many customers, so this is usually theirs to fix.'
        action = f'If you use it, tell {provider}; if not, mark the finding not applicable.'
    return {'host': host, 'project': clean(project, 80), 'what': clean(what, 220), 'why': why, 'action': action, 'sure': 'Owner not confirmed',
            'link': _link(base, slug, item)}


# ------------------------------------------------------------------------------------------------------------------------ the brief

def _by_kind(rest):
    """"4 likely, version based and 1 confirmed": the items left out of a list, counted by what they are."""
    confirmed = sum(1 for e in rest if e['cls'] == situations.CONFIRMED_CLASS)
    version = sum(1 for e in rest if e['cls'] == situations.LIKELY_CLASS and e['lead']['kind'] == 'match')
    signs = len(rest) - confirmed - version
    parts = [p for p in (f'{confirmed:,} confirmed' if confirmed else '', f'{version:,} likely, version based' if version else '',
                         f'{signs:,} likely from a scanner sign' if signs else '') if p]
    return ' and '.join([', '.join(parts[:-1]), parts[-1]] if len(parts) > 2 else parts)


def collect(ids, ranking=None):
    """``(entries, hygiene_rows, owner_rows, info)`` of the projects ``ids``: every Needs you entry as ``(group, entry, slug, project name)`` in the
    order the brief prints them (confirmed first, then likely, each by its lead item's risk), the settings and hygiene rows, the rows whose owner is
    not confirmed, and ``{project id: (slug, name)}``. The brief and the SOC mode Top 10 (``cveFeed.soc_top``) both read this, so they agree."""
    ids = sorted(ids)
    groups = situations.ranked(ids)[0] if ranking is None else ranking
    info = situations._scope_info(ids)
    wanted = [g for g in groups if any((g.get('c') or {}).values()) or (g.get('c') is None and g['top'] >= situations.HYGIENE)]
    # a host whose list items already hold every finding that has a class (the ranking's first LIST_ITEMS per source) needs no read of its own
    complete = {id(g) for g in wanted if 'items' in g and g.get('c') is not None and sum(1 for i in g['items'] if i.get('cls')) >= sum(g['c'].values())}
    read = [g for g in wanted if id(g) not in complete]
    items = situations._read_items(read, situations.DETAIL_ITEMS) if read else {}
    entries, hygiene_rows, owner_rows = [], [], []
    for g in wanted:
        slug, project = info.get(g['pid'], ('', ''))
        mine = [dict(i) for i in g['items']] if id(g) in complete else situations._items_of(g, items)
        for i in mine:
            if i.get('cls') is None and 'cls' not in i:
                i['cls'] = situations.finding_class(i['tier'], i.get('urgency', situations.urgency(i['tier'], bool(i.get('kev')))), i.get('on') or g['name'],
                                                    bool(i.get('guess')))
        for e in _merge(mine):
            entries.append((g, e, slug, project))
        hygiene_rows += [(g, i, slug) for i in mine if i.get('cls') == situations.HYGIENE_CLASS]
        owner_rows += [(g, i, slug, project) for i in mine if i.get('cls') == situations.CHECK_OWNER_CLASS]
    entries.sort(key=lambda t: (_entry_key(t[1]), t[0]['key']))
    return entries, hygiene_rows, owner_rows, info


def build(ids, base, ranking=None, org_slug=None, as_of=None):
    """The brief of the projects ``ids`` (see the module text): ``{needs, needs_more, needs_more_text, hygiene, hygiene_more, check_owner, owner_more,
    counts, link}``. ``ranking``: ``situations.ranked(ids)[0]`` when the caller has it, so the brief and the Overview's counts come from one read."""
    from cveFeed import needs_now
    ids = sorted(ids)
    entries, hygiene_rows, owner_rows, info = collect(ids, ranking)
    shown = entries[:NEEDS_SHOWN]
    cve_text, vuln_text = _texts([e for _g, e, _s, _p in shown])
    needs = [_describe(e, g, base, slug, project, cve_text, vuln_text) for g, e, slug, project in shown]
    rest = [e for _g, e, _s, _p in entries[NEEDS_SHOWN:]]
    hygiene = _hygiene(hygiene_rows, base, as_of)
    owner_rows.sort(key=lambda t: (t[0]['key'], situations._item_key(t[1])))
    owners = [_owner(g, i, base, slug, project) for g, i, slug, project in owner_rows[:OWNER_SHOWN]]
    hosts = {(g['pid'], g['name']) for g, _e, _s, _p in entries}
    counts = {'needs': len(entries), 'confirmed': sum(1 for _g, e, _s, _p in entries if e['cls'] == situations.CONFIRMED_CLASS),
              'likely': sum(1 for _g, e, _s, _p in entries if e['cls'] == situations.LIKELY_CLASS), 'needs_hosts': len(hosts),
              'hygiene': len(hygiene), 'hygiene_hosts': len({(g['pid'], g['name']) for g, _i, _s in hygiene_rows}), 'check_owner': len(owner_rows)}
    return {'needs': needs, 'needs_more': len(rest), 'needs_more_text': _by_kind(rest), 'hygiene': hygiene[:HYGIENE_SHOWN],
            'hygiene_more': max(0, len(hygiene) - HYGIENE_SHOWN), 'check_owner': owners, 'owner_more': max(0, len(owner_rows) - OWNER_SHOWN),
            'counts': counts, 'link': needs_now.situations_link(base, ids, info, org_slug)}


def headline(brief, period_word='week'):
    """``(headline, sub)``: the first thing the email, its subject and the PDF say, from the brief's own counts. The outcome first, never an inventory."""
    c = brief['counts']
    n = c['needs']
    if n:
        head = f"{_plural(n, 'thing')} need{'s' if n == 1 else ''} you this {period_word}."
        parts = [p for p in (f"{c['confirmed']:,} confirmed by a check" if c['confirmed'] else '',
                             f"{c['likely']:,} likely and worth a review" if c['likely'] else '') if p]
        sub = f"{'It is' if n == 1 else 'These are'} on {_plural(c['needs_hosts'], 'host')}: {' and '.join(parts)}."
        return head, sub
    if c['hygiene']:
        return (f"Nothing urgent this {period_word}.", f"{_plural(c['hygiene'], 'setting')} to tidy up when you have a moment.")
    return f"Nothing needs you this {period_word}.", ''


def subject_clause(brief):
    """The subject's last clause, from the same counts as ``headline``."""
    c = brief['counts']
    if c['needs']:
        return f"{_plural(c['needs'], 'thing')} need{'s' if c['needs'] == 1 else ''} you"
    if c['hygiene']:
        return f"nothing urgent, {_plural(c['hygiene'], 'setting')} to tidy up"
    return 'nothing needs you'
