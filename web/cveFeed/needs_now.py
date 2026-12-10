"""The items behind "Needs you now": the hosts the status sentence counts, listed with what each one has.

The weekly and monthly email and the findings PDF open with the Overview's status sentence (``cveFeed.overview.status_block``): "1 host has a confirmed
vulnerability, and 5 more likely have one and need review. 2 hosts have a high-priority hygiene problem as well." A count with nothing under it sends the
reader hunting, so ``build`` lists the hosts of each count from the same ranking the counts come from (``cveFeed.situations.ranked``) and with the same
rule (``overview.host_class``): every host counted is either listed or in the "and N more" of its group, and nothing is listed that is not counted.

Each group is ``{key, title, count, hosts, more}``: ``key`` is ``proven``, ``likely`` or ``hygiene``; ``hosts`` the first ``HOSTS_SHOWN`` in rank order,
each ``{host, address, label, project, link, host_link, items, more}``. ``label`` is ``hostname (address)``, or the bare name when no address is known;
``link`` opens the host's first listed finding (the one to fix), ``host_link`` the host. ``items``
are the host's findings of that group, one per distinct finding (the same CVE on two names of one host is one), at most ``ITEMS_SHOWN``, each ``{text,
link, proof, heat_note}``: ``text`` is the CVE with its product and version or the finding's title (with the name it was found under when that is another name of
the host), ``proof`` (a confirmed finding) the check that
reproduced it and when, and ``heat_note`` why a confirmed finding is not Fire (its heat follows the heat policy, which asks for a known exploit too),
so "confirmed" beside "No Fire" reads as what it is. ``more`` counts the host's other findings of that group.

Every string that came from a scan goes through ``report_data.clean`` (the ranking cleaned it already), links start with the caller's base address
and quote the slug. Reads: the ranking (shared, see ``situations.ranked``), one query for the listed hosts' addresses, one per kind for the heat of
the confirmed findings listed.
"""
from datetime import datetime
from urllib.parse import quote

from cveFeed import overview, situations
from cveFeed.report_data import clean, finding_title

HOSTS_SHOWN = 5  # hosts listed under each count; the rest are "and N more" with a link to the Situations page
ITEMS_SHOWN = 2  # distinct findings named for one host
TITLES = {'proven': 'Confirmed by a check', 'likely': 'Likely, needs review', 'hygiene': 'High-priority hygiene'}
TIER_OF = {'proven': situations.PROVEN, 'likely': situations.LIKELY, 'hygiene': situations.HYGIENE}
CLASS_OF = {'proven': situations.CONFIRMED_CLASS, 'likely': situations.LIKELY_CLASS, 'hygiene': situations.HYGIENE_CLASS}  # situations.row_class
HEAT_WORDS = {3: 'Fire', 2: 'Smoke', 1: 'Ice'}


def situations_link(base, ids, info, org_slug=None):
    """The Situations page of the scope: the whole list behind the counts."""
    if org_slug:
        return f"{base}/cve/_all/situations/?org={quote(org_slug, safe='')}"
    if len(ids) == 1 and ids[0] in info:
        return f"{base}/cve/{quote(info[ids[0]][0], safe='')}/situations/"
    return f'{base}/cve/_all/situations/'


def _addresses(groups):
    """``{host row id: address}``: the first address of each listed host that has one. One query."""
    from startScan.models import Subdomain
    ids = sorted({g['rep']['id'] for g in groups if g.get('rep')})
    if not ids:
        return {}
    out = {}
    for sub_id, address in (Subdomain.ip_addresses.through.objects.filter(subdomain_id__in=ids).order_by('subdomain_id', 'ipaddress__address')
                            .values_list('subdomain_id', 'ipaddress__address')):
        if address:
            out.setdefault(sub_id, clean(address, 60))
    return out


def _heat_notes(items):
    """``{(kind, id): text}``: why each confirmed CVE match or scanner finding listed shows the heat it does, when that is not Fire. One query per kind."""
    from cveFeed import threat
    from cveFeed.models import CVEMatch
    from startScan.models import Vulnerability
    wanted = {'match': set(), 'vulnerability': set()}
    for i in items:
        if i['tier'] == situations.PROVEN and i['kind'] in wanted and i.get('heat_n', 0) < threat.HEAT_RANK[threat.FIRE]:
            wanted[i['kind']].add(i['id'])
    notes = {}
    if wanted['match']:
        for m in CVEMatch.objects.filter(pk__in=sorted(wanted['match'])).select_related('cve_entry', 'triage'):
            heat = threat.match_heat(m)
            notes[('match', m.pk)] = f"Its heat is {heat.capitalize()}: {clean(threat.heat_reason(m, heat, person=False), 160)}."
    if wanted['vulnerability']:
        for v in Vulnerability.objects.filter(pk__in=sorted(wanted['vulnerability'])).select_related('triage'):
            heat = threat.finding_heat(v) or threat.ICE
            notes[('vulnerability', v.pk)] = f"Its heat is {heat.capitalize()}: {clean(threat.finding_heat_reason(v, heat, person=False), 160)}."
    return notes


def _when(value):
    try:
        day = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return ''
    return f'{day:%b} {day.day}, {day.year}'


def _text(item):
    if item['kind'] == 'match':
        product = ' '.join(x for x in (item.get('product') or '', item.get('version') or '') if x)
        return f"{item['title']} in {product}" if product else item['title']
    if item['kind'] == 'vulnerability':
        return finding_title(item['title'])  # the name the PDF and the email's top findings print (report_data.finding_title)
    return item['title']


def _on(item, host):
    """" on initech.example" when the finding was found under another name of the host (a name on the same addresses that the Hosts page
    folds into it), so the reader finds the same name in the top findings and on the Findings page; '' when it is the host's own name."""
    from cveFeed import host_resolver
    name = host_resolver.base_name(item.get('on') or '')
    return f' on {name}' if name and name != host_resolver.normalize(host) else ''


def _proof(item):
    proof = item.get('proof')
    if not proof:
        return ''
    when = _when(proof.get('at'))
    return f"Confirmed by a {proof['check']}" + (f' on {when}' if when else '') + '.'


def _host_items(g, all_items, tier, base, slug, notes):
    """``(items, more)``: the distinct findings of ``tier`` among ``all_items`` of the host of ``g``, at most ITEMS_SHOWN, and how many of its findings of
    that tier are not named."""
    cls = CLASS_OF[next(k for k, t in TIER_OF.items() if t == tier)]
    counted = g.get('c')
    # a finding is listed under the count its class (situations.row_class) puts it in; a ranking cached by an older release has no class: its tier
    rows = [i for i in all_items if (i.get('cls') == cls if counted is not None and 'cls' in i else i['tier'] == tier)]
    distinct = {}
    for i in rows:
        key = (i['kind'], _text(i))
        if key in distinct:
            distinct[key][1] += 1
        else:
            distinct[key] = [i, 1]
    shown = list(distinct.values())[:ITEMS_SHOWN]
    items = [{'text': clean(_text(i) + _on(i, g['name']), 200), 'link': f'{base}{situations._link(quote(slug, safe=""), i)}', 'proof': _proof(i),
              'heat_note': notes.get((i['kind'], i['id']), '')} for i, _n in shown]
    total = counted[cls] if counted is not None else g['n'][tier]
    return items, max(0, total - sum(n for _i, n in shown))


def build(ids, base, ranking=None, org_slug=None):
    """``{'groups': [...], 'link'}`` for the projects ``ids`` (see the module text). ``ranking``: ``situations.ranked(ids)[0]`` when the caller has it,
    so the counts and the lists come from one read. ``org_slug``: an organization's report links to its Situations page."""
    ids = sorted(ids)
    groups = situations.ranked(ids)[0] if ranking is None else ranking
    info = situations._scope_info(ids)
    by_class = {key: [] for key in overview.NEEDS_CLASSES}
    for g in groups:
        key = overview.host_class(g['n'], g.get('c'))
        if key in by_class:
            by_class[key].append(g)
    listed = [g for key in overview.NEEDS_CLASSES for g in by_class[key][:HOSTS_SHOWN]]
    # a ranking cached by an older release carries no items: the listed hosts' own are read then
    read = situations._read_items(listed, situations.LIST_ITEMS) if any('items' not in g for g in listed) else None

    def items_of(g):
        return g['items'] if read is None else situations._items_of(g, read)

    addresses = _addresses(listed)
    notes = _heat_notes([i for g in by_class['proven'][:HOSTS_SHOWN] for i in items_of(g)])
    out = []
    for key in overview.NEEDS_CLASSES:
        hosts = []
        for g in by_class[key][:HOSTS_SHOWN]:
            slug, project = info.get(g['pid'], ('', ''))
            items, more = _host_items(g, items_of(g), TIER_OF[key], base, slug, notes)
            address = addresses.get(g['rep']['id'], '') if g.get('rep') else ''
            name = clean(g['name'], 120)
            host_link = f'{base}{situations._host_link(quote(slug, safe=""), g.get("rep"), items_of(g))}'
            # the host's name opens the finding the line asks the reader to fix (its first item), never the host page; "and N more" opens the host
            hosts.append({'host': name, 'address': address, 'label': f'{name} ({address})' if address else name, 'project': clean(project, 80),
                          'link': items[0]['link'] if items else host_link, 'host_link': host_link, 'items': items, 'more': more})
        if by_class[key]:
            out.append({'key': key, 'title': TITLES[key], 'count': len(by_class[key]), 'hosts': hosts, 'more': len(by_class[key]) - len(hosts)})
    return {'groups': out, 'link': situations_link(base, ids, info, org_slug)}
