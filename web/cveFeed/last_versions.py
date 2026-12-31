"""A match whose version is no longer shown: a server that stops stating its version was not patched.

``server_tokens off``, a proxy that drops the ``Server`` header, a scan that reads only "9.6.0 or later": the exact version goes, the product stays. The CVEs of the
version read last are then neither proven nor ruled out. ``collect`` runs at the end of a host's correlation (``correlation.collect_subdomain_matches``): it takes the
host's earlier matches on an exact version, and where the product still answers on that port without one, matches the version read last again. Each CVE that affects
it becomes a row that needs validation (``evidence.version_hidden``: no version in range, the lowest confidence, "1.18.0 (last read 2026-12-16)"), under the
finding's own key, so a person's work on it stays with it, in the next scan's copy of the host too.

It ends by itself: the version is read again (the row is a plain match again, or is gone when the new version is outside the range), the port answers as another
product, or the CVE's own range changes and no longer covers the version read last.
"""
import re
from datetime import timedelta

from django.utils import timezone

FLAG = 'version_hidden'
CONFIDENCE = 0.4                    # the needs validation floor (correlation keeps matches at 0.4 and above)
SEEN_FOR = timedelta(days=21)       # a read that named the product with no version counts as "still there" this long: three weekly rounds
_SOURCES = ('tech', 'port')
_CLOSED = 'Closed automatically:'
_SHOWN = re.compile(r' \(last read \d{4}-\d{2}-\d{2}\)$')


def shown(version, read_at):
    """The words a list shows for the version: never the bare number, which would read as the version now."""
    return f'{version} (last read {str(read_at)[:10]})'


def _host(sub):
    return sub.name.lower().rstrip('.')


def _key(name):
    from cveFeed.service_records import identify
    return identify(name)[0]


def prefetch(subs):
    """Give each of ``subs`` its earlier matches on a version (``_last_matches``: its own, and those of its newest earlier copy that has any) and the version
    rows of its ports (``_version_rows``). Four queries for a page of hosts."""
    from cveFeed.models import CVEMatch, ProbeObservation
    from targetApp.models import Domain
    subs = [s for s in subs if getattr(s, 'target_domain_id', None) is not None and s.pk]
    if not subs:
        return
    held, copies = {}, {}
    base = CVEMatch.objects.filter(source__in=_SOURCES).exclude(matched_version='')
    # every scan leaves a copy of the host with its matches: only the ids of the copies are read of the older ones
    for domain_id, name, sub_id in base.filter(subdomain__name__in={s.name for s in subs}, subdomain__target_domain_id__in={s.target_domain_id for s in subs}).order_by() \
            .values_list('subdomain__target_domain_id', 'subdomain__name', 'subdomain_id').distinct():
        copies.setdefault((domain_id, name), set()).add(sub_id)
    before = {sub.pk: max((n for n in copies.get((sub.target_domain_id, sub.name), ()) if n < sub.pk), default=None) for sub in subs}
    wanted = {n for n in {*before, *before.values()} if n is not None}
    for row in base.filter(subdomain_id__in=wanted).order_by('-subdomain_id', 'id').values(
            'subdomain__target_domain_id', 'subdomain__name', 'subdomain_id', 'cve_entry_id', 'source', 'matched_product', 'matched_version', 'version_in_range',
            'distro_status', 'evidence', 'ai_verdict', 'ai_reason', 'updated_at'):
        held.setdefault((row['subdomain__target_domain_id'], row['subdomain__name']), []).append(row)
    rows, project_of = {}, dict(Domain.objects.filter(id__in={s.target_domain_id for s in subs}).values_list('id', 'project_id'))
    for row in ProbeObservation.objects.filter(project_id__in=set(project_of.values()), host__in={_host(s) for s in subs}, kind='version', port__gt=0):
        rows.setdefault((row.project_id, row.host), []).append(row)
    for sub in subs:
        mine = held.get((sub.target_domain_id, sub.name), [])
        sub._last_matches = [r for r in mine if r['subdomain_id'] in (sub.pk, before[sub.pk])]
        sub._version_rows = rows.get((project_of.get(sub.target_domain_id), _host(sub)), [])


class Seen:
    """What the host's ports say of each product now: ``unsaid`` ``{key: ports}`` that name it with no exact version (0: a technology, which knows no port),
    ``spans`` ``{(key, port): Span}`` where a range or a release line is stated, ``exact`` ``{(key, version): ports}``, ``earlier`` ``{(key, port): (version,
    date)}`` the version a port stated before, ``dates`` ``{(key, version): the newest read}``."""

    def __init__(self, sub):
        from cveFeed import correlation, port_inventory, version_spans
        from startScan.models import open_services
        self.unsaid, self.spans, self.exact, self.earlier, self.ports = {}, {}, {}, {}, {}
        self.addresses = {ip.address for ip in sub.ip_addresses.all()}
        now = timezone.now()

        def note(name, version, port, text=''):
            key = _key(name)
            span = version_spans.line_of(name, version) or (version_spans.parse(text) if not version and text else None)
            if version and span is None:
                self.exact.setdefault((key, version), set()).add(port)
                self.ports.setdefault(key, set()).add(port)
            else:
                self.unsaid.setdefault(key, set()).add(port)
                if span is not None:
                    self.spans[(key, port)] = span
        for ip in sub.ip_addresses.all():
            for port in open_services(ip):
                if not (port.product or '').strip():
                    continue
                name, version, _rest = correlation.split_port_product(port.product, port.version)
                note(name, version, port.number, port.version)
                old = (port.extra or {}).get(port_inventory.EARLIER_KEY) if isinstance(port.extra, dict) else None
                if isinstance(old, dict) and old.get('version'):
                    self.earlier[(_key(name), port.number)] = (str(old['version']), str(old.get('read_at') or ''))
        for row in getattr(sub, '_version_rows', None) or ():
            ev = row.evidence if isinstance(row.evidence, dict) else {}
            if ev.get('bundled') or ev.get('reported') or ev.get('replaced') or not row.observed_at:
                continue
            if row.version and row.outcome == 'found':
                note(row.product, row.version, row.port)
            elif row.outcome in ('hidden', 'range') and row.observed_at >= now - SEEN_FOR:
                line = ev['range'].get('line') if isinstance(ev.get('range'), dict) else ''
                note(row.product, '', row.port, str(line or ''))
            old = ev.get('earlier')
            if isinstance(old, dict) and old.get('version') and not row.version:
                self.earlier.setdefault((_key(row.product), row.port), (str(old['version']), str(old.get('read_at') or '')))
        for tech in sub.technologies.all():
            name, version = correlation.read_technology(tech.name)
            note(name, version, 0)
        for key, ports in self.unsaid.items():  # a port one read names and another reads the version of is not silent
            ports -= self.ports.get(key, set()) - {0}

    def silent(self, key, ports, version):
        """The ports of ``ports`` (empty: not known which) that answer as the product ``key`` and no longer say whether they run ``version``; {0} for one
        that only a technology names."""
        from cveFeed import correlation, version_spans
        unsaid = self.unsaid.get(key) or set()
        exact = self.ports.get(key) or set()
        real = unsaid - {0}
        out = (real & ports) if ports else real
        if not out and 0 in unsaid and not exact and (not ports or not real):
            out = {0}
        if ports and ports & exact and not out:
            return set()  # that port states another version now
        ver = correlation.parse_version(version)
        for port in list(out):
            span = self.spans.get((key, port))
            if span is not None and (ver is None or not version_spans.holds(span, ver)):
                out.discard(port)  # it states a range the version read last is not in: it moved
            was = self.earlier.get((key, port))
            if was and was[0] != version:
                out.discard(port)  # another version was read there since
        return out


def _last(match):
    """``(version, when it was read)`` of an earlier match."""
    ev = match['evidence'] if isinstance(match['evidence'], dict) else {}
    held = ev.get(FLAG)
    if isinstance(held, dict) and held.get('version'):
        return str(held['version']), str(held.get('read_at') or '')
    from cveFeed import version_spans
    version = match['matched_version']
    # a range or a release line was no version then (an earlier build matched a connector's "1.1" of Tomcat as one)
    exact = match['version_in_range'] is True and not version_spans.parse(version) and not version_spans.is_line(match['matched_product'], version)
    return (version, '') if exact else ('', '')


def _ports_of(match):
    ev = match['evidence'] if isinstance(match['evidence'], dict) else {}
    number = str(ev.get('port') or '').partition('/')[0]
    return {int(number)} if number.isdigit() and int(number) else {int(p) for p in ev.get('ports') or () if str(p).isdigit()}


def _groups(sub):
    """The earlier matches worth asking about, by what they stood on: ``{(source, key, version): {'names', 'cves', 'ports', 'read_at', 'cpe'}}``."""
    from cveFeed import js_libraries
    closed = {(m['cve_entry_id'], m['source'], m['matched_product']) for m in sub._last_matches
              if m['subdomain_id'] == sub.pk and m['ai_verdict'] == 'not_affected' and (m['ai_reason'] or '').startswith(_CLOSED)}
    out = {}
    for m in sub._last_matches:
        version, read_at = _last(m)
        place = (m['cve_entry_id'], m['source'], m['matched_product'])
        if not version or place in closed or (m['ai_verdict'] == 'not_affected' and (m['ai_reason'] or '').startswith(_CLOSED)) \
                or js_libraries.is_library(m['matched_product']):
            continue
        ev = m['evidence'] if isinstance(m['evidence'], dict) else {}
        group = out.setdefault((m['source'], _key(m['matched_product']), version), {'names': [], 'cves': {}, 'patched': set(), 'ports': set(), 'read_at': '',
                                                                                'updated': m['updated_at'], 'cpe': '', 'derived': False, 'addresses': set()})
        if m['matched_product'] not in group['names']:
            group['names'].append(m['matched_product'])
        group['cves'].setdefault(m['cve_entry_id'], m['matched_product'])
        if m['distro_status'] == 'patched':
            group['patched'].add(m['cve_entry_id'])
        group['ports'] |= _ports_of(m)
        group['read_at'] = group['read_at'] or read_at
        group['updated'] = max(group['updated'], m['updated_at'])
        group['cpe'], group['derived'] = group['cpe'] or str(ev.get('cpe') or ''), group['derived'] or bool(ev.get('cpe_derived'))
        if ev.get('ip'):
            group['addresses'].add(str(ev['ip']))
    return out


def _note_ports(rows, seen, groups, sub):
    """Say on each technology match which ports state its version (``evidence.ports``): a technology names none, and only the port tells later whether the
    version went away or moved. A port that stated it and is silent now stays on the list."""
    for row in rows:
        if row['subdomain_id'] != sub.pk or row['source'] != 'tech' or row['version_in_range'] is not True:
            continue
        key, version = _key(row['matched_product']), row['matched_version']
        ports = {p for p in seen.exact.get((key, version), ()) if p}
        group = groups.get(('tech', key, version))
        if group:
            ports |= seen.silent(key, group['ports'], version) & group['ports']
        if ports:
            row['evidence']['ports'] = sorted(ports)[:20]


def collect(sub, product_index, cve_by_id, rows, scan_history=None, min_confidence=0.0):
    """Append the rows of the versions ``sub`` stated last and shows no more (see the module's words). Returns how many."""
    if getattr(sub, 'target_domain_id', None) is None or not sub.pk:
        return 0
    if not hasattr(sub, '_last_matches'):
        prefetch([sub])
    try:
        return _collect(sub, product_index, cve_by_id, rows, scan_history, min_confidence)
    finally:
        del sub._last_matches, sub._version_rows  # read for this pass: the next one reads what this one stores


def _collect(sub, product_index, cve_by_id, rows, scan_history, min_confidence):
    from cveFeed import correlation, distro, match_policy
    own = [r for r in rows if r['subdomain_id'] == sub.pk]
    if not sub._last_matches and not any(r['source'] == 'tech' for r in own):
        return 0
    seen, groups = Seen(sub), _groups(sub)
    _note_ports(own, seen, groups, sub)
    if CONFIDENCE < min_confidence:
        return 0
    strong = {r['cve_entry_id'] for r in own if r['version_in_range'] is True}
    added = 0
    for (source, key, version), group in groups.items():
        if group['addresses'] and not group['addresses'] & seen.addresses:
            continue  # the name points somewhere else now: that server is not here to be ruled in or out
        ports = seen.silent(key, group['ports'], version)
        if not ports:
            continue
        port = min(ports)
        was = next((seen.earlier[(key, p)] for p in sorted(ports) if (key, p) in seen.earlier), None)
        read_at = group['read_at'] or (was[1] if was else '') or group['updated'].isoformat()
        found, taken = [], set()
        for name in group['names']:
            mine = []
            correlation._record_matches(
                sub, name, version, correlation._norm(name), source, product_index, cve_by_id, 0.0, scan_history, mine, cpe=group['cpe'], cpe_derived=group['derived'],
                evidence={'source': source, **({'port': port} if port and source == 'port' else {}), **({'ports': sorted(ports)} if port and source == 'tech' else {}),
                          **({'cpe': group['cpe'][:255]} if group['cpe'] else {}), **({'cpe_derived': True} if group['derived'] else {}),
                          **({'ip': sorted(group['addresses'] & seen.addresses)[0]} if group['addresses'] else {})})
            for row in mine:
                if row['cve_entry_id'] in taken or row['cve_entry_id'] in strong or row['cve_entry_id'] in group['patched'] or row['version_in_range'] is False:
                    continue
                taken.add(row['cve_entry_id'])
                found.append(row)
        for row in found:
            held = group['cves'].get(row['cve_entry_id'])
            if row['version_in_range'] is None and held is None:
                continue  # an advisory with no range is no news of an old version
            row['matched_product'] = held or row['matched_product']
            row['matched_version'] = shown(version, read_at)[:100]
            row['version_in_range'], row['confidence'] = None, CONFIDENCE
            row['distro_status'], row['distro_fixed_version'] = distro.NO_DATA, ''
            row['evidence'] = {**{k: v for k, v in row['evidence'].items() if k not in ('raw_version', *match_policy.UNKNOWN_FLAGS)}, 'raw_version': '',
                               FLAG: {'version': version, 'read_at': read_at}}
        if not found:
            continue
        # a candidate made from the bare product or from a range says less than the version it stated
        weak = {id(r) for r in own if r['cve_entry_id'] in taken and r['version_in_range'] is None}
        rows[:] = [r for r in rows if id(r) not in weak]
        rows += found
        added += len(found)
    return added


def last_known(match):
    """``(version, date)`` of a match that stands on a version no longer shown, or ``('', '')``."""
    ev = match.evidence if isinstance(getattr(match, 'evidence', None), dict) else {}
    held = ev.get(FLAG) if isinstance(ev.get(FLAG), dict) else {}
    return str(held.get('version') or '')[:60], str(held.get('read_at') or '')[:10]


def bare(version):
    """``1.18.0`` of ``1.18.0 (last read 2026-12-16)``."""
    return _SHOWN.sub('', str(version or ''))
