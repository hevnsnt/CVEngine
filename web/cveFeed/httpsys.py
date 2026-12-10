"""Windows HTTP.sys CVEs on the hosts whose web server answers through HTTP.sys: "Windows family known, patch level unknown", and the HTTP/2
exposure that decides whether the HTTP/2 range over-read in HTTP.sys can be reached.

What is read (nothing here sends a request). HTTP.sys is the Windows kernel HTTP driver under IIS and every HTTP Server API application. A host
answers through it when what the scans already stored says so:

  * a Server header ``Microsoft-IIS/<version>`` or ``Microsoft-HTTPAPI/<version>`` (the host's stored Server header, a port's stored
    http-headers script output);
  * the port scan's product name for the port: ``Microsoft IIS httpd`` (with its version) or ``Microsoft HTTPAPI httpd``;
  * a technology named IIS (``Microsoft IIS:10.0``, ``IIS:8.5``).

What it means. IIS ships with Windows and its version names a range of Windows releases (``IIS_RELEASES``: IIS 10.0 is Windows Server 2016 and
later or Windows 10 and later, 8.5 is Windows Server 2012 R2 or Windows 8.1, 8.0 is 2012 or 8, 7.5 is 2008 R2 or 7). ``Microsoft-HTTPAPI/2.0``
alone names no release. When an NTLM challenge or SMB answer of the same host named the release exactly (``cveFeed.windows_builds``), that
release is used instead. Like the NTLM reading, none of this ever states the update revision, so the patch level is unknown.

Correlation (``collect_matches``, from ``correlation.collect_subdomain_matches``, before the NTLM candidates). A CVE is a candidate on such a host
when all of these hold:

  * its own words name HTTP.sys (``WORDS``: \"HTTP.sys\" or Microsoft's \"HTTP Protocol Stack\") in its title, description or summary;
  * its CVSS vector is network-reachable with no user interaction and it is not local only (``windows_builds`` rules, without its KEV or
    critical limit: a web server answering through HTTP.sys is the component itself, not a guess from the system);
  * one of its affected entries names a Windows release the host can run, and that entry's range covers the release
    (``windows_builds.covers``, the update revision free);
  * the host is the company's to patch: not a name on a vendor's own service (``hosting.vendor_front``: a CNAME, name or Server header of a
    SaaS or PaaS, or addresses all inside a vendor's published service ranges, such as a tenant's autodiscover name on Microsoft 365), and
    the sighting is not a port of a platform's shared address or an HTTPAPI banner on a remote management port (``sightings``). A stale
    candidate of such a host is closed with that reason by the next pass (``correlation.close_stale``), and by the sweep over every stored
    copy of the name (``close_vendor_candidates``, run by ``reconcile_invalid_correlations``): a copy a later scan replaced is never in the
    current pass.

The product of a candidate is the Windows release only when one release was read; otherwise it is ``MATCHED_PRODUCT`` (the component that
answered), and the evidence lists the releases HTTP.sys ships with that the record names.

The match has the Windows release candidates' source (``windows``) and their flag (``evidence.windows_patch_unknown``), so it is read as version
unknown everywhere: needs validation, never fire, never validated or triaged automatically. It is never ``version_in_range``. It also carries
``evidence.patch_level_unknown``: the component and its Windows family are read from what the server sends itself, only the patch level is not,
so a CVE on the KEV list or with a public exploit shows as likely (smoke), never fire, proof or an emergency (``threat.match_heat``). The explanation and
the confirmation guide name what was read (the header and the port) and the commands that read the update revision on the host.

HTTP/2 exposure. Some HTTP.sys flaws are reached only through one protocol, and the CVE record may not say so while the vendor's or the
researchers' write-up does. ``PROTOCOL_NEEDS`` lists them with the write-up's words. For such a CVE the host's HTTP/2 reading (ALPN, the
``http2`` service feature the hygiene check and the HTTP probe store, ``cveFeed.service_features``) is assessed: a fresh, direct ``yes`` on a
port HTTP.sys answers makes the match \"exposed until patched\" (confidence up by ``service_features.BOOST``, the evidence says so); anything
else leaves it a plain candidate. A ``no`` never rules the match out, because HTTP/3 (QUIC) reaches the same code and an outside check cannot
tell whether HTTP.sys accepts QUIC. Exposure is a precondition, never proof: the match stays version unknown and never fires or pages.

No probe of the flaw itself is sent. The HTTP/2 range over-read (CVE-2026-145705) could be shown only by sending the two-range request, and that
request makes HTTP.sys send bytes from past the end of a cached file (memory of the worker process: other users' pages, configuration files)
and, for an HTTP Server API application served from the kernel cache, stops the machine with a bug check. A check that reads a server's memory
or can stop it is not a read-only check, so cvENGINE reports the exposure and leaves the proof to the host owner's update revision.
"""
import functools
import logging
import re

logger = logging.getLogger(__name__)

WORDS = re.compile(r'\bHTTP\.sys\b|\bHTTP Protocol Stack\b', re.IGNORECASE)
_DB_WORDS = r'http\.sys|http protocol stack'  # the same words as a Postgres case-insensitive regex
FLAG = 'windows_patch_unknown'
MATCHED_PRODUCT = 'Windows HTTP.sys'  # the product of a candidate whose Windows release was not read (``collect_matches``)
UNKNOWN_CONFIDENCE = 0.4  # the Windows family is known, its patch level is not (the correlation floor)

# IIS ships with Windows: the IIS version names the Windows builds it can run on (Microsoft, "IIS release history"). 10.0 covers every
# build from 10.0.14393 on (Windows Server 2016 and Windows 10 Version 1607 and later), the rest one build each.
IIS_RELEASES = {
    '10.0': ('10.0.14393', None),
    '8.5': ('6.3.9600', '6.3.9600'),
    '8.0': ('6.2.9200', '6.2.9200'),
    '7.5': ('6.1.7601', '6.1.7601'),
    '7.0': ('6.0.6003', '6.0.6003'),
}

# HTTP.sys CVEs whose record does not say which protocol reaches the flaw, and the write-up that does. ``feature`` is a service feature
# (``cveFeed.service_features``) whose ``yes`` reading exposes the host; it never rules a host out (see the module docstring).
PROTOCOL_NEEDS = {
    'CVE-2026-145705': {
        'feature': 'http2',
        'what': 'HTTP/2 or HTTP/3',
        'quote': 'Only turning off HTTP/2 and HTTP/3 stops the over-read and the crash.',
        'source': 'https://iis2bleed.com (How do I fix it)',
        'workaround': ('Until the update is installed, turn off HTTP/2 and HTTP/3 in HTTP.sys (the EnableHttp2Tls, EnableHttp2Cleartext and '
                       'EnableHttp3 values under HKLM\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters set to 0, then restart), or '
                       '"Disable HTTP/2" and "Disable QUIC" on each HTTPS binding in IIS Manager. Clients fall back to HTTP/1.1.'),
    },
}

_SERVER = re.compile(r'\bMicrosoft-(IIS|HTTPAPI)/(\d{1,2}\.\d{1,2})\b', re.IGNORECASE)
_SCANNED = re.compile(r'^Microsoft (IIS|HTTPAPI) httpd\b', re.IGNORECASE)
_TECH = re.compile(r'^(?:Microsoft[ -]?)?(IIS)(?:\s*[: ]\s*(\d{1,2}\.\d{1,2}))?$', re.IGNORECASE)
_VERSION = re.compile(r'^(\d{1,2}\.\d{1,2})')
WINRM_PORTS = (5985, 5986, 47001)  # Windows Remote Management (WS-Management over HTTP, HTTPS, and the local listener): HTTP.sys, not a web server


def _build_key(build):
    return tuple(int(x) for x in str(build).split('.'))


@functools.lru_cache(maxsize=16)
def iis_releases(version):
    """The Windows release entries (``data/windows_builds.json``) an IIS version can run on, server releases first; () for a version the table
    does not list."""
    from cveFeed import windows_builds
    span = IIS_RELEASES.get(str(version or ''))
    if span is None:
        return ()
    low, high = _build_key(span[0]), _build_key(span[1]) if span[1] else None
    out = [e for e in windows_builds.data()['releases'] if _build_key(e['build']) >= low and (high is None or _build_key(e['build']) <= high)]
    return tuple(sorted(out, key=lambda e: (e['line'] != 'server', _build_key(e['build']))))


# ----------------------------------------------------------------------------- what the host shows (pure, then stored data)

def parse_server(text):
    """``('IIS' | 'HTTPAPI', version)`` from a Server header value, or None."""
    found = _SERVER.search(str(text or '')[:300])
    return (found.group(1).upper(), found.group(2)) if found else None


def sightings(sub, ports=None, skipped=None):
    """``[{'kind': 'IIS' | 'HTTPAPI', 'version', 'port', 'said'}]``: where the stored scan data shows HTTP.sys answering for ``sub``. ``ports`` is
    ``[(address, Port)]`` (``version_sources._ports``). Two port readings are not the company's web server and are left out (``skipped``, when a
    list is given, receives why):

      * a port on a shared address (``hosting.shared_address``: flagged by the port stage as a platform's, or inside a CDN's or a vendor's
        published range): the banner is the platform's server, such as Microsoft 365's front that a tenant's autodiscover name answers from;
      * an HTTPAPI banner on a Windows Remote Management port (``WINRM_PORTS``): the WS-Management listener, not a web server. It serves no
        files and no ranges for the driver to cut, which the HTTP/2 range over-read needs (the iis2bleed.com write-up, under Who is
        affected: an application that serves HTTP/2 through http.sys and lets the driver process ranges). The Windows release behind it is read by its NTLM challenge
        (``cveFeed.windows_builds``)."""
    from cveFeed import hosting, version_catalogue
    if ports is None:
        from cveFeed import version_sources
        ports = version_sources._ports(sub)
    shared = {ip.address for ip in sub.ip_addresses.all() if ip.address and hosting.shared_address(ip)} if getattr(sub, 'pk', None) else set()
    out = []
    for address, port in ports:
        if (port.state or 'open') not in ('', 'open'):
            continue
        found = []
        product = str(port.product or '')
        scanned = _SCANNED.match(product)
        if scanned:
            version = _VERSION.match(str(port.version or ''))
            found.append({'kind': scanned.group(1).upper(), 'version': version.group(1) if version else '', 'port': port.number,
                          'said': f'port {port.number}: {product[:60]}{(" " + str(port.version)[:20]) if port.version else ""}'})
        scripts = ((port.extra or {}).get('scripts') or {}) if isinstance(port.extra, dict) else {}
        text = str(scripts.get('http-headers') or '') if isinstance(scripts, dict) else ''
        if text:
            server = version_catalogue.header_lines(text).get('server', '')
            parsed = parse_server(server)
            if parsed:
                found.append({'kind': parsed[0], 'version': parsed[1], 'port': port.number, 'said': f'port {port.number}: Server: {server[:80]}'})
        for item in found:
            if address in shared:
                why = 'shared'
            elif item['kind'] == 'HTTPAPI' and port.number in WINRM_PORTS:
                why = 'winrm'
            else:
                out.append(item)
                continue
            if skipped is not None:
                skipped.append({**item, 'why': why, 'address': address})
    parsed = parse_server(getattr(sub, 'webserver', '') or '')
    if parsed:
        out.append({'kind': parsed[0], 'version': parsed[1], 'port': 0, 'said': f'Server: {str(sub.webserver)[:80]}'})
    for tech in sub.technologies.all():
        found = _TECH.match(str(tech.name or '').strip())
        if found:
            out.append({'kind': 'IIS', 'version': found.group(2) or '', 'port': 0, 'said': f'technology {str(tech.name)[:60]}'})
    seen, unique = set(), []
    for item in out:
        key = (item['kind'], item['version'], item['port'])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def vendor_service(sub):
    """The vendor when ``sub`` is a name on a vendor's own service (``hosting.vendor_front``: a mail name pointed at Microsoft 365 by its CNAME or
    by addresses in Microsoft's published service ranges, an Azure App Service site), else ''. A CDN in front of the company's own server is not
    one: the origin is still theirs."""
    from cveFeed import hosting
    return hosting.vendor_front(sub)[0]


def stale_reason(sub, vendor_only=False):
    """Why the HTTP.sys, Windows and .NET Framework candidates of ``sub`` no longer stand when the host is not the company's to patch (the
    closing note ``correlation.close_stale`` stores), or '' when nothing here says so. ``vendor_only``: only a name on a vendor's own service
    (the note for a candidate that did not come from an HTTP.sys sighting)."""
    from cveFeed import hosting
    vendor, why = hosting.vendor_front(sub)
    if vendor:
        return (f"Closed automatically: {str(sub.name)[:120]} is a name on {vendor}'s own service ({why[:160]}), so what answers there is "
                f"{vendor}'s server and {vendor}'s to patch, not the company's.")
    if vendor_only:
        return ''
    skipped = []
    if sightings(sub, skipped=skipped) or not skipped:
        return ''
    if all(s['why'] == 'shared' for s in skipped):
        return ('Closed automatically: HTTP.sys answered only on an address a platform shares with other customers, so the banner is the '
                "platform's server, not the company's.")
    return ('Closed automatically: HTTP.sys answered only on a Windows Remote Management port, the management listener rather than a web '
            'server; the Windows release itself is read from its NTLM challenge.')


def candidate_releases(sub, seen):
    """``(entries, basis)``: the Windows releases the host can run, from its exact release reading when it has one (``windows_builds``), else
    from the IIS versions it shows; ``(None, basis)`` when only HTTP.sys itself shows (any Windows release)."""
    from cveFeed import windows_builds
    exact = windows_builds.host_releases(sub)
    if exact:
        entries = list({windows_builds.release_id(e): e for e, _w, _p, _s in exact}.values())
        return entries, 'the NTLM challenge or SMB answer names the release'
    versions = sorted({s['version'] for s in seen if s['kind'] == 'IIS' and s['version'] in IIS_RELEASES})
    if versions:
        entries = {windows_builds.release_id(e): e for v in versions for e in iis_releases(v)}
        return list(entries.values()), 'IIS ' + ' and '.join(versions) + ' ships with ' + _releases_text(list(entries.values()))
    return None, 'HTTP.sys answers (no IIS version read), so any Windows release'


def _releases_text(entries, limit=4):
    names = [e['name'] for e in entries]
    return ', '.join(names[:limit]) + (f' or {len(names) - limit} more' if len(names) > limit else '')


# ----------------------------------------------------------------------------- the CVEs

_POOL = {}


def httpsys_cves(cve_by_id):
    """``[(cve, [(affected index, item, release entry)])]``: the CVEs of a correlation pool whose words name HTTP.sys and whose Microsoft
    affected entries name a Windows release of the table, network-reachable without user interaction (memoised per pool; one query for the
    words, which the pool does not load)."""
    from cveFeed import windows_builds
    if _POOL.get('pool') is not cve_by_id:
        named = {}
        for cve in cve_by_id.values():
            if not reachable(cve):
                continue
            items = []
            for index, item in enumerate(cve.affected or []):
                if not isinstance(item, dict):
                    continue
                vendor = str(item.get('vendor') or '').lower()
                if vendor and 'microsoft' not in vendor:
                    continue
                entry = windows_builds.release_named(item.get('product'))
                if entry is not None:
                    items.append((index, item, entry))
            if items:
                named[cve.id] = (cve, items)
        worded = _worded(list(named)) if named else set()
        _POOL.update(pool=cve_by_id, cves=[named[pk] for pk in named if pk in worded])
    return _POOL['cves']


def _worded(pks):
    from django.db.models import Q

    from cveFeed.models import CVEEntry
    out = set()
    words = Q(title__iregex=_DB_WORDS) | Q(original_description__iregex=_DB_WORDS) | Q(summary__iregex=_DB_WORDS)
    for start in range(0, len(pks), 2000):
        out |= set(CVEEntry.objects.filter(pk__in=pks[start:start + 2000]).filter(words).values_list('pk', flat=True))
    return out


def reachable(cve):
    """A network vector with no user interaction, not local only (``windows_builds.eligible`` without its KEV or critical limit)."""
    from cveFeed import windows_builds
    vector = str(getattr(cve, 'cvss_vector', '') or '')
    if not windows_builds._AV_N.search(vector) or windows_builds._UI_NEEDED.search(vector):
        return False
    return not cve.__dict__.get('local_only')


# ----------------------------------------------------------------------------- HTTP/2 exposure

def protocol_exposure(sub, cve_id):
    """``{'feature', 'state', 'detail', 'why', 'what', 'quote', 'source', 'workaround'}`` for a CVE of ``PROTOCOL_NEEDS`` on ``sub``, or None.
    ``state`` is ``exposed`` (a fresh ``yes`` reading of the host itself, not of an edge in front of it) or ``unknown``; never ``ruled_out``
    (HTTP/3 reaches the same code and is not read)."""
    need = PROTOCOL_NEEDS.get(str(cve_id or '').upper())
    if need is None:
        return None
    from cveFeed import service_features
    state = service_features.assess(sub, need['feature'], {'exposed': ('yes',), 'clears': ()})
    hit = {p: v for p, v in (state.get('ports') or {}).items() if 'yes' in str(v).split(',')}
    out = {k: need[k] for k in ('feature', 'what', 'quote', 'source', 'workaround')}
    if state['state'] == 'exposed' and hit:
        ports_text = ', '.join(str(p) for p in sorted(hit)[:6])
        out.update(state='exposed', detail=f'HTTP/2 offered on port {ports_text}',
                   why=f'the host answers through HTTP.sys and offers HTTP/2 (ALPN h2) on port {ports_text}: exposed until the update is installed')
    else:
        out.update(state='unknown', detail=state.get('detail') or '',
                   why=state.get('why') or 'no recent HTTP/2 reading on a port HTTP.sys answers')
    return out


# ----------------------------------------------------------------------------- correlation

def collect_matches(subdomain, cve_by_id, rows, scan_history=None, min_confidence=0.0):
    """Append the HTTP.sys candidates of ``subdomain`` to ``rows`` (see the module docstring): one per host and CVE, never a version in range.
    Returns how many."""
    from cveFeed import service_features, windows_builds
    pool = httpsys_cves(cve_by_id)
    if not pool:
        return 0
    if vendor_service(subdomain):
        return 0  # a name on a vendor's own service (Microsoft 365, a PaaS): its HTTP.sys is the vendor's to patch, never the company's
    seen = sightings(subdomain)
    if not seen:
        return 0
    releases, basis = candidate_releases(subdomain, seen)
    allowed = None if releases is None else {windows_builds.release_id(e) for e in releases}
    taken = {r['cve_entry_id'] for r in rows if r.get('subdomain_id') == subdomain.id}
    ports = sorted({s['port'] for s in seen if s['port']})
    said = '; '.join(s['said'] for s in seen[:4])
    found = 0
    for cve, items in pool:
        if cve.id in taken:
            continue
        hits = []
        for index, item, entry in items:
            if allowed is not None and windows_builds.release_id(entry) not in allowed:
                continue
            rng = next((r for r in (item.get('ranges') or []) if windows_builds.covers(entry['build'], r)), None)
            if rng is not None:
                hits.append((index, item, entry, rng))
        if not hits:
            continue
        hits.sort(key=lambda h: (h[2]['line'] != 'server', _build_key(h[2]['build'])))  # server releases first: what a web server mostly runs
        names = list(dict.fromkeys(h[2]['name'] for h in hits))
        fixed = list({(h[2]['name'], str(h[3].get('fixed'))): {'release': h[2]['name'], 'fixed_build': str(h[3].get('fixed'))}
                      for h in hits if h[3].get('fixed')}.values())[:8]
        single = len(names) == 1
        index, item, entry, rng = hits[0]
        exposure = protocol_exposure(subdomain, cve.cve_id)
        confidence = UNKNOWN_CONFIDENCE
        if exposure and exposure['state'] == 'exposed':
            confidence = min(confidence + service_features.BOOST, service_features.BOOST_CAP)
        if confidence < min_confidence:
            continue
        fixed_build = fixed[0]['fixed_build'] if single and fixed else ''
        evidence = {'source': windows_builds.MATCH_SOURCE, FLAG: True, 'patch_level_unknown': True, 'raw_version': '',
                    'release': names[0] if single else ' or '.join(names[:4]), 'build': entry['build'] if single else '',
                    'windows': {'line': entry['line'] if single else '', 'candidates': names[:8], 'ambiguous': not single, 'basis': basis,
                                'sources': [], 'end_of_support': '', 'esu_until': '', 'lifecycle': ''},
                    'affected_index': index, 'range': {k: rng[k] for k in ('introduced', 'fixed', 'lastAffected') if rng.get(k)},
                    'fixed_build': fixed_build if windows_builds.fix_revision(fixed_build) is not None else '', 'fixed_builds': fixed,
                    'limit': 'httpsys', 'reading': f'HTTP.sys answers ({said[:200]})', 'port': ports[0] if ports else 0, 'said': said[:300],
                    'httpsys': {'sightings': seen[:6], 'basis': basis}}
        if exposure:
            evidence['exposure'] = exposure
        rows.append({'cve_entry_id': cve.id, 'subdomain_id': subdomain.id, 'source': windows_builds.MATCH_SOURCE,
                     # one release read (an NTLM answer, an IIS version that ships with one release): that release; several: the component
                     # that answered, never a release the host was not seen to run
                     'matched_product': ((str(item.get('product') or '') or entry['name']) if single else MATCHED_PRODUCT)[:255], 'matched_version': '',
                     'version_in_range': None, 'confidence': confidence,
                     'scan_history_id': scan_history.id if scan_history else subdomain.scan_history_id,
                     'distro_status': 'no_data', 'distro_fixed_version': '', 'evidence': evidence})
        taken.add(cve.id)
        found += 1
    return found


def host_ids(base_qs):
    """The ids of the Subdomain rows of ``base_qs`` that show HTTP.sys answering (``correlation.candidate_subdomains``)."""
    from django.db.models import Q

    from startScan.models import IpAddress, Port, Subdomain, Technology
    server = r'microsoft-(iis|httpapi)/'
    ports = Port.objects.filter(Q(product__iregex=r'^microsoft (iis|httpapi) httpd') | Q(**{'extra__scripts__http-headers__iregex': server}))
    ips = IpAddress.ports.through.objects.filter(port__in=ports).values('ipaddress_id')
    by_port = Subdomain.ip_addresses.through.objects.filter(ipaddress_id__in=ips).values('subdomain_id')
    techs = Technology.objects.filter(name__iregex=r'^(microsoft[ -]?)?iis([: ]|$)').values('id')
    by_tech = Subdomain.technologies.through.objects.filter(technology_id__in=techs).values('subdomain_id')
    return base_qs.filter(Q(webserver__iregex=server) | Q(id__in=by_port) | Q(id__in=by_tech)).values('id')


# ----------------------------------------------------------------------------- the sweep over every stored copy of a vendor's name

VENDOR_CANDIDATE_SOURCES = ('windows', 'runtime')  # HTTP.sys and the Windows release (windows); the .NET Framework patch level (runtime)


def close_vendor_candidates(match_model=None, subdomain_model=None):
    """Close the open candidates that stand on a name a vendor's own service answers for (``hosting.vendor_front``), on every stored
    copy of the name, not only the current inventory. ``correlation.close_stale`` reaches the rows of the current scans, so a copy that a
    later scan replaced kept its open candidate for good: the one-time count on the production scanner found 477 of them on one vendor's
    names. A closed candidate is not open, so a second pass closes nothing.

    Only rows still ``remediation_status='open'`` change, and only those no person acted on (``remediation_by``) and no template
    confirmed. A row is set to ``ai_verdict='not_affected'`` with the note ``stale_reason`` stores, the same note the stale-candidate
    closure stores. Returns ``{'closed': n, 'hosts': [subdomain ids whose candidates closed]}``. The models are the historical ones when
    a migration passes them; by default the live models are used."""
    from django.utils import timezone

    from cveFeed import hosting
    if match_model is None:
        from cveFeed.models import CVEMatch as match_model
    if subdomain_model is None:
        from startScan.models import Subdomain as subdomain_model
    open_rows = (match_model.objects.filter(source__in=VENDOR_CANDIDATE_SOURCES, remediation_status='open', remediation_by__isnull=True)
                 .exclude(ai_verdict='not_affected').exclude(template_result='vulnerable'))
    hosts = sorted(set(open_rows.values_list('subdomain_id', flat=True)))
    closed, touched = 0, []
    for start in range(0, len(hosts), 500):
        subs = subdomain_model.objects.filter(pk__in=hosts[start:start + 500]).prefetch_related('ip_addresses')
        for sub in subs:
            if not hosting.vendor_front(sub)[0]:
                continue
            reason = stale_reason(sub, vendor_only=True)
            if not reason:
                continue
            done = open_rows.filter(subdomain_id=sub.pk).update(ai_verdict='not_affected', confidence=0.0, updated_at=timezone.now(), ai_reason=reason)
            if done:
                closed += done
                touched.append(sub.pk)
    return {'closed': closed, 'hosts': touched}
