"""A version read only as a range, compared with a CVE as the range it is.

nmap prints a range where its probe cannot tell more ("9.6.0 or later", "8.3.0 - 8.3.7", "3.X - 4.X"), and a page can state a release line and no release
("Apache HTTP Server Version 2.4"). Such text used to be dropped before matching (``correlation.stated_version``): read as its first number it matched a
PostgreSQL 16 as 9.6.0, so it was read as no version at all. ``parse`` keeps it as a ``Span`` and ``verdict`` says of one affected entry:

  True   every release of the span is affected;
  False  no release of it is;
  None   some are, or the entry's bounds cannot be read: the exact version decides.

A **release line** is a line, whoever reads it (``line_of``): Apache with ``ServerTokens Minor`` says "Apache/2.4", and a patched 2.4.66 says exactly that.
How many numbers a release of a product has is its own (``RELEASE_PARTS``): "2.4" is a line of Apache and "4.96" a release of Exim. A product the table does
not know keeps its version, and is read as a line only against a CVE whose own bounds go on past it ("3.7" against "fixed in 3.7.2": ``goes_on``).

A mistake must only ever cost certainty: a span's end is read as wide as its text allows, a fix inside the span makes the answer None, and an answer that the
exact rules would not give the span's own first release (``correlation.range_verdict``) is None too. Pure.
"""
import re

from cveFeed import fix_lists

_NUMBER = r'(\d{1,6}(?:\.\d{1,9}){0,4})'
_OPEN = re.compile(rf'^{_NUMBER} or (later|newer|earlier|older)$', re.I)
_BETWEEN = re.compile(rf'^{_NUMBER}(\.x)? - {_NUMBER}(\.x)?$', re.I)
_LINE = re.compile(rf'^{_NUMBER}\.x$', re.I)
_BOUNDS = ('introduced', 'fixed', 'lastAffected')


class Span(tuple):
    """A range of releases. The tuple is its first release, so a comparison that knows no range reads the lowest one. ``end``: the first release past it
    (None: it has no end). ``last``: the last release, where the text names one. ``text``: as it was read."""
    end = last = None
    text = ''


def _numbers(text):
    return tuple(int(part) for part in text.split('.'))


def _next(numbers):
    return numbers[:-1] + (numbers[-1] + 1,)


def _span(first, end, last, text):
    out = Span(first)
    out.end, out.last, out.text = end, last, text
    return out


def parse(text):
    """The ``Span`` a version text states, or None: an exact version, or words that are no range."""
    text = re.sub(r'\s+', ' ', str(text or '')).strip()
    found = _OPEN.match(text)
    if found:
        named = _numbers(found.group(1))
        if found.group(2).lower() in ('later', 'newer'):
            return _span(named, None, None, text)
        return _span((0,), _next(named), named, text)
    found = _BETWEEN.match(text)
    if found:
        first, last = _numbers(found.group(1)), _numbers(found.group(3))
        size = max(len(first), len(last))
        if first + (0,) * (size - len(first)) > last + (0,) * (size - len(last)):
            return None
        return _span(first, _next(last), None if found.group(4) else last, text)
    found = _LINE.match(text)
    return _span(_numbers(found.group(1)), _next(_numbers(found.group(1))), None, text) if found else None


# the numbers a whole release of each product has: (names as any reader spells them, how many, or how many for its first number). What the project ships
# decides: every nginx, Apache, PHP, Tomcat release has three; Exim, OpenSSH, IIS, WordPress and Jenkins release with two
RELEASE_PARTS = tuple((re.compile(pattern, re.I), parts) for pattern, parts in (
    (r'^(?:apache ?)?(?:tomcat|coyote)\b|^apache tomcat', 3), (r'^(?:apache(?: ?http(?:d| ?server))?|apache2|httpd|apachegeneric)$', 3),
    (r'^openresty', 4), (r'^(?:nginx|tengine|lighttpd|haproxy|caddy|traefik|kong|envoy|litespeed|openlitespeed)', 3), (r'^varnish', 3),
    (r'^squid', lambda major: 3 if major < 4 else 2), (r'^(?:eclipse )?jetty', 3), (r'^(?:php|python|perl|ruby|node\.?js|openssl|libressl|mod_ssl|mod_perl)$', 3),
    (r'^(?:go|golang)$', 3), (r'^erlang', 3), (r'^asp\.net mvc$', 3), (r'^(?:jboss|wildfly|undertow|glassfish|payara|oracle weblogic)', 3),
    (r'^postgresql', lambda major: 3 if major < 10 else 2), (r'^(?:mysql|mariadb|percona|redis|valkey|mongodb|memcached|couchdb|cassandra|influxdb|clickhouse)', 3),
    (r'^(?:elasticsearch|kibana|logstash|opensearch|apache solr|rabbitmq|apache activemq)', 3), (r'^(?:microsoft )?sql server', 3),
    (r'^(?:samba|smbd|openldap|dovecot|proftpd|pure-?ftpd|vsftpd|postfix|isc bind|bind|named|unbound|powerdns)\b', 3),
    (r'^(?:grafana|gitlab|gitea|forgejo|jira|confluence|bitbucket|sonarqube|nexus repository|artifactory|keycloak|vault|consul|nomad|prometheus|minio|docker'
     r'|kubernetes|etcd|harbor|rancher|argo ?cd|portainer|nextcloud|phpmyadmin|magento|joomla|typo3|discourse|mattermost|zabbix|moodle|roundcube)', 3),
    (r'^drupal', lambda major: 3 if major >= 8 else 2), (r'^(?:pan-os|fortios|sonicos|vmware esxi?|vmware vcenter|netscaler|citrix)', 3),
    (r'^cisco adaptive security appliance|^cisco asa', 3), (r'^microsoft exchange', 3), (r'^(?:next\.js|laravel|django|spring boot|werkzeug|gunicorn|express)$', 3),
    # release with two numbers, or with as many as they like: what they state is the release
    (r'^(?:exim|openssh|dropbear|wordpress|jenkins|webmin|miniserv|dnsmasq|thttpd|mini_httpd|routeros)', 2),
    (r'^(?:microsoft[ -]iis|iis|internet information s|allegro|rompager|simplehttp|mod_wsgi|sendmail|cups|curl|sqlite|asterisk|splunk|plesk|arr|sharepoint'
     r'|microsoft sharepoint|\.net framework)', 1),
))
_PLAIN = re.compile(r'^[vV]?(\d{1,6}(?:\.\d{1,9}){0,2})$')


def holds(span, version):
    """Whether the parsed ``version`` is one of the releases of ``span``."""
    from cveFeed.correlation import _vcmp
    return _vcmp(version, span) >= 0 and (span.end is None or _vcmp(version, span.end) < 0)


def _parts_of(name, major):
    parts = next((parts for pattern, parts in RELEASE_PARTS if pattern.search(str(name or '').strip())), None)
    return parts(major) if callable(parts) else parts


def line_of(name, version):
    """The ``Span`` of a version that names a release line of product ``name`` and no release ("2.4" of Apache: every 2.4 release), or None."""
    from cveFeed.correlation import stated_version
    found = _PLAIN.match(str(version or '').strip())
    if not found or not stated_version(name, found.group(1)):
        return None  # no number, or a protocol's (Apache-Coyote/1.1)
    numbers = _numbers(found.group(1))
    parts = _parts_of(name, numbers[0])
    return _span(numbers, _next(numbers), None, f'{found.group(1)}.x') if parts and len(numbers) < parts else None


def is_line(name, version):
    return line_of(name, version) is not None


def line_evidence(name, version):
    """The ``evidence.range`` of a reading whose version is a release line (``edge_builds.RANGE_OUTCOME``), or None."""
    span = line_of(name, version)
    if span is None:
        return None
    return {'product': re.sub(r'[^a-z0-9]+', '-', str(name).lower()).strip('-')[:60], 'line': span.text, 'candidates': [span.text], 'ranges': [],
            'basis': 'the service states its release line and no release'}


def goes_on(name, version, item):
    """Whether a bound of the affected entry ``item`` names a release inside what ``version`` of a product outside ``RELEASE_PARTS`` may be the line of: "3.7"
    against "fixed in 3.7.2" is every release before the fix and after it."""
    from cveFeed.correlation import parse_version
    found = _PLAIN.match(str(version or '').strip())
    numbers = _numbers(found.group(1)) if found else ()
    if not numbers or len(numbers) > 2 or _parts_of(name, numbers[0]) is not None:
        return False
    for rng in item.get('ranges') or []:
        for key in _BOUNDS if isinstance(rng, dict) else ():
            bound = parse_version(rng[key], strict=True) if rng.get(key) else None
            if bound and len(bound) > len(numbers) and tuple(bound[:len(numbers)]) == numbers and any(bound[len(numbers):]):
                return True
    return False


def _affected(rng):
    """``(first, end, whether the end itself is affected)`` of one affected range, or None when it cannot be read for a span."""
    from cveFeed.correlation import _semver_range, parse_version
    if not _semver_range(rng) or rng.get('line_only') or rng.get('build_bound'):
        return None
    bounds = {key: parse_version(rng[key], strict=True) if rng.get(key) else None for key in _BOUNDS}
    if any(rng.get(key) and bounds[key] is None for key in _BOUNDS) or not any(bounds.values()):
        return None
    return bounds['introduced'] or (0,), bounds['fixed'] or bounds['lastAffected'], not bounds['fixed']


def _covers(affected, span):
    from cveFeed.correlation import _vcmp
    first, end, inclusive = affected
    if _vcmp(first, span) > 0:
        return False
    if end is None:
        return True
    if span.last is not None and (_vcmp(span.last, end) <= 0 if inclusive else _vcmp(span.last, end) < 0):
        return True
    return span.end is not None and not inclusive and _vcmp(span.end, end) <= 0


def _meets(affected, span):
    from cveFeed.correlation import _vcmp
    first, end, inclusive = affected
    if span.end is not None and _vcmp(first, span.end) >= 0:
        return False
    return end is None or (_vcmp(span, end) <= 0 if inclusive else _vcmp(span, end) < 0)


def verdict(span, item, extra=()):
    """``(result, deciding range, False)`` for one affected entry, the shape ``correlation.item_verdict`` returns. ``extra``: the fixed bounds of the sibling
    entries for the same product."""
    from cveFeed.correlation import _vcmp, prepared_ranges, range_verdict
    ranges = [r for r in item.get('ranges') or [] if isinstance(r, dict)]
    read = [(rng, _affected(rng)) for rng in prepared_ranges(ranges, keep_unusable=True)]
    if not read:
        return None, None, False
    whole = next((rng for rng, affected in read if affected and _covers(affected, span)), None)
    if whole is not None:
        # a fix inside the span closes a line of it, whichever entry states it: the span is then only partly affected
        fixes = [affected[1] for rng, affected in read if rng is not whole and affected and affected[1] is not None and not affected[2]]
        fixes += [affected[1] for affected in map(_affected, extra or ()) if affected and affected[1] is not None and not affected[2]]
        closed = any(_vcmp(fix, span) > 0 and (span.end is None or _vcmp(fix, span.end) < 0) for fix in fixes)
        ends = [tuple(span)] + ([span.last] if span.last is not None else [])
        if closed or any(range_verdict(end, ranges, extra=extra)[0] is not True for end in ends):
            return None, None, False
        return True, {k: str(whole[k])[:60] for k in _BOUNDS if whole.get(k)}, False
    if any(affected is None or _meets(affected, span) for _rng, affected in read) or item.get('builds'):
        return None, None, False
    if any(fix_lists.unsettled_between(tuple(span), span.end, rng) for rng, _affected_range in read):
        return None, None, False  # a release of the span may be on a line that a list of fixes does not name
    return (False if range_verdict(tuple(span), ranges, extra=extra)[0] is False else None), None, False


def exact_on_port(subdomain, name, number, span, read_at=None):
    """Whether an exact version of ``name`` inside ``span`` was read on the host's port ``number`` (a database's own greeting beside nmap's "9.6.0 or later"):
    it decides, and the range has nothing left to say. Not when the exact read is two weekly rounds older than the range (``read_at``), nor when several of the
    host's addresses answer on the port: which of them gave it is not known."""
    from cveFeed import correlation, service_records, source_versions
    from startScan.models import open_services
    if not number or sum(any(p.number == number for p in open_services(ip)) for ip in subdomain.ip_addresses.all()) > 1:
        return False
    key = service_records.identify(name)[0]
    for row in source_versions._rows(subdomain):
        if row.port != number or row.kind != 'version' or row.outcome != 'found' or not row.version or service_records.identify(row.product)[0] != key:
            continue
        ev = row.evidence if isinstance(row.evidence, dict) else {}
        exact = None if ev.get('line_only') or ev.get('reported') or parse(row.version) or is_line(row.product, row.version) else correlation.parse_version(row.version)
        if exact is None or (read_at and row.observed_at < read_at - service_records.UNSAID_AFTER):
            continue
        if holds(span, exact):
            return True
    return False


def exact_technology(technologies, name, span):
    """Whether one of the host's ``technologies`` (pairs of name and version) states an exact release of ``name`` inside ``span``: a technology names no port,
    and "PHP 8.1" beside "PHP 8.1.27" is the same PHP told twice."""
    from cveFeed import correlation, service_records
    key = service_records.identify(name)[0]
    for other, version in technologies:
        exact = correlation.parse_version(version) if version and not is_line(other, version) and not parse(version) else None
        if exact is not None and service_records.identify(other)[0] == key and holds(span, exact):
            return True
    return False


def collect(subdomain, product_index, cve_by_id, rows, scan_history=None, min_confidence=0.0, leads=None, unversioned=None):
    """Match the release lines the host's version readings state and no exact version (``edge_builds.RANGE_OUTCOME`` rows whose range names no edge
    appliance: ``version_catalogue.read_apache_manual``), as a port's range is matched. Returns how many rows."""
    from cveFeed import correlation, edge_builds
    found = 0
    for row in edge_builds.range_rows(subdomain):
        ev = row.evidence if isinstance(row.evidence, dict) else {}
        rng = ev.get('range') if isinstance(ev.get('range'), dict) else {}
        span = parse(rng.get('line') or '')
        if span is None or exact_on_port(subdomain, row.product, row.port, span, row.observed_at):
            continue
        found += correlation._record_matches(
            subdomain, row.product, '', correlation._norm(row.product), 'tech', product_index, cve_by_id, min_confidence, scan_history, rows, span=span,
            evidence={'source': 'tech', 'port': row.port or 0, 'said': str(ev.get('said') or '')[:300]}, leads=leads, unversioned=unversioned)
    return found
