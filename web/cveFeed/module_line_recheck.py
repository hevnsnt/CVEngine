"""Once after the upgrade: judge again the matches a package registry's entry decided (#987).

Builds before #987 compared a version read from a product fingerprint (Grafana 12.3.3 from a web probe or a service banner, curl 8.5.0
from an operating system package) with every affected entry that names the product, the package registry entries included. Two shapes
put releases inside CVEs that are not theirs:

* The Go vulnerability database lists an application published as a Go module (``github.com/grafana/grafana``) as affected from ``0``,
  from a ``+incompatible`` version or from a pseudo-version, with no fix, because the application's releases are not valid versions of its
  module. That open range put every Grafana release inside CVEs fixed years ago (182 on one host).
* A registry package that only shares the product's name: GHSA-674j-7m97-j2p9 lists the NuGet package ``curl`` (a .NET packaging numbered
  7.30.0.1 and 7.30.0.2) as affected from 7.12.3 with no fix, so every curl from 7.12.3 on fell inside CVE-2018-1000120.

``correlation.fingerprint_entries`` now compares an entry of NuGet, npm, PyPI, Go, Maven or crates.io only with a version read from that
registry's own files (a client-side library's own packagings excepted), and leaves out the Go module line and open ranges beside bounded
ones.

A full correlation of a host closes what it no longer produces (``close_stale``), but only when that host is correlated again against
those CVEs, and a host's own inventory report closes only the matches of its current host row. ``recheck_once`` does it one time, from the
first correlation after the upgrade (a durable BackgroundCursor marker, as ``library_reopen.reopen_once``): it finds the open matches whose
deciding entry is of those shapes (``decided_on_module_line``). Correlated matches have their hosts correlated again against those CVEs
only; a match another entry still holds in range stays, the rest close through the usual stale rule (deleted, or kept as not affected
with its remediation state when a person worked it). A host-reported match (``source='host'``) is judged again from its own evidence (the
package names and the version the host reported, ``host_still_in_range``) and is closed as not affected, the way the inventory pass closes
a match, when no entry its version may be read against holds it in range. Each project gets one activity line with its own count.

A product whose release IS one package's version (``correlation.RELEASE_PACKAGES``: Twisted Web and PyPI twisted) keeps that package's
entries, so the pass leaves its matches open. ``restore_once`` opens again, one time, the matches of such a product that the stale rule
closed on a server that ran the pass before the list existed, never one a person closed.
"""
import logging
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

logger = logging.getLogger(__name__)

# the pass first ran under 'module_line_recheck_987' (Go module ranges only): a new lane makes a host that already ran it run the wider pass
ONCE_LANE = 'package_entry_recheck_987'
CLAIMED, DONE = 2, 1  # BackgroundCursor.last_pk: claimed by a worker (with its time in updated_at), or done
CLAIM_TIMEOUT = timedelta(hours=1)  # a claim older than this was a worker that died: the next correlation runs it again (it is idempotent)
CHUNK = 2000
HOST_SOURCE = 'host'
HOST_CLOSED_REASON = ('Closed automatically: the version the host reported was read against {entry}, which describes that registry\'s '
                      'package, not the software the host runs.')


def _deciding_entry(match, affected):
    evidence = match.evidence if isinstance(match.evidence, dict) else {}
    index = evidence.get('affected_index')
    if not isinstance(index, int) or not 0 <= index < len(affected) or not isinstance(affected[index], dict):
        return None
    return affected[index]


def decided_on_module_line(match, affected):
    """True when the match was put in range by an entry ``fingerprint_entries`` would not compare its version with: an entry of a package
    registry (``correlation.foreign_package_entry``: never for a fingerprint or a host's package, a client-side library's own packagings
    excepted), a language ecosystem entry with no upper bound, or a range on a Go module's own version line. ``affected`` is the CVE's
    cleaned affected list."""
    from cveFeed import correlation
    from cveFeed.detection import library_key
    evidence = match.evidence if isinstance(match.evidence, dict) else {}
    rng = evidence.get('range') if isinstance(evidence.get('range'), dict) else {}
    if rng and correlation._module_line_range(rng):
        return True
    item = _deciding_entry(match, affected)
    if item is None:
        return False
    if correlation.foreign_package_entry(item, None, library_key(getattr(match, 'matched_product', '') or '') or ''):
        return True
    ranges = [r for r in item.get('ranges') or [] if isinstance(r, dict)]
    return correlation.is_language_ecosystem(item) and not any(correlation._upper_bounded(r) for r in ranges)


def _open(qs):
    from cveFeed.closure import CLOSED
    return qs.filter(version_in_range=True).exclude(remediation_status__in=CLOSED).exclude(ai_verdict='not_affected')


def _scan(base):
    """The matches of ``base`` (ordered by pk) that ``decided_on_module_line`` picks, each with its CVE's affected list cleaned."""
    from cveFeed import correlation
    last = 0
    while True:
        batch = list(base.filter(pk__gt=last)[:CHUNK])
        if not batch:
            break
        last = batch[-1].pk
        for match in batch:
            affected = correlation.clean_affected(match.cve_entry.affected)
            if decided_on_module_line(match, affected):
                match.cve_entry.affected = affected
                yield match


def candidates():
    """``{cve id: CVEEntry}`` and ``{subdomain id: project id}`` of the open in-range correlated matches decided on such an entry, and their
    count."""
    from cveFeed import correlation
    from cveFeed.models import CVEMatch
    cves, hosts, count = {}, {}, 0
    base = _open(CVEMatch.objects.filter(source__in=correlation._CORRELATED_SOURCES)).select_related(
        'cve_entry', 'subdomain__target_domain').order_by('pk')
    for match in _scan(base):
        cves[match.cve_entry.id] = match.cve_entry
        domain = match.subdomain.target_domain if match.subdomain_id else None
        hosts[match.subdomain_id] = domain.project_id if domain else None
        count += 1
    return cves, hosts, count


def host_candidates():
    """The open in-range host-reported matches (``source='host'``) decided on such an entry."""
    from cveFeed.models import CVEMatch
    base = _open(CVEMatch.objects.filter(source=HOST_SOURCE)).select_related('cve_entry', 'subdomain__target_domain').order_by('pk')
    return list(_scan(base))


def host_still_in_range(match):
    """Whether the host's own evidence on ``match`` (the package names and the version it reported) still puts the version inside an entry
    of the CVE under today's reading, looked up by exact name as ``inventory_match.collect`` does."""
    from cveFeed import correlation, inventory_match
    evidence = match.evidence if isinstance(match.evidence, dict) else {}
    raw = str(evidence.get('raw_version') or match.matched_version or '')
    kind = evidence.get('ecosystem') if evidence.get('ecosystem') in ('os', 'kernel') else 'package'
    ver = inventory_match.parse_reported_version({'kind': kind, 'version': raw})
    if ver is None:
        return False
    names = [n for n in dict.fromkeys((evidence.get('component'), match.matched_product)) if isinstance(n, str) and n.strip()]
    cve = match.cve_entry
    view = inventory_match._exact_view(correlation.build_product_index([cve]), {correlation._norm(n) for n in names})
    for name in names:
        for _cve, _product, in_range in correlation._match_candidates(name, ver, correlation._norm(name), view, {cve.id: cve},
                                                                         os_package=True):
            if in_range is True:
                return True
    return False


def _close_host(matches, now):
    """Close the host-reported ``matches`` as the inventory pass closes a match its report no longer supports. Returns the host row ids."""
    from cveFeed.models import CVEMatch
    touched = set()
    for match in matches:
        item = _deciding_entry(match, match.cve_entry.affected) or {}
        entry = f"the {item.get('ecosystem') or 'registry'} package {item.get('package') or item.get('product') or match.matched_product}"
        CVEMatch.objects.filter(pk=match.pk).update(ai_verdict='not_affected', confidence=0.0, ai_model='deterministic-inventory',
                                                    ai_reason=HOST_CLOSED_REASON.format(entry=entry), updated_at=now)
        touched.add(match.subdomain_id)
    return touched


def recheck(apply=True):
    """Correlate the hosts of the matches ``candidates`` finds again, against those CVEs only, and judge the host-reported ones again
    (``host_still_in_range``). Idempotent: a closed match is no longer a candidate. With ``apply=False`` it only counts. Returns
    ``{'candidates', 'closed', 'hosts', 'projects': {project id: closed}}``."""
    from cveFeed import correlation
    from cveFeed.models import CVEMatch
    from startScan.models import Subdomain
    cves, hosts, count = candidates()
    reported = host_candidates()
    out = {'candidates': count + len(reported), 'closed': 0, 'hosts': len(set(hosts) | {m.subdomain_id for m in reported}), 'projects': {}}
    if not apply:
        return out

    def closed(project):
        out['closed'] += 1
        out['projects'][project] = out['projects'].get(project, 0) + 1

    if cves:
        def open_pairs():
            return dict(_open(CVEMatch.objects.filter(subdomain_id__in=list(hosts), cve_entry_id__in=list(cves),
                                                      source__in=correlation._CORRELATED_SOURCES)).values_list('pk', 'subdomain_id'))

        before = open_pairs()
        index = correlation.build_product_index(cves.values())
        subs = Subdomain.objects.filter(id__in=list(hosts)).prefetch_related('technologies', 'ip_addresses__ports')
        correlation.correlate_subdomains(subs, index, cves)
        after = open_pairs()
        for pk, sub_id in before.items():
            if pk not in after:
                closed(hosts.get(sub_id))
    stale = [m for m in reported if not host_still_in_range(m)]
    if stale:
        touched = _close_host(stale, timezone.now())
        for match in stale:
            domain = match.subdomain.target_domain if match.subdomain_id else None
            closed(domain.project_id if domain else None)
        from cveFeed import scoring
        scoring.rescore_subdomain_ids(touched)
    return out


def _claim(lane=ONCE_LANE):
    from cveFeed.models import BackgroundCursor
    with transaction.atomic():
        cursor, _ = BackgroundCursor.objects.select_for_update(skip_locked=True).get_or_create(lane=lane)
        if cursor.last_pk == DONE or (cursor.last_pk == CLAIMED and cursor.updated_at > timezone.now() - CLAIM_TIMEOUT):
            return False
        cursor.last_pk = CLAIMED
        cursor.save(update_fields=['last_pk', 'updated_at'])
        return True


def recheck_once():
    """The one-time run of ``recheck``, from the first correlation after the upgrade: a durable marker (BackgroundCursor ``ONCE_LANE``)
    makes every later call a single indexed read. Never fatal: a failure is logged and the claim lapses, so a later correlation runs it
    again. Returns the counts, or None when it already ran (or another worker holds it)."""
    from cveFeed import activity
    from cveFeed.models import BackgroundCursor
    if BackgroundCursor.objects.filter(lane=ONCE_LANE, last_pk=DONE).exists():
        return None
    try:
        if not _claim():
            return None
        counts = recheck(apply=True)
        BackgroundCursor.objects.filter(lane=ONCE_LANE).update(last_pk=DONE, updated_at=timezone.now())
    except Exception:  # noqa: BLE001 - a cleanup must never stop correlation
        logger.exception('could not judge again the matches a package registry entry decided')
        return None
    for project_id, count in counts['projects'].items():
        if project_id is not None and count:
            activity.log('confirm', f'{count} CVE match(es) closed: an entry for a package of NuGet, npm, PyPI, Go, Maven or crates.io (or an '
                                    'open Go module range) had put the product\'s version in range, while that entry describes the '
                                    'registry\'s package, not the product',
                         project=project_id, decision='closed_module_line_matches', closed=count)
    logger.info('module line recheck: %s', counts)
    return counts


# A server that ran the pass above before ``correlation.RELEASE_PACKAGES`` existed closed the matches of a product whose release IS the
# package's version (Twisted Web 22.1.0 and PyPI twisted) through the stale rule. ``restore_once`` correlates those hosts again one time,
# against those CVEs only, so the matches the list now supports open again. Only the stale rule's own closures are candidates: a match a
# person closed (its remediation status) is never one, and correlation never changes a remediation status, so nothing a person closed reopens.
RESTORE_LANE = 'release_package_restore_987'
STALE_REASON = 'Closed automatically: the host no longer matches'


def _release_pairs():
    from cveFeed import correlation
    return frozenset(pair for pairs in correlation._RELEASE_INDEX.values() for pair in pairs)


def restore_candidates():
    """``{cve id: CVEEntry}`` and ``{subdomain id: project id}`` of the correlated matches the stale rule closed whose deciding entry is a
    package of ``correlation.RELEASE_PACKAGES``, leaving out every match whose remediation status a person closed, and their count."""
    from cveFeed import correlation
    from cveFeed.closure import CLOSED
    from cveFeed.models import CVEMatch
    pairs = _release_pairs()
    cves, hosts, count, last = {}, {}, 0, 0
    base = (CVEMatch.objects.filter(source__in=correlation._CORRELATED_SOURCES, ai_verdict='not_affected', ai_reason__startswith=STALE_REASON)
            .exclude(remediation_status__in=CLOSED).select_related('cve_entry', 'subdomain__target_domain').order_by('pk'))
    while True:
        batch = list(base.filter(pk__gt=last)[:CHUNK])
        if not batch:
            break
        last = batch[-1].pk
        for match in batch:
            affected = correlation.clean_affected(match.cve_entry.affected)
            item = _deciding_entry(match, affected)
            if item is None or not correlation.own_release_package(item, pairs):
                continue
            match.cve_entry.affected = affected
            cves[match.cve_entry.id] = match.cve_entry
            domain = match.subdomain.target_domain if match.subdomain_id else None
            hosts[match.subdomain_id] = domain.project_id if domain else None
            count += 1
    return cves, hosts, count


def restore(apply=True):
    """Correlate the hosts of ``restore_candidates`` again, against those CVEs only. Returns ``{'candidates', 'reopened', 'hosts',
    'projects': {project id: reopened}}``; with ``apply=False`` it only counts."""
    from cveFeed import correlation
    from cveFeed.models import CVEMatch
    from startScan.models import Subdomain
    cves, hosts, count = restore_candidates()
    out = {'candidates': count, 'reopened': 0, 'hosts': len(hosts), 'projects': {}}
    if not apply or not cves:
        return out

    def closed_pairs():
        return dict(CVEMatch.objects.filter(subdomain_id__in=list(hosts), cve_entry_id__in=list(cves), source__in=correlation._CORRELATED_SOURCES,
                                            ai_verdict='not_affected', ai_reason__startswith=STALE_REASON).values_list('pk', 'subdomain_id'))

    before = closed_pairs()
    index = correlation.build_product_index(cves.values())
    subs = Subdomain.objects.filter(id__in=list(hosts)).prefetch_related('technologies', 'ip_addresses__ports')
    correlation.correlate_subdomains(subs, index, cves)
    after = closed_pairs()
    for pk, sub_id in before.items():
        if pk not in after:
            out['reopened'] += 1
            project = hosts.get(sub_id)
            out['projects'][project] = out['projects'].get(project, 0) + 1
    return out


def restore_once():
    """The one-time run of ``restore`` (BackgroundCursor ``RESTORE_LANE``), after ``recheck_once`` in the same correlation. Never fatal."""
    from cveFeed import activity
    from cveFeed.models import BackgroundCursor
    if BackgroundCursor.objects.filter(lane=RESTORE_LANE, last_pk=DONE).exists():
        return None
    try:
        if not _claim(RESTORE_LANE):
            return None
        counts = restore(apply=True)
        BackgroundCursor.objects.filter(lane=RESTORE_LANE).update(last_pk=DONE, updated_at=timezone.now())
    except Exception:  # noqa: BLE001 - a cleanup must never stop correlation
        logger.exception('could not correlate again the matches of a product whose release is a package version')
        return None
    for project_id, count in counts['projects'].items():
        if project_id is not None and count:
            activity.log('confirm', f'{count} CVE match(es) open again: the product\'s release is the version of the package the advisory '
                                    'names (for example Twisted Web and PyPI twisted)',
                         project=project_id, decision='reopened_release_package_matches', reopened=count)
    logger.info('release package restore: %s', counts)
    return counts
