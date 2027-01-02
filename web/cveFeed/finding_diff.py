"""The diff state of each CVE match against the previous scan of its host (issue 1117, part 2).

A finding is compared with the copy of the same key (cveFeed.finding_key) on the newest earlier scan that holds its host:

- ``new``: that scan holds no copy of the key (a first sighting, or one that came back after it was resolved);
- ``changed``: it holds one, and the scan read something different: the matched version, the version's range result, the distribution's
  answer or the template's result (``CHANGED_FIELDS``). An AI verdict is not compared: a review can change it without a scan reading anything new;
- ``unchanged``: it holds one with the same readings.

``resolved`` is the other way round: a copy the previous scan held and the current scan of the same host does not (for a CVE the scan
checked: the ``covered`` pool of correlation). The previous copy is marked with ``resolved_in_host``, the host row of the scan that
found it gone, so the findings list reads the resolved findings of the current inventory from those rows. A later scan that holds the
key again clears the mark. A host that moved while a stage of its scan did not run gets no mark: whether the product still runs is not
known then (``_not_known``). Copies written before this release have ``diff_state`` '' and no mark until their host is scanned again.
"""
from django.db.models import Q

CHANGED_FIELDS = ('matched_version', 'version_in_range', 'distro_status', 'template_result')
STATES = ('new', 'changed', 'unchanged', 'resolved')


def _readings(row):
    return tuple(getattr(row, field) for field in CHANGED_FIELDS)


def _not_known(moves):
    """Those of ``moves`` (``{current host row: the row of the scan before}``) whose host has other addresses than before and whose scan has a stage that failed or
    that no scanner did. What the old address ran is not read there any more and was not fully looked for at the new one: it is not known, so nothing says that
    it is resolved. Two reads, and none when nothing is gone."""
    if not moves:
        return set()
    from cveFeed.discovery import FAILED
    from cveFeed.scanner_wait import unfinished_q
    from startScan.models import ScanActivity, Subdomain
    scans = dict(Subdomain.objects.filter(pk__in=moves).values_list('pk', 'scan_history_id'))
    part = set(ScanActivity.objects.filter(unfinished_q() | Q(status=FAILED), scan_of_id__in=set(scans.values())).values_list('scan_of_id', flat=True))
    moves = {now: before for now, before in moves.items() if scans.get(now) in part}
    if not moves:
        return set()
    at = {}
    for pk, address in Subdomain.ip_addresses.through.objects.filter(subdomain_id__in={*moves, *moves.values()}).values_list('subdomain_id', 'ipaddress__address'):
        at.setdefault(pk, set()).add(address)
    return {now for now, before in moves.items() if at.get(now) and at.get(before) and not at[now] & at[before]}


def apply(fresh, covered=None):
    """Set ``diff_state`` on the new matches ``fresh`` (in memory; the caller writes them), and mark the resolved copies of ``covered``
    hosts and CVEs (``covered`` is ``(subdomain_ids, cve_ids)``, as correlation passes it). Two or three reads for the whole batch."""
    from cveFeed.models import CVEMatch
    from startScan.models import Subdomain
    covered_hosts = set(covered[0]) if covered else set()
    cves = set(covered[1]) if covered else set()
    host_ids = {m.subdomain_id for m in fresh if m.subdomain_id} | covered_hosts
    if not host_ids:
        return
    hosts = {pk: (domain_id, name, scan) for pk, domain_id, name, scan in
             Subdomain.objects.filter(pk__in=host_ids).order_by().values_list('pk', 'target_domain_id', 'name', 'scan_history_id')}
    scans = [scan for _d, _n, scan in hosts.values() if scan is not None]
    if not scans:
        return  # rows without a scan have no previous scan to compare with
    # the newest earlier scan that holds each host (one row per host: DISTINCT ON), read through the (target, name) index
    prev = {}
    names = {name for _d, name, _s in hosts.values()}
    for pk, domain_id, name, _scan in (Subdomain.objects.filter(target_domain_id__in={d for d, _n, _s in hosts.values()}, name__in=names,
                                                                 scan_history_id__lt=max(scans))
                                       .exclude(pk__in=host_ids).order_by('target_domain_id', 'name', '-scan_history_id')
                                       .distinct('target_domain_id', 'name').values_list('pk', 'target_domain_id', 'name', 'scan_history_id')):
        prev[(domain_id, name)] = pk
    prev_ids = set(prev.values())
    keys = {m.finding_key for m in fresh if m.finding_key}
    copies = {}  # (previous host row, key) -> the previous copy's readings, and (previous host row, id) for the resolved ones
    if prev_ids and (keys or cves):
        condition = Q(finding_key__in=keys) if keys else Q(pk__in=[])
        if cves:
            condition |= Q(cve_entry_id__in=cves)
        for row in CVEMatch.objects.filter(subdomain_id__in=prev_ids).filter(condition).order_by().only(
                'id', 'subdomain_id', 'finding_key', 'cve_entry_id', 'matched_version', 'version_in_range', 'distro_status', 'template_result'):
            copies[(row.subdomain_id, row.finding_key)] = row
    for m in fresh:
        host = hosts.get(m.subdomain_id)
        before = copies.get((prev.get((host[0], host[1])), m.finding_key)) if host else None
        m.diff_state = 'new' if before is None else ('changed' if _readings(m) != _readings(before) else 'unchanged')
    if not covered:
        return
    current = {(hosts[sub][0], hosts[sub][1]): sub for sub in covered_hosts if sub in hosts}
    held = {(m.subdomain_id, m.finding_key) for m in fresh}
    if cves:
        held |= set(CVEMatch.objects.filter(subdomain_id__in=covered_hosts, cve_entry_id__in=cves).order_by()
                    .values_list('subdomain_id', 'finding_key'))
    prev_host = {sub: host for host, sub in prev.items()}
    gone = {}  # the previous copy's id -> the current host row it is resolved in
    for (prev_sub, key), row in copies.items():
        if not key or row.cve_entry_id not in cves:  # a row with no key is not judged (cveFeed.finding_key)
            continue
        now = current.get(prev_host.get(prev_sub))
        if now is not None and (now, key) not in held:
            gone[row.pk] = now
    unknown = _not_known({gone[row.pk]: row.subdomain_id for row in copies.values() if row.pk in gone})
    gone = {pk: now for pk, now in gone.items() if now not in unknown}
    if gone:
        CVEMatch.objects.bulk_update([CVEMatch(pk=pk, resolved_in_host=sub) for pk, sub in gone.items()], ['resolved_in_host'], batch_size=1000)
    CVEMatch.objects.filter(resolved_in_host__in=covered_hosts).exclude(pk__in=list(gone)).update(resolved_in_host=None)
