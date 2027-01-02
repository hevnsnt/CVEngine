"""Carrying a skipped source's technologies onto this scan's host rows.

Hosts are stored once per scan, so a fresh row starts with only what this scan's own passes attached. A source the service ledger says
covered a host inside its window (the light technology pass, the WAF fingerprint, the WordPress scan) is not run on it again, so what it
found last time has to be carried onto the new row, or it drops out of the current inventory and the next correlation closes its matches.

``carry`` copies, per source, the technologies the row of the scan that last ran that source on the host carries and the new row lacks: a set
difference, so a row another source already filled (discovery's "cloudflare", "hsts") still gets the technology pass's (WordPress:7.1.4,
jQuery ...). A product the new row already names, at any version, is never carried (what this scan read is fresher). The row it reads is the
one of the scan the ledger recorded for the source's run on the host; a run recorded without a scan (its scan was deleted) falls back to the
host's newest other row. No request is made here.
"""
import logging

logger = logging.getLogger(__name__)


def _key(name):
    from cveFeed.correlation import _norm, read_technology
    return _norm(read_technology(name or '')[0]) or (name or '').strip().lower()


def carry_waiting(scan, project_id, hosts, service):
    """``carry`` for the ``hosts`` a source could not read again now although its turn came (the window of its last run is over, or the host changed since:
    ``ledger.DUE``) because no scanner took it: what that run found stays on this scan's rows until the source has read them. A host it never read has nothing."""
    from cveFeed import ledger
    from cveFeed.models import ServiceRun
    read = set(ServiceRun.objects.filter(service=service, project_id=project_id, asset__in=[ledger._norm(h) for h in hosts],
                                         status__in=('done', ledger.DUE)).values_list('asset', flat=True)) if hosts else set()
    return carry(scan, project_id, {h: h for h in hosts if ledger._norm(h) in read}, service, here=True) if read else {}


def carry(scan, project_id, assets, service, here=False):
    """For the hosts of ``assets`` (``{ledger asset: host name}``: what ``service`` records a run against, a host or a ``host:port``), copy onto
    this scan's rows the technologies the row of the scan that last ran ``service`` on the host carries and this row lacks, less any product
    this row already names. ``here`` (the source did not run now): only from a row that shares an address with this one. What a host that moved
    runs at its new address is not known until the source has read it there. Returns ``{host: [technology names carried]}``."""
    from cveFeed import ledger
    from cveFeed.models import ServiceRun
    from startScan.models import Subdomain
    hosts = {str(h) for h in assets.values() if h}
    if not hosts:
        return {}
    mine = {s.name: s for s in Subdomain.objects.filter(scan_history=scan, name__in=hosts).prefetch_related('technologies')}
    if not mine:
        return {}
    norm = {ledger._norm(a): h for a, h in assets.items()}
    near = {}
    if here:
        for name, address in Subdomain.objects.filter(pk__in=[s.pk for s in mine.values()], ip_addresses__address__isnull=False).values_list('name', 'ip_addresses__address'):
            near.setdefault(name, set()).add(address)

    def same_place(other):
        theirs = {ip.address for ip in other.ip_addresses.all()} if here else set()
        return not theirs or not near.get(other.name) or bool(theirs & near[other.name])  # a row without an address says nothing of a move
    last = {}  # host -> the newest scan id another run of the source was recorded under
    for asset, scan_id in ServiceRun.objects.filter(service=service, project_id=project_id, asset__in=list(norm), status__in=('done', ledger.DUE)) \
            .exclude(scan_id=scan.pk).values_list('asset', 'scan_id'):
        host = norm.get(asset)
        if host in mine and scan_id and scan_id > last.get(host, 0):
            last[host] = scan_id
    source, rows_of = {}, {}  # host -> technologies of the row carried from; host -> that row's id
    if last:
        for other in Subdomain.objects.filter(target_domain__project_id=project_id, scan_history_id__in=set(last.values()), name__in=list(last)) \
                .prefetch_related('technologies', 'ip_addresses').order_by('-id'):
            if last.get(other.name) == other.scan_history_id and other.name not in source:
                source[other.name] = list(other.technologies.all()) if same_place(other) else []
                rows_of[other.name] = other.pk
    rest = [h for h in mine if h not in source]
    if rest:  # no scan recorded for the run (deleted since): the host's newest other row, as before
        for other in Subdomain.objects.filter(target_domain__project_id=project_id, name__in=rest).exclude(scan_history=scan) \
                .prefetch_related('technologies', 'ip_addresses').order_by('-id').iterator(chunk_size=500):
            if other.name not in source and other.technologies.all() and same_place(other):
                source[other.name] = list(other.technologies.all())
                rows_of[other.name] = other.pk
    through = Subdomain.technologies.through
    # where each carried technology came from (source, the CPE its template named, when it was seen) goes with it
    meta = {(r.subdomain_id, r.technology_id): r for r in through.objects.filter(subdomain_id__in=list(rows_of.values()))} if rows_of else {}
    links, out = [], {}
    for host, techs in source.items():
        row = mine[host]
        have = {t.pk for t in row.technologies.all()}
        named = {_key(t.name) for t in row.technologies.all()}
        for tech in techs:
            if tech.pk in have or _key(tech.name) in named:
                continue
            was = meta.get((rows_of.get(host), tech.pk))
            links.append(through(subdomain_id=row.pk, technology_id=tech.pk, source=was.source if was else '', cpe=was.cpe if was else '',
                                 observed_at=was.observed_at if was else None))
            out.setdefault(host, []).append(tech.name)
    if links:
        through.objects.bulk_create(links, ignore_conflicts=True)
    return out
