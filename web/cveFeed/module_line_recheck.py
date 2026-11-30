"""Once after the upgrade: correlate again the matches an open Go module range decided (#987).

Builds before #987 compared a version read from a product fingerprint (Grafana 12.3.3 from a web probe or a service banner) with every
affected entry that names the product, the language ecosystem entries included. The Go vulnerability database lists an application
published as a Go module (``github.com/grafana/grafana``) as affected from ``0``, from a ``+incompatible`` version or from a
pseudo-version, with no fix, because the application's releases are not valid versions of its module. That open range put every Grafana
release inside CVEs fixed years ago (182 on one host). ``correlation.fingerprint_entries`` now leaves those entries out.

A full correlation of a host closes what it no longer produces (``close_stale``), but only when that host is correlated again against
those CVEs. ``recheck_once`` does it one time, from the first correlation after the upgrade (a durable BackgroundCursor marker, as
``library_reopen.reopen_once``): it finds the open matches whose deciding entry is of that shape (``decided_on_module_line``),
and correlates their hosts again against those CVEs only. A match another entry still holds in range stays; the rest close through the
usual stale rule (deleted, or kept as not affected with its remediation state when a person worked it). Each project gets one activity
line with its own count.
"""
import logging
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

logger = logging.getLogger(__name__)

ONCE_LANE = 'module_line_recheck_987'
CLAIMED, DONE = 2, 1  # BackgroundCursor.last_pk: claimed by a worker (with its time in updated_at), or done
CLAIM_TIMEOUT = timedelta(hours=1)  # a claim older than this was a worker that died: the next correlation runs it again (it is idempotent)
CHUNK = 2000


def decided_on_module_line(match, affected):
    """True when the match was put in range by an entry ``fingerprint_entries`` would not compare a fingerprint with: a language ecosystem
    entry with no upper bound, or a range on a Go module's own version line. ``affected`` is the CVE's cleaned affected list."""
    from cveFeed import correlation
    evidence = match.evidence if isinstance(match.evidence, dict) else {}
    rng = evidence.get('range') if isinstance(evidence.get('range'), dict) else {}
    if rng and correlation._module_line_range(rng):
        return True
    index = evidence.get('affected_index')
    if not isinstance(index, int) or not 0 <= index < len(affected) or not isinstance(affected[index], dict):
        return False
    item = affected[index]
    ranges = [r for r in item.get('ranges') or [] if isinstance(r, dict)]
    return correlation.is_language_ecosystem(item) and not any(correlation._upper_bounded(r) for r in ranges)


def candidates():
    """``{cve id: CVEEntry}`` and ``{subdomain id: project id}`` of the open in-range matches decided on such an entry, and their count."""
    from cveFeed import correlation
    from cveFeed.closure import CLOSED
    from cveFeed.models import CVEMatch
    cves, hosts, count, last = {}, {}, 0, 0
    base = (CVEMatch.objects.filter(source__in=correlation._CORRELATED_SOURCES, version_in_range=True).exclude(remediation_status__in=CLOSED)
            .exclude(ai_verdict='not_affected').select_related('cve_entry', 'subdomain__target_domain').order_by('pk'))
    while True:
        batch = list(base.filter(pk__gt=last)[:CHUNK])
        if not batch:
            break
        last = batch[-1].pk
        for match in batch:
            cve = match.cve_entry
            affected = correlation.clean_affected(cve.affected)
            if not decided_on_module_line(match, affected):
                continue
            cve.affected = affected
            cves[cve.id] = cve
            domain = match.subdomain.target_domain if match.subdomain_id else None
            hosts[match.subdomain_id] = domain.project_id if domain else None
            count += 1
    return cves, hosts, count


def recheck(apply=True):
    """Correlate the hosts of the matches ``candidates`` finds again, against those CVEs only. Idempotent: a closed match is no longer a
    candidate. With ``apply=False`` it only counts. Returns ``{'candidates', 'closed', 'hosts', 'projects': {project id: closed}}``."""
    from cveFeed import correlation
    from cveFeed.closure import CLOSED
    from cveFeed.models import CVEMatch
    from startScan.models import Subdomain
    cves, hosts, count = candidates()
    out = {'candidates': count, 'closed': 0, 'hosts': len(hosts), 'projects': {}}
    if not apply or not cves:
        return out

    def open_pairs():
        rows = (CVEMatch.objects.filter(subdomain_id__in=list(hosts), cve_entry_id__in=list(cves), version_in_range=True)
                .exclude(remediation_status__in=CLOSED).exclude(ai_verdict='not_affected').values_list('pk', 'subdomain_id'))
        return dict(rows)

    before = open_pairs()
    index = correlation.build_product_index(cves.values())
    subs = Subdomain.objects.filter(id__in=list(hosts)).prefetch_related('technologies', 'ip_addresses__ports')
    correlation.correlate_subdomains(subs, index, cves)
    after = open_pairs()
    for pk, sub_id in before.items():
        if pk not in after:
            out['closed'] += 1
            project = hosts.get(sub_id)
            out['projects'][project] = out['projects'].get(project, 0) + 1
    return out


def _claim():
    from cveFeed.models import BackgroundCursor
    with transaction.atomic():
        cursor, _ = BackgroundCursor.objects.select_for_update(skip_locked=True).get_or_create(lane=ONCE_LANE)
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
        logger.exception('could not correlate again the matches an open Go module range decided')
        return None
    for project_id, count in counts['projects'].items():
        if project_id is not None and count:
            activity.log('confirm', f'{count} CVE match(es) closed: an open Go module range had put the product\'s release in range, '
                                    'while the CVE\'s own ranges for the product leave it out',
                         project=project_id, decision='closed_module_line_matches', closed=count)
    logger.info('module line recheck: %s', counts)
    return counts
