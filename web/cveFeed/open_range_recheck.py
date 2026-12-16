"""#1120: the one-time pass that judges again the open-ended ranges an advisory gives a fix for on their own branch.

An advisory can give only a start version for a branch (``introduced 7.0.3`` and no upper bound), which matches every later release.
When the same entry, or a sibling entry for the same product, names a fix on that branch (a bounded range from 7.0.3 to 7.0.4), correlation
reads the fix as the branch's upper bound (``correlation.open_fix_verdict``): the fix itself is not affected, a version above it on that
branch or on a later release line is needs validation, and a version before the start is unchanged.

``recheck_once`` runs that reading one time over the open matches it can change, from the first correlation after the upgrade (a durable
BackgroundCursor marker, as ``module_line_recheck.recheck_once``). Only the hosts of those matches are correlated again, against those
CVEs only: a match another range still holds stays open, a version above the fix moves to needs validation, and a match the fix closes
goes through the usual stale rule. A match a person worked keeps its remediation status: correlation never changes it, and nothing a
person closed reopens.
"""
import logging

from django.utils import timezone

from cveFeed import module_line_recheck

logger = logging.getLogger(__name__)
ONCE_LANE = 'open_range_fix_1120'
CHUNK = 2000


def decided_on_open_fix(match, affected):
    """True when the match was put in range by an open-ended range (``introduced`` and no upper bound) whose release line the advisory
    names a fix for, in the match's deciding entry or in another entry of the same CVE (``correlation.open_range_fix``)."""
    from cveFeed import correlation
    evidence = match.evidence if isinstance(match.evidence, dict) else {}
    rng = evidence.get('range') if isinstance(evidence.get('range'), dict) else {}
    if not rng.get('introduced') or rng.get('fixed') or rng.get('lastAffected'):
        return False
    index = evidence.get('affected_index')
    if not isinstance(index, int) or not 0 <= index < len(affected) or not isinstance(affected[index], dict):
        return False
    prepared = correlation.prepared_ranges(affected[index].get('ranges') or [])
    others = [r for i, item in enumerate(affected) if i != index and isinstance(item, dict)
              for r in item.get('ranges') or [] if isinstance(r, dict) and r.get('fixed')]
    pool = prepared + others
    return any(correlation.open_range_fix(r, pool) is not None for r in prepared if correlation._only(r, 'introduced'))


def _scan(base):
    """The open matches of ``base`` (ordered by pk) that ``decided_on_open_fix`` picks, each with its CVE's affected list cleaned."""
    from cveFeed import correlation
    last = 0
    while True:
        batch = list(base.filter(pk__gt=last)[:CHUNK])
        if not batch:
            break
        last = batch[-1].pk
        for match in batch:
            affected = correlation.clean_affected(match.cve_entry.affected)
            if decided_on_open_fix(match, affected):
                match.cve_entry.affected = affected
                yield match


def candidates():
    """``{cve id: CVEEntry}`` and ``{subdomain id: project id}`` of the open correlated matches decided on an open range with a named fix,
    and their count."""
    from cveFeed import correlation
    from cveFeed.models import CVEMatch
    cves, hosts, count = {}, {}, 0
    base = module_line_recheck._open(CVEMatch.objects.filter(source__in=correlation._CORRELATED_SOURCES)).select_related(
        'cve_entry', 'subdomain__target_domain').order_by('pk')
    for match in _scan(base):
        cves[match.cve_entry.id] = match.cve_entry
        domain = match.subdomain.target_domain if match.subdomain_id else None
        hosts[match.subdomain_id] = domain.project_id if domain else None
        count += 1
    return cves, hosts, count


def recheck(apply=True):
    """Correlate the hosts of the matches ``candidates`` finds again, against those CVEs only. Returns ``{'candidates', 'needs_validation',
    'closed', 'hosts', 'projects': {project id: changed}}``; with ``apply=False`` it only counts. Idempotent: a match that moved is no
    longer an open candidate."""
    from cveFeed import correlation
    from cveFeed.models import CVEMatch
    from startScan.models import Subdomain
    cves, hosts, count = candidates()
    out = {'candidates': count, 'needs_validation': 0, 'closed': 0, 'hosts': len(hosts), 'projects': {}}
    if not apply or not cves:
        return out

    def open_pairs():
        return dict(module_line_recheck._open(CVEMatch.objects.filter(subdomain_id__in=list(hosts), cve_entry_id__in=list(cves),
                                                                      source__in=correlation._CORRELATED_SOURCES)).values_list('pk', 'subdomain_id'))

    before = open_pairs()
    index = correlation.build_product_index(cves.values())
    subs = Subdomain.objects.filter(id__in=list(hosts)).prefetch_related('technologies', 'ip_addresses__ports')
    correlation.correlate_subdomains(subs, index, cves)
    after = open_pairs()
    gone = [pk for pk in before if pk not in after]
    closed = set(CVEMatch.objects.filter(pk__in=gone, ai_verdict='not_affected').values_list('pk', flat=True))
    for pk in gone:
        if pk in closed:
            out['closed'] += 1
        else:
            out['needs_validation'] += 1  # version_in_range is now None: shown as needs validation, never cleared
        project = hosts.get(before[pk])
        out['projects'][project] = out['projects'].get(project, 0) + 1
    return out


def recheck_once():
    """The one-time run of ``recheck`` (BackgroundCursor ``ONCE_LANE``), from the first correlation after the upgrade. Never fatal: a failure
    is logged and the claim lapses, so a later correlation runs it again. Returns the counts, or None when it already ran or another worker
    holds it."""
    from cveFeed import activity
    from cveFeed.models import BackgroundCursor
    if BackgroundCursor.objects.filter(lane=ONCE_LANE, last_pk=module_line_recheck.DONE).exists():
        return None
    try:
        if not module_line_recheck._claim(ONCE_LANE):
            return None
        counts = recheck(apply=True)
        BackgroundCursor.objects.filter(lane=ONCE_LANE).update(last_pk=module_line_recheck.DONE, updated_at=timezone.now())
    except Exception:  # noqa: BLE001 - a cleanup must never stop correlation
        logger.exception('could not judge again the open ranges an advisory names a fix for')
        return None
    for project_id, changed in counts['projects'].items():
        if project_id is not None and changed:
            activity.log('confirm', f'{changed} CVE match(es) judged again: the advisory names a fix on the branch of an open-ended range, '
                                    'so a version past that fix or on a later release line needs validation, and a match the fix closes is '
                                    'closed',
                         project=project_id, decision='open_range_fix_matches', changed=changed)
    logger.info('open range fix recheck: %s', counts)
    return counts
