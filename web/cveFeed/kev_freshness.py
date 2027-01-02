"""A KEV match is raised only on a version read in the last day.

A CVE that joins the KEV, or a feed refresh that gives it a range, is correlated against every host's current inventory at once. That inventory
is what the host's last scan read: a technology fingerprint that can be days old, while the site may have upgraded since (a WordPress
fingerprint read at 7.1.3 two days before a KEV entry for "through 7.1.3", on a site already on 7.1.4). A KEV match is what pages people, so
before a NEW one is raised from a technology fingerprint (``source`` tech) the version it stands on must have been read within FRESH_HOURS:
by the scan that recorded it, or since by a probe (``ProbeObservation``) or the route check (the front page's fingerprints) that read the same
product at the same version. Otherwise the match is held (not created) and the host's version is read again (``reread``: the same version and
identity probes a scan runs, which re-correlate the host); the next correlation after a fresh reading raises it, or, when the host moved past
the range, never does. A match that already exists is updated as usual: only raising one is gated. A host whose reading time is unknown (a
row with no scan and no discovery date) is not held: nothing says it is stale."""
import hashlib
import logging
from datetime import timedelta

from django.utils import timezone

logger = logging.getLogger(__name__)

FRESH_HOURS = 24
REREAD_LOCK_SECONDS = 24 * 3600  # one re-read of a host a day for the same CVE: a new CVE asks for a new one
MAX_REREAD_HOSTS = 50           # hosts one call asks to be read again


def _key(name):
    from cvengine_scanner import cms
    return cms.key(name)


def _read_times(subdomain_ids):
    """``{subdomain id: (project id, host, when the scan that holds the row read it)}``."""
    from startScan.models import Subdomain
    out = {}
    for pk, project, host, started, stopped, discovered in Subdomain.objects.filter(pk__in=subdomain_ids).values_list(
            'id', 'target_domain__project_id', 'name', 'scan_history__start_scan_date', 'scan_history__stop_scan_date', 'discovered_date'):
        out[pk] = (project, (host or '').lower(), stopped or started or discovered)
    return out


def _fresh_readings(hosts, since):
    """``{(project id, host): {(product key, version)}}`` read by a probe or the route check since ``since``."""
    from cveFeed.correlation import split_name_version
    from cveFeed.models import ProbeObservation, RouteAuth
    projects = {p for p, _h in hosts if p}
    names = {h for _p, h in hosts}
    out = {}
    if not projects or not names:
        return out
    # a version source's hint (a bundled component, an operating system line: cveFeed.version_sources) was inferred, not read from the product
    for project, host, product, version in ProbeObservation.objects.filter(
            project_id__in=projects, host__in=names, outcome='found', observed_at__gte=since).exclude(version='').exclude(kind='hint').values_list(
            'project_id', 'host', 'product', 'version'):
        out.setdefault((project, host), set()).add((_key(product), version))
    for project, host, evidence in RouteAuth.objects.filter(project_id__in=projects, host__in=names, path='/', checked_at__gte=since).values_list(
            'project_id', 'host', 'evidence'):
        for name in (evidence or {}).get('fingerprint_names') or [] if isinstance(evidence, dict) else []:
            product, version = split_name_version(str(name))
            if version:
                out.setdefault((project, host), set()).add((_key(product), version))
    return out


def hold(rows, now=None):
    """``(kept, held)``: the new match ``rows`` (CVEMatch field dicts, not saved yet) split into those that may be raised and those held
    because they are KEV matches made from a technology fingerprint older than FRESH_HOURS that nothing has read again since."""
    from cveFeed.models import CVEEntry
    from startScan.models import Technology
    # a range read, or the version a service stated last (``last_versions``), raises nothing: it is kept for validation, and no reading will ever repeat it
    candidates = [r for r in rows if r.get('source') == 'tech' and r.get('matched_version')
                  and not any((r.get('evidence') or {}).get(flag) for flag in ('range_read', 'version_hidden'))]
    if not candidates:
        return list(rows), []
    now = now or timezone.now()
    since = now - timedelta(hours=FRESH_HOURS)
    # the reading times first (one query): after a scan every row is fresh and nothing more is asked
    times = _read_times({r['subdomain_id'] for r in candidates})
    stale = [r for r in candidates if r['subdomain_id'] in times and times[r['subdomain_id']][2] is not None
             and times[r['subdomain_id']][2] < since]
    if not stale:
        return list(rows), []
    kev = set(CVEEntry.objects.filter(pk__in={r['cve_entry_id'] for r in stale}, kev=True).values_list('pk', flat=True))
    stale = [r for r in stale if r['cve_entry_id'] in kev]
    if not stale:
        return list(rows), []
    readings = _fresh_readings({times[r['subdomain_id']][:2] for r in stale}, since)
    tech_ids = {(r.get('evidence') or {}).get('source_id') for r in stale}
    tech_names = dict(Technology.objects.filter(pk__in={t for t in tech_ids if isinstance(t, int)}).values_list('id', 'name'))
    from cveFeed.correlation import split_name_version
    held_ids = set()
    for r in stale:
        project, host, _when = times[r['subdomain_id']]
        product = split_name_version(tech_names.get((r.get('evidence') or {}).get('source_id')) or '')[0] or r.get('matched_product') or ''
        if (_key(product), r['matched_version']) in readings.get((project, host), set()):
            continue  # read again since, at the same version: the fingerprint stands
        held_ids.add(id(r))
    kept = [r for r in rows if id(r) not in held_ids]
    held = [r for r in rows if id(r) in held_ids]
    return kept, held


def request_reread(subdomain_ids, cves=()):
    """Ask for the version of these hosts to be read again (at most MAX_REREAD_HOSTS, each at most once per REREAD_LOCK_SECONDS for the same CVE of
    ``cves``: a read made this morning for one CVE does not stop the read a CVE that arrived since asks for). Never raises: a held match waits for the
    next scan when the request cannot be queued."""
    from django.core.cache import cache
    due, asking = [], sorted(set(cves)) or ['']
    for pk in sorted(set(subdomain_ids)):
        try:
            if any([cache.add(f'cvengine:kev-reread:{pk}:{cve}', 1, REREAD_LOCK_SECONDS) for cve in asking]):  # every key is taken, so one read answers all
                due.append(pk)
        except Exception:  # noqa: BLE001 - no cache: ask anyway, the task itself is cheap and bounded
            due.append(pk)
        if len(due) >= MAX_REREAD_HOSTS:
            break
    if not due:
        return 0
    try:
        from django.db import transaction

        from cveFeed.tasks import reread_stale_fingerprints
        transaction.on_commit(lambda: reread_stale_fingerprints.delay(due))
    except Exception:  # noqa: BLE001
        logger.warning('could not queue a version re-read for %d host(s); their KEV matches wait for the next scan', len(due), exc_info=True)
        return 0
    return len(due)


def reread(subdomain_ids, report=None):
    """Read the version of each host again, through a Sentinel, with the web probes a scan runs for its products (the front page's headers and generator, the
    WordPress probe and the like) and, for a service that shows its product and no version, the service-version read of that one port at the host's current
    address; then correlate it again whatever they found, so a held KEV match is raised on a fresh reading or not at
    all. A host of a passive or manual only target, an excluded or archived host, one no validation may be queued for (``validation_gate``), or one whose
    project is paused is left for its next scan. Returns the number of hosts read. ``report``, a dict, receives what became of each host:
    ``{subdomain id: 'read' | 'partly' | 'no_answer' | 'challenged' | 'no_probe' | 'not_allowed' | 'paused' | 'no_scanner'}``; a host that is not in it has no
    row any more. ``read``: every planned probe was answered by the host, so the one that could state the version was. ``partly``: some were and some were not (an
    error, a time limit, a port that stayed silent): the missing one may be the one that states the version, so the host is asked again. ``no_answer``: none was.
    ``challenged``: an edge in front of the host refused a probe; asking again brings the same. ``no_probe``: there is no probe that could state the version of
    what the host runs. Only a host that was ``read`` is left alone for the rest of the day (``read_today``)."""
    from cveFeed import probes, validation_gate
    from cveFeed.archive_rediscovery import archived_names
    from cveFeed.exclusions import excluded_names, normalize
    from cveFeed.match_policy import unversioned_products
    from cvengine import resources
    from startScan.models import Subdomain
    read, banned, held = 0, {}, {}
    report = {} if report is None else report
    subs = Subdomain.objects.filter(pk__in=list(subdomain_ids)[:MAX_REREAD_HOSTS]).select_related('target_domain').prefetch_related(
        'technologies', 'ip_addresses__ports')
    for sub in subs:
        target = sub.target_domain
        if _target_refuses(target):
            report[sub.pk] = 'not_allowed'
            continue
        project = target.project_id
        if resources.global_pause_requested(fail_closed=True):
            report.update({s.pk: 'paused' for s in subs if s.pk not in report})
            break
        if project not in banned:
            banned[project] = excluded_names(project)  # once per project, not once per host: the address-aware read loads every stored address
        name = normalize(sub.name)
        if (name and name in banned[project]) or sub.name.lower() in archived_names(project):
            report[sub.pk] = 'not_allowed'
            continue
        if project not in held:  # the scope once per project too, for every host of this call
            held[project] = validation_gate.refusals(project, [s.name for s in subs if s.target_domain and s.target_domain.project_id == project])
        if sub.name in held[project]:
            report[sub.pk] = 'not_allowed'
            continue
        from cveFeed.correlation import split_name_version
        leads = [{'name': split_name_version(t.name)[0], 'source': 'tech'} for t in sub.technologies.all() if ':' in t.name]
        leads += unversioned_products(sub)
        ips, _moved = validation_gate.current_ips(project, sub.name, sub)
        plan = [e for e in probes.plan_for_host(sub, leads) if e['family'] == 'http' or e['target'].get('ip') in ips]
        answered = refused = 0
        for entry in plan:
            try:
                found = probes.run_one(project, target.id, sub, entry)
                answered += not entry.get('silent')
                refused += _edge_refused(found)
            except resources.ScannerUnavailable as exc:  # no scanner can take the probes (they never run here): the host is read at its next scan
                logger.info('version re-read waits for a scanner: %s', exc)
                report.update({s.pk: 'no_scanner' for s in subs if s.pk not in report})
                return read
            except Exception as exc:  # noqa: BLE001 - one probe failing never stops the rest; the next scan reads the host anyway
                logger.info('version re-read %s on host %s failed: %s', entry['probe'], sub.pk, type(exc).__name__)
        probes.recorrelate(sub)
        result = 'no_probe' if not plan else 'no_answer' if not answered else 'partly' if answered < len(plan) else 'challenged' if refused else 'read'
        report[sub.pk] = result
        if result == 'read':
            read += 1
            _remember(_read_key(project, sub.name))
        elif result in ('partly', 'no_answer', 'challenged'):
            _remember(_tried_key(project, sub.name))
    return read


def _target_refuses(target):
    """Why the target of a host lets nothing be read from it, or ''."""
    from targetApp.models import Domain
    if target is None:
        return 'it belongs to no target'
    return {Domain.DISCOVERY_PASSIVE: 'its target is passive, so only public sources are read',
            Domain.DISCOVERY_MANUAL: 'its target is set to manual only'}.get(getattr(target, 'discovery_mode', ''), '')


def why_refused(subdomain_id):
    """The one reason ``reread`` answered ``not_allowed`` for a host, asked in the same order, or '' when nothing holds it any more."""
    from cveFeed import validation_gate
    from cveFeed.archive_rediscovery import archived_names
    from cveFeed.exclusions import excluded_names, normalize
    from startScan.models import Subdomain
    sub = Subdomain.objects.filter(pk=subdomain_id).select_related('target_domain').first()
    if sub is None:
        return ''
    why = _target_refuses(sub.target_domain)
    if why:
        return why
    project, name = sub.target_domain.project_id, normalize(sub.name)
    if name and name in excluded_names(project):
        return 'it is excluded from scanning'
    if sub.name.lower() in archived_names(project):
        return 'it is archived'
    return validation_gate.HELD_TEXT.get(validation_gate.refusals(project, [sub.name]).get(sub.name), '')


def _edge_refused(found):
    """Whether the answer of a probe was only that of an edge (a CDN or a firewall) that challenged it, so the host itself said nothing."""
    outcomes = [o.get('outcome') for o in found if isinstance(o, dict)] if isinstance(found, (list, tuple)) else []
    return 'challenged' in outcomes and set(outcomes) <= {'challenged', 'edge'}


def _read_key(project, host):
    return f'cvengine:version-read:{project}:{hashlib.sha256(str(host).lower().encode()).hexdigest()[:24]}'


def _tried_key(project, host):
    return _read_key(project, host).replace('version-read', 'version-tried', 1)


def _remember(key):
    from django.core.cache import cache
    try:
        cache.set(key, 1, FRESH_HOURS * 3600)
    except Exception:  # noqa: BLE001 - no cache: the host may be read once more today
        logger.info('could not note the version read of a host')


def _noted(key):
    from django.core.cache import cache
    try:
        return bool(cache.get(key))
    except Exception:  # noqa: BLE001
        return False


def read_today(project, host):
    """Whether ``reread`` read this host in the last ``FRESH_HOURS``, for whatever CVE: the answer is stored, and asking again brings no other."""
    return _noted(_read_key(project, host))


def not_read_today(subdomain_ids):
    """The ids of ``subdomain_ids`` whose host nothing read in the last ``FRESH_HOURS``, and nothing tried in vain or read in half either. This is the road of the
    held matches: it asks once for each CVE and has no limit of its own, so eight CVEs on a host that answers in half read it eight times a day. A new CVE's
    decision (``cve_decision``) asks such a host again by itself, three times at most, and every read correlates the host for all its CVEs."""
    from startScan.models import Subdomain
    rows = Subdomain.objects.filter(pk__in=list(subdomain_ids)).values_list('pk', 'target_domain__project_id', 'name')
    return sorted(pk for pk, project, host in rows if not read_today(project, host) and not _noted(_tried_key(project, host)))
