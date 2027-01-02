"""Adoption: a result a Sentinel held during an update, taken when the server is back.

An update does not wait for scans that run on Sentinels (docs/UPDATES.md): the server pauses, rebuilds and resumes, and a Sentinel that finished its
tool while the server was down keeps the result on disk (the client's spool) and delivers it afterwards. The stage that dispatched the task died with
its worker in the restart (or its scan was closed as interrupted by the update), so nothing is waiting for the answer. ``report_result`` hands such a
result to ``adopt`` here, inside the lock that moves the task to ``done``, so the work is filed once (a second delivery is answered ``duplicate``
and never reaches this module).

What each kind lands through is the persistence the stage itself uses (never a second copy of its rules):

* ``nmap``: ``cveFeed.port_inventory.persist_inventory`` on the hosts of the chunk, then the ledger says the fingerprint pass is done for them;
* ``naabu``: ``cveFeed.port_stage.persist_open_ports`` (a tarpit is left out, as the stage does), then the ledger says discovery is done;
* ``nuclei_*``: every finding through ``cvengine.tasks.save_vulnerability`` (one row per finding, so a repeat changes nothing). The stage's catch-all
  screening needs control reads from a Sentinel and cannot be made now, so the findings carry the ``unscreened-same-body`` tag the stage uses for the same
  case. An info-level panel hit is also read as the stage reads it (``cveFeed.panel_versions.Collector``): a version reading when it extracted a
  version, else an identity reading and a technology with no version, and the hosts that changed are correlated again. A ``nuclei_light`` result is
  the technology fingerprint: each line is linked to its host as the light pass links it (``cveFeed.nuclei_scan.TechLinks``: source, CPE, time), and
  the hosts it named are correlated again. The ledger is left alone: the hosts are due again at their normal time;
* ``bbot_discovery``: the batches the Sentinel posted before it ended go through the discovery stage's own ``_flush``, and the ledger says discovery
  is done when the run was complete.

A kind with no adopter keeps its result on the task row and the ledger schedules the host again as usual. ``once_a_day.file_left`` files the result of a
finished task no stage came back for (its pass failed, waited or was stopped) through the same adopters.

Such a result can be hours old. What was read since stands: a reading, a technology and a version carry the time the Sentinel took the task (``measured``), an
address whose ports were read again meanwhile keeps the newer ones (``not_read_since``), and a finding a later pass looked for and did not see stays as that pass
left it. It is stored on the host rows of its own scan; ``cveFeed.late_facts`` brings what still counts onto the current ones.
"""
import logging

logger = logging.getLogger(__name__)

ADOPTERS = {}


def adopter(*kinds):
    def register(fn):
        for kind in kinds:
            ADOPTERS[kind] = fn
        return fn
    return register


def measured(task):
    """The earliest its result can have been read, or None when nobody stored it."""
    return task.claimed_at


def not_read_since(task, service, addresses):
    """``addresses`` less the ones a later run of ``service`` has read: that run's ports stand."""
    from cveFeed import ledger
    at = measured(task)
    later = {asset for asset, done in ledger.last_run(service, addresses, task.project_id).items() if at and done and done > at}
    return [address for address in addresses if ledger._norm(address) not in later]


def has_adopter(kind):
    return kind in ADOPTERS


def covered_by_stage_run(task):
    """Whether an open ``StageRun`` still waits on ``task``: its callback consumes the result itself, so it is never adopted."""
    from django.db.models import Q

    from agentapi.models import StageRun
    rows = StageRun.objects.filter(state__in=StageRun.OPEN_STATES)
    rows = rows.filter(scan_id=task.scan_id) if task.scan_id else rows.filter(project_id=task.project_id)
    # the containment test in SQL (a run's ids are stored as numbers; one stored as a string still counts)
    return rows.filter(Q(task_ids__contains=[task.pk]) | Q(task_ids__contains=[str(task.pk)])).exists()


def orphaned(task, now=None):
    """Whether nothing waits for ``task`` any more: no open stage run holds it, and an update ran after it was claimed (the worker that waited for it
    died with the update, so its stage ended and its scan was interrupted). A closed scan alone is not enough, see below."""
    from django.utils import timezone

    from cveFeed import scan_control
    # a closed scan alone is not enough: a sweep that is not a StageRun (the weekly deep sweep) blocks on its own task and files its own result
    started, ended, _grace = scan_control.update_window()  # one row by primary key: asked first, since without an update nothing is an orphan
    if started is None:
        return False
    since = task.claimed_at or task.created_at
    if since is None or since > (ended or (now or timezone.now())):
        return False
    return not covered_by_stage_run(task)


def adopt(task, result, agent=None):
    """File ``result`` for ``task`` through its kind's adopter. Returns ``{'adopted': True, ...}`` (what it filed), ``{'adopted': True, 'kept': True}``
    when the kind has no adopter (the result stays on the task row), or ``{'adopted': False, 'error': ...}`` when the adopter failed: the result still
    stays on the task row and the failure is logged, never raised (the task is done either way)."""
    fn = ADOPTERS.get(task.kind)
    if fn is None:
        return {'adopted': True, 'kept': True}
    from django.db import transaction
    try:
        with transaction.atomic():
            filed = fn(task, result, agent) or {}
            if filed.get('unfiled') is None:
                from agentapi import once_a_day
                once_a_day.confirm([(task.pk, None)])  # in the store: the once-a-day guard may count the work as done
    except Exception:  # noqa: BLE001 - one result that cannot be filed must not turn a Sentinel's report into an error
        logger.exception('adopting a %s result of task %s failed', task.kind, task.pk)
        return {'adopted': False, 'error': 'the result could not be filed'}
    if task.scan_id:
        from cveFeed import late_facts
        late_facts.filed(task.scan_id)  # the scan may be over, and a newer one may hold the current rows
    return {'adopted': True, **filed}


@adopter('nmap')
def _nmap(task, result, agent):
    from agentapi import sentinel_dispatch
    from cveFeed import ledger, port_stage
    from cveFeed.port_inventory import persist_inventory
    from startScan.ip_rows import org_id_of_project
    chunk = set(not_read_since(task, port_stage.FAST_SERVICE, [str(i) for i in (task.ips or (task.target or {}).get('addresses') or [])]))
    inventory = sentinel_dispatch.nmap_inventory(result, chunk)
    reliable = sentinel_dispatch.os_reliable(sentinel_dispatch.Result(result, agent_id=getattr(agent, 'pk', None)))
    done = persist_inventory(inventory, org_id=org_id_of_project(task.project_id), os_reliable=reliable) if inventory else {}
    finished = sentinel_dispatch.finished_addresses(inventory)  # a host the scanner gave up on stays due
    if finished:
        features = sentinel_dispatch._store_nmap_features(task.project, result, finished)
        ledger.record(port_stage.FAST_SERVICE, finished, task.project_id, task.scan)
        if not features:
            return {'hosts': len(finished), 'ports': (done or {}).get('ports', 0), 'unfiled': 'service features'}
    return {'hosts': len(finished), 'ports': (done or {}).get('ports', 0)}


@adopter('naabu')
def _naabu(task, result, agent):
    from cveFeed import ledger, port_stage
    from startScan.ip_rows import org_id_of_project
    found = {ip: list(ports) for ip, ports in dict(result.get('ports') or {}).items()}
    attempted = not_read_since(task, port_stage.SERVICE, [str(i) for i in (task.ips or (task.target or {}).get('addresses') or [])])
    rejected = {ip for ip, ports in found.items() if len(ports) > port_stage.MAX_OPEN_PER_IP}  # a tarpit is not a result
    kept = {ip: ports for ip, ports in found.items() if ip not in rejected and ip in set(attempted)}
    port_stage.persist_open_ports(kept, org_id_of_project(task.project_id))
    unfinished = {str(ip) for ip in (result.get('unfinished') or [])} if result.get('incomplete') else set()  # a scan that ran out of time did not look: not "nothing open"
    ledger.record(port_stage.SERVICE, [ip for ip in attempted if ip not in rejected and ip not in unfinished], task.project_id, task.scan)
    if rejected or unfinished:
        ledger.record(port_stage.SERVICE, sorted(rejected | (unfinished & set(attempted))), task.project_id, task.scan, 'failed')
    return {'hosts': len(kept), 'ports': sum(len(p) for p in kept.values())}


def _missed_since(task, at, names):
    """``{(host, template, URL)}`` of the findings a check looked for after ``at`` and did not see (``cveFeed.not_seen``)."""
    from startScan.models import Vulnerability
    if at is None:
        return set()
    rows = Vulnerability._base_manager.filter(target_domain__project_id=task.project_id, subdomain__name__in=list(names), source='nuclei', not_seen_at__gt=at)
    return set(rows.values_list('subdomain__name', 'template_id', 'http_url'))


@adopter('nuclei_light', 'nuclei_targeted', 'nuclei_deep')
def _nuclei(task, result, agent):
    from agentapi import sentinel_dispatch
    from cveFeed import nuclei_fp, template_gates
    from cvengine_scanner.flags import host_of
    from cvengine.tasks import parse_nuclei_result, save_vulnerability
    from startScan.models import Subdomain
    scan = task.scan
    if scan is None:
        return {'findings': 0, 'unfiled': 'its scan is gone'} if result.get('findings') else {'findings': 0}
    from agentapi import sentinel_broker
    if sentinel_broker.network_detection_task(task):  # the network detection pass: what it read fills the ports, as the stage would have (no finding is filed)
        from cveFeed import network_detection, probes
        got = network_detection.ingest(scan, [sentinel_dispatch._finding_to_nuclei_line(f) for f in result.get('findings', [])],
                                       (task.target or {}).get('targets') or [])
        for sub in got['changed']:
            probes.recorrelate(sub)
        return {'ports': got['ports'], 'readings': got['readings']}
    domain = scan.domain
    by_name, by_ip = {}, {}
    for sub in Subdomain.objects.filter(scan_history=scan).prefetch_related('ip_addresses'):
        by_name.setdefault(sub.name, sub)
        for ip in sub.ip_addresses.all():
            by_ip.setdefault(ip.address, sub)
    from cveFeed.panel_versions import Collector
    at = measured(task)
    panels = Collector(now=at)  # a panel hit names its product, and its version when it extracted one, as the template pass reads it (cveFeed.panel_versions)
    from cveFeed import stored_pages
    seen_pages = stored_pages.Collector(at=at)  # when the page of each finding was read
    from cveFeed.nuclei_scan import TechLinks
    techs = TechLinks(now=at) if task.kind == 'nuclei_light' else None  # the light pass is the technology fingerprint: its lines are linked as the stage links them
    named, missed = set(), _missed_since(task, at, by_name)
    filed = 0
    for finding in result.get('findings', []):
        line = sentinel_dispatch._finding_to_nuclei_line(finding)
        try:
            data = parse_nuclei_result(line)
        except (KeyError, TypeError):
            continue
        data['tags'] = [*(data.get('tags') or []), nuclei_fp.UNSCREENED_TAG]
        host = host_of(line)
        sub = by_name.get(host) or by_ip.get(host)
        if template_gates.held_back(line, sub):
            continue  # as the stage does: a template that matches patched releases too, on a host whose release is patched
        if sub is not None and (sub.name, line.get('template-id') or '', line.get('matched-at') or line.get('host') or host) in missed:
            continue  # a pass that ran after this one looked for it and did not see it
        vuln, _created = save_vulnerability(target_domain=domain, scan_history=scan, subdomain=sub, http_url=line.get('matched-at') or line.get('host') or host, **data)
        panels.offer(line, sub)
        seen_pages.offer(line, sub, vuln)
        if techs is not None and techs.offer(line, sub):
            named.add(sub)
        filed += 1
    panels.flush()  # stored per host, and a host whose readings changed correlated again
    seen_pages.flush()
    out = {'findings': filed}
    if panels.stored:
        out['panel_readings'] = panels.stored
    if techs is not None:
        techs.flush()
        from cveFeed import ledger, nuclei_scan
        answered = {str(t).strip().lower() for t in result.get('answered') or ()}  # the targets that answered every request: what is not named on them is not there
        if at is not None and answered:
            ledger.looked(nuclei_scan.LIGHT_SERVICE, [t for t in (task.target or {}).get('targets') or () if str(t).strip().lower() in answered], task.project_id, scan, at)
        out['technologies'] = sum(len(v) for v in techs.found.values())
        from cveFeed import probes
        for sub in named:
            probes.recorrelate(sub)  # its technologies changed: correlated again, as a host whose panel readings changed is
    return out


@adopter('bbot_discovery')
def _bbot(task, result, agent):
    from agentapi.models import SentinelPartial
    from cveFeed import discovery, ledger
    from cveFeed.models import DiscoveryEvent
    scan = task.scan
    if scan is None:
        return {}
    ctx = {'scan_history_id': scan.id, 'domain_id': scan.domain_id, 'subscan_id': None}
    stored = DiscoveryEvent.objects.filter(scan=scan).count()
    shown = set()
    rows = list(SentinelPartial._base_manager.filter(task_id=task.pk).order_by('seq'))
    for row in rows:
        out, observed = discovery.batch_result(row.body)
        fresh = [o for o in observed if (o.type, o.label) not in shown]
        shown.update((o.type, o.label) for o in fresh)
        stored = discovery._flush(scan, ctx, out, fresh, stored)
        discovery.persist_screenshot_blobs(scan, row.body.get('screenshots'))
    SentinelPartial._base_manager.filter(task_id=task.pk).delete()
    if result.get('outcome') == 'done' and not result.get('incomplete'):
        ledger.record('bbot', [scan.domain.name], scan.domain.project_id, scan)
    return {'batches': len(rows)}


def note_adopted(task):
    """One activity line per project for the whole update, counting what its Sentinels handed over afterwards: 'Adopted N results a Sentinel held
    during the update'. The same line is counted up, not repeated per task."""
    from django.utils import timezone

    from cveFeed import activity, scan_control
    from cveFeed.models import AgentActivity
    started, _ended, _grace = scan_control.update_window()
    window = started.isoformat() if started else ''
    try:
        entry = AgentActivity.objects.filter(project_id=task.project_id, kind='run_check', detail__adopted_window=window).order_by('-id').first()
        if entry is None:
            activity.log('run_check', 'Adopted 1 result a Sentinel held during the update', project=task.project, adopted_window=window, adopted=1)
            return
        total = int((entry.detail or {}).get('adopted', 1)) + 1
        entry.message = f'Adopted {total} result{"s" if total != 1 else ""} a Sentinel held during the update'
        entry.detail = {**(entry.detail or {}), 'adopted': total}
        entry.finished_at = timezone.now()
        entry.save(update_fields=['message', 'detail', 'finished_at'])
    except Exception:  # noqa: BLE001 - a line in the feed never decides whether a result is kept
        logger.warning('could not record the adoption activity', exc_info=True)
