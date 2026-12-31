"""What must hold BEFORE a validation is queued, and which address and scanner it would use.

A validation used to be queued first and judged later: the worker then found the host out of scope, and the sweep queued it again half an hour
after (``hot_validation._job_current``), day and night. The same rules are asked here, in one place, before a job exists:

* ``refusals``: scope (``scannable_hosts``: exclusions by name, archives, blocked addresses, the bug bounty scope), the organization's do-not-scan
  addresses (``exclusions.address_refusals``: a name that points into one, by the inventory or by the newest answer a Sentinel gave for it, and
  every name when the list cannot be read), a target narrowed to one host, and a bug bounty project that has not confirmed automated testing. The
  worker asks them again when it starts, because a queue takes time.
* ``scanner_ready``: whether a live Sentinel of the project can run any validation check at all.
* ``current_ips``: the addresses a host's name points at now, from its newest inventory row and the newest answer a Sentinel gave for the name. A
  finding records the address it was made on; a host that moved must be checked where it is, never where it was.

Nothing here sends anything, and nothing here widens what may be scanned.
"""
import logging
from datetime import timedelta

logger = logging.getLogger(__name__)

SAME_ANSWER = timedelta(hours=1)  # the readings of one lookup are written within moments of each other
OUT_OF_SCOPE, HOST_ONLY, BOUNTY, ADDRESS = 'out_of_scope', 'host_only_scope', 'bounty_not_confirmed', 'address_excluded'
VALIDATION_WORK = ('http_probe', 'nmap_verify', 'nuclei_validate', 'page_read', 'db_probe')  # the task kinds the validation checks are made of


def _norm(host):
    return str(host or '').strip().lower().rstrip('.')


def _answers(project_id, hosts):
    """``{name: {address, ...}}``: the newest answer the Sentinels gave for each name, unconfirmed ones included. One query for all the names."""
    from agentapi.models import DnsReading
    by_name = {}
    for name, address, seen in DnsReading.objects.filter(project_id=project_id, name__in={_norm(h) for h in hosts}).values_list('name', 'address', 'last_seen'):
        by_name.setdefault(name, []).append((address, seen))
    out = {}
    for name, rows in by_name.items():
        newest = max(seen for _address, seen in rows)
        out[name] = {address for address, seen in rows if newest - seen <= SAME_ANSWER}
    return out


def address_held(project_id, hosts):
    """The ``hosts`` the organization's do-not-scan addresses cover: an address inside a listed network, or a name with an address inside one, stored in
    the inventory or in the newest answer a Sentinel gave. A list that cannot be read holds every host. The lookups are for these names only."""
    from cveFeed import exclusions
    try:
        networks = exclusions.address_networks(project_id)
        told = _answers(project_id, hosts) if networks else None
    except Exception:  # noqa: BLE001 - fail closed: work never goes out on a list that was not read
        logger.warning('could not read the do-not-scan addresses for project %s', project_id, exc_info=True)
        return set(hosts)
    return set(exclusions.address_refusals(project_id, hosts, resolved=told, networks=networks))


def refusals(project_id, hosts, unattended=True):
    """``{host: reason}`` for the ``hosts`` of one project no validation may be queued for. A host that is not in it may be queued."""
    from targetApp.models import narrowed_names
    from targetApp.target_types import scannable_hosts
    hosts = [h for h in dict.fromkeys(hosts) if h]
    if not hosts:
        return {}
    if unattended:
        from cveFeed.conductor import bounty_blocked_projects
        if project_id in bounty_blocked_projects():
            return dict.fromkeys(hosts, BOUNTY)
    allowed = set(scannable_hosts(hosts, project=project_id))
    narrowed = narrowed_names(project_id, hosts)
    out = {h: OUT_OF_SCOPE if h not in allowed else HOST_ONLY for h in hosts if h not in allowed or _norm(h) in narrowed}
    left = [h for h in hosts if h not in out]
    return {**out, **dict.fromkeys(address_held(project_id, left), ADDRESS)} if left else out


def held_rows(rows, unattended=True):
    """The pks of the Triage ``rows`` whose host ``refusals`` holds: one scope read per project for a whole page of candidates."""
    by_project = {}
    for row in rows:
        by_project.setdefault(row.project_id, set()).add(row.host)
    refused = {pid: refusals(pid, sorted(h for h in hosts if h), unattended) for pid, hosts in by_project.items()}
    return {row.pk for row in rows if row.host in refused[row.project_id]}


def scanner_ready(project_id):
    """Whether a live Sentinel of this project can run at least one validation check. A busy one counts: that is a wait, not a gap."""
    from agentapi import sentinel_dispatch
    project = sentinel_dispatch._project_of(project_id)
    return project is not None and any(sentinel_dispatch.any_scanner_for(project, kind) for kind in VALIDATION_WORK)


def current_ips(project_id, host, sub=None):
    """``(addresses, moved)``: the addresses ``host`` has now. The inventory's newest row decides, narrowed to the newest answer a Sentinel gave
    for the name when there is one. ``moved`` is True when that answer names none of the inventory's addresses: the host left them, and the new
    address is not confirmed yet (``agentapi.dns_crosscheck`` holds it), so there is no address a check may use. ``sub``: the host's row the
    caller loaded with its addresses, used as it is when it is the newest."""
    from agentapi.dns_crosscheck import current_addresses
    from agentapi.models import DnsReading
    from startScan.models import Subdomain
    name = _norm(host)
    newest_row = Subdomain.objects.filter(target_domain__project_id=project_id, name=host).order_by('-id').values_list('id', flat=True).first()
    if sub is not None and sub.pk == newest_row:
        stored = {ip.address for ip in sub.ip_addresses.all() if ip.address}
    else:
        stored = current_addresses(project_id, [host]).get(name, set())
    readings = list(DnsReading.objects.filter(project_id=project_id, name=name).values_list('address', 'last_seen', 'status'))
    if not readings:
        return stored, False
    newest = max(seen for _a, seen, _s in readings)
    answered = {a for a, seen, _s in readings if newest - seen <= SAME_ANSWER}
    if not stored:
        return {a for a, _seen, status in readings if a in answered and status != 'held'}, False
    here = stored & answered
    return (here, False) if here else (set(), True)
