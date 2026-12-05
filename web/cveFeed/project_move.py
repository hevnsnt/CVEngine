"""Move a whole project to another organization (Administration, Projects: the Organization choice and Save).

Almost everything a project holds is keyed by the project (its targets, scans, hosts, findings, notes, schedules, reports, email reports, saved
searches, suppliers, tokens and Sentinel enrollments of the project), so it follows the project row without being touched. Only these rows carry
the organization themselves, and they are what a move rewrites, all in one transaction (a failure anywhere rolls every one of them back):

* ``dashboard.Project.org``: the project row (and its name, when the administrator renamed it to avoid a name the new organization already has);
* ``targetApp.Domain.org``: the project's targets. A target name is held once per organization, so a name the new organization already tracks
  refuses the move before anything changes;
* ``startScan.IpAddress.org``: the address rows of the project's hosts, with their ports (``startScan.Port``) and the link rows that tie them to
  hosts (``startScan.Subdomain_ip_addresses``), ports (``startScan.IpAddress_ports``) and the project's subscans
  (``startScan.IpAddress_ip_subscan_ids``). An address only this project uses moves with one UPDATE. An address another project of the old
  organization also uses stays there for that project, and the moved project gets its own copy in the new organization (ports included). An
  address the new organization already holds is reused: the moved hosts point at it, and ports it lacks are added to it;
* ``cveFeed.HostExclusion`` and ``cveFeed.ExcludedAddress``: the old organization's exclusions that cover the project's targets or addresses are
  COPIED into the new organization (the old organization keeps its own), so nothing that was never to be scanned is scanned after the move.

The organization-wide rows of the old organization stay where they are: its own API keys, its email reports and reports for the whole
organization, its OpenVAS choice, its Sentinel enrollments, and the audit log (history). Access then follows the usual rules (docs/TENANCY.md):
members of the old organization who are not members of the project itself lose it, and members of the new organization gain it with their roles.
Scans of the project that are queued or running are stopped, because they write address rows under the organization they started in.

``plan`` answers what a move would do (who loses and gains access, as one sentence), ``move`` does it. Both refuse a name the new organization
already uses for a project or a target, with a plain sentence.

Every statement reads one table by its primary key or an indexed key, from a list of ids the move already holds (the project's targets,
then their hosts, then those hosts' links), and joins happen here in Python. A join or correlated subquery across the host and link tables
leaves the plan to the table statistics: right after a large import, before autovacuum analyzes the new rows, the planner takes the tables
for nearly empty and picks nested loops whose cost grows with the square of the project's links (16 seconds for 4,800 hosts in a test, far
past the statement timeout for a project with tens of thousands of host rows). An id list read by an index costs the same whatever the
statistics say.
"""
import ipaddress
import logging

from django.contrib.auth.models import User
from django.db import DatabaseError, connection, transaction

logger = logging.getLogger(__name__)

BATCH = 500  # address rows copied or merged per round
UPDATE_CHUNK = 1000  # primary keys per UPDATE
ID_CHUNK = 10000  # ids per lookup of one table by a list of keys


class MoveError(Exception):
    def __init__(self, status, message, **extra):
        super().__init__(message)
        self.status, self.message, self.extra = status, message, extra


def _people(n):
    return f'{n} {"person" if n == 1 else "people"}'


def _verb(n, one, many):
    return one if n == 1 else many


def _clean_name(name, project):
    from tenancy import roles
    if name is None or name == '':
        return project.name
    name = str(name).strip()[:100]
    if len(name) < 2:
        raise MoveError(400, 'Give the project a name of at least two characters.')
    if roles.is_reserved_project(name):
        raise MoveError(400, f'"{roles.ALL_PROJECTS}" is reserved for the all projects view; choose another name.')
    return name


def _check(project, dest, name):
    """Refusals that come before any change. ``name`` is the name the project will have in ``dest``."""
    from dashboard.models import Project
    from targetApp.models import Domain
    if project.deleting_at is not None:
        raise MoveError(409, f'{project.name} is being deleted, so it cannot be moved.')
    if dest.deleting_at is not None:
        raise MoveError(409, f'{dest.name} is being deleted; choose another organization.')
    if project.org_id == dest.pk:
        raise MoveError(400, f'{project.name} is already in {dest.name}.')
    if Project._base_manager.filter(org=dest, deleting_at__isnull=True, name__iexact=name).exclude(pk=project.pk).exists():
        raise MoveError(409, f'{dest.name} already has a project named {name}. Give this project another name to move it there.', name_taken=True)
    mine = sorted(set(Domain._base_manager.filter(project_id=project.pk).values_list('name', flat=True)))
    clash = None
    for chunk in _chunks(mine, ID_CHUNK):  # the names as a list: no join for the planner to misjudge
        found = Domain._base_manager.filter(org=dest, name__in=chunk).exclude(project_id=project.pk).order_by('name').first()
        if found is not None and (clash is None or found.name < clash.name):
            clash = found
    if clash is not None:
        owner = Project._base_manager.filter(pk=clash.project_id).values_list('name', flat=True).first() if clash.project_id else None
        where = f' in its project {owner}' if owner else ''
        raise MoveError(409, f'{dest.name} already tracks the target {clash.name}{where}. Remove it from one of the two projects, then move again.',
                        target_taken=clash.name)


def access_change(project, dest):
    """``(lose, gain, keep)``: active people (App Admins aside, who see every project) who lose access to ``project`` when it leaves its
    organization for ``dest``, who gain it, and how many keep it through a role on the project itself."""
    from dashboard.models import OrgMembership, ProjectMembership
    people = User.objects.filter(is_active=True, is_superuser=False)
    on_project = ProjectMembership.objects.filter(project=project).values('user_id')
    in_old = OrgMembership.objects.filter(org_id=project.org_id).values('user_id') if project.org_id else OrgMembership.objects.none().values('user_id')
    in_new = OrgMembership.objects.filter(org=dest).values('user_id')
    lose = people.filter(pk__in=in_old).exclude(pk__in=in_new).exclude(pk__in=on_project).count()
    gain = people.filter(pk__in=in_new).exclude(pk__in=in_old).exclude(pk__in=on_project).count()
    keep = people.filter(pk__in=on_project).count()
    return lose, gain, keep


class _Scope:
    """The ids of what the project holds, read table by table (see the module docstring): its targets, its scans and its hosts."""

    def __init__(self, project):
        from startScan.models import Subdomain
        from targetApp.models import Domain
        self.domain_ids = sorted(Domain._base_manager.filter(project_id=project.pk).values_list('pk', flat=True))
        self.subdomain_ids = set(_ids_by(Subdomain, 'target_domain_id', self.domain_ids))
        self._scan_ids = None

    @property
    def scan_ids(self):
        """Read on first use: only a move whose addresses have subscan links needs them."""
        from startScan.models import ScanHistory
        if self._scan_ids is None:
            self._scan_ids = set(_ids_by(ScanHistory, 'domain_id', self.domain_ids))
        return self._scan_ids


def _ids_by(model, field, keys, *also):
    """The primary keys (or ``(pk, *also)`` rows) of ``model`` rows whose ``field`` is one of ``keys``, one indexed lookup per chunk."""
    out = []
    for chunk in _chunks(sorted(set(keys)), ID_CHUNK):
        qs = model._base_manager.filter(**{f'{field}__in': chunk}).order_by()
        out += qs.values_list('pk', *also) if also else qs.values_list('pk', flat=True)
    return out


def _host_links(scope):
    """``[(link id, subdomain id, ip id)]``: the link rows of the project's hosts."""
    from startScan.models import Subdomain
    return _ids_by(Subdomain.ip_addresses.through, 'subdomain_id', scope.subdomain_ids, 'subdomain_id', 'ipaddress_id')


def _project_ips(project, scope=None):
    """``[(id, address, shared)]``: the old organization's address rows the project's hosts point at, and whether a host of another project
    points at the same row."""
    from startScan.models import IpAddress, Subdomain
    scope = scope or _Scope(project)
    ip_ids = {ip for _l, _s, ip in _host_links(scope)}
    shared = {ip for _l, sub, ip in _ids_by(Subdomain.ip_addresses.through, 'ipaddress_id', ip_ids, 'subdomain_id', 'ipaddress_id')
              if sub not in scope.subdomain_ids}
    rows = []
    for chunk in _chunks(sorted(ip_ids), ID_CHUNK):
        rows += IpAddress._base_manager.filter(org_id=project.org_id, pk__in=chunk).order_by().values_list('pk', 'address')
    return [(pk, address, pk in shared) for pk, address in sorted(rows)]


def _covered_names(targets):
    """Every name a target is, or sits under (``www.example.com`` gives itself, ``example.com`` and ``com``)."""
    out = set()
    for t in targets:
        parts = t.split('.')
        out.update('.'.join(parts[i:]) for i in range(len(parts)))
    return out


def _exclusions_to_copy(project, ips):
    """``(host rows, address rows)`` of the old organization's exclusion lists that cover the project's targets or addresses."""
    from cveFeed.models import ExcludedAddress, HostExclusion
    from targetApp.models import Domain
    if not project.org_id:
        return [], []
    targets = {n.lower().rstrip('.') for n in Domain._base_manager.filter(project=project).values_list('name', flat=True) if n}
    above = _covered_names(targets)  # a target is under an exclusion of the whole domain
    hosts = []
    for row in HostExclusion.objects.filter(org_id=project.org_id).order_by('pk'):
        h = row.host.lower().rstrip('.')
        parts = h.split('.')
        under = any('.'.join(parts[i:]) in targets for i in range(len(parts)))  # the excluded host is a target or sits under one
        if under or (row.include_subdomains and h in above):
            hosts.append(row)
    addresses = []
    for value in [a for _pk, a, _s in ips] + sorted(targets):
        try:
            addresses.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    nets = []
    for row in ExcludedAddress.objects.filter(org_id=project.org_id).order_by('pk'):
        try:
            net = ipaddress.ip_network(row.cidr, strict=False)
        except ValueError:
            continue
        if any(a.version == net.version and a.overlaps(net) for a in addresses):
            nets.append(row)
    return hosts, nets


def _live_scans(project, scope=None):
    from startScan.models import ScanHistory
    scope = scope or _Scope(project)
    return sorted(pk for chunk in _chunks(sorted(scope.domain_ids), ID_CHUNK)
                  for pk in ScanHistory._base_manager.filter(domain_id__in=chunk, scan_status__in=(-1, 1)).values_list('pk', flat=True))


def plan(project, dest, name=None):
    """What moving ``project`` to ``dest`` (named ``name``) would do, and the one sentence that says it. Refuses as ``move`` would."""
    name = _clean_name(name, project)
    _check(project, dest, name)
    lose, gain, keep = access_change(project, dest)
    old = project.org.name if project.org_id else 'no organization'
    sentence = (f'{_people(lose)} in {old} {_verb(lose, "loses", "lose")} access, '
                f'{_people(gain)} in {dest.name} {_verb(gain, "gains", "gain")} it.')
    extra = []
    scope = _Scope(project)
    scans = len(_live_scans(project, scope))
    if scans:
        extra.append(f'{scans} {_verb(scans, "scan", "scans")} of it that {_verb(scans, "is", "are")} queued or running {_verb(scans, "is", "are")} stopped.')
    hosts, nets = _exclusions_to_copy(project, _project_ips(project, scope))
    if hosts or nets:
        n = len(hosts) + len(nets)
        extra.append(f'{n} never scan {_verb(n, "entry", "entries")} of {old} that {_verb(n, "covers", "cover")} its hosts {_verb(n, "is", "are")} copied to {dest.name}.')
    return {'preview': True, 'id': project.pk, 'name': name, 'renamed': name != project.name, 'from_org_id': project.org_id, 'from_org_name': old,
            'to_org_id': dest.pk, 'to_org_name': dest.name, 'lose': lose, 'gain': gain, 'keep': keep, 'scans_stopped': scans,
            'exclusions_copied': len(hosts) + len(nets), 'sentence': sentence, 'notes': extra}


# --- the move -------------------------------------------------------------------------------------------------------------------------------

def _chunks(values, size):
    values = list(values)
    for start in range(0, len(values), size):
        yield values[start:start + size]


def _ports_by_ip(ip_ids):
    """``{ip id: [Port, ...]}`` through the link rows (the source of truth for which ports an address has)."""
    from startScan.models import IpAddress, Port
    link = IpAddress.ports.through
    pairs = list(link.objects.filter(ipaddress_id__in=ip_ids).values_list('ipaddress_id', 'port_id'))
    ports = {p.pk: p for p in Port._base_manager.filter(pk__in={pid for _i, pid in pairs})}
    out = {}
    for ip_id, port_id in pairs:
        if port_id in ports:
            out.setdefault(ip_id, []).append(ports[port_id])
    return out


def _copy_ports(pairs):
    """For each ``(old ip id, new ip id)``: the old address's ports the new one lacks (by number and protocol) are added to it."""
    from startScan.models import IpAddress, Port
    if not pairs:
        return 0
    link = IpAddress.ports.through
    have = _ports_by_ip([new for _old, new in pairs])
    taken = {(ip_id, p.number, p.protocol) for ip_id, ports in have.items() for p in ports}
    source = _ports_by_ip([old for old, _new in pairs])
    fields = [f for f in Port._meta.concrete_fields if not f.primary_key]
    made, owners = [], []
    for old, new in pairs:
        for p in source.get(old, ()):
            if (new, p.number, p.protocol) in taken:
                continue
            taken.add((new, p.number, p.protocol))
            row = Port(**{f.attname: getattr(p, f.attname) for f in fields})
            row.ip_address_id = new
            made.append(row)
            owners.append(new)
    Port._base_manager.bulk_create(made, batch_size=BATCH)
    link.objects.bulk_create([link(ipaddress_id=ip_id, port_id=row.pk) for ip_id, row in zip(owners, made)], batch_size=BATCH)
    return len(made)


def _set_ip(table, pairs):
    """``UPDATE table SET ipaddress_id`` for each ``(link id, new ip id)``: joined on the primary key, so the plan is linear whatever the
    statistics say."""
    with connection.cursor() as cursor:
        for chunk in _chunks(pairs, UPDATE_CHUNK):
            values = ', '.join(['(%s, %s)'] * len(chunk))
            cursor.execute(f'UPDATE "{table}" AS l SET ipaddress_id = m.new FROM (VALUES {values}) AS m(id, new) WHERE l.id = m.id',
                           [v for pair in chunk for v in pair])


def _repoint_links(scope, mapping):
    """Point the project's host links and subscan links from each old address row at its new one."""
    from startScan.models import IpAddress, Subdomain, SubScan
    if not mapping:
        return
    sub_link = Subdomain.ip_addresses.through
    hosts = [(pk, mapping[ip]) for pk, sub, ip in _ids_by(sub_link, 'ipaddress_id', mapping, 'subdomain_id', 'ipaddress_id')
             if sub in scope.subdomain_ids]
    _set_ip(sub_link._meta.db_table, hosts)
    scan_link = IpAddress.ip_subscan_ids.through
    rows = _ids_by(scan_link, 'ipaddress_id', mapping, 'subscan_id', 'ipaddress_id')
    if rows:
        mine = {pk for pk, scan in _ids_by(SubScan, 'pk', {sub for _l, sub, _ip in rows}, 'scan_history_id') if scan in scope.scan_ids}
        _set_ip(scan_link._meta.db_table, [(pk, mapping[ip]) for pk, sub, ip in rows if sub in mine])


def _drop_ips(ids):
    """Delete address rows nothing points at any more, with their ports and link rows."""
    from cveFeed.tenant_delete import delete_rows
    from startScan.models import IpAddress, Port
    if not ids:
        return
    port_ids = list(Port._base_manager.filter(ip_address_id__in=ids).values_list('pk', flat=True))
    port_ids += list(IpAddress.ports.through.objects.filter(ipaddress_id__in=ids).values_list('port_id', flat=True))
    delete_rows(IpAddress, ids)
    for chunk in _chunks(sorted(set(port_ids)), UPDATE_CHUNK):
        still = set(IpAddress.ports.through.objects.filter(port_id__in=chunk).values_list('port_id', flat=True))
        delete_rows(Port, [pk for pk in chunk if pk not in still])


def _move_ips(project, dest, ips, scope=None):
    """Re-home the address rows (see the module docstring). Returns counts."""
    from startScan.models import IpAddress
    scope = scope or _Scope(project)
    twins = {}
    for chunk in _chunks(sorted({a for _pk, a, _s in ips if a}), UPDATE_CHUNK):
        for pk, address in IpAddress._base_manager.filter(org=dest, address__in=chunk).order_by('-pk').values_list('pk', 'address'):
            twins[address] = pk  # the oldest row of an address older data holds twice, as get_or_create_ip picks
    whole = [pk for pk, address, shared in ips if not shared and address not in twins]
    for chunk in _chunks(whole, UPDATE_CHUNK):
        IpAddress._base_manager.filter(pk__in=chunk).update(org=dest)
    rest = [(pk, address, shared) for pk, address, shared in ips if shared or address in twins]
    copied = merged = 0
    fields = [f for f in IpAddress._meta.concrete_fields if not f.primary_key]
    for batch in _chunks(rest, BATCH):
        sources = {r.pk: r for r in IpAddress._base_manager.filter(pk__in=[pk for pk, _a, _s in batch])}
        mapping, clones = {}, []
        for pk, address, _shared in batch:
            if address in twins:
                mapping[pk] = twins[address]
                merged += 1
            else:
                row = IpAddress(**{f.attname: getattr(sources[pk], f.attname) for f in fields})
                row.org_id = dest.pk
                clones.append((pk, row))
        IpAddress._base_manager.bulk_create([row for _pk, row in clones], batch_size=BATCH)
        for pk, row in clones:
            mapping[pk] = row.pk
            if row.address:
                twins.setdefault(row.address, row.pk)
        copied += len(clones)
        _copy_ports(list(mapping.items()))
        _repoint_links(scope, mapping)
        _drop_ips([pk for pk, _a, shared in batch if not shared])  # only the moved project used it: its data now lives on the new row
    return {'moved': len(whole), 'copied': copied, 'merged': merged}


def _copy_exclusions(project, dest, ips, actor):
    from cveFeed.models import ExcludedAddress, HostExclusion
    hosts, nets = _exclusions_to_copy(project, ips)
    if hosts:
        HostExclusion.objects.bulk_create([HostExclusion(org=dest, host=r.host, include_subdomains=r.include_subdomains, reason=r.reason,
                                                         created_by_id=r.created_by_id or getattr(actor, 'pk', None)) for r in hosts], ignore_conflicts=True)
        wide = [r.host for r in hosts if r.include_subdomains]
        if wide:  # the new organization already excluded the host alone: the copy widens it to the whole domain, as the old one had it
            HostExclusion.objects.filter(org=dest, host__in=wide, include_subdomains=False).update(include_subdomains=True)
    if nets:
        ExcludedAddress.objects.bulk_create([ExcludedAddress(org=dest, cidr=r.cidr, note=r.note, created_by_id=r.created_by_id) for r in nets],
                                            ignore_conflicts=True)
    return len(hosts) + len(nets)


def _stop_scans(scan_ids, actor):
    from agentapi.services import _abort_scan
    from startScan.models import ScanHistory
    for scan in ScanHistory._base_manager.filter(pk__in=scan_ids).select_related('domain'):
        try:
            _abort_scan(scan, actor)
        except Exception:  # noqa: BLE001 - the move is done; a scan that could not be stopped finishes under the new organization's rows
            logger.exception('project move: could not stop scan %s', scan.pk)


def move(actor, project, dest, name=None):
    """Move ``project`` and everything under it to ``dest`` in one transaction. Returns what changed."""
    from cveFeed import snapshot_cache
    from dashboard.models import AuditLog, Org, Project
    from targetApp.models import Domain
    from tenancy import audit as audit_trail
    name = _clean_name(name, project)
    try:
        with transaction.atomic():
            project = Project._base_manager.select_for_update().get(pk=project.pk)  # one move of a project at a time
            dest = Org._base_manager.get(pk=dest.pk)
            _check(project, dest, name)
            source = project.org
            old_name, lose_gain = project.name, access_change(project, dest)
            scope = _Scope(project)
            scans = _live_scans(project, scope)
            if scans:  # they write address rows under the organization they started in: stopped once the move commits
                transaction.on_commit(lambda: _stop_scans(scans, actor))
            ips = _project_ips(project, scope)
            copied = _copy_exclusions(project, dest, ips, actor)
            counts = _move_ips(project, dest, ips, scope)
            targets = Domain._base_manager.filter(project=project).update(org=dest)
            project.org, project.name = dest, name
            project.save(update_fields=['org', 'name'])  # the save signals drop every cached project set and exclusion memo
            detail = {'project_id': project.pk, 'slug': project.slug, 'from_org': source.name if source else None,
                      'from_org_id': source.pk if source else None, 'to_org': dest.name, 'to_org_id': dest.pk, 'targets': targets,
                      'addresses_moved': counts['moved'], 'addresses_copied': counts['copied'], 'addresses_merged': counts['merged'],
                      'exclusions_copied': copied, 'scans_stopped': len(scans), 'lose': lose_gain[0], 'gain': lose_gain[1],
                      **({'renamed_from': old_name} if old_name != name else {}), **audit_trail.token_detail()}
            who = actor if getattr(actor, 'pk', None) else None
            for org_id in {o for o in (source.pk if source else None, dest.pk) if o}:  # each organization's admins see it in their audit log
                AuditLog.objects.create(actor=who, actor_name=actor.username, action='project.move', target=name[:300], org_id=org_id, detail=detail)
            snapshot_cache.bump_on_commit()  # counts and lists of both organizations changed
    except MoveError:
        raise
    except DatabaseError:
        logger.exception('project move of %s failed and was rolled back', project.pk)
        raise MoveError(500, 'The move could not be finished, and nothing was changed. Try again; if it fails again, the server log says why.') from None
    return {'moved': True, 'id': project.pk, 'name': name, 'slug': project.slug, 'org_id': dest.pk, 'org_name': dest.name,
            'from_org_id': detail['from_org_id'], 'from_org_name': detail['from_org'], 'targets': targets, 'lose': lose_gain[0], 'gain': lose_gain[1],
            'scans_stopped': len(scans), 'exclusions_copied': copied, **{k: v for k, v in counts.items()}}
