"""Hosts an organization has excluded for good ("Remove & exclude"), the addresses it must never have scanned, and the checks every discovery and scan path shares.

A host is excluded for a project when its organization holds a HostExclusion with the SAME name. The match is the whole
name, lowercase: excluding ``provider.example`` does not touch ``notprovider.example`` (never a substring or a bare suffix).
An exclusion made with ``include_subdomains`` (``-provider.example`` in Add targets) also covers every name under it, on a dot
boundary: ``www.provider.example`` and ``a.b.provider.example``, still never ``notprovider.example``.

Everything here is read through the project's own org, so one org's list never reaches another's scans. A project without
an org has no exclusions. A NAME list that cannot be read excludes nothing for the INVENTORY (``names_only``: the owner's explicit deletion has
already removed the data, and a failed read must not hide hosts), and excludes everything for a SCAN decision (``unreadable``, as for the address list).

The ADDRESS list (``ExcludedAddress``, "addresses we must never scan") is the opposite: a name list cannot protect an address, and a list that
cannot be read must not let work through. ``address_excluded`` is the ONE decision function for it: it covers an address inside a listed network
and a host name whose resolved addresses (the inventory's stored ones, plus any result a task resolved itself) fall inside one, and it answers
a ``Refusal`` (a ``str`` with ``.unreadable``) for an excluded match AND for a list that could not be read (fail closed, with the reason). The
set ``excluded_names`` returns carries the same rule (``name in set``), so every scan path that already asks it is address-aware; the sites
that decide what the INVENTORY keeps pass ``names_only=True`` (an address-excluded host stays visible, with the reason it is not scanned).
"""
import contextlib
import contextvars
import ipaddress
import logging

logger = logging.getLogger(__name__)

# The LISTS themselves (the org's excluded hosts, the hosts moved out of the project, the org's do-not-scan networks) are read from the database on every
# call: they decide what may be scanned, so they are never cached across calls or processes (a copy that outlives a write, for instance because the reset
# of a shared cache failed, would let an address that was just listed be scanned). Inside ``memo()`` (one streamed batch) each list of each project is read
# once, and every write of HostExclusion, HostMove, ExcludedAddress (and a project changing organization) clears that memo at once (``forget``: a model
# signal for a save or a delete, cascades included, and the models' own querysets for update, delete and bulk_create).
_memo = contextvars.ContextVar('exclusion_memo', default=None)  # {(kind, project_id): value} inside ``memo()``: one batch reads each list once


def _bump():
    memo = _memo.get()
    if memo is not None:
        memo.clear()


def forget(using=None):
    """An exclusion list changed: the batch memo is dropped now, and again when the transaction commits (a lookup made in between read the rows
    from before the commit and must not stay in the memo)."""
    from django.db import transaction
    _bump()
    try:
        transaction.on_commit(_bump, using=using)
    except Exception:  # noqa: BLE001 - no database connection to wait for: the reset above stands
        pass


def _changed(sender=None, using=None, **kwargs):
    forget(using=using)


def _project_saved(sender=None, instance=None, update_fields=None, using=None, **kwargs):
    if update_fields is not None and not {'org', 'org_id'} & set(update_fields):
        return  # the project's organization (whose lists it reads) did not change
    forget(using=using)


def connect():
    """Reset the batch memo on every save and delete (cascades included) of the list models and of a project (its organization picks its lists)."""
    from django.db.models.signals import post_delete, post_save
    from cveFeed.models import ExcludedAddress, HostExclusion, HostMove
    from dashboard.models import Project
    for model in (HostExclusion, HostMove, ExcludedAddress):
        post_save.connect(_changed, sender=model, dispatch_uid=f'exclusions-cache-save-{model.__name__}')
        post_delete.connect(_changed, sender=model, dispatch_uid=f'exclusions-cache-delete-{model.__name__}')
    post_save.connect(_project_saved, sender=Project, dispatch_uid='exclusions-cache-project-save')
    post_delete.connect(_changed, sender=Project, dispatch_uid='exclusions-cache-project-delete')


@contextlib.contextmanager
def memo():
    """Inside, each list of each project is read once (one batch); a write made in this context still resets it. Nothing outlives the block."""
    if _memo.get() is not None:
        yield
        return
    token = _memo.set({})
    try:
        yield
    finally:
        _memo.reset(token)


def _cached(kind, project_id, read):
    """``read()`` (the rows of one list of one project), from the batch memo when inside ``memo()``, else from the database. ``read`` may raise: nothing
    is kept then, and the caller decides (fail closed or open) exactly as without a memo."""
    memo, key = _memo.get(), (kind, project_id)
    if memo is not None and key in memo:
        return memo[key]
    value = read()
    if memo is not None:
        memo[key] = value
    return value

MAX_HOST_LENGTH = 500
MAX_ENTRIES = 500  # the most addresses or networks one organization may list
MIN_V4_PREFIX, MIN_V6_PREFIX = 8, 32  # a broader network needs ``confirm_broad`` (0.0.0.0/0 and ::/0 are never accepted)
MAX_ENTRY_LENGTH = 64
UNREADABLE = ("the organization's do-not-scan address list could not be read, so nothing that touches an address runs for this project "
              'until it can be (nothing was scanned)')


def normalize(value):
    """The comparable form of a host: a bare lowercase name, without scheme, port, path or trailing dot. '' if empty."""
    from targetApp.target_types import bare_host
    return bare_host(value).strip().rstrip('.')[:MAX_HOST_LENGTH]


class Refusal(str):
    """Why work for an address was refused. ``unreadable`` is True when the cause is a list that could not be read (not a match)."""

    def __new__(cls, text, unreadable=False, entry=''):
        self = super().__new__(cls, text)
        self.unreadable, self.entry = unreadable, entry
        return self


def as_address(value):
    """The ``ip_address`` of ``value`` (a bare literal, ``[v6]:port``, ``v4:port``, a URL), or None. An IPv4-mapped IPv6 address is its IPv4 address."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    for candidate in (text, normalize(text)):
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        return ip.ipv4_mapped or ip if ip.version == 6 else ip
    return None


def parse_entry(text, confirm_broad=False):
    """``(network, None)`` for a list entry (an address, or an address/prefix; host bits are cleared), or ``(None, why)``. Private ranges are valid.
    0.0.0.0/0 and ::/0 are never accepted; a network broader than /8 (v4) or /32 (v6) needs ``confirm_broad``."""
    if not isinstance(text, str) or not text.strip():
        return None, 'enter an address or a network such as 198.51.100.0/24'
    text = text.strip()
    if len(text) > MAX_ENTRY_LENGTH:
        return None, f'an entry is at most {MAX_ENTRY_LENGTH} characters'
    try:
        net = ipaddress.ip_network(text if '/' in text else text.strip('[]'), strict=False)
    except ValueError:
        return None, f'{text[:60]!r} is not an IPv4 or IPv6 address or network (a host name belongs on the excluded hosts list)'
    if net.version == 6 and net.network_address.ipv4_mapped is not None and net.prefixlen >= 96:
        net = ipaddress.ip_network((net.network_address.ipv4_mapped, net.prefixlen - 96), strict=False)
    if net.prefixlen == 0:
        return None, 'that would exclude the whole internet, so it is never accepted'
    floor = MIN_V4_PREFIX if net.version == 4 else MIN_V6_PREFIX
    if net.prefixlen < floor and not confirm_broad:
        return None, f'/{net.prefixlen} is a very large network (broader than /{floor}); confirm it to add it'
    return net, None


def _networks_of(rows):
    out = []
    for cidr in rows:
        try:
            out.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue  # cannot happen through the editor; one unparseable stored row never hides the rest
    return tuple(out)


def _containing(networks, ip):
    return next((net for net in networks if ip.version == net.version and ip in net), None)


def own_server():
    """``(names, networks)`` of this cvENGINE server (``cveFeed.self_exclusion``): refused for every project, whatever its lists say. Never raises: the
    names come from settings, and an address lookup that fails keeps the last good answer (it only ever adds refusals)."""
    from cveFeed import self_exclusion
    try:
        own_names = self_exclusion.names()
    except Exception:  # noqa: BLE001 - settings that cannot be read add no name; the project's own lists still apply
        logger.warning("could not read this server's own names", exc_info=True)
        own_names = frozenset()
    try:
        own_networks = self_exclusion.networks()
    except Exception:  # noqa: BLE001
        logger.warning("could not read this server's own addresses", exc_info=True)
        own_networks = ()
    return own_names, own_networks


def own_refusal(value, own=None):
    """A ``Refusal`` when ``value`` (an address, a name, ``host:port`` or a URL) is this cvENGINE server itself, else None."""
    own_names, own_networks = own_server() if own is None else own
    ip = as_address(value) if isinstance(value, str) else None
    if ip is not None:
        net = _containing(own_networks, ip)
        return Refusal(f'{ip} is this cvENGINE server (never scanned)', entry=str(net)) if net else None
    name = normalize(value) if isinstance(value, str) else ''
    return Refusal(f'{name} is this cvENGINE server (never scanned)', entry=name) if name and name in own_names else None


class ExclusionSet(frozenset):
    """The names an organization excluded: ``name in excluded`` is true for an excluded name and for any name under an excluded
    domain (one made with ``include_subdomains``). A frozenset of the exact names, so every existing ``in`` check keeps working;
    ``|`` keeps the subdomain rules.

    Address awareness: ``networks`` are the do-not-scan networks, so an address literal inside one is ``in`` the set; the names whose stored
    addresses fall inside one are members of the set itself (``by_address``: a name test, an SQL ``NOT IN`` and an iteration all see them). When the
    address list could not be read, ``unreadable`` is True and EVERYTHING is ``in`` the set (fail closed: nothing is scanned until it can be read)."""

    def __new__(cls, names=(), subtrees=(), networks=(), by_address=(), unreadable=False):
        self = super().__new__(cls, frozenset(names) | frozenset(by_address))
        self.subtrees = frozenset(subtrees)
        self.networks, self.by_address, self.unreadable = tuple(networks), frozenset(by_address), bool(unreadable)
        return self

    def __bool__(self):
        return bool(len(self) or self.networks or self.unreadable)

    def __contains__(self, name):
        if self.unreadable:
            return True
        if super().__contains__(name):
            return True
        if not isinstance(name, str):
            return False
        if self.networks:
            ip = as_address(name)
            if ip is not None:
                return _containing(self.networks, ip) is not None
        if not self.subtrees:
            return False
        name = name.strip().lower().rstrip('.')
        while '.' in name:
            name = name.split('.', 1)[1]
            if name in self.subtrees:
                return True
        return False

    def __or__(self, other):
        return ExclusionSet(frozenset(self) | frozenset(other), self.subtrees | getattr(other, 'subtrees', frozenset()),
                            self.networks + tuple(n for n in getattr(other, 'networks', ()) if n not in self.networks),
                            self.by_address | getattr(other, 'by_address', frozenset()), self.unreadable or getattr(other, 'unreadable', False))

    def __ror__(self, other):
        return self.__or__(other)


def address_networks(project_id):
    """The do-not-scan networks of the project's org, a tuple of ip_network. Raises when the list cannot be read (the callers fail closed)."""
    if not project_id:
        return ()
    from cveFeed.models import ExcludedAddress
    return _networks_of(_cached('networks', project_id, lambda: tuple(ExcludedAddress.objects.filter(org__projects__id=project_id).values_list('cidr', flat=True))))


def stored_addresses(project_id, names):
    """``{name: [ip_address, ...]}``: the addresses the inventory holds for each of ``names`` in the project (what it last resolved to). One query."""
    from django.db.models import F
    from django.db.models.functions import Lower
    from startScan.models import IpAddress
    wanted = {normalize(n) for n in names} - {''}
    out = {}
    if not wanted:
        return out
    rows = (IpAddress.objects.filter(ip_addresses__target_domain__project_id=project_id).annotate(host=Lower(F('ip_addresses__name')))
            .filter(host__in=wanted).values_list('host', 'address').distinct())
    for host, address in rows:
        ip = as_address(address)
        if ip is not None:
            out.setdefault(host.rstrip('.'), []).append(ip)
    return out


def _held_now():
    """``(rule, id)`` for "this inventory row says where its host is now": a Q over Subdomain rows annotated with ``settled=id``. The newest row of a finished scan
    that has an address counts, and every later one: a scan still running may not hold every address yet. With no finished scan every row counts. An older row
    says where the host was, so it no longer holds back a host that left a listed range."""
    from django.db.models import F, OuterRef, Q, Subquery

    from startScan.models import Subdomain
    settled = (Subdomain.objects.filter(name=OuterRef('name'), target_domain_id=OuterRef('target_domain_id'), scan_history__scan_status=2, ip_addresses__isnull=False)
               .order_by('-id').values('id')[:1])
    return Q(settled__isnull=True) | Q(id__gte=F('settled')), Subquery(settled)


def _placed_addresses(project_id, names):
    """``{name: [(ip_address, now)]}``: every address the inventory ever held for each of ``names`` in the project, and whether it is one the host has now
    (``_held_now``). One query."""
    from django.db.models.functions import Lower

    from startScan.models import Subdomain
    wanted, out = {normalize(n) for n in names} - {''}, {}
    if not wanted:
        return out
    current, settled = _held_now()
    rows = (Subdomain.objects.filter(target_domain__project_id=project_id, ip_addresses__isnull=False).annotate(host=Lower('name'), settled=settled).filter(host__in=wanted)
            .annotate(now=_flag(current)).order_by().values_list('host', 'ip_addresses__address', 'now').distinct())
    for host, address, now in rows:
        ip = as_address(address)
        if ip is not None:
            out.setdefault(host.rstrip('.'), []).append((ip, now))
    return out


def _flag(q):
    from django.db.models import BooleanField, Case, Value, When
    return Case(When(q, then=Value(True)), default=Value(False), output_field=BooleanField())


def _names_resolving_into(project_id, networks, own=()):
    """The inventory names of the project with an address they have now inside ``networks``, or that ever had one inside ``own`` (this server's own addresses). Two
    queries: the distinct addresses, then the names."""
    from django.db.models import Q

    from startScan.models import IpAddress, Subdomain
    seen = [(a, ip) for a in IpAddress.objects.filter(ip_addresses__target_domain__project_id=project_id).values_list('address', flat=True).distinct()
            if a and (ip := as_address(a)) is not None]
    listed, mine = [a for a, ip in seen if _containing(networks, ip)], [a for a, ip in seen if _containing(own, ip)]
    if not listed and not mine:
        return set()
    current, settled = _held_now()
    names = (Subdomain.objects.filter(target_domain__project_id=project_id, ip_addresses__address__in=[*listed, *mine]).annotate(settled=settled)
             .filter(Q(ip_addresses__address__in=mine) | (Q(ip_addresses__address__in=listed) & current)).values_list('name', flat=True))
    return {n.strip().lower().rstrip('.') for n in names}


def address_refusals(project_id, values, resolved=None, networks=None, unknown=(), own=True):
    """``{value: Refusal}`` for each of ``values`` (addresses, ``host:port``, URLs, host names) that must not be worked on for this project: THE rule of the
    do-not-scan list, for one value or a whole task (the lookups are batched, not per name). A value inside a listed network is refused, and so is a name
    with an address it has now inside one (``_held_now``: a host that left a listed range is scanned again after the scan that saw it leave), or one that ``resolved``
    (``{name: [addresses]}``, what a task resolved the name to itself) places inside one.
    ``unknown``: the names (of ``values``) that work is about to connect to: one with no known address at all (nothing stored, nothing resolved) cannot be checked
    against the list, so it is refused until a lookup has told where it points. Fails closed: a list that cannot be read refuses EVERY value, with a ``Refusal``
    whose ``unreadable`` is set. A project without an org has no list. This cvENGINE server itself (``own_server``: its own names, and the addresses they
    resolve to) is refused for every project; ``own=False`` leaves that out, for the addresses a sweep's result names (a range sweep may answer from the
    server's address without the result being about the server's work)."""
    values = [v for v in values if isinstance(v, str) and v.strip()]
    if not project_id or not values:
        return {}
    own_names, own_networks = own_server() if own else (frozenset(), ())
    try:
        networks = address_networks(project_id) if networks is None else networks  # ``networks``: a caller that already read the list for this project
    except Exception:  # noqa: BLE001 - fail closed: never let work through on a list that was not read
        logger.warning('could not read the do-not-scan address list for project %s', project_id, exc_info=True)
        return {v: Refusal(UNREADABLE, unreadable=True) for v in values}
    if not networks and not own_names and not own_networks:
        return {}
    out, names = {}, {}
    for value in values:
        mine = own_refusal(value, (own_names, own_networks))  # this cvENGINE server itself: refused for every project
        if mine:
            out[value] = mine
            continue
        ip = as_address(value)
        if ip is not None:
            net = _containing(networks, ip)
            if net:
                out[value] = Refusal(f"{ip} is on the organization's do-not-scan list ({net})", entry=str(net))
        elif normalize(value):
            names[value] = normalize(value)
    if names and not networks and not own_networks:
        return out  # only the server's names to compare, done above: no address to look up
    if names:
        try:
            known = _placed_addresses(project_id, names.values())
        except Exception:  # noqa: BLE001
            logger.warning('could not read the stored addresses of the hosts of project %s', project_id, exc_info=True)
            return {**out, **{v: Refusal(UNREADABLE, unreadable=True) for v in names}}
        for value, name in names.items():
            told = [a for a in (as_address(r) for r in (resolved or {}).get(name, ())) if a is not None]
            for ip, now in [*((a, True) for a in told), *known.get(name, [])]:
                net = _containing(networks, ip) if now else None  # an address the host left does not hold it back
                if net:
                    out[value] = Refusal(f"{name} resolves to {ip}, which is on the organization's do-not-scan list ({net})", entry=str(net))
                    break
                net = _containing(own_networks, ip)
                if net:
                    out[value] = Refusal(f'{name} resolves to {ip}, which is this cvENGINE server (never scanned)', entry=str(net))
                    break
            else:
                # the wait for a lookup belongs to the organization's list: the server's own addresses alone never hold back a name nothing resolved yet
                if networks and value in unknown and not told and not known.get(name):
                    out[value] = Refusal(f"{name} has no known address yet, so it cannot be checked against the organization's do-not-scan list; it is scanned once a lookup has resolved it",
                                         entry='')
    return out


def address_excluded(project_id, value, resolved=()):
    """The ONE decision for one value: a ``Refusal`` (why) when work for ``value`` must not run for this project, else None (``address_refusals`` is the same
    rule for many). ``resolved`` is what a task resolved the name to itself (addresses). Fails closed on an unreadable list (``.unreadable``)."""
    return address_refusals(project_id, [value], {normalize(value): list(resolved)} if resolved else None).get(value)


def excluded_names(project_id, strict=False, names_only=False):
    """The ExclusionSet of lowercase names excluded for ``project_id`` (its org's list, plus the hosts moved out of the project), made address-aware
    (the do-not-scan networks, and the inventory names that resolve into them) unless ``names_only``: the sites that decide what the INVENTORY keeps ask
    for names only, so an address-excluded host stays visible. Empty for no project or no org. ``strict`` lets a failed NAME lookup raise (an
    authorization check must stop, not carry on with nothing excluded). Otherwise a failed lookup fails closed for a scan decision (``unreadable``:
    everything is in the set), and for ``names_only`` a failed NAME lookup excludes nothing (the inventory keeps its hosts)."""
    if not project_id:
        return ExclusionSet()
    from cveFeed.models import HostExclusion, HostMove
    own_names, own_networks = own_server() if not names_only else (frozenset(), ())  # this cvENGINE server: never scanned, for every project
    def read():
        found = tuple(HostExclusion.objects.filter(org__projects__id=project_id).values_list('host', 'include_subdomains'))
        # a host moved out of this project into another stays out of this one (exact name), whatever its org's list says
        return found + tuple((host, False) for host in HostMove.objects.filter(project_id=project_id).values_list('host', flat=True))
    unreadable = False
    try:
        rows = list(_cached('names', project_id, read))
    except Exception:  # noqa: BLE001
        if strict:
            raise
        logger.warning('could not read the host exclusions for project %s', project_id, exc_info=True)
        rows = []
        # a scan decision fails closed: a host the organization removed and excluded must not be scanned because its list could not be read. The
        # sites that decide what the INVENTORY keeps (``names_only``) keep every host instead, so nothing is hidden or dropped for a failed read
        unreadable = not names_only
    networks, by_address = (), ()
    if not names_only:
        try:
            networks = address_networks(project_id)
        except Exception:  # noqa: BLE001 - fail closed
            logger.warning('could not read the do-not-scan address list for project %s', project_id, exc_info=True)
            unreadable = True
        listed = tuple(networks)
        networks = listed + tuple(n for n in own_networks if n not in listed)  # the server's own addresses, whatever the list read gave
        if networks and not unreadable:
            try:
                by_address = _names_resolving_into(project_id, listed, own_networks)
            except Exception:  # noqa: BLE001 - fail closed
                logger.warning('could not read the stored addresses of the hosts of project %s', project_id, exc_info=True)
                unreadable = True
    return ExclusionSet([host for host, _ in rows] + sorted(own_names), (host for host, subtree in rows if subtree), networks, by_address, unreadable)


def covers(pattern, name, subtree):
    """Whether the exclusion ``pattern`` (made with or without ``include_subdomains``) covers ``name``."""
    name = normalize(name)
    return name == pattern or bool(subtree and name.endswith('.' + pattern))


def is_excluded(project_id, host, names_only=False):
    """Whether ``host`` (any case; a URL or host:port is reduced to its name) is excluded for the project's org. An address literal, and a name that
    resolves into the do-not-scan list, count unless ``names_only``."""
    name = normalize(host)
    return bool(name) and name in excluded_names(project_id, names_only=names_only)


def drop_excluded(project_id, names, names_only=False):
    """``names`` (a list, in order) without the excluded ones. One query."""
    names = list(names)
    banned = excluded_names(project_id, names_only=names_only)
    if not banned:
        return names
    return [n for n in names if normalize(n) not in banned]


