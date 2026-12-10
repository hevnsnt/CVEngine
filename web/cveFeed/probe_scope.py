"""The scope policy a probe task carries: the answer to "may this hop be asked?", computed once when the server builds the task.

A probe that runs in this server's workers asks the database at every hop (``probes._permitted``: exclusions and archived hosts, and the
address gate; ``js_libraries.vetter``: which other hosts a page's scripts may be read from). A probe that runs on a Sentinel cannot, so the server
answers those questions up front and the task carries the answer (``target['scope']``, the contract's ``$defs/probe_scope``). The Sentinel
(``cvengine_scanner.probes.policy``) asks it at every hop, redirects and script reads included, on top of its own floor, and reports the hosts
it touched and the hops it refused.

What a policy lists:

- ``hosts``: every name the task may ask. For each host, its own name and its redirect group (the apex and ``www``, ``probes.allowed_names``);
  for the html-libraries probe, the other hosts of the same site this project holds under a target that is neither manual only, passive nor
  host scoped (``js_libraries._refusal``'s rules, without the DNS lookup: the Sentinel judges addresses itself), and the public library CDNs.
  A name that is excluded, archived or outside the bug bounty program's scope is never listed;
- ``excluded``: the candidates that were left out for that reason, so the Sentinel names the reason when a redirect leads there;
- ``private``, ``addresses``, ``blocked``: this server's address rules (``CVENGINE_ALLOW_PRIVATE_TARGETS``, the tailnet devices the project's
  Tailscale integration imported, ``CVENGINE_BLOCKED_CIDRS``). The Sentinel's own floor (loopback, metadata, link-local, its own addresses,
  private space unless it is internal) applies whatever the policy says.

``domains`` and ``excluded_trees`` are part of the contract for kinds that need a whole tree (none of the probe kinds does: every name is listed).
"""
import functools

MAX_HOSTS = 5000  # the contract's bound
MAX_EXCLUDED = 5000  # the contract's bound for ``excluded``
MAX_EXCLUDED_TREES = 1000  # and for ``excluded_trees``
MAX_SAME_SITE = 1000  # other hosts of one site a page's scripts may be read from, per task
MAX_BLOCKED = 100  # the contract's bound for ``blocked`` (``$defs/probe_scope``)


def _one_read(build):
    """Build one task's policy with each exclusion list of the project read once (``exclusions.memo``): the build is one call, so nothing is kept
    past it, and a write of a list made meanwhile still resets the copy."""
    @functools.wraps(build)
    def wrapped(*args, **kwargs):
        from cveFeed import exclusions
        with exclusions.memo():
            return build(*args, **kwargs)
    return wrapped


def address_rules(project_id):
    """``{'private', 'addresses', 'blocked'}``: what ``targetApp.target_types.is_scannable_ip`` allows besides public space, as data."""
    from cveFeed import tailscale_scope
    from targetApp.target_types import _extra_blocked, private_targets_allowed
    try:
        authorised = sorted(ip for ip, owner in tailscale_scope.authorised_addresses().items() if owner == project_id)
    except Exception:  # noqa: BLE001 - the safe answer when the table cannot be read: no device is authorised
        authorised = []
    return {'private': private_targets_allowed(), 'addresses': authorised[:1000], 'blocked': blocked_networks(project_id, _extra_blocked())}


def blocked_networks(project_id, extra=()):
    """The ``blocked`` ranges of a probe policy: the server's own (``CVENGINE_BLOCKED_CIDRS``) and the organization's do-not-scan list, merged where they
    touch. The Sentinel refuses every address in them at every hop, so a listed name that now resolves into the list, or a redirect to one, is never
    reached even when the inventory has not seen that address yet. Fails closed: a list that cannot be read, or more ranges than a policy can carry
    (``MAX_BLOCKED``), raises ``AddressExcluded`` and no task is made (the work stays due)."""
    import ipaddress

    from cveFeed import exclusions
    from cvengine.resources import AddressExcluded
    try:
        listed = exclusions.address_networks(project_id)
    except Exception:  # noqa: BLE001 - fail closed
        raise AddressExcluded('probe', exclusions.Refusal(exclusions.UNREADABLE, unreadable=True)) from None
    merged = []
    for version in (4, 6):
        merged += [str(n) for n in ipaddress.collapse_addresses([n for n in (*extra, *listed) if n.version == version])]
    if len(merged) > MAX_BLOCKED:
        raise AddressExcluded('probe', exclusions.Refusal(f'the do-not-scan list and the blocked ranges are {len(merged)} separate networks, more than the '
                                                          f'{MAX_BLOCKED} a probe task can carry to its scanner, so no probe runs for this project until the '
                                                          'list is shorter (merge neighboring networks)'))
    return merged


class _Gate:
    """The name-level gates of one project, each name asked once: exclusions, archived hosts and the bug bounty program's scope."""

    def __init__(self, project_id, unattended=True, allow_archived=False):
        from cveFeed.archive_rediscovery import archived_names
        from cveFeed.bounty_gate import Gate
        self.project, self.unattended = project_id, unattended
        self.archived = set() if allow_archived else set(archived_names(project_id))  # the archived-host review asks about archived names on purpose
        self.bounty = Gate()
        self.memo = {}
        self.banned = None  # the project's ExclusionSet, read on the first question (``excluded``)

    def excluded(self, name):
        """``exclusions.is_excluded(project, name)``, with the project's exclusion set read once per gate rather than once per name: an address-aware
        read loads every stored address of the project, so asking it per name made one policy cost one full read per candidate host."""
        from cveFeed.exclusions import excluded_names, normalize
        if self.banned is None:
            self.banned = excluded_names(self.project)
        name = normalize(name)
        return bool(name) and name in self.banned

    def refusal(self, name):
        name = (name or '').strip().lower().rstrip('.')
        if name not in self.memo:
            if not name:
                why = 'no host'
            elif self.excluded(name) or name in self.archived:
                why = 'excluded'
            else:
                why = self.bounty.refusal(self.project, name, unattended=self.unattended) or ''
            self.memo[name] = why
        return self.memo[name]


def _same_site_hosts(project_id, sub, gate, known=None):
    """The other hosts of ``sub``'s site that a page of ``sub`` may read scripts from (``js_libraries.vetter``'s same-site rule): none for a
    host-scoped, passive or manual only target; else this project's own hosts of that site held by a target that is none of those.

    The holder of each name (``manual_only.other_holder``) is looked up in batches (``manual_only.holders``), a batch being at most the names still
    needed to reach the cap, so the gate is asked about exactly the names it was asked about one by one. ``known`` is a ``{name: holder}`` dict
    the caller keeps for one policy build, so the hosts of one site are looked up once however many of its pages the task carries."""
    from cveFeed import js_libraries
    from startScan.models import Subdomain
    from targetApp.models import Domain
    target = getattr(sub, 'target_domain', None)
    if target is None or target.is_host_scoped() or js_libraries._held_back(target):
        return []
    site = js_libraries._site(sub.name)
    if not site:
        return []
    names = (Subdomain.objects.filter(target_domain__project_id=project_id, name__iendswith='.' + site)
             .exclude(target_domain__discovery_mode__in=(Domain.DISCOVERY_MANUAL, Domain.DISCOVERY_PASSIVE))
             .exclude(name__iexact=sub.name).values_list('name', flat=True).distinct()[:MAX_SAME_SITE * 2])
    from cveFeed.manual_only import holders
    known = {} if known is None else known
    out, pending = [], []

    def settle():
        """Look up the pending names' holders in one batch and keep the ones the vetter's own rule allows: held by a target that is neither
        manual only nor passive."""
        missing = [n for n in pending if n not in known]
        if missing:
            known.update(holders(project_id, missing))
        for name in pending:
            holder = known[name]
            if holder is not None and not js_libraries._held_back(holder):
                out.append(name)
        pending.clear()

    for name in dict.fromkeys(n.lower().rstrip('.') for n in names):
        if js_libraries._site(name) != site or gate.refusal(name):
            continue
        pending.append(name)
        if len(out) + len(pending) >= MAX_SAME_SITE:  # the cap can be reached only now: settle before asking the gate about another name
            settle()
            if len(out) >= MAX_SAME_SITE:
                break
    settle()
    return out[:MAX_SAME_SITE]


@_one_read
def for_probes(project_id, planned, unattended=True):
    """The policy of an http_probe task: ``planned`` is ``[(sub, entry)]`` (``probes.plan_for_host`` entries of the http family)."""
    from cveFeed import js_libraries, probes
    gate = _Gate(project_id, unattended=unattended)
    hosts, excluded = [], set()

    def add(name):
        name = (name or '').strip().lower().rstrip('.')
        if not name or name in hosts:
            return
        if gate.refusal(name):
            excluded.add(name)
        elif len(hosts) < MAX_HOSTS:
            hosts.append(name)

    seen_subs = set()
    libraries = False
    for sub, entry in planned:
        libraries = libraries or entry['probe'] == 'html-libraries'
        if sub.pk in seen_subs:
            continue
        seen_subs.add(sub.pk)
        for name in sorted(probes.allowed_names(sub)):
            add(name)
    if libraries:
        known = {}  # the holders of the names looked up for this task, so the pages of one site share one lookup
        for sub, entry in planned:
            if entry['probe'] == 'html-libraries':
                for name in _same_site_hosts(project_id, sub, gate, known):
                    add(name)
        for name in sorted(js_libraries.CDN_HOSTS):  # a public library CDN touches no target (the scanner asks nothing of one either)
            if name not in hosts and len(hosts) < MAX_HOSTS:
                hosts.append(name)
    return {'hosts': hosts, 'domains': [], 'excluded': sorted(excluded)[:5000], 'excluded_trees': [], **address_rules(project_id)}


@_one_read
def for_page_read(project_id, sub, unattended=True):
    """The policy of a page_read task about the host ``sub``: the host itself, then, unless its target is host scoped (which reads its own host only), the
    names a redirect or a script may lead to (``probes.allowed_names``: the apex and ``www``) and the other hosts of the same site this project holds
    (``_same_site_hosts``, the library reader's own rule), and the public library CDNs. A name that is excluded, archived, outside the bug bounty
    program's scope (``unattended``: a run the system started is also held to the project's confirmation) or held only under a target set to exactly
    one other host (``narrowed_names``) is never listed, and is named in ``excluded`` so the scanner says why a hop was refused. Sorted, so the same
    task is the same task on every pass."""
    from cveFeed import js_libraries, probes
    from targetApp.models import narrowed_names
    own = sub.name.lower().rstrip('.')
    target = getattr(sub, 'target_domain', None)
    scoped = target is not None and target.is_host_scoped()
    gate = _Gate(project_id, unattended=unattended)
    hosts, excluded = [], set()

    def add(name):
        name = (name or '').strip().lower().rstrip('.')
        if not name or name in hosts or name in excluded:
            return
        if gate.refusal(name) or (name != own and narrowed_names(project_id, [name])):
            excluded.add(name)
        elif len(hosts) < MAX_HOSTS:
            hosts.append(name)

    add(own)
    if not scoped:
        for name in sorted(probes.allowed_names(sub)):
            add(name)
        for name in sorted(_same_site_hosts(project_id, sub, gate)):
            add(name)
    for name in sorted(js_libraries.CDN_HOSTS):  # a public library CDN touches no target
        if name not in hosts and len(hosts) < MAX_HOSTS:
            hosts.append(name)
    return {'hosts': hosts, 'domains': [], 'excluded': sorted(excluded)[:5000], 'excluded_trees': [], **address_rules(project_id)}


@_one_read
def for_hosts(project_id, hosts, unattended=False):
    """The policy of a page_read task that reads the named hosts and nothing else (the result screen's control read of a finding's origin): each
    host as itself, unless a gate refuses it now (excluded, archived, outside the bug bounty program's scope), in which case it is named in ``excluded``
    and the scanner says why a read of it was not made. No redirect is followed to another name, so no apex, ``www`` twin or library CDN is listed.
    Sorted, so the same task is the same task on every pass of an asynchronous stage."""
    gate = _Gate(project_id, unattended=unattended)
    hosts_ok, excluded = [], []
    for name in sorted({(h or '').strip().lower().rstrip('.') for h in hosts} - {''}):
        if gate.refusal(name):
            excluded.append(name)
        elif len(hosts_ok) < MAX_HOSTS:
            hosts_ok.append(name)
    return {'hosts': hosts_ok, 'domains': [], 'excluded': excluded[:MAX_EXCLUDED], 'excluded_trees': [], **address_rules(project_id)}


@_one_read
def for_routes(project_id, scan, hosts, unattended=False):
    """The policy of a route_probe task: the hosts the route plan chose (``route_auth._plan`` already applied the exclusions and the bug bounty gate;
    an exclusion made since is applied again here), then, for the scripts of their front pages, the other hosts of the same site this project holds
    under a target that is neither manual only, passive nor host scoped (the library reader's own rule, ``_same_site_hosts``) and the public library
    CDNs. A same-site host that is excluded, archived or outside the bounty program's scope is never listed. Sorted, so the same task is the same
    task on every pass of an asynchronous stage."""
    from cveFeed import js_libraries
    from startScan.models import Subdomain
    names = sorted({(h or '').strip().lower().rstrip('.') for h in hosts} - {''})
    listed, excluded = [], set()
    gate = _Gate(project_id, unattended=unattended)
    for name in names:
        if gate.excluded(name):
            excluded.add(name)
        else:
            listed.append(name)
    subs = Subdomain.objects.filter(scan_history=scan, name__in=listed).select_related('target_domain').order_by('name')
    known = {}  # the holders of the names looked up for this task, so the hosts of one site share one lookup
    for sub in subs:
        for name in sorted(_same_site_hosts(project_id, sub, gate, known)):
            if name in listed or name in excluded:
                continue
            if gate.refusal(name):
                excluded.add(name)
            elif len(listed) < MAX_HOSTS:
                listed.append(name)
    for name in sorted(js_libraries.CDN_HOSTS):  # a public library CDN touches no target
        if name not in listed and len(listed) < MAX_HOSTS:
            listed.append(name)
    return {'hosts': listed, 'domains': [], 'excluded': sorted(excluded)[:5000], 'excluded_trees': [], **address_rules(project_id)}


@_one_read
def for_signed_routes(project_id, hosts):
    """The policy of a route_probe_signed task: exactly the hosts the signed-in route plan chose, and nothing else (no same-site host, no library CDN: no
    script is read signed in). A host that is excluded since the plan was made is dropped; the scanner holds every hop and address to the list, and the
    stored sign-in goes only where this list, the credential's own origins and its host agree. Sorted, so the same task is the same task on every pass."""
    from cveFeed.exclusions import excluded_names, normalize
    names = sorted({(h or '').strip().lower().rstrip('.') for h in hosts} - {''})
    banned = excluded_names(project_id)  # once per task, not once per host (``_Gate.excluded``)
    listed = [name for name in names if not (normalize(name) and normalize(name) in banned)][:MAX_HOSTS]
    excluded = sorted(set(names) - set(listed))
    return {'hosts': listed, 'domains': [], 'excluded': excluded[:5000], 'excluded_trees': [], **address_rules(project_id)}


@_one_read
def for_addresses(project_id, addresses):
    """The policy of an alive_check task: the last known addresses it asks, each as itself (``zombie.endpoints`` already kept only the ones a
    scanner may touch, by this server's address rules, which travel along for the scanner to apply again)."""
    hosts = list(dict.fromkeys(str(a).strip().lower() for a in addresses if str(a).strip()))[:MAX_HOSTS]
    return {'hosts': hosts, 'domains': [], 'excluded': [], 'excluded_trees': [], **address_rules(project_id)}


@_one_read
def for_ssh(project_id, addresses):
    """The policy of an ssh_probe task: the addresses it inspects, each asked as itself on the ports the task names (``ssh_scan.candidates`` already kept
    only the ones a scanner may touch, by this server's address rules, which travel along for the scanner to apply again). Nothing else is listed."""
    hosts = list(dict.fromkeys(str(a).strip().lower() for a in addresses if str(a).strip()))[:MAX_HOSTS]
    return {'hosts': hosts, 'domains': [], 'excluded': [], 'excluded_trees': [], **address_rules(project_id)}



@_one_read
def for_java(project_id, subs, addresses, unattended=True):
    """The policy of a java_runtime task: each web host's own name and its redirect group (``probes.allowed_names``), less what is excluded,
    archived or outside a bug bounty program's scope (listed in ``excluded`` so the Sentinel names the reason), and the JDWP endpoints' addresses,
    each asked as itself (``java_runtime.plan`` already kept only the ones a scanner may touch, by this server's address rules, which travel along for
    the scanner to apply again). Nothing else is listed: no script of another host is read."""
    from cveFeed import probes
    gate = _Gate(project_id, unattended=unattended)
    hosts, excluded = [], set()
    for sub in subs:
        for name in sorted(probes.allowed_names(sub)):
            name = (name or '').strip().lower().rstrip('.')
            if not name or name in hosts:
                continue
            if gate.refusal(name):
                excluded.add(name)
            elif len(hosts) < MAX_HOSTS:
                hosts.append(name)
    for address in addresses:
        address = str(address).strip().lower()
        if address and address not in hosts and len(hosts) < MAX_HOSTS:
            hosts.append(address)
    return {'hosts': hosts, 'domains': [], 'excluded': sorted(excluded)[:MAX_EXCLUDED], 'excluded_trees': [], **address_rules(project_id)}

@_one_read
def for_versions(project_id, subs, unattended=True):
    """The policy of a version_read task: each host's own name and its redirect group (``probes.allowed_names``), less what is excluded,
    archived or outside a bug bounty program's scope (listed in ``excluded`` so the Sentinel names the reason), and this server's address rules
    for the scanner to apply again. Nothing else is listed."""
    from cveFeed import probes
    gate = _Gate(project_id, unattended=unattended)
    hosts, excluded = [], set()
    for sub in subs:
        for name in sorted(probes.allowed_names(sub)):
            name = (name or '').strip().lower().rstrip('.')
            if not name or name in hosts:
                continue
            if gate.refusal(name):
                excluded.add(name)
            elif len(hosts) < MAX_HOSTS:
                hosts.append(name)
    return {'hosts': hosts, 'domains': [], 'excluded': sorted(excluded)[:MAX_EXCLUDED], 'excluded_trees': [], **address_rules(project_id)}


@_one_read
def for_buckets(project_id, candidates):
    """The policy of a bucket_check task: the storage platforms' own endpoints, never a project host. An S3 bucket's regional host is learnt
    from the platform's answer, so S3 and GCS are named by their endpoint domain (the scanner also holds every request to the documented
    endpoint patterns); an Azure account by its own host. The candidates were already filtered by the project's exclusions."""
    from cveFeed import bucket_probe
    providers = {c.provider for c in candidates}
    domains = (['amazonaws.com'] if bucket_probe.S3 in providers else []) + (['storage.googleapis.com'] if bucket_probe.GCS in providers else [])
    hosts = sorted({bucket_probe.azure_host(c.name) for c in candidates if c.provider == bucket_probe.AZURE})[:MAX_HOSTS]
    return {'hosts': hosts, 'domains': domains, 'excluded': [], 'excluded_trees': [], **address_rules(project_id)}


@_one_read
def for_hygiene(project_id, tls, mail_names, unattended=True):
    """The policy of a hygiene_check task: the TLS endpoints' hosts (``tls`` is ``[(host, port)]``, already the names a scanner may touch now) and, for
    each mail name, its ``mta-sts.<name>`` host (the one HTTPS request the mail review makes of a target's own). A name that is excluded, archived or
    outside the bug bounty program's scope is never listed and goes in ``excluded``, so the Sentinel names the reason. DNS lookups (the mail
    records) ask the Sentinel's resolver, never a host, so they are not what this lists; the registries the mail review asks (RDAP) are public
    services the Sentinel reaches only through its floor."""
    gate = _Gate(project_id, unattended=unattended)
    hosts, excluded = [], set()
    wanted = [h for h, _port in tls] + [f'mta-sts.{n}' for n in mail_names]
    for name in wanted:
        name = (name or '').strip().lower().rstrip('.')
        if not name or name in hosts:
            continue
        if gate.refusal(name):
            excluded.add(name)
        elif len(hosts) < MAX_HOSTS:
            hosts.append(name)
    return {'hosts': hosts, 'domains': [], 'excluded': sorted(excluded)[:5000], 'excluded_trees': [], **address_rules(project_id)}


@_one_read
def for_dangling(project_id, hosts, unattended=True):
    """The policy of a dangling_dns_check task: the hosts of the findings it rates (the HTTP control request goes to a host's own addresses). The
    name servers it asks are learnt from the delegation chain, so they are public addresses the Sentinel judges itself (its floor and these address
    rules); a host that is excluded, archived or outside the bug bounty program's scope is never listed."""
    gate = _Gate(project_id, unattended=unattended)
    listed, excluded = [], set()
    for name in hosts:
        name = (name or '').strip().lower().rstrip('.')
        if not name or name in listed:
            continue
        if gate.refusal(name):
            excluded.add(name)
        elif len(listed) < MAX_HOSTS:
            listed.append(name)
    return {'hosts': listed, 'domains': [], 'excluded': sorted(excluded)[:5000], 'excluded_trees': [], **address_rules(project_id)}


@_one_read
def for_suppliers(project_id, domains):
    """The policy of a supplier_check task: the exact names of one supplier (``supplier_scan.clean_domain`` already refused anything but a bare
    DNS name) and each one's ``mta-sts.`` host, which the policy file is fetched from. Never a wildcard, never a tree. A supplier is not an owned
    host, so the policy refuses every private address whatever ``CVENGINE_ALLOW_PRIVATE_TARGETS`` says and authorises no tailnet device; the
    server's blocked ranges still travel along. The names were already filtered by the project's exclusions and own targets."""
    hosts = []
    for name in dict.fromkeys(str(d).strip().lower().rstrip('.') for d in domains if str(d).strip()):
        hosts += [name, f'mta-sts.{name}']
    return {'hosts': hosts[:MAX_HOSTS], 'domains': [], 'excluded': [], 'excluded_trees': [], **{**address_rules(project_id), 'private': False, 'addresses': []}}


@_one_read
def for_vhosts(project_id, addresses, names):
    """The policy of a vhost_probe task: the addresses it asks (each as itself, for its default request) and the names it sends as the Host
    header. The names were already filtered by the project's exclusions and archived hosts; a name's own front page is asked at the address the
    scanner resolves it to, judged by the scanner's floor and the address rules that travel along."""
    hosts = list(dict.fromkeys(str(h).strip().lower().rstrip('.') for h in [*addresses, *names] if str(h).strip()))[:MAX_HOSTS]
    return {'hosts': hosts, 'domains': [], 'excluded': [], 'excluded_trees': [], **address_rules(project_id)}


@_one_read
def for_subdirs(project_id, names):
    """The policy of a subdir_probe task: the host names it asks (a virtual host is asked at its address with its name; the address is pinned
    by the task, never resolved)."""
    hosts = list(dict.fromkeys(str(h).strip().lower().rstrip('.') for h in names if str(h).strip()))[:MAX_HOSTS]
    return {'hosts': hosts, 'domains': [], 'excluded': [], 'excluded_trees': [], **address_rules(project_id)}


@_one_read
def for_names(project_id, domain, names, unattended=False):
    """The policy of a dns_resolve task for ``names`` of target ``domain``: each name the target holds that no gate refuses. A lookup asks the
    Sentinel's resolver, never the host, so this is about which names the scanner is told of at all."""
    gate = _Gate(project_id, unattended=unattended)
    hosts, excluded = [], []
    for name in names:
        name = (name or '').strip().lower().rstrip('.')
        if not name:
            continue
        if not domain.includes_host(name) or gate.refusal(name):
            excluded.append(name)
        elif name not in hosts and len(hosts) < MAX_HOSTS:
            hosts.append(name)
    return {'hosts': hosts, 'domains': [], 'excluded': excluded[:5000], 'excluded_trees': [], **address_rules(project_id)}



@_one_read
def for_screenshots(project_id, hosts):
    """``(policy, open_web)`` of a web_screenshot task: ``hosts`` are the names of its pages (``web_shot`` already judged each: still in the inventory, not
    excluded or archived, inside the bug bounty program's scope; an exclusion made since is applied again here). The policy lists those names and
    this server's address rules. ``open_web`` tells the scanner what a page may load besides its own host: for a project that works no bug bounty
    program, anything on the public web the organization has not excluded (a page's fonts, scripts and redirects, as the browser would load them for a
    person), with the exclusions and archived names carried in the policy so the scanner refuses them at every hop; for a bounty project, nothing but
    the listed hosts (a program refuses a report, and may ban a researcher, for traffic to what its scope does not name). A project whose exclusions
    do not fit the policy's bounds is held to the listed hosts too: never an open web with a list cut short."""
    from cveFeed.archive_rediscovery import archived_names
    from cveFeed.exclusions import excluded_names
    from cveFeed.models import BountyEngagement
    names = sorted({(h or '').strip().lower().rstrip('.') for h in hosts} - {''})
    excluded = excluded_names(project_id, strict=True)
    listed = [n for n in names if n not in excluded][:MAX_HOSTS]
    exact = sorted(set(excluded) | set(archived_names(project_id)))
    trees = sorted(excluded.subtrees)
    open_web = (not BountyEngagement._base_manager.filter(project_id=project_id).exists()) and len(exact) <= MAX_EXCLUDED and len(trees) <= MAX_EXCLUDED_TREES
    policy = {'hosts': listed, 'domains': [], 'excluded': exact[:MAX_EXCLUDED], 'excluded_trees': trees[:MAX_EXCLUDED_TREES], **address_rules(project_id)}
    return policy, open_web


@_one_read
def for_identity(project_id, names, unattended=True, allow_archived=False, ungated=()):
    """The policy of an identity_check task: the exact names and addresses it asks about (a DNS question about a name, a reverse question about an
    address, a certificate read at an endpoint), each once. A name that is excluded, archived or outside the bug bounty program's scope is never
    listed (and so never asked: ``probe_dispatch.try_identity`` leaves its question out, which reads as no answer). Sorted-stable, so the same task
    is the same task on every pass of an asynchronous stage. ``allow_archived`` is for the review of archived hosts, which asks about them on purpose."""
    gate = _Gate(project_id, unattended=unattended, allow_archived=allow_archived)
    hosts, excluded = [], set()
    free = {str(n).strip().lower().rstrip('.') for n in ungated}  # names the server made up (a wildcard probe label), not a project's hosts: no gate applies
    for name in dict.fromkeys(str(n).strip().lower().rstrip('.') for n in names if str(n).strip()):
        if name in free:
            hosts.append(name)
        elif gate.refusal(name):
            excluded.add(name)
        elif len(hosts) < MAX_HOSTS:
            hosts.append(name)
    return {'hosts': hosts, 'domains': [], 'excluded': sorted(excluded)[:5000], 'excluded_trees': [], **address_rules(project_id)}
