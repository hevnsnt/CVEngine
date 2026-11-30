"""Org- and project-level API keys for external OSINT services (Shodan, Censys, ...), and turning them
into the discovery module config that actually uses them. A project's own key for a service overrides its
organization's; with neither set, the scanner just runs that module unauthenticated (most soft-fail cleanly,
per the "Setup soft-failed: No API key set" lines the scanner already logs).
"""

# service slug -> (label, [(field, description, is_secret)], [(module config path, field)])
# The module config paths are what bbot_config_args turns into `-c path=value` flags. They must name real discovery modules and
# options (an unknown module or option makes the scanner print a preset error). A field given as a
# tuple is joined with ':' into one value, which is how the Censys modules take "id:secret".
SERVICES = {
    'shodan': ('Shodan', [('api_key', 'API key', True)],
               [('modules.shodan_dns.api_key', 'api_key')]),  # shodan_idb is the free InternetDB: it has no key option
    # the Censys module talks to the legacy Search API (search.censys.io) with the API ID and secret. censys_ip (a lookup of every address) has
    # its own entry, censys_hosts, because it spends credits per address.
    'censys': ('Censys (legacy Search API: API ID and secret; Censys is retiring that API)', [('api_id', 'API ID', False), ('api_secret', 'API secret', True)],
               [('modules.censys_dns.api_key', ('api_id', 'api_secret'))]),
    'virustotal': ('VirusTotal', [('api_key', 'API key', True)], [('modules.virustotal.api_key', 'api_key')]),
    'securitytrails': ('SecurityTrails', [('api_key', 'API key', True)], [('modules.securitytrails.api_key', 'api_key')]),
    'fullhunt': ('FullHunt', [('api_key', 'API key', True)], [('modules.fullhunt.api_key', 'api_key')]),
    'leakix': ('LeakIX', [('api_key', 'API key', True)], [('modules.leakix.api_key', 'api_key')]),
    'hunterio': ('Hunter.io', [('api_key', 'API key', True)], [('modules.hunterio.api_key', 'api_key')]),
    'chaos': ('Chaos (ProjectDiscovery)', [('api_key', 'API key', True)], [('modules.chaos.api_key', 'api_key')]),
    'github': ('GitHub (code search, organization repositories, members and workflows)', [('api_key', 'Personal access token', True)],
               [('modules.github_codesearch.api_key', 'api_key'), ('modules.github_org.api_key', 'api_key'),
                ('modules.github_usersearch.api_key', 'api_key'), ('modules.github_workflows.api_key', 'api_key')]),
    'otx': ('AlienVault OTX', [('api_key', 'API key', True)], [('modules.otx.api_key', 'api_key')]),
    'c99': ('C99', [('api_key', 'API key', True)], [('modules.c99.api_key', 'api_key')]),
    'bevigil': ('BeVigil', [('api_key', 'API key', True)], [('modules.bevigil.api_key', 'api_key')]),
    'builtwith': ('BuiltWith', [('api_key', 'API key', True)], [('modules.builtwith.api_key', 'api_key')]),
    'bufferoverrun': ('BufferOver.run', [('api_key', 'API key', True)], [('modules.bufferoverrun.api_key', 'api_key')]),
    # Keyed modules no default preset runs: a stored key turns the module on in every mode (the Sentinel adds it by name, agentapi.sentinel_stream
    # KEY_ADDS_MODULE), so a customer who adds the key gets the module.
    'dehashed': ('DeHashed (breached credentials of the organization\'s staff)', [('api_key', 'API key', True)], [('modules.dehashed.api_key', 'api_key')]),
    'credshed': ('Credshed (breached credentials, your own Credshed server)', [('credshed_url', 'Server URL', False), ('username', 'Username', False),
                                                                                ('password', 'Password', True)],
                 [('modules.credshed.credshed_url', 'credshed_url'), ('modules.credshed.username', 'username'), ('modules.credshed.password', 'password')]),
    'postman': ('Postman (public API collections and the secrets in them)', [('api_key', 'API key', True)],
                [('modules.postman.api_key', 'api_key'), ('modules.postman_download.api_key', 'api_key')]),
    'trickest': ('Trickest', [('api_key', 'API key', True)], [('modules.trickest.api_key', 'api_key')]),
    'subdomainradar': ('SubDomainRadar', [('api_key', 'API key', True)], [('modules.subdomainradar.api_key', 'api_key')]),
    'dnsdumpster': ('DNSDumpster', [('api_key', 'API key', True)], [('modules.dnsdumpster.api_key', 'api_key')]),
    'otilabs': ('OTI Labs Domain Intelligence (a RapidAPI key)', [('api_key', 'RapidAPI key', True)], [('modules.otilabs.api_key', 'api_key')]),
    'censys_hosts': ('Censys host lookup (API ID and secret; every in-scope address is looked up)', [('api_id', 'API ID', False), ('api_secret', 'API secret', True)],
                     [('modules.censys_ip.api_key', ('api_id', 'api_secret'))]),
    'shodan_enterprise': ('Shodan Enterprise (bulk host data; an enterprise plan key)', [('api_key', 'API key', True)],
                          [('modules.shodan_enterprise.api_key', 'api_key')]),
    'ip2location': ('IP2Location.io (where each address is)', [('api_key', 'API key', True)], [('modules.ip2location.api_key', 'api_key')]),
    'ipstack': ('ipstack (where each address is)', [('api_key', 'API key', True)], [('modules.ipstack.api_key', 'api_key')]),
    # Used by the WordPress scan a Sentinel runs on sites this server found (see cveFeed.wpscan_scan), not through the discovery.
    'wpscan': ('WordPress vulnerability data', [('api_key', 'API token for the WordPress vulnerability data service', True)], []),
    # Retired, see RETIRED: kept only so a key someone already saved stays visible and removable.
    'binaryedge': ('BinaryEdge', [('api_key', 'API key', True)], []),
    # runZero is an asset-inventory platform, not a discovery module: its key is used by cveFeed.runzero_sync, which reads the
    # inventory on a schedule (see SYNC_SERVICES), so it has no module mapping.
    'runzero': ('runZero', [('api_key', 'Export API token', True)], []),
}

# Services that no longer exist. Their rows are kept (a stored key is user data and removing it is the user's call) but no new key is
# accepted, nothing reads them, and the pages say why.
RETIRED = {
    'binaryedge': 'BinaryEdge was shut down as a standalone service on 31 March 2025 (Coalition retired the platform, its accounts and '
                  'its API), so there is nothing to connect to. Remove the key; it is not used.',
}


def credential_summary(cred):
    """Which fields are set, without ever returning the secret values themselves."""
    _, fields, _ = SERVICES[cred.service]
    return {name: bool(cred.value.get(name)) for name, _, _ in fields}


# Where a key is stored: the project's own, its organization's, or the install's (the one Chaos key of Settings > API vault). Who may be sent a key
# depends on the level (agentapi.sentinel_stream.key_levels): a Sentinel gets only the levels its enrolling user administers.
PROJECT, ORG, INSTANCE = 'project', 'org', 'instance'
LEVELS = (PROJECT, ORG, INSTANCE)


def resolve_for_project(project, levels=LEVELS):
    """{service: {field: value}} for one project: its own keys, falling back to its organization's. ``levels`` leaves out the keys stored at any other
    level (a project row holding half of a pair then stays half: it is not usable without the organization's other half)."""
    from dashboard.models import ApiCredential
    merged = {}
    if project.org_id and ORG in levels:
        for cred in ApiCredential.objects.filter(org_id=project.org_id):
            merged[cred.service] = dict(cred.value)
    for cred in ApiCredential.objects.filter(project=project) if PROJECT in levels else ():
        # the project's own key wins over its org's, field by field: a project row holding only part of a pair (Censys's ID without
        # its secret) must not blank what the organization set
        merged[cred.service] = {**merged.get(cred.service, {}), **{k: v for k, v in cred.value.items() if v}}
    return merged


def _global_chaos_key():
    """The Chaos key saved once for the whole install (Settings > API vault), used where no organization or project has its own."""
    from dashboard.models import ChaosAPIKey
    row = ChaosAPIKey.objects.exclude(key='').first()
    return (row.key or '').strip() if row else ''


def service_for_module(module):
    """The service whose key feeds a discovery module, for naming a rejected key: ``('virustotal', 'VirusTotal')`` or ``None``."""
    for service, (label, _fields, mapping) in SERVICES.items():
        if any(path.split('.')[1] == module for path, _ in mapping):
            return service, label
    return None


def _pairs(mapping, fields):
    """``[(path, value)]`` of a service's usable settings (a pair like Censys's id and secret is only usable whole)."""
    out = []
    for path, field in mapping:
        names = field if isinstance(field, tuple) else (field,)
        parts = [fields.get(n) for n in names]
        if all(parts):
            out.append((path, ':'.join(parts)))
    return out


def key_fingerprint_from_args(service, args):
    """The fingerprint (``key_limits.fingerprint``) of the key a scanner's ``-c`` arguments carry for ``service``, so a pause of that key ends when the key changes."""
    from cveFeed import key_limits
    paths = {path for path, _ in SERVICES.get(service, (None, None, []))[2]}
    return key_limits.fingerprint([a.split('=', 1)[1] for prev, a in zip(args, args[1:]) if prev == '-c' and '=' in a and a.split('=', 1)[0] in paths])


def bbot_config_args(project, levels=LEVELS):
    """``-c path=value`` flags for every configured service, ready to hand to the scanner. ``levels`` (``LEVELS`` by default: the built-in scanner and a
    local run) limits them to keys stored at those levels."""
    args = []
    resolved = resolve_for_project(project, levels)
    if INSTANCE in levels and not any(resolved.get('chaos', {}).values()) and _global_chaos_key():
        resolved['chaos'] = {'api_key': _global_chaos_key()}
    from cveFeed import key_limits
    for service, fields in resolved.items():
        _, _, mapping = SERVICES.get(service, (None, None, []))
        pairs = _pairs(mapping, fields)
        if pairs and project is not None and key_limits.paused(project.pk, service, key_limits.fingerprint([v for _, v in pairs])):
            continue  # the provider said this key is over its limit a short while ago: the module runs without it until the pause ends (or the key is replaced)
        for path, value in pairs:
            args += ['-c', f'{path}={value}']
    return args


SCAN_STAGES = frozenset({'wpscan'})  # keys a pipeline stage uses directly rather than through a discovery module
SYNC_SERVICES = frozenset({'runzero'})  # keys a scheduled job uses to read the service (not during a scan)


def used_in_scans(service):
    """Whether a scan can actually use this service's key (it maps to a discovery module or a pipeline stage)."""
    return service not in RETIRED and (bool(SERVICES[service][2]) or service in SCAN_STAGES)


def service_entry(service, label, fields, cred=None):
    """The part of a service's API payload that is the same for a project and an organization listing."""
    return {'service': service, 'label': label, 'fields': [{'name': n, 'label': d, 'secret': s} for n, d, s in fields],
            'configured': bool(cred), 'used_in_scans': used_in_scans(service), 'used_by_sync': service in SYNC_SERVICES,
            'retired': RETIRED.get(service), 'set': credential_summary(cred) if cred else {}}
