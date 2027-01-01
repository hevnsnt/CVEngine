"""Detection for CVE-2026-111497 ("node2shell", also "HTTP2Shell"), a flaw in the Brotli decoder that Node.js, Bun and Envoy compile into
their runtimes. Assetnote's detector (MIT licensed, https://github.com/assetnote/node2shell-scanner) runs on a Sentinel,
vendored there with its own provenance header (``client/vendor``): this server carries no copy of it and sends nothing to the host.

**Off as shipped** (``CVENGINE_NODE2SHELL=1`` switches it on, ``cveFeed.safe_tools``), because it is not a read: the large request it sends is the input that
triggers the flaw. A decoder without the fix writes outside its memory or loops without end, so a host that has the flaw can crash or hang while it is
tested, and the verdict "vulnerable" means that the faulty code ran there. While it is off nothing is ruled out: a CVE match stays open on what the version
says, the finding and the check coverage of the host say that the active check is off and why, and a finding it proved before stays open and proven.

Switched on, it runs against hosts a technology row or a route fingerprint already names as one of
those runtimes (Node.js and its frameworks, Bun, Envoy); ``CVENGINE_NODE2SHELL_SCOPE=all`` runs it against every web host, for the cases a name
cannot show (a Python service using Brotli, a container base image, a sidecar that hides what it is).

Alongside a few small requests it uploads one Brotli-encoded body, about 23 MB on the wire, to see whether the target's HTTP handling
reaches the same response class for it as for an ordinary small one. It asks for no command to be run and sends
no credential; a target is reported vulnerable only when two earlier control requests first establish distinct,
stable response classes and the large body still lands in the valid one. It is bounded per scan (``CVENGINE_NODE2SHELL_MAX_HOSTS``), and runs at most once per
host per window (``CVENGINE_TTL_NODE2SHELL``, the service ledger), the same shape as ``cveFeed.wpscan_scan``.
"""
import logging
import os
import re

from cveFeed import ledger, safe_tools

logger = logging.getLogger(__name__)

SERVICE = 'node2shell'
CVE_ID = 'CVE-2026-111497'
DEFAULT_TIMEOUT = 90
DEFAULT_MAX_HOSTS = 5
# The decoder is compiled into the runtime, so the host is a candidate when anything names a runtime that carries it: Node.js and what runs on it,
# Bun, and Envoy (which also fronts Istio and other service-mesh sidecars). Node almost never discloses its version, so the name is all there is.
NODE_NAME_RE = re.compile(r'^(express|node\.?js|bun|envoy|istio|next\.?js|nuxt|nest\.?js|fastify|koa|hapi|sails|meteor|remix|svelte-?kit|strapi)\b', re.I)


def enabled():
    """Off unless the owner of the server set ``CVENGINE_NODE2SHELL`` to ``1``, ``true``, ``yes`` or ``on``."""
    from cveFeed import safe_tools
    return safe_tools.allowed(safe_tools.NODE2SHELL)


def scope():
    """``runtimes`` (the default): only hosts a technology or route fingerprint names as a runtime that carries the decoder. ``all``: every web host
    this scan found, for the cases a fingerprint cannot see (a Python service using Brotli, a container base image, a sidecar that hides its name).
    Bounded by ``CVENGINE_NODE2SHELL_MAX_HOSTS`` either way."""
    return 'all' if os.environ.get('CVENGINE_NODE2SHELL_SCOPE', 'runtimes').strip().lower() == 'all' else 'runtimes'


def max_hosts():
    try:
        return max(1, int(os.environ.get('CVENGINE_NODE2SHELL_MAX_HOSTS', DEFAULT_MAX_HOSTS)))
    except ValueError:
        return DEFAULT_MAX_HOSTS


def node_sites(scan):
    """``[(Subdomain, base URL)]`` for this scan's hosts a technology row or a route fingerprint already names as a runtime that carries
    the Brotli decoder (or every web host, in the ``all`` scope), excluded and blocked names already removed (the same target list every stage uses)."""
    from cveFeed.models import RouteAuth
    from cveFeed.nuclei_scan import scan_targets
    from startScan.models import Subdomain
    allowed, _ips, _ports = scan_targets(scan)
    subs = {s.name: s for s in Subdomain.objects.filter(scan_history=scan, name__in=allowed)}
    if not subs:
        return []
    if scope() == 'all':
        names = {n for n, s in subs.items() if s.http_status}
    else:
        from django.db.models import prefetch_related_objects
        prefetch_related_objects(list(subs.values()), 'technologies')  # one read of the technologies, not one per host
        names = {n for n, s in subs.items() if any(NODE_NAME_RE.match(t.name or '') for t in s.technologies.all())}
    routes = RouteAuth.objects.filter(project_id=scan.domain.project_id, host__in=list(subs), retired_at__isnull=True)
    for host, evidence in routes.values_list('host', 'evidence') if scope() == 'runtimes' else ():
        found = [str(n) for n in (evidence or {}).get('fingerprint_names') or []]
        if any(NODE_NAME_RE.match(n) for n in found):
            names.add(host)
    sites = []
    for name in sorted(names):
        sub = subs[name]
        base = (sub.http_url or f'https://{name}').split('?')[0]
        base = base if base.startswith(('http://', 'https://')) else f'https://{name}'
        if not safe_tools.left_alone(base):
            sites.append((sub, base))
    return sites


@ledger.reads
def run_for_scan(scan_id, force=False):
    """Run the node2shell check against every Node.js or Express host this scan found, bounded per scan and
    TTL-gated. A critical finding is raised only when the detector's own verdict is VULNERABLE. Returns a summary
    dict; never raises."""
    from cveFeed import activity, ledger
    from cvengine import resources
    from startScan.models import ScanHistory
    if not enabled():
        from cveFeed import kept_findings
        scan = ScanHistory.objects.select_related('domain').filter(pk=scan_id).first()
        if scan is not None:  # what it proved before is still the last thing anyone knows of those hosts
            kept_findings.carry(scan, sources=(kept_findings.NODE2SHELL,), here=True)
        return {'checked': 0, 'skipped': 'disabled'}
    scan = ScanHistory.objects.select_related('domain').get(pk=scan_id)
    project, domain = scan.domain.project, scan.domain
    sites = node_sites(scan)
    if not sites:
        return {'checked': 0}
    covered = set() if force else ledger.fresh(SERVICE, [s.name for s, _ in sites], project.id)
    todo = [(s, u) for s, u in sites if s.name not in covered][:max_hosts()]
    if not todo:
        return {'checked': len(sites), 'tested': 0, 'reused': len(covered)}
    from agentapi import sentinel_dispatch
    try:
        sentinel_dispatch.scanner_or_local(project, 'node2shell')
    except resources.ScannerUnavailable as exc:  # no scanner can take it (the kind has no local path): the hosts stay due
        return {'checked': len(sites), 'tested': 0, 'reused': len(covered), 'skipped': f'no scanner could take this work ({exc.kind})'}
    running = activity.log('run_check', f'Checking {len(todo)} host(s) of {domain.name} for {CVE_ID} '
                           '(about 23 MB uploaded per host; it triggers the flaw, so a host that has it can crash or hang)',
                           project=project, status='running', scan_id=scan.id)
    vulnerable = errors = 0

    def note(sub, url, result):
        nonlocal vulnerable, errors
        ledger.record(SERVICE, [sub.name], project.id, scan)
        if result.get('vulnerable') is True:
            vulnerable += 1
            _record_finding(scan, sub, url, result)
        elif result.get('vulnerable') is None:
            errors += 1
        elif result.get('vulnerable') is False:
            _close_finding(scan, sub)
    try:
        # the detector runs on a scanner; a host no Sentinel finished is not recorded (dispatch_each raises ScannerUnavailable once the others are in)
        for index, result in sentinel_dispatch.dispatch_each(project, 'node2shell', todo, lambda site: {'url': site[1]}, scan=scan,
                                                             label_of=lambda site: site[0].name):
            if result is not None:
                note(*todo[index], sentinel_dispatch.node2shell_outcome(result))
    except (resources.ScanAborted, resources.MemoryBusy) as exc:  # the hosts not reached are asked again next scan
        if isinstance(exc, resources.ScannerUnavailable):  # a scanner that is offline is not memory pressure
            activity.settle(running, 'done', message=f'node2shell check for {domain.name} is waiting: no scanner could take this work ({exc.kind}); '
                            'the remaining hosts are asked again next scan')
            return {'checked': len(sites), 'tested': vulnerable + errors, 'skipped': f'no scanner could take this work ({exc.kind})'}
        activity.settle(running, 'done', message=f'node2shell check for {domain.name} stopped early ({type(exc).__name__}); the remaining hosts are asked again next scan')
        return {'checked': len(sites), 'tested': vulnerable + errors, 'skipped': 'scanning was stopped or memory was short'}
    activity.settle(running, 'done', message=(
        f'node2shell check for {domain.name}: {vulnerable} of {len(todo)} host(s) vulnerable to {CVE_ID}'
        + (f', {errors} inconclusive' if errors else '')))
    return {'checked': len(sites), 'tested': len(todo), 'vulnerable': vulnerable, 'errors': errors, 'reused': len(covered)}


def _close_finding(scan, sub):
    """The detector tested this host again and says it is not vulnerable: the earlier finding is gone. Only the liveness field changes, as in the SSH inspection;
    the status a person set is kept."""
    from startScan.models import Vulnerability
    Vulnerability.objects.filter(target_domain__project_id=scan.domain.project_id, subdomain__name=sub.name, source='node2shell', open_status=True).update(open_status=False)


def _record_finding(scan, sub, url, result):
    from cveFeed.models import sole_address
    from cvengine.tasks import save_vulnerability
    evidence = (result.get('response') or '')[:2048]
    save_vulnerability(
        target_domain=scan.domain, scan_history=scan, subdomain=sub, http_url=url, name=f'{CVE_ID} (node2shell)',
        severity=4, source='node2shell', template_id='node2shell-cve-2026-111497', type='rce', cve_ids=[CVE_ID],
        ip_address=sole_address(sub) or None,  # the server that answered: the proof does not follow the name to another one (``proof.finding_shown_q``)
        description=(f"Assetnote's node2shell detector sent the input that triggers {CVE_ID}, and this host did not refuse it: "
                     f'{result.get("reason", "")}. The faulty code ran on the host during the test; no command was run.'),
        remediation='Update Node.js to a version that fixes this issue, and restart the affected service.',
        extracted_results=[evidence] if evidence else [], tags=['node2shell', CVE_ID.lower()],
        request=f'GET {url} with two small control bodies, then one Brotli-encoded body (about 23 MB) (Assetnote node2shell detector)',
        response='\n'.join(part for part in (f'HTTP {result["status_code"]}' if result.get('status_code') else '', f'Verdict: {result.get("verdict")}' if result.get('verdict') else '',
                                              evidence) if part) or None)
