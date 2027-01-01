"""REST API /api/v1/: JSON over the shared service layer, tenancy-scoped, token or session auth."""
import json
import logging
import re
import time

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import transaction
from django.http import JsonResponse
from cvengine.usage_stamps import durable_commit
from django.http.response import HttpResponseBase

from agentapi import agent_broker as broker
from agentapi import api_log, db_timeout, storage_safe
from agentapi import host_manage as hosts
from agentapi import host_export
from agentapi import host_export_one
from agentapi import host_review_api as hostreview
from agentapi import host_notes
from agentapi import report_subscriptions as subscriptions
from agentapi import saved_search as saved
from agentapi import inventory
from agentapi import sentinel_broker as sentinels
from agentapi import sentinel_dispatch
from agentapi import sentinel_stream
from agentapi import ai_effectiveness
from agentapi import service_inventory
from agentapi import services as svc
from agentapi import suppliers
from agentapi import system_status
from agentapi import generated_templates as gentpl
from agentapi import tuning
from agentapi import tech_coverage_api
from agentapi import authcheck
from agentapi import reports
from agentapi import reviewer_api
from agentapi import crypto_api
from agentapi import secret_export
from agentapi import secrets_api
from agentapi import sources_api
from agentapi import internal_ranges, sentinel_settings, tailscale
from agentapi import auth
from tenancy import roles
from cvengine import schema_guard
from agentapi.auth import create_token
from tenancy import audit
from agentapi.services import ApiError, Ctx

logger = logging.getLogger(__name__)


def _source(ctx):
    """Where a note written through this API came from: 'rest' with an API token, 'ui' for the signed-in web interface (cveFeed.notes)."""
    return 'rest' if ctx.token is not None else 'ui'


def _body(request):
    try:
        data = json.loads(request.body or b'{}')
    except (json.JSONDecodeError, RecursionError):  # a body of nested arrays raises RecursionError on some Pythons and parses on others
        raise ApiError(400, 'body must be valid JSON')
    from agentapi.mcp import MAX_JSON_DEPTH, _nesting_exceeds  # the depth the MCP path allows, so no body is left to recurse in storage_safe.clean below
    if _nesting_exceeds(data, MAX_JSON_DEPTH):
        raise ApiError(400, f'body must be valid JSON nested at most {MAX_JSON_DEPTH} levels deep')
    if not isinstance(data, dict):
        raise ApiError(400, 'body must be a JSON object')
    return storage_safe.clean(data)  # a NUL byte or a lone surrogate in any string is refused by Postgres or the encoder: cleaned once, here (review 2 F3)


def _need(data, *keys):
    missing = [k for k in keys if data.get(k) in (None, '')]
    if missing:
        raise ApiError(400, f'missing field(s): {", ".join(missing)}')
    return [data[k] for k in keys]


def _assignee_kw(body):
    """{'assignee': ...} when the body named the key at all (a user id, or null to unassign), else {} so the service's
    own UNSET default applies and an omitted assignee is never confused with an explicit null one."""
    return {'assignee': body['assignee']} if 'assignee' in body else {}


# --- token management: session users only, so a token can never mint another token ---

def _session_only(request):
    if getattr(request, 'api_token', None):
        raise ApiError(403, 'tokens are managed from a signed-in session, not with a token')


def tokens_list(request, ctx, **_):
    """The caller's tokens, newest first. Only the first 4 and last 2 characters of a token are ever sent (``hint``); ``prefix`` stays for older clients and is cut to 4."""
    _session_only(request)
    return {'results': [{'id': t.id, 'name': t.name, 'prefix': t.prefix[:4], 'suffix': t.suffix[-2:], 'hint': t.hint, 'read_only': t.read_only,
                         'scope': t.scope, 'project': t.project.slug if t.project_id else None,
                         'expires': t.expires_at.isoformat() if t.expires_at else None,
                         'created': t.created_at.isoformat(), 'last_used': t.last_used_at.isoformat() if t.last_used_at else None,
                         'revoked': t.revoked} for t in ctx.user.api_tokens.select_related('project').order_by('-created_at', '-id')]}


def _name_taken(user, name):
    """Whether this user already has a live token with this name (case and surrounding spaces ignored). Revoked tokens free their name; older duplicates are left alone."""
    return user.api_tokens.filter(revoked=False, name__iexact=name).exists()


def tokens_create(request, ctx, **_):
    _session_only(request)
    data = _body(request)
    (name,) = _need(data, 'name')
    name = str(name).strip()[:100]
    if not name:
        raise ApiError(400, 'missing field(s): name')
    with transaction.atomic():
        # the user's row is the lock, so two requests with one name at once cannot both pass the check
        get_user_model().objects.select_for_update().filter(pk=ctx.user.pk).first()
        scope = data.get('scope', auth.SCOPE_FULL)
        if scope not in auth.USER_TOKEN_SCOPES:  # a misspelt scope must never quietly become a full token; a sentinel token only comes from an enrollment
            raise ApiError(400, f'scope must be one of {", ".join(auth.USER_TOKEN_SCOPES)}')
        # a host reporter's token is renewed by making a new one under the same default name, so the rule is for the keys made on the API keys page
        if scope != auth.SCOPE_INVENTORY and _name_taken(ctx.user, name):  # two keys with one name cannot be told apart in the list, and the one to revoke is then a guess
            raise ApiError(409, f'You already have an API key named "{name}". Pick another name, or revoke the old one first.')
        if scope == auth.SCOPE_INVENTORY:  # a host reporter's token: one project, inventory reports only
            return inventory.create_token(ctx, str(data.get('project') or ''), name), 201
        token, raw = create_token(ctx.user, name, read_only=bool(data.get('read_only')), scope=scope)
        audit.record_for_user(ctx.user, 'token.create', ctx.user, token=token.prefix, read_only=token.read_only, scope=token.scope)
        return {'id': token.id, 'name': token.name, 'read_only': token.read_only, 'scope': token.scope,
                'token': raw, 'note': 'Store this now. It is not shown again.'}, 201


def tokens_revoke(request, ctx, token_id, **_):
    _session_only(request)
    with durable_commit():  # a revocation a crash could undo would let the token in again
        updated = ctx.user.api_tokens.filter(id=token_id).update(revoked=True)
    if not updated:
        raise ApiError(404, 'token not found')
    broker.release_for_tokens([token_id])
    audit.record_for_user(ctx.user, 'token.revoke', ctx.user, token_id=int(token_id))
    return {'revoked': True}


def _register_agent(request, ctx, **_):
    out = broker.register(ctx, _body(request))
    return out, (201 if out['created'] else 200)


def _register_sentinel(request, ctx, **_):
    out = sentinels.register(ctx, _body(request))
    return out, (201 if out['created'] else 200)


def _setup_choices(request):
    """``(network, profile)`` from ``?network=external|internal&profile=full|light``, both required on ``?format=blob``: the
    Provision form never picks for the person (Full runs OpenVAS and is heavy), so a missing or blank one is a 400, and
    an invalid one is refused by ``clean_setup_choices``. The MCP tool keeps the Sentinel client's own defaults."""
    network, profile = request.GET.get('network') or None, request.GET.get('profile') or None
    if not network:
        raise ApiError(400, 'network is required: external or internal (where the Sentinel runs)')
    if not profile:
        raise ApiError(400, 'profile is required: full or light (whether it also runs OpenVAS)')
    return network, profile


def _sentinel_enroll(request, ctx, slug, **_):
    out = (sentinels.generate_enrollment_blob(ctx, slug, *_setup_choices(request)) if request.GET.get('format') == 'blob'
           else sentinels.generate_enrollment(ctx, slug))
    return out, 201


def _sentinel_org_enroll(request, ctx, org, **_):
    out = (sentinels.generate_org_enrollment_blob(ctx, org, *_setup_choices(request)) if request.GET.get('format') == 'blob'
           else sentinels.generate_org_enrollment(ctx, org))
    return out, 201


def _sentinel_instance_enroll(request, ctx, **_):
    out = (sentinels.generate_instance_enrollment_blob(ctx, *_setup_choices(request)) if request.GET.get('format') == 'blob'
           else sentinels.generate_instance_enrollment(ctx))
    return out, 201


def _sentinel_bootstrap(request, ctx, **_):
    from cvengine.client_ip import client_ip
    sentinels.limit_address(client_ip(request))  # before the body is read: this call has no token, so the address is what is counted
    out = sentinels.bootstrap(_body(request))
    return out, 201


def _queue_agent_work(request, ctx, slug, **_):
    body = _body(request)
    # kind is validated inside queue_work, after its project gate, so an _all caller gets that gate's answer first
    out = broker.queue_work(ctx, slug, body.get('kind'), match_ids=body.get('match_ids'), mode=body.get('mode'), tier=body.get('tier'),
                            host=body.get('host'), limit=body.get('limit', broker.MAX_QUEUE_BATCH))
    return out, (201 if out['queued'] else 200)


def _review_generated(request, ctx, generated_id):
    body = _body(request)
    if body.get('verdict') in (None, ''):
        raise ApiError(400, 'give a verdict: keep or retire (GET this route for the review report)')
    return gentpl.set_generated_template_verdict(ctx, generated_id, verdict=body.get('verdict'), reason=body.get('reason'))


def _revise_generated(request, ctx, generated_id):
    body = _body(request)
    _need(body, 'yaml', 'reason')
    return gentpl.update_generated_template(ctx, generated_id, yaml=body.get('yaml'), reason=body.get('reason'), fixture=body.get('fixture')), 201


# --- routes ---------------------------------------------------------------------
# (method, path regex, summary, handler(request, ctx, **path_kwargs)); handlers return dict or (dict, status)

ROUTES = [
    ('GET', r'me', 'Who am I: user, projects and roles, token info', lambda r, c, **k: svc.me(c)),
    ('GET', r'system/status', 'Instance status: overall health with problems and notes, scanning pause, update phase, inventory counts per project (targets, hosts, hosts with open findings, scans running/queued, open findings), and for an App Admin the database and broker, queue depths, workers, schedules, memory, disk, CVE feed, AI budget and auto-tuning (mode, last run, last decisions, why each setting was not raised)',
     lambda r, c, **k: system_status.system_status(c)),
    ('GET', r'projects', 'Projects visible to the caller', lambda r, c, **k: svc.list_projects(c)),
    ('GET', r'engines', 'Scan engines (legacy labels: every scan runs the same fixed pipeline)', lambda r, c, **k: svc.list_engines(c)),
    ('GET', r'states', 'Every lifecycle (scans, ...): its states, what each means, and which state may follow which', lambda r, c, **k: svc.describe_states(c)),
    ('GET', r'cves', 'CVE feed (tier, q filters)', lambda r, c, **k: svc.list_cve_feed(c, r.GET)),
    ('GET', r'cves/(?P<cve_id>CVE-[0-9]{4}-[0-9]+|CVE-[A-Za-z0-9-]+)/detection', 'The shared detection strategy of one CVE',
     lambda r, c, cve_id, **k: svc.get_cve_detection(c, cve_id)),
    ('PUT', r'cves/(?P<cve_id>CVE-[0-9]{4}-[0-9]+|CVE-[A-Za-z0-9-]+)/detection', 'Change the shared detection record of a CVE (App Admin); body {guidance} or {strategy}',
     lambda r, c, cve_id, **k: svc.update_cve_detection(c, cve_id, guidance=_body(r).get('guidance'), strategy=_body(r).get('strategy'))),
    ('GET', r'cves/(?P<cve_id>CVE-[0-9]{4}-[0-9]+|CVE-[A-Za-z0-9-]+)', 'One CVE with affected ranges',
     lambda r, c, cve_id, **k: svc.get_cve(c, cve_id)),
    ('GET', r'generated-templates', 'AI-written scan templates, newest first (cve_id, status, evidence filters), with the counts of the matches each '
     'recorded on your hosts', lambda r, c, **k: gentpl.list_generated_templates(c, r.GET)),
    ('GET', r'generated-templates/(?P<generated_id>\d+)', 'One AI-written template: YAML, validation record, fixture, static gate, its matches on your '
     'hosts, revision chain and reviews', lambda r, c, generated_id, **k: gentpl.get_generated_template(c, generated_id)),
    ('GET', r'generated-templates/(?P<generated_id>\d+)/review', 'The review report of an AI-written template (reads only)',
     lambda r, c, generated_id, **k: gentpl.review_generated_template(c, generated_id)),
    ('POST', r'generated-templates/(?P<generated_id>\d+)/review', 'Record a verdict on an AI-written template (App Admin); body {verdict: keep|retire, reason}',
     lambda r, c, generated_id, **k: _review_generated(r, c, generated_id)),
    ('POST', r'generated-templates/(?P<generated_id>\d+)/revisions', 'Revise an AI-written template as a new draft that supersedes it (App Admin); '
     'body {yaml, reason, fixture?}', lambda r, c, generated_id, **k: _revise_generated(r, c, generated_id)),
    ('GET', r'projects/(?P<slug>[-\w]+)/targets', 'List targets', lambda r, c, slug, **k: svc.list_targets(c, slug, r.GET)),
    ('POST', r'projects/(?P<slug>[-\w]+)/targets', 'Add a domain, IP, CIDR or range; body {value, description, discover, mode, scope_mode}. "=example.com" (or scope_mode host) adds exactly that host, no subdomains',
     lambda r, c, slug, **k: (svc.add_target(c, slug, *_need(_body(r), 'value'), description=_body(r).get('description', ''), discover=bool(_body(r).get('discover')),
                                            mode=_body(r).get('mode'), scope_mode=_body(r).get('scope_mode')), 201)),
    ('POST', r'projects/(?P<slug>[-\w]+)/targets/bulk', 'Add many targets (list or pasted text), optionally start discovery; scope_mode is the batch scope and an "=example.com" entry is exactly that host',
     lambda r, c, slug, **k: (svc.add_targets(c, slug, _body(r).get('targets') or _body(r).get('text') or '',
                                              discover=bool(_body(r).get('discover', True)), mode=_body(r).get('mode'),
                                              scope_mode=_body(r).get('scope_mode')), 201)),
    ('POST', r'targets/bulk-org', 'Bulk add across an organization: text with ##Org, #Project headers; creates missing projects; scope_mode and "=example.com" as in targets/bulk',
     lambda r, c, **k: (svc.add_targets_by_org(c, _body(r).get('text') or '', discover=bool(_body(r).get('discover', True)),
                                               mode=_body(r).get('mode'),
                                               current_project=_body(r).get('current_project'),
                                               scope_mode=_body(r).get('scope_mode')), 201)),
    ('POST', r'projects/(?P<slug>[-\w]+)/targets/delete', 'Delete targets by ids, or all matching a search (skips running scans)',
     lambda r, c, slug, **k: svc.delete_targets(c, slug, ids=_body(r).get('ids'), all_matching=bool(_body(r).get('all_matching')),
                                                q=_body(r).get('q') or '')),
    ('POST', r'projects/(?P<slug>[-\w]+)/targets/(?P<target_id>\d+)/discover', 'Run bbot discovery then nuclei on a target; body {mode} (standard, deep or passive; kept on the target), else the target\'s own mode',
     lambda r, c, slug, target_id, **k: (svc.discover_target(c, slug, int(target_id), _body(r).get('mode')), 202)),
    ('POST', r'projects/(?P<slug>[-\w]+)/targets/(?P<target_id>\d+)/rescan-hosts',
     'Scan specific hosts of a target now (nmap, exposure check, nuclei, CVE correlation) without a bbot run; body {hosts: [...]}',
     lambda r, c, slug, target_id, **k: (svc.rescan_hosts(c, slug, int(target_id), _body(r).get('hosts')), 202)),
    ('POST', r'projects/(?P<slug>[-\w]+)/targets/(?P<target_id>\d+)/scope',
     'Set a target\'s scope_mode: auto (shared-domain list decides), host (exactly this host: no parent, no subdomains) or parent (parent domain is owned); body {scope_mode}. A token (any API token or MCP call) may only narrow it to host',
     lambda r, c, slug, target_id, **k: svc.set_target_scope(c, slug, int(target_id), _need(_body(r), 'scope_mode')[0])),
    ('POST', r'projects/(?P<slug>[-\w]+)/targets/(?P<target_id>\d+)/profile',
     'Set a target\'s alias (a short display name, up to 60 characters, one line) and/or note (free text, up to 1000 characters); body {alias, note}, any subset, an empty one clears it. Display only: the target\'s name is what is scanned',
     lambda r, c, slug, target_id, **k: svc.set_target_profile(c, slug, int(target_id), alias=_body(r).get('alias'), note=_body(r).get('note'))),
    ('PATCH', r'projects/(?P<slug>[-\w]+)/targets/(?P<target_id>\d+)/profile', 'Same as POST: set a target\'s alias and note',
     lambda r, c, slug, target_id, **k: svc.set_target_profile(c, slug, int(target_id), alias=_body(r).get('alias'), note=_body(r).get('note'))),
    ('POST', r'projects/(?P<slug>[-\w]+)/targets/(?P<target_id>\d+)/private-ca',
     'Say whether a target\'s devices use their vendor\'s own private CA: when true an untrusted or self-signed chain on it is rated information; body {expect_private_ca: true|false}',
     lambda r, c, slug, target_id, **k: svc.set_target_private_ca(c, slug, int(target_id), _body(r).get('expect_private_ca'))),
    ('POST', r'projects/(?P<slug>[-\w]+)/targets/(?P<target_id>\d+)/discovery-mode',
     'Set the mode discovery runs in whenever it starts on its own for a target: standard, deep, passive, or manual (never started automatically); body {discovery_mode}. A token (any API token or MCP call) may only lower it (deep, standard, passive, manual)',
     lambda r, c, slug, target_id, **k: svc.set_target_discovery_mode(c, slug, int(target_id), _need(_body(r), 'discovery_mode')[0])),
    ('GET', r'projects/(?P<slug>[-\w]+)/targets/(?P<target_id>\d+)', 'One target',
     lambda r, c, slug, target_id, **k: svc.get_target(c, slug, int(target_id))),
    ('GET', r'projects/(?P<slug>[-\w]+)/scans', 'List scans (?status=running|queued|active|stalled|failed|finished|aborted; active is running and queued together)', lambda r, c, slug, **k: svc.list_scans(c, slug, r.GET)),
    ('POST', r'projects/(?P<slug>[-\w]+)/scans', 'Start a scan on a target (bbot discovery, then nmap and nuclei; engine_id is optional)',
     lambda r, c, slug, **k: (svc.start_scan(c, slug, svc._int_param(_need(_body(r), 'target_id')[0], 'target_id'),
                                             svc._int_param(_body(r)['engine_id'], 'engine_id') if _body(r).get('engine_id') not in (None, '') else None), 202)),
    ('POST', r'projects/(?P<slug>[-\w]+)/scans/stop', 'Stop every running and queued scan of the project',
     lambda r, c, slug, **k: svc.stop_scans(c, slug)),
    ('POST', r'projects/(?P<slug>[-\w]+)/scans/(?P<scan_id>\d+)/stop', 'Stop one running or queued scan',
     lambda r, c, slug, scan_id, **k: svc.stop_scan(c, slug, int(scan_id))),
    ('GET', r'projects/(?P<slug>[-\w]+)/scans/(?P<scan_id>\d+)', 'One scan',
     lambda r, c, slug, scan_id, **k: svc.get_scan(c, slug, int(scan_id))),
    ('GET', r'projects/(?P<slug>[-\w]+)/scans/(?P<scan_id>\d+)/subdomains', 'Subdomains found by a scan',
     lambda r, c, slug, scan_id, **k: svc.list_scan_subdomains(c, slug, int(scan_id), r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/scans/(?P<scan_id>\d+)/endpoints', 'Endpoints found by a scan',
     lambda r, c, slug, scan_id, **k: svc.list_scan_endpoints(c, slug, int(scan_id), r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/scans/(?P<scan_id>\d+)/vulnerabilities', 'Findings from a scan',
     lambda r, c, slug, scan_id, **k: svc.list_scan_vulnerabilities(c, slug, int(scan_id), r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/scans/(?P<scan_id>\d+)/inventory', 'The organization\'s inventory items discovery found for the scan\'s target (Azure tenant, affiliate domains, buckets, repositories, emails, ASNs); kind= and q= narrow it',
     lambda r, c, slug, scan_id, **k: svc.list_scan_inventory(c, slug, int(scan_id), r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/scans/(?P<scan_id>\d+)/activity', 'Task timeline of a scan',
     lambda r, c, slug, scan_id, **k: svc.scan_activity(c, slug, int(scan_id), r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/hosts', 'Inventory: hosts with IPs, ports, product/version, a score, highest score first (sort=name), and check_coverage (which of the checks that apply to the host have run); archived hosts are left out unless archived=1 (include them) or archived=only',
     lambda r, c, slug, **k: svc.list_hosts(c, slug, r.GET)),
    ('POST', r'projects/(?P<slug>[-\w]+)/host-assessments', 'Queue a full, fresh assessment of one inventoried host; body {host_id}',
     lambda r, c, slug, **k: (svc.request_host_assessment(c, slug, _body(r).get('host_id')), 202)),
    ('GET', r'projects/(?P<slug>[-\w]+)/host-assessments', 'Latest assessment for an inventoried host (?host_id=)',
     lambda r, c, slug, **k: svc.latest_host_assessment(c, slug, r.GET.get('host_id'))),
    ('GET', r'projects/(?P<slug>[-\w]+)/host-assessments/(?P<assessment_id>\d+)', 'Status and scan stages of a host assessment',
     lambda r, c, slug, assessment_id, **k: svc.get_host_assessment(c, slug, int(assessment_id))),
    ('POST', r'projects/(?P<slug>[-\w]+)/host-assessments/(?P<assessment_id>\d+)/stop', 'Stop a queued or running host assessment',
     lambda r, c, slug, assessment_id, **k: svc.stop_host_assessment(c, slug, int(assessment_id))),
    ('GET', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host_id>\d+)/notes', 'The notes on one stored host, oldest first, a page at a time',
     lambda r, c, slug, host_id, **k: host_notes.list_host_notes(c, slug, host_id, r.GET)),
    ('POST', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host_id>\d+)/notes', 'Add a note to one stored host; body {text, observation (optional), evidence (optional)}',
     lambda r, c, slug, host_id, **k: (host_notes.add_host_note(c, slug, host_id, _body(r).get('text'), _body(r).get('observation'),
                                                                _body(r).get('evidence'), _source(c)), 201)),
    ('GET', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host_id>\d+)/review', 'The newest AI review of one host: a verdict for each finding, the next step and its state, why a review failed or a step was held',
     lambda r, c, slug, host_id, **k: hostreview.get_host_review(c, slug, host_id)),
    ('POST', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host_id>\d+)/review', 'Review now: queue the AI review of one host (409 while one is open, 429 at the daily limit, 503 with no AI provider)',
     lambda r, c, slug, host_id, **k: (hostreview.request_host_review(c, slug, host_id), 202)),
    ('POST', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host_id>\d+)/review/step', 'Start the next step the AI proposed for the host (409 when it is no longer proposed or no longer offered)',
     lambda r, c, slug, host_id, **k: hostreview.start_host_review_step(c, slug, host_id)),
    ('POST', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host_id>\d+)/review/dismiss', 'Dismiss the next step the AI proposed; body {reason?}',
     lambda r, c, slug, host_id, **k: hostreview.dismiss_host_review_step(c, slug, host_id, _body(r).get('reason'))),
    ('POST', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host_id>\d+)/screenshot', 'Take screenshot: queue a fresh browser capture of every web page of one inventoried host (the Take screenshot button)',
     lambda r, c, slug, host_id, **k: (svc.request_host_screenshot(c, slug, host_id), 202)),
    ('GET', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host_id>\d+)/screenshots', 'The browser captures of one host: each page\'s outcome, reason, final URL, status and title, and what is queued',
     lambda r, c, slug, host_id, **k: svc.host_screenshots(c, slug, host_id)),
    ('GET', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host_id>\d+)/export', 'Export one host: a ZIP (host-<name>-<date>.zip, streamed) with host.json (the complete record: identity, services, web data, every finding with its triage, assignment and retest state, masked secrets, the full change history, inventory, probes and check coverage, the scans that saw it, screenshots manifest; versioned by its schema field), findings.csv, services.csv, history.csv, certificates.csv, inventory.csv, README.txt and screenshots/ (at most 60 images and 64 MB). Any role that can read the project; a host of another project is a 404. Never a secret value. Written to the audit log',
     lambda r, c, slug, host_id, **k: host_export_one.response(c, slug, host_id)),
    ('POST', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host>[^/]+)/profile', 'Set a host\'s asset information: body {owner, purpose, criticality: unknown|low|medium|high|critical, alias (a short display name, up to 60 characters, one line), note (free text, up to 1000 characters)}, any subset; an empty alias or note clears it',
     lambda r, c, slug, host, **k: hosts.update_host_profile(c, slug, host, owner=_body(r).get('owner'), purpose=_body(r).get('purpose'),
                                                             criticality=_body(r).get('criticality'), alias=_body(r).get('alias'), note=_body(r).get('note'))),
    ('POST', r'projects/(?P<slug>[-\w]+)/hosts/bulk', 'Archive, restore, pin or unpin many hosts; body {hosts: [names], action: archive|restore|pin|unpin, reason}. Up to 200; each host is independent',
     lambda r, c, slug, **k: hosts.host_bulk(c, slug, _body(r).get('hosts'), _body(r).get('action'), reason=_body(r).get('reason', ''))),
    ('POST', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host>[^/]+)/archive', 'Reversibly archive an inventoried host; body {reason}. Closes every open finding of the host and its other names in the project as fixed (findings_closed)',
     lambda r, c, slug, host, **k: hosts.host_archive(c, slug, host, 'archive', reason=_body(r).get('reason', ''))),
    ('POST', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host>[^/]+)/restore', 'Restore an archived host to active scheduling; reopens the findings archiving closed (findings_reopened)',
     lambda r, c, slug, host, **k: hosts.host_archive(c, slug, host, 'restore')),
    ('POST', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host>[^/]+)/pin', 'Pin a host against archival; body {pinned: boolean}',
     lambda r, c, slug, host, **k: hosts.host_archive(c, slug, host, 'pin', pinned=_body(r).get('pinned'))),
    ('PATCH', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host>[^/]+)/profile', 'Same as POST: set a host\'s asset information',
     lambda r, c, slug, host, **k: hosts.update_host_profile(c, slug, host, owner=_body(r).get('owner'), purpose=_body(r).get('purpose'),
                                                             criticality=_body(r).get('criticality'), alias=_body(r).get('alias'), note=_body(r).get('note'))),
    ('POST', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host>[^/]+)/delete', 'Delete a host\'s data from this project only (it can be rediscovered); exact name, irreversible',
     lambda r, c, slug, host, **k: hosts.delete_host(c, slug, host, with_aliases=bool(_body(r).get('with_aliases')))),
    ('POST', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host>[^/]+)/move', 'Move a host to another project you can write to; body {to_project, whole_target}. It is added there as a target and scanned; its data is deleted here and this project never brings it back. A host that is a target here with other hosts under it moves only with whole_target (the 409 says how many)',
     lambda r, c, slug, host, **k: hosts.move_host(c, slug, host, _body(r).get('to_project'), discover=_body(r).get('discover', True) is not False,
                                                     whole_target=_body(r).get('whole_target') is True)),
    ('POST', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host>[^/]+)/exclude', 'Remove a host from every project of the organization and never scan it again; body {reason, with_aliases, include_subdomains}. Needs an organization-level role',
     lambda r, c, slug, host, **k: hosts.exclude_host(c, slug, host, _body(r).get('reason', ''), include_subdomains=bool(_body(r).get('include_subdomains')),
                                                      with_aliases=bool(_body(r).get('with_aliases')))),
    ('GET', r'projects/(?P<slug>[-\w]+)/exclusions', 'Hosts excluded for this project\'s organization (never scanned again)',
     lambda r, c, slug, **k: hosts.list_exclusions(c, slug)),
    ('GET', r'projects/(?P<slug>[-\w]+)/excluded-addresses', 'The organization\'s do-not-scan address list (IPv4/IPv6 addresses and CIDR networks, stored normalized, with note, who and when): no Sentinel task is created, leased or kept for an address inside one, nor for a host that resolves into one. Read only; organization admins edit it in Administration. Add ?host=<name or address> to ask whether one is covered ({host, excluded, reason})',
     lambda r, c, slug, **k: hosts.list_excluded_addresses(c, slug, r.GET.get('host'))),
    ('DELETE', r'projects/(?P<slug>[-\w]+)/exclusions/(?P<host>[^/]+)', 'Lift an exclusion so the organization can scan the host again (organization admin, a person only: an API token is refused with 403, because a person excluded the host)',
     lambda r, c, slug, host, **k: hosts.remove_exclusion(c, slug, host)),
    ('POST', r'projects/(?P<slug>[-\w]+)/inventory', 'Post a host inventory report (inventory v1 JSON from scripts/inventory; the only route a reporter token can call). 201 for a machine\'s first report, 200 after; the answer says matched, created or unmatched, never which host',
     lambda r, c, slug, **k: inventory.post_report(c, slug, r)),
    ('GET', r'projects/(?P<slug>[-\w]+)/inventory', 'Host inventory reports, newest first (status=matched|unmatched|stale|fresh, q=); unmatched ones wait for an administrator to adopt them',
     lambda r, c, slug, **k: inventory.list_inventories(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/inventory/(?P<inventory_id>\d+)', 'One host inventory report in full: operating system, packages with purl (q, page, page_size), patches, listening services, runtime and security posture, history',
     lambda r, c, slug, inventory_id, **k: inventory.get_inventory(c, slug, inventory_id=int(inventory_id), params=r.GET)),
    ('POST', r'projects/(?P<slug>[-\w]+)/inventory/(?P<inventory_id>\d+)/adopt', 'Tie an unmatched report to a host the project scans (body {host}) or add the machine as a target ({create: true})',
     lambda r, c, slug, inventory_id, **k: inventory.adopt(c, slug, int(inventory_id), host=_body(r).get('host'), create=bool(_body(r).get('create')))),
    ('POST', r'projects/(?P<slug>[-\w]+)/inventory/delete-unmatched', 'Delete every host inventory report that is tied to no host (organization clean-up; needs a write role)',
     lambda r, c, slug, **k: inventory.delete_unmatched(c, slug)),
    ('DELETE', r'projects/(?P<slug>[-\w]+)/inventory/(?P<inventory_id>\d+)', 'Delete a host inventory report and its history',
     lambda r, c, slug, inventory_id, **k: inventory.delete_inventory(c, slug, int(inventory_id))),
    ('GET', r'projects/(?P<slug>[-\w]+)/hosts/(?P<host>[^/]+)/inventory', 'The host inventory report tied to a host (newest if several): OS, packages, patches, listening services, with its age and whether it is stale',
     lambda r, c, slug, host, **k: inventory.get_inventory(c, slug, host=host, params=r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/search', 'Search hosts: words, tech: (which hosts run a product, from every source and under any of its names, a platform through what runs on it; @unknown, @known or a release after @: tech:php@unknown, tech:wordpress@7.1), port:, product:, service:, os:, cve:, ip: (CIDR), host:, vuln:, sev:, auth:, sensitive:, secret:, zombie:, country:, java: (java:17, java:17.0.9, java:8u392, a vendor or a source; any and unknown are tech:java and tech:java@unknown), component:, runtime: and vsource: (what the version sources of the host state: component:grafana, runtime:python@3.8, vsource:prometheus-metrics), comma for OR within one filter (port:80,443), -negation; sorted by score (sort=name); heat=fire|smoke|ice|clean|unscanned narrows the page, facets.heat always counts every value; facets=port,product,tech,os,country (facet_size=10) adds the same whole-match counts for those; names=a.example,b.example (or acme/a.example in _all) keeps only those hosts, by exact name, at most 200; archived hosts are left out unless archived=1 (include them) or archived=only (the archived hosts alone)',
     lambda r, c, slug, **k: svc.search_hosts(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/services', 'Service inventory: how much of what the project exposes is identified and versioned (cveFeed.service_records). coverage: services (distinct address, port and transport), identified, with_version, version_range, hidden_by_service, version_not_read_yet, edge_only, not_identified, and the same per product. results: each service with its outcome (version, range, hidden, pending, edge, unidentified), product, version or range, vendor, CPE, who read it and when, the reason its version is not known and the next check. Filter with outcome and q; page_size 0 answers the measure alone. Shared for up to 5 minutes.',
     lambda r, c, slug, **k: service_inventory.service_inventory(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/ai/effectiveness', 'What the AI work of the project came to, for the last 1, 7 and 30 days (cveFeed.ai_outcomes): calls and list price by stage, open findings proven and ruled out (each counted once), calls and cost per decision, versions learned, how often a host review was asked twice and why; and needs_a_fact, what the open findings still wait for. Shared for up to 5 minutes.',
     lambda r, c, slug, **k: ai_effectiveness.effectiveness(c, slug)),
    ('GET', r'projects/(?P<slug>[-\w]+)/hosts/export', 'Download every discovered host of the project as a file to hand to a penetration testing company, streamed with no row cap: ?format=csv|txt|cvengine (default csv: host, IP addresses, open TCP and UDP ports, services, web URLs, project, organization, target, first and last seen; no findings, notes or owners. txt: every host name then every IP address, unique and sorted, for nmap -iL; cvengine: a .txt file in the Add targets paste format of another cvENGINE, ##Organization, #Project, each target as stored with its = mark, the -domain exclusions of the organization and the discovered hosts as =host lines, or a ZIP of numbered parts that each import on their own when it is over the import limits, with X-Export-Parts and X-Export-Split saying so), ?scope=external|all (default external: leaves out hosts and addresses that are internal or private), ?archived=0|1 (default 0). Hosts the organization removed and excluded are never listed. The answer carries X-Export-Hosts (the number of hosts) and is written to the audit log',
     lambda r, c, slug, **k: host_export.response(c, r.GET, slug=slug)),
    ('GET', r'orgs/(?P<org>[-\w]+)/hosts/export', 'The same download for every project of the organization that you can access (never a project you cannot see), with the Project and Organization columns telling them apart; ?format, ?scope and ?archived as for projects/{slug}/hosts/export',
     lambda r, c, org, **k: host_export.response(c, r.GET, org=org)),
    ('GET', r'projects/(?P<slug>[-\w]+)/saved-searches', 'Your saved searches in this project, with the limits and the notification channels Settings has on',
     lambda r, c, slug, **k: saved.list_saved_searches(c, slug)),
    ('POST', r'projects/(?P<slug>[-\w]+)/saved-searches', 'Save a search; body {name, query, enabled, alert_new, alert_gone, threshold, channels, frequency: hourly|daily|weekly}. The query is checked like a live search',
     lambda r, c, slug, **k: saved.create_saved_search(c, slug, _body(r))),
    ('GET', r'projects/(?P<slug>[-\w]+)/saved-searches/(?P<search_id>\d+)', 'One saved search of yours',
     lambda r, c, slug, search_id, **k: saved.get_saved_search(c, slug, int(search_id))),
    ('PATCH', r'projects/(?P<slug>[-\w]+)/saved-searches/(?P<search_id>\d+)', 'Change a saved search (any subset of the create fields); a new query or switching it back on restarts its baseline',
     lambda r, c, slug, search_id, **k: saved.update_saved_search(c, slug, int(search_id), _body(r))),
    ('DELETE', r'projects/(?P<slug>[-\w]+)/saved-searches/(?P<search_id>\d+)', 'Delete a saved search',
     lambda r, c, slug, search_id, **k: saved.delete_saved_search(c, slug, int(search_id))),
    ('POST', r'projects/(?P<slug>[-\w]+)/saved-searches/(?P<search_id>\d+)/run', 'Evaluate a saved search now, as the schedule would (alerts included); the first run only learns the baseline',
     lambda r, c, slug, search_id, **k: saved.run_saved_search(c, slug, int(search_id))),
    ('GET', r'projects/(?P<slug>[-\w]+)/saved-searches/(?P<search_id>\d+)/matches', 'The hosts a saved search matches now: the live search with the saved query (page, page_size, sort, heat, facets)',
     lambda r, c, slug, search_id, **k: saved.saved_search_matches(c, slug, int(search_id), r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/routes', 'Web routes and how they answer an anonymous GET: open, login, session_required, sso (auth_state=, host=, sensitive=1, zombie=1)',
     lambda r, c, slug, **k: svc.list_routes(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/certificates', 'TLS certificates, soonest expiry first (?expiring_within=30)',
     lambda r, c, slug, **k: svc.list_certificates(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/hygiene', 'TLS, certificate, SPF/DKIM/DMARC and cleartext-service findings (check=spf|dmarc|dkim|tls|caa|cleartext)',
     lambda r, c, slug, **k: svc.list_hygiene(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/changes', 'What changed in the inventory: new/retired hosts, ports opened/closed, version, technology, certificate and auth changes (?since=7d, kind=, host=)',
     lambda r, c, slug, **k: svc.list_changes(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/activity-days', 'Exact per-day counts for the dashboard Activity card: new findings (status=all rules of the findings list) by heat tier and type, and inventory changes, for the last days (default 90, at most 366) in tz (IANA name, default UTC); series=findings,changes,scans picks which (scans: started per day, for the Scans page); totals are the sum of the days shown',
     lambda r, c, slug, **k: svc.activity_days(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/stats/history', 'Daily snapshots of hosts, hosts with open findings, open findings by severity, CVE matches by heat, fixed count and mean days to fix, oldest first (?days=90, capped at 365)',
     lambda r, c, slug, **k: svc.stats_history(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/activity', 'What the AI engine did, newest first: this project, plus the system-wide entries (no project) for an App Admin only (?kind=). Each entry has a status: running, done, failed, waiting (back-pressure), notice (said once, nothing wrong), skipped (refused on purpose) or deferred (put off and retried); only failed is a failure',
     lambda r, c, slug, **k: svc.list_activity(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/secrets', 'Exposed secrets, worst first, masked (the full value is in GET .../secrets/{id}) (status=open|quiet|all|<status>, class=P|S|I, provider=, severity=, host=, source= (a connected source id), q=, paged); each says where it is now and every place it is in (places: a host, or a repository, image, bucket, issues or pages of a connected source)',
     lambda r, c, slug, **k: secrets_api.list_secrets(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/secrets/settings', 'Whether the project\'s found credentials are checked with their provider: {validation: {enabled, always_on, blocked_reason, bounty_project, any_sentinel}} (always, except a bug bounty project)',
     lambda r, c, slug, **k: secrets_api.secrets_settings(c, slug)),
    ('GET', r'projects/(?P<slug>[-\w]+)/secrets/export', 'Download the project\'s exposed secrets as a file (_all: every project you can see), streamed with no row cap: ?format=sarif|json (default sarif: SARIF 2.1.0; json: schema cvengine.secrets-export/1), one result per place a secret was seen with the rule, a level from its heat, the URL and line, and kind, status, validation outcome, permission level, identity, checked_at and the link to the finding. The masked value only, never the value (it stays on the finding, where each read is audited). ?status= (open by default), class=, provider=, severity=, host= and q= as for the list. Any role that can read the project. The answer carries X-Export-Secrets and X-Export-Results and is written to the audit log (secrets.export)',
     lambda r, c, slug, **k: secret_export.response(c, r.GET, slug=slug)),
    ('GET', r'orgs/(?P<org>[-\w]+)/secrets/export', 'The same download for every project of the organization that you can access (never a project you cannot see); the same parameters as projects/{slug}/secrets/export',
     lambda r, c, org, **k: secret_export.response(c, r.GET, org=org)),
    ('PUT', r'projects/(?P<slug>[-\w]+)/secrets/settings', 'Refused (410) to a person, and a token is refused too: secret checks are always on, so there is no switch',
     lambda r, c, slug, **k: secrets_api.set_secrets_settings(c, slug, _body(r))),
    ('GET', r'projects/(?P<slug>[-\w]+)/secrets/(?P<secret_id>\d+)', 'One secret: its full value (audited as secrets.reveal), its access summary when active, where it was seen (URL, line, the text around it with the value marked), why it is rated as it is, how to fix it, the findings it came from',
     lambda r, c, slug, secret_id, **k: secrets_api.get_secret(c, slug, secret_id)),
    ('POST', r'projects/(?P<slug>[-\w]+)/secrets/(?P<secret_id>\d+)/status', 'Set a secret\'s status {status: unverified|public_by_design|accepted|revoked|false_positive, note}; a write role. Audited',
     lambda r, c, slug, secret_id, **k: secrets_api.set_secret_status(c, slug, secret_id, _body(r))),
    ('POST', r'projects/(?P<slug>[-\w]+)/secrets/(?P<secret_id>\d+)/assign', 'Give a secret to a person {assignee: <user id from members>|null}; a write role. Audited',
     lambda r, c, slug, secret_id, **k: secrets_api.set_secret_assignee(c, slug, secret_id, _body(r))),
    ('POST', r'projects/(?P<slug>[-\w]+)/secrets/(?P<secret_id>\d+)/validate', 'A write role: queue a read-only check of this secret with its provider, on any Sentinel that runs the secrets scan (202); never in a bug bounty project. Audited',
     lambda r, c, slug, secret_id, **k: (secrets_api.request_validation(c, slug, secret_id), 202)),
    ('POST', r'projects/(?P<slug>[-\w]+)/hygiene/run', 'Run the hygiene checks now (all targets, or {target_id})',
     lambda r, c, slug, **k: (svc.run_hygiene_checks(c, slug, _body(r).get('target_id')), 202)),
    ('GET', r'projects/(?P<slug>[-\w]+)/sources', 'Connected sources (code hosts, trackers, registries, buckets the secrets scan reads): kind, fields, the identity and scopes the provider reported, expiry, state, how many open secrets each holds; never a credential (kind=); also lists every kind with its fields',
     lambda r, c, slug, **k: sources_api.list_sources(c, slug, r.GET)),
    ('POST', r'projects/(?P<slug>[-\w]+)/sources', 'Add a source {kind: gitlab|bitbucket|azure_repos|gitea|huggingface|docker|jira|confluence|s3|gcs|azure_blob|git_url|archive, label?, the kind\'s fields, token | sas_url | key (write-only) | role_arn}; a write role. The credential is checked with its provider first and refused when it reports any write scope; never returned. GitHub connects through sources/github-app. Audited',
     lambda r, c, slug, **k: sources_api.add_source(c, slug, _body(r))),
    ('POST', r'projects/(?P<slug>[-\w]+)/sources/github-app', 'Start connecting GitHub {organization, account_type?: organization|user}: {action, manifest, state}; post manifest in a form to action to create your own read-only GitHub App (contents and metadata read) on GitHub; a write role',
     lambda r, c, slug, **k: sources_api.github_app_start(r, c, slug, _body(r))),
    ('GET', r'projects/(?P<slug>[-\w]+)/sources/github-app/created', 'GitHub sends the browser here after the app is created (?code, state): the app is stored and the browser goes on to install it',
     lambda r, c, slug, **k: sources_api.github_app_created(r, c, slug)),
    ('GET', r'projects/(?P<slug>[-\w]+)/sources/github-app/installed', 'GitHub sends the browser here after the app is installed (?installation_id, state): the installation becomes a source, then back to the Targets page',
     lambda r, c, slug, **k: sources_api.github_app_installed(r, c, slug)),
    ('GET', r'projects/(?P<slug>[-\w]+)/sources/(?P<source_id>\d+)', 'One connected source (never its credential)',
     lambda r, c, slug, source_id, **k: sources_api.get_source(c, slug, source_id)),
    ('DELETE', r'projects/(?P<slug>[-\w]+)/sources/(?P<source_id>\d+)', 'Remove a source and delete its credential; the secrets found in it stay with their place; a write role. Audited',
     lambda r, c, slug, source_id, **k: sources_api.remove_source(c, slug, source_id)),
    ('POST', r'projects/(?P<slug>[-\w]+)/sources/(?P<source_id>\d+)/disconnect', 'Delete a source\'s credential now and keep the source; a write role. Audited',
     lambda r, c, slug, source_id, **k: sources_api.disconnect_source(c, slug, source_id)),
    ('POST', r'projects/(?P<slug>[-\w]+)/sources/(?P<source_id>\d+)/scan', 'Ask for a scan of the source now (202); a write role. Audited',
     lambda r, c, slug, source_id, **k: sources_api.scan_source(c, slug, source_id)),
    ('POST', r'projects/(?P<slug>[-\w]+)/sources/(?P<source_id>\d+)/role', 'Give an S3 source the RoleArn of the role made from its template {role_arn}; a write role. Audited',
     lambda r, c, slug, source_id, **k: sources_api.set_role(c, slug, source_id, _body(r))),
    ('POST', r'projects/(?P<slug>[-\w]+)/sources/(?P<source_id>\d+)/upload', 'Upload the file of an uploaded archive source: the body is the file itself (Content-Type: application/octet-stream, at most 256 MB, X-File-Name names it), replacing an earlier one; a write role. Audited',
     lambda r, c, slug, source_id, **k: sources_api.upload_archive(r, c, slug, source_id)),
    ('GET', r'projects/(?P<slug>[-\w]+)/sources/(?P<source_id>\d+)/aws-template', 'The CloudFormation template of an S3 source\'s read-only role, with its external ID (trusted_principal= the AWS identity the scanner runs as)',
     lambda r, c, slug, source_id, **k: sources_api.aws_template(c, slug, source_id, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/api-keys', 'External-service API keys configured for this project (never the secrets)',
     lambda r, c, slug, **k: svc.list_api_credentials(c, slug)),
    ('PUT', r'projects/(?P<slug>[-\w]+)/api-keys/(?P<service>[-\w]+)', "Set this project's own key for a service; a person only: a token (any API token or MCP call) is refused with 403, removing a key stays open to it",
     lambda r, c, slug, service, **k: svc.set_api_credential(c, slug, service, _body(r))),
    ('DELETE', r'projects/(?P<slug>[-\w]+)/api-keys/(?P<service>[-\w]+)', "Remove this project's own key (its org's still applies)",
     lambda r, c, slug, service, **k: svc.delete_api_credential(c, slug, service)),
    ('GET', r'projects/(?P<slug>[-\w]+)/runzero', "runZero sync status: token saved, import on/off and its search, last sync, counts, last error (organization admin or App Admin)",
     lambda r, c, slug, **k: svc.get_runzero(c, slug)),
    ('PUT', r'projects/(?P<slug>[-\w]+)/runzero', 'Set import_enabled (add unknown runZero addresses as targets) and/or search (runZero search limiting the import). A token (any API token or MCP call) cannot switch the import on, or change the search while it is on',
     lambda r, c, slug, **k: svc.set_runzero(c, slug, _body(r))),
    ('POST', r'projects/(?P<slug>[-\w]+)/runzero/sync', 'Queue a runZero sync of this project now',
     lambda r, c, slug, **k: (svc.run_runzero_sync(c, slug), 202)),
    ('GET', r'projects/(?P<slug>[-\w]+)/suppliers', "The project's third-party suppliers (never owned hosts): tier, domains, last checked, open findings by severity, host card count; can_edit says whether you may add or remove",
     lambda r, c, slug, **k: suppliers.list_suppliers(c, slug, r.GET)),
    ('POST', r'projects/(?P<slug>[-\w]+)/suppliers', 'Add a supplier: {name, domains: [exact names to check], tier: critical|high|normal, contact?, notes?}; a domain that is one of the project\'s own targets, an address, a wildcard or a private name is refused (organization admin or App Admin)',
     lambda r, c, slug, **k: (suppliers.add_supplier(c, slug, _body(r)), 201)),
    ('GET', r'projects/(?P<slug>[-\w]+)/suppliers/hosts', 'Supplier host cards (response headers and banners, certificate, technology stack with versions, last checked); ?tech=php,node.js filters by technology (any term, matched in name and version and in the Server and X-Powered-By banners), ?supplier=<id>, ?tier=',
     lambda r, c, slug, **k: suppliers.search_hosts(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/suppliers/technologies', 'The technologies the suppliers run, most widespread first, with suppliers, hosts and versions seen',
     lambda r, c, slug, **k: suppliers.list_technologies(c, slug)),
    ('GET', r'projects/(?P<slug>[-\w]+)/suppliers/findings', 'Supplier posture findings (certificate, email authentication, headers, exposed pages, known CVEs for announced versions); ?status=open|accepted|false_positive|resolved|all, ?supplier=, ?severity=, ?category=tls|email|web|exposed|cve',
     lambda r, c, slug, **k: suppliers.list_supplier_findings(c, slug, r.GET)),
    ('PATCH', r'projects/(?P<slug>[-\w]+)/suppliers/findings/(?P<finding_id>\d+)', 'Close a supplier finding as accepted or false_positive, or open it again: {status: accepted|false_positive|open, note? (why, at most 2000 characters)} (organization admin or App Admin); resolved is set by the checks',
     lambda r, c, slug, finding_id, **k: suppliers.set_finding_status(c, slug, finding_id, _body(r))),
    ('GET', r'projects/(?P<slug>[-\w]+)/suppliers/(?P<supplier_id>\d+)/summary', 'A plain-text message about one supplier to copy and send (the technology it announces, ?tech= asks about those first, and its open findings with what to ask). Nothing is sent',
     lambda r, c, slug, supplier_id, **k: suppliers.supplier_summary(c, slug, supplier_id, r.GET)),
    ('DELETE', r'projects/(?P<slug>[-\w]+)/suppliers/(?P<supplier_id>\d+)', 'Remove a supplier with its host cards and findings (organization admin or App Admin)',
     lambda r, c, slug, supplier_id, **k: suppliers.remove_supplier(c, slug, supplier_id)),
    ('GET', r'projects/(?P<slug>[-\w]+)/auth-credentials', 'Stored sign-ins (headers and cookie the scanners send) of the project, masked: names only, never a value (App Admin or organization admin; target_id=)',
     lambda r, c, slug, **k: authcheck.list_credentials(c, slug, r.GET)),
    ('PUT', r'projects/(?P<slug>[-\w]+)/targets/(?P<target_id>\d+)/auth-credential', 'Create or replace the stored sign-in of a target or of one host of it: {label, scope: host|target, host? (with scope host), expires: 30|90|120|never, headers: [{name, secret}], cookie_secret?, clear_cookie?, origins?, allow_untrusted_certificate? (send the sign-in over a certificate that does not verify; off by default), allow_external_sentinels? (also let an external Sentinel read it for a signed-in task; off by default)}; values are write-only (App Admin or organization admin). A person only: a token (any API token or MCP call) is refused with 403; deleting one stays open to it',
     lambda r, c, slug, target_id, **k: authcheck.set_credential(c, slug, target_id, _body(r))),
    ('DELETE', r'projects/(?P<slug>[-\w]+)/auth-credentials/(?P<credential_id>\d+)', 'Remove a stored sign-in (App Admin or organization admin)',
     lambda r, c, slug, credential_id, **k: authcheck.delete_credential(c, slug, credential_id)),
    ('GET', r'projects/(?P<slug>[-\w]+)/internal-ranges', 'The private networks this project declared internal: only a Sentinel inside one scans its addresses, this server never does (project administrators only)',
     lambda r, c, slug, **k: internal_ranges.list_ranges(c, slug)),
    ('POST', r'projects/(?P<slug>[-\w]+)/internal-ranges', 'Declare a private network (CIDR inside 10/8, 172.16/12, 192.168/16, 100.64/10 or fc00::/7, at most a /16) as internal to this project: {cidr, description}; its addresses may then be added as targets (project administrators only). A person only: a token (any API token or MCP call) is refused with 403; removing a range stays open to it',
     lambda r, c, slug, **k: (internal_ranges.add_range(c, slug, _body(r)), 201)),
    ('POST', r'projects/(?P<slug>[-\w]+)/internal-ranges/(?P<range_id>\d+)/discover', 'Sweep a declared internal range for live hosts now (it is also swept weekly): a Sentinel inside the network that declares network:internal and discover reports what answered, and each live address becomes a target (project administrators only)',
     lambda r, c, slug, range_id, **k: (internal_ranges.discover_now(c, slug, int(range_id)), 202)),
    ('DELETE', r'projects/(?P<slug>[-\w]+)/internal-ranges/(?P<range_id>\d+)', 'Remove a declared internal range (project administrators only)',
     lambda r, c, slug, range_id, **k: internal_ranges.delete_range(c, slug, int(range_id))),
    ('GET', r'projects/(?P<slug>[-\w]+)/tailscale', 'The project\'s Tailscale connection: tailnet, device counts, last sync, errors, settings (administrators only; never the credentials)',
     lambda r, c, slug, **k: tailscale.tailscale_status(c, slug)),
    ('GET', r'projects/(?P<slug>[-\w]+)/tailscale/devices', 'Tailnet devices imported into the project with their Tailscale facts (state=active|offline|departed|all, q=; administrators only)',
     lambda r, c, slug, **k: tailscale.tailscale_devices(c, slug, r.GET)),
    ('POST', r'projects/(?P<slug>[-\w]+)/tailscale/sync', 'Sync the project\'s tailnet now: devices, findings and (if enabled) scans (administrators only)',
     lambda r, c, slug, **k: (tailscale.tailscale_sync(c, slug), 202)),
    ('GET', r'projects/(?P<slug>[-\w]+)/findings', 'Every finding in one list, hottest first: CVE matches, scanner and hygiene findings (ai=disputed|real: what the AI reviewer said, type=all|cve|scanner|hygiene, heat=fire|smoke|ice, severity=, status=actionable|all, host=, '
     'group=none|cve: cve folds the same client-side JavaScript library file on sibling hosts of one site into one row with its member ids and statuses; '
     'servers and other products never group; the default none is one row per host)',
     lambda r, c, slug, **k: svc.list_findings(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/situations', 'What needs you, one host at a time, ranked: each row is a host with a plain narrative, counts (proven, likely, hygiene, exposure, minor), the lead tier, the first action, '
     'the reason for its rank and its top findings with links (q= part of a host name, tier=all|exposure|hygiene|likely|proven keeps the situations whose worst tier is at least that, page, page_size; state is attention, clear or unscanned)',
     lambda r, c, slug, **k: svc.list_situations(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/crypto-readiness', 'Crypto readiness: every TLS terminator and SSH server (one row per terminator, its names listed) with its state '
     '(broken, classical, supported, ready, not_measured), why, the certificate keys and signatures and the link to its finding; the counts per state for '
     'services and host names, the dates and the certificate and host key roll-up (state=, service=tls|ssh, q=, page, page_size; _all: every project you can see)',
     lambda r, c, slug, **k: crypto_api.readiness(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/crypto-readiness/export', 'Download the crypto readiness rows as a file: ?format=json (default, schema '
     'cvengine.crypto-readiness/1), csv or cbom (CycloneDX 1.6 cryptographic bill of materials of the algorithms observed per service); state=, service= and q= '
     'filter as for the view. Any role that can read the project',
     lambda r, c, slug, **k: crypto_api.export_response(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/situations/(?P<host>[^/]+)', 'One situation in full: the narrative and up to 200 findings of the host, each with its link (404 when nothing open there needs a person)',
     lambda r, c, slug, host, **k: svc.get_situation(c, slug, host)),
    ('GET', r'projects/(?P<slug>[-\w]+)/vulnerabilities', 'Scanner findings (severity, open filters)',
     lambda r, c, slug, **k: svc.list_vulnerabilities(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/cves/(?P<cve_id>CVE-[0-9]{4}-[0-9]+|CVE-[A-Za-z0-9-]+)/path', 'One CVE from its publication to a decision on every host that runs '
     'its product: proven, ruled out (and why) or undecided (and the exact missing fact)', lambda r, c, slug, cve_id, **k: svc.get_cve_path(c, slug, cve_id)),
    ('GET', r'projects/(?P<slug>[-\w]+)/cves/(?P<cve_id>CVE-[0-9]{4}-[0-9]+|CVE-[A-Za-z0-9-]+)/decision', 'The recorded decision on one CVE in the project: what was already '
     'known, which fact is missing, the read, check or upstream template that gets it, or what to run on the host', lambda r, c, slug, cve_id, **k: svc.get_cve_decision(c, slug, cve_id)),
    ('GET', r'projects/(?P<slug>[-\w]+)/cve-decisions', 'The decisions on new and newly exploited CVEs, known exploited first (outcome, kev=1, present=1 filters), with the share of '
     'each outcome and the time it took', lambda r, c, slug, **k: svc.list_cve_decisions(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/matches', 'CVE-on-host matches, proven first (status, verdict, host, proof=proven|might_be_affected|ruled_out filters)',
     lambda r, c, slug, **k: svc.list_matches(c, slug, r.GET)),
    ('POST', r'projects/(?P<slug>[-\w]+)/matches/(?P<match_id>\d+)/validate',
     'Queue the owned match for bounded template checks and AI review',
     lambda r, c, slug, match_id, **k: (svc.validate_match_now(c, slug, int(match_id)), 202)),
    ('GET', r'projects/(?P<slug>[-\w]+)/matches/(?P<match_id>\d+)/validate/(?P<request_id>\d+)',
     'Read the queued, running, completed or failed state of one validation request',
     lambda r, c, slug, match_id, request_id, **k: svc.validation_request(c, slug, int(match_id), int(request_id))),
    ('PATCH', r'projects/(?P<slug>[-\w]+)/matches/(?P<match_id>\d+)', 'Set remediation status (open, in_progress, fixed, accepted_risk, false_positive), note (why; at most 2000 characters) and/or assignee (at least one of status/assignee)',
     lambda r, c, slug, match_id, **k: svc.update_match(c, slug, int(match_id), _body(r).get('status'), note=_body(r).get('note'), **_assignee_kw(_body(r)))),
    ('GET', r'projects/(?P<slug>[-\w]+)/triage', 'AI triage of every finding: classification, status and validation state (status=, classification=, validation=, kind=)',
     lambda r, c, slug, **k: svc.list_triage(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/findings/(?P<kind>match|vulnerability|route|hygiene)/(?P<finding_id>\d+)',
     'One finding in full: why it matters, how it was found, first and last seen with history, AI classification, remediation, every validation check with its exact command and result',
     lambda r, c, slug, kind, finding_id, **k: svc.finding_detail(c, slug, kind, int(finding_id))),
    ('PATCH', r'projects/(?P<slug>[-\w]+)/findings/(?P<kind>match|vulnerability|route|hygiene)/(?P<finding_id>\d+)',
     'Set remediation status (open, in_progress, fixed, accepted_risk, false_positive), note (why; at most 2000 characters, kept as the closure note with who and when) and/or assignee (at least one of status/assignee); a web route has no remediation workflow (400). Setting fixed queues a retest of the check that proved the finding (see GET .../retest)',
     lambda r, c, slug, kind, finding_id, **k: svc.update_finding_status(c, slug, kind, int(finding_id), _body(r).get('status'),
                                                                        note=_body(r).get('note'), **_assignee_kw(_body(r)))),
    ('POST', r'projects/(?P<slug>[-\w]+)/findings/status', 'Set the same remediation status and note on up to 200 findings at once (the note goes on each; false_positive closes like fixed); '
     "body {items: [{kind, id}, ...], status, note}; returns {updated, failed: [{kind, id, error}]}",
     lambda r, c, slug, **k: svc.bulk_update_finding_status(c, slug, _body(r).get('items'), *_need(_body(r), 'status'),
                                                             note=_body(r).get('note'))),
    ('POST', r'projects/(?P<slug>[-\w]+)/findings/(?P<kind>match|vulnerability|route|hygiene)/(?P<finding_id>\d+)/heat',
     'Re-rate one finding by hand: body {heat: fire|smoke|ice, reason} sets the heat a CVE match or scanner finding shows everywhere (lists, counts, '
     'host heat, reports, alerts), reason required (at most 1000 characters); {heat: null} clears it back to the derived heat. Audited; a match '
     'raised to fire is paged once. A hygiene finding or a web route has no heat (400). Answers {kind, id, heat, heat_reason, heat_override, changed}',
     lambda r, c, slug, kind, finding_id, **k: svc.set_finding_heat(c, slug, kind, int(finding_id), _body(r).get('heat'), _body(r).get('reason'))),
    ('POST', r'projects/(?P<slug>[-\w]+)/findings/heat', 'Re-rate up to 500 findings by hand at once with one heat and one reason; '
     "body {items: [{kind: match|vulnerability, id}, ...], heat: fire|smoke|ice or null to clear, reason}; each is audited on its own; returns {updated, unchanged, failed: [{kind, id, error}]}",
     lambda r, c, slug, **k: svc.bulk_set_finding_heat(c, slug, _body(r).get('items'), _body(r).get('heat'), _body(r).get('reason'))),
    ('GET', r'projects/(?P<slug>[-\w]+)/findings/(?P<kind>match|vulnerability|hygiene)/(?P<finding_id>\d+)/retest',
     'The retest of one finding marked fixed: {kind, id, status, retest: {state, label, text, at, sentinel, reason, can_retest}, history: [{id, status, '
     'outcome, reason, source, sentinel, checks, evidence, attempt, requested, finished, next_attempt, requested_by}]}. state is "" (not marked fixed), '
     'verifying (a retest is queued or running), verified_fixed (the check that proved it ran on a Sentinel and no longer reproduces it), still_reproduces '
     '(it does: the finding was reopened and the new exchange is its proof), not_verified (fixed, not verified: no Sentinel, host did not answer, check '
     'failed; tried again with back-off, at most daily) or no_check (marked fixed, cannot be re-checked automatically: no stored check or evidence)',
     lambda r, c, slug, kind, finding_id, **k: svc.get_finding_retest(c, slug, kind, int(finding_id))),
    ('POST', r'projects/(?P<slug>[-\w]+)/findings/(?P<kind>match|vulnerability|hygiene)/(?P<finding_id>\d+)/retest',
     'Retest now: run again, on a Sentinel, the check that proved a finding marked fixed (marking it fixed already does this once). 400 unless the finding '
     'is fixed; one already being retested is not queued twice; one with no check to repeat answers state no_check. Answers what GET answers, plus queued, '
     'with status 202. Same permissions as changing the status; nothing runs on the server',
     lambda r, c, slug, kind, finding_id, **k: (svc.start_finding_retest(c, slug, kind, int(finding_id)), 202)),
    ('POST', r'projects/(?P<slug>[-\w]+)/findings/(?P<kind>match|vulnerability|route|hygiene)/(?P<finding_id>\d+)/retriage',
     'Look at a finding again; CVE matches use the bounded per-match validation queue',
     lambda r, c, slug, kind, finding_id, **k: (svc.retriage_finding(c, slug, kind, int(finding_id)), 202)),
    ('GET', r'projects/(?P<slug>[-\w]+)/findings/(?P<kind>match|vulnerability|hygiene)/(?P<finding_id>\d+)/comments',
     'Every comment on one finding, oldest first',
     lambda r, c, slug, kind, finding_id, **k: svc.list_finding_comments(c, slug, kind, int(finding_id), r.GET)),
    ('POST', r'projects/(?P<slug>[-\w]+)/findings/(?P<kind>match|vulnerability|hygiene)/(?P<finding_id>\d+)/comments',
     'Add a comment or a note to one finding; body {text, observation (optional: confirmed, not_reproduced, false_positive, fixed_verified, '
     'needs_more_info or info), evidence (optional text, at most 4,000 characters)}',
     # text's own validation happens inside add_finding_comment, after its project gate: a body-shaped _need() here would
     # run before that gate and 400 on a missing field before an _all/unknown-project caller ever gets its own real error.
     lambda r, c, slug, kind, finding_id, **k: (svc.add_finding_comment(c, slug, kind, int(finding_id), _body(r).get('text'), _body(r).get('observation'),
                                                                         _body(r).get('evidence'), _source(c)), 201)),
    ('GET', r'projects/(?P<slug>[-\w]+)/findings/(?P<kind>match|vulnerability|hygiene)/(?P<finding_id>\d+)/audit',
     "One finding's audit trail (status, assignee and comment events, newest first), each with who, when, and before/after",
     lambda r, c, slug, kind, finding_id, **k: svc.finding_audit(c, slug, kind, int(finding_id), r.GET)),
    ('POST', r'projects/(?P<slug>[-\w]+)/reports', 'Queue a report of the project, or of one host; body {kind: findings (default) or hosts, format: pdf (default) or csv, host (findings reports only), include_closed}. Open findings only unless include_closed. Answers 202 with the report id and a status_url to poll; a read, so a read-only token may ask',
     lambda r, c, slug, **k: reports.export_report(c, slug, _body(r))),
    ('GET', r'projects/(?P<slug>[-\w]+)/reports/(?P<token>[-\w]+)', 'The state of a report you asked for: queued, running, done (with download_url), failed or expired',
     lambda r, c, slug, token, **k: reports.report_status(c, slug, token)),
    ('GET', r'projects/(?P<slug>[-\w]+)/reports/(?P<token>[-\w]+)/download', 'Download a finished report as application/pdf or text/csv (only the user who asked, until it expires, 24 hours by default)',
     lambda r, c, slug, token, **k: reports.report_download(c, slug, token)),
    ('POST', r'orgs/(?P<org>[-\w]+)/reports', 'Queue a report of every project of the organization that you can read; body {kind: findings (default) or hosts, format: pdf (default) or csv, include_closed}. A person added to only some of its projects gets a report of those, and the cover says so. Answers 202 with the report id and a status_url to poll (200 when the same report is already being made); a read, so a read-only token may ask',
     lambda r, c, org, **k: reports.export_org_report(c, org, _body(r))),
    ('GET', r'orgs/(?P<org>[-\w]+)/reports/(?P<token>[-\w]+)', 'The state of an organization report you asked for: queued, running, done (with download_url), failed or expired',
     lambda r, c, org, token, **k: reports.report_status(c, None, token, org=org)),
    ('GET', r'orgs/(?P<org>[-\w]+)/reports/(?P<token>[-\w]+)/download', 'Download a finished organization report as application/pdf or text/csv (only the user who asked, until it expires)',
     lambda r, c, org, token, **k: reports.report_download(c, None, token, org=org)),
    ('GET', r'reporting/scopes', 'What the Reporting page offers: every organization and project you can report on ({kind, slug, name, projects, whole for an organization; org, role for a project}, each with can_subscribe and can_view_subscriptions), your account email, whether outgoing mail is set up (mail_ready) and the email report limits',
     lambda r, c, **k: reports.list_report_scopes(c, r.GET)),
    ('GET', r'report-subscriptions', 'Email reports you can see, optionally for one scope (?project=slug or ?org=slug): name, scope, recipients, schedule, next send, last result. With a scope named, can_create says whether you may add one. Also the limits and whether outgoing mail is set up',
     lambda r, c, **k: subscriptions.list_subscriptions(c, r.GET)),
    ('POST', r'report-subscriptions', 'Create an email report of a project (project) or a whole organization (org): {name, recipients (1 to 10), cadence: weekly|monthly, weekday 0-6, day_of_month 1-28, send_time HH:MM on the quarter hour, timezone, attach: none|pdf|csv, enabled}. A project needs a write role; an organization an Org Admin or App Admin',
     lambda r, c, **k: subscriptions.create_subscription(c, _body(r))),
    ('GET', r'report-subscriptions/(?P<subscription_id>\d+)', 'One email report',
     lambda r, c, subscription_id, **k: subscriptions.get_subscription(c, int(subscription_id))),
    ('PATCH', r'report-subscriptions/(?P<subscription_id>\d+)', 'Change an email report (any subset of the create fields except the scope; enabled false pauses it; confirm_opted_out adds back an address that unsubscribed). Saving makes you the owner: it then runs with your access',
     lambda r, c, subscription_id, **k: subscriptions.update_subscription(c, int(subscription_id), _body(r))),
    ('DELETE', r'report-subscriptions/(?P<subscription_id>\d+)', 'Delete an email report and its delivery history',
     lambda r, c, subscription_id, **k: subscriptions.delete_subscription(c, int(subscription_id))),
    ('POST', r'report-subscriptions/(?P<subscription_id>\d+)/test', 'Queue one test email of the report to your own address (at most one a minute per report and ten an hour); 409 when outgoing mail is not set up',
     lambda r, c, subscription_id, **k: subscriptions.test_subscription(c, int(subscription_id))),
    ('GET', r'report-subscriptions/(?P<subscription_id>\d+)/preview', 'The email as it would be made now (?format=html, text or json): html is a page with its own policy for framing; text and json give {subject, text, digest}',
     lambda r, c, subscription_id, **k: subscriptions.preview_subscription(c, int(subscription_id), r.GET)),
    ('GET', r'report-subscriptions/(?P<subscription_id>\d+)/deliveries', 'The last 20 emails of the report: period, status, per-recipient result, attachment',
     lambda r, c, subscription_id, **k: subscriptions.list_deliveries(c, int(subscription_id))),
    ('GET', r'reporting/digest-preview', 'The email for unsaved settings: ?project= or ?org=, ?cadence=weekly|monthly, ?timezone=, ?format=html|text|json',
     lambda r, c, **k: subscriptions.digest_preview(c, r.GET)),
    ('GET', r'reporting/threats', "This period's most important vulnerabilities for ?project=slug or ?org=slug, as the email reports show them: only the Zero Wire briefings, known exploited additions (CISA or VulnCheck) and new critical CVEs that affect a host of that scope, ordered by real risk, each with {source: zero_wire|kev|critical, tier, title, hosts, host_total, action, summary, detail, link, badges, cve_ids, fixed_in, impact_line, matched, confirmed, product_only} (host counts are distinct machines); empty is the sentence to show when none does. ?days=1..31 (default 7) or ?cadence=weekly|monthly sets the period ending now",
     lambda r, c, **k: reports.get_threats(c, r.GET)),
    ('GET', r'reporting/zero-wire', 'Whether the Zero Wire briefings are on; for an App Admin also when they were last read and why a read failed',
     lambda r, c, **k: reports.get_zero_wire(c, r.GET)),
    ('PUT', r'reporting/zero-wire', 'An App Admin switches the Zero Wire briefings on or off ({enabled: boolean}) in the web interface; a token is refused',
     lambda r, c, **k: reports.set_zero_wire(c, _body(r))),
    ('GET', r'reporting/reports', 'The reports you asked for that have not expired, newest first (at most 20), each as the state of GET projects/{slug}/reports/{id}',
     lambda r, c, **k: reports.list_my_reports(c, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/settings', "The project's settings: sla_days (days to fix per severity: critical, high, medium, low) and the defaults, the host inventory policy, host_review_mode and emergency_email {enabled, recipients, opted_out, mail_ready}",
     lambda r, c, slug, **k: svc.get_project_settings(c, slug)),
    ('PUT', r'projects/(?P<slug>[-\w]+)/settings', "Change the project's settings; sla_days is a partial update, a severity set to null goes back to its default; host_review_mode; inventory {create_hosts, stale_days}; emergency_email {enabled, recipients, confirm_opted_out}. A token (any API token or MCP call) may only lower host_review_mode, cannot switch create_hosts on, and may switch emergency emails off or remove an address but never switch them on or add one",
     lambda r, c, slug, **k: svc.set_project_settings(c, slug, _body(r))),
    ('GET', r'projects/(?P<slug>[-\w]+)/members', "The project's members, for an assignee picker",
     lambda r, c, slug, **k: svc.list_members(c, slug, r.GET)),
    ('GET', r'projects/(?P<slug>[-\w]+)/work', 'Remediation work for your registered assets',
     lambda r, c, slug, **k: svc.work_items(c, slug, r.GET)),
    ('GET', r'assets', 'Assets registered on this token', lambda r, c, **k: {'assets': c.token.assets if c.token else []}),
    ('PUT', r'assets', 'Register hosts/IPs/CIDRs this token is responsible for',
     lambda r, c, **k: svc.register_assets(c, _body(r).get('assets'))),
    ('GET', r'agent', 'The agent registered on this token: scope, capabilities, open assignments', lambda r, c, **k: broker.my_agent(c)),
    ('PUT', r'agent', 'Register or update this token\'s agent: {name, kind, scope: {orgs, projects, hosts}, capabilities, os, tools, max_concurrent}',
     _register_agent),
    ('DELETE', r'agent', 'Unregister this token\'s agent and hand its tasks back', lambda r, c, **k: broker.unregister(c)),
    ('POST', r'agent/heartbeat', 'Say the agent is alive; extends the leases of its running tasks', lambda r, c, **k: broker.heartbeat(c, _body(r))),
    ('GET', r'agent/assignments', 'Tasks leased to this agent (?status= for others)', lambda r, c, **k: broker.my_assignments(c, r.GET)),
    ('POST', r'agent/tasks/next', 'Lease the best eligible task, or none; body {wait: seconds up to 20, kinds: [validate, remediate]}',
     lambda r, c, **k: broker.next_task(c, _body(r))),
    ('GET', r'agent/tasks/(?P<task_id>\d+)', 'One of your tasks with its payload', lambda r, c, task_id, **k: broker.get_task(c, task_id)),
    ('POST', r'agent/tasks/(?P<task_id>\d+)/accept', 'Accept a leased task and start work', lambda r, c, task_id, **k: broker.accept_task(c, task_id)),
    ('POST', r'agent/tasks/(?P<task_id>\d+)/result', 'Report the outcome of a task: {outcome, summary, checks: [{id, result, output}], retryable}',
     lambda r, c, task_id, **k: broker.report_result(c, task_id, _body(r))),
    ('POST', r'agent/tasks/(?P<task_id>\d+)/release', 'Give a task back to the queue; body {reason}',
     lambda r, c, task_id, **k: broker.release_task(c, task_id, _body(r).get('reason', ''))),
    ('GET', r'agents', 'Agents of your users and your own (administrators see their organizations\' agents); a Sentinel row carries slots {max, in_use, free, by_kind}', lambda r, c, **k: broker.list_agents(c, r.GET)),
    ('GET', r'agents/(?P<agent_id>\d+)', 'One agent with its recent tasks; a Sentinel also has kinds {kind: {declared, effective, mode, source, cap, held, state, note}}, the capability policy per task kind', lambda r, c, agent_id, **k: broker.get_agent(c, agent_id)),
    ('PATCH', r'agents/(?P<agent_id>\d+)', 'Administrator: set status (active, suspended, revoked), note and/or limits {capabilities, projects, max_concurrent}; for a Sentinel also settings {name, network, profile, kinds: {kind: {mode: allow|deny|prefer, max_concurrent: 1-10|null}|null} (the capability policy, merged per kind; only a kind the Sentinel declares can be allowed or preferred), disabled_kinds (the older list: each kind is deny), max_concurrent, self_update: off|manual|automatic, discovery_keys: true|false (false: never send this Sentinel a project\'s discovery API keys; set from here only)} (null restores the provisioned grant for network and hands other settings back to the Sentinel) and update: "now" (refused while self_update is off). A token (any API token or MCP call) may suspend, revoke and narrow, never approve, reinstate or widen',
     lambda r, c, agent_id, **k: broker.update_agent(c, agent_id, _body(r))),
    ('DELETE', r'agents/(?P<agent_id>\d+)', 'Administrator: delete a revoked agent and revoke its API token, so it no longer holds back its user\'s new agents; {deleted, id, token_revoked, released_tasks, still_held: [{id, name}]} (agents it held stay suspended until reinstated); 409 unless revoked',
     lambda r, c, agent_id, **k: broker.delete_agent(c, agent_id)),
    ('GET', r'sentinels/defaults', 'Instance-wide Sentinel defaults: {self_update: off|manual|automatic|null, effective_self_update, follows_instance, builtin_kinds, builtin_kinds_is_shipped, external_kinds, changed_by, changed_at}; each applies to every Sentinel with no value of its own (self_update null follows the instance\'s Automatic or Manual update choice; builtin_kinds and external_kinds are the capability policy {kind: {mode, max_concurrent}} for the built-in scanner and for every other Sentinel, OpenVAS denied on the built-in one until changed)',
     lambda r, c, **k: sentinel_settings.get_defaults()),
    ('PUT', r'sentinels/defaults', 'App Admin: set any of the instance-wide Sentinel defaults {self_update: off|manual|automatic|null, builtin_kinds: {kind: {mode: allow|deny|prefer, max_concurrent}}|null (null restores the shipped one), external_kinds: {...}|null}; the two kind maps replace the whole map. A token (any API token or MCP call) may only narrow: self_update off or manual, a kind denied or its cap lowered',
     lambda r, c, **k: (svc.require_write_token(c), sentinel_settings.set_defaults(c.user, _body(r), via_agent=c.token is not None))[1]),
    ('GET', r'tuning', 'App Admin: auto-tuning of the configMaxxing throughput settings: mode (off|suggest|auto, default auto) and effective_mode (off when CVENGINE_AUTOTUNE=0), the AI advisor (enabled, provider, used_today, cap), the tuned numbers, the pinned settings (saved by a person) with who saved them, the managed settings with their range and step, the last run (per setting: value and why_not_raised) and the last ten decisions',
     lambda r, c, **k: tuning.get_status(c)),
    ('GET', r'tuning/decisions', 'App Admin: auto-tuning decisions, newest first (?setting=, ?outcome=helped|no_effect|regressed|unknown|reverted|pending, ?source=, limit up to 200, offset): old_value, new_value, source (controller|ai|person|agent), action, applied, pressure, reason, resolution, outcome with outcome_detail and baseline, verify_at, alerts (the open alerts it answered), undoes, can_apply, can_revert',
     lambda r, c, **k: tuning.list_decisions(c, r.GET)),
    ('GET', r'tuning/report', 'App Admin: the maintainer report, the last 24 hours in one bounded answer: the tuning mode and what is pinned, a summary of the signals (memory, queues, Sentinels, AI spend), the open alerts (stale marked, with the decision that answered each), and the decisions with their outcomes. Instance health only: no host or tenant data',
     lambda r, c, **k: tuning.get_maintainer_report(c)),
    ('GET', r'technology-coverage', 'App Admin, read-only: how the technology names on the current hosts connect to the CVE catalog (cveFeed.tech_coverage): unmatched names with their hosts and near products, unversioned names ranked by CVE count, ambiguous names that reach more than one vendor, and services (CDN, hosting, analytics names that are not software); ?project= narrows to one project, ?limit= (default 50, at most 500) caps each list',
     lambda r, c, **k: tech_coverage_api.technology_coverage(c, r.GET)),
    ('PUT', r'tuning/mode', 'App Admin: {mode: off|suggest|auto} and/or {advisor: true|false}; leaving auto drops the tuned numbers at once (saved, environment or default values apply again). A token (any API token or MCP call) may only lower the mode and switch the advisor off',
     lambda r, c, **k: tuning.set_mode(c, _body(r))),
    ('POST', r'tuning/decisions/(?P<decision_id>\d+)/apply', 'App Admin, signed in as a person (an API token is refused with 403): apply a recommendation (mode auto: it becomes the tuned number; otherwise it is saved as your value, which pins the setting); 409 when the setting changed since',
     lambda r, c, decision_id, **k: tuning.apply_decision(c, decision_id)),
    ('POST', r'tuning/decisions/(?P<decision_id>\d+)/revert', 'App Admin, signed in as a person (an API token is refused with 403): revert the newest applied change of a setting (its layer gets back exactly what it held; no raise of that setting for 24 hours)',
     lambda r, c, decision_id, **k: tuning.revert_decision(c, decision_id)),
    ('POST', r'tuning/release', 'App Admin, signed in as a person (an API token is refused with 403), mode auto: {setting}: remove the saved value that pins a setting and hand the same number to the tuner',
     lambda r, c, **k: tuning.release(c, _body(r).get('setting'))),
    ('GET', r'sentinels/dispatch', 'How long scan work waits for Sentinels, in seconds: claim_seconds (for a Sentinel with a free slot), queue_seconds (for a slot to free up when every live Sentinel is at its limit), completion_seconds per kind (counted from the claim) plus per_target_seconds for each target beyond the first, and lease_seconds; read only (instance settings CVENGINE_SENTINEL_CLAIM_TIMEOUT, _QUEUE_TIMEOUT, _DISPATCH_TIMEOUT)',
     lambda r, c, **k: sentinel_dispatch.budgets()),
    ('GET', r'projects/(?P<slug>[-\w]+)/agent-tasks', 'Validation and remediation work for agents (status, kind, agent_id, host)',
     lambda r, c, slug, **k: broker.list_tasks(c, slug, r.GET)),
    ('POST', r'projects/(?P<slug>[-\w]+)/agent-tasks', 'Queue work for agents: body {kind: validate|remediate, match_ids or tier/host, mode}',
     _queue_agent_work),
    ('GET', r'projects/(?P<slug>[-\w]+)/agent-tasks/unassignable', 'Queued work no live agent can take, each with the reason',
     lambda r, c, slug, **k: broker.list_unassignable(c, slug, r.GET)),
    ('POST', r'projects/(?P<slug>[-\w]+)/agent-tasks/(?P<task_id>\d+)/cancel', 'Cancel queued or leased agent work',
     lambda r, c, slug, task_id, **k: broker.cancel_task(c, slug, task_id)),
    ('GET', r'reviewer/config', 'AI reviewer token only (docs/AI-REVIEWER.md): whether the reviewer may work, the provider, base URL, key and model of each job (review, ops), the daily cap and what is left of it, whether the operations job is due, and the allowed verdicts, confidences and reason codes',
     lambda r, c, **k: reviewer_api.config(r, c)),
    ('GET', r'reviewer/findings/next', 'AI reviewer token only: up to ?limit= (at most 25) review packets of open findings not yet reviewed in their current state, each leased for 15 minutes: {packets: [{ref, review_key, kind, trusted: {...}, untrusted: {...}}]}',
     lambda r, c, **k: reviewer_api.next_findings(r, c)),
    ('POST', r'reviewer/findings/(?P<ref>t\d{1,12})/verdict', 'AI reviewer token only: one verdict {review_key, verdict, confidence, reason_code, note, whole_note (the note before it was cut), model, usage: {input_tokens, output_tokens}}; answers {outcome: closed|recorded|disputed|held, reason, review_id}, 409 when the finding or its host changed since the packet or it already has a verdict, 429 at the daily cap, 413 over 4 KB; the same report again answers the same and adds no row',
     lambda r, c, ref, **k: reviewer_api.verdict(r, c, ref, _body(r))),
    ('POST', r'reviewer/findings/(?P<ref>t\d{1,12})/refusal', 'AI reviewer token only: the model gave no usable answer for one finding {review_key, category, model} (refused, empty, cut off twice, outside the schema); recorded with no verdict, counted against the daily cap, and the finding is not handed out again until its host changes or 24 hours pass; answers {outcome: refused, reason, review_id}, 409 when the finding or its host changed since the packet',
     lambda r, c, ref, **k: reviewer_api.refusal(r, c, ref, _body(r) if len(r.body or b'') <= reviewer_api.MAX_REFUSAL_BODY else None)),
    ('GET', r'reviewer/ops/snapshot', 'AI reviewer token only: the operations checks {checks: [{code, state, severity, title, detail, facts, actions}], actions}; ?templates_release= and templates_published_at= pass the newest nuclei-templates release',
     lambda r, c, **k: reviewer_api.ops_snapshot(r, c)),
    ('POST', r'reviewer/ops/report', 'AI reviewer token only: the operations job\'s report {alerts: [{code, severity, diagnosis}], actions: [feed_sentinels], tuning: [{setting, value, reason, alert}] (optional, at most two, judged against what may be proposed now) with snapshot_id (the id the snapshot carried; proposals of a report without one the server made are held), model, templates_release}; an action runs only when a current check offers it',
     lambda r, c, **k: reviewer_api.ops_report(r, c, _body(r))),
    ('POST', r'reviewer/usage', 'AI reviewer token only: one report of a model call the container made for its own two jobs {stage: finding_review|operations_check, provider, model, status: succeeded|failed, category, stop_reason, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, duration_ms}; recorded as AI usage under that stage, counts and outcome only',
     lambda r, c, **k: reviewer_api.usage(r, c, _body(r))),
    ('GET', r'reviewer/jobs/next', 'AI reviewer token only (docs/AI-REVIEWER.md): up to ?limit= (at most 20) of the pipeline\'s queued AI jobs (triage and the other stages), each leased to the container with a fresh lease token: {jobs: [{id, kind, stage, attempt, lease, system, parts: [{text} | {fence, data}], schema, options, image?}]}; none while no provider is configured, CVENGINE_REVIEWER=0 or scanning is paused',
     lambda r, c, **k: reviewer_api.next_jobs(r, c)),
    ('POST', r'reviewer/jobs/(?P<job_id>\d{1,12})/result', 'AI reviewer token only: the answer to one leased job {lease, text | error (a failure category), provider, model, calls: [{status, category, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, duration_ms, model, actual_model}]}; answers {accepted: true} (the server checks and applies it in the background), 409 when the lease is not the job\'s current one',
     lambda r, c, job_id, **k: reviewer_api.job_result(r, c, job_id, _body(r))),
    ('POST', r'sentinels/bootstrap', 'A Sentinel\'s first call: trade a one-time enrollment secret (from the project\'s sentinels/enroll) for its own API token and Agent row (kind=scanner), pre-scoped to what the secret was generated for; body {enrollment_token, name, capabilities, os, tools, max_concurrent}. No bearer token needed; the token is returned once',
     _sentinel_bootstrap),
    ('GET', r'sentinel', 'The Sentinel registered on this token: scope, capabilities, open assignments', lambda r, c, **k: sentinels.identity(c)),
    ('PUT', r'sentinel', 'Register or update this token\'s Sentinel (kind is always scanner): {name, scope: {orgs, projects, hosts}, capabilities: [nmap, naabu, nuclei_light, nuclei_targeted, nuclei_deep, testssl, nmap_udp, wpscan, wpscan_thorough, openvas, discover, waf, secrets_scan, source_scan], os, tools, max_concurrent}',
     _register_sentinel),
    ('DELETE', r'sentinel', 'Unregister this token\'s Sentinel and hand its tasks back', lambda r, c, **k: sentinels.unregister(c)),
    ('POST', r'sentinel/heartbeat', 'Say the Sentinel is alive; extends the leases of its running tasks (same call as agent/heartbeat). Optional {running: [task ids]}: its own tasks accepted over 120 seconds ago and not listed are ended as expired',
     lambda r, c, **k: sentinels.heartbeat(c, _body(r))),
    ('GET', r'sentinel/secret-rules/bundle', 'Sentinel token only: the built-in and the instance\'s custom secret rules as Kingfisher YAML (application/yaml, ETag = the sha256 in quotes, If-None-Match answers 304; 404 when there are none)',
     lambda r, c, **k: secrets_api.rules_bundle_response(c, r.headers.get('If-None-Match'))),
    ('GET', r'secrets/rules', 'App Admin: the secrets scan\'s custom rules and skip lists {rules_yaml, rule_ids, builtin_rule_ids, skip_words, skip_regex, bundle_sha256, updated_at}',
     lambda r, c, **k: secrets_api.secret_rules(c)),
    ('PUT', r'secrets/rules', 'App Admin: change {rules_yaml, skip_words, skip_regex} (each optional). Rules may have only name, id (custom.*), pattern, min_entropy, confidence, keywords, examples: never a validation. Audited',
     lambda r, c, **k: secrets_api.set_secret_rules(c, _body(r))),
    ('POST', r'sentinel/tasks/next', 'Lease the best eligible SentinelTask, or none; body {wait: seconds up to 20, kinds: [nmap, naabu, nuclei_light, nuclei_targeted, nuclei_deep, testssl, nmap_udp, wpscan, wpscan_thorough, openvas, discover, waf, bbot_discovery, secrets_scan, source_scan]}',
     lambda r, c, **k: sentinels.next_task(c, _body(r))),
    ('GET', r'sentinel/tasks/(?P<task_id>\d+)', 'One of your SentinelTasks with its target', lambda r, c, task_id, **k: sentinels.get_task(c, task_id)),
    ('GET', r'sentinel/tasks/(?P<task_id>\d+)/check', 'Sentinel token only: the hash and mode of the AI-written check (nuclei_validate) the server approves for a task you hold (claimed or running): {task_id, template_sha256, mode}. Asked apart from the task, so a check is run only when the text the Sentinel was handed hashes to what the server approves now; 404 for any other task, a changed or no longer approved check (audited as sentinel.check.refused)',
     lambda r, c, task_id, **k: sentinels.approved_check(c, task_id)),
    ('GET', r'sentinel/tasks/(?P<task_id>\d+)/upload', 'Sentinel token only: the archive a person uploaded to the connected source of a source_scan task you hold (claimed or running), as application/octet-stream; check it against the task\'s upload.sha256. Audited',
     lambda r, c, task_id, **k: sentinels.get_upload(c, task_id)),
    ('POST', r'sentinel/tasks/(?P<task_id>\d+)/accept', 'Accept a leased SentinelTask and start work', lambda r, c, task_id, **k: sentinels.accept_task(c, task_id)),
    ('POST', r'sentinel/tasks/(?P<task_id>\d+)/result', 'Report the outcome of a SentinelTask: {outcome: done|error, ...the typed result fields for its kind, or error}',
     lambda r, c, task_id, **k: sentinels.report_result(c, task_id, _body(r))),
    ('POST', r'sentinel/tasks/(?P<task_id>\d+)/partial', 'One numbered batch of partial results of a streamed SentinelTask it is running (bbot_discovery, contract version 3): {seq, ...the lists of $defs/partials/<kind>}. Answers {accepted, duplicate, seq}: a batch at or below the last one taken is a duplicate and stored once, any other seq than the next is a 409. A 409 also means stop the run (canceled, expired or its scan stopped); a 429 means send it again shortly',
     lambda r, c, task_id, **k: sentinel_stream.report_partial(c, task_id, _body(r))),
    ('POST', r'sentinel/tasks/(?P<task_id>\d+)/secret', 'The built-in scanner (stored sign-ins); for a signed-in nuclei or route_probe_signed task, an external Sentinel that reports info.features secret_read_external, whose enrolling user is an App Admin or the project\'s organization admin, for a stored sign-in whose owner switched allow_external_sentinels on; or, for a bbot_discovery task only, an own Sentinel that reports info.features bbot_keys, has not opted out and is allowed by the instance setting (403 for any other caller): the decrypted stored credential of one signed-in SentinelTask it holds (claimed or running), once: {credential: {headers, cookie, target, host, origins, allow_untrusted_certificate, expires_at, revision}, task_id}, or for a bbot_discovery task {bbot_config: {modules: {...}}, task_id} (the project\'s API keys for bbot modules), or for a source_scan task of the built-in scanner {source_credential: {field: value}, task_id} (the connected source\'s credential: a GitHub App installation token minted for the task, an AWS session of its read-only role, or its stored read-only token, SAS or key), Cache-Control: no-store. A second read is a 409. Audited as sentinel.secret.read',
     lambda r, c, task_id, **k: sentinels.read_secret(c, task_id)),
    ('POST', r'sentinel/tasks/(?P<task_id>\d+)/release', 'Give a SentinelTask back to the queue; body {reason}',
     lambda r, c, task_id, **k: sentinels.release_task(c, task_id, _body(r).get('reason', ''))),
    ('GET', r'projects/(?P<slug>[-\w]+)/sentinels/enroll', 'An org admin or App Admin generates a one-time enrollment secret scoped to this project, for a Sentinel\'s first bootstrap call: {enrollment_token, server_url, expires_at, scope: "project"}. ?format=blob also returns the same payload base64-packaged as one opaque {blob} string for CVENGINE_SENTINEL_BLOB, with ready-to-run setup steps; &network=external|internal and &profile=full|light (default external, full) choose the .env lines in them',
     _sentinel_enroll),
    ('POST', r'projects/(?P<slug>[-\w]+)/sentinels/enroll', 'Same as GET: generates a fresh one-time enrollment secret for this project. A token (any API token or MCP call) may only make an external one (network internal is for a person)',
     _sentinel_enroll),
    ('GET', r'orgs/(?P<org>[-\w]+)/sentinels/enroll', 'An admin of this organization, or an App Admin, generates a one-time enrollment secret that scopes a Sentinel to every project of the organization, present and future: {enrollment_token, server_url, expires_at, scope: "org"}. ?format=blob also returns {blob} for CVENGINE_SENTINEL_BLOB',
     _sentinel_org_enroll),
    ('POST', r'orgs/(?P<org>[-\w]+)/sentinels/enroll', 'Same as GET: generates a fresh one-time enrollment secret for this organization. A token (any API token or MCP call) may only make an external one (network internal is for a person)',
     _sentinel_org_enroll),
    ('GET', r'sentinels/live', 'What every Sentinel you manage is doing right now: {server_time, queued, results: [{name, builtin, state: working|idle|offline|pending|suspended, last_seen, current: [task], recent: [task], stats}]}',
     lambda r, c, **k: sentinels.live_overview(c)),
    ('GET', r'sentinels/enroll', 'App Admin only: a one-time enrollment secret that scopes a Sentinel to every organization and project on this instance, present and future: {enrollment_token, server_url, expires_at, scope: "instance"}. ?format=blob also returns {blob} for CVENGINE_SENTINEL_BLOB',
     _sentinel_instance_enroll),
    ('POST', r'sentinels/enroll', 'Same as GET: generates a fresh instance-wide one-time enrollment secret. A token (any API token or MCP call) may only make an external one (network internal is for a person)',
     _sentinel_instance_enroll),
    ('GET', r'projects/(?P<slug>[-\w]+)/sentinels', 'The Sentinels whose scope covers this project (direct, via its organization or instance-wide) with status, liveness, capabilities and this project\'s task counts; {project, results: [...]}',
     lambda r, c, slug, **k: (svc.get_one_project(c, slug), sentinels.list_project_sentinels(c, slug))[1]),  # one project: _all is a 400
    ('GET', r'projects/(?P<slug>[-\w]+)/sentinel-tasks', 'Scan-stage work dispatched to Sentinels for this project (status, kind, agent_id, scan_id)',
     lambda r, c, slug, **k: sentinels.list_tasks(c, slug, r.GET)),
    ('POST', r'projects/(?P<slug>[-\w]+)/sentinel-tasks/(?P<task_id>\d+)/cancel', 'Cancel a queued or leased SentinelTask',
     lambda r, c, slug, task_id, **k: sentinels.cancel_task(c, slug, task_id)),
    ('GET', r'tokens', 'Your API tokens (session only)', tokens_list),
    ('POST', r'tokens', 'Create an API token (session only); body {name, read_only} or {name, scope: "inventory", project} for a host reporter token that can only post that project\'s inventory, or {name, scope: "findings", read_only} for an integration token that can only read findings and hosts and set remediation status and notes', tokens_create),
    ('DELETE', r'tokens/(?P<token_id>\d+)', 'Revoke a token (session only)', tokens_revoke),
]
NO_TOKEN_ROUTES = ('sentinels/bootstrap',)  # authenticated by their own one-time secret, not a bearer token
MAX_ID_DIGITS = 18  # an id in a path longer than this cannot exist (the keys are 64-bit)
READ_ONLY_POSTS =re.compile(r'^(projects|orgs)/[-\w]+/reports$')  # asking for a report changes nothing a read-only token protects
SELF_GATED_POSTS = re.compile(r'^sentinel/tasks/\d+/secret$')  # refuses a read-only token itself, so that the refusal is audited (sentinel_broker.read_secret)
COMPILED = [(m, re.compile(f'^{pat}/?$'), summary, fn) for m, pat, summary, fn in ROUTES]
# (method, regex, template) for the REST call log (agentapi.api_log): the route a request took, never the path as sent
TEMPLATES = [(m, regex, api_log.template_of(pat)) for (m, regex, _, _), (_, pat, _, _) in zip(COMPILED, ROUTES)]


def openapi_spec():
    paths = {}
    for method, pattern, summary, _ in ROUTES:
        names = re.findall(r'\(\?P<(\w+)>', pattern)
        path = '/api/v1/' + re.sub(r'\(\?P<(\w+)>[^)]*\)', r'{\1}', pattern)
        operation = {'summary': summary, 'responses': {'200': {'description': 'OK'}}}
        if names:  # OpenAPI 3 wants every path template variable declared
            operation['parameters'] = [{'name': n, 'in': 'path', 'required': True, 'schema': {'type': 'string'}} for n in names]
        if pattern in NO_TOKEN_ROUTES:
            operation['security'] = []
        paths.setdefault(path, {})[method.lower()] = operation
    return {'openapi': '3.0.3', 'info': {'title': 'CVEngine API', 'version': '1'},
            'components': {'securitySchemes': {'bearer': {'type': 'http', 'scheme': 'bearer'}}},
            'security': [{'bearer': []}], 'paths': paths}


# Polled lists that answer a conditional request: the same list gets a 304 and no body (the live pages poll these every few seconds, and the browser
# then skips the redraw). The ETag is a token of the body without the clocks in it (they move every second and mean nothing: the page counts the time
# from the dates it already holds). The work behind the list is not saved; what a 304 saves is the transfer, the parse and the redraw.
ETAG_ROUTES = re.compile(r'^(sentinels/live|projects/[-\w]+/scans)$')
CLOCK_FIELDS = {'server_time', 'seconds_since_seen'}


LIVE_304_SECONDS = 10  # how long a poll that names the ETag of the last Sentinels page answer is taken to still be current: the 304 then costs no work at all


def _live_304_key(request, ctx):
    return f'cve:live304:{ctx.user.pk}:{getattr(ctx.token, "pk", 0)}:{getattr(ctx.org, "pk", 0)}'


def _live_304(request, ctx, path):
    """A ``304`` for a Sentinels page poll that names the ETag this viewer was last given less than ``LIVE_304_SECONDS`` ago, without building the page
    (the page is built for the answer that changes, never to find out that nothing did). Only the display: whatever a person may do about a Sentinel is
    checked by the call that does it."""
    if request.method != 'GET' or path != 'sentinels/live' or not request.META.get('HTTP_IF_NONE_MATCH'):
        return None
    from django.http import HttpResponseNotModified
    from cveFeed import snapshot_cache
    try:
        entry = cache.get(_live_304_key(request, ctx))
    except Exception:  # noqa: BLE001 - an unreadable cache is a page built as usual
        return None
    if not isinstance(entry, dict) or time.time() - entry['at'] >= LIVE_304_SECONDS or not snapshot_cache.matches(request, entry['etag']):
        return None
    response = HttpResponseNotModified()
    response['ETag'] = f'"{entry["etag"]}"'
    response['Cache-Control'] = 'private, no-cache'
    return response


def _without_clocks(value):
    if isinstance(value, dict):
        return {k: _without_clocks(v) for k, v in value.items() if k not in CLOCK_FIELDS}
    if isinstance(value, list):
        return [_without_clocks(v) for v in value]
    return value


# Not csrf_exempt: bearer-token requests are exempted by AgentTokenMiddleware, session ones stay CSRF-checked.
def dispatch(request, path):
    path = path.strip('/')
    if path == 'openapi.json':
        return JsonResponse(openapi_spec())
    ctx = Ctx(user=request.user, token=getattr(request, 'api_token', None), org=roles.scope_org(request))
    allowed = []
    for index, (method, regex, _, fn) in enumerate(COMPILED):
        match = regex.match(path)
        if not match:
            continue
        allowed.append(method)
        if method != request.method:
            continue
        request.api_route = TEMPLATES[index][2]  # the REST call log keeps the template, not the path
        if '/projects/{slug}' in request.api_route:  # and the project it named, for a legal hold on that project (cveFeed.legal_holds)
            request.api_project = str(match.groupdict().get('slug') or '')[:100]
        if any(len(v) > MAX_ID_DIGITS for k, v in match.groupdict().items() if k.endswith('id') and v.isdigit()):
            return JsonResponse({'error': 'not found'}, status=404)  # no such id: and int() of thousands of digits is refused by Python
        not_modified = _live_304(request, ctx, path)
        if not_modified is not None:
            return not_modified
        try:
            if request.method != 'GET' and ctx.token and ctx.token.read_only and not path.startswith('tokens') and not READ_ONLY_POSTS.match(path) and not SELF_GATED_POSTS.match(path):
                raise ApiError(403, 'this token is read only')
            with audit.acting_as(ctx):  # an audit row written meanwhile names the token (and the agent) next to its owner
                result = fn(request, ctx, **match.groupdict())
        except ApiError as e:
            response = JsonResponse({**getattr(e, 'extra', {}), 'error': e.message}, status=e.status)
            wait = getattr(e, 'extra', {}).get('retry_after_seconds')
            if e.status in (429, 503) and isinstance(wait, (int, float)) and not isinstance(wait, bool) and wait >= 0:
                response['Retry-After'] = str(int(wait))  # a client waits this long instead of guessing
            return response
        except Exception as exc:  # noqa: BLE001 - a bug is not the caller's mistake: the traceback goes to the error log, the caller gets a JSON 500
            if schema_guard.behind(exc):  # an update is between its new files and its migration: ask again shortly
                return schema_guard.unavailable(request)
            if db_timeout.hit(exc):  # the statement ran past the web timeout: not a bug, and the caller can narrow the request and ask again
                logger.warning('API request cut off by the database statement timeout: %s %s', request.method, path)
                response = JsonResponse({'error': db_timeout.MESSAGE}, status=503)
                response['Retry-After'] = '30'
                return response
            logger.exception('API request failed: %s %s', request.method, path)
            return JsonResponse({'error': 'internal error'}, status=500)
        if isinstance(result, HttpResponseBase):  # a file (a report PDF), not JSON
            return result
        data, status = result if isinstance(result, tuple) else (result, 200)
        if request.method == 'GET' and status == 200 and ETAG_ROUTES.match(path):
            from cveFeed import snapshot_cache
            etag = snapshot_cache.token_of(_without_clocks(data))
            if path == 'sentinels/live':
                try:
                    cache.set(_live_304_key(request, ctx), {'etag': etag, 'at': time.time()}, LIVE_304_SECONDS * 3)
                except Exception:  # noqa: BLE001
                    pass
            return snapshot_cache.respond_payload(request, data, etag=etag)
        return JsonResponse(data, status=status, safe=False)  # a route (stats/history) can answer a bare list
    if allowed:
        response = JsonResponse({'error': 'method not allowed'}, status=405)
        response['Allow'] = ', '.join(sorted(set(allowed)))
        return response
    return JsonResponse({'error': 'not found'}, status=404)
