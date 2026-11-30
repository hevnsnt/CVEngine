"""Export of exposed secrets as SARIF 2.1.0 or cvENGINE JSON (REST and MCP).

``GET projects/{slug}/secrets/export`` (``_all``: every project the caller can see), ``GET orgs/{org}/secrets/export`` and the MCP tool
``export_secrets`` answer one result per place a secret was seen (``SecretOccurrence``): the rule, a level from the secret's heat, the URL and line,
and the secret's kind, status, validation outcome, permission level, identity, when it was checked and a link to the finding.

The masked value only, never the value: the full value stays on the finding page and ``GET projects/{slug}/secrets/{id}``, where each read is
audited (``secrets.reveal``). A secret with no recorded place still gets one result, with no location, so nothing the filters keep is left out.

Access is the Secrets page's: any role that can read the project. An organization export holds the projects of it the caller can read, and ``_all``
the caller's projects. Everything that can refuse, and the audit line (``secrets.export``), happens before the first byte; the file is then read
``CHUNK`` secrets at a time, so there is no row cap on the REST download. The MCP answer is capped at ``MCP_MAX_BYTES`` (a 413 points at REST).
"""
import hashlib
import json
from datetime import datetime, timezone

from agentapi import services as svc
from agentapi.services import ApiError
from tenancy import audit

SCHEMA = 'cvengine.secrets-export/1'
SARIF_VERSION = '2.1.0'
SARIF_SCHEMA = 'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json'
FORMATS = ('sarif', 'json')
CHUNK = 500
MCP_MAX_BYTES = 3 * 1024 * 1024  # an MCP answer is capped at 4 MiB in all (agentapi.mcp.MAX_RESPONSE_BYTES): a bigger file is downloaded from REST
FILTER_KEYS = ('status', 'class', 'provider', 'severity', 'host', 'q')
LEVEL_OF_HEAT = {'fire': 'error', 'smoke': 'warning', 'ice': 'note', None: 'none'}  # SARIF result.level from the secret's heat (cveFeed.secret_heat)
SUPPRESSED = {'public_by_design': 'public by design', 'accepted': 'risk accepted', 'false_positive': 'false positive', 'revoked': 'revoked',
              'inactive': 'inactive'}  # closed statuses: an accepted SARIF suppression, so a viewer hides them like the page's closed list
INFORMATION_URI = 'https://github.com/hevnsnt/CVEngine'


def _iso(value):
    return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ') if value else None


def _format(params):
    value = str(params.get('format') or 'sarif').strip().lower()
    if value not in FORMATS:
        raise ApiError(400, f'format must be one of {", ".join(FORMATS)}')
    return value


def _scope(ctx, slug, org):
    """``(kind, label, org id, [projects])``: one project, every project the caller can see (``_all``), or an organization's readable projects."""
    from agentapi import report_scope
    from dashboard.models import Project
    if bool(slug) == bool(org):
        raise ApiError(400, 'give a project or an organization, not both')
    if slug == svc.ALL_PROJECTS:
        marker, _ = svc.get_project(ctx, slug)
        return 'all', 'all-projects', None, list(Project.objects.filter(id__in=list(marker.ids)).select_related('org').order_by('slug'))
    scope = report_scope.resolve(ctx, project=slug, org=org)  # a missing or foreign project or organization is a 404
    return scope.kind, scope.slug, (scope.project.org_id if scope.kind == 'project' else scope.org.pk), scope.projects


def _place_key(secret_id, occurrence):
    """A stable fingerprint of one place: the same secret at the same URL by the same rule is the same result in the next export."""
    raw = f'{secret_id}|{occurrence.url}|{occurrence.source}|{occurrence.rule_id}' if occurrence else f'{secret_id}|'
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()[:32]


def _fields(row, kind, occurrence, base):
    """The fields of one result, the same in both formats: what the secret is and where this place is. The mask, never the value."""
    from cveFeed import secret_heat, secret_triage
    heat = secret_heat.heat(row.status, row.klass, row.severity, row.access, row.validation_meta)[0]
    access = row.access or {}
    project = row.project
    o = occurrence
    return {
        'secret_id': row.pk, 'project': project.slug, 'project_name': project.name, 'organization': project.org.slug if project.org_id else None,
        'rule_id': (o.rule_id if o else '') or ((row.rule_ids or [''])[0]) or row.kind,
        'provider': row.provider, 'kind': row.kind, 'label': kind.label, 'class': row.klass, 'masked': row.masked,
        'severity': svc.SEVERITY_NAMES.get(row.severity, 'unknown'), 'heat': heat, 'level': LEVEL_OF_HEAT.get(heat, 'none'),
        'verdict': secret_heat.verdict(row), 'status': row.status,
        'validation_outcome': row.validation_outcome or None,
        'permission_level': secret_triage.level(row.access, row.validation_meta) if row.status == 'live' else None,
        'identity': access.get('identity') or access.get('account') or None,
        'checked_at': _iso(row.validated_at),
        'link': secret_triage.link(project.slug, row.pk, base),
        'host': o.host if o else None, 'url': o.url if o else None, 'line': o.line if o else None, 'source': o.source if o else None,
        'served_now': bool(o and o.retired_at is None), 'retired_at': _iso(o.retired_at) if o else None,
        'first_seen': _iso(o.first_seen if o else row.first_seen), 'last_seen': _iso(o.last_seen if o else row.last_seen),
        'finding_id': o.vulnerability_id if o else None, 'fingerprint': _place_key(row.pk, o),
    }


def _sarif_result(f, rule_index):
    where = f'{f["url"]}' + (f', line {f["line"]}' if f['line'] else '') if f['url'] else 'no recorded place'
    text = f'{f["label"][:1].upper() + f["label"][1:]} ({f["masked"]}) at {where}.' + (f' {f["verdict"]}' if f['verdict'] else '')
    out = {'ruleId': f['rule_id'], 'ruleIndex': rule_index, 'kind': 'fail', 'level': f['level'], 'message': {'text': text},
           'partialFingerprints': {'cvengineSecretPlace/v1': f['fingerprint']},
           'properties': {k: v for k, v in f.items() if k not in ('fingerprint',)}}
    if f['url']:
        physical = {'artifactLocation': {'uri': f['url']}}
        if f['line'] and f['line'] >= 1:
            physical['region'] = {'startLine': f['line']}
        out['locations'] = [{'physicalLocation': physical}]
    if f['link'].startswith(('http://', 'https://')):
        out['hostedViewerUri'] = f['link']
    if f['status'] in SUPPRESSED:
        out['suppressions'] = [{'kind': 'external', 'status': 'accepted', 'justification': f'Closed in cvENGINE: {SUPPRESSED[f["status"]]}.'}]
    return out


def _rule(rule_id):
    """One SARIF rule: the rule id and, from the secrets catalogue, what it finds, how to fix it and the provider's page."""
    from cveFeed import secrets_catalog as catalog
    kind = catalog.classify(rule_id, '')
    out = {'id': rule_id, 'shortDescription': {'text': f'Exposed secret: {kind.label}'},
           'help': {'text': kind.remediation}, 'properties': {'provider': kind.provider, 'kind': kind.kind, 'class': kind.klass,
                                                            'catalogued': kind.catalogued}}
    if str(kind.docs or '').startswith(('https://', 'http://')):
        out['helpUri'] = kind.docs
    return out


class Export:
    """What an export is, before any of it is written: its scope, filters, file name, type, counts, and the chunks of its text."""

    def __init__(self, kind, label, projects, fmt, params, base):
        self.kind, self.label, self.projects, self.format, self.base = kind, label, projects, fmt, base
        self.filters = {k: str(params.get(k)) for k in FILTER_KEYS if params.get(k) not in (None, '')}
        self.filters.setdefault('status', 'open')
        self.ids = self._ids(params)
        self.secrets = len(self.ids)
        self.results, self.rules = self._plan()
        stamp = datetime.now(timezone.utc)
        self.generated_at = stamp.strftime('%Y-%m-%dT%H:%M:%SZ')
        self.filename = f'cvengine-secrets-{label}-{stamp.strftime("%Y-%m-%d")}.{fmt}'
        self.content_type = 'application/sarif+json' if fmt == 'sarif' else 'application/json'

    def _ids(self, params):
        """The secrets the filters keep, worst first (the Secrets page's order), as ids: a stream reads them back in chunks."""
        from agentapi import secrets_api
        from cveFeed.models import SecretFinding
        qs = SecretFinding.objects.filter(project_id__in=[p.pk for p in self.projects])
        qs = secrets_api._filtered(qs, {k: params.get(k) for k in FILTER_KEYS})
        return list(qs.order_by('-severity', '-last_seen', 'id').values_list('pk', flat=True))

    def _plan(self):
        """``(number of results, [rule ids])``: one result per place, or one for a secret with none; the rules each result points at, in order."""
        from django.db.models import Count

        from cveFeed.models import SecretFinding, SecretOccurrence
        pids = [p.pk for p in self.projects]
        results, rules = 0, {}
        for start in range(0, len(self.ids), CHUNK * 4):
            part = self.ids[start:start + CHUNK * 4]
            places = dict(SecretOccurrence.objects.filter(finding_id__in=part, project_id__in=pids).order_by().values('finding_id')
                          .annotate(n=Count('id')).values_list('finding_id', 'n'))
            results += sum(places.get(pk, 0) or 1 for pk in part)
            for rule_id in (SecretOccurrence.objects.filter(finding_id__in=part, project_id__in=pids).order_by('rule_id')
                            .values_list('rule_id', flat=True).distinct()):
                rules.setdefault(rule_id, None)
            for pk, rule_ids, kind in (SecretFinding.objects.filter(pk__in=[p for p in part if not places.get(p)])
                                       .values_list('pk', 'rule_ids', 'kind')):
                rules.setdefault((rule_ids or [''])[0] or kind, None)
        return results, sorted(r for r in rules if r)

    def _rows(self):
        """``(SecretFinding, catalog Kind, SecretOccurrence or None)`` for every result, ``CHUNK`` secrets at a time, in the file's order."""
        from django.db.models import F

        from cveFeed import secrets_inventory
        from cveFeed.models import SecretFinding, SecretOccurrence
        pids = [p.pk for p in self.projects]
        for start in range(0, len(self.ids), CHUNK):
            part = self.ids[start:start + CHUNK]
            rows = {r.pk: r for r in SecretFinding.objects.filter(pk__in=part, project_id__in=pids).select_related('project__org')}
            places = {}
            for o in (SecretOccurrence.objects.filter(finding_id__in=part, project_id__in=pids)
                      .order_by('finding_id', F('retired_at').asc(nulls_first=True), '-last_seen', 'id')):  # the places that serve it now first
                places.setdefault(o.finding_id, []).append(o)
            for pk in part:
                row = rows.get(pk)
                if row is None:  # removed while the file was being written
                    continue
                kind = secrets_inventory.kind_of(row)
                for o in places.get(pk) or [None]:
                    yield row, kind, o

    def fields(self):
        for row, kind, o in self._rows():
            yield _fields(row, kind, o, self.base)

    def _scope_words(self):
        return {'kind': self.kind, 'slug': self.label, 'projects': [p.slug for p in self.projects]}

    def _head_and_tail(self):
        """The document around its results, as the text before and after them, so the results can be streamed in between."""
        from django.conf import settings
        if self.format == 'json':
            doc = {'schema': SCHEMA, 'generated_at': self.generated_at, 'scope': self._scope_words(), 'filters': self.filters,
                   'secrets': self.secrets, 'results_count': self.results,
                   'note': 'Masked values only: the full value is on the finding page (link), where each read is audited.', 'results': None}
        else:
            rules = [_rule(r) for r in self.rules]
            doc = {'$schema': SARIF_SCHEMA, 'version': SARIF_VERSION, 'runs': [{
                'tool': {'driver': {'name': 'cvENGINE', 'informationUri': INFORMATION_URI, 'version': str(settings.CVENGINE_CURRENT_VERSION),
                                    'rules': rules}},
                'automationDetails': {'id': f'cvengine/secrets/{self.label}/'},
                'invocations': [{'executionSuccessful': True, 'endTimeUtc': self.generated_at}],
                'properties': {'schema': SCHEMA, 'scope': self._scope_words(), 'filters': self.filters, 'secrets': self.secrets,
                               'results_count': self.results},
                'results': None}]}
        # the one null ``results`` key is where the results go: a quote inside a string value is escaped, so no value can hold this text
        head, _, tail = json.dumps(doc, ensure_ascii=False).rpartition('"results": null')
        return head + '"results": [', ']' + tail + '\n'

    def chunks(self):
        head, tail = self._head_and_tail()
        yield head
        index = {r: i for i, r in enumerate(self.rules)}
        first, batch = True, []
        for f in self.fields():
            item = f if self.format == 'json' else _sarif_result(f, index.get(f['rule_id'], -1))
            if item.get('ruleIndex') == -1:
                item.pop('ruleIndex')
            batch.append(('' if first else ',') + json.dumps(item, ensure_ascii=False))
            first = False
            if len(batch) >= 200:
                yield ''.join(batch)
                batch = []
        if batch:
            yield ''.join(batch)
        yield tail

    def text(self):
        return ''.join(self.chunks())


def prepare(ctx, params, slug=None, org=None, channel='rest'):
    """Check access and the parameters, work out which secrets belong in the file and write the audit line: everything that can refuse, before a
    byte is sent."""
    from cveFeed import mailer
    fmt = _format(params)
    kind, label, org_id, projects = _scope(ctx, slug, org)
    export = Export(kind, label, projects, fmt, params, mailer.base_url())
    audit.record(ctx.user, 'secrets.export', f'{label}: {fmt}, {export.secrets} secrets, {export.results} places', org=org_id,
                 project=slug if kind == 'project' else None, organization=org or None, projects=[p.slug for p in projects], format=fmt,
                 filters=export.filters, secrets=export.secrets, results=export.results, channel=channel)
    return export


def response(ctx, params, slug=None, org=None):
    """The streamed download for ``GET projects/{slug}/secrets/export`` and ``GET orgs/{org}/secrets/export``."""
    from django.http import StreamingHttpResponse
    export = prepare(ctx, params, slug=slug, org=org)
    out = StreamingHttpResponse(export.chunks(), content_type=export.content_type)
    out['Content-Disposition'] = f'attachment; filename="{export.filename}"'
    out['Cache-Control'] = 'no-store'
    out['X-Export-Secrets'] = str(export.secrets)
    out['X-Export-Results'] = str(export.results)
    return out


def tool(ctx, args):
    """The MCP tool ``export_secrets``: the same file as text, with its name and counts (a file too big for an MCP answer is a 413 that points at REST)."""
    export = prepare(ctx, args, slug=args.get('project'), org=args.get('org'), channel='mcp')
    parts, size, chunks = [], 0, export.chunks()
    try:
        for part in chunks:
            parts.append(part)
            size += len(part.encode('utf-8'))
            if size > MCP_MAX_BYTES:
                break
    finally:
        chunks.close()
    if size > MCP_MAX_BYTES:
        raise ApiError(413, f'the export is too large for an MCP answer ({export.results} places of {export.secrets} secrets): download it with GET '
                       f'{"orgs" if args.get("org") else "projects"}/{args.get("org") or args.get("project")}/secrets/export, or narrow it with status, class, '
                       'provider, severity, host or q')
    return {'filename': export.filename, 'format': export.format, 'secrets': export.secrets, 'results': export.results,
            'projects': [p.slug for p in export.projects], 'content': ''.join(parts)}
