"""Bearer-token authentication for agents (REST /api/v1/ and MCP /mcp/)."""
import hashlib
import re
import secrets
import time
from datetime import timedelta

from django.db.models import Q
from django.http import JsonResponse
from django.utils import timezone

TOKEN_PREFIX = 'cve_'
AGENT_PATHS = ('/api/v1/', '/mcp/')
# A Sentinel's very first call: it has no bearer token yet, only the one-time enrollment secret a project admin gave it
# (agentapi.sentinel_broker.generate_enrollment), which the route itself checks. No other /api/v1/ or /mcp/ path is ever
# reachable without a bearer token or a signed-in session.
SENTINEL_BOOTSTRAP_PATH = '/api/v1/sentinels/bootstrap'
MFA_REQUIRED_MESSAGE = ('your organization requires multi-factor authentication: set up MFA '
                        'in the web app (My account, /cve/account/) before using the API')
LAST_USED_RESOLUTION = timedelta(minutes=1)
SCOPE_FULL, SCOPE_INVENTORY, SCOPE_SENTINEL, SCOPE_REVIEWER, SCOPE_FINDINGS = 'full', 'inventory', 'sentinel', 'reviewer', 'findings'
TOKEN_SCOPES = (SCOPE_FULL, SCOPE_INVENTORY, SCOPE_SENTINEL, SCOPE_REVIEWER, SCOPE_FINDINGS)
USER_TOKEN_SCOPES = (SCOPE_FULL, SCOPE_INVENTORY, SCOPE_FINDINGS)  # what a person may ask for; a sentinel token is only ever minted by an enrollment (sentinel_broker.bootstrap), a reviewer token only by agentapi.builtin_reviewer
INVENTORY_PATH = re.compile(r'^/api/v1/projects/(?P<slug>[-\w]+)/inventory/?$')
# The Sentinel loop and nothing else: register/identity/unregister, heartbeat, the template policy and its bundle, and lease/accept/report/release of its own tasks
# (with the partial results a streamed task posts while it runs)
# (and ``secret``, the built-in scanner's single-use read of a stored credential: the route answers 403 to any other Sentinel itself, see sentinel_broker.read_secret).
# (and ``check``, the hash of the AI-written check the server approves for a task the Sentinel holds, sentinel_broker.approved_check).
# (and ``secret-rules/bundle``, the instance's custom secret rules a ``secrets_scan`` task names by sha256, agentapi.secrets_api.rules_bundle_response;
# and a task's ``upload``, the archive of a ``source_scan`` task, agentapi.sentinel_broker.get_upload).
SENTINEL_PATH = re.compile(r'^/api/v1/sentinel(?:/heartbeat|/secret-rules/bundle|/tasks/next|/tasks/\d+(?:/(?:accept|result|partial|release|secret|check|upload))?)?/?$')
# The AI reviewer container (docs/AI-REVIEWER.md) and nothing else: its configuration, review packets and verdicts, the operations snapshot
# and report, and the pipeline's AI jobs and their answers (cveFeed.ai_jobs). The routes themselves also refuse any other token and any session (agentapi.reviewer_api), so the two checks guard each other.
REVIEWER_PATH = re.compile(r'^/api/v1/reviewer/(?:config|findings/next|findings/t\d{1,12}/(?:verdict|refusal)|ops/snapshot|ops/report|usage|jobs/next|jobs/\d{1,12}/result)/?$')
# A findings token (an integration such as a ticket system or a SIEM): it reads the findings and the hosts they sit on and writes what a triage
# workflow writes (remediation status, note and assignee, host notes), and nothing else: no targets, scans, settings, exports, tokens or /mcp/.
# It acts with its creator's roles, so a project it cannot see stays a 404, and ``read_only`` on the token still refuses its writes.
FINDINGS_READ_PATH = re.compile(r'^/api/v1/(?:me|projects|projects/[-\w]+/(?:findings|situations(?:/[^/]+)?|matches|vulnerabilities|triage|hosts'
                                r'|hosts/\d+/notes|stats/history|changes|hygiene|certificates))/?$')
FINDINGS_WRITES = (
    ('PATCH', re.compile(r'^/api/v1/projects/[-\w]+/matches/\d+/?$')),  # one CVE match: remediation status, note, assignee
    ('POST', re.compile(r'^/api/v1/projects/[-\w]+/findings/status/?$')),  # the same status and note on up to 200 findings
    ('POST', re.compile(r'^/api/v1/projects/[-\w]+/hosts/\d+/notes/?$')),  # a note on one host
)
DENIED_MESSAGE = ('this token is not allowed to do that (an inventory token can only post inventory reports to its own project, '
                  'a findings token can only read findings and hosts and set remediation status and notes, '
                  'a sentinel token can only call the sentinel endpoints)')


def hash_token(raw):
    return hashlib.sha256(raw.encode()).hexdigest()


def create_token(user, name, read_only=False, expires_at=None, scope=SCOPE_FULL, project=None):
    """Return (ApiToken, raw secret). The secret is shown once and never stored. An ``inventory`` token belongs to one project and can
    only post that project's host inventory reports; a ``sentinel`` token can only call the Sentinel endpoints (see ``request_allowed``)."""
    from dashboard.models import ApiToken
    if scope not in TOKEN_SCOPES:
        raise ValueError(f'unknown token scope {scope!r}')
    raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
    token = ApiToken.objects.create(
        user=user, name=name[:100], key_hash=hash_token(raw), prefix=raw[:4], suffix=raw[-2:],
        read_only=read_only, expires_at=expires_at, scope=scope, project=project)
    return token, raw


def authenticate(raw):
    """Return the ApiToken for a raw bearer value, or None if unknown/revoked/expired/inactive."""
    from dashboard.models import ApiToken
    if not raw.startswith(TOKEN_PREFIX):
        return None
    token = ApiToken.objects.select_related('user', 'user__tenancy_profile', 'project').filter(key_hash=hash_token(raw), revoked=False).first()
    if not token or not token.user.is_active:
        return None
    if token.expires_at and token.expires_at <= timezone.now():
        return None
    return token


def request_allowed(token, request):
    """Whether ``token`` may make this request. Only a ``full`` token may make any; an ``inventory`` token may only POST its own
    project's inventory reports; a ``sentinel`` token may only call the ``/api/v1/sentinel`` loop (never ``/mcp/``, never the rest of
    the API, so a token taken from a Sentinel's host is not its administrator's token); a ``reviewer`` token may only call the
    ``/api/v1/reviewer/`` routes of the AI reviewer container; a ``findings`` token may only read findings and hosts and write remediation
    status and notes (``FINDINGS_READ_PATH``, ``FINDINGS_WRITES``), never ``/mcp/``; a token of any other scope (a value this code does not know) may make none, so a scope that is misspelt or added later is closed, never open. Enforced before any route or MCP
    tool runs, so no handler can forget it."""
    if token.scope == SCOPE_FULL:
        return True
    if token.scope == SCOPE_SENTINEL:
        return bool(SENTINEL_PATH.match(request.path))
    if token.scope == SCOPE_REVIEWER:
        return bool(REVIEWER_PATH.match(request.path))
    if token.scope == SCOPE_FINDINGS:
        if request.method in ('GET', 'HEAD'):
            return bool(FINDINGS_READ_PATH.match(request.path))
        return any(request.method == method and pattern.match(request.path) for method, pattern in FINDINGS_WRITES)
    if token.scope != SCOPE_INVENTORY:
        return False
    match = INVENTORY_PATH.match(request.path)
    return bool(request.method == 'POST' and match and token.project_id and match.group('slug') == token.project.slug)


def stamp_last_used(token, now=None):
    """Record that ``token`` was just used: ``last_used_at``, shown on the API keys list and the reviewer card, at most once per
    ``LAST_USED_RESOLUTION``. Usage telemetry, never an access decision (``authenticate`` reads ``revoked`` and ``expires_at``, not this), so it is
    written by one request at a time per stale value (``usage_stamps.one_writer``: the requests of a busy Sentinel no longer queue on the row lock behind each
    other) with a commit that does not wait for the WAL flush (``usage_stamps.relaxed_commit``). The UPDATE keeps the same staleness condition, so a
    time another request just wrote is left as it is. Returns whether it wrote."""
    from cvengine import usage_stamps
    now = now or timezone.now()
    stored = token.last_used_at
    if stored and now - stored <= LAST_USED_RESOLUTION:
        return False
    with usage_stamps.one_writer('apitoken', token.pk, stored, LAST_USED_RESOLUTION.total_seconds()) as wrote:
        if wrote:
            stale = Q(last_used_at__isnull=True) | Q(last_used_at__lt=now - LAST_USED_RESOLUTION)
            with usage_stamps.relaxed_commit():
                type(token).objects.filter(stale, pk=token.pk).update(last_used_at=now)
    token.last_used_at = now
    return wrote


def bearer_from(request):
    header = request.META.get('HTTP_AUTHORIZATION', '')
    return header[7:].strip() if header[:7].lower() == 'bearer ' else None


class AgentTokenMiddleware:
    """Authenticate agent requests from a bearer token, before login-required and tenancy run.

    Agent paths never fall through to the HTML login redirect: no valid credential is a 401 JSON.
    Token requests are CSRF exempt (no cookies involved).
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if not request.path.startswith(AGENT_PATHS):
            return self.get_response(request)
        if request.method == 'POST' and request.path.rstrip('/') == SENTINEL_BOOTSTRAP_PATH:
            request._dont_enforce_csrf_checks = True  # no session cookie is involved; the route authenticates the enrollment secret itself
            return self.get_response(request)
        raw = bearer_from(request)
        if raw:
            token = authenticate(raw)
            if not token:
                return JsonResponse({'error': 'invalid, expired or revoked token'}, status=401)
            from agentapi import api_log
            started = time.monotonic()
            response = self._with_token(request, token)  # a streamed download (a host export ZIP) is timed to its first byte
            api_log.record(request, token, response.status_code, (time.monotonic() - started) * 1000)
            return response
        if not request.user.is_authenticated:
            return JsonResponse({'error': 'authentication required (Authorization: Bearer <token>)'}, status=401)
        return self._checked(request)

    def _with_token(self, request, token):
        """The rest of a request made with a valid key: its scope, its read limit (``agentapi.token_limit``), then the route. The caller writes
        every answer from here on to the REST call log, refusals included."""
        if not request_allowed(token, request):
            return JsonResponse({'error': DENIED_MESSAGE}, status=403)
        request.user = token.user
        request.api_token = token
        request._dont_enforce_csrf_checks = True
        stamp_last_used(token)
        from agentapi import token_limit
        if token_limit.counts_rest(token, request):
            over = token_limit.check(token)
            if over is not None:
                wait, message = over
                response = JsonResponse({'error': message, 'retry_after_seconds': wait}, status=429)
                response['Retry-After'] = str(wait)
                return response
        return self._checked(request)

    def _checked(self, request):
        # /api/v1/ and /mcp/ are exempt from the tenancy MFA redirect, so enforce the same rule here, for
        # sessions and for tokens owned by a user who still has to enrol (tokens work again once they do)
        from tenancy import snapshot
        from tenancy.middleware import TenancyMiddleware
        with snapshot.activate(request.user):  # the memberships read for the MFA policy here also answer TenancyMiddleware's questions
            if TenancyMiddleware.must_enrol_mfa(request.user):
                return JsonResponse({'error': MFA_REQUIRED_MESSAGE}, status=403)
            request.user.mfa_checked_this_request = True  # on this request's user object only (never stored): the agent's own rights check asks the same question again (agent_broker._agent_of)
            return self.get_response(request)
