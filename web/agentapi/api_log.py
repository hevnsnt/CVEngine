"""The REST call log: one ``cveFeed.ApiCall`` row per request an API key makes on ``/api/v1/``, for the Audit log tab of Administration.

What is kept: when, the key (its id and name), its user, the method, the route's template (``/api/v1/projects/{slug}/findings``, never the
path as sent, so no host name, search word or id the caller typed is kept), the project slug a ``/projects/{slug}/`` route named (what a legal
hold on a project keeps, ``cveFeed.legal_holds``), the HTTP status and how long it took. Never the query string, the
body or the answer. Refused requests are kept like the others: a 403 or 404 on another project's rows, a key refused for its scope, and a
read over the key's limit (429, ``agentapi.token_limit``). MCP calls have their own log (``agentapi.mcp_log``); a key refused on ``/mcp/``
before any tool runs is kept here.

Left out: requests with no key (the web interface signs in with a session) and a Sentinel's or the AI reviewer's own key on its own loop,
which call every few seconds all day; the same keys are kept when they are refused. A request with an unknown, revoked or expired key has no
key to name and is answered 401 before this runs.

The rows are append only: the model refuses an update, and the database refuses an UPDATE of any row and a DELETE of a row younger than
``MIN_RETENTION_DAYS`` (migration cveFeed 0197), except inside a lawful erasure (``manage.py erase_log_rows``, cveFeed 0198). The weekly
maintenance archives and deletes rows older than the retention (``retention_days``), except rows under a legal hold. Recording never fails a request: a database error here is logged and the caller still gets its answer.
"""
import logging
import os
import re

from django.db import transaction

logger = logging.getLogger(__name__)

MIN_RETENTION_DAYS = 90  # the floor the database trigger enforces; matches the input guard's own retention (CVENGINE_ABUSE_RETENTION_DAYS)
RETENTION_SETTING = 'CVENGINE_API_CALL_LOG_RETENTION_DAYS'
UNKNOWN_ROUTE = '/api/v1/(no such route)'
QUIET_SCOPES = ('sentinel', 'reviewer')


def _env_days(name):
    try:
        return int(os.environ.get(name, ''))
    except ValueError:
        return 0


def retention_days():
    """Days a row is kept: ``CVENGINE_API_CALL_LOG_RETENTION_DAYS`` when set, never less than the input guard's retention
    (``CVENGINE_ABUSE_RETENTION_DAYS``, 90) and never less than 90."""
    return max(MIN_RETENTION_DAYS, _env_days('CVENGINE_ABUSE_RETENTION_DAYS'), _env_days(RETENTION_SETTING))


def worth_keeping(token, status):
    if token is None:
        return False
    return getattr(token, 'scope', None) not in QUIET_SCOPES or status in (401, 403, 429)


def route_template(path):
    """The route a path matched, as a template with ``{name}`` for each path value; the path as sent is never kept."""
    if path.startswith('/mcp/'):
        return '/mcp/'
    from agentapi import rest
    rel = path[len('/api/v1/'):].strip('/') if path.startswith('/api/v1/') else None
    if rel is None:
        return UNKNOWN_ROUTE
    if rel == 'openapi.json':
        return '/api/v1/openapi.json'
    for _method, regex, pattern in rest.TEMPLATES:
        if regex.match(rel):
            return pattern
    return UNKNOWN_ROUTE


def template_of(pattern):
    return '/api/v1/' + re.sub(r'\(\?P<(\w+)>[^)]*\)', r'{\1}', pattern)


def record(request, token, status, duration_ms):
    """Write the row once the request's own work has committed (at once when, as on every request here, no transaction is open)."""
    if not worth_keeping(token, status):
        return
    template = getattr(request, 'api_route', None) or route_template(request.path)
    user = getattr(token, 'user', None)
    values = dict(token_id=getattr(token, 'pk', None), token_name=str(getattr(token, 'name', '') or '')[:100],
                  user_id=getattr(user, 'pk', None), username=str(getattr(user, 'username', '') or '')[:150],
                  method=str(request.method or '')[:8], path=template[:200], status=int(status),
                  project=str(getattr(request, 'api_project', '') or '')[:100],
                  duration_ms=max(0, min(int(duration_ms), 2_000_000_000)))

    def write():
        try:
            from cveFeed.models import ApiCall
            with transaction.atomic():  # a failed insert rolls back its own savepoint only
                ApiCall.objects.create(**values)
        except Exception:  # noqa: BLE001 - the log is for people; the caller has its answer
            logger.warning('api log: the call to %s could not be recorded', values['path'], exc_info=True)
    transaction.on_commit(write)
