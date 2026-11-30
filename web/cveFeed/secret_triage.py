"""Triage of an exposed credential (docs/SECRETS.md, "How a found credential is triaged").

Every credential a secrets scan finds is checked with Kingfisher's own validator by default, on any Sentinel (``cveFeed.secrets_validation``).
For a credential the provider confirmed active, the scan also records Kingfisher's access summary (``access``: the account and identity it
belongs to and its permissions by level, from Kingfisher's blast radius map). From those two answers:

* **Fire**: active, with broad access (``BROAD``: admin or privilege escalation permissions, risky permissions such as writes or reads of
  sensitive data, Kingfisher's capability risk high or critical, or a Google API key with no restriction that reaches a billable API). Rated
  critical and emailed through the emergency email.
* **High**: any other active credential (read only, or the access could not be mapped).
* **Closed as a false positive** (``restricted_reason``): a credential that checks as restricted or unusable: the provider no longer accepts it
  (revoked or expired), a Google API key limited by an HTTP referrer, address or app restriction, an expired token (by its own expiry claim), or
  a publishable key (a browser key meant to be embedded) that has no check. Such a row is never shown in the open lists, counted, scored, put
  in Situations or emailed; it stays in history (the Secrets page's closed filter), with the reason in its note.

A false positive closed here is the system's (``status_by`` empty, the note starts with ``AUTO_NOTE``): a later check that finds the credential
active and unrestricted opens it again. A person's decision (public by design, accepted, revoked, false positive) is never changed.
"""
import time

AUTO_NOTE = 'Closed automatically: '
LEVELS = ('admin', 'sensitive', 'read_only', 'unknown')  # the permission level of an active credential, broadest first
BROAD = ('admin', 'sensitive')
LEVEL_WORDS = {'admin': 'admin or privilege escalation', 'sensitive': 'writes or reads of sensitive data', 'read_only': 'read only',
               'unknown': 'access not mapped'}
ACCESS_LEVELS = ('admin', 'privilege_escalation', 'risky', 'read_only')  # Kingfisher's permissions_by_severity keys
RISKS = ('', 'unknown', 'low', 'medium', 'high', 'critical')
CHECKED_PUBLISHABLE = ('betterleaks.gcp-api-key',)  # browser keys Kingfisher checks: a restricted one closes, an unrestricted one counts
RESTRICTIONS = {'http_referrer': 'an HTTP referrer (web address) restriction', 'ip_address': 'an IP address restriction',
                'ios_app': 'an iOS app restriction', 'android_app': 'an Android app restriction'}
INACTIVE_OUTCOMES = ('verified_inactive', 'invalid_material')
PERSON_STATUSES = ('public_by_design', 'accepted', 'revoked')
MAX_NAMES, MAX_TEXT = 10, 200


def _text(value, limit=MAX_TEXT):
    return value.strip()[:limit] if isinstance(value, str) and value.strip() else ''


def _int(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def clean_access(raw):
    """The access summary a scanner sent (``access`` of a ``secrets_scan`` finding), typed and bounded; ``{}`` for anything else."""
    if not isinstance(raw, dict) or not _text(raw.get('provider'), 40):
        return {}
    counts = raw.get('counts') if isinstance(raw.get('counts'), dict) else {}
    perms = raw.get('permissions') if isinstance(raw.get('permissions'), dict) else {}
    out = {'provider': _text(raw.get('provider'), 40), 'account': _text(raw.get('account')), 'identity': _text(raw.get('identity')),
           'access_type': _text(raw.get('access_type'), 60), 'counts': {k: _int(counts.get(k)) for k in ACCESS_LEVELS},
           'permissions': {k: [_text(n, 120) for n in perms[k][:MAX_NAMES] if _text(n, 120)] for k in ACCESS_LEVELS if isinstance(perms.get(k), list)},
           'resources': _int(raw.get('resources')), 'risk': raw.get('risk') if raw.get('risk') in RISKS else '',
           'scopes': [_text(n, 120) for n in (raw.get('scopes') if isinstance(raw.get('scopes'), list) else [])[:MAX_NAMES] if _text(n, 120)]}
    out['permissions'] = {k: v for k, v in out['permissions'].items() if v}
    return {k: v for k, v in out.items() if v not in ('', [], {})}


def level(access, meta=None):
    """The permission level of an active credential from its access summary (and, for a Google API key, its validator's metadata)."""
    access, meta = access or {}, meta or {}
    counts = access.get('counts') or {}
    risk = access.get('risk') or ''
    if counts.get('admin') or counts.get('privilege_escalation') or risk == 'critical':
        return 'admin'
    if counts.get('risky') or risk == 'high' or (meta.get('gemini_access') in (True, 'true') and not meta.get('restriction')):
        return 'sensitive'
    if counts.get('read_only') or risk in ('low', 'medium'):
        return 'read_only'
    return 'unknown'


def broad(status, access, meta=None):
    """Whether a credential in ``status`` is active with broad access: the Fire rule."""
    return status == 'live' and level(access, meta) in BROAD


def checkable_publishable(rule_ids):
    return any(r in CHECKED_PUBLISHABLE for r in rule_ids or ())


def restricted_reason(row, now=None):
    """Why ``row`` (a ``SecretFinding``) is restricted or unusable, in words for its note, or ``''`` when it is not."""
    meta = row.validation_meta or {}
    if row.validation_outcome in INACTIVE_OUTCOMES:
        return 'the provider no longer accepts it (revoked, expired or not a real credential)'
    if row.validation_outcome == 'verified_active' and meta.get('restriction'):
        what = RESTRICTIONS.get(str(meta['restriction']), f'a {meta["restriction"]} restriction')
        return f'the key works only from the places its owner allowed ({what}), so a copy of it is of no use elsewhere'
    exp = (row.facts or {}).get('exp')
    now_s = time.time() if now is None else now.timestamp() if hasattr(now, 'timestamp') else now
    if isinstance(exp, (int, float)) and not isinstance(exp, bool) and exp < now_s:
        return 'the token has expired (its own expiry claim)'
    if row.klass == 'P' and not checkable_publishable(row.rule_ids):
        return 'a publishable key, meant to be embedded in a web page, with nothing to check at its provider'
    return ''


def auto_closed(row):
    """Whether ``row`` is a false positive this module closed (not a person)."""
    return row.status == 'false_positive' and row.status_by_id is None and (row.status_note or '').startswith(AUTO_NOTE)


def person_decided(row):
    """A person's decision stands: one of their statuses, a false positive they set, or a secret they set back to unverified (reopened)."""
    return row.status in PERSON_STATUSES or (row.status == 'false_positive' and not auto_closed(row)) or (
        row.status == 'unverified' and row.status_by_id is not None)


def apply(row, now=None):
    """Close ``row`` as a false positive when it is restricted or unusable, or open it again when a check this module closed it for no longer
    holds. A person's decision is left as it is. Sets the fields only; the caller saves. Returns ``'closed'``, ``'reopened'`` or ``''``."""
    from django.utils import timezone

    from cveFeed import secrets_catalog as catalog
    if person_decided(row):
        return ''
    now = now or timezone.now()
    reason = restricted_reason(row, now)
    if reason:
        note = (AUTO_NOTE + reason)[:2000]
        if row.status == 'false_positive' and row.status_note == note:
            return ''
        row.status, row.status_note, row.status_by, row.status_at = 'false_positive', note, None, now
        return 'closed'
    if auto_closed(row):
        row.status = catalog.OUTCOME_STATUS.get(row.validation_outcome, 'unverified')
        row.status_note, row.status_by, row.status_at = '', None, now
        return 'reopened'
    return ''


_triage = apply  # ``recheck`` takes an ``apply`` flag of its own


def verdict(row_status, klass, severity, access=None, meta=None, has_check=True):
    """The one-line verdict of a secret for the Secrets page and the API."""
    if row_status == 'live':
        lvl = level(access, meta)
        if lvl in BROAD:
            return f'Active, with broad access ({LEVEL_WORDS[lvl]}): rotate it now.'
        return f'Active ({LEVEL_WORDS[lvl]}): rotate it.'
    if row_status == 'inconclusive':
        return 'The provider gave no clear answer to the check: rotate it.'
    if row_status == 'unverified':
        return 'Waiting for its check with the provider.' if has_check else 'No provider check exists for this kind of secret: rotate it.'
    return ''


def link(slug, secret_id, base=''):
    """The finding's page: the Secrets page with the secret open."""
    from urllib.parse import quote
    return f'{base}/cve/{quote(str(slug))}/secrets/?open={int(secret_id)}'


def snippet(context, masked, value):
    """``{'before', 'key', 'after'}``: the stored text around a secret (masked where the value was) with the value put back for the finding page
    to highlight, or None when the mask is not in the text."""
    if not context or not masked or not value or masked not in context:
        return None
    before, after = context.split(masked, 1)
    return {'before': before, 'key': value, 'after': after}


# ----------------------------------------------------------------------------- the update's one-time re-check

RECHECK_BATCH = 25         # hosts per queued validation (one secrets_scan task), the scan kind's own batch size
RECHECK_SPACING = 60       # seconds between two queued validations of the re-check, so a large inventory reaches the Sentinels gradually


def recheck(apply=False, write=print, queue=None, now=None):
    """The update step ``recheck_secrets`` (cveFeed.upgrade_backfills): run once per install after the update that brought this triage.

    1. Every stored secret is triaged again from what is already known (``apply``): a credential its provider no longer accepts, a Google API key
       a check found restricted, an expired token and a publishable key with no check close as false positives; the others are re-rated (active
       with broad access is critical, other active is high) and their hosts rescored.
    2. Every host that serves a secret still open is queued for a validating secrets scan (``secrets_validate_hosts``, any Sentinel, ``force``),
       ``RECHECK_BATCH`` hosts a task, ``RECHECK_SPACING`` seconds apart. That check stores each value, maps the access of an active credential,
       and closes what checks as restricted (a Google API key limited to its owner's referrer, for one). A bug bounty project is skipped.

    Idempotent: a second run closes nothing new and queues the open secrets' hosts again. Returns the counts."""
    from django.utils import timezone

    from cveFeed import scoring, secrets_inventory, secrets_validation
    from cveFeed.models import SecretFinding, SecretOccurrence
    now = now or timezone.now()
    counts = {'closed': 0, 'reopened': 0, 'rerated': 0, 'projects': 0, 'hosts': 0, 'tasks': 0}
    touched = {}
    last = 0
    while True:
        batch = list(SecretFinding.objects.filter(pk__gt=last).order_by('pk')[:500])
        if not batch:
            break
        last = batch[-1].pk
        for row in batch:
            before = (row.status, row.severity, row.status_note)
            outcome = _triage(row, now)
            secrets_inventory.rate(row, now=now)
            if (row.status, row.severity, row.status_note) == before:
                continue
            counts['closed' if outcome == 'closed' else 'reopened' if outcome == 'reopened' else 'rerated'] += 1
            if apply:
                row.save(update_fields=['status', 'status_note', 'status_by', 'status_at', 'severity', 'severity_basis'])
                touched.setdefault(row.project_id, set()).update(
                    SecretOccurrence.objects.filter(finding=row, retired_at__isnull=True).values_list('host', flat=True))
    if apply:
        for project_id, hosts in touched.items():
            scoring.rescore_quietly(project_id, sorted(hosts))
    from cveFeed import secrets_catalog as catalog
    open_hosts = {}
    for project_id, host in (SecretOccurrence.objects.filter(retired_at__isnull=True).exclude(finding__status__in=catalog.QUIET_STATUSES)
                             .exclude(rule_id__startswith='custom.').values_list('project_id', 'host').distinct().order_by('project_id', 'host')):
        open_hosts.setdefault(project_id, set()).add(host)
    if queue is None:
        from cveFeed.tasks import secrets_validate_hosts

        def queue(project_id, hosts, countdown):
            secrets_validate_hosts.apply_async(args=[project_id, hosts, None], countdown=countdown)
    slot = 0
    for project_id, hosts in sorted(open_hosts.items()):
        if secrets_validation.bounty_project(project_id):
            continue
        counts['projects'] += 1
        names = sorted(hosts)
        counts['hosts'] += len(names)
        for start in range(0, len(names), RECHECK_BATCH):
            counts['tasks'] += 1
            if apply:
                queue(project_id, names[start:start + RECHECK_BATCH], slot * RECHECK_SPACING)
            slot += 1
    verb = 'closed' if apply else 'would close'
    write(f'secrets re-check: {verb} {counts["closed"]} as false positives (restricted or unusable), reopened {counts["reopened"]}, re-rated '
          f'{counts["rerated"]}; {"queued" if apply else "would queue"} {counts["tasks"]} validating scans of {counts["hosts"]} hosts in '
          f'{counts["projects"]} projects')
    return counts
