"""The heat of an exposed secret: what a secret adds to a host's fire, smoke or ice, and the words that say why (cveFeed.secret_triage decides).

* A credential its provider confirmed active **with broad access** (rated critical) is **fire**: anyone who reads the page can use it now.
* Any other active credential (rated high) is **smoke**.
* A secret no check has answered yet is smoke for a server secret and ice for a browser key or an identifier.
* A secret closed as a false positive (restricted or unusable: revoked or expired, a Google API key limited to its owner's referrer or app, a
  publishable key), a person's decision and a secret no longer served add nothing.

Every reason names the rule, where the secret was found (URL and line), the validator's outcome and when it was checked, and the mask (the value
is on the finding page, behind its Copy button). Host surfaces read ``reasons_for`` (one query for a whole page of hosts) and ``rank_for`` (the
same answer as a number, for the database form of a host list's heat), so a host card, a list and the map agree.
"""
from cveFeed import secrets_catalog as catalog

FIRE, SMOKE, ICE = 'fire', 'smoke', 'ice'
RANK = {FIRE: 3, SMOKE: 2, ICE: 1}
NOT_CONFIRMED = 'Not confirmed by its provider yet: rotate it.'


def heat(status, klass, severity=0, access=None, meta=None):
    """``(heat, verdict)`` of a secret in ``status`` of class ``klass`` rated ``severity``: ``(None, '')`` when it adds nothing to a host."""
    from cveFeed import secret_triage
    if not catalog.counts(status):
        return None, ''
    if status == 'live':
        words = secret_triage.verdict(status, klass, severity, access, meta)
        return (FIRE if (severity or 0) >= catalog.LEVELS.index('critical') else SMOKE), words
    words = secret_triage.verdict(status, klass, severity, access, meta) or NOT_CONFIRMED
    return (SMOKE if klass == 'S' else ICE), words


def verdict(row):
    """The one-line verdict of an inventory row (``SecretFinding``) for the Secrets page and the API."""
    return heat(row.status, row.klass, row.severity, row.access, row.validation_meta)[1]


def _when(value):
    return value.strftime('%Y-%m-%d %H:%M UTC') if value else ''


def reason(row):
    """A heat reason in the shape of the host card's (``agentapi.services._heat_reasons``) from one occurrence ``row`` (the values of
    ``reasons_for``), or None when it adds nothing."""
    temp, words = heat(row['finding__status'], row['finding__klass'], row['finding__severity'], row['finding__access'], row['finding__validation_meta'])
    if temp is None:
        return None
    label = catalog.Kind(row['finding__provider'], row['finding__kind'], row['finding__klass'], '').label
    rules = ', '.join((row['finding__rule_ids'] or [])[:3]) or row['rule_id']
    where = row['url'] + (f' line {row["line"]}' if row['line'] else '')
    checked = row['finding__validation_outcome'] or 'not_attempted'
    when = _when(row['finding__validated_at'])
    detail = (f'{words} {label} {row["finding__masked"]}, rule {rules}, found at {where}; validator: {checked}'
              + (f', checked {when}' if when else ', not checked'))
    return {'kind': 'secret', 'label': f'{label} {row["finding__masked"]}'[:200], 'detail': detail[:600], 'temp': temp, 'heat_reason': words,
            'finding': 'secret', 'id': row['finding_id'], 'rule_ids': list(row['finding__rule_ids'] or [])[:20], 'url': row['url'],
            'line': row['line'], 'validation_outcome': checked, 'validated_at': row['finding__validated_at'].isoformat() if row['finding__validated_at'] else None,
            'verdict': words}


_FIELDS = ('host', 'url', 'line', 'rule_id', 'finding_id', 'finding__status', 'finding__klass', 'finding__severity', 'finding__provider',
           'finding__kind', 'finding__masked', 'finding__rule_ids', 'finding__validation_outcome', 'finding__validated_at', 'project_id',
           'finding__access', 'finding__validation_meta')


def reasons_for(pairs):
    """``{(project id, lowercase host): [reason]}`` for ``pairs`` of (project id, host name): one query. One reason per secret and host (its
    first live occurrence there, by URL), hottest first."""
    from django.db.models import Q

    from cveFeed.models import SecretOccurrence
    wanted = {}
    for project_id, host in pairs or ():
        if project_id and host:
            wanted.setdefault(project_id, set()).add(str(host).lower())
    if not wanted:
        return {}
    where = Q()
    for project_id, hosts in wanted.items():
        where |= Q(project_id=project_id, host__in=sorted(hosts))
    out, seen = {}, set()
    for row in (SecretOccurrence.objects.filter(where, retired_at__isnull=True).values(*_FIELDS).order_by('host', 'finding_id', 'url', 'id')):
        key = (row['project_id'], row['host'], row['finding_id'])
        if key in seen:
            continue
        seen.add(key)
        found = reason(row)
        if found is not None:
            out.setdefault((row['project_id'], row['host']), []).append(found)
    for reasons in out.values():
        reasons.sort(key=lambda r: (-RANK[r['temp']], r['id']))
    return out


def rank_for(pairs):
    """``{(project id, lowercase host): rank}``: the hottest secret of each host as a number (3 fire, 2 smoke, 1 ice), from ``reasons_for``."""
    return {key: max(RANK[r['temp']] for r in reasons) for key, reasons in reasons_for(pairs).items() if reasons}
