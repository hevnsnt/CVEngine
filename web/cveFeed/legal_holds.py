"""Log retention controls counsel asked for: legal records the audit purge never removes, legal holds, and the lawful erasure path.

Legal records (``LEGAL_RECORD_ACTIONS``, ``is_legal_record``): audit actions that record a person's authorization to scan, an opt-out, or a
step of this module itself. The general audit purge (``CVENGINE_AUDIT_RETENTION_DAYS``, ``cveFeed.maintenance.prune_audit``) never deletes them.
On a cvengine.live hosted server the other legal records (the scope assertion a customer ticks, acceptance of the terms, abuse complaints and
opt-out requests) live in the cvengine.live site's own database with their own retention, not on the server.

Legal holds (``LegalHold``): while a hold on a project or an API key is in force, its REST calls (``ApiCall``), MCP calls (``McpCall``) and
audit rows are kept past their normal retention, the weekly archives keep a copy of its archived rows (``keep_held_rows``, written to
``cvengine-hold-<id>-<time>.tar.gz``), and a lawful erasure leaves them alone. Once the hold is cleared, the next weekly run deletes its hold
archives and its rows return to the normal cycle; rows already past their retention plus the archive window are then deleted without a new
archive. Which rows a hold covers:

- a project hold: REST calls on ``/projects/{slug}/`` routes of that project, MCP calls that named it, and audit rows whose detail names it
  (``detail.project``) or that created, changed or deleted it (``project.*`` with the slug as target);
- an API key hold: REST and MCP calls made with that key, and audit rows written while it was used (``detail.via_token.id``).

Lawful erasure (``erase``): deletes log rows before their retention ends, for a court order or a lawful erasure request, from the live tables and
from the weekly archives, and writes one ``legal.erasure`` audit row in the same transaction naming who ran it, why, and the reference. A person's
name used to select rows is kept in that row only as a hash, so the record of an erasure does not keep what it erased.
"""
import datetime
import getpass
import hashlib
import json
import logging
import os
import re
import tarfile
import tempfile

from django.db import connection, transaction
from django.db.models import Q
from django.utils import timezone

logger = logging.getLogger(__name__)

# Audit actions that are legal records: never removed by the audit purge.
LEGAL_RECORD_ACTIONS = frozenset((
    'bounty.policy_ack',  # a person confirmed they read a bug bounty program's policy: the authorization to scan its targets
    'bounty.automated_ok',  # a person confirmed that policy allows automated scanning
    'report.subscription.unsubscribe',  # an email address used the unsubscribe link: an opt-out
))
LEGAL_RECORD_PREFIX = 'legal.'  # legal.hold.place, legal.hold.clear, legal.erasure
HOLD_PREFIX = 'cvengine-hold-'
TABLES = ('ApiCall', 'McpCall', 'AuditLog')
ERASE_FILTERS = ('ids', 'token_id', 'user_id', 'username', 'project', 'since', 'until')


class HoldError(ValueError):
    pass


def is_legal_record(action):
    return action in LEGAL_RECORD_ACTIONS or str(action or '').startswith(LEGAL_RECORD_PREFIX)


def legal_record_q():
    return Q(action__in=LEGAL_RECORD_ACTIONS) | Q(action__startswith=LEGAL_RECORD_PREFIX)


def active_holds():
    from cveFeed.models import LegalHold
    return list(LegalHold.objects.filter(cleared_at__isnull=True).order_by('id'))


def _held(holds):
    projects = sorted({h.project for h in holds if h.kind == 'project' and h.project})
    tokens = sorted({h.token_id for h in holds if h.kind == 'token' and h.token_id is not None})
    return projects, tokens


def held_q(table, holds):
    """A Q matching the rows of ``table`` the ``holds`` cover, or None when they cover none."""
    projects, tokens = _held(holds)
    q = Q(pk__in=[])
    if table in ('ApiCall', 'McpCall'):
        if projects:
            q |= Q(project__in=projects)
        if tokens:
            q |= Q(token_id__in=tokens)
    elif table == 'AuditLog':
        if projects:
            q |= Q(detail__project__in=projects) | Q(action__startswith='project.', target__in=projects)
        if tokens:
            q |= Q(detail__via_token__id__in=tokens)
    else:
        raise ValueError(table)
    return q if (projects or tokens) else None


def exclude_held(qs, table, holds=None):
    """``qs`` without the rows the holds cover. Excluded by primary key through a positive subquery: a NOT over a JSON key test is NULL for a
    row that lacks the key, which would drop every such row instead of keeping it."""
    q = held_q(table, active_holds() if holds is None else holds)
    return qs if q is None else qs.exclude(pk__in=qs.model._base_manager.filter(q).values('pk'))


def row_held(table, row, holds):
    """The same test as ``held_q`` for one archived row (a dict read back from an archive's JSON lines)."""
    projects, tokens = _held(holds)
    if table in ('ApiCall', 'McpCall'):
        return (row.get('project') or '') in projects or row.get('token_id') in tokens
    if table == 'AuditLog':
        detail = row.get('detail') if isinstance(row.get('detail'), dict) else {}
        via = detail.get('via_token') if isinstance(detail.get('via_token'), dict) else {}
        return (detail.get('project') in projects or (str(row.get('action') or '').startswith('project.') and row.get('target') in projects)
                or (via.get('id') is not None and via.get('id') in tokens))
    return False


def _audit(by, action, target, **detail):
    from dashboard.models import AuditLog
    try:
        os_user = getpass.getuser()
    except Exception:  # noqa: BLE001 - no login name in a bare container: the named person is what counts
        os_user = ''
    return AuditLog.objects.create(actor=None, actor_name=str(by)[:150], action=action, target=str(target)[:300],
                                   detail={**detail, 'by': str(by)[:150], 'os_user': os_user[:150]})


def _need(value, name, limit):
    value = str(value or '').strip()
    if not value:
        raise HoldError(f'{name} is required')
    return value[:limit]


def place(*, by, reason, reference, project=None, token_id=None):
    """Place a hold on one project (slug) or one API key (id). Returns the hold; writes ``legal.hold.place``."""
    from cveFeed.models import LegalHold
    from dashboard.models import ApiToken
    by, reason, reference = _need(by, 'by', 150), _need(reason, 'reason', 500), _need(reference, 'reference', 200)
    if bool(project) == (token_id is not None):
        raise HoldError('name exactly one of a project or an API key')
    with transaction.atomic():
        if project:
            hold = LegalHold.objects.create(kind='project', project=str(project)[:100], reason=reason, reference=reference, placed_by=by)
            target = f'project {hold.project}'
        else:
            token = ApiToken.objects.filter(pk=token_id).only('id', 'name').first()
            hold = LegalHold.objects.create(kind='token', token_id=int(token_id), token_name=(token.name if token else '')[:100], reason=reason,
                                            reference=reference, placed_by=by)
            target = f'API key {hold.token_id}'
        _audit(by, 'legal.hold.place', target, hold=hold.pk, kind=hold.kind, project=hold.project or None, token=hold.token_id,
               reason=reason, reference=reference)
    return hold


def clear(hold_id, *, by, reason):
    """Clear a hold. Returns it; writes ``legal.hold.clear``."""
    from cveFeed.models import LegalHold
    by, reason = _need(by, 'by', 150), _need(reason, 'reason', 500)
    with transaction.atomic():
        hold = LegalHold.objects.select_for_update().filter(pk=hold_id).first()
        if hold is None:
            raise HoldError(f'no hold {hold_id}')
        if hold.cleared_at:
            raise HoldError(f'hold {hold_id} was already cleared on {hold.cleared_at:%Y-%m-%d}')
        hold.cleared_at, hold.cleared_by, hold.clear_reason = timezone.now(), by, reason
        hold.save(update_fields=['cleared_at', 'cleared_by', 'clear_reason'])
        _audit(by, 'legal.hold.clear', f'project {hold.project}' if hold.kind == 'project' else f'API key {hold.token_id}', hold=hold.pk,
               kind=hold.kind, reason=reason, reference=hold.reference)
    return hold


# --- archives --------------------------------------------------------------------

def _read_members(path):
    """{member name: [rows]} of one archive."""
    out = {}
    with tarfile.open(path, 'r:gz') as tar:
        for member in tar.getmembers():
            if not member.isfile() or not member.name.endswith('.jsonl'):
                continue
            handle = tar.extractfile(member)
            out[member.name] = [json.loads(line) for line in handle.read().decode('utf-8').splitlines() if line.strip()]
    return out


def _write_archive(path, members):
    """Write {member name: [rows]} to ``path`` (atomically, mode 0600). An archive with no rows left is removed instead."""
    if not any(members.values()):
        if os.path.exists(path):
            os.unlink(path)
        return False
    partial = path + '.partial'
    with tarfile.open(partial, 'w:gz') as tar:
        for name, rows in members.items():
            if not rows:
                continue
            with tempfile.NamedTemporaryFile('w', suffix='.jsonl', encoding='utf-8', delete=False) as out:
                try:
                    for row in rows:
                        out.write(json.dumps(row, default=str, sort_keys=True) + '\n')
                    out.close()
                    tar.add(out.name, arcname=name)
                finally:
                    os.unlink(out.name)
    os.replace(partial, path)
    os.chmod(path, 0o600)
    return True


def _table_of(member):
    return member[:-len('.jsonl')]


def keep_held_rows(path, holds, directory, now):
    """Before an expired weekly archive is removed, copy the rows any of ``holds`` covers into one hold archive per hold. Returns how many rows."""
    if not holds:
        return 0
    kept = 0
    members = _read_members(path)
    for hold in holds:
        picked = {name: [r for r in rows if _table_of(name) in TABLES and row_held(_table_of(name), r, [hold])] for name, rows in members.items()}
        count = sum(len(rows) for rows in picked.values())
        if count:
            stamp = os.path.basename(path)[len('cvengine-logs-'):-len('.tar.gz')]
            _write_archive(os.path.join(directory, f'{HOLD_PREFIX}{hold.pk}-{stamp}.tar.gz'), picked)
            kept += count
    return kept


def prune_hold_archives(directory, holds):
    """Remove the hold archives of holds no longer in force. Returns how many files."""
    live = {h.pk for h in holds}
    removed = 0
    for name in os.listdir(directory):
        match = re.match(re.escape(HOLD_PREFIX) + r'(\d+)-.*\.tar\.gz$', name)
        if match and int(match.group(1)) not in live and os.path.isfile(os.path.join(directory, name)):
            os.unlink(os.path.join(directory, name))
            removed += 1
    return removed


# --- lawful erasure ------------------------------------------------------------------

def _digest(value):
    return 'sha256:' + hashlib.sha256(str(value).encode('utf-8')).hexdigest()[:16]


def _when(value):
    if value in (None, ''):
        return None
    if isinstance(value, datetime.datetime):
        return value if timezone.is_aware(value) else timezone.make_aware(value, datetime.timezone.utc)
    if isinstance(value, datetime.date):
        return datetime.datetime(value.year, value.month, value.day, tzinfo=datetime.timezone.utc)
    parsed = datetime.datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    return parsed if timezone.is_aware(parsed) else parsed.replace(tzinfo=datetime.timezone.utc)


def _filter_q(table, f):
    time_field = 'created_at' if table == 'AuditLog' else 'at'
    q = Q()
    if f.get('ids'):
        q &= Q(pk__in=f['ids'])
    if f.get('token_id') is not None:
        q &= Q(detail__via_token__id=f['token_id']) if table == 'AuditLog' else Q(token_id=f['token_id'])
    if f.get('user_id') is not None:
        q &= Q(actor_id=f['user_id']) if table == 'AuditLog' else Q(user_id=f['user_id'])
    if f.get('username'):
        q &= (Q(actor_name=f['username']) | Q(target=f['username'])) if table == 'AuditLog' else Q(username=f['username'])
    if f.get('project'):
        q &= (Q(detail__project=f['project']) | Q(action__startswith='project.', target=f['project'])) if table == 'AuditLog' \
            else Q(project=f['project'])
    if f.get('since'):
        q &= Q(**{f'{time_field}__gte': f['since']})
    if f.get('until'):
        q &= Q(**{f'{time_field}__lt': f['until']})
    return q


def _row_matches(table, row, f):
    """The same test as ``_filter_q`` for one archived row."""
    detail = row.get('detail') if isinstance(row.get('detail'), dict) else {}
    via = detail.get('via_token') if isinstance(detail.get('via_token'), dict) else {}
    if f.get('ids') and row.get('id') not in f['ids']:
        return False
    if f.get('token_id') is not None and (via.get('id') if table == 'AuditLog' else row.get('token_id')) != f['token_id']:
        return False
    if f.get('user_id') is not None and row.get('actor_id' if table == 'AuditLog' else 'user_id') != f['user_id']:
        return False
    if f.get('username'):
        names = (row.get('actor_name'), row.get('target')) if table == 'AuditLog' else (row.get('username'),)
        if f['username'] not in names:
            return False
    if f.get('project'):
        if table == 'AuditLog':
            if not (detail.get('project') == f['project'] or (str(row.get('action') or '').startswith('project.') and row.get('target') == f['project'])):
                return False
        elif (row.get('project') or '') != f['project']:
            return False
    stamp = row.get('created_at' if table == 'AuditLog' else 'at')
    if f.get('since') or f.get('until'):
        try:
            when = _when(stamp)
        except (TypeError, ValueError):
            return False
        if f.get('since') and when < f['since']:
            return False
        if f.get('until') and when >= f['until']:
            return False
    return True


def _model(table):
    from django.apps import apps
    return apps.get_model('dashboard' if table == 'AuditLog' else 'cveFeed', table)


def normalise_filters(**raw):
    f = {}
    if raw.get('ids'):
        f['ids'] = sorted({int(i) for i in raw['ids']})
    for key in ('token_id', 'user_id'):
        if raw.get(key) is not None:
            f[key] = int(raw[key])
    for key in ('username', 'project'):
        if raw.get(key):
            f[key] = str(raw[key])
    for key in ('since', 'until'):
        if raw.get(key):
            f[key] = _when(raw[key])
    return f


def plan_erasure(tables, filters, directory=None, include_legal_records=False):
    """Count what an erasure would remove: {table: {'live': n, 'held': n}}, plus 'archives': {file: n} (rows in weekly archives)."""
    holds = active_holds()
    out = {}
    for table in tables:
        qs = _model(table)._base_manager.filter(_filter_q(table, filters))
        if table == 'AuditLog':
            qs = qs.exclude(action__startswith=LEGAL_RECORD_PREFIX) if include_legal_records else qs.exclude(legal_record_q())
        held = held_q(table, holds)
        out[table] = {'live': exclude_held(qs, table, holds).count(), 'held': qs.filter(held).count() if held is not None else 0}
    out['archives'] = {name: n for name, n in _archive_pass(tables, filters, holds, directory, write=False,
                                                           include_legal_records=include_legal_records).items() if n}
    return out


def _archive_files(directory):
    from cveFeed.maintenance import ARCHIVE_PREFIX
    if not directory or not os.path.isdir(directory):
        return []
    return sorted(os.path.join(directory, n) for n in os.listdir(directory)
                  if (n.startswith(ARCHIVE_PREFIX) or n.startswith(HOLD_PREFIX)) and n.endswith('.tar.gz'))


def _archive_pass(tables, filters, holds, directory, write, include_legal_records=False):
    """Rows of the weekly archives that match (and are not held): {file name: n}; rewrites each file without them when ``write``.
    Hold archives (``cvengine-hold-*``) hold only held rows while their hold is in force, so they are left alone then."""
    from cveFeed.maintenance import archive_dir
    directory = directory or archive_dir()
    counts = {}
    for path in _archive_files(directory):
        name = os.path.basename(path)
        hold_file = re.match(re.escape(HOLD_PREFIX) + r'(\d+)-', name)
        if hold_file and int(hold_file.group(1)) in {h.pk for h in holds}:
            continue
        members = _read_members(path)
        removed, kept = 0, {}
        for member, rows in members.items():
            table = _table_of(member)
            if table not in tables:
                kept[member] = rows
                continue
            keep = [r for r in rows if not _row_matches(table, r, filters) or row_held(table, r, holds) or (table == 'AuditLog' and (
                str(r.get('action') or '').startswith(LEGAL_RECORD_PREFIX) or (is_legal_record(r.get('action')) and not include_legal_records)))]
            removed += len(rows) - len(keep)
            kept[member] = keep
        counts[name] = removed
        if write and removed:
            _write_archive(path, kept)
    return counts


def erase(tables, filters, *, by, reason, reference, directory=None, include_legal_records=False):
    """Delete the matching rows of ``tables`` (live and in the weekly archives), except rows under a legal hold, and write one ``legal.erasure``
    audit row in the same transaction. Returns {table: deleted, 'archives': {file: n}, 'held': {table: n}, 'audit_id': id}."""
    by, reason, reference = _need(by, 'by', 150), _need(reason, 'reason', 500), _need(reference, 'reference', 200)
    if not any(filters.get(k) not in (None, '', []) for k in ERASE_FILTERS):
        raise HoldError('name at least one selector (ids, token, user, username, project, or a time range)')
    unknown = set(tables) - set(TABLES)
    if unknown or not tables:
        raise HoldError(f'unknown table {sorted(unknown)}; pick from {", ".join(TABLES)}')
    holds = active_holds()
    deleted, held_counts = {}, {}
    with transaction.atomic():
        with connection.cursor() as cursor:  # the REST call log's trigger lets this transaction delete a young row (cveFeed 0198)
            cursor.execute("SET LOCAL cvengine.lawful_erasure = 'on'")
        for table in tables:
            model = _model(table)
            qs = model._base_manager.filter(_filter_q(table, filters))
            if table == 'AuditLog':  # the record of a hold or an earlier erasure is never erased; the other legal records only when asked
                qs = qs.exclude(action__startswith=LEGAL_RECORD_PREFIX) if include_legal_records else qs.exclude(legal_record_q())
            held = held_q(table, holds)
            held_counts[table] = qs.filter(held).count() if held is not None else 0
            qs = exclude_held(qs, table, holds)
            ids = list(qs.values_list('pk', flat=True))
            total = 0
            for start in range(0, len(ids), 5000):
                total += model._base_manager.filter(pk__in=ids[start:start + 5000]).delete()[1].get(model._meta.label, 0)
            deleted[table] = total
        with connection.cursor() as cursor:  # off again at once, in case a caller's own transaction goes on after this one
            cursor.execute("SET LOCAL cvengine.lawful_erasure = 'off'")
        shown = {k: (v.isoformat() if isinstance(v, datetime.datetime) else v) for k, v in filters.items()}
        if 'username' in shown:
            shown['username'] = _digest(shown['username'])
        archives = _archive_pass(tables, filters, holds, directory, write=False, include_legal_records=include_legal_records)  # counted now, rewritten once the rows are gone for good
        row = _audit(by, 'legal.erasure', reference, tables=list(tables), filters=shown, deleted=deleted, held=held_counts,
                     archives={k: v for k, v in archives.items() if v}, reason=reason, reference=reference,
                     legal_records_included=bool(include_legal_records))
    _archive_pass(tables, filters, holds, directory, write=True, include_legal_records=include_legal_records)
    logger.warning('lawful erasure by %s (%s): %s', by, reference, deleted)
    return {**deleted, 'archives': {k: v for k, v in archives.items() if v}, 'held': held_counts, 'audit_id': row.pk}
