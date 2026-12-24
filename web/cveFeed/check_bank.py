"""The shared check bank: detection records a model already wrote on one server, offered to every other server so none pays to write
the same record again.

A bank file is a gzip of JSON lines. Line 1 is the header ``{"format": 1, "kind": "cvengine-detection-bank", ...}``; every other line is one
record: the CVE id, the model that wrote it, the schema it was written under, the hash of the CVE data it was written from
(``content_hash``), when it was written, and the strategy. ``<file>.manifest.json`` beside it carries the count, size and sha256. A line with ``"type": "alias"`` is a product name mapping
(``cveFeed.alias_bank``); a line with no ``type`` (or ``"detection"``) is a detection record, and a line of a type this release does not
know is counted and skipped. A server on an older release reads only detection lines: an alias line has no ``cve_id`` and no ``source``, so
its ``clean_line`` counts it invalid and moves on.

Export (``export_bank``, the ``export_check_bank`` command) only reads. It takes the records this server's own model wrote and nothing else:
never a rules or manual record, never a record an administrator steered with guidance or a strategy of their own, never a record whose
CVE changed since the model read it, never a local-only CVE, never a record that itself came from the bank. Every line is validated again
and scanned with the seed's strict scrub (``cveFeed.seed_scrub``) for this server's own names, hosts, addresses, internal paths and
secrets, and the model's ``revision_note`` (where a revision says what it was told) is never written.

Import (``import_bank``, run once a day by the authoring task through ``run_scheduled``, and by the ``import_check_bank`` command) trusts
nothing in the file. Each line is validated again exactly as a model answer is (``detection.validate_strategy``: the fixed check kinds,
allowlisted parameters, ``read_only`` only, no commands) and its commands are rendered here; it is scanned with this server's own strict
scrub; and it is used only when this server's copy of the CVE has the same ``content_hash``. A record a person wrote or this server's
own model wrote always wins: the bank fills only a CVE with no record, a rules record, or a model record of unknown origin (an older seed's).
An imported record is marked ``ai_model = "bank:<model>"``, counts as answered (so the model is not asked for it), and any authoring
question already queued for it is expired. Runs are bounded in time and resume from a durable cursor.
"""
import gzip
import hashlib
import json
import logging
import os
import re
import tempfile
import time

from django.utils import timezone

from cveFeed import detection
from cveFeed.models import CVEDetection

logger = logging.getLogger(__name__)

FORMAT = 1
KIND = 'cvengine-detection-bank'
MODEL_PREFIX = 'bank:'  # ``CVEDetection.ai_model`` of a record that came from the bank: ``bank:<the model that wrote it>``
DROPPED_KEYS = ('validation', 'revision_note')  # recomputed by the importer / may quote what an administrator told the model
DEFAULT_URL = 'https://github.com/hevnsnt/CVEngine/releases/download/detection-bank/detection-bank.jsonl.gz'
DETECTION, ALIAS = 'detection', 'alias'  # the record types (``type`` of a line; absent means detection, as every older file is)
RECORD_TYPES = (DETECTION, ALIAS)
GUIDED_ACTION = 'cve.detection.update'  # the audit entry of an administrator's guidance or strategy for one CVE (agentapi.services)


def content_hash(cve):
    """What a record was written from: the CVE's description, CVSS vector and affected products. Two servers with the same hash hold the same
    CVE data, so a record one wrote fits the other. The exploitation flags and reference counts are left out: they move with feed timing and
    do not change how a CVE is detected."""
    parts = [cve.original_description or cve.summary or '', cve.cvss_vector or '', cve.affected]
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()


def strategy_for_bank(strategy):
    """The strategy as the bank carries it: validated, without the rendered parts and the fields that never travel. None when unusable."""
    clean, _problems = detection.validate_strategy(strategy)
    if clean is None:
        return None
    return {k: v for k, v in clean.items() if k not in DROPPED_KEYS and v not in ('', [], None)}


def guided_cves():
    """The CVE ids an administrator steered on this server (guidance or a strategy, from the audit log), and the record ids that ever had a
    guidance question (``cve_detection:<record>:guidance``). Such a record may carry what the administrator wrote, so it never leaves."""
    from cveFeed.models import AIJob
    from dashboard.models import AuditLog
    cve_ids = {t.upper() for t in AuditLog.objects.filter(action=GUIDED_ACTION).values_list('target', flat=True).iterator() if t}
    records = set()
    for dedupe in AIJob.objects.filter(kind='cve_detection', dedupe__endswith=':guidance').values_list('dedupe', flat=True).iterator():
        parts = dedupe.split(':')
        if len(parts) == 3 and parts[1].isdigit():
            records.add(int(parts[1]))
    return cve_ids, records


def candidates():
    """The records this server's own model wrote: source ``ai`` with a model named, not from the bank, not a local-only CVE."""
    return (CVEDetection.objects.filter(source='ai').exclude(ai_model='').exclude(ai_model__startswith=MODEL_PREFIX)
            .filter(cve_entry__local_only=False).select_related('cve_entry').order_by('pk'))


def line_for(row):
    """One bank line for a record, or ``(None, reason)``: ``stale`` (the CVE changed since the model read it) or ``invalid``."""
    from cveFeed import detection_author
    cve = row.cve_entry
    if not row.ai_input_hash or row.ai_input_hash != detection_author.input_hash(cve):
        return None, 'stale'
    strategy = strategy_for_bank(row.strategy)
    if strategy is None:
        return None, 'invalid'
    return {'cve_id': cve.cve_id, 'source': 'ai', 'model': row.ai_model[:100], 'schema_version': row.schema_version,
            'content_hash': content_hash(cve), 'written_at': row.updated_at.isoformat() if row.updated_at else None,
            'strategy': strategy}, None


def _header():
    return {'format': FORMAT, 'kind': KIND, 'generated_at': timezone.now().isoformat(), 'detection_schema': detection.SCHEMA_VERSION,
            'record_types': list(RECORD_TYPES)}


def export_bank(path, scrub=None, stage=None, aliases=True):
    """Write this server's own model records to ``path`` (and ``path`` + ``.manifest.json``), then its own accepted name mappings
    (``cveFeed.alias_bank``) unless ``aliases`` is False. Reads only. Returns the manifest, whose ``skipped`` counts every record left out by
    reason (``guided``, ``stale``, ``invalid``, ``scrub:<reason>``) and ``alias_skipped`` every mapping left out (``private_name``,
    ``invalid``, ``scrub:<reason>``); it never holds the text."""
    from cveFeed import alias_bank, seed_scrub
    say = stage or (lambda text: None)
    scrub = scrub if scrub is not None else seed_scrub.Scrub.from_database()
    guided_ids, guided_records = guided_cves()
    skipped, models, count = {}, {}, 0
    alias_lines, alias_skipped = alias_bank.export_lines(scrub) if aliases else ([], {})
    alias_models = {}

    def skip(reason):
        skipped[reason] = skipped.get(reason, 0) + 1

    directory = os.path.dirname(os.path.abspath(path))
    handle, tmp = tempfile.mkstemp(prefix='.check-bank-', dir=directory)
    os.close(handle)
    say('Writing the records')
    try:
        with gzip.open(tmp, 'wt', encoding='utf-8', compresslevel=9) as out:
            out.write(json.dumps(_header()) + '\n')
            for row in candidates().iterator(chunk_size=500):
                if row.pk in guided_records or row.cve_entry.cve_id.upper() in guided_ids:
                    skip('guided')
                    continue
                line, reason = line_for(row)
                if line is None:
                    skip(reason)
                    continue
                found = scrub.check({'model': line['model'], 'strategy': line['strategy']}, strict=True)
                if found:
                    for item in sorted(found):
                        skip('scrub:' + item)
                    continue
                out.write(json.dumps(line, separators=(',', ':'), sort_keys=True) + '\n')
                models[line['model']] = models.get(line['model'], 0) + 1
                count += 1
            for line in alias_lines:
                out.write(json.dumps(line, separators=(',', ':'), sort_keys=True) + '\n')
                alias_models[line['model']] = alias_models.get(line['model'], 0) + 1
        digest = hashlib.sha256()
        with open(tmp, 'rb') as f:
            for block in iter(lambda: f.read(1 << 20), b''):
                digest.update(block)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    manifest = {'format': FORMAT, 'kind': KIND, 'generated_at': timezone.now().isoformat(), 'count': count, 'models': models,
                'skipped': skipped, 'aliases': len(alias_lines), 'alias_models': alias_models, 'alias_skipped': alias_skipped,
                'bytes': os.path.getsize(path), 'sha256': digest.hexdigest()}
    with open(path + '.manifest.json', 'w', encoding='utf-8') as f:
        json.dump(manifest, f, indent=1, sort_keys=True)
    return manifest


def record_type(raw):
    """The record type of a decoded line: ``detection`` when it names none (every file before name mappings), else what it says."""
    if isinstance(raw, dict) and 'type' in raw:
        return raw['type'] if isinstance(raw['type'], str) else ''
    return DETECTION


def read_lines(path, max_line=256 * 1024):
    """The header and then the record lines of a bank file, each decoded; an over-long or undecodable line is skipped. ValueError when the
    file is not a bank."""
    with gzip.open(path, 'rb') as handle:
        first = handle.readline(max_line + 1)
        try:
            header = json.loads(first.decode('utf-8', errors='replace'))
        except ValueError:
            header = None
        if not isinstance(header, dict) or header.get('format') != FORMAT or header.get('kind') != KIND:
            raise ValueError('not a cvENGINE check bank file')
        yield header
        while True:
            line = handle.readline(max_line + 1)
            if not line:
                break
            if len(line) > max_line and not line.endswith(b'\n'):
                while True:  # read past the rest of an over-long line without keeping it
                    chunk = handle.readline(max_line + 1)
                    if not chunk or chunk.endswith(b'\n'):
                        break
                continue
            if not line.strip():
                continue
            try:
                yield json.loads(line.decode('utf-8', errors='replace'))
            except ValueError:
                yield None


# --- import -----------------------------------------------------------------------------------------------------------------

MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
IMPORT_SECONDS = 90  # one scheduled run's share of the authoring task; the next run resumes where this one stopped
IMPORT_BATCH = 500
FETCH_EVERY = 24 * 3600  # a complete import is checked against the published file once a day
FAILURE_WAIT = 6 * 3600  # a failed fetch is not retried before this
LANE_FILE, LANE_LINE, LANE_DONE = 'check_bank_file', 'check_bank_line', 'check_bank_done'  # BackgroundCursor rows
_MODEL = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,99}\Z')
_HASH = re.compile(r'^[0-9a-f]{64}\Z')
REASONS = ('invalid', 'scrub', 'unknown_cve', 'local_only', 'changed', 'local_wins', 'already', 'unknown_type')


def enabled():
    return os.environ.get('CVENGINE_CHECK_BANK', '1').strip().lower() not in ('0', 'off', 'false', 'no')


def bank_url():
    return os.environ.get('CVENGINE_CHECK_BANK_URL', DEFAULT_URL).strip()


def _sha_key(sha256):
    """The file's sha256 as the number a BackgroundCursor row can hold (its first 60 bits)."""
    return int(sha256[:15], 16)


def _cursor(lane):
    from cveFeed.models import BackgroundCursor
    return BackgroundCursor.objects.get_or_create(lane=lane)[0]


def _set(lane, value):
    from cveFeed.models import BackgroundCursor
    BackgroundCursor.objects.update_or_create(lane=lane, defaults={'last_pk': value})


def clean_line(raw):
    """``(line, None)`` with the strategy validated, or ``(None, 'invalid')``. Nothing the file says is taken unchecked."""
    from cveFeed import seed
    if not isinstance(raw, dict) or raw.get('source') != 'ai':
        return None, 'invalid'
    cve_id, model, digest = raw.get('cve_id'), raw.get('model'), raw.get('content_hash')
    if not (isinstance(cve_id, str) and seed.CVE_ID.match(cve_id) and isinstance(model, str) and _MODEL.match(model)
            and not model.startswith(MODEL_PREFIX) and isinstance(digest, str) and _HASH.match(digest)):
        return None, 'invalid'
    strategy, _problems = detection.validate_strategy(raw.get('strategy'))
    if strategy is None:
        return None, 'invalid'
    strategy.pop('revision_note', None)
    strategy.pop('precond', None)  # a rule from another install was never checked against this server's advisory text or second model
    try:
        schema = min(detection.SCHEMA_VERSION, max(1, int(raw.get('schema_version') or 1)))
    except (TypeError, ValueError):
        schema = 1
    return {'cve_id': cve_id, 'model': model, 'content_hash': digest, 'schema_version': schema, 'strategy': strategy}, None


def _fillable(row, line):
    """Why an existing record keeps its place (a reason), or None when the bank line may replace it."""
    if row.source == 'manual':
        return 'local_wins'
    if row.source == 'ai' and row.ai_model and not row.ai_model.startswith(MODEL_PREFIX):
        return 'local_wins'  # this server's own model wrote it
    if row.ai_model.startswith(MODEL_PREFIX) and row.schema_version >= line['schema_version']:
        return 'already'  # from the bank already; only a record written under a newer schema replaces it
    return None


def _apply_batch(lines, scrub, counts):
    """Write the usable lines of one batch. Returns the ids of the records written."""
    from django.db.models import Q
    from cveFeed import detection_author
    from cveFeed.models import CVEEntry
    by_id = {c.cve_id: c for c in CVEEntry.objects.filter(cve_id__in=[line['cve_id'] for line in lines])
             .only('id', 'cve_id', 'original_description', 'summary', 'cvss_vector', 'affected', 'local_only', 'title', 'cvss', 'kev',
                   'exploit_db', 'references')}
    rows = {d.cve_entry_id: d for d in CVEDetection.objects.filter(cve_entry_id__in=[c.id for c in by_id.values()])
            .only('id', 'cve_entry_id', 'source', 'ai_model', 'schema_version')}
    now = timezone.now()
    written, new = [], []
    for line in lines:
        cve = by_id.get(line['cve_id'])
        reason = ('unknown_cve' if cve is None else 'local_only' if cve.local_only else
                  'changed' if content_hash(cve) != line['content_hash'] else
                  'scrub' if scrub.check(line['strategy'], strict=True) else None)
        row = rows.get(cve.id) if cve is not None else None
        if reason is None and row is not None:
            reason = _fillable(row, line)
        if reason:
            counts[reason] += 1
            continue
        fields = {'source': 'ai', 'strategy': detection.finalize(line['strategy'], cve.cvss_vector), 'schema_version': line['schema_version'],
                  'ai_model': (MODEL_PREFIX + line['model'])[:128], 'ai_attempted_at': now, 'ai_input_hash': detection_author.input_hash(cve),
                  'ai_problems': [], 'ai_failures': 0, 'ai_retry_at': None, 'rules_at': None}  # rules_at None: this server's rules merge in
        if row is None:
            new.append(CVEDetection(cve_entry_id=cve.id, **fields))
            continue
        # written only if nobody took the record over meanwhile (a person, or this server's own model)
        done = (CVEDetection.objects.filter(pk=row.pk).exclude(source='manual')
                .filter(Q(source='rules') | Q(ai_model='') | Q(ai_model__startswith=MODEL_PREFIX)).update(updated_at=now, **fields))
        if done:
            written.append(row.pk)
            counts['written'] += 1
        else:
            counts['local_wins'] += 1
    if new:
        created = CVEDetection.objects.bulk_create(new, ignore_conflicts=True)
        ids = set(CVEDetection.objects.filter(cve_entry_id__in=[d.cve_entry_id for d in created], ai_model__startswith=MODEL_PREFIX)
                  .values_list('pk', flat=True))
        written.extend(ids)
        counts['written'] += len(ids)
        counts['local_wins'] += len(new) - len(ids)
    return written


def _expire_questions(record_ids):
    """The authoring questions already queued for records the bank just filled: never asked, so never paid for."""
    if not record_ids:
        return 0
    from cveFeed.models import AIJob
    from cvengine.state_machines import AI_EXPIRED, AI_JOB, AI_QUEUED
    dedupes = [f'cve_detection:{pk}:author' for pk in record_ids]
    return AI_JOB.move(AIJob.objects.filter(kind='cve_detection', dedupe__in=dedupes), AI_EXPIRED, only_from=(AI_QUEUED,),
                       finished_at=timezone.now(), error_category='check_bank')


def import_bank(path, sha256, seconds=None, batch=IMPORT_BATCH, scrub=None):
    """Import a verified bank file, from where the last run on the same file stopped, for at most ``seconds``. Returns the counts; ``done``
    is True when the whole file has been read. Safe to run again: a record already from the bank is not written twice."""
    from cveFeed import seed_scrub
    deadline = time.monotonic() + (IMPORT_SECONDS if seconds is None else seconds)
    scrub = scrub if scrub is not None else seed_scrub.Scrub.from_database()
    key = _sha_key(sha256)
    if _cursor(LANE_FILE).last_pk != key:
        _set(LANE_FILE, key)
        _set(LANE_LINE, 0)
    start = _cursor(LANE_LINE).last_pk
    from cveFeed import alias_bank
    counts = {'read': 0, 'written': 0, 'questions_expired': 0, **{r: 0 for r in REASONS}, 'aliases_accepted': 0, 'aliases_held': 0,
              **{r: 0 for r in alias_bank.REASONS}, 'done': False}
    stream = read_lines(path)
    next(stream)  # the header was checked by read_lines
    number, pending, pending_aliases = 0, [], []

    def flush():
        if pending:
            written = _apply_batch(pending, scrub, counts)
            counts['questions_expired'] += _expire_questions(written)
            pending.clear()
        if pending_aliases:
            alias_bank.apply_batch(pending_aliases, scrub, counts)
            pending_aliases.clear()
        _set(LANE_LINE, number)

    for raw in stream:
        number += 1
        if number <= start:
            continue
        counts['read'] += 1
        kind = record_type(raw)
        if kind == ALIAS:
            line, reason = alias_bank.clean_line(raw)
            target = pending_aliases
        elif kind == DETECTION:
            line, reason = clean_line(raw)
            target = pending
        else:
            line, reason, target = None, 'unknown_type', None  # a record type of a later release: skipped, never an error
        if line is None:
            counts[reason] += 1
        else:
            target.append(line)
        if counts['read'] % batch == 0:
            flush()
            if time.monotonic() >= deadline:
                return counts
    flush()
    counts['done'] = True
    _set(LANE_DONE, key)
    return counts


def _get_manifest(session, url):
    with session.get(url, stream=True, timeout=30) as response:
        response.raise_for_status()
        body = b''
        for block in response.iter_content(8192):
            body += block
            if len(body) > MAX_MANIFEST_BYTES:
                raise ValueError('the check bank manifest is larger than expected')
    try:
        manifest = json.loads(body.decode('utf-8'))
    except ValueError:
        manifest = None
    if (not isinstance(manifest, dict) or manifest.get('format') != FORMAT or manifest.get('kind') != KIND
            or not _HASH.match(str(manifest.get('sha256', ''))) or not isinstance(manifest.get('bytes'), int)):
        raise ValueError('the check bank manifest is missing or not understood')
    if manifest['bytes'] > MAX_DOWNLOAD_BYTES:
        raise ValueError('the check bank is larger than the download limit')
    return manifest


def download_bank(manifest, url, session, directory=None):
    """Fetch the bank file and check it against its manifest's size and sha256; returns the local path."""
    handle, path = tempfile.mkstemp(prefix='check-bank-', suffix='.jsonl.gz', dir=directory or tempfile.gettempdir())
    digest, size = hashlib.sha256(), 0
    try:
        with os.fdopen(handle, 'wb') as out, session.get(url, stream=True, timeout=60) as response:
            response.raise_for_status()
            for block in response.iter_content(1 << 20):
                size += len(block)
                if size > manifest['bytes']:
                    raise ValueError('the check bank is larger than its manifest says')
                digest.update(block)
                out.write(block)
        if size != manifest['bytes'] or digest.hexdigest() != manifest['sha256']:
            raise ValueError('the check bank does not match the size and checksum in its manifest')
    except BaseException:
        os.unlink(path)
        raise
    return path


def run_scheduled(session=None, seconds=None, now=None):
    """The authoring task's daily look at the bank: nothing when it is off, when the last complete import is under a day old, or when the
    published file is the one already imported; otherwise download, verify and import (bounded, resumed by the next run). Never raises."""
    from django.core.cache import cache
    if not enabled():
        return {'skipped': 'off'}
    url = bank_url()
    if not url.startswith('https://'):
        return {'skipped': 'the check bank URL must be https'}
    done, current = _cursor(LANE_DONE), _cursor(LANE_FILE)
    now = now or timezone.now()
    if done.last_pk and done.last_pk == current.last_pk and (now - done.updated_at).total_seconds() < FETCH_EVERY:
        return {'skipped': 'up to date'}
    if cache.get('cvengine:check-bank-failed'):
        return {'skipped': 'waiting after a failed fetch'}
    import requests
    session = session or requests.Session()
    path = None
    try:
        manifest = _get_manifest(session, url + '.manifest.json')
        key = _sha_key(manifest['sha256'])
        if done.last_pk == key:
            _set(LANE_DONE, key)  # the published file is the one imported: checked again in a day
            _set(LANE_FILE, key)
            return {'skipped': 'up to date'}
        path = download_bank(manifest, url, session)
        return import_bank(path, manifest['sha256'], seconds=seconds)
    except Exception as exc:  # noqa: BLE001 - the bank only saves model calls; authoring carries on without it
        logger.warning('check bank not imported: %s', exc)
        cache.set('cvengine:check-bank-failed', 1, FAILURE_WAIT)
        return {'skipped': 'failed', 'error': str(exc)[:200]}
    finally:
        if path and os.path.exists(path):
            os.unlink(path)


def verify_file(path):
    """The manifest beside a local bank file (``<file>.manifest.json``), checked against the file's size and sha256; ValueError otherwise."""
    try:
        with open(path + '.manifest.json', 'rb') as f:
            body = f.read(MAX_MANIFEST_BYTES + 1)
        manifest = json.loads(body.decode('utf-8')) if len(body) <= MAX_MANIFEST_BYTES else None
    except (OSError, ValueError):
        manifest = None
    if not isinstance(manifest, dict) or manifest.get('kind') != KIND or not _HASH.match(str(manifest.get('sha256', ''))):
        raise ValueError('the check bank manifest is missing or not understood')
    digest = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            digest.update(block)
    if os.path.getsize(path) != manifest.get('bytes') or digest.hexdigest() != manifest['sha256']:
        raise ValueError('the check bank does not match the size and checksum in its manifest')
    return manifest


def bank_records():
    """How many detection records on this server came from the bank."""
    return CVEDetection.objects.filter(ai_model__startswith=MODEL_PREFIX).count()


SAVING_DAYS = 30


def saving_usd(records, now=None):
    """What ``records`` bank records saved, at this server's own price for one authoring answer: the cost of the detection answers of the
    last ``SAVING_DAYS`` days (priced at the rates entered on the AI usage page) divided by their number, times ``records``. None when no
    answer was priced in that window (no price entered, or no answer yet), so the page never shows a made-up figure."""
    import datetime
    from decimal import Decimal
    from django.db.models import Count, Sum
    from cveFeed import ai_usage
    from cveFeed.models import AIPriceRate, AIUsage
    if not records:
        return None
    since = (now or timezone.now()) - datetime.timedelta(days=SAVING_DAYS)
    rows = (AIUsage.objects.filter(stage='cve_detection', status='succeeded', started_at__gte=since).values('provider', 'model')
            .annotate(calls=Count('id'), input_sum=Sum('input_tokens'), output_sum=Sum('output_tokens'),
                      cache_read_sum=Sum('cache_read_tokens'), cache_write_sum=Sum('cache_write_tokens')))
    rates = {(r.provider, r.model): r for r in AIPriceRate.objects.all()}
    calls, cost = 0, Decimal(0)
    for row in rows:
        amount = ai_usage._estimate(row, rates.get((row['provider'], row['model'])))
        if amount is None:
            continue
        calls += row['calls']
        cost += Decimal(amount)
    if not calls:
        return None
    return str((cost / calls * records).quantize(Decimal('0.01')))


# --- building the published bank from several servers' exports ---------------------------------------------------------------

def _rank(line, raw):
    return (line['schema_version'], str(raw.get('written_at') or ''))


def build_bank(paths, out_path):
    """Merge export files (each with its manifest beside it) into one bank file: every line validated again, scanned for secrets, internal
    paths and private addresses (no server's own names are known here; each export already left those out), one detection line per CVE (the
    higher schema, then the newer write) and one name mapping line per product (the higher confidence, then the model name). Detection lines
    come first and keep the shape every older release reads; name mapping lines follow. Uses no database. Returns the manifest."""
    from cveFeed import alias_bank, seed_scrub
    scrub = seed_scrub.Scrub()
    best, aliases = {}, {}
    stats = {'inputs': 0, 'read': 0, 'invalid': 0, 'scrub': 0, 'duplicates': 0, 'conflicts': 0, 'alias_read': 0, 'alias_invalid': 0,
             'alias_scrub': 0, 'alias_duplicates': 0, 'alias_conflicts': 0, 'unknown_type': 0}
    for path in paths:
        verify_file(path)
        stats['inputs'] += 1
        stream = read_lines(path)
        next(stream)
        for raw in stream:
            kind = record_type(raw)
            if kind == ALIAS:
                stats['alias_read'] += 1
                line, _reason = alias_bank.clean_line(raw)
                if line is None:
                    stats['alias_invalid'] += 1
                elif scrub.check({'vendor': line['vendor'], 'product': line['product'], 'aliases': line['aliases'], 'model': line['model']},
                                 strict=True):
                    stats['alias_scrub'] += 1
                else:
                    alias_bank.merge(aliases, line, stats)
                continue
            if kind != DETECTION:
                stats['unknown_type'] += 1
                continue
            stats['read'] += 1
            line, _reason = clean_line(raw)
            if line is None:
                stats['invalid'] += 1
                continue
            if scrub.check({'model': line['model'], 'strategy': line['strategy']}, strict=True):
                stats['scrub'] += 1
                continue
            line['written_at'] = str(raw.get('written_at') or '')[:40] or None
            held = best.get(line['cve_id'])
            if held is not None:
                stats['duplicates'] += 1
                stats['conflicts'] += held['strategy'] != line['strategy']
                if _rank(held, held) >= _rank(line, line):
                    continue
            best[line['cve_id']] = line
    directory = os.path.dirname(os.path.abspath(out_path))
    handle, tmp = tempfile.mkstemp(prefix='.check-bank-', dir=directory)
    os.close(handle)
    models, alias_models = {}, {}
    try:
        with gzip.open(tmp, 'wt', encoding='utf-8', compresslevel=9) as out:
            out.write(json.dumps(_header()) + '\n')
            for cve_id in sorted(best):
                line = best[cve_id]
                out.write(json.dumps({**line, 'source': 'ai'}, separators=(',', ':'), sort_keys=True) + '\n')
                models[line['model']] = models.get(line['model'], 0) + 1
            for digest in sorted(aliases):
                line = aliases[digest]
                out.write(json.dumps(line, separators=(',', ':'), sort_keys=True) + '\n')
                alias_models[line['model']] = alias_models.get(line['model'], 0) + 1
        digest = hashlib.sha256()
        with open(tmp, 'rb') as f:
            for block in iter(lambda: f.read(1 << 20), b''):
                digest.update(block)
        os.replace(tmp, out_path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    manifest = {'format': FORMAT, 'kind': KIND, 'generated_at': timezone.now().isoformat(), 'count': len(best), 'models': models,
                'aliases': len(aliases), 'alias_models': alias_models, 'merged': stats, 'bytes': os.path.getsize(out_path),
                'sha256': digest.hexdigest()}
    with open(out_path + '.manifest.json', 'w', encoding='utf-8') as f:
        json.dump(manifest, f, indent=1, sort_keys=True)
    return manifest
