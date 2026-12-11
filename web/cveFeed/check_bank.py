"""The shared check bank: detection records a model already wrote on one server, offered to every other server so none pays to write
the same record again.

A bank file is a gzip of JSON lines. Line 1 is the header ``{"format": 1, "kind": "cvengine-detection-bank", ...}``; every other line is one
record: the CVE id, the model that wrote it, the schema it was written under, the hash of the CVE data it was written from
(``content_hash``), when it was written, and the strategy. ``<file>.manifest.json`` beside it carries the count, size and sha256.

Export (``export_bank``, the ``export_check_bank`` command) only reads. It takes the records this server's own model wrote and nothing else:
never a rules or manual record, never a record an administrator steered with guidance or a strategy of their own, never a record whose
CVE changed since the model read it, never a local-only CVE, never a record that itself came from the bank. Every line is validated again
and scanned with the seed's strict scrub (``cveFeed.seed_scrub``) for this server's own names, hosts, addresses, internal paths and
secrets, and the model's ``revision_note`` (where a revision says what it was told) is never written.
"""
import gzip
import hashlib
import json
import os
import tempfile

from django.utils import timezone

from cveFeed import detection
from cveFeed.models import CVEDetection

FORMAT = 1
KIND = 'cvengine-detection-bank'
MODEL_PREFIX = 'bank:'  # ``CVEDetection.ai_model`` of a record that came from the bank: ``bank:<the model that wrote it>``
DROPPED_KEYS = ('validation', 'revision_note')  # recomputed by the importer / may quote what an administrator told the model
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


def export_bank(path, scrub=None, stage=None):
    """Write this server's own model records to ``path`` (and ``path`` + ``.manifest.json``). Reads only. Returns the manifest, whose
    ``skipped`` counts every record left out by reason (``guided``, ``stale``, ``invalid``, ``scrub:<reason>``); it never holds the text."""
    from cveFeed import seed_scrub
    say = stage or (lambda text: None)
    scrub = scrub if scrub is not None else seed_scrub.Scrub.from_database()
    guided_ids, guided_records = guided_cves()
    skipped, models, count = {}, {}, 0

    def skip(reason):
        skipped[reason] = skipped.get(reason, 0) + 1

    directory = os.path.dirname(os.path.abspath(path))
    handle, tmp = tempfile.mkstemp(prefix='.check-bank-', dir=directory)
    os.close(handle)
    say('Writing the records')
    try:
        with gzip.open(tmp, 'wt', encoding='utf-8', compresslevel=9) as out:
            out.write(json.dumps({'format': FORMAT, 'kind': KIND, 'generated_at': timezone.now().isoformat(),
                                  'detection_schema': detection.SCHEMA_VERSION}) + '\n')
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
                'skipped': skipped, 'bytes': os.path.getsize(path), 'sha256': digest.hexdigest()}
    with open(path + '.manifest.json', 'w', encoding='utf-8') as f:
        json.dump(manifest, f, indent=1, sort_keys=True)
    return manifest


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
