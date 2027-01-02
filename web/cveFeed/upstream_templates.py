"""The nuclei templates upstream published since the release the Sentinels pin, for the CVEs that matter on this server.

Only templates of the pinned release are in the index, so a check for a newly exploited CVE waited for two releases: upstream's and the Sentinel's. This
module reads the one list upstream keeps of its CVE templates (``cves.json`` on its main branch, a conditional request every three hours) and compares it
with the installed index. What the index lacks is a row (``UpstreamTemplate``). The file itself is downloaded only for a CVE that is known exploited or
matched on a host here, at a full commit, never at a branch, and its sha256 is kept.

A file counts only with upstream's own signature (``signature_problem``): the ``digest-v2`` line, verified with the key nuclei v3.12.0 carries. Upstream
retired the key before it on January 1, 2027 and trusts nothing it signed, so a file with only the old line is refused until upstream signs it again. Every
judged file is read again about once a day: when it changed or is gone, the draft or the check made from it is retired.

Nothing runs because upstream published it. Each text is judged by the same deterministic gate as an AI-written check (``templategen.gate_problem``:
GET, HEAD or OPTIONS, no body, no credentials, no step outside the scanned host, a real matcher, the allowlist each Sentinel applies again). A text that
fails is kept as evidence for the AI-written check (``cveFeed.check_evidence``) and never runs. A text that passes becomes a draft ``GeneratedTemplate``
and goes through ``cveFeed.templatevalidate``: a Sentinel's syntax check with the benign page, and the offline fixture with the second reading when what is
published allows one. Without one it is used all the same while it is, to the letter, the file upstream signed (``official_problem``): a template of the
installed release, from the same publisher with the same signature, needs no more. What was judged of the file, or of the template a later release installs,
holds for the copy at every run (``hold``). Only then is its exact
text sent to a Sentinel, bound by sha256 (``agentapi.ai_checks``, contract 4 and later), so no new scanner release is needed. That road is closed while a
person has not turned on the validation of written checks.
"""
import hashlib
import json
import logging
import os
import re
from datetime import timedelta

from django.db.models import Count, Q
from django.utils import timezone

from cveFeed.models import UpstreamTemplate

logger = logging.getLogger(__name__)

REPOSITORY = 'projectdiscovery/nuclei-templates'
LIST_URL = f'https://raw.githubusercontent.com/{REPOSITORY}/main/cves.json'
COMMIT_URL = f'https://api.github.com/repos/{REPOSITORY}/commits/main'
FILE_URL = f'https://raw.githubusercontent.com/{REPOSITORY}/{{commit}}/{{path}}'
SOURCE = 'upstream_templates'    # the IntelSource row: the list's ETag and when it was read
WRITER = 'upstream:nuclei-templates'  # GeneratedTemplate.ai_model of a draft made from an upstream file, with its commit
PER_RUN = 40                     # files one run downloads
PER_CVE = 3                      # files of one CVE that are judged; one of them at a time is a draft
READ_AGAIN = timedelta(hours=24)  # a judged file is read again after this
ASKED_WITHIN = timedelta(days=14)  # a file that was not read again for this long may be withdrawn: an untested copy of it waits
FRESH_FOR = timedelta(days=7)     # how long a check that became usable makes the hosts due that were validated before it: after that the usual round has come by
MAX_LIST, MAX_FILE = 30_000_000, 200_000  # bytes: the list, and one file
MAX_DRAFT = 20000                # templategen.MAX_TEMPLATE_BYTES: what a written check may hold
_PATH = re.compile(r'(?:http|network|tcp|ssl|dns|javascript|code|headless|file|workflows)/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.yaml')
_COMMIT = re.compile(r'[0-9a-f]{40}')
_ID = re.compile(r'^(id:[ \t]*)(CVE-\d{4}-\d{4,})[ \t]*$', re.M)
_SIGNATURE = re.compile(r'(?:\n# digest(?:-v\d+)?: [0-9a-f:]+[ \t\r]*)+\s*\Z')
# The public key of ProjectDiscovery's template signer: pkg/keys/nuclei.crt of nuclei v3.12.0 (commit 6edb548ccb). When upstream changes it again, no file passes
# until this constant follows, which is the safe way round
SIGNER_KEY = (b'-----BEGIN PUBLIC KEY-----\n'
              b'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEURcbJbNVisTFENWJYA/X/NH/3Ioi\n'
              b'bmdf5zQWkB5XHoi6S3smd8X6uTQ5L52BgmOF3KGutyRgYHvYW4FD/0dPOQ==\n'
              b'-----END PUBLIC KEY-----\n')
# all that may follow the signed text: the line of today's key and, for older nuclei releases, one line of the retired key
_SIGNED = re.compile(rb'\n# digest-v2: ([0-9a-f]{16,400}):[0-9a-f]{32}(?:\r?\n# digest: [0-9a-f]+:[0-9a-f]{32})?\s*\Z')
WITHDREW = 'upstream withdrew this template'
INSTALLED_NOW = 'template not validated: the installed release has this template now, and that one is used'


def enabled():
    """CVENGINE_UPSTREAM_TEMPLATES=0 turns the lookup off (an install without internet access); so does CVENGINE_INTEL=0, as for the other feeds."""
    return os.environ.get('CVENGINE_UPSTREAM_TEMPLATES', '1') != '0' and os.environ.get('CVENGINE_INTEL', '1') != '0'


def signature_problem(raw):
    """Why the bytes of a file do not carry a valid signature of upstream's current key, or ''. The check nuclei v3.12.0 makes: ECDSA over the sha256 of the text
    before the signature line, trimmed, with Unix line ends. The signature is a byte string in Go's ``gob`` form."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    found = _SIGNED.search(raw)
    if not found or len(found.group(1)) % 2:
        return 'it has no signature of the key upstream uses now'
    gob = bytes.fromhex(found.group(1).decode())
    if not 8 < len(gob) < 128 or gob[:4] != bytes((len(gob) - 1, 0x0a, 0, len(gob) - 4)):
        return 'its signature cannot be read'
    try:
        serialization.load_pem_public_key(SIGNER_KEY).verify(gob[4:], raw[:found.start()].strip().replace(b'\r\n', b'\n'), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return "its signature does not fit: the text was changed after upstream signed it, or somebody else signed it"
    return ''


def _ask(url, headers, get, limit):
    """``(status, headers, body)`` of one of the fixed addresses. No redirect is followed, and a body over ``limit`` is an error, not a cut text."""
    import requests

    from cveFeed import intel
    resp = (get or requests.get)(url, headers={'User-Agent': intel.USER_AGENT, **(headers or {})}, timeout=(10, 60), stream=True, allow_redirects=False)
    try:
        if resp.status_code != 200:
            return resp.status_code, resp.headers, b''
        chunks, size = [], 0
        for chunk in resp.iter_content(65536):
            size += len(chunk)
            if size > limit:
                raise intel.SourceError('the file is larger than the limit')
            chunks.append(chunk)
        return 200, resp.headers, b''.join(chunks)
    finally:
        resp.close()


def parse_list(raw):
    """``{path: {cve_id, name, severity}}`` of upstream's list, one JSON object a line. A line that is not one is skipped."""
    from cveFeed.intel import CVE_RE
    out = {}
    for line in raw.decode('utf-8', 'replace').splitlines():
        try:
            row = json.loads(line) if line.strip() else None
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        cve_id, path, info = str(row.get('ID') or '').upper(), str(row.get('file_path') or ''), row.get('Info')
        if CVE_RE.match(cve_id) and len(path) <= 300 and _PATH.fullmatch(path):
            info = info if isinstance(info, dict) else {}
            out[path] = {'cve_id': cve_id, 'name': str(info.get('Name') or '')[:300], 'severity': str(info.get('Severity') or '')[:16].lower()}
    return out


def _wanted():
    """The CVEs whose file is worth downloading, in the order of their worth: known exploited and matched here, known exploited, matched."""
    from cveFeed.models import CVEEntry, CVEMatch
    listed = list(UpstreamTemplate.objects.filter(verdict=UpstreamTemplate.LISTED).values_list('cve_id', flat=True))
    matched = set(CVEMatch.objects.filter(cve_entry__cve_id__in=listed).values_list('cve_entry__cve_id', flat=True))
    kev = set(CVEEntry.objects.filter(cve_id__in=listed, kev=True).values_list('cve_id', flat=True))
    return {c: (c not in kev or c not in matched, c not in kev) for c in listed if c in kev or c in matched}


def sync(get=None, now=None):
    """Read the list when it changed, keep what the installed index lacks, and judge the files of the CVEs that matter. Returns the counts."""
    from cvengine_scanner import template_index

    from cveFeed import intel
    from cveFeed.models import IntelSource
    now = now or timezone.now()
    if not enabled():
        return {'status': 'disabled'}
    source, _made = IntelSource.objects.get_or_create(name=SOURCE)
    index = template_index.load()['templates']
    installed = {path for path in index}
    out = {'status': 'ok', 'new': 0, 'gone': _caught_up(installed), 'judged': 0, 'drafts': 0, 'changed': 0}
    try:
        # the ETag holds for the index it was compared with: a new scanner library reads the list again
        stamp = template_index.digest()[:12] if installed else ''
        etag = source.etag.partition('|')[2] if source.etag.partition('|')[0] == stamp else ''
        status, headers, body = _ask(LIST_URL, {'If-None-Match': etag} if etag else {}, get, MAX_LIST)
        source.last_checked = now
        if status == 200:
            rows = parse_list(body)
            have_ids = {str(e.get('id') or '').upper() for e in index.values()}
            known = set(UpstreamTemplate.objects.values_list('path', flat=True))
            fresh = [UpstreamTemplate(path=p, first_seen_at=now, **row) for p, row in rows.items() if p not in installed and p not in known and row['cve_id'] not in have_ids]
            UpstreamTemplate.objects.bulk_create(fresh, ignore_conflicts=True, batch_size=500)
            out['new'] = len(fresh)
            source.etag, source.last_changed, source.cves, source.last_error = f"{stamp}|{(headers.get('ETag') or '')[:150]}", now, len(rows), ''
        elif status != 304:
            raise intel.SourceError(f'upstream answered HTTP {status}')
        out.update(judge_wanted(get=get, now=now))
    except Exception as exc:  # noqa: BLE001 - a source that is away is tried again in three hours; what is stored stands
        source.last_error = f'{type(exc).__name__}: {exc}'[:300]
        out['status'] = 'failed'
        logger.warning('upstream templates: %s', source.last_error)
    source.save()
    return out


def _caught_up(installed):
    """The installed release has these files now: it decides, and the copies made from them are retired. Returns how many."""
    rows = list(UpstreamTemplate.objects.filter(path__in=installed).select_related('draft')) if installed else []
    for row in rows:
        _retire(row, 'the installed release has this template now')
    UpstreamTemplate.objects.filter(pk__in=[r.pk for r in rows]).delete()
    return len(rows)


def _retire(row, why):
    """The draft or the check made from ``row`` never runs again, and what it confirmed is read again (``template_review.retire``)."""
    from cveFeed import template_review
    draft, row.draft = row.draft, None
    if draft is not None and draft.status in (draft.STATUS_DRAFT, draft.STATUS_VALID):
        template_review.retire(draft, why)


def _head_commit(get):
    from cveFeed import intel
    status, _headers, body = _ask(COMMIT_URL, {'Accept': 'application/vnd.github+json'}, get, 10 * MAX_FILE)
    if status != 200:
        raise intel.SourceError(f'the upstream commit could not be read (HTTP {status})')
    sha = str((json.loads(body) or {}).get('sha') or '')
    if not _COMMIT.fullmatch(sha):
        raise intel.SourceError('upstream named no full commit')
    return sha


def _to_read(now, limit):
    """The files to read now: the listed ones of the CVEs that matter, at most ``PER_CVE`` of one CVE, then the ones judged more than ``READ_AGAIN`` ago."""
    wanted, rows, judged = _wanted(), [], UpstreamTemplate.objects.exclude(verdict=UpstreamTemplate.LISTED)
    count = dict(judged.filter(cve_id__in=wanted).values_list('cve_id').annotate(n=Count('id')))
    for row in sorted(UpstreamTemplate.objects.filter(verdict=UpstreamTemplate.LISTED, cve_id__in=wanted), key=lambda r: (wanted[r.cve_id], r.first_seen_at, r.pk)):
        count[row.cve_id] = count.get(row.cve_id, 0) + 1
        if count[row.cve_id] <= PER_CVE and len(rows) < limit:
            rows.append(row)
    return rows + list(judged.filter(judged_at__lt=now - READ_AGAIN).select_related('draft').order_by('judged_at', 'pk')[:limit - len(rows)])


def judge_wanted(get=None, now=None, limit=PER_RUN):
    """Download and judge the files of ``_to_read``, and make a draft of one the gate passes. A file that was judged before and did not change only gets a new
    date. One that changed is judged as new, and one that is gone is dropped: in both cases the check made from it is retired first."""
    from cveFeed import check_evidence, cve_decision, intel
    from cveFeed.models import CVEEntry
    now = now or timezone.now()
    rows = _to_read(now, limit)
    out, touched = {'judged': 0, 'drafts': 0, 'changed': 0}, set()
    if not rows:
        return out
    commit = _head_commit(get)
    for row in rows:
        again = row.verdict != UpstreamTemplate.LISTED
        cve = CVEEntry.objects.filter(cve_id=row.cve_id).first()
        try:
            status, _headers, raw = _ask(FILE_URL.format(commit=commit, path=row.path), None, get, MAX_FILE)
        except intel.SourceError:
            status, raw = 200, b''  # larger than any template may be: judged as a file without a signature
        if again and status == 404:
            _retire(row, WITHDREW)
            row.delete()
            out['changed'] += 1
            touched |= {cve.pk} if cve is not None else set()
            continue
        if status != 200:
            continue  # renamed or gone at that commit: the next list says so
        if again:
            if hashlib.sha256(raw).hexdigest() == row.sha256:
                UpstreamTemplate.objects.filter(pk=row.pk).update(judged_at=now)
                continue
            _retire(row, 'upstream changed this template')
            out['changed'] += 1
        judge(row, raw, commit, now)
        out['judged'] += 1
        if cve is not None:
            touched.add(cve.pk)
            check_evidence.refresh_upstream(cve, row)
            out['drafts'] += bool(make_draft(row, cve))
    cve_decision.touch(touched, now)
    return out


def judge(row, raw, commit, now=None):
    """The verdict of the deterministic gate on the bytes of one file, kept with the commit and the sha256 they were read at. No model takes part. The text of a
    file without a valid signature is not kept: it is neither a draft nor evidence an AI reads."""
    from cveFeed import held_templates, templategen
    row.commit, row.sha256, row.judged_at = commit, hashlib.sha256(raw).hexdigest(), now or timezone.now()
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        text = ''
    unsigned = signature_problem(raw)
    row.text = text[:templategen.MAX_TEMPLATE_BYTES * 2] if '\x00' not in text and not unsigned else ''
    if unsigned or not row.text:
        problem = unsigned or 'it is not text'
    elif len(raw) > MAX_DRAFT:
        problem = f'it is larger than {MAX_DRAFT:,} bytes'
    else:
        problem = held_templates.held_file(row.path, row.sha256) or templategen.gate_problem(draft_text(text), row.cve_id)
    row.verdict = UpstreamTemplate.REFUSED if problem else UpstreamTemplate.PASSES
    row.reason = templategen.plain_reason(problem, limit=400)
    row.evidence = '' if problem else templategen.installed_evidence(draft_text(text))
    row.save()
    return row


def draft_text(text):
    """The text as it would run: upstream's file without its signature line, which signs the file and not this text, and with its id in lower case, as every
    check kept here is named. Nothing else is changed, so what the gate refuses in upstream's file it refuses here."""
    return _ID.sub(lambda m: m.group(1) + m.group(2).lower(), _SIGNATURE.sub('\n', text), count=1)


def make_draft(row, cve):
    """A draft ``GeneratedTemplate`` of a file the gate passed, once per file and sha256, and one at a time for a CVE. It waits for, and goes through, every gate
    of a written check."""
    from cveFeed import held_templates, templategen, validation
    from cveFeed.models import GeneratedTemplate
    if row.verdict != UpstreamTemplate.PASSES or row.draft_id or validation.resolve_template(cve.cve_id)[0] or held_templates.for_cve(cve.cve_id):
        return None
    text = draft_text(row.text)
    template_id = str((templategen.load_template(text) or {}).get('id') or '')[:128]
    mine, open_ = GeneratedTemplate.objects.filter(cve_entry=cve), (GeneratedTemplate.STATUS_DRAFT, GeneratedTemplate.STATUS_VALID)
    # the same text that upstream withdrew before is no reason against it: upstream publishes it again, or under another path
    if mine.filter(yaml=text).exclude(status=GeneratedTemplate.STATUS_INVALID, validation_reason__endswith=WITHDREW).exists() or mine.filter(status__in=open_).exclude(upstream_path='').exists():
        return None
    row.draft = GeneratedTemplate.objects.create(
        cve_entry=cve, template_id=template_id, yaml=text, status=GeneratedTemplate.STATUS_DRAFT, ai_model=f'{WRITER}@{row.commit[:12]}', upstream_path=row.path, upstream_sha256=row.sha256,
        input_hash=templategen.draft_input_hash(cve), validation_output=f'Taken from {REPOSITORY} at {row.commit}, {row.path}, sha256 {row.sha256}: the same check without the signature line and with the id in lower case. '
                          'Its signature was verified, and the read-only gate passes it.')
    row.save(update_fields=['draft'])
    return row.draft


def official_problem(check):
    """Why ``check`` is not, to the letter, a file upstream signed and the gate passed for this CVE, or ''. Only such a check may run without a test on the answer
    of an affected host (``tested_or_official``). Asked at every run of one, of the stored bytes: their sha256, the signature once more, and the text that runs
    made from them again. A file upstream changed or withdrew, a revision and a text anybody touched are none. So is one the policy for installed templates
    refuses (a tag or a field that sends credentials)."""
    from cveFeed import templategen, validation
    row = None
    if check.upstream_path and not check.supersedes_id:
        row = UpstreamTemplate.objects.filter(path=check.upstream_path, sha256=check.upstream_sha256, verdict=UpstreamTemplate.PASSES).first()
    if row is None:
        return 'it is not a file upstream publishes now'
    if row.judged_at is None or row.judged_at < timezone.now() - ASKED_WITHIN:
        return f'upstream could not be asked for {ASKED_WITHIN.days} days whether it still publishes this file'
    raw = row.text.encode('utf-8')
    if hashlib.sha256(raw).hexdigest() != row.sha256:
        return 'the stored file is not the one that was judged'
    unsigned = signature_problem(raw)
    if unsigned:
        return unsigned
    if draft_text(row.text) != check.yaml:
        return 'its text is not the one upstream signed'
    named = str((templategen.load_template(check.yaml) or {}).get('id') or '')
    if not row.cve_id.lower() == check.cve_entry.cve_id.lower() == named.lower() == check.template_id.lower():
        return 'its id is not the CVE it is used for'
    return validation.installed_template_problem(check.yaml).removeprefix('template not validated: ')


def tested(check):
    """Whether the check was tested on the answers of an affected and a fixed host."""
    return bool(check.positive_fixture_verified_at and check.positive_fixture_source)


def tested_or_official(rows):
    """The first of these ``valid`` checks that may run: a ``tested`` one, as every check the AI wrote or a person brought must be, or a file upstream signed
    (``official_problem``). None when there is none."""
    return next((row for row in rows if tested(row) or not official_problem(row)), None)


def copy_at(path):
    """The ``valid`` check at ``path`` when it is the copy of an upstream file, or None. Its hit is read as the hit of an installed template is."""
    from cveFeed import templategen
    from cveFeed.models import GeneratedTemplate
    if not path or os.path.dirname(os.path.realpath(str(path))) != os.path.realpath(templategen.GENERATED_DIR):
        return None
    return GeneratedTemplate.objects.filter(path=str(path), status=GeneratedTemplate.STATUS_VALID, supersedes__isnull=True).exclude(upstream_path='').select_related('cve_entry').first()


def fresh_for(cve_pks, now=None):
    """``{CVE: since when}`` of these CVEs whose upstream file may run since a week at most: a host that was checked before that was not asked by it."""
    from cveFeed import validation
    from cveFeed.models import GeneratedTemplate
    now = now or timezone.now()
    rows = (GeneratedTemplate.objects.filter(cve_entry_id__in=set(cve_pks), status=GeneratedTemplate.STATUS_VALID, supersedes__isnull=True, validated_at__gte=now - FRESH_FOR)
            .exclude(upstream_path='').select_related('cve_entry'))
    return {row.cve_entry_id: row.validated_at for row in rows if not validation.waits_for(row)}


def hold(check):
    """Why a check made from an upstream file may not run now, or ''. Asked at every run, with the path and the sha256 of the ORIGINAL file, because the copy has
    other bytes. Once the installed release has the file, the installed one decides; before that, what was judged of the file does."""
    if not check.upstream_path:
        return ''
    from cvengine_scanner import template_index

    from cveFeed import held_templates, outside_checks
    same = [check.upstream_path] if template_index.entry_for(check.upstream_path) else [path for path, _entry in template_index.by_sha256(check.upstream_sha256)]
    if same:
        return outside_checks.owner_hold(relative=same[0]) or INSTALLED_NOW
    return held_templates.held_file(check.upstream_path, check.upstream_sha256)


def text_hold(text):
    """``hold`` for the exact text of a check, when it is the copy of an upstream file."""
    from cveFeed.models import GeneratedTemplate
    rows = GeneratedTemplate.objects.filter(yaml=text).exclude(upstream_path='').only('upstream_path', 'upstream_sha256') if text else ()
    return next((why for why in map(hold, rows) if why), '')


def text_withdrawn(text):
    """Why the exact text of an upstream file may not run on a host now, or '': none of the checks that hold it may (``tested_or_official``). '' for any other text."""
    from cveFeed.models import GeneratedTemplate
    rows = list(GeneratedTemplate.objects.filter(yaml=text).exclude(upstream_path='').select_related('cve_entry')) if text else []
    if not rows or tested_or_official([row for row in rows if row.status == row.STATUS_VALID]) is not None:
        return ''
    return 'template not validated: the upstream check it was made from was withdrawn, or is not approved now'


def from_upstream(template):
    """Whether a ``GeneratedTemplate`` is an upstream file: it cost no request, and a day's budget does not count it."""
    return (template.ai_model or '').startswith(WRITER)


# ----------------------------------------------------------------------------- what a decision says of it

def for_cve(cve_id):
    """The newest upstream template of a CVE the installed index lacks, one the gate passed first, or None."""
    rows = list(UpstreamTemplate.objects.filter(cve_id=str(cve_id or '').upper()).select_related('draft').order_by('-first_seen_at', '-pk')[:5])
    return min(rows, key=lambda r: {UpstreamTemplate.PASSES: 0, UpstreamTemplate.LISTED: 1}.get(r.verdict, 2), default=None)


def usable(row):
    """Whether the template is still on its way to the hosts: listed and not judged yet, or passed by the gate with a draft nobody refused."""
    if row is None or row.verdict == UpstreamTemplate.REFUSED:
        return False
    if row.draft is None:
        return row.verdict == UpstreamTemplate.LISTED  # the gate passed it and no check was made of it: nothing is on its way
    return row.draft.status == 'draft' or (row.draft.status == 'valid' and not _stopped(row.draft))


def _stopped(draft):
    from cveFeed import validation
    return validation.waits_for(draft)


def words(row):
    """One plain sentence on what became of it."""
    from cveFeed import check_outcome, templategen, templatevalidate
    if row is None:
        return 'Upstream has published no template for this CVE that the installed release lacks.'
    name = row.path.rsplit('/', 1)[-1]
    if row.verdict == UpstreamTemplate.LISTED:
        return f'Upstream published {name}, which the installed release does not have. It is read and judged next.'
    if row.verdict == UpstreamTemplate.REFUSED:
        return f'Upstream published {name}, and the read-only gate refuses it: {row.reason}. It never runs. Its text helps the AI to write a read-only check.'
    draft = row.draft
    if draft is None:
        return f'Upstream published {name}, and the read-only gate passes it. Another check of this CVE is installed or held, or this text was refused before.'
    if draft.status == 'valid':
        stopped = _stopped(draft)
        if stopped:
            return f'Upstream published {name}. It is waiting: {stopped}.'
        if tested(draft):
            return f'Upstream published {name}. It passed every gate and may run on hosts.'
        shows = 'the version is in the affected range' if templategen.version_compared(draft.yaml) else 'the host may be affected'
        return (f'Upstream published {name}. It runs like a template of the installed release. It was not tested on the answer of an affected host, so a hit says that {shows}, '
                'and is no proof of the flaw.')
    if draft.status != 'draft':
        return f"Upstream published {name}. It did not pass validation: {(templategen.in_todays_words(draft.validation_reason) or 'no reason recorded').rstrip('.')}."
    return (f'Upstream published {name}, and the read-only gate passes it. It is being validated.' if templatevalidate.enabled()
            else f'Upstream published {name}, and the read-only gate passes it. It waits for a person to turn on "Validate AI-written checks" ({check_outcome.SETTING}).')


def evidence(row):
    if row is None:
        return []
    return [row.path, f'commit {row.commit}' if row.commit else '', f'sha256 {row.sha256}' if row.sha256 else '', row.verdict,
            'it asks for the flaw itself, and was not tested on an affected host' if row.evidence == 'behavior' and row.draft is not None and not tested(row.draft) else
            {'version': 'a hit shows the version only', 'presence': 'a hit shows the product, not the flaw', 'behavior': 'a hit shows the flaw'}.get(row.evidence, '')]


def status():
    """The counts for the AI usage page and an administrator: what upstream has that the installed release lacks, and what became of it."""
    from django.db.models import Count

    from cveFeed.models import CVEEntry, IntelSource
    rows = dict(UpstreamTemplate.objects.values_list('verdict').annotate(n=Count('id')))
    source = IntelSource.objects.filter(name=SOURCE).first()
    kev = UpstreamTemplate.objects.filter(cve_id__in=CVEEntry.objects.filter(kev=True).values('cve_id')).count()
    return {'missing': sum(rows.values()), 'known_exploited': kev, 'passes': rows.get(UpstreamTemplate.PASSES, 0), 'refused': rows.get(UpstreamTemplate.REFUSED, 0),
            'not_judged': rows.get(UpstreamTemplate.LISTED, 0), 'drafts': UpstreamTemplate.objects.filter(~Q(draft=None)).count(),
            'checked_at': source.last_checked.isoformat() if source and source.last_checked else None, 'error': source.last_error if source else ''}
