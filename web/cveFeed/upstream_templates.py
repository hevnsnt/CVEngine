"""The nuclei templates upstream published since the release the Sentinels pin, for the CVEs that matter on this server.

Only templates of the pinned release are in the index, so a check for a newly exploited CVE waited for two releases: upstream's and the Sentinel's. This
module reads the one list upstream keeps of its CVE templates (``cves.json`` on its main branch, a conditional request every three hours) and compares it
with the installed index. What the index lacks is a row (``UpstreamTemplate``). The file itself is downloaded only for a CVE that is known exploited or
matched on a host here, at a full commit, never at a branch, and its sha256 is kept.

Nothing runs because upstream published it. Each text is judged by the same deterministic gate as an AI-written check (``templategen.gate_problem``:
GET, HEAD or OPTIONS, no body, no credentials, no step outside the scanned host, a real matcher, the allowlist each Sentinel applies again). A text that
fails is kept as evidence for the AI-written check (``cveFeed.check_evidence``) and never runs. A text that passes becomes a draft ``GeneratedTemplate``
and takes the whole road of a written check (``cveFeed.templatevalidate``): a Sentinel's syntax check with the benign page, the offline fixture, the
second reading. Only then is its exact text sent to a Sentinel, bound by sha256 (``agentapi.ai_checks``, contract 4 and later), so no new scanner release
is needed. That road is closed while a person has not turned on the validation of written checks.
"""
import hashlib
import json
import logging
import os
import re

from django.db.models import Q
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
MAX_DRAFT = 20000                # templategen.MAX_TEMPLATE_BYTES: what a written check may hold
_PATH = re.compile(r'(?:http|network|tcp|ssl|dns|javascript|code|headless|file|workflows)/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.yaml')
_COMMIT = re.compile(r'[0-9a-f]{40}')
_ID = re.compile(r'^(id:[ \t]*)(CVE-\d{4}-\d{4,})[ \t]*$', re.M)
_SIGNATURE = re.compile(r'\n# digest(?:-v\d+)?: [0-9a-f:]+\s*\Z')


def enabled():
    """CVENGINE_UPSTREAM_TEMPLATES=0 turns the lookup off (an install without internet access); so does CVENGINE_INTEL=0, as for the other feeds."""
    return os.environ.get('CVENGINE_UPSTREAM_TEMPLATES', '1') != '0' and os.environ.get('CVENGINE_INTEL', '1') != '0'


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
    out = {'status': 'ok', 'new': 0, 'gone': UpstreamTemplate.objects.filter(path__in=installed).delete()[1].get('cveFeed.UpstreamTemplate', 0) if installed else 0, 'judged': 0, 'drafts': 0}
    try:
        # the ETag holds for the index it was compared with: a new scanner library reads the list again
        stamp = template_index.digest()[:12] if installed else ''
        etag = source.etag.partition('|')[2] if source.etag.partition('|')[0] == stamp else ''
        resp = intel._get(LIST_URL, {'If-None-Match': etag} if etag else {}, get)
        source.last_checked = now
        if resp.status_code == 200:
            rows = parse_list(intel._body(resp))
            have_ids = {str(e.get('id') or '').upper() for e in index.values()}
            known = set(UpstreamTemplate.objects.values_list('path', flat=True))
            fresh = [UpstreamTemplate(path=p, first_seen_at=now, **row) for p, row in rows.items() if p not in installed and p not in known and row['cve_id'] not in have_ids]
            UpstreamTemplate.objects.bulk_create(fresh, ignore_conflicts=True, batch_size=500)
            out['new'] = len(fresh)
            source.etag, source.last_changed, source.cves, source.last_error = f"{stamp}|{(resp.headers.get('ETag') or '')[:150]}", now, len(rows), ''
        else:
            resp.close()
            if resp.status_code != 304:
                raise intel.SourceError(f'upstream answered HTTP {resp.status_code}')
        out.update(judge_wanted(get=get, now=now))
    except Exception as exc:  # noqa: BLE001 - a source that is away is tried again in three hours; what is stored stands
        source.last_error = f'{type(exc).__name__}: {exc}'[:300]
        out['status'] = 'failed'
        logger.warning('upstream templates: %s', source.last_error)
    source.save()
    return out


def _head_commit(get):
    from cveFeed import intel
    resp = intel._get(COMMIT_URL, {'Accept': 'application/vnd.github+json'}, get)
    if resp.status_code != 200:
        resp.close()
        raise intel.SourceError(f'the upstream commit could not be read (HTTP {resp.status_code})')
    sha = str((json.loads(intel._body(resp)) or {}).get('sha') or '')
    if not _COMMIT.fullmatch(sha):
        raise intel.SourceError('upstream named no full commit')
    return sha


def judge_wanted(get=None, now=None, limit=PER_RUN):
    """Download and judge the listed files of the CVEs that matter, and make a draft of each one the gate passes."""
    from cveFeed import check_evidence, cve_decision, intel
    from cveFeed.models import CVEEntry
    now = now or timezone.now()
    wanted = _wanted()
    rows = sorted(UpstreamTemplate.objects.filter(verdict=UpstreamTemplate.LISTED, cve_id__in=wanted), key=lambda r: (wanted[r.cve_id], r.first_seen_at, r.pk))[:limit]
    out, touched = {'judged': 0, 'drafts': 0}, set()
    if not rows:
        return out
    commit = _head_commit(get)
    for row in rows:
        resp = intel._get(FILE_URL.format(commit=commit, path=row.path), None, get)
        if resp.status_code != 200:
            resp.close()
            continue  # renamed or gone at that commit: the next list says so
        raw = intel._body(resp)
        judge(row, raw, commit, now)
        out['judged'] += 1
        cve = CVEEntry.objects.filter(cve_id=row.cve_id).first()
        if cve is not None:
            touched.add(cve.pk)
            check_evidence.refresh_upstream(cve, row)
            out['drafts'] += bool(make_draft(row, cve))
    cve_decision.touch(touched, now)
    return out


def judge(row, raw, commit, now=None):
    """The verdict of the deterministic gate on the bytes of one file, kept with the commit and the sha256 they were read at. No model takes part."""
    from cveFeed import templategen
    row.commit, row.sha256, row.judged_at = commit, hashlib.sha256(raw).hexdigest(), now or timezone.now()
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        text = ''
    row.text = text[:templategen.MAX_TEMPLATE_BYTES * 2] if '\x00' not in text else ''
    problem = 'it is not text' if not text else f'it is larger than {MAX_DRAFT:,} bytes' if len(raw) > MAX_DRAFT else templategen.gate_problem(draft_text(text), row.cve_id)
    row.verdict = UpstreamTemplate.REFUSED if problem else UpstreamTemplate.PASSES
    row.reason = templategen.plain_reason(problem, limit=400)
    row.evidence = '' if problem else templategen.written_evidence(draft_text(text))
    row.save()
    return row


def draft_text(text):
    """The text as it would run: upstream's file without its signature line, which signs the file and not this text, and with its id in lower case, as every
    check kept here is named. Nothing else is changed, so what the gate refuses in upstream's file it refuses here."""
    return _ID.sub(lambda m: m.group(1) + m.group(2).lower(), _SIGNATURE.sub('\n', text), count=1)


def make_draft(row, cve):
    """A draft ``GeneratedTemplate`` of a file the gate passed, once per file and sha256. It waits for, and goes through, every gate of a written check."""
    from cveFeed import held_templates, templategen, validation
    from cveFeed.models import GeneratedTemplate
    if row.verdict != UpstreamTemplate.PASSES or row.draft_id or validation.resolve_template(cve.cve_id)[0] or held_templates.for_cve(cve.cve_id):
        return None
    text = draft_text(row.text)
    template_id = str((templategen.load_template(text) or {}).get('id') or '')[:128]
    if GeneratedTemplate.objects.filter(cve_entry=cve, yaml=text).exists():
        return None
    row.draft = GeneratedTemplate.objects.create(
        cve_entry=cve, template_id=template_id, yaml=text, status=GeneratedTemplate.STATUS_DRAFT, ai_model=f'{WRITER}@{row.commit[:12]}',
        input_hash=templategen.draft_input_hash(cve), validation_output=f'Taken from {REPOSITORY} at {row.commit}, {row.path}, sha256 {row.sha256}: the same check without the signature line and with the id in lower case. '
                          'The read-only gate passes it.')
    row.save(update_fields=['draft'])
    return row.draft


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
    return row.draft is None or row.draft.status in ('draft', 'valid')


def words(row):
    """One plain sentence on what became of it."""
    from cveFeed import check_outcome, templatevalidate
    if row is None:
        return 'Upstream has published no template for this CVE that the installed release lacks.'
    name = row.path.rsplit('/', 1)[-1]
    if row.verdict == UpstreamTemplate.LISTED:
        return f'Upstream published {name}, which the installed release does not have. It is read and judged next.'
    if row.verdict == UpstreamTemplate.REFUSED:
        return f'Upstream published {name}, and the read-only gate refuses it: {row.reason}. It never runs. Its text helps the AI to write a read-only check.'
    draft = row.draft
    if draft is None:
        return f'Upstream published {name}, and the read-only gate passes it. Another check of this CVE is installed or held.'
    if draft.status == 'valid':
        return f'Upstream published {name}. It passed every gate and may run on hosts.'
    if draft.status != 'draft':
        return f"Upstream published {name}. It did not pass validation: {(draft.validation_reason or 'no reason recorded').rstrip('.')}."
    return (f'Upstream published {name}, and the read-only gate passes it. It is being validated.' if templatevalidate.enabled()
            else f'Upstream published {name}, and the read-only gate passes it. It waits for a person to turn on "Validate AI-written checks" ({check_outcome.SETTING}).')


def evidence(row):
    if row is None:
        return []
    return [row.path, f'commit {row.commit}' if row.commit else '', f'sha256 {row.sha256}' if row.sha256 else '', row.verdict,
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
