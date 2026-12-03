"""The cvENGINE import format of Export all hosts (``format=cvengine``): a text file that pastes straight into Add targets on another cvENGINE.

The file is written in the grouped paste format ``agentapi.services.parse_org_text`` reads, so the importing server recreates the same organization,
projects and scope:

- ``# ...`` comment lines first: where the file came from, when, and which hosts were chosen (a comment is ``#`` then a space, so it is never read);
- ``##<Organization>``, once;
- for each project, ``#<Project>`` and then its targets exactly as stored, a host-only target (scope ``host``) with its ``=`` mark;
- the organization's whole-domain exclusions (``-example.com``) under the first project, since an exclusion holds for the whole organization;
- under a ``# discovered hosts`` comment, every discovered host the dialog's choices (which hosts, archived) keep, as ``=host`` lines: the importing
  server scans each one as it is, without starting discovery from it. A host already named by a target line is left out.

What the CSV leaves out is left out here too (findings, notes, owners, scores), and so is anything the importer cannot read back: an exclusion of
one name only (``-name`` always means the whole domain), an address that is never a valid target, a line the parser would read differently. A project
or organization name that starts with ``#``, a space or a backslash is written with a backslash in front (``#\\#1 Web``), which the parser removes.

A paste is refused above the importer's limits (``BULK_MAX_ENTRIES`` entries, ``BULK_MAX_PROJECTS`` projects, ``BULK_MAX_EXCLUSIONS`` exclusions, the
``MAX_TARGET_TEXT`` characters of text and the ``MAX_BODY`` bytes of a request body), so a bigger export is split into numbered files, each with its own
header, organization line and project lines, so each one imports on its own; they are delivered together in a ZIP.
"""
import io
import json
import zipfile
from dataclasses import dataclass, field

FORMAT = 'cvengine'
ESCAPE = '\\'
HOSTS_COMMENT = '# discovered hosts'
EXCLUSIONS_COMMENT = '# organization exclusions: each removes that domain and every name under it, for the whole organization'
BODY_OVERHEAD = 2048  # bytes of the Add targets request around the pasted text (the other fields, the JSON punctuation)
_LINE_BREAKS = ('\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\x85', '\u2028', '\u2029')


def escape_name(name):
    """A project or organization name as its header line carries it: one line, and a backslash in front when the name starts with ``#``, a space or a
    backslash, which the parser would otherwise read as a deeper header, strip, or take as this escape (``services.unescape_name`` undoes it)."""
    text = str(name or '')
    for ch in _LINE_BREAKS:
        text = text.replace(ch, ' ')
    text = text.rstrip()
    if text[:1] in ('#', ESCAPE) or text[:1].isspace():
        text = ESCAPE + text
    return text


def limits():
    """The limits one paste must stay under, read from the importer itself so the two cannot drift apart."""
    from agentapi import services as svc
    from cvengine.input_guard import MAX_BODY
    return {'entries': svc.BULK_MAX_ENTRIES, 'projects': svc.BULK_MAX_PROJECTS, 'exclusions': svc.BULK_MAX_EXCLUSIONS,
            'chars': svc.MAX_TARGET_TEXT, 'bytes': MAX_BODY - BODY_OVERHEAD}


def _cost(line):
    """``(characters, request bytes)`` of one line and its line break: the text as the dialog sends it, inside a JSON string."""
    return len(line) + 1, len(json.dumps(line, ensure_ascii=False).encode('utf-8')) - 2 + 2


def importable(entry):
    """True when the Add targets parser reads ``entry`` back as exactly itself, and what it names is a domain, address, network or range."""
    from agentapi.services import HOST_ONLY_MARK, parse_target_list
    from targetApp.target_types import classify_target
    if not entry or parse_target_list(entry) != [entry]:
        return False
    bare = entry.lstrip('-')
    if bare.startswith(HOST_ONLY_MARK):
        bare = bare[len(HOST_ONLY_MARK):]
    return bool(classify_target(bare)) and len(bare) <= 300


@dataclass
class Section:
    """One project of the file: its name and its lines, by kind, in the order they are written."""
    name: str
    exclusions: list = field(default_factory=list)
    targets: list = field(default_factory=list)
    hosts: list = field(default_factory=list)


@dataclass
class Part:
    sections: list = field(default_factory=list)  # [(name, [lines])]
    entries: int = 0
    exclusions: int = 0
    chars: int = 0
    bytes: int = 0


def sections(projects, plans, external, org_id):
    """The sections of the file, one per project, and what was left out as not importable (a count)."""
    from cveFeed import internal_view
    from cveFeed.models import HostExclusion
    from targetApp.models import Domain
    from targetApp.target_types import DOMAIN, classify_target, is_public_address
    from agentapi.host_export import _literal
    skipped = 0
    out = []
    target_names = set()
    for project in projects:
        section = Section(project.name)
        for name, scope_mode in Domain.objects.filter(project=project).order_by('id').values_list('name', 'scope_mode'):
            name = (name or '').strip()
            literal = _literal(name)
            if external and (internal_view.is_internal(project.pk, name) or (literal and not is_public_address(literal))):
                continue  # the scope chosen leaves internal targets out, as it leaves out internal hosts
            line = ('=' if scope_mode == Domain.SCOPE_HOST else '') + name
            if not importable(line):
                skipped += 1
                continue
            section.targets.append(line)
            target_names.add(name.lower())
        out.append(section)
    if out and org_id:
        for host in HostExclusion.objects.filter(org_id=org_id, include_subdomains=True).order_by('host').values_list('host', flat=True):
            line = '-' + (host or '').strip().lower()
            if importable(line) and classify_target(line[1:]) == DOMAIN:  # the importer excludes domains only, never an address
                out[0].exclusions.append(line)
            else:
                skipped += 1
    written = set()
    for section, plan in zip(out, plans):
        for _, name, _addresses in plan:
            key = (_literal(name) or name).lower()
            if key in target_names or key in written:
                continue  # a target line already brings it in, or another project of the file has it
            line = '=' + key
            if not importable(line):
                skipped += 1
                continue
            written.add(key)
            section.hosts.append(line)
    return out, skipped


def header(meta, part=None, total=None):
    """The comment lines at the top of every file: what it is, where from, when, and which hosts."""
    lines = ['# cvENGINE import file: paste it into Add targets on another cvENGINE (or load it there with the file button) to recreate',
             '# this organization, its projects, targets and exclusions, and its discovered hosts as exactly-this-host targets.',
             f'# Source: {meta["source"]}',
             f'# Exported: {meta["date"]}',
             f'# Hosts: {meta["scope"]}']
    if total and total > 1:
        lines.append(f'# Part {part} of {total}: this export was over the import limits ({meta["reason"]}), so it was split; each part imports on its own.')
    return [line.replace('\n', ' ') for line in lines]


REASONS = ('entries', 'projects', 'exclusions', 'size')


def reason_text(reasons, lim):
    """The limits that split an export, in words, for the file headers and the dialog."""
    words = {'entries': f'more than {lim["entries"]:,} entries', 'projects': f'more than {lim["projects"]} projects',
             'exclusions': f'more than {lim["exclusions"]} exclusions', 'size': 'more text than one paste may carry'}
    return ', '.join(words[r] for r in REASONS if r in reasons)


def _drop_empty_carryovers(parts):
    """A project opened at the very end of a part, with no line under it before the part filled up, is opened again in the next part: the empty
    copy is dropped, so no part names a project it adds nothing to (unless the project is empty everywhere, when its one header stays)."""
    for n, part in enumerate(parts[:-1]):
        if not part.sections:
            continue
        name, body = part.sections[-1]
        if not any(line and not line.startswith('#') for line in body) and parts[n + 1].sections and parts[n + 1].sections[0][0] == name:
            part.sections.pop()


def split(org_name, items, meta, lim=None):
    """Pack the sections into as few files as the limits allow. Returns ``(texts, reasons, reason)``: the text of each file, the limits that made
    the split (an empty set when the whole export is one file) and those limits in words."""
    lim = lim or limits()
    every = reason_text(set(REASONS), lim)
    org_line = ['##' + escape_name(org_name)] if org_name else []
    reserve = [*header({**meta, 'reason': every}, 999, 999), *org_line, '']
    base_chars = sum(_cost(line)[0] for line in reserve)
    base_bytes = sum(_cost(line)[1] for line in reserve)
    parts, reasons = [], set()
    state: dict = {'part': None, 'open': None}

    def new_part():
        part = Part(chars=base_chars, bytes=base_bytes)
        parts.append(part)
        state['part'], state['open'] = part, None
        return part

    def fits(part, lines, entry, exclusion, opens):
        chars = sum(_cost(line)[0] for line in lines)
        size = sum(_cost(line)[1] for line in lines)
        why = []
        if opens and len(part.sections) + 1 > lim['projects']:
            why.append('projects')
        if entry and part.entries + 1 > lim['entries']:
            why.append('entries')
        if exclusion and part.exclusions + 1 > lim['exclusions']:
            why.append('exclusions')
        if part.chars + chars > lim['chars'] or part.bytes + size > lim['bytes']:
            why.append('size')
        return why

    def add(lines, entry=False, exclusion=False):
        part = state['part']
        part.sections[-1][1].extend(lines)
        part.chars += sum(_cost(line)[0] for line in lines)
        part.bytes += sum(_cost(line)[1] for line in lines)
        part.entries += 1 if entry else 0
        part.exclusions += 1 if exclusion else 0

    def open_section(section):
        """Open ``section`` in the current part (a new part when the current one is full): its header line, and a blank line before it."""
        part = state['part'] or new_part()
        lines = ['', '#' + escape_name(section.name)]
        why = fits(part, lines, False, False, True)
        if why and part.sections:
            reasons.update(why)
            part = new_part()
        part.sections.append((section.name, []))
        state['open'] = {'section': section, 'comments': set()}
        add(lines)

    for section in items:
        open_section(section)
        for kind, lines in (('exclusions', section.exclusions), ('targets', section.targets), ('hosts', section.hosts)):
            comment = {'exclusions': EXCLUSIONS_COMMENT, 'hosts': HOSTS_COMMENT}.get(kind)
            for line in lines:
                needs = [comment] if comment and kind not in state['open']['comments'] else []
                why = fits(state['part'], [*needs, line], True, kind == 'exclusions', False)
                if why and state['part'].entries:  # a fresh part takes its first line whatever it costs, so a tiny limit cannot loop
                    reasons.update(why)
                    new_part()
                    open_section(section)
                    needs = [comment] if comment else []
                if needs:
                    add(needs)
                    state['open']['comments'].add(kind)
                add([line], entry=True, exclusion=kind == 'exclusions')
    if not parts:
        new_part()
    _drop_empty_carryovers(parts)
    total = len(parts)
    reason = reason_text(reasons, lim)
    files = []
    for n, part in enumerate(parts, 1):
        lines = [*header({**meta, 'reason': reason}, n, total), *org_line]
        for _, body in part.sections:
            lines.extend(body)
        files.append('\n'.join(lines) + '\n')
    return files, reasons, reason


@dataclass
class Bundle:
    files: list  # [(filename, text)]
    entries: int
    skipped: int
    reasons: set
    reason: str
    filename: str
    content_type: str

    def payload(self):
        """The bytes of the download: the one text file, or a ZIP of the numbered parts."""
        if len(self.files) == 1:
            return self.files[0][1].encode('utf-8')
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
            for name, text in self.files:
                zf.writestr(name, text.encode('utf-8'))
        return buf.getvalue()


def build(export, scope_label, org_name, org_id, when):
    """The cvENGINE file (or files) of an ``host_export.Export``."""
    from django.conf import settings
    items, skipped = sections(export.projects, export.plans, export.scope == 'external', org_id)
    version = getattr(settings, 'CVENGINE_CURRENT_VERSION', '') or ''
    meta = {'source': f'cvENGINE{" " + version if version else ""}, {scope_label}',
            'date': when.strftime('%Y-%m-%d %H:%M UTC'),
            'scope': ('Internet-facing only' if export.scope == 'external' else 'internal hosts included')
                     + (', archived hosts included' if export.include_archived else ', archived hosts left out')}
    texts, reasons, reason = split(org_name, items, meta)
    stem = f'cvengine-import-{export.label}-{when.strftime("%Y-%m-%d")}'
    entries = sum(len(s.exclusions) + len(s.targets) + len(s.hosts) for s in items)
    if len(texts) == 1:
        return Bundle([(f'{stem}.txt', texts[0])], entries, skipped, reasons, reason, f'{stem}.txt', 'text/plain; charset=utf-8')
    width = max(2, len(str(len(texts))))
    files = [(f'{stem}-part-{n:0{width}d}-of-{len(texts):0{width}d}.txt', text) for n, text in enumerate(texts, 1)]
    return Bundle(files, entries, skipped, reasons, reason, f'{stem}.zip', 'application/zip')
