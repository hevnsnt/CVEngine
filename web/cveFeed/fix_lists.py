"""One field that lists the fixed release of several release lines ("2026.1.3, 2025.11.7"), and what it says of a version.

JetBrains writes CVE-2026-63077 as ``lessThan: "2026.1.3, 2025.11.7"`` and "before 2026.1.3, 2025.11.7" in words: the release line 2026.1 is fixed in
2026.1.3 and the line 2025.11 in 2025.11.7. Reading only the oldest fix called 2026.1.2 "not affected", which it is not. ``verdict`` says of a version:

1. older than the oldest fix: affected (the vendor says "before");
2. the newest fix or later: not affected;
3. on the release line of a listed fix: affected below that fix, not affected from it on;
4. older than the only fix of its own major version, and newer than the lines of an older major: affected (20.5.0 with 18.19.1 and 20.11.1);
5. anything else between two fixes: **not known**. It is on a line the list does not name (2025.12.1, 3.13.0 with 3.12.3 and 3.15.0). Such a line
   often never got a fix, so it is never called "not affected".

What a release line is depends on the vendor (2026.1 for TeamCity, 261 for systemd, 11.1.4 and its hotfixes for PAN-OS), and the list does not say. The
narrowest line the list allows is taken: every number of the longest fix but the last one, and for a hotfix or patch level (11.1.4-h33, 9.8P19) the release it
patches. A line read too narrow only costs certainty (18.20.0 with 18.19.1 and 20.11.1 is "not known", although Node's lines are majors); one read too wide
would call an affected release safe. Two fixes on one line (0.10.0 and 0.10.1) settle only what is before the first and from the last on.

The list is stored as ranges every reader knows, one per line, and the whole list in ``fixes`` of the first range: ``[{fixed: 2025.11.7, fixes: [2025.11.7,
2026.1.3]}, {introduced: 2026, fixed: 2026.1.3}]``. ``correlation.version_in_range`` asks ``unsettled`` before it says that a version is outside such a
range. A record can also state the fixes as ``changes`` of one entry, each "unaffected" from a release on (``of_changes``): the same list, read the same way.
Juniper's service releases keep their own reading (``intel._upper_split``). Pure.
"""
import re
from functools import cmp_to_key

MAX_FIXES = 30
# what separates two fixes: a comma or a semicolon, or the words "and", "or", "&" and a slash with spaces around it ("6.7.3578 / 14.3.1105")
_SEPARATOR = re.compile(r'\s*[,;]\s*(?:(?:and|or)\s+)?|\s+(?:and|or|&|/)\s+', re.I)
_WORD_LIST = re.compile(r'\d.*\s(?:and|or|&|/)\s+(?:v|version\s+)?\d', re.I)
_A_VERSION = re.compile(r'v?\d+\.\d', re.I)  # how each word of "1.42.7 1.43.2" begins: a separator was left out
_DECIMAL_COMMA = re.compile(r'(?:^|[\s,;])\d+,\d')  # "2,24.1" is Git 2.24.1 and "1,06" is 1.06: one version, or two that cannot be told from it
_SLASH = re.compile(r'\s/\s')
_NOT_ONE_RELEASE = re.compile(r'(?:^|\.)[x*](?:\.|$)|\+$|^\d+-', re.I)  # "8.2.x", "6.0+", "16-2"


def is_list(text):
    """Whether an upper bound names more than one thing: a comma or semicolon in it, or two versions joined by "and", "or", "&" or a slash."""
    text = str(text or '')
    return ',' in text or ';' in text or bool(_WORD_LIST.search(text))


def parse(text):
    """The fixes the list ``text`` names, oldest first and each once, or [] when one part of it is not exactly one version: then nothing is read from it.
    A slash often stands between two things, not two release lines: a BIOS and its controller ("1.39 / 1.15", Lenovo), two products ("4.1.5 / 4.6", Dell BSAFE), or
    releases of which the first ones are affected ("9.0.0 / 9.1.0 / 9.2.0", PowerScale OneFS). Only the newest is kept of such a list, so none of the others clears
    a version."""
    text = re.sub(r'\s+', ' ', str(text or '')).strip()
    if not is_list(text) or _DECIMAL_COMMA.search(text):
        return []
    parts = []
    for part in filter(None, (p.strip() for p in _SEPARATOR.split(text))):
        words = part.split(' ')
        parts += words if all(map(_A_VERSION.match, words)) else [part]
    return read(parts)[-1:] if _SLASH.search(text) else read(parts)


def of_changes(entry):
    """The fixes of a CVE 5 ``versions`` entry that lists them as ``changes`` ("unaffected" at 12.1.4-h5 and at 12.1.7, Palo Alto's, HashiCorp's and Erlang's
    way) with the upper bound it states, or [] when it has fewer than two, one of them is a start ("affected" from 2.13.0 on, which the record means in order)
    or cannot be read."""
    changes = entry.get('changes')
    if not isinstance(changes, list) or len(changes) < 2 or not all(isinstance(c, dict) and c.get('status') == 'unaffected' for c in changes):
        return []
    upper = str(entry.get('lessThan') or '').strip()
    listed = parse(upper)
    if is_list(upper) and not listed:
        return []
    return read([str(c.get('at') or '') for c in changes] + (listed or ([upper] if read([upper, upper]) else [])))


def read(parts):
    """The fixes ``parts`` name, as ``parse`` gives them."""
    from cveFeed.correlation import parse_version
    from cveFeed.intel import _bound, _distro_evr
    if not 2 <= len(parts) <= MAX_FIXES or len({_distro_evr(p) for p in parts}) > 1:  # upstream releases beside a distribution's builds: two numberings
        return []
    out = {}
    for part in parts:
        bound, exact = _bound(part)
        parsed = parse_version(bound, strict=True) if exact and not _NOT_ONE_RELEASE.search(bound) else None
        if parsed is None or not any(parsed):
            return []
        out.setdefault(bound, parsed)
    return [bound for bound, _parsed in _sorted(out.items())]


def _sorted(pairs):
    """``(text, parsed)`` pairs by version, a version written twice kept once."""
    from cveFeed.correlation import _vcmp
    out = []
    for pair in sorted(pairs, key=cmp_to_key(lambda a, b: _vcmp(a[1], b[1]))):
        if not out or _vcmp(out[-1][1], pair[1]) != 0:
            out.append(pair)
    return out


def _numbers(version):
    """The release a parsed version is of: without its patch level (11.1.4-h33 is 11.1.4) and without its pre-release mark."""
    numbers = tuple(getattr(version, 'release', ()) or version)
    return numbers[:next((i for i, n in enumerate(numbers) if n < 0), len(numbers))]


def _lines(fixes):
    """The release line of each parsed fix, as its first numbers (see the module text)."""
    width = max([2] + [len(_numbers(f)) + bool(getattr(f, 'release', ())) for f in fixes])
    return [_numbers(f) if getattr(f, 'release', ()) else _numbers(f)[:max(1, width - 1)] for f in fixes]


def _on(version, line):
    numbers = _numbers(version)
    return (numbers + (0,) * (len(line) - len(numbers)))[:len(line)] == line


def _read(fixes):
    """The parsed ``fixes`` by version, or None when one of them cannot be read (stored data is never trusted to be sound)."""
    from cveFeed.correlation import parse_version
    if not isinstance(fixes, (list, tuple)) or not 1 <= len(fixes) <= MAX_FIXES:
        return None
    pairs = [(f, parse_version(f, strict=True) if isinstance(f, str) else None) for f in fixes]
    return None if any(parsed is None for _text, parsed in pairs) else [parsed for _text, parsed in _sorted(pairs)]


def sound(fixes):
    """Whether ``fixes`` is a list this module wrote: version texts, at most ``MAX_FIXES``. ``correlation.clean_affected`` drops any other value a feed gives."""
    return _read(fixes) is not None


def _only_of_its_major(fixes, i):
    """Whether fix ``i`` is the only one of its major version."""
    return sum(f[0] == fixes[i][0] for f in fixes) == 1


def verdict(version, fixes, start=None):
    """True (affected), False (not affected) or None (not known) for the parsed ``version`` against a list of fixed releases. ``start`` is the first affected
    release where the record states one: older releases are not affected, unless the list names a fix for them too."""
    from cveFeed.correlation import _vcmp
    fixes = _read(fixes)
    if not version or not fixes:
        return None
    if start is not None:
        older = [f for f in fixes if _vcmp(f, start) <= 0]
        if _vcmp(version, start) < 0:
            return None if older and _vcmp(version, older[-1]) < 0 else False
        fixes = fixes[len(older):]
        if not fixes:
            return None
    if _vcmp(version, fixes[0]) < 0:
        return True
    if _vcmp(version, fixes[-1]) >= 0:
        return False
    at = max(i for i, f in enumerate(fixes) if _vcmp(f, version) <= 0)
    if _vcmp(version, fixes[at]) == 0:
        return False  # the vendor lists this very release as fixed
    lines = _lines(fixes)
    past, before = _on(version, lines[at]), _on(version, lines[at + 1])
    if past:
        return None if before else False
    if before or (version[0] == fixes[at + 1][0] and _only_of_its_major(fixes, at + 1)):
        return True
    return None


def unsettled(version, rng):
    """Whether a version outside the bounds of ``rng`` is not cleared by that, because the range carries a list of fixes that does not clear it."""
    from cveFeed.correlation import parse_version
    if not rng.get('fixes'):
        return False
    start = parse_version(rng.get('introduced'), strict=True) if rng.get('introduced') else None
    return verdict(version, rng['fixes'], start) is not False


def unsettled_between(low, high, rng):
    """Whether a release from ``low`` up to ``high`` (None: no end; itself left out) may be one the list of ``rng`` does not clear. Only for a span that lies
    outside every range: its first release is asked, and a span that goes on past the line of the fix before it crosses lines the list does not name."""
    from cveFeed.correlation import _vcmp, parse_version
    if not rng.get('fixes'):
        return False
    fixes = _read(rng['fixes'])
    if fixes is None or unsettled(low, rng):
        return True
    start = parse_version(rng.get('introduced'), strict=True) if rng.get('introduced') else None
    fixes = [f for f in fixes if start is None or _vcmp(f, start) > 0]
    if not fixes or _vcmp(low, fixes[-1]) >= 0:
        return False
    if high is None:
        return True
    at = [i for i, f in enumerate(fixes) if _vcmp(f, low) <= 0]
    if not at:
        return False  # before the first affected release, and the span meets no range
    line = _lines(fixes)[at[-1]]
    return _vcmp(high, line[:-1] + (line[-1] + 1,)) > 0


def _line_text(fix, parsed, line):
    """The first release of ``line`` as the fix writes it: "2022.04" of 2022.04.7, "9.9.1" of 9.9.1P16."""
    from cveFeed.correlation import _vcmp, parse_version
    for end in range(1, len(fix)):
        if fix[end - 1].isalnum() and not (fix[end - 1].isdigit() and fix[end].isdigit()):
            head = parse_version(fix[:end], strict=True)
            if head is not None and len(head) >= len(line) and _vcmp(head, line) == 0:
                return fix[:end]
    return '.'.join(map(str, line))


def ranges(start, fixes):
    """The ranges the sorted ``fixes`` (``parse``) stand for, ``start`` being the first affected release or None: one per release line that has affected releases
    after the fix before it, and the whole list on the first (``fixes``). [] when the start and the list contradict each other."""
    from cveFeed.correlation import _vcmp, parse_version
    pairs = [(f, parse_version(f, strict=True)) for f in fixes]
    low = parse_version(start, strict=True) if start else None
    if start and low is None:
        return []
    first = {'introduced': start} if start else {}
    kept = [p for p in pairs if low is None or _vcmp(p[1], low) > 0]
    older = pairs[:len(pairs) - len(kept)]
    if not kept or any(_vcmp(p[1], low) == 0 or _on(low, line) for p, line in zip(older, _lines([p[1] for p in pairs]))):
        return []
    if len(pairs) == 1:
        return [{**first, 'fixed': kept[0][0]}]
    out = [{**first, 'fixed': kept[0][0], 'fixes': list(fixes)}]
    parsed = [p[1] for p in kept]
    lines = _lines(parsed)
    for i in range(1, len(kept)):
        line = parsed[i][:1] if _only_of_its_major(parsed, i) else lines[i]
        if _vcmp(line, parsed[i - 1]) > 0 and _vcmp(line, parsed[i]) < 0:
            out.append({'introduced': _line_text(kept[i][0], parsed[i], line), 'fixed': kept[i][0]})
    return out
