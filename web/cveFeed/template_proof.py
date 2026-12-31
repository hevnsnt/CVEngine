"""Which nuclei templates show the flaw itself, so that a hit of one is proof.

The default is no. Most upstream CVE templates read a banner, a build or a page, and a patched host gives the same answer: a hit of one says the product
is there, never that it is affected. A hit is proof only when it is KNOWN that nothing but the flaw gives the matched answer. That is known in two ways:

* ``rule_reason``: a strict rule over the template's own requests and matchers. The request asks the server for something only the flaw gives (a system
  file, the output of a command, a digest or a product it has to work out), and EVERY way to match needs that very answer in the response.
* the reviewed list (``data/template_proof.json``): what a review of the template text found, with the reason in one sentence, for the templates the rule cannot
  judge. It names both sides. An entry holds only for the exact text that was read (its sha256): a template that upstream changed is not known any more.
  ``must`` is a stricter mark the stored response has to hold, for a template whose own matchers are too loose.

The file holds a verdict for every template of the pinned release that is tagged as known exploited (``scripts/refresh_template_proof.py`` builds it: the
rule's verdicts are worked out, a review is written by hand). Any other installed template is judged by the rule alone, from the text the Sentinel sends
back with its result. Nothing here reads a host or changes a row.
"""
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote

DATA = Path(__file__).with_name('data') / 'template_proof.json'
RULE, REVIEW, UNREAD = 'rule', 'review', 'unread'
UNREAD_WHY = 'Nobody has judged this template yet, and its matchers do not show the flaw by themselves.'
READS_VERSION = 'It only reads a version or a page that names the product.'

_HTTP, _NETWORK = ('http', 'requests'), ('network', 'tcp')
_KNOWN_KEYS = {'id', 'info', 'variables', 'constants', 'stop-at-first-match', 'self-contained', 'flow', *_HTTP, *_NETWORK}
# a line of a password file, of win.ini or of wp-config.php, and what ``id`` prints: no page of a product holds one
_ROOT_LINE = re.compile(r'^(?:\(\?[a-z]+\))?\^?root:(?:\.\*|\.\+|\.\*\?|\[[^\]]{1,12}\][*+]?|x|\*|!|\[\^:\][*+]?|\\w[*+]?|\\S[*+]?){0,2}:0:0')
_WIN_INI = re.compile(r'^\\?\[\(?(?:font|extension|file|mci extension)|^(?:; ?)?for 16-bit app support|^bit app support')
_WP_CONFIG = re.compile(r'^define\\?\([\'"]DB_')
_ID_OUTPUT = re.compile(r'^(?:\(\?[a-z]+\))?\(?\(?uid=(?:\\d|\[0-9|\(\[0-9|\(\\d|0\\?\(root|\.\*).*gid=')
_FILES = ((_ROOT_LINE, 'passwd', 'a password file'), (_WIN_INI, 'win.ini', 'win.ini'), (_WP_CONFIG, 'wp-config', 'the configuration of WordPress'))
_ID_COMMAND = re.compile(r'(?<![a-z0-9_.-])id(?![a-z0-9_=:-])')
_CALL = re.compile(r'\b(contains|contains_all|contains_any|regex)\s*\(', re.I)
_STRING = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'')
_DIGEST = re.compile(r'\{\{\s*(md5|sha1|sha256)\(\s*["\']?([\w.-]+)["\']?\s*\)\s*\}\}')


@lru_cache(maxsize=1)
def _data():
    return json.loads(DATA.read_text(encoding='utf-8'))


@lru_cache(maxsize=1)
def _by_path():
    return {row['path']: row for row in _data()['templates']}


@lru_cache(maxsize=1)
def bank():
    """``{template id: reason}``: the checks written here (``cveFeed.outside_checks``) and why their hit is the flaw's own answer."""
    return dict(_data()['bank'])


def _entry(path):
    """The verdict of the installed template at ``path`` (relative to the release), only while the pinned release still holds the text that was judged."""
    from cvengine_scanner import template_index
    row = _by_path().get(str(path or ''))
    now = template_index.entry_for(row['path']) if row else None
    return row if now and str(now.get('sha256') or '') == row['sha256'] else None


def installed(path):
    """What is known, before it runs, of the installed template at ``path``: ``{proof, basis, why, must}``, or None when nothing is known of it."""
    return _entry(path)


def _text_entry(text):
    sha = hashlib.sha256((text or '').encode('utf-8')).hexdigest()
    return _by_sha().get(sha)


@lru_cache(maxsize=1)
def _by_sha():
    return {row['sha256']: row for row in _data()['templates']}


@lru_cache(maxsize=1)
def never_proof_ids():
    """The ids of the installed known exploited templates whose hit is not proof (as a match stores them): a confirmation one of them recorded before
    this list existed is not proof either (``cveFeed.proof.shown_q``)."""
    return tuple(sorted(row['id'] for row in _data()['templates'] if not row['proof']))


@lru_cache(maxsize=1)
def proof_ids():
    """The ids of the installed templates on the list whose hit is proof."""
    return tuple(sorted(row['id'] for row in _data()['templates'] if row['proof']))


@lru_cache(maxsize=1)
def _bank_texts():
    from cveFeed import outside_checks
    return {row['yaml'] for row in outside_checks.templates().values() if row['id'] in bank()}


def is_bank_text(text):
    """Whether ``text`` is, to the letter, a check that ships with the release and has a reason in the reviewed list."""
    return bool(text) and text in _bank_texts()


@lru_cache(maxsize=1)
def _by_id():
    return {row['id']: row for row in _data()['templates'] if row['proof']}


def reason_of(check_id):
    """Why a hit of the check ``check_id`` is proof, or '' when the list does not name it."""
    return bank().get(check_id) or (_by_id().get(check_id) or {}).get('why') or ''


def judge(text):
    """``{proof, basis, why, must}`` for the text of an installed template: the reviewed verdict of that very text, else the rule's. Never raises."""
    known = _text_entry(text)
    if known is not None:
        return known
    why = rule_reason(text)
    return {'proof': bool(why), 'basis': RULE if why else UNREAD, 'why': why or UNREAD_WHY, 'must': ''}


def response_shows(verdict, response):
    """Whether the stored ``response`` of a hit is there and holds the mark its verdict asks for (``must``)."""
    if not isinstance(response, str) or not response.strip():
        return False
    return not verdict.get('must') or bool(re.search(verdict['must'], response))


# ----------------------------------------------------------------------------- the rule

def rule_reason(text):
    """Why every match of this template shows the flaw, in one sentence, or ''. An allowlist: a template it cannot read in full gets ''."""
    try:
        from cveFeed.safeyaml import load_template
        doc = load_template(text) if text else None
        return _rule(doc) if isinstance(doc, dict) else ''
    except Exception:  # noqa: BLE001 - a template of an unexpected shape is not known to show anything
        return ''


def _rule(doc):
    if set(map(str, doc)) - _KNOWN_KEYS or doc.get('self-contained'):
        return ''
    blocks = [b for proto in (*_HTTP, *_NETWORK) for b in (doc.get(proto) or [])]
    if not blocks or not all(isinstance(b, dict) for b in blocks):
        return ''
    asked = _asked(blocks, doc.get('variables') or {})
    reasons = []
    for block in blocks:
        live = [m for m in block.get('matchers') or [] if not m.get('internal')]
        if not live:
            if not block.get('matchers') and any(not e.get('internal') for e in block.get('extractors') or []):
                return ''  # what an extractor alone finds is reported as a match too
            continue
        found = [_matcher(m, asked) for m in live]
        every = str(block.get('matchers-condition', 'or')).lower() == 'and'
        if not (any(found) if every else all(found)):
            return ''
        reasons += [f for f in found if f]
    return f"The answer holds {reasons[0]}, which the server gives only through the flaw." if reasons else ''


def _strings(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif value is not None:
        yield str(value)


def _asked(blocks, variables):
    """Everything the requests send, in lower case, as written and with its URL escapes undone (a path is often escaped two or three times)."""
    sent = ' \n '.join(s for block in blocks for key in ('path', 'raw', 'headers', 'body', 'payloads', 'inputs') for s in _strings(block.get(key)))
    sent += ' \n ' + ' \n '.join(_strings(variables))
    out, last = [sent], sent
    for _ in range(4):
        last = unquote(last.replace('+', ' '))
        out.append(last)
    return ' \n '.join(out).lower()


def _pattern(value, asked):
    """What a regular expression or a word stands for when nothing but the flaw's own answer can hold it, or ''."""
    value = str(value)
    for shape, name, label in _FILES:
        if shape.search(value) and name in asked and not _echo(value, asked):
            return label
    if _ID_OUTPUT.search(value) and _ID_COMMAND.search(asked) and 'uid=' not in asked:
        return 'the output of a command that was sent'
    return _computed(value, asked)


def _echo(value, asked):
    """Whether the request itself carries what the matcher looks for, so an answer that repeats the request would match."""
    return any(mark in asked for mark in ('root:x:0', 'root:*:0', 'for 16-bit app', 'db_password')) or value.lower() in asked


def _computed(value, asked):
    """A value the server had to work out: the digest of a string the request asks to be hashed, or the product of two numbers in it."""
    named = _DIGEST.fullmatch(value.strip())
    if named:
        what, of = named.group(1).lower(), named.group(2).lower()
        return 'a digest the server worked out' if f'{what}(' in _without_helpers(asked) and '{{' + of + '}}' in asked and named.group(0).lower() not in asked else ''
    bare = re.sub(r'<[^<>]{0,80}>', '', value).strip()
    if re.fullmatch(r'[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}', bare) and bare not in asked:
        for name, of in re.findall(r'(md5|sha1|sha256)\(\s*["\']([^"\']{1,60})["\']', asked):
            pass_through = {of, of.upper()}
            if any(hashlib.new(name, s.encode(), usedforsecurity=False).hexdigest() == bare for s in pass_through):
                return 'a digest the server worked out'
    if re.fullmatch(r'\d{6,20}', bare) and bare not in asked:
        if any(int(a) * int(b) == int(bare) for a, b in re.findall(r'(?<!\d)(\d{2,10})\s*\*\s*(\d{2,10})(?!\d)', asked)):
            return 'the product of two numbers the server multiplied'
    return ''


def _without_helpers(asked):
    """The request without nuclei's own ``{{...}}`` expressions: what is left is what the server is asked to run."""
    return re.sub(r'\{\{[^{}]*\([^{}]*\)[^{}]*\}\}', ' ', asked)


def _all(found):
    return found[0] if found and all(found) else ''


def _any(found):
    return next((f for f in found if f), '')


def _matcher(matcher, asked):
    """What a matcher shows by itself, or '': '' for a negative one, for one that looks at the request, and for any kind this does not read."""
    kind, part = str(matcher.get('type', '')).lower(), str(matcher.get('part', '') or '').lower()
    if matcher.get('negative') or 'request' in part or 'interactsh' in part:
        return ''
    every = str(matcher.get('condition', 'or')).lower() == 'and'
    if kind == 'word':
        words = [str(w) for w in matcher.get('words') or []]
        found = [_pattern(w, asked) for w in words]
        if every and {'uid=', 'gid='} <= {w.strip().lower() for w in words} and _ID_COMMAND.search(asked) and 'uid=' not in asked:
            return 'the output of a command that was sent'
    elif kind == 'regex':
        found = [_pattern(r, asked) for r in matcher.get('regex') or []]
    elif kind == 'dsl':
        found = [_expression(str(e), asked) for e in matcher.get('dsl') or []]
    else:
        return ''
    return _any(found) if every else _all(found)


def _expression(expr, asked):
    """What a dsl expression needs: only calls that look for a text are read. With an ``or`` each side has to need it; one with a ``not`` shows nothing."""
    outside = _STRING.sub(lambda m: '_' * len(m.group(0)), expr)
    if '!' in outside.replace('!=', '  '):
        return ''
    if '||' in outside:
        if '(' in re.sub(r'\w+\([^()]*\)', '', outside):
            return ''  # a group of its own: which part needs what is not read
        ends = [m.start() for m in re.finditer(r'\|\|', outside)]
        return _all([_expression(expr[a:b], asked) for a, b in zip([0, *(e + 2 for e in ends)], [*ends, len(expr)])])
    for call in _CALL.finditer(expr):
        name, args = call.group(1).lower(), _texts(expr[call.end():])
        found = [_pattern(a, asked) for a in args]
        if name == 'contains_all' and {'uid=', 'gid='} <= {a.strip().lower() for a in args} and _ID_COMMAND.search(asked) and 'uid=' not in asked:
            return 'the output of a command that was sent'
        shown = _all(found) if name == 'contains_any' else _any(found)
        if shown:
            return shown
    return ''


def _texts(rest):
    """The string arguments of a call, up to its closing parenthesis."""
    out, depth = [], 1
    for token in re.finditer(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|[()]', rest):
        text = token.group(0)
        if text == '(':
            depth += 1
        elif text == ')':
            depth -= 1
            if depth == 0:
                break
        else:
            out.append(re.sub(r'\\([\\"\'])', r'\1', text[1:-1]))
    return out
