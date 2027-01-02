"""What a check that nobody judged may ask a host: one plain page, and nothing else.

This file is the same on both sides, in the cvENGINE server (``cveFeed.request_rule``) and in the Sentinel (``cvengine_scanner.request_rule``). Both test
it against one corpus (``fixtures/checks/corpus.json``, the cases with a field ``unjudged``).

A method says little about what a request does. A GET can run a command, restart a device, delete a user, sign in, or make the host call another host, and no
list of bad requests is ever complete. So the rule names what MAY be sent. A check whose exact text was not judged may send:

* GET or HEAD, as a path or as one raw request;
* to a fixed path of at most ``MAX_PATH`` characters out of letters, digits, ``.``, ``_``, ``~``, ``-`` and ``/``. So no query, no encoded character, no
  parameter, no placeholder but the host's own, no ``..``, no doubled slash, no hidden file but ``.well-known``, and no address of another machine;
* with no header of its own but ``Accept``, which holds media types and nothing else;
* without following a redirect, because the host would then choose the next path;
* to a path in which no word holds the name of an action (``formReboot``, ``userDelete.do``), or of stored secrets and copies of data.

And it may not give a value to a name that the scanner fills from the target (``{{Host}}``, ``{{Port}}``...), by an extractor or any other way: a later
step would go to another host or port. This one holds for a judged text as well.

A network check reads a banner, a DNS check asks for the name of the host and a TLS check makes a handshake. None of them sends a text of its own
(``check_allowlist``), so they pass.

Everything else waits until its exact text is judged: ``data/check_judgments.json`` holds ``{sha256: {"by": "person" or "reading", "why": ...}}``. ``reading``
is a deterministic reading of the text by code, ``person`` is a person. The answer of an AI is never a judgment: an entry with any other ``by`` counts for
nothing. One changed letter gives another sha256, so the changed text waits again.

What the rule cannot do: tell what a page with a name that says nothing does (``/api/v1/x7``). A GET of a plain page that acts all the same would pass.

Pure: text in, a reason out (``''`` when the check may be sent).
"""
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

from . import check_allowlist

JUDGMENTS = Path(__file__).with_name('data') / 'check_judgments.json'
JUDGES = ('person', 'reading')
WAITS = 'so it waits until a person or a fixed reading has judged this exact text'  # how every refusal of this rule ends
MAX_PATH = 200
METHODS = ('GET', 'HEAD')

_BASE = re.compile(r'\{\{(?:BaseURL|RootURL)\}\}')
_PATH = re.compile(r'(?:/[A-Za-z0-9._~-]*)*')
_ACCEPT = re.compile(r'(?:[A-Za-z0-9.+-]{1,60}|\*)/(?:[A-Za-z0-9.+-]{1,60}|\*)(?:; ?q=[01](?:\.[0-9]{1,3})?)?')
_RAW_LINE = re.compile(r'(GET|HEAD) (\S+) HTTP/1\.[01]')
_ADDRESS = re.compile(r'(?<![0-9.])[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?![0-9.])')
_CAMEL = re.compile(r'(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])')
_COPIES = re.compile(r'\.(?:7z|bak|bkp|cer|crt|db|dmp|gz|jks|kdbx|key|old|orig|p12|pem|pfx|rar|sav|sql|sqlite3?|swp|tar|tgz|zip)$', re.I)

# The names of actions, of stored secrets and of copies of data: found anywhere in a word, its parts written together (``re-boot`` is ``reboot``).
_ANYWHERE = re.compile('|'.join((
    'abort|activat|adduser|append|approv|autologin|backup|callback|cancel|chang|checkout|clean|clear|cmd|command|commit|config(?:ure|save|write)|confirm|copyto|crash|creat|credential',
    'curl|debug|delet|deploy|destroy|disabl|disconnect|dispatch|download|dump|duplicat|edituser|enabl|enqueue|enrol|eras|eval|exec|exploit|export|factory|fetch|firmware|flush|forgot',
    'forward|generat|grant|guestlogin|halt|heap|hibernat|htpasswd|id_?(?:rsa|dsa|ecdsa|ed25519)|impersonat|import|insert|install|invalidat|invit|invok|keystore|launch|loaddefault',
    'lockdown|lockout|loginas|logoff|logout|migrat|modif|newuser|notif|nslookup|overwrit|panic|passw|payload|payment|poweroff|poweron|powercycle|pprof|privatekey|provision|proxy|publish',
    'purchas|purg|reboot|rebuild|recover|redirect|refresh|refund|regist|reindex|reject|reload|remov|renam|renew|repair|replac|reset|restart|restor|resum|revert|revok|rollback|rotat',
    'savecfg|schedul|secret|sendmail|shadow|shell|shred|shutdown|signoff|signout|sleep|snapshot|spawn|submit|subscrib|suspend|switch|terminat|toggl|tracerout|transfer|trigger|truncat',
    'unban|unblock|undo|unlock|unregister|unset|updat|upgrad|upload|useradd|userdel|verif|webhook|wget|wipe|writ')))
# Short ones: as a word of their own, or at its start or end (``setPassword``, ``useradd``, ``runJob``).
_AT_AN_EDGE = ('add', 'allow', 'alter', 'apply', 'assign', 'copy', 'del', 'deny', 'drop', 'edit', 'init', 'kill', 'merge', 'move', 'patch', 'permit', 'pull', 'push', 'put', 'run', 'save',
               'send', 'set', 'setup', 'start', 'stop', 'sync', 'wake')
_ALONE = frozenset({'accept', 'ban', 'block', 'call', 'close', 'connect', 'cp', 'defaults', 'etc', 'fork', 'lock', 'mv', 'new', 'off', 'on', 'open', 'ping', 'pingtest', 'post', 'power', 'proc',
                    'rm', 'vote', 'wol'})
# Whole words that hold one of the above and name no action.
_HARMLESS = frozenset({'additional', 'addon', 'addons', 'address', 'addresses', 'async', 'changelog', 'changelogs', 'changes', 'charset', 'copyright', 'credits', 'dataset', 'datasets',
                       'dropdown', 'edition', 'exchange', 'initial', 'input', 'model', 'offset', 'output', 'registry', 'resultset', 'runtime', 'setting', 'settings', 'started',
                       'subset', 'toolset', 'asset'})


def digest(text):
    return hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest()


@lru_cache(maxsize=1)
def _entries():
    try:
        rows = json.loads(JUDGMENTS.read_text(encoding='utf-8'))['checks']
    except (OSError, ValueError, KeyError, TypeError):  # no list: nothing was judged
        return {}
    return {sha: row for sha, row in rows.items() if isinstance(row, dict) and row.get('by') in JUDGES and str(row.get('why') or '').strip()}


def judged(text):
    """Whether exactly this text was judged to change nothing on a host, by a person or by a fixed reading."""
    return isinstance(text, str) and digest(text) in _entries()


def action_in(path):
    """The word of a path that names an action, a stored secret or a copy of data, or ''."""
    for segment in path.split('/'):
        words = [w.lower() for w in re.split(r'[^A-Za-z0-9]+', _CAMEL.sub('_', segment)) if w]
        whole = re.sub(r'[^A-Za-z0-9]+', '', segment).lower()
        if not words or whole in _HARMLESS:
            continue
        found = _ANYWHERE.search(''.join('/' if w in _HARMLESS else w for w in words))
        if found:
            return found.group()
        for word in words:
            if word in _ALONE or (word not in _HARMLESS and any(word.startswith(verb) or word.endswith(verb) for verb in _AT_AN_EDGE)):
                return word
        if _COPIES.search(segment):
            return segment
    return ''


def path_problem(value):
    """Why a check nobody judged may not ask for ``value`` (``{{BaseURL}}/path``, or ``/path`` in a raw request), or ''."""
    path = _BASE.sub('', value, count=1) if _BASE.match(value) else value
    if len(path) > MAX_PATH:
        return f'its path has more than {MAX_PATH} characters'
    if '?' in path or '#' in path:
        return 'its path carries a query'
    if '%' in path:
        return 'its path holds an encoded character'
    if not _PATH.fullmatch(path):
        return 'its path is not a fixed one of plain letters, digits, dots and dashes'
    if '..' in path or '//' in path or '/./' in path or path.endswith('/.'):
        return 'its path climbs or is written in a way that two servers can read differently'
    if any(segment.startswith('.') and segment != '.well-known' for segment in path.split('/')):
        return 'its path asks for a hidden file'
    if _ADDRESS.search(path):
        return 'its path names the address of a machine'
    word = action_in(path)
    return f'a word of its path names an action or stored data ({word[:40]})' if word else ''


def header_problem(name, value):
    """Why a check nobody judged may not send this header, or ''."""
    if str(name).strip().lower() != 'accept':
        return f'it sends a header of its own ({str(name)[:40]})'
    if not isinstance(value, str) or len(value) > 200 or not all(_ACCEPT.fullmatch(part.strip(' ')) for part in value.split(',')):
        return 'its Accept header holds more than media types'
    return ''


def _raw_problem(raw):
    lines = [line for line in str(raw).split('\n') if line.strip()]
    line = _RAW_LINE.fullmatch(lines[0].rstrip('\r ')) if lines else None
    if line is None:
        return 'it sends something other than a GET or HEAD'
    for header in lines[1:]:
        name, _colon, value = header.partition(':')
        problem = '' if name.strip().lower() == 'host' else header_problem(name, value.strip())  # the Host line is held to the host itself by the allowlist
        if problem:
            return problem
    return path_problem(line.group(2))


def _block_problem(block):
    for key in ('redirects', 'host-redirects', 'max-redirects'):
        if block.get(key):
            return 'it follows a redirect, so the host chooses what is asked next'
    if 'raw' in block:
        return next((why for why in map(_raw_problem, block['raw']) if why), '')
    if block.get('method', 'GET') not in METHODS:
        return 'it sends something other than a GET or HEAD'
    for name, value in (block.get('headers') or {}).items():
        problem = header_problem(name, value)
        if problem:
            return problem
    return next((why for why in map(path_problem, block['path']) if why), '')


def problem(text):
    """Why a check may not be sent to any host, or '': it is not a plain read and its exact text was not judged. ``text`` is a check that was written or taken
    from outside the release; an installed template of the release has judgments of its own. It refuses, it never raises."""
    try:
        import yaml
        found = '' if judged(text) else check_allowlist.allowlist_problem(text)
        if found:
            return found
        doc = yaml.safe_load(text)  # unless it was judged, the allowlist has read it: one document, no alias, known keys only
        own = check_allowlist.own_name_problem(doc)
        if own:
            return f'template not validated: {own}'
        if judged(text):
            return ''
        why = next((w for key in ('http', 'requests') for w in map(_block_problem, doc.get(key) or []) if w), '')
    except Exception as exc:  # noqa: BLE001 - a rule that cannot read a check refuses it
        return f'template not validated: it could not be checked ({type(exc).__name__}), so it is refused'
    return f'template not validated: {why}, {WAITS}' if why else ''
