"""What a check that nobody judged may ask a host: pages that are known to be read, and nothing else.

This file is the same on both sides, in the cvENGINE server (``cveFeed.request_rule``) and in the Sentinel (``cvengine_scanner.request_rule``). Both test
it against one corpus (``fixtures/checks/corpus.json``, the cases with a field ``unjudged``).

A method says little about what a request does. A GET can run a command, restart a device, delete a user, sign in, or make the host call another host, and no
list of bad requests is ever complete. So the rule names what MAY be sent. A check whose exact text was not judged may send:

* GET or HEAD, as a path or as one raw request, at most ``MAX_REQUESTS`` of them in one check;
* to a fixed path of at most ``MAX_PATH`` characters out of letters, digits, ``.``, ``_``, ``~``, ``-`` and ``/``. So no query, no encoded character, no
  parameter, no placeholder but the host's own, no ``..``, no doubled slash, no hidden file but ``.well-known``, and no address of another machine;
* with no header of its own but ``Accept``, which holds media types and nothing else;
* without following a redirect, because the host would then choose the next path;
* to a page on the list of pages known to be read (``data/read_pages.json``), compared letter by letter: ``/Login`` is not ``/login``, ``/about/`` is not
  ``/about``, and ``/shop/login`` is not ``/login``. A page is on it when an installed template of the release that was judged to only read asks for it with a
  plain GET or HEAD, or when it is one of a few that exist only to be read (``/robots.txt``). ``scripts/generate_read_pages.py`` of the Sentinel makes the list
  and says what it leaves out;
* to a path in which no word names an action (``formReboot``, ``userDelete.do``, ``wp-cron.php``) or stored secrets (``/actuator/env``), and that is no file of
  settings, logs, keys or data (``wp-config.php~``, ``database.yml``, ``users.json``). This holds on top of the list;
* to a host, or a host and a port. A target that brings a path of its own (``https://host/app``) would be put in front of the page, so it is refused.

And it may not give a value to a name that the scanner fills from the target (``{{Host}}``, ``{{Port}}``...), by an extractor or any other way: a later
step would go to another host or port. This one holds for a judged text as well.

A network check reads a banner, a DNS check asks for the name of the host and a TLS check makes a handshake. None of them sends a text of its own
(``check_allowlist``), so they pass.

Everything else does not run until its exact text is judged: ``data/check_judgments.json`` holds ``{sha256: {"by": "person" or "reading", "why": ...}}``.
``reading`` is a deterministic reading of the text by code, ``person`` is a person. The list is a part of the release, so the cvENGINE maintainers judge, and a
server has no page, command or setting for it. The answer of an AI is never a judgment: an entry with any other ``by`` counts for nothing. One changed letter
gives another sha256, so the changed text is not judged.

What the rule cannot do. It knows a page by its name, not by what the host behind it does with it. A listed page was read-only for the product its template was
written for; another product can do something else under the same name, and then a check acts on that host although it passes here. The installed templates were
judged by code and by an AI model, and the list was read through once by an AI agent, page by page, by name. No person has read it, and no page was tried on a
product. A page can also show more than its name says. The list makes such a case rare; it does not rule it out.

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
PAGES = Path(__file__).with_name('data') / 'read_pages.json'
WAITS = 'so it does not run: only the cvENGINE maintainers can allow this exact text, in a release'  # how every refusal of this rule ends
MAX_PATH = 200
MAX_REQUESTS = 6
METHODS = ('GET', 'HEAD')

_BASE = re.compile(r'\{\{(?:BaseURL|RootURL)\}\}')
_PATH = re.compile(r'(?:/[A-Za-z0-9._~-]*)*')
_ACCEPT = re.compile(r'(?:[A-Za-z0-9.+-]{1,60}|\*)/(?:[A-Za-z0-9.+-]{1,60}|\*)(?:; ?q=[01](?:\.[0-9]{1,3})?)?')
_RAW_LINE = re.compile(r'(GET|HEAD) (\S+) HTTP/1\.[01]')
_TARGET = re.compile(r'(?:https?://)?([^/?#\\@%,;\s]+)/?', re.I)
_RANGE = re.compile(r'[0-9.]+-[0-9.]+(?::[0-9]+)?')
_ADDRESS = re.compile(r'(?<![0-9.])[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?![0-9.])')
_CAMEL = re.compile(r'(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])')
# A file that holds settings, a log, a key or a copy of data, told by its ending. ``openapi.yaml`` and the like describe an interface. The last line is the source
# of a page under another ending (``config.php.txt``).
_FILES = re.compile(
    r'~$|\.(?:7z|accdb|aof|asc|bak|bkf|bkp|bz2|cab|cap|cer|cfg|cnf|conf|config|core|crt|csr|csv|db|db3|der|dmp|eml|env|gpg|gz|hprof|inc|ini|jceks|jks|kdb|kdbx|key|keytab|ldb|ldf|ldif|log'
    r'|lz|lzma|mbox|mdb|mdf|myd|old|ora|orig|ova|ovpn|p12|p7b|p8|pcap|pcapng|pem|pfx|pgp|phps|ppk|properties|pst|rar|rdb|rdp|sav|save|sql|sqlite3?|sw[a-p]|tar|tbz2?|tfstate|tfvars|tgz|toml'
    r'|truststore|txz|vhdx?|vmdk|war|xlsx?|xz|zip)$'
    r'|(?<!openapi)(?<!swagger)(?<!asyncapi)\.ya?ml$'
    r'|\.(?:aspx?|cfm|cgi|jspx?|php[0-9]?)\.[a-z0-9]+$', re.I)
# A list of people, settings or keys written out as data (``users.json``). ``/users`` and ``/config.php`` are pages.
_LISTS = re.compile(r'(?:^|[._-])(?:accounts?|config(?:s|uration)?|connections?|customers?|db|employees?|ftp|keys?|members?|parameters|sessions?|settings|sftp|smtp|tokens?|users?)(?:\.[a-z]+)?\.(?:dat|json|txt)$'
                    r'|^(?:accounts?|connections?|context|customers?|db|employees?|members?|sessions?|settings|users?)\.xml$', re.I)

# The names of actions, of stored secrets and of copies of data: found anywhere in a word, its parts written together (``re-boot`` is ``reboot``).
_ANYWHERE = re.compile('|'.join((
    'abort|acknowledg|activat|adduser|apikey|append|approv|appsettings|authorizedkeys|autologin|backup|broadcast|buzzer|calibrat|callback|cancel|chang|checkout|chmod|chown|cipher|clean|clear',
    'cmd|coldboot|command|commit|config(?:props|save|ure|write)|confirm|connectionstring|copyto|cordon|crash|crawl|creat|credential|cron(?!is|os|trol|us|ym)|curl|database|dbconf|dbpass|debug',
    'declin|decommission|decrypt|defrag|delet|deploy|dequeue|destroy|detach|dhcprelease|disabl|disarm|disconnect|dismiss|dispatch|dotenv|download|downgrad|drain|dump|duplicat|edituser|eject',
    'enabl|enqueue|enrol|eras|eval|evict|exec|expir|exploit|export|extract|factory|failback|failover|fetch|finaliz|firmware|firstboot|flashfw|flashrom|flush|forgot',
    'format(?:all|card|disk|drive|flash|hdd|media|sd|storage|usb)|(?:card|disk|drive|flash|hdd?|media|sd|storage|usb)format|forward|generat|getenv|grant|guestlogin|halt|hangup|heap|hibernat',
    'hostkey|htpasswd|httptrace|id_?(?:rsa|dsa|ecdsa|ed25519)|impersonat|import|inject|insert|install|invalidat|invit|invok|keystore|kickoff|knownhosts|kubeconfig|latch|launch|loadconfig',
    'loaddefault|loadtest|lockdown|lockout|logfile|loginas|logoff|logout|mailtest|masterkey|migrat|mkdir|mkfs|modif|netboot|netrc|newuser|notif|nslookup|optout|overwrit|panic|passw|payload',
    'payment|pgpass|phpinfo|populat|powercycle|poweroff|poweron|pprof|precach|preload|prewarm|printenv|printtest|privatekey|privkey|provision|proxy|prune|publish|purchas|purg|quiesc',
    'rebalanc|reboot|rebuild|recentservers|recover|recycl|redirect|refresh|refund|regist|reindex|reject|reload|relocat|remount|remov|renam|renew|repair|replac|reset|restart|restor|resum|revert',
    'revok|rmdir|rollback|rollover|rotat|savecfg|savewifi|schedul|secret|selftest|sendmail|shadow|shell|showenv|shred|shutdown|shutoff|signingkey|signoff|signout|siren|sitemanager|sleep|snapshot',
    'snooz|spawn|speedtest|sshkey|stepdown|stresstest|strobe|submit|subscrib|sudo|suspend|switch|sysboot|takeover|teardown|telnet|terminat|(?<!la)test(?:alarm|alert|call|e?mail|fire|print|send|sms|smtp)',
    'toggl|tracerout|transfer|trigger|truncat|turnoff|turnon|unarchiv|unassign|unban|unbind|unblock|undo|unfollow|unfreez|unhold|unlatch|unlink|unload|unlock|unmap|unmount|unmute|unpack|unpair|unpaus',
    'unpin|unregister|unseal|unset|unshar|untrust|unzip|updat|upgrad|upload|useradd|userdel|vacuum|verif|warmboot|warmup|webconfig|webhook|webinf|wget|wipe|wpconfig|writ')))
# Short ones: as a word of their own, or at its start or end (``setPassword``, ``useradd``, ``runJob``).
_AT_AN_EDGE = ('add', 'allow', 'alter', 'apply', 'assign', 'copy', 'del', 'deny', 'drop', 'edit', 'exit', 'init', 'kick', 'kill', 'leave', 'merge', 'move', 'mute', 'patch', 'pause', 'permit', 'pull',
               'push', 'put', 'pwd', 'quit', 'reauth', 'recalc', 'reconfig', 'reconnect', 'redial', 'rejoin', 'replay', 'requeue', 'reroute', 'rescan', 'retry', 'run', 'save', 'send', 'set', 'setup',
               'start', 'stop', 'sync', 'wake')
_ALONE = frozenset({'accept', 'ack', 'agree', 'arm', 'attach', 'ban', 'block', 'boafrm', 'buy', 'call', 'charge', 'checkin', 'close', 'complete', 'connect', 'cp', 'creds', 'cron', 'defaults', 'demote',
                    'dial', 'discover', 'down', 'empty', 'encrypt', 'env', 'etc', 'expunge', 'fail', 'finish', 'follow', 'fork', 'freeze', 'gc', 'goform', 'gpio', 'hold', 'join', 'like', 'lock', 'mount',
                    'mv', 'new', 'off', 'on', 'open', 'pair', 'pass', 'pay', 'perform', 'ping', 'pingtest', 'post', 'power', 'proc', 'promote', 'ptz', 'rearm', 'rekey', 'rm', 'scale', 'scan', 'seal',
                    'sessionlist', 'sessions', 'standby', 'swap', 'thaw', 'token', 'tokens', 'trace', 'umount', 'unlike', 'vote', 'wol'})
# As the whole name of the page that is asked. The word is common inside other names: ``/_optimize`` acts, ``/wp-optimize/readme.txt`` is a text.
_PAGE = frozenset({'boot', 'build', 'clone', 'core', 'format', 'keys', 'optimize', 'play', 'print', 'process'})
# A switch by its name: ``led1on``, ``relay2-off``, ``dooropen``, ``openGate``.
_THING = 'alarm|barrier|blind|curtain|door|fan|garage|gate|heater|horn|lamp|led|light|motor|outlet|pump|radio|relay|socket|valve|wifi'
_SWITCH = re.compile(rf'(?:{_THING}|[0-9])(?:close|down|off|on|open|up)$|^(?:arm|close|lock|open)(?:{_THING})s?$')
# Whole words that hold one of the above and name no action.
_HARMLESS = frozenset({'additional', 'addon', 'addons', 'address', 'addresses', 'async', 'changelog', 'changelogs', 'changes', 'charset', 'copyright', 'credits', 'csrftoken', 'dataset', 'datasets',
                       'dropdown', 'edition', 'exchange', 'fmresultset', 'getcsrftoken', 'initial', 'input', 'kickstart', 'kickstarter', 'model', 'offset', 'output', 'registry', 'resultset', 'runtime',
                       'sealstatus', 'setting', 'settings', 'started', 'subset', 'toolset', 'asset'})


def digest(text):
    return hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest()


@lru_cache(maxsize=1)
def _pages():
    """``(pages, shapes)`` of the list of pages known to be read. Without a readable list nothing is known, so nothing may be asked."""
    try:
        doc = json.loads(PAGES.read_text(encoding='utf-8'))
        shapes = [re.compile('[a-z0-9][a-z0-9-]{0,79}'.join(map(re.escape, shape.split('*')))) for shape in doc['shapes']]
        return frozenset(doc['pages']) | frozenset(doc['standard']), shapes
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return frozenset(), []


def known_page(page):
    """Whether ``page`` is known to be read, letter by letter."""
    pages, shapes = _pages()
    return page in pages or any(shape.fullmatch(page) for shape in shapes)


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
    segments = [s for s in path.split('/') if s]
    for n, segment in enumerate(segments, 1):
        split = _CAMEL.sub('_', segment)
        if _FILES.search(segment) or _LISTS.search(split):
            return segment
        words = [w.lower() for w in re.split(r'[^A-Za-z0-9]+', split) if w]
        whole = ''.join(words)
        if not words or whole in _HARMLESS:
            continue
        found = _ANYWHERE.search(''.join('/' if w in _HARMLESS else w for w in words)) or _SWITCH.search(re.sub(r'[^A-Za-z0-9]+', '', segment.partition('.')[0]).lower())
        if found:
            return found.group()
        for word in words:
            if word in _ALONE or (word not in _HARMLESS and (any(word.startswith(verb) or word.endswith(verb) for verb in _AT_AN_EDGE) or _SWITCH.search(word))):
                return word
        if words[0] == 'do' and len(words) > 1:  # ``doReboot``: a page that says it does something
            return segment
        if n == len(segments) and re.sub(r'[^A-Za-z0-9]+', '', segment.partition('.')[0]).lower() in _PAGE:
            return segment
    return ''


def page_of(value):
    """The page that ``{{BaseURL}}/path``, or ``/path`` in a raw request, asks for. No path at all is the front page."""
    return (_BASE.sub('', value, count=1) if _BASE.match(value) else value) or '/'


def path_problem(value):
    """Why a check nobody judged may not ask for ``value`` (``{{BaseURL}}/path``, or ``/path`` in a raw request), or ''."""
    page = page_of(value)
    return shape_problem(page) or ('' if known_page(page) else f'it asks for a page that is not on the list of pages known to only be read ({page[:60]})')


def target_problem(targets):
    """Why a check nobody judged may not be sent to these targets, or ''. Each is one host, with ``http://`` or ``https://`` and a port or without: the path of a
    target would be put in front of the page, another scheme would be spoken to the host, and a list or a range of addresses is more than one host."""
    for target in targets or []:
        host = _TARGET.fullmatch(target.strip()) if isinstance(target, str) else None
        if host is None or _RANGE.fullmatch(host.group(1)):
            return 'its target holds more or something else than one host and a port'
    return ''


def shape_problem(path):
    """Why the writing or a word of ``path`` rules it out, whatever the list says, or ''."""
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


def _count(doc):
    """The requests a check makes of a host. Each read of a banner keeps the connection open, so it counts as one."""
    total = 0
    for key in ('http', 'requests'):
        total += sum(len(block.get('raw') or block.get('path') or []) for block in doc.get(key) or [])
    for key in ('network', 'tcp'):
        total += sum(len(block['host']) * max(1, len(block.get('inputs') or [])) for block in doc.get(key) or [])
    return total + len(doc.get('dns') or []) + len(doc.get('ssl') or [])


def problem(text, targets=None):
    """Why a check may not be sent to any host (or not to ``targets``), or '': it is not a plain read and its exact text was not judged. ``text`` is a check that
    was written or taken from outside the release; an installed template of the release has judgments of its own. It refuses, it never raises."""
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
        why = next((w for key in ('http', 'requests') for w in map(_block_problem, doc.get(key) or []) if w), '') or (
            f'it makes more than {MAX_REQUESTS} requests' if _count(doc) > MAX_REQUESTS else '') or target_problem(targets)
    except Exception as exc:  # noqa: BLE001 - a rule that cannot read a check refuses it
        return f'template not validated: it could not be checked ({type(exc).__name__}), so it is refused'
    return f'template not validated: {why}, {WAITS}' if why else ''
