"""Which installed templates may run by themselves: the ones that change nothing on a host, and how every pass leaves the rest out.

cvENGINE never changes anything on a host by itself, and a request that can crash or stop a service counts as a change. A template that can do more than read runs
only when it was judged, from its text, to change nothing. The build judged them (an AI model), not a person. The rule, for each installed template of the
pinned release (``state``):

* ``data/template_judgments.json`` holds what was judged: the verdict (``changes``, ``does not change``, ``unsure``), one sentence of why and the sha256 of the
  text that was judged. ``changes`` and ``unsure`` are held. A verdict holds for that text only: a template whose text changed is not judged any more.
* A template without a verdict was NOT READ. It runs when what it names can only read: the scanner library calls it read-only, or ``data/template_reads.json``
  lists it with its sha256 (made by ``scripts/refresh_template_judgments.py``: it sends nothing but GET and HEAD requests, DNS questions and TLS handshakes), or
  it is on the library's own reviewed list for ports that are not web (``nuclei_allowlist``). That is a rule about methods, not a verdict, and a GET can change
  something too. So one that sends a query, a body, a cookie or a header of its own waits until it is read (``data/template_unread.json``, made by the same
  script). One that tries a key or a token with the company that issued it waits as well, whatever was read: the
  secrets scan already checks a found key with its provider, with a pace and a log and never for a bug bounty project (docs/SECRETS.md), and a template has none of the three.
* Every other template is NOT JUDGED YET and held: it waits to be read, sends another method, runs code, speaks a raw protocol, or is new in a release that was
  not looked at.
* A template that signs in on a host, with a vendor's password, a built-in account, a default key of the product or a made-up name and password, is held whatever
  its verdict (``data/template_logins.json``, ``LOGIN``). ``safe_tools.TEMPLATE_LOGINS`` is the owner's switch for these.

``outside_checks.OWNER_FLAG`` lets the held ones run that were judged. The ones not judged need ``outside_checks.UNJUDGED_FLAG`` as well: whoever accepts a
list of known changes has not accepted what is not known. A held check leaves its finding undecided, with the reason. docs/CHECK-BANK.md has the list.

Two ways lead to a template:

* **By path** (a CVE's check, validation, the AI host review, a person's re-test): ``validation.installed_approval`` refuses a held one, and the server, the
  dispatcher and the hand-out to a Sentinel all ask that function.
* **By tag** (the light, targeted, weekly and signed-in passes): the task names tags and severities and the Sentinel picks the templates (``policy_for``). A
  Sentinel of contract ``REVIEWED_SINCE`` gets the judged set with the task: which writing templates it may run and which templates it leaves out. An older one
  knows no such field, so it is only ever sent the read-only set, which holds no template that writes, with tags that none of the few held templates in it carries
  (``sweep_tags``). On a port that is not web every Sentinel runs the library's reviewed list only, so those ports keep the policy of the Settings page.
"""
import hashlib
import json
import os
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote

from cveFeed import outside_checks, safe_tools

DATA = Path(__file__).with_name('data')
CHANGES, SAFE, UNSURE, UNJUDGED, NOT_READ = 'changes', 'does not change', 'unsure', 'unjudged', 'not read'
LOGIN = 'signs in'  # it changes nothing, but it tries to sign in
LOGIN_TEXT = f'the owner of this server has not allowed it ({safe_tools.TEMPLATE_LOGINS} is off)'
UNJUDGED_WHY = 'it can do more than read, and it was not judged yet whether it changes something on the host'
UNREAD_WHY = 'it sends a query, a cookie or a header of its own, and it was not judged yet whether that changes something on the host'
KEY_WHY = 'it tries a key or a token with the company that issued it, outside the limits and the log of the secrets scan'
DETECTION = ('http/technologies/', 'http/exposed-panels/', 'http/exposures/')  # they look for a page or a product: under a release the list is not about, these run
REVIEWED_SINCE = 16  # the Sentinel contract that knows ``template_policy.reviewed``: an older Sentinel would ignore it
REVIEWED_REV = 'judged-1'

# a written check that sends the same request as a held template is held for the same reason: what its text holds once it is put into its plain form
_REQUESTS = (
    ('restore/restoreadmin.php', 'http/cves/2024/CVE-2024-5910.yaml'),
    ('cms_changedevicecontext.esp', 'http/cves/2017/CVE-2017-15944.yaml'),
    ('cmd=writeuploaddir', 'http/cves/2018/CVE-2018-14933.yaml'),
    ('getexcludedpackagenames().clear', 'http/cves/2017/CVE-2017-5638.yaml'),
    ('getexcludedclasses().clear', 'http/cves/2017/CVE-2017-5638.yaml'),
    ('do_reset_wordpress', 'http/cves/2020/CVE-2020-36333.yaml'),
    ('action=set_map_properties', 'http/vulnerabilities/other/cacti-weathermap-file-write.yaml'),
    ('static_convert.php?blocks', 'http/vulnerabilities/topsec/topsec-topacm-rce.yaml'),
    ('spbc_remote_call_action=install_plugin', 'http/cves/2024/CVE-2024-10781.yaml'),
    ('action=createadministrator', 'http/cves/2022/CVE-2022-25369.yaml'),
    # GETs that write, delete or create something, found by reading templates nobody had read
    ('method=delpreviewfile', 'http/cves/2024/CVE-2024-11238.yaml'),
    ('commerce/stripe/return', 'http/cves/2025/CVE-2025-12841.yaml'),
    ('api/manager/submit', 'http/vulnerabilities/other/tamronos-user-creation.yaml'),
    ('manager/db_mode', 'http/cves/2026/CVE-2026-22777.yaml'),
    ('job-detail/tracer-behavior', 'http/cves/2026/CVE-2026-39808.yaml'),
    ('wp-mobile-detector/resize.php', 'http/cves/2016/CVE-2016-15043.yaml'),
    ('__document=', 'http/cves/2021/CVE-2021-34427.yaml'),
    ('podlove_image_cache_url', 'http/cves/2026/CVE-2026-13001.yaml'),
    ('group_xml.php', 'http/vulnerabilities/weaver/weaver-group-xml-sqli.yaml'),
    ('option=com_splms&view=cart', 'javascript/cves/2026/CVE-2026-48909.yaml'),
    ('phpsessid=../', 'http/vulnerabilities/thinkphp/thinkphp6-arbitrary-write.yaml'),
    ('getimage.php?base64url', 'http/cves/2019/CVE-2019-5127.yaml'),
    ('getimagemp4.php?base64url', 'http/cves/2019/CVE-2019-5128.yaml'),
    ('getspiritsfromvideo.php?base64url', 'http/cves/2019/CVE-2019-5129.yaml'),
    ('downloadflile.cgi', 'http/cves/2022/CVE-2022-25082.yaml'),
    ('tools/unixlogin.php', 'http/cves/2020/CVE-2020-13167.yaml'),
    ('flink.php', 'http/vulnerabilities/dedecms/dedecms-rce.yaml'),
    ('/create_user', 'http/cves/2017/CVE-2017-12794.yaml'),
    # the ones that open a signed-in session
    ('_wplogin=', 'http/cves/2026/CVE-2026-18072.yaml'),
    ('modular-connector/login', 'http/cves/2026/CVE-2026-23550.yaml'),
    ('auto-login=1', 'http/cves/2025/CVE-2025-13390.yaml'),
    ('service_finder_switch_back', 'http/cves/2025/CVE-2025-5947.yaml'),
    ('loginas_return_admin', 'http/cves/2022/CVE-2022-4305.yaml'),
    ('up_auto_log', 'http/cves/2017/CVE-2017-16562.yaml'),
    ('api/v1/auto_login', 'http/cves/2026/CVE-2026-9198.yaml'),
    ('guestlogin.html?guest', 'http/misconfiguration/teamcity/teamcity-guest-login-enabled.yaml'),
    ('index_sso.php', 'http/cves/2022/CVE-2022-23131.yaml'),
    ('saml/idpselection', 'http/cves/2020/CVE-2020-4427.yaml'),
    # the ones that have the server write its memory to a file
    ('/heapdump', 'http/misconfiguration/springboot/springboot-heapdump.yaml'),
    ('com.sun.management:type=hotspotdiagnostic', 'http/misconfiguration/springboot/springboot-heapdump.yaml'),
    ('pprof/heap?', 'http/cves/2025/CVE-2025-60021.yaml'),
    # the rest of what 1.5.6.1 refused: each request holds every part of its row
    ('config-create', 'http/cnvd/2022/CNVD-2022-86535.yaml'),
    (('logoff.cgi', 'session_id', '../'), 'http/cves/2016/CVE-2016-7552.yaml'),
    ('cms_changedevicecontext', 'http/cves/2017/CVE-2017-15944.yaml'),
    ('setmobilesnapattr', 'http/cves/2018/CVE-2018-12675.yaml'),
    (('webshell/u', 'k='), 'http/cves/2018/CVE-2018-17431.yaml'),
    (('setup.cgi', 'todo=debug'), 'http/cves/2020/CVE-2020-27866.yaml'),
    ('type=dev_name_apply', 'http/cves/2021/CVE-2021-31249.yaml'),
    ('type=ap_tcps_apply', 'http/cves/2021/CVE-2021-31250.yaml'),
    ('api/change_setting', 'http/cves/2022/CVE-2022-24900.yaml'),
    (('combine.php', 'g=core'), 'http/cves/2022/CVE-2022-27593.yaml'),
    ('uploadfirmwarefile', 'http/cves/2023/CVE-2023-46574.yaml'),
    (('access/set', 'param='), 'http/cves/2024/CVE-2024-1212.yaml'),
    (('remote_help-cgi', 'type='), 'http/cves/2024/CVE-2024-29972.yaml'),
    ('startup/restore/restoreadmin', 'http/cves/2024/CVE-2024-5910.yaml'),
    (('list_base_config.php', 'template='), 'http/cves/2024/CVE-2024-7120.yaml'),
    ('ays_chatgpt_disconnect', 'http/cves/2024/CVE-2024-7714.yaml'),
    ('postie=get-mail', 'http/cves/2026/CVE-2026-110706.yaml'),
    (('command.php', 'qry='), 'http/cves/2026/CVE-2026-27176.yaml'),
    ('dispatcher/invalidate.cache', 'http/misconfiguration/aem/aem-cached-pages.yaml'),
    (('server_ping.php', '>'), 'http/vulnerabilities/other/hiboss-rce.yaml'),
    ('jmxconfigurator/reloadby', 'http/vulnerabilities/springboot/springboot-actuators-jolokia-xxe.yaml'),
    (('static_convert.php', '>'), 'http/vulnerabilities/topsec/topsec-topacm-rce.yaml'),
    ('knrauthorlistcustomsortsave', 'http/vulnerabilities/wordpress/knr-widget-xss.yaml'),
    ('alg_wc_ev_verify_email', 'http/vulnerabilities/wordpress/wp-woocommerce-email-verification.yaml'),
)
# A written check only reads, so an address that names an action is not one it may send by itself: it was not judged what that action does.
_LONG = ('reset', 'restore', 'delete', 'remove', 'create', 'update', 'insert', 'shutdown', 'restart', 'reboot', 'truncate', 'disable', 'enable', 'purge', 'subscribe',
         'unsubscribe', 'execute')  # also when more letters follow (deleteuser), but not as a past form (created_at)
_SHORT = frozenset({'add', 'set', 'save', 'drop', 'write', 'exec', 'send', 'clear', 'kill', 'toggle', 'activate', 'deactivate'})
_IN_QUERY = frozenset({'install', 'upload', 'register'})  # as the last part of a path these are pages people open
_WRITES_FILE = re.compile(r'\bwget\b|\bcertutil\b|file_put_contents|\btouch\s|(?:\becho\b|\bcat\b|\bprintf\b|\bid\b|\bls\b)[^\n<]{0,200}>\s*[\w./$]')
_OVERRIDE = re.compile(r'x-(?:http-)?method(?:-override)?["\']?\s*:|__requestverb|[?&]_method=')
_BUILT = re.compile(r'\{\{[^{}]*["\'][^{}]*\}\}')  # a placeholder that holds a literal text: the address is put together when it runs, so nobody can read it here
MAX_FILLED = 500  # addresses made from the values of one list
_TAG = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')  # a tag a Sentinel accepts in a task; it drops any other
# tags never added to a pass: nuclei leaves templates with the first five out unless a run names the tag, and the rest are not for a pass nobody asked for
_NEVER_ADDED = frozenset({'dos', 'fuzz', 'local', 'bruteforce', 'txt-service', 'default-login', 'intrusive'})
HELD_PASS = 'every template of this pass is held until the owner of the server allows it'
TASK_HELD = 'it would run a template only the owner of the server can allow'


# --- what is known of one template -----------------------------------------------------------------------------------------------------------

@lru_cache(maxsize=1)
def judgments():
    """``{path: {sha256, verdict, why, severity}}``: what was read (``data/template_judgments.json``)."""
    return json.loads((DATA / 'template_judgments.json').read_text(encoding='utf-8'))['templates']


@lru_cache(maxsize=1)
def _only_read():
    """``{path: the first 16 characters of the sha256}`` of the templates outside the library's read-only set that only read."""
    return json.loads((DATA / 'template_reads.json').read_text(encoding='utf-8'))['templates']


@lru_cache(maxsize=1)
def logins():
    """``{path: {sha256, why}}``: the templates that sign in on a host (``data/template_logins.json``)."""
    return json.loads((DATA / 'template_logins.json').read_text(encoding='utf-8'))['templates']


def logins_allowed():
    """Whether the owner of the server lets templates sign in: by their own switch, or by allowing every template there is. A plain no in their own switch wins."""
    if os.environ.get(safe_tools.TEMPLATE_LOGINS, '').strip():
        return safe_tools.allowed(safe_tools.TEMPLATE_LOGINS)
    return outside_checks.unjudged_allowed()


@lru_cache(maxsize=1)
def revision():
    """A short name of what is judged now: part of what a sweep is remembered by, so hosts are due again when a verdict changes."""
    return hashlib.sha256(b''.join((DATA / name).read_bytes() for name in ('template_judgments.json', 'template_reads.json', 'template_unread.json', 'template_logins.json'))).hexdigest()[:8]


def _entry(path):
    from cvengine_scanner import template_index
    return template_index.entry_for(path) or {}


def _short(path):
    return str(_entry(path).get('sha256') or '')[:16]


def _reads(path, entry):
    """Whether the template only reads, by the scanner library's own rule or by the list made from its text."""
    return 'refuse' not in entry and ('ro' not in entry or (bool(_short(path)) and _only_read().get(path) == _short(path)))


@lru_cache(maxsize=1)
def _unread():
    """``{nuclei_templates, templates: {path: [sha, severity]}}``: the templates that name only reads, send something of their own and were not read
    (``data/template_unread.json``)."""
    return json.loads((DATA / 'template_unread.json').read_text(encoding='utf-8'))


def _waits_to_be_read(path):
    """Whether the template at ``path`` only names reads and still waits to be read. The list is about one release: under another one nobody can say which
    templates send something of their own, so each of them waits, except those in the folders that look for a page or a product."""
    from cvengine_scanner import template_index
    if path in _unread()['templates'] or template_index.release() == _unread()['nuclei_templates']:
        return path in _unread()['templates']
    return path.startswith(('http/', 'javascript/')) and not path.startswith(DETECTION)


def _tries_a_key(path):
    """Whether the template sends a key or a token to the company it belongs to, which only the secrets scan does (docs/SECRETS.md)."""
    return _unread()['templates'].get(path, ())[2:] == ['key']


def _listed_for_services(entry):
    """Whether the scanner library's reviewed list for ports that are not web holds exactly this template."""
    from cvengine_scanner import nuclei_allowlist
    row = nuclei_allowlist.load_allowlist()['templates'].get(entry.get('id'))
    return isinstance(row, dict) and bool(row.get('sha256')) and row['sha256'] == entry.get('sha256')


def state(relative):
    """``(verdict, why)`` of the installed template at ``relative``: ``CHANGES``, ``UNSURE`` or ``SAFE`` as this very text was judged, ``LOGIN`` for one that signs in, ``NOT_READ`` for one
    without a verdict that names nothing but reads (it runs, by the rule and not by a verdict), else ``UNJUDGED``. A path the release does not have is not judged."""
    entry, row, login = _entry(relative), judgments().get(relative), logins().get(relative)
    judged = row and row['sha256'] == entry.get('sha256')
    if login and not (judged and row['verdict'] != SAFE):
        return (LOGIN, login['why']) if login['sha256'] == entry.get('sha256') else (UNJUDGED, UNJUDGED_WHY)
    if judged:
        return row['verdict'], row['why']
    if entry and not (row and row['verdict'] != SAFE):
        if _listed_for_services(entry):
            return NOT_READ, ''
        if _reads(relative, entry):
            return (UNJUDGED, KEY_WHY if _tries_a_key(relative) else UNREAD_WHY) if _waits_to_be_read(relative) else (NOT_READ, '')
    return UNJUDGED, UNJUDGED_WHY  # also one that was held and whose new text was not read


def held(relative):
    """Why the installed template at ``relative`` may not run by itself now, or ''. The PAN-OS header is ``outside_checks.owner_hold``'s own rule."""
    verdict, why = state(relative)
    if verdict == UNJUDGED:
        return '' if outside_checks.unjudged_allowed() else f'{why}, and {outside_checks.UNJUDGED_TEXT}'
    if verdict in (CHANGES, UNSURE) and not outside_checks.owner_allows():
        return f'{why}, and {outside_checks.OWNER_TEXT}'
    if verdict == LOGIN and not logins_allowed():
        return f'{why}, and {LOGIN_TEXT}'
    return ''


@lru_cache(maxsize=8)
def _held(owner, unjudged, login, _index):
    from cvengine_scanner import template_index
    out = {}
    for path in template_index.load()['templates']:
        verdict = state(path)[0]
        if (verdict == UNJUDGED and not unjudged) or (verdict == LOGIN and not login) or ((verdict in (CHANGES, UNSURE) or path in outside_checks.OWNER_HELD) and not owner):
            out[path] = (judgments().get(path) or {}).get('severity') or (_unread()['templates'].get(path) or ('', ''))[1]
    return out


def held_paths():
    """``{path: severity}`` of every installed template that is held now, judged or not; the severity is '' for one that can do more than read and was not judged."""
    from cvengine_scanner import template_index
    return _held(outside_checks.owner_allows(), outside_checks.unjudged_allowed(), logins_allowed(), template_index.digest())


def counts():
    """``{changes, unsure, unjudged, logins}``: how many installed templates are held now, by why, for the Settings page. ``owner`` and ``unjudged_on``: the two flags."""
    found = [state(path)[0] for path in held_paths()]
    return {'changes': found.count(CHANGES), 'unsure': found.count(UNSURE), 'unjudged': found.count(UNJUDGED), 'logins': found.count(LOGIN),
            'owner': outside_checks.owner_allows(), 'unjudged_on': outside_checks.unjudged_allowed()}


def for_cve(cve_id):
    """Why the installed template of a CVE is held now, or ''. An http template speaks for the CVE before one of another kind."""
    from cvengine_scanner import template_index
    paths = sorted((path for path, _row in template_index.for_cve(cve_id)), key=lambda path: (not path.startswith('http/'), path))
    return next((why for why in (outside_checks.owner_hold(relative=path) for path in paths) if why), '')


def held_file(path, sha256):
    """Why a file of upstream's that the installed release does not have may not run, by what was judged of it: its path, or the sha256 of the file, is on a
    list of templates that change something or sign in. ``''`` when nothing was judged."""
    for listed, login in ((judgments(), False), (logins(), True)):
        row = listed.get(path) or next((r for r in listed.values() if r['sha256'] == sha256), None)
        if row is None or (not login and row['verdict'] == SAFE):
            continue
        if row['sha256'] != sha256:  # another text than the one that was judged
            return '' if outside_checks.unjudged_allowed() else f'{UNJUDGED_WHY}, and {outside_checks.UNJUDGED_TEXT}'
        if login and not logins_allowed():
            return f"{row['why']}, and {LOGIN_TEXT}"
        if not login and not outside_checks.owner_allows():
            return f"{row['why']}, and {outside_checks.OWNER_TEXT}"
    return ''


def installed_as(text):
    """The path of the installed template whose text is exactly ``text``, or ''."""
    from cvengine_scanner import template_index
    same = template_index.by_sha256(hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest()) if text else []
    return same[0][0] if same else ''


# --- a written check -------------------------------------------------------------------------------------------------------------------------

def _decoded(text):
    for _round in range(4):
        text, before = unquote(text), text
        if text == before:
            break
    return text


def _plain(text):
    """``text`` as a server would read it: percent codes decoded until none is left, small letters, forward slashes, no ``;x`` at the end of a part of a path, no
    doubled slash, no ``/./`` and no ``/x/../``."""
    text = re.sub(r';[^/?\s&=]*(?==?[^/?\s&]*/)', '', _decoded(text).lower().replace('\\', '/'))
    text = re.sub(r'/{2,}', '/', re.sub(r'/(?:\./)+', '/', re.sub(r'/{2,}', '/', text)))
    for _round in range(8):
        text, before = re.sub(r'/(?!\.\.?/)[^/\s?]+/\.\./', '/', text), text
        if text == before:
            break
    return text


def _addresses(text):
    """``(addresses, the whole text)`` of a written check, with its own variables put in. A text that cannot be read has no address: the gate refuses it."""
    from cveFeed import templategen
    try:
        doc = templategen.load_template(text)
    except Exception:  # noqa: BLE001 - not YAML, or nested too deeply
        return [], text
    if not isinstance(doc, dict):
        return [], text
    named = doc.get('variables') if isinstance(doc.get('variables'), dict) else {}

    def filled(value):
        for _round in range(4):
            for name, literal in named.items():
                value = value.replace('{{%s}}' % name, str(literal))
        return value
    out = []
    for block in [b for key in ('http', 'requests') if isinstance(doc.get(key), list) for b in doc[key] if isinstance(b, dict)]:
        paths, raws = block.get('path') or [], block.get('raw') or []
        own = [filled(str(p)) for p in (paths if isinstance(paths, list) else [paths])]
        for raw in raws if isinstance(raws, list) else [raws]:
            lines = [line for line in filled(str(raw)).strip().splitlines() if not line.startswith('@')]
            own.append((lines or [''])[0].partition(' ')[2])
        for name, values in (block.get('payloads') if isinstance(block.get('payloads'), dict) else {}).items():  # an address made from a list of values
            mark = '{{%s}}' % name
            own += [address.replace(mark, str(value)) for address in own if mark in address for value in (values if isinstance(values, list) else [])][:MAX_FILLED]
        out += own
    return out, filled(text)


def _words(part):
    """The words of a part of an address: ``restoreAdmin.php`` is restore, admin, php."""
    return [w for w in re.split(r'[^a-z0-9]+', re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', part).lower()) if w]


def _acts(word):
    return word in _SHORT or any(word.startswith(verb) and word[len(verb):] != 'd' for verb in _LONG)


def _action(address):
    """The word in an address that names an action (``?do_reset_wordpress=1``, ``/api/user/save``), or ''."""
    path, _mark, query = re.sub(r'\{\{[^{}]*\}\}', '', _decoded(address)).split(' HTTP/')[0].partition('?')
    last = _words(path.rstrip('/').rsplit('/', 1)[-1])[:1]
    return next((w for w in _words(query) if _acts(w) or w in _IN_QUERY), '') or next((w for w in last if _acts(w)), '')


def _forms(text):
    """``(addresses, the whole text in its plain form, the addresses in theirs)``: as they are sent, with YAML escapes read, variables and values put in and
    ``/x/../`` resolved, and the whole text for what a header or a body holds."""
    addresses, whole = _addresses(text)
    return addresses, _plain(whole), _plain('\n'.join(addresses))


def known_change(text):
    """What a check somebody wrote changes on a host because it sends the request of a template that was judged to, or ''."""
    if not text:
        return ''
    _addresses_sent, plain, sent = _forms(text)
    rows = ((part if isinstance(part, tuple) else (part,), path) for part, path in _REQUESTS)
    return next((judgments()[path]['why'] for parts, path in rows if any(all(part in form for part in parts) for form in (sent, plain))), '')


def change_of(text):
    """What a check somebody wrote (never an installed one: ``installed_as``) may change on a host, or ''. All but ``known_change`` was judged by nobody."""
    if not text:
        return ''
    found = known_change(text)
    if found:
        return found
    addresses, plain, sent = _forms(text)
    if _WRITES_FILE.search(sent):
        return 'its address holds a command that can write a file on the host'
    if _OVERRIDE.search(plain):
        return 'it asks the server to follow another method than the one it sends'
    if any(_BUILT.search(address) for address in addresses):
        return 'its address is put together only when it runs, so it cannot be judged what it does'
    word = next((w for w in map(_action, addresses) if w), '')
    return f'its address names an action ({word}), and it was not judged what that does on the host' if word else ''


# --- the passes by tag -----------------------------------------------------------------------------------------------------------------------

def _tags(entry):
    return frozenset(str(t).lower() for t in entry.get('tags') or ())


def _approved(read_only, credentials):
    """``{path: tags}`` of the templates a pass under this policy may run, the held ones included."""
    from cvengine_scanner import flags, template_index
    out = frozenset(flags.NUCLEI_EXCLUDED_TAGS) | (frozenset() if credentials else frozenset(flags.NUCLEI_CREDENTIAL_TAGS))
    return {path: tags for path, tags in ((p, _tags(e)) for p, e in template_index.approved(read_only, credentials).items()) if not tags & out}


@lru_cache(maxsize=512)
def _plan(tags, severities, read_only, credentials, _owner, _unjudged, _logins, _index):
    """``(held paths the pass would run, tags to send instead, wanted templates those leave out)``. A held template without a verdict has no severity here, so it counts
    for every severity."""
    run, stopped = _approved(read_only, credentials), held_paths()
    asked = {path for path, severity in stopped.items() if path in run and (not severities or not severity or severity in severities)}
    hit = {path for path in asked if not tags or run[path] & tags}
    if not hit:
        return frozenset(), tags, frozenset()
    never = frozenset().union(*(run[path] for path in asked))
    wanted = {path for path, own in run.items() if (not tags or own & tags)} - set(stopped)
    carried = {}
    for path, own in run.items():
        for tag in own:
            carried.setdefault(tag, set()).add(path)
    allowed = _NEVER_ADDED - {'default-login'} if credentials else _NEVER_ADDED
    send = {tag for tag in tags if tag not in never}
    left = wanted - set().union(*(carried.get(tag, set()) for tag in send))
    usable = [tag for tag, paths in carried.items() if tag not in never and tag not in allowed and _TAG.fullmatch(tag) and paths <= wanted]
    for tag in sorted(usable, key=lambda t: (-len(carried[t]), t)):
        if carried[tag] & left:
            send.add(tag)
            left -= carried[tag]
    return frozenset(hit), frozenset(send), frozenset(left)


def _planned(tags, severities, read_only, credentials):
    from cvengine_scanner import template_index
    return _plan(frozenset(str(t).lower() for t in tags or ()), frozenset(severities or ()), bool(read_only), bool(credentials),
                 outside_checks.owner_allows(), outside_checks.unjudged_allowed(), logins_allowed(), template_index.digest())


def selected(tags, severities, read_only=True, credentials=False):
    """The held templates a pass with these tags (none: every template) and severities would run on a web target."""
    return _planned(tags, severities, read_only, credentials)[0]


def sweep_tags(tags, severities, read_only=True, credentials=False):
    """The tags to send so that no held template runs, sorted: ``tags`` itself when none would. An empty list for a pass that WOULD run one means that nothing
    of it may run: such a task is never sent, since no tags at all means every template."""
    hit, send, _left = _planned(tags, severities, read_only, credentials)
    return sorted(send) if hit else sorted(tags or ())


def lost(tags, severities, read_only=True, credentials=False):
    """The wanted templates that are not held and that ``sweep_tags`` cannot pick, because they share every tag with a held one."""
    return _planned(tags, severities, read_only, credentials)[2]


@lru_cache(maxsize=8)
def _reviewed(_owner, _unjudged, _logins, _index):
    from cvengine_scanner import template_index
    index, stopped = template_index.load()['templates'], held_paths()
    writing = {_short(path) for path in judgments() if path in index and path not in stopped and state(path)[0] != UNJUDGED and not _reads(path, index[path])}
    reads = [path for path in stopped if _reads(path, index[path])]
    # by path, and by the start of the sha256 too: in a newer release on the Sentinel the same text can have another path
    return tuple(sorted(writing)), tuple(sorted({*reads, *map(_short, reads)}))


def reviewed(read_only):
    """What a Sentinel of contract ``REVIEWED_SINCE`` is told of the judged set (``template_policy.reviewed``): which set it starts from, the writing templates
    it may run (the first 16 characters of the sha256 of each: it runs no other template that can write, a new one of a later release included) and the
    held templates that look like plain reads, which it leaves out by path and by the first 16 characters of the sha256
    (``template_index.reviewed_allows`` of the library compares both)."""
    from cvengine_scanner import template_index
    writing, leave_out = _reviewed(outside_checks.owner_allows(), outside_checks.unjudged_allowed(), logins_allowed(), template_index.digest())
    return {'set': 'read_only' if read_only else 'all', 'writing': [] if read_only else list(writing), 'leave_out': list(leave_out)}


def policy_for(new, read_only, rev, source):
    """The ``template_policy`` of a pass on web targets. ``new``: the task goes only to a Sentinel that knows ``reviewed``. ``read_only`` is true in every policy
    that holds something back, so a Sentinel that does not know ``reviewed`` could run nothing but the read-only set even if it were handed the task."""
    if outside_checks.unjudged_allowed():  # the owner allowed everything
        return {'rev': rev, 'read_only': read_only, 'source': source}
    if new:
        return {'rev': f'{REVIEWED_REV}-{revision()}-{rev}'[:80], 'read_only': True, 'source': source, 'reviewed': reviewed(read_only)}
    from cveFeed import nuclei_scan
    return {'rev': nuclei_scan.TEMPLATE_POLICY_REV, 'read_only': True, 'source': source}


def reaches(target, label=None):
    """Whether a Sentinel sends http templates to ``target``: the rule it applies itself (a bare host, an address, a URL, a port that speaks web)."""
    from cvengine_scanner import flags
    key = flags.nuclei_label_key(target)
    return key is None or flags.nuclei_service_class(key[1], label) == flags.NUCLEI_WEB


def task_runs(target):
    """The held templates a stored task of a template pass would run: read again when the task is handed out, so one made before the template was held, before
    the update that holds the ones not judged, or before the owner turned a flag off, is not sent.

    A task on web targets that is not read-only and names no judged set lets the Sentinel run every template of ITS release. ``policy_for`` makes none unless the
    owner allowed every template, so a stored one is from before that was turned off, or from before an update: never sent (as in 1.5.6.1), whether or not the
    templates of this server's release show why. On other ports a Sentinel runs the library's reviewed list only."""
    policy = target.get('template_policy') if isinstance(target, dict) else None
    if not isinstance(policy, dict) or target.get('network_detection') is True:
        return frozenset()
    labels = target.get('services') if isinstance(target.get('services'), dict) else {}
    if not any(reaches(t, labels.get(t)) for t in target.get('targets') or () if isinstance(t, str)):
        return frozenset()
    said = policy.get('reviewed')
    found = _held_of_task(target, policy)
    if not found and policy.get('read_only') is not True and not isinstance(said, dict) and not outside_checks.unjudged_allowed():
        return frozenset({'a policy that is not read-only'})
    return found


def _held_of_task(target, policy):
    if not policy.get('source'):
        return frozenset()
    said = policy.get('reviewed')
    if isinstance(said, dict):
        now = reviewed(said.get('set') != 'all')
        more = set(said.get('writing') or ()) - set(now['writing'])
        return frozenset(set(now['leave_out']) - set(said.get('leave_out') or ())) | frozenset(path for path in (held_paths() if more else ()) if _short(path) in more)
    return selected(target.get('tags'), target.get('severities'), policy.get('read_only') is not False, target.get('allow_credential_checks') is True)
