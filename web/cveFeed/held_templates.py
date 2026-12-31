"""Checks that change something on a host never run by themselves.

Two groups of installed Nuclei templates are held until the owner of the server allows them with ``CVENGINE_ALLOW_OWNER_HELD_CHECKS`` in the environment:

* **Every template that is not read-only** (it sends POST, PUT, PATCH, DELETE, a payload or code). While the switch is off the read-only policy is in force
  whatever Settings, Scan policy stores (``validation.all_templates_allowed``), so a Sentinel builds the read-only set and nothing else is chosen by path.
* **The templates of the read-only set that change something all the same** (``CHANGES``): their only request is a GET, but the page behind it wipes a
  database, sets a password or writes a file. The rules of the scanner library cannot see that, so they are named here. The addresses of the read-only set of
  the pinned release were read for this; one that could not be told for certain is held too (the third value is False).

Two ways lead to a template:

* **By path** (the check of one CVE, validation, a person's re-test, the AI host review): ``validation.installed_approval`` refuses a held one, and the server,
  the dispatcher and the hand-out to a Sentinel all ask that function. A check the AI wrote is refused when it sends one of the same requests (``text_problem``).
* **By tag** (the light, targeted, weekly and signed-in passes): a task names tags and severities and the Sentinel picks the templates. A task has no field
  that names a template to leave out (a Sentinel ignores ``etags``), so ``sweep_tags`` sends tags no held template carries, which together pick as many of the
  wanted templates as possible. ``lost`` names what that cannot pick. Only web targets are concerned (``reaches``): a Sentinel sends an http template nowhere else.
"""
import os
import re
from functools import lru_cache
from urllib.parse import unquote

OWNER_FLAG = 'CVENGINE_ALLOW_OWNER_HELD_CHECKS'  # off as shipped: only the owner of the server turns it on
_CVES, _VULNS = 'http/cves/', 'http/vulnerabilities/'

# path in the pinned release -> (severity in the template, what its request does, whether that is certain)
CHANGES = {
    'http/cnvd/2022/CNVD-2022-86535.yaml': ('high', 'it writes a file on the server', True),
    _CVES + '2016/CVE-2016-7552.yaml': ('critical', 'it deletes a configuration file of the appliance', True),
    _CVES + '2017/CVE-2017-12794.yaml': ('medium', 'it opens a page that creates a user', False),
    _CVES + '2017/CVE-2017-15944.yaml': ('critical', 'it writes into the session store of the firewall', True),
    _CVES + '2017/CVE-2017-5638.yaml': ('critical', 'it empties a protection list of the application until the application restarts', True),
    _CVES + '2018/CVE-2018-11776.yaml': ('high', 'it empties a protection list of the application until the application restarts', True),
    _CVES + '2018/CVE-2018-12675.yaml': ('medium', 'it calls the command that sets the snapshot settings of the camera', False),
    _CVES + '2018/CVE-2018-14933.yaml': ('critical', 'it writes the upload folder setting of the recorder', True),
    _CVES + '2018/CVE-2018-17431.yaml': ('critical', 'it turns off the SSH service of the firewall', True),
    _CVES + '2020/CVE-2020-27866.yaml': ('high', 'it turns on the debug mode of the router', True),
    _CVES + '2020/CVE-2020-36333.yaml': ('critical', 'it wipes the WordPress database of an affected site', True),
    _CVES + '2021/CVE-2021-31249.yaml': ('medium', 'it applies device settings', True),
    _CVES + '2021/CVE-2021-31250.yaml': ('medium', 'it applies network settings of the device', True),
    _CVES + '2022/CVE-2022-24900.yaml': ('high', 'it calls the command that changes a setting of the device', False),
    _CVES + '2022/CVE-2022-25369.yaml': ('critical', 'it creates an administrator account', True),
    _CVES + '2022/CVE-2022-27593.yaml': ('critical', 'it asks the storage server to combine files, which may write one', False),
    _CVES + '2023/CVE-2023-46574.yaml': ('critical', 'it calls the firmware upload command of the router', False),
    _CVES + '2024/CVE-2024-1212.yaml': ('critical', 'it asks the load balancer to turn on its API', False),
    _CVES + '2024/CVE-2024-29972.yaml': ('critical', 'it turns on the remote support access of the storage server', True),
    _CVES + '2024/CVE-2024-5910.yaml': ('critical', 'it resets the administrator password of an affected server', True),
    _CVES + '2024/CVE-2024-7120.yaml': ('medium', 'it writes a file into the web folder', True),
    _CVES + '2024/CVE-2024-7714.yaml': ('medium', 'it removes the stored key of the plugin, which stops working', True),
    _CVES + '2026/CVE-2026-110706.yaml': ('high', 'it starts a mail fetch, which can publish posts', True),
    _CVES + '2026/CVE-2026-27176.yaml': ('medium', 'it sends the home automation server a command, which may be stored', False),
    'http/misconfiguration/aem/aem-cached-pages.yaml': ('low', 'it empties the page cache of the site', True),
    _VULNS + 'dedecms/dedecms-rce.yaml': ('critical', 'it leaves a file with code in the template cache of the site', True),
    _VULNS + 'other/cacti-weathermap-file-write.yaml': ('medium', 'it writes a file on the server', True),
    _VULNS + 'other/hiboss-rce.yaml': ('critical', 'it copies the account file of the server into the web folder', True),
    _VULNS + 'springboot/springboot-actuators-jolokia-xxe.yaml': ('high', 'it resets the logging of the application', True),
    _VULNS + 'topsec/topsec-topacm-rce.yaml': ('critical', 'it writes a file into the web folder', True),
    _VULNS + 'wordpress/knr-widget-xss.yaml': ('medium', 'it saves the sort order of a widget', True),
    _VULNS + 'wordpress/wp-woocommerce-email-verification.yaml': ('critical', 'it activates an account and signs in to it', True),
}
# What the request of each of them holds once percent codes are read, letters are small and the path is made plain: a check the AI wrote that sends one is
# refused too. Every part of a row must be there.
_REQUESTS = (
    ('config-create',), ('logoff.cgi', 'session_id', '../'), ('cms_changedevicecontext',), ('getexcludedpackagenames().clear',), ('getexcludedclasses().clear',),
    ('setmobilesnapattr',), ('cmd=writeuploaddir',), ('webshell/u', 'k='), ('setup.cgi', 'todo=debug'), ('do_reset_wordpress',), ('type=dev_name_apply',),
    ('type=ap_tcps_apply',), ('api/change_setting',), ('action=createadministrator',), ('combine.php', 'g=core'), ('uploadfirmwarefile',), ('access/set', 'param='),
    ('remote_help-cgi', 'type='), ('startup/restore/restoreadmin',), ('list_base_config.php', 'template='), ('ays_chatgpt_disconnect',), ('postie=get-mail',),
    ('command.php', 'qry='), ('dispatcher/invalidate.cache',), ('action=set_map_properties',), ('server_ping.php', '>'), ('jmxconfigurator/reloadby',),
    ('static_convert.php', '>'), ('knrauthorlistcustomsortsave',), ('alg_wc_ev_verify_email',),
    ('/create_user/',), ('flink.php', 'dopost=save'),
)
_ESCAPE = re.compile(r'\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))')  # a letter written as its number in a quoted YAML text
_PARENT = re.compile(r'/(?!\.\./)[^/\s"\'?#]+/\.\.(?=/)')  # a folder and the step back out of it
_TAG = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')  # a tag a Sentinel accepts in a task; it drops any other
_IGNORED = frozenset({'dos', 'local', 'fuzz', 'bruteforce', 'txt-service'})  # nuclei leaves templates with these out unless a run names the tag (.nuclei-ignore)
_NEVER_ADDED = _IGNORED | {'default-login', 'intrusive'}  # never added to a pass that did not ask for them
_WEB_ROOTS = ('http/', 'ssl/', 'dns/')  # what a Sentinel can run on a web target
OWNER_TEXT = f'it runs only when the owner of this server allows it ({OWNER_FLAG})'
HELD = 'the installed check of this CVE is held'  # how every reason starts, so a caller can tell a held check from a missing one (``is_held``)
TASK_HELD = 'it would run a check that changes something on a host, which only the owner of this server can allow'


def owner_allows():
    """Whether the owner of the server allows checks that change something on a host. Off unless set by hand; nothing here sets it."""
    return os.environ.get(OWNER_FLAG, '0').strip().lower() in ('1', 'true', 'yes', 'on')


def path_problem(relative):
    """Why the installed template at ``relative`` is held although it is read-only by its method, or ''."""
    if relative not in CHANGES or owner_allows():
        return ''
    return f'{HELD}: {CHANGES[relative][1]}, and {OWNER_TEXT}'


def writing_problem(problem):
    """``problem`` (why the read-only policy refuses an installed template) worded as a hold when only the owner's switch keeps the template from running: an
    administrator allows every template in Settings, Scan policy. An install that chose the read-only set there keeps the policy's own words."""
    if not problem or owner_allows() or not _stored_all():
        return problem
    return f'{HELD}: it is not a plain read, so it may change something on the host, and {OWNER_TEXT}'


def _stored_all():
    try:
        from dashboard.models import ScanPolicy
        return bool(ScanPolicy.current().nuclei_all_templates)
    except Exception:  # noqa: BLE001 - any doubt is the read-only policy, whose own words are used
        return False


def is_held(reason):
    """Whether ``reason`` (``validation.resolve_template``) says that a check exists and is held."""
    return str(reason or '').startswith(HELD)


def _letter(match):
    number = int(next(filter(None, match.groups())), 16)
    return chr(number) if number < 0x110000 else match.group(0)


def text_problem(text):
    """Why a check the AI wrote is held, or '': it sends the request of a template in ``CHANGES``."""
    if owner_allows() or not text:
        return ''
    plain = _ESCAPE.sub(_letter, str(text)).replace('\\/', '/')
    plain = unquote(unquote(plain)).lower()
    plain = re.sub(r'(?<!:)/(?:\./|/)+', '/', plain)
    resolved, before = plain, None
    while resolved != before:  # /a/x/../b is /a/b
        before, resolved = resolved, _PARENT.sub('', resolved)
    if any(all(part in form for part in row) for form in (plain, resolved) for row in _REQUESTS):
        return f'template not validated: it sends a request that is known to change something on a host, and {OWNER_TEXT}'
    return ''


def draft_reason(cve_id):
    """Why no AI check is written for this CVE, or '': its installed check is held, and a check written in its place would have to send the same kind of
    request. The hold must not start paid AI work the install did not do before."""
    if owner_allows():
        return ''
    from cveFeed import validation
    _path, why = validation.resolve_template(cve_id)
    return f'{why}; no AI check is written in its place' if is_held(why) else ''


def held_paths():
    """``{path: severity}`` of the templates of the read-only set that are held now: none once the owner allows them."""
    return {} if owner_allows() else {path: row[0] for path, row in CHANGES.items()}


# --- the passes by tag -----------------------------------------------------------------------------------------------------------------------

def _approved(read_only, credentials):
    """``{path: tags}`` of the templates a pass under this policy may run on a web target, the held ones included."""
    from cvengine_scanner import flags, template_index
    out = frozenset(flags.NUCLEI_EXCLUDED_TAGS) | (frozenset() if credentials else frozenset(flags.NUCLEI_CREDENTIAL_TAGS))
    every = ((path, frozenset(str(t).lower() for t in entry.get('tags') or ())) for path, entry in template_index.approved(read_only, credentials).items())
    return {path: tags for path, tags in every if path.startswith(_WEB_ROOTS) and not tags & out}


@lru_cache(maxsize=512)
def _plan(tags, severities, read_only, credentials, held, _index):
    """``(held paths the pass would run, tags to send instead, wanted templates those leave out)``. ``held``: the ``held_paths`` items."""
    run = _approved(read_only, credentials)
    concerned = {path for path, severity in held if path in run and (not severities or severity in severities)}
    hit = {path for path in concerned if not tags or run[path] & tags}
    if not hit:
        return frozenset(), tags, frozenset()
    never = frozenset().union(*(run[path] for path in concerned))
    wanted = {path for path, own in run.items() if (own & tags if tags else not own & _IGNORED)} - {path for path, _severity in held}
    carried = {}
    for path, own in run.items():
        for tag in own:
            carried.setdefault(tag, set()).add(path)
    send = {tag for tag in tags if tag not in never and _TAG.fullmatch(tag)}
    left = wanted - set().union(*(carried.get(tag, set()) for tag in send))
    refused = never | (_NEVER_ADDED - {'default-login'} if credentials else _NEVER_ADDED)
    # a tag is added only when every template that carries it was asked for (or is one nuclei ignores), so the pass never grows
    usable = [tag for tag, paths in carried.items() if tag not in refused and _TAG.fullmatch(tag) and all(p in wanted or run[p] & _IGNORED for p in paths)]
    for tag in sorted(usable, key=lambda t: (-len(carried[t]), t)):
        if carried[tag] & left:
            send.add(tag)
            left -= carried[tag]
    return frozenset(hit), frozenset(send), frozenset(left)


def _planned(tags, severities, read_only, credentials):
    from cvengine_scanner import template_index
    return _plan(frozenset(str(t).lower() for t in tags or ()), frozenset(severities or ()), bool(read_only), bool(credentials),
                 tuple(sorted(held_paths().items())), template_index.digest())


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


def reaches(target, label=None):
    """Whether a Sentinel sends http templates to ``target``: the rule it applies itself (a bare host, an address, a URL, a port that speaks web)."""
    from cvengine_scanner import flags
    key = flags.nuclei_label_key(target)
    return key is None or flags.nuclei_service_class(key[1], label) == flags.NUCLEI_WEB


def task_held(target):
    """Whether a stored task of a template pass would run a held check: read again when the task is handed out, so one made before the update, or while the
    owner allowed it, is not sent."""
    policy = target.get('template_policy') if isinstance(target, dict) else None
    if owner_allows() or not isinstance(policy, dict):
        return False
    if policy.get('read_only') is not True:
        return True
    labels = target.get('services') if isinstance(target.get('services'), dict) else {}
    if target.get('network_detection') is True or not any(reaches(t, labels.get(t)) for t in target.get('targets') or () if isinstance(t, str)):
        return False
    return bool(selected(target.get('tags'), target.get('severities'), True, target.get('allow_credential_checks') is True))
