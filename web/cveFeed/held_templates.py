"""Installed templates that never run by themselves, because their requests change something on the host, and how every pass leaves them out.

cvENGINE never changes anything on a host by itself. ``CHANGES`` names the installed templates of the pinned release whose requests do: they reset a password,
write or upload a file, change a setting or open a session. Every template ``cveFeed.template_proof`` calls proof was read for this, and one that could not be
told for certain is held too (``unsure``). They run only when the owner of the server allows it (``outside_checks.owner_allows``), like the three that send the
PAN-OS sign-in header (``outside_checks.OWNER_HELD``). docs/CHECK-BANK.md has the list for people; a test keeps the two equal.

Two ways lead to a template:

* **By path** (a CVE's check, validation, the AI host review, a person's re-test): ``validation.installed_approval`` refuses a held one, and the server, the
  dispatcher and the hand-out to a Sentinel all ask that function.
* **By tag** (the light, targeted, weekly and signed-in passes): the task names tags and severities and the Sentinel picks the templates. A task has no field that
  names a template to leave out, so ``sweep_tags`` sends tags no held template carries, which together pick as many of the wanted templates as possible. What
  that loses is small for the weekly pass over everything and larger for a pass over one tag (``lost``). Only web targets are concerned: a held template is an
  http template, and a Sentinel never sends one to a port that is not web (``reaches``).
"""
import re
from functools import lru_cache
from urllib.parse import unquote

from cveFeed import outside_checks

# path in the pinned release -> (severity in the template, what its requests do, whether that is certain)
CHANGES = {
    'http/cves/2015/CVE-2015-1427.yaml': ('high', 'it stores a new document in the search server', True),
    'http/cves/2017/CVE-2017-15944.yaml': ('critical', 'it writes into the session store of the firewall, so that a session counts as signed in', True),
    'http/cves/2017/CVE-2017-5638.yaml': ('critical', 'it empties a protection list of the application, which stays empty until the application restarts', True),
    'http/cves/2018/CVE-2018-11776.yaml': ('high', 'it empties a protection list of the application, which stays empty until the application restarts', True),
    'http/cves/2018/CVE-2018-1273.yaml': ('critical', 'it posts a form to the account page, and the application may store what it was sent', False),
    'http/cves/2018/CVE-2018-14933.yaml': ('critical', 'it calls the command that writes the upload folder setting of the recorder', True),
    'http/cves/2019/CVE-2019-15107.yaml': ('critical', 'it asks to change the password of an account, which should not exist on the server', False),
    'http/cves/2019/CVE-2019-16920.yaml': ('critical', 'it posts to the page that applies settings of the router, which may store what it was sent', False),
    'http/cves/2019/CVE-2019-7256.yaml': ('critical', 'it writes a copy of the account file into the web folder and leaves it there', True),
    'http/cves/2020/CVE-2020-15415.yaml': ('critical', 'it uploads an empty configuration file to the router, which may store it', False),
    'http/cves/2020/CVE-2020-8193.yaml': ('medium', 'it opens an administrator session on the appliance', True),
    'http/cves/2021/CVE-2021-40870.yaml': ('critical', 'it writes a script into the web folder and runs it', True),
    'http/cves/2022/CVE-2022-24086.yaml': ('critical', 'it puts a product into a cart and places an order in the shop', True),
    'http/cves/2022/CVE-2022-29303.yaml': ('critical', 'it asks the device to send a mail from its mail settings page, which may store the address', False),
    'http/cves/2022/CVE-2022-47986.yaml': ('critical', 'it hands the file transfer server a new package, which may be stored', False),
    'http/cves/2023/CVE-2023-1389.yaml': ('critical', 'it writes the country setting of the router', True),
    'http/cves/2023/CVE-2023-36844.yaml': ('medium', 'it uploads two files to the firewall', True),
    'http/cves/2024/CVE-2024-5910.yaml': ('critical', 'it resets the administrator password of an affected server', True),
    'http/cves/2026/CVE-2026-93616.yaml': ('critical', 'it asks the management server to open a session, which an affected server may do', False),
}
# the severities of the three that send the PAN-OS header (``outside_checks.OWNER_HELD``)
_HEADER_SEVERITY = {'http/cves/2024/CVE-2024-0012.yaml': 'critical', 'http/cves/2024/CVE-2024-9474.yaml': 'high', 'http/cves/2025/CVE-2025-0108.yaml': 'critical'}
# a written check that sends the same request is held for the same reason: what its text holds once percent codes are read and letters are small
_REQUESTS = (
    ('restore/restoreadmin.php', 'http/cves/2024/CVE-2024-5910.yaml'),
    ('cms_changedevicecontext.esp', 'http/cves/2017/CVE-2017-15944.yaml'),
    ('cmd=writeuploaddir', 'http/cves/2018/CVE-2018-14933.yaml'),
    ('getexcludedpackagenames().clear', 'http/cves/2017/CVE-2017-5638.yaml'),
    ('getexcludedclasses().clear', 'http/cves/2017/CVE-2017-5638.yaml'),
)
_TAG = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')  # a tag a Sentinel accepts in a task; it drops any other
# tags never added to a pass: nuclei leaves templates with the first five out unless a run names the tag, and the rest are not for a pass nobody asked for
_NEVER_ADDED = frozenset({'dos', 'fuzz', 'local', 'bruteforce', 'txt-service', 'default-login', 'intrusive'})
HELD_PASS = 'every template of this pass is held until the owner of the server allows it'
TASK_HELD = 'it would run a template only the owner of the server can allow'


def change_of(relative='', text=''):
    """What the installed template at ``relative``, or a written check with ``text``, changes on a host, or ''."""
    if relative:
        return CHANGES[relative][1] if relative in CHANGES else ''
    plain = unquote(unquote(text or '')).lower()
    return next((CHANGES[path][1] for part, path in _REQUESTS if part in plain), '') if plain else ''


def held_paths():
    """``{path: severity}`` of every installed template that is held now: none once the owner allows them."""
    if outside_checks.owner_allows():
        return {}
    return {**_HEADER_SEVERITY, **{path: row[0] for path, row in CHANGES.items()}}


def for_cve(cve_id):
    """Why the installed template of a CVE is held now, or ''."""
    name = f'/{str(cve_id or "").upper()}.yaml'
    return next((outside_checks.owner_hold(relative=path) for path in held_paths() if path.endswith(name)), '')


# --- the passes by tag -----------------------------------------------------------------------------------------------------------------------

def _tags(entry):
    return frozenset(str(t).lower() for t in entry.get('tags') or ())


def _approved(read_only, credentials):
    """``{path: tags}`` of the templates a pass under this policy may run, the held ones included."""
    from cvengine_scanner import flags, template_index
    out = frozenset(flags.NUCLEI_EXCLUDED_TAGS) | (frozenset() if credentials else frozenset(flags.NUCLEI_CREDENTIAL_TAGS))
    return {path: tags for path, tags in ((p, _tags(e)) for p, e in template_index.approved(read_only, credentials).items()) if not tags & out}


@lru_cache(maxsize=512)
def _plan(tags, severities, read_only, credentials, held, _index):
    """``(held paths the pass would run, tags to send instead, wanted templates those leave out)``. ``held``: the ``held_paths`` items."""
    run = _approved(read_only, credentials)
    hit = {path for path, severity in held if path in run and (not severities or severity in severities) and (not tags or run[path] & tags)}
    if not hit:
        return frozenset(), tags, frozenset()
    never = frozenset().union(*(run[path] for path, severity in held if path in run and (not severities or severity in severities)))
    wanted = {path for path, own in run.items() if (not tags or own & tags)} - {path for path, _severity in held}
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


def task_runs(target):
    """The held templates a stored task of a template pass would run: read again when the task is handed out, so one made before the template was held, or
    before the owner turned the flag off, is not sent."""
    policy = target.get('template_policy') if isinstance(target, dict) else None
    if not isinstance(policy, dict) or not policy.get('source') or target.get('network_detection') is True:
        return frozenset()
    labels = target.get('services') if isinstance(target.get('services'), dict) else {}
    if not any(reaches(t, labels.get(t)) for t in target.get('targets') or () if isinstance(t, str)):
        return frozenset()
    return selected(target.get('tags'), target.get('severities'), policy.get('read_only') is not False, target.get('allow_credential_checks') is True)
