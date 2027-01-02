"""The checks from outside that ship with a release: for the internet-facing products of the CISA KEV list, what an answer that changes nothing can say.

One entry per CVE (``data/outside_checks.json``, docs/CHECK-BANK.md), over what all CVEs of its product share:

* ``read``: the read that states the product's build, by a version source or probe that already exists. It sends nothing new.
* ``fixed`` (the first fixed build per release branch) or ``only`` (the vendor's whole list of affected releases): what such a build RULES OUT
  (``place``). A build inside the affected range proves nothing: it is never said to be more than a version in range.
* ``installed``: the pinned templates already hold a read-only check of the flaw. ``template``: a read-only check written here
  (``data/outside_templates.json``, with the answer of an affected and of a fixed host). It is a DRAFT like any AI-written check: it runs nowhere until
  every gate has passed it, and no gate runs while a person has not turned that on (``ReviewerSettings.template_validation_enabled``).
* ``why``: when neither exists, why no read-only answer can prove the flaw, in one sentence.
* ``on_host``: what a person on the host runs instead. It only reads.

A fix a distribution ported back keeps an old version, so a build below the fix is left undecided here; the distribution's own tracker decides it.
"""
import json
import os
import re
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).with_name('data')
# the products an entry speaks for, by the name a match carries: a CVE on this list can also match another product (HTTP/2 rapid reset), which it is not about
_NAMES = {
    'bigip': r'big.?ip', 'tomcat': r'tomcat|coyote', 'httpd': r'^(?!.*(?:tomcat|coyote)).*(?:apache|httpd|http server)', 'confluence': r'confluence',
    'dotnet': r'\.net\b|asp\.?net', 'httpsys': r'http\.sys|httpapi|\biis\b|windows', 'openssh': r'openssh', 'nginx': r'nginx', 'exchange': r'exchange|\bowa\b',
    'netscaler': r'netscaler|citrix', 'panos': r'pan-?os|palo ?alto|globalprotect', 'fortios': r'fortios|fortigate', 'fortiweb': r'fortiweb',
    'connect-secure': r'connect.?secure', 'vcenter': r'vcenter|vsphere',
}
# the products whose OWN version numbers a list of fixed builds is about. Narrower than the names above, which only choose what to say: Oracle HTTP Server,
# FortiProxy, Exchange Reporter Plus or a Tomcat connector number their releases in their own way, and a list of another product rules nothing out
_BUILDS_OF = {
    'tomcat': r'(?:apache[ :_]+)?tomcat', 'httpd': r'(?:the[ _]+)?apache|httpd|apache2|(?:apache[ :_/]+)+(?:httpd|http[ _]?server)', 'openssh': r'(?:openbsd[ :_]+)?openssh',
    'confluence': r'(?:atlassian[ :_]+)?confluence(?:[ _](?:server|data[ _]center|data[ _]center and server|server and data[ _]center))?',
    'exchange': r'(?:microsoft[ :_]+)?exchange(?:[ _]server)?(?:[ _]20\d\d)?(?:[ _].*cumulative update.*)?|(?:microsoft[ :_]+)?(?:exchange[ _]+)?(?:owa|outlook web a\w+)',
    'netscaler': r'(?:citrix[ :_]+)?netscaler(?:[ _](?:adc|gateway|application delivery controller|adc and gateway))?|citrix[ :_]+(?:adc|gateway|application delivery controller)',
    'panos': r'(?:palo ?alto(?: networks)?[ :_]+)?pan-?os', 'fortios': r'(?:fortinet[ :_]+)?(?:fortios|fortigate)', 'fortiweb': r'(?:fortinet[ :_]+)?fortiweb',
}
# How each vendor writes a build, whole. A name that does not fit is not understood, and nothing is decided on it: 11.1.201 is how an Azure image names
# PAN-OS 11.1.2-h1, a milestone (11.0.0-M12) comes before the release it names, and two versions in one text are no version
_DOTTED = r'v?(\d{1,5}(?:\.\d{1,5}){1,3})'
_WRITTEN = {
    'panos': r'(\d{1,2}\.\d{1,2}\.\d{1,2}(?:-h\d{1,3})?)',
    'netscaler': r'(?:ns)?(\d{1,2}\.\d)(?:: ?|[- ])(?:build )?(\d{1,3}\.\d{1,3})(?:\.nc)?',
    'openssh': r'(?:\d+:)?(\d{1,2}\.\d{1,2}(?:\.\d{1,2})?(?:p\d{1,2})?)(?:[-+ ].*)?',
    'fortios': _DOTTED + r'(?:,? ?build ?\d+.*)?', 'fortiweb': _DOTTED + r'(?:,? ?build ?\d+.*)?', 'exchange': _DOTTED, 'confluence': _DOTTED,
    'tomcat': r'(?:\d+:)?' + _DOTTED + r'(?:-\d[\w.+~]*)?', 'httpd': r'(?:\d+:)?' + _DOTTED + r'(?:-\d[\w.+~]*)?',
}
OWNER_FLAG = 'CVENGINE_ALLOW_OWNER_HELD_CHECKS'  # off as shipped: only the owner of the server turns it on
OWNER_HEADER = 'x-pan-authcheck'  # the PAN-OS header that switches the sign-in check off
OWNER_HELD = {  # installed templates of the pinned release that send it
    'http/cves/2024/CVE-2024-0012.yaml', 'http/cves/2024/CVE-2024-9474.yaml', 'http/cves/2025/CVE-2025-0108.yaml'}
OWNER_TEXT = f'the owner of this server has not allowed it ({OWNER_FLAG} is off)'
# the installed templates that can do more than read and that were not judged (cveFeed.held_templates): the first flag alone does not let them run
UNJUDGED_FLAG = 'CVENGINE_ALLOW_UNJUDGED_CHECKS'
UNJUDGED_TEXT = f'the owner of this server has not allowed it (it needs {OWNER_FLAG} and {UNJUDGED_FLAG})'


def _on(flag):
    return os.environ.get(flag, '0').strip().lower() in ('1', 'true', 'yes', 'on')


def owner_allows():
    """Whether the owner turned on the few checks that go further than a read: one reads a file of the device through the flaw itself, others send the
    PAN-OS header that switches the sign-in check off, and some were judged to change something on the host, or perhaps to (``cveFeed.held_templates``). Off
    unless set by hand, and nothing here sets it."""
    return _on(OWNER_FLAG)


def unjudged_allowed():
    """Whether the owner also turned on the installed templates that can do more than read and that were not judged. Only together with ``owner_allows``."""
    return _on(OWNER_FLAG) and _on(UNJUDGED_FLAG)


def owner_hold(text='', relative='', cve_id=''):
    """Why a check may not run by itself until the owner allows it, or ''. ``relative``: an installed template's path, ``text``: a written check's, or the text of
    an installed template, which is judged as that template."""
    from cveFeed import held_templates
    relative = relative or held_templates.installed_as(text)
    header = '' if owner_allows() else f'it sends the PAN-OS header that switches the sign-in check off, and {OWNER_TEXT}'
    if relative:
        return (relative in OWNER_HELD and header) or held_templates.held(relative)
    if OWNER_HEADER in (text or '').lower() and header:
        return header
    row = templates().get(str(cve_id or '').upper())
    if row and row.get('owner_decision') and (text or '') == row['yaml'] and not owner_allows():
        return f'it reads a file of the device through the flaw itself, and {OWNER_TEXT}'
    known = held_templates.known_change(text)
    if known:
        return '' if owner_allows() else f'{known}, and {OWNER_TEXT}'
    change = '' if unjudged_allowed() else held_templates.change_of(text)  # nobody judged what it does: one flag is not enough, as for an installed template
    return f'{change}, and {UNJUDGED_TEXT}' if change else ''


@lru_cache(maxsize=1)
def bank():
    """``{CVE id: entry}``: each check with its product's shared facts filled in."""
    data = json.loads((DATA / 'outside_checks.json').read_text(encoding='utf-8'))
    out = {}
    for check in data['checks']:
        product = data['products'][check['product']]
        read = check.get('read', product['read'])
        out[check['cve']] = {'no_build': '', 'on_host': {'command': '', 'text': ''}, 'template': '', 'installed': False, 'fixed': {}, 'only': [], 'not_on': [],
                             **product, **check, 'read': read, 'read_label': data['reads'][read]['label'] if read else '',
                             'sources': data['reads'][read]['sources'] if read else []}
        if out[check['cve']]['template'] and waits(check['cve']):
            out[check['cve']]['why'] += ' The read-only check written here sends more than a plain page, so it does not run: only the cvENGINE maintainers can allow its exact text, in a release.'
    return out


@lru_cache(maxsize=1)
def templates():
    """``{CVE id: {id, yaml, vulnerable, not_affected, basis, basis_text}}``: the read-only checks written here."""
    return {row['cve']: row for row in json.loads((DATA / 'outside_templates.json').read_text(encoding='utf-8'))}


def entry(cve_id, product=''):
    """The entry of a CVE for the product a match names, or None."""
    found = bank().get(str(cve_id or '').upper())
    if found is None or (product and not re.search(_NAMES[found['product']], str(product).lower())):
        return None
    return found


def for_match(match):
    from cveFeed.proof import product_of
    return entry(match.cve_entry.cve_id, product_of(match) if match.matched_product else '-')


def _numbers(version):
    """The numbers of a build in order: ``13.1-49.15`` is (13, 1, 49, 15), ``10.2.9-h1`` (10, 2, 9, 1), ``15.02.0792.010`` (15, 2, 792, 10)."""
    return tuple(int(n) for n in re.findall(r'\d{1,9}', re.sub(r'^\s*\d+:', '', str(version or '')[:100]))[:8])  # a package epoch (1:9.9p1) is no part of it


def _build(product, version):
    """The numbers of ``version`` when it is, whole, a build the way the vendor of ``product`` writes one, else ()."""
    found = re.fullmatch(_WRITTEN[product], str(version or '').strip().lower()[:100]) if product in _WRITTEN else None
    return tuple(int(n) for group in found.groups() if group for n in re.findall(r'\d+', group)) if found else ()


def place(cve_id, version, product=''):
    """False when ``version`` is one the vendor lists as not affected (at or past the fix of its own branch, or off the whole list of affected releases), else
    None. Never True: this decides for ruling out only. A product that numbers its releases in another way (``_BUILDS_OF``) and a version that is not
    understood to its last letter (``_WRITTEN``) are not judged."""
    found = entry(cve_id, product)
    if found is None or (product and not re.fullmatch(_BUILDS_OF.get(found['product'], '(?!)'), str(product).strip().lower())):
        return None
    have = _build(found['product'], version)
    if not have:
        return None
    if found['only']:
        listed = [_numbers(v) for v in found['only']]
        if any(len(have) < len(v) for v in listed):
            return None  # not the whole version: it may be a listed one
        return None if any(have[:len(v)] == v for v in listed) else False
    branches = [(b, _numbers(first)) for b, first in ((_numbers(b), first) for b, first in found['fixed'].items()) if have[:len(b)] == b]
    if not branches:
        return None
    return False if have >= max(branches, key=lambda row: len(row[0]))[1] else None


def elsewhere(cve_id, distro):
    """The distribution that rules a service out of a CVE whose flaw needs another platform, or ''. ``distro`` is the reading of the service's OWN
    banner (``distro.parse_distro``); what is only guessed from the rest of the host decides nothing."""
    found = bank().get(str(cve_id or '').upper())
    if not found or not found['not_on'] or not isinstance(distro, dict) or distro.get('hint') or distro.get('basis') == 'host':
        return ''
    return distro.get('distro') if distro.get('distro') in found['not_on'] else ''


def elsewhere_text(cve_id, distro):
    return f"{bank()[cve_id.upper()]['not_on_why']}, and the banner names {distro}, which does not use it."


def can_prove(found):
    """Whether a read-only check of the flaw itself exists for the entry, installed or as a draft. One that sends more than a plain page counts once its exact
    text was judged (``cveFeed.request_rule``)."""
    if not found or found['installed']:
        return bool(found)
    return bool(found['template']) and not waits(found['cve']) and (owner_allows() or not templates()[found['cve']].get('owner_decision'))


def waits(cve_id):
    """Why the check written here for a CVE does not run until the maintainers allow its text in a release, or ''."""
    from cveFeed import request_rule
    row = templates().get(cve_id)
    return request_rule.problem(row['yaml']) if row else ''


def ensure_drafts(cves):
    """Store the checks written here as drafts for the ``cves`` that have none, so they wait where every draft waits. One row per check, ever: a draft that was
    refused, expired or retired is not put back. Asks no model and runs nothing. Returns how many were stored."""
    from cveFeed import templatefixture, templategen
    from cveFeed.models import GeneratedTemplate
    wanted = {cve.cve_id: cve for cve in cves if cve.cve_id in templates() and (owner_allows() or not templates()[cve.cve_id].get('owner_decision'))}
    if not wanted:
        return 0
    known = set(GeneratedTemplate.objects.filter(template_id__in=[templates()[c]['id'] for c in wanted]).values_list('template_id', flat=True))
    stored = 0
    for cve_id, cve in sorted(wanted.items()):
        row = templates()[cve_id]
        if row['id'] in known or templategen.gate_problem(row['yaml'], cve_id):
            continue
        GeneratedTemplate.objects.create(
            cve_entry=cve, template_id=row['id'], yaml=row['yaml'], status=GeneratedTemplate.STATUS_DRAFT, ai_model=templategen.BANK_WRITER,
            submitted_fixture={k: templatefixture.clean_fixture(row[k]) for k in ('vulnerable', 'not_affected')}, validation_output=row['basis_text'])
        stored += 1
    return stored
