"""Product name mappings (aliases) written by the AI model and checked by rules (docs/ALIAS-AUTHOR.md).

A CVE record names its product the way the vendor or the CNA spells it ("Exchange Server Subscription Edition RTM", "BIG-IP (LTM, AAM, ...)"),
while a scan stores what the host itself says ("Microsoft Exchange smtpd", "BigIP"). The hand table ``data/product_aliases.json`` bridges the
gap for the names a person has written. This module lets the model propose the same kind of entry for a CVE product name nothing reaches yet,
and decides with fixed rules, never with the model, whether a proposal may be used:

  * ``Vocabulary``: every name a scan can report. Shipped names (the Recog fingerprints vendored in ``data/recog``, the names of the hand
    table) and stored names (the technology names and port product names of every host on this server). A proposed name that is not in the
    vocabulary is invented, and the whole proposal is refused.
  * ``accept``: the strict acceptor. Schema, an observable name, no generic name, the same vendor as the CVE record, and not wider than
    ``MAX_HOSTS`` hosts of the inventory (held for a person) or below ``MIN_CONFIDENCE`` (held). A name that already reaches the product
    through the hand rules is dropped as redundant.
  * ``windows_release``: a Windows release name ("Windows 10 Version 1809", "Windows Server 2019 (Server Core installation)") is never asked:
    the Windows path (``cveFeed.windows_builds`` for the release an NTLM challenge or SMB answer states, ``cveFeed.httpsys`` for HTTP.sys
    and the IIS version's Windows family) decides those CVEs from what the host itself says.

Nothing here calls a model or writes to the database: ``accept`` is a pure function of the proposal, the vocabulary and the host counts.
"""
import hashlib
import json
import logging
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from cveFeed import correlation as C

logger = logging.getLogger(__name__)

PROMPT_VERSION = 'alias-1'
SCHEMA_VERSION = 1
MAX_ALIASES = 6            # names one proposal may give
MAX_NAME = 120             # characters of one proposed name
MAX_WHY = 300              # characters of the model's reason for one name
MIN_CONFIDENCE = 0.6       # below this a proposal is held for a person, never used
MAX_HOSTS = 50             # a proposal that would reach more hosts of the inventory than this is held for a person
KINDS = ('technology', 'service_banner', 'http_server', 'cpe_product')
MATCH_MODES = ('product_only', 'version')

# Statuses of a decided proposal (``Verdict.status``)
ACCEPTED, HELD, REJECTED, REDUNDANT, NO_ALIAS, WINDOWS_PATH = 'accepted', 'held', 'rejected', 'redundant', 'no_alias', 'windows_path'
STATUSES = (ACCEPTED, HELD, REJECTED, REDUNDANT, NO_ALIAS, WINDOWS_PATH)

RECOG_DIR = Path(__file__).with_name('data') / 'recog'

# Names that say a protocol, a category or an operating system answered, never which product: none may become an alias on its own. Compared
# as correlation normalizes a name (case and punctuation dropped). correlation's own generic words are added below.
STOP_TOKENS = frozenset({
    'http', 'https', 'www', 'web', 'webserver', 'httpserver', 'httpd', 'server', 'website', 'site', 'html', 'html5', 'javascript', 'php',
    'linux', 'unix', 'windows', 'windowsserver', 'microsoftwindows', 'ubuntu', 'debian', 'centos', 'redhat', 'freebsd', 'macos', 'ios',
    'ssl', 'tls', 'ssh', 'smtp', 'smtpd', 'ftp', 'ftpd', 'imap', 'pop3', 'dns', 'ntp', 'snmp', 'rdp', 'ldap', 'smb', 'rpc', 'msrpc', 'tcp',
    'udp', 'telnet', 'vpn', 'unknown', 'tcpwrapped', 'cdn', 'firewall', 'loadbalancer', 'proxy', 'reverseproxy', 'cloud', 'saas', 'login',
    'loginpage', 'portal', 'admin', 'dashboard', 'api', 'rest', 'restapi', 'graphql', 'database', 'mail', 'mailserver', 'email', 'webmail',
    'microsoft', 'apache', 'oracle', 'google', 'amazon', 'aws', 'azure', 'cisco', 'ibm', 'f5',
}) | C.GENERIC_WORDS | C.GENERIC_PRODUCT_TOKENS


def product_hash(vendor, product):
    """The key of one CVE product name: sha256 of the vendor and product exactly as the records spell them (case and outer spaces dropped)."""
    text = f'{str(vendor or "").strip().lower()}\n{str(product or "").strip().lower()}'
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def windows_release(product, vendor=''):
    """The ``data/windows_builds.json`` entry a CVE product name names (a Windows release line), or None. A record of another vendor never
    names a Windows release."""
    from cveFeed import windows_builds
    if vendor and 'microsoft' not in str(vendor).lower():
        return None
    return windows_builds.release_named(product)


# ----------------------------------------------------------------------------------------------------------------- the vocabulary

@dataclass
class Vocabulary:
    """The names a scan can report, by normalized token: ``names[token] = {'name', 'sources', 'vendors', 'stored'}``. ``stored`` keeps the
    raw stored spellings (a technology's ``Name:version``, a port's product) so the inventory can be counted from them."""
    names: dict = field(default_factory=dict)

    STORED_MAX = 40  # raw spellings kept per token

    def add(self, name, source, vendor='', stored=None):
        display = ' '.join(str(name or '').split())[:MAX_NAME]
        token = C._norm(display)
        if len(token) < C._MIN_TOKEN:
            return None
        entry = self.names.setdefault(token, {'name': display, 'sources': set(), 'vendors': set(), 'stored': {'tech': set(), 'port': set()}})
        entry['sources'].add(source)
        vendor_token = C._norm(vendor, True)
        if vendor_token and vendor_token not in C._NO_VENDOR:
            entry['vendors'].add(vendor_token)
        if stored and len(entry['stored'][stored[0]]) < self.STORED_MAX:
            entry['stored'][stored[0]].add(stored[1])
        return token

    def __contains__(self, token):
        return token in self.names

    def __len__(self):
        return len(self.names)

    def vendors(self, token):
        return set((self.names.get(token) or {}).get('vendors') or ())

    def for_vendor(self, vendor, limit=40):
        """Observed names that carry this vendor or start with one of its words: the hint list a question shows the model."""
        vendor_token = C._norm(vendor, True)
        words = {w for w in C._WORD_RE.findall(str(vendor or '').lower()) if len(w) >= 3}
        out = []
        for token, entry in sorted(self.names.items()):
            if 'stored' not in entry['sources'] and 'recog' not in entry['sources']:
                continue
            first = (C._WORD_RE.findall(entry['name'].lower()) or [''])[0]
            if (vendor_token and any(same_vendor(v, vendor_token) for v in entry['vendors'])) or first in words:
                out.append(entry['name'])
            if len(out) >= limit:
                break
        return out


def recog_names(directory=RECOG_DIR):
    """``[(product, vendor)]`` every Recog fingerprint vendored with cvENGINE states as a fixed service product (``service.product`` with a
    value, not one read from the banner). Operating system and hardware names are left out: correlation never matches a system by name."""
    out = set()
    for path in sorted(Path(directory).glob('*.xml')):
        try:
            root = ET.parse(path).getroot()
        except ET.ParseError:
            logger.warning('alias vocabulary: %s does not parse', path.name)
            continue
        for fp in root.iter('fingerprint'):
            params = {p.get('name'): p.get('value') for p in fp.findall('param') if p.get('value') and (p.get('pos') or '0') == '0'}
            product = params.get('service.product')
            if product:
                out.add((product, params.get('service.vendor') or ''))
    return sorted(out)


def hand_names(doc=None):
    """``[(name, vendor)]`` of the hand table's detected names (``data/product_aliases.json`` aliases and restrict entries)."""
    if doc is None:
        doc = json.loads(Path(C.ALIASES_FILE).read_text(encoding='utf-8'))
    out = []
    for key in ('aliases', 'restrict'):
        for entry in doc.get(key, ()):
            vendor = (entry.get('vendors') or [''])[0]
            out.extend((name, vendor) for name in entry.get('names', ()))
    return out


def shipped_vocabulary():
    vocab = Vocabulary()
    for product, vendor in recog_names():
        vocab.add(product, 'recog', vendor)
    for name, vendor in hand_names():
        vocab.add(name, 'hand', vendor)
    return vocab


def add_stored(vocab, technologies=(), ports=()):
    """Add stored names to ``vocab``: ``technologies`` are stored technology names (``Name:version``), ``ports`` are ``(product, cpe)`` of
    stored ports. A name correlation reads as an operating system is left out."""
    from cveFeed import match_policy
    for stored in technologies:
        name, _version = C.read_technology(stored)
        if name and not match_policy.is_os_sighting(name):
            vocab.add(name, 'stored', stored=('tech', stored))
    for product, cpe in ports:
        name, _version, _rest = C.split_port_product(product)
        if not name or match_policy.is_os_sighting(name, cpe):
            continue
        cpe_vendor = (C.parse_cpe(cpe) or ('', '', ''))[0] if cpe else ''
        vocab.add(name, 'stored', cpe_vendor, stored=('port', product))
    return vocab


def build_vocabulary():
    """The shipped names plus every technology and port product name stored on this server (two queries)."""
    from startScan.models import Port, Technology
    technologies = Technology.objects.exclude(name__isnull=True).exclude(name='').values_list('name', flat=True).distinct()
    ports = Port.objects.exclude(product='').values_list('product', 'cpe').distinct()
    return add_stored(shipped_vocabulary(), technologies.iterator(), ports.iterator())


def inventory_hosts(vocab, tokens):
    """How many distinct hosts (subdomains) of the stored inventory carry any of ``tokens`` as a technology or a port product (two queries)."""
    from startScan.models import Subdomain
    techs, products = set(), set()
    for token in tokens:
        stored = (vocab.names.get(token) or {}).get('stored') or {}
        techs |= stored.get('tech', set())
        products |= stored.get('port', set())
    hosts = set()
    if techs:
        hosts |= set(Subdomain.objects.filter(technologies__name__in=sorted(techs)).values_list('id', flat=True).distinct())
    if products:
        hosts |= set(Subdomain.objects.filter(ip_addresses__ports__product__in=sorted(products)).values_list('id', flat=True).distinct())
    return len(hosts)


# --------------------------------------------------------------------------------------------------------------------- vendors

def same_vendor(a, b):
    """Whether two normalized vendor tokens name one vendor: equal, one contains the other ("microsoft" and "microsoftcorporation"), or the
    hand table's ``vendor_renames`` joins them."""
    if not a or not b:
        return False
    if a == b or (len(a) >= 3 and len(b) >= 3 and (a in b or b in a)):
        return True
    return b in C.VENDOR_CLASSES.get(a, ()) or a in C.VENDOR_CLASSES.get(b, ())


def _lead_vendor(name):
    """The vendor word a name starts with ("cisco" for "Cisco IOS"), '' when it starts with none."""
    words = C._WORD_RE.findall(str(name or '').lower())
    return words[0] if len(words) > 1 and words[0] in C.VENDOR_PREFIX_WORDS else ''


# ----------------------------------------------------------------------------------------------------------------- the acceptor

@dataclass
class Verdict:
    status: str
    reasons: list
    aliases: list            # the accepted names: [{'name', 'token', 'kind', 'match', 'why'}]
    dropped: list            # names left out as redundant: [{'name', 'reason'}]
    confidence: float = 0.0
    hosts: int = 0

    def as_dict(self):
        return {'status': self.status, 'reasons': list(self.reasons), 'aliases': list(self.aliases), 'dropped': list(self.dropped),
                'confidence': self.confidence, 'hosts': self.hosts}


def parse(text):
    """The model's answer as a dict, or ``(None, reason)``: a JSON object, alone or inside a fenced block."""
    raw = str(text or '').strip()
    fenced = re.search(r'```(?:json)?\s*(\{.*\})\s*```', raw, re.DOTALL)
    if fenced:
        raw = fenced.group(1)
    try:
        value = json.loads(raw)
    except ValueError:
        return None, 'the answer is not JSON'
    if not isinstance(value, dict):
        return None, 'the answer is not a JSON object'
    return value, ''


def _schema(proposal):
    """The schema problems of a parsed proposal ([] when it has the shape ``SYSTEM_RULES`` asks for)."""
    problems = []
    for key, kind in (('vendor', str), ('product', str), ('aliases', list), ('confidence', (int, float))):
        if not isinstance(proposal.get(key), kind) or isinstance(proposal.get(key), bool):
            problems.append(f'{key} is missing or not a {getattr(kind, "__name__", "number")}')
    if problems:
        return problems
    if not 0 <= float(proposal['confidence']) <= 1:
        problems.append('confidence is not between 0 and 1')
    if len(proposal['aliases']) > MAX_ALIASES:
        problems.append(f'more than {MAX_ALIASES} names')
    for i, alias in enumerate(proposal['aliases']):
        if not isinstance(alias, dict):
            problems.append(f'name {i + 1} is not an object')
            continue
        name = alias.get('name')
        if not isinstance(name, str) or not name.strip() or len(name) > MAX_NAME:
            problems.append(f'name {i + 1} is empty or longer than {MAX_NAME} characters')
        if alias.get('kind') not in KINDS:
            problems.append(f'name {i + 1} has no kind of {", ".join(KINDS)}')
        if alias.get('match') not in MATCH_MODES:
            problems.append(f'name {i + 1} has no match of {", ".join(MATCH_MODES)}')
        if not isinstance(alias.get('vendor'), str):
            problems.append(f'name {i + 1} has no vendor')
        if not isinstance(alias.get('why', ''), str) or len(alias.get('why', '')) > MAX_WHY:
            problems.append(f'name {i + 1} has a reason longer than {MAX_WHY} characters')
    return problems


class _Probe:
    """One affected entry posing as a CVE, for ``already_reached`` (the shape ``correlation.build_product_index`` reads)."""

    def __init__(self, item):
        self.id, self.cve_id, self.affected, self.local_only = 1, 'probe', [item], False


def already_reached(token, vendor, product):
    """Whether the hand rules (the name itself, the hand table, a vendor lead) already connect ``token`` to the CVE product."""
    item = {'vendor': vendor, 'product': product}
    cve = _Probe(item)
    index = C.build_product_index([cve])
    return any(True for _ in C.named_hits(token, index, {1: cve}))


def accept(proposal, vendor, product, vocab, hosts=None, max_hosts=MAX_HOSTS, min_confidence=MIN_CONFIDENCE, catalog=()):
    """Decide one proposal for the CVE product ``(vendor, product)``. ``proposal`` is the parsed answer (a dict) or raw text. ``vocab`` is a
    ``Vocabulary``. ``hosts`` is a callable ``hosts(tokens) -> int``: how many hosts of the inventory the accepted names would reach (None
    skips the breadth rule, for the shared bank import, which re-measures on the importing server). ``catalog`` holds the product tokens of the
    CVE catalog (``correlation.cve_pool``'s index): a name that is itself another catalog product is that product, not this one. Returns a
    ``Verdict``.

    Refused (the whole proposal, ``REJECTED``): not the expected schema, an answer about another product, any name the scanner cannot report
    (not in ``vocab``), any generic name (``STOP_TOKENS``, a bare vendor name for another product, a name correlation reads as an operating
    system), any name of another vendor (the proposal's vendor, the vendors the vocabulary knows for the name, the vendor word it starts with,
    or a hand restriction), any name that is another product of the CVE catalog, and a CVE product that is a Windows release (``WINDOWS_PATH``). Held for a person (``HELD``): confidence below
    ``min_confidence``, a record that names no vendor, or more than ``max_hosts`` hosts reached. ``REDUNDANT``: every name already reaches the
    product by the hand rules. ``NO_ALIAS``: the model says no scan can see the product."""
    from cveFeed import match_policy
    if isinstance(proposal, (str, bytes)):
        proposal, why = parse(proposal)
        if proposal is None:
            return Verdict(REJECTED, [why], [], [])
    if windows_release(product, vendor) is not None:
        return Verdict(WINDOWS_PATH, ['a Windows release: decided by the Windows release reading, not by a name mapping'], [], [])
    problems = _schema(proposal)
    if problems:
        return Verdict(REJECTED, ['schema: ' + p for p in problems[:8]], [], [])
    confidence = round(float(proposal['confidence']), 3)
    if proposal['product'].strip().lower() != str(product or '').strip().lower():
        return Verdict(REJECTED, ['the answer is about another product'], [], [], confidence)
    vendor_token = C._norm(vendor, True)
    vendor_token = '' if vendor_token in C._NO_VENDOR else vendor_token
    product_token = C._norm(product, True)
    if not proposal['aliases']:
        return Verdict(NO_ALIAS, ['the model found no name a scan reports for this product'], [], [], confidence)
    reasons, kept, dropped, seen = [], [], [], set()
    for alias in proposal['aliases']:
        name = ' '.join(alias['name'].split())
        token = C._norm(name)
        label = f'"{name}"'
        if token in seen:
            continue
        seen.add(token)
        if len(token) < C._MIN_TOKEN:
            reasons.append(f'{label} is too short to name a product')
            continue
        if token not in vocab:
            reasons.append(f'{label} is not a name the scanner reports (not in the shipped fingerprints or any stored host name)')
            continue
        if token in STOP_TOKENS or match_policy.is_os_sighting(name):
            reasons.append(f'{label} is generic: it names a protocol, a category or a system, not this product')
            continue
        if token != product_token and (token in C.VENDOR_PREFIX_WORDS or token == vendor_token or token in C.VENDOR_CLASSES.get(vendor_token, ())):
            reasons.append(f'{label} is a vendor name alone, not this product')
            continue
        if token in catalog and not (product_token.startswith(token) or token.startswith(product_token)):
            reasons.append(f'{label} is another product of the CVE catalog, not {product}')
            continue
        alias_vendor = C._norm(alias['vendor'], True)
        if vendor_token and alias_vendor and not same_vendor(alias_vendor, vendor_token):
            reasons.append(f'{label} is given as {alias["vendor"]}\'s while the record names {vendor}')
            continue
        known = vocab.vendors(token)
        if vendor_token and known and not any(same_vendor(v, vendor_token) for v in known):
            reasons.append(f'{label} is {", ".join(sorted(known))} software in the fingerprints, not {vendor}\'s')
            continue
        lead = _lead_vendor(name)
        if vendor_token and lead and not same_vendor(lead, vendor_token):
            reasons.append(f'{label} names the vendor {lead}, not {vendor}')
            continue
        restrict = C.NAME_VENDORS.get(token)
        if restrict and vendor_token and not any(same_vendor(v, vendor_token) for v in restrict[0]):
            reasons.append(f'{label} is held to other vendors by the hand table')
            continue
        hand_vendors = {v for (t, _p), vs in C.ALIAS_VENDORS.items() if t == token for v in vs}
        if vendor_token and hand_vendors and not any(same_vendor(v, vendor_token) for v in hand_vendors):
            reasons.append(f'{label} already names another vendor\'s product in the hand table')
            continue
        hand_products = C.PRODUCT_ALIASES.get(token, set())
        if hand_products and product_token not in hand_products:
            # the same vendor's other product ("Outlook Web App" is Exchange Server in the hand table): the person's entry decides what the
            # name means, so the name is left out of this proposal, not used to refuse it
            dropped.append({'name': name, 'reason': 'the hand table maps this name to ' + ', '.join(sorted(hand_products))})
            continue
        if already_reached(token, vendor, product):
            dropped.append({'name': name, 'reason': 'already reaches the product by the hand rules'})
            continue
        kept.append({'name': name, 'token': token, 'kind': alias['kind'], 'match': alias['match'], 'why': str(alias.get('why') or '')[:MAX_WHY]})
    if reasons:
        return Verdict(REJECTED, reasons, [], dropped, confidence)
    if not kept:
        return Verdict(REDUNDANT, ['every name already reaches the product by the hand rules'], [], dropped, confidence)
    held = []
    if not vendor_token:
        held.append('the record names no vendor, so the vendor rule cannot be checked')
    if confidence < min_confidence:
        held.append(f'confidence {confidence} is below {min_confidence}')
    reach = int(hosts([a['token'] for a in kept])) if callable(hosts) else 0
    if callable(hosts) and reach > max_hosts:
        held.append(f'it would reach {reach} hosts of the inventory, more than {max_hosts}')
    if held:
        return Verdict(HELD, held, kept, dropped, confidence, reach)
    return Verdict(ACCEPTED, [], kept, dropped, confidence, reach)


# ------------------------------------------------------------------------------------------------------------------ Settings summary

LISTED = 10  # held and refused mappings listed on Settings, newest first


def settings_summary():
    """What Settings, AI model shows: the count of mappings by status, and the newest held and refused ones with their reasons (two queries)."""
    from django.db.models import Count

    from cveFeed.models import ProductAlias
    counts = dict(ProductAlias.objects.values_list('status').annotate(n=Count('id')).values_list('status', 'n'))
    listed = []
    for row in ProductAlias.objects.filter(status__in=(HELD, REJECTED)).order_by('-updated_at').values(
            'id', 'vendor', 'product', 'status', 'reasons', 'aliases')[:LISTED]:
        listed.append({'id': row['id'], 'vendor': row['vendor'][:80], 'product': row['product'][:160], 'status': row['status'],
                       'reason': '; '.join(str(r)[:200] for r in (row['reasons'] or [])[:3]),
                       'names': [str(a.get('name') or '')[:80] for a in (row['aliases'] or [])[:4] if isinstance(a, dict)]})
    return {'counts': {k: counts.get(k, 0) for k in STATUSES}, 'listed': listed,
            'line': summary_line(counts)}


def summary_line(counts):
    accepted, held, refused = counts.get(ACCEPTED, 0), counts.get(HELD, 0), counts.get(REJECTED, 0)
    if not any(counts.values()):
        return 'No product name mapping has been written by the model yet.'
    return (f'Product name mappings written by AI, checked by rules: {accepted} in use, {held} held for a person, {refused} refused. '
            'An administrator approves, edits or disables one under Administration, Product name mappings.')
