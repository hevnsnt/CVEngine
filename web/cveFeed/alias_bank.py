"""Name mapping records in the shared check bank (docs/CHECK-BANK.md, docs/ALIAS-AUTHOR.md).

The bank file (``cveFeed.check_bank``) carries a second record type beside the detection records: one line per product name mapping this
server's AI model wrote and the rules accepted (``ProductAlias``). Such a line has ``"type": "alias"`` and no ``cve_id`` or ``source``, so a
server running an older release, whose importer reads only detection lines (``check_bank.clean_line`` requires ``source: ai`` and a CVE id),
counts it as invalid and goes on: it never raises and never writes anything for it.

A line holds public product names only: the vendor and product exactly as the CVE records spell them, the sha256 of the two
(``product_hash``), the names a scan reports (``name``, ``kind``, ``match``; never the model's reasons), the confidence, the model and the
prompt version. No host, address, domain, project or organization is ever in it.

Export (``export_lines``) only reads. It takes the mappings this server's own model wrote that the rules accepted and nobody touched: status
``accepted``, enabled, source ``ai``, never edited by an administrator, never from the bank. A name must be a public product name: one of
the shipped fingerprint or hand table names, or a name that carries a word of the CVE's vendor or product (``public_name``); a mapping with
any other name stays home. Every line is scanned with the strict scrub for this server's own names, addresses and secrets.

Import (``apply_batch``) trusts nothing in the file. Each mapping is decided again by the strict acceptor (``alias_author.accept``) against
this server's own scanner vocabulary, its own inventory (the host cap) and its own CVE catalog, exactly as a model answer is. A mapping that
names something this server's scanner cannot report, another vendor's name or another product is refused and not stored; one that would
reach more than the host cap or is below the confidence floor is stored as held for a person. An accepted one is stored with source
``bank`` and model ``bank:<the model that wrote it>``. A mapping an administrator edited, approved or disabled, and one this server's own
model decided, always win, and the hand table always wins inside the acceptor and the matcher. A queued question for a filled name is
expired, so the model is not paid to answer it.
"""
import re

from cveFeed import alias_author
from cveFeed import correlation as C

TYPE = 'alias'
MODEL_PREFIX = 'bank:'
SOURCE = 'bank'
_MODEL = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,99}\Z')
_HASH = re.compile(r'^[0-9a-f]{64}\Z')
_PROMPT = re.compile(r'^[A-Za-z0-9._-]{1,32}\Z')
# what an import counts for alias lines (beside check_bank.REASONS for detection lines)
REASONS = ('alias_invalid', 'alias_scrub', 'alias_unknown_product', 'alias_local_wins', 'alias_already', 'alias_refused')
# a row in one of these states was decided here (by this server's model) and keeps its place; only an unanswered one may be filled
OPEN_STATUSES = ('queued', 'failed')


def candidates():
    """The mappings this server's own model wrote and the rules accepted, untouched by an administrator."""
    from cveFeed.models import ProductAlias
    return (ProductAlias.objects.filter(status=alias_author.ACCEPTED, enabled=True, source='ai', edited_by='')
            .exclude(model='').exclude(model__startswith=MODEL_PREFIX).order_by('pk'))


def _words(text):
    return {w for w in C._WORD_RE.findall(str(text or '').lower()) if len(w) >= 3}


def public_name(name, vendor, product, shipped):
    """Whether a mapped name may leave this server: a name of the shipped fingerprints or hand table (``shipped``, a ``Vocabulary``), or one
    that carries a word of the CVE's vendor or product (\"Microsoft Exchange smtpd\" for Exchange Server). A stored name with neither can be
    something a customer named, so it never leaves."""
    token = C._norm(name)
    if token in shipped:
        return True
    if _words(name) & (_words(vendor) | _words(product)):
        return True
    product_token = C._norm(product, True)
    return len(token) >= C._MIN_TOKEN and len(product_token) >= C._MIN_TOKEN and (product_token in token or token in product_token)


def line_for(row, shipped):
    """One bank line for a mapping, or ``(None, reason)``: ``invalid`` (no name left, or a field the bank cannot carry) or ``private_name``."""
    names = []
    for alias in row.aliases or ():
        if not isinstance(alias, dict):
            return None, 'invalid'
        name = ' '.join(str(alias.get('name') or '').split())
        if not name or len(name) > alias_author.MAX_NAME or alias.get('kind') not in alias_author.KINDS:
            return None, 'invalid'
        if not public_name(name, row.vendor, row.product, shipped):
            return None, 'private_name'
        match = alias.get('match') if alias.get('match') in alias_author.MATCH_MODES else 'product_only'
        names.append({'name': name, 'kind': alias['kind'], 'match': match})
    model = str(row.model or '')
    if not names or len(names) > alias_author.MAX_ALIASES or not _MODEL.match(model) or not row.vendor.strip():
        return None, 'invalid'
    if row.product_hash != alias_author.product_hash(row.vendor, row.product):
        return None, 'invalid'
    return {'type': TYPE, 'vendor': row.vendor, 'product': row.product, 'product_hash': row.product_hash, 'aliases': names,
            'confidence': round(float(row.confidence or 0), 3), 'model': model, 'prompt_version': str(row.prompt_version or '')[:32] or 'unknown',
            'written_at': row.updated_at.isoformat() if row.updated_at else None}, None


def export_lines(scrub):
    """``(lines, skipped)``: the bank lines of this server's own accepted mappings, and the count of the left out ones by reason. Reads only."""
    shipped = alias_author.shipped_vocabulary()
    lines, skipped = [], {}
    for row in candidates().iterator(chunk_size=500):
        line, reason = line_for(row, shipped)
        if line is None:
            skipped[reason] = skipped.get(reason, 0) + 1
            continue
        found = scrub.check({'vendor': line['vendor'], 'product': line['product'], 'aliases': line['aliases'], 'model': line['model']}, strict=True)
        if found:
            for item in sorted(found):
                skipped['scrub:' + item] = skipped.get('scrub:' + item, 0) + 1
            continue
        lines.append(line)
    return lines, skipped


def clean_line(raw):
    """``(line, None)`` with every field checked, or ``(None, 'alias_invalid')``. Nothing the file says is taken unchecked."""
    if not isinstance(raw, dict) or raw.get('type') != TYPE:
        return None, 'alias_invalid'
    vendor, product, digest, model = raw.get('vendor'), raw.get('product'), raw.get('product_hash'), raw.get('model')
    confidence, aliases, prompt = raw.get('confidence'), raw.get('aliases'), raw.get('prompt_version')
    if not (isinstance(vendor, str) and vendor.strip() and len(vendor) <= 200 and isinstance(product, str) and product.strip()
            and len(product) <= 255 and isinstance(digest, str) and _HASH.match(digest) and digest == alias_author.product_hash(vendor, product)
            and isinstance(model, str) and _MODEL.match(model) and not model.startswith(MODEL_PREFIX)
            and isinstance(confidence, (int, float)) and not isinstance(confidence, bool) and 0 <= confidence <= 1
            and isinstance(prompt, str) and _PROMPT.match(prompt)
            and isinstance(aliases, list) and 0 < len(aliases) <= alias_author.MAX_ALIASES):
        return None, 'alias_invalid'
    names = []
    for alias in aliases:
        if not isinstance(alias, dict):
            return None, 'alias_invalid'
        name, kind, match = alias.get('name'), alias.get('kind'), alias.get('match')
        if (not isinstance(name, str) or not name.strip() or len(name) > alias_author.MAX_NAME or kind not in alias_author.KINDS
                or match not in alias_author.MATCH_MODES):
            return None, 'alias_invalid'
        names.append({'name': ' '.join(name.split()), 'kind': kind, 'match': match})
    return {'type': TYPE, 'vendor': vendor.strip(), 'product': product.strip(), 'product_hash': digest, 'aliases': names,
            'confidence': round(float(confidence), 3), 'model': model, 'prompt_version': prompt,
            'written_at': str(raw.get('written_at') or '')[:40] or None}, None


def _better(line, held):
    """Whether a build keeps ``line`` over ``held`` for one product: the higher confidence, then the model name (the lower one, so the choice
    does not depend on the order of the inputs), then the newer write."""
    if line['confidence'] != held['confidence']:
        return line['confidence'] > held['confidence']
    if line['model'] != held['model']:
        return line['model'] < held['model']
    return str(line.get('written_at') or '') > str(held.get('written_at') or '')


def merge(best, line, stats):
    """Keep one line per product (``best``, keyed by ``product_hash``) in a build."""
    held = best.get(line['product_hash'])
    if held is not None:
        stats['alias_duplicates'] += 1
        stats['alias_conflicts'] += sorted(a['name'] for a in held['aliases']) != sorted(a['name'] for a in line['aliases'])
        if not _better(line, held):
            return
    best[line['product_hash']] = line


def proposal(line):
    """The line as a model answer for ``alias_author.accept``."""
    return {'vendor': line['vendor'], 'product': line['product'], 'confidence': line['confidence'],
            'aliases': [{'name': a['name'], 'kind': a['kind'], 'match': a['match'], 'vendor': line['vendor'], 'why': ''} for a in line['aliases']]}


def _keeps_place(row, line):
    """Why an existing row keeps its place (a reason), or None when the bank line may decide it."""
    if row.source == 'admin' or row.edited_by or not row.enabled:
        return 'alias_local_wins'  # a person approved, edited or disabled it
    if row.source != SOURCE and row.status not in OPEN_STATUSES:
        return 'alias_local_wins'  # this server's own model answered it
    if (row.source == SOURCE and row.model == MODEL_PREFIX + line['model'] and row.confidence == line['confidence']
            and sorted(str(a.get('name') or '') for a in row.aliases or () if isinstance(a, dict)) == sorted(a['name'] for a in line['aliases'])):
        return 'alias_already'
    return None


def _expire_questions(hashes):
    """The name questions already queued for products the bank just decided: never asked, so never paid for."""
    if not hashes:
        return 0
    from django.utils import timezone

    from cveFeed.models import AIJob
    from cvengine.state_machines import AI_EXPIRED, AI_JOB, AI_QUEUED
    dedupes = [f'{alias_author.KIND}:{h[:60]}' for h in hashes]
    return AI_JOB.move(AIJob.objects.filter(kind=alias_author.KIND, dedupe__in=dedupes), AI_EXPIRED, only_from=(AI_QUEUED,),
                       finished_at=timezone.now(), error_category='check_bank')


def apply_batch(lines, scrub, counts):
    """Decide and store the alias lines of one batch against this server's own vocabulary, inventory and catalog. Returns the product hashes
    stored (accepted or held)."""
    from django.db import IntegrityError, transaction
    from django.db.models import Q
    from django.utils import timezone

    from cveFeed.models import CVEEntry, ProductAlias
    if not lines:
        return []
    cve_by_id, index = C.cve_pool()
    vocab, catalog = alias_author._resources(cve_by_id, index)
    rows = {r.product_hash: r for r in ProductAlias.objects.filter(product_hash__in=[line['product_hash'] for line in lines])}
    stored, recorrelate = [], set()
    now = timezone.now()
    for line in lines:
        product_token = C._norm(line['product'], True)
        if scrub.check({'vendor': line['vendor'], 'product': line['product'], 'aliases': line['aliases']}, strict=True):
            counts['alias_scrub'] += 1
            continue
        if product_token not in index:
            counts['alias_unknown_product'] += 1  # no CVE here names the product: nothing to map
            continue
        row = rows.get(line['product_hash'])
        reason = _keeps_place(row, line) if row is not None else None
        if reason:
            counts[reason] += 1
            continue
        verdict = alias_author.accept(proposal(line), line['vendor'], line['product'], vocab,
                                      hosts=lambda tokens: alias_author.inventory_hosts(vocab, tokens), catalog=catalog,
                                      max_hosts=alias_author.MAX_HOSTS, min_confidence=alias_author.MIN_CONFIDENCE)
        if verdict.status not in (alias_author.ACCEPTED, alias_author.HELD):
            counts['alias_refused'] += 1  # not stored: the author may still ask this server's own model, and a later bank may fit
            continue
        fields = {'vendor': line['vendor'][:200], 'product': line['product'][:255], 'status': verdict.status, 'reasons': verdict.reasons[:10],
                  'aliases': verdict.aliases, 'dropped': verdict.dropped[:10], 'confidence': verdict.confidence, 'hosts': verdict.hosts,
                  'source': SOURCE, 'model': (MODEL_PREFIX + line['model'])[:200], 'prompt_version': line['prompt_version'][:32], 'updated_at': now}
        if row is None:
            try:
                with transaction.atomic():
                    ProductAlias.objects.create(product_hash=line['product_hash'], **fields)
                done = 1
            except IntegrityError:
                done = 0  # the author queued the same name meanwhile: it is decided on the next import
        else:
            # written only if nobody took the row over meanwhile (a person, or this server's own model)
            done = (ProductAlias.objects.filter(pk=row.pk, source__in=('ai', SOURCE), edited_by='', enabled=True)
                    .filter(Q(source=SOURCE) | Q(status__in=OPEN_STATUSES)).update(**fields))
        if not done:
            counts['alias_local_wins'] += 1
            continue
        counts['aliases_accepted' if verdict.status == alias_author.ACCEPTED else 'aliases_held'] += 1
        stored.append(line['product_hash'])
        if verdict.status == alias_author.ACCEPTED:
            recorrelate |= set(index.get(product_token, ())) | C._fuzzy_ids(product_token, index)
    if stored:
        C.ai_aliases_changed()
        counts['questions_expired'] += _expire_questions(stored)
    if recorrelate:
        CVEEntry.objects.filter(pk__in=sorted(recorrelate)).update(needs_recorrelation=True)
    return stored


def bank_aliases():
    """How many name mappings in use on this server came from the bank."""
    from cveFeed.models import ProductAlias
    return ProductAlias.objects.filter(source=SOURCE, status=alias_author.ACCEPTED, enabled=True).count()
