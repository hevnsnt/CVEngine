"""The instance's custom rules and placeholder lists for the secrets scan (docs/SECRETS-PLAN.md section 10).

* **Custom rules.** Kingfisher YAML, at most ``MAX_BYTES``, checked here against a strict subset of Kingfisher's rule schema (``name``, ``id`` under
  ``custom.``, ``pattern``, ``min_entropy``, ``confidence``, ``keywords``, ``examples``) and refused with the reason otherwise. **No ``validation``
  block**: a custom rule only detects. The Sentinel fetches them from ``GET /api/v1/sentinel/secret-rules/bundle`` (its token only) when a task's
  ``rules_bundle_sha256`` names a set it does not have, and runs them with ``--rules-path``.
* **Skip words and patterns.** Passed as ``--skip-word`` and ``--skip-regex``: a match that contains one is a placeholder, not a secret. The list
  starts with ``DEFAULT_SKIP_WORDS``.
* **Known-public keys** are not listed here: they are the inventory's ``public_by_design`` and ``accepted`` statuses, keyed by fingerprint.

* **Built-in rules** (``BUILTIN_RULES``): the few keys Kingfisher has no rule for. They keep to the same subset, so they never validate, and go out in the same
  bundle after the instance's own rules (``merged``). An App Admin does not see them in the text to edit; ``describe`` names them.

App Admins only; every change is audited (``secrets.rules.updated``).
"""
import hashlib
import logging
import re

logger = logging.getLogger(__name__)

MAX_BYTES = 64 * 1024
MAX_RULES = 100
MAX_PATTERN = 2000
MAX_SKIP_WORDS, SKIP_WORD_LEN = 100, 100
MAX_SKIP_REGEX, SKIP_REGEX_LEN = 50, 200
RULE_KEYS = ('name', 'id', 'pattern', 'min_entropy', 'confidence', 'keywords', 'examples')
CUSTOM_ID = re.compile(r'^custom\.[a-z0-9][a-z0-9._-]{0,100}$')
DEFAULT_SKIP_WORDS = ('EXAMPLE', 'PLACEHOLDER', 'your-api-key', 'xxxxxxxx', 'AKIAIOSFODNN7EXAMPLE', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY')


_UUID = r'([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b'
_ZEN = r'zens(?:crape|erp)'
_IS = r'["\'`]?\s{0,4}[:=,]\s{0,4}["\'`]?'  # what stands between the name of a value and the value
# A Zenscrape or Zenserp key is a plain UUID, so only the text beside it tells it from any other: a name that holds the service's (``zenserp_key = "..."``), or an
# ``apikey`` within 200 characters of the service's address, after it (a URL, a header of a fetch call) or before it, or a form field named after the service.
# The form field does a second job: in an HTML page Kingfisher checks a match again against ``name = value`` alone, where the service's address is gone, and drops
# it. It leaves out a rule whose pattern holds ``<input`` (``has_self_identifying_shape`` in Kingfisher 2.19.1 to 2.25.0), so keep that part.
BUILTIN_RULES = (
    {'name': 'StackHawk API key', 'id': 'custom.cvengine.stackhawk-api-key', 'pattern': r'\b(hawk\.[0-9A-Za-z_-]{20}\.[0-9A-Za-z_-]{20})\b', 'min_entropy': 3.0,
     'confidence': 'medium', 'keywords': ['hawk.']},
    {'name': 'Zenscrape or Zenserp API key', 'id': 'custom.cvengine.zenscrape-zenserp-api-key',
     'pattern': rf'(?i)(?:{_ZEN}[\w.-]{{0,40}}{_IS}{_UUID}|{_ZEN}\.com[\s\S]{{0,200}}?\bapi[_-]?key{_IS}{_UUID}|\bapi[_-]?key{_IS}{_UUID}[\s\S]{{0,200}}?{_ZEN}\.com'
                rf'|<input\b[^>]{{0,200}}?{_ZEN}[^>]{{0,200}}?\bvalue{_IS}{_UUID})',
     'min_entropy': 2.5, 'confidence': 'medium', 'keywords': ['zenscrape', 'zenserp']},
)


class RulesError(ValueError):
    pass


def check_rules(text):
    """The ids of the rules in ``text`` (Kingfisher YAML: ``rules: [...]``) when every rule keeps to the subset, else ``RulesError`` with the
    first reason. Empty text is no rules."""
    import yaml
    text = text or ''
    if len(text.encode()) > MAX_BYTES:
        raise RulesError(f'the rules are larger than {MAX_BYTES // 1024} KB')
    if not text.strip():
        return []
    from cveFeed.safeyaml import unbuildable
    try:
        try:
            doc = yaml.safe_load(text)
        except (ValueError, TypeError, OverflowError) as exc:  # a date such as 2026-13-45: parsed, but not a date
            raise unbuildable(exc) from None
    except yaml.YAMLError as exc:
        raise RulesError(f'not valid YAML: {str(exc).splitlines()[0][:200]}') from None
    if not isinstance(doc, dict) or set(doc) != {'rules'} or not isinstance(doc['rules'], list):
        raise RulesError('the file must hold one key, rules, with a list of rules')
    if len(doc['rules']) > MAX_RULES:
        raise RulesError(f'at most {MAX_RULES} rules')
    ids = []
    for n, rule in enumerate(doc['rules'], 1):
        where = f'rule {n}'
        if not isinstance(rule, dict):
            raise RulesError(f'{where} is not a mapping')
        extra = sorted(set(rule) - set(RULE_KEYS))
        if extra:
            raise RulesError(f'{where}: {", ".join(extra)} is not allowed (a custom rule may have only {", ".join(RULE_KEYS)}; never a validation)')
        for key in ('name', 'id', 'pattern'):
            if not isinstance(rule.get(key), str) or not rule[key].strip():
                raise RulesError(f'{where}: {key} is required')
        if not CUSTOM_ID.match(rule['id']):
            raise RulesError(f'{where}: the id must start with custom. and use lowercase letters, digits, dots, dashes or underscores')
        if rule['id'] in ids:
            raise RulesError(f'{where}: the id {rule["id"]} is used twice')
        if len(rule['pattern']) > MAX_PATTERN:
            raise RulesError(f'{where}: the pattern is longer than {MAX_PATTERN} characters')
        try:
            re.compile(rule['pattern'])
        except re.error as exc:
            raise RulesError(f'{where}: the pattern does not compile ({exc})') from None
        if 'confidence' in rule and rule['confidence'] not in ('low', 'medium', 'high'):
            raise RulesError(f'{where}: confidence must be low, medium or high')
        if 'min_entropy' in rule and (isinstance(rule['min_entropy'], bool) or not isinstance(rule['min_entropy'], (int, float))
                                      or not 0 <= rule['min_entropy'] <= 8):
            raise RulesError(f'{where}: min_entropy must be a number from 0 to 8')
        for key, most, length in (('keywords', 20, 100), ('examples', 10, 500)):
            values = rule.get(key, [])
            if not isinstance(values, list) or len(values) > most or not all(isinstance(v, str) and 0 < len(v) <= length for v in values):
                raise RulesError(f'{where}: {key} must be a list of at most {most} strings of at most {length} characters')
        ids.append(rule['id'])
    return ids


def check_skip(words, patterns):
    """``(words, patterns)`` cleaned (stripped, each once, in order), or ``RulesError``."""
    def clean(values, most, length, what):
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise RulesError(f'{what} must be a list of strings')
        out = list(dict.fromkeys(v.strip() for v in values if v.strip()))
        if len(out) > most or any(len(v) > length for v in out):
            raise RulesError(f'{what}: at most {most}, each at most {length} characters')
        return out
    words = clean(words, MAX_SKIP_WORDS, SKIP_WORD_LEN, 'skip words')
    patterns = clean(patterns, MAX_SKIP_REGEX, SKIP_REGEX_LEN, 'skip patterns')
    for pattern in patterns:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise RulesError(f'skip pattern {pattern!r} does not compile ({exc})') from None
    return words, patterns


def current():
    """The stored row, made with the defaults the first time it is read."""
    from cveFeed.models import SecretScanRules
    return SecretScanRules.objects.order_by('id').first() or SecretScanRules.objects.create(skip_words=list(DEFAULT_SKIP_WORDS), skip_regex=[])


def merged(text):
    """The rules a Sentinel runs: the instance's own ``text`` and after them the built-in ones. A Sentinel of any version takes at most ``MAX_BYTES``, and a bundle it
    cannot take fails the whole secrets scan, so when both do not fit the instance's own rules go alone, exactly as stored. So does a stored text that no longer
    passes the check. An own rule with the id of a built-in one takes its place."""
    import yaml
    try:
        ids = check_rules(text)
    except RulesError:
        return text
    rules = (yaml.safe_load(text)['rules'] if ids else []) + [rule for rule in BUILTIN_RULES if rule['id'] not in ids]
    out = yaml.safe_dump({'rules': rules}, allow_unicode=True, sort_keys=False, width=MAX_BYTES)
    if len(rules) > MAX_RULES or len(out.encode()) > MAX_BYTES:
        logger.warning('secrets scan: the built-in rules are left out, the custom rules leave no room for them')
        return text
    return out


def bundle():
    """``(text, sha256)`` of the rules a Sentinel runs beside Kingfisher's own, or ``(None, None)`` when there are none."""
    text = merged(current().rules_yaml or '')
    if not text.strip():
        return None, None
    data = text.encode()
    return data, hashlib.sha256(data).hexdigest()


def target_fields():
    """The rules half of a ``secrets_scan`` target."""
    row = current()
    return {'rules_bundle_sha256': bundle()[1], 'skip_words': list(row.skip_words or [])[:MAX_SKIP_WORDS],
            'skip_regex': list(row.skip_regex or [])[:MAX_SKIP_REGEX]}


def describe():
    row = current()
    return {'rules_yaml': row.rules_yaml or '', 'rule_ids': _ids_quietly(row.rules_yaml), 'skip_words': list(row.skip_words or []),
            'skip_regex': list(row.skip_regex or []), 'bundle_sha256': bundle()[1],
            'updated_at': row.updated_at.isoformat() if row.pk and row.updated_at else None, 'max_bytes': MAX_BYTES,
            'default_skip_words': list(DEFAULT_SKIP_WORDS), 'builtin_rule_ids': _builtin_ids(row.rules_yaml or '')}


def _builtin_ids(text):
    """The built-in rules that go out with the instance's own ``text``."""
    sent, own = _ids_quietly(merged(text)), _ids_quietly(text)
    return [rule['id'] for rule in BUILTIN_RULES if rule['id'] in sent and rule['id'] not in own]


def _ids_quietly(text):
    try:
        return check_rules(text)
    except RulesError:
        return []


def save(user, rules_yaml=None, skip_words=None, skip_regex=None):
    """Store what is given (what is left out stays as it is) after checking it; App Admins only. Returns ``describe()``."""
    from tenancy import audit
    if not (user and user.is_superuser):
        raise PermissionError('only an App Admin can change the secrets scan rules')
    row = current()
    rules_yaml = row.rules_yaml if rules_yaml is None else str(rules_yaml)
    ids = check_rules(rules_yaml)
    words, patterns = check_skip(list(row.skip_words or []) if skip_words is None else skip_words,
                                 list(row.skip_regex or []) if skip_regex is None else skip_regex)
    row.rules_yaml, row.skip_words, row.skip_regex, row.updated_by = rules_yaml, words, patterns, user
    row.save()
    audit.record(user, 'secrets.rules.updated', 'secrets scan rules', rules=ids, skip_words=len(words), skip_regex=len(patterns))
    return describe()
