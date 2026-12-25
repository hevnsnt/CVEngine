"""Validation of exposed secrets: every credential a secrets scan finds is checked with Kingfisher's own read-only validator, by default
(docs/SECRETS.md, "How a found credential is triaged"; docs/SECRETS-PLAN.md 5.2).

* **On by default, for every project**, with no project switch and no attestation. The one exception is a project with a bug bounty
  engagement: its targets are a third party's, so found credentials are never used there (``bounty_project``), and each host must also pass
  ``bounty_gate.Gate.refusal``.
* **Any Sentinel.** A ``secrets_scan`` task that carries ``validate: true`` goes to any Sentinel that takes the kind; the Sentinel runs Kingfisher
  once with its validators on (contract 12; an older Sentinel runs its second pass with ``validate_rules``), and maps each credential it
  validated active (``--blast-radius``) so the result carries its access summary (``cveFeed.secret_triage``).
* **Reviewed Kingfisher versions.** An outcome is kept only from a Kingfisher version whose validation code and rule bundle a person reviewed
  (``kingfisher_versions`` in ``data/secrets_validation_allowlist.json``); its ``rules`` (with the sha256 of each reviewed validator block, which
  ``tests.test_secrets_validation`` recomputes in CI) are what an older Sentinel's validating pass loads. A custom rule never validates.
* **Hygiene.** The Sentinel sends at most one validation request a second, with no retry; a host is validated when it serves a secret no check
  has answered yet, and otherwise at most once per ``ttl('secrets-validate')`` (7 days), so a credential is not sent on every scan. Every request
  and every answer is in the audit log (the call log below). The value never appears in a log line.

Audit lines: ``secrets.validation.requested`` (project, hosts) for each validating task and ``secrets.validation.result`` (project, inventory ID,
provider, rule ID, outcome, who asked) for each answer. Never the value, never the provider's response.
"""
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

ALLOWLIST_PATH = Path(__file__).resolve().parent / 'data' / 'secrets_validation_allowlist.json'
LEDGER = 'secrets-validate'


@lru_cache(maxsize=1)
def allowlist():
    """The reviewed allow-list: ``{'kingfisher_versions': {version: rule_bundle_sha256}, 'rules': {rule_id: {version: sha256}},
    'helpers': [rule_id]}``."""
    return json.loads(ALLOWLIST_PATH.read_text())


_VERSION = re.compile(r'\d+\.\d+\.\d+')


def _version_key(version):
    return tuple(int(p) for p in version.split('.'))


def reviewed_versions():
    """The Kingfisher versions the allow-list was reviewed for, oldest first."""
    return sorted(allowlist()['kingfisher_versions'], key=_version_key)


def version_of(text):
    """The ``x.y.z`` in a reported Kingfisher version (``'2.20.0'``, ``'kingfisher 2.20.0'``), or ``''``."""
    found = _VERSION.search(text) if isinstance(text, str) else None
    return found.group(0) if found else ''


def pinned_version():
    """The Kingfisher the pinned Sentinel image ships (``cveFeed.software``), ``''`` when it is not listed."""
    from cveFeed import software
    return next((version_of(t.get('version')) for t in software.TOOLS if t.get('key') == 'kingfisher'), '')


def builtin_reported_version():
    """The Kingfisher version the built-in scanner last reported (``info.tool_versions``), ``''`` when there is no built-in scanner or it reports none."""
    from agentapi import builtin_scanner
    agent = builtin_scanner.builtin_agent()
    versions = ((agent.info or {}).get('tool_versions') if agent is not None else None) or {}
    return version_of(versions.get('kingfisher')) if isinstance(versions, dict) else ''


def validate_version(reported=None):
    """The ``validate_kingfisher`` of a validating task: the version the built-in scanner reports when it is a reviewed one (so a scanner still on
    an older reviewed version keeps validating), else the pinned Sentinel's when it is reviewed, else the newest reviewed version. A scanner whose
    Kingfisher is not the one named detects only (the Sentinel compares the two), so an unreviewed version never validates."""
    reviewed = reviewed_versions()
    reported = builtin_reported_version() if reported is None else version_of(reported)
    if reported in reviewed:
        return reported
    pinned = pinned_version()
    return pinned if pinned in reviewed else reviewed[-1]


def rule_ids():
    """The rules an older Sentinel's validating pass loads (contract 11 and before: ``validate_rules``): the reviewed ones and the helpers whose
    captures they read. A Sentinel of contract 12 validates every rule that has a validator and does not read the list."""
    data = allowlist()
    return sorted(data['rules']) + sorted(data.get('helpers') or ())


def validator_block(yaml_text, rule_id):
    """The text of ``rule_id``'s ``validation:`` block in a Kingfisher rules file, exactly as written (indentation included), ``''`` when the rule has
    none, ``None`` when the rule is not in the file. Line based on purpose: the hash is of what a reviewer read, not of a parsed form."""
    lines = yaml_text.split('\n')
    start = next((i for i, line in enumerate(lines) if line == f'  id: {rule_id}'), None)
    if start is None:
        return None
    for j in range(start + 1, len(lines)):
        line = lines[j]
        if line.startswith('- ') or (line and not line.startswith(' ')):
            return ''  # the next rule, or the end of the list: no validator
        if line.startswith('  validation:'):
            k = j + 1
            while k < len(lines) and (lines[k].startswith('   ') or lines[k] == ''):
                k += 1
            return '\n'.join(lines[j:k]).rstrip('\n') + '\n'
    return ''


def validator_hash(yaml_text, rule_id):
    block = validator_block(yaml_text, rule_id)
    return hashlib.sha256(block.encode()).hexdigest() if block else block


# ----------------------------------------------------------------------------- who and where

def bounty_project(project_id):
    """Whether ``project_id`` has a bug bounty engagement of any status: its targets are a third party's, so it never validates."""
    from cveFeed.models import BountyEngagement
    return BountyEngagement.objects.filter(project_id=project_id).exists()


def enabled_for(project_id):
    """Whether the project validates: every project does, except one with a bug bounty engagement."""
    return not bounty_project(project_id)


def blocked_reason(project_id):
    """Why the project cannot validate, in words for the page (``''`` when it can)."""
    if bounty_project(project_id):
        return 'this project has a bug bounty engagement: its targets are a third party\'s, so found credentials are never used'
    return ''


# ----------------------------------------------------------------------------- the scan side

def _unchecked_hosts(project_id, hosts):
    """The hosts of ``hosts`` that serve a secret no check has answered yet (a custom rule's secret never validates, so it does not count)."""
    from cveFeed.models import SecretOccurrence
    out = set()
    rows = (SecretOccurrence.objects.filter(project_id=project_id, host__in=[h.lower() for h in hosts], retired_at__isnull=True,
                                            finding__validated_at__isnull=True).values_list('host', 'rule_id'))
    for host, rule_id in rows:
        if not str(rule_id or '').startswith('custom.'):
            out.add(host)
    return out


def plan(project_id, hosts, available=True, force=False, gate=None):
    """``(validate, hosts)``: whether a ``secrets_scan`` batch of ``hosts`` carries ``validate: true``, and the hosts it validates. Every host that
    passes the gate, unless (without ``force``, a person's "Validate now" or the update's re-check) it was validated within ``ttl('secrets-validate')``
    and serves no secret a check has not answered yet. False when the project never validates or no scanner can take it."""
    if not hosts or not available or not enabled_for(project_id):
        return False, []
    from cveFeed import ledger
    from cveFeed.bounty_gate import Gate
    gate = gate or Gate()
    allowed = [h for h in hosts if not gate.refusal(project_id, h)]
    if not force and allowed:
        unchecked = _unchecked_hosts(project_id, allowed)
        fresh = ledger.fresh(LEDGER, allowed, project_id)
        allowed = [h for h in allowed if h.lower() in unchecked or ledger._norm(h) not in fresh]
    return bool(allowed), allowed


def target_fields(validate):
    """The validation half of a ``secrets_scan`` target."""
    if not validate:
        return {'validate': False, 'validate_rules': [], 'validate_kingfisher': None}
    return {'validate': True, 'validate_rules': rule_ids()[:20], 'validate_kingfisher': validate_version()}


def audit_requested(project, hosts, user=None):
    from tenancy import audit
    audit.record(user, 'secrets.validation.requested', project.slug, org=project.org_id, project=project.slug, hosts=len(hosts),
                 requested_by=requested_by(user))


def requested_by(user=None):
    """Who a validation answers to in the call log: the person who pressed "Validate now", else ``'automatic check'`` (the default)."""
    if user is not None:
        return getattr(user, 'username', '') or f'user #{user.pk}'
    return 'automatic check'


def audit_result(project, row, rule_id, outcome, user=None):
    """One line of the call log: project, secret (its inventory ID, never the value), provider, rule, outcome, time (the audit row's) and who asked."""
    from tenancy import audit
    audit.record(user, 'secrets.validation.result', f'secret #{row.pk}', org=project.org_id, project=project.slug, secret_id=row.pk,
                 provider=row.provider, rule_id=rule_id, outcome=outcome, requested_by=requested_by(user))


def ran_reviewed_version(target, result):
    """Whether the Kingfisher a ``secrets_scan`` result reports (``stats.kingfisher_version``) is a reviewed version. A Sentinel validates on the
    version the task named or on its own image's pin; a result from any version nobody reviewed keeps no validation outcome."""
    ran = version_of(((result or {}).get('stats') or {}).get('kingfisher_version'))
    return bool(ran) and ran in reviewed_versions()


def allowed_outcome(rule_id, outcome, validating):
    """The validation outcome the server keeps for a finding: Kingfisher's outcome for any of its own rules of a task that was told to validate
    and ran a reviewed version; anything else (a custom rule, a Sentinel that validated on its own) is ``not_attempted``."""
    from cveFeed.secrets_catalog import OUTCOMES
    if not validating or outcome not in OUTCOMES or str(rule_id or '').startswith('custom.'):
        return 'not_attempted'
    return outcome
