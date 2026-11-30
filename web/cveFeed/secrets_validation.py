"""Opt-in validation of exposed secrets: read-only identity checks of the credentials a scan found (docs/SECRETS-PLAN.md 5.2 and 5.3).

Off by default, with three locks, all of which must open for a secret to be checked:

1. **The project opted in.** Only an Org Admin or an App Admin may switch it on, and only by accepting ``ATTESTATION`` word for word; who did, when,
   and the text are stored on ``ProjectSettings`` and written to the audit log (``secrets.validation.enabled`` and ``.disabled``).
2. **The gates.** A project with any bug bounty engagement never validates, whatever its confirmation (program rules forbid using found credentials,
   and cvENGINE cannot read a program's exceptions reliably). Each host must also pass ``bounty_gate.Gate.refusal``.
3. **The allow-list.** Only the Kingfisher rules in ``data/secrets_validation_allowlist.json`` are run with their validator, only on a Kingfisher
   version whose validation code and rule bundle a person reviewed (``kingfisher_versions``), and only while the sha256 of each rule's validation
   block in every one of those bundles is the one a person reviewed (``tests.test_secrets_validation`` recomputes them in CI from each attested
   bundle). More than one version is listed so a scanner that has not updated yet keeps validating: a task names the version the built-in
   scanner reports (``validate_kingfisher``) when it is a reviewed one, and a scanner on any other version detects only.

Validation happens in the built-in scanner only, at detection time, while it holds the value: a ``secrets_scan`` task that carries
``validate: true`` is never offered to another Sentinel (``agentapi.sentinel_broker``), and the scanner runs a second Kingfisher pass over the same
files with the allow-listed rules only. The value never comes back to be stored. Each host is validated at most once per ``ttl('secrets-validate')``
(7 days); the scanner cannot fingerprint a value the way the inventory does (it has no install key), so the limit is per host, not per secret.

Since docs/KINGFISHER-PLAN.md phase A, four more rules hold:

* **Off unless a person decided.** A project where nobody has switched validation on or off follows ``DEFAULT_ON`` (False: counsel's view of
  2026-11-29 is that validation stays opt-in per project). A person's choice always wins.
* **Never a publishable key.** A rule whose catalogue class is P (a browser key: Google or Firebase web keys, Stripe ``pk_``, Mapbox ``pk.``) is
  never loaded for validation and never keeps an outcome, even if the allow-list named it.
* **A kill switch per provider.** The instance setting ``secrets_check_<provider>`` (``cveFeed.tunables``, on by default) set to 0 takes that
  provider's rules out of every validating pass at once.
* **One call per credential.** A host is validated only while it serves an allow-listed secret no validation has checked yet (or nothing has
  been validated there yet), and the pass loads only the rules of such secrets. A secret checked once is not sent again on a schedule; a
  person's "Validate now" is the one re-check.

Audit lines: ``secrets.validation.requested`` (project, hosts, rules) for each validating task and ``secrets.validation.result`` (project, inventory
ID, provider, rule ID, outcome, who asked) for each answer: the call log. Never the value, never the provider's response.
"""
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

ALLOWLIST_PATH = Path(__file__).resolve().parent / 'data' / 'secrets_validation_allowlist.json'
LEDGER = 'secrets-validate'
DEFAULT_ON = False  # the setting of a project where nobody has switched validation on or off (docs/KINGFISHER-PLAN.md A2); the owner may flip it
SWITCH_PREFIX = 'secrets_check_'  # the instance kill switch of a provider: cveFeed.tunables ``secrets_check_<provider>``, 1 on (default), 0 off
ATTESTATION = ('The targets of this project and the cloud and SaaS accounts behind them are ours, and we authorise read-only credential checks '
               'against them.')


@lru_cache(maxsize=1)
def allowlist():
    """The reviewed allow-list: ``{'kingfisher_versions': {version: rule_bundle_sha256}, 'rules': {rule_id: sha256}, 'helpers': [rule_id]}``."""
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


def publishable(rule_id):
    """Whether ``rule_id`` finds a publishable key (catalogue class P, a browser key meant to be embedded): such a key is never validated."""
    from cveFeed.secrets_catalog import classify
    return classify(rule_id, '').klass == 'P'


def provider_of(rule_id):
    """The provider an allow-listed rule validates against (``providers`` in the allow-list), ``''`` for any other rule."""
    return (allowlist().get('providers') or {}).get(rule_id, '')


def provider_on(provider):
    """Whether the instance kill switch of ``provider`` lets its rules validate (``tunables`` ``secrets_check_<provider>``, on by default)."""
    from cveFeed import tunables
    return bool(provider) and f'{SWITCH_PREFIX}{provider}' in tunables.BY_KEY and bool(tunables.value(f'{SWITCH_PREFIX}{provider}', 1))


def switched_off():
    """The providers whose kill switch is off now, sorted."""
    return sorted({p for p in (allowlist().get('providers') or {}).values() if not provider_on(p)})


def active_rules():
    """The allow-listed rules that may validate now: listed, not a publishable key, with a provider whose kill switch is on."""
    return sorted(r for r in allowlist()['rules'] if not publishable(r) and provider_on(provider_of(r)))


def rule_ids(rules=None):
    """The rules a validating pass loads: the active allow-listed ones (or those of ``rules`` that are active) and the helpers whose captures they
    read."""
    active = active_rules()
    chosen = [r for r in active if rules is None or r in rules]
    # the one helper (the AWS secret key) feeds the AWS key ID's validator only: loaded when that rule is
    helpers = sorted(allowlist().get('helpers') or ()) if 'betterleaks.aws-access-token' in chosen else []
    return sorted(chosen) + helpers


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


# ----------------------------------------------------------------------------- the project switch

def settings_row(project_id):
    from cveFeed.models import ProjectSettings
    return ProjectSettings.objects.filter(project_id=project_id).first()


def bounty_project(project_id):
    """Whether ``project_id`` has a bug bounty engagement of any status: such a project never validates."""
    from cveFeed.models import BountyEngagement
    return BountyEngagement.objects.filter(project_id=project_id).exists()


def decided(row):
    """Whether a person has switched validation on or off for the project of ``row`` (its ``ProjectSettings``): the time of the choice is set."""
    return bool(row is not None and row.secrets_validation_at is not None)


def project_setting(row):
    """The project's validation setting: a person's choice when there is one, else ``DEFAULT_ON``."""
    return bool(row.secrets_validation) if decided(row) else bool(DEFAULT_ON)


def enabled_for(project_id):
    """Whether locks 1 and 2 (the project half) are open: the project opted in (or follows ``DEFAULT_ON``) and has no bug bounty engagement."""
    return project_setting(settings_row(project_id)) and not bounty_project(project_id)


def blocked_reason(project_id):
    """Why the project cannot validate now, in words for the page (``''`` when it can)."""
    if bounty_project(project_id):
        return 'this project has a bug bounty engagement: found credentials are never used in a bounty project'
    if not project_setting(settings_row(project_id)):
        return 'secret validation is off for this project'
    if not active_rules():
        return 'every provider\'s secret check is switched off on this server'
    return ''


def can_switch(user, project):
    """Only an Org Admin of the project's organization or an App Admin may switch validation on or off."""
    from tenancy import roles
    return bool(user and user.is_authenticated) and (user.is_superuser or (project.org_id is not None and roles.can_manage_org(user, project.org_id)))


class SwitchError(ValueError):
    pass


def switch(project, user, on, attestation=''):
    """Turn validation on (``attestation`` must be ``ATTESTATION`` exactly) or off, record who and when, and write the audit line. Raises
    ``SwitchError`` with the reason when it may not."""
    from django.utils import timezone

    from cveFeed.models import ProjectSettings
    from tenancy import audit
    if not can_switch(user, project):
        raise SwitchError('only an Org Admin of this organization or an App Admin can change secret validation')
    if on and bounty_project(project.pk):
        raise SwitchError('this project has a bug bounty engagement: secret validation cannot be switched on')
    if on and (attestation or '').strip() != ATTESTATION:
        raise SwitchError('switching secret validation on needs the attestation, accepted word for word')
    row, _ = ProjectSettings.objects.get_or_create(project=project)
    row.secrets_validation = bool(on)
    row.secrets_validation_by, row.secrets_validation_at = user, timezone.now()
    row.secrets_validation_attestation = ATTESTATION if on else ''
    row.updated_by = user
    row.save()
    audit.record(user, 'secrets.validation.enabled' if on else 'secrets.validation.disabled', project.slug, org=project.org_id,
                 project=project.slug, **({'attestation': ATTESTATION} if on else {}))
    return row


# ----------------------------------------------------------------------------- the scan side

def _host_rules(project_id, hosts):
    """``{host: (checked, unchecked)}``: per host, the active allow-listed rules of the secrets it serves now that a validation already checked,
    and of those none has. A secret counts under every active rule that found it (an AWS pair under the key ID's rule)."""
    from cveFeed.models import SecretOccurrence
    active = set(active_rules())
    out = {}
    rows = (SecretOccurrence.objects.filter(project_id=project_id, host__in=[h.lower() for h in hosts], retired_at__isnull=True)
            .values_list('host', 'finding__rule_ids', 'finding__validated_at'))
    for host, rules, checked_at in rows:
        mine = {r for r in rules or () if r in active}
        if 'betterleaks.aws-secret-access-key' in (rules or ()) and 'betterleaks.aws-access-token' in active:
            mine.add('betterleaks.aws-access-token')  # the pair is validated through the key ID's rule
        checked, unchecked = out.setdefault(host, (set(), set()))
        (checked if checked_at else unchecked).update(mine)
    return out


def plan(project_id, hosts, builtin_available, force=False, gate=None):
    """``(validate, hosts)``: whether a ``secrets_scan`` batch of ``hosts`` may carry ``validate: true``, and the hosts it validates (the gate's
    survivors that still need it). False when the project is not opted in, no provider's check is switched on, the built-in scanner cannot take
    it, or no host is left. Without ``force`` (a person's "Validate now") a host is left out when every allow-listed secret it serves was checked
    already, and a host that serves none is validated at most once per ``ttl('secrets-validate')`` (a new secret is then checked at first sight)."""
    if not hosts or not builtin_available or not enabled_for(project_id) or not active_rules():
        return False, []
    from cveFeed import ledger
    from cveFeed.bounty_gate import Gate
    gate = gate or Gate()
    allowed = [h for h in hosts if not gate.refusal(project_id, h)]
    if not force and allowed:
        per_host = _host_rules(project_id, allowed)
        fresh = ledger.fresh(LEDGER, allowed, project_id)
        keep = []
        for h in allowed:
            checked, unchecked = per_host.get(h.lower(), (set(), set()))
            if unchecked or (not checked and ledger._norm(h) not in fresh):
                keep.append(h)
        allowed = keep
    return bool(allowed), allowed


def batch_rules(project_id, hosts, force=False):
    """The allow-listed rules a validating task of ``hosts`` loads: every active rule when one host has no checked secret yet (first sight) or a
    person asked; otherwise only the rules of the secrets no validation has checked, so a checked secret is not sent again."""
    if force:
        return None
    per_host = _host_rules(project_id, hosts)
    wanted = set()
    for h in hosts:
        checked, unchecked = per_host.get(h.lower(), (set(), set()))
        if not checked and not unchecked:
            return None
        wanted |= unchecked
    return wanted


def target_fields(validate, rules=None):
    """The validation half of a ``secrets_scan`` target. ``rules`` narrows the pass to those allow-listed rules (``batch_rules``); None loads
    every active one. A pass left with no rule does not validate."""
    loaded = rule_ids(rules) if validate else []
    if not loaded:
        return {'validate': False, 'validate_rules': [], 'validate_kingfisher': None}
    return {'validate': True, 'validate_rules': loaded, 'validate_kingfisher': validate_version()}


def audit_requested(project, hosts, user=None, rules=None):
    from tenancy import audit
    audit.record(user, 'secrets.validation.requested', project.slug, org=project.org_id, project=project.slug, hosts=len(hosts),
                 rules=sorted(rules if rules is not None else active_rules()))


def requested_by(project_id, user=None):
    """Who a validation answers to in the call log: the person who pressed "Validate now", else the person who switched the project on, else
    ``'default setting'`` (the project follows ``DEFAULT_ON``)."""
    if user is not None:
        return getattr(user, 'username', '') or f'user #{user.pk}'
    row = settings_row(project_id)
    if decided(row) and row.secrets_validation_by is not None:
        return row.secrets_validation_by.username
    return 'default setting'


def audit_result(project, row, rule_id, outcome, user=None):
    """One line of the call log: project, secret (its inventory ID, never the value), provider, rule, outcome, time (the audit row's) and who asked."""
    from tenancy import audit
    audit.record(user, 'secrets.validation.result', f'secret #{row.pk}', org=project.org_id, project=project.slug, secret_id=row.pk,
                 provider=provider_of(rule_id), rule_id=rule_id, outcome=outcome, requested_by=requested_by(project.pk, user))


def ran_reviewed_version(target, result):
    """Whether the Kingfisher a ``secrets_scan`` result reports (``stats.kingfisher_version``) is the reviewed version the task named. The Sentinel
    validates only on that version; a result that says otherwise (an older client, a changed binary) keeps no validation outcome."""
    named = (target or {}).get('validate_kingfisher')
    ran = version_of(((result or {}).get('stats') or {}).get('kingfisher_version'))
    return bool(ran) and ran == named and ran in reviewed_versions()


def allowed_outcome(rule_id, outcome, validating):
    """The validation outcome the server keeps for a finding: Kingfisher's outcome only for an allow-listed rule of a task that was told to validate;
    anything else (a Sentinel that validated on its own, a rule not on the list) is ``not_attempted``."""
    from cveFeed.secrets_catalog import OUTCOMES
    if not validating or rule_id not in allowlist()['rules'] or outcome not in OUTCOMES:
        return 'not_attempted'
    if publishable(rule_id) or not provider_on(provider_of(rule_id)):
        return 'not_attempted'  # a browser key is never validated; a provider switched off keeps no answer, whatever arrives
    return outcome
