"""THE one gate for a connected source's credential (``cveFeed.sources``, a ``source_scan`` task) on its way to a Sentinel that is not the built-in scanner.

A source scan that needs a credential (a GitHub App installation, an S3 role, a token, a SAS, a service account) names it by reference
(``SentinelTask.secret_ref`` ``srccred:<source id>``, ``cveFeed.source_scan.ref_for``), never by value, and the Sentinel that holds the task reads it once
through ``POST sentinel/tasks/<id>/secret`` (``sentinel_broker.read_secret``), answered ``{source_credential: {...}}``. The built-in scanner may do so when
its image reads secrets, as always. Any other Sentinel may do so when every one of these holds (``decision``), checked wherever such a task is offered,
claimed, counted or read:

* the task is a ``source_scan`` and the reference names a connected source;
* the Sentinel has no problem (active, unrevoked, a sentinel scope token that is not read only);
* its client runs result contract ``source_scan`` was added in (14) or later: such a client reads the credential through the secure read only when its
  task says ``credential: true``, keeps it in memory for that one run, and never writes it down (cvENGINE-sentinel ``client/source_scan.py``);
* the source exists, belongs to the task's project, still holds a credential and has not expired;
* and, checked first by ``SentinelEff.refusal``, the project is in the Sentinel's scope and its capability policy allows ``source_scan``. Only an admin of the
  project, its organization or the instance can enroll a Sentinel (``sentinel_broker.generate_enrollment``), so a Sentinel whose scope reaches the project
  was put there by someone who may connect its sources.

Nothing here reads, decrypts or mints a value: only the source's plain columns.
"""
from django.db.models import Q

KIND = 'source_scan'  # cveFeed.source_scan.KIND
REF_PREFIX = 'srccred:'  # mirrors cveFeed.source_scan.REF_PREFIX
LIVE_STATUSES = ('connected', 'pending')
MINTED = ('github_app', 'aws_role')  # minted per task from the stored installation or role: no stored token to have been deleted

# Why a Sentinel that is not the built-in scanner is not given a connected source's credential, with the plain sentence for it. The order is the order a
# reader should act on it.
REASONS = {
    'source_client_outdated': 'the Sentinel is too old to read a connected source\'s credential (update it to result contract 14 or later)',
    'source_no_credential': 'the connected source has no credential any more (connect it again)',
    'source_expired': 'the connected source\'s credential has expired (connect it again)',
    'source_gone': 'the connected source no longer exists',
    'source_wrong_project': 'the connected source belongs to another project',
    'source_wrong_kind': 'only a source scan carries a connected source\'s credential',
    'source_sentinel_unusable': 'the Sentinel cannot be given work now',
}
NONE_ORDER = ('source_client_outdated', 'source_no_credential', 'source_expired', 'source_gone')


def is_ref(ref):
    return isinstance(ref, str) and ref.startswith(REF_PREFIX)


def source_id(ref):
    tail = ref[len(REF_PREFIX):] if is_ref(ref) else ''
    return int(tail) if tail.isdigit() and len(tail) <= 18 else None


def _row(pk):
    from cveFeed.models import SourceConnection
    return (SourceConnection.objects.filter(pk=pk).values('project_id', 'status', 'auth', 'token_deleted_at', 'expires_at').first()
            if pk is not None else None)


def contract_ok(eff):
    """Whether the Sentinel's client declared a result contract that runs ``source_scan`` (``sentinel_contract.can_run``)."""
    from agentapi import sentinel_contract
    info = eff.agent.info if isinstance(eff.agent.info, dict) else {}
    return sentinel_contract.can_run(info.get('contract_version'), KIND)


def sentinel_ready(eff):
    """``(True, '')`` when ``eff`` (``sentinel_broker.SentinelEff`` of a Sentinel that is not the built-in scanner) may as such be sent a connected
    source's credential, not yet for a given task: the part of ``decision`` that does not depend on the source."""
    if eff.problem:
        return False, 'source_sentinel_unusable'
    token = eff.agent.token
    if token.revoked or token.read_only or token.scope != 'sentinel':
        return False, 'source_sentinel_unusable'
    if not contract_ok(eff):
        return False, 'source_client_outdated'
    return True, ''


def decision(eff, kind, ref, project_id, now=None):
    """``(True, '')`` when ``eff`` may be sent the credential of the connected source ``ref`` names for a task of ``kind`` in project ``project_id``,
    else ``(False, reason)`` (``REASONS``). The built-in scanner: when its image reads secrets (``SentinelEff.reads_secrets``), as always."""
    from django.utils import timezone
    if not is_ref(ref) or kind != KIND:
        return False, 'source_wrong_kind'
    if eff.builtin:
        if eff.problem:
            return False, 'source_sentinel_unusable'
        return (True, '') if eff.reads_secrets else (False, 'source_client_outdated')
    ready = sentinel_ready(eff)
    if not ready[0]:
        return ready
    row = _row(source_id(ref))
    if row is None:
        return False, 'source_gone'
    if row['project_id'] != project_id:
        return False, 'source_wrong_project'
    if row['status'] not in LIVE_STATUSES or (row['auth'] not in MINTED and row['token_deleted_at'] is not None):
        return False, 'source_no_credential'
    if row['expires_at'] is not None and row['expires_at'] <= (now or timezone.now()):
        return False, 'source_expired'
    return True, ''


def offer_q(eff):
    """The ``SentinelTask`` filter of the source scans with a credential a Sentinel that is not the built-in scanner may be offered at all
    (``SentinelEff.secret_filter``), in SQL. ``refusal`` (scope, capability policy) and ``decision`` still check every task where it is taken. ``None``
    when it may be sent none."""
    if eff.builtin or KIND not in eff.caps or not sentinel_ready(eff)[0]:
        return None
    return Q(kind=KIND, secret_ref__startswith=REF_PREFIX)


def none_answer(reasons):
    """``{'reason', 'message'}`` for a source scan with a credential when every Sentinel live for it is refused the credential (``reasons``: codes of
    ``decision``), or ``None`` when none of them is a reason a reader can act on here."""
    codes = set(reasons)
    for code in NONE_ORDER:
        if code in codes:
            return {'reason': code, 'message': REASONS[code]}
    return None
