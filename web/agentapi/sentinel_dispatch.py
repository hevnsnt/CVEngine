"""Dispatch: the one branch the scan pipeline takes before a stage needs a scanner. Every kind has its work done by a Sentinel and nothing else (a kind
never runs on this server, ``NEVER_LOCAL``; ``CVENGINE_LOCAL_FALLBACK`` is ignored since 1.4), so with no Sentinel able to take the work, or none that finished
it, the stage waits (``resources.ScannerUnavailable``) and its targets stay due.

For each stage the pipeline asks here: is there a live, eligible Sentinel for this project with free capacity and the right capability? If so a
``SentinelTask`` is created and this module waits for it to finish, under three budgets: a claim timeout (``_claim_timeout``) for any Sentinel to
pick the task up, a queue budget (``_queue_timeout``) while every live, eligible Sentinel is at its concurrency limit (a busy Sentinel is not a missing
one), and, once one has claimed it, the much longer completion timeout (``_dispatch_timeout``) counted from the claim. On success its typed, clipped
result is parsed into the shape the persistence functions read (``cveFeed.port_inventory.persist_inventory``, ``cveFeed.port_stage.persist_open_ports``,
or a reconstructed result line fed through the ``cveFeed.nuclei_scan._run_nuclei`` loop via its own ``stream`` seam). On timeout, failure or no Sentinel
the stage raises ``ScannerUnavailable`` and the targets stay due; nothing is recorded as done.

A stage that splits into several chunk tasks (nmap and naabu: 64 addresses each, the template passes: 64 targets each) sends them side by side
through ``dispatch_many``: a bounded window of chunk tasks, created up front and waited for in one poll loop, refilled as chunks finish
(``CVENGINE_STAGE_PARALLEL``, default 4; ``1`` is the serial loop). Each chunk is one task for one Sentinel, with the single-task wait above.
"""
import contextlib
import contextvars
import logging
import os
import re
import time

from cveFeed import result_cuts

MAX_ADDRESSES = 64  # kept equal to sentinel_broker.MAX_ADDRESSES: the most addresses one dispatched task names (a longer list goes in several)
DISPATCH_POLL_INTERVAL = 0.5  # seconds between checks while waiting for a dispatched task to finish


# The longest a stage waits for a Sentinel that has claimed its task, by kind: a Sentinel that keeps heartbeating a running task is
# doing the work, and a slow tool (a template pass over ten hosts, a full TLS audit) must not be given up on because a short fixed
# wall clock ran out. A Sentinel that stops heartbeating loses its lease on its own (``sentinel_broker.reap_expired``, five minutes) and
# the wait ends then, so the ceiling only bounds a Sentinel that is alive but never finishes. Every kind is here except those in
# ``scanner_state.NO_STAGE`` (no stage waits for them yet), which ``tests.test_sentinel_contract`` holds to.
# testssl: the Sentinel's limit is 900 s and nmap_udp's 1500 s (client/tools.py), and the wait is that and a minute to report; both were 600 and 900, so a run the
# Sentinel was still allowed to finish was given up on and its result discarded as late (tests.test_sentinel_time_limits holds the relation).
COMPLETION_CEILING = {'nmap': 900, 'naabu': 1020, 'nuclei_light': 900, 'nuclei_targeted': 1800, 'nuclei_deep': 3600, 'testssl': 1020,
                      'nmap_udp': 1560, 'wpscan': 1800, 'wpscan_thorough': 12 * 3600 + 600, 'openvas': 3600, 'discover': 1200, 'waf': 300, 'http_probe': 1500, 'dns_resolve': 300,
                      'secrets_scan': 1800, 'nmap_full': 1800, 'nmap_verify': 300, 'node2shell': 600, 'rdp_shot': 180, 'db_probe': 120, 'path_probe': 300,
                      'nuclei_validate': 600, 'alive_check': 900, 'bucket_check': 1800, 'vhost_probe': 1800, 'subdir_probe': 1800, 'supplier_check': 1800, 'hygiene_check': 1800, 'dangling_dns_check': 900, 'route_probe': 1800, 'route_probe_signed': 1800, 'page_read': 1260, 'identity_check': 1260, 'web_screenshot': 900, 'ssh_probe': 600, 'java_runtime': 1260, 'version_read': 1260, 'version_digest': 1260, 'version_rows': 1260,
                      'bbot_discovery': 6 * 3600 + 600}  # a streamed run: its own time limit (the target's timeout_seconds) decides, see sentinel_stream
# identity_check and page_read: no batch of theirs is bounded by one tool, so the wait is above the Sentinel's hard stop (watchdog 900 s + 300 s grace) and a minute: identity may run
# 200 DNS questions at 5 s and 50 certificates at 3 s (1150 s), a page read 540 s of reads and one read of up to 600 s (tests.test_sentinel_time_limits).
DEFAULT_CEILING = 900
PERSON_PRIORITY = 4  # a Sentinel task of a host run a person asked for (Rescan host): above fire (3), smoke (2), ice (1) and the planner (0)
# Added to a kind's ceiling for each target beyond the first (an address of a chunk, a template-pass target): a chunk of 64 addresses takes longer than one.
# Only the kinds that take a chunk of targets are listed; any other adds nothing.
PER_TARGET_SECONDS = {'nmap': 90, 'naabu': 150, 'nuclei_light': 20, 'nuclei_targeted': 30, 'nuclei_deep': 60, 'nuclei_validate': 15, 'ssh_probe': 75}  # ssh_probe: the host key and pre-authentication bypass checks, up to 75 s an endpoint (Sentinel 1.5.0)
# A Sentinel limits its own nmap run to min(3600, max(600, 90 x addresses)) seconds (client/tools.py) and its naabu run to max(900, 150 x addresses): the stage waits for at least as
# long, or it gives a chunk up while the Sentinel is still working and the late result is thrown away (``tests.test_sentinel_capacity`` pins the relation).
# The cap keeps the wait finite for a chunk of 64 addresses.
# naabu: the Sentinel's own limit is max(900, 150 x addresses) up to 3600 (cvengine_scanner.flags.TASK_LIMITS), and the wait adds 120 s to report: 1020 + 150 for each address beyond the first.
CEILING_CAP = {'nmap': 3600 + 300, 'naabu': 3600 + 120}
NAABU_CHUNK = 8  # a full-port scan of one address takes about 70 s at the default rate: 8 addresses fit well inside the Sentinel's limit (at most flags.hosts_per_task), 64 never could
DEFAULT_QUEUE_SECONDS = 300  # how long a stage waits for a free Sentinel slot when every live, eligible Sentinel is at its limit
DEFAULT_CLAIM_SECONDS = 120  # how long a stage waits for a Sentinel with a free slot to claim its task (CVENGINE_SENTINEL_CLAIM_TIMEOUT)
HOSTED_CLAIM_SECONDS = 30  # what the hosted setup wrote into that setting (``_saved_claim_timeout``)
WORKER_CLAIM_SECONDS = 8  # the same wait where the caller keeps its worker meanwhile (``_worker_claim_timeout``); ``HOSTED_CLAIM_SECONDS`` on a hosted server
CLAIM_RESERVE = 8  # seconds of a stage's wait kept for the Sentinels a task was held back from (``_claim_reserve``)
REAP_EVERY = 10  # seconds between checks for a Sentinel whose lease ran out while a stage waits


logger = logging.getLogger(__name__)

# ``CVENGINE_LOCAL_FALLBACK`` is ignored since 1.4: every kind below runs on a Sentinel only (``discover``, the internal ranges, is Sentinel-only by design).
# kinds with no local path at all: they wait for a scanner (docs/SECRETS-PLAN.md 6.1); one entry per line. Every contract kind but ``discover`` is here
NEVER_LOCAL = (
    'secrets_scan',
    'wpscan',
    'wpscan_thorough',
    'bbot_discovery',
    'rdp_shot',
    'testssl',
    'waf',
    'nuclei_light',
    'nuclei_targeted',
    'nuclei_deep',
    'nuclei_validate',
    'nmap',
    'naabu',
    'nmap_udp',
    'nmap_full',
    'nmap_verify',
    'path_probe',
    'db_probe',  # the credential-less database attempts: a Sentinel's, this server carries no database client
    'bucket_check',  # the storage requests: a Sentinel's, the server carries only the readers of what comes back
    'node2shell',  # the Brotli decoder check: the detector is vendored on the scanner only, this server carries no copy of it
    'dns_resolve',  # the discovery and retire-check name lookups (agentapi.probe_dispatch.try_dns_resolve): a Sentinel's resolver, never this server's
    'alive_check',  # the retire check's web and connect checks of a vanished name's last address (cveFeed.changes._remote_alive)
    'hygiene_check',  # the certificate, TLS and email-authentication reads (cveFeed.hygiene.run_hygiene): a Sentinel's, never this server's
    'dangling_dns_check',  # the zone-cut and control-request checks of baddns findings (cveFeed.dangling_dns.assess_all): a Sentinel's, never this server's
    'identity_check',  # name and certificate reads (cveFeed.hosting, domain_ownership, discovery.identity_names): a Sentinel's resolver, never this server's
    'web_screenshot',
    'page_read',  # a validation re-test's HEAD of a URL and re-read of a host's pages and scripts (cveFeed.validation): a Sentinel's, this server fetches nothing
    'openvas',  # the Greenbone scan: a Sentinel's own GVM stack, this server opens no GMP session (cveFeed.openvas_scan)
    'route_probe_signed',  # the web route check with a stored sign-in (cveFeed.auth_routes): the built-in scanner, or an external Sentinel the owner allowed
    'http_probe',  # the version and identity probes (cveFeed.probes): a Sentinel's requests, this server fetches no target page for them
    'route_probe',  # the anonymous web route check (cveFeed.route_auth): a Sentinel's requests
    'vhost_probe',  # the virtual host sweep (cveFeed.vhost_scan): a Sentinel's requests
    'subdir_probe',  # the subdirectory application sweep (cveFeed.subdir_apps): a Sentinel's requests
    'supplier_check',  # the supplier posture checks (cveFeed.supplier_scan): a Sentinel's requests, lookups and handshakes
    'ssh_probe',  # the read-only SSH inspection of ports known to speak SSH (cveFeed.ssh_scan): a Sentinel's sshamble run, this server carries no SSH tool
    'java_runtime',  # the Java runtime reads and the JDWP handshake (cveFeed.java_runtime): a Sentinel's requests, this server asks no target anything
    'version_read',  # the version source catalogue's GETs (cveFeed.version_sources): a Sentinel's requests, this server only parses the answers
    'version_digest',  # the same with a digest of a static asset (contract 8, cveFeed.edge_builds): a Sentinel's requests alone
    'version_rows',  # the same with only the named version rows of a status page (contract 9): a Sentinel's requests alone
    'discover',  # the internal-range discovery (cveFeed.internal_scan): an external Sentinel's by design, never this server's
    'source_scan',  # a connected source read by Kingfisher (cveFeed.source_scan): a Sentinel's, this server clones and downloads nothing
)
def builtin_scanner_enrolled():
    """Whether the built-in scanner is switched on and has enrolled at least once (one indexed query). Until it has, nothing waits for it: a host whose
    scanner image could not be pulled, or that has no App Admin yet, goes on scanning here as it always did."""
    from agentapi import builtin_scanner
    if not builtin_scanner.enabled():
        return False
    try:
        from agentapi.models import SentinelEnrollment
        return SentinelEnrollment.objects.filter(builtin=True, used_by_agent__isnull=False).exists()
    except Exception:  # noqa: BLE001 - a database that cannot be read: the scan that asks fails on its own, and nothing is held back here
        return False


ADDRESS_BUSY = 'the address was busy the whole time'  # not with whose scan: a scanner is shared, and the holder may be another organization
STAY_DUE = 'the targets stay due until a scanner can take the work'


def outcome_text(kind):
    """How a task that nobody finished ends: it never runs here, the targets stay due until a scanner can take the work."""
    return STAY_DUE


def scope_refused(reason):
    """Whether a Sentinel's hand-back reason says the target is outside the scope it may scan (``sentinel_broker.SCOPE_REFUSAL``)."""
    if not reason:
        return False
    import re
    from agentapi.sentinel_broker import SCOPE_REFUSAL
    return bool(re.search(SCOPE_REFUSAL, str(reason), re.I))


def _no_local(kind, why, waiting=False, note=True, no_scanner=False, public=''):
    """Where a stage found no Sentinel that took (or finished) ``kind``: ``ScannerUnavailable``, always. The kind never runs on this server, so the targets
    stay due and nothing is recorded as done. The scan running in this context is told it waited for ``kind`` (``scanner_wait.noted``): its hosts are
    queued again for when a scanner is back. A kind the hosted license-safe switch turns off (``cveFeed.license_safe``) is not noted: no scanner will
    ever take it, so queueing the hosts again would only repeat the wait; nor is a target a Sentinel refused as out of its scope (``note`` False).

    ``why`` is for the server log and an administrator: it may name Sentinels and hold their own words. ``public`` is the reason every member of the project
    may read: one of this server's own sentences, and what the stage, the scan, the host check and the API say."""
    from cveFeed import license_safe, scanner_wait
    from cvengine.resources import ScannerUnavailable
    # a kind the install turns off comes back only with a token: nothing waits for it (the token is read only for those kinds)
    if note and not (kind in license_safe.licensed_kinds() and kind in license_safe.denied_kinds()):
        scanner_wait.noted(kind)
    exc = ScannerUnavailable(kind, why, waiting=waiting, no_scanner=no_scanner)
    exc.public = public or exc.public
    scanner_wait.missed(kind, exc.public, retry=note)  # the stage in this context did not do this work: its row and its run say so
    raise exc


def _handed_back(reason):
    """Why a Sentinel handed a task back, for anybody: what its refusal code means (``sentinel_broker.REFUSAL_WORDS``), never its own words."""
    import re
    from agentapi.sentinel_broker import REFUSAL_WORDS
    code = re.search(r'refused \(([a-z_]+)\)', str(reason or ''))
    return REFUSAL_WORDS.get(code.group(1) if code else '', 'the scanner handed it back')


def _no_scanner(kind, project, capacity=None):
    """``_no_local`` for a stage that found no live, eligible Sentinel for ``kind`` in ``project``, saying why: ``OpenVAS is not enabled on any live Sentinel
    (off on CVEngine Scanner; Remote-1 has it but is offline)`` rather than a bare "no Sentinel is live". ``capacity`` is the ``capacity_state(..., why=True)``
    the caller already has. Always raises ``ScannerUnavailable``."""
    from agentapi import sentinel_broker
    if capacity is None or 'reason' not in capacity:
        capacity = sentinel_broker.capacity_state(project, kind, why=True)
    waiting = bool(capacity.get('waiting'))  # every Sentinel that can run it is busy: back-pressure, said without Sentinel names (the line is read by project members)
    _no_local(kind, (capacity.get('public') if waiting else capacity.get('message')) or 'no Sentinel is live for this project', waiting=waiting,
              no_scanner=True, public='every scanner that can do it was busy' if waiting else 'no scanner was available for it')


def _dispatch_timeout(kind=None, targets=0):
    """Seconds a stage waits for a dispatched Sentinel task to *finish* once a Sentinel has claimed it, before giving the work up (the
    targets stay due): ``COMPLETION_CEILING`` for the kind, plus ``PER_TARGET_SECONDS`` for each target beyond the first (so a chunk of many
    addresses is not held to the budget of one), and for OpenVAS the instance's own ``CVENGINE_OPENVAS_MAX_HOURS``.
    ``CVENGINE_SENTINEL_DISPATCH_TIMEOUT``, when set, replaces every ceiling with that one number (an operator who wants scans never to wait
    long, and the tests)."""
    raw = os.environ.get('CVENGINE_SENTINEL_DISPATCH_TIMEOUT')
    if raw:
        try:
            return max(1, int(raw))
        except ValueError:
            pass
    if kind == 'openvas':
        from cveFeed import openvas_scan
        return openvas_scan.max_hours() * 3600 + 600  # the task's own deadline, plus time to report
    base = COMPLETION_CEILING.get(kind, DEFAULT_CEILING)
    seconds = base + PER_TARGET_SECONDS.get(kind, 0) * max(0, int(targets or 0) - 1)
    return min(seconds, CEILING_CAP[kind]) if kind in CEILING_CAP else seconds


def _queue_timeout(kind=None):
    """CVENGINE_SENTINEL_QUEUE_TIMEOUT: seconds a stage waits for a free slot when every live, eligible Sentinel is at its concurrency limit (default
    300), before the work is given up (the targets stay due). It starts when the task is created and is separate from the claim budget (a Sentinel with a free
    slot) and the completion budget (counted from the claim)."""
    try:
        return max(1, int(os.environ.get('CVENGINE_SENTINEL_QUEUE_TIMEOUT', str(DEFAULT_QUEUE_SECONDS))))
    except ValueError:
        return DEFAULT_QUEUE_SECONDS


def budgets():
    """The dispatch budgets as one object, for the Sentinels page: what each wait is, in seconds."""
    return {'claim_seconds': _claim_timeout(), 'queue_seconds': _queue_timeout(),
            'completion_seconds': {kind: _dispatch_timeout(kind) for kind in COMPLETION_CEILING},
            'per_target_seconds': dict(PER_TARGET_SECONDS), 'lease_seconds': int(_run_lease_seconds())}


def _run_lease_seconds():
    from agentapi import sentinel_broker
    return sentinel_broker.RUN_LEASE.total_seconds()


def _hosted():
    return os.environ.get('CVENGINE_HOSTED', '').strip().lower() not in ('', '0', 'false', 'no', 'off')


def _saved_claim_timeout():
    """The seconds an owner saved as CVENGINE_SENTINEL_CLAIM_TIMEOUT, or None. ``HOSTED_CLAIM_SECONDS`` on a hosted server (``CVENGINE_HOSTED``) is nobody's
    choice: the Compose file of the hosted setup writes that number over whatever ``.env`` says. Any other number counts there too."""
    try:
        seconds = max(1, int(os.environ.get('CVENGINE_SENTINEL_CLAIM_TIMEOUT', '')))
    except ValueError:
        return None
    return None if _hosted() and seconds == HOSTED_CLAIM_SECONDS else seconds


def _claim_timeout():
    """Seconds a stage waits for *any* Sentinel to claim a dispatched task before giving up on it (the targets stay due), separate from the completion
    timeout above, which counts from the claim: CVENGINE_SENTINEL_CLAIM_TIMEOUT, default 120. Most tasks are claimed within seconds. The rest wait for a
    Sentinel that has a free slot on paper and does not ask for the kind for a while: its node is full, it holds tasks back until their address is free
    (up to 90 seconds), or the kind does not fit in its memory now. At 8 and at 30 seconds such tasks were given up by the thousand. With no live Sentinel
    nothing waits at all, and when the last one goes away the wait ends at the next look (``REAP_EVERY``)."""
    return _saved_claim_timeout() or DEFAULT_CLAIM_SECONDS


def _worker_claim_timeout():
    """``_claim_timeout`` for work that waits outside a stage run (``stage_runs.current()`` is None): the name lookups before a scan's stages, the sweeps and single
    checks between scans, and every stage when ``CVENGINE_ASYNC_STAGES`` is 0. Their Celery worker waits with them, and the workers that continue the scans are the
    same ones, so they wait as long as they did before the stages' wait grew: 8 seconds, 30 on a hosted server, and never longer than a stage. A number an owner
    saved counts here too."""
    window = _claim_timeout()
    return window if _saved_claim_timeout() else min(window, HOSTED_CLAIM_SECONDS if _hosted() else WORKER_CLAIM_SECONDS)


def _stop_of_this_scan():
    """A callable that says whether a person stopped the scan this work runs in (``resources.scan_context``) since now. Not the scan a task only names: a check of a
    finding names the scan that found it, and that one may have been stopped long ago. None outside a scan."""
    from cvengine import resources
    scan_id = resources.current_scan()
    if scan_id is None:
        return None
    from startScan.models import ScanHistory
    from cveFeed.discovery import ABORTED
    row = ScanHistory.objects.filter(pk=scan_id, scan_status=ABORTED)
    before = row.exists()
    return lambda: resources.abort_requested(scan_id) or (not before and row.exists())


def _claim_reserve():
    """The seconds the two rules on who may take a task first leave for the others (``sentinel_broker._stage_window`` and ``builtin_fallback_for``): the
    window an owner saved, else ``CLAIM_RESERVE``, so that the longer default window neither stretches a hold nor shortens the built-in scanner's."""
    return _saved_claim_timeout() or CLAIM_RESERVE


def any_scanner_for(project, kind, internal=False):
    from agentapi import sentinel_broker
    return sentinel_broker.any_scanner_for(project, kind, internal)


_WORK_NOUNS = ('check', 'checks', 'probe', 'probes', 'scan', 'sweep', 'reads', 'screenshot', 'screenshots', 'inspection', 'discovery', 'detection', 'resolution')


def work_words(kind):
    """How an activity line names the work of a task kind, in plain words: 'the database exposure probe', 'the OpenVAS scan'
    (``sentinel_policy.label``), never the kind's code name ('db_probe work')."""
    from agentapi import sentinel_policy
    label = sentinel_policy.label(kind)
    return f"the {label}{'' if label.split()[-1].lower() in _WORK_NOUNS else ' scan'}"


def _cap(text):
    return text[:1].upper() + text[1:]


def slots_busy(slots):
    """'all 4 Sentinel slots are busy', 'the only Sentinel slot is busy': never 'slot(s)'."""
    return 'the only Sentinel slot is busy' if slots == 1 else f'all {slots:,} Sentinel slots are busy'


def _label(host, ips):
    host = (host or '').strip()
    if host:
        return host
    n = len(ips or [])
    return f'{n} address{"es" if n != 1 else ""}' if n else 'its target'


TERMINAL = ('done', 'failed', 'expired')
STAGE_KINDS = ('nmap', 'naabu', 'nuclei_light', 'nuclei_targeted', 'nuclei_deep')  # the kinds a stage splits into chunk tasks (and so fans out)
DEFAULT_STAGE_PARALLEL = 4  # CVENGINE_STAGE_PARALLEL: the most chunk tasks one stage keeps in flight at once
REFILL_EVERY = 5  # seconds between looks for a Sentinel slot that freed up while a stage still has chunks to send
STOP_CHECK_EVERY = 2  # seconds between checks, while a fanned-out stage waits, for a stop or a global pause


_REAL_SLEEP = time.sleep


def _woken_by_redis():
    """Whether a wait here blocks on the Redis wake-up (``sentinel_notify``) rather than sleeping. Only with the real clock: a test, or the fake
    scanner (``tests.fake_scanner``), that drives the loop through its own ``time`` keeps its sleeps."""
    if time.sleep is not _REAL_SLEEP:
        return False
    from agentapi import sentinel_notify
    return sentinel_notify.client() is not None


def _poll_interval():
    """How long a wait sleeps before it looks again by itself: half a second when it polls, the safety interval
    (``CVENGINE_SENTINEL_WAKE_POLL_SECONDS``) when a Redis wake-up ends it as soon as a task changes."""
    if _woken_by_redis():
        from agentapi import sentinel_notify
        return float(sentinel_notify.safety_seconds())
    return DISPATCH_POLL_INTERVAL


def _wait(task_ids, seconds):
    """Wait up to ``seconds`` for one of ``task_ids`` to be claimed or to end: a ``BLPOP`` on their wake keys (``sentinel_notify``) with the real
    clock and Redis, else a plain sleep, as before."""
    if _woken_by_redis():
        if seconds > 0:
            from agentapi import sentinel_notify
            sentinel_notify.wait_tasks(task_ids, seconds, sleep=time.sleep)
        return
    time.sleep(max(0.0, seconds))


def stage_parallel():
    """CVENGINE_STAGE_PARALLEL: the hard ceiling on how many chunk tasks one scan stage keeps in flight across Sentinel slots (default 4).
    ``1`` is the serial behaviour of before this existed: one chunk task at a time, each waited for before the next is created. What an App Admin
    saved on Settings, configMaxxing wins over the environment and is read on every call (``cveFeed.tunables``)."""
    from cveFeed import tunables
    return max(1, int(tunables.value('stage_parallel', DEFAULT_STAGE_PARALLEL)))


def _refuse(project, kind, target, host, ips, scan=None):
    """Raise ``AddressExcluded`` (nothing is created, nothing is waited for) when the task names an address on the organization's do-not-scan list, or a host
    that resolves into it, or when the list could not be read (``agentapi.address_guard``: fails closed). The one dispatch-side check; every path that
    makes a task goes through ``_Dispatch``, and ``SentinelTask.save`` asks the same question for any other."""
    from agentapi import address_guard
    from cvengine.resources import AddressExcluded
    refusal = address_guard.dispatch_refusal(project, kind, target, host, ips, scan=scan)
    if refusal:
        raise AddressExcluded(kind, refusal)


def capacity_flags(secret_ref):
    """The ``capacity_state`` arguments that count the right slots for a task with ``secret_ref``: a\n    discovery's keys (``bbotkeys:``) go to the built-in scanner or a Sentinel that may be sent them (``bbot_keys``, the one gate ``sentinel_stream.key_delivery_decision``),\n    and a stored sign-in (``authcred:``) to the built-in scanner or an external Sentinel its owner allowed (``signin``, the one gate ``signin_delivery.decision``),
    and a connected source's credential (``srccred:``) the same way through its own gate (``source_delivery.decision``). Any other reference is the built-in scanner's alone."""
    if isinstance(secret_ref, str) and secret_ref.startswith('bbotkeys:'):
        return {'bbot_keys': True}
    from agentapi import signin_delivery, source_delivery
    if signin_delivery.is_ref(secret_ref):  # a stored sign-in: the built-in scanner, or an external Sentinel the owner allowed (``signin_delivery.decision``)
        return {'signin': secret_ref}
    if source_delivery.is_ref(secret_ref):  # a connected source's credential: the built-in scanner, or a Sentinel of contract 14 or later (``source_delivery.decision``)
        return {'signin': secret_ref}
    return {'builtin_only': bool(secret_ref), 'secret': bool(secret_ref)}


def person_priority(scan, priority):
    """``priority``, lifted to ``PERSON_PRIORITY`` for a stage of a host run a person asked for (``ScanHistory.initiated_by`` on a host pipeline run:
    Rescan host, the REST and MCP host assessment), so a Sentinel takes its tasks before the top-up's. A full discovery a person started is not
    lifted (it can hold many targets), nor a planner task (0)."""
    if not priority or scan is None or not getattr(scan, 'initiated_by_id', None):
        return priority
    from cveFeed.discovery import HOST_PIPELINE_TASK
    return max(priority, PERSON_PRIORITY) if HOST_PIPELINE_TASK in (getattr(scan, 'tasks', None) or []) else priority


def released_reason(task):
    """The reason a Sentinel gave when it handed ``task`` back (``sentinel_broker.release_reason``: the error after ``released by the Sentinel: ``),
    '' when it gave none, or None when the task was not ended by a release. A stage that reports a released task names this reason rather than a
    timeout, so a refusal (for example a scope check in front of the Sentinel) reads as what it was."""
    from agentapi import sentinel_broker
    error = (getattr(task, 'error', '') or '').strip()
    if getattr(task, 'status', '') != 'expired' or not error.startswith(sentinel_broker.RELEASED):
        return None
    return error[len(sentinel_broker.RELEASED):].lstrip(': ').strip()[:160]


CANCELED = 'the task was canceled: '  # how ``ScannerUnavailable.why`` starts for a task this server ended with a reason


def canceled_reason(task):
    """The reason this server gave when it ended ``task`` itself (``cancelled: ...``: a template that is held now, a refused address), or ''."""
    error = (getattr(task, 'error', '') or '').strip()
    return error[len('cancelled:'):].strip()[:200] if getattr(task, 'status', '') == 'expired' and error.startswith('cancelled:') else ''


class _Dispatch:
    """One dispatched SentinelTask and its wait: the state ``dispatch_or_none`` keeps for a single task, as an object, so a stage that sends
    several chunks at once (``dispatch_many``) can wait for all of them in one loop. ``step`` is one look at a freshly read task row."""

    target_busy = False  # its target stayed busy with another scan until the wait was over
    attempt = None  # the claim (``SentinelTask.attempts``) the completion clock belongs to: a task handed back and claimed again between two looks gets a new one
    plan, answered, reused, again, waiting = None, False, {}, (), ()  # what the once-a-day guard said (``agentapi.once_a_day``); a task that is waited for: nothing

    def __init__(self, project, kind, target, host, ips, scan, timeout, created_by, priority, internal, capacity, label=None, siblings=None,
                 secret_ref=None):
        from agentapi.models import SentinelTask
        from cveFeed import activity
        _refuse(project, kind, target, host, ips, scan)  # every task is made here: nothing is created for an address on the do-not-scan list
        priority = person_priority(scan, priority)
        from agentapi import once_a_day
        from cveFeed import safe_tools
        if isinstance(target, dict):
            target = {**target, **safe_tools.task_options(kind)}  # nothing as shipped: only what the owner of the server switched on. Before the plan: it is other work
        self.plan = once_a_day.plan(project, kind, target, ips, scan=scan, created_by=created_by, internal=internal, secret_ref=secret_ref,
                                    free=capacity.get('state') == 'free')
        target, ips = self.plan.target, self.plan.ips
        self.reused, self.again, self.waiting = self.plan.reused, self.plan.again, self.plan.waiting
        self.answered = self.plan.nothing_to_send  # no task is made: a stored result answers it, or it must wait
        self.project, self.kind, self.scan, self.internal = project, kind, scan, internal
        self.capacity_flags = capacity_flags(secret_ref)  # signed-in work: only the built-in scanner's slots count, and only it may take the task; a discovery's keys: the ones that may be sent them
        self.siblings = siblings  # a callable for a fanned-out chunk: the other chunk tasks of the same stage, which a slot of this one's waits on
        targets = len(ips or []) or len((target or {}).get('targets') or (target or {}).get('hosts') or []) if isinstance(target, dict) else len(ips or [])
        self.timeout = _dispatch_timeout(kind, targets) if timeout is None else timeout
        if self.answered:
            self._answer(project, scan, kind, host, label, ips)
            return
        self.task = SentinelTask.objects.create(project=project, scan=scan, kind=kind, target=target, host=(host or '')[:500],
                                                ips=list(ips or [])[:MAX_ADDRESSES], priority=priority, created_by=created_by,
                                                secret_ref=secret_ref)  # set at creation: a task that names a secret is offered only to a Sentinel that may read it
        once_a_day.opened(self.task, self.plan)
        self.label = label or _label(host, ips)
        self.busy = capacity['state'] == 'busy'
        what = work_words(kind)
        self.entry = activity.log('run_check', (f'Queued {what} for {self.label}: {slots_busy(capacity["slots"])}, so it waits for the next free one'
                                                if self.busy else f'Handed {what} for {self.label} to a Sentinel'),
                                  project=project, status='running', scan_id=getattr(scan, 'id', None), sentinel_task_id=self.task.pk,
                                  trace_id=self.task.trace_id)
        self.started = time.monotonic()
        self.queue_budget = _queue_timeout(kind)
        # While an external Sentinel is there for the kind the built-in scanner (the last resort) leaves the task alone for ``fallback_seconds``: the claim window then
        # covers that wait and one more claim window for the built-in one, never more than the queue budget (``sentinel_broker.builtin_fallback_for`` keeps it inside)
        hold = int(capacity.get('fallback_seconds') or 0)
        from agentapi import stage_runs
        window = _worker_claim_timeout() if stage_runs.current() is None else _claim_timeout()  # a caller that keeps its worker waits for the short one
        self.claim_deadline = self.started + (self.queue_budget if self.busy else min(self.queue_budget, hold + window) if hold else min(window, self.timeout))
        self.run_deadline = None  # set once a Sentinel holds the task: the completion budget counts from the claim, not from the queueing
        self.never_claimed = False
        self.vanished = False  # the last live Sentinel went away while the task waited
        self.stop_check = False  # a fanned-out chunk: a stop of its scan (or a pause) cancels it while it waits

    def _answer(self, project, scan, kind, host, label, ips):
        """The once-a-day guard (``agentapi.once_a_day``) made no task: this wait is over before it starts. Its result is the stored one, or, for work that must
        rest or is under way, none (``no_local`` then says the targets stay due). ``self.task`` is never saved and there is no activity line."""
        from agentapi.models import SentinelTask
        self.task = SentinelTask(project=project, scan=scan, kind=kind, status='expired' if self.plan.held else 'done')
        self.label, self.busy, self.entry = label or _label(host, ips), False, None
        self.started = self.claim_deadline = time.monotonic()
        self.queue_budget, self.run_deadline = _queue_timeout(kind), None
        self.never_claimed = self.vanished = self.stop_check = False

    @property
    def finished(self):
        return self.task.status in TERMINAL

    # --- a wait written down (agentapi.stage_runs): the budgets as wall-clock times, so another worker can keep them --------------------

    def state(self, key=None):
        """This wait as JSON, for a ``StageRun`` (``stage_runs``): what ``restore`` needs to go on keeping its budgets in another worker."""
        mono, wall = time.monotonic(), time.time()

        def at(value):
            return None if value is None else round(wall + (value - mono), 3)
        return {'key': key, 'id': self.task.pk, 'kind': self.kind, 'project_id': getattr(self.project, 'pk', self.project),
                'scan_id': getattr(self.scan, 'pk', None), 'internal': bool(self.internal), 'busy': self.busy, 'timeout': self.timeout,
                'label': self.label, 'entry': getattr(self.entry, 'pk', None), 'started': at(self.started), 'queue_budget': self.queue_budget,
                'claim_deadline': at(self.claim_deadline), 'run_deadline': at(self.run_deadline), 'never_claimed': self.never_claimed,
                'vanished': self.vanished, **({'target_busy': True} if self.target_busy else {}), 'attempt': self.attempt, 'stop_check': bool(getattr(self, 'stop_check', False)),
                'outage_credit': round(getattr(self, 'outage_credit', 0.0), 3),
                **({'reused': [[pk, items] for pk, items in self.reused.items()], 'again': list(self.again)} if self.reused else {}),
                **({'waiting': list(self.waiting)} if self.waiting else {})}

    @classmethod
    def restore(cls, state, siblings=None):
        """The wait ``state`` describes, with its task read afresh (``None`` when the row is gone). A task a Sentinel claimed whose completion
        clock had not started yet gets it from the time of the claim."""
        from agentapi.models import SentinelTask
        from cveFeed.models import AgentActivity
        task = SentinelTask._base_manager.filter(pk=state.get('id')).select_related('project', 'agent', 'scan').first()
        if task is None:
            return None
        mono, wall = time.monotonic(), time.time()

        def back(value):
            return None if value is None else mono + (float(value) - wall)
        self = cls.__new__(cls)
        self.task, self.kind, self.project, self.scan = task, state.get('kind') or task.kind, task.project, task.scan
        self.internal, self.busy, self.timeout = bool(state.get('internal')), bool(state.get('busy')), state.get('timeout') or _dispatch_timeout(task.kind)
        self.capacity_flags = capacity_flags(task.secret_ref)  # signed-in work, read from the row it was created with: a restored wait counts the same slots
        self.label = state.get('label') or _label(task.host, task.ips)
        self.entry = AgentActivity.objects.filter(pk=state['entry']).first() if state.get('entry') else None
        self.started = back(state.get('started')) or mono
        self.queue_budget = state.get('queue_budget') or _queue_timeout(task.kind)
        self.claim_deadline = back(state.get('claim_deadline')) or mono
        self.run_deadline = back(state.get('run_deadline'))
        self.attempt = state.get('attempt')
        if task.status in ('claimed', 'running') and task.claimed_at is not None and (self.run_deadline is None or self.attempt not in (None, task.attempts)):
            self.run_deadline = back(task.claimed_at.timestamp()) + self.timeout
            self.attempt = task.attempts
        # The budgets are wall-clock time minus an update's outage: while the server was down no Sentinel could report, so that time is not the Sentinel's.
        # What was credited already is written into the state, so a wait restored again is never credited twice.
        from cveFeed import scan_control
        began = state.get('started')
        self.outage_credit = float(state.get('outage_credit') or 0.0)
        extra = max(0.0, scan_control.outage_overlap(float(began)) - self.outage_credit) if began is not None else 0.0
        if extra:
            self.started += extra
            self.claim_deadline += extra
            if self.run_deadline is not None:
                self.run_deadline += extra
            self.outage_credit += extra
        self.never_claimed, self.vanished = bool(state.get('never_claimed')), bool(state.get('vanished'))
        self.target_busy = bool(state.get('target_busy'))
        self.siblings, self.stop_check = siblings, bool(state.get('stop_check'))
        self.plan, self.answered, self.reused = None, False, {pk: items for pk, items in state.get('reused') or ()}
        self.again, self.waiting = state.get('again') or (), state.get('waiting') or ()
        return self

    def step(self, now, no_sentinel_left=False):
        """Act on the task as it was just read: start the completion clock once it is claimed, and give it up (expire it, so the stage waits and the targets stay due)
        when the wait for a Sentinel or for its report ran out. Returns True once the task is over. ``no_sentinel_left`` is set by the loop
        after a reap that found no live, eligible Sentinel any more."""
        from agentapi import once_a_day, sentinel_broker
        task = self.task
        if task.status in TERMINAL:
            return True
        from agentapi import target_hold
        if task.status == 'queued' and self.run_deadline is not None and target_hold.mark_of(task):
            self.run_deadline = None  # it was handed back and is queued again: the completion clock starts with the next claim
        if no_sentinel_left and task.status == 'queued' and not target_hold.restarting(task, time.time()):
            self.never_claimed = self.vanished = True  # the last live Sentinel went away while the task waited: nothing will take it
            sentinel_broker.expire(task, f'no live Sentinel is left to take the task; {outcome_text(self.kind)}')
            return True
        if task.status in ('claimed', 'running') and (self.run_deadline is None or self.attempt not in (None, task.attempts)):
            self.run_deadline = now + self.timeout
        if task.status in ('claimed', 'running'):
            self.attempt = task.attempts
        if task.status == 'queued' and now >= self.claim_deadline:
            left = target_hold.seconds_left(task, time.time())
            if left is None and target_hold.busy_now(task):
                left = target_hold.seconds_left(task, time.time())
            if left:  # its target is busy, or its Sentinel stopped: it is not lost, it runs when the target is free (``target_hold``)
                self.claim_deadline = now + left
                return False
            if left is not None:
                self.never_claimed = self.target_busy = True
                once_a_day.dropped(task.pk)  # nobody tried it: the work is not at fault and does not rest
                sentinel_broker.expire(task, f'{target_hold.GAVE_UP}; {outcome_text(self.kind)}')
                return True
            others = [t.pk for t in self.siblings()] if self.siblings else []
            if (not self.busy and now < self.started + self.queue_budget
                    and sentinel_broker.capacity_state(self.project, self.kind, self.internal, exclude=[task.pk, *others],
                                                       **self.capacity_flags)['state'] == 'busy'):
                self.busy, self.claim_deadline = True, self.started + self.queue_budget  # another stage took the free slot first: wait for the next one
                return False
            hold = self._sibling_hold()
            if hold:
                self.claim_deadline = now + hold  # waiting behind its own stage's chunks, which are being worked: not a reason to give it up
                return False
            self.never_claimed = True
            sentinel_broker.expire(task, (f'no Sentinel slot freed up in time; {outcome_text(self.kind)}' if self.busy
                                          else f'no Sentinel claimed the task in time; {outcome_text(self.kind)}'))
            return True
        if self.run_deadline is not None and now >= self.run_deadline:
            sentinel_broker.expire(task, f'the dispatch wait timed out; {outcome_text(self.kind)}')
            return True
        return False

    def _sibling_hold(self):
        """Seconds this queued chunk task may keep waiting because the slots are held by other chunk tasks of its own stage that a Sentinel has
        claimed (they finish and free a slot), or 0 to give it up. A safety net, since the window is sized to the free slots and a stage normally
        has no chunk queued behind its own: never beyond the age at which the reaper would expire a queued task (``queued_ttl``, less two reap
        intervals), so this loop expires it, and says why, before the reaper does."""
        if not self.siblings or not any(t.status in ('claimed', 'running') for t in self.siblings()):
            return 0
        from agentapi import sentinel_broker
        from django.utils import timezone
        age = (timezone.now() - self.task.created_at).total_seconds()
        return max(0, min(self.queue_budget, sentinel_broker.queued_ttl(self.kind).total_seconds() - 2 * REAP_EVERY - age))

    def pause(self, now, interval=DISPATCH_POLL_INTERVAL):
        """Seconds to wait before the next look: ``interval`` (a plain sleep polls every half second; a wait woken through Redis passes
        ``_poll_interval()``), or less when a budget ends sooner."""
        horizon = self.run_deadline if self.run_deadline is not None else self.claim_deadline
        return min(interval, max(0.0, horizon - now))

    def settle(self):
        """Close the activity line of the task that is over, saying what became of it."""
        from cveFeed import activity
        task, kind, label, busy = self.task, work_words(self.kind), self.label, self.busy
        sentinel = task.agent.name if task.agent_id else None
        if task.status == 'done':
            activity.settle(self.entry, 'done', message=f'Sentinel {sentinel} finished {kind} for {label}' if sentinel
                            else f'A Sentinel finished {kind} for {label}', trace_id=task.trace_id)
        elif task.status == 'failed':
            reason = (task.error or (task.result or {}).get('error') or 'no reason given')[:180]
            activity.settle(self.entry, 'failed', message=(f'Sentinel {sentinel} reported that {kind} failed for {label}: {reason}' if sentinel
                            else f'A Sentinel reported that {kind} failed for {label}: {reason}'), trace_id=task.trace_id)
        else:  # no Sentinel took it, or one did and never reported back: the ending is true for the kind's policy (it ran here, or the targets stay due)
            ending = STAY_DUE
            stopped = canceled_reason(task)
            if stopped:  # this server ended it: that is the reason, not a missing Sentinel
                activity.settle(self.entry, 'expired', message=f'{_cap(kind)} for {label} was canceled: {stopped}; {ending}', trace_id=task.trace_id)
            elif self.target_busy:
                activity.settle(self.entry, 'waiting', message=f'{_cap(kind)} for {label} is waiting: {ADDRESS_BUSY}; {ending}',
                                trace_id=task.trace_id)
            elif self.never_claimed and not self.vanished:  # back-pressure: one calm line per scan (the same line again counts up), amber, never red
                scan_name = (self.scan.domain.name if getattr(self.scan, 'domain', None) else '') or label
                activity.settle_waiting(self.entry, f'{_cap(kind)} for {scan_name} is waiting for a free Sentinel slot; {ending}' if busy
                                        else f'{_cap(kind)} for {scan_name} is waiting for a Sentinel to pick it up; {ending}',
                                        scan_id=getattr(self.scan, 'id', None), trace_id=task.trace_id)
            elif self.never_claimed:
                activity.settle(self.entry, 'expired', message=f'No Sentinel picked up {kind} for {label} in time; {ending}', trace_id=task.trace_id)
            else:  # claimed, but not reported back before the completion timeout
                activity.settle(self.entry, 'expired', message=f'No Sentinel finished {kind} for {label} in time; {ending}',
                                trace_id=task.trace_id)

    def no_local(self):
        """What a task that is over and did not come back done means for the stage: ``ScannerUnavailable`` (nothing for one that did, or for internal work,
        which never had a local run), and the targets stay due."""
        task = self.task
        if task.status == 'done' and self.waiting and not self.internal:  # part of it is under way elsewhere or rests: the reader leaves those due
            from cveFeed import scanner_wait
            scanner_wait.noted(self.kind)
            scanner_wait.missed(self.kind, 'a part of it is under way in another run, or rests after it was not finished')
        if task.status == 'done' or self.internal:
            return
        if self.answered:  # the same work is under way, or rests after nobody finished it: back-pressure, asked again later
            _no_local(self.kind, self.plan.held, waiting=True, public=self.plan.held)
        released = released_reason(task)
        if task.status == 'failed':
            why, public = f'the Sentinel reported it failed: {(task.error or "no reason given")[:120]}', 'the scanner reported that it failed'
        elif released is not None:  # the Sentinel handed it back and said why: that is what the scan says, not a timeout
            why = f'the Sentinel handed it back: {released}' if released else 'the Sentinel handed it back without a reason'
            public = _handed_back(released)
        elif canceled_reason(task):
            why = public = f'{CANCELED}{canceled_reason(task)}'  # this server's own words
        elif self.target_busy:
            why = public = ADDRESS_BUSY
        else:
            why = f'the {"queue" if self.never_claimed else "Sentinel"} did not return a result in time'
            public = 'no scanner took it in time' if self.never_claimed else 'the scanner did not finish it in time'
        # a Sentinel that refused the target as outside the scope it may scan will refuse it again: the hosts are not queued again as waiting for a
        # scanner (that re-test would only be refused again, and again), they stay due for their own schedule
        _no_local(self.kind, why, waiting=self.never_claimed and not self.vanished and task.status != 'failed',  # it never got a slot: back-pressure
                  note=not scope_refused(released), no_scanner=self.vanished, public=public)

    def cancel(self, reason):
        """Hand the task back unfinished (the stage was stopped, or its consumer went away): expired, so it is neither claimed nor left queued."""
        from agentapi import sentinel_broker
        from cveFeed import activity
        if self.task.status in TERMINAL:
            return
        from agentapi import once_a_day
        once_a_day.dropped(self.task.pk)  # its own stage stopped: the work is not at fault and does not rest
        sentinel_broker.expire(self.task, reason)
        activity.settle(self.entry, 'expired', message=f'{_cap(work_words(self.kind))} for {self.label} was canceled: {reason}', trace_id=self.task.trace_id)

    @property
    def result(self):
        if self.task.status != 'done':
            return None
        reused = []
        if self.reused:
            from agentapi import once_a_day
            reused = once_a_day.stored(self.reused, self.again)
        if self.answered and len(self.reused) == 1:  # one earlier task did all of it: that task's result
            return Result(reused[0].data, agent_id=reused[0].agent_id, task_id=reused[0].task_id, reused=reused, fresh=False, waiting=self.waiting)
        return Result(self.task.result, agent_id=self.task.agent_id, task_id=self.task.pk, reused=reused, fresh=not self.answered, waiting=self.waiting)


RECORDER = contextvars.ContextVar('sentinel_result_recorder', default=None)  # a list that collects the agent id of every Result made while it is set


class Result(dict):
    """A dispatched task's typed result, as the plain dict every caller reads, plus ``agent_id``: which Sentinel ran it. The built-in scanner scans from
    this server's own host (its own network next to the server's, and the host's network or LAN address with the overlays), so a stage treats what it measured as measured here (``ran_here``)."""

    def __init__(self, data, agent_id=None, task_id=None, reused=(), fresh=True, waiting=()):
        super().__init__(data or {})
        self.reused, self.fresh = list(reused), fresh  # what the once-a-day guard answered from earlier tasks (``once_a_day.Part``); ``fresh``: a Sentinel ran something for this one
        self.waiting = list(waiting)  # the entries asked for that were neither run nor answered: the same work is under way elsewhere, or rests. They stay due
        self.agent_id = agent_id
        recorder = RECORDER.get()
        if recorder is not None and agent_id is not None:
            recorder.append(agent_id)  # a retest names the Sentinel that ran its check (cveFeed.fix_retest.recording_sentinels)
        self.task_id = task_id  # the row the result is stored in: ``sentinel_broker.scrub_values`` drops the values from it once they are filed

    @property
    def ran_here(self):
        from agentapi import sentinel_broker
        return self.agent_id is not None and self.agent_id == sentinel_broker.builtin_pk()


def handed_of(result):
    """What a stage was given with ``result`` that no stage has said is stored: ``[(task id, items or None)]`` for ``once_a_day.confirm``, which the stage calls
    once it has stored it all. Until then the next one that asks for the same work is given the same result to store."""
    own = [(result.task_id, None)] if getattr(result, 'fresh', False) and result.task_id else []
    return own + [(part.task_id, part.items) for part in getattr(result, 'reused', ()) if not part.known]


def waiting_of(result):
    return getattr(result, 'waiting', ())


def parts_of(result, chunk):
    """``[(items, result, fresh)]``: the entries of ``chunk`` a task's own run answers, and those a run of the last day already did (``once_a_day``). ``fresh``:
    the result is to be stored now. That is so for an earlier run too when no stage ever said it was stored (``handed_of``)."""
    old = [(list(p.items), _earlier(p), not p.known) for p in getattr(result, 'reused', ())]
    taken = {item for items, _data, _fresh in old for item in items} | set(waiting_of(result))
    new = [item for item in chunk if item not in taken]
    return ([(new, result, True)] if new or not taken else []) + old


def _earlier(part):
    data = Result(part.data, agent_id=part.agent_id, task_id=part.task_id, fresh=False)
    data.project_id = part.project_id
    if isinstance(data.get('findings'), list) and part.others:  # a finding of an entry that task had and this one does not ask for is not this stage's to file
        from agentapi import once_a_day
        mine, others = ({once_a_day.host_in(i) for i in items} for items in (part.items, part.others))
        data['findings'] = [f for f in data['findings'] if once_a_day.host_in(f.get('host') or f.get('matched_at')) not in others - mine]
    return data


def dispatch_or_none(project, kind, target, host='', ips=None, scan=None, timeout=None, created_by=None, priority=1, redact_target=None,
                     internal=False, outcome=None, secret_ref=None):
    """Create one SentinelTask for ``kind`` and wait for it, or return ``None`` at once with no side effect when no live,
    eligible Sentinel exists for ``project`` right now. Returns the task's typed ``result`` dict on success; ``None`` on
    timeout, failure, or no Sentinel: for work that is not internal ``ScannerUnavailable`` is raised instead (the kind never runs here, the targets stay
    due); ``None`` is only for internal work, whose caller fails it. The hand-off
    and the check-in each get one ``run_check`` activity line (same kind every other scan-stage line already uses, so
    both the Overview and the Activity page show them with no changes of their own), so it is visible, in one place,
    whenever work actually left this server for a Sentinel and whether it came back.

    ``redact_target``, when given, is called with ``target`` once the task reaches a terminal state (done, failed or
    expired) and its return value replaces the stored ``target`` in the database - for a kind whose target carries a
    secret the Sentinel needed only for this one run (today, only the WordPress scan's API token), so the secret does not sit in
    the database for the rest of the task's retention window once nothing needs it there any more.

    ``outcome``, when given, is a dict that is told why a ``None`` came back: ``outcome['no_scanner']`` is True when no live, eligible Sentinel
    was there, or the last one went away while the task queued (the serial loop of ``dispatch_many`` records the chunks it then never sends
    by it).

    Outside a StageRun the caller's worker waits here: ``_worker_claim_timeout`` for a claim, and a stop of the scan this runs in cancels the task and
    raises ``ScanAborted``, also while every slot is taken or the Sentinel works.

    ``secret_ref`` makes it signed-in work (``sentinel_broker.secret_ref_for``: a reference to a stored credential, never its value): only the built-in
    scanner, and only one whose image reads stored sign-ins, can take it; it reads the credential once (``sentinel_broker.read_secret``)."""
    from agentapi import sentinel_broker
    from agentapi.models import SentinelTask
    from agentapi import stage_runs
    from cvengine.resources import AddressExcluded
    try:
        _refuse(project, kind, target, host, ips, scan)
    except AddressExcluded:
        if internal:  # an internal task has no stage that waits: its caller already fails it
            return None
        raise
    run = stage_runs.current()
    if run is not None:  # inside a StageRun: the task is created and the worker given back, or the task made on an earlier pass is read
        return _dispatch_async(run, project, kind, target, host, ips, scan, timeout, created_by, priority, redact_target, internal, outcome,
                               secret_ref=secret_ref)
    from cvengine import resources
    stopped = _stop_of_this_scan()
    if stopped is not None and stopped():
        raise resources.ScanAborted(f'{kind} dispatch was stopped with its scan')
    flags = capacity_flags(secret_ref)  # signed-in work: only the slots of the Sentinels that may read its secret count
    capacity = sentinel_broker.capacity_state(project, kind, internal, why=True, **flags)  # why: a ``none`` carries the reason, for the message below
    if capacity['state'] == 'none':
        if outcome is not None:
            outcome['no_scanner'] = True
        if not internal:  # an internal task has no stage that waits: its caller already fails it
            _no_scanner(kind, project, capacity=capacity)
        return None
    work = _Dispatch(project, kind, target, host, ips, scan, timeout, created_by, priority, internal, capacity, secret_ref=secret_ref)
    last_reap = last_stop = work.started
    while not work.answered:
        work.task.refresh_from_db()
        if work.finished:
            break
        now = time.monotonic()
        if stopped is not None and now - last_stop >= STOP_CHECK_EVERY:
            last_stop = now
            if stopped():
                work.cancel('the scan was stopped')
                raise resources.ScanAborted(f'{kind} dispatch was stopped with its scan')
        none_left = False
        if now - last_reap >= REAP_EVERY:  # a Sentinel that stopped heartbeating loses its lease here, not only when something else asks
            sentinel_broker.reap_expired()
            last_reap = now
            none_left = work.task.status == 'queued' and sentinel_broker.capacity_state(project, kind, internal, **flags)['state'] == 'none'
        if work.step(now, none_left):
            break
        bound = max(0.0, last_reap + REAP_EVERY - now) or REAP_EVERY
        _wait([work.task.pk], min(work.pause(now, _poll_interval()), bound if stopped is None else min(bound, STOP_CHECK_EVERY)))
    work.settle()
    if outcome is not None:
        outcome['no_scanner'] = work.vanished
    if redact_target is not None and not work.answered:
        SentinelTask.objects.filter(pk=work.task.pk).update(target=redact_target(target))
    work.no_local()
    return work.result


# --- fan-out: the chunks of one stage across several Sentinel slots, in one wait loop -----------------------------------

def _stage_share(scan, kind, total_slots):
    """The most chunk tasks this stage may keep in flight so that one scan never takes every slot: twice the instance's Sentinel slots, shared among
    the scans with a stage dispatching right now (this one included)."""
    from agentapi.models import SentinelTask, SENTINEL_ACTIVE_STATUSES
    others = (SentinelTask.objects.filter(status__in=SENTINEL_ACTIVE_STATUSES, kind__in=STAGE_KINDS, scan__isnull=False)
              .exclude(scan=scan).values('scan').distinct().count()) if scan is not None else 0
    return max(1, (2 * total_slots) // (others + 1))


def _stopped(scan):
    """Whether the scan was stopped or scanning is paused: what a stage that waits on Sentinels must notice, since no local process is there to."""
    if scan is None:
        return False
    from cveFeed.discovery import stopped
    from cveFeed.scan_control import update_hold
    from cvengine import resources
    # an update's drain pause does not stop a stage that waits on Sentinels: its tasks keep running there, and the answer is taken when the server is
    # back (a StageRun resumes, anything else is adopted, ``agentapi.sentinel_adopt``). Only a person's pause or stop does
    return stopped(scan.id) or (resources.global_pause_requested(fail_closed=False) and not update_hold())


def _guarded_prepare(project, kind, prepare, scan):
    """``prepare`` that turns a chunk down (``None``: never offered to a Sentinel) when it names an address on the do-not-scan list, with the skip line written."""
    from agentapi import address_guard

    def guarded(chunk):
        made = prepare(chunk)
        if made is None:
            return None
        target, ips = made[0], made[1]
        if kind in address_guard.LOOKUP_ONLY:
            return made
        refusals = address_guard.task_refusals(project, kind, target, '', ips)
        if not refusals:
            return made
        address_guard.note_skipped(project, refusals, scan=scan, kind=kind)
        listed = target.get('addresses') if isinstance(target, dict) else None
        if isinstance(listed, list) and set(refusals) <= {str(a).strip() for a in listed}:
            keep = [a for a in listed if str(a).strip() not in refusals]  # a chunk of addresses loses only the excluded ones, the rest still goes
            if keep:
                return ({**target, 'addresses': keep}, [i for i in (ips or []) if str(i).strip() not in refusals]) + tuple(made[2:])
        return None
    return guarded


def dispatch_many(project, kind, chunks, prepare=None, scan=None, timeout=None, created_by=None, priority=1, internal=False,
                  stop_on_none=False, labeler=None):
    """Send the chunks of one stage to Sentinels in parallel and yield ``(index, result)`` for each chunk as it finishes (``result`` is the task's
    typed result dict, or ``None`` when no Sentinel did that chunk: the caller runs it here, as for ``dispatch_or_none``). Chunks come back in
    the order they finish, not the order they were given, and a chunk's own result is never split: a caller applies each as a whole.

    A window of chunk tasks is created up front and waited for in ONE poll loop (one read of all of them per tick); each finished chunk refills the
    window. Its width is the smallest of: the chunks left, the slots this stage holds plus the project's free Sentinel slots (never more chunk
    tasks than slots, so none queues behind its own stage's chunks), twice the instance's slots divided among the scans dispatching now (one scan
    does not take every slot), and ``CVENGINE_STAGE_PARALLEL`` (default 4, saved on Settings, configMaxxing: read ONCE when the stage starts, so a change applies from the next stage and a stage in flight keeps the ceiling it began with). The free slots and the other scans are read again on every refill, so
    a slot another stage took is not counted on; the instance's slot total is read once, when the stage starts. When no live Sentinel is left, or one never claims a
    task, no more chunks are sent: that chunk and every chunk not yet sent are yielded as ``None`` after the in-flight ones finish. A chunk
    that failed or expired after a Sentinel took it stays due alone, and the rest carry on.

    A chunk for work that is not internal that no Sentinel did (not finished, or never sent because the stage stopped sending) ends in ``_no_local``, as a
    single ``dispatch_or_none`` does: ``ScannerUnavailable``. That exception is raised once the chunks in flight are in (their results are yielded first), and no more chunks are sent after it. A chunk
    ``prepare`` turned down was never offered to a Sentinel: the caller decides what becomes of it.

    With ``CVENGINE_STAGE_PARALLEL=1`` (and for a single chunk) this is the serial loop of before: one ``dispatch_or_none`` per chunk, in order;
    ``stop_on_none`` ends it at the first chunk nobody did, the way nmap and naabu always have.

    ``prepare(chunk)`` returns ``(target, ips)`` for the task, or ``None`` for a chunk that must not be dispatched (yielded as ``None``);
    by default the target is ``{'addresses': chunk}``. A stop or global pause while waiting cancels every outstanding chunk task (expired, none
    left queued or claimed) and raises ``resources.ScanAborted``; so does closing the generator early."""
    chunks = [list(c) for c in chunks]
    if not chunks:
        return
    prepare = _guarded_prepare(project, kind, prepare or (lambda chunk: ({'addresses': chunk}, chunk)), scan)
    from agentapi import stage_runs
    run = stage_runs.current()
    if run is not None:  # inside a StageRun: no wait loop here, the chunks are sent and the worker given back until they are over
        yield from _many_async(run, project, kind, chunks, prepare, scan, timeout, created_by, priority, internal, stop_on_none, labeler)
        return
    ceiling = stage_parallel()  # read once per stage: a stage already in flight keeps the ceiling it started with
    if ceiling <= 1 or len(chunks) == 1:
        yield from _dispatch_serially(project, kind, chunks, prepare, scan, timeout, created_by, priority, internal, stop_on_none)
        return
    from agentapi import sentinel_broker
    from agentapi.models import SentinelTask
    from cvengine import resources
    total = sentinel_broker.total_slots()
    pending = list(range(len(chunks)))  # chunk indexes not sent yet, in order
    flying = {}  # index -> _Dispatch
    unserved = []  # indexes nobody took (not dispatched, or fan-out stopped before them)
    halted, last_reap, last_refill, last_stop = False, time.monotonic(), None, time.monotonic()
    none_halt = False  # the fan-out stopped because no live, eligible Sentinel was left (not because one chunk went unclaimed)
    blocked = None  # the ScannerUnavailable of a chunk that may not run here: raised once the chunks in flight are in

    def mine_queued():
        return [d.task.pk for d in flying.values() if d.task.status == 'queued']

    def refill(now):
        """Create the chunk tasks the window has room for. Returns what it could not send as nobody's (``halted``)."""
        nonlocal halted, none_halt, last_refill
        last_refill = now
        capacity = sentinel_broker.capacity_state(project, kind, internal, exclude=mine_queued())
        if capacity['state'] == 'none':
            halted = none_halt = True
            return
        holding = sum(d.task.status in ('claimed', 'running') for d in flying.values())
        width = min(ceiling, _stage_share(scan, kind, total), max(1, holding + capacity['free']))
        free_left = max(0, capacity['free'])
        while pending and len(flying) < width:
            index = pending.pop(0)
            prepared = prepare(chunks[index])
            if prepared is None:
                unserved.append(index)
                continue
            target, ips = prepared
            label = labeler(chunks[index]) if labeler else _label('', ips)
            state = {**capacity, 'state': 'free' if free_left else 'busy'}
            flying[index] = _Dispatch(project, kind, target, '', ips, scan, timeout, created_by, priority, internal, state,
                                      label=f'{label} (part {index + 1} of {len(chunks)})',
                                      siblings=lambda me=index: [d.task for i, d in flying.items() if i != me])
            free_left = max(0, free_left - 1)

    try:
        refill(time.monotonic())
        while flying:
            now = time.monotonic()
            if scan is not None and now - last_stop >= STOP_CHECK_EVERY:
                last_stop = now
                if _stopped(scan):
                    raise resources.ScanAborted(f'{kind} dispatch was stopped with its scan')
            rows = SentinelTask._base_manager.in_bulk([d.task.pk for d in flying.values() if not d.answered])  # one read for every chunk in flight
            for d in flying.values():
                if d.answered:  # the once-a-day guard made no task for it: it is over already
                    continue
                if d.task.pk in rows:
                    d.task = rows[d.task.pk]
                else:
                    d.task.status = 'expired'  # the row is gone: nothing will report it
            none_left = False
            if now - last_reap >= REAP_EVERY:
                sentinel_broker.reap_expired()
                last_reap = now
                none_left = any(d.task.status == 'queued' for d in flying.values()) and sentinel_broker.capacity_state(
                    project, kind, internal)['state'] == 'none'
            over = []
            for index in list(flying):
                if flying[index].step(now, none_left):
                    d = flying.pop(index)
                    d.settle()
                    if d.never_claimed:
                        halted = True  # no Sentinel takes work right now: the chunks not sent yet are not tried one by one
                        none_halt = none_halt or d.vanished  # the last live Sentinel went away while it queued: the unsent ones are no_scanner too
                    try:
                        d.no_local()
                    except resources.ScannerUnavailable as exc:
                        blocked, halted = blocked or exc, True  # the kind may not run here: send nothing more, raise once the rest are in
                        continue
                    over.append((index, d.result))
            if pending and not halted and (over or now - last_refill >= REFILL_EVERY):
                refill(now)  # before the results are handed over, so the slots do not wait on the caller's own work
            for index, result in sorted(over, key=lambda pair: pair[0]):
                yield index, result
            if flying:
                bound = min(REFILL_EVERY if pending and not halted else REAP_EVERY, STOP_CHECK_EVERY if scan is not None else REAP_EVERY)
                _wait([d.task.pk for d in flying.values()], min([d.pause(now, _poll_interval()) for d in flying.values()] + [bound]))
    finally:
        for d in flying.values():
            d.cancel('the stage stopped before the task finished')
    if blocked is not None:
        raise blocked
    for index in sorted(unserved + pending):
        if index in pending and not internal:
            _unsent(project, kind, none_halt)
        yield index, None


# --- inside a StageRun (agentapi.stage_runs): the same decisions, with the worker given back while the Sentinels work -----------------

def _dispatch_async(run, project, kind, target, host, ips, scan, timeout, created_by, priority, redact_target, internal, outcome, secret_ref=None):
    """``dispatch_or_none`` inside a StageRun. The first pass that asks creates the task and stops the pass (``Suspend``); the worker is free while
    the Sentinel works and ``stage_runs.drive`` keeps the claim, queue and completion budgets. The pass that runs once the task is over gets here
    again and ends it exactly as the blocking wait did: the activity line closed, the target redacted, ``no_local`` (``ScannerUnavailable``) and the result."""
    from agentapi import sentinel_broker, stage_runs
    from agentapi.models import SentinelTask
    key = stage_runs.task_key(kind, target, host, ips, internal, secret_ref=secret_ref)
    work = run.work(key)
    if work is None:
        flags = capacity_flags(secret_ref)  # signed-in work: only the slots of the Sentinels that may read its secret count, as in the blocking path
        capacity = sentinel_broker.capacity_state(project, kind, internal, why=True, **flags)
        if capacity['state'] == 'none':
            if outcome is not None:
                outcome['no_scanner'] = True
            if not internal:
                _no_scanner(kind, project, capacity=capacity)
            return None
        work = _Dispatch(project, kind, target, host, ips, scan, timeout, created_by, priority, internal, capacity, secret_ref=secret_ref)
        if not work.answered:
            run.add(key, work)
            run.suspend()
    if not work.finished:
        run.suspend()  # a pass that started before this task was over (a stage with another wait that ended first)
    run.settled(work)
    if outcome is not None:
        outcome['no_scanner'] = work.vanished
    if redact_target is not None and not work.answered:
        stored = work.task.target if isinstance(work.task.target, dict) else {}
        if stored.get('token') not in (None, '', '***'):
            SentinelTask.objects.filter(pk=work.task.pk).update(target=redact_target(stored))
    work.no_local()
    return work.result


def _group_id(kind, chunks):
    import hashlib
    import json
    return hashlib.sha256(json.dumps([kind, chunks], sort_keys=True, default=str).encode()).hexdigest()[:24]


def _many_async(run, project, kind, chunks, prepare, scan, timeout, created_by, priority, internal, stop_on_none, labeler):
    """``dispatch_many`` inside a StageRun: the same window (the free slots, the stage's share, ``CVENGINE_STAGE_PARALLEL``), the same stop when a
    chunk goes unclaimed or the last Sentinel leaves, and the same ``ScannerUnavailable`` decisions, but nothing is yielded until every chunk is over: each pass
    sends what the window has room for and stops, and the pass after the last chunk ended yields them all, in order. So a stage never handles a
    chunk's result twice, however many passes its chunks took. ``CVENGINE_STAGE_PARALLEL=1`` keeps one chunk in flight and, with ``stop_on_none``,
    stops at the first chunk nobody did, as the serial loop does."""
    from agentapi import sentinel_broker
    from cvengine import resources
    gid = _group_id(kind, chunks)
    group = run.group(gid)
    group.setdefault('ceiling', stage_parallel())
    group.setdefault('prepared', {})
    group.setdefault('unserved', [])
    serial = group['ceiling'] <= 1 or len(chunks) == 1
    works = {}
    for i in range(len(chunks)):
        prepared = group['prepared'].get(str(i))
        if prepared:
            found = run.work(prepared['key'])
            if found is not None:
                found.stop_check = True
                works[i] = found
    if scan is not None and (group.get('aborted') or _stopped(scan)):
        for d in works.values():
            d.cancel('the stage stopped before the task finished')
        group['aborted'] = True
        raise resources.ScanAborted(f'{kind} dispatch was stopped with its scan')
    halted, none_halt = bool(group.get('halted')), bool(group.get('none_halt'))
    for i, d in works.items():
        if not d.finished:
            continue
        if run.tasks.get(str(d.task.pk), {}).get('settled') is not True:
            run.settled(d)
        if d.never_claimed:
            halted, none_halt = True, none_halt or d.vanished
        if d.task.status != 'done' and not internal:
            halted = True  # its no_local raises: nothing more is sent
        if serial and stop_on_none and d.task.status != 'done':
            halted, none_halt = True, none_halt or d.vanished
    sent = {int(i) for i in group['prepared']}
    pending = [i for i in range(len(chunks)) if i not in sent and i not in group['unserved']]
    flying = [i for i, d in works.items() if not d.finished]
    if pending and not halted:
        queued_mine = [d.task.pk for d in works.values() if d.task.status == 'queued']
        capacity = sentinel_broker.capacity_state(project, kind, internal, exclude=queued_mine)
        if capacity['state'] == 'none':
            halted = none_halt = True
        else:
            holding = sum(d.task.status in ('claimed', 'running') for d in works.values())
            width = 1 if serial else min(group['ceiling'], _stage_share(scan, kind, sentinel_broker.total_slots()), max(1, holding + capacity['free']))
            free_left = max(0, capacity['free'])
            while pending and len(flying) < width:
                index = pending.pop(0)
                prepared = prepare(chunks[index])
                if prepared is None:
                    group['unserved'].append(index)
                    continue
                target, ips = prepared
                label = labeler(chunks[index]) if labeler else _label('', ips)
                state = {**capacity, 'state': 'free' if free_left else 'busy'}
                d = _Dispatch(project, kind, target, '', ips, scan, timeout, created_by, priority, internal, state,
                              label=f'{label} (part {index + 1} of {len(chunks)})')
                d.stop_check = True
                if d.answered:  # nothing to wait for; not written down, so a later pass asks the guard again
                    works[index] = d
                    continue
                key = stage_runs_key(kind, target, ips, internal)
                run.add(key, d, group=gid, index=index)
                group['prepared'][str(index)] = {'key': key}
                works[index] = d
                flying.append(index)
                free_left = max(0, free_left - 1)
    group['halted'], group['none_halt'] = halted, none_halt
    if flying:
        run.suspend(refill=bool(pending and not halted))
    blocked = None
    out = []
    for index in sorted(works):
        d = works[index]
        try:
            d.no_local()
        except resources.ScannerUnavailable as exc:
            blocked = blocked or exc
            continue
        out.append((index, d.result))
    for pair in out:
        yield pair
    if blocked is not None:
        raise blocked
    for index in sorted(group['unserved'] + pending):
        if index in pending and not internal:
            _unsent(project, kind, none_halt)
        yield index, None


def stage_runs_key(kind, target, ips, internal):
    from agentapi import stage_runs
    return stage_runs.task_key(kind, target, '', ips, internal)


def prefetch(project, kind, items, scan=None, timeout=None, internal=False, shared=None):
    """Inside a StageRun, send the tasks a loop of ``dispatch_or_none`` calls is about to make (``items``: ``(target, host, ips)`` of each, the same
    arguments) side by side, before the loop runs, and wait (the worker given back) until every one is over; the loop then finds each result at
    once and handles all of them in one pass, so its own summary covers every item. The window is the free slots, as for ``dispatch_many``; with no
    live Sentinel left nothing more is sent and the loop's own calls decide, as they would have. Outside a StageRun it does nothing. ``shared``: fields every
    target has as well, such as an API token, which then is never in a list beside the host names."""
    from agentapi import sentinel_broker, stage_runs
    from cvengine.resources import AddressExcluded
    run = stage_runs.current()
    if run is None or not items:
        return
    shared = shared or {}
    keys = [stage_runs.task_key(kind, {**target, **shared} if shared else target, host, ips, internal) for target, host, ips in items]
    gid = 'prefetch:' + _group_id(kind, keys)
    group = run.group(gid)
    works = {i: run.work(k) for i, k in enumerate(keys)}
    works = {i: d for i, d in works.items() if d is not None}
    flying = [i for i, d in works.items() if not d.finished]
    pending = [i for i in range(len(items)) if i not in works]
    if pending and not group.get('halted'):
        capacity = sentinel_broker.capacity_state(project, kind, internal,
                                                  exclude=[d.task.pk for d in works.values() if d.task.status == 'queued'])
        if capacity['state'] == 'none':
            group['halted'] = True
        else:
            holding = sum(d.task.status in ('claimed', 'running') for d in works.values())
            width = max(1, holding + capacity['free'])
            free_left = max(0, capacity['free'])
            while pending and len(flying) < width:
                index = pending.pop(0)
                target, host, ips = items[index]
                try:
                    d = _Dispatch(project, kind, {**target, **shared} if shared else target, host, ips, scan, timeout, None, 1, internal, {**capacity, 'state': 'free' if free_left else 'busy'})
                except AddressExcluded:
                    continue  # on the do-not-scan list: no task; the loop's own dispatch_or_none call for it raises
                if d.answered:  # the loop's own call is answered the same way
                    continue
                run.add(keys[index], d, group=gid, index=index)
                flying.append(index)
                free_left = max(0, free_left - 1)
    if flying:
        run.suspend(refill=bool(pending and not group.get('halted')))


def _unsent(project, kind, none_left):
    """``_no_local`` for a chunk of a stage that was never sent to a Sentinel because the stage stopped sending: the reason
    of the scanner state when no live, eligible Sentinel was left, or that an earlier chunk of the same stage went unclaimed."""
    if none_left:
        _no_scanner(kind, project)
    else:
        _no_local(kind, 'an earlier part of the stage found no Sentinel to take it, so this part was not sent', public='no scanner took an earlier part of it')


def _dispatch_serially(project, kind, chunks, prepare, scan, timeout, created_by, priority, internal, stop_on_none):
    """``dispatch_many`` with a window of one: the chunks one after another through ``dispatch_or_none``, as a stage always did. The chunks
    never sent once one went undone are recorded as the parallel loop records them: ``no_scanner`` when that one found no live, eligible
    Sentinel (none at all, or the last one went away while it queued), ``over_chunk`` when it went undone with a Sentinel live."""
    ended = none_left = False
    for index, chunk in enumerate(chunks):
        if ended:
            if not internal:
                _unsent(project, kind, none_left)
            yield index, None
            continue
        prepared = prepare(chunk)
        if prepared is None:
            yield index, None
            continue
        target, ips = prepared
        kwargs = {'internal': True} if internal else {}
        outcome = {}
        if stop_on_none and not internal:
            kwargs['outcome'] = outcome
        if created_by is not None:
            kwargs['created_by'] = created_by
        if priority != 1:
            kwargs['priority'] = priority
        result = dispatch_or_none(project, kind, target, ips=ips, scan=scan, timeout=timeout, **kwargs)
        if result is None and stop_on_none:
            ended = True  # the first chunk no Sentinel took ends the dispatching: it and the rest run here
            none_left = bool(outcome.get('no_scanner'))
        yield index, result


# --- nmap: dispatch a chunk of addresses, persist a hit through the exact same function local nmap uses ---------------

def scanned_ports(ranges):
    """The TCP ports a Sentinel says its nmap run probed (``scanned_ranges``: ``[low, high]`` pairs of a contract 5 result), as a set, or None when it sent none (a
    contract 4 Sentinel, or a run that does not say). Clamped to 1..65535 and never more than 65535 numbers, whatever the pairs claim."""
    ports = set()
    for low, high in ranges or ():
        ports.update(range(max(int(low), 1), min(int(high), 65535) + 1))
    return ports or None


def nmap_inventory(result, chunk):
    """The hosts of a Sentinel's ``nmap`` result that belong to ``chunk``, as the records ``cveFeed.port_inventory.persist_inventory`` reads (the same ones the
    library's ``extract_nmap_inventory`` makes from nmap's XML): the ports with all the detail the Sentinel sent, the OS guess with its accuracy and runner-ups,
    the closed port nmap used, the host scripts, and what the run probed (``scanned``) with the host's state, so a port probed and not open now is closed. A host nmap gave up on
    (``timed_out``) was not fingerprinted and stays due (``finished_addresses``): only its ports that said something are kept, marked ``timedout`` so that nothing it does not
    list is closed or counted as silent, and it is left out when there are none. A result of a contract 4 Sentinel has none of the new fields and reads as it always did."""
    cuts = result_cuts.clean(result.get('cuts'))
    from cveFeed.port_flood import proven_record
    inventory = []
    for host in result.get('hosts', []):
        if host.get('ip') not in chunk:
            continue
        if host.get('timed_out'):
            if read := [p for p in host.get('ports') or [] if proven_record(p)]:
                inventory.append({'ip': host['ip'], 'os_guess': '', 'ports': read, 'timedout': True})
            continue
        row = {'ip': host['ip'], 'os_guess': host.get('os_guess', ''), 'os_accuracy': host.get('os_accuracy'), 'ports': host.get('ports', []),
               'service_probe': True}  # the fingerprint pass is a -sV run: it asked every open port it lists (cveFeed.port_flood)
        for key in ('os_matches', 'closed_tcp', 'hostscripts', 'status', 'extraports'):
            if key in host:
                row[key] = host[key]
        if scanned_ports(host.get('scanned_ranges')):
            row['scanned'] = scanned_ports(host['scanned_ranges'])
        if 'scanned_ranges' in host or 'cuts' in result:  # a contract 5 result says what it cut for this host (``persist_inventory`` shows it on the host)
            row['cuts'] = [c for c in cuts if c.get('target') == host['ip']]
        inventory.append(row)
    return inventory


def finished_addresses(inventory):
    """The addresses of an ``nmap_inventory`` the run fingerprinted to the end: one nmap gave up on stays due, whatever was read from it."""
    return [host['ip'] for host in inventory if not host.get('timedout')]


def _store_nmap_features(project, result, addresses):
    """The service feature readings the fingerprint pass made (SSH algorithms, RDP NLA, SMTP EHLO keywords, SMB dialect, compression, signing and
    SMBv1: ``cveFeed.address_features``), stored for the project's host names at the addresses it reported. Never fatal to the pass; False when some
    could not be stored."""
    if not (result or {}).get('service_features') or project is None:
        return True
    try:
        from cveFeed import address_features
        out = address_features.store_fingerprint(getattr(project, 'pk', project), result, addresses, 'nmap')
        return not (out or {}).get('failed')
    except Exception:  # noqa: BLE001 - the inventory is stored; the readings are handed over again (the result is not confirmed)
        logger.exception('could not store the service feature readings of an nmap result')
        return False


def try_nmap(project, scan, targets, org_id=None, timeout=None):
    """Fingerprint ``targets`` on Sentinels and persist what they report; return the persist totals.

    Nothing runs on this server. An address is covered only when a Sentinel reports a host row for it that nmap finished (a row marked ``timed_out`` is not). Raises ``ScannerUnavailable`` when no
    scanner can take the work, or when a Sentinel finished a chunk without reporting every host in it: the exception's ``done`` lists the
    addresses a Sentinel did cover (persisted already), so the caller marks only those done and the rest stay due.
    """
    from agentapi import once_a_day
    from cveFeed.port_inventory import persist_inventory
    from cvengine.resources import ScannerUnavailable
    targets = list(targets)
    if not any_scanner_for(project, 'nmap'):
        _no_scanner('nmap', project)  # raises: this kind never runs here
    totals, reported, answered = {'ports': 0, 'hosts_with_os': 0}, set(), set()
    chunks = _chunks(targets)
    try:
        with contextlib.closing(dispatch_many(project, 'nmap', chunks, scan=scan, timeout=timeout, stop_on_none=True)) as results:
            for index, result in results:
                if result is None:
                    continue
                whole = True
                for chunk, data, fresh in parts_of(result, chunks[index]):
                    inventory = nmap_inventory(data, chunk)
                    found = finished_addresses(inventory)  # a host nmap gave up on stays due, whatever was read from it
                    if fresh:
                        # a host nmap gave up on (``timed_out``) was not fingerprinted: what was read from it is stored, and it stays due (it is "missing" below)
                        # the Sentinel's own network, unless it says it sits behind Docker Desktop's; the built-in scanner's is this server's own (os_reliable None:
                        # judged and marked as a local scan, cveFeed.os_detection)
                        reliable = os_reliable(data)
                        done = persist_inventory(inventory, org_id=org_id, os_reliable=reliable)
                        totals = {key: totals.get(key, 0) + done.get(key, 0) for key in set(totals) | set(done)}
                        whole = _store_nmap_features(project, data, found) and whole
                        if data is not result and data.project_id not in (None, getattr(project, 'pk', project)):  # the project it was scanned for never stored it
                            whole = _store_nmap_features(data.project_id, data, found) and whole
                    else:
                        # Fingerprinted inside the last day and stored: writing the ports again could undo a newer reading. They are the organization's; the
                        # service features are kept per project, so another project than the one it was scanned for gets its own here.
                        answered.update(chunk)
                        if data.project_id != getattr(project, 'pk', project):
                            _store_nmap_features(project, data, found)
                    reported.update(found)
                if whole:
                    once_a_day.confirm(handed_of(result))
    except ScannerUnavailable as exc:  # a chunk nobody did: what a Sentinel covered is done, the rest stays due
        exc.done = [ip for ip in targets if ip in reported]
        raise
    missing = [ip for ip in targets if ip not in reported]
    if missing:  # a Sentinel finished the chunk but did not report the host: it stays due
        try:
            # an address today's runs already gave up on is not queued again as waiting for a scanner: it rests and is due again after that
            _no_local('nmap', f'a Sentinel finished {len(missing)} address(es) without reporting the host', note=not set(missing) <= answered, public='the scanner did not report every address')
        except ScannerUnavailable as exc:
            exc.done = [ip for ip in targets if ip in reported]
            raise
    return totals


# --- testssl: one host:port at a time, the Sentinel's raw report items read by cveFeed.tls_audit.evaluate() ---------------

class TestsslItems(list):
    """The report items of one testssl run (a list, as before), carrying the run's ``key_exchange`` handshake (contract 15) or None when the
    Sentinel sent none (an older Sentinel: the endpoint's key exchange is then not measured, never classical)."""
    key_exchange = None


def try_testssl(project, host, ip, port, starttls=None, scan=None, timeout=None):
    """A Sentinel's TLS audit report items for ``host:port`` (the four fields ``cveFeed.tls_audit.evaluate`` reads, as a ``TestsslItems`` list that
    also carries the run's ``key_exchange``), or ``None`` on timeout or failure after a Sentinel took the task. The kind never runs on this server
    (``NEVER_LOCAL``): with no Sentinel eligible this raises ``ScannerUnavailable`` and the target stays due. Never chunked: one host:port per call."""
    if not any_scanner_for(project, 'testssl'):
        _no_scanner('testssl', project)  # raises: the kind has no local path
        return None
    target = {'host': host, 'ip': ip, 'port': port, 'starttls': starttls or ''}
    result = dispatch_or_none(project, 'testssl', target, host=host, ips=[ip], scan=scan, timeout=timeout)
    if result is None:
        return None
    items = result.get('items')
    if items is None:
        return None
    out = TestsslItems(items)
    out.key_exchange = result.get('key_exchange')
    return out


# --- nmap -sU: raw XML through the Sentinel, parsed by the exact function a local run's own XML already goes through --

REFUSED_TARGET = 'not a usable target'  # how a Sentinel's scope check (cvengine_scanner.scope) words a target it will never scan


def try_nmap_udp(project, ip_address, scan=None, timeout=None):
    """The parsed ``-sU`` host record for ``ip_address`` from a Sentinel's raw XML report. Raises ``ScannerUnavailable`` when no Sentinel can take
    the work, or when its report is unusable for the address (``ScannerReportedNothing``, counted per day by the caller); a host that did not answer is a clean down record, an address nmap could not reach is ``UdpScanError``. Unlike every other dispatched kind here, the result is raw
    XML text, not pre-parsed JSON: UDP's own state vocabulary (``open|filtered``, extraports summarisation) and the NSE script output
    ``cveFeed.udp_scan.identify`` reads are read correctly only by the scanner library's ``parse_xml`` (hardened against a custom ENTITY declaration
    because it reads a Sentinel's report), so that is the one function that ever turns the XML into a record. Never chunked: one address per task."""
    from cvengine.resources import ScannerUnavailable
    if not any_scanner_for(project, 'nmap_udp'):
        _no_scanner('nmap_udp', project)
    try:
        result = dispatch_or_none(project, 'nmap_udp', {'address': ip_address}, ips=[ip_address], scan=scan, timeout=timeout)
    except ScannerUnavailable as exc:
        why = str(getattr(exc, 'why', '') or exc)
        if REFUSED_TARGET in why or scope_refused(why):
            # the Sentinel's own scope refused the address (documentation, reserved or another range a Sentinel never scans): no scanner will
            # ever take it, so it is a failure of the address (parked for the day by the caller), not a missing scanner to wait for at every firing
            from cveFeed.udp_scan import UdpScanError
            raise UdpScanError(f'the Sentinel refuses to scan {ip_address}: it is in a range a Sentinel never scans'
                               if REFUSED_TARGET in why else f'the Sentinel refuses to scan {ip_address}: it is outside the scope the Sentinel may scan') from exc
        raise
    if result is None:
        raise ScannerUnavailable('nmap_udp', 'no scanner finished the work')
    from cveFeed.udp_scan import host_from_report
    from cveFeed.udp_scan import NoIpv6Route
    try:
        host = host_from_report(result.get('xml') or '', ip_address)  # the one reader: normalized address on both sides, a down host a clean record
    except NoIpv6Route as exc:
        exc.agent_id = result.agent_id  # which Sentinel had no route: held against that one only
        raise
    host['sentinel'] = result.agent_id
    return host


# --- naabu: the runner of the port discovery stage (cveFeed.port_stage.discover) ----------------------------------------

def wrap_naabu_runner(project, scan, timeout=None):
    """A ``runner(ips) -> {ip: [open ports]}`` for ``port_stage.discover``. Every address is dispatched to a Sentinel in chunks (several at once when
    slots are free); an address a Sentinel attempted has an entry only when it had an open port. Nothing runs here: with no Sentinel able to take
    it, ``ScannerUnavailable`` is raised and the addresses stay due. ``runner.stored()`` is for the stage to call once it has stored what it got."""
    from cvengine_scanner.flags import MAX_OPEN_PER_IP

    from cvengine.resources import ScannerUnavailable
    if not any_scanner_for(project, 'naabu'):
        _no_scanner('naabu', project)  # raises: this kind never runs here

    def runner(ips):
        found = {}
        runner.unfinished = set()  # the addresses a Sentinel ran out of time on (``port_stage.discover`` leaves them due instead of recording "nothing open")
        runner.waiting = set()  # the ones whose same scan is under way elsewhere, or rests: neither done nor failed, they stay due
        runner.handed = []
        chunks = _chunks(list(ips), NAABU_CHUNK)  # a batch of hosts has more addresses than one task takes: every chunk is dispatched, several at once when slots are free
        with contextlib.closing(dispatch_many(project, 'naabu', chunks, scan=scan, timeout=timeout, stop_on_none=True)) as results:
            for index, result in results:
                if result is None:
                    raise ScannerUnavailable('naabu', 'no scanner finished the work')
                runner.handed += handed_of(result)
                runner.waiting.update(waiting_of(result))
                for items, data, fresh in parts_of(result, chunks[index]):
                    ports = {ip: found_ for ip, found_ in (data.get('ports') or {}).items() if data is result or ip in items}
                    if not fresh:  # looked at inside the last day: its ports are in the inventory; only a refused answer (a tarpit) is said again
                        ports = {ip: found_ for ip, found_ in ports.items() if found_ is None or len(found_) > MAX_OPEN_PER_IP}
                    found.update(ports)
                    if data.get('incomplete'):
                        runner.unfinished.update(ip for ip in data.get('unfinished') or [] if data is result or ip in items)
        return found
    runner.unfinished, runner.waiting, runner.handed, runner.stored = set(), set(), [], _stored_by(runner)
    return runner


def _stored_by(source):
    """``source.stored()``, for the stage to call once it has stored everything the last call of ``source`` gave it (``source.handed``)."""
    def stored():
        from agentapi import once_a_day
        handed, source.handed = source.handed, []
        once_a_day.confirm(handed)
    return stored


# --- template passes (light, targeted, deep): an injectable ``stream(targets_file, **kwargs)`` that hands the targets to a Sentinel -----------

def _bare_host(target):
    """The hostname or address inside a target string built by ``nuclei_scan.build_targets`` (a bare host, a bare
    IP, or ``host:port`` for a non-default port)."""
    return target.rsplit(':', 1)[0].strip() if target.count(':') == 1 else target.strip()


def _finding_to_nuclei_line(finding):
    """One Sentinel-reported template finding, reshaped into the same dict ``cvengine.tasks.parse_nuclei_result`` and
    ``cveFeed.nuclei_scan.host_of`` read from the scanner's own ``-jsonl`` output. Fields the full output carries
    that a Sentinel's typed, clipped result does not carry (the curl command, the request/response transcript and ``type`` from a client that
    does not send these optional fields) are left out, not guessed: the untyped result line already tolerates them being absent, and a
    finding without ``type`` reads as ``http`` as before. ``matcher-name`` is carried through from
    the Sentinel's own ``matcher_name`` field so a tech-detect template hit names a technology
    (``cveFeed.nuclei_scan.tech_name_from``)."""
    classification = {'cve-id': list(finding.get('cve_ids') or []), **({'cvss-score': finding['cvss_score']} if 'cvss_score' in finding else {}),
                      **({'cwe-id': list(finding['cwe_ids'])} if finding.get('cwe_ids') else {}),
                      **({'cvss-metrics': finding['cvss_metrics']} if finding.get('cvss_metrics') else {})}
    line = {'host': finding.get('host') or finding.get('matched_at') or '', 'matched-at': finding.get('matched_at') or '',
            'type': finding.get('type') or 'http', 'template': finding.get('template_id') or '', 'template-id': finding.get('template_id') or '',
            'template-url': [], 'matcher-name': finding.get('matcher_name') or '', 'curl-command': finding.get('curl_command'), 'request': finding.get('request'),
            'response': finding.get('response'), 'extracted-results': finding.get('extracted_results') or [],
            'info': {'name': finding.get('name') or '', 'severity': finding.get('severity') or 'unknown',
                     'description': finding.get('description') or '',
                     'classification': classification,
                     'reference': list(finding.get('references') or []), 'remediation': finding.get('remediation') or '',
                     'tags': finding.get('tags') or [],
                     **({'metadata': {'verified': finding['verified']}} if isinstance(finding.get('verified'), bool) else {})}}
    # what a newer Sentinel adds (audit N1 and N3): the address and port the template scanner reached and the out-of-band callback, under the scanner's own key names
    for key in ('ip', 'port', 'interaction'):
        if finding.get(key):
            line[key] = finding[key]
    return line


def _nuclei_target(kind, targets, kwargs, scan=None, labels=None, internal=False, reviewed=False):
    """The target of a dispatched template task: the targets, the tags and severities the pass runs with, and the template policy it applies. The
    light pass is the technology fingerprint (tags ``tech``, severity ``info``), so the Sentinel is told that here, or it would run the whole
    template library at every severity and the stage would time out. ``etags`` are the tags every run leaves out (``cvengine_scanner.flags.NUCLEI_EXCLUDED_TAGS``, ``dos``) and
    ``template_policy`` names the template policy in force (the read-only set, or everything when an administrator allowed it) with ``source: "index"``
    (contract 11): the Sentinel builds the approved set itself, from the templates baked into its image and its library's template index
    (``cvengine_scanner.template_index``), so it runs nothing this server would not and this server keeps no copy of the templates. ``budget`` is what one host:port may receive from the task (``cvengine_scanner.flags.NUCLEI_SERVICE_BUDGET``: the pause between
    template runs on a non-web port, the seconds one is kept busy, and the per-host request rate of a web host) and ``services`` labels each ``host:port`` of
    the targets with what speaks there (``cveFeed.nuclei_services``: ``web``, ``unknown`` or a protocol class), so a Sentinel sends a port only the templates
    of its protocol: a bare host, an address or a URL has no label and is web. ``labels`` are the labels of the whole stream, read once
    (``nuclei_services.labels_for``); without them (and given ``scan``) they are read here for ``targets``. ``external`` (contract 11) is set unless the
    work is ``internal``: the Sentinel then judges every target as one that is not internal does, whatever its own setting. ``reviewed``: the task goes only to
    a Sentinel that knows the judged template set (``_knows_reviewed``); without it the task is safe for every Sentinel, and covers less."""
    from cvengine_scanner import flags as scan_flags

    from cveFeed import held_templates, nuclei_scan, nuclei_services, validation
    # no severities given: the default (``cvengine_scanner.flags.NUCLEI_SEVERITIES``, info to critical), sent as a list, since a client given none
    # would run every severity, ``unknown`` included
    tags, severities = sorted(kwargs.get('tags') or []), list(kwargs.get('severities') or scan_flags.NUCLEI_SEVERITIES.split(','))
    detection = _network_detection(kind, kwargs)
    if kind == 'nuclei_light':
        tags, severities = ([] if detection else ['tech']), ['info']
    etags = list(scan_flags.NUCLEI_EXCLUDED_TAGS)
    # a printer (``printer=True``, cveFeed.internal_scan's gentle profile) gets the read-only template set and no credential check, whatever the
    # administrator allowed elsewhere, and its targets carry no service label, so every one is a web target (no raw tcp template)
    printer = kwargs.get('printer') is True
    credentials = validation.credential_checks_allowed() and not printer
    if not credentials:  # the Sentinel leaves these out of its own runs too (``flags.NUCLEI_CREDENTIAL_TAGS``): the task says so
        etags += list(scan_flags.NUCLEI_CREDENTIAL_TAGS)
    rev = nuclei_scan.TEMPLATE_POLICY_REV if printer else nuclei_scan.policy_rev()
    read_only, source = rev == nuclei_scan.TEMPLATE_POLICY_REV, scan_flags.TEMPLATE_INDEX_SOURCE
    if labels is None:
        labels = nuclei_services.labels_for(scan, targets) if scan is not None and not printer else {}
    web = not detection and any(held_templates.reaches(t, None if printer else labels.get(t)) for t in targets)
    if web:  # no template that changes a host, and none that was not judged: what the Sentinel is told depends on whether it can be told (cveFeed.held_templates)
        policy = held_templates.policy_for(reviewed, read_only, rev, source)
        if not reviewed and held_templates.selected(tags, severities, policy['read_only'], credentials):
            tags = held_templates.sweep_tags(tags, severities, policy['read_only'], credentials)
            if not tags:
                raise ValueError(held_templates.HELD_PASS)  # no tag at all would mean every template (``_sendable`` leaves such work out before)
    else:
        policy = {'rev': rev, 'read_only': read_only, 'source': source}
    target = {'targets': targets, 'tags': tags, 'severities': severities, 'etags': etags, 'template_policy': policy,
              'budget': dict(scan_flags.NUCLEI_DETECTION_BUDGET if detection else scan_flags.NUCLEI_SERVICE_BUDGET)}
    if detection:  # contract 10: the network/detection templates on the non-web ports (cveFeed.network_detection); the broker hands it only to a Sentinel that runs it
        target['network_detection'] = True
    if not internal:  # contract 11: outside work is judged as on a Sentinel that is not internal, so a name that now points inside is refused there (this server looks none up)
        target['external'] = True
    if credentials:  # only when an App Admin turned it on: absent means off, and a Sentinel that does not know the field never runs them
        target['allow_credential_checks'] = True
    if printer:
        return target
    services = {t: labels[t] for t in targets if t in labels}
    if services:
        target['services'] = services
    return target


def _network_detection(kind, kwargs):
    """Whether a template stream call is the network detection pass (``cveFeed.network_detection``: ``network_detection=True`` on a light stream)."""
    return kind == 'nuclei_light' and kwargs.get('network_detection') is True


NETWORK_DETECTION_WAIT = ('no live Sentinel runs the network detection pass yet (it needs Sentinel contract {since} or later); update a Sentinel that covers '
                          'this project')


def _require_network_detection(project, kind, kwargs, internal=False):
    """Raise ``ScannerUnavailable`` when a stream call is the network detection pass and no live Sentinel that covers ``project`` runs it (contract
    ``NUCLEI_DETECTION_SINCE``): an older one would leave the task queued (the broker never hands it one, ``sentinel_broker.network_detection_task``), so
    the stage waits and its ports stay due instead."""
    if not _network_detection(kind, kwargs):
        return
    from cvengine_scanner import flags as scan_flags

    from agentapi import sentinel_broker
    if not sentinel_broker.network_detection_scanner(project, internal=internal):
        # not ``_no_local``: a light-pass scanner is there, only an older one, so the scanner-wait re-test (``scanner_wait``) would send the hosts through the
        # pipeline again every few minutes until someone updates it. The ports stay due for the next scan instead.
        from cvengine.resources import ScannerUnavailable
        raise ScannerUnavailable(kind, NETWORK_DETECTION_WAIT.format(since=scan_flags.NUCLEI_DETECTION_SINCE))


def _stream_chunks(kind, targets, labels, kwargs, reviewed=False):
    """The chunk tasks of one stream call: at most ``MAX_ADDRESSES`` targets, and at most ``MAX_SERVICE_PORTS`` non-web ports a task, or
    ``NUCLEI_DETECTION_MAX_PORTS`` for the network detection pass (each port's whole budget must fit the light task's time)."""
    from cvengine_scanner import flags as scan_flags

    from cveFeed import held_templates, nuclei_services, outside_checks
    if _network_detection(kind, kwargs):
        return nuclei_services.chunks(targets, labels, MAX_ADDRESSES, max_ports=scan_flags.NUCLEI_DETECTION_MAX_PORTS)
    if outside_checks.unjudged_allowed():
        return nuclei_services.chunks(targets, labels, MAX_ADDRESSES)
    # web targets get a policy of their own (``held_templates.policy_for``), and for a Sentinel that cannot be told what to leave out other tags too. The policy and
    # the tags of a task also choose the templates of its other ports, which run the scanner library's reviewed list only, so those go in tasks of their own
    printer = kwargs.get('printer') is True
    web = [t for t in targets if held_templates.reaches(t, None if printer else labels.get(t))]
    rest = [t for t in targets if t not in set(web)]
    return nuclei_services.chunks(_sendable(kind, web, kwargs, reviewed), labels, MAX_ADDRESSES) + nuclei_services.chunks(rest, labels, MAX_ADDRESSES)


def _held_back(kind, targets, labels, kwargs, reviewed=False):
    """``[{'target', 'reason'}]`` for the web targets a pass sends nothing to because everything it asks for there is held: named as not checked, so they are
    never recorded as scanned clean."""
    from cveFeed import held_templates
    if _network_detection(kind, kwargs):
        return []
    printer = kwargs.get('printer') is True
    web = [t for t in targets if held_templates.reaches(t, None if printer else labels.get(t))]
    if not web or _sendable(kind, web, kwargs, reviewed):
        return []
    return [{'target': t, 'reason': held_templates.HELD_PASS} for t in web]


def _sendable(kind, web, kwargs, reviewed=False):
    """``web`` (web targets), or [] when everything the pass asked for on them is held: nothing of it may be sent there (``_held_back`` names them)."""
    from cvengine_scanner import flags as scan_flags

    from cveFeed import held_templates, outside_checks, validation
    if reviewed or outside_checks.unjudged_allowed():
        return web
    printer = kwargs.get('printer') is True
    tags, severities = (['tech'], ['info']) if kind == 'nuclei_light' else (kwargs.get('tags') or [], kwargs.get('severities') or scan_flags.NUCLEI_SEVERITIES.split(','))
    asked = (tags, severities, True, validation.credential_checks_allowed() and not printer)
    return web if not held_templates.selected(*asked) or held_templates.sweep_tags(*asked) else []


def _knows_reviewed(project, kind, internal=False, signed_in=False):
    """Whether the pass can be sent with the judged template set: a live Sentinel that would take it knows the field (``sentinel_broker.reviewed_scanner``).
    Without one the pass is sent in the form that is safe for every Sentinel."""
    from agentapi import sentinel_broker
    return sentinel_broker.reviewed_scanner(project, kind, internal=internal, signed_in=signed_in)


def _targets_label(chunk):
    return f'{len(chunk)} target{"s" if len(chunk) != 1 else ""}'


def _chunks(targets, size=MAX_ADDRESSES):
    return [targets[i:i + size] for i in range(0, len(targets), size)]


def _unreachable_of(result, chunk):
    """The targets of ``chunk`` that the Sentinel says it did not reach (``result['unreachable']``: bare hosts it could not resolve or connect to). A
    Sentinel that does not send the field reports none, which is what it did before it existed."""
    down = {str(h).strip().lower() for h in (result.get('unreachable') or []) if isinstance(h, str)}
    # a service port is named as the Sentinel was asked for it (``name:22``): that target alone is unreachable, not the host's other ports; a bare
    # host name or address names the target itself
    return {t for t in chunk if t.strip().lower() in down or (':' not in t.strip().strip('[]') and _bare_host(t).lower() in down)} if down else set()


def _not_checked_of(result):
    """``[{'target', 'reason'}]`` a Sentinel says it did not fully check (``result['not_checked']``), as cleaned by the broker; none from a Sentinel that
    sends no such field."""
    return [row for row in (result.get('not_checked') or []) if isinstance(row, dict) and row.get('target')]


def _refused_of(named, chunk):
    """The targets of ``chunk`` the Sentinel refused by scope (contract 11: a ``not_checked`` reason that starts with ``flags.NUCLEI_REFUSED_PREFIX``, a name
    that resolves to an address no Sentinel may scan). This server never looks the names up itself: the Sentinel's judgement is the one."""
    from cvengine_scanner import flags as scan_flags
    refused = {str(row.get('target') or '').strip().lower() for row in named if str(row.get('reason') or '').startswith(scan_flags.NUCLEI_REFUSED_PREFIX)}
    return {t for t in chunk if t.strip().lower() in refused} if refused else set()


def _cut_check_of(result, chunk, named=()):
    """``[{'target', 'reason'}]`` for the targets of ``chunk`` when its result was cut so that it is only part of the answer (``cveFeed.result_cuts.partial``: the
    tool stopped at its time limit, or findings were dropped above the cap): they were not fully checked, so they are not recorded as scanned clean and are asked again
    (the stage's back-off of a day applies, as for any port a Sentinel names). A target the Sentinel itself named in ``not_checked`` is not named twice."""
    if not result_cuts.partial(result):
        return []
    taken = {str(row.get('target') or '').strip().lower() for row in named}
    why = '; '.join(n for n in result_cuts.summary(result) if n.startswith(('findings', 'stopped')) or 'time limit' in n)[:150] or 'the result was cut'
    return [{'target': t, 'reason': f'result cut: {why}'} for t in chunk if t.strip().lower() not in taken]


NO_CHECK_REASON = 'no check exists for this service'  # the Sentinel's own words for a class it has no allowlisted template for (``client.tools.NO_CHECK_REASON``)


def _no_check_of(result, chunk, labels, kind, kwargs, named=()):
    """``[{'target', 'reason'}]`` for the service ports of ``chunk`` when the Sentinel answered the whole chunk ``no_templates: True`` for a task with no tag or
    severity filter: its allowlist is missing, unreadable or empty, or names no template of the port's class (postgres, ldap...), so nothing was checked and the
    port must not be recorded as scanned clean. With a filter (and the light pass, which is one), no matching template is an answer, not a missing check; a web
    host is not a service port. A port already in ``named`` (the Sentinel's own ``not_checked``) is not named again."""
    if result.get('no_templates') is not True or kind == 'nuclei_light' or kwargs.get('tags') or kwargs.get('severities'):
        return []
    from cveFeed import nuclei_services
    taken = {str(row.get('target') or '').strip().lower() for row in named}
    return [{'target': t, 'reason': NO_CHECK_REASON} for t in chunk if labels.get(t, nuclei_services.WEB) != nuclei_services.WEB and t.strip().lower() not in taken]


def not_finished(result, targets):
    """The targets of a finished template task that were not reached or not checked to the end (out of time, the result cut): they are not done for the day.
    A port no check exists for and a name refused by scope are answers."""
    from cvengine_scanner import flags as scan_flags
    named = _not_checked_of(result)
    partly = {str(row['target']).strip().lower() for row in named if str(row.get('reason') or '').strip().lower() != NO_CHECK_REASON
              and not str(row.get('reason') or '').startswith(scan_flags.NUCLEI_REFUSED_PREFIX)}
    partly |= {row['target'].strip().lower() for row in _cut_check_of(result, targets, named)}
    settled = {str(row['target']).strip().lower() for row in named} - partly
    return {t for t in _unreachable_of(result, targets) if t.strip().lower() not in settled} | {t for t in targets if t.strip().lower() in partly}


def _begin(stream):
    """What a template stream tells its stage about one call, empty."""
    stream.unreached = set()  # what this call could not reach (read by ``cveFeed.nuclei_scan.record_reached``): not scanned, whatever the call returns
    stream.not_checked = []  # the ports a Sentinel named as not fully checked, with the reason (``record_reached`` writes them to the activity feed)
    stream.refused = set()  # the part of it whose name the Sentinel refused (it resolves to an address no Sentinel scans): not scanned, and the stage says why
    stream.waiting = set()  # the targets whose same work is under way elsewhere, or rests: neither done nor failed, they stay due
    stream.known = set()  # the targets a run of the last day answered whose findings are in the store already: they are not reported again
    stream.answered = set()  # the targets the Sentinel says answered every request (``cveFeed.not_seen``): none from an older Sentinel, which does not know
    stream.callbacks = set()  # the targets whose Sentinel says that the checks that wait for a callback could see one
    stream.handed = []  # what the call yielded that the stage has to store (``handed_of``), then says so with ``stream.stored()``
    stream.stored = _stored_by(stream)


def _said_of(stream, data, items):
    """Keep on ``stream`` what the run behind ``data`` says about its own pass over ``items``."""
    answered = {str(t).strip().lower() for t in data.get('answered') or ()}
    stream.answered.update(t for t in items if t.strip().lower() in answered)
    if data.get('callbacks') is True:
        stream.callbacks.update(items)


def _claimed_at(data):
    """The earliest the findings of a result can have been read: when a Sentinel took its task. A run of earlier today may answer this one."""
    from agentapi.models import SentinelTask
    task = getattr(data, 'task_id', None)
    return SentinelTask._base_manager.filter(pk=task).values_list('claimed_at', flat=True).first() if task else None


def _read_pass(stream, result, chunk, labels, kind, kwargs):
    """The findings of one chunk's result as result lines, with what was not reached or not fully checked noted on ``stream``. A target the once-a-day guard
    answered from an earlier run keeps that run's coverage (reached or not, checked or not). Findings that run already put in the store are not reported a
    second time, since one that was fixed since must not come back (``stream.known``); those no stage stored are, and so are the technologies and service
    readings of the light pass, which every scan's own host rows need."""
    stream.handed += handed_of(result)
    stream.waiting.update(waiting_of(result))
    for items, data, fresh in parts_of(result, chunk):
        stream.unreached.update(_unreachable_of(data, items))
        _said_of(stream, data, items)
        mine = {t.strip().lower() for t in items}
        named = [row for row in _not_checked_of(data) if data is result or str(row.get('target')).strip().lower() in mine]
        stream.refused.update(_refused_of(named, items))
        stream.not_checked += named + _no_check_of(data, items, labels, kind, kwargs, named) + _cut_check_of(data, items, named)
        if not fresh:
            stream.known.update(items)
        found = data.get('findings', []) if fresh or kind == 'nuclei_light' else ()
        read_at = _claimed_at(data) if found else None
        for finding in found:
            yield {**_finding_to_nuclei_line(finding), 'read-at': read_at}


def wrap_nuclei_stream(scan, kind, timeout=None, internal=False):
    """A ``stream(targets_file, **kwargs) -> iterable of result-line dicts`` for ``run_light_nuclei``/``run_targeted_nuclei``/``run_nuclei``'s
    ``stream`` parameter: it hands the targets to a Sentinel in chunk tasks and yields the findings they report. The kind never runs on this
    server (``NEVER_LOCAL``): with no live scanner able to take it, ``ScannerUnavailable`` is raised here, and from the stream when a chunk could
    not be done, so the stage waits and the targets stay due. A name is never looked up here: the Sentinel judges every address a name resolves to
    and names a target it refuses in ``not_checked`` (``flags.NUCLEI_REFUSED_PREFIX``), which stays due and is said in the activity feed."""
    from cveFeed import nuclei_services
    project = scan.domain.project
    if internal:  # the target is inside a private network: only a Sentinel there can run it
        def internal_stream(targets_file, **kwargs):
            try:
                with open(targets_file, encoding='utf-8') as handle:
                    targets = [line.strip() for line in handle if line.strip()]
            except OSError:
                targets = []
            _begin(internal_stream)
            _require_network_detection(project, kind, kwargs, internal=True)
            labels = nuclei_services.labels_for(scan, targets)  # once for the whole stream, not once per chunk
            new = _knows_reviewed(project, kind, internal=True)
            internal_stream.reviewed = new  # which template set the pass ran (``cveFeed.not_seen``)
            chunks = _stream_chunks(kind, targets, labels, kwargs, new)  # every target is sent: a stage that marks its whole list scanned must not have dropped the tail
            internal_stream.not_checked += _held_back(kind, targets, labels, kwargs, new)
            with contextlib.closing(dispatch_many(project, kind, chunks, prepare=lambda chunk: (_nuclei_target(kind, chunk, kwargs, scan, labels, internal=True, reviewed=new), []), scan=scan,
                                                  internal=True, timeout=timeout, labeler=_targets_label)) as results:
                for _index, result in results:
                    if result is None:
                        raise RuntimeError('no Sentinel inside the network answered (one must declare network:internal and cover this project)')
                    yield from _read_pass(internal_stream, result, chunks[_index], labels, kind, kwargs)
        _begin(internal_stream)
        internal_stream.chunks_itself = True  # the caller hands over the whole list: this splits it and runs the chunks side by side
        return internal_stream
    if not any_scanner_for(project, kind):
        _no_scanner(kind, project)  # raises ScannerUnavailable: the kind has no local path

    def stream(targets_file, **kwargs):
        _begin(stream)
        try:
            with open(targets_file, encoding='utf-8') as handle:
                targets = [line.strip() for line in handle if line.strip()]
        except OSError:
            targets = []
        if not targets:  # nothing readable to send
            return
        _require_network_detection(project, kind, kwargs)
        labels = nuclei_services.labels_for(scan, targets)  # what speaks on each host:port, read once for the whole stream
        # one task per chunk of MAX_ADDRESSES targets and at most MAX_SERVICE_PORTS ports that are not web, several at once: the caller marks the whole list
        # scanned, so none may be dropped
        new = _knows_reviewed(project, kind)
        stream.reviewed = new  # which template set the pass ran (``cveFeed.not_seen``)
        chunks = _stream_chunks(kind, targets, labels, kwargs, new)
        stream.not_checked += _held_back(kind, targets, labels, kwargs, new)

        def prepare(chunk):
            return _nuclei_target(kind, chunk, kwargs, scan, labels, reviewed=new), []
        with contextlib.closing(dispatch_many(project, kind, chunks, prepare=prepare, scan=scan, timeout=timeout, labeler=_targets_label)) as results:
            for index, result in results:
                if result is None:
                    # the dispatcher raises ScannerUnavailable for a chunk no Sentinel finished; one that comes back empty anyway is never read as scanned
                    from cvengine.resources import ScannerUnavailable
                    raise ScannerUnavailable(kind, 'no scanner returned a result for a chunk')
                yield from _read_pass(stream, result, chunks[index], labels, kind, kwargs)
    _begin(stream)
    stream.chunks_itself = True  # the caller hands over the whole list: this splits it and runs the chunks side by side
    stream.signed_in = signed_in_stream(scan, kind, timeout)
    return stream


def signed_in_stream(scan, kind, timeout=None):
    """``run(items, **kwargs) -> iterable of result-line dicts``: a signed-in pass (``cveFeed.auth_nuclei``) over ``items`` (``auth_checks.PlanItem``:
    an origin URL and the stored credential that covers it) through the built-in scanner. One task per credential and chunk of origins, carrying
    ``secret_ref`` (a reference to the credential, never its value): the built-in scanner takes it, or an external Sentinel the credential's owner allowed
    (``signin_delivery.decision``), and reads the credential once through ``POST sentinel/tasks/<id>/secret``. Any other Sentinel is never offered it
    (``sentinel_broker.SentinelEff.refusal``). With no Sentinel live that may read the stored sign-in, the pass waits (``ScannerUnavailable``): nothing is recorded and the targets stay due. The lines are
    redacted by the caller."""
    project = scan.domain.project

    def run(items, **kwargs):
        from agentapi import sentinel_broker
        from cveFeed import auth_checks
        _begin(run)  # ``run.stored()``: the stage stored what this call yielded
        kwargs = {k: v for k, v in kwargs.items() if k != 'secret_file'}
        new = _knows_reviewed(project, kind, signed_in=True)
        run.reviewed = new  # which template set the pass ran (``cveFeed.not_seen``)
        for credential, _domains in auth_checks.entries_for(items):
            urls = _sendable(kind, [item.url for item in items if item.credential.pk == credential.pk], kwargs, new)
            for chunk in _chunks(urls):
                result = dispatch_or_none(project, kind, _nuclei_target(kind, chunk, kwargs, reviewed=new), scan=scan, timeout=timeout,
                                          secret_ref=sentinel_broker.secret_ref_for(credential.pk))
                if result is None or waiting_of(result):  # dispatch_or_none raised ScannerUnavailable when no scanner took it: this is only a task that ended without a result, or one whose origins are partly under way elsewhere
                    from cvengine.resources import ScannerUnavailable
                    raise ScannerUnavailable(kind, 'the built-in scanner returned no result for a signed-in pass')
                run.handed += handed_of(result)
                for _urls, data, fresh in parts_of(result, chunk):
                    _said_of(run, data, _urls)
                    if not fresh:
                        run.known.update(_urls)
                    for finding in data.get('findings', []) if fresh else ():
                        yield _finding_to_nuclei_line(finding)
    _begin(run)
    return run


# --- WordPress scan: a wrapping runner(url, token) -> report, like cveFeed.wpscan_scan's own seam ------------------------------

def prefetch_wpscan(project, scan, urls, token, internal=False, timeout=None):
    """Inside a StageRun, send the WordPress scan task of every site in ``urls`` before the stage's loop over them (``prefetch``), with the target and host
    the runner of ``wrap_wpscan_runner`` gives each, so the loop finds every report in one pass. Outside a StageRun it does nothing."""
    from urllib.parse import urlsplit
    items = []
    for url in urls:
        if internal:
            host = urlsplit(url).hostname or ''
            items.append(({'url': url}, host, [host]))
        else:
            items.append(({'url': url}, '', None))
    prefetch(project, 'wpscan', items, scan=scan, timeout=timeout, internal=internal, shared={'token': token})


def wrap_wpscan_runner(project, scan=None, timeout=None, internal=False):
    """A ``runner(url, token) -> report`` for ``wpscan_scan.run_wpscan``'s own ``runner`` parameter. The kind is in ``NEVER_LOCAL``: it runs on a
    Sentinel or not at all, so with no scanner able to take it this raises ``resources.ScannerUnavailable`` (the stage waits and the sites stay due).
    The project's vulnerability API token travels with the dispatched task for this one run only: ``dispatch_or_none``'s ``redact_target`` scrubs it
    from the stored task once the task is done, failed or expired, so it never sits in the database beyond that. A Sentinel's reported outcome is
    classified by ``cveFeed.wpscan_scan._classify``, so a dispatched site ends up ``NotWordPress``/``Blocked``/a normal report."""
    from cveFeed.wpscan_scan import Unfinished, _classify

    def redact(target):
        return {**target, 'token': '***'} if target.get('token') else target
    if internal:  # a site inside a declared internal network: only a Sentinel inside it may scan it
        from urllib.parse import urlsplit

        def internal_runner(url, token):
            host = urlsplit(url).hostname or ''
            result = dispatch_or_none(project, 'wpscan', {'url': url, 'token': token}, host=host, ips=[host], scan=scan, timeout=timeout,
                                      internal=True, redact_target=redact)
            if result is None:
                raise Unfinished('no Sentinel inside the network ran the WordPress scan (one must declare network:internal and wpscan and cover this project)')
            return _classify(result.get('report'), result.get('returncode', 1), result.get('stderr_tail', ''), token)
        return internal_runner
    if not any_scanner_for(project, 'wpscan'):
        _no_scanner('wpscan', project)  # NEVER_LOCAL: raises ScannerUnavailable

    def runner(url, token):
        result = dispatch_or_none(project, 'wpscan', {'url': url, 'token': token}, scan=scan, timeout=timeout, redact_target=redact)
        if result is None:  # the task was not finished and the kind may not run here (dispatch_or_none raised already): nothing was read
            raise Unfinished('no Sentinel finished the WordPress scan')
        runner.last_sentinel = _sentinel_name(result.agent_id)  # a stage whose every site reads as down names the Sentinel that said so
        return _classify(result.get('report'), result.get('returncode', 1), result.get('stderr_tail', ''), token)
    runner.last_sentinel = ''
    return runner


def _sentinel_name(agent_id):
    from agentapi.models import Agent
    return (Agent.objects.filter(pk=agent_id).values_list('name', flat=True).first() or '') if agent_id else ''


def wrap_wpscan_thorough_runner(project, scan=None, timeout_seconds=None):
    """A ``runner(url, token) -> report`` for ``wpscan_scan.run_thorough``: the thorough pass of one site as one ``wpscan_thorough`` task, which
    runs for hours. The task carries its own time limit (``timeout_seconds``, the target's value, held to the contract's range); the wait for the
    report is that limit plus ``sentinel_stream.REPORT_GRACE``, and the broker keeps the task's lease alive for the same time and no longer
    (``sentinel_broker.max_runtime``), so a Sentinel that is alive but never finishes still frees its slot. The kind is in ``NEVER_LOCAL``: with no
    scanner able to take it, or none finishing it, this raises ``resources.ScannerUnavailable`` (the host stays pending). The token is scrubbed from
    the stored task as for the quick pass. The outcome is classified by ``cveFeed.wpscan_scan._classify``."""
    from cveFeed import wpscan_scan
    seconds = timeout_seconds or wpscan_scan.thorough_timeout()
    seconds = min(wpscan_scan.MAX_THOROUGH_TIMEOUT, max(wpscan_scan.MIN_THOROUGH_TIMEOUT, int(seconds)))
    if not any_scanner_for(project, 'wpscan_thorough'):
        _no_scanner('wpscan_thorough', project)  # NEVER_LOCAL: raises ScannerUnavailable

    def runner(url, token):
        target = {'url': url, 'token': token, 'timeout_seconds': seconds}
        result = dispatch_or_none(project, 'wpscan_thorough', target, scan=scan, timeout=seconds + _report_grace(),
                                  redact_target=lambda t: {**t, 'token': '***'} if t.get('token') else t)
        if result is None:  # the task was not finished and the kind may not run here (dispatch_or_none raised already): nothing was read
            raise wpscan_scan.Unfinished('no Sentinel finished the thorough WordPress scan')
        return wpscan_scan._classify(result.get('report'), result.get('returncode', 1), result.get('stderr_tail', ''), token)
    return runner


def _report_grace():
    from agentapi import sentinel_stream
    return sentinel_stream.REPORT_GRACE


# --- the kinds of contract version 3: one task per item, several at once, through dispatch_many -----------------------------------------------
#
# waf, nmap_full, nmap_verify, node2shell, rdp_shot, db_probe, path_probe and nuclei_validate (docs/SCANNER-ARCHITECTURE.md, section B). Each stage
# asks ``scanner_or_local`` first: True sends its items with ``dispatch_each``; ``ScannerUnavailable`` when no scanner can take the kind, which the
# stage turns into "waiting" with its targets left due. An item a Sentinel did not finish stays due: ``dispatch_each`` raises ``ScannerUnavailable`` once
# the others are in.

def scanner_or_local(project, kind):
    """True when a live Sentinel can take ``kind`` work of ``project``; ``ScannerUnavailable`` when none can (the kind never runs here)."""
    if any_scanner_for(project, kind):
        return True
    _no_scanner(kind, project)


def dispatch_each(project, kind, items, target_of, scan=None, label_of=None, ips_of=None):
    """Send one ``kind`` task per entry of ``items`` (``target_of(item)`` is its target, ``None`` to keep it here) and yield ``(index, result)`` as each
    finishes: the task's typed result, or ``None`` for an item ``target_of`` kept
    here (no task was made). Raises ``ScannerUnavailable`` after the finished ones are yielded when a Sentinel did not finish one."""
    items = list(items)
    if not items:
        return

    def prepare(chunk):
        item = items[chunk[0]]
        target = target_of(item)
        if target is None:
            return None
        return target, list(ips_of(item)) if ips_of else []
    labeler = (lambda chunk: label_of(items[chunk[0]])) if label_of else None
    with contextlib.closing(dispatch_many(project, kind, [[i] for i in range(len(items))], prepare=prepare, scan=scan, labeler=labeler)) as results:
        yield from results


def _project_of(project_id):
    from dashboard.models import Project
    return Project.objects.select_related('org').filter(pk=project_id).first() if project_id else None


# waf: one site, at the address the server vetted -------------------------------------------------------------------------------------------

def waf_target(url, ip):
    """The ``waf`` target for a site root ``url`` reached at ``ip``, or ``None`` when the URL has no host."""
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    if not parts.hostname or not ip:
        return None
    scheme = parts.scheme if parts.scheme in ('http', 'https') else 'https'
    return {'host': parts.hostname, 'ip': ip, 'port': parts.port or (443 if scheme == 'https' else 80), 'scheme': scheme}


def waf_outcome(result):
    """A Sentinel's ``waf`` result as ``{'products', 'generic', 'error'}``, through the one product rule (``waf_fingerprint._named``)."""
    from cveFeed import waf_fingerprint
    products = waf_fingerprint._named((p.get('name'), p.get('manufacturer')) for p in (result.get('products') or [])[:waf_fingerprint.MAX_PRODUCTS])
    return {'products': products, 'generic': result.get('generic') is True and not products, 'error': ''}


# nmap_full and nmap_verify: one address, the raw report read by the scanner library's parse_xml --------------------------------------------------

TARPIT_PORTS = 100  # the most open ports kept of one address: more is a tarpit or a filtering device that answers on nearly every port
TARPIT_NOTE = 'port list truncated: this host answers on an unusually large number of ports (tarpit or filtering device)'
_TARPIT_ELEMENT = re.compile(r'<cvengine-note kind="port-list-truncated" open-ports="([0-9]{1,6})"')


def nmap_hosts(xml, address):
    """The host records of a Sentinel's raw report, read by the scanner library's ``parse_xml`` (strict, hardened against a custom ENTITY
    declaration) and cut to ``address``: a report that names any other host never puts it in the inventory. A host with more than ``TARPIT_PORTS``
    open TCP ports keeps the ones that named themselves, then the lowest others, ``TARPIT_PORTS`` in all (more only when more named
    themselves), and carries ``port_list_truncated`` (True) and ``open_ports_seen`` (how many open ports the scan counted, at least that many when the Sentinel cut its report): a Sentinel's own ``cvengine-note`` element says so, and a report from one that does
    not (an older Sentinel, up to the size cap) is cut here the same way. No field is added to the wire: the note is inside the report text."""
    from cveFeed import port_flood
    from cveFeed.port_inventory import parse_xml
    from cveFeed.udp_scan import normalize_address  # nmap prints ``2001:db8::1`` for what the database may hold as ``2001:0db8::1``: both sides, as the UDP path does
    text = xml or ''
    asked = normalize_address(address)
    hosts = [h for h in parse_xml(text, strict=True) if normalize_address(h.get('ip')) == asked]
    note = _TARPIT_ELEMENT.search(text)
    reported = int(note.group(1)) if note else 0
    for host in hosts:
        ports = host.get('ports') or []
        open_tcp = [p for p in ports if p.get('state', 'open') == 'open' and p.get('protocol', 'tcp') in ('', 'tcp')]
        if note is None and len(open_tcp) <= TARPIT_PORTS:
            continue
        # a port that named itself is kept first, whatever its number, then the lowest others up to the limit
        named = {p['number'] for p in open_tcp if port_flood.proven_record(p)}
        others = [n for n in sorted(p['number'] for p in open_tcp) if n not in named]
        keep = named | set(others[:max(0, TARPIT_PORTS - len(named))])
        host['ports'] = [p for p in ports if p not in open_tcp or p['number'] in keep]
        host['port_list_truncated'] = True
        host['open_ports_seen'] = max(reported, len(open_tcp))
    return hosts


def _scanner_first(project, kind):
    """``scanner_or_local`` for work that has a project only when its address is attached to one: no project means ``ScannerUnavailable``."""
    if project is not None:
        return scanner_or_local(project, kind)
    from cvengine.resources import ScannerUnavailable
    raise ScannerUnavailable(kind, 'the address is attached to no project a scanner could take it for')


def try_nmap_full(project, address, scan=None):
    """The host records (``nmap_hosts``) of a full TCP sweep of ``address`` on a Sentinel. Raises ``ScannerUnavailable`` when no scanner can take it:
    the sweep never runs here."""
    return _hosts_of_task(project, 'nmap_full', {'address': address}, address, scan)


def _hosts_of_task(project, kind, target, address, scan=None):
    from cvengine.resources import ScannerUnavailable
    _scanner_first(project, kind)  # raises when no scanner can take it (these kinds never run here)
    result = dispatch_or_none(project, kind, target, ips=[address], scan=scan)
    if result is None:
        raise ScannerUnavailable(kind, 'no scanner finished the work')
    if kind != 'nmap_verify' or not getattr(result, 'reused', None):
        return nmap_hosts(result.get('xml'), address)
    merged = None  # ports read by an earlier run of the last day, and the rest by this one: one record
    for ports, data, _fresh in parts_of(result, target.get('ports') or ()):
        for host in nmap_hosts(data.get('xml'), address):
            host['ports'] = [p for p in host.get('ports') or [] if p['number'] in set(ports)]
            if merged is None:
                merged = host
            else:
                merged['ports'] = merged['ports'] + host['ports']
    return [merged] if merged is not None else []


def nmap_verify_target(address, ports, version_all=False, intensity=None, scripts=(), host_timeout=None):
    """The ``nmap_verify`` target: service detection on ``ports`` of ``address``, at full intensity (``version_all``) or ``intensity``, with the named safe
    NSE scripts (a Sentinel runs only the ones on its own reviewed list) and a per-host timeout in seconds."""
    target = {'address': str(address), 'ports': sorted({int(p) for p in ports})[:MAX_ADDRESSES]}
    if version_all:
        target['version_all'] = True
    elif intensity is not None:
        target['version_intensity'] = int(intensity)
    names = [n for n in (scripts or []) if n]
    if names:
        target['scripts'] = names[:12]
    if host_timeout:
        target['host_timeout'] = max(10, min(600, int(host_timeout)))
    return target


def try_nmap_verify(project, target, scan=None):
    """The host records (``nmap_hosts``) of an ``nmap_verify`` task on a Sentinel. Raises ``ScannerUnavailable`` when no scanner can take it. Each says
    ``service_probe``: the run asked every port it lists what runs there (cveFeed.port_flood). An industrial port is taken out of the task while the owner of
    the server has not allowed probes there, and a task of such ports only is refused (``ValueError``): its callers leave them out themselves."""
    from cveFeed import safe_tools
    ports = [p for p in target['ports'] if not safe_tools.syn_only(p)]
    if not ports:
        raise ValueError(safe_tools.INDUSTRIAL_OFF)
    target = {**target, 'ports': ports}
    return [{**host, 'service_probe': True} for host in _hosts_of_task(project, 'nmap_verify', target, target['address'], scan)]


# node2shell: the vendored detector on the scanner, the detector's own result shape ---------------------------------------------------------

def node2shell_outcome(result):
    """A Sentinel's ``node2shell`` result in the detector's own result shape (the detector's own dict)."""
    return {'vulnerable': result.get('vulnerable'), 'verdict': result.get('verdict') or '', 'reason': result.get('reason') or '',
            'status_code': result.get('status_code'), 'response': result.get('evidence') or ''}


# rdp_shot: the PNG comes back, the reading of it stays here -----------------------------------------------------------------------------------

def rdp_image(result):
    """The PNG bytes of a Sentinel's ``rdp_shot`` result (``clean_result`` checked them), or ``None`` when nothing was painted."""
    import base64
    if not result.get('painted') or not result.get('image'):
        return None
    return base64.b64decode(result['image'])


# path_probe: the path a scanner's packets leave from -------------------------------------------------------------------------------------------

def try_path_probe(groups):
    """The path survey rows (``cveFeed.path_probe.survey``'s shape), one task per project of ``groups`` (``{project_id: [(ip, port)]}``, so no task
    names another tenant's address); ``None`` when no address of ``groups`` belongs to a project. The built-in scanner takes it while the install has
    one; with none, the project's own Sentinels do, and each of their rows names the Sentinel that measured it (``sentinel``: its agent id), since
    that path is that machine's, not this install's (``cveFeed.path_probe.check`` keeps a verdict per Sentinel). Raises ``ScannerUnavailable`` when no
    scanner can take it: the survey never runs here."""
    from cvengine.resources import ScannerUnavailable
    projects = [(p, targets) for p, targets in ((_project_of(pid), t) for pid, t in groups.items()) if p is not None]
    if not projects:
        return None
    if not any(any_scanner_for(p, 'path_probe') for p, _t in projects):
        _no_scanner('path_probe', projects[0][0])  # raises: this kind never runs here
    rows = []
    for project, targets in projects:
        if not any_scanner_for(project, 'path_probe'):
            continue
        result = dispatch_or_none(project, 'path_probe', {'targets': [{'ip': ip, 'port': port} for ip, port in targets]},
                                  ips=[ip for ip, _port in targets])
        if result is not None:
            found = result.get('results') or []
            rows.extend(found if result.ran_here else [{**row, 'sentinel': result.agent_id} for row in found])
    if not rows:
        raise ScannerUnavailable('path_probe', 'no scanner returned a path survey')
    return rows


def os_reliable(result):
    """The ``os_reliable`` of an nmap result for ``port_inventory.persist_inventory``: ``None`` for the built-in scanner (this server's own path,
    ``cveFeed.os_detection``), else whether the Sentinel says its guesses describe the hosts (not Docker Desktop's network) and its own measured
    path (``path_probe`` run by it) does not lose the malformed probes."""
    if getattr(result, 'ran_here', False):
        return None
    from cveFeed import os_detection
    return result.get('os_reliable') is not False and os_detection.sentinel_guess_believed(getattr(result, 'agent_id', None))


# nuclei_validate: an AI-written or approved check, on the built-in scanner or the project's own Sentinels (agentapi.ai_checks) ---------------

def _carrier_project(project, text=None):
    """The project a ``nuclei_validate`` task in mode ``validate`` (the AI's own draft, checked before promotion) is filed under, or ``None``.

    While the install has a built-in scanner (whose scope is the whole instance): the one the work is for, else the oldest. With none, the draft runs
    on a tenant's own Sentinel, so it goes only to a project that owns a target matched to the draft's CVE (``ai_checks.draft_projects``, review D7):
    the one the work is for when it is such a project, else the oldest such project one of its own Sentinels can take it for. Never another
    tenant's Sentinel: with no such project, ``None``, and the draft waits."""
    from agentapi import ai_checks
    if ai_checks.builtin_in_use():
        if project is not None and not isinstance(project, int):
            return project
        if project:
            return _project_of(project)
        from dashboard.models import Project
        return Project.objects.select_related('org').order_by('id').first()
    owners = ai_checks.draft_projects(text) if text else []
    if project is not None:
        project_id = getattr(project, 'pk', project)
        return (project if not isinstance(project, int) else _project_of(project)) if project_id in owners else None
    for project_id in owners[:200]:
        candidate = _project_of(project_id)
        if candidate is not None and any_scanner_for(candidate, 'nuclei_validate'):
            return candidate
    return None


def nuclei_validate_ready(project=None, cve=None):
    """Raise ``ScannerUnavailable`` when a new template could not be checked now, so the AI is not asked for one first. Records nothing. While the
    install has a built-in scanner: a live one. With none (review D7): a live contract-4 Sentinel of ``project`` (the project the work is for), or
    with no project, of a project that owns a target matched to ``cve`` (any project's own Sentinel when neither is named, which only answers
    whether anything could run checks at all; no task is filed by this)."""
    from agentapi import ai_checks
    from cvengine.resources import ScannerUnavailable
    if ai_checks.builtin_in_use():
        carrier = _carrier_project(project)
        ok = carrier is not None and any_scanner_for(carrier, 'nuclei_validate')
    elif project is not None:
        carrier = project if not isinstance(project, int) else _project_of(project)
        ok = carrier is not None and any_scanner_for(carrier, 'nuclei_validate')
    else:
        from dashboard.models import Project
        candidates = Project.objects.select_related('org').order_by('id')
        if cve is not None:
            candidates = candidates.filter(pk__in=ai_checks.cve_projects([cve.pk]))
        ok = any(any_scanner_for(p, 'nuclei_validate') for p in candidates[:200])
    if not ok:
        raise ScannerUnavailable('nuclei_validate', 'no live scanner can check a new template (the built-in scanner, or a Sentinel of contract 4 '
                                                    'or newer of a project that owns a target of this CVE when there is none)')


def _gate(mode, text, project=None, targets=None):
    """Why ``text`` is not sent as a check in ``mode`` at all, or "": the server's approval (``ai_checks.approval_problem``). While the install has a
    built-in scanner it is the built-in rule; with none (a Sentinel of a customer network runs it), the content rules and the approval record of
    exactly this text, bound to ``project`` and ``targets`` (review D3). Nothing that fails is ever put in a task."""
    from agentapi import ai_checks
    builtin = ai_checks.builtin_in_use()
    return ai_checks.approval_problem(mode, text, builtin=builtin, project=project, targets=targets)


def try_nuclei_validate(text, project=None):
    """``(valid, output, fixture_ok, fixture_note)`` for a draft's syntax check and benign-fixture run on a scanner (``ai_checks``: the built-in
    scanner while the install has one, else a Sentinel of a project that owns a target of the draft's CVE). A draft the server's gate refuses is
    answered here as not valid and never sent. Raises ``ScannerUnavailable`` when no scanner can take it: the check never runs on this server, and
    never on another tenant's Sentinel (it waits).

    A draft is shared by every project of the server, and without the built-in scanner it is a tenant's own machine that answers. So a "no" counts only when the
    Sentinels of two organizations say it, or of the only one the CVE concerns (``_ask_organizations``). A "yes" passes on to the other gates. An answer that
    is neither (``draft_verdict``) and no answer are the same thing: ``ScannerUnavailable``, whose ``why`` says what happened."""
    from agentapi import ai_checks
    from cvengine.resources import ScannerUnavailable
    if not ai_checks.builtin_in_use():
        problem = ai_checks.content_problem('validate', text)
        if problem:
            return False, problem, None, ''
    carrier = _carrier_project(project, text)
    if carrier is None:
        named = _project_of(project) if isinstance(project, int) else project
        if named is not None and not ai_checks.builtin_in_use() and any_scanner_for(named, 'nuclei_validate'):
            problem = ai_checks.binding_problem('validate', text, named, None)
            if problem and not ai_checks.draft_rows(text).exists():
                return False, problem, None, ''  # no draft holds this text: it never will, so it is refused rather than left waiting
        if named is None and ai_checks.draft_rows(text).exists() and not ai_checks.draft_projects(text):
            raise ScannerUnavailable('nuclei_validate', NO_TARGET)  # a Sentinel may well be live: there is nobody to check the template for
        raise ScannerUnavailable('nuclei_validate', 'no Sentinel of a project that owns a target of this CVE can check the template now')
    return _ask_draft(carrier, text) if ai_checks.builtin_in_use() else _ask_organizations(carrier, text)


DRAFT_SECONDS = 300  # a syntax check and the control take a minute and a half at most; with the longest wait for a free slot one Sentinel costs 600 seconds
SLOW_SECONDS = 30  # a Sentinel that cost more than this ends the pass: no second organization is asked in it
SILENT_SECONDS = 3600  # an organization whose Sentinels took a draft and did not report is left alone for this long, so the others get their turn
MATCHED = 'matched'  # how the control of a Sentinel names a real false match; every other note says that it could not run
NO_CONTROL = 'the Sentinel did not run the benign control'
NO_TARGET = 'no host here runs the product this CVE names, so the check waits until one does'
SILENT = 'a Sentinel took the check and gave no answer'
CONTROL_TRIES = 3  # as often in a day one organization's Sentinels are asked about a draft whose control does not run there


def draft_verdict(valid, output, fixture_ok, note):
    """What an answer on a draft says: ``'yes'``, ``'no'``, or ``''`` for an answer that judges nothing. A no is a template the scanner does not accept, with
    the scanner's words for it, or one that matched the benign page. A control that timed out or could not start is reported as ``fixture_ok`` False too, and it
    says nothing about the template."""
    if not valid:
        return 'no' if str(output or '').strip() else ''
    if fixture_ok is True:
        return 'yes'
    return 'no' if fixture_ok is False and str(note or '').startswith(MATCHED) else ''


def draft_clock():
    """Seconds for the time limits of a pass over the drafts (one name, so that a test can turn the clock)."""
    return time.monotonic()


def _ask_draft(carrier, text):
    """One scanner's yes or no on a draft, asked for the project ``carrier``; ``ScannerUnavailable`` when it gave neither."""
    from agentapi import ai_checks
    from cvengine.resources import ScannerUnavailable
    problem = _gate('validate', text, project=carrier)
    if problem:
        return False, problem, None, ''
    scanner_or_local(carrier, 'nuclei_validate')  # raises when no scanner is live
    result = dispatch_or_none(carrier, 'nuclei_validate', ai_checks.target('validate', text), timeout=min(DRAFT_SECONDS, _dispatch_timeout('nuclei_validate')))
    if result is None:
        raise ScannerUnavailable('nuclei_validate', SILENT)
    answer = result.get('valid') is True, result.get('output') or '', result.get('fixture_ok'), result.get('fixture_note') or ''
    if not draft_verdict(*answer):
        raise ScannerUnavailable('nuclei_validate', NO_CONTROL if answer[0] else SILENT)
    return answer


ONE_NO = 'a Sentinel of one organization did not accept this check, and one of a second organization must say so too'
DRAFT_NO_SECONDS = 24 * 3600  # one organization's "no" on a draft is kept this long, so its Sentinel is not asked again while another's is waited for


def _signed_by_upstream(text):
    """Whether a draft is, to the letter, a file upstream signed. It is the check of every organization, so the "no" of the only one that has the product today
    does not end it: a second organization's, or none for a while, says more."""
    from agentapi import ai_checks
    from cveFeed import upstream_templates
    return any(row.upstream_path and not upstream_templates.official_problem(row) for row in ai_checks.draft_rows(text))


def _ask_organizations(carrier, text):
    """The answer on a draft from the Sentinels of the organizations whose projects own a target of its CVE, ``carrier``'s first: the first "yes", or the "no"
    of two organizations, or of every one there is (``_signed_by_upstream``: of two). One "no" while another organization could not be asked settles nothing: ``ScannerUnavailable``, the draft
    waits. Projects without an organization are the server owner's and count as one. A Sentinel that takes the check and does not report costs minutes, so a
    pass asks one of them at most, and its organization is left alone for an hour."""
    from django.core.cache import cache

    from agentapi import ai_checks
    from cvengine.resources import ScannerUnavailable
    from dashboard.models import Org, Project
    groups = {carrier.org_id: [carrier]}
    for project in Project.objects.filter(pk__in=ai_checks.draft_projects(text)[:200]).select_related('org').order_by('id'):
        groups.setdefault(project.org_id, []).append(project)
    if Org.objects.count() < 2 or (len(groups) == 1 and not _signed_by_upstream(text)):
        return _ask_draft(carrier, text)
    key, said, away, began = f'cvengine:draft-no:{ai_checks.digest(text)}:', {}, None, draft_clock()
    rests = f'cvengine:draft-control:{ai_checks.digest(text)}:'
    for org in groups:
        kept = cache.get(f'{key}{org}')
        if kept:
            said[org] = tuple(kept)
    for org, projects in groups.items():
        if len(said) >= 2 or draft_clock() - began > SLOW_SECONDS:
            break
        if cache.get(f'cvengine:draft-silent:{org}'):
            away = away or ScannerUnavailable('nuclei_validate', SILENT)
            continue
        if (cache.get(f'{rests}{org}') or 0) >= CONTROL_TRIES:
            away = away or ScannerUnavailable('nuclei_validate', NO_CONTROL)
            continue
        project = None if org in said else next((p for p in projects if any_scanner_for(p, 'nuclei_validate')), None)
        if project is None:
            continue
        asked = draft_clock()
        try:
            answer = _ask_draft(project, text)
        except ScannerUnavailable as exc:
            away = exc
            if exc.why == NO_CONTROL:
                cache.set(f'{rests}{org}', (cache.get(f'{rests}{org}') or 0) + 1, DRAFT_NO_SECONDS)
            if draft_clock() - asked > SLOW_SECONDS:
                cache.set(f'cvengine:draft-silent:{org}', 1, SILENT_SECONDS)
            continue
        if draft_verdict(*answer) == 'yes':
            return answer
        said[org] = answer
        cache.set(f'{key}{org}', answer, DRAFT_NO_SECONDS)
    if len(said) >= 2:
        return next(iter(said.values()))
    if said:
        raise ScannerUnavailable('nuclei_validate', ONE_NO)
    raise away or ScannerUnavailable('nuclei_validate', 'no Sentinel of a project that owns a target of this CVE can check the template now')


NOT_REPORTED = 'not tested: the scanner reported no result for this host'


TEMPLATE_INDEX_WAIT = ('no live Sentinel runs installed templates from the template index yet (it needs Sentinel contract {since} or later); update a Sentinel '
                       'that covers this project')


def _outcomes_of(result, items, own, known):
    """``{host: outcome}`` a template test result adds to ``known``; of an earlier task (``own`` False) only the hosts it answers for this one."""
    out = {}
    for outcome in result.get('outcomes') or []:
        if outcome['host'] not in known and (own or outcome['host'] in items):
            out.setdefault(outcome['host'], outcome)
    return out


def try_installed_template_test(relative, sha256, hosts, project):
    """``(outcomes, text)`` of the installed template at ``relative`` (its path in the pinned release, with the ``sha256`` the template index records) run on
    a scanner against ``hosts`` of ``project``, as ``try_template_test`` does for a text. The task names the path and hash, never the text (contract 11:
    this server keeps no copy of the templates); the Sentinel reads exactly that file from its own image and sends its text back, which is checked against
    the hash here and returned for reading what a hit showed (``text`` is '' when no result carried it). Only a Sentinel of contract 11 or later is given
    such a task (``sentinel_broker.installed_check_task``); with none live every host is reported as not tested and stays due."""
    from cvengine_scanner import flags as scan_flags

    from agentapi import ai_checks, sentinel_broker
    from cvengine.resources import ScannerUnavailable
    project = _project_of(project) if isinstance(project, int) else project
    hosts = list(hosts)
    builtin = ai_checks.builtin_in_use()
    problem = ai_checks.installed_problem(relative, sha256, builtin=builtin, project=project, targets=None if builtin else hosts)
    if problem:
        why = problem if problem.startswith('not tested') else f'not tested: {problem}'
        return [{'host': host, 'vulnerable': False, 'output': '', 'error': why[:300]} for host in hosts], ''
    chunks = _chunks(hosts)
    by_host, waiting, text = {}, None, ''
    try:
        scanner_or_local(project, 'nuclei_validate')  # raises ScannerUnavailable when no scanner is live
        if not sentinel_broker.installed_check_scanner(project):
            raise ScannerUnavailable('nuclei_validate', TEMPLATE_INDEX_WAIT.format(since=scan_flags.TEMPLATE_INDEX_SINCE))
    except ScannerUnavailable as exc:
        waiting = exc
        chunks = []
    try:
        with contextlib.closing(dispatch_many(project, 'nuclei_validate', chunks, labeler=_targets_label,
                                              prepare=lambda chunk: (ai_checks.installed_target(relative, sha256, chunk), []))) as results:
            for _index, result in results:
                if result is None:
                    continue
                for items, data, _fresh in parts_of(result, chunks[_index]):
                    ran = data.get('template')
                    if isinstance(ran, str) and ai_checks.same_hash(ai_checks.digest(ran), sha256):
                        text = ran
                    by_host.update(_outcomes_of(data, items, data is result, by_host))
    except ScannerUnavailable as exc:
        waiting = exc
    out = []
    for host in hosts:
        if host in by_host:
            out.append(by_host[host])
        else:
            error = f'not tested: no scanner could take this work ({waiting.kind})' if waiting else NOT_REPORTED
            out.append({'host': host, 'vulnerable': False, 'output': '', 'error': error})
    return out, text


def try_template_test(text, hosts, project):
    """The outcomes (one ``{host, vulnerable, output, ...}`` per host, in order) of the approved template ``text`` run on a scanner (the built-in
    one while the install has one, else a Sentinel of the project: ``ai_checks``) against ``hosts`` of ``project`` (the project the hosts belong to),
    in tasks of at most ``MAX_ADDRESSES``. A template the server's gate refuses is never sent: every host is reported as not tested with the reason.
    A host a finished chunk left out, or one no scanner could take (the kind never runs here), is reported as not tested (an error outcome), so it
    stays due."""
    from agentapi import ai_checks
    from cvengine.resources import ScannerUnavailable
    project = _project_of(project) if isinstance(project, int) else project
    hosts = list(hosts)
    problem = _gate('test', text, project=project, targets=hosts)
    if problem:
        why = problem if problem.startswith('not tested') else f'not tested: {problem}'
        return [{'host': host, 'vulnerable': False, 'output': '', 'error': why[:300]} for host in hosts]
    chunks = _chunks(hosts)
    by_host, waiting = {}, None
    try:
        scanner_or_local(project, 'nuclei_validate')  # raises ScannerUnavailable when no scanner is live
    except ScannerUnavailable as exc:
        waiting = exc
        chunks = []
    try:
        with contextlib.closing(dispatch_many(project, 'nuclei_validate', chunks, labeler=_targets_label,
                                              prepare=lambda chunk: (ai_checks.target('test', text, chunk), []))) as results:
            for _index, result in results:
                if result is None:
                    continue
                for items, data, _fresh in parts_of(result, chunks[_index]):
                    by_host.update(_outcomes_of(data, items, data is result, by_host))
    except ScannerUnavailable as exc:
        waiting = exc
    out = []
    for host in hosts:
        if host in by_host:
            out.append(by_host[host])
        else:
            error = f'not tested: no scanner could take this work ({waiting.kind})' if waiting else NOT_REPORTED
            out.append({'host': host, 'vulnerable': False, 'output': '', 'error': error})
    return out
