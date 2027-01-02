"""One recorded decision per new CVE and project: what it takes to know whether the hosts are affected, and getting it.

A CVE is decided when it is stored, and again when it joins a known exploited list. The order never changes, and each step keeps its evidence:

* a. Which current hosts run a product the CVE names, and does what is stored already say affected or not affected (``proof.cve_path``)?
* b. If not: which fact is missing? A version is looked for first in the pages of the host that are stored already (``cveFeed.stored_pages``). Can it be read from
  outside? Then the read is queued at once (``CVEDecisionRead``). One read of a host in 24 hours
  answers every CVE that asks for it (``READ_ONCE``), known exploited or not, and a host whose version is known is matched, not read.
* c. Does an installed check show the flaw (``check_outcome``, ``validation.resolve_template``)?
* d. Did upstream publish a template since the installed release (``cveFeed.upstream_templates``)?
* e. Can a read-only check be written? The AI reads the advisory first, then writes it, inside the daily limits that exist.
* f. Otherwise nothing from outside settles it, and the decision says what to run on the host (``outside_checks``, the detection record).

``evaluate`` is rules only and asks no model. ``work`` starts what the outcome needs. ``run`` is the five-minute task: it also finds the CVEs the feed
tasks did not hand over, so no CVE is left without a row. None of it asks whether auto-fire is on. A version in the affected range makes a host
``affected`` here in the sense of the advisory; it is never proof (``cveFeed.proof``).

A later fact reopens a decision: a finished read, a changed CVE record, a KEV listing, a check that became valid, an upstream template, a scanner finding. Nothing here
sends anything to a host: the reads go through ``cveFeed.kev_freshness``, on a Sentinel, under every rule that holds a read back.
"""
import logging
import re
import time
from collections import Counter
from datetime import timedelta
from types import SimpleNamespace

from django.db.models import Case, F, Q, Value, When
from django.utils import timezone
from django.utils.dateparse import parse_datetime

logger = logging.getLogger(__name__)

NOT_PRESENT, NOT_AFFECTED, AFFECTED, READ_QUEUED = 'not_present', 'not_affected', 'affected', 'read_queued'
INSTALLED_CHECK, UPSTREAM_CHECK, CHECK_WRITING, WAITS, HOST_ONLY = 'installed_check', 'upstream_check', 'check_writing', 'waits_for_setting', 'host_only'
IN_RANGE = 'version_in_range'  # CVEDecisionRead.check_result: a check compared the version it read, and it is inside the affected range
DISTRO_BUILD = 'distro_build'  # ... and a distribution built the service, which may have ported the fix back
NO_PRODUCT, PARTLY_READ = 'no_product', 'partly_read'  # neither says anything about the hosts: the CVE names nothing to look for, or not every reading was looked at
OUTCOMES = {NOT_PRESENT: 'Not in the inventory', NOT_AFFECTED: 'Not affected', AFFECTED: 'Affected by version', READ_QUEUED: 'Version read queued',
            INSTALLED_CHECK: 'An installed check can decide it', UPSTREAM_CHECK: 'A newer upstream template exists', CHECK_WRITING: 'A check is being written',
            WAITS: 'A check waits for a setting', HOST_ONLY: 'Only the host can tell', NO_PRODUCT: 'The CVE names no product yet', PARTLY_READ: 'Not every host was looked at'}
# what an ``affected`` stands on, in words: not always a version
AFFECTED_BY = {'version': OUTCOMES[AFFECTED], 'check': 'Affected, shown by a check', 'scanner': 'Reported as affected'}
BY = 'affected_by'  # in the first step of a decision
STEP_OF = {NOT_PRESENT: 'a', NOT_AFFECTED: 'a', AFFECTED: 'a', READ_QUEUED: 'b', INSTALLED_CHECK: 'c', UPSTREAM_CHECK: 'd', CHECK_WRITING: 'e', WAITS: 'e', HOST_ONLY: 'f',
           NO_PRODUCT: 'a', PARTLY_READ: 'a'}
QUESTIONS = {'a': 'Which hosts run it, and is enough known?', 'b': 'Which fact is missing, and can it be read from outside?', 'c': 'Does an installed check show the flaw?',
             'd': 'Did upstream publish a newer template?', 'e': 'Can a read-only check be written?', 'f': 'What settles it on the host?'}
PUBLISHED, KEV, EXPLOIT = 'published', 'kev', 'exploit'

WITHIN = timedelta(hours=1)           # a decision is made within this of the arrival; ``status`` counts the ones that were not
NEW_FOR = timedelta(days=30)          # a CVE published longer ago than this is catalog history when it is stored, unless it is known exploited
MISSED_FOR = timedelta(days=3)        # how far back the sweep looks for CVEs without a decision
LISTED_FOR = timedelta(days=7)        # a KEV listing this recent is a new one
RESEND = timedelta(minutes=30)        # a read handed to a worker that never came back (its process was ended) is handed over again
READ_TRIES_FOR = timedelta(days=2)    # a read nothing could make for this long is closed, and the decision goes on without it
READ_ONCE = timedelta(hours=24)       # one read of a host answers every CVE that asks for it in this time
MAX_TRIES = 3                         # a host that answered none of these is closed as not read
TRY_AGAIN = (timedelta(hours=1), timedelta(hours=4))  # the pause after the first and the second
BATCH, SECONDS = 400, 240             # decisions one run works out, and how long it may take
# one read task at a time, of a few hosts, which starts no further host after READ_SECONDS: the feeds, the matching and the drafts share its queue (four slots)
READS_PER_TASK, READ_SECONDS = 10, 600
KEEP_ABSENT = timedelta(days=90)      # a decision that no host runs the product is kept this long
KEEP_HISTORY = 20
NAMED_HOSTS = 10                      # hosts a step names as its evidence; the counts are whole
# when a decision is looked at again without a new fact. A finished read, a changed record and a KEV listing make it due at once
RECHECK = {READ_QUEUED: timedelta(hours=1), CHECK_WRITING: timedelta(hours=1), INSTALLED_CHECK: timedelta(hours=6), UPSTREAM_CHECK: timedelta(hours=6),
           WAITS: timedelta(days=1), HOST_ONLY: timedelta(days=1), AFFECTED: timedelta(days=1), NOT_AFFECTED: timedelta(days=1), NOT_PRESENT: timedelta(days=1),
           NO_PRODUCT: timedelta(days=1), PARTLY_READ: timedelta(days=1)}
SCANS_BACK = timedelta(hours=6)       # a scan that ended this recently and was not looked at yet (no worker was there) is looked at now
OPEN_LISTED = 500                     # decisions one look at the shown products opens for known exploited CVEs that have none; the next run goes on
AFTER_FAILURE = timedelta(hours=1)     # a decision that could not be worked out is tried again then
RUNNING = (-1, 1)                     # the states of a scan that has not ended
RECHECK_FOR = timedelta(days=30)      # ... and for this long after its arrival (a known exploited CVE, and one whose check is on its way: always)
STANDS_FOR = timedelta(days=3)        # a decision nobody worked out again for this long says nothing about the hosts of today (``agentapi.ai_checks.cve_projects``)
VERSION_FACTS = ('version', 'java_version', 'runtime_version', 'exact_build', 'bundled_version')


# ----------------------------------------------------------------------------- arrival

def _dead(cve):
    from cveFeed.correlation import DEAD_STATUS_RE
    return bool(re.search(DEAD_STATUS_RE, cve.status or '', re.I))


def _is_new(cve, now):
    """Whether a CVE that was just stored is new, not a part of the history the catalog walk brings in."""
    return bool(cve.kev) or cve.published_at is None or cve.published_at >= now - NEW_FOR


def arrived(cve_pks, trigger=PUBLISHED, now=None, at=None):
    """Write the open decision of each CVE for every project, or reopen the one it has when the CVE has just joined a known exploited list. Cheap: the
    feed task that calls it waits for nothing. ``at``: when it arrived, when that is not now. Returns how many rows are open because of it."""
    from cveFeed.models import CVEDecision, CVEEntry
    from dashboard.models import Project
    now = now or timezone.now()
    cves = [c for c in CVEEntry.objects.filter(pk__in=list(cve_pks or [])).only('id', 'kev', 'exploit_db', 'status', 'published_at') if not _dead(c) and (trigger != PUBLISHED or _is_new(c, now))]
    if not cves:
        return 0
    projects = list(Project.objects.values_list('id', flat=True))
    rows = [CVEDecision(cve_entry_id=c.pk, project_id=p, trigger=KEV if c.kev else trigger, kev=bool(c.kev), arrived_at=at or now, recheck_at=now) for c in cves for p in projects]
    opened = 0
    for start in range(0, len(rows), 1000):
        before = CVEDecision.objects.filter(cve_entry_id__in={r.cve_entry_id for r in rows[start:start + 1000]}).count()
        CVEDecision.objects.bulk_create(rows[start:start + 1000], ignore_conflicts=True)
        opened += CVEDecision.objects.filter(cve_entry_id__in={r.cve_entry_id for r in rows[start:start + 1000]}).count() - before
    opened += listed([c.pk for c in cves if c.kev], now)
    return opened + (0 if trigger == PUBLISHED else touch([c.pk for c in cves], now))  # an exploit for a CVE that is decided: looked at again now


def open_for(cve, project_id, now=None):
    """The decision row of ``cve`` in one project, made when it has none."""
    from cveFeed.models import CVEDecision
    now = now or timezone.now()
    return CVEDecision.objects.get_or_create(cve_entry=cve, project_id=project_id, defaults={
        'trigger': KEV if cve.kev else PUBLISHED, 'kev': bool(cve.kev), 'arrived_at': now, 'recheck_at': now})[0]


def listed(cve_pks, now=None):
    """The CVEs that are on a known exploited list now and were not when they were last decided: a new arrival of the same row, so the time to its decision
    is measured from the listing. Its reads are asked again, because what was read before the listing was not read for it, except the ones of the last day."""
    from cveFeed.models import CVEDecision, CVEDecisionRead
    now = now or timezone.now()
    rows = list(CVEDecision.objects.filter(cve_entry_id__in=list(cve_pks), kev=False))
    for row in rows:
        row.history = [*(row.history or []), _past(row, 'the CVE joined a known exploited list')][-KEEP_HISTORY:] if row.outcome else row.history
        row.trigger, row.kev, row.arrived_at, row.decided_at, row.recheck_at = KEV, True, now, None, now
    CVEDecision.objects.bulk_update(rows, ['history', 'trigger', 'kev', 'arrived_at', 'decided_at', 'recheck_at'], batch_size=500)
    CVEDecisionRead.objects.filter(decision__in=[r.pk for r in rows], done_at__lt=now - READ_ONCE).delete()
    return len(rows)


def find_missed(now=None):
    """The CVEs the feed tasks did not hand over (a worker that stopped, a project made since, an import of another kind): stored in the last days or listed as
    known exploited in the last week, with a project that has no decision. Returns how many rows were opened."""
    from cveFeed.models import CVEDecision, CVEEntry
    from cveFeed.proof import listed_at
    from dashboard.models import Project
    now = now or timezone.now()
    first = not CVEDecision.objects.exists()  # the first run after the update: what arrived before it is timed from now, not from before the feature
    projects = list(Project.objects.order_by('id').values_list('id', flat=True))
    fields = ('id', 'kev', 'status', 'created_at', 'intel')
    recent = CVEEntry.objects.filter(created_at__gte=now - MISSED_FOR).filter(Q(kev=True) | Q(published_at__isnull=True) | Q(published_at__gte=now - NEW_FOR))
    found = {c.pk: c for c in recent.only(*fields).order_by('-created_at')[:10000]}
    for cve in CVEEntry.objects.filter(kev=True, synced_at__gte=now - LISTED_FOR).only(*fields).order_by('-synced_at')[:10000]:
        if cve.pk not in found and (listed_at(cve) or cve.created_at) >= now - LISTED_FOR:
            found[cve.pk] = cve
    have = set(CVEDecision.objects.filter(cve_entry_id__in=list(found)).values_list('cve_entry_id', 'project_id'))
    rows = [CVEDecision(cve_entry_id=c.pk, project_id=p, trigger=KEV if c.kev else PUBLISHED, kev=bool(c.kev), recheck_at=now,
                        arrived_at=now if first or c.created_at < now - MISSED_FOR else c.created_at) for c in found.values() if not _dead(c) for p in projects if (c.pk, p) not in have]
    opened = len(CVEDecision.objects.bulk_create(rows, ignore_conflicts=True, batch_size=1000))
    return opened + listed(CVEDecision.objects.filter(kev=False, cve_entry__kev=True).values_list('cve_entry_id', flat=True)[:5000], now)


def touch(cve_pks, now=None):
    """A later fact about these CVEs: their decisions are due now, before the ones the clock made due."""
    from cveFeed.decision_marks import at_once
    from cveFeed.models import CVEDecision
    return CVEDecision.objects.filter(cve_entry_id__in=list(cve_pks)).update(recheck_at=at_once(now or timezone.now()))


def page_changed(project_id, host, now=None):
    """What a page of this host says changed: the decisions that still wait for something and look at the host are due now."""
    from cveFeed.decision_marks import at_once
    from cveFeed.models import CVEDecision, CVEMatch
    matched = CVEMatch.objects.filter(subdomain__target_domain__project_id=project_id, subdomain__name=host).order_by().values('cve_entry_id')
    rows = CVEDecision.objects.filter(Q(cve_entry_id__in=matched) | Q(reads__host=host), project_id=project_id, unknown__gt=0)
    return CVEDecision.objects.filter(pk__in=set(rows.values_list('pk', flat=True))).update(recheck_at=at_once(now or timezone.now()))


def rescanned(now=None):
    """A person scanned hosts again since a decision looked at them: the decisions that wait for something and asked these hosts are due, so a check without a match
    runs there again (``stored_pages.answers_outdated``). One with a match is due already (``matches_changed``). Returns how many are due."""
    from django.db.models import Exists, OuterRef

    from agentapi.once_a_day import PERSON_TASK
    from cveFeed.decision_marks import at_once
    from cveFeed.models import CVEDecision, CVEDecisionRead
    from cveFeed.stored_pages import RECENT
    from startScan.models import Subdomain
    now = now or timezone.now()
    mine = Q(scan_history__initiated_by__isnull=False) | Q(scan_history__tasks__contains=[PERSON_TASK])
    names = list(Subdomain.objects.filter(mine, scan_history__stop_scan_date__gt=now - RECENT).exclude(scan_history__scan_status__in=RUNNING).order_by('-id').values_list('name', flat=True)[:5000])
    if not names:
        return 0
    ended = Subdomain.objects.filter(mine, name=OuterRef('host'), target_domain__project_id=OuterRef('decision__project_id'), scan_history__stop_scan_date__gt=OuterRef('decision__checked_at')).exclude(
        scan_history__scan_status__in=RUNNING)
    due_now = set(CVEDecisionRead.objects.filter(Exists(ended), host__in=names, decision__unknown__gt=0).values_list('decision_id', flat=True))
    return CVEDecision.objects.filter(pk__in=due_now).exclude(recheck_at__lte=now).update(recheck_at=at_once(now)) if due_now else 0


def shown(names_by_domain, index, by_id, now=None, hidden=None, left=None):
    """Hosts show these products now: ``{target domain id: product names}``, from the walk that matched them. A decision that found no host for its CVE is due at
    once when one of the names is a product the CVE names, also one the clock does not look at any more. ``hidden``: the same for the names a host shows without
    a version: such a host has no match, and it reopens "not affected" too. ``due`` takes the known exploited ones first.

    A known exploited CVE of such a product that has no decision in the project (it was listed before decisions were recorded, or longer ago than
    ``find_missed`` looks back) gets one now, at most ``OPEN_LISTED`` a call, the newest first; ``left`` (a list) is given the number that is still without.
    A CVE of a product nobody runs gets none. Three statements and one insert, whatever the number of hosts, CVEs and decisions: the names pick the CVEs out of
    the matching's own index. Returns how many are due."""
    from cveFeed.correlation import _MIN_TOKEN, _match_candidates, _norm, build_product_index, named_ids
    from cveFeed.decision_marks import at_once
    from cveFeed.models import CVEDecision
    from targetApp.models import Domain
    may = {}  # {product name: the CVEs it may be the product of}
    for name in set().union(*names_by_domain.values()):
        token = _norm(name)
        found = named_ids(token, index) if len(token) >= _MIN_TOKEN else ()
        if found:
            may[name] = found
    if not may:
        return 0
    by_project, hiding = {}, {}
    for domain, project in Domain.objects.filter(pk__in=list(names_by_domain), project__isnull=False).values_list('id', 'project_id'):
        by_project.setdefault(project, set()).update(may.keys() & names_by_domain[domain])
        hiding.setdefault(project, set()).update(may.keys() & (hidden or {}).get(domain, set()))
    none_found = Q(project_id__in=[p for p, names in by_project.items() if names], outcome__in=(NOT_PRESENT, NO_PRODUCT))
    ruled_out = Q(project_id__in=[p for p, names in hiding.items() if names], outcome=NOT_AFFECTED)
    every = set().union(*may.values())
    exploited = {pk for pk in every if pk in by_id and by_id[pk].kev}
    listed_here = Q(project_id__in=[p for p, names in by_project.items() if names], cve_entry_id__in=list(exploited))
    rows = list(CVEDecision.objects.filter((none_found | ruled_out) & Q(cve_entry_id__in=list(every)) | listed_here).values_list('id', 'project_id', 'cve_entry_id', 'outcome'))
    have = {(project, cve) for _id, project, cve, _outcome in rows}
    rows = [r for r in rows if r[3] in (NOT_PRESENT, NO_PRODUCT) or (r[3] == NOT_AFFECTED and hiding[r[1]])]
    # the question the decision itself will ask (``proof.named_by``), for the few CVEs that are left: a name alone can be another vendor's product
    without = {cve for project, names in by_project.items() if names for cve in exploited if (project, cve) not in have}
    cves = {pk: by_id[pk] for pk in {cve for _id, _project, cve, _outcome in rows} | without if pk in by_id}
    small, runs = build_product_index(cves.values()), {}
    for name, ids in may.items():
        if not ids.isdisjoint(cves):
            for cve, _product, _in_range in _match_candidates(name, None, _norm(name), small, cves):
                runs.setdefault(cve.id, set()).add(name)
    found = [pk for pk, project, cve, outcome in rows if not runs.get(cve, set()).isdisjoint((hiding if outcome == NOT_AFFECTED else by_project)[project])]
    now = now or timezone.now()
    missing = sorted(((project, cve) for cve in without for project, names in by_project.items() if (project, cve) not in have and not runs.get(cve, set()).isdisjoint(names)),
                     key=lambda key: (cves[key[1]].published_at is not None, cves[key[1]].published_at, key), reverse=True)
    if left is not None:
        left.append(max(0, len(missing) - OPEN_LISTED))
    made = CVEDecision.objects.bulk_create([CVEDecision(cve_entry_id=cve, project_id=project, trigger=KEV, kev=True, arrived_at=now, recheck_at=now) for project, cve in missing[:OPEN_LISTED]],
                                           ignore_conflicts=True) if missing else ()
    return len(made) + (CVEDecision.objects.filter(pk__in=found).update(recheck_at=at_once(now)) if found else 0)


def scans_done(now=None):
    """The hosts of a scan are the inventory from the moment it ends, not when they were matched. Each scan that ended since the last look is looked at once
    (``shown``): two statements for its names and three for the decisions. Returns how many decisions are due because of them."""
    from django.core.cache import cache

    from startScan.models import ScanHistory
    now = now or timezone.now()
    # one that failed or was stopped too: when it is the first scan of a target, its hosts are the inventory
    ended = dict(ScanHistory.objects.exclude(scan_status__in=RUNNING).filter(stop_scan_date__gt=now - SCANS_BACK).values_list('id', 'domain_id'))
    looked = cache.get_many([_looked(pk) for pk in ended])
    ended = {pk: domain for pk, domain in ended.items() if _looked(pk) not in looked}
    left = []
    due_now = _shown_by(ended, now, left) if ended else 0
    if any(left):  # known exploited CVEs still wait for their decision: the next run looks at these scans once more
        return due_now
    cache.set_many({_looked(pk): 1 for pk in ended}, timeout=int(2 * SCANS_BACK.total_seconds()))  # after the work: an error leaves the scan for the next run
    return due_now


def _looked(scan_id):
    return f'cvengine:decision-scan:{scan_id}'


def _shown_by(ended, now, left):
    """``shown`` for the hosts of these scans, ``{scan id: target domain id}``."""
    from cveFeed.correlation import cve_pool, read_technology, split_port_product
    from startScan.models import Subdomain
    hosts, names, hidden = Subdomain.objects.filter(scan_history_id__in=list(ended)).order_by(), {}, {}

    def note(scan, name, version):
        names.setdefault(ended[scan], set()).add(name)
        if not version:
            hidden.setdefault(ended[scan], set()).add(name)
    for scan, tech in hosts.filter(technologies__isnull=False).values_list('scan_history_id', 'technologies__name').distinct():
        note(scan, *read_technology(tech)[:2])
    ports = hosts.filter(ip_addresses__ports__state='open').exclude(ip_addresses__ports__product='')
    for scan, product, version in ports.values_list('scan_history_id', 'ip_addresses__ports__product', 'ip_addresses__ports__version').distinct():
        note(scan, *split_port_product(product, version or '')[:2])
    if not names:
        return 0
    by_id, index = cve_pool()
    return shown(names, index, by_id, now, hidden, left)


def matches_changed(now=None):
    """A match of these CVEs was stored, changed, tested or worked by a person since the decision was worked out, or the scan that made it ended since: due at
    once, whatever the decision says and however old it is. So is one whose match the scan of the host no longer found. Asked of what is stored, so it holds for
    everything that writes a match. A copy that a scan only carried over is no change, and a scan that still runs is not the inventory yet. An "affected"
    that has an OpenVAS result is also due when a port of the host was seen since: a later reading may replace the result (``proof.fixed_since``). Three statements,
    whatever the number of matches and decisions. Returns how many are due."""
    from django.db.models import Exists, OuterRef

    from cveFeed.decision_marks import at_once, waiting
    from cveFeed.models import CVEMatch
    from startScan.models import Subdomain
    now, at = now or timezone.now(), OuterRef('checked_at')
    mine = CVEMatch.objects.filter(cve_entry=OuterRef('cve_entry'), subdomain__target_domain__project=OuterRef('project')).order_by()
    carried = Q(diff_state='unchanged', updated_at__lt=F('created_at') + timedelta(seconds=1))
    running = Q(subdomain__scan_history__isnull=False, subdomain__scan_history__scan_status__in=RUNNING)
    moved = mine.exclude(running).filter(Q(remediation_updated_at__gt=at) | Q(template_tested_at__gt=at) | (
        ~carried & (Q(updated_at__gt=at) | Q(subdomain__scan_history__stop_scan_date__gt=at))))
    ended = Subdomain.objects.filter(pk=OuterRef('resolved_in_host'), scan_history__stop_scan_date__gt=OuterRef(OuterRef('checked_at'))).exclude(
        scan_history__scan_status__in=RUNNING)
    gone = mine.filter(Exists(ended), resolved_in_host__isnull=False)
    read = mine.exclude(running).filter(source='openvas').filter(Q(subdomain__scan_history__stop_scan_date__gt=at) | Q(subdomain__ip_addresses__ports__last_seen__gt=at))
    rest = waiting(now)
    return sum(rows.update(recheck_at=at_once(now)) for rows in (rest.filter(Exists(moved)), rest.filter(Exists(gone)), rest.filter(Exists(read), outcome=AFFECTED)))


def reported(now=None):
    """Scanner findings name these CVEs now: the decisions that found no host for one of them, or no product, are due at once (``shown`` for findings), and so is
    any other undecided one a finding has reached since it was worked out. Asked of what is stored and not of the scanners, so it holds for every source and
    every change: a new finding, one that is open again, a host that is current again. A decision that keeps a mark (``decision_marks``) was worked out with the
    findings that are older than it, and the mark says when one of them counts again: only a newer one makes it due here. Else one that the decision leaves out,
    such as a result of OpenVAS that a later reading replaced, would make it due in every run. A known exploited CVE that has no decision gets one, as in ``shown``, at most
    ``OPEN_LISTED`` a run. A fixed number of statements, whatever the number of findings and decisions (the scope of a host is read per project). Returns how
    many are due."""
    from cveFeed import decision_marks, named_findings
    from cveFeed.models import CVEDecision
    from cveFeed.proof import _any_text
    now = now or timezone.now()
    rest = decision_marks.waiting(now).exclude(outcome__in=('', AFFECTED))
    newest = named_findings.newest()
    if not newest:
        return 0
    opened = _open_reported(newest, now)
    may = {}  # {decision: (project, CVE)}
    for pk, project, cve, outcome, at, mark in rest.filter(cve_entry__cve_id__in_array=_any_text({cve for _project, cve in newest})).values_list(
            'id', 'project_id', 'cve_entry__cve_id', 'outcome', 'checked_at', f'steps__0__{decision_marks.KEY}'):
        made = newest.get((project, cve), False)
        if made is not False and ((outcome in (NOT_PRESENT, NO_PRODUCT) and mark is None) or (made and at and at < made <= now)):
            may[pk] = (project, cve)
    counted = named_findings.of({cve for _project, cve in may.values()}, {project for project, _cve in may.values()}, proofs=False) if may else {}
    found = [pk for pk, key in may.items() if counted.get(key)]  # the question the decision itself will ask
    return opened + (CVEDecision.objects.filter(pk__in=found).update(recheck_at=decision_marks.at_once(now)) if found else 0)


def _open_reported(newest, now):
    """A decision for each known exploited CVE of ``newest`` (``named_findings.newest``) that has none in the project whose host the finding is on, newest first."""
    from cveFeed import named_findings
    from cveFeed.models import CVEDecision, CVEEntry
    from cveFeed.proof import _any_text
    listed_ = {c.cve_id.upper(): c for c in CVEEntry.objects.filter(kev=True, cve_id__in_array=_any_text({cve for _project, cve in newest})).only('cve_id', 'status', 'published_at') if not _dead(c)}
    have = set(CVEDecision.objects.filter(cve_entry__in=[c.pk for c in listed_.values()]).values_list('project_id', 'cve_entry_id')) if listed_ else set()
    wanted = sorted(((project, cve) for project, cve in newest if cve in listed_ and (project, listed_[cve].pk) not in have), key=lambda key: (key[1], key[0]), reverse=True)[:OPEN_LISTED]
    counted = named_findings.of({cve for _project, cve in wanted}, {project for project, _cve in wanted}, proofs=False) if wanted else {}
    return len(CVEDecision.objects.bulk_create([CVEDecision(cve_entry=listed_[cve], project_id=project, trigger=KEV, kev=True, arrived_at=now, recheck_at=now)
                                                for project, cve in wanted if counted.get((project, cve))], ignore_conflicts=True))


# ----------------------------------------------------------------------------- the decision

def _said(step, answer, text, evidence=()):
    return {'step': step, 'question': QUESTIONS[step], 'answer': answer, 'text': ' '.join(str(text).split())[:600], 'evidence': [e for e in evidence if e][:NAMED_HOSTS + 5]}


def _class_of(row, reads):
    """``affected``, ``not_affected``, ``read`` (the missing fact can be read and was not read for this CVE) or ``open`` (it cannot, or the read gave none)
    of one host of ``proof.cve_path``, with its missing fact."""
    from cveFeed import proof
    state, fact = row['state'], row.get('fact') or {}
    if state == proof.PROVEN:
        return 'affected', None
    if state == proof.RULED_OUT:
        return 'not_affected', None
    told = row.get('reported')
    if row.get('in_range') is True or told:
        if row.get('distro') and told and told['kind'] != 'version' and row.get('in_range') is not True:
            return 'open', {'key': 'distro_build', 'text': f"the {row['distro']} package build of {row['product']}: {told['by']} reported the host, and the distribution may have ported the fix back", 'from_outside': False}
        if row.get('distro'):  # a build of a distribution that ports fixes back: the upstream version says nothing about its patches
            return 'open', {'key': 'distro_build', 'text': f"the {row['distro']} package build of {row['product']}: the version is in the range, and the distribution may have ported the fix back", 'from_outside': False}
        return 'affected', None
    asked = reads.get(row['host'])
    if row.get('match_id') is None and asked is not None and asked.check_result in ('vulnerable', IN_RANGE):
        return 'affected', None  # a check of the CVE answered on a host that has no match: the flaw, or a version in the affected range
    if row.get('match_id') is None and asked is not None and asked.check_result == DISTRO_BUILD:
        return 'open', {'key': 'distro_build', 'text': f"the package build of {row['product']}: a check read a version in the range, and the distribution may have ported the fix back", 'from_outside': False}
    key, text = fact.get('key') or 'version', fact.get('text') or f"the {row['product']} version"
    outside = key in VERSION_FACTS and (row.get('check') or {}).get('by') == 'cvengine'
    if outside and (asked is None or asked.done_at is None):
        return 'read', {'key': key, 'text': text, 'from_outside': True}
    return 'open', {'key': key, 'text': text, 'from_outside': False}


def _names(rows):
    return [f"{r['host']}: {r['product']} {r['version']}".strip() for r in rows[:NAMED_HOSTS]] + ([f'and {len(rows) - NAMED_HOSTS} more'] if len(rows) > NAMED_HOSTS else [])


def _last_read(project_id, hosts):
    """When the newest finished scan or probe read one of these hosts, or None."""
    from django.db.models import Max

    from cveFeed.models import ProbeObservation
    from startScan.models import Subdomain
    hosts = hosts[:200]
    scan = Subdomain.objects.filter(target_domain__project_id=project_id, name__in=hosts).aggregate(at=Max('scan_history__stop_scan_date'))['at']
    probe = ProbeObservation.objects.filter(project_id=project_id, host__in=[h.lower() for h in hosts]).aggregate(at=Max('observed_at'))['at']
    return max(filter(None, (scan, probe)), default=None)


def _record_waits(cve):
    """Whether the AI has still to read the advisory of a CVE only the rules have read: they know versions, and no answer that shows a flaw."""
    from cveFeed import ai_jobs, detection_author
    from cveFeed.models import AIJob
    row = getattr(cve, 'detection', None)
    if row is None or row.source != 'rules' or row.ai_model or cve.local_only or not ai_jobs.ai_on() or not detection_author.daily_limit():
        return False
    asked = AIJob.objects.filter(kind='cve_detection', dedupe=f'cve_detection:{row.pk}:author', status__in=AIJob.OPEN).exists()
    return asked or type(row).objects.filter(detection_author.due_q(timezone.now()), pk=row.pk).exists()


def _may_ask_again(cve, row):
    """Whether the AI may look once more at a known exploited CVE whose record it wrote before anything published of the CVE was collected, and named nothing
    a check could be tested on. Once per pack of texts (``detection_author.ask_with_evidence``)."""
    from cveFeed import check_evidence, outside_checks
    from cveFeed.models import AIJob
    record, pack, known = getattr(cve, 'detection', None), check_evidence.stored(cve), outside_checks.entry(cve.cve_id)
    if not row.kev or record is None or record.source == 'manual' or not record.ai_model or (known and not outside_checks.can_prove(known)):
        return False
    if pack is not None and (pack.asked == pack.digest and (pack.digest or pack.read_at > timezone.now() - check_evidence.FRESH)):
        return False
    return not AIJob.objects.filter(kind='cve_detection', dedupe=f'cve_detection:{record.pk}:author', status__in=AIJob.OPEN).exists()


def host_steps(cve, product=''):
    """``(text, command)``: what a person on the host runs, from the check bank, then the CVE's detection record, then the advisory itself."""
    from cveFeed import outside_checks
    known = outside_checks.entry(cve.cve_id, product)
    if known and (known['on_host']['command'] or known['on_host']['text']):
        return known['on_host']['text'], known['on_host']['command']
    row = getattr(cve, 'detection', None)
    strategy = (row.strategy if row is not None else None) or {}
    for check in strategy.get('local_checks') or []:
        commands = check.get('commands') or []
        if commands:
            first = commands[0]
            return check.get('description') or 'Read the installed version on the host and compare it with the fixed release.', first.get('command', '') if isinstance(first, dict) else str(first)
    steps = [s for s in strategy.get('confirm_steps') or [] if isinstance(s, str)]
    refs = [r.get('url') if isinstance(r, dict) else r for r in cve.references or []]
    where = f' ({refs[0]})' if refs and isinstance(refs[0], str) else ''
    return steps[0] if steps else f"Read the installed version on the host and compare it with the vendor's advisory{where}.", ''


def evaluate(cve, project_id, now=None, named=None, reads=None, findings=None):
    """The decision on ``cve`` in one project from what is stored now: ``{outcome, step, summary, steps, fact, hosts, affected, not_affected, unknown,
    to_read}``. Rules only. ``to_read``: the hosts whose missing fact can be read and was not read for this CVE. ``reads``: ``{host: CVEDecisionRead}``.
    ``findings``: what scanners reported of the CVE in the project (the entry of ``named_findings.of``), when the caller has it."""
    from cveFeed import check_outcome, proof, refused_templates, stored_pages, templategen, upstream_templates, validation
    now, reads = now or timezone.now(), reads or {}
    path = proof.cve_path(cve, project_id, now, named=named, limit=None, findings=findings)
    sorted_ = {'affected': [], 'not_affected': [], 'read': [], 'open': []}
    pages = stored_pages.readings(project_id, path['hosts'])  # a version that was read from a page that was stored
    for row in path['hosts']:
        page = pages.get(row['host'].lower().rstrip('.'))
        if page is not None and not row.get('distro') and not row.get('build_judged') and page.evidence.get('distribution'):
            row = {**row, 'distro': str(page.evidence['distribution'])}  # a build of a product whose packages cvENGINE does not know: the page says who made it
        kind, fact = _class_of(row, reads)
        seen = reads.get(row['host']) if row.get('match_id') is None else None
        sorted_[kind].append({**row, 'missing': fact, 'tested': seen.check_result if seen is not None else row.get('tested'),
                              'tested_at': seen.check_at if seen is not None else parse_datetime(row.get('tested_at') or '')})
    unknown = sorted_['read'] + sorted_['open']
    pages = [stored_pages.words(page) for _host, page in sorted(pages.items())]
    counts = {'hosts': len(path['hosts']), 'affected': len(sorted_['affected']), 'not_affected': len(sorted_['not_affected']), 'unknown': len(unknown)}
    out = {**counts, 'fact': None, 'to_read': [r['host'] for r in sorted_['read']], 'steps': [],
           'hide': [r['host'] for r in unknown if (r['missing'] or {}).get('key') in VERSION_FACTS],
           'unmatched': any(r['match_id'] is None and r['version'] for r in sorted_['read']),  # its version is known and in range: matching it needs no read
           # no host waits for a fact, and each affected one was proven or reported by a scanner: nothing is read and no check is written for the CVE
           'answered': bool(sorted_['affected']) and not unknown and all(r['state'] == proof.PROVEN or (r.get('reported') or {}).get('kind') == 'seen' or r.get('also') for r in sorted_['affected']),
           'by_scanners': bool(path['hosts']) and all(r['match_id'] is None and (r.get('reported') or r.get('also')) for r in path['hosts'])}
    more = ' There are more readings of the product than one look counts, so the numbers are a floor.' if path['partial'] else ''

    def end(outcome, summary):
        return {**out, 'outcome': outcome, 'step': STEP_OF[outcome], 'summary': f'{summary}{more}'.strip()[:1000]}
    if not path['hosts']:
        return end(PARTLY_READ, _partly(out, 'None of the readings that were looked at names a current host.')) if path['partial'] else _absent(cve, path['findings_not_counted'])
    last = _last_read(project_id, [r['host'] for r in path['hosts']])
    told = [r for r in sorted_['affected'] if r.get('reported') and r['state'] != proof.PROVEN]  # by a scanner, each in the words of what it did
    # a check of the CVE that answered on a host without a match is a check's answer, unless its finding is stored: then the rules for findings say what it is
    proven = (sum(r['state'] == proof.PROVEN for r in path['hosts'])
              + sum(r.get('match_id') is None and r['tested'] == 'vulnerable' and r['state'] != proof.PROVEN and not r.get('reported') for r in sorted_['affected']))
    seen = Counter(r['reported']['by'] for r in told if r['reported']['kind'] == 'seen')
    by_version = counts['affected'] - sum(seen.values())
    # what a scanner said of a host whose answer is another one: that the two disagree, or beside it
    apart = list(dict.fromkeys(r['also'] for r in path['hosts'] if r.get('disagrees')))
    also = list(dict.fromkeys(r['also'] for r in path['hosts'] if r.get('also') and not r.get('disagrees')))
    said = (f"{_n(counts['hosts'], 'host')} run{'s' if counts['hosts'] == 1 else ''} it: {by_version} affected"
            f"{f' ({proven} proven by a check)' if proven else ' by version' if by_version else ''}{''.join(f', {n} reported by {by}' for by, n in seen.items())}, "
            f"{counts['not_affected']} not affected, {counts['unknown']} not known.")
    out['steps'].append(_said('a', 'yes' if not unknown else 'partly' if len(unknown) < counts['hosts'] else 'no', said,
                              [*_names(sorted_['affected']), *dict.fromkeys(r['reported']['words'] for r in told[:3]), *apart[:3], *also[:3], *pages[:3],
                               f'last read {last.isoformat()}' if last else 'no read is dated']))
    if counts['affected']:
        out['steps'][0][BY] = 'version' if by_version > proven else 'check' if proven else 'scanner'
    said = ' '.join([said, *apart[:1], *([f"The same holds for {_n(len(apart) - 1, 'more host')}."] if len(apart) > 1 else [])])
    if unknown:
        lead = (sorted_['read'] or unknown)[0]
        out['fact'] = lead['missing']
        out['steps'].append(_missing(sorted_, lead, reads))
    template = validation.resolve_template(cve.cve_id, project_id)
    check = check_outcome.of(cve, template)
    copy = upstream_templates.copy_at(template[0])  # the check that runs is a file upstream published since: step d, and no proof while it was not tested
    if copy is not None and check['code'] == check_outcome.EXISTS and upstream_templates.tested(copy):
        copy = None
    shows = check['code'] == check_outcome.EXISTS and copy is None
    refused_here = template[1] == refused_templates.ORG_REASON  # a check that runs for the other organizations: none is written for this one
    says_why = shows or refused_here or check['code'] in (check_outcome.HELD, check_outcome.STOPPED) or template[0]
    out['steps'].append(_said('c', 'yes' if shows else 'no', check['text'] if says_why and copy is None else _no_check(template[1]),
                              [check['template'] if shows else '', template[1] if not template[0] else '']))
    upstream = None if shows else upstream_templates.for_cve(cve.cve_id)
    if not shows:
        out['steps'].append(_said('d', 'yes' if upstream else 'no', upstream_templates.words(upstream), upstream_templates.evidence(upstream)))
        waits = not refused_here and not upstream_templates.usable(upstream) and check['code'] == check_outcome.CANNOT and bool(templategen.skip_draft_reason(cve)) and _record_waits(cve)
        text = ('The rules know only the version range. The AI reads the advisory first, and a check is written when it names an answer that shows the flaw.' if waits else check['text'])
        can = waits or check['code'] in (check_outcome.WRITING, check_outcome.WAITS)
        if copy is not None:
            text = 'No other check is written while the one upstream published may run.'
        out['steps'].append(_said('e', 'yes' if can else 'no', text, [check['reason'] if not can else '', check['template'] if not upstream else '']))
    else:
        waits = can = False
    text, command = host_steps(cve, (unknown or path['hosts'])[0]['product'])
    out['steps'].append(_said('f', 'yes', text, [command]))
    if not unknown:
        if told and not proven:
            rest = ' The others have a version in the affected range.' if len(told) < counts['affected'] else ''
            words = '' if told[0].get('disagrees') else f" {told[0]['reported']['words']}"  # else the sentence on the two that disagree holds them
            return end(AFFECTED, f"{said}{words}{rest} That is no proof of the flaw itself.")
        if counts['affected']:
            return end(AFFECTED, ' '.join([said if proven else f'{said} The version is in the affected range, which is no proof of the flaw itself.', *also[:1], *pages[:1]]))
        if path['partial']:  # a host that was not looked at may hide its version, or run an affected one
            return end(PARTLY_READ, _partly(out, said))
        return end(NOT_AFFECTED, ' '.join([f'{said} A stored reading rules each one out.', *also[:1], *pages[:1]]))
    if sorted_['read']:
        n = len(sorted_['read'])
        return end(READ_QUEUED, f"{said} Missing: {out['fact']['text']}. It can be read from outside, and the read of {_n(n, 'host')} is queued.")
    untested = [r for r in unknown if r.get('tested') not in ('no_match', 'presence', DISTRO_BUILD)]
    old = stored_pages.answers_outdated(cve, project_id, {r['host']: r.get('tested_at') for r in unknown if r not in untested}, now) if shows or copy is not None else {}
    untested = [r for r in unknown if r in untested or r['host'] in old]
    asked = [(r['tested'], r.get('tested_at')) for r in unknown if r not in untested]
    lead = f"{said} Missing: {out['fact']['text']}."
    if shows and untested:
        return end(INSTALLED_CHECK, f"{lead} The installed check {check['template']} needs no version and shows the flaw itself. {_ran_before(asked, untested, out['fact'])}{_runs_again(old)}{_when_it_runs(cve, untested)}")
    if copy is not None:
        answers = _answers_of(copy, project_id, reads)
        left = [r for r in unknown if r['host'].lower() not in answers or r['host'] in old]
        asked = [answers[r['host'].lower()] for r in unknown if r not in left]
        if left:
            return end(UPSTREAM_CHECK, f"{lead} {upstream_templates.words(upstream)} {_ran_before(asked, left, out['fact'])}{_runs_again(old)}{_when_it_runs(cve, left)}")
        return end(HOST_ONLY, f"{lead} The upstream check {copy.template_id} ran on every one of them{_last(asked)}. {_answered(asked, out['fact'])} Nothing else from outside settles it. On the host: {text_of(out, 'f')}")
    if upstream_templates.usable(upstream):
        return end(UPSTREAM_CHECK, f'{lead} {upstream_templates.words(upstream)}')
    if can:
        return end(WAITS if check['code'] == check_outcome.WAITS and not waits else CHECK_WRITING, f'{lead} {text_of(out, "e")}')
    ran = f" {text_of(out, 'e')}" if not shows else f" The installed check {check['template']} ran on every one of them{_last(asked)}. {_answered(asked, out['fact'])}"
    return end(HOST_ONLY, f'{lead}{ran} Nothing from outside settles it. On the host: {text}')


def _answers_of(copy, project_id, reads):
    """``{host: (what it answered, when)}`` of the check made from an upstream file, since it may run. What another check said before is no answer of this one."""
    from cveFeed.models import CVEMatch
    from cveFeed.templategen import PRESENCE_RESULT, VERSION_ONLY_RESULT
    said, since = ('no_match', 'vulnerable', PRESENCE_RESULT, VERSION_ONLY_RESULT, IN_RANGE, DISTRO_BUILD), copy.validated_at
    out = {host.lower(): (r.check_result, r.check_at) for host, r in reads.items() if r.check_result in said and r.check_at and r.check_at >= since}
    out.update((name.lower(), (result, at)) for name, result, at in CVEMatch.objects.filter(
        cve_entry=copy.cve_entry_id, subdomain__target_domain__project_id=project_id, template_id=copy.template_id, template_tested_at__gte=since, template_result__in=said)
        .values_list('subdomain__name', 'template_result', 'template_tested_at'))
    return out


def _last(answers):
    """When the newest of these ``(answer, time)`` of a check was given, as words to put behind "ran"."""
    at = max((at for _answer, at in answers if at), default=None)
    return f', last on {at:%B} {at.day}, {at.year} at {at:%H:%M} UTC' if at else ''


def _answered(answers, fact):
    """What a check brought on hosts that are still not known, and why it settled nothing there."""
    missed = sum(answer == 'no_match' for answer, _at in answers)
    hit = len(answers) - missed
    hides = f": {'the host states' if missed == 1 else 'these hosts state'} no version" if (fact or {}).get('key') in VERSION_FACTS else ''
    return ' '.join(filter(None, [
        f"{_n(hit, 'host')} answered as an affected host would, and that answer alone is not known to prove the flaw." if hit else '',
        f"{_n(missed, 'host')} did not match. That could not settle the question and rules nothing out{hides}." if missed else '']))


def _ran_before(answers, left, fact):
    """What the check brought where it ran already, while it has still to run on the hosts ``left``."""
    if not answers:
        return ''
    return f"It ran on {_n(len(answers), 'host')}{_last(answers)}. {_answered(answers, fact)} It has still to run on {_n(len(left), 'more host')}. "


def _runs_again(old):
    """Why the check runs once more on hosts that answered it (``stored_pages.answers_outdated``)."""
    person, page = sum(why == 'person' for why in old.values()), sum(why == 'page' for why in old.values())
    return ''.join([f"{_n(person, 'host')} {'was' if person == 1 else 'were'} scanned again by a person since it ran, so it runs there once more. " if person else '',
                    f"On {_n(page, 'host')} the page it reads changed since it ran, so it runs there again once a day has passed. " if page else ''])


def _no_check(reason):
    """Why step c has no check. There is none, or there is one that may not run (its Sentinels refused it, it is not read-only, a rule stops it)."""
    from cveFeed import validation
    if reason in ('', validation.NO_TEMPLATE):
        return 'No installed template covers this CVE.'
    why = re.sub(r'^template (?:skipped|not validated): ', '', reason).rstrip('.')
    return f'The check for this CVE does not run: {why}.'


def text_of(out, step):
    return next((s['text'] for s in out['steps'] if s['step'] == step), '')


def _partly(out, said):
    """The words of a decision that looked at a part of the readings only. Nothing is called not affected on it."""
    text = f'{said} Not every host was looked at, so no host is called not affected.'
    if out['steps']:
        out['steps'][0]['answer'] = 'partly'
    else:
        out['steps'].append(_said('a', 'partly', text))
    return text


def _n(count, noun):
    return f"{count:,} {noun}{'' if count == 1 else 's'}"


def _product_names(cve):
    """The products the CVE names, at most five. "n/a", "Unknown" or "-" names none (``correlation.product_name``)."""
    from cveFeed.correlation import clean_affected, product_name
    return list(dict.fromkeys(filter(None, map(product_name, clean_affected(cve.affected)))))[:5]


def _products(cve):
    names = _product_names(cve)
    return 'products: ' + ', '.join(names) if names else 'the CVE names no product yet'


def _missing(sorted_, lead, reads):
    fact = lead['missing']
    if sorted_['read']:
        waiting = sum(1 for r in sorted_['read'] if r['host'] in reads)
        return _said('b', 'yes', f"Missing: {fact['text']}. A read from outside can get it, and one is queued for {_n(len(sorted_['read']), 'host')}.",
                     [*_names(sorted_['read']), f'{waiting} already asked' if waiting else ''])
    done = [reads[r['host']] for r in sorted_['open'] if r['host'] in reads and reads[r['host']].done_at]
    answered = [r for r in done if r.result == 'read']
    notes = sorted({r.note for r in done if r.note})[:3]
    why = ' '.join(filter(None, [
        f'{_n(len(answered), "host")} {"was" if len(answered) == 1 else "were"} read and none states it.' if answered else '',
        f'{_n(len(done) - len(answered), "host")} could not be read.' if len(done) > len(answered) else ''])) or 'No read from outside gives it.'
    return _said('b', 'no', f"Missing: {fact['text']}. {why}", [*_names(sorted_['open']), *notes])


def _when_it_runs(cve, rows):
    from cveFeed import proof
    bare = sum(not r['match_id'] for r in rows)
    first = 'It is first in the validation queue.' if proof.urgency(cve) != 'other' else 'The validation queue runs it.'
    if not bare:
        return first
    alone = 'it is run on them now.' if _may_test() else 'auto-fire is off, so a person starts it there.'
    return f"{first if bare < len(rows) else ''} {_n(bare, 'host')} {'has' if bare == 1 else 'have'} no match to validate: {alone}".strip()


def _may_test():
    """Whether cvENGINE may start a check of a new CVE on hosts by itself: the setting "auto-fire". A read of the version asks nothing of it."""
    from dashboard.models import AIProviderSettings
    return AIProviderSettings.objects.filter(auto_fire=True).exists()


def test_hosts(cve, row, now=None):
    """Run the installed or validated check of the CVE on the hosts of this decision that hide the fact and have no match, whose validation would run it. Only
    with auto-fire on, within its number of hosts, once a host (again a day later when it was not answered, and once more after a
    person scanned the host again, or a day later when the page it reads changed). Returns the number of hosts."""
    from cveFeed import stored_pages, upstream_templates, validation
    from cveFeed.models import CVEDecisionRead
    from cveFeed.tasks import template_test_for_cve
    from dashboard.models import AIProviderSettings
    now = now or timezone.now()
    cfg = AIProviderSettings.objects.filter(auto_fire=True).first()
    if cfg is None:
        return 0
    matched = set(_matched_hosts(cve, row.project_id))
    # ``version_only``: an earlier version kept every version check's hit as one, also of a check that compares no version
    again = Q(check_result='') | Q(check_result__in=('sent', 'error', 'version_only'), check_at__lt=now - timedelta(days=1))
    copy = upstream_templates.copy_at(validation.resolve_template(cve.cve_id, row.project_id)[0])
    if copy is not None:  # what another check answered before upstream published this one
        again |= Q(check_at__lt=min(copy.validated_at, now - timedelta(days=1)))
    elif row.outcome == UPSTREAM_CHECK:
        return 0  # it is still on its way
    old = stored_pages.answers_outdated(cve, row.project_id, dict(row.reads.filter(check_at__isnull=False).exclude(check_result__in=('', 'sent')).values_list('host', 'check_at')[:5000]), now)
    again |= Q(host__in=[host for host, why in old.items() if why == 'person']) | Q(host__in=list(old), check_at__lt=now - timedelta(days=1))
    rows = [r for r in row.reads.filter(again, done_at__isnull=False).exclude(result__in=('gone', 'not_allowed')).order_by('id')[:5000] if r.host not in matched][:max(1, cfg.auto_fire_max_scans)]
    if not rows:
        return 0
    CVEDecisionRead.objects.filter(pk__in=[r.pk for r in rows]).update(check_result='sent', check_at=now)
    template_test_for_cve.delay(cve.pk, [r.host for r in rows], row.project_id)
    return len(rows)


def _matched_hosts(cve, project_id):
    from cveFeed.models import CVEMatch
    return CVEMatch.objects.filter(cve_entry=cve, subdomain__target_domain__project_id=project_id).values_list('subdomain__name', flat=True)


def checked(cve, project_id, results, now=None):
    """What a check of the CVE answered (``templategen.run_cve_tests``), kept for the hosts a decision waits for, and the decision is due."""
    from cveFeed import templategen
    from cveFeed.models import CVEDecisionRead
    now = now or timezone.now()
    for outcome in results:
        said = ('error' if outcome.get('error') else DISTRO_BUILD if templategen.is_version_hit(outcome) and outcome.get('version_compared') and outcome.get('version_distro') else IN_RANGE if templategen.is_version_hit(outcome) and outcome.get('version_compared')
                else templategen.PRESENCE_RESULT if templategen.is_version_hit(outcome) or templategen.is_presence_hit(outcome)
                else 'vulnerable' if outcome.get('vulnerable') else 'no_match')
        CVEDecisionRead.objects.filter(decision__cve_entry=cve, decision__project_id=project_id, host=outcome['host']).update(check_result=said, check_at=now)
    touch([cve.pk], now)


# ----------------------------------------------------------------------------- keeping it

def _past(row, reason):
    return {'outcome': row.outcome, 'summary': (row.summary or '')[:300], 'from': row.changed_at.isoformat() if row.changed_at else None, 'reason': reason}


def _why_changed(row, found):
    if row.outcome in (NOT_PRESENT, NO_PRODUCT) and found.get('by_scanners'):
        return 'a scanner finding names the CVE on a host now'
    if row.outcome == READ_QUEUED:
        return 'the version reads finished'
    if row.outcome == NOT_PRESENT:
        return 'a host now runs the product'
    if row.outcome == NO_PRODUCT:
        return 'the CVE names a product now'
    return {INSTALLED_CHECK: 'a check is installed now', UPSTREAM_CHECK: 'upstream published a template', WAITS: 'a check can be written now', CHECK_WRITING: 'a check is being written now',
            HOST_ONLY: 'no check from outside is left'}.get(found['outcome'], 'what is known of the hosts changed')


def keep(row, found, now=None):
    """Write what ``evaluate`` found on the decision ``row``. A changed outcome is a reopening: the one before it goes to ``history`` with the reason."""
    now = now or timezone.now()
    if row.outcome and row.outcome != found['outcome']:
        row.history = [*(row.history or []), _past(row, _why_changed(row, found))][-KEEP_HISTORY:]
        row.reopened += 1
    if row.outcome != found['outcome']:
        row.changed_at = now
    for name in ('outcome', 'step', 'summary', 'steps', 'fact', 'hosts', 'affected', 'not_affected', 'unknown'):
        setattr(row, name, found[name])
    row.decided_at = row.decided_at or now
    row.checked_at = now
    on_its_way = row.outcome in (READ_QUEUED, UPSTREAM_CHECK, CHECK_WRITING, WAITS)
    # whether an older reading still holds: only time, or a check that looks and sees nothing, answers that, and neither leaves a mark (``decision_marks``)
    old = (row.fact or {}).get('key') == 'still_runs'
    row.recheck_at = now + RECHECK[row.outcome] if row.kev or on_its_way or old or now - row.arrived_at < RECHECK_FOR else None
    return row


_KEPT = ['outcome', 'step', 'summary', 'steps', 'fact', 'hosts', 'affected', 'not_affected', 'unknown', 'history', 'reopened', 'changed_at', 'decided_at', 'checked_at', 'recheck_at']


def _share(row, hosts, now):
    """Answer the reads of ``hosts`` another CVE asked for in the last ``READ_ONCE`` with what they brought: that is stored, and the host is not asked twice a day.
    Returns the hosts answered so."""
    from cveFeed.models import CVEDecisionRead
    done = {}
    for host, at, result, note in (CVEDecisionRead.objects.filter(decision__project_id=row.project_id, host__in=list(hosts), done_at__gt=now - READ_ONCE, result__in=ANSWERED)
                                   .order_by('done_at').values_list('host', 'done_at', 'result', 'note')):
        done[host] = (at, result, note)  # the newest one
    have = set(row.reads.filter(host__in=list(done)).values_list('host', flat=True))
    ids = _current_ids(row.project_id, set(done) - have)
    made = [CVEDecisionRead(decision=row, host=h, subdomain_id=pk, fact=(row.fact or {}).get('key') or 'version', asked_at=now, done_at=done[h][0], result=done[h][1], note=done[h][2])
            for h, pk in sorted(ids.items())]
    CVEDecisionRead.objects.bulk_create(made, ignore_conflicts=True, batch_size=1000)
    return {r.host for r in made}


def _current_ids(project_id, names):
    """``{host: the id of its newest row}`` in the inventory of today, a row of a target that is not manual only before one of a target that is."""
    from cveFeed import host_resolver
    from cveFeed.manual_only import held_expr
    rows = host_resolver.current_rows([project_id]).filter(name__in=list(names)).annotate(held=held_expr()) if names else None
    return dict(rows.order_by('-held', 'id').values_list('name', 'id')) if names else {}


def ask_reads(row, hosts, now=None):
    """Record the reads the decision asks for, one per host and CVE, ever for one arrival. Returns how many are new. ``send_reads`` hands them over. A host
    that was read in the last day is answered with that (``_share``)."""
    from cveFeed.models import CVEDecision, CVEDecisionRead
    now = now or timezone.now()
    if _share(row, hosts, now):
        CVEDecision.objects.filter(pk=row.pk).update(recheck_at=now)
    wanted = set(hosts) - set(row.reads.values_list('host', flat=True))
    made = [CVEDecisionRead(decision=row, host=h[:1000], subdomain_id=pk, fact=(row.fact or {}).get('key') or 'version', asked_at=now)
            for h, pk in sorted(_current_ids(row.project_id, wanted).items())]
    CVEDecisionRead.objects.bulk_create(made, ignore_conflicts=True, batch_size=1000)
    return len(made)


def send_reads(now=None):
    """Hand the next ``READS_PER_TASK`` hosts to a worker, known exploited CVEs first, one read per host for all the CVEs that wait for it. Nothing while a
    task of before is still on its way: one reads at a time, and asks for the next one itself when it is done. Returns the number of hosts."""
    from cveFeed import tasks
    from cveFeed.models import CVEDecisionRead
    now = now or timezone.now()
    open_ = CVEDecisionRead.objects.filter(done_at__isnull=True)
    _done(list(open_.filter(asked_at__lt=now - READ_TRIES_FOR)[:1000]), 'not_read', f'nothing could read the host for {READ_TRIES_FOR.days} days', now)
    lost = open_.filter(sent_at__lt=now - RESEND, tries__gte=MAX_TRIES)  # the process that read them was ended each time
    _done(list(lost[:1000]), 'no_answer', NO_ANSWER, now)
    if open_.filter(sent_at__gte=now - RESEND).exists():
        return 0
    waiting = (open_.filter(Q(not_before__isnull=True) | Q(not_before__lte=now))
               .order_by('-decision__kev', F('decision__cve_entry__cvss').desc(nulls_last=True), 'asked_at', 'id').values_list('subdomain_id', flat=True))
    subs = list(dict.fromkeys(waiting[:READS_PER_TASK * 200]))[:READS_PER_TASK]
    if not subs:
        return 0
    open_.filter(subdomain_id__in=subs).update(sent_at=now)
    try:
        tasks.read_for_decisions.delay(subs)
    except Exception:  # noqa: BLE001 - the broker is away: the next run hands them over
        open_.filter(subdomain_id__in=subs).update(sent_at=None)
        logger.warning('could not queue the reads of %d host(s)', len(subs), exc_info=True)
        return 0
    return len(subs)


ANSWERED = ('read', 'no_answer', 'partly', 'challenged', 'no_probe')  # what a read of the host itself ended in: it holds for every CVE that asks the same day
NO_ANSWER = f'the host gave no answer in {MAX_TRIES} tries'
PARTLY = f'the read that could state the version got no answer in {MAX_TRIES} tries, though another one was answered'
NOTES = {'read': '', 'challenged': 'a CDN or firewall in front of the host refused the read', 'not_allowed': 'cvENGINE may not read this host', 'gone': 'the host is not in the inventory any more',
         'no_probe': 'cvENGINE has no read that states the version of what this host runs'}


def _done(reads, result, note, now):
    """Close these reads. A decision is due when the last of its reads is in: one that waits for hundreds of hosts is not worked out again for each of them."""
    from cveFeed.models import CVEDecision, CVEDecisionRead
    if not reads:
        return
    CVEDecisionRead.objects.filter(pk__in=[r.pk for r in reads]).update(done_at=now, result=result, note=note[:300])
    still = CVEDecisionRead.objects.filter(done_at__isnull=True).values('decision_id')
    CVEDecision.objects.filter(pk__in={r.decision_id for r in reads}).exclude(pk__in=still).update(recheck_at=now)


def _tried(reads, now, partly=False):
    """A try that did not bring what was asked for (``partly``: another probe was answered): made again after a pause, and closed after ``MAX_TRIES``."""
    from cveFeed.models import CVEDecisionRead
    last = [r for r in reads if r.tries >= MAX_TRIES]
    _done(last, 'partly' if partly else 'no_answer', PARTLY if partly else NO_ANSWER, now)
    for tries in {r.tries for r in reads} - {r.tries for r in last}:
        CVEDecisionRead.objects.filter(pk__in=[r.pk for r in reads if r.tries == tries]).update(
            sent_at=None, not_before=now + TRY_AGAIN[min(tries, len(TRY_AGAIN)) - 1], note='the read got no answer, and is made again')


def read_hosts(subdomain_ids, now=None, clock=time.monotonic):
    """The worker's side of ``send_reads``: read one host after the other, and answer every decision that waited for it as soon as it is read, so a task that is
    ended keeps what it has. A host no Sentinel could take, or one of a paused server, waits for the next run and uses no try."""
    from cveFeed import kev_freshness
    from cveFeed.models import CVEDecisionRead
    from startScan.models import Subdomain
    started, began, out, by = now or timezone.now(), clock(), {'read': 0}, {}
    for read in CVEDecisionRead.objects.filter(subdomain_id__in=list(subdomain_ids), done_at__isnull=True).select_related('decision').order_by('id'):
        by.setdefault((read.decision.project_id, read.host), []).append(read)
    order = {pk: n for n, pk in enumerate(subdomain_ids)}
    waiting = sorted(by.items(), key=lambda item: order.get(item[1][0].subdomain_id, 0))
    there, going = set(Subdomain.objects.filter(pk__in=list(subdomain_ids)).values_list('pk', flat=True)), None
    try:
        while waiting and clock() - began < READ_SECONDS:
            (project_id, host), reads = waiting.pop(0)
            pks = [r.pk for r in reads]
            if kev_freshness.read_today(project_id, host):  # for a held match, or by a task that was sent twice
                _done(reads, 'read', NOTES['read'], started)
                continue
            # a scan that ran since the read was asked for gave the host a new row
            sub = reads[0].subdomain_id if reads[0].subdomain_id in there else _current_ids(project_id, [host]).get(host)
            going, report = reads, {}
            CVEDecisionRead.objects.filter(pk__in=pks).update(sent_at=started, tries=F('tries') + 1)
            for read in reads:
                read.tries += 1
            out['read'] += kev_freshness.reread([sub], report=report) if sub else 0
            result = report.get(sub, 'gone')
            if result in ('no_scanner', 'paused'):
                CVEDecisionRead.objects.filter(pk__in=pks).update(tries=F('tries') - 1, sent_at=None,
                                                                  note='waits for a Sentinel' if result == 'no_scanner' else 'waits: scanning is paused')
                going = None
                out[result] = len(reads)
                break
            if result in ('no_answer', 'partly'):
                _tried(reads, started, partly=result == 'partly')
            else:
                why = kev_freshness.why_refused(sub) if result == 'not_allowed' else ''
                _done(reads, result, f'{NOTES[result]}: {why}' if why else NOTES[result], started)
            going = None
            if result != 'read':
                out[result] = out.get(result, 0) + len(reads)
    finally:  # also when the time limit ends the task: the host in hand has used a try, the others wait for the next task
        if going:
            _tried(going, started)
        CVEDecisionRead.objects.filter(pk__in=[r.pk for _key, reads in waiting for r in reads], done_at__isnull=True).update(sent_at=None)
    return out


def work(cve, row, ai):
    """Start what the outcome needs and no other sweep starts: the AI's reading of the advisory, and the check itself. Both inside the day's limits
    (``detection_author``, ``templategen._generation_lease``), and neither while a version read is still on its way. Returns what was asked."""
    from cveFeed import check_evidence, check_outcome, detection_author, templategen, templatevalidate, validation
    from cvengine.resources import ScannerUnavailable
    if row.outcome in (INSTALLED_CHECK, UPSTREAM_CHECK):
        return 'test' if test_hosts(cve, row) else ''
    if not ai or not row.unknown or row.outcome not in (CHECK_WRITING, HOST_ONLY):
        return ''
    if templategen.skip_draft_reason(cve):
        first = _record_waits(cve)
        if cve.local_only or not (first or _may_ask_again(cve, row)) or detection_author.ai_budget_left() <= 0:
            return ''
        check_evidence.gather(cve)
        return 'record' if (detection_author.enrich_with_ai if first else detection_author.ask_with_evidence)(cve.detection) else ''
    if row.outcome == HOST_ONLY and row.kev and templategen.fixture_hold_reason(cve):  # a check failed for want of facts: look whether more is published by now
        check_evidence.gather(cve)
        if not templategen.fixture_hold_reason(cve):
            touch([cve.pk])
        return ''
    if row.outcome != CHECK_WRITING or not templatevalidate.enabled() or validation.resolve_template(cve.cve_id)[0] or check_outcome.of(cve)['code'] != check_outcome.WRITING:
        return ''
    try:
        check_evidence.gather(cve)
        templategen.generate_template(cve, project=row.project_id)
    except (templategen.TemplateBudgetExceeded, ScannerUnavailable, ValueError) as exc:
        logger.debug('no check is asked for %s now: %s', cve.cve_id, exc)
        return ''
    return 'check'


def _first_look(row):
    """Whether no decision of this row has looked at a host yet: the matches of its CVE may not be made."""
    return row.decided_at is None or row.outcome in ('', NO_PRODUCT, NOT_PRESENT)


def decide(rows, now=None, seconds=SECONDS, clock=time.monotonic):
    """Work out these decisions, grouped by CVE, in the order given, until the time is up. A CVE that fails is named in the log, counted, and tried again after
    ``AFTER_FAILURE``: the others do not wait for it. Returns the counts."""
    now, deadline = now or timezone.now(), clock() + seconds
    by_cve = {}
    for row in rows:
        by_cve.setdefault(row.cve_entry_id, []).append(row)
    out = {'decided': 0, 'reads': 0, 'asked': 0, 'failed': 0}
    if by_cve:
        from cveFeed import late_facts
        with late_facts.remembered():
            _decide(by_cve, now, deadline, clock, out)
    return out


def _failed(rows, now, out):
    """These rows could not be worked out: they make room for the others, and come again in an hour."""
    from cveFeed.models import CVEDecision
    out['failed'] += len(rows)
    CVEDecision.objects.filter(pk__in=[r.pk for r in rows]).update(recheck_at=now + AFTER_FAILURE)


def _decide(by_cve, now, deadline, clock, out):
    from cveFeed import ai_jobs
    try:
        known = _read_for(by_cve)
    except Exception:  # noqa: BLE001 - it is read for all of them at once, and one record or row nobody can read stops that
        if len(by_cve) == 1:
            logger.exception('could not read what is known of CVE %s (by id)', next(iter(by_cve)))
            return _failed(next(iter(by_cve.values())), now, out)
        logger.warning('could not read what is known of %d CVEs at once, so they are read in two parts', len(by_cve), exc_info=True)
        keys = list(by_cve)
        for part in (keys[:len(keys) // 2], keys[len(keys) // 2:]):  # one bad CVE of 400 costs about 18 such reads and not 400
            if clock() < deadline:
                _decide({key: by_cve[key] for key in part}, now, deadline, clock, out)
        return None
    ai = ai_jobs.ai_on()
    for cve_id, group in by_cve.items():
        if clock() >= deadline:
            break
        try:
            _decide_one(cve_id, group, by_cve, known, ai, now, out)
        except Exception:  # noqa: BLE001 - one CVE must not stop the ones after it
            logger.exception('could not work out the decisions of CVE %s', known.cves[cve_id].cve_id)
            _failed(group, now, out)
    return None


def _read_for(by_cve):
    """What the decisions of these CVEs are made from, read for all of them at once."""
    from cveFeed import decision_marks, named_findings, proof
    from cveFeed.models import CVEMatch
    cves = {c.pk: c for c in _cves(by_cve)}
    marks = decision_marks.marks(by_cve)  # read before the answers: what changes meanwhile makes them due again
    named, matched, reported = proof.named_by(cves.values()), {}, {}  # reported: {CVE: {project: what scanners reported of it there}}
    for cve_id, project_id in CVEMatch.objects.filter(cve_entry_id__in=list(by_cve)).order_by().values_list('cve_entry_id', 'subdomain__target_domain__project_id').distinct():
        matched.setdefault(cve_id, set()).add(project_id)
    for (project_id, name), hosts in named_findings.of([c.cve_id for c in cves.values()], {r.project_id for rows in by_cve.values() for r in rows}).items():
        reported.setdefault(name, {})[project_id] = hosts
    return SimpleNamespace(cves=cves, marks=marks, named=named, matched=matched, reported=reported, walked=False)


def _decide_one(cve_id, group, by_cve, known_, ai, now, out):
    """The decisions of one CVE, one for each project."""
    from cveFeed import autofire, decision_marks, detection_author, late_facts, named_findings, outside_checks, proof, stored_pages, templatevalidate
    from cveFeed.models import CVEDecision
    cves, named, nothing = known_.cves, known_.named, named_findings.Reported()
    cve = cves.get(cve_id)
    if cve is None:
        return
    if _dead(cve):
        CVEDecision.objects.filter(pk__in=[r.pk for r in group]).delete()  # withdrawn or rejected: there is nothing to decide
        return
    told = known_.reported.get(cve.cve_id.upper(), {})
    here = known_.matched.get(cve_id, set()) | (proof.projects_running(*named[cve_id]) if any(named[cve_id]) else set()) | {project for project, hosts in told.items() if hosts}
    here |= late_facts.lost(named[cve_id][0]).keys()  # a host that showed a product and was not looked at since
    if here:
        detection_author.ensure_record(cve)
    kept, drafted, had_none = [], False, any(not row.hosts for row in group)
    for row in group:
        try:
            if row.project_id in here:
                reads, known = {r.host: r for r in row.reads.all()}, {'named': named[cve_id], 'findings': told.get(row.project_id, nothing)}
                found = evaluate(cve, row.project_id, now, reads=reads, **known)
                if found.get('hide') and stored_pages.read(cve, row.project_id, found['hide'], now):  # the answer was there: nobody is asked for it
                    known['named'] = named[cve_id] = proof.named_by([cve])[cve_id]
                    found = evaluate(cve, row.project_id, now, reads=reads, **known)
                if not drafted and not found['answered']:  # a check the release ships is stored for a CVE that waits for one, and its decision names it
                    drafted = True
                    if outside_checks.ensure_drafts([cve]):
                        found = evaluate(cve, row.project_id, now, reads=reads, **known)
                if found['unmatched'] and _first_look(row) and not known_.walked:
                    # matched first: a host whose version is known and in range needs its match, not a read. One walk for all the CVEs that arrived together
                    known_.walked = True
                    autofire.correlate_hot_cves([c for pk, c in cves.items() if any(named[pk]) and not _dead(c) and any(_first_look(r) for r in by_cve[pk])])
                    found = evaluate(cve, row.project_id, now, reads=reads, **known)
                if found['to_read'] and _share(row, found['to_read'], now):
                    found = evaluate(cve, row.project_id, now, reads={r.host: r for r in row.reads.all()}, **known)
            else:
                found = _absent(cve, told.get(row.project_id, nothing).left_out)
            kept.append(keep(row, found, now))
            decision_marks.keep(row, known_.marks.get((row.project_id, cve_id), decision_marks.NONE))
            if found['to_read']:
                out['reads'] += ask_reads(row, found['to_read'], now)
        except Exception:  # noqa: BLE001 - one CVE in one project must not stop the rest; ``status`` counts it
            logger.exception('could not decide CVE %s in project %s', cve.cve_id, row.project_id)
            kept = [r for r in kept if r is not row]
            _failed([row], now, out)
    CVEDecision.objects.bulk_update(kept, _KEPT, batch_size=500)
    out['decided'] += len(kept)
    try:  # what follows from the decisions. They are stored, so an error here is counted and does not take them back
        if had_none and any(row.hosts for row in kept):  # a check that waits for a host that runs the product has one now
            templatevalidate.target_found(cve_id, now)
        for row in kept:
            did = work(cve, row, ai)
            out['asked'] += bool(did)
            if did in ('record', 'check'):
                break  # the record and the check of a CVE are shared by every project
    except Exception:  # noqa: BLE001
        logger.exception('CVE %s was decided, and what follows from it failed', cve.cve_id)
        out['failed'] += 1


def _cves(pks):
    from cveFeed.correlation import mend_affected
    from cveFeed.models import CVEEntry
    return [mend_affected(c) for c in CVEEntry.objects.filter(pk__in=list(pks)).select_related('detection', 'evidence')]


def _absent(cve, left_out=0):
    """No host for this CVE. ``left_out``: scanner findings that name it and do not count, which the decision says, so nobody reads more into it."""
    from cveFeed import named_findings
    out, said = _nobody(cve, bool(left_out)), named_findings.not_counted(left_out)
    if said:
        out['summary'] = f"{out['summary']} {said}"
        out['steps'][0]['evidence'].append(said)
    return out


def _nobody(cve, left_out):
    out = {'step': 'a', 'fact': None, 'hosts': 0, 'affected': 0, 'not_affected': 0, 'unknown': 0, 'to_read': [], 'unmatched': False, 'answered': False}
    if not _product_names(cve):  # new CVEs often arrive so: it says nothing about the hosts
        return {**out, 'outcome': NO_PRODUCT, 'summary': 'The CVE names no product yet, so nothing says which hosts run it. It is decided again when its record changes.',
                'steps': [_said('a', 'no', 'The CVE names no product yet, so no host can be looked for.')]}
    if not any(re.search('[a-z0-9]', n, re.I) for n in _product_names(cve)):  # hosts are found by names in Latin letters, so a name in another script finds none
        return {**out, 'outcome': NO_PRODUCT, 'summary': 'The CVE names its product in a script cvENGINE cannot search hosts by, so nothing says which hosts run it. Look for it by hand.',
                'steps': [_said('a', 'no', 'Hosts are searched by names in Latin letters, and the CVE gives none.', [_products(cve)])]}
    from cveFeed.correlation import clean_affected, product_name, searchable
    if not any(searchable(i) for i in clean_affected(cve.affected) if product_name(i)):  # "qs", "AWS", "1С-Битрикс": no search word came out of it, so none was made
        return {**out, 'outcome': NO_PRODUCT, 'summary': 'The name of the product in the CVE is too short or too general to search hosts by, so nothing says which hosts run it. Look for it by hand.',
                'steps': [_said('a', 'no', 'No host was searched: the CVE gives no name that tells one product from another.', [_products(cve)])]}
    # a finding that is closed or on a host that does not count may still be of a host that runs the product: only what was looked at is said then
    none = 'No other host shows a product this CVE names.' if left_out else 'No current host runs a product this CVE names.'
    return {**out, 'outcome': NOT_PRESENT, 'summary': f'{none} A host that shows one later reopens it.',
            'steps': [_said('a', 'no', none if left_out else 'No current host runs a product the CVE names.', [_products(cve)])]}


def due(now, limit=BATCH, besides=()):
    """The decisions to work out now: the open ones first, then the ones whose facts changed, then the ones the clock made due. Known exploited CVEs lead each part, and
    the one that waits longest comes first. ``besides``: rows this run has had its turn with."""
    from cveFeed.decision_marks import AHEAD
    from cveFeed.models import CVEDecision
    changed = Q(cve_entry__synced_at__gt=F('checked_at'), recheck_at__isnull=False)
    open_ = Q(decided_at__isnull=True) & (Q(recheck_at__isnull=True) | Q(recheck_at__lte=now + AFTER_FAILURE / 2))  # also one that arrived while this run works, and not one that just failed
    return list(CVEDecision.objects.filter(open_ | Q(recheck_at__lte=now) | changed).exclude(pk__in=list(besides))
                .order_by(Case(When(decided_at__isnull=True, then=Value(0)), When(recheck_at__lt=now - AHEAD / 2, then=Value(1)), default=Value(2)), '-kev', 'recheck_at', 'arrived_at',
                          'cve_entry_id', 'id')[:limit]) if limit else []


def run(now=None, seconds=SECONDS, limit=BATCH):
    """The five-minute task. Runs during a pause too: deciding reads the database, and the reads it asks for wait for the pause to end."""
    from cveFeed import decision_marks, late_facts
    from cveFeed.models import CVEDecision
    now = now or timezone.now()
    out = {'late': 0, 'opened': 0, 'shown': 0, 'matched': 0, 'rescanned': 0, 'reported': 0, 'moved': 0, 'inventory': 0, 'decided': 0, 'reads': 0, 'asked': 0, 'failed': 0}
    bad = []  # hosts whose stored products could not be brought along or matched: named in the log
    for key, look in (('late', lambda at: late_facts.sweep(at, bad)), ('opened', find_missed), ('shown', scans_done), ('matched', matches_changed), ('rescanned', rescanned), ('reported', reported), ('moved', decision_marks.moved), ('inventory', decision_marks.inventory)):
        try:
            out[key] = look(now)
        except Exception:  # noqa: BLE001 - what is due already is worked out all the same, and the next run looks again
            logger.exception('the decisions that are due could not be looked for (%s)', key)
            out['failed'] += 1
    out['failed'] += len(bad)
    clock = time.monotonic
    started, seen = clock(), set()
    while clock() - started < seconds:
        rows = due(now, limit, seen)
        if not rows:
            break
        seen |= {r.pk for r in rows}
        for key, value in decide(rows, now, seconds - (clock() - started)).items():
            out[key] += value
    out['sent'] = send_reads(now)
    CVEDecision.objects.filter(outcome=NOT_PRESENT, kev=False, arrived_at__lt=now - KEEP_ABSENT).delete()
    return out


# ----------------------------------------------------------------------------- what people and agents read

def as_dict(row, reads=True):
    """A decision for the API, the CVE page and MCP."""
    from cveFeed import decision_marks
    by = (row.steps or [{}])[0].get(BY)
    out = {'outcome': row.outcome or 'open', 'label': AFFECTED_BY.get(by) if row.outcome == AFFECTED and by else OUTCOMES.get(row.outcome, 'Being decided'), 'step': row.step, 'summary': row.summary or 'The CVE arrived and is being decided.',
           'steps': [{k: v for k, v in step.items() if k not in (decision_marks.KEY, BY)} for step in row.steps or []], 'missing_fact': row.fact, 'trigger': row.trigger, 'known_exploited': row.kev,
           'hosts': {'run_it': row.hosts, 'affected': row.affected, 'not_affected': row.not_affected, 'unknown': row.unknown},
           'arrived_at': _iso(row.arrived_at), 'decided_at': _iso(row.decided_at), 'changed_at': _iso(row.changed_at), 'checked_at': _iso(row.checked_at),
           'minutes_to_decision': round((row.decided_at - row.arrived_at).total_seconds() / 60, 1) if row.decided_at else None,
           'reopened': row.reopened, 'history': row.history or []}
    if reads and row.pk:
        asked = list(row.reads.order_by('id').values('host', 'fact', 'asked_at', 'done_at', 'result', 'note')[:200])
        out['reads'] = {'asked': row.reads.count(), 'done': row.reads.filter(done_at__isnull=False).count(),
                        'hosts': [{**r, 'asked_at': _iso(r['asked_at']), 'done_at': _iso(r['done_at'])} for r in asked]}
    return out


def _iso(value):
    return value.isoformat() if value else None


def of(cve, project_id):
    """The stored decision of ``cve`` in one project, or None for a CVE that arrived before decisions were recorded."""
    from cveFeed.models import CVEDecision
    return CVEDecision.objects.filter(cve_entry=cve, project_id=project_id).first()


def summary(project_id, days=30):
    """Every decision of one project that arrived in the last ``days``: how many ended in each outcome, and the median minutes it took."""
    from statistics import median

    from cveFeed.models import CVEDecision
    found = {}
    for outcome, arrived_at, decided_at in CVEDecision.objects.filter(project_id=project_id, arrived_at__gte=timezone.now() - timedelta(days=days)).values_list(
            'outcome', 'arrived_at', 'decided_at'):
        found.setdefault(outcome if decided_at else 'open', []).append((decided_at - arrived_at).total_seconds() / 60 if decided_at else None)
    total = sum(len(v) for v in found.values())
    return {'days': days, 'decisions': total, 'outcomes': {
        k: {'count': len(v), 'share_percent': round(100 * len(v) / total, 1), 'median_minutes': round(median(v), 1) if v[0] is not None else None}
        for k, v in sorted(found.items(), key=lambda kv: -len(kv[1]))}}


# One read-only statement: run it in psql on a server, or read it through ``status``. Times are in minutes from arrival to the first decision.
MEASURE_SQL = '''SELECT CASE WHEN kev THEN 'known exploited' ELSE 'other' END AS cves,
       CASE WHEN decided_at IS NULL THEN 'open' ELSE outcome END AS outcome,
       count(*) AS decisions,
       round(100.0 * count(*) / sum(count(*)) OVER (PARTITION BY kev), 1) AS share_percent,
       round((extract(epoch FROM percentile_cont(0.5) WITHIN GROUP (ORDER BY decided_at - arrived_at)) / 60)::numeric, 1) AS median_minutes,
       round((extract(epoch FROM percentile_cont(0.95) WITHIN GROUP (ORDER BY decided_at - arrived_at)) / 60)::numeric, 1) AS p95_minutes,
       count(*) FILTER (WHERE coalesce(decided_at, now()) - arrived_at > interval '1 hour') AS later_than_an_hour,
       sum(reopened) AS reopened
  FROM "cveFeed_cvedecision"
 WHERE arrived_at > now() - interval '30 days'
 GROUP BY kev, 2
 ORDER BY kev DESC, decisions DESC'''


def status():
    """``MEASURE_SQL`` as rows, for an administrator: how long new CVEs waited for a decision and how they ended, over every project, the last 30 days."""
    from django.db import connection
    with connection.cursor() as cursor:
        cursor.execute(MEASURE_SQL)
        names = [c[0] for c in cursor.description]
        rows = [dict(zip(names, values)) for values in cursor.fetchall()]
    for row in rows:
        for name in ('share_percent', 'median_minutes', 'p95_minutes'):
            row[name] = float(row[name]) if row[name] is not None else None
        row['reopened'] = int(row['reopened'] or 0)
    return rows
