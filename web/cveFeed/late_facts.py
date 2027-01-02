"""What is known of a host counts for the host that is current now, whichever scan's row it was stored on.

Every scan makes new host rows, and the decisions, the lists, the score and the reports read the newest one. Two things leave a fact behind on an older row:

* **Nobody asked again.** A product only the weekly deep pass sees (a login page that states no version), or another check that is not due, is not read by the next
  ordinary scan. Its finding moves to the new row (``kept_findings``), and the product it shows has to go with it, or its matches and decisions end there.
* **It comes late.** A template pass whose target was busy, a result a Sentinel held during an update, the weekly deep pass: each stores on the row of the scan it
  was started for, and a newer scan of the host can have begun or ended by then.

``bring`` copies such products onto the host's row with their source, CPE and the time they were read: before a scan matches its hosts (``for_scan``), once more
when it has ended, and every five minutes before the decisions are worked out (``sweep``), for what came later and for hosts an earlier release left without.
The matches, their alerts and a person's decisions follow the ordinary way (``correlation.save_matches``): no finding, match or message is made twice.

Three things are kept apart. **A check looked and did not see it:** the product is gone, and stays gone when a later try fails or finds no scanner
(``_Facts.looked_again``, ``ledger.LOOKED``). A finding that a person or the triage called wrong is the same. **No check looked:** the product stays, with the time it
was read, and a version older than ``FRESH``, or a product without one older than ``known_for``, does not come along, so the host is not known. **The port is closed:** what was read on it is gone, and a run on it
says nothing any more (``_Facts.port_closed``). Besides that, a product does not come along when the host left the address it was read on, or when the row names it
already, in whatever version, because what this scan read is newer.

``left_behind`` is the net under it for the decisions: an open match on an older row of a host that is current, which nothing has answered since. The host is then
not known, and never "no host runs it". That holds for a host that changed an address too: nothing is brought to the new one, and nobody knows what runs there until
a port or a check of it has answered.
"""
import contextlib
import contextvars
import logging
import time
from datetime import timedelta
from types import SimpleNamespace

from django.db.models import Q
from django.utils import timezone

logger = logging.getLogger(__name__)

FRESH = timedelta(days=21)  # how long a version counts that nobody read again: three weekly rounds (``last_versions.SEEN_FOR``)
ROUNDS = 6  # how many rounds of the weekly deep pass a product without a version outlives unseen (``known_for``): a pass that waits, fails or is cut off is tried again
LATE = timedelta(hours=26)  # how far back ``sweep`` looks for finished tasks: a result no stage came back for is filed within a day (``once_a_day.file_left``)
CHUNK = 200                 # hosts one round reads at once, and how many of the whole inventory ``sweep`` looks at each time
AROUND = timedelta(minutes=30)  # a result that came this long before a newer scan ended may have missed the look at its end
LATE_HOSTS = 1000  # hosts with a late result that one ``sweep`` looks at, and the seconds after which it starts no further part of them
SWEEP_SECONDS = 30
LATE_KEY, FILED_KEY = 'cvengine:late-facts:late', 'cvengine:late-facts:filed:'
ROUND_KEY = 'cvengine:late-facts:round'
RUNNING = (-1, 1)
STILL_RUNS = 'still_runs'   # the missing fact of a host whose match was left behind


def _services():
    """``{link source: the ledger service whose run on the host looks for its products again}``."""
    from cveFeed import nuclei_scan, route_auth, tech_links, waf_fingerprint, wpscan_scan
    return {tech_links.NUCLEI: nuclei_scan.LIGHT_SERVICE, tech_links.NUCLEI_DERIVED: nuclei_scan.LIGHT_SERVICE, tech_links.WAF: waf_fingerprint.SERVICE,
            tech_links.WPSCAN: wpscan_scan.SERVICE, tech_links.ROUTE: route_auth.SERVICE}


def _host(name):
    return (name or '').lower().rstrip('.')


def _addresses(sub):
    return {ip.address for ip in sub.ip_addresses.all() if ip.address}


def _port_there(sub, number):
    """Whether the port is open on the host now. One of a host whose ports nobody read is not gone."""
    ports = [p for ip in sub.ip_addresses.all() for p in ip.ports.all() if (p.protocol or 'tcp').startswith('tcp')]
    return not number or not ports or any(p.number == number and p.state == 'open' for p in ports)


def _all_closed(sub):
    """Whether the ports of the host were read and none of them is open."""
    ports = [p for ip in sub.ip_addresses.all() for p in ip.ports.all()]
    return bool(ports) and not any(p.state == 'open' for p in ports)


def _targets(sub, service):
    """The ledger's names of what ``service`` looks at on the host now. A port that is closed is not looked at any more, so its last run says nothing."""
    from cveFeed import route_auth
    name = _host(sub.name)
    ports = [p for ip in sub.ip_addresses.all() for p in ip.ports.all()]
    numbers = {p.number for p in ports if p.state == 'open'}
    if service != route_auth.SERVICE:
        return [name, *(f'{name}:{n}' for n in numbers)]
    urls = [f'{scheme}://{name}' for scheme, n in (('https', 443), ('http', 80)) if not ports or n in numbers]
    urls += [f'{scheme}://{name}:{n}' for scheme in ('https', 'http') for n in numbers]
    return [url + end for url in urls for end in ('', '/')]


def _names(sub):
    """The products the row names now: its technologies and what its open ports say."""
    from cveFeed.correlation import _norm, read_technology, split_port_product
    from startScan.models import open_services
    out = {_norm(read_technology(t.name or '')[0]) for t in sub.technologies.all()}
    out |= {_norm(split_port_product(p.product, p.version)[0]) for ip in sub.ip_addresses.all() for p in open_services(ip) if p.product}
    return out - {''}


def _template(reading):
    """The template a panel reading came from (``panel_versions``: "teamcity-login-panel: the panel names the product, no version")."""
    return str((reading.evidence or {}).get('said') or '').partition(':')[0].strip() if isinstance(reading.evidence, dict) else ''


class _Facts:
    """What the rules ask about the products ``links`` (``_links``) of the hosts ``keys`` (``{(target id, name): project id}``), read at once: a fixed number of
    statements whatever the number of hosts, products and scans. ``subs``: the current rows by key, with their addresses and ports."""

    def __init__(self, keys, links, subs):
        from cveFeed import counts, ledger, not_seen, tech_links
        from cveFeed.models import ProbeObservation, ServiceRun
        from startScan.models import ScanHistory, Subdomain, Vulnerability
        self.services, self.sources = _services(), {link.source for link in links}
        projects, names = set(keys.values()), {name for _target, name in keys}
        rows = Subdomain.ip_addresses.through.objects.filter(subdomain_id__in={link.subdomain_id for link in links if link.subdomain_id}, ipaddress__address__isnull=False)
        self.then = {}  # {older row: the addresses it had}
        for sub, address in rows.values_list('subdomain_id', 'ipaddress__address'):
            self.then.setdefault(sub, set()).add(address)
        self.stated = {}  # {(project, host, technology name): [reading]} of the sources that keep their readings by host
        if self.sources & {tech_links.PANEL, tech_links.VERSION_SOURCE, tech_links.PROBE}:
            for row in ProbeObservation.objects.filter(Q(kind='version', outcome='found') | Q(version='', probe=tech_links.PANEL), project_id__in=projects, host__in={_host(n) for n in names}):
                label = f'{row.product}:{row.version}' if row.version else row.product
                self.stated.setdefault((row.project_id, row.host, label.lower()), []).append(row)
        assets = {}  # {(service, asset): host or target}
        for (target, name), sub in subs.items():
            for service in {self.services[s] for s in self.sources if s in self.services}:
                assets.update({(service, asset): _host(name) for asset in _targets(sub, service)})
        if tech_links.BBOT in self.sources:
            from targetApp.models import Domain
            self.targets = dict(Domain.objects.filter(pk__in={target for target, _name in keys}).values_list('pk', 'name'))
            assets.update({('bbot', _host(name)): _host(name) for name in self.targets.values()})
        last, good = {}, {}  # {(service, project, asset): (status, finished, scan)}: the last state, and the last good run beside it
        services = {service for service, _asset in assets}
        if assets:
            for service, project, asset, *run in ServiceRun.objects.filter(service__in=[name for s in services for name in (s, ledger.LOOKED + s)], project_id__in=projects,
                                                                           asset__in={asset for _service, asset in assets}).values_list(
                    'service', 'project_id', 'asset', 'status', 'finished_at', 'scan_id'):
                (good if service.startswith(ledger.LOOKED) else last)[(service.removeprefix(ledger.LOOKED), project, asset)] = run
        scans = {scan for _status, _at, scan in (*last.values(), *good.values()) if scan}
        began = dict(ScanHistory.objects.filter(pk__in=scans).values_list('pk', 'start_scan_date')) if scans else {}
        there = {(scan, _host(name)) for scan, name in Subdomain.objects.filter(scan_history_id__in=scans, name__in=names).values_list('scan_history_id', 'name')} if scans else set()
        self.runs = {}  # {(service, project, host or target): [(from when on what it saw was read, scan)]}, one for each thing the service looks at there
        for key in last.keys() | good.keys():
            service, project, asset = key
            if (service, asset) not in assets:
                continue
            status, at, scan = good.get(key) or last[key]
            # a run made before the good ones were kept: its time and scan are those of the last real run while it is done or due again
            since = None if key not in good and status not in ('done', ledger.DUE) else min(at, began[scan]) if scan in began else at - LATE
            self.runs.setdefault((service, project, assets[(service, asset)]), []).append((since, scan))
        self.there = there
        templates = {_template(row) for rows in self.stated.values() for row in rows if row.probe == tech_links.PANEL} - {''}
        self.found = {}  # {(project, host, template): whether one of its findings stands}
        if templates:
            findings = Vulnerability._base_manager.filter(target_domain__project_id__in=projects, subdomain__name__in=names, source='nuclei', template_id__in=templates)
            # a person who accepts or fixes the finding does not say that the product is gone, one who calls it false does
            stands = set(findings.filter(open_status=True).exclude(remediation_status='false_positive').exclude(counts.dismissed_q()).exclude(not_seen.q()).values_list('pk', flat=True))
            for pk, project, name, template in findings.values_list('pk', 'target_domain__project_id', 'subdomain__name', 'template_id'):
                key = (project, _host(name), template)
                self.found[key] = self.found.get(key, False) or pk in stands

    def readings(self, link, project):
        return self.stated.get((project, _host(link.name), (link.tech or '').lower()), [])

    def looked_again(self, link, project, target):
        """Whether the check that saw the product read the host again since and did not see it, or its finding was called wrong. Seen again means read since the scan of
        that run began: a copy from an older row keeps its old time. A pass that reached only some of the host's ports is no answer, and neither is one that failed,
        but it does not undo the good one before it."""
        from cveFeed import tech_links
        host, rows = _host(link.name), self.readings(link, project)
        if link.source in (tech_links.PANEL, tech_links.VERSION_SOURCE, tech_links.PROBE):
            if not rows and link.source != tech_links.PANEL:
                return True  # these keep the last answer by host: a version that is not stored any more was replaced
            if link.source == tech_links.PANEL and rows and link.observed_at > max(row.observed_at for row in rows) + timedelta(hours=1):
                return False  # another check has seen it on this row since, and a row keeps the source that came first
            found = [self.found.get((project, host, _template(row))) for row in rows if row.probe == tech_links.PANEL]
            return len(found) == len(rows) and False in found and True not in found
        service, asset = ('bbot', _host(self.targets.get(target))) if link.source == tech_links.BBOT else (self.services.get(link.source), host)
        runs = self.runs.get((service, project, asset), [])
        return bool(runs) and all(since is not None and link.observed_at < since and (scan is None or (scan, host) in self.there) for since, scan in runs)

    def port_closed(self, link, project, sub):
        """Whether the port the product was read on is closed now. A source that does not say which one read it from a web port: all of them are closed then."""
        from cveFeed import tech_links
        rows = self.readings(link, project)
        return not any(_port_there(sub, row.port) for row in rows) if rows else link.source != tech_links.BBOT and _all_closed(sub)

    def addresses(self, link, project):
        """Where the product was read: the address its reading names, else every address its row had."""
        return {row.address for row in self.readings(link, project) if row.address} or self.then.get(link.subdomain_id, set())

    def same_place(self, link, project, sub):
        """Whether what was read then is about the server and the port the host has now."""
        here, then = _addresses(sub), self.addresses(link, project)
        if not (then <= here if then else not here):
            return False
        return not self.port_closed(link, project, sub)


def known_for():
    """How long a product without a version comes along when no check looked at it: ``ROUNDS`` times the window of the deep pass, the slowest check that names one, so 42
    days by default. A login page that was once there is not asked for a version for ever. After that the host is not known (``left_behind``)."""
    from cveFeed import ledger
    return ROUNDS * timedelta(seconds=ledger.ttl('nuclei-deep-target'))


def _links(subs, now):
    """The products known of the hosts ``subs`` besides what their own rows hold, each once: the technologies of their other rows, by their newest reading on the row
    that made it, and the products a panel template named, whose reading is kept by host and outlives the row."""
    from cveFeed import tech_links, tech_rows
    from cveFeed.models import ProbeObservation
    from startScan.models import SubdomainTechnology, Technology
    sources = [*_services(), tech_links.BBOT, tech_links.PANEL, tech_links.VERSION_SOURCE, tech_links.PROBE]
    rows = (SubdomainTechnology.objects.filter(subdomain__target_domain_id__in={s.target_domain_id for s in subs}, subdomain__name__in={s.name for s in subs},
                                               source__in=sources, observed_at__isnull=False).exclude(subdomain_id__in=[s.pk for s in subs])
            .exclude(~Q(technology__version=''), observed_at__lt=now - FRESH).exclude(observed_at__lt=now - known_for())
            .order_by('subdomain__target_domain_id', 'subdomain__name', 'technology_id', '-observed_at', 'subdomain_id')
            .distinct('subdomain__target_domain_id', 'subdomain__name', 'technology_id'))
    fields = ('subdomain_id', 'technology_id', 'source', 'cpe', 'observed_at', 'subdomain__target_domain_id', 'subdomain__name', 'technology__name')
    out = [SimpleNamespace(subdomain_id=sub, technology_id=tech, source=source, cpe=cpe, observed_at=at, target=target, name=name, tech=label)
           for sub, tech, source, cpe, at, target, name, label in rows.values_list(*fields)]
    have = {(link.target, link.name, (link.tech or '').lower()) for link in out}
    by_host = {}
    for sub in subs:
        by_host.setdefault((sub.target_domain.project_id, _host(sub.name)), []).append(sub)
    kept = list(ProbeObservation.objects.filter(probe=tech_links.PANEL, outcome='hidden', version='', observed_at__gte=now - known_for(), project_id__in={p for p, _n in by_host}, host__in={n for _p, n in by_host})
                .exclude(address='').order_by('pk'))
    known = {t.name: t for t in Technology.objects.filter(name__in={row.product for row in kept})} if kept else {}
    for row in kept:
        for sub in by_host.get((row.project_id, row.host), ()):
            if (sub.target_domain_id, sub.name, row.product.lower()) in have:
                continue
            have.add((sub.target_domain_id, sub.name, row.product.lower()))
            tech = known.get(row.product) or tech_rows.technology(row.product)
            out.append(SimpleNamespace(subdomain_id=None, technology_id=tech.pk, source=tech_links.PANEL, cpe=str((row.evidence or {}).get('cpe') or '')[:255],
                                       observed_at=row.observed_at, target=sub.target_domain_id, name=sub.name, tech=tech.name))
    return out


def bring(subs, now=None):
    """Copy onto the host rows ``subs`` the technologies an older row of the same host holds and that still count (see the module's words), with their source, CPE
    and time. Returns ``{row id: [names]}``. A fixed number of statements."""
    from cveFeed import tech_links
    from cveFeed.correlation import _norm, parse_cpe, read_technology
    from cveFeed.panel_versions import _same
    from startScan.models import SubdomainTechnology
    subs = {(s.target_domain_id, s.name): s for s in subs if s.target_domain_id}
    links = _links(list(subs.values()), now or timezone.now()) if subs else []
    links = [link for link in links if (link.target, link.name) in subs]
    if not links:
        return {}
    have = {key: {t.pk for t in sub.technologies.all()} for key, sub in subs.items()}
    links = [link for link in links if link.technology_id not in have[(link.target, link.name)]]
    named, new = {}, []
    for link in links:
        key = (link.target, link.name)
        named.setdefault(key, _names(subs[key]))
        cpe = parse_cpe(link.cpe or '')
        link.tokens = {_norm(read_technology(link.tech or '')[0]), cpe[1] if cpe else ''} - {''}
        if link.tokens and not any(_same(token, link.tokens) for token in named[key]):
            new.append(link)
    if not new:
        return {}
    keys = {(link.target, link.name): subs[(link.target, link.name)].target_domain.project_id for link in new}
    facts, out, rows, taken = _Facts(keys, new, {key: subs[key] for key in keys}), {}, [], {}
    for link in sorted(new, key=lambda link: link.observed_at, reverse=True):
        key = (link.target, link.name)
        # two versions of one product on two older rows: the older row's was replaced when the newer one was read
        if any(row != link.subdomain_id and not tokens.isdisjoint(link.tokens) for row, tokens in taken.get(key, ())):
            continue
        if facts.same_place(link, keys[key], subs[key]) and not facts.looked_again(link, keys[key], link.target):
            taken.setdefault(key, []).append((link.subdomain_id, link.tokens))
            rows.append(SubdomainTechnology(subdomain_id=subs[key].pk, technology_id=link.technology_id, source=link.source, cpe=link.cpe, observed_at=link.observed_at))
            out.setdefault(subs[key].pk, []).append(link.tech)
    SubdomainTechnology.objects.bulk_create(rows, ignore_conflicts=True)
    tech_links.forget(*(sub for sub in subs.values() if sub.pk in out))
    return out


def drop_gone(subs):
    """Take from the host rows ``subs`` the products whose check has read the host again since and did not see them: a pass that answered after its scan had ended, when
    the product had been copied onto the row already, or a deep pass between two scans. Returns the ids of the rows that lost one. A fixed number of statements."""
    from cveFeed import tech_links
    from startScan.models import SubdomainTechnology
    subs = {s.pk: s for s in subs if s.target_domain_id}
    sources = [*_services(), tech_links.BBOT, tech_links.PANEL]
    rows = SubdomainTechnology.objects.filter(subdomain_id__in=list(subs), source__in=sources, observed_at__isnull=False).values_list('pk', 'subdomain_id', 'technology_id', 'source', 'observed_at', 'technology__name')
    links = [SimpleNamespace(pk=pk, subdomain_id=sub, technology_id=tech, source=source, observed_at=at, tech=name, name=subs[sub].name, target=subs[sub].target_domain_id)
             for pk, sub, tech, source, at, name in rows]
    if not links:
        return set()
    held = {(link.target, link.name): subs[link.subdomain_id] for link in links}
    facts = _Facts({key: sub.target_domain.project_id for key, sub in held.items()}, links, held)
    gone = [link for link in links if facts.looked_again(link, subs[link.subdomain_id].target_domain.project_id, link.target)]
    if gone:
        SubdomainTechnology.objects.filter(pk__in=[link.pk for link in gone]).delete()
        tech_links.forget(*(subs[link.subdomain_id] for link in gone))
    return {link.subdomain_id for link in gone}


def _read(rows):
    return rows.select_related('target_domain', 'scan_history__domain').prefetch_related('technologies', 'ip_addresses__ports').order_by('pk')


def _chunks(rows):
    """The rows of a queryset, ``CHUNK`` at a time, by primary key."""
    last = 0
    while True:
        part = list(_read(rows).filter(pk__gt=last)[:CHUNK])
        if not part:
            return
        yield part
        last = part[-1].pk


def _match(subs):
    """Match these hosts again, as the scan did."""
    from cveFeed import correlation
    by_id, index = correlation.cve_pool()
    return correlation.correlate_subdomains(list(_read(type(subs[0]).objects.filter(pk__in=[s.pk for s in subs]))), index, by_id, min_confidence=0.4)[1]


def _each(subs, work):
    """``work(subs)`` in one transaction, which returns a number. When it fails, host by host, so that one host nobody can read or match does not hold up the others.
    Returns ``(the sum, the hosts that failed)``, each of them named in the log."""
    from django.db import transaction
    try:
        with transaction.atomic():
            return work(subs), []
    except Exception:  # noqa: BLE001 - one of them is the reason, and the others must not wait for it
        logger.warning('bringing what is known onto %d host(s) failed, so each is done by itself', len(subs), exc_info=True)
    done, bad = 0, []
    for sub in subs:
        try:
            with transaction.atomic():
                done += work([sub])
        except Exception:  # noqa: BLE001 - what is known of this host stays where it is, and its next turn tries again
            logger.exception('could not bring what is known of %s (row %s) onto its current row', sub.name, sub.pk)
            bad.append(sub.name)
    return done, bad


def for_scan(scan, match=False):
    """The hosts of ``scan``, before they are matched, or (``match``) once it has ended, for what came in between. Returns how many hosts got something. Never raises."""
    from startScan.models import Subdomain

    def work(subs):
        changed = drop_gone(subs) if match else set()
        brought = bring(subs)
        changed |= set(brought)
        if changed and match:
            _match([s for s in subs if s.pk in changed])
        return len(brought)
    count, bad = 0, []
    try:
        for subs in _chunks(Subdomain.objects.filter(scan_history=scan)):
            done, failed = _each(subs, work)
            count, bad = count + done, bad + failed
    except Exception:  # noqa: BLE001 - the scan stands without it, and ``sweep`` and the decisions look again
        logger.exception('could not bring what is known of the hosts of scan %s onto it', getattr(scan, 'pk', None))
    if bad:
        logger.error('scan %s: %d host(s) were left out when what is known of its hosts was brought onto it', getattr(scan, 'pk', None), len(bad))
    return count


def filed(scan_id, at=None):
    """A result of this scan was filed now, which may be long after its task had finished: ``sweep`` looks at its hosts once more. Never raises."""
    from django.core.cache import cache
    from django.db import transaction

    def note():
        try:
            cache.set(f'{FILED_KEY}{scan_id}', at or timezone.now(), int(LATE.total_seconds()))
        except Exception:  # noqa: BLE001 - no cache: the turn through the inventory finds it
            logger.exception('could not note the late result of scan %s', scan_id)
    transaction.on_commit(note)  # not before the result can be read


def _late_scans(now):
    """``{scan id: when its last result came}`` for the scans of the last ``LATE`` whose result came after a newer scan of the same target had ended, or just before. A
    newer scan that ends later brings it along itself (``for_scan``), so an ordinary day has none. Three statements and one look at the cache."""
    from django.core.cache import cache
    from django.db.models import Max

    from agentapi.models import SentinelTask
    from startScan.models import ScanHistory
    tasks = SentinelTask._base_manager.filter(status='done', scan__isnull=False).order_by()
    came = dict(tasks.filter(finished_at__gt=now - LATE).values_list('scan_id').annotate(at=Max('finished_at')))
    asked = set(came) | set(tasks.filter(finished_at__gt=now - 2 * LATE, finished_at__lte=now - LATE).values_list('scan_id', flat=True).distinct())
    for key, at in cache.get_many([f'{FILED_KEY}{scan}' for scan in asked]).items():
        scan = int(key.removeprefix(FILED_KEY))
        came[scan] = max(at, came.get(scan, at))
    if not came:
        return {}
    domains = dict(ScanHistory.objects.filter(pk__in=came).exclude(scan_status__in=RUNNING).values_list('pk', 'domain_id'))
    ended = {}
    for pk, domain, stop in ScanHistory.objects.filter(domain_id__in=set(domains.values()), pk__gt=min(came), stop_scan_date__isnull=False).exclude(scan_status__in=RUNNING).values_list('pk', 'domain_id', 'stop_scan_date'):
        ended.setdefault(domain, []).append((pk, stop))
    return {scan: came[scan] for scan, domain in domains.items() if any(pk > scan and stop < came[scan] + AROUND for pk, stop in ended.get(domain, ()))}


def _walk(rows, now, until, bad):
    """The hosts of the scans with a late result, ``CHUNK`` of one scan after another, until ``LATE_HOSTS`` were looked at or the time is up. Where each scan stands is
    kept in the cache, so the next run goes on there, a small scan does not wait for a large one, and a scan is not looked at again before something new came."""
    from django.core.cache import cache

    from startScan.models import Subdomain
    late, was = _late_scans(now), cache.get(LATE_KEY) or {}  # {scan: (when its last result came, the last row looked at, or None when it is done)}
    state = {scan: was[scan] for scan in was if scan in late and was[scan][0] == late[scan]}
    state.update({scan: (at, 0) for scan, at in late.items() if scan not in state})
    todo, moved, seen = [scan for scan, (_at, last) in state.items() if last is not None], 0, 0
    while todo and seen < LATE_HOSTS and time.monotonic() < until:
        scan = todo.pop(0)
        at, last = state.pop(scan)  # written back at the end: the next run begins with the scans this one did not come to
        older = list(Subdomain.objects.filter(scan_history_id=scan, pk__gt=last).order_by('pk').values_list('pk', 'target_domain_id', 'name')[:CHUNK])
        keys = {(target, name) for _pk, target, name in older}
        subs = _read(rows.filter(scan_history_id__gt=scan, target_domain_id__in={t for t, _n in keys}, name__in={n for _t, n in keys})) if older else []
        subs = [sub for sub in subs if (sub.target_domain_id, sub.name) in keys]
        seen += len(older)
        if subs:
            moved += _settle(subs, now, [scan], bad)
        state[scan] = (at, older[-1][0] if len(older) == CHUNK else None)
        if len(older) == CHUNK:
            todo.append(scan)
    cache.set(LATE_KEY, state, int(2 * LATE.total_seconds()))
    return moved


def sweep(now=None, bad=None):
    """The five-minute look (``cve_decision.run``): the hosts of which a task that finished lately stored its result on a row that is not the current one (``_walk``), and
    the next ``CHUNK`` hosts of the whole inventory in turn, for what was left behind before. Never more than ``LATE_HOSTS`` and ``CHUNK`` hosts, and no new part after
    ``SWEEP_SECONDS``. Returns how many hosts got a product, a finding or a match by it, and adds the hosts that failed to ``bad``. A scan that still runs brings its
    own along when it ends."""
    from django.core.cache import cache

    from cveFeed import host_resolver
    from dashboard.models import Project
    from targetApp.models import in_target_scope_q
    now, bad, until = now or timezone.now(), [] if bad is None else bad, time.monotonic() + SWEEP_SECONDS
    rows = host_resolver.current_rows(Project.objects.values_list('id', flat=True)).filter(in_target_scope_q(), scan_history__isnull=False).exclude(scan_history__scan_status__in=RUNNING)
    subs = list(_read(rows).filter(pk__gt=cache.get(ROUND_KEY) or 0)[:CHUNK])
    cache.set(ROUND_KEY, subs[-1].pk if len(subs) == CHUNK else 0, None)
    return _walk(rows, now, until, bad) + (_settle(subs, now, (), bad) if subs else 0)


def _settle(subs, now, scans, bad):
    """Bring what is known onto these current rows and match the ones that got something. ``scans``: older scans whose late results are looked for as well."""
    from cveFeed import kept_findings, wp_correlation

    def work(subs):
        changed, plugins, carried = drop_gone(subs), set(), 0  # first, so that another reading of the same product can take the place
        changed |= set(bring(subs, now))
        if scans:
            by_scan = {}
            for sub in subs:
                by_scan.setdefault(sub.scan_history_id, []).append(sub)
            carried = sum(kept_findings.carry(mine[0].scan_history, subs=mine) for mine in by_scan.values())
            hosts, plugins = _matched_late(subs, scans)
            changed |= hosts
        if changed:
            _match([s for s in subs if s.pk in changed])
        for sub in subs:
            if sub.pk in plugins:
                wp_correlation.run_for_host(sub)
        return len(changed | plugins) or int(bool(carried))
    done, failed = _each(subs, work)
    bad += failed
    return done


def _matched_late(subs, scans):
    """``(hosts, hosts)`` of ``subs`` whose older row in one of ``scans`` got a match after the current row's scan ended: of a product, and of a WordPress plugin. A
    reading that is kept by host (the version a page states, a plugin) was matched with the row it was stored with only. Each match counts once."""
    from django.core.cache import cache
    from django.db.models import Max

    from cveFeed import correlation, wp_correlation
    from cveFeed.models import CVEMatch
    keys, hosts, plugins = {(s.target_domain_id, s.name): s for s in subs}, set(), set()
    rows = CVEMatch.objects.filter(subdomain__scan_history_id__in=list(scans), subdomain__target_domain_id__in={t for t, _n in keys}, subdomain__name__in={n for _t, n in keys})
    rows = rows.exclude(subdomain_id__in=[s.pk for s in subs]).exclude(ai_verdict='not_affected').order_by().values_list('subdomain__target_domain_id', 'subdomain__name', 'source')
    for target, name, source, at in rows.annotate(at=Max('created_at')):
        sub = keys.get((target, name))
        ended = sub.scan_history.stop_scan_date if sub is not None else None
        if ended and at > ended and cache.add(f'cvengine:late-match:{sub.pk}:{source}:{at.timestamp()}', 1, int(2 * LATE.total_seconds())):
            if source == wp_correlation.SOURCE:
                plugins.add(sub.pk)
            elif source in correlation._CORRELATED_SOURCES:
                hosts.add(sub.pk)
    return hosts, plugins


# ----------------------------------------------------------------------------- for the decisions

_MEMO = contextvars.ContextVar('late_facts_lost', default=None)


@contextlib.contextmanager
def remembered():
    """Within it ``lost`` is worked out once for each product: many CVEs of one batch name the same one."""
    token = _MEMO.set({})
    try:
        yield
    finally:
        _MEMO.reset(token)


def lost(technology_ids):
    """``{project id: {host: {'product', 'version', 'seen_at', 'moved'}}}``: the current hosts whose newest reading of one of these technologies (all names of one product)
    is on an older row, states no version, and was not answered since: the host has another address, or no check looked for too long. A product without a version has
    no CVE match unless its vendor is known, so no match says that it was there. About ten statements, and two when no older row holds one that the current rows do not."""
    from cveFeed import host_resolver, tech_links
    from cveFeed.correlation import latest_scan_q
    from dashboard.models import Project
    from startScan.models import SubdomainTechnology
    from targetApp.models import in_target_scope_q
    memo, key = _MEMO.get(), frozenset(technology_ids)
    if not key:
        return {}
    if memo is not None and key in memo:
        return memo[key]
    sources = [*_services(), tech_links.BBOT, tech_links.PANEL, tech_links.VERSION_SOURCE, tech_links.PROBE]
    links = SubdomainTechnology.objects.filter(technology_id__in=key, source__in=sources, observed_at__isnull=False)
    fields = ('subdomain__target_domain_id', 'subdomain__name')
    old = links.filter(~latest_scan_q('subdomain__')).order_by(*fields, '-observed_at', '-subdomain_id').distinct(*fields)
    out = {}
    old = {(target, name): SimpleNamespace(subdomain_id=sub, technology_id=tech, source=source, observed_at=at, tech=label, name=name, target=target) for target, name, sub, tech, source, at, label, version
           in old.values_list(*fields, 'subdomain_id', 'technology_id', 'source', 'observed_at', 'technology__name', 'technology__version') if not version and ':' not in (label or '')}
    if old:
        for target, name in links.filter(latest_scan_q('subdomain__')).values_list(*fields).distinct():
            old.pop((target, name), None)
    if old:
        rows = host_resolver.current_rows(Project.objects.values_list('id', flat=True)).filter(in_target_scope_q(), target_domain_id__in={t for t, _n in old}, name__in={n for _t, n in old})
        subs = {(s.target_domain_id, s.name): s for s in _read(rows) if (s.target_domain_id, s.name) in old}
        projects = {key_: sub.target_domain.project_id for key_, sub in subs.items()}
        facts = _Facts(projects, [old[key_] for key_ in subs], subs) if subs else None
        for key_, sub in subs.items():
            link, project, here = old[key_], projects[key_], _addresses(sub)
            if facts.looked_again(link, project, link.target) or facts.port_closed(link, project, sub):
                continue
            then = facts.addresses(link, project)
            out.setdefault(project, {})[sub.name] = {'product': link.tech, 'version': '', 'seen_at': link.observed_at, 'moved': not then <= here if then else False}
    if memo is not None:
        memo[key] = out
    return out


def left_behind(cve, project_id, known=(), named=None):
    """``{host: {'product', 'version', 'seen_at', 'moved'}}``: the current hosts of a project whose newest row with a match of ``cve`` is an older one, and one of that
    row's matches is open and was not answered since, and those that showed a product of it without a version (``lost``, ``named``: the CVE's entry of
    ``proof.named_by``). ``moved``: the host has not every address it had then, so nobody knows whether the product runs where it
    points to now. ``known``: the lower case names of the hosts that have an answer already. A fixed number of statements."""
    found = {host: old for host, old in lost(named[0]).get(project_id, {}).items() if _host(host) not in known} if named else {}
    return {**found, **_matches_left(cve, project_id, known)}


def _matches_left(cve, project_id, known):
    """The part of ``left_behind`` that the matches tell."""
    from cveFeed import counts, host_resolver
    from cveFeed.closure import CLOSED
    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import CVEMatch
    from startScan.models import SubdomainTechnology
    from targetApp.models import in_target_scope_q
    mine = CVEMatch.objects.filter(cve_entry=cve, subdomain__target_domain__project_id=project_id)
    newest = mine.filter(~latest_scan_q('subdomain__')).order_by('subdomain__target_domain_id', 'subdomain__name', '-subdomain_id', '-pk').distinct('subdomain__target_domain_id', 'subdomain__name')
    old = [(pk, (target, name)) for pk, target, name in newest.values_list('subdomain_id', 'subdomain__target_domain_id', 'subdomain__name') if _host(name) not in known]
    if not old:
        return {}
    rows = host_resolver.current_rows([project_id]).filter(in_target_scope_q(), target_domain_id__in={t for _pk, (t, _n) in old}, name__in={n for _pk, (_t, n) in old})
    subs = {(s.target_domain_id, s.name): s for s in _read(rows)}
    # a person or the triage answered it, or the distribution lists the build as fixed: no claim that the host is affected
    answered = Q(ai_verdict='not_affected') | Q(remediation_status__in=CLOSED) | Q(distro_status='patched') | counts.dismissed_q()
    stands = mine.filter(subdomain_id__in=[pk for pk, key in old if key in subs])
    stands = stands.exclude(pk__in=stands.filter(answered).values('pk')).order_by('-pk').select_related('subdomain').prefetch_related('subdomain__ip_addresses')
    pairs = [(subs[(m.subdomain.target_domain_id, m.subdomain.name)], m, m.evidence if isinstance(m.evidence, dict) else {}) for m in stands]
    # what each of them was made from: a technology of the older row
    techs = {(m.subdomain_id, ev.get('source_id')) for _sub, m, ev in pairs if _seen_as(m) == 'tech' and isinstance(ev.get('source_id'), int)}
    links = {(row.subdomain_id, row.technology_id): SimpleNamespace(subdomain_id=row.subdomain_id, technology_id=row.technology_id, source=row.source, observed_at=row.observed_at,
                                                                    name=row.subdomain.name, tech=row.technology.name, target=row.subdomain.target_domain_id)
             for row in SubdomainTechnology.objects.filter(subdomain_id__in={s for s, _t in techs}, technology_id__in={t for _s, t in techs}, observed_at__isnull=False)
             .select_related('technology', 'subdomain')} if techs else {}
    held = {(s.target_domain_id, s.name): s for s, _m, _ev in pairs}
    facts = _Facts({key: project_id for key in held}, list(links.values()), held) if links else None
    out = {}
    for sub, match, evidence in pairs:
        if sub.name in out:
            continue  # the newest open one of the host speaks for it
        kind, at, here = _seen_as(match), match.updated_at, _addresses(sub)
        then = {evidence['ip']} if evidence.get('ip') else _addresses(match.subdomain)
        link = links.get((match.subdomain_id, evidence.get('source_id'))) if kind == 'tech' else None
        if link is not None:
            if link.technology_id in {t.pk for t in sub.technologies.all()}:
                continue  # the current row holds it and was matched with it: the CVE does not name it any more
            if facts.looked_again(link, project_id, link.target) or facts.port_closed(link, project_id, sub):
                continue
            then, at = facts.addresses(link, project_id), link.observed_at
        elif kind not in ('port', 'tech') and match.resolved_in_host:
            continue  # made from readings kept by host, which the scan after it read again and matched no more
        # a host nobody knows an address of is taken to be where it was
        moved = not then <= here if then else False
        if kind == 'port' and _port_answered(sub, evidence, moved):
            continue
        out[sub.name] = {'product': match.matched_product, 'version': match.matched_version, 'seen_at': at, 'moved': moved}
    return out


def _seen_as(match):
    from cveFeed import proof
    return proof._seen_on(match)


def _port_answered(sub, evidence, moved=False):
    """Whether the port the match was made on is closed now, or names what runs there. Ports are kept by address, so this is their newest reading, and a host whose
    port names a product of the CVE has its answer from that. ``moved``: the address is not the host's any more, so the same port of the ones it has now is asked:
    when their ports were read and it is not among them, nothing answers there."""
    number = str(evidence.get('port') or '').partition('/')[0]
    read = [p for ip in sub.ip_addresses.all() if moved or not evidence.get('ip') or ip.address == evidence['ip'] for p in ip.ports.all()]
    ports = [p for p in read if str(p.number) == number]
    return bool(read if moved else ports) and all(p.state != 'open' or p.product for p in ports)
