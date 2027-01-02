"""Every kind of evidence a host can have for one CVE, together with every other, against one rule that is written here in plain words (``rule``) and not taken from
the code. Three reviews in a row found another pair of facts that gave a wrong answer; this is the table of all of them.

What must hold for every row: a host is never called "not in the inventory" or "not affected" while valid evidence says affected; it is never called affected on
evidence that is closed, wrong, or of a host that is gone or moved; otherwise it is not known, and the decision names what is missing; and the answer does not depend
on the order in which the evidence came, or on anybody asking for the decision.

The full product has far more rows than one run can build, so ``WholeTable`` takes every row of a host that is current, and ``EveryOrderTests`` takes a set in which
each pair of values of two columns occurs, builds it fact by fact in two orders, and looks at the stored decision after each fact. Each says how many rows ran."""
import itertools
import string
from collections import namedtuple
from datetime import timedelta

from django.core.cache import cache
from django.db import connection
from django.test import override_settings
from django.utils import timezone

from cveFeed import correlation, kept_findings, late_facts, ledger, not_seen, nuclei_scan, openvas_scan, tech_links
from cveFeed import cve_decision as cd
from cveFeed.counts import UNSCREENED_TAG
from cveFeed.models import CVEDecision, CVEEntry, CVEMatch, HostState, ProbeObservation
from startScan.models import CveId, IpAddress, Port, ScanHistory, Subdomain, SubdomainTechnology, Technology, Vulnerability, VulnerabilityTags
from targetApp.models import Domain
from tests.test_cve_decision import DecisionBase
from tests.test_named_findings import PROVING

COLUMNS = {
    # what the port 443 of the host, or a technology, says of the product
    'version': ('absent', 'inside', 'outside', 'hidden', 'bare', 'another product', 'ubuntu build', 'ubuntu build listed as fixed',
                'ubuntu build of a fixed version', 'hidden on a second port'),  # the last: a fixed version on 443, and a copy on 8443 that states none
    'finding': ('none', 'open', 'unscreened', 'closed', 'false positive', 'reopened', 'not seen again', 'proven'),
    'finding_port': (443, 8443),
    # when and where OpenVAS read the affected version, against the reading of the port
    # "finding only": its match is not made again after some weeks. "no address": nobody wrote down which of the two addresses it tested
    'openvas': ('none', 'after', 'before', 'before, other port', 'before, other address', 'before, no address', 'before, finding only', 'before, with its finding', 'after, with its finding',
                'against itself, with its finding'),  # its result names an installed version that is not below the fixed one
    'reread': ('no', 'yes'),  # the port 443 is read again after all of it, with the same version
    # moved: the next scan finds another address, and reads nothing there, or the same, or another product. moved on its row: the address of the row changes between two scans
    'host': ('current', 'moved', 'moved, read again', 'moved, another product there', 'moved on its row', 'archived', 'gone'),
    'row': ('current', 'older'),  # a newer scan of the host holds the evidence on an older row
    'second': ('none', 'affected', 'not affected'),  # another host of the same CVE
}
FIXED = ('outside', 'ubuntu build of a fixed version', 'hidden on a second port')  # a fixed version on the port 443
Row = namedtuple('Row', COLUMNS)


def sensible(row):
    """Leaves out what is the same row twice or makes no sense: the port of no finding, a host that moved or is gone without a newer scan that says so, a second
    reading of no version, and a reading of the new address without one. An address that changes on its row is asked for a finding only."""
    if row.finding == 'none' and row.finding_port != 443 or row.host in ('moved', 'moved, read again', 'moved, another product there', 'gone') and row.row == 'current':
        return False
    if row.reread == 'yes' and (row.host != 'current' or row.version not in FIXED):
        return False
    if row.host == 'moved on its row':
        return (row.version, row.openvas, row.row) == ('absent', 'none', 'current')
    if row.openvas == 'against itself, with its finding' and (row.version, row.host, row.finding) != ('absent', 'current', 'none'):
        return False
    if row.openvas == 'before, no address' and row.host.startswith('moved'):  # an import writes the address down now. Of an older one nobody can tell, and it stays affected until the next scan
        return False
    return row.host not in ('moved, read again', 'moved, another product there') or row.version in ('inside', 'outside', 'hidden')


# ------------------------------------------------------------------ the rule

def rule(row):
    """What is true of the first host: ``affected``, ``not affected``, ``not known``, or ``absent``."""
    if row.host in ('archived', 'gone'):
        return 'absent'
    named = row.finding in ('open', 'reopened', 'proven', 'unscreened') or row.openvas != 'none'
    if row.host == 'moved, read again' and row.version in ('inside', 'outside'):  # the version of the new server counts, and what was reported on the old one is not answered by a fixed one
        return 'affected' if row.version == 'inside' else 'not known' if named else 'not affected'
    if row.host == 'moved, another product there':  # the port that showed the product names another one now
        return 'not known' if named else 'absent'
    if row.host.startswith('moved'):
        # another server answers now. What the old one said is no answer, and a scanner that named the CVE, or a product in the range or without a version, leaves the
        # question open. The port 8443 is not there any more
        return 'not known' if named or row.version in ('inside', 'hidden', 'bare', 'ubuntu build') else 'absent'
    if row.openvas.startswith('against itself'):  # it says nothing, and neither does its finding. Only that there was a result is known
        return 'not known'
    alone = row.openvas == 'before, finding only' and row.row == 'current'  # the next scan makes its match again
    build, listed = row.version in ('ubuntu build', 'ubuntu build listed as fixed'), row.version == 'ubuntu build listed as fixed'
    if row.finding == 'proven':
        return 'affected'
    reported = row.finding in ('open', 'reopened')
    # OpenVAS read an affected version. Only a later reading of the same port and address at a fixed version says otherwise
    same_place = row.openvas in ('after', 'before', 'before, finding only', 'before, with its finding', 'after, with its finding')
    told = row.openvas != 'none' and not (same_place and (row.openvas.startswith('before') or row.reread == 'yes') and row.version in ('outside', 'hidden on a second port'))
    if row.version == 'ubuntu build of a fixed version' and not (reported and row.finding_port != 443) and row.openvas not in ('none', 'before, other port') and not alone:
        return 'not known'  # the number is the distribution's, and says nothing against what OpenVAS found in the same service
    if build:
        # the distribution may have put the fix into its build, so a version says nothing of it, and neither does a scanner that reads versions. Other ports are other services
        if row.openvas == 'before, other port' or (reported and row.finding_port != 443):
            return 'affected'
        if listed and (row.openvas == 'none' or alone) and not (row.finding == 'unscreened' and row.finding_port != 443):
            return 'not affected'
        return 'not known'
    if row.version == 'inside' or reported or told:
        return 'affected'
    if row.version in ('hidden', 'bare', 'hidden on a second port') or row.finding == 'unscreened':
        return 'not known'
    return 'not affected' if row.version in FIXED else 'absent'


def expected(row):
    """``(hosts, affected, not affected, not known)`` of the decision."""
    said = [rule(row), {'none': 'absent'}.get(row.second, row.second)]
    return sum(s != 'absent' for s in said), said.count('affected'), said.count('not affected'), said.count('not known')


def wrong(row, got):
    """Why the decision ``got`` (a row, or what ``evaluate`` gives) is wrong for ``row``, or ''."""
    get = got.get if isinstance(got, dict) else lambda name: getattr(got, name)
    hosts, affected, fixed, unknown = want = expected(row)
    have = tuple(get(name) for name in ('hosts', 'affected', 'not_affected', 'unknown'))
    outcome = cd.NOT_PRESENT if not hosts else cd.AFFECTED if affected and not unknown else cd.NOT_AFFECTED if not unknown else None
    if have != want:
        return f'{tuple(row)}: want {want}, got {have} {get("outcome")}: {get("summary")[:260]}'
    if outcome and get('outcome') != outcome or not outcome and get('outcome') in (cd.NOT_PRESENT, cd.NOT_AFFECTED, cd.AFFECTED, cd.NO_PRODUCT):
        return f'{tuple(row)}: want {outcome or "an open outcome"}, got {get("outcome")}: {get("summary")[:260]}'
    if unknown and not (get('fact') or {}).get('text'):
        return f'{tuple(row)}: nothing says what is missing'
    return ''


# three values that matter together, which the pairs hold only by chance
THREE = [Row('outside', 'none', 443, 'after', 'yes', 'current', 'current', 'none'), Row('outside', 'none', 443, 'after, with its finding', 'yes', 'current', 'older', 'none'),
         Row('ubuntu build listed as fixed', 'unscreened', 443, 'none', 'no', 'current', 'current', 'none'), Row('inside', 'none', 443, 'none', 'no', 'moved, another product there', 'older', 'none')]


def pairs():
    """A small set of rows in which every two values of two columns occur together, where they make sense together."""
    names, every = list(COLUMNS), [Row(*values) for values in itertools.product(*COLUMNS.values())]
    every = [row for row in every if sensible(row)]
    left = {(a, getattr(row, a), b, getattr(row, b)) for row in every for a, b in itertools.combinations(names, 2)}
    out, step = [], 37
    while left:
        best = max(every[len(out) % step::step], key=lambda row: sum((a, getattr(row, a), b, getattr(row, b)) in left for a, b in itertools.combinations(names, 2)))
        new = {(a, getattr(best, a), b, getattr(best, b)) for a, b in itertools.combinations(names, 2)} & left
        if not new:  # this part of the list has nothing new: take the first row of any part that has
            best = next(row for row in every if any((a, getattr(row, a), b, getattr(row, b)) in left for a, b in itertools.combinations(names, 2)))
            new = {(a, getattr(best, a), b, getattr(best, b)) for a, b in itertools.combinations(names, 2)} & left
        left -= new
        out.append(best)
    return out + [row for row in THREE if row not in out]


# ------------------------------------------------------------------ the evidence

@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache', 'LOCATION': 'decision-table'}})  # the test processes share the other one
class TableBase(DecisionBase):
    def setUp(self):
        super().setUp()
        cache.clear()
        correlation._INDEX_CACHE.update(key=None, value=None)
        self.now = timezone.now()
        self.start = self.now - timedelta(days=10)
        self.number = itertools.count()
        ScanHistory.objects.filter(pk=self.scan.pk).update(start_scan_date=self.start, stop_scan_date=self.start)
        self.tag = VulnerabilityTags.objects.get_or_create(name=UNSCREENED_TAG)[0]
        openvas = openvas_scan._enabled
        openvas_scan._enabled = lambda: True
        self.addCleanup(setattr, openvas_scan, '_enabled', openvas)

    def analyze(self):
        """The database knows nothing of rows that were made a moment ago, and plans for an empty table."""
        with connection.cursor() as cursor:
            for model in (Subdomain, IpAddress, Port, Technology, Vulnerability, CveId, CVEEntry, CVEMatch, CVEDecision, ProbeObservation, Subdomain.ip_addresses.through, IpAddress.ports.through,
                          Subdomain.technologies.through, Vulnerability.cve_ids.through):  # by name: without one it locks tables that every test database shares
                cursor.execute(f'ANALYZE "{model._meta.db_table}"')

    def address(self):
        n = next(self.number)
        return IpAddress.objects.create(address=f'10.{n >> 16 & 255}.{n >> 8 & 255}.{n & 255}')

    def case(self, n, row, domain=None):
        """One row of the table with a CVE and a product of its own, so that all of them fit in one inventory."""
        word = 'Zor' + ''.join(string.ascii_lowercase[n // 26 ** k % 26] for k in range(3))
        cve = CVEEntry(cve_id=f'CVE-2098-{10000 + n}', cvss=9.8, kev=True, published_at=self.now, title='A flaw', original_description='A remote attacker reads files.',
                       affected=[{'vendor': word, 'product': f'{word} Server', 'ranges': [{'introduced': '1.0', 'fixed': '2.0'}]}])
        return Case(row, cve, word, f'h{n}.example.com', domain or self.domain)

    def sub(self, case, name, scan, *ips):
        sub = Subdomain.objects.create(name=name, target_domain=case.domain, scan_history=scan, discovered_date=self.now)
        sub.ip_addresses.add(*ips)
        return sub

    def port(self, ip, product='', version='', number=443, **kw):
        port = Port.objects.create(number=number, service_name='https', state='open', protocol='tcp', product=product, version=version, last_seen=self.now - timedelta(days=5),
                                   extra={'method': 'probed', 'conf': 10, 'text_at': {'product': (self.now - timedelta(days=5)).isoformat()}} if product else {}, **kw)
        ip.ports.add(port)
        return port

    def begin(self, case, scan):
        """The hosts, before anything is known of them."""
        case.ip, case.other = self.address(), self.address()
        case.sub = self.sub(case, case.name, scan, case.ip, case.other)
        self.port(case.ip)
        self.port(case.ip, number=8443)
        self.port(case.other, number=80)

    def says(self, case):
        """``(product, version, extra)`` on the port 443 of the host."""
        own = f'{case.word} Server'
        return {'inside': (own, '1.5', ''), 'outside': (own, '2.5', ''), 'hidden': (own, '', ''), 'another product': ('Plugh Server', '9.9', ''), 'ubuntu build': (own, '1.5', 'Ubuntu'),
                'ubuntu build listed as fixed': (own, '1.5', 'Ubuntu'), 'ubuntu build of a fixed version': (own, '2.5', 'Ubuntu'), 'hidden on a second port': (own, '2.5', '')}.get(case.row.version, ('', '', ''))

    def says_too(self, case):
        """The same on the port 8443."""
        return (f'{case.word} Server', '', '') if case.row.version == 'hidden on a second port' else ('', '', '')

    def version(self, case):
        """What the port scan, or a page, says of the product."""
        if case.row.version == 'bare':
            tech_links.link_host(case.sub, [Technology.objects.create(name=f'{case.word} Server')], tech_links.BBOT, now=self.now - timedelta(days=5))
        self.read(case, self.now - timedelta(days=5))

    def read(self, case, at):
        for number, (product, version, extra) in ((443, self.says(case)), (8443, self.says_too(case))):
            if product:
                case.ip.ports.filter(number=number).update(product=product, version=version, service_extra=extra, last_seen=at, extra={'method': 'probed', 'conf': 10, 'text_at': {'product': at.isoformat()}})

    def reread(self, case):
        """The port scan of a later hour reads the same."""
        if case.row.reread == 'yes':
            self.read(case, self.now - timedelta(hours=1))

    def moves(self, case):
        """The name points to another address, and the row is told so between two scans."""
        if case.row.host == 'moved on its row':
            case.ip = self.address()
            self.port(case.ip)
            case.sub.ip_addresses.set([case.ip])

    def matched(self, cases):
        """The matching of these hosts, in one walk, and what the distribution's own list says of its builds."""
        if not cases:
            return
        by_id, index = correlation.cve_pool()
        names = [name for case in cases for name in (case.name, f'second-{case.name}')]
        newest = Subdomain.objects.filter(name__in=names).order_by('name', '-scan_history_id').distinct('name').values('pk')
        correlation.correlate_subdomains(list(late_facts._read(Subdomain.objects.filter(pk__in=newest))), index, by_id, min_confidence=0.4)
        listed = [case.cve.pk for case in cases if case.row.version == 'ubuntu build listed as fixed']
        CVEMatch.objects.filter(cve_entry__in=listed, source__in=('port', 'product'), subdomain__name__in=[case.name for case in cases]).update(distro_status='patched', version_in_range=None)

    def finding(self, case):
        said, port = case.row.finding, case.row.finding_port
        if said == 'none':
            return
        found = Vulnerability.objects.create(target_domain=case.domain, scan_history=case.sub.scan_history, subdomain=case.sub, name=f'{case.word} flaw', severity=4, source='nuclei',
                                             template_id=case.cve.cve_id, http_url=f'https://{case.name}/' if port == 443 else f'https://{case.name}:{port}/', port=port, open_status=said != 'reopened',
                                             ip_address=case.ip.address if case.row.host == 'moved on its row' else None,
                                             discovered_date=self.now - timedelta(days=4), **(PROVING if said == 'proven' else {}))
        found.cve_ids.add(CveId.objects.get_or_create(name=case.cve.cve_id)[0])
        case.found = found
        if said == 'unscreened':
            found.tags.add(self.tag)

    def finding_ends(self, case):
        """What happens to the finding after it was reported."""
        mine = Vulnerability.objects.filter(pk=getattr(case, 'found', None) and case.found.pk)
        if case.row.finding == 'closed':
            mine.update(open_status=False)
        elif case.row.finding == 'false positive':
            mine.update(remediation_status='false_positive', remediation_updated_at=timezone.now())
        elif case.row.finding == 'reopened':
            mine.update(open_status=True)
        elif case.row.finding == 'not seen again':
            not_seen.mark([case.found.pk])

    def openvas(self, case):
        said = case.row.openvas
        if said == 'none':
            return
        port = 8443 if said == 'before, other port' else 443
        address = '' if said == 'before, no address' else (case.other if said == 'before, other address' else case.ip).address
        ProbeObservation.objects.create(project=self.project, domain=case.domain, host=case.name, probe='openvas', kind='openvas', outcome='found', port=port, address=address,
                                        observed_at=self.now - timedelta(days=7 if said.startswith('before') else 1),
                                        evidence={'oid': '1.2.3', 'name': f'{case.word} Server < 2.0 flaw', 'port': f'{port}/tcp', 'cves': [case.cve.cve_id], 'qod': 80, 'qod_type': 'remote_banner', 'severity': 9.0,
                                                  'result': f"Installed version: {'2.5' if said.startswith('against') else '1.5'}\nFixed version:     2.0"})
        if said.endswith('finding') or said.endswith('only'):
            found = Vulnerability.objects.create(target_domain=case.domain, scan_history=case.sub.scan_history, subdomain=case.sub, name=f'OpenVAS: {case.word} Server < 2.0 flaw', severity=4,
                                                 source='openvas', template_id='openvas:1.2.3', http_url=f'{case.name}:443/tcp', port=443, open_status=True, discovered_date=self.now - timedelta(days=7))
            found.cve_ids.add(CveId.objects.get_or_create(name=case.cve.cve_id)[0])
        if not said.endswith('only'):
            openvas_scan.apply_observations(Subdomain.objects.filter(name=case.name).order_by('-scan_history_id').first())

    def archive(self, case):
        if case.row.host == 'archived':
            HostState.objects.create(project=self.project, domain=case.domain, host=case.name, archived_at=self.now)

    def second(self, case, scan):
        if case.row.second != 'none':
            ip = self.address()
            self.port(ip, f'{case.word} Server', '1.5' if case.row.second == 'affected' else '2.5')
            self.sub(case, f'second-{case.name}', scan, ip)

    def newer_scan(self, cases, domain, full=False):
        """A scan that ends after the evidence came. It reads what it reads, and the rest stays with the older rows."""
        scan = ScanHistory.objects.create(domain=domain, scan_type=self.engine, start_scan_date=self.now - timedelta(hours=3), scan_status=1, tasks=[] if full else ['host_pipeline'])
        for case in cases:
            if case.row.row == 'older' and case.row.host != 'gone':
                if case.row.host.startswith('moved'):
                    case.ip = self.address()
                    self.port(case.ip, *(('Plugh Server', '9.9') if 'another' in case.row.host else ()))
                    if case.row.host == 'moved, read again':
                        self.read(case, self.now - timedelta(hours=3))
                case.sub = self.sub(case, case.name, scan, case.ip, *(() if case.row.host.startswith('moved') else (case.other,)))
            if full and case.row.second != 'none':
                self.sub(case, f'second-{case.name}', scan, *Subdomain.objects.filter(name=f'second-{case.name}').first().ip_addresses.all())
        openvas_scan.carry_forward(scan)
        late_facts.for_scan(scan)
        self.matched(cases)
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=2, stop_scan_date=self.now - timedelta(hours=2))
        scan.refresh_from_db()
        kept_findings.carry(scan)
        late_facts.for_scan(scan, match=True)
        return scan


class Case:
    def __init__(self, row, cve, word, name, domain):
        self.row, self.cve, self.word, self.name, self.domain = row, cve, word, name, domain


class WholeTable(TableBase):
    """All at once: every row of a host that is current. Four parts, so that they run side by side."""
    PART = None

    def rows(self):
        """What ``pairs`` has as well is left out here: the port of a finding that does not count, and the second reading. The second host takes turns."""
        every = (Row(*values) for values in itertools.product(*COLUMNS.values()))
        every = (row for row in every if sensible(row) and row.host == 'current' and not (row.finding in ('closed', 'false positive', 'not seen again') and row.finding_port != 443))
        every = [row for row in every if row.reread == 'no' and row.second == 'none']
        return [row._replace(second=COLUMNS['second'][n // 4 % 3]) for n, row in enumerate(every) if n % 4 == self.PART]

    def build(self, cases):
        """``begin``, ``version`` and ``second`` for all of them, in a few statements."""
        subs, ips, ports, techs = [], [], [], []
        at = self.now - timedelta(days=5)

        def host(case, name, *addresses):
            sub = Subdomain(name=name, target_domain=case.domain, scan_history=self.scan, discovered_date=self.now)
            subs.append((sub, addresses))
            return sub

        def address(*shown):
            n = next(self.number)
            ip = IpAddress(address=f'10.{n >> 16 & 255}.{n >> 8 & 255}.{n & 255}')
            ips.append(ip)
            for number, (product, version, extra) in shown:
                ports.append((ip, Port(number=number, service_name='https', state='open', protocol='tcp', product=product, version=version, service_extra=extra, last_seen=at,
                                       extra={'method': 'probed', 'conf': 10, 'text_at': {'product': at.isoformat()}} if product else {})))
            return ip
        for case in cases:
            case.ip, case.other = address((443, self.says(case)), (8443, self.says_too(case))), address((80, ('', '', '')))
            case.sub = host(case, case.name, case.ip, case.other)
            if case.row.version == 'bare':
                techs.append((case, Technology(name=f'{case.word} Server')))
            if case.row.second != 'none':
                host(case, f'second-{case.name}', address((443, (f'{case.word} Server', '1.5' if case.row.second == 'affected' else '2.5', ''))))
        IpAddress.objects.bulk_create(ips)
        Port.objects.bulk_create([port for _ip, port in ports])
        Subdomain.objects.bulk_create([sub for sub, _ips in subs])
        Technology.objects.bulk_create([tech for _case, tech in techs])
        IpAddress.ports.through.objects.bulk_create([IpAddress.ports.through(ipaddress_id=ip.pk, port_id=port.pk) for ip, port in ports])
        Subdomain.ip_addresses.through.objects.bulk_create([Subdomain.ip_addresses.through(subdomain_id=sub.pk, ipaddress_id=ip.pk) for sub, mine in subs for ip in mine])
        for case, tech in techs:
            tech_links.link_host(case.sub, [tech], tech_links.BBOT, now=at)

    def check(self):
        rows = self.rows()
        cases = [self.case(n, row) for n, row in enumerate(rows)]
        CVEEntry.objects.bulk_create([case.cve for case in cases])
        self.build(cases)
        self.analyze()
        self.matched(cases)
        for case in cases:
            self.finding(case)
            self.openvas(case)
            self.finding_ends(case)
        self.newer_scan([case for case in cases if case.row.row == 'older'], self.domain)
        self.analyze()
        cd.arrived([case.cve.pk for case in cases])
        self.assertEqual(cd.run(now=timezone.now(), limit=len(cases))['failed'], 0)
        stored = {row.cve_entry_id: row for row in CVEDecision.objects.filter(project=self.project)}
        bad = [why for case in cases if (why := wrong(case.row, stored[case.cve.pk]))]
        print(f'decision table, part {self.PART + 1}: {len(cases)} rows, {len(bad)} wrong')
        self.assertEqual(bad[:25], [], f'{len(bad)} of {len(cases)} rows')


class TablePartOneTests(WholeTable):
    PART = 0

    def test_every_row(self):
        self.check()


class TablePartTwoTests(WholeTable):
    PART = 1

    def test_every_row(self):
        self.check()


class TablePartThreeTests(WholeTable):
    PART = 2

    def test_every_row(self):
        self.check()


class TablePartFourTests(WholeTable):
    PART = 3

    def test_every_row(self):
        self.check()


class EveryOrderTests(TableBase):
    """Fact by fact: after each one the decision that is stored is the right one for what is known so far, without anybody asking for it."""

    def steps(self, order):
        """``[(what comes, the columns that are known after it)]``. The newer scan and the end of the finding come after what they are about."""
        facts = {'version': ('version',), 'finding': ('finding', 'finding_port'), 'openvas': ('openvas',), 'second': ('second',), 'reread': ('reread',)}
        return [(name, facts[name]) for name in order]

    def go(self, order):
        rows = pairs()
        cases = []
        for n, row in enumerate(rows):
            domain = self.domain
            if row.host == 'gone':
                domain = Domain.objects.create(name=f'gone{n}.example.com', project=self.project, insert_date=self.now)
            case = self.case(n, row, domain)
            case.name = f'h{n}.{domain.name}'
            case.scan = self.scan if domain == self.domain else ScanHistory.objects.create(domain=domain, scan_type=self.engine, start_scan_date=self.start, stop_scan_date=self.start, scan_status=2)
            cases.append(case)
        CVEEntry.objects.bulk_create([case.cve for case in cases])
        blank = {'version': 'absent', 'finding': 'none', 'finding_port': 443, 'openvas': 'none', 'reread': 'no', 'host': 'current', 'row': 'current', 'second': 'none'}
        for case in cases:
            self.begin(case, case.scan)
            case.known = Row(**blank)
        cd.arrived([case.cve.pk for case in cases])
        CVEDecision.objects.update(arrived_at=self.now - timedelta(days=60), kev=False)  # no clock looks at any of them again
        CVEEntry.objects.filter(pk__in=[case.cve.pk for case in cases]).update(created_at=self.now - timedelta(days=60), synced_at=self.now - timedelta(days=60))
        self.minutes, self.bad = 0, []
        self.look(cases, 'nothing')
        for name, columns in self.steps(order):
            for case in cases:
                row, case.row = case.row, case.row._replace(finding='open') if name == 'finding' and case.row.finding in ('closed', 'false positive', 'not seen again') else case.row
                if name == 'second':
                    self.second(case, case.scan)
                else:
                    getattr(self, name)(case)
                case.now, case.row = case.row, row
                known = {column: getattr(case.now, column) for column in columns}
                if name == 'finding' and row.finding == 'reopened':
                    known['finding'] = 'closed'
                case.known = case.known._replace(**known)
            if name in ('version', 'second'):
                self.matched(cases)
            self.look(cases, name)
        for case in cases:
            self.finding_ends(case)
            case.known = case.known._replace(finding=case.row.finding)
        self.look(cases, 'the finding ends')
        for case in cases:
            self.archive(case)
            case.known = case.known._replace(host='archived' if case.row.host == 'archived' else 'current')
        self.look(cases, 'the archive')
        for case in cases:
            self.moves(case)
            case.known = case.known._replace(host=case.row.host) if case.row.host == 'moved on its row' else case.known
        self.look(cases, 'another address on the row')
        self.newer_scan([case for case in cases if case.row.row == 'older' and case.domain == self.domain], self.domain)
        for case in cases:
            if case.domain != self.domain:
                self.newer_scan([case], case.domain, full=True)
            case.known = case.row
        self.look(cases, 'a newer scan')
        self.assertEqual(self.look(cases, 'nothing new'), 0)  # what did not change is not worked out again
        print(f'decision table, order {" ".join(order)}: {len(cases)} rows, {len(self.bad)} wrong')
        self.assertEqual(self.bad[:25], [], f'{len(self.bad)} wrong')

    def look(self, cases, after):
        """The run five minutes later."""
        self.minutes += 5
        self.analyze()
        out = cd.run(now=timezone.now() + timedelta(minutes=self.minutes), limit=len(cases))
        self.assertEqual(out['failed'], 0)
        stored = {row.cve_entry_id: row for row in CVEDecision.objects.filter(project=self.project)}
        for case in cases:
            why = wrong(case.known, stored[case.cve.pk])
            if why:
                self.bad.append(f'after {after}: {why}')
        return out['decided']

    def test_the_inventory_first(self):
        self.go(('version', 'second', 'finding', 'openvas', 'reread'))


class EveryOtherOrderTests(EveryOrderTests):
    def test_the_inventory_first(self):
        self.go(('openvas', 'finding', 'version', 'second', 'reread'))


# ------------------------------------------------------------------ what a check says of a product, scan after scan

TIME = {
    'source': ('a version of the technology pass', 'the technology pass', 'a version of the discovery', 'a login page'),
    'age': (4, 30, 50),  # days since the product was read
    # what the check that saw it did in the scans after it
    'check': ('never ran', 'sees it again', 'does not see it', 'does not see it, then fails', 'does not see it, then finds no scanner', 'fails', 'answers late, without it', 'looks after all of it, without it'),
    'address': ('the same', 'one of two changed', 'all changed'),
    'port': ('open', 'closed'),
}
Time = namedtuple('Time', TIME)


def over_time(row):
    """What is true of the host after three scans. A check that looked and did not see the product ends it, also when a later try failed. So does a closed port. One
    that did not look leaves it, until it is too old, or the address is another one: not known then."""
    if row.port == 'closed' and row.source != 'a version of the discovery' or 'without it' in row.check or 'not see' in row.check:
        return 'absent'
    if row.address != 'the same':
        return 'not known'
    age, version = 2 if row.check == 'sees it again' else row.age, row.source.startswith('a version')
    return 'not known' if not version or age > 21 else 'affected'


class ProductsOverTimeTests(TableBase):
    """Every source of a product with every result of its check, over three scans, with the real ledger. All rows are built in the same three scans."""

    def scan_of(self, days, cases, number):
        scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=self.now - timedelta(days=days), stop_scan_date=self.now - timedelta(days=days) + timedelta(minutes=5),
                                          scan_status=2, tasks=['host_pipeline'])
        subs = Subdomain.objects.bulk_create([Subdomain(name=case.name, target_domain=self.domain, scan_history=scan, discovered_date=self.now) for case in cases])
        through = Subdomain.ip_addresses.through
        through.objects.bulk_create([through(subdomain_id=sub.pk, ipaddress_id=ip.pk) for sub, case in zip(subs, cases) for ip in case.at[number > 0]])
        for sub, case in zip(subs, cases):
            case.subs.append(sub)
        return scan

    def host(self, case):
        ips = [IpAddress.objects.create(address=self.address_text()) for _ in range(3)]
        IpAddress.ports.through.objects.bulk_create([IpAddress.ports.through(ipaddress_id=ip.pk, port_id=self.web_port.pk) for ip in ips])
        then = ips[:1] if case.row.address != 'one of two changed' else ips[:2]
        case.at, case.subs = (then, {'the same': then, 'one of two changed': ips[1:], 'all changed': ips[2:]}[case.row.address]), []

    def address_text(self):
        n = next(self.number)
        return f'10.{n >> 16 & 255}.{n >> 8 & 255}.{n & 255}'

    def product(self, case, sub, days):
        at = self.now - timedelta(days=days)
        name = f'{case.word} Server' + (':1.5' if case.row.source.startswith('a version') else '')
        if case.row.source != 'a login page':
            source = tech_links.BBOT if 'discovery' in case.row.source else tech_links.NUCLEI
            tech_links.link_host(sub, [Technology.objects.get_or_create(name=name)[0]], source, now=at)
            return
        tech_links.link_host(sub, [Technology.objects.get_or_create(name=name)[0]], tech_links.PANEL, now=at)
        ProbeObservation.objects.update_or_create(project=self.project, host=case.name, probe=tech_links.PANEL, defaults={
            'domain': self.domain, 'kind': 'version', 'outcome': 'hidden', 'version': '', 'product': name, 'port': 443, 'address': case.at[0][0].address, 'observed_at': at,
            'evidence': {'said': f'{case.word}-login: the panel names the product, no version'}})
        case.found = Vulnerability.objects.create(target_domain=self.domain, scan_history=sub.scan_history, subdomain=sub, name='Login page', severity=0, source='nuclei', template_id=f'{case.word}-login',
                                                  http_url=f'https://{case.name}/login', port=443, open_status=True, discovered_date=at)

    def looks(self, case, scan, status='done', late=False):
        """The check of the product ran on the host in ``scan``. The weekly deep pass keeps its answer on the finding, the discovery on the whole target."""
        if case.row.source == 'a login page':
            if status == 'done':
                not_seen.mark([case.found.pk])
        elif 'discovery' in case.row.source:
            return
        elif late:
            ledger.looked(nuclei_scan.LIGHT_SERVICE, [case.name, f'{case.name}:443'], self.project.pk, scan, self.now - timedelta(hours=20))
        else:
            ledger.record(nuclei_scan.LIGHT_SERVICE, [case.name, f'{case.name}:443'], self.project.pk, scan, status, at=scan.start_scan_date + timedelta(minutes=2))

    def ends(self, scan, cases):
        late_facts.for_scan(scan)
        late_facts._match(list(late_facts._read(Subdomain.objects.filter(scan_history=scan))))
        kept_findings.carry(scan)
        late_facts.for_scan(scan, match=True)

    def settle(self):
        """Every host once, as the runs of a day do."""
        for _ in range(Subdomain.objects.count() // late_facts.CHUNK + 2):
            late_facts.sweep()

    def test_every_row(self):
        rows = [Time(*values) for values in itertools.product(*TIME.values())]
        # the discovery is asked for a whole target at once, so what it did not see is a test of its own (``tests.test_late_facts``)
        rows = [row for row in rows if 'discovery' not in row.source or row.check in ('never ran', 'sees it again')]
        self.web_port = Port.objects.create(number=443, service_name='https', state='open', protocol='tcp')
        cases = [self.case(n, row) for n, row in enumerate(rows)]
        for case in cases:
            # without a version only a known exploited CVE is matched, and with one its match waits for a version read when the reading is older than a day
            case.domain, case.cve.kev = self.domain, not case.row.source.startswith('a version')
            self.host(case)
        CVEEntry.objects.bulk_create([case.cve for case in cases])
        first = self.scan_of(4, cases, 0)
        for case in cases:
            self.product(case, case.subs[0], 4)  # matched while it was fresh
        late_facts._match(list(late_facts._read(Subdomain.objects.filter(scan_history=first))))
        # a product without a version has no match when its vendor is not known, so there only the product itself can say that it was there
        self.assertEqual(CVEMatch.objects.filter(subdomain__scan_history=first).count(), sum(case.row.source.startswith('a version') for case in cases))
        for age in TIME['age']:
            at, mine = self.now - timedelta(days=age), [case for case in cases if case.row.age == age]
            SubdomainTechnology.objects.filter(subdomain__in=[case.subs[0].pk for case in mine]).update(observed_at=at)
            ProbeObservation.objects.filter(host__in=[case.name for case in mine]).update(observed_at=at)
        closed = Port.objects.create(number=443, service_name='https', state='closed', protocol='tcp')
        for case in cases:
            if case.row.port == 'closed':
                for ip in {*case.at[0], *case.at[1]}:
                    ip.ports.set([closed])
        self.analyze()
        second = self.scan_of(3, cases, 1)
        for case in cases:
            if case.row.check == 'sees it again' and (case.row.port == 'open' or 'discovery' in case.row.source) and case.row.address == 'the same':
                self.product(case, case.subs[1], 2.9)
            if case.row.check in ('sees it again', 'does not see it', 'does not see it, then fails', 'does not see it, then finds no scanner') and not (
                    case.row.check == 'sees it again' and (case.row.source == 'a login page' or case.row.address != 'the same' or case.row.port == 'closed')):
                self.looks(case, second)
            elif case.row.check == 'fails':
                self.looks(case, second, 'failed')
        self.ends(second, cases)
        third = self.scan_of(2, cases, 1)
        for case in cases:
            if case.row.check in ('does not see it, then fails', 'fails', 'does not see it, then finds no scanner'):
                self.looks(case, third, 'due' if 'scanner' in case.row.check else 'failed')
            elif case.row.check == 'looks after all of it, without it':
                continue
        self.ends(third, cases)
        for case in cases:
            if case.row.check == 'answers late, without it':
                self.looks(case, third, late=True)
        self.settle()
        for case in cases:  # one more day without any check, and then the look that had waited
            if case.row.check == 'looks after all of it, without it':
                self.looks(case, third, late=True)
        self.settle()
        self.analyze()
        cd.arrived([case.cve.pk for case in cases])
        self.assertEqual(cd.run(limit=len(cases))['failed'], 0)
        stored, bad = {row.cve_entry_id: row for row in CVEDecision.objects.filter(project=self.project)}, []
        for case in cases:
            row, want = stored[case.cve.pk], over_time(case.row)
            got = 'absent' if row.outcome == cd.NOT_PRESENT else 'affected' if row.affected else 'not known' if row.unknown else row.outcome
            if got != want:
                bad.append(f'{tuple(case.row)}: want {want}, got {got}: {row.summary[:200]}')
        print(f'decision table, over time: {len(cases)} rows, {len(bad)} wrong')
        self.assertEqual(bad[:25], [], f'{len(bad)} of {len(cases)} rows')
        self.assertEqual(cd.run(now=timezone.now() + timedelta(minutes=5), limit=len(cases))['decided'], 0)  # nothing changed
