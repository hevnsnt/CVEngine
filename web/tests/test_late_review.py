"""The wrong answers the review of the late results found (January 2, 2027), each as the review proved it."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from agentapi import sentinel_adopt
from agentapi.models import ScannerWork, SentinelTask
from cveFeed import correlation, decision_marks, kept_findings, late_facts, ledger, not_seen, nuclei_scan, tech_links
from cveFeed import cve_decision as cd
from cveFeed.discovery import run_host_pipeline
from cveFeed.models import CVEDecision, CVEEntry, CVEMatch, ProbeObservation, ServiceRun
from cveFeed.tasks import correlate_cves
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, SubdomainTechnology, Technology, Vulnerability
from tests.test_decision_review import ReviewBase
from tests.test_late_facts import NAME, LateBase
from tests.test_named_findings import PROVING, WIDGET
from tests.test_once_a_day import RESPONDERS, Base, open_port

JENKINS = [{'vendor': 'Jenkins', 'product': 'Jenkins', 'ranges': [{'introduced': '0', 'fixed': '2.500'}]}]


class CarryBase(LateBase):
    def setUp(self):
        super().setUp()
        self.cve = self.new(9700, affected=JENKINS, cvss=9.8, title='Jenkins flaw', published_at=self.now - timedelta(days=90))

    def ago(self, days):
        return self.now - timedelta(days=days)

    def day(self, days, addresses=None, name=NAME, **kw):
        """A scan of the host that many days ago, which has ended."""
        scan = ScanHistory.objects.create(**{'domain': self.domain, 'scan_type': self.engine, 'start_scan_date': self.ago(days), 'stop_scan_date': self.ago(days) + timedelta(minutes=5),
                                             'scan_status': 2, 'tasks': ['host_pipeline'], **kw})
        sub = Subdomain.objects.create(name=name, target_domain=self.domain, scan_history=scan, discovered_date=self.ago(days))
        sub.ip_addresses.add(*(addresses or [self.address]))
        return scan, sub

    def tech(self, sub, name, days, source=tech_links.NUCLEI):
        tech_links.link_host(sub, [Technology.objects.get_or_create(name=name)[0]], source, now=self.ago(days))

    def light(self, scan, days, status='done', asset=NAME):
        ledger.record(nuclei_scan.LIGHT_SERVICE, [asset], self.project.pk, scan, status, at=self.ago(days) + timedelta(minutes=1))

    def end(self, scan):
        """What the end of a scan does with its hosts."""
        late_facts.for_scan(scan)
        correlate_cves(scan_history_id=scan.pk)
        kept_findings.carry(scan)
        late_facts.for_scan(scan, match=True)

    def has(self, sub):
        return sorted(sub.technologies.values_list('name', flat=True)), self.open_on(sub)

    def says(self, cve=None):
        found = cd.evaluate(cve or self.cve, self.project.pk)
        return found['outcome'], found['hosts'], found['affected'], found['unknown']


class WhatIsGoneStaysGoneTests(CarryBase):
    """H1: a check looked and did not see it, no check looked, and a port that is closed are three things."""

    def gone(self, name='Jenkins:2.400'):
        first, a = self.day(4)
        self.tech(a, name, 4)
        self.light(first, 4)
        late_facts._match([a])
        second, b = self.day(3)
        self.light(second, 3)
        self.end(second)
        self.assertEqual((self.open_on(a), self.has(b)), (1, ([], 0)))
        return b

    def test_the_next_pass_fails_or_finds_no_scanner(self):
        for n, status in enumerate(('failed', 'due')):
            with self.subTest(status):
                Subdomain.objects.all().delete()
                ServiceRun.objects.all().delete()
                self.gone()
                scan, c = self.day(2)
                if status == 'failed':
                    self.light(scan, 2, 'failed')
                else:  # a person's rescan: the row is opened again, and no scanner takes the pass
                    self.assertTrue(ledger.reopen(scan, self.ago(2), everything=True))
                self.assertEqual(ServiceRun.objects.get(service=nuclei_scan.LIGHT_SERVICE).status, status)
                self.end(scan)
                self.assertEqual((self.has(c), self.says()[0]), (([], 0), cd.NOT_PRESENT))
                late_facts.sweep()
                self.assertEqual(self.has(c), ([], 0))

    def test_the_sweep_does_not_bring_it_back_onto_the_same_row(self):
        row = self.gone()
        ServiceRun.objects.filter(service=nuclei_scan.LIGHT_SERVICE).update(status='due')
        late_facts.sweep()
        self.assertEqual(self.has(row), ([], 0))

    def test_runs_recorded_before_the_good_ones_were_kept(self):
        row = self.gone()
        ServiceRun.objects.filter(service__startswith=ledger.LOOKED).delete()
        for status in ('done', 'due'):
            ServiceRun.objects.update(status=status)
            self.assertEqual(self.again(row), {}, status)

    def test_a_closed_port_whose_last_run_is_old(self):
        for name in ('Jenkins:2.400', 'Jenkins'):
            with self.subTest(name):
                Subdomain.objects.all().delete()
                ServiceRun.objects.all().delete()
                self.address.ports.add(Port.objects.create(number=8080, state='closed', protocol='tcp'))
                self.light(None, 30, asset=f'{NAME}:8080')
                self.gone(name)

    def test_no_check_looked(self):
        """It stays, with the time it was read, also when the first pass after it failed, and when only another port was looked at."""
        self.address.ports.add(Port.objects.create(number=8080, state='open', protocol='tcp'))
        first, a = self.day(4)
        self.tech(a, 'Jenkins:2.400', 4)
        self.light(first, 4)
        self.light(first, 4, asset=f'{NAME}:8080')
        for days, status, asset in ((3, 'failed', NAME), (2, 'done', f'{NAME}:8080')):
            scan, row = self.day(days)
            self.light(scan, days, status, asset)
            self.end(scan)
            self.assertEqual(self.has(row), (['Jenkins:2.400'], 1), status)
            self.assertEqual(SubdomainTechnology.objects.get(subdomain=row).observed_at, self.ago(4))

    def test_no_port_is_open_any_more(self):
        _scan, a = self.day(4)
        self.tech(a, 'Jenkins', 4)
        scan, row = self.day(1)
        Port.objects.update(state='closed')
        self.end(scan)
        self.assertEqual((self.has(row), self.says()[0]), (([], 0), cd.NOT_PRESENT))

    def test_the_older_of_two_versions_does_not_come_back(self):
        """The discovery read 2.400, then the technology pass read 2.600, which replaced it. Neither check ran again."""
        _scan, a = self.day(6)
        self.tech(a, 'Jenkins:2.400', 6, tech_links.BBOT)
        second, b = self.day(4)
        self.tech(b, 'Jenkins:2.600', 4)
        self.end(second)
        third, c = self.day(1)
        self.end(third)
        self.assertEqual((self.has(b), self.has(c)), ((['Jenkins:2.600'], 0), (['Jenkins:2.600'], 0)))


class ThroughThePipelineTests(Base):
    """The same through every stage, with a simulated Sentinel."""

    def setUp(self):
        super().setUp()
        correlation._INDEX_CACHE.update(key=None, value=None)
        self.cve = CVEEntry.objects.create(cve_id='CVE-2099-9700', cvss=9.8, kev=True, affected=JENKINS, published_at=self.now - timedelta(days=20), title='Jenkins flaw',
                                           original_description='A remote attacker runs code.')
        self.start(mock.patch('cveFeed.tasks.read_for_decisions.delay'))

    def go(self, names, ports=(443,), light=True):
        seen = [{'template_id': 'tech-detect', 'name': 'Tech detect', 'severity': 'info', 'matcher_name': n} for n in names]
        responders = {**RESPONDERS,
                      'nuclei_light': lambda task: {'outcome': 'done', 'findings': [{**f, 'host': t, 'matched_at': f'https://{t}/'} for t in task['target']['targets'] for f in seen]},
                      'nmap': lambda task: {'outcome': 'done', 'hosts': [{'ip': ip, 'os_guess': '', 'ports': [open_port(n) for n in ports], 'status': 'up', 'extraports': {'closed': 900},
                                                                          'scanned_ranges': [[1, 10000]]} for ip in task['target']['addresses']]},
                      'naabu': lambda task: {'outcome': 'done', 'ports': {ip: list(ports) for ip in task['target']['addresses']}}}
        with self.fake(kinds=sorted(k for k in responders if light or k != 'nuclei_light'), responders=responders):
            out = run_host_pipeline(self.domain.pk, ['h1.example.com'], by_person=True, force=True)
        ScannerWork.objects.update(finished_at=timezone.now() - timedelta(hours=25))  # a day went by for the once-a-day guard
        cd.arrived([self.cve.pk])
        CVEDecision.objects.update(recheck_at=timezone.now())
        cd.run()
        sub = Subdomain.objects.get(scan_history_id=out['scan_id'])
        return ('jenkins' in [n.lower() for n in sub.technologies.values_list('name', flat=True)], CVEMatch.objects.filter(subdomain=sub).exclude(ai_verdict='not_affected').count(),
                CVEDecision.objects.get(cve_entry=self.cve, project=self.project).outcome == cd.NOT_PRESENT)

    def test_a_rescan_without_a_scanner_for_the_technology_pass(self):
        self.assertEqual(self.go(['nginx', 'jenkins']), (True, 1, False))
        self.assertEqual(self.go(['nginx']), (False, 0, True))
        self.assertEqual(self.go(['nginx'], light=False), (False, 0, True))

    def test_a_port_that_closed(self):
        self.go(['nginx'], ports=(443, 8080))
        self.assertEqual(self.go(['nginx', 'jenkins']), (True, 1, False))
        self.assertEqual(self.go(['nginx']), (False, 0, True))


class DecisionsSettleTests(ReviewBase):
    """H2: what did not change is not worked out again, and what did change goes before the daily looks."""

    def decided(self, *cves):
        cd.arrived([c.pk for c in cves])
        CVEDecision.objects.filter(cve_entry__in=cves).update(arrived_at=self.old)
        self.run_once()

    def again(self, runs=6):
        """How many decisions each of the next runs works out."""
        return [self.run_once(now=timezone.now() + timedelta(minutes=5 * n))['decided'] for n in range(1, runs + 1)]

    def test_openvas_names_one_cve_and_nuclei_another_on_one_host(self):
        sub = self.bare('www.example.com', '192.0.2.2', product='nginx', version='1.24.0')
        one, two = self.new(9301, affected=WIDGET), self.new(9302, affected=WIDGET)
        self.finding(sub, one, 'openvas', name='OpenVAS: Widget flaw', template_id='openvas:1.2.3', http_url='www.example.com:443/tcp')
        self.finding(sub, two)
        self.decided(one, two)
        for cve in (one, two):  # each of them worked out alone, then compared with the marks of all
            cd.touch([cve.pk])
            self.assertEqual(self.again()[1:], [0] * 5)
        whole = decision_marks.marks()
        self.assertEqual({key: mark for cve in (one, two) for key, mark in decision_marks.marks([cve.pk]).items()}, whole)

    def test_an_openvas_finding_a_later_reading_replaced(self):
        """The decision leaves it out. The CVE names no product, or one that no host shows."""
        for n, affected in enumerate(([], WIDGET)):
            cve = self.new(9310 + n, affected=affected)
            sub = self.host(f'e{n}.example.com', '1.24.0', f'192.0.2.{20 + n}')
            self.read_now(sub.ip_addresses.first().ports.get(number=443))
            ProbeObservation.objects.create(project=self.project, domain=self.domain, host=sub.name, probe='openvas', kind='openvas', outcome='found', port=443, address=f'192.0.2.{20 + n}',
                                            observed_at=self.now - timedelta(days=30), evidence={'oid': '1.2.3', 'name': 'nginx < 1.20.1 flaw', 'port': '443/tcp', 'cves': [cve.cve_id], 'qod': 80,
                                                                                                 'result': 'Installed version: 1.18.0\nFixed version:     1.20.1'})
            self.finding(sub, cve, 'openvas', name='OpenVAS: nginx < 1.20.1 flaw', template_id='openvas:1.2.3', http_url=f'{sub.name}:443/tcp', discovered_date=self.old)
            self.decided(cve)
            self.assertEqual((self.row(cve).hosts, self.again()), (0, [0] * 6), affected)

    def test_a_finding_dated_in_the_future(self):
        cve = self.new(9330)
        self.host('fixed.example.com', '1.24.0', '192.0.2.5')
        self.finding(self.bare('www.example.com', '192.0.2.6'), cve, discovered_date=self.now + timedelta(days=2))
        self.decided(cve)
        self.assertEqual((self.row(cve).outcome, self.again()), (cd.AFFECTED, [0] * 6))

    def test_a_real_change_goes_before_the_daily_looks(self):
        """120 known exploited CVEs are due by the clock, for longer than the one that changed. A run has time for 20 decisions. It was due by the clock itself."""
        sub, daily = self.bare('www.example.com', '192.0.2.2', product='nginx', version='1.24.0'), [self.new(20000 + n, affected=WIDGET, kev=True) for n in range(120)]
        for cve in daily:
            self.finding(sub, cve)
        late = self.new(9351)
        self.host('fixed.example.com', '1.24.0', '192.0.2.7')
        self.decided(*daily, late)
        self.assertEqual(self.row(late).outcome, cd.NOT_AFFECTED)
        CVEDecision.objects.update(recheck_at=self.now - timedelta(hours=1), decided_at=self.old)
        self.finding(self.bare('new.example.com', '192.0.2.8'), late)
        now = timezone.now() + timedelta(minutes=5)
        decision_marks.moved(now)
        first = [r.cve_entry_id for r in cd.due(now, 20)]
        self.assertEqual((first[0], len(first)), (late.pk, 20))
        cd.decide(cd.due(now, 20), now)
        self.assertEqual(self.row(late).outcome, cd.AFFECTED)
        self.assertGreater(self.row(late).recheck_at or now, self.now)  # the clock has it again


class AnAddressThatChangedTests(ReviewBase):
    """H3: what was proven or reported on an address the host has left is not known for the new one, whatever version is read there."""

    def moves(self, number, **kw):
        """The finding on nginx 1.24.0, which is outside the range, and the next scan, which reads the same version on another address."""
        cve, name = self.new(number), f'w{number}.example.com'
        first = self.new_scan()
        found = self.finding(self.host(name, '1.24.0', f'192.0.2.{number % 100}'), cve, **{'ip_address': f'192.0.2.{number % 100}', **kw})
        self.end(first)
        self.standing(cve, cd.AFFECTED)
        second = self.new_scan(tasks=['host_pipeline'])
        row = self.host(name, '1.24.0', f'192.0.2.{number % 100 + 100}')
        self.end(second)
        kept_findings.carry(second)
        return cve, found, row

    def test_it_is_not_known_until_its_check_ran_there(self):
        for number, kw in ((9510, PROVING), (9511, {}), (9512, {**PROVING, 'ip_address': None})):
            cve, found, _row = self.moves(number, **kw)
            row = self.next_run(cve)
            self.assertEqual((row.hosts, row.affected, row.not_affected, row.unknown, (row.fact or {}).get('key')), (1, 0, 0, 1, 'flaw'), kw)
            self.assertIn('The host has another address now.', str(row.steps))
            not_seen.mark([found.pk])
            self.assertEqual(self.next_run(cve, 10).outcome, cd.NOT_AFFECTED)

    def test_the_address_is_still_one_of_the_hosts(self):
        cve, _found, row = self.moves(9513, **PROVING)
        row.ip_addresses.add(IpAddress.objects.get(address='192.0.2.13'))
        self.assertEqual(self.next_run(cve).outcome, cd.AFFECTED)


class AHostThatChangesAnAddressTests(CarryBase):
    """M1: its products are not brought along, and the decision does not say that no current host runs them."""

    def server(self, address, **port):
        ip = IpAddress.objects.create(address=address)
        ip.ports.add(Port.objects.create(**{'number': 443, 'service_name': 'https', 'state': 'open', 'protocol': 'tcp', **port}))
        return ip

    def test_one_address_of_two_and_all_of_them(self):
        a, b, c = self.address, self.server('192.0.2.11'), self.server('192.0.2.12')
        for label, then, now in (('A, B to B, C', [a, b], [b, c]), ('A, B to B', [a, b], [b]), ('A to B', [a], [b])):
            for kind in ('a login page', 'a version of the discovery'):
                with self.subTest(f'{label}, {kind}'):
                    for model in (Subdomain, Vulnerability, ProbeObservation):
                        model.objects.all().delete()
                    cve = self.kev[0] if kind == 'a login page' else self.cve
                    _scan, old = self.day(2, then)
                    if kind == 'a login page':
                        self.deep(old)
                        ProbeObservation.objects.update(address='')  # which of the addresses answered was not written down
                    else:
                        self.tech(old, 'Jenkins:2.400', 2, tech_links.BBOT)
                        late_facts._match([old])
                    scan, new = self.day(1, now)
                    self.end(scan)
                    found = cd.evaluate(cve, self.project.pk)
                    self.assertEqual((self.has(new), found['hosts'], found['affected'], found['not_affected'], (found['fact'] or {}).get('key')), (([], 0), 1, 0, 0, 'still_runs'))
                    self.assertIn('because it has another address since', found['summary'])

    def test_the_new_address_was_read(self):
        """By its port, which names something else, is closed, or is not there, and by the check that saw the product."""
        _scan, old = self.day(3)
        Port.objects.update(product='Jenkins', version='2.400')
        late_facts._match([old])
        for n, (port, known) in enumerate((({}, False), ({'product': 'Apache httpd'}, True), ({'state': 'closed'}, True), ({'number': 22}, True))):
            scan, _new = self.day(2 - n / 10, [self.server(f'192.0.2.{20 + n}', **port)])
            self.end(scan)
            self.assertEqual((self.says()[0] == cd.NOT_PRESENT, *self.says()[1:]), (known, 0 if known else 1, 0, 0 if known else 1), port)
        scan, _new = self.day(1, [IpAddress.objects.create(address='192.0.2.30')])  # no port of it was read yet
        self.end(scan)
        self.assertEqual(self.says()[1:], (1, 0, 1))
        CVEMatch.objects.all().delete()
        Port.objects.update(product='', version='')  # from here on only the technology pass names it
        scan, seen = self.day(0.9)
        self.tech(seen, 'Jenkins:2.400', 0.9)
        late_facts._match([seen])
        scan, _new = self.day(0.5, [self.server('192.0.2.31')])
        self.end(scan)
        self.assertEqual(self.says()[1:], (1, 0, 1))
        self.light(scan, 0.5)
        self.assertEqual(self.says()[:2], (cd.NOT_PRESENT, 0))

    def test_every_match_of_the_older_row_is_asked(self):
        """L1: nmap and the page both named the product. The port names a proxy now, and nobody read the page again."""
        for n, kinds in enumerate((('tech', 'port'), ('port', 'tech'))):
            Subdomain.objects.all().delete()
            Port.objects.update(product='Apache httpd', version='2.4.62')
            first, old = self.day(30)
            self.tech(old, 'Jenkins:2.400', 40, tech_links.BBOT)
            tech = Technology.objects.get(name='Jenkins:2.400')
            for kind in kinds:
                CVEMatch.objects.create(cve_entry=self.cve, subdomain=old, scan_history=first, source=kind, matched_product='Jenkins', matched_version='2.400', version_in_range=True, confidence=0.9,
                                        evidence={'source': kind, **({'source_id': tech.pk} if kind == 'tech' else {'ip': '192.0.2.10', 'port': 443})})
            self.end(self.day(1)[0])
            self.assertEqual(self.says()[1:], (1, 0, 1), kinds)


class APassThatAnswersLateTests(CarryBase):
    """M2: the technology pass of a scan waits, the scan ends and the product is copied onto its row. Then the pass answers without it."""

    def waits(self):
        first, a = self.day(4)
        self.tech(a, 'Jenkins:2.400', 4)
        self.light(first, 4)
        late_facts._match([a])
        second, b = self.day(3)
        self.end(second)
        self.assertEqual((self.has(b), self.says()[0]), ((['Jenkins:2.400'], 1), cd.AFFECTED))
        return second, b

    def test_it_ends_the_product_here_and_in_the_next_scan(self):
        second, row = self.waits()
        self.light(second, 3)
        late_facts.sweep()
        self.assertEqual((self.has(row), self.says()[0]), (([], 0), cd.NOT_PRESENT))
        third, c = self.day(1)
        self.end(third)
        self.assertEqual(self.has(c), ([], 0))

    def test_the_result_is_filed_by_the_adopter(self):
        """Filed a day later: as old as the moment the Sentinel took the task. Only a host that answered every request counts as looked at."""
        for answered, left in (([], ['Jenkins:2.400']), ([NAME], [])):
            Subdomain.objects.all().delete()
            ServiceRun.objects.all().delete()
            second, row = self.waits()
            task = SentinelTask.objects.create(project=self.project, kind='nuclei_light', status='done', scan=second, target={'targets': [NAME]}, claimed_at=self.ago(3) + timedelta(minutes=2), finished_at=self.now)
            self.assertTrue(sentinel_adopt.adopt(task, {'findings': [], 'answered': answered})['adopted'])
            late_facts.sweep()
            self.assertEqual(self.techs(row), left)

    def test_it_saw_the_product_after_all(self):
        second, row = self.waits()
        self.tech(row, 'Jenkins:2.400', 3 - 1 / 1440)
        self.light(second, 3)
        late_facts.sweep()
        self.assertEqual(self.has(row), (['Jenkins:2.400'], 1))

    def test_a_deep_pass_between_two_scans(self):
        _scan, row = self.day(2)
        found = self.deep(row)
        self.assertEqual(self.has(row), (['TeamCity'], 5))
        not_seen.mark([found.pk])
        late_facts.sweep()
        self.assertEqual(self.has(row), ([], 0))

    def test_what_a_closed_match_leaves_is_what_the_row_shows(self):
        """The product read again on the same row at a fixed version, or without one: its old match was closed, and says nothing any more."""
        for name, said in (('Jenkins:2.600', (1, 0, 0)), ('Jenkins', (1, 0, 1))):
            Subdomain.objects.all().delete()
            ServiceRun.objects.all().delete()
            second, row = self.waits()
            self.tech(row, name, 3 - 1 / 1440)
            self.light(second, 3)
            late_facts.sweep()
            self.assertEqual((self.techs(row), self.says()[1:]), ([name], said))


class NotKnownEndsTests(CarryBase):
    """M3: a host that is not known because of an old match is looked at again, also for a CVE that arrived long ago."""

    def test_the_check_looks_later_and_does_not_see_it(self):
        CVEEntry.objects.filter(pk=self.cve.pk).update(kev=False)
        first, a = self.day(40)
        self.tech(a, 'Jenkins:2.400', 40)
        self.light(first, 40)
        ScanHistory.objects.filter(pk=first.pk).update(stop_scan_date=self.now)  # matched while it was fresh
        late_facts._match([a])
        scan, _row = self.day(1)
        self.end(scan)
        CVEDecision.objects.create(cve_entry=self.cve, project=self.project, arrived_at=self.ago(90), recheck_at=self.now)
        cd.run()
        row = CVEDecision.objects.get(cve_entry=self.cve, project=self.project)
        self.assertEqual((row.hosts, row.unknown, row.fact['key'], row.recheck_at is not None), (1, 1, 'still_runs', True))
        self.light(scan, 1)
        cd.run(now=timezone.now() + timedelta(days=1, minutes=1))
        self.assertFalse(CVEDecision.objects.filter(pk=row.pk).exists())  # no host runs it, and the row of such an old CVE is not kept


class AProductWithoutAVersionTests(CarryBase):
    """M4: no check looked at it again. It stays for six weekly rounds of the deep pass, and then the host is not known, never absent."""

    def test_five_missed_rounds_are_no_answer_and_six_are_not_known(self):
        self.assertEqual(late_facts.known_for(), timedelta(days=42))
        for source in (tech_links.NUCLEI, tech_links.BBOT, tech_links.PANEL):
            for age, stays in ((41, True), (43, False)):
                with self.subTest(f'{source} {age}'):
                    for model in (Subdomain, Vulnerability, ProbeObservation):
                        model.objects.all().delete()
                    cve = self.kev[0] if source == tech_links.PANEL else self.cve
                    _scan, row = self.day(age)
                    if source == tech_links.PANEL:
                        self.deep(row)
                        SubdomainTechnology.objects.update(observed_at=self.ago(age))
                        ProbeObservation.objects.update(observed_at=self.ago(age))
                    else:
                        self.tech(row, 'Jenkins', age, source)
                        late_facts._match([row])
                    for days in (30, 14, 1):  # copies of copies keep the time it was read
                        ScanHistory.objects.filter(pk=row.scan_history_id).update(stop_scan_date=self.now)
                        scan, row = self.day(days)
                        with mock.patch.object(timezone, 'now', return_value=self.ago(days)):
                            late_facts.for_scan(scan)
                        late_facts._match([row])
                        if days != 1:
                            self.assertEqual(self.open_on(row) > 0, True)
                    scan, row = self.day(0.1)
                    self.end(scan)
                    self.assertEqual(self.open_on(row) > 0, stays)
                    found = cd.evaluate(cve, self.project.pk)
                    self.assertEqual((found['hosts'], found['affected'], found['not_affected'], (found['fact'] or {}).get('key') == 'still_runs'), (1, 0, 0, not stays))
                    self.assertEqual(bool(found['to_read']), stays)  # no version is asked of a page nobody has seen for that long


class OneBadHostTests(CarryBase):
    """M5: a host that cannot be read or matched is left out, named and counted. It holds up no other host."""

    def hosts(self, scans=(3, 1)):
        rows = []
        for n in range(6):
            ip = IpAddress.objects.create(address=f'198.51.100.{n}')
            self.tech(self.day(scans[0], [ip], f'h{n}.example.com')[1], 'Jenkins:2.400', 3, tech_links.BBOT)
            rows.append(ip)
        scan, first = self.day(scans[1], [rows[0]], 'h0.example.com')
        subs = [first]
        for n in range(1, 6):
            subs.append(Subdomain.objects.create(name=f'h{n}.example.com', target_domain=self.domain, scan_history=scan, discovered_date=self.now))
            subs[-1].ip_addresses.add(rows[n])
        return scan, subs

    def left_out(self, look, subs):
        with self.assertLogs('cveFeed.late_facts', 'ERROR') as log:
            out = look()
        self.assertIn('h3.example.com', str(log.output))
        self.assertEqual([self.techs(s) for s in subs], [[] if s.name.startswith('h3') else ['Jenkins:2.400'] for s in subs])
        return out

    def odd_reading(self):
        ProbeObservation.objects.create(project=self.project, domain=self.domain, host='h3.example.com', probe=tech_links.PANEL, kind='version', outcome='hidden', version='', product='TeamCity',
                                        port=443, address='198.51.100.3', observed_at=self.now, evidence=['x'])

    def test_a_reading_nobody_can_use(self):
        scan, subs = self.hosts()
        self.odd_reading()
        out = self.left_out(cd.run, subs)
        self.assertEqual((out['late'], out['failed']), (5, 1))

    def test_at_the_end_of_a_scan(self):
        scan, subs = self.hosts()
        self.odd_reading()
        self.assertEqual(self.left_out(lambda: late_facts.for_scan(scan, match=True), subs), 5)

    def test_a_match_that_fails(self):
        _scan, subs = self.hosts()
        real = correlation.correlate_subdomains

        def breaks(rows, *args, **kw):
            if any(row.name.startswith('h3') for row in rows):
                raise ValueError('one host')
            return real(rows, *args, **kw)
        with mock.patch('cveFeed.correlation.correlate_subdomains', side_effect=breaks):
            self.assertEqual(self.left_out(cd.run, subs)['failed'], 1)
        self.assertEqual([self.open_on(s) for s in subs], [1, 1, 1, 0, 1, 1])


class TheSweepIsBoundedTests(CarryBase):
    """M6: hosts with a late result are looked at once for each result, and no more than so many in one run."""

    def late_scan(self, hosts=5, name='h', days=2):
        """An older scan of many hosts, a newer one that ended, and a result of the older one that came after it."""
        now, scans = timezone.now(), []
        for n in (days, days - 1):
            scans.append(ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=self.ago(n), stop_scan_date=self.ago(n) + timedelta(minutes=5), scan_status=2, tasks=['host_pipeline']))
            Subdomain.objects.bulk_create([Subdomain(name=f'{name}{i}.example.com', target_domain=self.domain, scan_history=scans[-1], discovered_date=self.now) for i in range(hosts)])
        self.task(scans[0], now)
        return scans

    def task(self, scan, at):
        return SentinelTask.objects.create(project=self.project, kind='nuclei_deep', status='done', scan=scan, finished_at=at)

    def looked(self, now=None):
        """The names of the hosts with a late result that one run looks at."""
        names = []
        with mock.patch.object(late_facts, '_settle', side_effect=lambda subs, now, scans, bad: names.extend(s.name for s in subs if scans) or 0):
            late_facts.sweep(now)
        return names

    def test_so_many_in_one_run_and_each_once(self):
        first, _second = self.late_scan()
        with mock.patch.multiple(late_facts, CHUNK=2, LATE_HOSTS=4):
            self.assertEqual([len(self.looked()) for _ in range(4)], [4, 1, 0, 0])
        self.task(first, timezone.now())  # another result of it
        self.assertEqual(len(self.looked()), 5)
        with self.captureOnCommitCallbacks(execute=True):
            late_facts.filed(first.pk)  # one that had waited on its task
        self.assertEqual([len(self.looked()) for _ in range(2)], [5, 0])

    def test_a_small_scan_does_not_wait_for_a_large_one(self):
        self.late_scan(12)
        self.late_scan(1, 'small', 1)
        with mock.patch.multiple(late_facts, CHUNK=2, LATE_HOSTS=4):
            runs = [self.looked() for _ in range(3)]
        self.assertIn('small0.example.com', runs[0] + runs[1])

    def test_the_time_is_up(self):
        self.late_scan()
        with mock.patch.multiple(late_facts, CHUNK=2, SWEEP_SECONDS=0):
            self.assertEqual(self.looked(), [])
        self.assertEqual(len(self.looked()), 5)

    def test_an_ordinary_day_has_none(self):
        """The result came while the newer scan had long not ended: that scan brought it along itself."""
        first, _second = self.late_scan()
        SentinelTask.objects.update(finished_at=self.ago(1) - timedelta(hours=1))
        self.assertEqual(self.looked(self.ago(1) + timedelta(hours=2)), [])


class OneBadCVETests(ReviewBase):
    """M7: a CVE that fails is left out, counted and tried again later. The others get their decision in the same run."""
    NGINX = [{'vendor': 'nginx', 'product': 'nginx', 'ranges': [{'introduced': '1.0.0', 'fixed': '1.20.0'}]}]

    def setUp(self):
        super().setUp()
        self.host('www.example.com', '1.18.0', '192.0.2.2')

    def pair(self, number, **kw):
        bad, good = self.new(number, kev=True, **{'affected': self.NGINX, **kw}), [self.new(number + n, affected=self.NGINX) for n in range(1, 4)]
        for cve in (bad, *good):
            CVEDecision.objects.create(cve_entry=cve, project=self.project, arrived_at=self.now, recheck_at=self.now)
        return bad, good

    def undecided(self):
        return set(CVEDecision.objects.filter(decided_at__isnull=True).values_list('cve_entry_id', flat=True))

    def test_every_step_of_the_work(self):
        """A step that always fails for one CVE, also one that reads for all of them at once."""
        from cveFeed import decision_marks as marks
        from cveFeed import detection_author, named_findings, proof, templatevalidate
        steps = [(marks, 'marks', lambda a, bad: bad.pk in a[0]), (proof, 'named_by', lambda a, bad: bad.pk in {c.pk for c in a[0]}), (named_findings, 'of', lambda a, bad: bad.cve_id in a[0]),
                 (detection_author, 'ensure_record', lambda a, bad: a[0].pk == bad.pk), (cd, 'evaluate', lambda a, bad: a[0].pk == bad.pk),
                 (templatevalidate, 'target_found', lambda a, bad: a[0] == bad.pk), (cd, 'work', lambda a, bad: a[0].pk == bad.pk)]
        for n, (module, name, is_bad) in enumerate(steps):
            with self.subTest(name):
                CVEDecision.objects.all().delete()
                bad, _good = self.pair(9610 + 10 * n)
                real = getattr(module, name)

                def fails(*args, **kw):
                    args_ = (list(args[0]), *args[1:]) if name in ('marks', 'named_by', 'of') and args and args[0] is not None else args
                    if args_ and args_[0] is not None and is_bad(args_, bad):
                        raise ValueError('one CVE')
                    return real(*args_, **kw)
                rows, now = list(CVEDecision.objects.select_related('cve_entry').order_by('id')), timezone.now()
                with mock.patch.object(module, name, side_effect=fails), self.assertLogs('cveFeed.cve_decision', 'ERROR') as log:
                    out = cd.decide(rows, now)
                stored = name in ('target_found', 'work')  # what comes after the decision does not take it back
                self.assertEqual((out['failed'], self.undecided()), (1, set() if stored else {bad.pk}))
                self.assertTrue(any(bad.cve_id in line or str(bad.pk) in line for line in log.output))
                if not stored:  # it waits for an hour, so it is not in the way of the next runs
                    self.assertEqual([list(cd.due(now + timedelta(minutes=m), 10)) != [] for m in (5, 61)], [False, True])

    def test_more_bad_ones_than_one_batch_holds(self):
        cves = [self.new(9700 + n, kev=True, affected=self.NGINX) for n in range(5)]
        good = self.new(9710, affected=self.NGINX)
        for cve in (*cves, good):
            CVEDecision.objects.create(cve_entry=cve, project=self.project, arrived_at=self.now, recheck_at=self.now)
        real = cd.evaluate
        with mock.patch.object(cd, 'evaluate', side_effect=lambda cve, *a, **k: real(cve, *a, **k) if cve.pk == good.pk else 1 / 0), self.assertLogs('cveFeed.cve_decision', 'ERROR'):
            out = cd.run(limit=2)
        self.assertEqual((out['failed'], self.undecided()), (5, {c.pk for c in cves}))  # the good one is behind them

    def test_a_record_with_numbers_and_lists_for_names(self):
        for n, entry in enumerate(({'vendor': 5, 'product': 'nginx'}, {'vendor': 'nginx', 'product': 7}, {'vendor': ['x'], 'product': {'a': 1}}, {'product': 'nginx', 'cpes': 5}, {'product': 'nginx', 'platforms': 7},
                                   {'product': 'nginx', 'cpes': [None, 3]}, {'package': 4.5})):
            with self.subTest(str(entry)):
                CVEDecision.objects.all().delete()
                correlation._INDEX_CACHE.update(key=None, value=None)
                self.pair(9720 + 10 * n, affected=[{**entry, 'ranges': [{'introduced': '1.0.0', 'fixed': '1.20.0'}]}])
                self.assertEqual((self.run_once()['failed'], self.undecided()), (0, set()))


class AWithdrawnCVETests(ReviewBase):
    """M8, older than the work on late results: the decision of a CVE that arrived long ago outlived the CVE."""

    def test_its_decision_goes_with_it(self):
        cve, other = self.new(9801), self.new(9802)
        self.host('www.example.com', '1.18.0', '192.0.2.2')
        for one in (cve, other):
            CVEDecision.objects.create(cve_entry=one, project=self.project, arrived_at=self.old, recheck_at=self.now)
        self.run_once()
        CVEDecision.objects.update(recheck_at=None)  # no clock looks at a CVE of this age again
        CVEEntry.objects.filter(pk=cve.pk).update(status='REJECTED', synced_at=timezone.now())
        correlation.close_rejected()  # what the feed and every matching run call
        left = set(CVEDecision.objects.values_list('cve_entry_id', flat=True))
        self.assertEqual((cve.pk in left, other.pk in left), (False, True))
