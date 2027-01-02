"""The wrong answers the sixth review of the decisions found, each as the review proved it."""
from datetime import timedelta

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from cveFeed import correlation, decision_marks, kept_findings, named_findings, not_seen, proof
from cveFeed import cve_decision as cd
from cveFeed.models import CVEDecision, CVEDecisionRead, CVEEntry, CVEMatch, ProbeObservation
from cveFeed.counts import UNSCREENED_TAG
from cvengine.tasks import save_vulnerability
from startScan.models import CveId, IpAddress, Port, ScanHistory, Vulnerability, VulnerabilityTags
from tests.test_named_findings import PROVING, WIDGET, NamedBase

HTTPD = [{'vendor': 'Apache Software Foundation', 'product': 'Apache HTTP Server', 'ranges': [{'introduced': '2.4.0', 'fixed': '2.4.51'}]}]


class ReviewBase(NamedBase):
    def setUp(self):
        super().setUp()
        self.now = timezone.now()
        self.old = self.now - timedelta(days=40)  # past RECHECK_FOR
        ScanHistory.objects.filter(pk=self.scan.pk).update(stop_scan_date=self.old, start_scan_date=self.old)

    def correlate(self, subs, scan=None):
        by_id, index = correlation.cve_pool()
        return correlation.correlate_subdomains(subs, index, by_id, min_confidence=0.4, scan_history=scan)

    def standing(self, cve, outcome):
        """The decision of a CVE that arrived long ago, worked out, so that no clock looks at it again."""
        cd.arrived([cve.pk])
        CVEDecision.objects.filter(cve_entry=cve).update(arrived_at=self.old)
        self.run_once()
        self.assertEqual(self.row(cve).outcome, outcome)

    def next_run(self, cve, minutes=5):
        """The run five minutes later, which nobody asked to look at this CVE."""
        self.assertEqual(self.run_once(now=timezone.now() + timedelta(minutes=minutes))['failed'], 0)
        return self.row(cve)

    def new_scan(self, **kw):
        self.scan = ScanHistory.objects.create(**{'domain': self.domain, 'scan_type': self.engine, 'start_scan_date': timezone.now(), 'scan_status': 1, **kw})
        return self.scan

    def end(self, scan, status=2):
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=status, stop_scan_date=timezone.now())
        scan.refresh_from_db()

    def report(self, sub, cve, **kw):
        """What nuclei reports, by the road every scanner takes."""
        return save_vulnerability(**{'target_domain': sub.target_domain, 'scan_history': sub.scan_history, 'subdomain': sub, 'http_url': f'https://{sub.name}/', 'name': 'nginx flaw', 'severity': 4,
                                     'source': 'nuclei', 'template_id': cve.cve_id, 'type': 'http', 'cve_ids': [cve.cve_id], **kw})[0]

    def openvas(self, sub, cve, port='443/tcp', days=7, address='', **ev):
        ev = {'source': 'openvas', 'oid': '1.2.3', 'nvt': 'nginx < 1.20.1 flaw', 'port': port, 'qod': 80, 'installed_version': '1.18.0', 'fixed_version': '1.20.1',
              'tested_at': (self.now - timedelta(days=days)).isoformat(), **ev}
        return CVEMatch.objects.create(cve_entry=cve, subdomain=sub, scan_history=self.scan, source='openvas', matched_product=f'OpenVAS NVT 1.2.3 on {port}', matched_version=ev['installed_version'],
                                       confidence=0.3, template_address=address, evidence=ev)

    def read_now(self, port):
        port.last_seen, port.extra = timezone.now(), {'text_at': {'product': timezone.now().isoformat()}}
        port.save()


class AnotherProductOrAddressTests(ReviewBase):
    """H1: only a later reading of the same product, on the same port of the address that was tested, replaces an OpenVAS result."""

    def httpd(self, address, product, version):
        cve = self.new(9850, affected=HTTPD)
        sub = self.bare('www.example.com', address, product=product, version=version)
        self.openvas(sub, cve, nvt='Apache HTTP Server < 2.4.51 Path Traversal', product='Apache HTTP Server', installed_version='2.4.49', fixed_version='2.4.51')
        self.read_now(sub.ip_addresses.first().ports.get(number=443))
        return cve, sub

    def test_another_product_on_the_port(self):
        cve, sub = self.httpd('192.0.2.20', 'Apache Tomcat', '9.0.50')
        self.assertEqual(cd.evaluate(cve, self.project.pk)['outcome'], cd.AFFECTED)
        sub.ip_addresses.first().ports.add(Port.objects.create(number=8080, service_name='http', product='Apache httpd', version='2.4.62', state='open', protocol='tcp'))
        found = cd.evaluate(cve, self.project.pk)  # a fixed copy on another port beside it
        self.assertEqual((found['outcome'], found['affected'], found['not_affected']), (cd.AFFECTED, 1, 0))

    def test_the_same_product_by_its_other_name_still_replaces_it(self):
        cve, _sub = self.httpd('192.0.2.20', 'Apache httpd', '2.4.62')
        self.assertEqual(cd.evaluate(cve, self.project.pk)['outcome'], cd.NOT_AFFECTED)

    def test_products_of_one_vendor_are_not_one_product(self):
        pairs = (('Apache Struts', '2.3.35', 'Apache httpd', '2.4.62'), ('Microsoft ASP.NET Core', '2.1.30', 'Microsoft IIS httpd', '10.0'), ('Oracle WebLogic Server', '12.2.1.4', 'Oracle HTTP Server', '19.0'),
                 ('Jetty', '9.4.41', 'nginx', '1.24.0'), ('nginx', '1.20.1', 'nginx', '1.24.0'), ('OpenSSH', '8.8', 'OpenSSH', '9.6'))
        for n, (own, fixed, product, have) in enumerate(pairs):
            sub = self.bare(f'h{n}.example.com', f'192.0.2.{40 + n}', product=product, version=have)
            match = self.openvas(sub, self.new(9860 + n), nvt=f'{own} < {fixed} flaw', product=own, installed_version='1.0.1', fixed_version=fixed)
            self.read_now(sub.ip_addresses.first().ports.get(number=443))
            self.assertEqual(bool(proof.fixed_since(CVEMatch.objects.get(pk=match.pk))), own == product, (own, product))

    def test_another_address_of_the_host(self):
        """OpenVAS tested .60. The later scan read port 443 of .61 only. The same when nobody wrote down which address it tested."""
        for n, tested in enumerate(('192.0.2.60', '')):
            CVEMatch.objects.all().delete()
            cve = self.new(9870 + n)
            sub = self.host(f'www{n}.example.com', '1.24.0', f'192.0.2.{61 + n}')
            first, _new = IpAddress.objects.get_or_create(address='192.0.2.60')
            first.ports.set([Port.objects.create(number=80, service_name='http', state='open', protocol='tcp')])
            sub.ip_addresses.add(first)
            self.openvas(sub, cve, address=tested)
            self.read_now(sub.ip_addresses.get(address=f'192.0.2.{61 + n}').ports.get(number=443))
            self.assertEqual(cd.evaluate(cve, self.project.pk)['outcome'], cd.AFFECTED, tested)
            port = Port.objects.create(number=443, service_name='https', product='nginx', version='1.24.0', state='open', protocol='tcp')
            first.ports.add(port)
            self.read_now(port)
            self.assertEqual(cd.evaluate(cve, self.project.pk)['outcome'], cd.NOT_AFFECTED, tested)  # read there too


class WhatIsCurrentAgainTests(ReviewBase):
    """M1: a match that an earlier scan made already is news when its host was not in the inventory the decision was made from."""

    def test_a_stopped_scan_then_a_good_one(self):
        """Scan 1 reads a fixed version. Scan 2 reads an affected one and is stopped, or fails. Scan 3 reads the same and ends well."""
        for n, status in enumerate((0, 3)):
            name, cve = f'www{n}.example.com', self.new(9801 + n)
            first = self.new_scan()
            self.host(name, '1.24.0', f'192.0.2.{10 + n}')
            self.end(first)
            self.standing(cve, cd.NOT_AFFECTED)
            second = self.new_scan()
            self.correlate([self.host(name, '1.18.0', f'192.0.2.{20 + n}')], second)
            self.end(second, status)
            self.assertEqual(self.next_run(cve).outcome, cd.NOT_AFFECTED)  # its hosts are not the inventory
            third = self.new_scan()
            self.correlate([self.host(name, '1.18.0', f'192.0.2.{30 + n}')], third)
            self.end(third)
            self.assertEqual(self.next_run(cve).outcome, cd.AFFECTED)

    def test_a_host_that_was_away_for_one_scan(self):
        first = self.new_scan()
        rows = [self.host('a.example.com', '1.24.0', '192.0.2.1'), self.host('b.example.com', '1.18.0', '192.0.2.2')]
        cve = self.new(9805)
        self.correlate(rows, first)
        self.end(first)
        self.standing(cve, cd.AFFECTED)
        second = self.new_scan()
        self.correlate([self.host('a.example.com', '1.24.0', '192.0.2.3')], second)
        self.end(second)
        self.assertEqual(self.next_run(cve).outcome, cd.NOT_AFFECTED)  # M4: the affected host is gone
        third = self.new_scan()
        self.correlate([self.host('a.example.com', '1.24.0', '192.0.2.4'), self.host('b.example.com', '1.18.0', '192.0.2.5')], third)
        self.end(third)
        self.assertEqual(self.next_run(cve).outcome, cd.AFFECTED)

    def test_the_same_evidence_makes_nothing_due(self):
        cve = self.new(9806)
        for n in range(3):
            scan = self.new_scan()
            self.correlate([self.bare('www.example.com', '192.0.2.1', **({} if n else {'product': 'nginx', 'version': '1.18.0'}))], scan)
            self.end(scan)
            if not n:
                self.standing(cve, cd.AFFECTED)
        self.next_run(cve)
        checked = self.row(cve).checked_at
        for minutes in (10, 60 * 24 * 60):
            self.assertEqual(self.next_run(cve, minutes).checked_at, checked)
        self.assertNotIn('stands_on', str(cd.as_dict(self.row(cve))))


class AFindingOpensAndClosesTests(ReviewBase):
    """M2 and M4: a finding that is open again, closed, or comes from a scan that ends later, without anybody asking for the decision."""

    def test_one_that_is_open_again(self):
        """Reported again by the scanner, and opened again by a person. Its first sighting stays the old one."""
        cve = self.new(9810)
        self.host('fixed.example.com', '1.24.0', '192.0.2.1')
        sub = self.bare('www.example.com', '192.0.2.2')
        found = self.report(sub, cve)
        Vulnerability.objects.filter(pk=found.pk).update(open_status=False, discovered_date=self.old)
        self.standing(cve, cd.NOT_AFFECTED)
        self.report(sub, cve)
        self.assertEqual((self.next_run(cve).outcome, Vulnerability.objects.get(pk=found.pk).discovered_date), (cd.AFFECTED, self.old))
        for status, outcome in (('false_positive', cd.NOT_AFFECTED), ('open', cd.AFFECTED), ('fixed', cd.NOT_AFFECTED), ('open', cd.AFFECTED)):
            Vulnerability.objects.filter(pk=found.pk).update(remediation_status=status, remediation_updated_at=timezone.now())
            self.assertEqual(self.next_run(cve).outcome, outcome, status)

    def test_one_of_a_scan_that_ends_after_the_decision_was_worked_out(self):
        self.host('fixed.example.com', '1.24.0', '192.0.2.1')
        cve = self.new(9820)
        self.standing(cve, cd.NOT_AFFECTED)
        scan = self.new_scan()
        self.report(self.bare('new.example.com', '192.0.2.2', scan=scan), cve)
        cd.touch([cve.pk])  # another fact has it worked out while the scan runs
        self.assertEqual(self.next_run(cve).outcome, cd.NOT_AFFECTED)
        self.end(scan)
        ScanHistory.objects.filter(pk=scan.pk).update(tasks=['host_pipeline'])
        row = self.next_run(cve)
        self.assertEqual((row.outcome, row.affected), (cd.AFFECTED, 1))

    def test_a_closed_one_of_any_age_and_listing(self):
        for n, kev in enumerate((False, True)):
            cve = self.new(9880 + n, affected=WIDGET, kev=kev)
            found = self.finding(self.bare(f'i{n}.example.com', f'192.0.2.{70 + n}'), cve)
            self.standing(cve, cd.AFFECTED)
            Vulnerability.objects.filter(pk=found.pk).update(remediation_status='false_positive', remediation_updated_at=timezone.now())
            self.assertEqual(self.next_run(cve).outcome, cd.NOT_PRESENT)

    def test_a_second_host_of_an_affected_cve(self):
        cve = self.new(9830)
        self.correlate([self.host('a.example.com', '1.18.0', '192.0.2.1')])
        self.standing(cve, cd.AFFECTED)
        self.report(self.bare('b.example.com', '192.0.2.2'), cve)
        self.assertEqual(self.next_run(cve).hosts, 2)

    def test_many_decisions_and_findings_take_a_fixed_number_of_statements(self):
        cve, costs = self.new(9840), []
        for start, count in ((0, 1), (10, 60)):
            for n in range(start, start + count):
                self.finding(self.bare(f'h{n}.example.com', f'198.51.100.{n + 1}'), cve)
            with CaptureQueriesContext(connection) as seen:
                decision_marks.marks()
            costs.append(len(seen))
        self.assertEqual(costs[0], costs[1])
        others = [CVEEntry(cve_id=f'CVE-2097-{100000 + n}', affected=WIDGET) for n in range(10000)]
        CVEEntry.objects.bulk_create(others, batch_size=5000)
        sub = self.bare('many.example.com', '192.0.2.9')
        rows = Vulnerability.objects.bulk_create([Vulnerability(target_domain=self.domain, scan_history=self.scan, subdomain=sub, name='Widget flaw', severity=4, source='nuclei', template_id=c.cve_id,
                                                                http_url='https://many.example.com/', open_status=True, discovered_date=self.old) for c in others], batch_size=5000)
        ids = CveId.objects.bulk_create([CveId(name=c.cve_id) for c in others], batch_size=5000)
        through = Vulnerability.cve_ids.through
        through.objects.bulk_create([through(vulnerability_id=v.pk, cveid_id=i.pk) for v, i in zip(rows, ids)], batch_size=5000)
        CVEDecision.objects.bulk_create([CVEDecision(cve_entry=c, project=self.project, arrived_at=self.old, decided_at=self.old, checked_at=timezone.now(), outcome=cd.NOT_AFFECTED,
                                                     steps=[{'step': 'a', decision_marks.KEY: ''}]) for c in others], batch_size=5000)
        with CaptureQueriesContext(connection) as seen:
            self.assertEqual(decision_marks.moved(timezone.now()), 10000)
        self.assertLessEqual(len(seen), costs[0] + 4)


class APatchedBuildOnOnePortTests(ReviewBase):
    """M3: a build the distribution lists as fixed speaks for its own port."""

    def test_a_hit_on_another_port(self):
        cve = self.new(9840)
        sub = self.host('www.example.com', '1.18.0', '192.0.2.1')
        self.match(sub, cve=cve, ip='192.0.2.1', evidence={'ip': '192.0.2.1', 'port': 443, 'distro': {'distro': 'ubuntu', 'release': '22.04'}}, distro_status='patched',
                   distro_fixed_version='1.18.0-6ubuntu14.4')
        sub.ip_addresses.first().ports.add(Port.objects.create(number=8443, service_name='https', state='open', protocol='tcp'))
        found = self.report(sub, cve)
        self.assertEqual(cd.evaluate(cve, self.project.pk)['outcome'], cd.NOT_AFFECTED)  # on the port of that build
        Vulnerability.objects.filter(pk=found.pk).update(http_url='https://www.example.com:8443/', port=8443)
        out = cd.evaluate(cve, self.project.pk)
        self.assertEqual((out['outcome'], out['affected'], out['not_affected']), (cd.AFFECTED, 1, 0))
        self.assertIn('on port 8443', out['summary'])


class AnUpdatedHostTests(ReviewBase):
    """M5: an updated host is not affected through a finding cvENGINE itself has ended."""

    def test_the_next_scan_reads_a_fixed_version_and_its_check_sees_nothing(self):
        cve = self.new(9890)
        sub = self.host('www.example.com', '1.18.0', '192.0.2.80')
        self.match(sub, cve=cve, template_result='vulnerable', template_id=cve.cve_id, template_address='192.0.2.80', template_tested_at=self.now - timedelta(days=5))
        found = self.finding(sub, cve, 'nuclei-cve', name=f'{cve.cve_id}: nginx flaw', discovered_date=self.now - timedelta(days=5), port=443)
        scan = self.new_scan()
        again = self.bare('www.example.com', '192.0.2.80', scan=scan)
        again.ip_addresses.first().ports.update(version='1.24.0', cpe='cpe:/a:nginx:nginx:1.24.0', last_seen=timezone.now(),
                                                extra={'method': 'probed', 'conf': 10, 'text_at': {'product': timezone.now().isoformat()}})
        self.correlate([again], scan)
        self.end(scan)
        kept_findings.carry(scan)
        found.refresh_from_db()
        self.assertTrue(found.open_status and found.not_seen_at)
        self.assertEqual(cd.evaluate(cve, self.project.pk)['outcome'], cd.NOT_AFFECTED)

    def test_a_proof_whose_check_ran_again_and_did_not_see_it(self):
        cve = self.new(9891)
        found = self.finding(self.host('www.example.com', '1.24.0', '192.0.2.81'), cve, discovered_date=self.old, **PROVING)
        self.assertEqual(cd.evaluate(cve, self.project.pk)['outcome'], cd.AFFECTED)
        not_seen.note([found.pk])  # a first miss that is not certain
        self.assertEqual(cd.evaluate(cve, self.project.pk)['outcome'], cd.AFFECTED)
        not_seen.mark([found.pk])
        self.assertEqual(cd.evaluate(cve, self.project.pk)['outcome'], cd.NOT_AFFECTED)

    def test_an_openvas_finding_whose_match_is_not_made_any_more(self):
        """The later reading of the port counts for the finding as it did for the match. One that was read before the result does not."""
        cve = self.new(9895)
        sub = self.host('www.example.com', '1.24.0', '192.0.2.85')
        seen = ProbeObservation.objects.create(project=self.project, domain=self.domain, host=sub.name, probe='openvas', kind='openvas', outcome='found', port=443, address='192.0.2.85',
                                               observed_at=self.now - timedelta(days=25), evidence={'oid': '1.2.3', 'name': 'nginx < 1.20.1 flaw', 'port': '443/tcp', 'cves': [cve.cve_id], 'qod': 80,
                                                                                                    'result': 'Installed version: 1.18.0\nFixed version:     1.20.1'})
        self.finding(sub, cve, 'openvas', name='OpenVAS: nginx < 1.20.1 flaw', template_id='openvas:1.2.3', http_url='www.example.com:443/tcp', ip_address='192.0.2.85',
                     discovered_date=self.now - timedelta(days=60))
        self.standing(cve, cd.AFFECTED)
        self.read_now(sub.ip_addresses.first().ports.get(number=443))
        self.assertEqual(self.next_run(cve).outcome, cd.NOT_AFFECTED)  # nobody asked for it
        ProbeObservation.objects.filter(pk=seen.pk).update(observed_at=timezone.now() + timedelta(seconds=1))  # OpenVAS saw it again after that
        self.assertEqual(cd.evaluate(cve, self.project.pk)['outcome'], cd.AFFECTED)


class AWeakFindingTests(ReviewBase):
    """M6: a hit nobody screened, and a test that only lists the CVE, make no host affected and stop neither the version read nor the check."""

    def unscreened(self, sub, cve):
        found = self.finding(sub, cve, name='nginx flaw')
        found.tags.add(VulnerabilityTags.objects.get_or_create(name=UNSCREENED_TAG)[0])
        return found

    def test_a_host_that_hides_its_version_is_still_read(self):
        cve = self.new(9900, kev=True)
        found = self.unscreened(self.host('www.example.com', '', '192.0.2.90'), cve)
        self.standing(cve, cd.READ_QUEUED)
        row = self.row(cve)
        self.assertEqual((row.hosts, row.affected, row.unknown, CVEDecisionRead.objects.count()), (1, 0, 1, 1))
        self.assertIn('nobody has screened that', str(row.steps))
        self.assertEqual(named_findings.hosts_reported(cve, self.project.pk), set())
        found.tags.clear()  # a later pass could ask, and the page does not answer everything alike
        self.assertEqual(self.next_run(cve).outcome, cd.AFFECTED)

    def test_a_fixed_version_and_a_hit_nobody_screened(self):
        cve = self.new(9901)
        self.unscreened(self.host('www.example.com', '1.24.0', '192.0.2.91'), cve)
        out = cd.evaluate(cve, self.project.pk)
        self.assertEqual((out['affected'], out['not_affected'], out['unknown'], out['fact']['key']), (0, 0, 1, 'flaw'))
        self.assertNotIn(out['outcome'], (cd.AFFECTED, cd.NOT_AFFECTED))

    def test_a_test_that_only_lists_the_cve(self):
        """With its match, and with the finding alone."""
        name = 'SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection'
        sub = self.bare('tls.example.com', '192.0.2.40')
        one, two = self.new(9902, affected=WIDGET), self.new(9903, affected=WIDGET)
        self.openvas(sub, one, nvt=name, installed_version='', fixed_version='', qod=98, generic_check=True)
        self.finding(sub, two, 'openvas', severity=0, name=f'OpenVAS: {name}', template_id='openvas:1.2.9', http_url='tls.example.com:443/tcp')
        for cve in (one, two):
            out = cd.evaluate(cve, self.project.pk)
            self.assertEqual((out['hosts'], out['affected'], out['unknown'], out['fact']['key']), (1, 0, 1, 'flaw'))
            self.assertIn('OpenVAS reported', str(out['steps']))
        fixed = self.new(9904)
        self.finding(self.host('www.example.com', '1.24.0', '192.0.2.41'), fixed, 'openvas', name=f'OpenVAS: {name}', template_id='openvas:1.2.9', http_url='www.example.com:443/tcp')
        self.assertEqual(cd.evaluate(fixed, self.project.pk)['outcome'], cd.NOT_AFFECTED)  # it says nothing against the version

    def test_an_informational_one_still_counts_and_the_label_says_what_it_is(self):
        cve = self.new(9905, affected=WIDGET)
        found = self.finding(self.bare('www.example.com', '192.0.2.92'), cve, severity=0)
        self.standing(cve, cd.AFFECTED)
        self.assertEqual(cd.as_dict(self.row(cve))['label'], 'Reported as affected')
        self.assertNotIn('affected_by', str(cd.as_dict(self.row(cve))))
        Vulnerability.objects.filter(pk=found.pk).update(**PROVING)
        cd.touch([cve.pk])
        self.assertEqual(cd.as_dict(self.next_run(cve))['label'], 'Affected, shown by a check')
