"""The wrong answers the sixth review of the decisions found, each as the review proved it."""
from datetime import timedelta

from django.utils import timezone

from cveFeed import correlation, proof
from cveFeed import cve_decision as cd
from cveFeed.models import CVEDecision, CVEMatch
from cvengine.tasks import save_vulnerability
from startScan.models import IpAddress, Port, ScanHistory
from tests.test_named_findings import NamedBase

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
