"""What an OpenVAS result already says about a CVE, in the decision of the CVE and in the path of its hosts (``proof.reported``)."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from cveFeed import cve_decision as cd
from cveFeed.models import AIJob, CVEDecisionRead, CVEMatch, GeneratedTemplate
from startScan.models import IpAddress, Port, Subdomain
from targetApp.models import Domain
from tests.test_cve_decision import DecisionBase

OID = '1.3.6.1.4.1.25623.1.0.117455'
NGINX = {'source': 'openvas', 'oid': OID, 'port': '8443/tcp', 'installed_version': '1.18.0', 'fixed_version': '1.20.1', 'qod': 30, 'severity': 7.7,
         'nvt': 'nginx 0.6.18 - 1.20.0 1-byte Memory Overwrite Vulnerability'}
TLS = {'source': 'openvas', 'oid': '1.3.6.1.4.1.25623.1.0.117274', 'port': '443/tcp', 'qod': 98, 'severity': 4.3, 'generic_check': True, 'reference_check': True,
       'nvt': 'SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection'}


class WhatOpenVASStoredTests(DecisionBase):
    """An OpenVAS result is a stored answer: it is said as what it is, nothing is read or written for it, and the number of its test is no product."""

    def setUp(self):
        super().setUp()
        self.nginx = self.new(9201, cve_id='CVE-2021-23017', kev=True, affected=[{'vendor': 'f5', 'product': 'Nginx Web Server, Nginx Plus', 'ranges': []}])
        self.beast = self.new(9202, cve_id='CVE-2011-3389', affected=[{'vendor': 'n/a', 'product': 'n/a', 'ranges': []}])

    def bare(self, name, address='', domain=None, **shown):
        sub = Subdomain.objects.create(name=name, target_domain=domain or self.domain, scan_history=self.scan, discovered_date=timezone.now())
        if address:
            ip = IpAddress.objects.filter(address=address).first() or IpAddress.objects.create(address=address)
            if shown:
                ip.ports.add(Port.objects.create(number=8443, service_name='https', state='open', protocol='tcp', **shown))
            sub.ip_addresses.add(ip)
        return sub

    def openvas(self, sub, cve, evidence, **kw):
        return CVEMatch.objects.create(**{'cve_entry': cve, 'subdomain': sub, 'scan_history': self.scan, 'source': 'openvas', 'version_in_range': None, 'confidence': 0.3,
                                          'matched_product': f"OpenVAS NVT {evidence['oid']} on {evidence['port']}", 'matched_version': evidence.get('installed_version', ''),
                                          'evidence': evidence, **kw})

    def decided(self, cve):
        cd.arrived([cve.pk])
        self.run_once()
        row = self.row(cve)
        self.texts = ' '.join([row.summary, str(row.steps), str(row.fact)])
        self.assertNotIn('NVT', self.texts)
        self.assertNotIn(OID, self.texts)
        return row

    def nothing_started(self):
        self.assertEqual((self.sent, CVEDecisionRead.objects.count(), AIJob.objects.count(), GeneratedTemplate.objects.count()), ([], 0, 0, 0))

    def test_a_version_below_the_fixed_one_is_affected_by_version(self):
        self.openvas(self.bare('www.example.com', '192.0.2.40'), self.nginx, NGINX)
        row = self.decided(self.nginx)
        self.assertEqual((row.outcome, row.affected, row.unknown, row.fact), (cd.AFFECTED, 1, 0, None))
        self.assertEqual(row.summary, '1 host runs it: 1 affected by version, 0 not affected, 0 not known. OpenVAS read nginx 1.18.0 on 8443/tcp, which is below 1.20.1, '
                                      'the release it names as fixed (quality of detection 30%). That is no proof of the flaw itself.')
        self.assertNotIn('Missing', self.texts)
        self.nothing_started()

    def test_an_observed_condition_is_reported_by_openvas_and_not_called_affected(self):
        self.openvas(self.bare('www.example.com', '192.0.2.40'), self.beast, TLS)
        row = self.decided(self.beast)
        self.assertEqual((row.outcome, row.unknown, row.fact), (cd.AFFECTED, 0, None))
        self.assertIn('0 affected, 1 reported by OpenVAS, 0 not affected, 0 not known.', row.summary)
        self.assertIn('Deprecated TLSv1.0 and TLSv1.1 Protocol Detection" on 443/tcp (quality of detection 98%). It saw that condition, and its test lists this CVE as a '
                      'reference.', row.summary)
        self.assertNotIn('Missing', self.texts)
        self.nothing_started()

    def test_neither_is_proven_and_the_finding_says_the_same(self):
        from cveFeed import proof
        sub = self.bare('www.example.com', '192.0.2.40')
        for cve, evidence in ((self.nginx, NGINX), (self.beast, TLS)):
            self.openvas(sub, cve, evidence)
            path = proof.cve_path(cve, self.project.pk)
            self.assertEqual((path['considered'], path['proven']), (1, 0))
            self.assertIn('OpenVAS re', path['hosts'][0]['summary'])
            match = CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(cve_entry=cve)
            for shown in (path['hosts'][0], proof.decide(match), proof.row_state(match)):
                self.assertNotIn('NVT', str(shown))

    def test_a_distribution_build_stays_open(self):
        self.openvas(self.bare('www.example.com', '192.0.2.40', product='nginx', version='1.18.0', service_extra='Ubuntu'), self.nginx, NGINX)
        row = self.decided(self.nginx)
        self.assertEqual((row.affected, row.unknown, row.fact['key']), (0, 1, 'distro_build'))
        self.assertIn('ubuntu package build of nginx', row.summary)
        self.assertEqual((self.sent, CVEDecisionRead.objects.count()), ([], 0))

    def test_a_distribution_build_stays_open_without_a_version_too(self):
        said = {k: v for k, v in NGINX.items() if k not in ('installed_version', 'fixed_version')}
        self.openvas(self.bare('www.example.com', '192.0.2.40', product='nginx', version='1.18.0', service_extra='Ubuntu'), self.nginx, said)
        row = self.decided(self.nginx)
        self.assertEqual((row.affected, row.unknown, row.fact['key']), (0, 1, 'distro_build'))
        self.assertIn('OpenVAS reported the host, and the distribution may have ported the fix back', row.summary)
        self.openvas(self.bare('tls.example.com', '192.0.2.41', product='nginx', version='1.18.0', service_extra='Ubuntu'), self.beast, {**TLS, 'port': '8443/tcp'})
        self.assertEqual(self.decided(self.beast).affected, 1)  # a protocol a server still speaks is no matter of a package build

    def test_a_text_that_names_a_fixed_release_per_line_is_read_by_the_line(self):
        for n, (installed, affected) in enumerate((('8.0.3', 1), ('7.4.3', 1), ('8.0.9', 0))):
            CVEMatch.objects.all().delete()
            self.openvas(self.bare(f'v{n}.example.com', f'192.0.2.{50 + n}'), self.nginx, {**NGINX, 'installed_version': installed, 'fixed_version': '7.4.21/8.0.8'})
            found = cd.evaluate(self.nginx, self.project.pk)
            self.assertEqual(found['affected'], affected, installed)
            if affected:
                self.assertIn('1 affected by version', found['summary'])
                self.assertEqual(found['to_read'], [])

    def test_what_says_nothing_now_is_no_answer(self):
        from cveFeed import proof
        sub = self.bare('www.example.com', '192.0.2.40')
        gone = {'template_result': 'no_match', 'ai_verdict': 'not_affected',
                'ai_reason': 'Closed automatically: a later OpenVAS scan of this host no longer reports this result.'}
        for evidence, kw in (({**NGINX, 'installed_version': '1.20.1'}, {}),  # its own two versions contradict it
                             ({**NGINX, 'generic_check': True}, {}),  # a behavior several vendors share
                             (NGINX, gone)):
            match = self.openvas(sub, self.nginx, evidence, **kw)
            self.assertIsNone(proof.reported(match))
            self.assertNotIn('NVT', str(proof.decide(match)))
            self.assertEqual(cd.evaluate(self.nginx, self.project.pk)['affected'], 0)
            match.delete()

    def test_the_answer_comes_before_a_fact_another_match_of_the_host_misses(self):
        sub = self.bare('www.example.com', '192.0.2.40')
        CVEMatch.objects.create(cve_entry=self.nginx, subdomain=sub, scan_history=self.scan, source='tech', matched_product='nginx', matched_version='', confidence=0.9,
                                evidence={'source': 'tech', 'unbounded': True})
        self.openvas(sub, self.nginx, NGINX)
        self.assertEqual(self.decided(self.nginx).affected, 1)
        self.nothing_started()

    def test_a_host_under_two_rows_counts_once(self):
        second = Domain.objects.create(name='www.example.com', project=self.project, insert_date=timezone.now())
        for sub in (self.bare('www.example.com', '192.0.2.40'), self.bare('WWW.example.com', '192.0.2.40', domain=second), self.bare('192.0.2.40', '192.0.2.40')):
            self.openvas(sub, self.nginx, NGINX)
        row = self.decided(self.nginx)
        self.assertEqual((row.hosts, row.affected), (1, 1))

    def test_two_names_on_one_address_are_two_hosts(self):
        for name in ('www.example.com', 'shop.example.com'):
            self.openvas(self.bare(name, '192.0.2.40'), self.nginx, NGINX)
        self.assertEqual(self.decided(self.nginx).hosts, 2)

    def test_the_product_is_a_product(self):
        from cveFeed.openvas_scan import product_named as named
        self.assertEqual(named(NGINX, self.nginx), 'nginx')
        self.assertIn('Nginx Web Server', named({**NGINX, 'nvt': 'Multiple Vulnerabilities'}, self.nginx))
        self.assertEqual(named(TLS, self.beast), 'the service on 443/tcp')
        self.assertEqual(named({'nvt': 'OpenSSH < 9.3p2 RCE Vulnerability'}), 'OpenSSH')
        self.assertEqual(named({'nvt': 'x', 'product': 'openssl'}), 'openssl')

    def test_a_result_that_comes_later_makes_the_decision_due_at_once(self):
        from cveFeed import openvas_scan
        from cveFeed.models import CVEDecision, ProbeObservation
        sub = self.bare('www.example.com', '192.0.2.40')
        cd.arrived([self.nginx.pk, self.beast.pk])
        self.run_once()
        CVEDecision.objects.update(recheck_at=None)
        ProbeObservation.objects.create(project=self.project, domain=self.domain, host='www.example.com', probe=openvas_scan.PROBE, kind=openvas_scan.OBS_KIND, outcome='found',
                                        confidence=0.3, source='openvas', observed_at=timezone.now(),
                                        evidence={**NGINX, 'name': NGINX['nvt'], 'cves': ['CVE-2021-23017'], 'qod_type': 'remote_banner_unreliable', 'cpe': '', 'ip': '192.0.2.40',
                                                  'result': 'Installed version: 1.18.0\nFixed version:     1.20.1'})
        openvas_scan.apply_observations(sub, file=False)
        self.assertIsNone(self.row(self.beast).recheck_at)
        self.run_once()
        self.assertEqual((self.row(self.nginx).outcome, self.row(self.nginx).affected), (cd.AFFECTED, 1))

    def test_the_ai_reads_the_product_and_not_the_number_of_the_test(self):
        from cveFeed import triage
        sub = self.bare('www.example.com', '192.0.2.40')
        for cve, evidence, product in ((self.nginx, NGINX, 'nginx'), (self.beast, TLS, 'the service on 443/tcp')):
            pk = self.openvas(sub, cve, evidence).pk
            payload = triage.describe_cve_match(CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=pk))['payload']
            self.assertEqual(payload['product'], product)
            self.assertNotIn(evidence['oid'], str(payload))

    def test_a_refused_read_gives_the_reason_that_holds_for_this_host(self):
        from cveFeed import kev_freshness
        manual = Domain.objects.create(name='manual.example.org', project=self.project, insert_date=timezone.now(), discovery_mode=Domain.DISCOVERY_MANUAL)
        held, free = self.bare('only.example.org', domain=manual), self.bare('www.example.com', '192.0.2.40')
        self.assertEqual(kev_freshness.why_refused(held.pk), 'its target is set to manual only')
        self.assertNotIn('manual', kev_freshness.why_refused(free.pk))
        with mock.patch('cveFeed.exclusions.excluded_names', return_value={'www.example.com'}):
            self.assertEqual(kev_freshness.why_refused(free.pk), 'it is excluded from scanning')
        twice = self.bare('www.example.com', domain=manual)  # the newest row is the manual only one: the other target may still be read
        self.assertGreater(twice.pk, free.pk)
        self.assertEqual(cd._current_ids(self.project.pk, ['www.example.com']), {'www.example.com': free.pk})


class ALaterReadingTests(WhatOpenVASStoredTests):
    """An OpenVAS result is about the service as it was: a later reading of the same port at a fixed version replaces it."""

    def setUp(self):
        super().setUp()
        self.ranged = self.new(9203, kev=True)  # nginx, affected below 1.20.0
        self.then = timezone.now() - timedelta(days=7)
        self.sub = self.bare('www.example.com', '192.0.2.40', product='nginx', version='1.24.0')
        self.port = Port.objects.get(number=8443)

    def read(self, at=None, **fields):
        """The port as the last service probe left it. ``at``: when it read the product line."""
        Port.objects.filter(pk=self.port.pk).update(**{'extra': {'text_at': {'product': (at or timezone.now()).isoformat()}}, 'last_seen': timezone.now(), **fields})

    def stored(self, cve, **kw):
        return self.openvas(self.sub, cve, {**NGINX, 'tested_at': self.then.isoformat()}, **kw)

    def outcome(self, cve):
        found = cd.evaluate(cve, self.project.pk)
        return found['affected'], found['not_affected'], found['unknown']

    def test_an_updated_host_is_not_affected_any_more(self):
        self.stored(self.ranged)
        self.read(at=self.then - timedelta(days=1))
        self.assertEqual(self.outcome(self.ranged), (1, 0, 0))  # the reading is older than the result
        self.read()
        self.assertEqual(self.outcome(self.ranged), (0, 1, 0))
        self.assertNotIn('OpenVAS read', cd.evaluate(self.ranged, self.project.pk)['summary'])

    def test_what_the_port_scan_stores_is_such_a_reading(self):
        """Through the writer of the port scan: a service probe dates what it read, and a scan that only finds the port open does not."""
        from cveFeed.port_inventory import persist_inventory
        self.stored(self.ranged)
        Port.objects.filter(pk=self.port.pk).update(version='1.18.0')
        seen = {'number': 8443, 'protocol': 'tcp', 'state': 'open', 'service_name': 'https'}

        def scan(**said):
            persist_inventory([{'ip': '192.0.2.40', 'ports': [{**seen, **said}]}], org_id=self.sub.ip_addresses.first().org_id)
            return self.outcome(self.ranged)
        self.assertEqual(scan(), (1, 0, 0))
        self.assertEqual(scan(product='nginx', version='1.18.0', method='probed'), (1, 0, 0))
        self.assertEqual(scan(product='nginx', version='1.24.0', method='probed'), (0, 1, 0))

    def test_without_a_range_the_host_is_open_and_nothing_is_read_again(self):
        self.stored(self.nginx)
        self.read()
        self.assertEqual(self.outcome(self.nginx), (0, 0, 1))
        row = self.decided(self.nginx)
        self.assertEqual((row.affected, self.sent, CVEDecisionRead.objects.count()), (0, [], 0))
        self.assertNotIn('affected by version', row.summary)

    def test_the_release_it_names_as_fixed_is_fixed(self):
        self.stored(self.ranged)
        for version, affected in (('1.20.1', 0), ('1.20.0', 1), ('1.18.0', 1)):
            self.read(version=version)
            self.assertEqual(self.outcome(self.ranged)[0], affected, version)

    def test_what_does_not_clear_it(self):
        self.stored(self.ranged)
        ip, earlier = self.sub.ip_addresses.first(), (self.then - timedelta(days=30)).isoformat()
        now = timezone.now().isoformat()
        for label, fields in (('no version', {'version': ''}), ('no date', {'extra': {}}), ('another product', {'product': 'Apache httpd', 'version': '2.4.62'}), ('a closed port', {'state': 'closed'}),
                              ('a version the last answer left out', {'extra': {'text_at': {'product': now}, 'version_omitted': {'version': '1.24.0', 'read_at': earlier, 'at': now}}}),
                              ('only a lower bound', {'version': '1.24.0 or later'})):
            self.read(**{'product': 'nginx', 'version': '1.24.0', 'state': 'open', **fields})
            self.assertEqual(self.outcome(self.ranged)[0], 1, label)
        Port.objects.filter(pk=self.port.pk).delete()
        ip.ports.add(Port.objects.create(number=443, service_name='https', product='nginx', version='1.24.0', state='open', protocol='tcp', extra={'text_at': {'product': now}}))
        self.assertEqual(self.outcome(self.ranged)[0], 1)  # another port

    def test_one_of_two_addresses_does_not_clear_it(self):
        self.stored(self.ranged)
        self.read()
        second = IpAddress.objects.create(address='192.0.2.41')
        second.ports.add(Port.objects.create(number=8443, service_name='https', product='nginx', version='1.18.0', state='open', protocol='tcp', extra={'text_at': {'product': timezone.now().isoformat()}}))
        self.sub.ip_addresses.add(second)
        self.assertEqual(self.outcome(self.ranged)[0], 1)

    def test_a_distribution_build_stays_open_after_a_later_reading(self):
        self.stored(self.ranged)
        self.read(service_extra='Ubuntu')
        self.assertEqual(self.outcome(self.ranged), (0, 0, 1))

    def test_a_proven_result_and_the_finding_say_what_they_said(self):
        from cveFeed import proof
        match = self.stored(self.ranged)
        self.read()
        match = CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=match.pk)
        said = proof.decide(match)
        self.assertIn('nginx 1.24.0 was read on 8443/tcp on', said['summary'])
        self.assertEqual((said['state'], said['fact']['key']), (proof.NEEDS_FACT, 'openvas_again'))

    def test_a_text_with_one_fixed_release_per_line(self):
        from cveFeed.proof import against
        for version, fixed, order in (('8.0.3', '7.4.21/8.0.8', -1), ('8.0.8', '7.4.21, 8.0.8', 0), ('7.4.30', '7.4.21 and 8.0.8', 1), ('7.3.1', '7.4.21/8.0.8', -1), ('8.1.0', '7.4.21/8.0.8', 1),
                                      ('7.5.1', '7.4.21/8.0.8', None), ('1.18.0', '1.20.1 or later', -1), ('1.18.0', 'None', None), ('9.3p1', '9.3p2', -1)):
            self.assertEqual(against(version, fixed), order, (version, fixed))


for _name in [n for n in dir(WhatOpenVASStoredTests) if n.startswith('test')]:
    setattr(ALaterReadingTests, _name, None)  # its helpers are used here, and its tests run once
