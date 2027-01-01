"""The ports of controllers in every check that sends something, and the MySQL sign-in: off as shipped, and nothing an earlier scan found is lost for it."""
import os
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import check_coverage, db_exposure, java_runtime, kept_findings, not_seen, nuclei_scan, openvas_scan, proof, rdp_shot, safe_tools, ssh_scan, tls_audit, vhost_scan, web_shot
from cveFeed.models import ProbeObservation
from startScan.models import Port, ScanHistory, Subdomain, Vulnerability
from tests.test_kept_findings import KeptBase
from tests.test_openvas import APACHE
from tests.test_openvas import Fixture as OpenvasFixture
from tests.test_safe_tools import Shipped

MODBUS = {**APACHE, 'oid': '1.3.6.1.4.1.25623.1.0.222222', 'name': 'Controller answers', 'port': '502/tcp'}


class OpenvasPortTests(Shipped, OpenvasFixture, TestCase):
    def found(self):
        with mock.patch.dict(os.environ, {safe_tools.NMAP_INDUSTRIAL: '1'}):
            self.run_scan([APACHE, MODBUS])

    def open(self, result):
        return Vulnerability.objects.get(template_id=f'openvas:{result["oid"]}').open_status

    def test_a_scan_without_the_controllers_closes_nothing_on_their_ports(self):
        self.found()
        self.run_scan([], scanned={APACHE['host']})
        self.assertEqual((self.open(MODBUS), self.open(APACHE)), (True, False))

    def test_a_scan_with_them_does(self):
        self.found()
        with mock.patch.dict(os.environ, {safe_tools.NMAP_INDUSTRIAL: '1'}):
            self.run_scan([], scanned={APACHE['host']})
        self.assertFalse(self.open(MODBUS))

    def test_the_task_carries_the_switch_only_when_it_is_on(self):
        self.assertEqual(safe_tools.task_options('openvas'), {})
        with mock.patch.dict(os.environ, {safe_tools.NMAP_INDUSTRIAL: '1'}):
            self.assertEqual(safe_tools.task_options('openvas'), {'industrial_scripts': True})
            self.assertIn('openvas', safe_tools.withheld({'contract_version': 15}))  # the other switch is still off

    def test_after_a_month_it_is_still_on_the_host_and_names_the_switch(self):
        self.found()
        ProbeObservation.objects.update(observed_at=timezone.now() - timezone.timedelta(days=30))
        later = self.scan(names=('www.rt.test',), ip='93.184.216.5', ports=((502, ''),))
        ScanHistory.objects.filter(pk=later.pk).update(scan_status=2)
        openvas_scan.carry_forward(later)
        self.assertNotEqual(Vulnerability.objects.get(template_id=f'openvas:{MODBUS["oid"]}').scan_history_id, later.pk)  # only the end of the scan moves it
        kept_findings.carry(later)
        row = Vulnerability.objects.get(template_id=f'openvas:{MODBUS["oid"]}')
        self.assertEqual(row.scan_history_id, later.pk)
        self.assertIn(safe_tools.NMAP_INDUSTRIAL, kept_findings.note_of(row.description)['why'])


class ControllerPortTests(KeptBase):
    """A port of a controller that an earlier release named: whatever it was called, no check sends anything to it."""

    def named(self, number=9600, **kw):
        ip = self.sub.ip_addresses.get()
        ip.ports.all().delete()
        ip.ports.add(Port.objects.create(number=number, protocol='tcp', state='open', extra={'method': 'probed', **kw.pop('extra', {})}, **kw))
        return Subdomain.objects.prefetch_related('ip_addresses__ports').get(pk=self.sub.pk)

    def asked(self, sub):
        ip = sub.ip_addresses.all()[0]
        return {'ssh': ssh_scan._candidates(self.project.pk, [sub]), 'vhost': vhost_scan.web_base(ip), 'shot': web_shot.web_targets(sub), 'tls': tls_audit.tls_ports({p.number: p for p in ip.ports.all()}),
                'nuclei': [t for t in nuclei_scan._target_strings(sub) if t.endswith(':9600')], 'rdp': rdp_shot.rdp_candidates(self.scan)}

    def test_no_check_asks_it(self):
        for kw in ({'service_name': 'ssh', 'product': 'OpenSSH'}, {'service_name': 'https', 'product': 'nginx'}, {'service_name': 'ssl/unknown'}):
            with self.subTest(**kw):
                sub = self.named(**kw)
                self.assertFalse(any(self.asked(sub).values()), self.asked(sub))
                with mock.patch.dict(os.environ, {safe_tools.NMAP_INDUSTRIAL: '1'}):  # control: the owner allows it
                    self.assertTrue(any(self.asked(sub).values()))

    def test_no_database_attempt_and_no_debugger_handshake(self):
        sub = self.named(service_name='redis', product='Redis')
        with mock.patch('agentapi.sentinel_dispatch.dispatch_each', side_effect=AssertionError('asked')):
            self.assertEqual(db_exposure.run_db_exposure_checks(self.scan.pk), {'checked': 0, 'exposed': 0})
        self.assertTrue(safe_tools.no_longer_allowed('db_probe', {'address': '192.0.2.10', 'port': 9600, 'db': 'redis'}))
        self.assertEqual(safe_tools.no_longer_allowed('db_probe', {'address': '192.0.2.10', 'port': 6379, 'db': 'redis'}), '')
        port = sub.ip_addresses.all()[0].ports.all()[0]
        port.service_name, port.product = 'jdwp', 'Java Debug Wire Protocol'
        port.save()
        self.assertTrue(java_runtime.jdwp_kind(port))  # control


class MysqlTests(KeptBase):
    def setUp(self):
        super().setUp()
        self.port = Port.objects.create(number=3306, service_name='mysql', product='MySQL', state='open', protocol='tcp')
        self.sub.ip_addresses.get().ports.add(self.port)

    def dispatched(self):
        sent = []
        with mock.patch('agentapi.sentinel_dispatch.scanner_or_local', return_value=True), \
                mock.patch('agentapi.sentinel_dispatch.dispatch_each', side_effect=lambda project, kind, due, target, **kw: sent.extend(target(d)['db'] for d in due) or iter(())):
            db_exposure.run_db_exposure_checks(self.scan.pk)
        return sent

    def filed(self):
        Vulnerability.objects.create(source='db_exposure', template_id='db-exposure-mysql', name='Unauthenticated MySQL exposure', severity=4, open_status=True,
                                     target_domain=self.domain, scan_history=self.scan, subdomain=self.sub, http_url='mysql://192.0.2.10:3306',
                                     description='MySQL on 192.0.2.10:3306 accepted a connection with no credentials at all.', discovered_date=timezone.now())

    def test_mysql_is_not_asked_and_the_other_databases_are(self):
        self.sub.ip_addresses.get().ports.add(Port.objects.create(number=6379, service_name='redis', state='open', protocol='tcp'))
        self.assertEqual(self.dispatched(), ['redis'])
        with mock.patch.dict(os.environ, {safe_tools.MYSQL: '1'}):
            self.assertEqual(sorted(self.dispatched()), ['mysql', 'redis'])

    def test_a_task_queued_before_is_not_handed_out(self):
        task = {'address': '192.0.2.10', 'port': 3306, 'db': 'mysql'}
        self.assertEqual(safe_tools.no_longer_allowed('db_probe', task), safe_tools.MYSQL_OFF)
        with mock.patch.dict(os.environ, {safe_tools.MYSQL: '1'}):
            self.assertEqual(safe_tools.no_longer_allowed('db_probe', task), '')

    def test_the_host_page_says_that_it_was_not_asked(self):
        def entry():
            sub = Subdomain.objects.prefetch_related('ip_addresses__ports', 'technologies').select_related('target_domain', 'scan_history').get(pk=self.sub.pk)
            ev = check_coverage.load([(sub, (), self.project.pk)])
            return next(c for c in check_coverage.coverage(ev.facts[sub.pk], ev)['checks'] if c['id'] == 'db-exposure')
        self.assertEqual(entry()['state'], 'off')
        self.assertIn(safe_tools.MYSQL, entry()['detail'])
        with mock.patch.dict(os.environ, {safe_tools.MYSQL: '1'}):
            self.assertNotEqual(entry()['state'], 'off')

    def test_what_it_found_before_is_kept_as_proven_while_it_is_off(self):
        self.filed()
        scan, _sub = self.later()
        self.assertEqual(kept_findings.carry(scan), 1)
        row = self.finding('db_exposure')
        self.assertEqual(row.scan_history_id, scan.pk)
        self.assertTrue(kept_findings.note_of(row.description)['proven'] and proof.finding_shown(row))
        self.assertIn(safe_tools.MYSQL, row.description)

    def test_it_is_kept_until_an_answer_or_until_its_port_is_gone(self):
        self.filed()
        scan, _sub = self.later()
        with mock.patch.dict(os.environ, {safe_tools.MYSQL: '1'}):  # allowed, and nobody asked: no Sentinel was free
            self.assertEqual(kept_findings.carry(scan), 1)
        scan, _sub = self.later()
        Port.objects.filter(pk=self.port.pk).update(state='closed')
        self.assertEqual(kept_findings.carry(scan), 0)
        Port.objects.filter(pk=self.port.pk).update(state='open')
        row = self.finding('db_exposure')
        not_seen.after_database(self.project.pk, [self.sub], row.template_id, row.http_url)
        self.assertEqual(kept_findings.carry(scan), 0)
