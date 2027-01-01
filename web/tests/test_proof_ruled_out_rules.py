"""What may read Proven or Ruled out (cveFeed.proof): an absence, a reading of another port, an old reading and a package version decide nothing."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from cveFeed import check_outcome, outside_checks, proof, tasks, templategen
from cveFeed.models import CVEDetection, CVEEntry, CVEMatch, Triage
from startScan.models import IpAddress, Port
from tests.test_proof_path import Base


class RuledOut(Base):
    def setUp(self):
        super().setUp()
        self.cve.kev = True
        self.cve.save()

    def correlate(self):
        with mock.patch('cveFeed.triage.run_triage', return_value={'asked': 0}):
            tasks.correlate_cve_rows([self.cve])

    def test_a1_product_banner_gone_is_an_absence(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        self.correlate()
        m = CVEMatch.objects.get(subdomain=sub, cve_entry=self.cve)
        self.assertEqual(self.decide(m)['state'], proof.NEEDS_FACT)
        Port.objects.update(product='', version='', cpe='')  # the banner is hidden or filtered now: nothing was read
        self.correlate()
        m.refresh_from_db()
        found = self.decide(m)
        self.assertNotEqual(found['state'], proof.RULED_OUT, (m.ai_verdict, m.ai_reason, found['summary']))

    def test_a2_version_hidden_now_is_an_absence(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        self.correlate()
        m = CVEMatch.objects.get(subdomain=sub, cve_entry=self.cve)
        Port.objects.update(version='', cpe='cpe:/a:nginx:nginx')  # server_tokens off
        self.correlate()
        states = {h['host']: h for h in proof.cve_path(self.cve, self.project.pk)['hosts']}
        self.assertNotEqual(states['www.example.com']['state'], proof.RULED_OUT, states['www.example.com']['summary'])

    def test_a3_local_only_closure_is_not_a_reading(self):
        from cveFeed import locality
        m = self.match(self.host('www.example.com', '1.18.0', '192.0.2.10'), ai_verdict='not_affected', ai_reason=locality.reason_text('x'))
        self.assertNotEqual(self.decide(m)['state'], proof.RULED_OUT, self.decide(m)['summary'])

    def test_a4_no_version_evidence_closure_is_not_a_reading(self):
        from cveFeed import match_policy
        m = self.match(self.host('www.example.com', '', '192.0.2.10'), version='', in_range=None, ai_verdict='not_affected', ai_reason=match_policy.NO_EVIDENCE + '. x')
        self.assertNotEqual(self.decide(m)['state'], proof.RULED_OUT, self.decide(m)['summary'])

    def two_ports(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        ip = sub.ip_addresses.first()
        p = Port.objects.create(number=8443, service_name='https', product='nginx', version='1.24.0', state='open', protocol='tcp', cpe='cpe:/a:nginx:nginx:1.24.0')
        ip.ports.add(p)
        return sub

    def test_b1_fixed_build_on_another_port_does_not_rule_out_the_affected_one(self):
        sub = self.two_ports()
        self.correlate()
        m = CVEMatch.objects.get(subdomain=sub, cve_entry=self.cve)
        self.assertTrue(m.version_in_range)
        (row,) = self.track(m)
        now = timezone.now()
        Triage.objects.filter(pk=row.pk).update(validation_steps=[
            {'kind': 'nmap_sv', 'target': '192.0.2.10:443', 'result': 'reaffirmed', 'ran_at': (now - timedelta(minutes=2)).isoformat(), 'summary': 'nginx 1.18.0 on 443'},
            {'kind': 'fact_probe', 'target': 'https://www.example.com:8443', 'result': 'version_changed', 'ran_at': now.isoformat(), 'summary': 'nginx 1.24.0 on 8443'}])
        found = self.decide(m)
        self.assertNotEqual(found['state'], proof.RULED_OUT, found['summary'])

    def test_b2_old_reading_does_not_outlive_a_newer_affected_version(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        self.correlate()
        m = CVEMatch.objects.get(subdomain=sub, cve_entry=self.cve)
        (row,) = self.track(m)
        Triage.objects.filter(pk=row.pk).update(validation_steps=[
            {'kind': 'nmap_sv', 'target': '192.0.2.10:443', 'result': 'version_changed', 'ran_at': (timezone.now() - timedelta(days=30)).isoformat(), 'summary': 'nginx 1.24.0'}])
        self.correlate()  # today's scan reads 1.18.0 (rolled back, or another node answers)
        found = self.decide(m)
        self.assertNotEqual(found['state'], proof.RULED_OUT, found['summary'])

    def test_c1_survey_a_fixed_copy_hides_a_copy_with_no_version(self):
        self.cve.kev = False
        self.cve.cvss = 7.0
        self.cve.save()
        sub = self.host('www.example.com', '1.24.0', '192.0.2.10')
        p = Port.objects.create(number=8443, service_name='https', product='nginx', version='', state='open', protocol='tcp', cpe='cpe:/a:nginx:nginx')
        sub.ip_addresses.first().ports.add(p)
        found = {h['host']: h for h in proof.cve_path(self.cve, self.project.pk)['hosts']}['www.example.com']
        self.assertNotEqual(found['state'], proof.RULED_OUT, found['summary'])

    def test_c2_same_for_a_kev_after_correlation(self):
        sub = self.host('www.example.com', '1.24.0', '192.0.2.10')
        p = Port.objects.create(number=8443, service_name='https', product='nginx', version='', state='open', protocol='tcp', cpe='cpe:/a:nginx:nginx')
        sub.ip_addresses.first().ports.add(p)
        self.correlate()
        found = {h['host']: h for h in proof.cve_path(self.cve, self.project.pk)['hosts']}['www.example.com']
        self.assertNotEqual(found['state'], proof.RULED_OUT, found['summary'])


class Proven(Base):
    def test_d1_openvas_package_check_is_a_version_read(self):
        m = self.match(self.host('www.example.com', '1.18.0', '192.0.2.10'), template_result='vulnerable', template_id='openvas:1.3.6.1.4.1.25623.1.1.1',
                       template_tested_at=timezone.now(), evidence={'source': 'openvas', 'qod': 97, 'qod_type': 'package'})
        CVEMatch.objects.filter(pk=m.pk).update(source='openvas')
        found = self.decide(m)
        self.assertNotEqual(found['state'], proof.PROVEN, (found['proof'] or {}).get('why'))

    def test_d2_openvas_through_the_real_import(self):
        from cveFeed import openvas_scan
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        item = {'oid': '1.3.6.1.4.1.25623.1.1.12', 'name': 'nginx: Security Advisory (USN-1)', 'family': 'Ubuntu Local Security Checks', 'port': 'general/tcp', 'port_number': 0,
                'severity': 7.5, 'threat': 'High', 'qod': 97, 'qod_type': 'package', 'result': 'Vulnerable package: nginx\nInstalled version: nginx-1.18.0-0ubuntu1\nFixed version: >=nginx-1.18.0-0ubuntu1.2',
                'summary': '', 'insight': '', 'impact': '', 'affected': '', 'solution': '', 'solution_type': '', 'cvss_vector': '', 'cves': [self.cve.cve_id], 'urls': []}
        openvas_scan.record_observations(self.project.pk, self.domain.pk, sub.name, [item], True)
        openvas_scan.apply_observations(sub)
        m = CVEMatch.objects.get(source='openvas')
        found = self.decide(m)
        self.assertNotEqual(found['state'], proof.PROVEN, (found['proof'] or {}).get('why'))

    def test_d3_a_hit_on_an_address_the_host_left(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        m = self.match(sub, template_result='vulnerable', template_id='cve-2099-7001', template_tested_at=timezone.now() - timedelta(days=60))
        new = IpAddress.objects.create(address='198.51.100.9')
        sub.ip_addresses.set([new])
        found = self.decide(m)
        text = str(found)
        self.assertTrue(found['state'] != proof.PROVEN or '192.0.2.10' in text or 'moved' in text, text)


class Unprovable(Base):
    def test_e1_installed_read_only_check_and_a_record_that_says_not_remote(self):
        CVEDetection.objects.create(cve_entry=self.cve, strategy={'remote_checks': [], 'validation': {'remote_determinable': 'no', 'attack_vector': 'physical'}})
        cve = CVEEntry.objects.get(pk=self.cve.pk)
        self.assertTrue(templategen.not_remote_reason(cve))
        m = self.match(self.host('www.example.com', '1.18.0', '192.0.2.10'))
        template = ('nuclei-templates:http/cves/2021/CVE-2021-26085.yaml', '')
        self.assertEqual(check_outcome.of(cve, template)['code'], 'exists')
        found = self.decide(m, template)
        self.assertNotIn('No check from outside can decide it', found['summary'])


class Place(Base):
    def test_f1_ranges(self):
        for cve, v in (('CVE-2024-3400', '10.2.9 to 10.2.9-h1'), ('CVE-2023-4966', '13.1-49.13 or 13.1-49.15')):
            with self.subTest(v):
                self.assertIsNone(outside_checks.place(cve, v))
