"""Reviewer, second pass, part 1: proven, ruled out and closed. New variations of review D's blockers. A FAIL is a defect (E/review-D-2.md)."""
import io
import json
import re
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.contrib.auth.models import User
from django.core.management import call_command
from django.utils import timezone

from agentapi import address_guard
from agentapi import services as svc
from cveFeed import ai_outcomes, check_outcome, exclusions, fp_rules, proof, report_csv, report_data, tasks, templategen, threat, validation, validation_gate
from cveFeed.models import CVEDetection, CVEEntry, CVEMatch, ExcludedAddress, Triage
from startScan.models import CveId, IpAddress, Port, ScanHistory, Vulnerability
from tests.test_proof_path import Base, exchange

TEXTS = json.loads(Path(__file__).with_suffix('.json').read_text(encoding='utf-8'))
ROOT = 'uid=0(root) gid=0(root) groups=0(root)'
SHOWN = {  # known exploited templates nobody judged (basis unread), and an answer only the flaw gives: the output of the command that was sent
    'CVE-2021-38647': f'HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\n\r\n<p:SCX_OperatingSystem_OUTPUT><p:ReturnValue>TRUE</p:ReturnValue><p:StdOut>{ROOT[:36]}</p:StdOut>',
    'CVE-2021-3129': f'HTTP/1.1 500 Internal Server Error\r\n\r\n{ROOT} Illuminate\\Foundation',
    'CVE-2024-3272': f'HTTP/1.1 200 OK\r\n\r\n{ROOT}<config><nas_sharing><auth_state>1</auth_state>',
    'CVE-2021-22986': f'HTTP/1.1 200 OK\r\n\r\n{{"command":"run","utilCmdArgs":"-c id","commandResult":"{ROOT}"}}',
}


def path_of(cve_id):
    return f'http/cves/{cve_id[4:8]}/{cve_id}.yaml'


class Unread(Base):
    """Blocker 7 (a real finding closed) and question 3 (proof called no proof)."""

    def stored(self, cve_id, response, n=0):
        cve = CVEEntry.objects.create(cve_id=cve_id, cvss=9.8, kev=True, affected=[], published_at=timezone.now())
        host = f'h{n}.example.com'
        sub = self.host(host, '', f'192.0.2.{20 + n}')
        m = self.match(sub, cve=cve, template_result='vulnerable', template_id=cve_id, template_tested_at=timezone.now())
        v = Vulnerability.objects.create(name=cve_id, severity=4, source='nuclei-cve', subdomain=sub, target_domain=self.domain, template_id=cve_id, open_status=True,
                                         scan_history=self.scan, discovered_date=timezone.now(), request=f'POST /x HTTP/1.1\r\nHost: {host}\r\n\r\nid', response=response)
        v.cve_ids.add(CveId.objects.create(name=cve_id))
        self.track(m)
        return m, v

    def test_a1_the_update_closes_a_finding_whose_answer_is_the_output_of_a_command(self):
        rows = [(c, *self.stored(c, answer, n)) for n, (c, answer) in enumerate(SHOWN.items())]
        call_command('recheck_installed_version_hits', '--apply', stdout=io.StringIO())
        for cve_id, _m, v in rows:
            with self.subTest(cve_id):
                v.refresh_from_db()
                self.assertEqual(v.remediation_status, 'open', v.remediation_note)

    def test_a2_a_new_hit_with_that_answer_is_proven_or_at_least_files_a_finding(self):
        for n, (cve_id, answer) in enumerate(SHOWN.items()):
            with self.subTest(cve_id):
                cve = CVEEntry.objects.create(cve_id=cve_id, cvss=9.8, kev=True, affected=[], published_at=timezone.now())
                host = f'n{n}.example.com'
                m = self.match(self.host(host, '', f'192.0.2.{70 + n}'), cve=cve)
                self.track(m)
                hit = {'host': host, 'matched-at': f'https://{host}/', 'template-id': cve_id, 'request': f'POST /x HTTP/1.1\r\nHost: {host}\r\n\r\nid', 'response': answer,
                       'info': {'name': cve_id, 'severity': 'critical'}, 'type': 'http'}
                with mock.patch.object(validation, 'installed_approval', return_value=({'sha256': 'a' * 64}, '')), \
                        mock.patch('agentapi.sentinel_dispatch.try_installed_template_test', return_value=([{'host': host, 'vulnerable': True, 'output': 'x', 'hit': hit}], TEXTS[path_of(cve_id)])):
                    out = templategen._run_on_scanner(templategen.INSTALLED_PREFIX + path_of(cve_id), [host], self.project.pk)
                templategen.record_outcomes(cve, out, project=self.project.pk, template_id=cve_id)
                found = self.decide(m)
                filed = Vulnerability.objects.filter(source='nuclei-cve', cve_ids__name=cve_id).exists()
                self.assertTrue(found['state'] == proof.PROVEN or filed, (out[0]['template_evidence'], found['state'], found['summary']))


class Callback(Base):
    def test_a3_a_hit_with_a_stored_callback_files_a_finding(self):
        """CVE-2024-21893: the host itself looked up the unique name that was sent. 112 of the 351 unread http templates match only on that."""
        cve_id = 'CVE-2024-21893'
        cve = CVEEntry.objects.create(cve_id=cve_id, cvss=9.8, kev=True, affected=[], published_at=timezone.now())
        m = self.match(self.host('vpn.example.com', '', '192.0.2.99'), cve=cve)
        self.track(m)
        hit = {'host': 'vpn.example.com', 'matched-at': 'https://vpn.example.com/dana-ws/saml20.ws', 'template-id': cve_id, 'request': 'POST /dana-ws/saml20.ws HTTP/1.1\r\nHost: vpn.example.com\r\n\r\nx',
               'response': 'HTTP/1.1 200 OK\r\n\r\n/dana-na/ WriteCSS', 'info': {'name': cve_id, 'severity': 'high'}, 'type': 'http',
               'interaction': {'protocol': 'dns', 'unique-id': 'abc', 'full-id': 'abc', 'raw-request': 'query', 'remote-address': '192.0.2.99', 'timestamp': timezone.now().isoformat()}}
        with mock.patch.object(validation, 'installed_approval', return_value=({'sha256': 'a' * 64}, '')), \
                mock.patch('agentapi.sentinel_dispatch.try_installed_template_test', return_value=([{'host': 'vpn.example.com', 'vulnerable': True, 'output': 'x', 'hit': hit}], TEXTS[path_of(cve_id)])):
            out = templategen._run_on_scanner(templategen.INSTALLED_PREFIX + path_of(cve_id), ['vpn.example.com'], self.project.pk)
        templategen.record_outcomes(cve, out, project=self.project.pk, template_id=cve_id)
        self.assertTrue(self.decide(m)['state'] == proof.PROVEN or Vulnerability.objects.filter(cve_ids__name=cve_id).exists(), (out[0]['template_evidence'], self.decide(m)['summary']))


class TwoAddresses(Base):
    """Blockers 4 and 5: the same port on two addresses of one host."""

    def setUp(self):
        super().setUp()
        self.cve.kev = True
        self.cve.save()

    def correlate(self):
        with mock.patch('cveFeed.triage.run_triage', return_value={'asked': 0}):
            tasks.correlate_cve_rows([self.cve])

    def two(self, second='1.24.0'):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        ip = IpAddress.objects.create(address='192.0.2.11')
        ip.ports.add(Port.objects.create(number=443, service_name='https', product='nginx', version=second, state='open', protocol='tcp', cpe=f'cpe:/a:nginx:nginx:{second}'))
        sub.ip_addresses.add(ip)
        self.correlate()
        m = CVEMatch.objects.get(subdomain=sub, cve_entry=self.cve)
        (row,) = self.track(m)
        return sub, m, row

    def test_b1_the_fixed_address_answers_the_validation(self):
        """The read is made on whichever address answers. Only the fixed one does here; the affected one is still in the inventory."""
        _sub, m, row = self.two()
        planned = []

        def run(check):
            planned.append((check['kind'], check['target'], check['params'].get('ip')))
            if check['kind'] == 'nuclei_template':
                return {'status': 'no_match', 'summary': 'nothing'}
            if '192.0.2.10' in (check['params'].get('ip'), check['target'].split(':')[0]):  # filtered: what nmap_sv reports for a port that does not answer
                return {'status': 'no_match', 'summary': 'port 443 was not open at the time of the check'}
            return {'status': 'observed', 'summary': f'nginx 1.24.0 on {check["target"]}', 'ip': '192.0.2.11', 'observed': {'product': 'nginx', 'version': '1.24.0'},
                    'versions': [{'product': 'nginx', 'version': '1.24.0'}]}
        validation.run_validation(self.project.pk, [row.pk], runners={k: run for k in validation.CHECK_KINDS}, template_for=lambda _c: ('', 'no template covers this CVE'))
        row.refresh_from_db()
        found = self.decide(m)
        self.assertNotEqual(found['state'], proof.RULED_OUT, ('match on', m.evidence.get('ip'), planned, [(s['target'], s.get('ip'), s['result']) for s in row.validation_steps], found['summary']))

    def test_b2_the_affected_address_stops_answering_and_the_other_is_fixed(self):
        sub, m, _row = self.two()
        self.assertEqual(m.evidence.get('ip') or '192.0.2.10', '192.0.2.10')
        Port.objects.filter(version='1.18.0').update(state='closed')  # as port_inventory writes a port that stopped answering: no version was read there
        self.correlate()
        m.refresh_from_db()
        found = self.decide(m)
        self.assertNotEqual(found['state'], proof.RULED_OUT, (m.ai_verdict, m.ai_reason))

    def test_b4_control_both_addresses_answer_and_one_is_affected(self):
        _sub, m, _row = self.two()
        self.assertEqual(self.decide(m)['state'], proof.NEEDS_FACT)

    def test_b3_the_matched_port_hides_its_version_and_another_is_fixed(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        self.correlate()
        m = CVEMatch.objects.get(subdomain=sub, cve_entry=self.cve)
        self.track(m)
        Port.objects.filter(version='1.18.0').update(version='', cpe='cpe:/a:nginx:nginx')
        sub.ip_addresses.first().ports.add(Port.objects.create(number=8443, service_name='https', product='nginx', version='1.24.0', state='open', protocol='tcp', cpe='cpe:/a:nginx:nginx:1.24.0'))
        self.correlate()
        m.refresh_from_db()
        self.assertNotEqual(self.decide(m)['state'], proof.RULED_OUT, (m.ai_verdict, m.ai_reason))


class Surfaces(Base):
    """Question 4: no reader says proven, confirmed or reproduced for a confirmation the proof rule refuses."""
    CLAIMS = re.compile(r'(?i)version proven: (template hit|a validation check reproduced it)|checks reproduced it|"confirmed": true|"state": "proven"|^"?Confirmed')

    def cases(self):
        moved = self.host('moved.example.com', '1.18.0', '192.0.2.30')
        a = self.match(moved, template_result='vulnerable', template_id='cve-2099-7001', template_tested_at=timezone.now())
        moved.ip_addresses.set([IpAddress.objects.create(address='198.51.100.30')])
        cve = CVEEntry.objects.create(cve_id='CVE-2020-2551', cvss=9.8, kev=True, affected=[], published_at=timezone.now())
        b = self.match(self.host('banner.example.com', '1.18.0', '192.0.2.31'), cve=cve, template_result='vulnerable', template_id='CVE-2020-2551', template_tested_at=timezone.now())
        c = self.match(self.host('kept.example.com', '1.18.0', '192.0.2.32'))
        self.track(a, b, c)
        Triage.objects.filter(match=c).update(validation_status='hit', validated_at=timezone.now(), validation_steps=[
            {'kind': 'nuclei_template', 'result': 'hit', 'target': 'kept.example.com', 'ran_at': timezone.now().isoformat(), 'label': 'x', 'display': 'nuclei', 'summary': 'matched'}],
            validation_evidence={'nuclei_template': {'check_id': 'CVE-2020-2551', 'request': 'GET /'}})
        return {'host moved': a, 'banner template': b, 'answer not kept': c}

    def test_c1_every_reader(self):
        self.cve.kev = True
        self.cve.save()
        ctx = svc.Ctx(user=User.objects.create_superuser('root', password='x'))
        for name, m in self.cases().items():
            m = CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain__project', 'triage').get(pk=m.pk)
            self.assertEqual(proof.facet_of(m), 'might_be_affected', name)
            heat = threat.match_heat(m)
            m.heat_rank, m.sev = threat.HEAT_RANK[heat], 4
            row = next(r for r in svc.list_findings(ctx, 'proof', {'type': 'cve', 'status': 'all', 'page_size': 100})['results'] if r['id'] == m.pk)
            detail = svc.finding_detail(ctx, 'proof', 'match', m.pk)
            read = {'report entry': {k: v for k, v in report_data._match_entry(m, heat).items() if k in ('basis', 'confirmed', 'heat_reason', 'evidence')},
                    'csv': report_csv._entry('cve', m, 'https://x')['Basis'], 'heat reason': threat.heat_reason(m, heat),
                    'list': {k: row.get(k) for k in ('proof', 'heat_reason', 'basis')}, 'detail': {k: detail.get(k) for k in ('proof', 'how_found', 'heat_reason')},
                    'reviewer': __import__('cveFeed.reviewer', fromlist=['proof']).proof('cve_match', m.triage, m)}
            for where, value in read.items():
                said = json.dumps(value, default=str)
                with self.subTest(name, where=where):
                    self.assertIsNone(self.CLAIMS.search(said), said[:400])

    def test_c3_the_emergency_email(self):
        from cveFeed import emergency_rule
        self.cve.kev = True
        self.cve.save()
        for name, m in self.cases().items():
            with self.subTest(name):
                self.assertEqual(emergency_rule.items([self.project.pk], matches=[m.pk])[0], {})

    def test_c4_a_sweep_finding_of_a_banner_template_is_no_emergency(self):
        """The weekly pass files the same version-page match as a scanner finding (startScan.Vulnerability)."""
        from cveFeed import emergency_rule
        cve = CVEEntry.objects.create(cve_id='CVE-2020-2551', cvss=9.8, kev=True, affected=[], published_at=timezone.now())
        for n, source in enumerate(('nuclei', 'nuclei-cve')):
            sub = self.host(f's{n}.example.com', '1.18.0', f'192.0.2.{90 + n}')
            v = Vulnerability.objects.create(name=cve.cve_id, severity=4, source=source, subdomain=sub, target_domain=self.domain, template_id=cve.cve_id, open_status=True,
                                             scan_history=self.scan, discovered_date=timezone.now(), request='GET /', response='HTTP/1.1 200 OK WebLogic 12.2.1.3')
            v.cve_ids.add(CveId.objects.get_or_create(name=cve.cve_id)[0])
            with self.subTest(source):
                self.assertEqual(emergency_rule.items([self.project.pk], vulnerabilities=[v.pk])[0], {})

    def test_c5_situations_says_nothing_is_proven_by_a_sweep_match_of_a_banner_template(self):
        """Overview, Situations and the weekly email rank by situations.finding_tier. The CVE page reads the same template as no proof."""
        from cveFeed import situations, template_proof
        cve = CVEEntry.objects.create(cve_id='CVE-2020-2551', cvss=9.8, kev=True, affected=[], published_at=timezone.now())
        self.assertIn(cve.cve_id, template_proof.never_proof_ids())
        sub = self.host('sweep.example.com', '1.18.0', '192.0.2.95')
        v = Vulnerability.objects.create(name=cve.cve_id, severity=4, source='nuclei', subdomain=sub, target_domain=self.domain, template_id=cve.cve_id, open_status=True,
                                         scan_history=self.scan, discovered_date=timezone.now(), request='GET /', response='HTTP/1.1 200 OK WebLogic 12.2.1.3')
        v.cve_ids.add(CveId.objects.create(name=cve.cve_id))
        said = json.dumps(situations.listing([self.project.pk]), default=str)
        self.assertIn('sweep.example.com', said)
        self.assertIsNone(re.search(r'Proven: |A check reproduced', said), re.findall(r'(?:Proven: |A check reproduced)[^"]{0,120}', said)[:3])

    def test_c2_the_ai_outcome_numbers_count_no_ruled_out_the_proof_rule_does_not(self):
        m = self.match(self.host('www.example.com', '1.18.0', '192.0.2.10'), finding_key='one')
        self.track(m)
        ai_outcomes.settle(self.project.pk)
        CVEMatch.objects.filter(pk=m.pk).update(remediation_status='false_positive', remediation_note='Closed automatically: banner came from the CDN edge. x')
        self.assertEqual(self.decide(m)['state'], proof.NEEDS_FACT)
        self.assertEqual(ai_outcomes.settle(self.project.pk)['ruled_out'], 0, 'the finding page says Might be affected, the outcome number says ruled out')


class Reopen(Base):
    """Question 5."""

    def test_d1_opens_all_and_pages_and_mails_nobody(self):
        from cveFeed.models import AgentActivity, EmergencyAlert
        self.cve.kev = True
        self.cve.save()
        ids = []
        for n in range(40):
            m = self.match(self.host(f'h{n}.example.com', '1.18.0', f'192.0.2.{100 + n}'), template_result='no_match', template_id='cve-2099-7001', template_tested_at=timezone.now())
            ids.append(m.pk)
        self.track(*CVEMatch.objects.filter(pk__in=ids))
        CVEMatch.objects.filter(pk__in=ids).update(remediation_status='false_positive', remediation_note=fp_rules.PREFIX[fp_rules.NOT_REPRODUCED] + ' x')
        before = AgentActivity.objects.count()
        with mock.patch('cveFeed.notify._send') as sent, mock.patch('cveFeed.mailer.send', create=True) as mailed, self.captureOnCommitCallbacks(execute=True):
            out = io.StringIO()
            call_command('reopen_missed_checks', '--apply', stdout=out)
        self.assertIn('opened 40', out.getvalue())
        self.assertEqual(CVEMatch.objects.filter(pk__in=ids, remediation_status='open').count(), 40)
        sent.assert_not_called()
        mailed.assert_not_called()
        self.assertEqual(EmergencyAlert.objects.count(), 0)
        self.assertLessEqual(AgentActivity.objects.count() - before, 1)


class Disputed(Base):
    def test_e1_a_network_vector_with_an_installed_read_only_check(self):
        """The disputed test without its precondition: do the outcome and the decision agree?"""
        CVEDetection.objects.create(cve_entry=self.cve, strategy={'remote_checks': [], 'validation': {'remote_determinable': 'no', 'attack_vector': 'network'}})
        cve = CVEEntry.objects.get(pk=self.cve.pk)
        m = self.match(self.host('www.example.com', '1.18.0', '192.0.2.10'))
        template = ('nuclei-templates:http/cves/2021/CVE-2021-26085.yaml', '')
        self.assertEqual(check_outcome.of(cve, template)['code'], 'exists')
        self.assertNotIn('No check from outside can decide it', self.decide(m, template)['summary'])

    def left(self, days=0):
        """A host whose old scan row still has an address on the do-not-scan list and whose newest row has none."""
        self.host('www.example.com', '1.18.0', '192.0.2.10')
        ExcludedAddress.objects.create(org=self.org, cidr='192.0.2.0/28')
        exclusions.forget()
        old = self.scan
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        self.host('www.example.com', '1.18.0', '198.51.100.20')
        return old

    def test_e2_both_guards_refuse_a_host_that_still_has_a_listed_address(self):
        self.left()
        self.assertEqual(validation_gate.refusals(self.project.pk, ['www.example.com']), {})
        self.assertNotIn('www.example.com', exclusions.excluded_names(self.project.pk))
        IpAddress.objects.get(address='198.51.100.20').ip_addresses.get().ip_addresses.add(IpAddress.objects.create(address='192.0.2.11'))
        self.assertTrue(validation_gate.refusals(self.project.pk, ['www.example.com']))
        self.assertTrue(address_guard.task_refusals(self.project, 'nmap_verify', {'targets': ['www.example.com']}))
        self.assertIn('www.example.com', exclusions.excluded_names(self.project.pk))

    def test_e5_a_scan_still_running_does_not_free_the_host(self):
        self.left()
        self.scan.scan_status = 1
        self.scan.save()
        self.assertTrue(address_guard.task_refusals(self.project, 'nmap', {'targets': ['www.example.com']}))
        self.assertIn('www.example.com', exclusions.excluded_names(self.project.pk))

    def test_e3_such_a_host_is_scanned_again(self):
        """No scan of any kind reaches it while the old row exists (CVENGINE_SCAN_HISTORY_RETENTION_DAYS, 180 by default)."""
        self.left()
        self.assertEqual(validation_gate.current_ips(self.project.pk, 'www.example.com'), ({'198.51.100.20'}, False))
        self.assertEqual(address_guard.task_refusals(self.project, 'nmap', {'targets': ['www.example.com']}), {}, 'its only address now is not on the list')

    def test_e4_it_is_free_once_the_old_scan_is_deleted(self):
        self.left().delete()
        self.assertEqual(validation_gate.refusals(self.project.pk, ['www.example.com']), {})


class Moved(Base):
    """Blocker 3, other ways to move."""

    def hit(self, sub, **kw):
        return self.match(sub, template_result='vulnerable', template_id='cve-2099-7001', template_tested_at=timezone.now(), **kw)

    def test_f2_one_of_two_addresses_is_left(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        m = self.hit(sub)
        sub.ip_addresses.add(IpAddress.objects.create(address='198.51.100.9'))
        self.assertEqual(self.decide(m)['state'], proof.PROVEN)
        sub.ip_addresses.remove(IpAddress.objects.get(address='192.0.2.10'))
        self.assertNotEqual(self.decide(m)['state'], proof.PROVEN)

    def test_f3_a_new_scan_row_of_the_moved_host(self):
        m = self.hit(self.host('www.example.com', '1.18.0', '192.0.2.10'))
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        self.host('www.example.com', '1.18.0', '198.51.100.20')
        path = proof.cve_path(self.cve, self.project.pk)
        self.assertEqual(path['proven'], 0, path['hosts'])


class OpenVas(Base):
    """Blocker 2, other types."""

    def test_g1_only_a_test_that_saw_the_flaw(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        for qod_type, qod, want in (('package', 97, False), ('registry', 97, False), ('remote_banner', 80, False), ('remote_active', 95, False), ('remote_app', 98, False),
                                    ('executable_version', 80, False), ('exploit', 100, True), ('remote_vul', 99, True), ('', 97, False)):
            with self.subTest(qod_type or 'no type', qod=qod):
                m = self.match(sub, template_result='vulnerable', template_id='openvas:1.3.6.1', template_tested_at=timezone.now(), evidence={'qod_type': qod_type, 'qod': qod})
                self.assertEqual(proof.facet_of(m) == 'proven', want)
                m.delete()


class Survey(Base):
    """Blocker 6, other mixes."""

    def test_h1_hidden_beats_fixed_whatever_the_order(self):
        self.cve.kev = True
        self.cve.save()
        for n, versions in enumerate((('1.24.0', '', '1.24.0'), ('', '1.24.0', '1.26.0'), ('1.24.0', '1.26.0', ''))):
            sub = self.host(f'h{n}.example.com', versions[0], f'192.0.2.{40 + n}')
            for k, v in enumerate(versions[1:]):
                sub.ip_addresses.first().ports.add(Port.objects.create(number=8440 + k, service_name='https', product='nginx', version=v, state='open', protocol='tcp', cpe='cpe:/a:nginx:nginx' + (f':{v}' if v else '')))
        found = {h['host']: h['state'] for h in proof.cve_path(self.cve, self.project.pk)['hosts']}
        self.assertEqual(len(found), 3)
        self.assertNotIn(proof.RULED_OUT, found.values(), found)


class Reading(Base):
    """Blocker 4: a reading of the matched port, older or newer than a second one that still reads the affected version."""

    def test_i1_the_affected_copy_was_read_before_the_match_was_made_again(self):
        m = self.match(self.host('www.example.com', '1.18.0', '192.0.2.10'))
        (row,) = self.track(m)
        now = timezone.now()

        def step(target, result, at):
            return {'kind': 'nmap_sv', 'target': target, 'result': result, 'ran_at': at.isoformat(), 'summary': 'x', 'ip': '192.0.2.10', 'label': 'x', 'display': 'x'}
        for steps, want in (([step('192.0.2.10:443', 'version_changed', now + timedelta(minutes=5)), step('192.0.2.10:8443', 'reaffirmed', now - timedelta(days=30))], False),
                            ([step('192.0.2.10:443', 'version_changed', now + timedelta(minutes=5))], True),
                            ([step('192.0.2.10:443', 'version_changed', now - timedelta(days=1))], False),
                            ([{**step('192.0.2.11:443', 'version_changed', now + timedelta(minutes=5)), 'ip': '192.0.2.11'}], False)):
            row.validation_steps = steps
            row.match = m
            proof.note_reading(row)
            row.save()
            with self.subTest([(s['target'], s['result']) for s in steps]):
                self.assertEqual(self.decide(m)['state'] == proof.RULED_OUT, want)


_ = exchange
