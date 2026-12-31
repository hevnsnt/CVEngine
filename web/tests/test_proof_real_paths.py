"""The same rules through the real validation, correlation, list, gate and upgrade step."""
import io
import json
from pathlib import Path
from unittest import mock

from django.contrib.auth.models import User
from django.core.management import call_command
from django.utils import timezone

from agentapi import services as svc
from cveFeed import check_outcome, correlation, fp_rules, hot_validation, outside_checks, proof, tasks, templatefixture, templategen, validation, validation_gate
from cveFeed.models import AgentActivity, CVEDetection, CVEEntry, CVEMatch, FindingComment, Triage
from startScan.models import CveId, IpAddress, Port, Vulnerability
from tests.test_proof_path import Base, exchange


class Flow(Base):
    def setUp(self):
        super().setUp()
        self.cve.kev = True
        self.cve.save()
        self.ctx = svc.Ctx(user=User.objects.create_superuser('root', password='x'))

    def correlate(self):
        with mock.patch('cveFeed.triage.run_triage', return_value={'asked': 0}):
            tasks.correlate_cve_rows([self.cve])

    def validate(self, row, answer):
        self.planned = []

        def run(check):
            self.planned.append((check['kind'], check['target']))
            return answer(check)
        validation.run_validation(self.project.pk, [row.pk], runners={k: run for k in validation.CHECK_KINDS}, template_for=lambda _c: ('', 'no template covers this CVE'))

    def two(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        p = Port.objects.create(number=8443, service_name='https', product='nginx', version='1.24.0', state='open', protocol='tcp', cpe='cpe:/a:nginx:nginx:1.24.0')
        sub.ip_addresses.first().ports.add(p)
        self.correlate()
        m = CVEMatch.objects.get(subdomain=sub, cve_entry=self.cve)
        (row,) = self.track(m)
        return m, row

    def by_port(self, check):
        v = '1.24.0' if '8443' in check['target'] else '1.18.0'
        return {'status': 'observed', 'summary': f'nginx {v} on {check["target"]}', 'observed': {'product': 'nginx', 'version': v}}

    def test_b3_real_validation_of_a_host_with_an_affected_and_a_fixed_port(self):
        m, row = self.two()
        self.validate(row, self.by_port)
        row.refresh_from_db()
        found = self.decide(m)
        self.assertNotEqual(found['state'], proof.RULED_OUT, (self.planned, [(s['target'], s['result']) for s in row.validation_steps], found['summary']))

    def test_b4_the_same_match_is_then_closed_as_not_reproduced(self):
        m, row = self.two()
        self.validate(row, self.by_port)
        fp_rules.apply_ids([m.pk])
        m.refresh_from_db()
        self.assertEqual(m.remediation_status, 'open', m.remediation_note)

    def test_b5_badge_and_filter_agree(self):
        m, row = self.two()
        self.validate(row, self.by_port)
        state = self.decide(m)['state']
        ids = {n: set(CVEMatch.objects.filter(proof.facet_q(n)).values_list('pk', flat=True)) for n in proof.FACETS}
        want = {'proven': 'proven', 'ruled_out': 'ruled_out'}.get(state, 'might_be_affected')
        self.assertIn(m.pk, ids[want], (state, ids))

    def test_d4_host_moved_to_a_new_address_after_the_hit(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        self.correlate()
        m = CVEMatch.objects.get(subdomain=sub, cve_entry=self.cve)
        (row,) = self.track(m)

        def run(check):
            if check['kind'] != 'nuclei_template':
                return {'status': 'no_match', 'summary': 'nothing'}
            hit = exchange('www.example.com')
            return {'status': 'hit', 'summary': 'matched', 'outcome': {'host': 'www.example.com', 'vulnerable': True, 'hit': hit},
                    'evidence': {'request': hit['request'], 'response': hit['response'], 'matched_at': hit['matched-at']}}
        validation.run_validation(self.project.pk, [row.pk], runners={k: run for k in validation.CHECK_KINDS}, template_for=lambda _c: ('/t/cve-2099-7001.yaml', ''))
        self.assertEqual(self.decide(m)['state'], proof.PROVEN)
        new = IpAddress.objects.create(address='198.51.100.9')
        new.ports.add(Port.objects.create(number=443, service_name='https', product='Apache httpd', version='2.4.62', state='open', protocol='tcp', cpe=''))
        sub.ip_addresses.set([new])  # another machine answers for the name now, and it does not run nginx
        self.correlate()
        found = self.decide(m)
        self.assertTrue(found['state'] != proof.PROVEN or '192.0.2.10' in str(found), found['summary'])

    def test_g1_fortiproxy_is_not_fortios(self):
        self.assertIsNone(outside_checks.place('CVE-2024-55591', '7.0.18', 'FortiProxy'))

    def test_g1b_fortiproxy_through_the_matcher(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2024-55591', cvss=9.8, kev=True, published_at=timezone.now(), affected=[{'vendor': 'Fortinet', 'product': 'FortiProxy', 'ranges': []}])
        index, by_id = correlation.build_product_index([cve]), {cve.id: cve}
        got = [r for _c, _p, r in correlation._match_candidates('FortiProxy', correlation.parse_version('7.0.18'), correlation._norm('FortiProxy'), index, by_id, raw='7.0.18')]
        self.assertEqual(got, [None])

    def test_g2_an_ordinary_404_of_2_4_49_is_not_the_flaw(self):
        page = {'status': 404, 'headers': {'Server': 'Apache/2.4.49 (Unix)', 'Content-Type': 'text/html; charset=iso-8859-1'},
                'body': '<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>'}
        for cve in ('CVE-2021-41773', 'CVE-2021-42013'):
            with self.subTest(cve):
                self.assertFalse(templatefixture.matches(outside_checks.templates()[cve]['yaml'], page))

    def test_e2_installed_read_only_check_and_a_local_vector_record(self):
        CVEDetection.objects.create(cve_entry=self.cve, strategy={'remote_checks': [], 'validation': {'remote_determinable': 'no', 'attack_vector': 'local'}})
        cve = CVEEntry.objects.get(pk=self.cve.pk)
        template = (templategen.INSTALLED_PREFIX + 'http/cves/2021/CVE-2021-26085.yaml', '')
        self.assertEqual(check_outcome.of(cve, template)['code'], 'exists')
        found = self.decide(self.match(self.host('www.example.com', '1.18.0', '192.0.2.10')), template)
        self.assertNotIn('No check from outside can decide it', found['summary'])

    def test_e3_38475_outcome_and_decision_agree(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2024-38475', cvss=9.1, kev=True, affected=[], published_at=timezone.now())
        m = self.match(self.host('www.example.com', '2.4.50', '192.0.2.10'), cve=cve, version='2.4.50')
        CVEMatch.objects.filter(pk=m.pk).update(matched_product='Apache HTTP Server')
        template = validation.resolve_template('CVE-2024-38475')
        self.assertTrue(template[0], template)
        out, found = check_outcome.of(cve, template), self.decide(m, template)
        self.assertFalse(out['code'] == 'exists' and 'cannot be proven from outside' in found['summary'], (out, found['summary']))

    def test_e4_ai_not_affected_is_left_undecided_for_ever(self):
        m = self.match(self.host('www.example.com', '1.18.0', '192.0.2.10'), ai_verdict='not_affected', ai_reason='The model thinks the module is off.')
        self.track(m)
        CVEMatch.objects.filter(pk=m.pk).update(ai_verdict='not_affected', ai_reason='The model thinks the module is off.')
        found = self.decide(m, ('/t/cve-2099-7001.yaml', ''))
        self.assertEqual((found['state'], found['check']['by']), (proof.NEEDS_FACT, 'cvengine'))
        self.assertTrue(hot_validation._proof_rows(hot_validation.PROOF_KEV).filter(match=m).exists(), 'the page promises a check on a Sentinel; the queue leaves the match out')

    # ---- lists

    def ids(self, **p):
        return [r['id'] for r in svc.list_findings(self.ctx, 'proof', {'type': 'cve', **p})['results']]

    def test_h1_kev_with_no_version_is_in_the_default_view(self):
        self.host('www.example.com', '', '192.0.2.10')
        m = self.match(self.host('two.example.com', '', '192.0.2.11'), version='', in_range=None, confidence=0.4)
        self.track(m)
        self.assertIn(m.pk, self.ids())

    def test_h2_kev_with_no_range_is_in_the_default_view(self):
        m = self.match(self.host('two.example.com', '1.18.0', '192.0.2.11'), version='1.18.0', in_range=None, confidence=0.4, evidence={'unbounded': True, 'range': {}})
        self.track(m)
        self.assertIn(m.pk, self.ids())

    def test_h3_kev_in_range_whose_check_missed_stays_in_the_default_view(self):
        m = self.match(self.host('two.example.com', '1.18.0', '192.0.2.11'), template_result='no_match', template_id='cve-2099-7001', template_tested_at=timezone.now())
        self.track(m)
        fp_rules.apply_ids([m.pk])
        found = self.decide(m, ('/t/cve-2099-7001.yaml', ''))
        self.assertIn('rules nothing out', found['summary'])
        self.assertIn(m.pk, self.ids(), CVEMatch.objects.get(pk=m.pk).remediation_note)

    def test_h4_the_three_states_add_up(self):
        a = self.match(self.host('a.example.com', '1.18.0', '192.0.2.21'))
        self.match(self.host('b.example.com', '1.18.0', '192.0.2.22'), version='', in_range=None)
        self.match(self.host('c.example.com', '1.18.0', '192.0.2.23'), template_result='vulnerable')
        self.match(self.host('d.example.com', '1.18.0', '192.0.2.24'), distro_status='patched')
        self.match(self.host('e.example.com', '1.24.0', '192.0.2.25'), version='1.24.0', in_range=False)
        self.track(a)  # the others have no Triage row
        n = {name: CVEMatch.objects.filter(proof.facet_q(name)).count() for name in proof.FACETS}
        self.assertEqual((sum(n.values()), n), (5, {'proven': 1, 'might_be_affected': 2, 'ruled_out': 2}))

    def test_h5_a_flaw_a_scanner_showed_is_not_below_undecided_matches(self):
        for n in range(3):
            self.track(self.match(self.host(f'k{n}.example.com', '1.18.0', f'192.0.2.{30 + n}')))
        sub = self.host('rce.example.com', '', '192.0.2.40')
        v = Vulnerability.objects.create(name='Remote code execution shown', severity=4, source='nuclei', subdomain=sub, target_domain=self.domain, open_status=True,
                                         scan_history=self.scan, discovered_date=timezone.now(), request='GET / HTTP/1.1', response='uid=0(root)')
        rows = svc.list_findings(self.ctx, 'proof', {'status': 'all'})['results']
        self.assertEqual((rows[0]['type'], rows[0]['id']), ('scanner', v.pk), [(r['type'], r['title'], r['heat']) for r in rows])

    # ---- gate

    def test_i1_a_project_held_whole_says_so(self):
        m = self.match(self.host('www.example.com', '1.18.0', '192.0.2.10'))
        self.track(m)
        before = AgentActivity.objects.count()
        with mock.patch('cveFeed.exclusions.address_networks', side_effect=RuntimeError('down')), mock.patch('cveFeed.hot_validation._backfill_projects', return_value=0):
            stats = hot_validation.sweep()
        self.assertGreaterEqual(stats['held'], 1)
        detail = svc.finding_detail(self.ctx, 'proof', 'match', m.pk)
        said = AgentActivity.objects.count() > before or 'held' in json.dumps(detail['validation'], default=str) or 'do-not-scan' in json.dumps(detail, default=str)
        self.assertTrue(said, detail['validation']['automatic'])

    def test_i2_letter_case_does_not_hold_a_host_in_scope(self):
        sub = self.host('WWW.example.com', '1.18.0', '192.0.2.10')
        self.assertEqual(validation_gate.refusals(self.project.pk, [sub.name]), {})

    def test_i3_a_host_that_left_the_excluded_range_is_held_as_long_as_the_dispatch_guard_holds_it(self):
        """The rule of the do-not-scan list reads every stored address of a name, those of earlier scans too, and the guard that sends work asks the same
        rule. A gate that let the host through would queue a job the guard refuses, over and over. Which addresses the rule reads is the owner's choice."""
        from cveFeed import exclusions
        from cveFeed.models import ExcludedAddress
        from startScan.models import ScanHistory, Subdomain
        self.host('www.example.com', '1.18.0', '192.0.2.10')
        ExcludedAddress.objects.create(org=self.org, cidr='192.0.2.0/28')
        exclusions.forget()
        self.assertTrue(validation_gate.refusals(self.project.pk, ['www.example.com']))
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        self.host('www.example.com', '1.18.0', '198.51.100.20')
        self.assertEqual(Subdomain.objects.filter(name='www.example.com').count(), 2)
        self.assertTrue(exclusions.address_refusals(self.project.pk, ['www.example.com']))
        self.assertEqual(validation_gate.refusals(self.project.pk, ['www.example.com']), {'www.example.com': validation_gate.ADDRESS})


class Upgrade(Base):
    def stored(self, cve_id, template_id, **vuln):
        cve = CVEEntry.objects.create(cve_id=cve_id, cvss=9.8, kev=True, affected=[], published_at=timezone.now())
        sub = self.host('www.example.com', '', '192.0.2.10')
        m = self.match(sub, cve=cve, template_result='vulnerable', template_id=template_id, template_tested_at=timezone.now())
        v = Vulnerability.objects.create(name=cve_id, severity=4, source='nuclei-cve', subdomain=sub, target_domain=self.domain, template_id=template_id, open_status=True,
                                         scan_history=self.scan, discovered_date=timezone.now(), request='POST /x HTTP/1.1', response='HTTP/1.1 500\r\n\r\nx', **vuln)
        v.cve_ids.add(CveId.objects.create(name=cve_id))
        self.track(m)
        return m, v

    def run_it(self):
        out = io.StringIO()
        call_command('recheck_installed_version_hits', '--apply', stdout=out)
        return out.getvalue()

    def test_j1_a_finding_a_person_took_is_not_closed(self):
        user = User.objects.create_user('ann')
        _m, v = self.stored('CVE-2023-45648', 'CVE-2023-45648', assignee=user)
        FindingComment.objects.create(project=self.project, finding_kind='vulnerability', finding_id=v.pk, author=user, text='I am on it')
        self.run_it()
        v.refresh_from_db()
        self.assertEqual(v.remediation_status, 'open', v.remediation_note)

    def test_j2_a_check_tagged_passive_that_reads_behaviour_is_not_a_version_read(self):
        # CVE-2026-93616 (Check Point, KEV): the text holds no version; it matches when the server does not refuse a character the fix refuses
        text = (Path(__file__).with_name('fixtures') / 'nuclei_templates' / 'CVE-2026-93616.yaml').read_text()
        self.assertNotIn('version', text.split('matchers:')[1])
        m, v = self.stored('CVE-2026-93616', 'CVE-2026-93616')
        self.run_it()
        v.refresh_from_db()
        m.refresh_from_db()
        self.assertEqual((m.template_result, v.remediation_status), ('vulnerable', 'open'), v.remediation_note)

    def test_j3_twice_is_the_same_as_once(self):
        m, v = self.stored('CVE-2023-45648', 'CVE-2023-45648')
        self.run_it()
        Vulnerability.objects.filter(pk=v.pk).update(remediation_status='open')  # a person reopens it
        row = Triage.objects.get(match=m)
        self.assertIn('corrected 0', self.run_it())
        v.refresh_from_db()
        self.assertEqual(v.remediation_status, 'open')
        self.assertEqual(Triage.objects.get(match=m).pk, row.pk)

    def test_j4_proof_of_another_check_on_the_same_match_survives(self):
        m, _v = self.stored('CVE-2023-45648', 'CVE-2023-45648')
        Triage.objects.filter(match=m).update(validation_status='hit', validation_steps=[{'kind': 'nuclei_template', 'result': 'hit', 'target': 'www.example.com', 'ran_at': timezone.now().isoformat(),
                                              'label': 'cve-2023-45648-ai', 'display': 'nuclei -t cve-2023-45648-ai', 'summary': 'smuggled answer seen'}],
                                              validation_evidence={'nuclei_template': {'check_id': 'cve-2023-45648-ai', 'request': 'GET /', 'response': 'second answer'}})
        self.assertEqual(self.decide(m)['proof']['check']['id'], 'cve-2023-45648-ai')
        self.run_it()
        self.assertEqual(self.decide(m)['state'], proof.PROVEN)
