"""The checks from outside that ship with a release (cveFeed.outside_checks): each read is run on the answer of an affected and of a fixed host, each check
written here passes the same gates an AI-written one does, and proof.decide says what they can and cannot show (cveFeed.proof, cveFeed.check_outcome)."""
import datetime
import json
from email.utils import format_datetime
from unittest import mock

from django.core.cache import cache
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import (check_outcome, correlation, distro, edge_builds, outside_checks, probes, proof, templatefixture, templategen, templatevalidate, validation,
                     validation_plan, version_catalogue)
from cveFeed.models import AgentActivity, AIJob, CVEDetection, CVEEntry, CVEMatch, GeneratedTemplate, ReviewerSettings
from startScan.models import Port
from tests.test_proof_path import Base

BANK = outside_checks.bank()


# ----------------------------------------------------------------- the answer a host of a given build sends, per read

def tomcat(version):  # the end of the error page the tomcat 9.0.30 and 9.0.31 images send
    page = f'<h1>HTTP Status 404 – Not Found</h1><hr class="line" /><p><b>Type</b> Status Report</p><hr class="line" /><h3>Apache Tomcat/{version}</h3></body></html>'
    found = probes.apply_rules(probes.BY_ID['error-page'], [{'status': 404, 'headers': {}, 'body': page, 'url': 'http://www.example.com/x'}])
    return [o['version'] for o in found if o.get('product') == 'Apache Tomcat']


def httpd(version):
    page = f'<h1>Not Found</h1><hr>\n<address>Apache/{version} (Unix) Server at www.example.com Port 80</address>\n</body></html>'
    found = probes.apply_rules(probes.BY_ID['error-page'], [{'status': 404, 'headers': {}, 'body': page, 'url': 'http://www.example.com/x'}])
    return [o['version'] for o in found if o.get('product') == 'Apache HTTP Server']


def confluence(version):
    text = f'<?xml version="1.0" encoding="UTF-8"?><manifest><id>x</id><name>Wiki</name><typeId>confluence</typeId><version>{version}</version></manifest>'
    return [r['version'] for r in version_catalogue.read_applinks([{'status': 200, 'text': text}])]


def exchange(version):
    tool = {'status': 200, 'text': f'name="microsoft.exchange.ediscovery.exporttool.application" version="{version}"'}
    return [r['version'] for r in version_catalogue.read_exchange([None, tool])]


def netscaler(version):
    stamp = next(e['stamp'] for e in edge_builds.data()['tables']['netscaler_rdx_stamp']['entries'] if e['version'] == version)
    head = b'\x1f\x8b\x08\x08' + stamp.to_bytes(4, 'little') + b'\x00\x03rdx_en'
    return sorted({r['version'] for r in edge_builds.read_netscaler_gzip([{'status': 200, 'digest': {'head': head.hex()}}])})


def panos(day):
    when = format_datetime(datetime.datetime.fromisoformat(day + 'T08:00:00+00:00'), usegmt=True)
    answers = [{'status': 200, 'content_type': kind + ('png' if kind.endswith('/') else ''), 'headers': {'last-modified': when}} for _path, kind in edge_builds.PANOS_ASSETS]
    return [v for r in edge_builds.read_panos(answers) for v in r['range']['candidates']]


def openssh(version):
    return [distro.parse_distro('OpenSSH', version, '', (), f'SSH-2.0-OpenSSH_{version}')['upstream_version'] or version]


READERS = {'tomcat-build': tomcat, 'httpd-build': httpd, 'confluence-build': confluence, 'exchange-build': exchange, 'netscaler-build': netscaler, 'panos-build': panos,
           'openssh-banner': openssh}


class BankTests(SimpleTestCase):
    def test_every_entry_says_what_can_be_done(self):
        known = set(version_catalogue.BY_ID) | set(probes.BY_ID) | {'vsrc:ntlm'}
        self.assertGreaterEqual(len(BANK), 60)
        for cve_id, found in BANK.items():
            with self.subTest(cve_id):
                self.assertTrue(found['why'].endswith('.'))
                self.assertTrue(found['on_host']['text'])
                self.assertTrue(found['read'] or found['no_build'], 'a product whose build no answer states says why')
                self.assertLessEqual(set(found['sources']), known)
                self.assertFalse(found['installed'] and found['template'])
                for word in ('\u2014', '\u2013', ' -- '):
                    self.assertNotIn(word, json.dumps(found, ensure_ascii=False))

    def test_each_read_tells_a_fixed_host_and_never_calls_an_affected_one_proven(self):
        read = 0
        for cve_id, found in BANK.items():
            if not found.get('fixtures'):
                continue
            with self.subTest(cve_id):
                reader = READERS[found['read']]
                affected, fixed = reader(found['fixtures']['vulnerable']), reader(found['fixtures']['fixed'])
                self.assertTrue(affected and fixed, 'the read finds the build in both answers')
                self.assertIn(None, [outside_checks.place(cve_id, v) for v in affected])
                self.assertEqual({outside_checks.place(cve_id, v) for v in fixed}, {False})
                read += 1
        self.assertGreaterEqual(read, 30)

    def test_a_build_that_cannot_be_placed_is_left_undecided(self):
        for version in ('', '9', '9.0', 'unknown', '4.1.40'):
            self.assertIsNone(outside_checks.place('CVE-2020-1938', version), version)
        self.assertIsNone(outside_checks.place('CVE-2021-41773', '2.4'))
        self.assertIsNone(outside_checks.place('CVE-2099-0001', '1.0'))
        self.assertIsNone(outside_checks.place('CVE-2024-38475', '2.4.37-65.module+el8'))  # a distribution may have ported the fix back
        self.assertIs(outside_checks.place('CVE-2023-4966', '13.1-49.15'), False)
        self.assertIsNone(outside_checks.place('CVE-2023-4966', '13.1-37.160'))  # the FIPS line has its own fix
        self.assertIs(outside_checks.place('CVE-2023-4966', '13.1-37.164'), False)

    def test_an_entry_speaks_for_its_own_product_only(self):
        self.assertIsNotNone(outside_checks.entry('CVE-2023-44487', 'nginx'))
        self.assertIsNone(outside_checks.entry('CVE-2023-44487', 'Apache Tomcat'))
        self.assertIsNone(outside_checks.entry('CVE-2021-41773', 'Apache Tomcat'))
        self.assertIsNotNone(outside_checks.entry('CVE-2021-41773', 'Apache httpd'))


class BankTemplateTests(SimpleTestCase):
    def test_every_check_written_here_passes_the_gates_and_tells_the_two_hosts_apart(self):
        rows = outside_checks.templates()
        self.assertEqual({c for c, e in BANK.items() if e['template']}, set(rows))
        for cve_id, row in rows.items():
            with self.subTest(cve_id):
                self.assertEqual(BANK[cve_id]['template'], row['id'])
                with mock.patch('cveFeed.request_rule.judged', return_value=True):
                    self.assertEqual(templategen.gate_problem(row['yaml'], cve_id), '')
                self.assertEqual(validation.readonly_problem(row['yaml']), '')
                affected, fixed = templatefixture.clean_fixture(row['vulnerable']), templatefixture.clean_fixture(row['not_affected'])
                self.assertTrue(templatefixture.matches(row['yaml'], affected))
                for answer in (fixed, templatefixture.BENIGN, templatefixture.NOT_FOUND):
                    self.assertFalse(templatefixture.matches(row['yaml'], answer))
                self.assertEqual(templategen.template_evidence(row['yaml']), templategen.BEHAVIOR_EVIDENCE)
                self.assertIn(row['basis'], ('live', 'published'))
                self.assertTrue(row['basis_text'])

    def test_none_runs_until_a_release_allows_it_and_the_finding_says_so(self):
        """All five climb a path, encode one or send a parameter. An AI wrote them, so none runs before a person has judged its text."""
        for cve_id, row in outside_checks.templates().items():
            with self.subTest(cve_id):
                self.assertIn('cvENGINE maintainers', templategen.gate_problem(row['yaml'], cve_id))
                self.assertFalse(outside_checks.can_prove(BANK[cve_id]))
                self.assertIn('only the cvENGINE maintainers can allow its exact text, in a release', BANK[cve_id]['why'])
                with mock.patch('cveFeed.request_rule.judged', return_value=True):
                    self.assertEqual(outside_checks.can_prove(BANK[cve_id]), cve_id != 'CVE-2020-5902')  # that one also needs the owner's switch

    def test_a_banner_alone_does_not_match(self):
        row = outside_checks.templates()['CVE-2021-41773']
        self.assertFalse(templatefixture.matches(row['yaml'], {**row['not_affected'], 'headers': {'Server': 'Apache/2.4.49 (Unix)'}}))  # the version, and the fixed answer
        self.assertFalse(templatefixture.matches(row['yaml'], {**row['vulnerable'], 'headers': {'Server': 'cdn'}}))  # another server's refusal


class DecideTests(Base):
    """What a finding says for a CVE of the bank."""

    def setUp(self):
        super().setUp()
        ReviewerSettings.objects.update_or_create(pk=1, defaults={'template_validation_enabled': False})  # these are about the switch turned off

    def entry(self, cve_id, product, version, in_range, name='www', **kw):
        cve = CVEEntry.objects.filter(cve_id=cve_id).first() or CVEEntry.objects.create(
            cve_id=cve_id, cvss=9.8, kev=True, affected=[{'vendor': 'v', 'product': product, 'ranges': []}], published_at=timezone.now())
        n = CVEMatch.objects.count()
        match = self.match(self.host(f'{name}{n}.example.com', '', f'192.0.2.{20 + n}'), version=version, in_range=in_range, cve=cve, **kw)
        CVEMatch.objects.filter(pk=match.pk).update(matched_product=product)
        match.refresh_from_db()
        return match

    def test_no_version_and_no_outside_check_says_so_and_names_the_command(self):
        match = self.entry('CVE-2022-1388', 'BIG-IP', '', None)
        for found in (self.decide(match), proof.decide(match, None, proof.LIGHT)):
            self.assertEqual((found['state'], found['check']['by'], found['check']['command']), (proof.NOT_FROM_OUTSIDE, 'host', 'tmsh show sys version'))
            self.assertIn('cannot be proven from outside', found['summary'])
            self.assertIn('POST', found['summary'])

    def test_a_product_whose_build_an_answer_states_is_asked_for_it(self):
        found = self.decide(self.entry('CVE-2023-4966', 'NetScaler ADC', '', None))
        self.assertEqual((found['state'], found['check']['by']), (proof.NEEDS_FACT, 'cvengine'))
        self.assertIn('language file', found['check']['text'])

    def test_in_range_is_never_proof_and_the_reason_is_exact(self):
        match = self.entry('CVE-2023-22518', 'Confluence', '8.5.2', True)
        for found in (self.decide(match), proof.decide(match, None, proof.LIGHT)):
            self.assertEqual(found['state'], proof.NOT_FROM_OUTSIDE)
            self.assertIn('not proof', found['summary'])
            self.assertIn('upload', found['summary'])
            self.assertIn('applinks', found['check']['command'])

    def test_every_known_exploited_flaw_of_the_measured_products_has_an_answer(self):
        for cve_id, product, command in (('CVE-2026-145705', 'Windows HTTP.sys', 'ver'), ('CVE-2025-53521', 'BIGIP', 'tmsh show sys version'),
                                         ('CVE-2026-142748', '.NET Framework', 'Get-HotFix')):
            found = self.decide(self.entry(cve_id, product, '', None, evidence={'windows_patch_unknown': True} if command == 'ver' else {}), ('', 'no template covers this CVE'))
            self.assertEqual(found['state'], proof.NOT_FROM_OUTSIDE, cve_id)
            self.assertIn(command, found['check']['command'])
            self.assertIn(BANK[cve_id]['why'], found['summary'])

    @mock.patch('cveFeed.request_rule.judged')
    def test_a_check_that_waits_for_the_setting_says_so(self, _judged):
        match = self.entry('CVE-2021-41773', 'Apache httpd', '2.4.49', True)
        self.assertEqual(proof.store_bank_drafts(), 1)
        self.assertEqual(proof.store_bank_drafts(), 0)
        row = GeneratedTemplate.objects.get()
        self.assertEqual((row.status, row.template_id, row.ai_model), ('draft', 'cve-2021-41773-bank', templategen.BANK_WRITER))
        found = self.decide(match)
        self.assertEqual((found['state'], found['check']['by']), (proof.NEEDS_FACT, 'setting'))
        self.assertIn('Only a person can turn it on', found['summary'])
        GeneratedTemplate.objects.update(status='invalid')
        self.assertEqual(proof.store_bank_drafts(), 0)  # refused once is not put back

    @mock.patch('cveFeed.request_rule.judged')
    def test_a_shipped_check_runs_nowhere_before_the_gates(self, _judged):
        self.entry('CVE-2021-41773', 'Apache httpd', '2.4.49', True)
        proof.store_bank_drafts()
        with mock.patch('agentapi.sentinel_dispatch.try_nuclei_validate') as sent:
            templatevalidate.run_pending()  # the setting is switched off
        sent.assert_not_called()
        self.assertEqual(GeneratedTemplate.objects.get().status, 'draft')
        self.assertEqual(validation.resolve_template('CVE-2021-41773')[0], '')

    def test_an_installed_read_only_check_is_asked_before_the_windows_update_level(self):
        match = self.entry('CVE-2015-1635', 'Windows HTTP.sys', '', None, evidence={'windows_patch_unknown': True})
        found = self.decide(match, ('/t/CVE-2015-1635.yaml', ''))
        self.assertEqual((found['state'], found['check']['by'], found['fact']['key']), (proof.NEEDS_FACT, 'cvengine', 'flaw'))
        CVEMatch.objects.filter(pk=match.pk).update(template_result='no_match')
        found = self.decide(match, ('/t/CVE-2015-1635.yaml', ''))
        self.assertEqual((found['state'], found['check']['command']), (proof.NOT_FROM_OUTSIDE, 'ver'))  # a miss rules nothing out

    def test_a_build_the_record_cannot_place_is_ruled_out_by_the_list_of_fixed_builds(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2023-4966', cvss=9.4, kev=True, published_at=timezone.now(),
                                      affected=[{'vendor': 'Citrix', 'product': 'NetScaler ADC', 'ranges': []}])
        index, by_id = correlation.build_product_index([cve]), {cve.id: cve}

        def placed(version):
            ver = correlation.parse_version(version)
            return [r for _c, _p, r in correlation._match_candidates('NetScaler ADC', ver, correlation._norm('NetScaler ADC'), index, by_id, raw=version)]
        self.assertEqual(placed('13.1-49.15'), [False])
        self.assertEqual(placed('13.1-49.13'), [None])  # an affected build stays undecided here

    def test_an_openssh_that_names_a_glibc_distribution_is_not_affected_by_the_musl_flaw(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2026-123158', cvss=8.1, kev=True, published_at=timezone.now(),
                                      affected=[{'vendor': 'OpenBSD', 'product': 'OpenSSH', 'ranges': [{'introduced': '0', 'fixed': '10.6p2'}]}])
        hosts = {'ubuntu.example.com': ('8.9p1 Ubuntu 3ubuntu0.6', 'ubuntu'), 'plain.example.com': ('9.9', '')}
        index, by_id, rows = correlation.build_product_index([cve]), {cve.id: cve}, {}
        for n, (name, (version, family)) in enumerate(hosts.items()):
            sub = self.host(name, '', f'192.0.2.{60 + n}')
            Port.objects.filter(ports__ip_addresses=sub).update(product='OpenSSH', version=version, distro=family, number=22, cpe='')
            info = correlation.port_distro(Port.objects.get(ports__ip_addresses=sub))
            rows[name] = []
            correlation._record_matches(sub, 'OpenSSH', version, 'openssh', 'port', index, by_id, 0.1, None, rows=rows[name], distro=info)
        self.assertEqual(rows['ubuntu.example.com'], [])
        self.assertEqual([r['version_in_range'] for r in rows['plain.example.com']], [True])  # no distribution named: still to be decided
        states = {h['host']: h for h in proof.cve_path(cve, self.project.pk)['hosts']}
        self.assertEqual(states['ubuntu.example.com']['state'], proof.RULED_OUT)
        self.assertIn('musl', states['ubuntu.example.com']['summary'])

    def test_a_guess_from_the_rest_of_the_host_rules_nothing_out(self):
        for guess in ({'distro': 'ubuntu', 'hint': True}, {'distro': 'ubuntu', 'basis': 'host'}, {'distro': 'alpine'}, {}, None):
            self.assertEqual(outside_checks.elsewhere('CVE-2026-123158', guess), '')


class OutcomeTests(Base):
    """Every path that writes no check names what becomes of it, once."""

    def setUp(self):
        super().setUp()
        ReviewerSettings.objects.update_or_create(pk=1, defaults={'template_validation_enabled': False})  # these are about the switch turned off
        cache.clear()
        ReviewerSettings.current()
        CVEEntry.objects.filter(pk=self.cve.pk).update(kev=True)
        self.cve.refresh_from_db()
        self.m = self.match(self.host('www.example.com', '1.18.0', '192.0.2.10'))
        self.track(self.m)
        for patched in (mock.patch('cveFeed.validation.resolve_template', return_value=('', 'no template covers this CVE')),
                        mock.patch('cveFeed.ai_jobs.ai_on', return_value=True)):
            patched.start()
            self.addCleanup(patched.stop)

    def switch(self, on):
        ReviewerSettings.objects.update(template_validation_enabled=on)
        cache.clear()

    def record(self, how='yes'):
        CVEDetection.objects.update_or_create(cve_entry=self.cve, defaults={'strategy': {
            'validation': {'remote_determinable': how, 'attack_vector': 'network'}, 'remote_checks': []}})

    def outcome(self):
        return check_outcome.of(CVEEntry.objects.get(pk=self.cve.pk))

    def run_tests(self):
        return templategen.run_cve_tests(CVEEntry.objects.get(pk=self.cve.pk), ['www.example.com'], ai=True, project=self.project.pk)

    def lines(self):
        return list(AgentActivity.objects.filter(kind='write_check').order_by('id').values_list('message', flat=True))

    def test_the_four_outcomes(self):
        self.switch(True)
        self.assertEqual(self.outcome()['code'], 'writing')  # its record is written first
        self.record('no')
        self.assertEqual(self.outcome()['code'], 'cannot')
        self.record()
        self.assertEqual(self.outcome()['code'], 'writing')
        self.switch(False)
        self.assertEqual(self.outcome()['code'], 'waits_for_setting')
        with mock.patch('cveFeed.validation.resolve_template', return_value=('/t/cve-2099-7001.yaml', '')):
            self.assertEqual(self.outcome()['code'], 'exists')
        self.switch(True)
        AIJob.objects.create(kind='template_generation', status='queued', dedupe=f'template:{self.cve.pk}')
        self.assertEqual(self.outcome()['code'], 'writing')

    def test_the_same_answer_is_said_once(self):
        self.switch(True)
        self.record('no')
        for _ in range(5):
            out = self.run_tests()
        self.assertEqual((out['source'], out['outcome']['code']), ('none', 'cannot'))
        self.assertEqual(len(self.lines()), 1)
        self.assertIn('CVE-2099-7001: No check is written', self.lines()[0])
        CVEDetection.objects.all().delete()
        self.run_tests()
        self.assertEqual(len(self.lines()), 2)  # it changed: said again

    def test_the_setting_is_said_once_per_project_with_the_numbers(self):
        self.record()
        more = []
        for n in range(3):
            cve = CVEEntry.objects.create(cve_id=f'CVE-2099-72{n:02}', cvss=9.8, kev=True, affected=self.cve.affected, published_at=timezone.now())
            CVEDetection.objects.create(cve_entry=cve, strategy={'validation': {'remote_determinable': 'yes', 'attack_vector': 'network'}})
            self.track(self.match(self.m.subdomain, cve=cve))
            more.append(cve)
        GeneratedTemplate.objects.create(cve_entry=more[0], template_id='cve-2099-7200', yaml='id: x', status='draft')
        with mock.patch.object(templategen, 'generate_template') as asked:
            for cve in [self.cve, *more]:
                out = templategen.run_cve_tests(CVEEntry.objects.get(pk=cve.pk), ['www.example.com'], ai=True, project=self.project.pk)
                self.assertEqual(out['outcome']['code'], 'waits_for_setting')
        asked.assert_not_called()  # no model is paid for a check nothing may validate
        self.assertEqual(len(self.lines()), 1)
        self.assertIn('1 drafted check and 4 CVEs of this project wait for it', self.lines()[0])
        found = check_outcome.waiting([self.project.pk])
        self.assertEqual((found['on'], found['drafts'], found['cves']), (False, 1, 4))
        ReviewerSettings.objects.update(template_validation_enabled=True)
        self.assertEqual(check_outcome.waiting([self.project.pk])['text'], '')  # turned on: gone at once

    def test_a_validation_request_names_the_same_outcome(self):
        self.record()
        out = validation_plan.generate_candidate(self.project.pk, CVEEntry.objects.get(pk=self.cve.pk), True)
        self.assertEqual(out['status'], 'waiting')
        self.assertIn('Only a person can turn it on', out['reason'])

    def test_the_setting_ships_on_and_a_switched_off_one_stays_off(self):
        self.assertTrue(ReviewerSettings._meta.get_field('template_validation_enabled').default)
        ReviewerSettings.objects.update_or_create(pk=1, defaults={'template_validation_enabled': False})
        self.record()
        self.run_tests()
        proof.check_work()
        self.assertFalse(templatevalidate.enabled())

    def test_the_path_and_the_lists_carry_it(self):
        from django.contrib.auth.models import User

        from agentapi import services
        self.record()
        ctx = services.Ctx(user=User.objects.create_superuser('root', password='x'))
        path = services.get_cve_path(ctx, 'proof', self.cve.cve_id)
        self.assertEqual((path['check']['code'], path['waiting_for_setting']['cves']), ('waits_for_setting', 1))
        self.assertIn('1 CVE of this project', services.list_matches(ctx, 'proof', {})['checks_waiting']['text'])
        self.assertIn('1 CVE of this project', services.list_findings(ctx, 'proof', {})['checks_waiting']['text'])


class ShippedDraftBudgetTests(TestCase):
    @mock.patch('cveFeed.request_rule.judged')
    def test_a_shipped_draft_does_not_use_the_days_budget(self, _judged):
        cve = CVEEntry.objects.create(cve_id='CVE-2021-41773', cvss=9.8, kev=True, affected=[], published_at=timezone.now())
        self.assertEqual(outside_checks.ensure_drafts([cve]), 1)
        with mock.patch.object(templategen, 'generation_limit', return_value=1):
            self.assertTrue(templategen._repair_room())
