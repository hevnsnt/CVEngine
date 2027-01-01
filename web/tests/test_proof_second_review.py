"""What the second review asked for (cveFeed.proof, cveFeed.template_proof, cveFeed.outside_checks): nothing reads Proven without the flaw's own answer on the host as
it is now, nothing reads Ruled out without a reading of the matched service, and nothing a person works is closed."""
import io
import json
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.core.management import call_command
from django.db import connection
from django.test import SimpleTestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi import services
from cveFeed import check_outcome, exclusions, fp_rules, hot_validation, outside_checks, proof, tasks, template_proof, templatefixture, templategen, validation, validation_gate
from cveFeed.models import AgentActivity, CVEEntry, CVEMatch, ExcludedAddress, FindingComment, GeneratedTemplate, OnDemandValidation, ServiceRun, Triage
from cvengine_scanner import template_index
from startScan.models import IpAddress, Port, Vulnerability
from tests.test_proof_path import RANGE, Base, exchange

TEMPLATES = Path(__file__).with_name('fixtures') / 'nuclei_templates'


def text(cve_id):
    return (TEMPLATES / f'{cve_id}.yaml').read_text()


def template(*matchers, path='/x', condition='or', more=''):
    """A small template with one request for ``path``."""
    listed = ''.join(f'\n      - {m}' for m in matchers)
    return (f'id: t\ninfo:\n  name: t\n  severity: high\nhttp:\n  - method: GET\n    path: ["{{{{BaseURL}}}}{path}"]\n    matchers-condition: {condition}\n'
            f'    matchers:{listed}\n{more}')


ROOT_LINE = "{type: regex, regex: ['root:.*:0:0:']}"


class KnownTemplatesTests(SimpleTestCase):
    """A template is no proof unless it is known to be."""

    def test_the_list_holds_a_verdict_for_every_known_exploited_template_of_the_pinned_release(self):
        rows = json.loads(template_proof.DATA.read_text())['templates']
        kev = {p: e for p, e in template_index.load()['templates'].items() if 'kev' in (e.get('tags') or []) and str(e['id']).upper().startswith('CVE-')}
        self.assertEqual({r['path']: r['sha256'] for r in rows}, {p: e['sha256'] for p, e in kev.items()})
        for row in rows:
            self.assertEqual(row['proof'], row['basis'] == 'rule' or (row['basis'] == 'review' and row['proof']))
            self.assertTrue(row['why'].endswith('.'), row['path'])
            for word in ('\u2014', '\u2013', ' -- '):
                self.assertNotIn(word, row['why'])
        self.assertEqual((len(rows), sum(r['proof'] for r in rows)), (595, 117))  # a new release or a new review changes these on purpose

    def test_the_known_wrong_ones_are_not_proof_and_say_why(self):
        for cve_id in ('CVE-2020-2551', 'CVE-2021-22205', 'CVE-2019-11581', 'CVE-2019-11043', 'CVE-2020-0618', 'CVE-2021-35587', 'CVE-2018-13379', 'CVE-2010-0738'):
            with self.subTest(cve_id):
                self.assertEqual(template_proof.rule_reason(text(cve_id)), '')
                found = template_proof.judge(text(cve_id))
                self.assertEqual((found['proof'], found['basis']), (False, 'review'))
                self.assertIn(cve_id, template_proof.never_proof_ids())
                self.assertNotEqual(templategen.installed_evidence(text(cve_id)), templategen.BEHAVIOR_EVIDENCE)

    def test_what_the_rule_and_the_list_call_proof(self):
        for cve_id, basis, words in (('CVE-2020-17519', 'rule', 'a password file'), ('CVE-2018-11776', 'rule', 'a password file'), ('CVE-2024-4879', 'rule', 'multiplied'),
                                     ('CVE-2021-26085', 'review', 'must never send')):
            found = template_proof.judge(text(cve_id))
            self.assertEqual((found['proof'], found['basis']), (True, basis), cve_id)
            self.assertIn(words, found['why'])
            self.assertEqual(templategen.installed_evidence(text(cve_id)), templategen.BEHAVIOR_EVIDENCE)

    def test_a_template_that_changed_since_it_was_judged_is_not_known(self):
        self.assertTrue(template_proof.judge(text('CVE-2026-93616'))['proof'])
        self.assertFalse(template_proof.judge(text('CVE-2026-93616') + '\n# upstream touched it\n')['proof'])

    def test_a_loose_match_needs_its_mark_in_the_answer(self):
        known = template_proof.judge(text('CVE-2022-22954'))
        self.assertTrue(known['proof'] and known['must'])
        self.assertFalse(template_proof.response_shows(known, 'HTTP/1.1 400\n\nAuthorization context is not valid'))
        self.assertTrue(template_proof.response_shows(known, 'HTTP/1.1 400\n\n127.0.0.1 localhost'))
        self.assertFalse(template_proof.response_shows(known, ''))

    def test_the_rule_needs_the_flaws_own_answer_in_every_way_to_match(self):
        climb = '/..%2f..%2fetc/passwd'
        yes = {'a system file it asked for': template(ROOT_LINE, path=climb), 'and a status': template(ROOT_LINE, '{type: status, status: [200]}', path=climb, condition='and')}
        no = {'a file it never asked for': template(ROOT_LINE), 'or a status alone': template(ROOT_LINE, '{type: status, status: [200]}', path=climb),
              'a word of a page': template("{type: word, words: ['Widget 3000']}", path=climb), 'not there': template('{type: regex, negative: true, regex: ["root:.*:0:0:"]}', path=climb),
              'a script this does not read': template(ROOT_LINE, path=climb, more='code:\n  - engine: [sh]\n    source: id\n'),
              'its own request echoed': template("{type: word, words: ['root:x:0:0:root']}", path='/?q=root:x:0:0:root&f=/etc/passwd'), 'no text at all': ''}
        for name, yaml in yes.items():
            self.assertTrue(template_proof.rule_reason(yaml), name)
        for name, yaml in no.items():
            self.assertEqual(template_proof.rule_reason(yaml), '', name)

    def test_a_check_written_here_is_proof_only_when_it_is_known_to_be(self):
        self.assertEqual(templategen.written_evidence(template("{type: word, words: ['Widget debug console']}")), templategen.PRESENCE_EVIDENCE)
        for row in outside_checks.templates().values():
            self.assertEqual(templategen.written_evidence(row['yaml']), templategen.BEHAVIOR_EVIDENCE, row['id'])
            self.assertEqual(templategen.written_evidence(row['yaml'] + '\n# edited\n'), templategen.PRESENCE_EVIDENCE, row['id'])


class ProductAndBuildTests(SimpleTestCase):
    """A list of fixed builds speaks for the versions of its own product, written the way its vendor writes them."""

    def test_another_product_with_a_like_name_is_not_judged(self):
        for cve_id, version, own, others in (
                ('CVE-2024-55591', '7.0.18', 'FortiOS', ('FortiProxy', 'FortiManager', 'FortiAnalyzer', 'FortiClient')),
                ('CVE-2025-64446', '8.0.2', 'FortiWeb', ('FortiWeb Manager',)),
                ('CVE-2021-41773', '12.2.1', 'Apache HTTP Server', ('Oracle HTTP Server', 'IBM HTTP Server', 'Apache Struts', 'Apache Traffic Server')),
                ('CVE-2023-45648', '9.0.90', 'Apache Tomcat', ('Apache Tomcat Native', 'Apache TomEE', 'Apache Tomcat JK Connector', 'Coyote HTTP/1.1')),
                ('CVE-2021-26855', '15.2.792.10', 'Microsoft Exchange Server', ('ManageEngine Exchange Reporter Plus',)),
                ('CVE-2023-4966', '13.1-49.15', 'NetScaler ADC', ('Citrix ADM', 'Citrix SD-WAN', 'Citrix StoreFront', 'NetScaler Console')),
                ('CVE-2024-3400', '11.1.3', 'PAN-OS', ('Palo Alto Networks GlobalProtect App', 'Palo Alto Expedition')),
                ('CVE-2022-26134', '7.18.1', 'Confluence Data Center', ('Questions for Confluence',))):
            self.assertIs(outside_checks.place(cve_id, version, own), False, own)
            for other in others:
                self.assertIsNone(outside_checks.place(cve_id, version, other), other)

    def test_a_name_that_is_not_understood_to_its_end_is_not_judged(self):
        for cve_id, version in (('CVE-2024-3400', '11.1.201'), ('CVE-2024-3400', '11.1.2 or later'), ('CVE-2024-3400', '10.2.9 to 10.2.9-h1'), ('CVE-2024-3400', '11.1.4-c5'),
                                ('CVE-2023-45648', '11.0.0-M12'), ('CVE-2023-45648', '10.1.14-beta'), ('CVE-2023-4966', '13.1-49.13 or 13.1-49.15'), ('CVE-2022-26134', '7.18.1-m01')):
            self.assertIsNone(outside_checks.place(cve_id, version), version)
        for cve_id, version in (('CVE-2024-3400', '11.1.2-h3'), ('CVE-2024-3400', '10.2.9-h1'), ('CVE-2023-4966', 'NS13.1: Build 49.15.nc'), ('CVE-2023-45648', '9.0.81'),
                                ('CVE-2021-26855', '15.02.0792.010'), ('CVE-2024-55591', 'v7.0.17,build0682')):
            self.assertIs(outside_checks.place(cve_id, version), False, version)


class OwnerDecisionTests(Base):
    HEADER = 'nuclei-templates:http/cves/2025/CVE-2025-0108.yaml'

    def test_the_checks_only_the_owner_can_allow_are_off_as_shipped(self):
        self.assertFalse(outside_checks.owner_allows())
        for relative in outside_checks.OWNER_HELD:
            self.assertIn('PAN-OS header', validation.approved_template(templategen.INSTALLED_PREFIX + relative)[1])
        cve = CVEEntry.objects.create(cve_id='CVE-2020-5902', cvss=9.8, kev=True, affected=[], published_at=timezone.now())
        self.assertEqual(outside_checks.ensure_drafts([cve]), 0)
        self.assertFalse(GeneratedTemplate.objects.exists())
        self.assertFalse(outside_checks.can_prove(outside_checks.entry('CVE-2020-5902')))
        self.assertIn('through the flaw', outside_checks.owner_hold(text=outside_checks.templates()['CVE-2020-5902']['yaml'], cve_id='CVE-2020-5902'))
        self.assertIn('PAN-OS header', templategen.gate_problem(outside_checks.templates()['CVE-2024-55591']['yaml'].replace(
            'path:', 'headers: {X-PAN-AUTHCHECK: "off"}\n    path:', 1), 'CVE-2024-55591'))

    def test_the_flag_allows_them(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2020-5902', cvss=9.8, kev=True, affected=[], published_at=timezone.now())
        with mock.patch.dict('os.environ', {outside_checks.OWNER_FLAG: '1'}):
            self.assertNotIn('owner of this server', validation.approved_template(templategen.INSTALLED_PREFIX + 'http/cves/2025/CVE-2025-0108.yaml')[1])
            self.assertEqual(outside_checks.ensure_drafts([cve]), 0)  # it sends a query, and nobody judged its text
            with mock.patch('cveFeed.request_rule.judged', return_value=True):
                self.assertEqual(outside_checks.ensure_drafts([cve]), 1)  # a draft like any other: it still waits for its gates
        self.assertEqual(GeneratedTemplate.objects.get().status, 'draft')


class PlainAnswerTests(SimpleTestCase):
    def test_no_draft_matches_the_answer_recorded_as_not_the_flaw(self):
        seen = 0
        for cve_id, row in outside_checks.templates().items():
            for page in row.get('not_the_flaw') or []:
                self.assertFalse(templatefixture.matches(row['yaml'], page), cve_id)
                seen += 1
        self.assertGreaterEqual(seen, 2)


class Work(Base):
    def setUp(self):
        super().setUp()
        self.cve.kev = True
        self.cve.save()

    def correlate(self, *cves):
        with mock.patch('cveFeed.triage.run_triage', return_value={'asked': 0}):
            tasks.correlate_cve_rows(list(cves) or [self.cve])

    def found(self, sub):
        self.correlate()
        match = CVEMatch.objects.get(subdomain=sub, cve_entry=self.cve)
        return match, self.track(match)[0]

    def port(self, sub, number, version):
        sub.ip_addresses.first().ports.add(Port.objects.create(number=number, service_name='https', product='nginx', version=version, state='open', protocol='tcp',
                                                               cpe='cpe:/a:nginx:nginx' + (f':{version}' if version else '')))

    def validate(self, row, answer, template=('', 'no template covers this CVE')):
        OnDemandValidation.objects.all().delete()
        ServiceRun.objects.all().delete()  # a day later: no earlier read answers for this one
        validation.run_validation(self.project.pk, [row.pk], runners={k: answer for k in validation.CHECK_KINDS}, template_for=lambda _c: template)
        row.refresh_from_db()

    @staticmethod
    def reads(versions):
        """A version read that answers per port."""
        def run(check):
            if check['kind'] != 'nmap_sv':
                return {'status': 'observed', 'summary': 'no version'}
            version = versions[int(check['target'].rsplit(':', 1)[-1])]
            return {'status': 'observed', 'summary': f'nginx {version} on {check["target"]}', 'observed': {'product': 'nginx', 'version': version}}
        return run

    @staticmethod
    def hits(host, address='', shown=True):
        def run(check):
            if check['kind'] != 'nuclei_template':
                return {'status': 'no_match', 'summary': 'nothing'}
            hit = {**exchange(host), **({'ip': address} if address else {})}
            return validation._result_from_outcome({'host': host, 'vulnerable': True, 'hit': hit,
                                                    'template_evidence': templategen.BEHAVIOR_EVIDENCE if shown else templategen.PRESENCE_EVIDENCE})
        return run


CHECK = ('/t/cve-2099-7001.yaml', '')


class MatchedReadingTests(Work):
    """Only the newest reading of the matched port, not older than the match, rules a match out (``proof.matched_reading``)."""

    def test_a_fixed_build_read_on_the_matched_port_rules_it_out(self):
        match, row = self.found(self.host('www.example.com', '1.18.0', '192.0.2.10'))
        self.assertEqual(self.decide(match)['state'], proof.NEEDS_FACT)
        self.validate(row, self.reads({443: '1.24.0'}))
        found = self.decide(match)
        self.assertEqual(found['state'], proof.RULED_OUT)
        self.assertIn('1.24.0', found['evidence'][0])
        self.assertTrue(CVEMatch.objects.filter(proof.facet_q('ruled_out'), pk=match.pk).exists())
        self.validate(row, self.reads({443: '1.18.0'}))  # rolled back
        self.assertNotEqual(self.decide(match)['state'], proof.RULED_OUT)

    def test_the_other_port_decides_nothing(self):
        for first, second in ((443, 8443), (8443, 443)):
            with self.subTest(first):
                sub = self.host(f'h{first}.example.com', '1.18.0' if first == 443 else '1.24.0', f'192.0.2.{10 + first // 1000}')
                self.port(sub, 8443, '1.24.0' if first == 443 else '1.18.0')
                match, row = self.found(sub)
                self.assertEqual(proof.matched_port(match), first)
                self.validate(row, self.reads({first: '1.18.0', second: '1.24.0'}))
                self.assertNotEqual(self.decide(match)['state'], proof.RULED_OUT)

    def test_a_fixed_build_on_the_only_port_that_answered_says_nothing_about_the_matched_one(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        self.port(sub, 8443, '1.24.0')
        match, row = self.found(sub)
        steps = [{'kind': 'nmap_sv', 'target': '192.0.2.10:8443', 'result': 'version_changed', 'ran_at': timezone.now().isoformat(), 'summary': 'nginx 1.24.0', 'ip': '192.0.2.10'}]
        row.validation_steps = steps
        proof.note_reading(row)
        self.assertNotIn('ruled_out', row.validation_evidence)
        row.validation_steps = [{**steps[0], 'target': '192.0.2.10:443'}]
        proof.note_reading(row)
        self.assertEqual(row.validation_evidence['ruled_out']['ip'], '192.0.2.10')

    def test_a_reading_older_than_the_match_or_of_an_address_it_left_decides_nothing(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        match, row = self.found(sub)
        self.validate(row, self.reads({443: '1.24.0'}))
        CVEMatch.objects.filter(pk=match.pk).update(created_at=timezone.now() + timedelta(minutes=5))
        self.assertNotEqual(self.decide(match)['state'], proof.RULED_OUT)
        CVEMatch.objects.filter(pk=match.pk).update(created_at=match.created_at)
        self.assertEqual(self.decide(match)['state'], proof.RULED_OUT)
        sub.ip_addresses.set([IpAddress.objects.create(address='198.51.100.9')])
        self.assertNotEqual(self.decide(match)['state'], proof.RULED_OUT)

    def test_a_service_that_was_updated_is_ruled_out_and_one_that_is_gone_is_not(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        match, _row = self.found(sub)
        Port.objects.update(version='1.24.0', cpe='cpe:/a:nginx:nginx:1.24.0')
        self.correlate()
        self.assertEqual(self.decide(match)['state'], proof.RULED_OUT)
        self.port(sub, 8443, '')  # a second copy that hides its version
        CVEMatch.objects.filter(pk=match.pk).update(ai_verdict='', ai_reason='', version_in_range=True)
        self.correlate()
        found = {h['host']: h for h in proof.cve_path(self.cve, self.project.pk)['hosts']}['www.example.com']
        self.assertNotEqual(found['state'], proof.RULED_OUT)


class MovedHostTests(Work):
    """A hit belongs to the address it was made on."""

    def move(self, sub):
        sub.ip_addresses.set([IpAddress.objects.create(address='198.51.100.9')])

    def proven(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        match, row = self.found(sub)
        self.validate(row, self.hits(sub.name), CHECK)
        found = self.decide(match, CHECK)
        self.assertEqual((found['state'], found['proof']['address']), (proof.PROVEN, '192.0.2.10'))
        self.assertIn('192.0.2.10', found['summary'])
        return sub, match, row

    def test_it_is_due_again_at_the_new_address_and_a_miss_there_takes_the_old_answer_away(self):
        sub, match, row = self.proven()
        self.assertNotIn(row.pk, hot_validation._proof_rows(hot_validation.PROOF_KEV).values_list('pk', flat=True))
        self.move(sub)
        found = self.decide(match, CHECK)
        self.assertEqual((found['state'], found['fact']['key']), (proof.NEEDS_FACT, 'address'))
        self.assertIn('moved', found['summary'])
        self.assertIn(row.pk, hot_validation._proof_rows(hot_validation.PROOF_KEV).values_list('pk', flat=True))
        OnDemandValidation.objects.create(match=match, project=self.project, status='completed', source='automatic', finished_at=timezone.now() - timedelta(days=2),
                                          evidence_signature=row.signature)
        row.refresh_from_db()
        with mock.patch('cveFeed.tasks.validate_match_on_demand.apply_async'):
            self.assertEqual(hot_validation.enqueue(row, hot_validation.tier_for(row), first=True), 'queued')  # a job of two days ago was about the other address
        templategen.record_outcomes(self.cve, [{'host': sub.name, 'vulnerable': False}], project=self.project.pk, template_id='cve-2099-7001')
        match.refresh_from_db()
        self.assertEqual(match.template_result, 'no_match')

    def test_a_host_that_did_not_move_keeps_its_proof_through_a_miss(self):
        sub, match, _row = self.proven()
        templategen.record_outcomes(self.cve, [{'host': sub.name, 'vulnerable': False}], project=self.project.pk, template_id='cve-2099-7001')
        self.assertEqual(self.decide(match, CHECK)['state'], proof.PROVEN)

    def test_a_new_answer_of_a_sentinel_counts_before_the_inventory_follows(self):
        from agentapi.models import DnsReading
        _sub, match, _row = self.proven()
        now = timezone.now()
        DnsReading.objects.create(project=self.project, name='www.example.com', address='198.51.100.9', status='held', first_seen=now, last_seen=now)
        self.assertNotEqual(self.decide(match, CHECK)['state'], proof.PROVEN)
        DnsReading.objects.create(project=self.project, name='www.example.com', address='192.0.2.10', status='seen', first_seen=now, last_seen=now)
        self.assertEqual(self.decide(match, CHECK)['state'], proof.PROVEN)

    def test_a_confirmation_whose_answer_was_not_kept_proves_nothing(self):
        match = self.match(self.host('www.example.com', '1.18.0', '192.0.2.10'), template_result='vulnerable', template_id='cve-2099-7001')
        self.assertEqual(self.decide(match, CHECK)['state'], proof.PROVEN)
        CVEMatch.objects.filter(pk=match.pk).update(evidence={k: v for k, v in match.evidence.items() if k != 'result'})
        found = self.decide(match, CHECK)
        self.assertEqual(found['state'], proof.NEEDS_FACT)
        self.assertIn('not kept', found['summary'])

    def test_a_hit_that_shows_no_flaw_is_recorded_and_proves_nothing(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        match, row = self.found(sub)
        self.validate(row, self.hits(sub.name, shown=False), CHECK)
        match.refresh_from_db()
        self.assertEqual((match.template_result, row.validation_status != 'hit'), ('presence', True))
        self.assertNotEqual(self.decide(match, CHECK)['state'], proof.PROVEN)
        self.assertFalse(Vulnerability.objects.exists())

    def test_what_openvas_calls_the_flaw_itself_is_proof_and_its_version_reads_are_not(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        for number, (kind, state) in enumerate((('exploit', True), ('remote_vul', True), ('package', False), ('registry', False), ('remote_app', False), ('remote_active', False),
                                                ('remote_banner', False))):
            cve = CVEEntry.objects.create(cve_id=f'CVE-2099-75{number:02}', cvss=8.1, affected=RANGE, published_at=timezone.now())
            match = self.match(sub, cve=cve, template_result='vulnerable', template_id='openvas:1.2.3', evidence={'qod': 97, 'qod_type': kind})
            self.assertEqual(self.decide(match)['state'] == proof.PROVEN, state, kind)


class NothingRealIsClosedTests(Work):
    def test_the_update_step_leaves_what_a_person_works(self):
        user = User.objects.create_user('ann')
        cve = CVEEntry.objects.create(cve_id='CVE-2020-2551', cvss=9.8, kev=True, affected=[], published_at=timezone.now())
        made = {}
        for n, name in enumerate(('free', 'owned', 'commented', 'proven')):
            made[name] = self.match(self.host(f'{name}.example.com', '', f'192.0.2.{30 + n}'), cve=cve, template_result='vulnerable', template_id='CVE-2020-2551')
        self.track(*made.values())
        CVEMatch.objects.filter(pk=made['owned'].pk).update(assignee=user)
        FindingComment.objects.create(project=self.project, finding_kind='match', finding_id=made['commented'].pk, author=user, text='I am on it')
        Triage.objects.filter(match=made['proven']).update(validation_status='hit', validation_steps=[{'kind': 'db_probe', 'result': 'hit', 'ran_at': timezone.now().isoformat()}],
                                                               validation_evidence={'last_hit': {'address': '192.0.2.33', 'check_id': 'redis', 'kept': True}})
        out = io.StringIO()
        call_command('recheck_installed_version_hits', stdout=out)
        self.assertIn('would correct 2 confirmation(s)', out.getvalue())
        call_command('recheck_installed_version_hits', apply=True, stdout=out)
        self.assertIn('left 2 that a person works', out.getvalue())
        results = {name: CVEMatch.objects.get(pk=m.pk).template_result for name, m in made.items()}
        self.assertEqual(results, {'free': 'presence', 'owned': 'vulnerable', 'commented': 'vulnerable', 'proven': 'presence'})
        self.assertEqual({name: self.decide(m)['state'] == proof.PROVEN for name, m in made.items()}, {'free': False, 'owned': False, 'commented': False, 'proven': True})
        self.assertEqual(Triage.objects.get(match=made['proven']).validation_status, 'hit')

    def test_a_check_written_here_before_the_rule_is_judged_by_its_text(self):
        weak = GeneratedTemplate.objects.create(cve_entry=self.cve, template_id='cve-2099-7001', yaml=template("{type: word, words: ['Widget console']}"), status='valid')
        match = self.match(self.host('www.example.com', '1.18.0', '192.0.2.10'), template_result='vulnerable', template_id='cve-2099-7001')
        self.assertNotEqual(self.decide(match)['state'], proof.PROVEN)
        GeneratedTemplate.objects.update(shows_flaw=None)  # a row from before the column
        self.assertNotEqual(self.decide(match)['state'], proof.PROVEN)
        weak.yaml = template(ROOT_LINE, path='/..%2f..%2fetc/passwd')
        weak.save()
        self.assertEqual(self.decide(match)['state'], proof.PROVEN)

    def test_a_miss_closes_nothing(self):
        match = self.match(self.host('www.example.com', '1.18.0', '192.0.2.10'), template_result='no_match', template_id='cve-2099-7001')
        (row,) = self.track(match)
        Triage.objects.filter(pk=row.pk).update(validation_status='clean')
        fp_rules.apply_ids([match.pk])
        match.refresh_from_db()
        self.assertEqual(match.remediation_status, 'open')


class HeldProjectTests(Work):
    def sweep(self):
        with mock.patch('cveFeed.tasks.validate_match_on_demand.apply_async'), mock.patch('cveFeed.hot_validation._backfill_projects', return_value=0):
            return hot_validation.sweep()

    def test_a_hold_is_said_once_and_the_finding_is_in_no_lane(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        match, _row = self.found(sub)
        ctx = services.Ctx(user=User.objects.create_superuser('root', password='x'))
        plan = lambda: services.finding_detail(ctx, 'proof', 'match', match.pk)['validation']['automatic']  # noqa: E731
        self.assertEqual(plan()['lane'], 'fire')
        ExcludedAddress.objects.create(org=self.org, cidr='192.0.2.0/28')
        exclusions.forget()
        for _ in range(3):
            self.assertGreaterEqual(self.sweep()['held'], 1)
        lines = AgentActivity.objects.filter(message__contains='validation is held')
        self.assertEqual(lines.count(), 1)
        self.assertIn('do-not-scan', lines.get().message)
        self.assertEqual(plan()['lane'], '')
        self.assertIn('do-not-scan', plan()['why'])

    def test_a_project_no_sentinel_can_check_says_so_and_again_when_it_happens_again(self):
        self.found(self.host('www.example.com', '1.18.0', '192.0.2.10'))
        lines = AgentActivity.objects.filter(message__contains='no live Sentinel')
        for ready, count in ((False, 1), (False, 1), (True, 1), (False, 2)):
            with mock.patch.object(validation_gate, 'scanner_ready', return_value=ready):
                self.sweep()
            self.assertEqual(lines.count(), count)


class WaitingNoticeCostTests(Work):
    def test_the_notice_of_waiting_checks_costs_the_same_for_one_cve_and_for_many(self):
        def cost():
            cache.clear()
            with CaptureQueriesContext(connection) as seen:
                check_outcome.waiting([self.project.pk])
            return len(seen)
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        self.match(sub)
        few = cost()
        for n in range(12):
            self.match(sub, cve=CVEEntry.objects.create(cve_id=f'CVE-2099-76{n:02}', cvss=9.8, kev=True, affected=RANGE, published_at=timezone.now()))
        self.assertLessEqual(cost(), few)
        self.assertLessEqual(few, 9)


class WholePathTests(Work):
    """One known exploited CVE and five hosts, from the feed to the decision on each."""

    def test_five_hosts(self):
        hosts = {'affected': self.host('affected.example.com', '1.18.0', '192.0.2.10'), 'fixed': self.host('fixed.example.com', '1.24.0', '192.0.2.11'),
                 'hidden': self.host('hidden.example.com', '', '192.0.2.12'), 'both': self.host('both.example.com', '1.18.0', '192.0.2.13'),
                 'moved': self.host('moved.example.com', '1.18.0', '192.0.2.14')}
        self.port(hosts['both'], 8443, '1.24.0')

        def states():
            with mock.patch('cveFeed.validation.resolve_template', return_value=CHECK):
                return {h['host'].split('.')[0]: h['state'] for h in proof.cve_path(CVEEntry.objects.get(pk=self.cve.pk), self.project.pk)['hosts']}
        self.correlate()
        waiting = proof.NEEDS_FACT
        self.assertEqual(states(), {'affected': waiting, 'fixed': proof.RULED_OUT, 'hidden': waiting, 'both': waiting, 'moved': waiting})
        rows = {m.subdomain.name.split('.')[0]: self.track(m)[0] for m in CVEMatch.objects.select_related('subdomain')}
        self.validate(rows['affected'], self.hits('affected.example.com'), CHECK)
        self.validate(rows['moved'], self.hits('moved.example.com'), CHECK)
        self.validate(rows['both'], self.reads({443: '1.18.0', 8443: '1.24.0'}), CHECK)
        self.assertEqual(states(), {'affected': proof.PROVEN, 'fixed': proof.RULED_OUT, 'hidden': waiting, 'both': waiting, 'moved': proof.PROVEN})
        hosts['moved'].ip_addresses.set([IpAddress.objects.create(address='198.51.100.9')])
        self.assertEqual(states(), {'affected': proof.PROVEN, 'fixed': proof.RULED_OUT, 'hidden': waiting, 'both': waiting, 'moved': waiting})
        for name in proof.FACETS:  # what the lists filter is what the badges say
            ids = set(CVEMatch.objects.filter(proof.facet_q(name)).values_list('pk', flat=True))
            badge = {m.pk for m in CVEMatch.objects.all() if {'proven': 'proven', 'ruled_out': 'ruled_out'}.get(self.decide(m, CHECK)['state'], 'might_be_affected') == name}
            self.assertEqual(ids, badge, name)
            known = proof.known(CVEMatch.objects.all())  # what a whole list reads once
            self.assertEqual(set(CVEMatch.objects.filter(proof.facet_q(name, known=known)).values_list('pk', flat=True)), badge, name)
        self.assertEqual(set(known.shown), {m.pk for m in CVEMatch.objects.all() if proof.facet_of(m) == 'proven'})
