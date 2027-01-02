"""A hit says "affected by version" only when the template compared a version it read from the host. The real files of upstream, and answers written for them."""
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase
from django.utils import timezone

from cveFeed import correlation, cve_decision, proof, tasks, templategen, validation
from cveFeed.models import CVEDecision, CVEDecisionRead, CVEEntry, CVEMatch
from startScan.models import Vulnerability
from tests.test_installed_version_checks import COMPARE, WORD, template
from tests.test_proof_path import Base
from tests.test_upstream_untested import Hosts, page

FILES = Path(__file__).parent / 'fixtures' / 'version_checks'
VEEAM = '{"vbrId":"5e1f","name":"vbr","buildVersion":"12.3.2.3617","patches":[],"databaseVendor":"PostgreSql","databaseContentVersion":"12.3.2.3617"}'
DASH = '<script src="/_dash-component-suites/dash_uploader/dash_uploader.v0_7_0m1700000000.min.js"></script>'


def text_of(cve_id):
    return (FILES / f'{cve_id}.yaml').read_text(encoding='utf-8')


def hit_of(cve_id, body, headers='Content-Type: text/html', extracted=(), host='a.example.com'):
    return {'host': host, 'vulnerable': True, 'output': '', 'hit': {
        'host': host, 'ip': '192.0.2.10', 'matched-at': f'https://{host}/x', 'template-id': cve_id, 'info': {'name': cve_id, 'severity': 'critical'}, 'extracted-results': list(extracted),
        'request': f'GET /x HTTP/1.1\r\nHost: {host}\r\n\r\n', 'response': f'HTTP/1.1 200 OK\r\n{headers}\r\n\r\n{body}'}}


class InstalledBase(Base):
    """An installed template, its real text, and a host that hides its version."""

    def start(self, cve_id, product, fixed, source='port', evidence=None):
        cve = CVEEntry.objects.create(cve_id=cve_id, cvss=9.8, kev=True, affected=[{'product': product, 'vendor': 'x', 'ranges': [{'introduced': '0', 'fixed': fixed}]}],
                                      published_at=timezone.now(), title=f'{product} flaw', original_description=f'A flaw in {product}.')
        match = self.match(self.host('a.example.com', '', '192.0.2.10'), version='', in_range=None, cve=cve, evidence=evidence or {})
        CVEMatch.objects.filter(pk=match.pk).update(matched_product=product)
        return cve, match

    def run_on(self, cve, outcome):
        with mock.patch('agentapi.sentinel_dispatch.try_installed_template_test', return_value=([outcome], text_of(cve.cve_id))):
            return tasks.template_test_for_cve(cve.pk, [outcome['host']], self.project.pk)

    def go(self, cve_id, product, fixed, body, **hit):
        cve, match = self.start(cve_id, product, fixed)
        self.run_on(cve, hit_of(cve_id, body, **hit))
        match.refresh_from_db()
        return match, cve_decision.evaluate(cve, self.project.pk), self.decide(match, validation.resolve_template(cve_id))


class InstalledTests(InstalledBase):
    def test_a_hit_that_compared_no_version_leaves_the_host_not_known_and_its_read_queued(self):
        for cve_id, product, fixed, body in (('CVE-2024-40711', 'Backup & Replication', '12.2.0.334', VEEAM), ('CVE-2026-38361', 'dash-uploader', '0.7.0', DASH)):
            with self.subTest(cve_id):
                match, row, found = self.go(cve_id, product, fixed, body, extracted=['0_7_0'])
                self.assertEqual(match.template_result, 'version_only')
                self.assertEqual((row['affected'], row['unknown'], row['outcome']), (0, 1, cve_decision.READ_QUEUED))
                self.assertEqual(row['to_read'], ['a.example.com'])
                self.assertEqual((found['state'], found['check']['text']), (proof.NEEDS_FACT, proof.VERSION_READ))
                self.assertNotIn('inside the affected range', found['summary'])
                match.subdomain.ip_addresses.all().delete()
                match.subdomain.delete()

    def test_a_hit_that_compared_one_is_affected_by_version(self):
        match, row, found = self.go('CVE-2024-57728', 'SimpleHelp', '5.5.8', 'SH Version: 5.5.5\nVisual Version: 5.5.5')
        self.assertEqual((match.template_result, row['affected'], row['outcome']), ('version_only', 1, cve_decision.AFFECTED))
        self.assertIn('read a SimpleHelp version inside the affected range. That is not proof.', found['summary'])

    def test_a_result_an_earlier_version_stored_says_nothing_of_a_comparison(self):
        cve, match = self.start('CVE-2024-40711', 'Backup & Replication', '12.2.0.334')
        CVEMatch.objects.filter(pk=match.pk).update(template_result='version_only', template_id='CVE-2024-40711', template_address='192.0.2.10', template_tested_at=timezone.now())
        self.assertEqual(cve_decision.evaluate(cve, self.project.pk)['outcome'], cve_decision.READ_QUEUED)

    def test_the_reading_of_another_check_is_not_taken_for_this_one(self):
        cve, match = self.start('CVE-2024-57728', 'SimpleHelp', '5.5.8')
        CVEMatch.objects.filter(pk=match.pk).update(template_result='version_only', template_id='CVE-2024-57728', template_address='192.0.2.10',
                                                    evidence={'version_check': {'check': 'another', 'compared': True}})
        self.assertFalse(proof.version_hit(CVEMatch.objects.get(pk=match.pk), None))

    def test_matching_the_host_again_keeps_what_the_check_read(self):
        cve, match = self.start('CVE-2024-57728', 'SimpleHelp', '5.5.8')
        self.run_on(cve, hit_of('CVE-2024-57728', 'SH Version: 5.5.5\nVisual Version: 5.5.5'))
        match.refresh_from_db()
        row = {name: getattr(match, name) for name in ('cve_entry_id', 'subdomain_id', 'source', 'matched_product', 'matched_version', 'version_in_range', 'scan_history_id',
                                                        'distro_status', 'distro_fixed_version', 'finding_key')}
        correlation.save_matches([{**row, 'confidence': 0.5, 'evidence': {'source': 'port', 'ip': '192.0.2.10', 'port': 443}}], retriage=False)
        match.refresh_from_db()
        self.assertEqual(match.confidence, 0.5)  # the row was written again
        self.assertTrue(proof.version_hit(match, None))

    def test_a_host_without_a_match_counts_by_the_same_rule(self):
        for cve_id, body, kept, kind in (('CVE-2024-40711', VEEAM, 'presence', 'open'), ('CVE-2024-57728', 'SH Version: 5.5.5\nVisual Version: 5.5.5', 'version_in_range', 'affected')):
            with self.subTest(cve_id):
                cve = CVEEntry.objects.create(cve_id=cve_id, affected=[], kev=True, title='x')
                row = CVEDecision.objects.create(cve_entry=cve, project=self.project, arrived_at=timezone.now())
                read = CVEDecisionRead.objects.create(decision=row, host='a.example.com', subdomain_id=1, done_at=timezone.now())
                outcome = hit_of(cve_id, body)
                templategen._read_outcome(text_of(cve_id), outcome, templategen.installed_evidence(text_of(cve_id)), 'installed')
                cve_decision.checked(cve, self.project.pk, [outcome])
                read.refresh_from_db()
                self.assertEqual(read.check_result, kept)
                host = {'state': proof.NEEDS_FACT, 'host': 'a.example.com', 'match_id': None, 'product': 'x', 'in_range': None, 'fact': {'key': 'version', 'text': 'x'}}
                self.assertEqual(cve_decision._class_of(host, {'a.example.com': read})[0], kind)
                read.check_result = 'version_only'  # what an earlier version kept of both
                self.assertEqual(cve_decision._class_of(host, {'a.example.com': read})[0], 'open')


HAPROXY = '<h1>HAProxy version %s, released 2024/07/11</h1> Statistics Report for HAProxy'


class DistributionTests(InstalledBase):
    """A distribution ports fixes back without a new version, so a version in the range on its build says nothing."""

    def test_the_answer_of_the_check_names_the_build(self):
        for version, headers, known in (('3.0.3-1ubuntu1.2', 'Content-Type: text/html', False), ('3.0.3-1~bpo12+1', 'Content-Type: text/html', False),
                                        ('3.0.3', 'Server: Apache/2.4.62 (Debian)\r\nContent-Type: text/html', False), ('3.0.3', 'Content-Type: text/html', True)):
            with self.subTest(version=version, headers=headers):
                cve, match = self.start('CVE-2024-45506', 'HAProxy', '3.0.4')
                outcome, text = hit_of('CVE-2024-45506', HAPROXY % version, headers=headers, extracted=['3.0.3']), text_of('CVE-2024-45506')
                templategen._read_outcome(text, outcome, templategen.installed_evidence(text), 'untested')  # no file of the installed release
                templategen.record_outcomes(cve, [outcome], project=self.project.pk, template_id='cve-2024-45506')
                match.refresh_from_db()
                row, found = cve_decision.evaluate(cve, self.project.pk), self.decide(match, ('', ''))
                self.assertEqual((match.template_result, row['affected'], row['unknown']), ('version_only', int(known), int(not known)))
                if not known:
                    self.assertEqual((found['fact']['key'], row['fact']['key']), ('distro_build', 'distro_build'))
                match.subdomain.ip_addresses.all().delete()
                match.subdomain.delete()
                cve.delete()

    def test_a_host_without_a_match_is_open_too(self):
        outcome = hit_of('CVE-2024-45506', HAPROXY % '3.0.3-1ubuntu1.2', extracted=['3.0.3'])
        text = text_of('CVE-2024-45506')
        templategen._read_outcome(text, outcome, templategen.installed_evidence(text), 'installed')
        row = CVEDecision.objects.create(cve_entry=self.cve, project=self.project, arrived_at=timezone.now())
        read = CVEDecisionRead.objects.create(decision=row, host='a.example.com', subdomain_id=1, done_at=timezone.now())
        cve_decision.checked(self.cve, self.project.pk, [outcome])
        read.refresh_from_db()
        host = {'state': proof.NEEDS_FACT, 'host': 'a.example.com', 'match_id': None, 'product': 'HAProxy', 'in_range': None, 'fact': {'key': 'version', 'text': 'x'}}
        kind, fact = cve_decision._class_of(host, {'a.example.com': read})
        self.assertEqual((kind, fact['key']), ('open', 'distro_build'))

    def test_a_word_of_the_page_is_no_build(self):
        self.assertEqual(templategen.answer_distro(hit_of('CVE-2024-45506', HAPROXY % '3.0.3' + ' Install it on Ubuntu 24.04 or Debian')), '')


class CopyTests(Hosts):
    """A copy of an upstream file and the installed template of the same file say the same."""

    def test_ranges_joined_with_or_read_the_same_in_both(self):
        ranges = ("""          - 'compare_versions(version, "< 2026.1.7")'
          - 'compare_versions(version, ">= 2026.2") && compare_versions(version, "< 2026.2.3")'
        condition: or
""", """          - 'compare_versions(version, "< 2026.1.7") || compare_versions(version, ">= 2026.2", "< 2026.2.3")'
""")
        for tags in ('auth-bypass,passive,kev', 'auth-bypass,kev'):
            with self.subTest(tags), self.ours():
                text = self.text(ranges, ('auth-bypass,passive,kev', tags)).decode()
                self.assertEqual(templategen.installed_evidence(text), templategen.VERSION_EVIDENCE)
                for by in ('installed', 'copy', 'untested'):
                    outcome = hit_of('CVE-2026-136858', page('2026.1.2')['body'])
                    templategen._read_outcome(text, outcome, templategen.installed_evidence(text), by)
                    self.assertEqual((outcome['template_evidence'], outcome['version_compared'], 'unjudged' in outcome), ('version', True, False))
        with self.ours():
            self.file = self.text(ranges, ('auth-bypass,passive,kev', 'auth-bypass,kev'))
            self.usable()
            match = self.match(self.host('build.example.com', '', '192.0.2.10'), version='', in_range=None, cve=self.good)
            self.pages['build.example.com'] = page('2026.1.2')
            self.check('build.example.com')
            row = cve_decision.evaluate(self.good, self.project.pk)
        match.refresh_from_db()
        self.assertEqual((match.template_result, row['outcome'], Vulnerability.objects.count()), ('version_only', cve_decision.AFFECTED, 0))

    def test_an_or_with_a_side_that_compares_nothing_is_no_version_check(self):
        text = template(matchers=COMPARE.replace("< 2.0')", "< 2.0') || contains(body, 'x')"))
        self.assertEqual(templategen.installed_evidence(text), templategen.PRESENCE_EVIDENCE)


class TextTests(SimpleTestCase):
    def test_which_texts_compare_a_version(self):
        either = COMPARE.replace("compare_versions(version, '< 2.0')", '%s')
        yes = (template(matchers=WORD + COMPARE), template('cve,passive', matchers=COMPARE, condition='or'), template(matchers=WORD + either % "compare_versions(version, '< 1.2') || compare_versions(version, '>= 2', '< 2.3')"),
               template(matchers=either % "(compare_versions(version, '< 1.2') || (status_code == 200 && compare_versions(version, '= 2.0')))"))
        no = (template('cve,passive', matchers=WORD), template('cve,vd', matchers=WORD + COMPARE, condition='or'), template(matchers=either % "compare_versions(version, '< 2.0') || contains(body, 'x')"),
              template(matchers=either % "!compare_versions(version, '< 2.0')"), template(matchers=either % "compare_versions('1.0', '< 2.0')"), template(matchers=either % "compare_versions(other, '< 2.0')"),
              template(matchers=either % "contains(body, \\\"compare_versions(version, '< 2.0')\\\")"), '', None, '- x')
        for text in yes:
            self.assertTrue(templategen.version_compared(text), text)
        for text in no:
            self.assertFalse(templategen.version_compared(text), text)

    def test_a_version_that_was_read_in_part_says_nothing(self):
        """The pattern of CVE-2025-0282 lists the affected releases, so it reads 22.7R2 on a host that runs the fixed 22.7R2.5."""
        text = text_of('CVE-2025-0282')
        self.assertTrue(templategen.hit_compared(text, hit_of('CVE-2025-0282', 'Ivanti Connect Secure 22.7R2.4')))
        self.assertFalse(templategen.hit_compared(text, hit_of('CVE-2025-0282', 'Ivanti Connect Secure 22.7R2.5')))
        self.assertTrue(templategen.hit_compared(text_of('CVE-2024-57728'), hit_of('CVE-2024-57728', 'SH Version: 5.5.5.1\nVisual Version: 5.5.5.1')))  # longer than what it is compared with
