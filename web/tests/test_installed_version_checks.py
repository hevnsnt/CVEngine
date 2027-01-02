"""An installed template that only reads a version never proves a flaw (templategen.installed_evidence, recheck_installed_version_hits)."""
import io
from unittest import mock

from django.core.management import call_command
from django.test import SimpleTestCase
from django.utils import timezone

from cveFeed import check_outcome, proof, templategen, validation
from cveFeed.models import CVEEntry, CVEMatch
from tests.test_proof_path import Base

VERSION, PRESENCE = templategen.VERSION_EVIDENCE, templategen.PRESENCE_EVIDENCE
TOMCAT = 'http/cves/2023/CVE-2023-45648.yaml'


def template(tags='cve,kev', path='/login', matchers='', condition='and', extra='', top=''):
    return f'''id: CVE-2099-0001
info: {{name: Example Product - Remote Code Execution, severity: critical, tags: "{tags}"}}
{top}http:
  - method: GET
    path: ["{{{{BaseURL}}}}{path}"]
{extra}    matchers-condition: {condition}
    matchers:
{matchers}
    extractors:
      - {{type: regex, name: version, part: body, group: 1, regex: ['build ([0-9.]+)']}}
'''


WORD = '      - {type: word, words: ["Welcome to this page"]}\n'
COMPARE = '''      - {type: dsl, dsl: ["compare_versions(version, '< 2.0')"]}\n'''


class EvidenceTests(SimpleTestCase):
    def test_a_check_upstream_tags_as_a_version_check_is_one(self):
        for tag in ('passive', 'vd', 'version-detect'):
            self.assertEqual(templategen.installed_evidence(template(f'cve,{tag},kev', matchers=WORD)), VERSION)
        self.assertEqual(templategen.installed_evidence(template('cve,kev', matchers=WORD)), PRESENCE)  # a word of a page: nobody judged that only the flaw shows it

    def test_a_check_that_cannot_match_without_a_version_is_one(self):
        for text in (template(matchers=WORD + COMPARE), template(path='/get?comp=a&code=en-us', matchers=WORD + COMPARE),
                     template(matchers=COMPARE, condition='or')):
            self.assertEqual(templategen.installed_evidence(text), VERSION)

    def test_a_check_nothing_is_known_of_is_no_version_read_and_no_proof(self):
        either = '''      - {type: dsl, dsl: ["compare_versions(version, '< 2.0')", "contains(body, 'root:')"]}\n'''
        for text in (template(matchers=WORD + COMPARE, condition='or'), template(matchers=either),
                     template(path='/index.php/%0a', matchers=WORD + COMPARE), template(path='/a/../b', matchers=WORD + COMPARE),
                     template(matchers=WORD + COMPARE, extra='    headers: {X-Test: "1"}\n'), template(matchers=WORD + COMPARE, top='flow: http(1)\n'), '', None, '- x'):
            self.assertEqual(templategen.installed_evidence(text), PRESENCE, text)

    def test_the_index_names_the_tagged_ones(self):
        self.assertTrue(templategen.installed_version_only(templategen.INSTALLED_PREFIX + TOMCAT))
        self.assertFalse(templategen.installed_version_only(templategen.INSTALLED_PREFIX + 'http/cves/2021/CVE-2021-26085.yaml'))
        self.assertTrue(templategen.installed_version_only(templategen.INSTALLED_PREFIX + 'http/cves/2017/CVE-2017-7269.yaml'))
        self.assertFalse(templategen.installed_version_only('/generated/cve-2023-45648.yaml'))

    def test_a_hit_of_one_is_recorded_as_a_version_read(self):
        hit = [{'host': 'www.example.com', 'vulnerable': True, 'output': 'x', 'hit': {'response': 'HTTP/1.1 200 OK\r\n\r\nWelcome to this page'}}]
        for tags, evidence in (('cve,passive', VERSION), ('cve,kev', PRESENCE)):
            with mock.patch.object(validation, 'installed_approval', return_value=({'sha256': 'a' * 64}, '')), mock.patch('cveFeed.refused_templates.refused', return_value=False), \
                    mock.patch('agentapi.sentinel_dispatch.try_installed_template_test', return_value=([dict(hit[0])], template(tags, matchers=WORD))):
                out = templategen._run_on_scanner(templategen.INSTALLED_PREFIX + TOMCAT, ['www.example.com'], 1)[0]
            self.assertEqual((out['template_evidence'], templategen.is_confirmed(out)), (evidence, False))


class StoredHitTests(Base):
    def setUp(self):
        super().setUp()
        self.tomcat = CVEEntry.objects.create(cve_id='CVE-2023-45648', cvss=5.3, kev=True, affected=[], published_at=timezone.now())
        self.m = self.match(self.host('www.example.com', '9.0.80', '192.0.2.10'), cve=self.tomcat, version='9.0.80')
        CVEMatch.objects.filter(pk=self.m.pk).update(matched_product='Apache Tomcat', template_result='vulnerable', template_id='CVE-2023-45648',
                                                     template_tested_at=timezone.now())
        self.m.refresh_from_db()

    def test_a_stored_confirmation_becomes_a_version_read_and_stays_open(self):
        self.assertNotEqual(self.decide(self.m)['state'], proof.PROVEN)  # read right before the step ran, too
        out = io.StringIO()
        call_command('recheck_installed_version_hits', stdout=out)
        self.assertIn('would correct 1', out.getvalue())
        self.m.refresh_from_db()
        self.assertEqual(self.m.template_result, 'vulnerable')  # a dry run
        call_command('recheck_installed_version_hits', '--apply', stdout=out)
        self.m.refresh_from_db()
        self.assertEqual((self.m.template_result, self.m.remediation_status), (templategen.VERSION_ONLY_RESULT, 'open'))
        self.assertEqual(self.decide(self.m, (templategen.INSTALLED_PREFIX + TOMCAT, ''))['state'], proof.NOT_FROM_OUTSIDE)

    def test_another_checks_confirmation_is_left_alone(self):
        CVEMatch.objects.filter(pk=self.m.pk).update(template_id='cve-2023-45648')  # an AI-written check: recheck_template_hits reads those
        call_command('recheck_installed_version_hits', '--apply', stdout=io.StringIO())
        self.m.refresh_from_db()
        self.assertEqual(self.m.template_result, 'vulnerable')

    def test_the_finding_and_the_outcome_say_it_only_reads_the_version(self):
        CVEMatch.objects.filter(pk=self.m.pk).update(template_result='')
        path = (templategen.INSTALLED_PREFIX + TOMCAT, '')
        outcome = check_outcome.of(CVEEntry.objects.get(pk=self.tomcat.pk), path)
        self.assertEqual(outcome['code'], 'cannot')
        self.assertIn('cannot prove the flaw', outcome['text'])
        zimbra = CVEEntry.objects.create(cve_id='CVE-2022-27924', cvss=7.5, kev=True, affected=[], published_at=timezone.now())
        other = self.match(self.host('mail.example.com', '8.8.15', '192.0.2.11'), cve=zimbra, version='8.8.15')
        found = self.decide(other, (templategen.INSTALLED_PREFIX + 'http/cves/2022/CVE-2022-27924.yaml', ''))
        self.assertEqual(found['state'], proof.NOT_FROM_OUTSIDE)
        self.assertIn('cannot prove the flaw', found['summary'])
