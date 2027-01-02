"""AI-written check drafts: the deterministic clean-up before the safety gate (cveFeed.templategen.normalize_draft), the own-target rule moved into
the gate so the one repair pass sees it, the writer's prompt, and the auto-fire run that fires again once a CVE that found no target has matches.
The drafts below are the real ones a server stored as invalid (only the CVE text trimmed): 22 of its 28 drafts died on ``redirects: false``, two
on a network block's ``read``, one on a network ``port``. The gate itself is not loosened: every refusal it made before still stands for
anything that is not exactly one of those no-op keys."""
from unittest import mock

from django.test import SimpleTestCase, TestCase

from cveFeed import ai_jobs, check_allowlist, templategen
from cveFeed.autofire import fire_for_cve, hot_cves_without_run
from cveFeed.models import AIJob, AutoFireRun, CVEEntry, GeneratedTemplate
from cveFeed.validation import own_target_problem
from cveFeed.models import CVEMatch
from startScan.models import Subdomain
from tests.test_version_sources import VersionFixture

REDIRECTS_FALSE = '''id: cve-2018-2799
info:
  name: "Oracle Java JAXP Affected Version Disclosure"
  author: "cvengine-ai"
  severity: medium
  description: "Passively checks whether the HTTP response headers disclose an affected Oracle Java version."
  reference:
    - "https://www.oracle.com/security-alerts/cpuapr2018.html"
  tags:
    - "cve"
    - "cve-2018-2799"
    - "java"
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    redirects: false
    matchers:
      - type: regex
        part: header
        regex:
          - "(?i)(1\\\\.8\\\\.0[_-]162|8u162|1\\\\.7\\\\.0[_-]171|7u171)"
'''

READ_TRUE = '''id: "cve-2026-35385"
info:
  name: "OpenBSD OpenSSH permission bypass"
  author: "cvengine-ai"
  severity: "high"
  description: "OpenSSH before 10.3 banner check."
  tags:
    - "cve-2026-35385"
    - "openssh"
network:
  - host:
      - "{{Hostname}}"
    read: true
    matchers:
      - type: regex
        regex:
          - "^SSH-[0-9]+\\\\.[0-9]+-OpenSSH_([0-9]+\\\\.[0-9]+)"
'''

OWN_PORT = '''id: "cve-2026-141382"
info:
  name: "Exim SMTP Versions Before 4.100.3"
  author: "cvengine-ai"
  severity: high
  description: "Detects Exim SMTP banners reporting a version earlier than 4.100.3."
  tags: "cve-2026-141382,exim,smtp"
network:
  - host:
      - "{{Hostname}}"
    port: 25
    read-size: 1024
    matchers:
      - type: regex
        part: data
        regex:
          - "Exim 4\\\\.(?:[0-9]{1,2}|100\\\\.[0-2])(?:[ .]|$)"
'''


class NormalizeTests(SimpleTestCase):
    def test_redirects_false_is_taken_out_and_the_draft_passes_the_gate(self):
        self.assertEqual(templategen.gate_problem(REDIRECTS_FALSE, 'CVE-2018-2799'), '')  # the default written out: the key that refused 22 drafts
        text, notes = templategen.normalize_draft(REDIRECTS_FALSE)
        self.assertNotIn('redirects', text)
        self.assertEqual(notes, ['removed redirects: false (the default)'])
        self.assertEqual(templategen.gate_problem(text, 'CVE-2018-2799'), '')
        before, after = templategen.load_template(REDIRECTS_FALSE), templategen.load_template(text)
        del before['http'][0]['redirects']
        self.assertEqual(before, after)  # exactly the same check otherwise

    def test_the_other_no_op_redirect_keys(self):
        for line in ('host-redirects: false', 'max-redirects: 0'):
            text, notes = templategen.normalize_draft(REDIRECTS_FALSE.replace('redirects: false', line))
            self.assertNotIn('redirects', text, line)
            self.assertTrue(notes)

    def test_a_redirect_that_does_something_is_left_for_the_gate(self):
        for line in ('redirects: true', 'host-redirects: true', 'redirects: "false"'):
            text = REDIRECTS_FALSE.replace('redirects: false', line)
            self.assertEqual(templategen.normalize_draft(text), (text, []), line)
            self.assertTrue(templategen.gate_problem(text, 'CVE-2018-2799').startswith('static check: ') and 'redirects' in templategen.gate_problem(text, 'CVE-2018-2799'), line)

    def test_a_key_on_a_list_items_first_line_is_left_as_written(self):
        text = REDIRECTS_FALSE.replace('  - method: GET\n', '  - redirects: false\n    method: GET\n').replace('    redirects: false\n    matchers', '    matchers')
        self.assertEqual(templategen.normalize_draft(text), (text, []))

    def test_a_network_read_becomes_read_size(self):
        self.assertEqual(check_allowlist.allowlist_problem(READ_TRUE), "template not validated: a network block uses a key not on the allowlist: 'read'")
        text, notes = templategen.normalize_draft(READ_TRUE)
        self.assertIn('    read-size: 1024\n', text)
        self.assertNotIn('read: true', text)
        self.assertEqual(notes, ['wrote read: true as read-size'])
        self.assertEqual(check_allowlist.allowlist_problem(text), '')
        numbered, _notes = templategen.normalize_draft(READ_TRUE.replace('read: true', 'read: 512'))
        self.assertIn('read-size: 512', numbered)

    def test_a_read_beside_a_read_size_keeps_the_read_size(self):
        text = READ_TRUE.replace('    read: true\n', '    read: true\n    read-size: 2048\n')
        cleaned, notes = templategen.normalize_draft(text)
        self.assertNotIn('read: true', cleaned)
        self.assertEqual(cleaned.count('read-size'), 1)
        self.assertIn('read-size: 2048', cleaned)
        self.assertEqual(check_allowlist.allowlist_problem(cleaned), '')
        two = READ_TRUE.replace('network:\n', 'network:\n  - host:\n      - "{{Host}}"\n    read: 1\n    read-size: 9\n    matchers:\n'
                                '      - type: word\n        words:\n          - "OpenSSH"\n')
        self.assertEqual(templategen.normalize_draft(two), (two, []))  # one block sized, one not: left as written

    def test_nothing_to_clean_and_unreadable_text_are_returned_as_they_are(self):
        self.assertEqual(templategen.normalize_draft(OWN_PORT), (OWN_PORT, []))
        self.assertEqual(templategen.normalize_draft('id: [unclosed'), ('id: [unclosed', []))
        self.assertEqual(templategen.normalize_draft(''), ('', []))

    def test_a_network_port_fails_the_gate_so_the_repair_pass_sees_it_with_a_plain_hint(self):
        self.assertEqual(own_target_problem(OWN_PORT),
                         'template not validated: a network check names its own port; it may reach only the port of the task')  # the real failure
        problem = templategen.gate_problem(OWN_PORT, 'CVE-2026-141382')
        self.assertIn("'port'", problem)
        self.assertIn('Delete the port key', templategen.repair_hint(problem))
        on_host = OWN_PORT.replace('    port: 25\n', '').replace('"{{Hostname}}"', '"{{Hostname}}:25"')
        self.assertTrue(templategen.gate_problem(on_host, 'CVE-2026-141382'))
        self.assertIn('Name no port', templategen.repair_hint(own_target_problem(on_host)))
        self.assertIn('a check follows no redirect', templategen.repair_hint('static check: host-redirects needs max-redirects, 1 to 3'))

    def test_the_writer_is_told_each_rule(self):
        prompt = templategen.SYSTEM_PROMPT
        self.assertIn('No redirects, host-redirects or max-redirects key', prompt)
        self.assertIn(templategen.ONE_PAGE, prompt)  # cveFeed.request_rule: a request it refuses is paid for and runs nowhere
        self.assertIn('no port or read key in network blocks', prompt)


class JobAnswerTests(TestCase):
    def setUp(self):
        self.cve = CVEEntry.objects.create(cve_id='CVE-2018-2799', title='Java JAXP', cvss=5.3, affected=[])

    def job(self, attempt=1):
        return AIJob.objects.create(kind='template_generation', dedupe=f'template:{self.cve.pk}', context={'cve': self.cve.pk},
                                    packet={'parts': [{'text': 'Write a nuclei detection template for this CVE:'}]}, attempt=attempt)

    def test_a_redirects_false_draft_is_cleaned_and_kept_as_a_draft_without_a_repair_request(self):
        with mock.patch.object(templategen, 'validate_anywhere', return_value=(True, 'ok')) as validate:
            out = templategen.job_answer(self.job(), REDIRECTS_FALSE)
        self.assertIsNone(out)
        row = GeneratedTemplate.objects.get()
        self.assertEqual(row.status, GeneratedTemplate.STATUS_DRAFT)
        self.assertNotIn('redirects', row.yaml)
        validate.assert_called_once()

    def test_a_draft_naming_its_own_port_is_sent_back_once_with_the_reason(self):
        self.cve.cve_id = 'CVE-2026-141382'
        self.cve.save(update_fields=['cve_id'])
        with mock.patch.object(templategen, '_repair_room', return_value=True):
            out = templategen.job_answer(self.job(), OWN_PORT)
        self.assertIsInstance(out, ai_jobs.Retry)
        self.assertFalse(GeneratedTemplate.objects.exists())
        rejection = next(p for p in out.parts if p.get('fence') == 'REJECTION')
        self.assertIn("'port'", rejection['data']['reason'])
        self.assertIn('Delete the port key', rejection['data']['how_to_fix'])


class RefireTests(VersionFixture, TestCase):
    def test_a_run_with_no_target_fires_again_once_the_cve_has_more_matches(self):
        empty = CVEEntry.objects.create(cve_id='CVE-2099-71', kev=True, affected=[])
        AutoFireRun.objects.create(cve_entry=empty, tier='fire', status='no_targets', matches_found=0)
        self.assertNotIn(empty.id, {c.id for c in hot_cves_without_run()})
        scan = self.host_scan(names=('app.rt.test',))
        sub = Subdomain.objects.get(scan_history=scan, name='app.rt.test')
        CVEMatch.objects.create(cve_entry=empty, subdomain=sub, scan_history=scan, source='tech', matched_product='Acme', confidence=0.6)
        self.assertIn(empty.id, {c.id for c in hot_cves_without_run()})  # a host matched after the run: fired again
        with mock.patch('cveFeed.autofire.confirm_matches'):
            fire_for_cve(empty, test_dispatcher=lambda *a: None)
        self.assertNotIn(empty.id, {c.id for c in hot_cves_without_run()})  # fired: not fired again for the same match

    def test_firing_again_moves_the_run_time(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2099-72', kev=True, affected=[])
        old = AutoFireRun.objects.create(cve_entry=cve, tier='fire', status='no_targets', matches_found=3)
        run = fire_for_cve(cve, test_dispatcher=lambda *a: None)
        self.assertEqual((run.status, run.matches_found), ('no_targets', 0))
        self.assertGreater(run.created_at, old.created_at)
        self.assertEqual(AutoFireRun.objects.filter(cve_entry=cve).count(), 1)
