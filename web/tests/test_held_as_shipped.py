"""What a new install sends by itself, one test per path, with nothing but functions that the release before the judged list had too: these tests fail there because
the checks were sent, not because a name is missing. The rule itself is tested in tests.test_held_templates."""
from unittest import mock

from cvengine_scanner import template_index
from django.utils import timezone

from agentapi import ai_checks
from agentapi import sentinel_dispatch as dispatch
from cveFeed import outside_checks, proof, templategen, validation
from cveFeed.models import CVEEntry, CVEMatch
from dashboard.models import ScanPolicy
from tests.test_proof_path import Base

C, V = 'http/cves/', 'http/vulnerabilities/'
# each changes the host without an account: a new password, an account, an uploaded file
WRITERS = [C + p + '.yaml' for p in (
    '2026/CVE-2026-116606', '2026/CVE-2026-23760', '2024/CVE-2024-6670', '2023/CVE-2023-42793', '2023/CVE-2023-27351', '2024/CVE-2024-4358', '2024/CVE-2024-7593',
    '2018/CVE-2018-19410', '2024/CVE-2024-11680', '2017/CVE-2017-12615', '2017/CVE-2017-12617', '2025/CVE-2025-24813', '2020/CVE-2020-25213', '2022/CVE-2022-29464')]
WIPE = C + '2020/CVE-2020-36333.yaml'
READERS = [WIPE, C + '2024/CVE-2024-7120.yaml', V + 'topsec/topsec-topacm-rce.yaml', V + 'other/cacti-weathermap-file-write.yaml']


def run_by(target):
    """The templates a Sentinel of contract 15 picks for a web target: the approved set of the policy, then the tags."""
    credentials, tags = target.get('allow_credential_checks') is True, set(target['tags'])
    out = {'dos'} | (set() if credentials else {'default-login', 'bruteforce'})
    return {path for path, entry in template_index.approved(target['template_policy']['read_only'], credentials).items()
            if not set(entry.get('tags') or ()) & out and (not tags or tags & set(entry.get('tags') or ()))}


class AsShippedTests(Base):
    def setUp(self):
        super().setUp()
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        ScanPolicy.objects.all().delete()  # a new install: every template and the credential checks, on

    def assert_sends_none(self, kind, **asked):
        run = run_by(dispatch._nuclei_target(kind, ['www.example.com'], asked))
        self.assertEqual([path for path in (*WRITERS, *READERS) if path in run], [])

    def test_the_weekly_pass(self):
        self.assert_sends_none('nuclei_deep')

    def test_the_weekly_pass_under_the_read_only_policy(self):
        ScanPolicy.objects.create(nuclei_all_templates=False, allow_credential_checks=False)
        self.assert_sends_none('nuclei_deep')

    def test_the_targeted_pass_by_severity(self):
        self.assert_sends_none('nuclei_targeted', severities=['critical', 'high'])

    def test_the_targeted_pass_by_tag(self):
        for tags in (['wordpress', 'cms'], ['kev'], ['cve'], ['tomcat'], ['rce', 'intrusive']):
            with self.subTest(tags):
                self.assert_sends_none('nuclei_targeted', tags=tags)

    def test_the_signed_in_pass(self):
        items = [mock.Mock(url='https://www.example.com', credential=mock.Mock(pk=1))]
        with mock.patch.object(dispatch, 'dispatch_or_none', return_value={'findings': []}) as sent, \
                mock.patch('cveFeed.auth_checks.entries_for', return_value=[(items[0].credential, [])]):
            list(dispatch.signed_in_stream(self.scan, 'nuclei_deep')(items))
        run = run_by(sent.call_args.args[2])
        self.assertEqual([path for path in (*WRITERS, *READERS) if path in run], [])

    def test_the_check_of_one_cve_that_validation_a_retest_and_the_host_review_ask(self):
        with mock.patch.object(ai_checks, 'builtin_in_use', return_value=True):
            chosen = {path: validation.resolve_template(path.rsplit('/', 1)[-1][:-5])[0] for path in (*WRITERS, WIPE)}
        self.assertEqual({path for path, template in chosen.items() if template}, set())

    def test_a_template_named_by_its_path(self):
        self.assertEqual([path for path in (*WRITERS, *READERS) if not validation.installed_approval(path)[1]], [])

    def test_a_run_of_one_template_leaves_the_server(self):
        with mock.patch.object(dispatch, 'dispatch_many', side_effect=lambda *_a, **_kw: (row for row in ())) as many, \
                mock.patch.object(dispatch, 'dispatch_or_none', return_value=None) as one:
            out = templategen.run_template(templategen.INSTALLED_PREFIX + WIPE, ['www.example.com'], project=self.project)
        many.assert_not_called()
        one.assert_not_called()
        self.assertFalse(out[0]['vulnerable'])

    def test_a_written_check_with_the_request_of_one(self):
        good = outside_checks.templates()['CVE-2024-55591']['yaml']
        text = good.replace('/service-worker.js?local_access_token=cvengine', '/wp-admin/admin-post.php?do_reset_wordpress=1')
        self.assertNotEqual(text, good)
        self.assertNotEqual(templategen.gate_problem(text, 'CVE-2024-55591'), '')

    def test_the_finding_stays_undecided_and_says_why(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2023-27351', cvss=8.2, kev=True, affected=[], published_at=timezone.now())
        match = CVEMatch.objects.create(cve_entry=cve, subdomain=self.sub, matched_product='PaperCut', matched_version='20.0', version_in_range=True, source='tech')
        said = proof.decide(match, None)
        self.assertIn('is held', said['summary'])
        self.assertNotIn(said['state'], (proof.PROVEN, proof.RULED_OUT))
