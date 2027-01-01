"""An AI scan template is not drafted for a CVE whose detection record reads only a version a banner shows (``detection.banner_only``): no
such draft ever passed its fixture, because the CVE data does not say what an affected host shows, so the small daily draft budget goes to
CVEs a template can test. A record with a request check is still drafted; a CVE with no record yet waits for it
(tests/test_template_draft_decidable.py)."""
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import detection, templategen, validation_plan
from cveFeed.models import CVEDetection, CVEEntry

BANNER = {'kind': 'version_banner', 'confidence': 'low', 'params': {'product': 'BIG-IP'}}
PROBE = {'kind': 'http_probe', 'confidence': 'low', 'params': {'method': 'GET', 'path': '/'}}


def strategy(determinable, *checks):
    return {'remote_checks': list(checks), 'validation': {'remote_determinable': determinable, 'attack_vector': 'network'}}


def entry(n, record=None):
    cve = CVEEntry.objects.create(cve_id=f'CVE-2099-78{n:02d}', title='t', cvss=9.8, published_at=timezone.now())
    if record is not None:
        CVEDetection.objects.create(cve_entry=cve, source='rules', strategy=record)
    return CVEEntry.objects.get(pk=cve.pk)


class BannerOnlyRuleTests(TestCase):
    def test_the_rule(self):
        self.assertTrue(detection.banner_only(strategy('partial', BANNER)))
        self.assertTrue(detection.banner_only(strategy('no', BANNER)))
        self.assertFalse(detection.banner_only(strategy('yes', BANNER)))  # a record that says a check decides it
        self.assertFalse(detection.banner_only(strategy('partial', BANNER, PROBE)))  # a request check a template can build on
        self.assertFalse(detection.banner_only(strategy('partial')))  # names no remote check: not a version read either
        self.assertFalse(detection.banner_only({}))
        self.assertFalse(detection.banner_only(None))


class BannerOnlyDraftTests(TestCase):
    def run_tests(self, cve):
        with mock.patch('cveFeed.validation.resolve_template', return_value=(None, 'no installed template covers it')), \
                mock.patch('cveFeed.templatevalidate.enabled', return_value=True), \
                mock.patch.object(templategen, 'generate_template', return_value=mock.Mock(pk=1)) as draft:
            out = templategen.run_cve_tests(cve, ['www.example.test'], ai=True)
        return out, draft

    def test_a_banner_only_cve_gets_no_draft_and_says_a_version_match_is_the_check(self):
        out, draft = self.run_tests(entry(1, strategy('partial', BANNER)))
        draft.assert_not_called()
        self.assertEqual((out['source'], out['banner_only']), ('none', True))
        self.assertIn('no template needed: a version match is the check', out['reason'])

    def test_a_cve_with_a_request_check_is_still_drafted(self):
        out, draft = self.run_tests(entry(2, strategy('partial', BANNER, PROBE)))
        draft.assert_called_once()
        self.assertEqual(out['source'], 'candidate')

    def test_a_decidable_cve_is_drafted_and_a_cve_with_no_record_waits_for_it(self):
        out, draft = self.run_tests(entry(3, strategy('yes', BANNER)))
        draft.assert_called_once()
        out, draft = self.run_tests(entry(4, None))  # no record yet: a draft is asked once the record says a check decides it
        draft.assert_not_called()
        self.assertTrue(out['undecided'])

    def test_a_validation_request_does_not_ask_for_a_draft_either(self):
        cve = entry(5, strategy('partial', BANNER))
        with mock.patch.object(templategen, 'generate_template') as draft:
            out = validation_plan.generate_candidate(1, cve, True)
        draft.assert_not_called()
        self.assertEqual(out['status'], 'not_needed')
