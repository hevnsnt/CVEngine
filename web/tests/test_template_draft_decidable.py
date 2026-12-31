"""An AI scan template is drafted only for a CVE whose detection record says a check from outside can decide it (``detection.draft_decidable``:
``remote_determinable`` yes, or a request or template a check can be tested on). Every other CVE (no record yet, a record with nothing to say,
a version or script read only) ends as a version match, and the CVE page says why. A draft refused because the CVE data does not say what an
affected host shows holds its CVE until the CVE data or record change (``templategen.draft_input_hash``)."""
import datetime
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import detection, templategen
from cveFeed.models import CVEDetection, CVEEntry, GeneratedTemplate

BANNER = {'kind': 'version_banner', 'confidence': 'low', 'params': {'product': 'BIG-IP'}}
PROBE = {'kind': 'http_probe', 'confidence': 'low', 'params': {'method': 'GET', 'path': '/', 'expect_contains': 'x'}}
TEMPLATE = {'kind': 'nuclei_template', 'confidence': 'low', 'params': {'template_id': 'cve-2099-1'}}
SCRIPT = {'kind': 'nse_script', 'confidence': 'low', 'params': {'script': 'http-server-header', 'expect_contains': 'Microsoft-HTTPAPI'}}


def strategy(determinable, *checks):
    return {'remote_checks': list(checks), 'validation': {'remote_determinable': determinable, 'attack_vector': 'network'}}


def entry(n, record=None, references=None):
    cve = CVEEntry.objects.create(cve_id=f'CVE-2099-79{n:02d}', title='t', cvss=9.8, published_at=timezone.now(),
                                  references=references or ['https://example.test/advisory'])
    if record is not None:
        CVEDetection.objects.create(cve_entry=cve, source='rules', strategy=record)
    return CVEEntry.objects.get(pk=cve.pk)


class RuleTests(TestCase):
    def test_the_rule(self):
        self.assertTrue(detection.draft_decidable(strategy('yes', BANNER)))  # the record says a check from outside decides it
        self.assertTrue(detection.draft_decidable(strategy('yes', SCRIPT)))
        self.assertTrue(detection.draft_decidable(strategy('partial', BANNER, PROBE)))  # a request with a matcher
        self.assertTrue(detection.draft_decidable(strategy('partial', TEMPLATE)))
        self.assertFalse(detection.draft_decidable(strategy('partial', BANNER)))  # a version read only
        self.assertFalse(detection.draft_decidable(strategy('partial', SCRIPT, BANNER)))  # a script read shows what the host announces
        self.assertFalse(detection.draft_decidable(strategy('no')))
        self.assertFalse(detection.draft_decidable({'remote_checks': [], 'summary': 'x'}))  # a rules record with nothing to say
        self.assertFalse(detection.draft_decidable({}))
        self.assertFalse(detection.draft_decidable(None))


class AutoFireTests(TestCase):
    def run_tests(self, cve):
        with mock.patch('cveFeed.validation.resolve_template', return_value=(None, 'no installed template covers it')), \
                mock.patch('cveFeed.templatevalidate.enabled', return_value=True), \
                mock.patch.object(templategen, 'generate_template', return_value=mock.Mock(pk=1)) as draft:
            out = templategen.run_cve_tests(cve, ['www.example.test'], ai=True)
        return out, draft

    def test_a_cve_with_no_record_yet_waits_for_it(self):
        out, draft = self.run_tests(entry(1))
        draft.assert_not_called()
        self.assertEqual((out['source'], out['undecided'], out['reason']), ('none', True, templategen.NO_RECORD_REASON))

    def test_a_script_read_only_or_an_empty_record_gets_no_draft(self):
        for n, record in ((2, strategy('partial', SCRIPT, BANNER)), (3, {'remote_checks': [], 'summary': 'x'})):
            out, draft = self.run_tests(entry(n, record))
            draft.assert_not_called()
            self.assertEqual(out['reason'], templategen.UNDECIDED_REASON)

    def test_a_decidable_cve_is_drafted(self):
        for n, record in ((4, strategy('yes', BANNER)), (5, strategy('partial', BANNER, PROBE))):
            out, draft = self.run_tests(entry(n, record))
            draft.assert_called_once()
            self.assertEqual(out['source'], 'candidate')


class LeaseTests(TestCase):
    """``_generation_lease`` is where every caller (auto fire, a validation request, a host action) asks: the rule holds there too."""

    def lease(self, cve):
        from django.core.cache import cache
        key = templategen._generation_lease(cve)
        cache.delete(key)  # the lease's own key: the next call in the same test takes it again
        return key

    def refused(self, cve, input_hash, days_ago=10):
        row = GeneratedTemplate.objects.create(cve_entry=cve, yaml='', status=GeneratedTemplate.STATUS_INVALID, input_hash=input_hash,
                                               validation_reason=templategen.FIXTURE_UNKNOWN_REASON)
        GeneratedTemplate.objects.filter(pk=row.pk).update(created_at=timezone.now() - datetime.timedelta(days=days_ago))
        return row

    def test_an_undecidable_cve_is_refused_before_anything_is_asked(self):
        cve = entry(10, strategy('partial', BANNER))
        with mock.patch('cveFeed.ai_jobs.enqueue') as enqueue, self.assertRaises(templategen.TemplateBudgetExceeded) as ctx:
            templategen.generate_template(cve, project=None)
        enqueue.assert_not_called()
        self.assertIn('a version match is the check', str(ctx.exception))

    def test_a_fixture_refusal_holds_the_cve_until_its_data_changes(self):
        cve = entry(11, strategy('yes', PROBE))
        self.refused(cve, templategen.draft_input_hash(cve))  # past the seven day window: only the hash holds it
        with self.assertRaises(templategen.TemplateBudgetExceeded) as ctx:
            self.lease(cve)
        self.assertIn('asked again when the CVE data, its references or its detection record change', str(ctx.exception))
        CVEEntry.objects.filter(pk=cve.pk).update(references=['https://example.test/advisory', 'https://example.test/poc'])
        self.assertTrue(self.lease(CVEEntry.objects.get(pk=cve.pk)))  # a new reference: asked again

    def test_a_changed_record_lifts_the_hold(self):
        cve = entry(12, strategy('yes', PROBE))
        self.refused(cve, templategen.draft_input_hash(cve))
        CVEDetection.objects.filter(cve_entry=cve).update(strategy=strategy('yes', PROBE, TEMPLATE))
        self.assertTrue(self.lease(CVEEntry.objects.get(pk=cve.pk)))

    def test_a_revision_note_alone_does_not_lift_the_hold(self):
        cve = entry(13, strategy('yes', PROBE))
        self.refused(cve, templategen.draft_input_hash(cve))
        CVEDetection.objects.filter(cve_entry=cve).update(strategy={**strategy('yes', PROBE), 'revision_note': 'rules pass of today'})
        with self.assertRaises(templategen.TemplateBudgetExceeded):
            self.lease(CVEEntry.objects.get(pk=cve.pk))

    def test_a_draft_stored_before_the_hash_or_refused_for_another_reason_holds_nothing_new(self):
        cve = entry(14, strategy('yes', PROBE))
        self.refused(cve, '')
        other = self.refused(cve, templategen.draft_input_hash(cve))
        GeneratedTemplate.objects.filter(pk=other.pk).update(validation_reason='static check: forbidden key redirects')
        self.assertTrue(self.lease(cve))

    def test_the_hash_rides_on_the_job_and_lands_on_the_draft(self):
        cve = entry(15, strategy('yes', PROBE))
        with mock.patch('agentapi.sentinel_dispatch.nuclei_validate_ready'), \
                mock.patch('cveFeed.ai_jobs.enqueue', return_value=mock.Mock(pk=7)) as enqueue:
            templategen.generate_template(cve, project=None)
        context = enqueue.call_args.kwargs['context']
        self.assertEqual(context['input_hash'], templategen.draft_input_hash(cve))
        job = mock.Mock(context=context, attempt=templategen.MAX_GATE_REPAIRS + 1, provider='', model='m', packet={})
        templategen.job_answer(job, 'not a template')  # fails the static check: stored invalid at once
        self.assertEqual(GeneratedTemplate.objects.get(cve_entry=cve).input_hash, context['input_hash'])


class FixtureReasonTests(TestCase):
    def test_the_validator_writes_the_reason_the_hold_reads(self):
        from cveFeed import templatevalidate
        cve = entry(20, strategy('yes', PROBE))
        tmpl = GeneratedTemplate.objects.create(cve_entry=cve, yaml='id: x', status=GeneratedTemplate.STATUS_DRAFT, input_hash='abc')
        templatevalidate._fixture_answer(tmpl, {'vulnerable': None, 'not_affected': None}, timezone.now())
        tmpl.refresh_from_db()
        self.assertEqual((tmpl.status, tmpl.validation_reason), (GeneratedTemplate.STATUS_INVALID, templategen.FIXTURE_UNKNOWN_REASON))
