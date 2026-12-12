"""An AI scan template is not drafted for a CVE no check from outside can decide (local only, or a local or physical flaw with no remote
check in its detection record): every such draft was refused at its fixture because the CVE data cannot say what an affected host shows
over the network, and each one used a share of the small daily template budget."""
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import templategen
from cveFeed.models import CVEDetection, CVEEntry


def entry(n, **fields):
    return CVEEntry.objects.create(cve_id=f'CVE-2099-77{n:02d}', title='t', cvss=7.8, published_at=timezone.now(), **fields)


class NotRemoteDraftTests(TestCase):
    def run_tests(self, cve):
        with mock.patch('cveFeed.validation.resolve_template', return_value=(None, 'no installed template covers it')), \
                mock.patch.object(templategen, 'generate_template', return_value=mock.Mock(pk=1)) as draft:
            out = templategen.run_cve_tests(cve, ['www.example.test'], ai=True)
        return out, draft

    def test_a_local_only_cve_gets_no_draft_and_says_why(self):
        out, draft = self.run_tests(entry(1, local_only=True))
        draft.assert_not_called()
        self.assertEqual((out['source'], out['not_remote']), ('none', True))
        self.assertIn('patch level', out['reason'])

    def test_a_record_with_a_local_vector_and_no_remote_check_gets_no_draft(self):
        cve = entry(2)
        CVEDetection.objects.create(cve_entry=cve, source='rules', strategy={'validation': {'remote_determinable': 'no', 'attack_vector': 'local'}})
        out, draft = self.run_tests(CVEEntry.objects.get(pk=cve.pk))
        draft.assert_not_called()
        self.assertTrue(out['not_remote'])

    def test_a_network_cve_is_still_drafted_even_when_its_record_names_no_remote_check(self):
        cve = entry(3)
        CVEDetection.objects.create(cve_entry=cve, source='rules', strategy={'validation': {'remote_determinable': 'no', 'attack_vector': 'network'}})
        out, draft = self.run_tests(CVEEntry.objects.get(pk=cve.pk))
        draft.assert_called_once()
        self.assertEqual(out['source'], 'candidate')

    def test_a_cve_with_no_record_yet_is_drafted(self):
        out, draft = self.run_tests(entry(4))
        draft.assert_called_once()
        self.assertEqual(out['source'], 'candidate')
