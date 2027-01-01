"""Where a probe read its fact (``ProbeObservation.address``), for the callers that read the stored rows in bulk."""
from datetime import timedelta

from django.utils import timezone

from cveFeed import probes, version_catalogue, version_sources
from cveFeed.models import ProbeObservation
from tests.test_kept_findings import KeptBase

FOUND = probes._observation('version', 'nginx', '1.24.0', confidence=0.95, source='x', port=443)


class AddressTests(KeptBase):
    def address(self):
        return ProbeObservation.objects.get(host=self.sub.name).address

    def test_a_probe_stores_the_one_address_of_the_host(self):
        probes.record(self.project.pk, self.domain.pk, self.sub.name, 'error-page', [FOUND])
        self.assertEqual(self.address(), '192.0.2.10')

    def test_a_caller_that_read_the_rows_itself_says_where_or_it_is_not_known(self):
        for given, stored in (({}, ''), ({'address': '192.0.2.10'}, '192.0.2.10')):
            ProbeObservation.objects.all().delete()
            probes.record(self.project.pk, self.domain.pk, self.sub.name, 'error-page', [FOUND], existing=[], **given)
            self.assertEqual(self.address(), stored)

    def test_a_version_worked_out_of_stored_text_names_no_address(self):
        reading = version_catalogue.reading('nginx', 'nginx', '1.24.0', evidence='nginx/1.24.0', url='/', source='x')
        for extra, stored in (({}, '192.0.2.10'), ({'read_at': timezone.now() - timedelta(days=9)}, '')):
            ProbeObservation.objects.all().delete()
            version_sources.store_readings(self.sub, 'error-page', [{**reading, **extra}], port=443)
            self.assertEqual(self.address(), stored)
