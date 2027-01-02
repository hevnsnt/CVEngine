"""One organization's Sentinel does not end a file upstream signed for the others (``sentinel_dispatch._ask_organizations``)."""
import datetime
from unittest import mock

from django.core.cache import cache
from django.utils import timezone

from agentapi import sentinel_dispatch
from cveFeed import templatevalidate
from cveFeed.models import CVEMatch, GeneratedTemplate
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain
from targetApp.models import Domain
from tests.test_template_validation import GOOD as WRITTEN
from tests.test_upstream_untested import Hosts


class OrganizationTests(Hosts):
    """A file upstream signed is the check of every organization. Without the built-in scanner their own Sentinels judge it."""

    NO, YES = (False, 'unknown field in the template', None, ''), (True, 'ok', True, '')

    def setUp(self):
        super().setUp()
        cache.clear()
        self.second = Project.objects.create(name='B', slug='b', org=Org.objects.create(name='B', slug='b'), insert_date=timezone.now())
        self.match(self.host('a.example.com', '', '192.0.2.10'), version='', in_range=None, cve=self.good)
        self.says, self.orgs = {'up': self.NO, 'b': self.YES}, []
        for patched in (mock.patch('agentapi.ai_checks.builtin_in_use', return_value=False), mock.patch.object(sentinel_dispatch, 'any_scanner_for', return_value=True),
                        mock.patch.object(sentinel_dispatch, '_carrier_project', return_value=self.project), mock.patch.object(sentinel_dispatch, '_ask_draft', side_effect=self.verdict)):
            patched.start()
            self.addCleanup(patched.stop)

    def verdict(self, project, _text):
        self.orgs.append(project.slug)
        return self.says[project.slug]

    def second_has_it(self):
        now = timezone.now()
        domain = Domain.objects.create(name='example.org', project=self.second, insert_date=now)
        scan = ScanHistory.objects.create(domain=domain, scan_type=EngineType.objects.first(), start_scan_date=now, scan_status=2, stop_scan_date=now)
        sub = Subdomain.objects.create(name='b.example.org', target_domain=domain, scan_history=scan)
        CVEMatch.objects.create(cve_entry=self.good, subdomain=sub, scan_history=scan, matched_product='nginx', matched_version='', version_in_range=None, source='port', evidence={})

    def pass_(self, **after):
        templatevalidate.run_pending(now=timezone.now() + datetime.timedelta(**after))
        return self.row()

    def test_the_no_of_the_only_organization_that_has_the_product_waits(self):
        self.sync()
        row = self.pass_()
        self.assertEqual((row.status, row.validation_reason), ('draft', f'waiting: {sentinel_dispatch.ONE_NO}'))
        self.pass_(hours=1)
        self.assertEqual(self.orgs, ['up'])  # its answer is kept for a day
        self.second_has_it()
        self.assertEqual(self.pass_(hours=2).status, 'valid')

    def test_it_ends_with_its_window_and_comes_back_once_for_a_second_organization(self):
        self.sync()
        self.pass_()
        self.assertEqual(self.pass_(days=8).status, 'expired')
        self.assertEqual(self.pass_(days=9).status, 'expired')
        self.second_has_it()
        self.assertEqual(self.pass_(days=10).status, 'valid')
        GeneratedTemplate.objects.update(status='expired', validation_reason=f'expired ({sentinel_dispatch.ONE_NO})')
        self.assertEqual(self.pass_(days=11).status, 'expired')

    def test_two_organizations_that_say_no_close_it(self):
        self.says['b'] = self.NO
        self.second_has_it()
        self.sync()
        row = self.pass_()
        self.assertEqual((row.status, sorted(self.orgs)), ('invalid', ['b', 'up']))
        self.assertIn('the scanner did not accept the template', row.validation_reason)

    def test_the_built_in_scanner_and_a_server_with_one_organization_close_it_alone(self):
        self.sync()
        text = self.row().yaml
        with mock.patch('agentapi.ai_checks.builtin_in_use', return_value=True):
            self.assertEqual(sentinel_dispatch.try_nuclei_validate(text, None), self.NO)
        Org.objects.exclude(pk=self.org.pk).delete()
        self.assertEqual(self.pass_().status, 'invalid')

    def test_one_the_ai_wrote_is_still_closed_by_the_only_organization(self):
        row = GeneratedTemplate.objects.create(cve_entry=self.good, template_id='x', yaml=WRITTEN, status='draft')
        self.assertFalse(sentinel_dispatch._signed_by_upstream(row.yaml))
        self.assertEqual(sentinel_dispatch._ask_organizations(self.project, row.yaml), self.NO)
