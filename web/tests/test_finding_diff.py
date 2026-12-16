"""The diff state of a CVE match against the previous scan of its host (issue 1117, cveFeed.finding_diff): new, changed, unchanged and
resolved, across three rescans and a finding that goes and comes back, with the findings list's diff facet."""
import json

from django.contrib.auth.models import User
from django.test import Client, TestCase
from django.utils import timezone

from agentapi.auth import create_token
from cveFeed import correlation
from cveFeed.models import CVEEntry, CVEMatch
from dashboard.models import Org, Project, ProjectMembership
from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain
from targetApp.models import Domain


def call(token, method, path, body=None):
    client = Client()
    headers = {'HTTP_AUTHORIZATION': f'Bearer {token}'}
    fn = getattr(client, method.lower())
    response = fn(path, json.dumps(body), content_type='application/json', **headers) if method != 'GET' else fn(path, **headers)
    return response.status_code, (response.json() if response.content else None)


class FindingDiffTests(TestCase):

    @classmethod
    def setUpTestData(cls):
        cls.org = Org.objects.create(name='Diff', slug='diff-org')
        cls.proj = Project.objects.create(name='Diff', slug='diff-proj', insert_date=timezone.now(), org=cls.org)
        cls.domain = Domain.objects.create(name='diff.example', project=cls.proj, insert_date=timezone.now())
        cls.engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
        cls.cve = CVEEntry.objects.create(cve_id='CVE-2021-41773', title='path traversal', published_at=timezone.now())
        cls.alice = User.objects.create_user('diffalice', password='x')
        ProjectMembership.objects.create(user=cls.alice, project=cls.proj, role='user')
        _, cls.token = create_token(cls.alice, 'agent')

    def scan(self):
        return ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2, tasks=[],
                                          results_dir='x')

    def host(self, scan):
        return Subdomain.objects.create(name='www.diff.example', target_domain=self.domain, scan_history=scan)

    def row(self, sub, scan, version='1.18.0'):
        return {'cve_entry_id': self.cve.id, 'subdomain_id': sub.id, 'scan_history_id': scan.id, 'source': 'tech', 'matched_product': 'nginx',
                'matched_version': version, 'version_in_range': True, 'confidence': 0.9, 'distro_status': 'no_data', 'distro_fixed_version': '',
                'evidence': {}}

    def covered(self, sub):
        return ([sub.id], [self.cve.id])

    def test_three_rescans_give_new_then_unchanged_then_changed(self):
        states = []
        for version in ('1.18.0', '1.18.0', '1.20.0'):
            scan = self.scan()
            sub = self.host(scan)
            correlation.save_matches([self.row(sub, scan, version)], covered=self.covered(sub))
            states.append(CVEMatch.objects.get(subdomain=sub).diff_state)
        self.assertEqual(states, ['new', 'unchanged', 'changed'])
        self.assertEqual(len(set(CVEMatch.objects.values_list('finding_key', flat=True))), 1)  # one finding throughout

    def test_a_resolved_finding_is_marked_on_the_earlier_copy_and_new_when_it_comes_back(self):
        first = self.scan()
        first_sub = self.host(first)
        correlation.save_matches([self.row(first_sub, first)], covered=self.covered(first_sub))
        gone = self.scan()
        gone_sub = self.host(gone)
        correlation.save_matches([], covered=self.covered(gone_sub))  # the scan no longer finds it on the host
        self.assertEqual(CVEMatch.objects.get(subdomain=first_sub).resolved_in_host, gone_sub.id)
        back = self.scan()
        back_sub = self.host(back)
        correlation.save_matches([self.row(back_sub, back)], covered=self.covered(back_sub))
        self.assertEqual(CVEMatch.objects.get(subdomain=back_sub).diff_state, 'new')
        self.assertEqual(CVEMatch.objects.get(subdomain=first_sub).resolved_in_host, gone_sub.id)  # history kept: that scan is not current

    def test_a_later_scan_that_holds_the_finding_again_clears_the_mark_of_the_same_scan(self):
        first = self.scan()
        first_sub = self.host(first)
        correlation.save_matches([self.row(first_sub, first)], covered=self.covered(first_sub))
        gone = self.scan()
        gone_sub = self.host(gone)
        correlation.save_matches([], covered=self.covered(gone_sub))
        correlation.save_matches([self.row(gone_sub, gone)], covered=self.covered(gone_sub))  # the same scan finds it after all
        self.assertIsNone(CVEMatch.objects.get(subdomain=first_sub).resolved_in_host)

    def test_the_findings_list_shows_resolved_while_the_host_lacks_the_finding_and_new_once_it_is_back(self):
        first = self.scan()
        first_sub = self.host(first)
        correlation.save_matches([self.row(first_sub, first)], covered=self.covered(first_sub))
        gone = self.scan()
        gone_sub = self.host(gone)
        correlation.save_matches([], covered=self.covered(gone_sub))
        base = '/api/v1/projects/diff-proj/findings'
        status, data = call(self.token, 'GET', f'{base}?diff=resolved')
        self.assertEqual(status, 200)
        self.assertEqual([(r['status'], r['diff'], r['key']) for r in data['results']],
                         [('resolved', 'resolved', CVEMatch.objects.get(subdomain=first_sub).finding_key)])
        self.assertEqual(call(self.token, 'GET', f'{base}?diff=new')[1]['results'], [])
        back = self.scan()
        back_sub = self.host(back)
        correlation.save_matches([self.row(back_sub, back)], covered=self.covered(back_sub))
        self.assertEqual(call(self.token, 'GET', f'{base}?diff=resolved')[1]['results'], [])
        status, data = call(self.token, 'GET', f'{base}?diff=new')
        self.assertEqual((status, [(r['diff'], r['status']) for r in data['results']]), (200, [('new', 'open')]))
        self.assertEqual(call(self.token, 'GET', f'{base}?diff=sideways')[0], 400)
