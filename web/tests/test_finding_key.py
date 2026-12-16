"""The stable finding key of a CVE match (issue 1117): one key for every scan's copy of a finding, carried decisions, the key in the API
and MCP surfaces, the stale-id write, tenancy, and the backfill of migration 0212 (the SQL is the Python rule, batch by batch)."""
import importlib
import json

from django.contrib.auth.models import User
from django.db import connection
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi.auth import create_token
from cveFeed import correlation
from cveFeed.finding_key import cve_key, is_key, product_key
from cveFeed.models import CVEEntry, CVEMatch
from dashboard.models import Org, Project, ProjectMembership
from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain
from targetApp.models import Domain

BACKFILL = importlib.import_module('cveFeed.migrations.0212_cvematch_finding_key')


def call(token, method, path, body=None):
    from django.test import Client
    client = Client()
    headers = {'HTTP_AUTHORIZATION': f'Bearer {token}'}
    data = json.dumps(body) if body is not None else None
    fn = getattr(client, method.lower())
    response = fn(path, data, content_type='application/json', **headers) if method != 'GET' else fn(path, **headers)
    return response.status_code, (response.json() if response.content else None)


def rpc_tool(token, name, args):
    status, data = call(token, 'POST', '/mcp/', {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': name, 'arguments': args}})
    return status, data


class FindingKeyRuleTests(SimpleTestCase):
    """The rule itself, with no database: a key is 64 hex digits, it names the finding and nothing else that moves."""

    def test_the_key_is_a_64_digit_hex_string_and_is_deterministic(self):
        key = cve_key(7, 'www.example.com', 'CVE-2021-41773', 'tech', 'Apache HTTP Server')
        self.assertTrue(is_key(key))
        self.assertEqual(key, cve_key(7, 'www.example.com', 'CVE-2021-41773', 'tech', 'Apache HTTP Server'))

    def test_product_spelling_that_differs_only_in_case_spacing_or_punctuation_is_the_same_product(self):
        base = cve_key(7, 'www.example.com', 'CVE-2021-41773', 'tech', 'NGINX Open Source')
        self.assertEqual(base, cve_key(7, 'www.example.com', 'CVE-2021-41773', 'tech', 'nginx-open_source'))
        self.assertNotEqual(base, cve_key(7, 'www.example.com', 'CVE-2021-41773', 'tech', 'nginx plus'))

    def test_the_host_name_is_case_folded_and_the_source_and_product_are_part_of_the_key(self):
        key = cve_key(7, 'www.example.com', 'CVE-2021-41773', 'tech', 'nginx')
        self.assertEqual(key, cve_key(7, 'WWW.Example.com', 'CVE-2021-41773', 'tech', 'nginx'))
        self.assertNotEqual(key, cve_key(7, 'www.example.com', 'CVE-2021-41773', 'port', 'nginx'))
        self.assertNotEqual(key, cve_key(7, 'www.example.com', 'CVE-2021-41774', 'tech', 'nginx'))
        self.assertNotEqual(key, cve_key(7, 'api.example.com', 'CVE-2021-41773', 'tech', 'nginx'))

    def test_two_projects_never_share_a_key(self):
        self.assertNotEqual(cve_key(7, 'www.example.com', 'CVE-2021-41773', 'tech', 'nginx'),
                            cve_key(8, 'www.example.com', 'CVE-2021-41773', 'tech', 'nginx'))

    def test_a_product_key_keeps_only_ascii_letters_and_digits(self):
        self.assertEqual(product_key('Apache HTTP Server 2.4 (Unix)'), 'apachehttpserver24unix')
        self.assertEqual(product_key(''), '')
        self.assertFalse(is_key('ABC'))
        self.assertFalse(is_key('g' * 64))


class _Scans(TestCase):
    """Two organizations, each with a domain, and a few scans of the same host, as a rescan stores them."""

    @classmethod
    def setUpTestData(cls):
        cls.org_a, cls.org_b = Org.objects.create(name='Key A', slug='key-a'), Org.objects.create(name='Key B', slug='key-b')
        cls.proj = Project.objects.create(name='Key A', slug='key-a-proj', insert_date=timezone.now(), org=cls.org_a)
        cls.proj_b = Project.objects.create(name='Key B', slug='key-b-proj', insert_date=timezone.now(), org=cls.org_b)
        cls.domain = Domain.objects.create(name='key.example', project=cls.proj, insert_date=timezone.now())
        cls.domain_b = Domain.objects.create(name='key.example', project=cls.proj_b, insert_date=timezone.now())
        cls.engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
        cls.cve = CVEEntry.objects.create(cve_id='CVE-2021-41773', title='path traversal', published_at=timezone.now())

    def scan(self, domain=None, status=2, tasks=None):
        return ScanHistory.objects.create(domain=domain or self.domain, scan_type=self.engine, start_scan_date=timezone.now(),
                                          scan_status=status, tasks=tasks if tasks is not None else [], results_dir='x')

    def host(self, scan, name='www.key.example', domain=None):
        return Subdomain.objects.create(name=name, target_domain=domain or self.domain, scan_history=scan)

    def row(self, sub, scan, source='tech', product='nginx', version='1.18.0'):
        return {'cve_entry_id': self.cve.id, 'subdomain_id': sub.id, 'scan_history_id': scan.id, 'source': source,
                'matched_product': product, 'matched_version': version, 'version_in_range': True, 'confidence': 0.9,
                'distro_status': 'no_data', 'distro_fixed_version': '', 'evidence': {}}


class FindingKeyCorrelationTests(_Scans):

    def test_three_rescans_of_one_host_keep_one_key_and_three_rows(self):
        copies = []
        for _ in range(3):
            scan = self.scan()
            sub = self.host(scan)
            correlation.save_matches([self.row(sub, scan)])
            copies.append(CVEMatch.objects.get(subdomain=sub))
        keys = {m.finding_key for m in copies}
        self.assertEqual(len(keys), 1)
        self.assertTrue(is_key(keys.pop()))
        self.assertEqual(len({m.pk for m in copies}), 3)  # three rows, one finding

    def test_the_key_is_the_rule_applied_to_the_host_project_and_cve(self):
        scan = self.scan()
        sub = self.host(scan, name='WWW.Key.example')
        correlation.save_matches([self.row(sub, scan)])
        self.assertEqual(CVEMatch.objects.get(subdomain=sub).finding_key,
                         cve_key(self.proj.pk, 'WWW.Key.example', 'CVE-2021-41773', 'tech', 'nginx'))

    def test_the_same_host_name_in_another_organization_gets_another_key(self):
        scan_a, scan_b = self.scan(), self.scan(domain=self.domain_b)
        correlation.save_matches([self.row(self.host(scan_a), scan_a)])
        correlation.save_matches([self.row(self.host(scan_b, domain=self.domain_b), scan_b)])
        keys = [m.finding_key for m in CVEMatch.objects.order_by('pk')]
        self.assertEqual(len(keys), 2)
        self.assertNotEqual(keys[0], keys[1])

    def test_a_false_positive_mark_survives_three_rescans(self):
        first = self.scan()
        sub = self.host(first)
        correlation.save_matches([self.row(sub, first)])
        CVEMatch.objects.filter(subdomain=sub).update(remediation_status='false_positive', remediation_note='not this host')
        for _ in range(2):
            scan = self.scan()
            correlation.save_matches([self.row(self.host(scan), scan)])
        latest = CVEMatch.objects.order_by('-subdomain__scan_history_id', '-id').first()
        self.assertEqual((latest.remediation_status, latest.remediation_note), ('false_positive', 'not this host'))

    def test_a_sibling_that_stays_keeps_its_own_decision(self):
        # the same CVE on one host by two sources (tech and port): a rescan keeps both, so neither decision moves to the other
        first = self.scan()
        sub = self.host(first)
        correlation.save_matches([self.row(sub, first, source='tech'), self.row(sub, first, source='port')])
        CVEMatch.objects.filter(subdomain=sub, source='tech').update(remediation_status='open')
        CVEMatch.objects.filter(subdomain=sub, source='port').update(remediation_status='fixed', remediation_note='port closed')
        second = self.scan()
        sub2 = self.host(second)
        correlation.save_matches([self.row(sub2, second, source='tech'), self.row(sub2, second, source='port')])
        by_source = {m.source: (m.remediation_status, m.remediation_note) for m in CVEMatch.objects.filter(subdomain=sub2)}
        self.assertEqual(by_source, {'tech': ('open', ''), 'port': ('fixed', 'port closed')})

    def test_a_row_written_before_the_key_existed_takes_it_when_its_host_is_written_again(self):
        old_scan = self.scan()
        old_sub = self.host(old_scan)
        old = CVEMatch.objects.create(cve_entry=self.cve, subdomain=old_sub, scan_history=old_scan, matched_product='nginx',
                                      matched_version='1.18.0', source='tech', remediation_status='open')
        self.assertEqual(old.finding_key, '')
        correlation.save_matches([self.row(old_sub, old_scan)])
        old.refresh_from_db()
        self.assertEqual(old.finding_key, cve_key(self.proj.pk, 'www.key.example', 'CVE-2021-41773', 'tech', 'nginx'))
        self.assertEqual(CVEMatch.objects.filter(subdomain=old_sub).count(), 1)  # the same row, not a new one

    def test_a_decision_on_a_row_the_previous_release_wrote_without_a_key_still_carries(self):
        # during an update the older release writes rows with no key: the next scan's copy takes the decision of its finding all the same
        old_scan = self.scan()
        old_sub = self.host(old_scan)
        CVEMatch.objects.create(cve_entry=self.cve, subdomain=old_sub, scan_history=old_scan, matched_product='nginx',
                                matched_version='1.18.0', source='tech', remediation_status='false_positive', remediation_note='not here')
        scan = self.scan()
        sub = self.host(scan)
        correlation.save_matches([self.row(sub, scan)])
        match = CVEMatch.objects.get(subdomain=sub)
        self.assertEqual((match.remediation_status, match.remediation_note), ('false_positive', 'not here'))
        self.assertEqual(match.finding_key, cve_key(self.proj.pk, 'www.key.example', 'CVE-2021-41773', 'tech', 'nginx'))

    def test_the_write_of_a_changed_version_keeps_the_key(self):
        first = self.scan()
        correlation.save_matches([self.row(self.host(first), first, version='1.18.0')])
        second = self.scan()
        correlation.save_matches([self.row(self.host(second), second, version='1.20.0')])
        keys = set(CVEMatch.objects.values_list('finding_key', flat=True))
        self.assertEqual(len(keys), 1)


class FindingKeyApiTests(_Scans):
    """The key in the findings list, the filter, the stale-id write and the MCP tool, for the current inventory of one project."""

    def setUp(self):
        self.alice = User.objects.create_user('keyalice', password='x')
        ProjectMembership.objects.create(user=self.alice, project=self.proj, role='user')
        _, self.token = create_token(self.alice, 'agent')
        bob = User.objects.create_user('keybob', password='x')
        ProjectMembership.objects.create(user=bob, project=self.proj_b, role='user')  # another organization's member
        _, self.token_b = create_token(bob, 'other org')
        self.older = self.scan()
        self.older_sub = self.host(self.older)
        correlation.save_matches([self.row(self.older_sub, self.older)])
        self.current = self.scan()
        self.current_sub = self.host(self.current)
        correlation.save_matches([self.row(self.current_sub, self.current)])
        self.old_match = CVEMatch.objects.get(subdomain=self.older_sub)
        self.match = CVEMatch.objects.get(subdomain=self.current_sub)
        self.key = self.match.finding_key
        self.base = '/api/v1/projects/key-a-proj'

    def test_each_cve_row_carries_its_key_and_the_key_filter_returns_that_finding(self):
        status, data = call(self.token, 'GET', f'{self.base}/findings?type=cve')
        self.assertEqual(status, 200)
        self.assertEqual([r['key'] for r in data['results']], [self.key])
        status, data = call(self.token, 'GET', f'{self.base}/findings?key={self.key}')
        self.assertEqual((status, [r['id'] for r in data['results']]), (200, [self.match.id]))

    def test_a_malformed_key_is_refused_before_any_query(self):
        self.assertEqual(call(self.token, 'GET', f'{self.base}/findings?key=not-a-key')[0], 400)

    def test_a_status_change_on_an_earlier_scans_id_lands_on_the_current_copy_and_keeps_the_history(self):
        status, data = call(self.token, 'PATCH', f'{self.base}/matches/{self.old_match.id}',
                            {'status': 'false_positive', 'note': 'checked on the host'})
        self.assertEqual(status, 200)
        self.assertEqual((data['id'], data['key']), (self.match.id, self.key))
        self.match.refresh_from_db()
        self.old_match.refresh_from_db()
        self.assertEqual((self.match.remediation_status, self.match.remediation_note), ('false_positive', 'checked on the host'))
        self.assertEqual(self.old_match.remediation_status, 'open')  # the older copy keeps its own record

    def test_a_decision_reaches_a_copy_of_a_scan_that_is_still_running(self):
        running = self.scan(status=1)
        running_sub = self.host(running)
        correlation.save_matches([self.row(running_sub, running)])
        status, _ = call(self.token, 'PATCH', f'{self.base}/matches/{self.match.id}', {'status': 'fixed', 'note': 'patched'})
        self.assertEqual(status, 200)
        self.assertEqual(CVEMatch.objects.get(subdomain=running_sub).remediation_status, 'fixed')

    def test_a_note_follows_the_finding_to_the_next_scan(self):
        status, _ = call(self.token, 'POST', f'{self.base}/findings/match/{self.match.id}/comments', {'text': 'checked on the host'})
        self.assertIn(status, (200, 201))
        later = self.scan()
        later_sub = self.host(later)
        correlation.save_matches([self.row(later_sub, later)])
        new = CVEMatch.objects.get(subdomain=later_sub)
        status, data = call(self.token, 'GET', f'{self.base}/findings/match/{new.id}/comments')
        self.assertEqual((status, [c['text'] for c in data['results']]), (200, ['checked on the host']))
        status, data = call(self.token, 'GET', f'{self.base}/findings?type=cve')
        self.assertEqual([r['comment_count'] for r in data['results']], [1])

    def test_another_organizations_token_sees_and_changes_none_of_it(self):
        status, data = call(self.token_b, 'GET', f'/api/v1/projects/key-b-proj/findings?key={self.key}')
        self.assertEqual((status, data['results']), (200, []))
        status, _ = call(self.token_b, 'PATCH', f'/api/v1/projects/key-b-proj/matches/{self.match.id}', {'status': 'fixed'})
        self.assertEqual(status, 404)
        status, _ = call(self.token_b, 'PATCH', f'{self.base}/matches/{self.match.id}', {'status': 'fixed'})
        self.assertIn(status, (401, 403, 404))
        self.match.refresh_from_db()
        self.assertEqual(self.match.remediation_status, 'open')

    def test_the_mcp_tool_returns_the_key_and_filters_by_it(self):
        status, data = rpc_tool(self.token, 'list_findings', {'project': 'key-a-proj', 'type': 'cve', 'key': self.key})
        self.assertEqual(status, 200)
        rows = json.loads(data['result']['content'][0]['text'])['results']
        self.assertEqual([(r['id'], r['key']) for r in rows], [(self.match.id, self.key)])
        status, data = rpc_tool(self.token, 'list_findings', {'project': 'key-a-proj', 'key': self.key, 'bogus': 1})
        self.assertTrue(data['result']['isError'])  # the schema refuses an argument it does not list


class FindingKeyBackfillTests(_Scans):
    """Migration 0212: the SQL backfill writes the same key as the Python rule, in batches, idempotently and resumably."""

    def setUp(self):
        super().setUp()
        for i, source in enumerate(('tech', 'port', 'tech')):
            scan = self.scan()
            sub = self.host(scan, name=f'h{i}.key.example')
            correlation.save_matches([self.row(sub, scan, source=source, product=('NGINX Open Source', 'nginx plus', 'OpenSSL 1.1')[i])])
        self.expected = dict(CVEMatch.objects.values_list('pk', 'finding_key'))
        CVEMatch.objects.update(finding_key='')

    def backfill(self):
        BACKFILL.backfill_keys(None, _Editor())

    def test_the_sql_backfill_writes_the_python_key(self):
        self.backfill()
        self.assertEqual(dict(CVEMatch.objects.values_list('pk', 'finding_key')), self.expected)

    def test_a_second_run_changes_no_row(self):
        self.backfill()
        with connection.cursor() as cursor:
            cursor.execute(BACKFILL.BACKFILL_SQL, [0, 10 ** 9])
            self.assertEqual(cursor.rowcount, 0)
        self.assertEqual(dict(CVEMatch.objects.values_list('pk', 'finding_key')), self.expected)

    def test_small_batches_give_the_same_keys(self):
        original = BACKFILL.BATCH
        BACKFILL.BATCH = 1
        try:
            self.backfill()
        finally:
            BACKFILL.BATCH = original
        self.assertEqual(dict(CVEMatch.objects.values_list('pk', 'finding_key')), self.expected)

    def test_a_run_that_stopped_part_way_is_finished_by_the_next_and_keeps_written_keys(self):
        first = min(self.expected)
        keep = {first: self.expected[first]}
        CVEMatch.objects.filter(pk=first).update(finding_key=self.expected[first])
        self.backfill()
        self.assertEqual(dict(CVEMatch.objects.values_list('pk', 'finding_key')), self.expected)
        self.assertEqual(keep[first], CVEMatch.objects.get(pk=first).finding_key)


class _Editor:
    """What the migration's function reads from its schema editor: the connection."""
    connection = connection
