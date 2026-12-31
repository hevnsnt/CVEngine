"""The merged service record (cveFeed.service_records): its rules on plain facts, its feeds, and the measure over REST and MCP."""
from datetime import timedelta
from types import SimpleNamespace
from unittest import mock

from django.contrib.auth.models import User
from django.test import SimpleTestCase
from django.utils import timezone

from agentapi.auth import create_token
from cveFeed import port_inventory, probes, service_records, version_sources, web_identity
from cveFeed.models import ProbeObservation
from dashboard.models import ProjectMembership
from tests import service_lab
from tests.test_agentapi import call, tool_call
from tests.test_service_inventory import Lab

NOW = timezone.now()


def fact(product, version='', source='port scan', days=0, confidence=0.9, **kw):
    return service_records.fact(product, version, source, NOW - timedelta(days=days), confidence, **kw)


class MergeTests(SimpleTestCase):
    def test_every_other_version_is_a_conflict_with_its_source(self):
        record = service_records.merge([fact('nginx', '1.18.0', days=9), fact('nginx', '1.20.1', 'web identity read')])
        self.assertEqual((record['outcome'], record['version'], record['read_by']), ('version', '1.20.1', 'web identity read'))
        self.assertEqual([(c['version'], c['source']) for c in record['conflicts']], [('1.18.0', 'port scan')])

    def test_a_stated_version_beats_a_newer_inferred_one(self):
        record = service_records.merge([fact('nginx', '1.18.0', days=9), fact('nginx', '1.20.1', 'guess', confidence=0.5)])
        self.assertEqual(record['version'], '1.18.0')

    def test_a_package_build_is_the_same_release_told_in_full(self):
        record = service_records.merge([fact('Apache httpd', '2.4.41'), fact('Apache HTTP Server', '2.4.41-4ubuntu3', days=1)])
        self.assertEqual((record['version'], record['conflicts']), ('2.4.41-4ubuntu3', []))

    def test_a_range_stays_a_range(self):
        record = service_records.merge([fact('PostgreSQL DB', '9.6.0 or later')])
        self.assertEqual((record['outcome'], record['version'], record['range_text']), ('range', '', '9.6.0 or later'))

    def test_a_protocol_number_is_no_version(self):
        for name, number in (('Microsoft HTTPAPI httpd', '2.0'), ('awselb', '2.0')):
            self.assertEqual(service_records.merge([fact(name, number)])['version'], '', name)

    def test_the_server_speaks_before_the_edge_and_the_runtime(self):
        record = service_records.merge([fact('PHP', '8.1.2'), fact('Cloudflare'), fact('nginx')], {'web': True, 'complete': True})
        self.assertEqual((record['product'], record['edge'], record['outcome']), ('nginx', 'Cloudflare', 'hidden'))
        self.assertIn(('PHP', '8.1.2'), [(c['product'], c['version']) for c in record['components']])

    def test_no_outcome_is_blank_and_every_open_question_has_a_next_check(self):
        cases = {'unidentified': ([], {}), 'pending': ([fact('nginx')], {'web': True}), 'edge': ([fact('Cloudflare')], {}),
                 'hidden': ([fact('nginx')], {'web': True, 'complete': True, 'web_asked': True, 'web_answered': True})}
        for outcome, (facts, asked) in cases.items():
            record = service_records.merge(facts, asked)
            self.assertEqual(record['outcome'], outcome)
            self.assertTrue(record['reason'] and record['next_check'], outcome)


class ReadTests(SimpleTestCase):
    def test_two_answers_must_omit_a_version_before_it_goes(self):
        port = SimpleNamespace(version='1.18.0', cpe='', extra={}, last_seen=NOW)
        self.assertTrue(port_inventory._tolerated(port, NOW))
        self.assertTrue(port_inventory._tolerated(port, NOW + timedelta(hours=2)))
        self.assertFalse(port_inventory._tolerated(port, NOW + timedelta(hours=25)))
        self.assertEqual(port.extra[port_inventory.EARLIER_KEY]['version'], '1.18.0')

    def test_a_report_that_names_a_product_twice_keeps_its_version(self):
        rows = [{'port': 443, 'kind': 'version', 'product': 'nginx', 'version': v, 'confidence': c} for v, c in (('1.20.1', 0.9), ('', 0.9))]
        self.assertEqual([r['version'] for r in probes.best_of(rows)], ['1.20.1'])

    def test_a_word_that_names_nothing_is_not_a_product(self):
        for server in ('Server', 'unknown', 'www.example.com'):
            answers = [{'status': 200, 'headers': {'server': server}, 'text': ''}]
            self.assertEqual(web_identity.read(answers), [], server)


class MeasureApiTests(Lab):
    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        user = User.objects.create_user('lab-member', password='x')
        ProjectMembership.objects.create(user=user, project=cls.project, role='user')
        cls.token = create_token(user, 'lab')[1]
        cls.outsider = create_token(User.objects.create_user('lab-outsider', password='x'), 'out')[1]

    def test_rest_and_mcp_give_the_measure_and_the_services(self):
        status, data = call(self.token, 'GET', '/api/v1/projects/lab/services?page_size=5')
        self.assertEqual(status, 200, data)
        c = data['coverage']
        self.assertEqual(c['services'], 62)
        self.assertEqual(sum(c[k] for k in ('with_version', 'version_range', 'hidden_by_service', 'version_not_read_yet', 'edge_only', 'not_identified')), 62)
        self.assertEqual((len(data['results']), data['has_more']), (5, True))
        error, mcp = tool_call(self.token, 'list_services', {'project': 'lab', 'outcome': 'unidentified'})
        self.assertFalse(error, mcp)
        self.assertEqual(mcp['count'], c['not_identified'])
        self.assertTrue(all(r['next_check'] for r in mcp['results']))
        self.assertEqual(call(self.token, 'GET', '/api/v1/projects/lab/services?outcome=x')[0], 400)
        self.assertEqual(call(self.outsider, 'GET', '/api/v1/projects/lab/services')[0], 404)

    def test_the_host_row_carries_the_record_of_each_port(self):
        status, data = call(self.token, 'GET', '/api/v1/projects/lab/hosts?q=nginx-sni')
        self.assertEqual(status, 200, data)
        port = data['results'][0]['ips'][0]['ports'][0]
        self.assertEqual((port['record']['product'], port['record']['version']), ('nginx', '1.27.5'))
        self.assertIn('nginx/1.27.5', port['record']['raw'])

    def test_a_third_party_report_is_never_evidence(self):
        row = ProbeObservation(kind='version', outcome='found', product='nginx', version='9.9', probe='vsrc:shodan', evidence={'reported': True}, observed_at=NOW)
        self.assertEqual(service_records._row_facts(row), [])

    def test_a_second_pass_the_same_day_asks_the_targets_nothing(self):
        asked = []
        with service_lab.sentinel(asked), mock.patch('cveFeed.probes.recorrelate', return_value=0), \
                mock.patch('cveFeed.route_auth.host_allowed', return_value=True), mock.patch('targetApp.target_types.is_scannable_ip', return_value=True):
            version_sources.run_for_scan(self.scan.id)
        self.assertEqual([u for u in asked if web_identity.ERROR_PATH in u], [])
