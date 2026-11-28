"""OpenVAS NVT text leaves the server only as a finding that fired on the caller's own hosts, never as a catalog of tests.

The text of an NVT (its name, the result it printed, its OID) is stored only on the rows an OpenVAS result created: a scanner finding
(``Vulnerability`` with source ``openvas``) and a CVE match whose evidence names the NVT. Every REST and MCP path that returns such text (the
finding rows, the finding detail, list_vulnerabilities, the CVE matches, a scan's findings and the host export) reads those rows under the
caller's project scope. A user whose token sees a project with no findings therefore gets empty answers on every path, and a finding of another
project is refused, not shown. No route or tool lists NVTs by themselves, and no model stores them apart from a result.
"""
import json
import re
from datetime import timedelta

from django.apps import apps
from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone

from agentapi import mcp, rest
from agentapi.auth import create_token
from cveFeed.models import CVEEntry, CVEMatch
from dashboard.models import Org, Project, ProjectMembership
from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain, Vulnerability
from targetApp.models import Domain
from tests.test_agentapi import call, rpc

NOW = timezone.now()
NVT_NAME = 'OpenVAS: Zz Marker Product Remote Code Execution Vulnerability'
NVT_OID = '1.3.6.1.4.1.25623.1.0.999123'
NVT_RESULT = 'Installed version: 9.9.9 Fixed version: 10.0.0 zz-marker-result'
MARKERS = (NVT_NAME, NVT_OID, NVT_RESULT, 'zz-marker', 'OPENVAS COMMUNITY FEED')


class OpenvasTextScopeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        org = Org.objects.create(name='NVT Org', slug='nvt-org')
        cls.own = Project.objects.create(name='Has OpenVAS results', slug='nvt-own', insert_date=NOW, org=org)
        cls.empty = Project.objects.create(name='No findings', slug='nvt-empty', insert_date=NOW, org=org)
        engine = EngineType.objects.create(engine_name='fast', yaml_configuration='x')

        def host(project, domain_name, name):
            domain = Domain.objects.create(name=domain_name, project=project, insert_date=NOW)
            scan = ScanHistory.objects.create(domain=domain, scan_type=engine, scan_status=2, start_scan_date=NOW - timedelta(days=1), tasks=[])
            return domain, scan, Subdomain.objects.create(target_domain=domain, scan_history=scan, name=name)

        cls.domain, cls.scan, cls.sub = host(cls.own, 'nvt-own.test', 'www.nvt-own.test')
        cls.vuln = Vulnerability.objects.create(
            subdomain=cls.sub, target_domain=cls.domain, scan_history=cls.scan, name=NVT_NAME, severity=4, source='openvas',
            template_id=f'openvas:{NVT_OID}', http_url='www.nvt-own.test:443', discovered_date=NOW, description=NVT_RESULT,
            remediation='Update to 10.0.0.', remediation_status='open')
        cve = CVEEntry.objects.create(cve_id='CVE-2099-7777', cvss=9.8, title='marker product bug', published_at=NOW,
                                      affected=[{'product': 'marker', 'ranges': [{'introduced': '1.0', 'fixed': '10.0.0'}]}])
        cls.match = CVEMatch.objects.create(
            cve_entry=cve, subdomain=cls.sub, confidence=0.9, matched_product=f'OpenVAS NVT {NVT_OID} on 443/tcp', matched_version='9.9.9',
            version_in_range=True,
            evidence={'source': 'openvas', 'oid': NVT_OID, 'nvt': NVT_NAME, 'port': '443/tcp', 'qod': 97, 'result': NVT_RESULT})

        cls.edomain, cls.escan, cls.esub = host(cls.empty, 'nvt-empty.test', 'www.nvt-empty.test')

        cls.owner = User.objects.create_user('nvt-owner', password='x')
        ProjectMembership.objects.create(user=cls.owner, project=cls.own, role='user')
        cls.stranger = User.objects.create_user('nvt-stranger', password='x')  # sees only the project with no findings
        ProjectMembership.objects.create(user=cls.stranger, project=cls.empty, role='user')
        _, cls.t_owner = create_token(cls.owner, 'owner agent', read_only=True)
        _, cls.t_stranger = create_token(cls.stranger, 'stranger agent', read_only=True)

    def tool(self, token, name, args):
        status, data = rpc(token, 'tools/call', {'name': name, 'arguments': args})
        self.assertEqual(status, 200, data)
        self.assertIn('result', data, data)
        text = data['result']['content'][0]['text']
        return data['result']['isError'], text

    def assert_no_nvt_text(self, text, where):
        for marker in MARKERS:
            self.assertNotIn(marker, text, f'{where} returned NVT text ({marker!r})')

    def test_owner_sees_the_openvas_finding_so_the_empty_answers_are_not_vacuous(self):
        status, data = call(self.t_owner, 'GET', '/api/v1/projects/nvt-own/findings?status=all')
        self.assertEqual(status, 200, data)
        self.assertIn(self.vuln.id, [r['id'] for r in data['results'] if r['type'] == 'scanner'])
        self.assertIn(NVT_NAME, json.dumps(data))
        is_error, text = self.tool(self.t_owner, 'list_vulnerabilities', {'project': 'nvt-own'})
        self.assertFalse(is_error, text)
        self.assertIn(NVT_NAME, text)
        status, detail = call(self.t_owner, 'GET', f'/api/v1/projects/nvt-own/findings/vulnerability/{self.vuln.id}')
        self.assertEqual(status, 200, detail)
        self.assertIn(NVT_NAME, json.dumps(detail))

    def test_user_with_no_findings_gets_empty_rest_answers(self):
        for path in ('findings?status=all', 'findings?status=all&type=scanner', 'vulnerabilities', 'vulnerabilities?open=false',
                     'matches', f'scans/{self.escan.id}/vulnerabilities'):
            status, data = call(self.t_stranger, 'GET', f'/api/v1/projects/nvt-empty/{path}')
            self.assertEqual(status, 200, (path, data))
            self.assertEqual(data['results'], [], path)
            self.assert_no_nvt_text(json.dumps(data), f'REST {path}')

    def test_user_with_no_findings_gets_empty_mcp_answers(self):
        for name, extra in (('list_findings', {'status': 'all'}), ('list_findings', {'status': 'all', 'type': 'scanner'}),
                            ('list_vulnerabilities', {}), ('list_vulnerabilities', {'open': 'false'}), ('list_cve_matches', {}),
                            ('list_scan_vulnerabilities', {'scan_id': self.escan.id})):
            is_error, text = self.tool(self.t_stranger, name, {'project': 'nvt-empty', **extra})
            self.assertFalse(is_error, (name, text))
            self.assertEqual(json.loads(text)['results'], [], name)
            self.assert_no_nvt_text(text, f'MCP {name}')

    def test_host_export_of_a_host_with_no_findings_holds_no_nvt_text(self):
        is_error, text = self.tool(self.t_stranger, 'export_host', {'project': 'nvt-empty', 'host_id': self.esub.pk})
        self.assertFalse(is_error, text)
        record = json.loads(json.loads(text)['content'])
        self.assertEqual(record.get('data_notices'), [])
        self.assert_no_nvt_text(text, 'MCP export_host')
        response = self._rest_export(self.t_stranger, 'nvt-empty', self.esub.pk)
        self.assertEqual(response.status_code, 200)
        self.assert_no_nvt_text(self._zip_text(response), 'REST host export')

    def _rest_export(self, token, slug, host_id):
        from django.test import Client
        return Client().get(f'/api/v1/projects/{slug}/hosts/{host_id}/export', HTTP_AUTHORIZATION=f'Bearer {token}')

    @staticmethod
    def _zip_text(response):
        import io
        import zipfile
        body = b''.join(response.streaming_content) if response.streaming else response.content
        with zipfile.ZipFile(io.BytesIO(body)) as zf:
            return '\n'.join(zf.read(n).decode('utf-8', 'replace') for n in zf.namelist() if not n.endswith(('.png', '.jpg', '.webp')))

    def test_another_projects_openvas_finding_is_refused(self):
        vid, mid, sid, hid = self.vuln.id, self.match.id, self.scan.id, self.sub.pk
        for path in (f'nvt-empty/findings/vulnerability/{vid}', f'nvt-empty/findings/match/{mid}', f'nvt-own/findings/vulnerability/{vid}',
                     f'nvt-own/findings/match/{mid}', 'nvt-own/findings?status=all', 'nvt-own/vulnerabilities', 'nvt-own/matches',
                     f'nvt-own/scans/{sid}/vulnerabilities', f'nvt-empty/scans/{sid}/vulnerabilities'):
            status, data = call(self.t_stranger, 'GET', f'/api/v1/projects/{path}')
            self.assertIn(status, (403, 404), (path, status, data))
            self.assert_no_nvt_text(json.dumps(data), f'REST {path}')
        response = self._rest_export(self.t_stranger, 'nvt-own', hid)
        self.assertIn(response.status_code, (403, 404))
        self.assert_no_nvt_text(response.content.decode('utf-8', 'replace') if not response.streaming else '', 'REST export of another host')
        for name, args in (('get_finding', {'project': 'nvt-empty', 'kind': 'vulnerability', 'id': vid}),
                           ('get_finding', {'project': 'nvt-own', 'kind': 'vulnerability', 'id': vid}),
                           ('get_finding', {'project': 'nvt-own', 'kind': 'match', 'id': mid}),
                           ('list_vulnerabilities', {'project': 'nvt-own'}), ('list_findings', {'project': 'nvt-own', 'status': 'all'}),
                           ('list_cve_matches', {'project': 'nvt-own'}), ('list_scan_vulnerabilities', {'project': 'nvt-empty', 'scan_id': sid}),
                           ('export_host', {'project': 'nvt-own', 'host_id': hid}), ('export_host', {'project': 'nvt-empty', 'host_id': hid})):
            status, data = rpc(self.t_stranger, 'tools/call', {'name': name, 'arguments': args})
            self.assertEqual(status, 200, data)
            text = json.dumps(data)
            refused = 'error' in data or data['result']['isError'] or json.loads(data['result']['content'][0]['text']).get('results') == []
            self.assertTrue(refused, (name, args, data))
            self.assertNotIn('argument', text, (name, args, data))  # refused for scope, not for a malformed call
            self.assert_no_nvt_text(text, f'MCP {name} {args}')
        # the same calls work for the owner, so the refusals above come from the caller's scope
        for name, args in (('get_finding', {'project': 'nvt-own', 'kind': 'vulnerability', 'id': vid}),
                           ('get_finding', {'project': 'nvt-own', 'kind': 'match', 'id': mid}),
                           ('export_host', {'project': 'nvt-own', 'host_id': hid})):
            is_error, text = self.tool(self.t_owner, name, args)
            self.assertFalse(is_error, (name, text))
            self.assertIn(NVT_OID, text, name)

    def test_no_route_tool_or_model_serves_nvts_apart_from_results(self):
        catalog = re.compile(r'nvt|openvas.*(test|check|famil|catalog|feed)|catalog', re.I)
        tools = [t[0] for t in mcp.TOOLS]
        self.assertEqual([t for t in tools if catalog.search(t)], [])
        paths = [r[1] for r in rest.ROUTES]
        self.assertEqual([p for p in paths if catalog.search(p)], [])
        models = [f'{m._meta.app_label}.{m.__name__}' for m in apps.get_models() if re.search(r'nvt|catalog', m.__name__, re.I)]
        self.assertEqual(models, [])
