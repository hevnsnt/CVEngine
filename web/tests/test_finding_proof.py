"""Findings carry the proof the check saw (the defender-friction audit, items 21 and 22): the exchange of every scanner finding, the fixed-in
version of a WordPress scan row, and the port of a CVE match."""
import ast
from pathlib import Path
from types import SimpleNamespace

from django.test import SimpleTestCase

from agentapi import services
from cveFeed import report_csv, wpscan_scan

WEB = Path(__file__).resolve().parent.parent


class EveryFindingStoresItsExchangeTests(SimpleTestCase):
    def test_every_save_vulnerability_call_passes_a_request_and_a_response(self):
        """A call that spreads a parsed result (``**data``: nuclei, which brings its own request and response) is left to that result. Every other
        call names what it sent and what came back, so a person can open a ticket without reproducing the finding."""
        missing = []
        for folder in ('cveFeed', 'agentapi', 'cvengine'):
            for path in sorted((WEB / folder).glob('*.py')):
                for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
                    if not (isinstance(node, ast.Call) and getattr(node.func, 'id', getattr(node.func, 'attr', None)) == 'save_vulnerability'):
                        continue
                    names = {k.arg for k in node.keywords}
                    if None in names:
                        continue
                    if not {'request', 'response'} <= names:
                        missing.append(f'{folder}/{path.name}:{node.lineno}')
        self.assertEqual(missing, [])


class WpscanFixTests(SimpleTestCase):
    REPORT = {'version': {'number': '6.4.2', 'vulnerabilities': [{'title': 'core XSS', 'fixed_in': '6.4.3', 'references': {'cve': ['2024-1234']}}]},
              'plugins': {'gone': {'version': {'number': '1.0'}, 'vulnerabilities': [{'title': 'no fix yet'}]}}}

    def test_the_fixed_in_version_is_the_remediation_and_the_scanner_entry_is_the_proof(self):
        rows = {r[0]: r for r in wpscan_scan._vuln_rows(self.REPORT, 'https://www.example.test/')}
        core = rows['WordPress 6.4.2: core XSS']
        self.assertEqual(wpscan_scan.remediation_of(core[2]), 'Fixed in 6.4.3. Update WordPress to 6.4.3 or later.')
        self.assertIn('"fixed_in": "6.4.3"', core[6])
        plugin = rows['WordPress plugin gone 1.0: no fix yet']
        self.assertTrue(wpscan_scan.remediation_of(plugin[2]).startswith('Remove or replace the component'))
        self.assertIsNone(wpscan_scan.remediation_of('no fix named here'))


class LocationTests(SimpleTestCase):
    def test_a_port_match_names_its_port_and_protocol(self):
        self.assertEqual(services.match_location(SimpleNamespace(evidence={'source': 'port', 'port': 8443, 'protocol': 'tcp'})), (8443, 'tcp', None))
        self.assertEqual(services.match_location(SimpleNamespace(evidence={'source': 'openvas', 'port': '161/udp'})), (161, 'udp', None))
        self.assertEqual(services.match_location(SimpleNamespace(evidence={'source': 'tech', 'url': 'https://a.example.test:8080/x'})),
                         (None, 'tcp', 'https://a.example.test:8080/x'))
        for bad in ({}, {'port': 'general/tcp'}, {'port': True}, {'port': 70000}, None):
            self.assertIsNone(services.match_location(SimpleNamespace(evidence=bad))[0], bad)

    def test_a_scanner_finding_names_the_port_of_its_address(self):
        self.assertEqual(services.scanner_location(SimpleNamespace(http_url='rdp://192.0.2.4:3389')), (3389, 'rdp://192.0.2.4:3389'))
        self.assertEqual(services.scanner_location(SimpleNamespace(http_url='https://www.example.test/login')), (443, 'https://www.example.test/login'))
        self.assertEqual(services.scanner_location(SimpleNamespace(http_url='www.example.test:8080')), (8080, 'www.example.test:8080'))
        self.assertEqual(services.scanner_location(SimpleNamespace(http_url='')), (None, None))

    def test_the_csv_has_port_and_url_columns_beside_the_host(self):
        columns = report_csv.FINDING_COLUMNS
        self.assertEqual(columns[columns.index('Host'):columns.index('Host') + 3], ('Host', 'Port', 'URL'))
