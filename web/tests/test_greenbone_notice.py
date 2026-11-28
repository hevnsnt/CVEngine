"""The Greenbone Community Feed's ODbL notice (cveFeed.feed_notice) on every surface that shows an OpenVAS result: the REST and MCP finding rows
and the finding detail (which the Findings page renders), the PDF report's data and HTML, the CSV report, the host export, and the About page and
THIRD-PARTY.md. A finding from another scanner carries no notice, and a report without OpenVAS results prints none."""
import os
import tempfile
from datetime import timedelta

from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone

from cveFeed import feed_notice, report_csv, report_data, report_pdf
from dashboard.models import Org, Project, ProjectMembership
from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain, Vulnerability
from targetApp.models import Domain
from tests.test_agentapi import call
from tests.test_tenancy import client_for

NOTICE = ('Contains information from OPENVAS COMMUNITY FEED (GCF, https://www.greenbone.net/en/gcf-odbl-license/) which is made available here '
          'under the Open Database License (ODbL, https://opendatacommons.org/licenses/odbl/odbl-10.txt).')
NOW = timezone.now()
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class FeedNoticeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        org = Org.objects.create(name='Feed Org', slug='feed-org')
        cls.project = Project.objects.create(name='Feed Project', slug='feedp', insert_date=NOW, org=org)
        cls.plain = Project.objects.create(name='Plain Project', slug='plainp', insert_date=NOW, org=org)
        cls.user = User.objects.create_user('feeduser', password='x')
        ProjectMembership.objects.create(user=cls.user, project=cls.project, role='user')
        ProjectMembership.objects.create(user=cls.user, project=cls.plain, role='user')
        engine = EngineType.objects.create(engine_name='fast', yaml_configuration='x')

        def host(project, domain_name, name):
            domain = Domain.objects.create(name=domain_name, project=project, insert_date=NOW)
            scan = ScanHistory.objects.create(domain=domain, scan_type=engine, scan_status=2, start_scan_date=NOW - timedelta(days=1), tasks=[])
            return domain, scan, Subdomain.objects.create(target_domain=domain, scan_history=scan, name=name)
        cls.domain, cls.scan, cls.sub = host(cls.project, 'feed.test', 'www.feed.test')
        cls.openvas = Vulnerability.objects.create(subdomain=cls.sub, target_domain=cls.domain, scan_history=cls.scan, name='OpenVAS: SSL/TLS weak cipher',
                                                   severity=3, source='openvas', template_id='openvas:1.3.6.1.4.1.25623.1.0.103440',
                                                   http_url='www.feed.test:443', discovered_date=NOW, description='Weak ciphers are offered.',
                                                   remediation='Disable the weak ciphers.', remediation_status='open')
        cls.nuclei = Vulnerability.objects.create(subdomain=cls.sub, target_domain=cls.domain, scan_history=cls.scan, name='Exposed panel', severity=3,
                                                  source='nuclei', http_url='https://www.feed.test/admin', discovered_date=NOW, remediation_status='open')
        cls.pdomain, cls.pscan, cls.psub = host(cls.plain, 'plain.test', 'www.plain.test')
        Vulnerability.objects.create(subdomain=cls.psub, target_domain=cls.pdomain, scan_history=cls.pscan, name='Exposed panel', severity=3,
                                     source='nuclei', http_url='https://www.plain.test/admin', discovered_date=NOW, remediation_status='open')

    def test_notice_is_greenbones_sentence_word_for_word(self):
        self.assertEqual(feed_notice.OPENVAS_ODBL_NOTICE, NOTICE)
        self.assertEqual(feed_notice.for_source('openvas'), NOTICE)
        self.assertIsNone(feed_notice.for_source('nuclei'))
        self.assertEqual(feed_notice.row_fields('nuclei'), {})

    def test_finding_rows_and_detail_carry_the_notice_only_for_openvas(self):
        status, data = call(self.user, 'GET', '/api/v1/projects/feedp/findings?status=all')
        self.assertEqual(status, 200, data)
        rows = {r['id']: r for r in data['results'] if r['type'] == 'scanner'}
        self.assertEqual(rows[self.openvas.id]['data_notice'], NOTICE)
        self.assertNotIn('data_notice', rows[self.nuclei.id])
        status, detail = call(self.user, 'GET', f'/api/v1/projects/feedp/findings/vulnerability/{self.openvas.id}')
        self.assertEqual(status, 200, detail)
        self.assertEqual(detail['data_notice'], NOTICE)
        status, detail = call(self.user, 'GET', f'/api/v1/projects/feedp/findings/vulnerability/{self.nuclei.id}')
        self.assertEqual(status, 200, detail)
        self.assertNotIn('data_notice', detail)

    def test_pdf_report_prints_the_notice_when_it_holds_openvas_results(self):
        data = report_data.collect(self.project)
        self.assertEqual(data['data_notices'], [NOTICE])
        self.assertIn(NOTICE, report_pdf.build_html(data))
        plain = report_data.collect(self.plain)
        self.assertEqual(plain['data_notices'], [])
        self.assertNotIn('OPENVAS COMMUNITY FEED', report_pdf.build_html(plain))
        hosts = report_data.collect(self.project, kind='hosts')
        self.assertIn(NOTICE, report_pdf.build_html(hosts))

    def test_csv_report_ends_with_the_notice(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'r.csv')
            report_csv.write(self.project, 'findings', False, path)
            with open(path, encoding='utf-8-sig') as fh:
                lines = fh.read().splitlines()
            self.assertEqual(lines[-1], f'"Notice: {NOTICE}"' if lines[-1].startswith('"') else f'Notice: {NOTICE}')
            report_csv.write(self.plain, 'findings', False, path)
            with open(path, encoding='utf-8-sig') as fh:
                self.assertNotIn('OPENVAS COMMUNITY FEED', fh.read())

    def test_host_export_carries_the_notice(self):
        from agentapi import host_export_one
        from agentapi.services import Ctx
        from tenancy import roles, scope
        token = scope.set_scope(roles.allowed_project_ids(self.user), self.user)
        try:
            export = host_export_one.build(Ctx(user=self.user), 'feedp', self.sub.pk)
        finally:
            scope.reset_scope(token)
        self.assertEqual(export.record['data_notices'], [NOTICE])
        self.assertIn(NOTICE, export.readme())

    def test_about_page_and_third_party_list_name_greenbone_and_the_notice(self):
        response = client_for(self.user).get('/cve/about/')
        self.assertEqual(response.status_code, 200)
        page = response.content.decode()
        self.assertIn(NOTICE, page)
        self.assertIn('Greenbone Community Edition', page)
        self.assertIn('did not make, approve or certify', page)
        with open(os.path.join(REPO, 'THIRD-PARTY.md'), encoding='utf-8') as fh:
            text = fh.read()
        self.assertIn(NOTICE, text)
        self.assertIn('## Greenbone Community Edition and the Community Feed', text)
        self.assertIn('ODbL-1.0', text)
