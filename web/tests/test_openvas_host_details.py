"""OpenVAS Host Details (contract 12): the cleaner keeps the CPEs, and the application CPEs become first-party version readings (vsrc:openvas)."""
from types import SimpleNamespace

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi import sentinel_broker
from cveFeed import openvas_scan, source_versions
from cveFeed.models import ProbeObservation
from dashboard.models import Org, Project
from startScan.models import Subdomain
from targetApp.models import Domain

DETAILS = [{'address': '192.0.2.5', 'os_cpe': 'cpe:/o:canonical:ubuntu_linux:22.04', 'os': 'Ubuntu 22.04',
            'apps': [{'cpe': 'cpe:/a:apache:http_server:2.4.52', 'location': '80/tcp'}, {'cpe': 'cpe:/a:openbsd:openssh:8.9p1', 'location': '22/tcp'},
                     {'cpe': 'not a cpe', 'location': ''}, {'cpe': 'cpe:/a:php:php:8.1.2', 'location': ''}]},
           {'address': 'not an address', 'apps': []}]


class CleanTests(SimpleTestCase):
    def test_the_cleaner_keeps_well_formed_cpes_of_real_addresses(self):
        cleaned = sentinel_broker._clean_openvas_result({'results': [], 'scanned_addresses': ['192.0.2.5'], 'host_details': DETAILS})
        self.assertEqual(len(cleaned['host_details']), 1)
        row = cleaned['host_details'][0]
        self.assertEqual(row['os_cpe'], 'cpe:/o:canonical:ubuntu_linux:22.04')
        self.assertEqual([a['cpe'] for a in row['apps']], ['cpe:/a:apache:http_server:2.4.52', 'cpe:/a:openbsd:openssh:8.9p1', 'cpe:/a:php:php:8.1.2'])
        self.assertNotIn('host_details', sentinel_broker._clean_openvas_result({'results': [], 'scanned_addresses': []}))


class StoreTests(TestCase):
    def setUp(self):
        now = timezone.now()
        project = Project.objects.create(name='OV', slug='ovhd', insert_date=now, org=Org.objects.create(name='OV', slug='ovhd'))
        self.domain = Domain.objects.create(name='example.test', project=project, insert_date=now)
        self.sub = Subdomain.objects.create(target_domain=self.domain, name='www.example.test')
        self.run = SimpleNamespace(project_id=project.pk, hosts={'192.0.2.5': 'www.example.test'})

    def readings(self):
        return {(o.port, o.product, o.version) for o in ProbeObservation.objects.filter(probe=source_versions.OPENVAS_PROBE, host='www.example.test')}

    def test_application_cpes_become_readings_per_port_and_an_unscanned_address_stores_nothing(self):
        details = sentinel_broker._clean_openvas_result({'results': [], 'scanned_addresses': ['192.0.2.5'], 'host_details': DETAILS})['host_details']
        self.assertEqual(openvas_scan.store_host_details(self.run, details, set()), 0)
        self.assertEqual(self.readings(), set())
        self.assertEqual(openvas_scan.store_host_details(self.run, details, {'192.0.2.5'}), 1)
        got = self.readings()
        self.assertIn(80, {p for p, _l, _v in got})
        self.assertIn('2.4.52', {v for _p, _l, v in got})
        self.assertIn('8.9p1', {v for _p, _l, v in got})
        # a later scan whose details no longer list PHP drops that reading
        details[0]['apps'] = [a for a in details[0]['apps'] if 'php' not in a['cpe']]
        openvas_scan.store_host_details(self.run, details, {'192.0.2.5'})
        self.assertNotIn('8.1.2', {v for _p, _l, v in self.readings()})
