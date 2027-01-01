"""Final review B2: two scans of one host end at once, on two real database connections.

One of the reviewer's tests is not here: test_with_the_proposed_line looks for the line as it was before the fix in the source."""
import threading
from datetime import timedelta
from unittest import mock

from django.db import connection, transaction
from django.test import TransactionTestCase
from django.utils import timezone

from cveFeed import kept_findings
from cvengine.state_machines import SCAN, SUCCESS
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, Vulnerability
from targetApp.models import Domain


class TwoConnections(TransactionTestCase):
    def setUp(self):
        now = timezone.now()
        org = Org.objects.create(name='R', slug='fc-r')
        project = Project.objects.create(name='R', slug='fc-r', org=org, insert_date=now)
        self.domain = Domain.objects.create(name='example.com', project=project, insert_date=now)
        self.engine = EngineType.objects.create(engine_name='full', yaml_configuration='x')
        self.ip = IpAddress.objects.create(address='192.0.2.10')
        self.ip.ports.add(Port.objects.create(number=443, service_name='https', state='open', protocol='tcp'))
        self.first, sub = self.scan(2)
        Vulnerability.objects.create(source='node2shell', template_id='t', name='n', severity=4, open_status=True, target_domain=self.domain, scan_history=self.first, subdomain=sub,
                                     http_url='https://www.example.com', response='y', discovered_date=now - timedelta(days=2))

    def scan(self, status=1):
        scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=status)
        sub = Subdomain.objects.create(name='www.example.com', target_domain=self.domain, scan_history=scan, discovered_date=timezone.now())
        sub.ip_addresses.add(self.ip)
        return scan, sub

    def race(self, module):
        one, two = self.scan()[0], self.scan()[0]
        moved, read = threading.Event(), threading.Event()
        real = module._select

        def select(scan, *args):
            out = real(scan, *args)
            if scan.pk == two.pk:
                read.set()
            return out

        def first():
            try:
                with transaction.atomic():
                    SCAN.move(ScanHistory.objects.filter(pk=one.pk), SUCCESS)
                    module.carry(one)
                    moved.set()
                    read.wait(10)  # the later scan has read; its write waits for this commit
                    threading.Event().wait(0.5)
            finally:
                connection.close()

        def second():
            try:
                moved.wait(10)
                with transaction.atomic():
                    SCAN.move(ScanHistory.objects.filter(pk=two.pk), SUCCESS)
                    module.carry(two)
            finally:
                connection.close()
        with mock.patch.object(module, '_select', select):
            threads = [threading.Thread(target=f) for f in (first, second)]
            [t.start() for t in threads]
            [t.join(30) for t in threads]
        return Vulnerability.objects.get().scan_history_id, two.pk

    def test_as_shipped(self):
        at, newest = self.race(kept_findings)
        self.assertEqual(at, newest)
