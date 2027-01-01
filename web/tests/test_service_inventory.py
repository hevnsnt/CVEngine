"""The inventory's measure: 62 realistic services (``tests/service_lab.py``) put through the real stages, and what the inventory says of each.

``test_measure`` also runs on a build that has no service record (copy this file and ``service_lab.py`` into its tests): there it prints that build's
rates and holds it to nothing."""
import json

from django.test import TestCase
from django.utils import timezone

from dashboard.models import Org, Project
from scanEngine.models import EngineType
from targetApp.models import Domain
from tests import service_lab, service_lab_two

try:
    from cveFeed import service_records
except ImportError:  # a build before the service record: measured, not held to it
    service_records = None


class Lab(TestCase):
    services = service_lab.SERVICES

    @classmethod
    def setUpTestData(cls):
        org = Org.objects.create(name='Lab', slug='lab')
        cls.project = Project.objects.create(name='Lab', slug='lab', insert_date=timezone.now(), org=org)
        cls.domain = Domain.objects.create(name='example.com', project=cls.project, insert_date=timezone.now())
        cls.engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
        cls.asked = []
        with service_lab.using(cls.services):
            cls.scan = service_lab.store(cls.domain, cls.engine)
            service_lab.run(cls.scan, asked=cls.asked)
            cls.found = service_lab.inventory(cls.scan)


class MeasureTests(Lab):
    def test_measure(self):
        got = service_lab.measure(self.found)
        print('\nINVENTORY', json.dumps({k: v if isinstance(v, int) else len(v) for k, v in got.items()}))
        for key in ('wrong', 'missed', 'blank'):
            print(f'INVENTORY {key}:', '; '.join(got[key]) or 'none')
        if service_records is None:
            return
        self.assertEqual(got['wrong'], [])
        self.assertEqual(got['missed'], [])
        self.assertEqual(got['blank'], [])
        self.assertEqual(got['version_right'], got['disclosing'])

    def test_every_port_has_the_outcome_the_service_deserves(self):
        if service_records is None:
            self.skipTest('this build has no service record')
        expected = {service_lab.STATED: 'version', service_lab.HIDDEN: 'hidden', service_lab.EDGE: 'edge', service_lab.RANGE: 'range',
                    service_lab.SILENT: 'unidentified'}
        got = [f'{name}:{number} {self.found[(name, number)]["outcome"]}, is {truth[0]}' for name, number, _s, truth, _p, _row in service_lab.ports()
               if self.found[(name, number)]['outcome'] != expected[truth[0]]]
        self.assertEqual(got, [])


class SecondMeasureTests(Lab):
    """The lab written before the code of the second round (tests.service_lab_two), its rates printed apart from the first's."""
    services = service_lab_two.SERVICES

    def test_measure(self):
        with service_lab.using(self.services):
            got = service_lab.measure(self.found)
        print('\nSECOND', json.dumps({k: v if isinstance(v, int) else len(v) for k, v in got.items()}))
        for key in ('wrong', 'missed', 'unnamed', 'outcome_wrong'):
            print(f'SECOND {key}:', '; '.join(got[key]) or 'none')
        self.assertEqual(got['wrong'], [])
        # what the reads do not reach, named so that a change either way is seen. Jenkins runs in its own Jetty: the record leads with the server that listens,
        # as the first lab has it, and lists Jenkins 2.479.1 beside it. An nginx whose only sign is the ETag of its front page: that header is not among
        # the six a read may ask for, and the site has no static file at /favicon.ico
        self.assertEqual([x.split(':')[0] for x in got['missed']], ['title-jenkins.example.com'])
        self.assertEqual([x.split(':')[0] for x in got['unnamed']], ['nginx-etag.example.com'])
        # and a Cisco ASA that only a template named, without saying on which port: listed on the web port as a component, never as what answers there
        self.assertEqual([x.split(':')[0] for x in got['outcome_wrong']], ['nginx-etag.example.com', 'cisco-asa.example.com'])
        self.assertEqual([c['product'] for c in self.found[('cisco-asa.example.com', 443)]['components']], ['Cisco Adaptive Security Appliance Software'])
