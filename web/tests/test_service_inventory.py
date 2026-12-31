"""The inventory's measure: 63 realistic services (``tests/service_lab.py``) put through the real stages, and what the inventory says of each.

``test_measure`` also runs on a build that has no service record (copy this file and ``service_lab.py`` into its tests): there it prints that build's
rates and holds it to nothing. The rates of the build before this change are in ``BEFORE``."""
import json

from django.test import TestCase
from django.utils import timezone

from dashboard.models import Org, Project
from scanEngine.models import EngineType
from targetApp.models import Domain
from tests import service_lab

try:
    from cveFeed import service_records
except ImportError:  # a build before the service record: measured, not held to it
    service_records = None


class Lab(TestCase):
    @classmethod
    def setUpTestData(cls):
        org = Org.objects.create(name='Lab', slug='lab')
        cls.project = Project.objects.create(name='Lab', slug='lab', insert_date=timezone.now(), org=org)
        cls.domain = Domain.objects.create(name='example.com', project=cls.project, insert_date=timezone.now())
        cls.engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
        cls.scan = service_lab.store(cls.domain, cls.engine)
        cls.asked = []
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
