"""The inventory's measure over the third lab (``tests/service_lab_three.py``): the 15 hosts of the second review, and 30 written after it that the code was not
fitted to. Every set is measured with a Sentinel that says which port answered, and with one built before that word."""
import json
from unittest import mock

from tests import service_lab, service_lab_three, service_lab_two
from tests.test_service_inventory import Lab


def tell(label, case):
    with service_lab.using(case.services):
        got = service_lab.measure(case.found)
    print(f'\n{label}', json.dumps({k: v if isinstance(v, int) else len(v) for k, v in got.items()}))
    for key in ('wrong', 'missed', 'unnamed', 'outcome_wrong'):
        print(f'{label} {key}:', '; '.join(got[key]) or 'none')
    return got


class OldLab(Lab):
    """The same stages with a Sentinel that does not say which port answered."""
    services = ()

    @classmethod
    def setUpTestData(cls):
        real = service_lab.sentinel
        with mock.patch.object(service_lab, 'sentinel', lambda asked=None, own_port=True: real(asked, own_port=False)):
            super().setUpTestData()


class ReviewedTests(Lab):
    services = service_lab_three.REVIEWED

    def test_measure(self):
        self.assertEqual(tell('REVIEWED', self)['wrong'], [])


class FreshTests(Lab):
    services = service_lab_three.FRESH

    def test_measure(self):
        self.assertEqual(tell('FRESH', self)['wrong'], [])


class OldFirstTests(OldLab):
    services = service_lab.SERVICES

    def test_measure(self):
        self.assertEqual(tell('OLD FIRST', self)['wrong'], [])


class OldSecondTests(OldLab):
    services = service_lab_two.SERVICES

    def test_measure(self):
        self.assertEqual(tell('OLD SECOND', self)['wrong'], [])


class OldReviewedTests(OldLab):
    services = service_lab_three.REVIEWED

    def test_measure(self):
        self.assertEqual(tell('OLD REVIEWED', self)['wrong'], [])


class OldFreshTests(OldLab):
    services = service_lab_three.FRESH

    def test_measure(self):
        self.assertEqual(tell('OLD FRESH', self)['wrong'], [])
