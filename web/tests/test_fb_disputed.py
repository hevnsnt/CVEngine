"""Final review B: the reviewer tests that were never settled, put the way the shipped rules state them. Copied for B4, B5, B9 and B13 with their assertions; the
helpers of ``Moved`` are the reviewer's test_rv2_truth.Base. Not copied: WordsOfAMatchedCve and DualStack, which passed and are about none of these."""
import os
from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from agentapi import sentinel_dispatch as dispatch
from cveFeed import outside_checks, probes, safe_tools, triage, web_identity
from cveFeed.models import ProbeObservation, Triage
from startScan.models import IpAddress, Port
from tests import ai_queue, test_once_a_day
from tests.fake_scanner import FakeScanner
from tests.service_lab import NGINX
from tests.test_ai_asked_once import Lab
from tests.test_triage import reply
from tests.test_version_sources import VersionFixture
from tests.test_version_truth import fresh, records

NOT = NGINX.replace('\r\n', ' ')


def answers(server, front='ok', error='', status=200):
    headers = {'server': server} if server else {}
    return [{'path': '/', 'status': status, 'headers': headers, 'text': front}, {'path': web_identity.ERROR_PATH, 'status': 404, 'headers': headers, 'text': error}]


class Caps(Lab):
    def caps(self, limit):
        return mock.patch.object(triage, 'cap', side_effect=lambda name: {'TRIAGE_MAX_PER_PROJECT_DAY': limit}.get(name, 1000))

    def filled(self, limit, **lesser):
        for n in range(limit * 2):
            self.finding(self.cve_of(7400 + n, title=f'nginx flaw {n}', **lesser))
        fake = self.model()
        fake.complete.side_effect = lambda *a: reply('likely')
        with self.caps(limit):
            for _ in range(3):
                triage.sweep(self.project.pk)
                ai_queue.serve(fake)
            used = triage.asked_today(self.project.pk)
            kev = self.finding(self.cve_of(7999, title='listed at noon', kev=True))
            triage.sweep(self.project.pk)
            ai_queue.serve(fake)
        return used, Triage.objects.get(match=kev).status

    def test_lesser_work_that_ran_all_morning_leaves_a_place_for_a_kev_listing(self):
        _used, status = self.filled(10)
        self.assertEqual(status, 'triaged')

    def test_critical_matches_with_a_public_exploit_leave_a_place_for_a_kev_listing(self):
        _used, status = self.filled(10, cvss=9.8, exploit_db=True)
        self.assertEqual(status, 'triaged')


class Moved(VersionFixture, TestCase):
    def setUp(self):
        super().setUp()
        mock.patch('cveFeed.probes.recorrelate', return_value=0).start()

    def age(self, days, number=443):
        """Everything stored so far was read ``days`` ago."""
        step = timedelta(days=days)
        for port in Port.objects.filter(number=number):
            port.last_seen = (port.last_seen or timezone.now()) - step
            extra = dict(port.extra or {})
            for key, value in (extra.get('text_at') or {}).items():
                extra['text_at'][key] = (timezone.datetime.fromisoformat(value) - step).isoformat()
            port.extra = extra
            port.save()
        for row in ProbeObservation.objects.all():
            ProbeObservation.objects.filter(pk=row.pk).update(observed_at=row.observed_at - step, first_seen=row.first_seen - step)

    def record(self, sub, number=443, address=None):
        return records(sub)[(address or self.ADDRESS, number, 'tcp')]

    def moved(self, read_again):
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        found = [probes._observation('version', 'nginx', '1.18.0', confidence=0.95, source='x', port=443)]
        probes.record(self.project.pk, self.domain.pk, sub.name, 'headers-root', found)
        self.age(10)
        new = IpAddress.objects.create(address='203.0.113.9')
        new.ports.add(Port.objects.create(number=443, protocol='tcp', state='open', service_name='https', product='nginx', extra={'method': 'probed'}, last_seen=timezone.now()))
        sub.ip_addresses.set([new])
        web_identity.store(fresh(sub), 443, answers('nginx', error=NOT.format('nginx')))
        if read_again:  # what the forced probe stage of the re-test after an address change stores
            probes.record(self.project.pk, self.domain.pk, sub.name, 'headers-root', [probes._observation('version', 'nginx', '', confidence=0.95, source='x', port=443, outcome='hidden')])
        record = self.record(sub, address='203.0.113.9')
        return record['product'], record['version']

    def test_before_the_probe_ran_on_the_new_server(self):
        self.assertEqual(self.moved(False), ('nginx', ''))

    def test_after_the_probe_ran_on_the_new_server(self):
        self.assertEqual(self.moved(True), ('nginx', ''))


class SwitchedOn(test_once_a_day.Base):
    """The weekly template pass of a host that had it this morning, after the owner switched the held templates on."""

    def passes(self, flags):
        import tempfile
        with FakeScanner(kinds=['nuclei_deep'], safe_tools=True, responders={'nuclei_deep': {'outcome': 'done', 'findings': []}}), tempfile.NamedTemporaryFile('w', suffix='.txt') as handle:
            handle.write('www.example.com')
            handle.flush()
            for env in ({}, flags):
                with mock.patch.dict(os.environ, env):
                    list(dispatch.wrap_nuclei_stream(self.scan(), 'nuclei_deep')(handle.name))
        return len(self.sent('nuclei_deep')), [len((t['template_policy'].get('reviewed') or {}).get('writing') or ()) for t in self.sent('nuclei_deep')]

    def test_control_nothing_switched(self):
        self.assertEqual(self.passes({})[0], 1)

    def test_owner_held_templates(self):
        sent, told = self.passes({outside_checks.OWNER_FLAG: '1'})
        self.assertEqual(sent, 2, told)

    def test_template_logins(self):
        sent, told = self.passes({safe_tools.TEMPLATE_LOGINS: '1'})
        self.assertEqual(sent, 2, told)
