"""Final review B: the reviewer tests that were never settled, put the way the shipped rules state them, and what each means for the product."""
import os
from unittest import mock

from django.contrib.auth.models import User
from django.utils import timezone

from agentapi import sentinel_dispatch as dispatch
from cveFeed import correlation, nuclei_scan, outside_checks, precond_author, probes, safe_tools, triage, web_identity
from cveFeed.models import CVEMatch, Triage
from startScan.models import IpAddress, Port
from tests import ai_queue, test_once_a_day, test_rs2_asked, test_rv2_truth
from tests.fake_scanner import FakeScanner
from tests.test_ai_asked_once import Lab
from tests.test_triage import reply
from tests.test_version_ranges import pg
from tests.test_version_truth import fresh, records


class WordsOfAMatchedCve(test_rs2_asked.Words):
    """The three precondition tests, with a host that has the CVE (a CVE nobody has is asked about when somebody gets it)."""

    def setUp(self):
        super().setUp()
        self.finding(self.cve)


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
        used, status = self.filled(10)
        print('FB-CAPS', used, status, flush=True)
        self.assertEqual(status, 'triaged')

    def test_critical_matches_with_a_public_exploit_leave_a_place_for_a_kev_listing(self):
        used, status = self.filled(10, cvss=9.8, exploit_db=True)
        print('FB-CAPS-EXPLOIT', used, status, flush=True)
        self.assertEqual(status, 'triaged')


class DualStack(test_rv2_truth.Base):
    def test_the_version_is_named_in_the_reason_and_the_cve_is_still_matched(self):
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        six = IpAddress.objects.create(address='2001:db8::5')
        six.ports.add(Port.objects.create(number=443, protocol='tcp', state='open', service_name='https', extra={}, last_seen=timezone.now()))
        sub.ip_addresses.add(six)
        web_identity.store(fresh(sub), 443, test_rv2_truth.answers('nginx/1.18.0', error=test_rv2_truth.NOT.format('nginx/1.18.0')))
        got = {a: (r['version'], r['reason']) for (a, _n, _p), r in records(sub).items()}
        self.assertTrue(all(v == '' and '1.18.0' in why for v, why in got.values()), got)
        cve = pg('CVE-2099-3011', kev=True, cvss=9.8, vendor='F5', product='nginx', ranges=({'introduced': '1.0.0', 'fixed': '1.20.1'},))
        correlation.correlate_subdomain(fresh(sub), correlation.build_product_index([cve]), {cve.id: cve}, min_confidence=0.4)
        self.assertEqual(list(CVEMatch.objects.filter(subdomain=sub).values_list('matched_version', 'version_in_range')), [('1.18.0', True)])


class Moved(test_rv2_truth.Base):
    def moved(self, read_again):
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        found = [probes._observation('version', 'nginx', '1.18.0', confidence=0.95, source='x', port=443)]
        probes.record(self.project.pk, self.domain.pk, sub.name, 'headers-root', found)
        self.age(10)
        new = IpAddress.objects.create(address='203.0.113.9')
        new.ports.add(Port.objects.create(number=443, protocol='tcp', state='open', service_name='https', product='nginx', extra={'method': 'probed'}, last_seen=timezone.now()))
        sub.ip_addresses.set([new])
        web_identity.store(fresh(sub), 443, test_rv2_truth.answers('nginx', error=test_rv2_truth.NOT.format('nginx')))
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


assert User and nuclei_scan and precond_author
del test_rs2_asked
