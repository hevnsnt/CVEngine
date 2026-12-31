"""Two addresses, a next check nobody makes, and scope gates."""
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import probes, service_records, version_sources, web_identity
from cveFeed.models import HostExclusion
from startScan.models import IpAddress, Port
from tests.test_version_truth import fresh, records
from tests.test_version_sources import VersionFixture


class AddressTests(VersionFixture, TestCase):
    def test_a_name_with_two_addresses_does_not_share_one_answer(self):
        """app.rt.test has two servers. nmap read nginx 1.14.0 on the second. The read by name reached the first, which runs 1.27.5."""
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        other = IpAddress.objects.create(address='203.0.113.6')
        other.ports.add(Port.objects.create(number=443, protocol='tcp', state='open', service_name='https', product='nginx', version='1.14.0', last_seen=timezone.now(), extra={'method': 'probed'}))
        sub.ip_addresses.add(other)
        web_identity.store(fresh(sub), 443, [{'path': p, 'status': 200, 'headers': {'server': 'nginx/1.27.5'}, 'text': ''} for p in ('/', web_identity.ERROR_PATH)])
        record = records(sub)[('203.0.113.6', 443, 'tcp')]
        self.assertEqual(record['version'], '1.14.0', record['conflicts'])


class NextCheckTests(VersionFixture, TestCase):
    def test_the_next_check_of_an_unidentified_web_port_is_one_that_is_made(self):
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        web_identity.store(fresh(sub), 443, [{'path': p, 'status': 200, 'headers': {}, 'text': 'hello'} for p in ('/', web_identity.ERROR_PATH)])
        record = records(sub)[(self.ADDRESS, 443, 'tcp')]
        self.assertEqual((record['outcome'], record['next_check']['id']), ('unidentified', 'nmap-version-all'))
        planned = [e['probe'] for e in probes.plan_for_host(fresh(sub), limit=None)]
        self.assertIn('nmap-version-all', planned)

    def test_every_open_outcome_names_a_next_check(self):
        for asked in ({'web': w, 'web_asked': a, 'web_answered': n, 'full_scan': f, 'wrapped': t, 'complete': c}
                      for w in (0, 1) for a in (0, 1) for n in (0, 1) for f in (0, 1) for t in (0, 1) for c in (0, 1)):
            for facts in ([], [service_records.fact('nginx')], [service_records.fact('Cloudflare')]):
                record = service_records.merge(facts, asked)
                self.assertTrue(record['reason'] and record['next_check'], (record['outcome'], asked))


class ScopeTests(VersionFixture, TestCase):
    """A host with only a web port: nothing but the new reads would be sent."""
    def sent(self, run):
        with self.sentinel({}) as fake:
            run()
        return fake.served_kinds()

    def test_control_the_host_is_asked(self):
        scan = self.host_scan(web=True)
        self.assertTrue(self.sent(lambda: version_sources.run_for_scan(scan.id)))

    def test_an_excluded_host_is_not_asked(self):
        scan = self.host_scan(web=True)
        HostExclusion.objects.create(org=self.project.org, host='app.rt.test')
        self.assertEqual(self.sent(lambda: version_sources.run_for_scan(scan.id, force=True)), [])

    def test_a_host_outside_a_bounty_scope_is_not_asked(self):
        scan = self.host_scan(web=True)
        with mock.patch('cveFeed.bounty_gate.Gate.refusal', return_value='not in scope'):
            self.assertEqual(self.sent(lambda: version_sources.run_for_scan(scan.id, force=True)), [])

    def test_an_unconfirmed_bounty_project_is_not_asked_by_the_planner(self):
        self.host_scan(web=True)
        with mock.patch('cveFeed.bounty_gate.Gate.project_blocked', return_value=True):
            self.assertEqual(self.sent(lambda: version_sources.run_for_hosts(self.project, ['app.rt.test'])), [])

    def test_an_address_no_scanner_may_use_is_not_asked(self):
        scan = self.host_scan(web=True)
        with mock.patch('targetApp.target_types.is_scannable_ip', return_value=False):
            self.assertEqual(self.sent(lambda: version_sources.run_for_scan(scan.id, force=True)), [])
