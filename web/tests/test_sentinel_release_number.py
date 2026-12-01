"""A Sentinel's release number (``info.release``, 1.5.0) is shown beside its commit and is display only: what a Sentinel is offered is decided by
the contract floor and the kinds the server knows, never by the release number. A client that reports none shows ``not reported`` and works."""
from django.test import SimpleTestCase, TestCase

from agentapi import builtin_scanner
from agentapi import sentinel_broker as broker
from agentapi import sentinel_contract as contract
from agentapi import sentinel_settings
from agentapi.models import Agent
from tests.test_agentapi import call
from tests.test_sentinels import build_world, register_sentinel, reset_rates


class CleanReleaseTests(SimpleTestCase):
    def test_a_release_number_is_kept_and_anything_else_is_dropped_not_refused(self):
        for good in ('1.5.0', '1.5', '2.0.0', '1.5.0rc1', '10.20.30'):
            self.assertEqual(sentinel_settings.clean_info({'release': good}), {'release': good}, good)
        for bad in ('0.0.0.dev0', '1.5.1.dev3+gabc123', 'v1.5.0', 'abc123def456', '', '1', 15, 1.5, True, ['1.5.0'], {'a': 1}, '1.5.0 ', 'x' * 40, '1.5.0\n'):
            self.assertEqual(sentinel_settings.clean_info({'release': bad}), {}, repr(bad))


class ReleaseNumberTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        build_world(cls)

    def setUp(self):
        reset_rates(self.tokens)

    def live_row(self, agent):
        status, out = call(self.tokens['root'], 'GET', '/api/v1/sentinels/live')
        self.assertEqual(status, 200)
        return {r['id']: r for r in out['results']}[agent.pk]

    def test_the_release_is_stored_and_shown_beside_the_commit_everywhere(self):
        status, out = register_sentinel(self.tokens['alice'], info={'version': 'abc123def456', 'release': '1.5.0', 'contract_version': contract.version()})
        self.assertIn(status, (200, 201), out)
        agent = Agent.objects.get(pk=out['id'])
        self.assertEqual((agent.info['version'], agent.info['release']), ('abc123def456', '1.5.0'))
        row = self.live_row(agent)
        self.assertEqual((row['version'], row['release'], row['release_label']), ('abc123def456', '1.5.0', '1.5.0'))
        status, detail = call(self.tokens['root'], 'GET', f'/api/v1/agents/{agent.pk}')
        self.assertEqual((status, detail['release'], detail['version']), (200, '1.5.0', 'abc123def456'))
        status, listing = call(self.tokens['root'], 'GET', '/api/v1/agents')
        self.assertEqual(status, 200)
        self.assertEqual({r['id']: r for r in listing['results']}[agent.pk]['release'], '1.5.0')
        self.assertEqual(builtin_scanner.release(agent)['release'], '1.5.0')
        status, beat = call(self.tokens['alice'], 'POST', '/api/v1/sentinel/heartbeat', {'info': {'version': 'fedcba987654', 'release': '1.5.1', 'contract_version': contract.version()}})
        self.assertEqual(status, 200, beat)
        agent.refresh_from_db()
        self.assertEqual((agent.info['version'], agent.info['release']), ('fedcba987654', '1.5.1'))

    def test_a_client_without_a_release_number_works_and_shows_not_reported(self):
        status, out = register_sentinel(self.tokens['alice'], info={'version': 'abc123def456', 'contract_version': contract.version()})
        self.assertIn(status, (200, 201), out)
        agent = Agent.objects.get(pk=out['id'])
        self.assertNotIn('release', agent.info)
        row = self.live_row(agent)
        self.assertEqual((row['release'], row['release_label']), (None, 'not reported'))
        status, detail = call(self.tokens['root'], 'GET', f'/api/v1/agents/{agent.pk}')
        self.assertEqual((detail['release'], detail['release_label']), (None, 'not reported'))
        self.assertIn('nmap', broker.effective_capabilities(agent))
        status, beat = call(self.tokens['alice'], 'POST', '/api/v1/sentinel/heartbeat', {'info': {'contract_version': contract.version()}})
        self.assertEqual(status, 200, beat)

    def test_a_dev_string_in_the_release_field_is_never_stored_and_never_refuses_the_registration(self):
        status, out = register_sentinel(self.tokens['alice'], info={'release': '0.0.0.dev0', 'version': 'abc123def456'})
        self.assertIn(status, (200, 201), out)
        agent = Agent.objects.get(pk=out['id'])
        self.assertNotIn('release', agent.info)
        self.assertEqual(self.live_row(agent)['release_label'], 'not reported')

    def test_the_release_number_is_not_a_gate(self):
        for release in ('0.1', '1.5.0', '99.0.0'):
            status, out = register_sentinel(self.tokens['alice'], info={'release': release, 'contract_version': contract.version()})
            self.assertIn(status, (200, 201), out)
            agent = Agent.objects.get(pk=out['id'])
            self.assertIn('nmap', broker.effective_capabilities(agent), release)

    def test_a_new_release_number_alone_moves_the_live_revision_so_the_card_redraws(self):
        status, out = register_sentinel(self.tokens['alice'], info={'version': 'abc123def456', 'release': '1.5.0', 'contract_version': contract.version()})
        agent = Agent.objects.get(pk=out['id'])
        before = self.live_row(agent)['revision']
        Agent.objects.filter(pk=agent.pk).update(info={**agent.info, 'release': '1.5.1'}, updated_at=agent.updated_at)
        self.assertNotEqual(self.live_row(agent)['revision'], before)
