"""What a claim does on a server with many waiting tasks and many Sentinels (``agentapi.target_hold``, ``sentinel_broker._claim``): the tasks of one busy address
hide nobody else's work, a claim reads them once, and two Sentinels never get the same address at the same moment."""
import threading
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.db import connection, connections
from django.test import TransactionTestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi import sentinel_broker, sentinel_notify, target_hold
from agentapi.auth import SCOPE_SENTINEL, create_token
from agentapi.models import Agent, SentinelTask
from agentapi.services import Ctx
from tests.fake_scanner import safe_info
from tests.test_sentinel_dispatch import DispatchBase

KINDS = ['nmap', 'nmap_full', 'nmap_udp', 'nuclei_light', 'nuclei_targeted', 'dns_resolve']
HELD = '192.0.2.50'


def sentinel(name, learned=True):
    user = User.objects.create_superuser(name, f'{name}@example.test', 'x')
    token, _raw = create_token(user, name, scope=SCOPE_SENTINEL)
    agent = Agent.objects.create(token=token, name=name, kind='scanner', status='active', max_concurrent=50, last_seen=timezone.now(),
                                 scope={'orgs': [], 'projects': [], 'hosts': [], 'instance': True}, capabilities=KINDS, info=safe_info())
    if learned:
        target_hold.learn(agent.pk)
    return agent, Ctx(user=user, token=token)


def claim(agent, kinds=KINDS):
    return sentinel_broker._claim(agent, set(kinds), timezone.now())[0]


class QueueTests(DispatchBase):
    def setUp(self):
        super().setUp()
        for limiter in ('agentapi.sentinel_broker._limit', 'agentapi.agent_broker._limit'):
            patcher = mock.patch(limiter)
            patcher.start()
            self.addCleanup(patcher.stop)

    def nmap(self, address, count=1, kind='nmap', **kw):
        return SentinelTask.objects.bulk_create([SentinelTask(project=self.project, scan=self.scan, kind=kind, target={'addresses': [address]}, ips=[address], **kw)
                                                 for _ in range(count)])

    def holder(self, agent, address=HELD):
        now = timezone.now()
        return self.nmap(address, status='running', agent=agent, claimed_at=now, accepted_at=now, lease_expires_at=now + timedelta(hours=1))[0]

    def test_hundreds_of_waiting_tasks_of_one_address_do_not_hide_the_work_behind_them(self):
        agent, _ctx = sentinel('one')
        self.holder(agent)
        self.nmap(HELD, 450)
        other = self.nmap('198.51.100.7')[0]
        self.assertEqual(claim(agent), other)

    def test_a_poll_that_finds_only_waiting_tasks_does_not_read_them_again(self):
        agent, _ctx = sentinel('one')
        self.holder(agent)
        self.nmap(HELD, 199)
        self.assertIsNone(claim(agent))
        with CaptureQueriesContext(connection) as queries:
            self.assertIsNone(claim(agent))
        self.assertLess(len(queries), 25)

    def test_the_first_look_writes_all_of_them_at_once(self):
        agent, _ctx = sentinel('one')
        self.holder(agent)
        self.nmap(HELD, 199)
        with CaptureQueriesContext(connection) as queries:
            claim(agent)
        self.assertLess(len(queries), 30)
        self.assertEqual(SentinelTask.objects.filter(status='queued', result__target_wait__why='per_target').count(), 199)

    def test_they_are_next_as_soon_as_the_address_is_free(self):
        agent, _ctx = sentinel('one')
        running = self.holder(agent)
        waiting = self.nmap(HELD, 3)
        self.assertIsNone(claim(agent))
        SentinelTask.objects.filter(pk=running.pk).update(status='done')
        self.assertEqual(claim(agent), waiting[0])
        self.assertIsNone(claim(agent))  # and the next ones wait for that one now
        self.assertEqual(SentinelTask.objects.get(pk=waiting[1].pk).result['target_wait']['by'], waiting[0].pk)

    def test_the_time_a_task_may_wait_does_not_start_again_with_each_holder(self):
        agent, _ctx = sentinel('one')
        running = self.holder(agent)
        waiting = self.nmap(HELD, 2)[1]
        claim(agent)
        until = SentinelTask.objects.get(pk=waiting.pk).result['target_wait']['until']
        SentinelTask.objects.filter(pk=running.pk).update(status='done')
        claim(agent), claim(agent)
        self.assertEqual(SentinelTask.objects.get(pk=waiting.pk).result['target_wait']['until'], until)

    def test_a_sentinel_that_runs_two_scans_of_a_host_side_by_side_still_gets_a_task_that_waits_for_another(self):
        agent, _ctx = sentinel('one')
        self.holder(agent)
        waiting = self.nmap(HELD)[0]
        self.assertIsNone(claim(agent))
        self.assertEqual(claim(sentinel('two', learned=False)[0]), waiting)


class RaceTests(TransactionTestCase):
    def test_two_sentinels_that_claim_the_same_address_at_once_get_one_task(self):
        DispatchBase.setUp(self)
        agents = [sentinel(f'r{n}')[0] for n in range(2)]
        for kind in ('nmap', 'nmap_udp'):
            SentinelTask.objects.create(project=self.project, scan=self.scan, kind=kind, target={'addresses': [HELD]}, ips=[HELD])
        inside, go_on, real, first, got = threading.Event(), threading.Event(), sentinel_notify.task_changed, {}, {}

        def slow(task, agent_id=None):
            if first.setdefault('thread', threading.get_ident()) == threading.get_ident():
                inside.set()  # the first claim is written and not committed
                go_on.wait(3)
            return real(task, agent_id)

        def run(n, kind):
            try:
                got[n] = claim(agents[n], [kind])
            finally:
                connections.close_all()
        with mock.patch('agentapi.sentinel_notify.task_changed', slow):
            threads = [threading.Thread(target=run, args=(0, 'nmap')), threading.Thread(target=run, args=(1, 'nmap_udp'))]
            threads[0].start()
            inside.wait(5)
            threads[1].start()
            threads[1].join(2)
            go_on.set()
            for thread in threads:
                thread.join()
        self.assertEqual([t.kind for t in got.values() if t], ['nmap'])
        self.assertIsNone(claim(agents[1], ['nmap_udp']))  # and now that it is committed the second one waits for it
        SentinelTask.objects.filter(kind='nmap').update(status='done')
        self.assertEqual(claim(agents[1], ['nmap_udp']).kind, 'nmap_udp')
