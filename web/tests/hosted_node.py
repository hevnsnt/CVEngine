"""A hosted scanner node for server tests: what cvengine-fleet's gateway and scheduler do with the tasks a server hands out, on a clock of its own.

``tests/fake_scanner.py`` takes a task and reports it at once. A hosted node does not: it runs one heavy task per address at a time, keeps a task whose
address is taken for ``PARK_MAX`` seconds (at most ``MAX_PARKED`` of them, and it asks for no heavy work while that many wait) and then hands it back with
``refused (per_target)``. ``Node`` does that through the real broker calls a Sentinel makes (``next_task``, ``accept_task``, ``report_result``,
``release_task``, ``heartbeat``), so what the server does about it is the server's own code. Written after cvengine-fleet ``src/cvlfleet/gateway.py`` and
``scheduler.py`` at 9f683b19 and d901d569, which have the same rule.

``Clock`` is the time of the whole test: ``django.utils.timezone.now`` and the clock of ``agentapi.sentinel_dispatch``. Nothing sleeps.
"""
import time as _real_time
from datetime import datetime, timedelta, timezone as dt_timezone
from unittest import mock

from django.contrib.auth.models import User

from agentapi import sentinel_broker, stage_runs
from agentapi.auth import SCOPE_SENTINEL, create_token
from agentapi.models import Agent, SentinelTask, StageRun
from agentapi.services import Ctx
from tests.fake_scanner import fixture, safe_info

PARK_MAX, MAX_PARKED = 90, 2
HEAVY = frozenset(('nmap', 'nmap_full', 'nmap_udp', 'naabu', 'nuclei_light', 'nuclei_targeted', 'nuclei_deep', 'testssl', 'openvas', 'bbot_discovery',
                   'secrets_scan', 'web_screenshot', 'node2shell', 'source_scan'))


class Clock:
    def __init__(self, text='08:24:59'):
        hour, minute, second = map(int, text.split(':'))
        self.at = datetime(2027, 1, 2, hour, minute, second, tzinfo=dt_timezone.utc)

    def start_for(self, testcase):
        for target, value in (('django.utils.timezone.now', self.now), ('agentapi.sentinel_dispatch.time', self)):
            patcher = mock.patch(target, value)
            patcher.start()
            testcase.addCleanup(patcher.stop)
        return self

    def now(self):
        return self.at

    def time(self):
        return self.at.timestamp()

    monotonic = time

    def sleep(self, seconds):
        raise AssertionError('a stage waited in its worker: this test runs its stages without one')

    def __getattr__(self, name):
        return getattr(_real_time, name)

    def text(self):
        return self.at.strftime('%H:%M:%S')


class Node:
    """``takes``: seconds each kind runs. ``names``: ``{host name: address}``, the node's own resolver. ``elsewhere``: addresses another customer's task holds."""

    def __init__(self, testcase, clock, takes, names, slots=4, kinds=None):
        self.test, self.clock, self.takes, self.names, self.slots = testcase, clock, takes, names, slots
        self.elsewhere, self.running, self.parked, self.log, self.ran = set(), {}, [], [], []
        owner = User.objects.create_superuser('node-owner', 'node@example.test', 'x')
        token, _raw = create_token(owner, 'node', scope=SCOPE_SENTINEL)
        self.kinds = list(kinds or HEAVY - {'openvas', 'source_scan', 'bbot_discovery'})
        self.agent = Agent.objects.create(token=token, name='hosted-scanner', kind='scanner', status='active', max_concurrent=slots, last_seen=clock.now(),
                                          scope={'orgs': [], 'projects': [], 'hosts': [], 'instance': True}, capabilities=self.kinds, info=safe_info())
        self.ctx = Ctx(user=owner, token=token)
        for limiter in ('agentapi.sentinel_broker._limit', 'agentapi.agent_broker._limit'):  # the calls of half an hour are made in a second
            patcher = mock.patch(limiter)
            patcher.start()
            testcase.addCleanup(patcher.stop)

    def say(self, what, task):
        self.log.append(f'{self.clock.text()} {what} {task["kind"]}')

    def addresses(self, task):
        target = task.get('target') or {}
        named = [*(task.get('ips') or []), *(target.get('addresses') or []), target.get('address'),
                 *[t for t in target.get('targets') or [] if isinstance(t, str)], *[h.get('host') for h in target.get('hosts') or [] if isinstance(h, dict)]]
        hosts = {str(n).split('://')[-1].split('/')[0].split(':')[0] for n in named if n}
        return {self.names.get(h, h) for h in hosts}

    def _bind(self, task):
        """Whether the task starts now: no heavy task of the node holds one of its addresses."""
        mine = self.addresses(task)
        if task['kind'] in HEAVY:
            held = set().union(self.elsewhere, *(r['addresses'] for r in self.running.values() if r['task']['kind'] in HEAVY))
            if mine & held:
                return False
        sentinel_broker.accept_task(self.ctx, task['id'])
        self.running[task['id']] = {'task': task, 'addresses': mine, 'ends': self.clock.now() + timedelta(seconds=self.takes.get(task['kind'], 10))}
        self.ran.append(task['kind'])
        self.say('accepted', task)
        return True

    def _release(self, task, reason):
        self.say('released', task)
        sentinel_broker.release_task(self.ctx, task['id'], reason)

    def result(self, task):
        body = fixture(task['kind'], version=4 if task['kind'] in ('nmap', 'nuclei_light', 'nuclei_targeted', 'nuclei_deep') else None)
        if task['kind'] == 'nmap':
            body['hosts'] = [{**body['hosts'][0], 'ip': ip} for ip in task['target']['addresses']]
        if task['kind'].startswith('nuclei'):
            body['findings'] = []
        return body

    def poll(self):
        """One round: what ended is reported, the parked tasks are tried, oldest first, then new work is claimed while there is a slot."""
        now = self.clock.now()
        sentinel_broker.heartbeat(self.ctx, {'info': safe_info()})
        for task_id, run in list(self.running.items()):
            if run['ends'] <= now:
                del self.running[task_id]
                self.say('finished', run['task'])
                sentinel_broker.report_result(self.ctx, task_id, self.result(run['task']))
        for parked in list(self.parked):
            if self._bind(parked['task']):
                self.parked.remove(parked)
            elif (now - parked['since']).total_seconds() >= PARK_MAX:
                self.parked.remove(parked)
                self._release(parked['task'], 'cvENGINE fleet: refused (per_target)')
        while len(self.running) + len(self.parked) < self.slots:
            kinds = [k for k in self.kinds if len(self.parked) < MAX_PARKED or k not in HEAVY]
            task = sentinel_broker.next_task(self.ctx, {'kinds': kinds, 'wait': 0})['task'] if kinds else None
            if task is None:
                break
            if self._bind(task):
                continue
            self.parked.append({'task': task, 'since': now})
            self.say('claimed', task)

    def stop(self, reason='Sentinel shutting down', parked='cvENGINE fleet: worker stopped'):
        """The worker stops: its Sentinel hands back what runs, its gateway what is parked."""
        running, waiting, self.running, self.parked = self.running, self.parked, {}, []
        for run in running.values():
            self._release(run['task'], reason)
        for entry in waiting:
            self._release(entry['task'], parked)


def run_until(node, seconds, done=None, step=5, polls=True):
    """Move the clock on in steps of ``step`` seconds, for ``seconds`` at most or until ``done()``: the node polls, and the server continues or drives the runs
    that wait on it, as its workers do. Returns the results of the runs that ended."""
    results = []
    for _ in range(0, seconds, step):
        if polls:
            node.poll()
        for _pass in range(20):
            ready = list(StageRun.objects.filter(state='ready').order_by('id').values_list('pk', flat=True))
            if not ready:
                break
            results += [r for r in (stage_runs.resume(pk) for pk in ready) if not stage_runs.is_waiting(r)]
        for pk in StageRun.objects.filter(state='waiting').order_by('id').values_list('pk', flat=True):
            stage_runs.drive(pk)
        if done is not None and done():
            break
        node.clock.at += timedelta(seconds=step)
    return results


def sweep_task(project, kind, address='192.0.2.10', scan=None, name='www.example.test'):
    """A task of a background sweep, as the sweep makes it."""
    target = {'targets': [name], 'tags': [], 'severities': ['high']} if kind.startswith('nuclei') else {'address': address}
    return SentinelTask.objects.create(project=project, kind=kind, target=target, ips=[] if kind.startswith('nuclei') else [address], scan=scan)
