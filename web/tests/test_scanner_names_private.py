"""What a plain member of a project reads about work no scanner did: why, in this server's own sentences. Never the name or the state of a scanner, which may be
another organization's, and never a scanner's own words. Every answer that carries the texts is read: REST services and MCP tools."""
import json
import os
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User

from agentapi import mcp, sentinel_broker, services
from agentapi.models import Agent
from agentapi.services import Ctx
from cveFeed import host_assessment
from cveFeed.models import DeferredRetest, HostAssessment
from dashboard.models import ProjectMembership
from tests.test_busy_target import HOST
from tests.test_unfinished_run import RescanBase

NAME = 'other-tenant-box-7'
WORDS = f'no memory left on {NAME}.corp.example, see /srv/{NAME}/log'


class NamesTests(RescanBase):
    def setUp(self):
        super().setUp()
        Agent.objects.filter(pk=self.node.agent.pk).update(name=NAME)
        member = User.objects.create_user('member', password='x')
        ProjectMembership.objects.create(user=member, project=self.project, role='user')
        self.member = Ctx(user=member)

    def check(self, blocking=False):
        job = HostAssessment.objects.create(project=self.project, domain=self.domain, host=HOST, source='topup')
        with mock.patch.dict(os.environ, {'CVENGINE_ASYNC_STAGES': '0' if blocking else '1'}):
            host_assessment.execute(job.pk)
        job.refresh_from_db()
        return job if blocking else self.until_ended(job)

    def assertPrivate(self, job, says):
        slug, scan = self.project.slug, job.scan_id
        tools = {name: call for name, _about, _schema, call, *_rest in mcp.TOOLS}
        read = {'scan': services.get_scan(self.member, slug, scan), 'scans': services.list_scans(self.member, slug, {}),
                'activity': services.scan_activity(self.member, slug, scan, {'page_size': 50}), 'check': services.get_host_assessment(self.member, slug, job.pk),
                **{tool: tools[tool](self.member, {'project': slug, 'scan_id': scan, 'assessment_id': job.pk})
                   for tool in ('get_scan', 'list_scans', 'get_scan_activity', 'get_host_assessment')}}
        self.assertEqual(job.status, 'inconclusive')
        self.assertEqual([k for k, v in read.items() if NAME in json.dumps(v, default=str)], [])
        self.assertIn(says, read['check']['not_finished'][0]['why'])
        self.assertIn(says, json.dumps(read['activity'], default=str))
        stored = json.dumps([list(DeferredRetest.objects.values()), job.result, job.error], default=str)  # the retry row, and all of the stored result
        self.assertNotIn(NAME, stored)

    def test_the_only_scanner_is_offline(self):
        Agent.objects.filter(pk=self.node.agent.pk).update(last_seen=self.clock.now() - timedelta(hours=3))
        self.assertPrivate(self.check(blocking=True), 'no scanner was available for it')

    def test_a_scanner_hands_the_work_back_in_its_own_words(self):
        with mock.patch.object(self.node, '_bind', lambda task: self.node._release(task, WORDS) or True):
            self.assertPrivate(self.check(), 'the scanner handed it back')

    def test_a_scanner_reports_a_failure_in_its_own_words(self):
        self.node.result = lambda task: {'outcome': 'error', 'error': WORDS}
        self.assertPrivate(self.check(), 'the scanner reported that it failed')

    def test_the_address_is_busy_with_the_scan_of_somebody_else(self):
        """That it is busy, and not that somebody scans it."""
        from tests.test_busy_target import IP
        self.node.elsewhere = {IP}
        job = self.check()
        self.assertPrivate(job, 'the address was busy')
        self.assertNotIn('another scan', job.error)

    def test_every_refusal_of_a_scanner_has_a_sentence_of_ours(self):
        from agentapi.sentinel_dispatch import _handed_back
        for code, words in sentinel_broker.REFUSAL_WORDS.items():
            self.assertEqual(_handed_back(f'{NAME}: refused ({code}) {WORDS}'), words)
        self.assertEqual(_handed_back(f'refused (new_code) {WORDS}'), 'the scanner handed it back')
