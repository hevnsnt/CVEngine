"""Sentinels: identity, enrollment, scan-stage task queueing/leasing, dispatch-or-local, the admin surface."""
import base64
import json
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi import agent_broker as broker
from agentapi import sentinel_broker as sentinels
from agentapi.auth import create_token
from agentapi.models import Agent, SentinelTask
from dashboard.models import Org, OrgMembership, Project, ProjectMembership
from scanEngine.models import EngineType
from startScan.models import IpAddress, ScanHistory, Subdomain
from targetApp.models import Domain
from tests.test_agentapi import call, tool_call


def reset_rates(tokens):
    from django.core.cache import cache

    from agentapi.auth import hash_token
    from dashboard.models import ApiToken
    for raw in tokens.values():
        for action in set(broker.RATES) | set(sentinels.RATES):
            cache.delete(f'agentapi:{action}:{hash_token(raw)[:16]}')
            cache.delete(f'agentapi:{action}:user:{ApiToken.objects.get(key_hash=hash_token(raw)).user_id}')


def build_world(cls):
    now = timezone.now()
    cls.org1, cls.org2 = Org.objects.create(name='One', slug='one'), Org.objects.create(name='Two', slug='two')
    cls.pa = Project.objects.create(name='A', slug='sen-a', insert_date=now, org=cls.org1)
    cls.pb = Project.objects.create(name='B', slug='sen-b', insert_date=now, org=cls.org2)
    cls.da = Domain.objects.create(name='a.example', project=cls.pa, insert_date=now)
    cls.db = Domain.objects.create(name='b.example', project=cls.pb, insert_date=now)
    mk = lambda n: User.objects.create_user(n, password='x')
    cls.alice, cls.dana, cls.root = mk('s_alice'), mk('s_dana'), mk('s_root')
    cls.root.is_superuser = True
    cls.root.save()
    ProjectMembership.objects.create(user=cls.alice, project=cls.pa, role='user')  # not an admin: a new agent of alice's starts pending
    OrgMembership.objects.create(user=cls.dana, org=cls.org1, role='admin')
    cls.tokens = {name: create_token(user, name)[1] for name, user in
                 (('alice', cls.alice), ('dana', cls.dana), ('root', cls.root))}
    engine = EngineType.objects.create(engine_name='e-sen', yaml_configuration='x', default_engine=True)
    cls.scan = ScanHistory.objects.create(domain=cls.da, scan_type=engine, start_scan_date=now, scan_status=1, results_dir='/tmp')
    sub = Subdomain.objects.create(scan_history=cls.scan, name='www.a.example')
    sub.ip_addresses.add(IpAddress.objects.create(address='192.0.2.50'))


def register_sentinel(token, **override):
    body = {'name': 'sentinel-1', 'scope': {'projects': ['sen-a']}, 'capabilities': ['nmap', 'naabu', 'nuclei_light', 'nuclei_targeted']}
    approve = override.pop('approve', True)
    body.update(override)
    status, out = call(token, 'PUT', '/api/v1/sentinel', body)
    if approve and status in (200, 201) and out['status'] == 'pending':
        Agent.objects.filter(pk=out['id']).update(status='active')
        out['status'] = 'active'
    return status, out


class SentinelBase(TestCase):
    @classmethod
    def setUpTestData(cls):
        build_world(cls)

    def setUp(self):
        self.t = self.tokens
        reset_rates(self.tokens)


class RegistrationTests(SentinelBase):
    def test_register_forces_kind_scanner(self):
        status, out = register_sentinel(self.t['alice'])
        self.assertEqual(status, 201)
        self.assertEqual(Agent.objects.get(pk=out['id']).kind, 'scanner')

    def test_non_admin_starts_pending_admin_starts_active(self):
        _, alice_out = register_sentinel(self.t['alice'], approve=False)
        self.assertEqual(alice_out['status'], 'pending')
        _, dana_out = register_sentinel(self.t['dana'], approve=False, name='sentinel-dana')
        self.assertEqual(dana_out['status'], 'active')

    def test_cannot_claim_scope_outside_access(self):
        status, body = register_sentinel(self.t['alice'], scope={'projects': ['sen-b']})
        self.assertEqual(status, 403)
        self.assertFalse(Agent.objects.exists())

    def test_capabilities_accept_underscored_kind_names(self):
        status, out = register_sentinel(self.t['alice'], capabilities=['nuclei_light', 'nuclei_targeted'])
        self.assertEqual(status, 201)
        self.assertEqual(out['capabilities'], ['nuclei_light', 'nuclei_targeted'])


class EnrollmentTests(SentinelBase):
    def test_org_admin_can_generate_and_bootstrap_creates_pending_agent_for_non_admin_scope(self):
        # dana (org admin of org1) enrolls a Sentinel for sen-a; the resulting Agent belongs to dana (the enroller),
        # who IS an admin, so it starts active, exactly like dana registering one directly (same _initial_status rule).
        status, out = call(self.t['dana'], 'POST', '/api/v1/projects/sen-a/sentinels/enroll')
        self.assertEqual(status, 201)
        self.assertIn('enrollment_token', out)
        self.assertIn('server_url', out)
        self.assertNotIn('secret', str(out).lower().replace('enrollment_token', '').replace('secret_box', ''))
        status, boot = call(None, 'POST', '/api/v1/sentinels/bootstrap', {'enrollment_token': out['enrollment_token'], 'name': 'enrolled-1'})
        self.assertEqual(status, 201)
        self.assertEqual(boot['status'], 'active')
        self.assertIn('token', boot)
        agent = Agent.objects.get(pk=boot['id'])
        self.assertEqual(agent.kind, 'scanner')
        self.assertEqual(agent.scope['projects'], ['sen-a'])
        self.assertEqual(agent.token.user, self.dana)

    def test_enrollment_secret_is_single_use(self):
        _, out = call(self.t['dana'], 'POST', '/api/v1/projects/sen-a/sentinels/enroll')
        status1, _ = call(None, 'POST', '/api/v1/sentinels/bootstrap', {'enrollment_token': out['enrollment_token'], 'name': 'x1'})
        status2, body2 = call(None, 'POST', '/api/v1/sentinels/bootstrap', {'enrollment_token': out['enrollment_token'], 'name': 'x2'})
        self.assertEqual(status1, 201)
        self.assertEqual(status2, 403)

    def test_enrollment_secret_outlasts_a_long_first_install(self):
        """A first install builds the image and pulls the OpenVAS feeds before the Sentinel bootstraps: hours, not minutes. The secret lasts a day,
        is still redeemable after two hours, and is refused once the day is over."""
        from agentapi.models import SentinelEnrollment
        before = timezone.now()
        _, out = call(self.t['dana'], 'POST', '/api/v1/projects/sen-a/sentinels/enroll')
        enrollment = SentinelEnrollment.objects.latest('pk')
        self.assertGreaterEqual(enrollment.expires_at, before + timedelta(hours=24) - timedelta(seconds=5))
        with mock.patch('django.utils.timezone.now', return_value=before + timedelta(hours=2)):
            status, _ = call(None, 'POST', '/api/v1/sentinels/bootstrap', {'enrollment_token': out['enrollment_token'], 'name': 'slow-build'})
        self.assertEqual(status, 201)
        _, late = call(self.t['dana'], 'POST', '/api/v1/projects/sen-a/sentinels/enroll')
        SentinelEnrollment.objects.filter(pk=SentinelEnrollment.objects.latest('pk').pk).update(expires_at=timezone.now() - timedelta(seconds=1))
        status, _ = call(None, 'POST', '/api/v1/sentinels/bootstrap', {'enrollment_token': late['enrollment_token'], 'name': 'too-late'})
        self.assertEqual(status, 403)

    def test_unknown_or_bad_secret_is_refused(self):
        status, _ = call(None, 'POST', '/api/v1/sentinels/bootstrap', {'enrollment_token': 'senr_not-a-real-one', 'name': 'x'})
        self.assertEqual(status, 403)

    def test_bootstrap_is_throttled_per_address(self):
        """SN-13: the one call with no bearer token hashes and queries on every try; past the limit an address gets 429 with the seconds left, another address is not
        affected, and a refused call costs no enrollment."""
        from django.core.cache import cache
        from django.test import Client
        keys = [f'agentapi:bootstrap:addr:{a}' for a in ('203.0.113.9', '203.0.113.10')]
        for key in keys:
            cache.delete(key)
            self.addCleanup(cache.delete, key)

        def boot(address, token='senr_not-a-real-one'):
            response = Client().post('/api/v1/sentinels/bootstrap', json.dumps({'enrollment_token': token, 'name': 'x'}), content_type='application/json',
                                     REMOTE_ADDR=address)
            return response.status_code, response
        with mock.patch.dict(sentinels.RATES, {'bootstrap': (2, 60)}):
            self.assertEqual([boot('203.0.113.9')[0] for _ in range(2)], [403, 403])
            status, response = boot('203.0.113.9')
            self.assertEqual(status, 429)
            self.assertTrue(1 <= int(response['Retry-After']) <= 60)
            self.assertEqual(boot('203.0.113.10')[0], 403)  # another address has its own window
            _, out = call(self.t['dana'], 'POST', '/api/v1/projects/sen-a/sentinels/enroll')
            self.assertEqual(boot('203.0.113.9', out['enrollment_token'])[0], 429)  # over the limit: refused before the secret is looked at
            self.assertEqual(boot('203.0.113.10', out['enrollment_token'])[0], 201)

    def test_non_admin_cannot_generate_an_enrollment_secret(self):
        status, _ = call(self.t['alice'], 'POST', '/api/v1/projects/sen-a/sentinels/enroll')
        self.assertEqual(status, 403)

    def test_another_orgs_admin_cannot_generate_for_this_project(self):
        bob = User.objects.create_user('s_bob', password='x')
        OrgMembership.objects.create(user=bob, org=self.org2, role='admin')
        token = create_token(bob, 'bob')[1]
        status, _ = call(token, 'POST', '/api/v1/projects/sen-a/sentinels/enroll')
        self.assertIn(status, (403, 404))

    def test_format_blob_packages_the_same_payload_and_still_bootstraps(self):
        # The provisioning blob (the Sentinels page's Provision button, and CVENGINE_SENTINEL_BLOB): generate_enrollment's
        # own contract is unchanged, ?format=blob only adds one opaque {blob} string alongside it.
        status, out = call(self.t['dana'], 'POST', '/api/v1/projects/sen-a/sentinels/enroll?format=blob&network=external&profile=full')
        self.assertEqual(status, 201)
        self.assertIn('blob', out)
        self.assertIn('enrollment_token', out)  # the plain fields are still there: this is presentation, not a new contract
        decoded = sentinels.decode_enrollment_blob(out['blob'])
        self.assertEqual(decoded, {'enrollment_token': out['enrollment_token'], 'server_url': out['server_url'],
                                   'expires_at': out['expires_at'], 'scope': 'project', 'project': out['project']})
        status, boot = call(None, 'POST', '/api/v1/sentinels/bootstrap',
                            {'enrollment_token': decoded['enrollment_token'], 'name': 'blob-sentinel'})
        self.assertEqual(status, 201)
        self.assertIn('token', boot)

    def test_decode_enrollment_blob_rejects_anything_that_is_not_base64_json(self):
        for bad in ('not-base64-at-all-!!!', base64.b64encode(b'"just a json string, not an object"').decode(), '', '   '):
            with self.assertRaises(ValueError):
                sentinels.decode_enrollment_blob(bad)

    def test_encode_decode_blob_round_trips(self):
        payload = {'enrollment_token': 'senr_abc', 'server_url': 'https://cve.example', 'expires_at': '2030-01-01T00:00:00Z',
                   'project': 'sen-a'}
        blob = sentinels.encode_enrollment_blob(payload)
        self.assertEqual(sentinels.decode_enrollment_blob(blob), payload)
        base64.b64decode(blob, validate=True)  # standard base64, no custom framing


class OrgAndInstanceEnrollmentTests(SentinelBase):
    """Enrollment scoped wider than one project: an organization (every project of it, present and future) or,
    App Admin only, the whole instance (every organization and project, present and future)."""

    def test_org_admin_can_generate_org_enrollment_and_bootstrap_resolves_to_org_scope(self):
        status, out = call(self.t['dana'], 'POST', '/api/v1/orgs/one/sentinels/enroll')
        self.assertEqual(status, 201)
        self.assertEqual(out['scope'], 'org')
        self.assertEqual(out['org'], 'one')
        self.assertNotIn('project', out)
        status, boot = call(None, 'POST', '/api/v1/sentinels/bootstrap', {'enrollment_token': out['enrollment_token'], 'name': 'org-sentinel'})
        self.assertEqual(status, 201)
        agent = Agent.objects.get(pk=boot['id'])
        self.assertEqual(agent.scope['orgs'], ['one'])
        self.assertEqual(agent.scope['projects'], [])
        self.assertFalse(agent.scope['instance'])
        # A project created in org1 after enrollment is covered too: scope.orgs resolves dynamically at claim time.
        from agentapi import agent_scope
        Project.objects.create(name='New', slug='sen-new', insert_date=timezone.now(), org=self.org1)
        self.assertIn('sen-new', agent_scope.project_slugs_in_scope(agent.token.user, agent.scope))

    def test_another_orgs_admin_cannot_generate_org_enrollment(self):
        bob = User.objects.create_user('s_bob3', password='x')
        OrgMembership.objects.create(user=bob, org=self.org2, role='admin')
        token = create_token(bob, 'bob3')[1]
        status, out = call(token, 'POST', '/api/v1/orgs/one/sentinels/enroll')
        # the same answer as an organization that does not exist, so a slug cannot be probed from outside
        self.assertEqual(status, 404)
        missing_status, missing = call(token, 'POST', '/api/v1/orgs/does-not-exist/sentinels/enroll')
        self.assertEqual((status, out), (missing_status, missing))

    def test_another_orgs_admin_cannot_probe_an_org_over_mcp_either(self):
        bob = User.objects.create_user('s_bob4', password='x')
        OrgMembership.objects.create(user=bob, org=self.org2, role='admin')
        token = create_token(bob, 'bob4')[1]
        texts = []
        for org in ('one', 'does-not-exist'):
            resp = self.client.post('/mcp/', data=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {
                'name': 'generate_sentinel_enrollment', 'arguments': {'org': org}}}), content_type='application/json', HTTP_AUTHORIZATION=f'Bearer {token}')
            result = resp.json()['result']
            self.assertTrue(result['isError'])
            texts.append(result['content'][0]['text'])
        self.assertEqual(texts[0], texts[1])

    def test_plain_project_member_cannot_generate_org_enrollment(self):
        status, _ = call(self.t['alice'], 'POST', '/api/v1/orgs/one/sentinels/enroll')
        self.assertEqual(status, 403)

    def test_unknown_org_is_404(self):
        status, _ = call(self.t['dana'], 'POST', '/api/v1/orgs/does-not-exist/sentinels/enroll')
        self.assertEqual(status, 404)

    def test_superuser_can_generate_instance_enrollment_and_bootstrap_resolves_to_every_project(self):
        status, out = call(self.t['root'], 'POST', '/api/v1/sentinels/enroll')
        self.assertEqual(status, 201)
        self.assertEqual(out['scope'], 'instance')
        self.assertNotIn('project', out)
        self.assertNotIn('org', out)
        status, boot = call(None, 'POST', '/api/v1/sentinels/bootstrap', {'enrollment_token': out['enrollment_token'], 'name': 'instance-sentinel'})
        self.assertEqual(status, 201)
        agent = Agent.objects.get(pk=boot['id'])
        self.assertTrue(agent.scope['instance'])
        from agentapi import agent_scope
        self.assertEqual(agent_scope.project_slugs_in_scope(agent.token.user, agent.scope), {'sen-a', 'sen-b'})

    def test_org_admin_cannot_generate_instance_enrollment(self):
        status, _ = call(self.t['dana'], 'POST', '/api/v1/sentinels/enroll')
        self.assertEqual(status, 403)

    def test_org_and_instance_blob_formats_round_trip(self):
        status, out = call(self.t['dana'], 'POST', '/api/v1/orgs/one/sentinels/enroll?format=blob&network=external&profile=full')
        self.assertEqual(status, 201)
        decoded = sentinels.decode_enrollment_blob(out['blob'])
        self.assertEqual(decoded['scope'], 'org')
        self.assertEqual(decoded['org'], 'one')
        status, out = call(self.t['root'], 'POST', '/api/v1/sentinels/enroll?format=blob&network=external&profile=full')
        self.assertEqual(status, 201)
        decoded = sentinels.decode_enrollment_blob(out['blob'])
        self.assertEqual(decoded['scope'], 'instance')
        self.assertNotIn('org', decoded)
        self.assertNotIn('project', decoded)

    def test_mcp_tool_rejects_both_project_and_org_given(self):
        err, out = tool_call(self.t['dana'], 'generate_sentinel_enrollment', {'project': 'sen-a', 'org': 'one'})
        self.assertTrue(err, out)

    def test_mcp_tool_generates_org_and_instance_enrollments(self):
        err, out = tool_call(self.t['dana'], 'generate_sentinel_enrollment', {'org': 'one'})
        self.assertFalse(err, out)
        self.assertEqual(out['scope'], 'org')
        self.assertIn('blob', out)
        err, out = tool_call(self.t['root'], 'generate_sentinel_enrollment', {})
        self.assertFalse(err, out)
        self.assertEqual(out['scope'], 'instance')
        self.assertIn('blob', out)
        err, out = tool_call(self.t['dana'], 'generate_sentinel_enrollment', {})
        self.assertTrue(err, out)  # dana is an org admin, not a superuser


class TenancyTests(SentinelBase):
    def test_another_orgs_admin_cannot_see_this_projects_sentinels_or_tasks(self):
        register_sentinel(self.t['dana'], name='dana-sentinel')
        bob = User.objects.create_user('s_bob2', password='x')
        OrgMembership.objects.create(user=bob, org=self.org2, role='admin')
        token = create_token(bob, 'bob2')[1]
        status, body = call(token, 'GET', '/api/v1/agents?kind=scanner')
        self.assertEqual(status, 200)
        self.assertEqual(body['results'], [])
        status, body = call(token, 'GET', '/api/v1/projects/sen-a/sentinel-tasks')
        self.assertEqual(status, 404)  # the project itself is outside bob's access


class ProjectSentinelListTests(SentinelBase):
    def test_all_projects_is_a_400_inside_the_function_not_an_internal_error(self):
        from agentapi import services as svc
        from agentapi.services import Ctx
        with self.assertRaises(svc.ApiError) as caught:
            sentinels.list_project_sentinels(Ctx(user=self.root, token=None), '_all')
        self.assertEqual(caught.exception.status, 400)
        status, _ = call(self.t['root'], 'GET', '/api/v1/projects/_all/sentinels')
        self.assertEqual(status, 400)


class ScopeAndClaimTests(SentinelBase):
    def setUp(self):
        super().setUp()
        _, self.agent = register_sentinel(self.t['dana'], name='scoped-sentinel',
                                          capabilities=['nmap', 'naabu', 'nuclei_light', 'nuclei_targeted', 'wpscan'])
        from tests.fake_scanner import current_contract
        Agent.objects.filter(pk=self.agent['id']).update(info={'contract_version': current_contract()})  # an older one is given no WPScan work

    def _queue(self, project_slug='sen-a', kind='nmap', target=None):
        project = Project.objects.get(slug=project_slug)
        return SentinelTask.objects.create(project=project, scan=self.scan if project_slug == 'sen-a' else None, kind=kind,
                                           target=target or {'addresses': ['192.0.2.50']}, host='www.a.example', ips=['192.0.2.50'])

    def test_never_offered_or_claimable_outside_scope(self):
        self._queue('sen-b')  # project B task; this Sentinel is scoped to sen-a only
        status, out = call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        self.assertEqual(status, 200)
        self.assertIsNone(out['task'])

    def test_in_scope_task_is_claimable_end_to_end_and_lands_in_port_rows(self):
        task = self._queue('sen-a')
        status, out = call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        self.assertEqual(out['task']['id'], task.pk)
        self.assertEqual(out['task']['target'], task.target)
        status, accepted = call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/accept')
        self.assertEqual(status, 200)
        result = {'outcome': 'done', 'hosts': [{'ip': '192.0.2.50', 'os_guess': 'Linux 5.X',
                   'ports': [{'number': 22, 'protocol': 'tcp', 'state': 'open', 'service_name': 'ssh', 'product': 'OpenSSH', 'version': '9.1'}]}]}
        status, reported = call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/result', result)
        self.assertEqual(status, 200)
        self.assertEqual(reported['task']['status'], 'done')
        # Apply the same way sentinel_dispatch.try_nmap would: through the one persistence function.
        from cveFeed.port_inventory import persist_inventory
        task.refresh_from_db()
        inventory = [{'ip': h['ip'], 'os_guess': h.get('os_guess', ''), 'os_accuracy': None, 'ports': h['ports']} for h in task.result['hosts']]
        persist_inventory(inventory)
        ip = IpAddress.objects.get(address='192.0.2.50')
        port = ip.ports.get(number=22)
        self.assertEqual((port.product, port.version, port.service_name, port.source), ('OpenSSH', '9.1', 'ssh', 'nmap'))

    def test_a_quiet_sentinel_mid_task_is_reaped_and_offline_sentinel_gets_no_new_work(self):
        task = self._queue('sen-a')
        call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/accept')
        # No heartbeat, no report: simulate the lease already running out.
        SentinelTask.objects.filter(pk=task.pk).update(lease_expires_at=timezone.now() - timedelta(seconds=1))
        reaped = sentinels.reap_expired()
        self.assertGreaterEqual(reaped, 1)
        task.refresh_from_db()
        self.assertEqual(task.status, 'expired')
        self.assertIsNone(task.agent_id)

    def test_a_result_after_the_stage_stopped_waiting_is_audited_and_still_discarded(self):
        from cveFeed.models import AgentActivity
        from dashboard.models import AuditLog
        task = self._queue('sen-a')
        call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/accept')
        sentinels.expire(task, 'the dispatch wait timed out; the stage fell back to local execution')
        url = f'/api/v1/sentinel/tasks/{task.pk}/result'
        host = {'ip': '192.0.2.50', 'ports': [{'number': 22, 'protocol': 'tcp', 'state': 'open', 'service_name': 'ssh'}]}
        status, out = call(self.t['dana'], 'POST', url, {'outcome': 'done', 'hosts': [host]})
        self.assertEqual((status, out['duplicate'], out['late']), (200, True, True))
        self.assertEqual(out['task']['status'], 'expired')
        task.refresh_from_db()
        self.assertEqual((task.status, task.result), ('expired', {}))  # discarded: nothing stored on the task...
        self.assertFalse(IpAddress.objects.get(address='192.0.2.50').ports.exists())  # ...and nothing persisted as ports
        late = AuditLog.objects.filter(action='sentinel.task.late', detail__task_id=task.pk)
        self.assertEqual(late.count(), 1)
        self.assertEqual(late.get().detail['agent'], 'scoped-sentinel')
        self.assertIn('stage fell back', late.get().detail['reason'])
        line = AgentActivity.objects.get(detail__sentinel_task_id=task.pk, message__contains='after the stage stopped waiting')
        self.assertEqual(line.message, 'Sentinel scoped-sentinel reported nmap work for www.a.example after the stage stopped waiting '
                                       '(the dispatch wait timed out; the stage fell back to local execution)')
        status, again = call(self.t['dana'], 'POST', url, {'outcome': 'done', 'hosts': [host]})  # a retry says the same, and adds no second row
        self.assertEqual((status, again['late']), (200, True))
        self.assertEqual(late.count(), 1)

    def test_a_result_for_an_expired_task_from_a_sentinel_that_never_held_it_is_still_not_found(self):
        task = self._queue('sen-a')
        call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        sentinels.expire(task, 'the dispatch wait timed out')
        register_sentinel(self.t['root'], name='bystander', scope={'projects': ['sen-a']})
        status, _ = call(self.t['root'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/result', {'outcome': 'done', 'hosts': []})
        self.assertEqual(status, 404)

    def test_a_result_for_a_finished_task_is_a_plain_duplicate_not_late(self):
        task = self._queue('sen-a')
        call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/accept')
        url = f'/api/v1/sentinel/tasks/{task.pk}/result'
        self.assertEqual(call(self.t['dana'], 'POST', url, {'outcome': 'done', 'hosts': []})[1]['duplicate'], False)
        again = call(self.t['dana'], 'POST', url, {'outcome': 'done', 'hosts': []})[1]
        self.assertEqual((again['duplicate'], 'late' in again), (True, False))

    def test_malformed_or_oversized_result_is_rejected_not_trusted(self):
        task = self._queue('sen-a')
        call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/accept')
        status, body = call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/result', {'outcome': 'done', 'hosts': 'not-a-list'})
        self.assertEqual(status, 400)
        task.refresh_from_db()  # a report that does not fit will not fit when sent again: the task ends as failed, not running for ever
        self.assertEqual(task.status, 'failed')
        self.assertIn('rejected', task.error)
        task = self._queue('sen-a')
        call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/accept')
        status, body = call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/result', {'outcome': 'nonsense'})
        self.assertEqual(status, 400)

    def test_oversized_and_malicious_strings_are_clipped_never_stored_verbatim(self):
        # Unit-level, on the broker's own validation: a shell-injection-shaped, over-length string must never be
        # trusted or stored as given, whatever an HTTP-layer defense (cvengine.input_guard) also does with it in transit.
        evil = '; rm -rf / #' * 50
        clean = sentinels.clean_result('nmap', {'outcome': 'done', 'hosts': [{'ip': '192.0.2.50', 'os_guess': evil,
                 'ports': [{'number': 80, 'product': evil, 'version': evil, 'service_name': evil}]}]})
        host = clean['hosts'][0]
        self.assertLessEqual(len(host['os_guess']), 120)
        self.assertLessEqual(len(host['ports'][0]['product']), 120)
        self.assertLessEqual(len(host['ports'][0]['version']), 80)
        self.assertNotEqual(host['os_guess'], evil)  # clipped, not stored verbatim
        self.assertEqual(len(host['os_guess']), 120)  # exactly the declared cap, whatever the content

    def test_result_clipping_over_http_also_succeeds_for_a_benign_oversized_string(self):
        task = self._queue('sen-a')
        call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/accept')
        long_value = 'x' * 500
        result = {'outcome': 'done', 'hosts': [{'ip': '192.0.2.50', 'os_guess': long_value,
                   'ports': [{'number': 80, 'product': long_value, 'version': long_value, 'service_name': long_value}]}]}
        status, reported = call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/result', result)
        self.assertEqual(status, 200)
        host = reported['task']['result']['hosts'][0]
        self.assertEqual(len(host['os_guess']), 120)
        self.assertEqual(len(host['ports'][0]['product']), 120)
        self.assertEqual(len(host['ports'][0]['version']), 80)

    def test_every_task_has_its_own_trace_id_and_the_payload_and_audit_rows_carry_it(self):
        from dashboard.models import AuditLog
        first, second = self._queue('sen-a'), self._queue('sen-a')
        self.assertNotEqual(first.trace_id, second.trace_id)
        for task in (first, second):
            self.assertRegex(task.trace_id, r'^[0-9a-f]{32}$')
        status, out = call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        self.assertEqual(status, 200)
        task = SentinelTask.objects.get(pk=out['task']['id'])
        self.assertEqual(out['task']['trace_id'], task.trace_id)  # what the Sentinel receives
        call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/accept')
        status, _ = call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/result', {'outcome': 'done', 'hosts': []})
        self.assertEqual(status, 200)
        rows = {r.action: r.detail for r in AuditLog.objects.filter(action__startswith='sentinel.task.', detail__task_id=task.pk)}
        self.assertEqual(set(rows), {'sentinel.task.claim', 'sentinel.task.accept', 'sentinel.task.complete'})
        for action, detail in rows.items():
            self.assertEqual(detail['trace_id'], task.trace_id, action)
        other = second if task.pk == first.pk else first
        self.assertFalse(AuditLog.objects.filter(detail__trace_id=other.trace_id).exists())  # the other task's id is on nothing yet
        sentinels.expire(other, 'the dispatch wait timed out')
        self.assertEqual(AuditLog.objects.get(action='sentinel.task.expire', detail__task_id=other.pk).detail['trace_id'], other.trace_id)

    def test_release_puts_it_back_for_another_sentinel(self):
        task = self._queue('sen-a')
        call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        status, out = call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/release', {'reason': 'busy'})
        self.assertEqual(status, 200)
        task.refresh_from_db()
        self.assertEqual(task.status, 'expired')

    def test_wpscan_result_accepted_and_classified_by_the_one_classifier(self):
        task = self._queue('sen-a', kind='wpscan', target={'url': 'https://www.a.example/', 'token': 'secret-token'})
        call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/accept')
        report = {'version': {'number': '6.4'}, 'plugins': {}, 'themes': {}, 'interesting_findings': []}
        status, reported = call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/result',
                                {'outcome': 'done', 'report': report, 'returncode': 0, 'stderr_tail': ''})
        self.assertEqual(status, 200)
        self.assertEqual(reported['task']['status'], 'done')
        from cveFeed.wpscan_scan import _classify
        task.refresh_from_db()
        self.assertEqual(_classify(task.result['report'], task.result['returncode'], task.result['stderr_tail']), report)

    def test_wpscan_result_with_a_non_dict_report_is_rejected(self):
        task = self._queue('sen-a', kind='wpscan', target={'url': 'https://www.a.example/', 'token': 'secret-token'})
        call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/accept')
        status, body = call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/result',
                            {'outcome': 'done', 'report': 'not-an-object', 'returncode': 0})
        self.assertEqual(status, 400)

    def test_wpscan_result_oversized_report_is_rejected(self):
        # Unit-level, on the broker's own validation, like test_oversized_and_malicious_strings_are_clipped_never_stored_
        # verbatim above: a report past MAX_WPSCAN_REPORT_BYTES must never be trusted or stored, whatever an HTTP-layer
        # body-size limit (Django's DATA_UPLOAD_MAX_MEMORY_SIZE, well below this cleaner's own) also does with it in transit.
        from agentapi.sentinel_broker import ApiError, MAX_WPSCAN_REPORT_BYTES, clean_result
        huge = {'plugins': {'x' * 100: 'y' * MAX_WPSCAN_REPORT_BYTES}}
        with self.assertRaises(ApiError):
            clean_result('wpscan', {'outcome': 'done', 'report': huge, 'returncode': 0})

    def test_wpscan_result_with_no_report_and_a_bad_returncode_defaults_to_failure(self):
        # A Sentinel that cannot even start wpscan reports no report; a missing/malformed returncode defaults to 1
        # (not OK_EXIT_CODES), so _classify still raises rather than treating it as a silent success.
        task = self._queue('sen-a', kind='wpscan', target={'url': 'https://www.a.example/', 'token': 'secret-token'})
        call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/accept')
        status, reported = call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/result',
                                {'outcome': 'done', 'report': None, 'returncode': 'nonsense'})
        self.assertEqual(status, 200)
        self.assertEqual(reported['task']['result']['returncode'], 1)
        from cveFeed.wpscan_scan import _classify
        with self.assertRaises(RuntimeError):
            _classify(reported['task']['result']['report'], reported['task']['result']['returncode'])


class AdminSuspendRevokeTests(SentinelBase):
    def setUp(self):
        super().setUp()
        _, self.agent = register_sentinel(self.t['dana'], name='admin-target')
        self.aid = self.agent['id']

    def _claim_one(self):
        project = Project.objects.get(slug='sen-a')
        task = SentinelTask.objects.create(project=project, scan=self.scan, kind='nmap', target={'addresses': ['192.0.2.50']},
                                           host='www.a.example', ips=['192.0.2.50'])
        call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/accept')
        return task

    def test_suspend_releases_in_flight_work_and_blocks_new_work(self):
        task = self._claim_one()
        status, _ = call(self.t['root'], 'PATCH', f'/api/v1/agents/{self.aid}', {'status': 'suspended'})
        self.assertEqual(status, 200)
        task.refresh_from_db()
        self.assertEqual(task.status, 'expired')
        status, out = call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        self.assertEqual(status, 403)

    def test_revoke_releases_in_flight_work_and_blocks_new_work(self):
        task = self._claim_one()
        status, _ = call(self.t['root'], 'PATCH', f'/api/v1/agents/{self.aid}', {'status': 'revoked'})
        self.assertEqual(status, 200)
        task.refresh_from_db()
        self.assertEqual(task.status, 'expired')
        status, _ = call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        self.assertEqual(status, 403)

    def test_admin_listing_shows_sentinel_task_counts_and_history(self):
        self._claim_one()
        status, out = call(self.t['root'], 'GET', f'/api/v1/agents/{self.aid}')
        self.assertEqual(status, 200)
        self.assertEqual(len(out['recent_tasks']), 1)
        self.assertEqual(out['recent_tasks'][0]['kind'], 'nmap')


class SentinelHoldBackTests(SentinelBase):
    """The rule that holds a user's new agents back while another of theirs is suspended or revoked, as an administrator meets it on Sentinels."""

    def test_an_app_admins_second_sentinel_is_active_although_an_old_one_is_revoked(self):
        # the reported case: an App Admin revoked a Sentinel long ago, then provisioned another instance-wide one from Settings > Sentinels
        _, old = register_sentinel(self.t['root'], name='old-sentinel')
        self.assertEqual(call(self.t['root'], 'PATCH', f'/api/v1/agents/{old["id"]}', {'status': 'revoked'})[0], 200)
        status, enroll = call(self.t['root'], 'POST', '/api/v1/sentinels/enroll')
        self.assertEqual(status, 201, enroll)
        status, boot = call(None, 'POST', '/api/v1/sentinels/bootstrap', {'enrollment_token': enroll['enrollment_token'], 'name': 'johnny'})
        self.assertEqual((status, boot['status'], boot['status_note'], boot['held_by']), (201, 'active', '', None))
        is_error, out = tool_call(self.t['root'], 'generate_sentinel_enrollment', {})
        self.assertFalse(is_error, out)
        boot = call(None, 'POST', '/api/v1/sentinels/bootstrap', {'enrollment_token': out['enrollment_token'], 'name': 'johnny-2'})[1]
        self.assertEqual(boot['status'], 'active')

    def test_an_org_admins_own_held_sentinel_offers_no_buttons_they_cannot_use(self):
        _, old = register_sentinel(self.t['dana'], name='danas-old')
        call(self.t['root'], 'PATCH', f'/api/v1/agents/{old["id"]}', {'status': 'revoked'})
        _, held = register_sentinel(create_token(self.dana, 'second')[1], name='danas-new', approve=False)
        self.assertEqual(held['status'], 'suspended')
        row = {r['name']: r for r in call(self.t['dana'], 'GET', '/api/v1/sentinels/live')[1]['results']}['danas-new']
        self.assertFalse(row['can_manage'])  # her own: Reinstate and Delete would be refused, so the card shows neither
        self.assertEqual(row['held_by']['id'], old['id'])  # her own agents: she may know which one
        self.assertEqual(call(self.t['dana'], 'DELETE', f'/api/v1/agents/{old["id"]}')[0], 403)
        self.assertFalse({r['name']: r for r in call(self.t['dana'], 'GET', '/api/v1/projects/sen-a/sentinels')[1]['results']}['danas-new']['manageable'])
        self.assertTrue({r['name']: r for r in call(self.t['root'], 'GET', '/api/v1/sentinels/live')[1]['results']}['danas-new']['can_manage'])

    def test_a_held_sentinel_reads_suspended_with_the_agent_to_reinstate_or_delete(self):
        _, old = register_sentinel(self.t['alice'], name='old-alice')
        call(self.t['dana'], 'PATCH', f'/api/v1/agents/{old["id"]}', {'status': 'revoked'})
        token = create_token(self.alice, 'second')[1]
        _, held = register_sentinel(token, name='new-alice', approve=False)
        self.assertEqual(held['status'], 'suspended')
        Agent.objects.filter(pk=held['id']).update(last_seen=timezone.now())  # checking in: it would read idle if it were active
        row = {r['name']: r for r in call(self.t['dana'], 'GET', '/api/v1/sentinels/live')[1]['results']}['new-alice']
        self.assertEqual(row['state'], 'suspended')
        self.assertIn(f'"old-alice" (#{old["id"]}) of the same user was revoked', row['status_note'])
        self.assertEqual((row['held_by']['id'], row['held_by']['status'], row['can_manage']), (old['id'], 'revoked', True))
        tab = {r['name']: r for r in call(self.t['dana'], 'GET', '/api/v1/projects/sen-a/sentinels')[1]['results']}['new-alice']
        self.assertEqual((tab['status'], tab['status_note'], tab['manageable']), ('suspended', row['status_note'], True))
        # the card's Delete button: the revoked one goes, the held one stays suspended until it is reinstated
        status, out = call(self.t['dana'], 'DELETE', f'/api/v1/agents/{old["id"]}')
        self.assertEqual((status, [h['id'] for h in out['still_held']]), (200, [held['id']]))
        row = {r['name']: r for r in call(self.t['dana'], 'GET', '/api/v1/sentinels/live')[1]['results']}['new-alice']
        self.assertEqual((row['state'], row['held_by']), ('suspended', {'id': None, 'deleted': True}))
        call(self.dana, 'PATCH', f'/api/v1/agents/{held["id"]}', {'status': 'active'})
        row = {r['name']: r for r in call(self.t['dana'], 'GET', '/api/v1/sentinels/live')[1]['results']}['new-alice']
        self.assertEqual((row['state'], row['status_note'], row['held_by']), ('idle', '', None))


class McpToolTests(SentinelBase):
    """The MCP tools are thin wrappers over the same broker functions the REST routes use; one pass through the real
    JSON-RPC transport per verb proves the wiring (names, argument shapes) is correct, not just importable."""

    def test_register_claim_report_and_admin_tools_over_mcp(self):
        err, out = tool_call(self.t['dana'], 'register_sentinel', {'name': 'mcp-sentinel', 'scope': {'projects': ['sen-a']},
                              'capabilities': ['nmap']})
        self.assertFalse(err, out)
        self.assertEqual(out['kind'], 'scanner')
        agent_id = out['id']

        project = Project.objects.get(slug='sen-a')
        task = SentinelTask.objects.create(project=project, scan=self.scan, kind='nmap', target={'addresses': ['192.0.2.50']},
                                           host='www.a.example', ips=['192.0.2.50'])

        err, out = tool_call(self.t['dana'], 'get_next_sentinel_task', {'wait': 0})
        self.assertFalse(err, out)
        self.assertEqual(out['task']['id'], task.pk)

        err, out = tool_call(self.t['dana'], 'accept_sentinel_task', {'task_id': task.pk})
        self.assertFalse(err, out)

        err, out = tool_call(self.t['dana'], 'report_sentinel_task_result',
                             {'task_id': task.pk, 'outcome': 'done', 'hosts': [{'ip': '192.0.2.50', 'ports': []}]})
        self.assertFalse(err, out)
        self.assertEqual(out['task']['status'], 'done')

        err, out = tool_call(self.t['dana'], 'sentinel_heartbeat', {})
        self.assertFalse(err, out)

        err, out = tool_call(self.t['root'], 'list_sentinels', {})
        self.assertFalse(err, out)
        self.assertIn(agent_id, [a['id'] for a in out['results']])

        err, out = tool_call(self.t['root'], 'suspend_sentinel', {'agent_id': agent_id})
        self.assertFalse(err, out)
        self.assertEqual(out['status'], 'suspended')

    def test_setup_lines_follow_the_network_and_size_chosen(self):
        err, out = tool_call(self.dana, 'generate_sentinel_enrollment', {'project': 'sen-a', 'network': 'internal', 'profile': 'light'})
        self.assertFalse(err, out)
        setup = out['setup']
        self.assertEqual((setup['network'], setup['profile']), ('internal', 'light'))
        self.assertIn('CVENGINE_SENTINEL_NETWORK=internal', setup['configure'])
        self.assertIn('COMPOSE_PROFILES=\\n', setup['configure'])  # light: no OpenVAS profile
        self.assertIn('./setup.sh --light --internal --blob', setup['configure_alternative'])
        # one command a person pastes on the machine: fetch install.sh to a file and run it (it makes the unprivileged cvengine user, clones into
        # /opt/cvengine-sentinel as that user, writes .env, starts the stack); the blob goes in on stdin, never on a command line
        one = setup['one_liner']
        self.assertIn('curl -fsSL https://raw.githubusercontent.com/hevnsnt/cvengine-sentinel/main/install.sh -o "$f"', one)
        self.assertIn('bash "$f" --light --internal --yes --name "$(hostname -s)" --blob - <<\'EOF\'\n' + out['blob'] + '\nEOF\n', one)
        self.assertTrue(one.endswith('rm -f "$f"'))
        self.assertNotIn('| sh', one)
        self.assertNotIn('| bash', one)
        self.assertNotIn(f"--blob '{out['blob']}'", one)  # not on a command line, where the process list shows it
        self.assertNotIn('git clone', one)
        self.assertEqual(setup['install_dir'], '/opt/cvengine-sentinel')
        self.assertEqual(setup['migrate'], 'sudo /root/cvengine-sentinel/scripts/migrate-to-service-user.sh')
        self.assertIn(setup['migrate'], setup['agent_prompt'])
        self.assertIn(setup['migrate'], setup['note'])
        # a finished prompt for an AI agent: the blob and the choices already in it, installing as the service user
        self.assertIn(out['blob'], setup['agent_prompt'])
        self.assertIn('install.sh" --light --internal --yes --name "$(hostname -s)" --blob - <<\'EOF\'', setup['agent_prompt'])
        self.assertIn('remote get-url origin', setup['agent_prompt'])
        self.assertIn('exactly https://github.com/hevnsnt/cvengine-sentinel.git', setup['agent_prompt'])
        self.assertIn('sudo -u cvengine docker compose ps', setup['agent_prompt'])
        self.assertIn('equivalent to root', setup['agent_prompt'])
        self.assertNotIn('cd cvengine-sentinel', setup['agent_prompt'])
        self.assertIn(out['server_url'], setup['agent_prompt'])
        self.assertNotIn('| sh', setup['agent_prompt'])
        self.assertIn('private network', setup['note'])
        err, out = tool_call(self.t['dana'], 'generate_sentinel_enrollment', {'project': 'sen-a'})
        self.assertEqual((out['setup']['network'], out['setup']['profile']), ('external', 'full'))
        self.assertIn('COMPOSE_PROFILES=openvas', out['setup']['configure'])

    def test_rest_takes_the_same_choices_and_refuses_a_bad_one_before_creating_a_secret(self):
        from agentapi.models import SentinelEnrollment
        status, out = call(self.dana, 'POST', '/api/v1/projects/sen-a/sentinels/enroll?format=blob&network=internal&profile=light')
        self.assertEqual(status, 201, out)
        self.assertEqual((out['setup']['network'], out['setup']['profile']), ('internal', 'light'))
        before = SentinelEnrollment.objects.count()
        for query in ('network=lan&profile=light', 'network=external&profile=huge', 'profile=light', 'network=external', 'network=&profile=light', 'network=external&profile=', ''):
            status, out = call(self.t['dana'], 'POST', f'/api/v1/projects/sen-a/sentinels/enroll?format=blob&{query}')
            self.assertEqual(status, 400, (query, out))
            self.assertIn('required' if 'lan' not in query and 'huge' not in query else 'must be one of', out.get('error', ''), query)
        for path in ('/api/v1/orgs/one/sentinels/enroll', '/api/v1/sentinels/enroll'):
            for query in ('', 'network=external', 'profile=light'):
                status, out = call(self.t['root'], 'POST', f'{path}?format=blob&{query}')
                self.assertEqual(status, 400, (path, query, out))
        self.assertEqual(SentinelEnrollment.objects.count(), before)

    def test_enrollment_and_list_tasks_tools_over_mcp(self):
        err, out = tool_call(self.t['dana'], 'generate_sentinel_enrollment', {'project': 'sen-a'})
        self.assertFalse(err, out)
        self.assertIn('enrollment_token', out)
        # The MCP tool returns the blob and ready-to-run setup steps, not just the raw fields, so an agent with only
        # Docker and shell access to a target machine can provision a Sentinel from this response alone.
        self.assertIn('blob', out)
        self.assertEqual(sentinels.decode_enrollment_blob(out['blob'])['enrollment_token'], out['enrollment_token'])
        for key in ('clone', 'configure', 'run', 'verify'):
            self.assertIn(key, out['setup'])
        self.assertIn('cvengine-sentinel', out['setup']['clone'])
        self.assertIn(out['blob'], out['setup']['configure'])

        err, out = tool_call(self.t['dana'], 'list_sentinel_tasks', {'project': 'sen-a'})
        self.assertFalse(err, out)
        self.assertEqual(out['results'], [])

        err, out = tool_call(self.t['alice'], 'generate_sentinel_enrollment', {'project': 'sen-a'})
        self.assertTrue(err)  # alice is a project member, not an admin


class HeartbeatTests(SentinelBase):
    def test_heartbeat_extends_sentinel_task_lease(self):
        _, agent = register_sentinel(self.t['dana'], name='hb-sentinel')
        project = Project.objects.get(slug='sen-a')
        task = SentinelTask.objects.create(project=project, scan=self.scan, kind='naabu', target={'addresses': ['192.0.2.50']},
                                           host='www.a.example', ips=['192.0.2.50'])
        call(self.t['dana'], 'POST', '/api/v1/sentinel/tasks/next', {'wait': 0})
        call(self.t['dana'], 'POST', f'/api/v1/sentinel/tasks/{task.pk}/accept')
        task.refresh_from_db()
        first_lease = task.lease_expires_at
        status, hb = call(self.t['dana'], 'POST', '/api/v1/sentinel/heartbeat')
        self.assertEqual(status, 200)
        task.refresh_from_db()
        self.assertGreaterEqual(task.lease_expires_at, first_lease)
        self.assertEqual(len(hb['leases']), 1)


    def test_a_deeply_nested_body_is_a_clean_400_not_a_500(self):
        """SN-7: nested arrays a Sentinel (or any token) sends make ``json.loads`` raise RecursionError on some Pythons and parse on others: both are a 400 now."""
        from django.test import Client
        for depth in (100000, 40):
            with self.subTest(depth=depth):
                body = '{"enrollment_token": ' + '[' * depth + ']' * depth + '}'
                response = Client(raise_request_exception=False).post('/api/v1/sentinels/bootstrap', body, content_type='application/json', REMOTE_ADDR='203.0.113.77')
                self.assertEqual(response.status_code, 400)
                self.assertIn('JSON', response.json()['error'])


class TestsslResultCleanerTests(SimpleTestCase):
    """``sentinel_broker.clean_result('testssl', ...)``: a Sentinel's testssl.sh report, typed and clipped into exactly the
    four fields ``cveFeed.tls_audit.evaluate`` reads from a local report item."""

    def _body(self, **over):
        item = {'id': 'heartbleed', 'severity': 'HIGH', 'finding': 'VULNERABLE, exploitable', 'cve': 'CVE-2014-0160'}
        item.update(over)
        return {'outcome': 'done', 'items': [item]}

    def test_a_well_formed_item_round_trips(self):
        clean = sentinels.clean_result('testssl', self._body())
        self.assertEqual(clean['items'], [{'id': 'heartbleed', 'severity': 'HIGH', 'finding': 'VULNERABLE, exploitable', 'cve': 'CVE-2014-0160'}])

    def test_an_item_with_no_id_is_dropped(self):
        self.assertEqual(sentinels.clean_result('testssl', self._body(id=''))['items'], [])
        self.assertEqual(sentinels.clean_result('testssl', self._body(id='   '))['items'], [])

    def test_an_unknown_severity_word_is_blanked_not_trusted(self):
        clean = sentinels.clean_result('testssl', self._body(severity='; rm -rf / #'))
        self.assertEqual(clean['items'][0]['severity'], '')

    def test_severity_is_case_normalized(self):
        clean = sentinels.clean_result('testssl', self._body(severity='high'))
        self.assertEqual(clean['items'][0]['severity'], 'HIGH')

    def test_oversized_text_is_clipped_not_stored_verbatim(self):
        evil = 'A' * 5000
        clean = sentinels.clean_result('testssl', self._body(finding=evil, cve=evil))
        self.assertEqual(len(clean['items'][0]['finding']), 600)
        self.assertEqual(len(clean['items'][0]['cve']), 300)

    def test_more_items_than_the_cap_is_rejected_outright(self):
        from agentapi.services import ApiError
        body = self._body()
        body['items'] = body['items'] * (sentinels.MAX_TESTSSL_ITEMS + 1)
        with self.assertRaises(ApiError):
            sentinels.clean_result('testssl', body)

    def test_a_non_dict_item_is_dropped_not_rejected(self):
        body = self._body()
        body['items'].append('not-a-dict')
        clean = sentinels.clean_result('testssl', body)
        self.assertEqual(len(clean['items']), 1)


class NmapUdpResultCleanerTests(SimpleTestCase):
    """``sentinel_broker.clean_result('nmap_udp', ...)``: unlike every other kind, the stored result is raw XML text,
    bounded only by size - parsing it safely is ``cveFeed.port_inventory.parse_xml``'s job, not the cleaner's."""

    def test_a_well_formed_report_round_trips_untouched(self):
        xml = '<nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/></host></nmaprun>'
        clean = sentinels.clean_result('nmap_udp', {'outcome': 'done', 'xml': xml})
        self.assertEqual(clean['xml'], xml)

    def test_an_empty_or_missing_xml_is_rejected(self):
        from agentapi.services import ApiError
        with self.assertRaises(ApiError):
            sentinels.clean_result('nmap_udp', {'outcome': 'done', 'xml': ''})
        with self.assertRaises(ApiError):
            sentinels.clean_result('nmap_udp', {'outcome': 'done'})
        with self.assertRaises(ApiError):
            sentinels.clean_result('nmap_udp', {'outcome': 'done', 'xml': 123})

    def test_an_oversized_report_is_rejected_outright(self):
        from agentapi.services import ApiError
        with self.assertRaises(ApiError):
            sentinels.clean_result('nmap_udp', {'outcome': 'done', 'xml': 'A' * (sentinels.MAX_NMAP_UDP_XML + 1)})
class OpenvasResultCleanerTests(SimpleTestCase):
    """``sentinel_broker.clean_result('openvas', ...)``: a Sentinel's reported GVM results, typed and clipped into exactly
    the shape ``cveFeed.openvas_scan.parse_result`` already produces from a local gvmd session."""

    def _body(self, **over):
        item = {'oid': '1.3.6.1.4.1.25623.1.0.117721', 'name': 'Apache HTTP Server < 2.4.51 Path Traversal',
                'family': 'Web application abuses', 'address': '203.0.113.5', 'hostname': 'www.rt.test', 'port': '443/tcp',
                'severity': 9.8, 'threat': 'Critical', 'qod': 99, 'qod_type': 'remote_active', 'result': 'Installed version: 2.4.49',
                'summary': 'The product is affected.', 'cvss_vector': 'AV:N/AC:L/Au:N/C:P/I:P/A:P', 'cves': ['CVE-2021-41773'],
                'urls': ['https://example.test/advisory']}
        item.update(over)
        return {'outcome': 'done', 'results': [item], 'scanned_addresses': ['203.0.113.5'], 'without_cve': 1, 'unusable': 0}

    def test_a_well_formed_result_round_trips(self):
        clean = sentinels.clean_result('openvas', self._body())
        item = clean['results'][0]
        self.assertEqual((item['oid'], item['port'], item['port_number'], item['qod'], item['cves']),
                         ('1.3.6.1.4.1.25623.1.0.117721', '443/tcp', 443, 99, ['CVE-2021-41773']))
        self.assertEqual((clean['scanned_addresses'], clean['without_cve'], clean['unusable']), (['203.0.113.5'], 1, 0))

    def test_a_result_with_no_oid_or_no_address_is_dropped_not_stored_empty(self):
        clean = sentinels.clean_result('openvas', self._body(oid=''))
        self.assertEqual(clean['results'], [])
        clean = sentinels.clean_result('openvas', self._body(address=''))
        self.assertEqual(clean['results'], [])

    def test_an_oid_that_is_not_gvms_dotted_numeric_shape_is_dropped(self):
        clean = sentinels.clean_result('openvas', self._body(oid='; rm -rf / #'))
        self.assertEqual(clean['results'], [])

    def test_an_invalid_or_unknown_cve_id_never_survives_cleaning(self):
        clean = sentinels.clean_result('openvas', self._body(cves=['CVE-2021-41773', 'not-a-cve', 'CVE-99-1']))
        self.assertEqual(clean['results'][0]['cves'], ['CVE-2021-41773'])

    def test_severity_and_qod_are_bounded_to_their_real_ranges(self):
        clean = sentinels.clean_result('openvas', self._body(severity=99, qod=-5))
        self.assertEqual((clean['results'][0]['severity'], clean['results'][0]['qod']), (10.0, 0))

    def test_a_malformed_port_string_falls_back_to_general_tcp(self):
        clean = sentinels.clean_result('openvas', self._body(port='not-a-port'))
        self.assertEqual((clean['results'][0]['port'], clean['results'][0]['port_number']), ('general/tcp', 0))

    def test_a_non_http_url_is_dropped(self):
        clean = sentinels.clean_result('openvas', self._body(urls=['javascript:alert(1)', 'https://ok.test/a']))
        self.assertEqual(clean['results'][0]['urls'], ['https://ok.test/a'])

    def test_oversized_text_is_clipped_not_stored_verbatim(self):
        evil = 'A' * 5000
        clean = sentinels.clean_result('openvas', self._body(result=evil, summary=evil))
        self.assertEqual(len(clean['results'][0]['result']), 2000)
        self.assertEqual(len(clean['results'][0]['summary']), 1500)

    def test_more_results_than_the_cap_is_rejected_outright(self):
        from agentapi.services import ApiError
        body = self._body()
        body['results'] = body['results'] * (sentinels.MAX_OPENVAS_RESULTS + 1)
        with self.assertRaises(ApiError):
            sentinels.clean_result('openvas', body)


class ProjectSentinelsTabTests(SentinelBase):
    """A project's Sentinels tab: which Sentinels cover it (project, organization or instance scope), what is shown, who may act."""

    def reg(self, user, name, **override):
        """One Sentinel per token (a second PUT on the same token updates the first), so each gets its own."""
        token = create_token(user, f'tab-{name}')[1]
        reset_rates({'t': token})
        return register_sentinel(token, name=name, **override)

    def listing(self, token, slug):
        return call(self.t[token], 'GET', f'/api/v1/projects/{slug}/sentinels')

    def test_lists_only_sentinels_covering_the_project(self):
        self.reg(self.root, 'for-a')
        self.reg(self.root, 'for-b', scope={'projects': ['sen-b']})
        status, out = self.listing('root', 'sen-a')
        self.assertEqual(status, 200)
        self.assertEqual([r['name'] for r in out['results']], ['for-a'])
        self.assertEqual(out['results'][0]['scope_level'], 'project')
        self.assertEqual([r['name'] for r in self.listing('root', 'sen-b')[1]['results']], ['for-b'])

    def test_org_and_instance_scope_cover_every_project_they_reach(self):
        self.reg(self.root, 'org-wide', scope={'orgs': ['one']})
        self.reg(self.root, 'everywhere', scope={'instance': True})
        a = {r['name']: r['scope_level'] for r in self.listing('root', 'sen-a')[1]['results']}
        b = {r['name']: r['scope_level'] for r in self.listing('root', 'sen-b')[1]['results']}
        self.assertEqual(a, {'org-wide': 'org', 'everywhere': 'instance'})
        self.assertEqual(b, {'everywhere': 'instance'})

    def test_pending_and_suspended_are_listed_revoked_is_not(self):
        _, pending = self.reg(self.alice, 'waiting', approve=False)
        _, sus = self.reg(self.root, 'paused')
        _, gone = self.reg(self.root, 'gone')
        Agent.objects.filter(pk=sus['id']).update(status='suspended')
        Agent.objects.filter(pk=gone['id']).update(status='revoked')
        names = {r['name']: r['status'] for r in self.listing('root', 'sen-a')[1]['results']}
        self.assertEqual(names, {'waiting': 'pending', 'paused': 'suspended'})

    def test_hides_the_scope_and_owner_and_says_who_may_manage(self):
        self.reg(self.root, 'owned-by-root')
        _, out = self.listing('alice', 'sen-a')
        row = out['results'][0]
        self.assertNotIn('scope', row)
        self.assertNotIn('owner', row)
        self.assertFalse(row['manageable'])  # a project user cannot administer root's Sentinel
        self.assertTrue(self.listing('root', 'sen-a')[1]['results'][0]['manageable'])
        _, mine = self.reg(self.alice, 'alices', approve=False)
        rows = {r['name']: r['manageable'] for r in self.listing('dana', 'sen-a')[1]['results']}
        self.assertTrue(rows['alices'])  # the org admin administers a member's Sentinel
        self.assertFalse(rows['owned-by-root'])

    def test_a_project_the_caller_cannot_see_is_a_404(self):
        self.reg(self.root, 'for-b', scope={'projects': ['sen-b']})
        self.assertEqual(self.listing('alice', 'sen-b')[0], 404)

    def test_counts_are_for_this_project_only(self):
        _, s = self.reg(self.root, 'counted', scope={'orgs': ['one', 'two']})
        agent = Agent.objects.get(pk=s['id'])
        SentinelTask.objects.create(project=self.pa, scan=self.scan, kind='nmap', host='a', target={}, status='done', agent=agent)
        SentinelTask.objects.create(project=self.pb, kind='nmap', host='b', target={}, status='failed', agent=agent)
        tasks = self.listing('root', 'sen-a')[1]['results'][0]['tasks']
        self.assertEqual((tasks['completed'], tasks['failed']), (1, 0))

    def test_has_sentinels_and_instance_scope_is_eligible_for_dispatch(self):
        self.assertFalse(sentinels.has_sentinels('sen-a', 'one'))
        self.reg(self.root, 'everywhere', scope={'instance': True})
        self.assertTrue(sentinels.has_sentinels('sen-a', 'one'))
        self.assertTrue(sentinels.has_sentinels('sen-b', 'two'))
        self.assertEqual([e.agent.name for e in sentinels.eligible_sentinels(self.pa, 'nmap')], ['everywhere'])

    def test_page_and_nav_link_appear_only_where_a_sentinel_has_checked_in(self):
        from django.test import Client
        client = Client()
        client.force_login(self.root)
        link = '/cve/sen-a/sentinels/'
        self.assertNotIn(link, client.get('/cve/sen-a/hosts/').content.decode())
        self.reg(self.root, 'for-a')
        self.assertIn(link, client.get('/cve/sen-a/hosts/').content.decode())
        self.assertNotIn('/cve/sen-b/sentinels/', client.get('/cve/sen-b/hosts/').content.decode())
        page = client.get(link)
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, 'Sentinels for this project')
        self.assertEqual(client.get('/cve/_all/sentinels/').status_code, 404)


class NaabuResultTests(SimpleTestCase):
    def test_a_tarpit_is_kept_as_none_not_clipped_to_a_port_list_and_not_dropped(self):
        tarpit = list(range(1, 601))
        clean = sentinels.clean_result('naabu', {'outcome': 'done', 'ports': {'192.0.2.1': [22, 8443], '192.0.2.2': tarpit, '192.0.2.3': None, '192.0.2.4': []}})
        self.assertEqual(clean['ports'], {'192.0.2.1': [22, 8443], '192.0.2.2': None, '192.0.2.3': None})  # nothing open is left out, as before

    def test_naabu_discover_hands_a_sentinel_tarpit_to_nmaps_default_ports(self):
        from cveFeed import port_stage
        self.assertTrue(all(ports is None or len(ports) <= port_stage.MAX_OPEN_PER_IP
                            for ports in sentinels.clean_result('naabu', {'outcome': 'done', 'ports': {'192.0.2.2': list(range(1, 601))}})['ports'].values()))


class LiveOverviewTests(SentinelBase):
    def _task(self, project, agent, status, **extra):
        return SentinelTask.objects.create(project=project, kind='nmap', host=f'h.{project.slug}.example', target={}, status=agent and status,
                                           agent=agent, **extra)

    def test_states_working_idle_and_offline_with_what_each_holds_and_did(self):
        tokens = {n: create_token(self.dana, n)[1] for n in ('busy', 'quiet', 'gone')}  # one Sentinel per token
        _, busy = register_sentinel(tokens['busy'], name='busy')
        _, quiet = register_sentinel(tokens['quiet'], name='quiet')
        _, gone = register_sentinel(tokens['gone'], name='gone')
        now = timezone.now()
        Agent.objects.filter(pk__in=(busy['id'], quiet['id'])).update(last_seen=now)
        Agent.objects.filter(pk=gone['id']).update(last_seen=now - timedelta(hours=1))
        agent = Agent.objects.get(pk=busy['id'])
        self._task(self.pa, agent, 'running', claimed_at=now - timedelta(seconds=40), accepted_at=now - timedelta(seconds=30),
                   lease_expires_at=now + timedelta(minutes=5))
        self._task(self.pa, agent, 'done', claimed_at=now - timedelta(minutes=10), accepted_at=now - timedelta(minutes=10),
                   finished_at=now - timedelta(minutes=8))
        self._task(self.pa, agent, 'failed', claimed_at=now - timedelta(minutes=5), finished_at=now - timedelta(minutes=4), error='timed out')
        status, out = call(self.t['dana'], 'GET', '/api/v1/sentinels/live')
        self.assertEqual(status, 200)
        by_name = {r['name']: r for r in out['results']}
        self.assertEqual({n: r['state'] for n, r in by_name.items()}, {'busy': 'working', 'quiet': 'idle', 'gone': 'offline'})
        busy_row = by_name['busy']
        self.assertEqual([(t['kind'], t['status'], t['project']) for t in busy_row['current']], [('nmap', 'running', 'sen-a')])
        self.assertEqual((busy_row['stats']['done_1h'], busy_row['stats']['failed_1h']), (1, 1))
        self.assertEqual(busy_row['stats']['average_seconds'], 120)
        self.assertEqual([t['status'] for t in busy_row['recent']], ['failed', 'done'])
        self.assertEqual(busy_row['recent'][0]['error'], 'timed out')

    def test_the_openvas_queue_is_read_over_the_viewers_projects_only(self):
        # it names projects and hosts, so another tenant's must never be asked for (the rest of this page is already scoped the same way)
        from unittest import mock
        asked = {}
        with mock.patch('cveFeed.openvas_scan.overview', side_effect=lambda ids: asked.setdefault(len(asked), sorted(ids))) as overview:
            self.assertEqual(call(self.t['dana'], 'GET', '/api/v1/sentinels/live')[0], 200)
            self.assertEqual(call(self.t['root'], 'GET', '/api/v1/sentinels/live')[0], 200)
        self.assertEqual(overview.call_count, 2)
        self.assertIn(self.pa.pk, asked[0])
        self.assertNotIn(self.pb.pk, asked[0])  # dana is in sen-a only
        self.assertIn(self.pb.pk, asked[1])  # an App Admin reads every project

    def test_live_totals_include_more_than_two_thousand_finished_tasks_without_cross_tenant_history(self):
        _, mine = register_sentinel(self.t['dana'], name='mine')
        _, other = register_sentinel(self.t['root'], name='other', scope={'projects': ['sen-b']})
        mine_agent, other_agent = Agent.objects.get(pk=mine['id']), Agent.objects.get(pk=other['id'])
        now = timezone.now()
        self._task(self.pa, mine_agent, 'done', claimed_at=now - timedelta(hours=2, minutes=2),
                   finished_at=now - timedelta(hours=2))
        SentinelTask.objects.bulk_create([
            SentinelTask(project=self.pb, kind='nmap', host='b.example', target={}, status='done', agent=other_agent,
                         claimed_at=now - timedelta(minutes=6, seconds=30), finished_at=now - timedelta(minutes=5))
            for _ in range(2001)
        ], batch_size=500)

        status, out = call(self.t['root'], 'GET', '/api/v1/sentinels/live')
        self.assertEqual(status, 200)
        by_name = {row['name']: row for row in out['results']}
        self.assertEqual(by_name['mine']['stats']['done_24h'], 1)
        self.assertEqual(by_name['mine']['stats']['average_seconds'], 120)
        self.assertEqual(by_name['other']['stats']['done_24h'], 2001)
        self.assertEqual(by_name['other']['stats']['done_1h'], 2001)
        self.assertEqual(by_name['other']['stats']['average_seconds'], 90)

        status, out = call(self.t['dana'], 'GET', '/api/v1/sentinels/live')
        self.assertEqual(status, 200)
        self.assertEqual([row['name'] for row in out['results']], ['mine'])
        self.assertNotIn('b.example', str(out))

    def test_live_average_ignores_missing_start_and_clamps_clock_skew(self):
        _, row = register_sentinel(self.t['dana'], name='timing')
        agent = Agent.objects.get(pk=row['id'])
        now = timezone.now()
        self._task(self.pa, agent, 'done', claimed_at=now - timedelta(minutes=5), finished_at=now - timedelta(minutes=3))
        self._task(self.pa, agent, 'done', claimed_at=now - timedelta(minutes=2), finished_at=now - timedelta(minutes=3))
        self._task(self.pa, agent, 'done', finished_at=now - timedelta(minutes=3))
        out = call(self.t['dana'], 'GET', '/api/v1/sentinels/live')[1]
        stats = next(row['stats'] for row in out['results'] if row['name'] == 'timing')
        self.assertEqual((stats['done_24h'], stats['average_seconds']), (3, 60))

    def test_every_task_row_names_its_task_host_project_and_how_it_ended(self):
        token = create_token(self.dana, 'rows')[1]
        _, row = register_sentinel(token, name='rows')
        now = timezone.now()
        Agent.objects.filter(pk=row['id']).update(last_seen=now)
        agent = Agent.objects.get(pk=row['id'])
        gvm = {'hosts': {'93.184.216.5': 'hooli.example', '93.184.216.6': 'hc.hooli.example'}}
        live = SentinelTask.objects.create(project=self.pa, kind='openvas', target=gvm, ips=sorted(gvm['hosts']), status='running', agent=agent,
                                           claimed_at=now - timedelta(minutes=9), accepted_at=now - timedelta(minutes=9))
        ended = {}
        for name, status, error, result in (('stopped', 'failed', 'gvmd reports the task as "Stopped"', {}), ('cancelled', 'expired', 'cancelled by a person', {}),
                                            ('lost', 'expired', 'lease expired', {}), ('broke', 'failed', 'timed out', {}), ('partial', 'done', '', {'partial': True}),
                                            ('whole', 'done', '', {})):
            ended[name] = SentinelTask.objects.create(project=self.pa, kind='nmap', host=f'{name}.example', target={}, status=status, agent=agent, error=error,
                                                      result=result, claimed_at=now - timedelta(minutes=30), finished_at=now - timedelta(minutes=5))
        out = call(self.t['dana'], 'GET', '/api/v1/sentinels/live')[1]
        mine = {r['name']: r for r in out['results']}['rows']
        current = mine['current'][0]
        self.assertEqual((current['id'], current['label'], current['project'], current['project_name']), (live.pk, 'hc.hooli.example, hooli.example', 'sen-a', self.pa.name))
        outcomes = {t['id']: t['outcome'] for t in mine['recent']}
        self.assertEqual(outcomes[ended['stopped'].pk], 'stopped before it finished')
        for name, words in (('cancelled', 'canceled by an administrator'), ('lost', 'lost (the Sentinel stopped answering)')):
            self.assertEqual(sentinels.task_outcome(ended[name]), words)  # an expired task has no Sentinel any more, so it is not in a Sentinel's own history
        self.assertEqual(outcomes[ended['broke'].pk], 'failed')
        self.assertEqual(outcomes[ended['partial'].pk], 'completed at its time budget (partial)')
        self.assertEqual(outcomes[ended['whole'].pk], 'completed')
        self.assertEqual(mine['recent'][0]['label'] != '', True)
        self.assertEqual(mine['version_label'], 'unknown (built without the updater)')
        Agent.objects.filter(pk=row['id']).update(info={'version': 'abc123def456'})
        again = {r['name']: r for r in call(self.t['dana'], 'GET', '/api/v1/sentinels/live')[1]['results']}['rows']
        self.assertEqual((again['version'], again['version_label']), ('abc123def456', 'abc123def456'))

    def test_an_openvas_task_names_its_hosts_when_it_is_dispatched(self):
        from cveFeed import openvas_scan as ov
        from cveFeed.models import OpenvasProject
        link = OpenvasProject.objects.create(project=self.pa, enabled=True)
        run = ov.dispatch_to_sentinel(link, [('www.rt.test', '93.184.216.5', 1)])
        self.assertEqual(run.sentinel_task.host, 'www.rt.test')

    def test_another_tenants_sentinel_and_work_stay_out_of_view(self):
        _, mine = register_sentinel(self.t['dana'], name='mine')
        _, theirs = register_sentinel(self.t['root'], name='theirs', scope={'projects': ['sen-b']})
        self._task(self.pb, Agent.objects.get(pk=theirs['id']), 'running', claimed_at=timezone.now())
        status, out = call(self.t['dana'], 'GET', '/api/v1/sentinels/live')
        self.assertEqual([r['name'] for r in out['results']], ['mine'])
        self.assertNotIn('h.sen-b.example', str(out))
        status, out = call(self.t['alice'], 'GET', '/api/v1/sentinels/live')
        self.assertEqual((status, out['results']), (200, []))

    def test_each_sentinel_says_which_organizations_it_covers(self):
        tokens = {n: create_token(self.root, n)[1] for n in ('everywhere', 'org-one', 'two-projects')}  # one Sentinel per token
        register_sentinel(tokens['everywhere'], name='everywhere', scope={'instance': True})
        register_sentinel(tokens['org-one'], name='org-one', scope={'orgs': ['one']})
        register_sentinel(tokens['two-projects'], name='two-projects', scope={'projects': ['sen-a', 'sen-b']})
        status, out = call(self.t['root'], 'GET', '/api/v1/sentinels/live')
        self.assertEqual(status, 200)
        cover = {r['name']: (r['scope_level'], r['orgs']) for r in out['results']}
        self.assertEqual(cover, {'everywhere': ('instance', []), 'org-one': ('org', ['one']), 'two-projects': ('project', ['one', 'two'])})
        self.assertLessEqual({('one', 'One'), ('two', 'Two')}, {(o['slug'], o['name']) for o in out['orgs']})  # an App Admin sees every org

    def test_organizations_outside_the_callers_tenancy_are_not_named(self):
        register_sentinel(self.t['dana'], name='mine', scope={'orgs': ['one']})
        status, out = call(self.t['dana'], 'GET', '/api/v1/sentinels/live')
        self.assertEqual([o['slug'] for o in out['orgs']], ['one'])
        self.assertNotIn('Two', str(out['orgs']))

    def test_an_organization_lists_its_internal_networks_with_the_last_discovery_and_its_error(self):
        from cveFeed import internal_view
        from cveFeed.models import InternalRange
        InternalRange.objects.create(project=self.pa, cidr='10.20.0.0/24', description='office', last_discovery_at=timezone.now(),
                                     last_discovery_hosts=3, last_discovery_error='')
        inside = Domain.objects.create(name='10.20.0.9', project=self.pa, insert_date=timezone.now())
        ScanHistory.objects.create(domain=inside, scan_type=self.scan.scan_type, start_scan_date=timezone.now(), scan_status=0,
                                   results_dir='/tmp', tasks=['internal_pipeline'], error_message='no internal Sentinel answered')
        internal_view.invalidate()
        status, out = call(self.t['dana'], 'GET', '/api/v1/sentinels/live')
        nets = {o['slug']: o['networks'] for o in out['orgs']}['one']
        self.assertEqual([(n['cidr'], n['project'], n['hosts'], n['last_scan_at'], n['last_error']) for n in nets],
                         [('10.20.0.0/24', 'sen-a', 1, None, 'no internal Sentinel answered')])
        self.assertEqual(nets[0]['sentinel']['state'], 'none')
        self.assertEqual((nets[0]['last_discovery_hosts'], nets[0]['last_discovery_error']), (3, ''))
        self.assertIsNotNone(nets[0]['last_discovery_at'])

    def test_a_pending_sentinel_says_so_instead_of_idle(self):
        register_sentinel(self.t['alice'], name='waiting', approve=False)
        status, out = call(self.t['alice'], 'GET', '/api/v1/sentinels/live')
        self.assertEqual([(r['name'], r['state']) for r in out['results']], [('waiting', 'pending')])


class ProvisionPickerTests(SentinelBase):
    """The Provision form lists the organizations its viewer may enroll an organization-wide Sentinel for, never a typed slug."""

    def page(self, user):
        from django.test import Client
        client = Client()
        client.force_login(user)
        response = client.get('/cve/sentinels/')
        self.assertEqual(response.status_code, 200)
        return response.content.decode()

    def test_an_org_admin_picks_from_their_own_organizations_only(self):
        html = self.page(self.dana)
        self.assertIn('<option value="" selected disabled>Choose an organization</option><option value="one">One</option></select>', html)
        self.assertNotIn('value="two"', html)
        self.assertNotIn('value="instance"', html)

    def test_an_app_admin_sees_every_organization_and_the_instance_scope(self):
        html = self.page(self.root)
        self.assertIn('<option value="one">One</option>', html)
        self.assertIn('<option value="two">Two</option>', html)
        self.assertIn('value="instance"', html)

    def test_someone_who_manages_no_organization_is_not_offered_the_organization_scope(self):
        html = self.page(self.alice)
        self.assertNotIn('<option value="org">', html)
        self.assertNotIn('placeholder="org-slug"', html)


class NucleiFindingCapTests(SimpleTestCase):
    """A nuclei result with many findings keeps the strongest instead of being rejected whole."""

    def finding(self, i, severity='info'):
        return {'template_id': f't{i}', 'name': f'n{i}', 'severity': severity, 'host': 'a.example', 'matched_at': 'https://a.example/'}

    def test_a_result_within_the_cap_is_kept_whole(self):
        from agentapi import sentinel_broker as b
        out = b._clean_nuclei_result({'findings': [self.finding(i) for i in range(b.MAX_FINDINGS)]})
        self.assertEqual(len(out['findings']), b.MAX_FINDINGS)
        self.assertNotIn('dropped_findings', out)

    def test_a_result_over_the_cap_keeps_the_strongest_and_counts_the_rest(self):
        from agentapi import sentinel_broker as b
        many = [self.finding(i) for i in range(b.MAX_FINDINGS + 50)] + [self.finding('crit', 'critical'), self.finding('high', 'high')]
        out = b._clean_nuclei_result({'findings': many})
        self.assertEqual(len(out['findings']), b.MAX_FINDINGS)
        self.assertEqual(out['dropped_findings'], 52)
        self.assertEqual([f['template_id'] for f in out['findings'][:2]], ['tcrit', 'thigh'])  # the strongest first, never dropped

    def test_a_list_that_is_no_nuclei_result_is_still_refused(self):
        from agentapi import sentinel_broker as b
        from agentapi.services import ApiError
        with self.assertRaises(ApiError):
            b._clean_nuclei_result({'findings': [self.finding(i) for i in range(b.MAX_FINDINGS_SENT + 1)]})
        with self.assertRaises(ApiError):
            b._clean_nuclei_result({'findings': 'lots'})


class ExplainErrorTests(SimpleTestCase):
    def test_a_warning_that_came_first_is_dropped_and_a_kill_is_named_for_what_it_is(self):
        raw = ("nuclei exited with status -9: WARNING: sonic/ast only supports (go1.17~1.26 and amd64 CPU) or (go1.20~1.26 and arm64 CPU), "
               "but your environment is not suitable and will fallback to encoding/json")
        out = sentinels.explain_error(raw)
        self.assertTrue(out.startswith('nuclei exited with status -9'))
        self.assertNotIn('sonic', out)
        self.assertIn('out of memory', out)

    def test_a_multi_line_error_keeps_the_line_that_was_not_a_warning(self):
        self.assertEqual(sentinels.explain_error('[WRN] something minor\nconnection refused by 10.0.0.5'), 'connection refused by 10.0.0.5')

    def test_an_ordinary_error_is_left_as_it_is(self):
        self.assertEqual(sentinels.explain_error('nuclei exited with status 2: no templates found'), 'nuclei exited with status 2: no templates found')

    def test_an_error_that_is_only_a_warning_is_not_made_empty(self):
        self.assertTrue(sentinels.explain_error('WARNING: it is only this'))

    def test_the_error_is_clipped(self):
        self.assertLessEqual(len(sentinels.explain_error('x' * 1000)), 300)
