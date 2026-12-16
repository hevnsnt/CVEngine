"""Emergency emails (#954, cveFeed.emergency_email): one email per fire event per project to the project's people, a summary for a burst, an hourly
limit, the project and personal opt-outs, the unsubscribe links, and the settings API's lower-only rule for tokens."""
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.test import Client, TestCase
from django.utils import timezone

from agentapi.auth import create_token
from cveFeed import emergency_email, mailer, notify
from cveFeed.models import AlertPreference, CVEEntry, CVEMatch, EmergencyAlert, ProjectSettings, SmtpSettings
from dashboard.models import Org, OrgMembership, Project, ProjectMembership
from tests.test_agentapi import call, tool_call
from tests.test_heat_policy import Policy
from tests.test_match_policy import Fixture

NOW = timezone.now()


class Outbox:
    """mailer.send_many replaced: records each message and answers ``ok`` for every one (no SMTP server in the rig)."""

    def __init__(self, ok=True, transient=False):
        self.messages, self.ok, self.transient = [], ok, transient

    def __call__(self, messages, cfg=None):
        self.messages += list(messages)
        return [(self.ok, '' if self.ok else 'could not reach the mail server', self.transient) for _ in messages]


class Base(TestCase):
    real_gate = False

    def setUp(self):
        self.org = Org.objects.create(name='Em org', slug='em-org')
        self.project = Project.objects.create(name='Web', slug='em-web', insert_date=NOW, org=self.org)
        self.other = Project.objects.create(name='Other', slug='em-other', insert_date=NOW)
        self.alice = User.objects.create_user('em-alice', email='alice@example.com', password='x')
        self.bob = User.objects.create_user('em-bob', email='bob@example.com', password='x')
        self.admin = User.objects.create_superuser('em-admin', email='admin@example.com', password='x')
        ProjectMembership.objects.create(user=self.alice, project=self.project, role='user')
        OrgMembership.objects.create(user=self.bob, org=self.org, role='audit')
        SmtpSettings.objects.create(enabled=True, host='mail.example.com', from_address='cvengine@example.com')
        CVEEntry.objects.create(cve_id='CVE-2099-0001', cvss=9.8, kev=True, published_at=NOW, affected=[])
        CVEEntry.objects.create(cve_id='CVE-2099-0002', cvss=7.0, exploit_db=True, published_at=NOW, affected=[])
        self.outbox = Outbox()
        patcher = mock.patch.object(mailer, 'send_many', self.outbox)
        patcher.start()
        self.addCleanup(patcher.stop)
        if self.real_gate:
            return
        # the sending mechanics (hold, limits, opt-outs): every event here names one finding the gate lets through; the gate itself is
        # tested on real findings in tests.test_emergency_gate
        for name, fake in (('gate', lambda event, now: ('send', {('match', event.pk): 'exploited_cve'})), ('narrow', lambda event, ready: event)):
            patcher = mock.patch.object(emergency_email, name, fake)
            patcher.start()
            self.addCleanup(patcher.stop)

    def event(self, project=None, kind='new', age=timedelta(minutes=5), cves=('CVE-2099-0001',), hosts=('www.example.com',)):
        row = EmergencyAlert.objects.create(project=project or self.project, kind=kind, cve_ids=list(cves), hosts=list(hosts), kev=True,
                                            match_count=len(hosts), host_count=len(hosts))
        EmergencyAlert.objects.filter(pk=row.pk).update(created_at=timezone.now() - age)
        return row

    def to(self):
        return sorted(m.to[0] for m in self.outbox.messages)


class RecordTests(Base):
    def test_one_event_per_project_most_severe_first(self):
        n = emergency_email._store('template', [(self.project.pk, 'CVE-2099-0002', 'a.example.com'), (self.project.pk, 'cve-2099-0001', 'b.example.com'),
                                                (self.other.pk, 'CVE-2099-0001', 'c.example.com')])
        self.assertEqual(n, 2)
        row = EmergencyAlert.objects.get(project=self.project)
        self.assertEqual((row.cve_ids, row.hosts, row.kev, row.exploit, row.host_count), (['CVE-2099-0001', 'CVE-2099-0002'], ['b.example.com', 'a.example.com'], True, True, 2))

    def test_a_project_that_switched_them_off_records_nothing(self):
        ProjectSettings.objects.create(project=self.project, emergency_email=False)
        self.assertEqual(emergency_email.record_hits([('CVE-2099-0001', 'a.example.com', self.project.pk)]), 0)
        self.assertFalse(EmergencyAlert.objects.exists())

    def test_record_never_raises(self):
        with mock.patch('cveFeed.models.CVEMatch.objects') as broken:
            broken.filter.side_effect = RuntimeError('database gone')
            self.assertEqual(emergency_email.record('new', [1, 2]), 0)


class SendTests(Base):
    def test_one_email_per_event_to_each_person_with_an_unsubscribe_link(self):
        self.event()
        self.assertEqual(emergency_email.send_due()['sent'], 1)
        self.assertEqual(self.to(), ['alice@example.com', 'bob@example.com'])  # a project member and an org member; not the App Admin
        message = self.outbox.messages[0]
        self.assertEqual(message.subject, 'Emergency: CVE-2099-0001 on 1 host in Web: patch or isolate the host now')
        self.assertIn('/unsubscribe/em.', message.extra_headers['List-Unsubscribe'])
        self.assertEqual(message.extra_headers['List-Unsubscribe-Post'], 'List-Unsubscribe=One-Click')
        html = message.alternatives[0][0]
        self.assertIn('/cve/em-web/matches/?cve=CVE-2099-0001', html)
        self.assertIn('www.example.com', message.body)
        self.assertIn('Listed as exploited in the wild', message.body)
        row = EmergencyAlert.objects.get()
        self.assertEqual((row.status, row.recipients), ('sent', 2))
        self.assertEqual(emergency_email.send_due()['sent'], 0)  # never twice
        self.assertEqual(len(self.outbox.messages), 2)

    def test_a_fresh_event_waits_for_the_hold(self):
        self.event(age=timedelta(seconds=10))
        self.assertEqual(emergency_email.send_due()['waiting'], 1)
        self.assertFalse(self.outbox.messages)
        self.assertEqual(emergency_email.send_due(timezone.now() + emergency_email.HOLD)['sent'], 1)

    def test_a_burst_becomes_one_summary(self):
        for i in range(emergency_email.DIGEST_AFTER + 2):
            self.event(hosts=(f'h{i}.example.com',))
        out = emergency_email.send_due()
        self.assertEqual(out['digested'], emergency_email.DIGEST_AFTER + 2)
        self.assertEqual(len(self.outbox.messages), 2)  # one summary, to each of the two people
        self.assertEqual(self.outbox.messages[0].subject, f'Emergency: {emergency_email.DIGEST_AFTER + 2} fire events in Web: patch or isolate the host now')
        self.assertEqual(set(EmergencyAlert.objects.values_list('status', flat=True)), {'digested'})

    def test_the_hourly_limit_holds_the_rest_until_the_hour_allows(self):
        ProjectMembership.objects.filter(user=self.alice).delete()
        OrgMembership.objects.filter(user=self.bob).delete()
        ProjectMembership.objects.create(user=self.alice, project=self.project, role='user')  # one recipient: one message per email
        self.assertEqual(emergency_email.MAX_PER_HOUR, 1)  # one combined email per project per hour
        self.event()
        emergency_email.send_due()
        self.assertEqual(len(self.outbox.messages), 1)
        self.event()
        self.event()
        self.assertEqual(emergency_email.send_due()['waiting'], 2)
        out = emergency_email.send_due(timezone.now() + timedelta(hours=1, minutes=1))
        self.assertEqual(out['digested'], 2)  # a new hour: the two that waited go as one combined email
        self.assertEqual(len(self.outbox.messages), 2)

    def test_more_waiting_events_than_the_hour_allows_go_as_one_summary(self):
        ProjectMembership.objects.filter(user=self.alice).delete()
        OrgMembership.objects.filter(user=self.bob).delete()
        ProjectMembership.objects.create(user=self.alice, project=self.project, role='user')
        self.event()
        self.event()  # two waiting, one email left this hour
        self.assertEqual(emergency_email.send_due()['digested'], 2)
        self.assertEqual(len(self.outbox.messages), emergency_email.MAX_PER_HOUR)

    def test_no_mail_server_skips_and_never_sends_the_backlog_later(self):
        SmtpSettings.objects.update(enabled=False)
        self.event()
        self.assertEqual(emergency_email.send_due()['skipped'], 1)
        SmtpSettings.objects.update(enabled=True)
        emergency_email.send_due()
        self.assertFalse(self.outbox.messages)

    def test_a_project_switched_off_sends_nothing(self):
        self.event()
        ProjectSettings.objects.create(project=self.project, emergency_email=False)
        self.assertEqual(emergency_email.send_due()['skipped'], 1)
        self.assertFalse(self.outbox.messages)

    def test_a_person_who_turned_them_off_is_left_out_and_extra_addresses_are_added(self):
        AlertPreference.objects.create(user=self.bob, emergency_email=False)
        ProjectSettings.objects.create(project=self.project, emergency_recipients=['oncall@example.com', 'gone@example.com'],
                                       emergency_opted_out=['gone@example.com'])
        self.event()
        emergency_email.send_due()
        self.assertEqual(self.to(), ['alice@example.com', 'oncall@example.com'])

    def test_a_project_with_no_people_goes_to_the_app_admins(self):
        self.event(project=self.other)
        emergency_email.send_due()
        self.assertEqual(self.to(), ['admin@example.com'])

    def test_one_projects_event_never_reaches_another_projects_people(self):
        stranger = User.objects.create_user('em-stranger', email='stranger@example.com', password='x')
        ProjectMembership.objects.create(user=stranger, project=self.other, role='user')
        self.event()
        emergency_email.send_due()
        self.assertNotIn('stranger@example.com', self.to())

    def test_a_mail_server_outage_is_tried_again_then_given_up(self):
        self.outbox.ok, self.outbox.transient = False, True
        self.event()
        later = timezone.now()
        for _ in range(emergency_email.MAX_ATTEMPTS - 1):
            self.assertEqual(emergency_email.send_due(later)['retry'], 1)
        self.assertEqual(emergency_email.send_due(later)['failed'], 1)
        self.assertEqual(EmergencyAlert.objects.get().status, 'failed')


class UnsubscribeTests(Base):
    def test_a_persons_link_turns_their_emails_off(self):
        token = emergency_email.unsubscribe_token(self.project, self.alice.email, self.alice)
        client = Client()
        page = client.get(f'/unsubscribe/{token}/')
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, 'a•••@example.com')
        self.assertTrue(AlertPreference.wants_emergency(self.alice))  # a GET changes nothing
        self.assertEqual(client.post(f'/unsubscribe/{token}/').status_code, 200)
        self.assertFalse(AlertPreference.wants_emergency(self.alice))
        self.alice.email = 'new@example.com'
        self.alice.save()
        self.assertEqual(client.get(f'/unsubscribe/{token}/').status_code, 404)  # a changed address voids old links

    def test_an_extra_addresss_link_takes_it_off_the_list(self):
        ProjectSettings.objects.create(project=self.project, emergency_recipients=['oncall@example.com'])
        token = emergency_email.unsubscribe_token(self.project, 'oncall@example.com')
        self.assertEqual(Client().post(f'/unsubscribe/{token}/').status_code, 200)
        row = ProjectSettings.objects.get(project=self.project)
        self.assertEqual((row.emergency_recipients, row.emergency_opted_out), ([], ['oncall@example.com']))

    def test_a_forged_link_is_refused(self):
        self.assertEqual(Client().post('/unsubscribe/em.forged/').status_code, 404)


class SettingsApiTests(Base):
    url = '/api/v1/projects/em-web/settings'

    def setUp(self):
        super().setUp()
        _, self.token = create_token(self.alice, 'em')
        self.person = Client()
        self.person.force_login(self.alice)

    def put(self, body):
        response = self.person.put(self.url, body, content_type='application/json')
        return response.status_code, response.json()

    def test_on_by_default(self):
        status, data = call(self.token, 'GET', self.url)
        self.assertEqual((status, data['emergency_email']['enabled'], data['emergency_email']['recipients']), (200, True, []))

    def test_a_person_switches_and_adds_and_a_token_may_only_lower(self):
        status, data = self.put({'emergency_email': {'enabled': False, 'recipients': ['oncall@example.com']}})
        self.assertEqual((status, data['emergency_email']['enabled'], data['emergency_email']['recipients']), (200, False, ['oncall@example.com']))
        self.assertEqual(call(self.token, 'PUT', self.url, {'emergency_email': {'enabled': True}})[0], 403)
        self.assertEqual(call(self.token, 'PUT', self.url, {'emergency_email': {'recipients': ['oncall@example.com', 'x@example.com']}})[0], 403)
        self.assertEqual(call(self.token, 'PUT', self.url, {'emergency_email': {'recipients': []}})[0], 200)  # removing is allowed
        self.put({'emergency_email': {'enabled': True}})
        self.assertEqual(call(self.token, 'PUT', self.url, {'emergency_email': {'enabled': False}})[0], 200)  # switching off is allowed
        self.assertFalse(ProjectSettings.objects.get(project=self.project).emergency_email)
        result = tool_call(self.token, 'set_project_settings', {'project': 'em-web', 'emergency_email': {'enabled': True}})
        self.assertIn('only a person', str(result))

    def test_an_address_that_unsubscribed_comes_back_only_when_confirmed(self):
        ProjectSettings.objects.create(project=self.project, emergency_opted_out=['gone@example.com'])
        self.assertEqual(self.put({'emergency_email': {'recipients': ['gone@example.com']}})[0], 409)
        status, data = self.put({'emergency_email': {'recipients': ['gone@example.com'], 'confirm_opted_out': True}})
        self.assertEqual((status, data['emergency_email']['recipients'], data['emergency_email']['opted_out']), (200, ['gone@example.com'], 0))

    def test_bad_values_are_400(self):
        for body in ({'emergency_email': True}, {'emergency_email': {'enabled': 'yes'}}, {'emergency_email': {'recipients': 'a@example.com'}},
                     {'emergency_email': {'recipients': ['not an address']}}, {'emergency_email': {'what': 1}},
                     {'emergency_email': {'recipients': [f'p{i}@example.com' for i in range(emergency_email.MAX_EXTRA + 1)]}}):
            self.assertEqual(self.put(body)[0], 400, body)

    def test_the_audit_role_cannot_change_it(self):
        _, audit = create_token(self.bob, 'em-audit')
        self.assertEqual(call(audit, 'PUT', self.url, {'emergency_email': {'enabled': False}})[0], 403)


class AccountTests(Base):
    def test_a_person_turns_their_emergency_emails_off_and_on(self):
        client = Client()
        client.force_login(self.alice)
        self.assertTrue(client.get('/cve/api/account/me').json()['emergency_email'])
        data = client.patch('/cve/api/account/profile', {'emergency_email': False}, content_type='application/json').json()
        self.assertFalse(data['emergency_email'])
        self.assertEqual(data['email'], 'alice@example.com')  # the rest of the profile is untouched
        self.assertEqual(client.patch('/cve/api/account/profile', {'emergency_email': 'no'}, content_type='application/json').status_code, 400)
        client.patch('/cve/api/account/profile', {'emergency_email': True}, content_type='application/json')
        self.assertTrue(AlertPreference.wants_emergency(self.alice))


class FirePageTests(Policy, Fixture):
    """The pages hand their claim to the emergency emails: an announced match is never emailed again."""

    def test_a_new_fire_match_is_recorded_once(self):
        entry = CVEEntry.objects.create(cve_id='CVE-2099-0101', cvss=9.8, kev=True, published_at=timezone.now(), affected=[])
        CVEMatch.objects.create(cve_entry=entry, subdomain=self.sub, matched_product='p', matched_version='1.2', source='tech', version_in_range=True,
                                evidence={'source': 'tech'}, template_result='vulnerable', ai_verdict='uncertain')
        since = timezone.now() - timedelta(minutes=5)
        with mock.patch.object(notify, '_send', return_value=True):
            notify.fire_matches(since)
            notify.fire_matches(since)
        row = EmergencyAlert.objects.get()
        self.assertEqual((row.project_id, row.kind, row.cve_ids, row.hosts), (self.project.pk, 'new', ['CVE-2099-0101'], [self.sub.name]))

    def test_a_template_hit_is_recorded_for_its_project(self):
        CVEEntry.objects.create(cve_id='CVE-2099-0102', cvss=9.8, kev=True, published_at=timezone.now(), affected=[])
        with mock.patch.object(notify, '_send', return_value=True):
            notify.template_hits([('CVE-2099-0102', self.sub.name)], project=self.project.pk)
            notify.template_hits([('CVE-2099-0102', self.sub.name)], project=self.project.pk)  # a re-test of the same hit
        self.assertEqual(list(EmergencyAlert.objects.values_list('kind', 'project_id')), [('template', self.project.pk)])
