"""Phase A of docs/KINGFISHER-PLAN.md: a credential validated live is fire on its host, with its evidence and an emergency email; a secret nobody
checked says "Found, not tested. Rotate it." and is never read as clean; validation stays off unless a person (or ``DEFAULT_ON``) says so,
never touches a publishable key, honours a kill switch per provider, checks each credential once and logs every call."""
import json
from unittest import mock

from django.contrib.auth.models import User
from django.test import SimpleTestCase
from django.utils import timezone

from agentapi import services
from cveFeed import emergency_email, secret_heat, secrets_inventory, secrets_scan, secrets_validation, tunables
from cveFeed.models import EmergencyAlert, ProjectSettings, SecretFinding
from dashboard.models import AuditLog
from startScan.models import Subdomain
from tests.fake_scanner import FakeScanner
from tests.test_secrets_scan import HOST, StageBase

GITHUB = 'ghp_' + 'Q' * 36
GITHUB_RULE = 'betterleaks.github-pat'


def switches(**off):
    """``tunables.value`` with the named provider switches at 0 and every other tunable as it is."""
    real = tunables.value
    return mock.patch('cveFeed.tunables.value', side_effect=lambda key, default=None:
                      0 if key in {f'secrets_check_{p}' for p in off} else real(key, default))


class HeatRuleTests(SimpleTestCase):
    def test_the_heat_of_each_state(self):
        cases = {('live', 'S'): ('fire', 'Live credential: validated active. Rotate it now.'),
                 ('live', 'I'): ('fire', 'Live credential: validated active. Rotate it now.'),
                 ('unverified', 'S'): ('smoke', secret_heat.NOT_TESTED), ('inconclusive', 'S'): ('smoke', secret_heat.NOT_TESTED),
                 ('unverified', 'P'): ('ice', secret_heat.NOT_TESTED), ('unverified', 'I'): ('ice', secret_heat.NOT_TESTED),
                 ('inactive', 'S'): ('ice', secret_heat.REFUSED)}
        for (status, klass), wanted in cases.items():
            self.assertEqual(secret_heat.heat(status, klass, 3), wanted, (status, klass))
        for quiet in ('public_by_design', 'accepted', 'revoked', 'false_positive'):
            self.assertEqual(secret_heat.heat(quiet, 'S', 4), (None, ''), quiet)
        self.assertEqual(secret_heat.NOT_TESTED, 'Found, not tested. Rotate it.')


class AllowListTests(SimpleTestCase):
    def test_no_publishable_key_is_ever_listed_or_validated(self):
        data = secrets_validation.allowlist()
        self.assertNotIn('betterleaks.gcp-api-key', data['rules'])
        self.assertEqual([r for r in data['rules'] if secrets_validation.publishable(r)], [])
        widened = {**data, 'rules': {**data['rules'], 'betterleaks.gcp-api-key': 'x'}, 'providers': {**data['providers'], 'betterleaks.gcp-api-key': 'aws'}}
        with mock.patch.object(secrets_validation, 'allowlist', return_value=widened):
            self.assertTrue(secrets_validation.publishable('betterleaks.gcp-api-key'))
            self.assertNotIn('betterleaks.gcp-api-key', secrets_validation.active_rules())
            self.assertEqual(secrets_validation.allowed_outcome('betterleaks.gcp-api-key', 'verified_active', True), 'not_attempted')

    def test_every_rule_names_a_provider_and_every_provider_has_a_switch(self):
        data = secrets_validation.allowlist()
        self.assertEqual(set(data['providers']), set(data['rules']))
        for provider in set(data['providers'].values()):
            self.assertIn(f'secrets_check_{provider}', tunables.BY_KEY, provider)
            self.assertEqual(tunables.BY_KEY[f'secrets_check_{provider}'].default, 1)
            self.assertEqual(tunables.BY_KEY[f'secrets_check_{provider}'].group, 'secret_checks')

    def test_a_provider_switched_off_leaves_every_pass_and_keeps_no_answer(self):
        with switches(github=1):
            self.assertNotIn(GITHUB_RULE, secrets_validation.active_rules())
            self.assertNotIn(GITHUB_RULE, secrets_validation.rule_ids())
            self.assertEqual(secrets_validation.switched_off(), ['github'])
            self.assertEqual(secrets_validation.allowed_outcome(GITHUB_RULE, 'verified_active', True), 'not_attempted')
        with switches(aws=1, github=1, gitlab=1, slack=1, sendgrid=1):
            self.assertEqual(secrets_validation.rule_ids(), [])  # no helper is loaded alone
            self.assertFalse(secrets_validation.target_fields(True)['validate'])

    def test_the_default_is_one_named_constant_and_it_is_off(self):
        self.assertIs(secrets_validation.DEFAULT_ON, False)


class Base(StageBase):
    def opt_in(self):
        admin = User.objects.create_superuser('root-fire', password='x')
        secrets_validation.switch(self.project, admin, True, secrets_validation.ATTESTATION)
        return admin

    def live_result(self, secret=GITHUB, outcome='verified_active'):
        return [{'rule_id': GITHUB_RULE, 'url': f'https://{HOST}/', 'secret': secret, 'line': 7, 'validation': {'outcome': outcome}}]

    def run_scan(self, findings, force=False):
        with FakeScanner(kinds=['secrets_scan'], responders={'secrets_scan': self.responder(findings=findings)}) as fake:
            secrets_scan.run_for_scan(self.scan.id, force=force)
        return fake

    def sub(self):
        return Subdomain.objects.get_or_create(name=HOST, target_domain=self.domain, defaults={'scan_history': self.scan})[0]


class DefaultTests(Base):
    def test_an_undecided_project_follows_the_constant_and_a_persons_choice_wins(self):
        self.assertFalse(secrets_validation.enabled_for(self.project.pk))
        with mock.patch.object(secrets_validation, 'DEFAULT_ON', True):
            self.assertTrue(secrets_validation.enabled_for(self.project.pk))
            admin = User.objects.create_superuser('root-off', password='x')
            secrets_validation.switch(self.project, admin, False)
            self.assertFalse(secrets_validation.enabled_for(self.project.pk))
        ProjectSettings.objects.filter(project=self.project).update(secrets_validation_at=None)
        self.assertFalse(secrets_validation.enabled_for(self.project.pk))

    def test_with_validation_off_a_found_credential_is_smoke_and_says_found_not_tested(self):
        self.run_scan(self.live_result(outcome='not_attempted'))
        row = SecretFinding.objects.get(kind='github-token')
        self.assertEqual(row.status, 'unverified')
        reasons = services._heat_reasons(self.sub())
        secret = [r for r in reasons if r['kind'] == 'secret']
        self.assertEqual([(r['temp'], r['verdict']) for r in secret], [('smoke', 'Found, not tested. Rotate it.')])
        self.assertEqual(services._host_heat(self.sub(), reasons), 'smoke')  # never clean
        self.assertNotIn(GITHUB, json.dumps(reasons, default=str))


class LiveFireTests(Base):
    def test_a_live_credential_is_fire_with_its_evidence_everywhere_a_host_heat_is_read(self):
        self.opt_in()
        self.run_scan(self.live_result())
        row = SecretFinding.objects.get(kind='github-token')
        self.assertEqual(row.status, 'live')
        sub = self.sub()
        reasons = services._heat_reasons(sub)
        top = reasons[0]
        self.assertEqual((top['kind'], top['temp'], top['id'], top['validation_outcome']), ('secret', 'fire', row.pk, 'verified_active'))
        self.assertIn(GITHUB_RULE, top['detail'])
        self.assertIn(f'https://{HOST}/ line 7', top['detail'])
        self.assertIn('checked ', top['detail'])
        self.assertIn(row.masked, top['label'])
        self.assertNotIn(GITHUB, json.dumps(reasons, default=str))
        self.assertEqual(services._host_heat(sub, reasons), 'fire')
        qs = Subdomain.objects.filter(pk=sub.pk)
        sql, walk = services._heat_facets(self.project, qs), services._heat_facets_walk(self.project, qs)
        self.assertEqual(sql, walk)
        self.assertEqual(sql[1][sub.pk], 'fire')

    def test_turning_live_records_one_emergency_event_with_no_value_or_mask(self):
        self.opt_in()
        self.run_scan(self.live_result())
        self.run_scan(self.live_result(), force=True)  # a person's re-check that finds it live again: no second email
        events = list(EmergencyAlert.objects.filter(project=self.project))
        self.assertEqual([(e.kind, e.cve_ids, e.hosts) for e in events], [('secret', ['github-token'], [HOST])])
        words = emergency_email.content(self.project, events)
        self.assertIn('live', words['subject'])
        self.assertTrue(words['link'].endswith(f'/cve/{self.project.slug}/secrets/'))
        row = SecretFinding.objects.get(kind='github-token')
        self.assertNotIn(row.masked, json.dumps(words, default=str))
        self.assertNotIn(GITHUB, json.dumps(words, default=str))

    def test_every_call_is_logged_with_provider_outcome_and_who_asked(self):
        admin = self.opt_in()
        self.run_scan(self.live_result())
        line = AuditLog.objects.get(action='secrets.validation.result')
        self.assertEqual((line.detail['provider'], line.detail['rule_id'], line.detail['outcome'], line.detail['requested_by']),
                         ('github', GITHUB_RULE, 'verified_active', admin.username))
        self.assertNotIn('ghp_', json.dumps(line.detail))


class OnceTests(Base):
    def test_a_checked_credential_is_not_sent_again_and_a_new_one_is(self):
        self.opt_in()
        self.run_scan(self.live_result())
        self.assertEqual(secrets_validation.plan(self.project.pk, [HOST], True), (False, []))
        # a second credential of the same rule turns up in a detection pass: the host is validated again for that rule only
        secrets_inventory.record(self.project.pk, host=HOST, url=f'https://{HOST}/b.js', source='kingfisher', rule_id='betterleaks.slack-bot-token',
                                 value='xoxb-' + '1' * 12 + '-' + '2' * 12 + '-' + 'a' * 24, domain_id=self.domain.pk)
        self.assertEqual(secrets_validation.plan(self.project.pk, [HOST], True), (True, [HOST]))
        self.assertEqual(secrets_validation.batch_rules(self.project.pk, [HOST]), {'betterleaks.slack-bot-token'})
        self.assertEqual(secrets_validation.target_fields(True, {'betterleaks.slack-bot-token'})['validate_rules'], ['betterleaks.slack-bot-token'])

    def test_a_person_asking_again_checks_every_active_rule(self):
        self.opt_in()
        self.run_scan(self.live_result())
        self.assertEqual(secrets_validation.plan(self.project.pk, [HOST], True, force=True), (True, [HOST]))
        self.assertIsNone(secrets_validation.batch_rules(self.project.pk, [HOST], force=True))
