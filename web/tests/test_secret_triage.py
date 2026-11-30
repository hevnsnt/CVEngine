"""Credential triage (docs/SECRETS.md, cveFeed.secret_triage): every found credential is checked by default on any Sentinel; an active one with
broad access is Fire, rated critical and emailed with its masked value and a link to the finding; any other active one is high (smoke); a
restricted or unusable one (revoked or expired, a Google API key limited to its owner's referrer, an expired token, a publishable key) is closed
as a false positive and is never shown in the open list, counted, scored, put in Situations or emailed; the update's one-time re-check closes the
stored ones and queues a check of the rest."""
import json
from types import SimpleNamespace
from unittest import mock

from django.contrib.auth.models import User
from django.core.management import call_command
from django.test import SimpleTestCase
from django.utils import timezone

from agentapi import secrets_api, services
from agentapi.services import Ctx
from cveFeed import emergency_email, secret_heat, secret_triage, secrets_catalog, secrets_inventory, secrets_scan, situations, upgrade_backfills
from cveFeed.models import BountyEngagement, BountyProgram, EmergencyAlert, ProjectSettings, SecretFinding, SecretOccurrence
from dashboard.models import AuditLog
from startScan.models import Subdomain
from tests.fake_scanner import FakeScanner
from tests.test_secrets_scan import HOST, StageBase

GITHUB = 'ghp_' + 'Q' * 36
GITHUB_RULE = 'betterleaks.github-pat'
GOOGLE = 'AIza' + 'SyTRIAGEfakeKEY0123456789abcdefghijk'[:35]
GOOGLE_RULE = 'betterleaks.gcp-api-key'
BROAD = {'provider': 'github', 'account': 'example-org', 'identity': 'octocat', 'access_type': 'user',
         'counts': {'admin': 0, 'privilege_escalation': 0, 'risky': 1, 'read_only': 2}, 'permissions': {'risky': ['repo:write']}, 'resources': 3,
         'risk': 'high'}
READ_ONLY = {'provider': 'github', 'identity': 'reader', 'counts': {'read_only': 2}, 'permissions': {'read_only': ['repo:read']}}


def row(**kw):
    base = dict(status='unverified', validation_outcome='', validation_meta={}, facts={}, klass='S', rule_ids=[GITHUB_RULE], status_by_id=None,
                status_note='', status_by=None, status_at=None, access={})
    base.update(kw)
    return SimpleNamespace(**base)


class TriageRuleTests(SimpleTestCase):
    def test_the_permission_level_from_kingfishers_access_summary(self):
        self.assertEqual(secret_triage.level({'counts': {'admin': 1}}), 'admin')
        self.assertEqual(secret_triage.level({'counts': {'privilege_escalation': 1}}), 'admin')
        self.assertEqual(secret_triage.level({'risk': 'critical'}), 'admin')
        self.assertEqual(secret_triage.level({'counts': {'risky': 1}}), 'sensitive')
        self.assertEqual(secret_triage.level({'risk': 'high'}), 'sensitive')
        self.assertEqual(secret_triage.level({}, {'gemini_access': True}), 'sensitive')  # an unrestricted Google key on a billable API
        self.assertEqual(secret_triage.level({}, {'gemini_access': True, 'restriction': 'http_referrer'}), 'unknown')
        self.assertEqual(secret_triage.level({'counts': {'read_only': 4}}), 'read_only')
        self.assertEqual(secret_triage.level({}), 'unknown')
        self.assertTrue(secret_triage.broad('live', BROAD))
        self.assertFalse(secret_triage.broad('live', READ_ONLY))
        self.assertFalse(secret_triage.broad('unverified', BROAD))

    def test_what_closes_as_a_false_positive(self):
        now = timezone.now()
        closing = {
            'revoked': row(status='inactive', validation_outcome='verified_inactive'),
            'not real': row(status='inactive', validation_outcome='invalid_material'),
            'referrer': row(status='live', validation_outcome='verified_active', klass='P', rule_ids=[GOOGLE_RULE],
                            validation_meta={'active_google_key': True, 'restriction': 'http_referrer'}),
            'android app': row(status='live', validation_outcome='verified_active', klass='P', rule_ids=[GOOGLE_RULE],
                               validation_meta={'restriction': 'android_app'}),
            'expired token': row(facts={'exp': now.timestamp() - 60}, klass='I', rule_ids=['betterleaks.jwt']),
            'publishable': row(klass='P', rule_ids=['betterleaks.stripe-access-token']),
        }
        for why, r in closing.items():
            with self.subTest(why=why):
                self.assertEqual(secret_triage.apply(r, now=now), 'closed')
                self.assertEqual((r.status, r.status_by), ('false_positive', None))
                self.assertTrue(r.status_note.startswith(secret_triage.AUTO_NOTE))
                self.assertTrue(secret_triage.auto_closed(r))
        staying = {
            'unchecked google key': row(klass='P', rule_ids=[GOOGLE_RULE]),
            'unrestricted google key': row(status='live', validation_outcome='verified_active', klass='P', rule_ids=[GOOGLE_RULE],
                                           validation_meta={'gemini_access': True}),
            'live token': row(status='live', validation_outcome='verified_active'),
            'token in date': row(facts={'exp': now.timestamp() + 3600}, klass='I', rule_ids=['betterleaks.jwt']),
        }
        for why, r in staying.items():
            with self.subTest(why=why):
                self.assertEqual(secret_triage.apply(r, now=now), '')
                self.assertNotEqual(r.status, 'false_positive')

    def test_a_persons_decision_is_never_changed_and_a_closed_key_that_opens_up_is_reopened(self):
        person = row(status='false_positive', status_by_id=7, status_note='mine', validation_outcome='verified_active')
        self.assertEqual(secret_triage.apply(person), '')
        self.assertEqual((person.status, person.status_note), ('false_positive', 'mine'))
        for status in ('accepted', 'public_by_design', 'revoked'):
            decided = row(status=status, validation_outcome='verified_inactive')
            self.assertEqual(secret_triage.apply(decided), '')
            self.assertEqual(decided.status, status)
        reopened = row(status='unverified', status_by_id=7, klass='P', rule_ids=['betterleaks.stripe-access-token'])
        self.assertEqual(secret_triage.apply(reopened), '')  # a person reopened it: it stays open
        auto = row(status='false_positive', status_note=secret_triage.AUTO_NOTE + 'x', status_by_id=None, validation_outcome='verified_active',
                   klass='P', rule_ids=[GOOGLE_RULE], validation_meta={'gemini_access': True})
        self.assertEqual(secret_triage.apply(auto), 'reopened')
        self.assertEqual((auto.status, auto.status_note), ('live', ''))

    def test_the_access_summary_is_typed_and_bounded(self):
        raw = {'provider': 'aws', 'account': '1' * 12, 'identity': 'arn:aws:iam::1:user/x', 'counts': {'risky': 3, 'admin': -1, 'x': 9},
               'permissions': {'risky': [f'p{i}' for i in range(30)], 'junk': ['x']}, 'resources': True, 'risk': 'extreme', 'scopes': 'all',
               'secret': GITHUB}
        clean = secret_triage.clean_access(raw)
        self.assertEqual(clean['counts'], {'admin': 0, 'privilege_escalation': 0, 'risky': 3, 'read_only': 0})
        self.assertEqual(len(clean['permissions']['risky']), secret_triage.MAX_NAMES)
        self.assertNotIn('junk', clean['permissions'])
        self.assertEqual(clean['resources'], 0)  # a boolean is not a count
        for gone in ('risk', 'scopes', 'secret'):
            self.assertNotIn(gone, clean)
        self.assertEqual(secret_triage.clean_access({'identity': 'no provider'}), {})
        self.assertEqual(secret_triage.clean_access('x'), {})

    def test_the_snippet_puts_the_value_back_where_its_mask_is(self):
        self.assertEqual(secret_triage.snippet('a = "ghp_…QQQQ";', 'ghp_…QQQQ', GITHUB), {'before': 'a = "', 'key': GITHUB, 'after': '";'})
        self.assertIsNone(secret_triage.snippet('nothing here', 'ghp_…QQQQ', GITHUB))
        self.assertIsNone(secret_triage.snippet('a = "ghp_…QQQQ";', 'ghp_…QQQQ', None))

    def test_the_heat_and_the_words(self):
        self.assertEqual(secret_heat.heat('live', 'S', secrets_catalog.CRITICAL, BROAD)[0], 'fire')
        self.assertEqual(secret_heat.heat('live', 'S', secrets_catalog.HIGH, READ_ONLY)[0], 'smoke')
        self.assertIn('broad access', secret_heat.heat('live', 'S', secrets_catalog.CRITICAL, BROAD)[1])
        self.assertEqual(secret_heat.heat('unverified', 'S', 3), ('smoke', 'Waiting for its check with the provider.'))
        self.assertEqual(secret_heat.heat('unverified', 'P', 0)[0], 'ice')
        for quiet in ('public_by_design', 'accepted', 'revoked', 'false_positive', 'inactive'):
            self.assertEqual(secret_heat.heat(quiet, 'S', 4, BROAD), (None, ''), quiet)
            self.assertFalse(secrets_catalog.counts(quiet))


class Base(StageBase):
    def found(self, secret=GITHUB, rule=GITHUB_RULE, outcome='verified_active', access=None, meta=None):
        f = {'rule_id': rule, 'url': f'https://{HOST}/', 'secret': secret, 'line': 7, 'validation': {'outcome': outcome},
             'context': f'var k = "{secret}";'}
        if access:
            f['access'] = access
        if meta:
            f['validation_meta'] = meta
        return [f]

    def run_scan(self, findings, force=False):
        with FakeScanner(kinds=['secrets_scan'], responders={'secrets_scan': self.responder(findings=findings)}) as fake:
            secrets_scan.run_for_scan(self.scan.id, force=force)
        return fake

    def sub(self):
        return Subdomain.objects.get_or_create(name=HOST, target_domain=self.domain, defaults={'scan_history': self.scan})[0]


class FireTests(Base):
    def test_checked_by_default_with_no_switch_and_broad_access_is_fire_everywhere_a_host_heat_is_read(self):
        self.assertFalse(ProjectSettings.objects.filter(project=self.project, secrets_validation=True).exists())
        fake = self.run_scan(self.found(access=BROAD))
        self.assertTrue(fake.served[0]['target']['validate'])
        row = SecretFinding.objects.get(kind='github-token')
        self.assertEqual((row.status, row.severity, row.access['identity'], row.value), ('live', secrets_catalog.CRITICAL, 'octocat', GITHUB))
        sub = self.sub()
        reasons = services._heat_reasons(sub)
        top = reasons[0]
        self.assertEqual((top['kind'], top['temp'], top['id']), ('secret', 'fire', row.pk))
        self.assertIn('broad access', top['verdict'])
        self.assertIn(f'https://{HOST}/ line 7', top['detail'])
        self.assertNotIn(GITHUB, json.dumps(reasons, default=str))
        self.assertEqual(services._host_heat(sub, reasons), 'fire')
        qs = Subdomain.objects.filter(pk=sub.pk)
        sql, walk = services._heat_facets(self.project, qs), services._heat_facets_walk(self.project, qs)
        self.assertEqual(sql, walk)
        self.assertEqual(sql[1][sub.pk], 'fire')

    def test_fire_sends_one_emergency_email_with_the_mask_and_a_link_never_the_value(self):
        self.run_scan(self.found(access=BROAD))
        self.run_scan(self.found(access=BROAD), force=True)  # checked again and still Fire: no second email
        row = SecretFinding.objects.get(kind='github-token')
        events = list(EmergencyAlert.objects.filter(project=self.project))
        self.assertEqual([(e.kind, e.cve_ids, e.hosts) for e in events], [('secret', [f'github-token {row.masked} #{row.pk}'], [HOST])])
        words = emergency_email.content(self.project, events)
        self.assertIn('broad access', words['subject'])
        self.assertTrue(words['link'].endswith(f'/cve/{self.project.slug}/secrets/?open={row.pk}'))
        self.assertIn(row.masked, json.dumps(words, default=str, ensure_ascii=False))
        self.assertNotIn(GITHUB, json.dumps(words, default=str))

    def test_other_active_credentials_are_high_and_not_emailed(self):
        self.run_scan(self.found(access=READ_ONLY))
        row = SecretFinding.objects.get(kind='github-token')
        self.assertEqual((row.status, row.severity), ('live', secrets_catalog.HIGH))
        self.assertEqual([r['temp'] for r in services._heat_reasons(self.sub()) if r['kind'] == 'secret'], ['smoke'])
        self.assertFalse(EmergencyAlert.objects.exists())

    def test_every_check_is_logged_with_provider_outcome_and_who_asked(self):
        self.run_scan(self.found(access=BROAD))
        line = AuditLog.objects.get(action='secrets.validation.result')
        self.assertEqual((line.detail['provider'], line.detail['rule_id'], line.detail['outcome'], line.detail['requested_by']),
                         ('GitHub', GITHUB_RULE, 'verified_active', 'automatic check'))
        self.assertNotIn('ghp_', json.dumps(line.detail))


class FalsePositiveTests(Base):
    def test_a_google_key_limited_to_its_owners_referrer_is_closed_and_shown_counted_scored_and_emailed_nowhere(self):
        self.run_scan(self.found(secret=GOOGLE, rule=GOOGLE_RULE, meta={'active_google_key': True, 'restriction': 'http_referrer'}))
        row = SecretFinding.objects.get()
        self.assertEqual((row.status, row.status_by), ('false_positive', None))
        self.assertIn('referrer', row.status_note)
        ctx = Ctx(user=User.objects.create_superuser('root-fp', password='x'), token=None)
        self.assertEqual(secrets_api.list_secrets(ctx, self.project.slug, {})['count'], 0)  # the open list
        self.assertEqual(secrets_api.list_secrets(ctx, self.project.slug, {'status': 'quiet'})['count'], 1)  # history
        self.assertEqual([r for r in services._heat_reasons(self.sub()) if r['kind'] == 'secret'], [])
        self.assertEqual(situations._secrets([self.project.pk]).count(), 0)
        self.assertFalse(EmergencyAlert.objects.exists())

    def test_a_revoked_key_closes_and_a_key_that_works_again_reopens(self):
        self.run_scan(self.found(outcome='verified_inactive'))
        row = SecretFinding.objects.get()
        self.assertEqual(row.status, 'false_positive')
        self.assertEqual(situations._secrets([self.project.pk]).count(), 0)
        self.run_scan(self.found(access=BROAD), force=True)
        row.refresh_from_db()
        self.assertEqual((row.status, row.severity, row.status_note), ('live', secrets_catalog.CRITICAL, ''))
        self.assertEqual(EmergencyAlert.objects.count(), 1)

    def test_a_publishable_key_with_nothing_to_check_closes_at_first_sight(self):
        r = secrets_inventory.record(self.project.pk, host=HOST, url=f'https://{HOST}/a.js', source='kingfisher', rule_id='betterleaks.stripe-access-token',
                                     value='pk_live_' + 'a' * 24, domain_id=self.domain.pk)
        self.assertEqual((r.klass, r.status), ('P', 'false_positive'))
        self.assertIn('publishable', r.status_note)


class RecheckTests(Base):
    def setUp(self):
        super().setUp()
        rec = lambda value, rule, **kw: secrets_inventory.record(self.project.pk, host=HOST, url=f'https://{HOST}/', source='kingfisher',  # noqa: E731
                                                                 rule_id=rule, value=value, domain_id=self.domain.pk, **kw)
        self.google = rec(GOOGLE, GOOGLE_RULE)
        self.github = rec(GITHUB, GITHUB_RULE)
        # rows stored by the release before: a dead key left open, a restricted Google key rated low, as the old rules filed them
        self.dead = rec('glpat-' + 'd' * 20, 'betterleaks.gitlab-pat')
        SecretFinding.objects.filter(pk=self.dead.pk).update(status='inactive', validation_outcome='verified_inactive')
        self.restricted = rec(GOOGLE[:-4] + 'WXYZ', GOOGLE_RULE)
        SecretFinding.objects.filter(pk=self.restricted.pk).update(status='live', validation_outcome='verified_active',
                                                                   validation_meta={'restriction': 'http_referrer'})

    def test_a_dry_run_changes_nothing_and_queues_nothing(self):
        queue = mock.Mock()
        counts = secret_triage.recheck(apply=False, write=lambda s: None, queue=queue)
        self.assertEqual(counts['closed'], 2)
        queue.assert_not_called()
        self.assertEqual(SecretFinding.objects.filter(status='false_positive').count(), 0)

    def test_it_closes_the_restricted_and_dead_ones_and_queues_a_check_of_every_host_still_serving_one(self):
        queued, lines = [], []
        with mock.patch('cveFeed.scoring.rescore_quietly'):
            counts = secret_triage.recheck(apply=True, write=lines.append, queue=lambda pid, hosts, countdown: queued.append((pid, hosts, countdown)))
        closed = set(SecretFinding.objects.filter(status='false_positive').values_list('pk', flat=True))
        self.assertEqual(closed, {self.dead.pk, self.restricted.pk})
        self.assertEqual(queued, [(self.project.pk, [HOST], 0)])
        self.assertEqual((counts['closed'], counts['tasks']), (2, 1))
        self.assertIn('closed 2 as false positives', lines[0])
        again = secret_triage.recheck(apply=True, write=lambda s: None, queue=lambda *a: None)
        self.assertEqual(again['closed'], 0)  # idempotent

    def test_a_bounty_project_is_not_queued(self):
        program = BountyProgram.objects.create(platform='hackerone', handle='ex', name='Example')
        BountyEngagement.objects.create(project=self.project, program=program, status='active', automated_ok=True)
        queued = []
        with mock.patch('cveFeed.scoring.rescore_quietly'):
            secret_triage.recheck(apply=True, write=lambda s: None, queue=lambda *a: queued.append(a))
        self.assertEqual(queued, [])

    def test_it_is_an_update_step_that_runs_once_before_the_rescore(self):
        self.assertIn('recheck_secrets', upgrade_backfills.BACKFILLS)
        self.assertLess(upgrade_backfills.BACKFILLS.index('recheck_secrets'), upgrade_backfills.BACKFILLS.index('rerate_findings'))
        with mock.patch('cveFeed.tasks.secrets_validate_hosts.apply_async') as queued, mock.patch('cveFeed.scoring.rescore_quietly'):
            call_command('recheck_secrets', apply=True, stdout=mock.Mock())
        queued.assert_called_once_with(args=[self.project.pk, [HOST], None], countdown=0)

    def test_the_queued_check_validates_on_any_sentinel_and_stores_the_value(self):
        SecretFinding.objects.filter(pk=self.google.pk).update(value=None)
        with FakeScanner(kinds=['secrets_scan'], responders={'secrets_scan': self.responder(findings=self.found(
                secret=GOOGLE, rule=GOOGLE_RULE, meta={'active_google_key': True, 'restriction': 'http_referrer'}))}) as fake:
            secrets_scan.validate_hosts(self.project.pk, [HOST])
        self.assertTrue(fake.served[0]['target']['validate'])
        row = SecretFinding.objects.get(pk=self.google.pk)
        self.assertEqual((row.status, row.value), ('false_positive', GOOGLE))
        self.assertEqual(SecretOccurrence.objects.filter(finding=row).count(), 1)
