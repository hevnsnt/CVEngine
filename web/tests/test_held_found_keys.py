"""The templates that take a key found on a page and try it with the company that issued it: held behind both switches of the owner, like the ones that try a list of
keys (``http/token-spray``). The secrets scan checks a found key with its provider under its own limits and log (docs/SECRETS.md). It also finds the leak itself: by a rule
of Kingfisher or a built-in one of cvENGINE; for some a template that only reads the page does too."""
import re
from pathlib import Path
from unittest import mock

from cvengine_scanner import template_index
from django.test import SimpleTestCase

from agentapi import ai_checks
from agentapi import sentinel_dispatch as dispatch
from cveFeed import held_templates, outside_checks, secret_rules, secrets_scan, templategen
from cveFeed.models import SecretFinding, SecretOccurrence
from tests import test_held_templates as held
from tests.fake_scanner import FakeScanner
from tests.test_proof_path import Base
from tests.test_secrets_scan import HOST, StageBase

K = 'http/exposures/tokens/'
STACKHAWK, ZEN = 'custom.cvengine.stackhawk-api-key', 'custom.cvengine.zenscrape-zenserp-api-key'
# {template: the rule of the secrets scan that finds the same key}
KEYS = {
    K + 'github/github-personal-access.yaml': 'betterleaks.github-pat',
    K + 'gitlab/gitlab-personal-token.yaml': 'betterleaks.gitlab-pat',
    K + 'google/google-gemini-key-exposure.yaml': 'betterleaks.gcp-api-key',
    K + 'mapbox/mapbox-token-disclosure.yaml': 'betterleaks.mapbox-secret-token',
    K + 'npm/npm-access-token.yaml': 'betterleaks.npm-access-token',
    K + 'ruby/rubygems-api-key.yaml': 'betterleaks.rubygems-api-token',
    K + 'sonarqube/sonarqube-cloud-token.yaml': 'betterleaks.sonar-api-token',
    K + 'square/square-access.yaml': 'betterleaks.square-access-token',
    K + 'stripe/stripe-secret-key.yaml': 'betterleaks.stripe-access-token',
    K + 'telegram/telegram-bot-token.yaml': 'betterleaks.telegram-bot-api-token',
    K + 'stackhawk/stackhawk-api.yaml': STACKHAWK,
    K + 'zenserp/zenscrape-api-key.yaml': ZEN,
    K + 'zenserp/zenserp-api-key.yaml': ZEN,
}
ONLY_READ = [K + name for name in ('google/google-api-key.yaml', 'stripe/stripe-access-token.yaml', 'sonarqube/sonarqube-token.yaml')]
RULES = Path(__file__).with_name('fixtures') / 'kingfisher_rule_ids.txt'
VALUES = {STACKHAWK: 'hawk.' + 'a1B2c' * 4 + '.' + 'd3E4f' * 4, ZEN: '3f9a1c7e-52b8-4d60-9e1f-7ab3c5d8e204',
          'betterleaks.github-pat': 'ghp_' + 'a1B2' * 9, 'betterleaks.gitlab-pat': 'glpat-' + 'a1B2c' * 4, 'betterleaks.stripe-access-token': 'sk_' + 'live_' + 'a1B2' * 6}


class HeldTests(SimpleTestCase):
    def test_each_is_held_until_both_switches_are_on(self):
        for path in KEYS:
            self.assertEqual(held_templates.state(path), (held_templates.UNJUDGED, held_templates.KEY_WHY), path)
            for flags, waits in (({}, True), (held.OWNER, True), ({outside_checks.UNJUDGED_FLAG: '1'}, True), (held.EVERYTHING, False)):
                with mock.patch.dict('os.environ', flags):
                    self.assertEqual(path in held_templates.held_paths(), waits, (path, flags))
                    self.assertEqual(bool(outside_checks.owner_hold(relative=path)), waits, (path, flags))

    def test_the_ones_that_try_a_list_of_keys_are_held_the_same_way(self):
        spray = [p for p in template_index.load()['templates'] if p.startswith('http/token-spray/')]
        self.assertGreater(len(spray), 200)
        self.assertEqual({held_templates.state(p)[0] for p in spray}, {held_templates.UNJUDGED})

    def test_a_newer_release_does_not_let_them_go(self):
        with mock.patch.object(template_index, 'release', return_value='v99.0.0'):
            for path in KEYS:
                self.assertEqual(held_templates.state(path), (held_templates.UNJUDGED, held_templates.KEY_WHY), path)

    def test_no_pass_by_tag_holds_one(self):
        said, tags = held_templates.reviewed(False), set(held_templates.sweep_tags([], ['info', 'low', 'medium', 'high', 'critical'], True, True))
        # an older Sentinel picks by tag from the read-only set
        older = {path for path, own in held_templates._approved(True, True).items() if own & tags}
        self.assertTrue(older)
        self.assertFalse(older & set(KEYS))
        for path in KEYS:
            self.assertIn(path, said['leave_out'])
            self.assertIn(template_index.entry_for(path)['sha256'][:16], said['leave_out'])

    def test_the_templates_that_only_read_the_page_still_run(self):
        for path in ONLY_READ:
            self.assertEqual(outside_checks.owner_hold(relative=path), '', path)


class SentNowhereTests(Base):
    def test_no_run_of_one_leaves_the_server(self):
        for path in KEYS:
            with mock.patch.object(dispatch, 'dispatch_many', side_effect=lambda *_a, **_kw: (row for row in ())) as sent, mock.patch.object(dispatch, 'scanner_or_local', return_value=True), \
                    mock.patch('agentapi.sentinel_broker.installed_check_scanner', return_value=True), mock.patch.object(ai_checks, 'builtin_in_use', return_value=True):
                templategen.run_template(templategen.INSTALLED_PREFIX + path, ['www.example.com'], project=self.project)
            sent.assert_not_called()


class LeakIsStillFoundTests(StageBase):
    def test_the_secrets_scan_has_a_rule_for_each(self):
        rules = set(re.findall(r'\S+', RULES.read_text(encoding='utf-8')))
        self.assertLessEqual(set(KEYS.values()), rules | {rule['id'] for rule in secret_rules.BUILTIN_RULES})
        self.assertEqual([r for r in rules if re.search('stackhawk|zenscrape|zenserp', r)], [])  # Kingfisher has its own now: the built-in rule can go

    def test_a_found_key_is_a_finding_without_being_tried(self):
        found = [{'rule_id': rule, 'url': f'https://{HOST}/static/app.js', 'secret': value, 'line': n, 'validation': {'outcome': 'not_attempted'}}
                 for n, (rule, value) in enumerate(VALUES.items(), 1)]
        with mock.patch('cveFeed.secrets_validation.plan', return_value=(False, [])), \
                FakeScanner(kinds=['secrets_scan'], responders={'secrets_scan': self.responder(findings=found)}) as fake:
            secrets_scan.run_for_scan(self.scan.id)
        self.assertFalse(fake.served[0]['target']['validate'])
        self.assertEqual({rule for row in SecretFinding.objects.all() for rule in row.rule_ids}, set(VALUES))
        self.assertEqual(SecretOccurrence.objects.filter(retired_at__isnull=True).count(), len(VALUES))
        self.assertFalse(SecretFinding.objects.filter(validated_at__isnull=False).exists())
        self.assertEqual(set(SecretFinding.objects.filter(kind__in=('stackhawk-api-key', 'zenscrape-zenserp-api-key')).values_list('klass', 'severity')), {('S', 3)})

    def test_a_built_in_rule_never_counts_as_validated(self):
        """Also when the pass validates and a Sentinel says it did: only Kingfisher's own rules have a reviewed validator."""
        found = [{'rule_id': rule, 'url': f'https://{HOST}/static/app.js', 'secret': VALUES[rule], 'line': 1, 'validation': {'outcome': 'verified_active'}} for rule in (STACKHAWK, ZEN)]
        with FakeScanner(kinds=['secrets_scan'], responders={'secrets_scan': self.responder(findings=found)}) as fake:
            secrets_scan.run_for_scan(self.scan.id)
        self.assertTrue(fake.served[0]['target']['validate'])
        self.assertEqual(set(SecretFinding.objects.values_list('status', flat=True)), {'unverified'})


class RuleTests(SimpleTestCase):
    """What the script that makes the list of waiting templates sees in a text."""
    page = 'id: x\ninfo: {name: x}\nhttp:\n  - method: GET\n    path: ["{{BaseURL}}"]\n    extractors: [{type: regex, name: token, internal: true, regex: ["k_[a-z]+"]}]\n'

    def raw(self, line, host='https://api.example.com:443', more=''):
        return self.page + f'  - raw:\n      - |\n        @Host: {host}\n        GET {line} HTTP/1.1\n        Host: api.example.com\n{more}'

    def test_a_key_that_goes_to_another_company_is_seen_wherever_it_is_put(self):
        tries = held.script().tries_a_key
        for text in (self.raw('/me', more='        Authorization: Bearer {{token}}\n'), self.raw('/bot{{token}}/getMe'), self.raw('/me?key={{api_key}}'),
                     self.raw('/me', more="        Authorization: Basic {{base64('user:' + token)}}\n"),
                     self.page + '  - method: GET\n    path: ["https://api.example.com/v1/files?key={{google_api_key}}"]\n',
                     self.page + '  - method: GET\n    path: ["https://api.example.com/me"]\n    headers: {X-Api-Key: "{{token}}"}\n'):
            self.assertTrue(tries(text), text)

    def test_a_key_that_goes_back_to_the_host_or_no_key_is_not(self):
        tries = held.script().tries_a_key
        for text in (self.page, self.raw('/domain/{{Host}}'), self.page + '  - method: GET\n    path: ["{{BaseURL}}/a?token={{token}}"]\n',
                     self.raw('/a?token={{token}}', host='{{Hostname}}')):
            self.assertFalse(tries(text), text)

    def test_such_a_template_may_have_no_verdict(self):
        """A verdict says what a template does to the host. It must not release one that tries a key."""
        text, path = self.raw('/bot{{token}}/getMe'), K + 'x.yaml'
        index = {'templates': {path: {'sha256': 'a' * 64}}}
        self.assertEqual(held.script().unread({path: text}, index, {}), {path: ['a' * 16, 'unknown', 'key']})
        with self.assertRaises(SystemExit):
            held.script().unread({path: text}, index, {path: {'sha256': 'a' * 64, 'verdict': 'does not change'}})
