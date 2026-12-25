"""The third lock of secret validation (docs/SECRETS-PLAN.md 5.2): only reviewed validators run, and only while each one is the text a person
reviewed. The hashes in ``cveFeed/data/secrets_validation_allowlist.json`` are recomputed here from the attested rule bundle of every reviewed
Kingfisher version, which CI downloads and verifies (``.github/workflows/build-pr.yml``) into ``CVENGINE_KINGFISHER_RULES/<version>/generated/rules``."""
import os
import re
from pathlib import Path

from unittest import mock

from django.test import SimpleTestCase

from cveFeed import secrets_catalog, secrets_validation


def rules_dir():
    path = os.environ.get('CVENGINE_KINGFISHER_RULES', '')
    return Path(path) if path else None


class AllowListShapeTests(SimpleTestCase):
    def test_the_list_is_identity_only_and_pinned(self):
        data = secrets_validation.allowlist()
        self.assertTrue(data['kingfisher_versions'])
        for version, bundle in data['kingfisher_versions'].items():
            self.assertRegex(version, r'^\d+\.\d+\.\d+$')
            self.assertRegex(bundle, r'^[0-9a-f]{64}$', version)
        self.assertEqual(set(data['reviewed_changes']) - set(data['kingfisher_versions']), set(), 'a change note names a reviewed version')
        self.assertEqual(set(data['rules']), set(data['reviewed']), 'every rule on the list says what its validator calls')
        for rule_id, digests in data['rules'].items():
            self.assertTrue(secrets_catalog.rule_id_ok(rule_id), rule_id)
            self.assertEqual(set(digests), set(data['kingfisher_versions']), f'{rule_id}: one hash for each reviewed version')
            for version, digest in digests.items():
                self.assertRegex(digest, r'^[0-9a-f]{64}$', (version, rule_id))
            self.assertTrue(secrets_catalog.classify(rule_id).catalogued, rule_id)
        self.assertLessEqual(len(secrets_validation.rule_ids()), 20)  # the contract's validate_rules bound

    def test_the_block_reader(self):
        text = ('- name: A\n  id: betterleaks.a\n  pattern: x\n  validation:\n    type: Http\n    content:\n      url: https://example.com/\n'
                '- name: B\n  id: betterleaks.b\n  pattern: y\n')
        self.assertEqual(secrets_validation.validator_block(text, 'betterleaks.a'),
                         '  validation:\n    type: Http\n    content:\n      url: https://example.com/\n')
        self.assertEqual(secrets_validation.validator_block(text, 'betterleaks.b'), '')
        self.assertIsNone(secrets_validation.validator_block(text, 'betterleaks.c'))


class VersionTests(SimpleTestCase):
    """Which Kingfisher a validating task names, and whether a result ran it: several reviewed versions are accepted at once, so a built-in
    scanner that has not updated yet keeps validating, and any other version detects only."""

    def setUp(self):
        self.versions = secrets_validation.reviewed_versions()

    def test_more_than_one_version_is_reviewed_oldest_first(self):
        self.assertGreaterEqual(len(self.versions), 2)
        self.assertIn('2.19.1', self.versions)  # Sentinels before the 2.20.0 bump keep validating
        self.assertIn('2.20.0', self.versions)  # and those before the 2.25.0 bump
        self.assertIn(secrets_validation.pinned_version(), self.versions, 'the pinned Sentinel would detect only: review its Kingfisher first')
        self.assertEqual(self.versions, sorted(self.versions, key=lambda v: tuple(map(int, v.split('.')))))

    def test_the_version_the_built_in_scanner_reports_is_named_when_it_was_reviewed(self):
        for version in self.versions:
            self.assertEqual(secrets_validation.validate_version(version), version)
            self.assertEqual(secrets_validation.validate_version(f'kingfisher {version}'), version)

    def test_an_unreviewed_or_unknown_version_falls_back_to_a_reviewed_one(self):
        with mock.patch.object(secrets_validation, 'pinned_version', return_value=self.versions[0]):
            self.assertEqual(secrets_validation.validate_version('9.9.9'), self.versions[0])
            self.assertEqual(secrets_validation.validate_version(''), self.versions[0])
        with mock.patch.object(secrets_validation, 'pinned_version', return_value='9.9.9'):
            self.assertEqual(secrets_validation.validate_version('1.0.0'), self.versions[-1])

    def test_the_built_in_scanners_report_is_read_from_its_tool_versions(self):
        agent = mock.Mock(info={'tool_versions': {'kingfisher': self.versions[0], 'nuclei': '3.11.1'}})
        with mock.patch('agentapi.builtin_scanner.builtin_agent', return_value=agent):
            self.assertEqual(secrets_validation.builtin_reported_version(), self.versions[0])
            self.assertEqual(secrets_validation.target_fields(True)['validate_kingfisher'], self.versions[0])
        for info in ({}, {'tool_versions': None}, {'tool_versions': {'nuclei': '3.11.1'}}, {'tool_versions': ['kingfisher']}):
            with mock.patch('agentapi.builtin_scanner.builtin_agent', return_value=mock.Mock(info=info)):
                self.assertEqual(secrets_validation.builtin_reported_version(), '', info)
        with mock.patch('agentapi.builtin_scanner.builtin_agent', return_value=None):
            self.assertEqual(secrets_validation.builtin_reported_version(), '')
        self.assertEqual(secrets_validation.target_fields(False)['validate_kingfisher'], None)

    def test_a_result_keeps_its_outcomes_only_from_a_reviewed_version(self):
        """A Sentinel validates on the version the task names or on its own image's pin, so any reviewed version's outcomes are kept, and only
        those."""
        for version in self.versions:
            target = {'validate': True, 'validate_kingfisher': version}
            self.assertTrue(secrets_validation.ran_reviewed_version(target, {'stats': {'kingfisher_version': version}}))
            self.assertFalse(secrets_validation.ran_reviewed_version(target, {'stats': {'kingfisher_version': '9.9.9'}}))
            self.assertFalse(secrets_validation.ran_reviewed_version(target, {'stats': {}}))
            self.assertFalse(secrets_validation.ran_reviewed_version(target, {}))
        old, new = self.versions[0], self.versions[-1]
        self.assertTrue(secrets_validation.ran_reviewed_version({'validate_kingfisher': old}, {'stats': {'kingfisher_version': new}}))
        self.assertFalse(secrets_validation.ran_reviewed_version({'validate_kingfisher': '9.9.9'}, {'stats': {'kingfisher_version': '9.9.9'}}))


class PinnedBundleTests(SimpleTestCase):
    def setUp(self):
        root = rules_dir()
        if root is None:
            if os.environ.get('CI'):
                self.fail('CVENGINE_KINGFISHER_RULES is not set: the CI step that downloads the reviewed rule bundles did not run')
            self.skipTest('the reviewed Kingfisher rule bundles are downloaded by CI (CVENGINE_KINGFISHER_RULES)')
        self.texts = {}
        for version in secrets_validation.reviewed_versions():
            folder = root / version / 'generated' / 'rules'
            files = sorted(folder.glob('*.yml'))
            self.assertTrue(files, f'no rule files for Kingfisher {version} under {folder}')
            self.texts[version] = ''.join(p.read_text() for p in files)

    def test_every_allow_listed_validator_is_the_one_that_was_reviewed(self):
        """A changed validator leaves the list until a person reads it again. Each reviewed version has its own hash of the block: add one only after
        reviewing the block in that version's bundle."""
        for version, text in self.texts.items():
            for rule_id, digests in secrets_validation.allowlist()['rules'].items():
                self.assertEqual(secrets_validation.validator_hash(text, rule_id), digests[version],
                                 f'{rule_id}: its validator differs in the Kingfisher {version} bundle; review it before allowing it again')

    def test_the_reviewed_validators_only_read(self):
        """No write method, and no POST except Slack's identity endpoint (the rule for the list)."""
        for version, text in self.texts.items():
            for rule_id in secrets_validation.allowlist()['rules']:
                block = secrets_validation.validator_block(text, rule_id)
                source = block.split('expression:')[0]
                self.assertFalse(re.search(r'http\.(put|patch|delete)\b', source), (version, rule_id))
                for url in re.findall(r'http\.post\("([^"]+)"', source):
                    self.assertEqual(url, 'https://slack.com/api/auth.test', (version, rule_id))
                self.assertNotIn('allow_internal_ips', block, (version, rule_id))

    def test_the_helpers_have_no_validator_of_their_own(self):
        for version, text in self.texts.items():
            for rule_id in secrets_validation.allowlist().get('helpers') or ():
                self.assertEqual(secrets_validation.validator_block(text, rule_id), '', (version, rule_id))

    def test_every_bundle_rule_maps_and_the_vendored_id_list_is_current(self):
        """The vendored list holds every rule ID of every reviewed bundle, so the catalog maps each one whichever reviewed version found it."""
        ids = sorted({i for text in self.texts.values() for i in re.findall(r'^  id: (\S+)$', text, re.M)})
        vendored = (Path(__file__).with_name('fixtures') / 'kingfisher_rule_ids.txt').read_text().split()
        self.assertEqual(ids, sorted(vendored), 'refresh tests/fixtures/kingfisher_rule_ids.txt from the reviewed bundles')
