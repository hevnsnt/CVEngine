import os
import unittest
from unittest import mock

from django.test import SimpleTestCase

from cvengine import discovery_events
from cvengine.discovery_events import DEFAULT_MODE, MODES, trufflehog_enabled


class ModesTests(unittest.TestCase):
    """What each discovery mode asks the scanner to run (the server's own table, handed to a Sentinel in the task target)."""

    def test_standard_is_the_default_with_the_web_preset_and_the_named_extras(self):
        self.assertEqual(DEFAULT_MODE, 'standard')
        self.assertEqual(MODES['standard']['presets'], ('subdomain-enum', 'web', 'web-screenshots'))  # screenshots in the default mode
        self.assertEqual(MODES['standard']['args'], ['--force'])  # no required "safe" flag: it would drop dnsbrute
        for module in ('dnsbrute', 'waf_bypass', 'trufflehog', 'git_clone', 'gitdumper', 'docker_pull', 'dockerhub', 'fingerprintx'):
            self.assertIn(module, MODES['standard']['modules'], module)
        # the presets' modules that are not flagged safe stay out by name
        self.assertEqual(set(MODES['standard']['exclude']), {'dnsbrute_mutations', 'iis_shortnames', 'ipneighbor', 'webbrute_shortnames', 'js_unpacker'})

    def test_deep_uses_the_kitchen_sink_preset(self):
        self.assertEqual(MODES['deep']['presets'], ('kitchen-sink',))
        self.assertEqual(MODES['deep']['args'], ['--force'])  # no required-flag filter: every module of the preset may run
        self.assertEqual(MODES['deep']['modules'], ('waf_bypass', 'trufflehog', 'fingerprintx'))

    def test_passive_only_asks_public_sources(self):
        self.assertEqual(MODES['passive']['presets'], ('subdomain-enum',))
        self.assertEqual(MODES['passive']['args'], ['-rf', 'passive'])
        self.assertNotIn('--force', MODES['passive']['args'])

    def test_there_are_exactly_three_modes(self):
        self.assertEqual(sorted(MODES), ['deep', 'passive', 'standard'])


class TrufflehogGateTests(SimpleTestCase):
    """The secret-verifying module runs by default; an operator turns it off with CVENGINE_BBOT_TRUFFLEHOG=0, and a project with a bug bounty
    engagement never gets it. The server decides; the task target tells the Sentinel."""

    def test_only_the_usual_false_words_turn_it_off(self):
        for value, expected in (('1', True), ('true', True), ('ON', True), ('', True), ('0', False), ('no', False), ('OFF', False), ('false', False)):
            with mock.patch.dict('os.environ', {'CVENGINE_BBOT_TRUFFLEHOG': value}):
                self.assertEqual(trufflehog_enabled(), expected, value)

    def test_on_by_default(self):
        with mock.patch.dict('os.environ', {}, clear=False):
            os.environ.pop('CVENGINE_BBOT_TRUFFLEHOG', None)
            self.assertTrue(trufflehog_enabled())
            self.assertTrue(discovery_events.trufflehog_allowed())

    def test_allowed_when_enabled_and_no_project(self):
        with mock.patch.dict('os.environ', {'CVENGINE_BBOT_TRUFFLEHOG': 'yes'}):
            self.assertTrue(discovery_events.trufflehog_allowed())


if __name__ == '__main__':
    unittest.main()
