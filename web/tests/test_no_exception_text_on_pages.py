"""The text of an unexpected exception (a path of this server, an address, Python's own words) never goes on a page: the page gets a fixed line with a diagnostic
id and the worker log gets the detail. The messages cvENGINE writes itself are shown as they are. The same for
a WordPress scan: test_wpscan_outcomes and test_wordpress."""
from unittest import mock

import yaml
from django.test import SimpleTestCase

from cveFeed import cve_explorer, safeyaml, templategen
from cveFeed.models import CVEEntry, GeneratedTemplate
from tests.test_cve_explorer import API, ExplorerBase
from tests.test_template_validation import AGREE, FIXTURE_REPLY, Base
from tests.test_tenancy import client_for

SECRET_PATH = '/srv/cvengine/private/generated'


class YamlProblemTests(SimpleTestCase):
    def reason(self, text):
        ok, reason = templategen.static_check(text)
        self.assertFalse(ok)
        return reason

    def test_it_names_the_place_and_the_parsers_phrase_and_quotes_no_line(self):
        reason = self.reason('id: x\ninfo:\n  name: a: b-private-text\n')
        self.assertEqual(reason, 'invalid YAML at line 3, column 10: mapping values are not allowed here')

    def test_an_anchor_a_bad_character_and_a_value_that_is_none(self):
        self.assertIn('anchors and aliases are not allowed in a template', self.reason('a: &x 1\n'))
        self.assertEqual(self.reason('id: "\x01"\n'), 'invalid YAML: it holds a character YAML does not allow')
        with self.assertLogs('cveFeed.safeyaml', 'INFO') as logged:
            reason = self.reason('id: x\ndate: 2026-13-45\n')
        self.assertEqual(reason, 'invalid YAML: a value cannot be read, such as a date that does not exist (put it in quotes)')
        self.assertIn('ValueError', logged.output[0])

    def test_pythons_own_words_are_not_in_the_message(self):
        error = safeyaml.unbuildable(ValueError(f'could not open {SECRET_PATH}'))
        self.assertIsInstance(error, yaml.YAMLError)
        self.assertNotIn(SECRET_PATH, str(error))


class DraftReasonTests(Base):
    def shown(self):
        return cve_explorer.coverage(CVEEntry.objects.get(pk=self.cve.pk), 0)['drafted']['reason']

    def test_a_disk_error_while_saving_a_check_shows_no_path(self):
        self.draft()
        self.run_validator()
        self.answer('fixture', FIXTURE_REPLY)
        with mock.patch.object(templategen, 'save_template_file', side_effect=PermissionError(13, 'Permission denied', SECRET_PATH)), \
                self.assertLogs('cveFeed.activity', 'WARNING') as logged:
            self.answer('critique', AGREE)
        reason = self.shown()
        self.assertIn('Saving the validated check for CVE-2099-1234 failed (PermissionError)', reason)
        self.assertNotIn(SECRET_PATH, reason + GeneratedTemplate.objects.get().validation_output)
        self.assertIn(SECRET_PATH, '\n'.join(logged.output))

    def test_a_question_that_cannot_be_queued_shows_no_exception_text(self):
        self.draft()
        with mock.patch('cveFeed.ai_jobs.enqueue', side_effect=ValueError(f'odd {SECRET_PATH}')), self.assertLogs('cveFeed.activity', 'WARNING') as logged:
            self.run_validator()
        self.assertIn('Queueing the AI question for CVE-2099-1234 failed (ValueError)', self.shown())
        self.assertNotIn(SECRET_PATH, self.shown())
        self.assertIn(SECRET_PATH, '\n'.join(logged.output))
        self.assertEqual(GeneratedTemplate.objects.get().status, 'draft')  # tried again later, as before


class ExplorerPageTests(ExplorerBase):
    def test_the_cve_page_shows_where_a_refused_check_is_not_yaml(self):
        ok, why = templategen.static_check('id: x\ninfo:\n  name: a: b-private-text\n')
        self.assertFalse(ok)
        GeneratedTemplate.objects.create(cve_entry=self.php, yaml='x', status='invalid', validation_reason=f'static check: {why}')
        body = client_for(self.admin).get(f'{API}/CVE-2024-4577')
        self.assertEqual(body.json()['coverage']['drafted']['reason'], 'static check: invalid YAML at line 3, column 10: mapping values are not allowed here')
        self.assertNotIn('b-private-text', body.content.decode())
