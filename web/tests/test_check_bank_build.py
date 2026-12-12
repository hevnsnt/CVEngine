"""The check bank's build (several servers' exports merged, no database), the CVE page note and the Settings count with its saving."""
import gzip
import io
import json
import os
import tempfile
from decimal import Decimal
from pathlib import Path
from unittest import mock

from django.core.management import call_command
from django.test import TestCase
from django.utils import timezone

from cveFeed import check_bank, cve_explorer, detection, detection_author
from cveFeed.models import AIPriceRate, AIUsage, CVEDetection, CVEEntry
from tests.test_check_bank_import import STRATEGY, cve, line, write_bank

ROOT = Path(__file__).resolve().parents[2]


class CheckBankBuildTests(TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.a, self.b = cve(9500), cve(9501)

    def export(self, name, lines):
        path = os.path.join(self.dir, name)
        write_bank(path, lines)
        return path

    def test_two_exports_merge_to_one_record_per_cve(self):
        older = dict(line(self.a, schema=2), written_at='2026-11-01T00:00:00+00:00')
        newer = dict(line(self.a, strategy=dict(STRATEGY, summary='the newer write')), written_at='2026-12-01T00:00:00+00:00')
        first = self.export('one.jsonl.gz', [older, line(self.b)])
        second = self.export('two.jsonl.gz', [newer, line(self.b, strategy={'safety': 'destructive', 'remote_checks': []}),
                                               line(self.b, strategy=dict(STRATEGY, remediation='rotate tok_live_9f8e7d6c5b4a39281706f5e4d3c2b1a0'))])
        out = os.path.join(self.dir, 'bank.jsonl.gz')
        manifest = check_bank.build_bank([first, second], out)
        self.assertEqual(manifest['count'], 2)
        self.assertEqual({k: manifest['merged'][k] for k in ('inputs', 'read', 'invalid', 'scrub', 'duplicates', 'conflicts')},
                         {'inputs': 2, 'read': 5, 'invalid': 1, 'scrub': 1, 'duplicates': 1, 'conflicts': 1})
        lines = {item['cve_id']: item for item in list(check_bank.read_lines(out))[1:]}
        self.assertEqual(lines[self.a.cve_id]['strategy']['summary'], 'the newer write')  # the higher schema, then the newer write
        self.assertEqual(check_bank.verify_file(out)['sha256'], manifest['sha256'])

    def test_the_built_bank_imports(self):
        with mock.patch.object(detection, 'installed_template_ids', return_value=[]):
            detection_author.author_rules()
        out = os.path.join(self.dir, 'bank.jsonl.gz')
        check_bank.build_bank([self.export('one.jsonl.gz', [line(self.a), line(self.b)])], out)
        self.assertEqual(check_bank.import_bank(out, check_bank.verify_file(out)['sha256'])['written'], 2)

    def test_an_export_that_does_not_match_its_manifest_stops_the_build(self):
        path = self.export('one.jsonl.gz', [line(self.a)])
        with open(path, 'ab') as f:
            f.write(b'x')
        with self.assertRaises(Exception):
            call_command('build_detection_bank', path, out=os.path.join(self.dir, 'bank.jsonl.gz'), stdout=io.StringIO())

    def test_the_command_reports_the_merge(self):
        out = io.StringIO()
        call_command('build_detection_bank', self.export('one.jsonl.gz', [line(self.a)]), out=os.path.join(self.dir, 'b.jsonl.gz'), stdout=out)
        self.assertIn('1 record(s)', out.getvalue())

    def test_the_workflow_is_by_hand_and_publishes_only_when_asked(self):
        text = (ROOT / '.github' / 'workflows' / 'detection-bank.yml').read_text()
        self.assertNotIn('schedule:', text)
        self.assertIn('workflow_dispatch:', text)
        steps = text.split('\n      - ')
        for needle in ('actions/attest-build-provenance', 'gh release upload', 'gh release create'):
            step = next(s for s in steps if needle in s)
            self.assertIn('if: inputs.publish', step, needle)


class CheckBankShownTests(TestCase):
    def setUp(self):
        self.entry = cve(9600)
        with mock.patch.object(detection, 'installed_template_ids', return_value=[]):
            detection_author.author_rules()

    def test_the_cve_page_says_a_bank_record_was_checked_on_import(self):
        self.assertNotIn('written_by', cve_explorer.coverage(self.entry, 0))
        CVEDetection.objects.filter(cve_entry=self.entry).update(source='ai', ai_model='bank:' + 'anthropic:claude-haiku-5-5')
        self.assertEqual(cve_explorer.coverage(self.entry, 0)['written_by'], 'Written by AI on a shared bank, checked on import.')
        CVEDetection.objects.filter(cve_entry=self.entry).update(ai_model='openai:gpt-6-luna')
        self.assertNotIn('written_by', cve_explorer.coverage(self.entry, 0))
        js = (ROOT / 'web' / 'static' / 'cve' / 'explorer.js').read_text()
        self.assertIn('c.written_by', js)

    def test_the_saving_is_priced_from_this_servers_own_answers_or_not_shown(self):
        self.assertIsNone(check_bank.saving_usd(100))  # no answer and no price: no made-up figure
        for _ in range(4):
            AIUsage.objects.create(provider='openai', model='gpt-6-luna', stage='cve_detection', status='succeeded', input_tokens=1500,
                                   output_tokens=500, started_at=timezone.now())
        self.assertIsNone(check_bank.saving_usd(100))  # answers, but no price entered
        AIPriceRate.objects.create(provider='openai', model='gpt-6-luna', input_per_million_usd=Decimal('0.2'),
                                   output_per_million_usd=Decimal('1.0'), source_url='https://example.org/prices', as_of=timezone.now().date())
        # one answer: 1500 x 0.2 + 500 x 1.0 per million = $0.0008; 100 records save $0.08
        self.assertEqual(check_bank.saving_usd(100), '0.08')
        self.assertIsNone(check_bank.saving_usd(0))

    def test_settings_shows_the_bank_count(self):
        CVEDetection.objects.filter(cve_entry=self.entry).update(source='ai', ai_model='bank:openai:gpt-6-luna')
        self.assertEqual(detection_author.progress()['bank'], 1)
        js = (ROOT / 'web' / 'static' / 'cve' / 'settings.js').read_text()
        self.assertIn('came from the shared check bank and were checked on import', js)
        self.assertIn('gp.bank_saving_usd', js)
