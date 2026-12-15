"""Name mappings in the shared check bank (cveFeed.alias_bank, cveFeed.check_bank): the export carries only this server's own accepted and
untouched mappings, public product names only; the import decides every mapping again against this server's own vocabulary, inventory and
catalog, never trusts it blindly, lets a person's and this server's own decisions win, is idempotent and expires queued questions; the build
keeps one mapping per product; and a file with alias lines is read by the import of a release that knows only detection records without an
error. No model is called."""
import gzip
import hashlib
import io
import json
import os
import tempfile
from unittest import mock

from django.core.management import call_command
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from cveFeed import alias_author, alias_bank, check_bank, correlation
from cveFeed.models import AIJob, CVEDetection, CVEEntry, ProductAlias
from tests.test_alias_matching import PRODUCT, SMTPD, Fixture, cve, mapping
from tests.test_check_bank_import import cve as nginx_cve, line as detection_line

MODEL = 'anthropic:claude-haiku-5-5'


def alias_line(product=PRODUCT, vendor='Microsoft', names=(SMTPD,), confidence=0.85, model=MODEL, **extra):
    return {'type': 'alias', 'vendor': vendor, 'product': product, 'product_hash': alias_author.product_hash(vendor, product),
            'aliases': [{'name': n, 'kind': 'service_banner', 'match': 'product_only'} for n in names], 'confidence': confidence,
            'model': model, 'prompt_version': alias_author.PROMPT_VERSION, 'written_at': '2026-12-10T00:00:00+00:00', **extra}


def write_file(path, lines):
    # a fixed gzip time: the same lines are the same bytes and sha256, as a published file is; a stamp of the current second made a
    # second write of the same file a new file whenever the two writes fell in different seconds (a slow CI shard)
    with io.TextIOWrapper(gzip.GzipFile(path, 'wb', mtime=0), encoding='utf-8') as f:
        f.write(json.dumps({'format': 1, 'kind': check_bank.KIND, 'generated_at': '2026-12-12T00:00:00+00:00'}) + '\n')
        for item in lines:
            f.write((item if isinstance(item, str) else json.dumps(item)) + '\n')
    with open(path, 'rb') as f:
        body = f.read()
    manifest = {'format': 1, 'kind': check_bank.KIND, 'count': len(lines), 'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest()}
    with open(path + '.manifest.json', 'w', encoding='utf-8') as f:
        json.dump(manifest, f)
    return manifest


class Base(Fixture, TestCase):
    def setUp(self):
        super().setUp()
        alias_author._CACHE.clear()
        self.addCleanup(alias_author._CACHE.clear)
        self.dir = tempfile.mkdtemp()

    def bank(self, lines, name='bank.jsonl.gz'):
        path = os.path.join(self.dir, name)
        return path, write_file(path, lines)

    def load(self, lines, name='bank.jsonl.gz', **kw):
        path, manifest = self.bank(lines, name)
        return check_bank.import_bank(path, manifest['sha256'], **kw)


class ExportTests(Base):
    def plant(self):
        own = mapping()
        mapping(product='Exchange Server Held Line', status='held')
        mapping(product='Exchange Server Refused Line', status='rejected')
        mapping(product='Exchange Server Disabled Line', enabled=False)
        ProductAlias.objects.filter(pk=mapping(product='Exchange Server Edited Line').pk).update(source='admin', edited_by='root')
        ProductAlias.objects.filter(pk=mapping(product='Exchange Server Approved Line').pk).update(edited_by='root')
        ProductAlias.objects.filter(pk=mapping(product='Exchange Server Bank Line').pk).update(source='bank', model='bank:' + MODEL)
        mapping(product='Exchange Server Private Line', names=('Bluefin Gateway',))  # a stored name with no public product word
        mapping(product='Exchange Server on mail.example.test', names=(SMTPD,))  # names this server's own host
        self.mail()
        return own

    def export(self, **kw):
        path = os.path.join(self.dir, 'export.jsonl.gz')
        return path, check_bank.export_bank(path, **kw)

    def test_only_own_accepted_untouched_mappings_with_public_names_leave(self):
        own = self.plant()
        path, manifest = self.export()
        lines = list(check_bank.read_lines(path))[1:]
        self.assertEqual(manifest['aliases'], 1, manifest)
        self.assertEqual(manifest['alias_skipped'].get('private_name'), 1, manifest)
        self.assertTrue(any(k.startswith('scrub:') for k in manifest['alias_skipped']), manifest)
        line, = lines
        self.assertEqual(line, {'type': 'alias', 'vendor': 'Microsoft', 'product': PRODUCT, 'product_hash': own.product_hash,
                                'aliases': [{'name': SMTPD, 'kind': 'service_banner', 'match': 'product_only'}], 'confidence': 0.85,
                                'model': 'fake:model', 'prompt_version': alias_author.PROMPT_VERSION, 'written_at': line['written_at']})
        with gzip.open(path, 'rt', encoding='utf-8') as f:
            text = f.read()
        for private in ('mail.example.test', '203.0.113.70', 'Bluefin', 'why', 'test', 'root'):
            self.assertNotIn(private, text.split('\n', 1)[1])
        self.assertEqual(manifest['alias_models'], {'fake:model': 1})

    def test_the_export_only_reads_and_can_leave_mappings_out(self):
        self.plant()
        with CaptureQueriesContext(connection) as ctx:
            self.export()
        writes = [q['sql'] for q in ctx.captured_queries if q['sql'].lstrip().upper().startswith(('INSERT', 'UPDATE', 'DELETE'))]
        self.assertEqual(writes, [])
        _path, manifest = self.export(aliases=False)
        self.assertEqual(manifest['aliases'], 0)
        out = io.StringIO()
        call_command('export_check_bank', out=os.path.join(self.dir, 'cmd.jsonl.gz'), stdout=out)
        self.assertIn('name mappings: 1, left out:', out.getvalue())


class ImportTests(Base):
    def setUp(self):
        super().setUp()
        self.exchange = cve()
        self.scan, _sub = self.mail()

    def test_an_accepted_bank_mapping_is_checked_again_stored_as_bank_and_matches(self):
        CVEEntry.objects.update(needs_recorrelation=False)
        counts = self.load([alias_line()])
        self.assertEqual((counts['aliases_accepted'], counts['done']), (1, True), counts)
        row = ProductAlias.objects.get()
        self.assertEqual((row.status, row.source, row.model, row.prompt_version), ('accepted', 'bank', 'bank:' + MODEL, alias_author.PROMPT_VERSION))
        self.assertEqual(row.hosts, 1)  # measured on this server's inventory, not taken from the file
        self.assertTrue(CVEEntry.objects.get(pk=self.exchange.pk).needs_recorrelation)
        match, = self.correlate(self.scan, self.exchange)
        self.assertEqual((match.evidence['name_mapping'], match.evidence['alias_id']), ('ai', row.pk))
        self.assertEqual(alias_bank.bank_aliases(), 1)
        summary = alias_author.settings_summary()
        self.assertEqual(summary['bank'], 1)
        self.assertIn('1 name mapping came from the shared bank', summary['line'])

    def test_a_name_this_scanner_cannot_report_or_of_another_vendor_is_refused_not_stored(self):
        CVEEntry.objects.create(cve_id='CVE-2099-72103', title='x', cvss=9.8, kev=True,
                                affected=[{'vendor': 'Microsoft', 'product': 'Exchange Server Other Line'}])
        counts = self.load([alias_line(names=(SMTPD, 'Exchange Cloud Relay Daemon')),
                            alias_line(product='Exchange Server Other Line', names=('nginx',))])
        self.assertEqual(counts['alias_refused'], 2, counts)
        self.assertFalse(ProductAlias.objects.exists())

    def test_a_mapping_wider_than_the_host_cap_is_held(self):
        with mock.patch.object(alias_author, 'MAX_HOSTS', 0):
            counts = self.load([alias_line()])
        self.assertEqual(counts['aliases_held'], 1, counts)
        row = ProductAlias.objects.get()
        self.assertEqual((row.status, row.source), ('held', 'bank'))
        self.assertIn('more than 0', row.reasons[0])
        self.assertEqual(self.correlate(self.scan, self.exchange), [])  # held: never read by the matcher

    def test_a_low_confidence_mapping_is_held(self):
        self.load([alias_line(confidence=0.4)])
        self.assertEqual(ProductAlias.objects.get().status, 'held')

    def test_a_product_no_cve_here_names_and_a_bad_or_unknown_line_are_skipped(self):
        counts = self.load([alias_line(product='Exchange Server Never Seen Line'), alias_line(product_hash='0' * 64),
                            alias_line(model='bank:' + MODEL), alias_line(names=()), {'type': 'firmware', 'name': 'later'}, 'not json'])
        self.assertEqual((counts['alias_unknown_product'], counts['alias_invalid'], counts['unknown_type'], counts['invalid']), (1, 3, 1, 1),
                         counts)
        self.assertFalse(ProductAlias.objects.exists())

    def test_a_person_and_this_servers_own_model_win(self):
        edited = mapping(names=('Outlook Web App',))
        ProductAlias.objects.filter(pk=edited.pk).update(source='admin', edited_by='root')
        other = mapping(product='Exchange Server Own Line', status='no_alias')
        CVEEntry.objects.create(cve_id='CVE-2099-72101', title='o', cvss=9.8, kev=True, affected=[{'vendor': 'Microsoft', 'product': other.product}])
        disabled = mapping(product='Exchange Server Disabled Line', enabled=False, status='queued')
        CVEEntry.objects.create(cve_id='CVE-2099-72102', title='d', cvss=9.8, kev=True, affected=[{'vendor': 'Microsoft', 'product': disabled.product}])
        counts = self.load([alias_line(), alias_line(product=other.product), alias_line(product=disabled.product)])
        self.assertEqual(counts['alias_local_wins'], 3, counts)
        self.assertEqual(ProductAlias.objects.get(pk=edited.pk).aliases[0]['name'], 'Outlook Web App')
        self.assertEqual(ProductAlias.objects.get(pk=other.pk).status, 'no_alias')
        self.assertEqual(ProductAlias.objects.filter(source='bank').count(), 0)

    def test_a_queued_question_is_filled_and_expired_and_the_author_skips_the_name(self):
        from tests import ai_queue
        ai_queue.configure('anthropic', model='fake-model')
        self.assertEqual(alias_author.run()['queued'], 1)
        job = AIJob.objects.get(kind=alias_author.KIND)
        counts = self.load([alias_line()])
        self.assertEqual((counts['aliases_accepted'], counts['questions_expired']), (1, 1), counts)
        job.refresh_from_db()
        self.assertEqual((job.status, job.error_category), ('expired', 'check_bank'))
        self.assertEqual(ProductAlias.objects.get().source, 'bank')
        self.assertIn(alias_author.product_hash('Microsoft', PRODUCT), alias_author.known_hashes())
        self.assertEqual(alias_author.run()['queued'], 0)

    def test_a_second_import_writes_nothing(self):
        self.load([alias_line()])
        before = list(ProductAlias.objects.values_list('id', 'updated_at'))
        self.assertEqual(self.load([alias_line()])['read'], 0)  # the same file: already read to the end
        counts = self.load([alias_line(), detection_line(nginx_cve(9701))], name='other.jsonl.gz')  # another file with the same mapping
        self.assertEqual((counts['alias_already'], counts['aliases_accepted']), (1, 0), counts)
        self.assertEqual(list(ProductAlias.objects.values_list('id', 'updated_at')), before)

    def test_the_run_is_time_boxed_and_resumes(self):
        others = []
        for n in range(3):
            product = f'Exchange Server Line {n}'
            CVEEntry.objects.create(cve_id=f'CVE-2099-7220{n}', title='l', cvss=9.8, kev=True, affected=[{'vendor': 'Microsoft', 'product': product}])
            others.append(alias_line(product=product))
        path, manifest = self.bank(others + [alias_line()])
        first = check_bank.import_bank(path, manifest['sha256'], seconds=0, batch=2)
        self.assertEqual((first['read'], first['done']), (2, False))
        rest = check_bank.import_bank(path, manifest['sha256'], batch=2)
        self.assertEqual((rest['read'], rest['done']), (2, True))
        self.assertEqual(first['aliases_accepted'] + rest['aliases_accepted'], 4)


class BuildTests(Base):
    def export(self, name, lines):
        path = os.path.join(self.dir, name)
        write_file(path, lines)
        return path

    def test_exports_merge_to_one_mapping_per_product_after_the_detection_records(self):
        entry = nginx_cve(9702)
        low = alias_line(confidence=0.7, model='openai:gpt-6-luna')
        high = alias_line(confidence=0.9, names=(SMTPD, 'Microsoft Exchange httpd'))
        tie_a, tie_b = alias_line(product='Exchange Server Tie', model='b:model'), alias_line(product='Exchange Server Tie', model='a:model')
        secret = alias_line(product='Exchange Server Secret', names=('Exchange tok_live_9f8e7d6c5b4a39281706f5e4d3c2b1a0',))
        first = self.export('one.jsonl.gz', [detection_line(entry), low, tie_a, {'type': 'alias', 'vendor': 'x'}])
        second = self.export('two.jsonl.gz', [high, tie_b, secret, {'type': 'firmware'}])
        out = os.path.join(self.dir, 'bank.jsonl.gz')
        manifest = check_bank.build_bank([first, second], out)
        self.assertEqual((manifest['count'], manifest['aliases']), (1, 2), manifest)
        merged = manifest['merged']
        self.assertEqual({k: merged[k] for k in ('read', 'alias_read', 'alias_invalid', 'alias_scrub', 'alias_duplicates', 'alias_conflicts',
                                                 'unknown_type')},
                         {'read': 1, 'alias_read': 6, 'alias_invalid': 1, 'alias_scrub': 1, 'alias_duplicates': 2, 'alias_conflicts': 1,
                          'unknown_type': 1})
        header, *lines = list(check_bank.read_lines(out))
        self.assertEqual(header['record_types'], ['detection', 'alias'])
        self.assertEqual(lines[0]['cve_id'], entry.cve_id)  # detection lines first, in the shape every older release reads
        by_product = {line['product']: line for line in lines[1:]}
        self.assertEqual(by_product[PRODUCT]['confidence'], 0.9)  # the higher confidence
        self.assertEqual(by_product['Exchange Server Tie']['model'], 'a:model')  # a tie: the lower model name, whatever the input order
        out2 = io.StringIO()
        call_command('build_detection_bank', first, second, out=os.path.join(self.dir, 'b2.jsonl.gz'), stdout=out2)
        self.assertIn('1 record(s), 2 name mapping(s)', out2.getvalue())

    def test_the_built_bank_imports_both_types(self):
        cve()
        self.mail()
        entry = nginx_cve(9703)
        out = os.path.join(self.dir, 'bank.jsonl.gz')
        check_bank.build_bank([self.export('one.jsonl.gz', [detection_line(entry), alias_line()])], out)
        counts = check_bank.import_bank(out, check_bank.verify_file(out)['sha256'])
        self.assertEqual((counts['written'], counts['aliases_accepted']), (1, 1), counts)


class OlderReleaseTests(Base):
    """A server on a release that knows only detection records (v1.5.4: ``check_bank.clean_line`` on every line, no ``type``) reads a file
    with alias lines: each alias line is counted invalid, the detection records are imported, and nothing raises."""

    def test_an_alias_line_is_invalid_to_the_detection_reader(self):
        self.assertEqual(check_bank.clean_line(alias_line()), (None, 'invalid'))
        self.assertNotIn('cve_id', alias_line())
        self.assertNotIn('source', alias_line())

    def test_a_detection_only_import_of_a_mixed_file_imports_the_records_and_skips_the_mappings(self):
        cve()
        self.mail()
        entry = nginx_cve(9704)
        path, manifest = self.bank([alias_line(), detection_line(entry), alias_line(product='Exchange Server Other')])
        with mock.patch.object(check_bank, 'record_type', return_value=check_bank.DETECTION):  # the older reader: every line a detection
            counts = check_bank.import_bank(path, manifest['sha256'])
        self.assertEqual((counts['written'], counts['invalid'], counts['done']), (1, 2, True), counts)
        self.assertTrue(CVEDetection.objects.filter(cve_entry=entry, ai_model__startswith='bank:').exists())
        self.assertFalse(ProductAlias.objects.exists())
        correlation.ai_aliases_changed()
