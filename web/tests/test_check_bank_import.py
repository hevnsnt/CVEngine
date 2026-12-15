"""The check bank import (cveFeed.check_bank): nothing in a bank file is trusted, a record written here always wins, a changed CVE is not
filled, nothing of this server is taken in, a second run writes nothing, a run stops on time and resumes, and the model is not asked again
for a record the bank filled."""
import copy
import gzip
import hashlib
import io
import json
import os
import tempfile
from unittest import mock

from django.core.cache import cache
from django.core.management import call_command
from django.test import TestCase
from django.utils import timezone

from cveFeed import check_bank, detection, detection_author
from cveFeed.models import AIJob, CVEDetection, CVEEntry
from dashboard.models import Org, Project
from startScan.models import Subdomain
from targetApp.models import Domain

NGINX = [{'vendor': 'f5', 'product': 'nginx', 'package': 'nginx', 'ranges': [{'introduced': '1.0.0', 'fixed': '1.20.0'}]}]
VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
MODEL = 'anthropic:claude-sonnet-5-5'
HOST = 'vpn.acme-internal.example.com'
CHECK = {'id': 'ai-login-page', 'kind': 'http_probe', 'description': 'the login page names the build',
         'params': {'method': 'GET', 'path': '/login', 'expect_status': [200], 'expect_contains': 'nginx'}, 'confidence': 'medium'}
STRATEGY = {'safety': 'read_only', 'summary': 'a flaw in the login page', 'identify': 'the version shows on the login page',
            'remote_checks': [CHECK], 'confirm_steps': ['read the build number on the login page']}


def cve(number, **fields):
    return CVEEntry.objects.create(cve_id=f'CVE-2099-{number}', title=f'title {number}', affected=NGINX, published_at=timezone.now(), cvss=9.8,
                                   kev=True, cvss_vector=VECTOR, original_description=f'public text {number}', **fields)


def line(entry, strategy=None, model=MODEL, schema=detection.SCHEMA_VERSION, digest=None):
    return {'cve_id': entry.cve_id, 'source': 'ai', 'model': model, 'schema_version': schema,
            'content_hash': digest or check_bank.content_hash(entry), 'written_at': '2026-12-01T00:00:00+00:00',
            'strategy': copy.deepcopy(strategy or STRATEGY)}


def write_bank(path, lines):
    # a fixed gzip time: the same lines are the same bytes and sha256, as a published file is; a stamp of the current second made a
    # second write of the same file a new file whenever the two writes fell in different seconds (a slow CI shard)
    with io.TextIOWrapper(gzip.GzipFile(path, 'wb', mtime=0), encoding='utf-8') as f:
        f.write(json.dumps({'format': 1, 'kind': check_bank.KIND, 'generated_at': '2026-12-01T00:00:00+00:00'}) + '\n')
        for item in lines:
            f.write((item if isinstance(item, str) else json.dumps(item)) + '\n')
    with open(path, 'rb') as f:
        body = f.read()
    manifest = {'format': 1, 'kind': check_bank.KIND, 'count': len(lines), 'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest()}
    with open(path + '.manifest.json', 'w', encoding='utf-8') as f:
        json.dump(manifest, f)
    return manifest, body


class FakeResponse:
    def __init__(self, body, status=200):
        self.body, self.status = body, status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def raise_for_status(self):
        if self.status >= 400:
            raise OSError(f'HTTP {self.status}')

    def iter_content(self, size):
        for i in range(0, len(self.body), size):
            yield self.body[i:i + size]


class FakeSession:
    def __init__(self, files):
        self.files, self.calls = files, []

    def get(self, url, stream=False, timeout=None):
        self.calls.append(url)
        return FakeResponse(self.files[url]) if url in self.files else FakeResponse(b'', 404)


class CheckBankImportTests(TestCase):
    def setUp(self):
        cache.delete('cvengine:check-bank-failed')
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, 'detection-bank.jsonl.gz')
        self.cves = [cve(9200 + i) for i in range(6)]
        with mock.patch.object(detection, 'installed_template_ids', return_value=[]):
            detection_author.author_rules()

    def run_import(self, lines, **kw):
        manifest, _ = write_bank(self.path, lines)
        return check_bank.import_bank(self.path, manifest['sha256'], **kw)

    def record(self, entry):
        return CVEDetection.objects.get(cve_entry=entry)

    def test_a_clean_line_fills_a_rules_record_and_is_marked_from_the_bank(self):
        entry = self.cves[0]
        counts = self.run_import([line(entry)])
        self.assertEqual((counts['written'], counts['done']), (1, True))
        row = self.record(entry)
        self.assertEqual((row.source, row.ai_model), ('ai', 'bank:' + MODEL))
        self.assertIsNotNone(row.ai_attempted_at)
        self.assertEqual(row.ai_input_hash, detection_author.input_hash(entry))
        self.assertIsNone(row.rules_at)  # the next rules pass merges this server's own rules checks
        self.assertIn('validation', row.strategy)  # computed here, never taken from the file
        self.assertTrue(row.strategy['remote_checks'][0].get('how'))

    def test_a_cve_with_no_record_gets_one(self):
        entry = cve(9300)
        self.assertEqual(self.run_import([line(entry)])['written'], 1)
        self.assertEqual(self.record(entry).ai_model, 'bank:' + MODEL)

    def test_a_bad_record_is_dropped(self):
        bad = [line(self.cves[0], strategy={'safety': 'destructive', 'remote_checks': [CHECK]}),
               line(self.cves[1], strategy={'remote_checks': [{'id': 'x', 'kind': 'shell', 'params': {'cmd': 'rm -rf /'}}]}),
               line(self.cves[2], model='bank:laundered'),
               {**line(self.cves[3]), 'source': 'manual'},
               'not json at all']
        counts = self.run_import(bad)
        self.assertEqual((counts['invalid'], counts['written']), (5, 0))
        for entry in self.cves[:4]:
            self.assertEqual(self.record(entry).source, 'rules')

    def test_a_check_outside_the_allowlist_is_dropped_and_the_rest_stands(self):
        post = dict(CHECK, id='ai-post', params=dict(CHECK['params'], method='POST'))
        self.run_import([line(self.cves[0], strategy=dict(STRATEGY, remote_checks=[CHECK, post]))])
        ids = [c['id'] for c in self.record(self.cves[0]).strategy['remote_checks']]
        self.assertIn('ai-login-page', ids)
        self.assertNotIn('ai-post', ids)

    def test_a_local_record_wins(self):
        manual, own = self.cves[0], self.cves[1]
        CVEDetection.objects.filter(cve_entry=manual).update(source='manual', strategy={'identify': 'a person wrote this'})
        CVEDetection.objects.filter(cve_entry=own).update(source='ai', ai_model='openai:gpt-6-luna')
        counts = self.run_import([line(manual), line(own)])
        self.assertEqual((counts['local_wins'], counts['written']), (2, 0))
        self.assertEqual(self.record(manual).strategy, {'identify': 'a person wrote this'})
        self.assertEqual(self.record(own).ai_model, 'openai:gpt-6-luna')

    def test_a_model_record_of_unknown_origin_is_replaced(self):
        entry = self.cves[0]  # an older seed's model record: source ai, no model named
        CVEDetection.objects.filter(cve_entry=entry).update(source='ai', ai_model='')
        self.assertEqual(self.run_import([line(entry)])['written'], 1)
        self.assertEqual(self.record(entry).ai_model, 'bank:' + MODEL)

    def test_a_changed_cve_invalidates_the_line(self):
        entry = self.cves[0]
        stale = line(entry)
        CVEEntry.objects.filter(pk=entry.pk).update(original_description='the advisory was rewritten')
        counts = self.run_import([stale, line(self.cves[1], digest='0' * 64)])
        self.assertEqual((counts['changed'], counts['written']), (2, 0))
        self.assertEqual(self.record(entry).source, 'rules')

    def test_unknown_and_local_only_cves_are_not_filled(self):
        ghost = CVEEntry(cve_id='CVE-2099-9999', affected=NGINX, cvss_vector=VECTOR, original_description='x')
        local = cve(9301, local_only=True)
        counts = self.run_import([line(ghost), line(local)])
        self.assertEqual((counts['unknown_cve'], counts['local_only'], counts['written']), (1, 1, 0))

    def test_nothing_of_this_server_or_of_an_administrator_is_taken_in(self):
        now = timezone.now()
        project = Project.objects.create(name='Skunkworks Recon', slug='skunkworks-recon', insert_date=now,
                                         org=Org.objects.create(name='Initech Holdings', slug='initech-holdings'))
        domain = Domain.objects.create(name='acme-internal.example.com', project=project, insert_date=now)
        Subdomain.objects.create(name=HOST, target_domain=domain)
        named = line(self.cves[0], strategy=dict(STRATEGY, identify=f'seen on {HOST}'))
        noted = line(self.cves[1], strategy=dict(STRATEGY, revision_note='revised after the administrator said so'))
        counts = self.run_import([named, noted])
        self.assertEqual((counts['scrub'], counts['written']), (1, 1))
        self.assertEqual(self.record(self.cves[0]).source, 'rules')
        self.assertNotIn('revision_note', self.record(self.cves[1]).strategy)

    def test_a_second_import_writes_nothing(self):
        lines = [line(e) for e in self.cves[:3]]
        self.assertEqual(self.run_import(lines)['written'], 3)
        before = list(CVEDetection.objects.order_by('pk').values_list('pk', 'updated_at'))
        again = check_bank.import_bank(self.path, check_bank.verify_file(self.path)['sha256'])
        self.assertEqual((again['read'], again['written']), (0, 0))  # the cursor says the file was read
        check_bank._set(check_bank.LANE_LINE, 0)
        again = check_bank.import_bank(self.path, check_bank.verify_file(self.path)['sha256'])
        self.assertEqual((again['already'], again['written']), (3, 0))
        self.assertEqual(list(CVEDetection.objects.order_by('pk').values_list('pk', 'updated_at')), before)

    def test_a_newer_schema_replaces_an_older_bank_record(self):
        entry = self.cves[0]
        self.run_import([line(entry, schema=2)])
        self.assertEqual(self.record(entry).schema_version, 2)
        self.assertEqual(self.run_import([line(entry, schema=detection.SCHEMA_VERSION)])['written'], 1)
        self.assertEqual(self.record(entry).schema_version, detection.SCHEMA_VERSION)

    def test_a_run_stops_on_time_and_the_next_resumes(self):
        lines = [line(e) for e in self.cves]
        manifest, _ = write_bank(self.path, lines)
        first = check_bank.import_bank(self.path, manifest['sha256'], seconds=0, batch=2)
        self.assertEqual((first['read'], first['written'], first['done']), (2, 2, False))
        second = check_bank.import_bank(self.path, manifest['sha256'], seconds=60, batch=2)
        self.assertEqual((second['read'], second['written'], second['done']), (4, 4, True))
        self.assertEqual(check_bank.bank_records(), 6)

    def test_queued_questions_for_a_filled_record_are_expired(self):
        row = self.record(self.cves[0])
        job = AIJob.objects.create(kind='cve_detection', dedupe=f'cve_detection:{row.pk}:author', status='queued')
        other = AIJob.objects.create(kind='cve_detection', dedupe=f'cve_detection:{self.record(self.cves[1]).pk}:author', status='queued')
        counts = self.run_import([line(self.cves[0])])
        self.assertEqual(counts['questions_expired'], 1)
        job.refresh_from_db()
        other.refresh_from_db()
        self.assertEqual((job.status, other.status), ('expired', 'queued'))

    def test_the_model_is_not_asked_for_a_bank_record(self):
        self.run_import([line(self.cves[0])])
        CVEDetection.objects.filter(cve_entry=self.cves[0]).update(ai_attempted_at=None)  # even if it looked due
        asked = []
        with mock.patch.object(detection_author, 'enrich_with_ai', side_effect=lambda row: asked.append(row.cve_entry_id) or True):
            detection_author.author_with_ai(per_run=100, within_budget=False)
        self.assertNotIn(self.cves[0].pk, asked)
        self.assertIn(self.cves[1].pk, asked)

    def test_progress_counts_bank_records(self):
        self.run_import([line(e) for e in self.cves[:2]])
        progress = detection_author.progress()
        self.assertEqual(progress['bank'], 2)
        self.assertGreaterEqual(progress['ai'], 2)


@mock.patch.dict(os.environ, {'CVENGINE_CHECK_BANK': '1', 'CVENGINE_CHECK_BANK_URL': 'https://bank.example.org/b.jsonl.gz'})
class CheckBankScheduleTests(TestCase):
    URL = 'https://bank.example.org/b.jsonl.gz'

    def setUp(self):
        cache.delete('cvengine:check-bank-failed')
        self.entry = cve(9400)
        with mock.patch.object(detection, 'installed_template_ids', return_value=[]):
            detection_author.author_rules()
        path = os.path.join(tempfile.mkdtemp(), 'b.jsonl.gz')
        _manifest, body = write_bank(path, [line(self.entry)])
        with open(path + '.manifest.json', 'rb') as f:
            self.session = FakeSession({self.URL: body, self.URL + '.manifest.json': f.read()})

    def test_fetch_verify_import_then_up_to_date(self):
        out = check_bank.run_scheduled(session=self.session)
        self.assertEqual((out['written'], out['done']), (1, True))
        self.assertEqual(check_bank.run_scheduled(session=self.session), {'skipped': 'up to date'})
        later = timezone.now() + timezone.timedelta(days=2)  # a day on: only the manifest is read, the file is the same
        self.session.calls.clear()
        self.assertEqual(check_bank.run_scheduled(session=self.session, now=later), {'skipped': 'up to date'})
        self.assertEqual(self.session.calls, [self.URL + '.manifest.json'])

    def test_a_file_that_does_not_match_its_manifest_is_not_read(self):
        self.session.files[self.URL] += b'tampered'
        out = check_bank.run_scheduled(session=self.session)
        self.assertEqual(out['skipped'], 'failed')
        self.assertEqual(check_bank.bank_records(), 0)
        self.assertEqual(check_bank.run_scheduled(session=self.session), {'skipped': 'waiting after a failed fetch'})

    def test_off_means_no_request(self):
        with mock.patch.dict(os.environ, {'CVENGINE_CHECK_BANK': '0'}):
            self.assertEqual(check_bank.run_scheduled(session=self.session), {'skipped': 'off'})
        self.assertEqual(self.session.calls, [])

    def test_the_command_imports_a_local_file(self):
        path = os.path.join(tempfile.mkdtemp(), 'local.jsonl.gz')
        write_bank(path, [line(self.entry)])
        out = io.StringIO()
        call_command('import_check_bank', file=path, stdout=out)
        self.assertIn('written 1', out.getvalue())
        with open(path, 'ab') as f:
            f.write(b'x')
        with self.assertRaises(Exception):
            call_command('import_check_bank', file=path, stdout=out)
