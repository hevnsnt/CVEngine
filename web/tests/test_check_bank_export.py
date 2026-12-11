"""The check bank export (cveFeed.check_bank): it carries only the records this server's own model wrote, only what passes validation, and
nothing of the server or of its administrators.

Every sensitive string below is planted in a record the export reads (a host, an address, an organization, a secret, an administrator's
guidance, a revision note) and the output is searched for each of them."""
import copy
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
from django.utils import timezone

from cveFeed import check_bank, detection, detection_author
from cveFeed.models import AIJob, CVEDetection, CVEEntry
from dashboard.models import AuditLog, Org, Project
from startScan.models import IpAddress, Subdomain
from targetApp.models import Domain

NGINX = [{'vendor': 'f5', 'product': 'nginx', 'package': 'nginx', 'ranges': [{'introduced': '1.0.0', 'fixed': '1.20.0'}]}]
VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
HOST, IP = 'vpn.acme-internal.example.com', '192.0.2.44'
ORG, PROJECT = 'Initech Holdings', 'Skunkworks Recon'
TOKEN = 'tok_live_9f8e7d6c5b4a39281706f5e4d3c2b1a0'
GUIDANCE = 'the admin says look at the staging cluster first'
NOTE = 'revised after the administrator pointed at the appliance build'
MANUAL = 'a person wrote this check for their own fleet'
SENSITIVE = [HOST, 'acme-internal.example.com', IP, ORG, PROJECT, TOKEN, GUIDANCE, NOTE, MANUAL]
MODEL = 'anthropic:claude-sonnet-5-5'
CHECK = {'id': 'ai-login-page', 'kind': 'http_probe', 'description': 'the login page names the build',
         'params': {'method': 'GET', 'path': '/login', 'expect_status': [200], 'expect_contains': 'nginx'}, 'confidence': 'medium'}


def plant():
    """A tenant and one CVE per case. Returns the CVE ids by role."""
    now = timezone.now()
    org = Org.objects.create(name=ORG, slug='initech-holdings')
    project = Project.objects.create(name=PROJECT, slug='skunkworks-recon', insert_date=now, org=org)
    domain = Domain.objects.create(name='acme-internal.example.com', project=project, insert_date=now)
    Subdomain.objects.create(name=HOST, target_domain=domain)
    IpAddress.objects.create(address=IP)
    roles = ('clean', 'second', 'host', 'secret', 'manual', 'rules', 'from_bank', 'from_seed', 'audited', 'guided_job', 'stale', 'local_only',
             'noted')
    ids = {}
    for number, role in enumerate(roles, 9101):
        ids[role] = CVEEntry.objects.create(cve_id=f'CVE-2099-{number}', title=f'title {number}', affected=NGINX, published_at=now, cvss=9.8,
                                            kev=True, cvss_vector=VECTOR, original_description=f'public text {number}',
                                            local_only=role == 'local_only')
    with mock.patch.object(detection, 'installed_template_ids', return_value=[]):
        detection_author.author_rules()

    def model_wrote(role, model=MODEL, source='ai', **changes):
        row = CVEDetection.objects.get(cve_entry=ids[role])
        strategy = copy.deepcopy(row.strategy)
        strategy['remote_checks'] = strategy.get('remote_checks', []) + [dict(CHECK)]
        strategy.update({'identify': 'the version shows on the login page', **changes})
        CVEDetection.objects.filter(pk=row.pk).update(strategy=detection.finalize(strategy, VECTOR), source=source, ai_model=model,
                                                      ai_attempted_at=now, ai_input_hash=detection_author.input_hash(ids[role]))
        return row.pk

    model_wrote('clean')
    model_wrote('second', model='openai:gpt-6-luna')
    model_wrote('host', identify=f'seen on {HOST} ({IP})')
    model_wrote('secret', remediation=f'rotate {TOKEN}')
    model_wrote('manual', source='manual', identify=MANUAL)
    model_wrote('from_bank', model=check_bank.MODEL_PREFIX + MODEL)
    model_wrote('from_seed', model='')
    model_wrote('audited', identify=GUIDANCE)
    AuditLog.objects.create(actor_name='admin', action=check_bank.GUIDED_ACTION, target=ids['audited'].cve_id, detail={'via': 'guidance'})
    guided = model_wrote('guided_job', identify=GUIDANCE)
    AIJob.objects.create(kind='cve_detection', dedupe=f'cve_detection:{guided}:guidance', status='applied')
    model_wrote('stale')
    CVEEntry.objects.filter(pk=ids['stale'].pk).update(original_description='the description changed since the model read it')
    model_wrote('local_only')
    model_wrote('noted', revision_note=NOTE)
    return {role: cve.cve_id for role, cve in ids.items()}


def read(path):
    with gzip.open(path, 'rt', encoding='utf-8') as f:
        lines = [json.loads(line) for line in f if line.strip()]
    return lines[0], {line['cve_id']: line for line in lines[1:]}


class CheckBankExportTests(TestCase):
    def setUp(self):
        self.ids = plant()
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, 'bank.jsonl.gz')

    def export(self, **kw):
        return check_bank.export_bank(self.path, **kw)

    def test_only_the_servers_own_model_records_that_pass_every_gate_leave(self):
        manifest = self.export()
        header, lines = read(self.path)
        self.assertEqual(header['kind'], check_bank.KIND)
        self.assertEqual(set(lines), {self.ids['clean'], self.ids['second'], self.ids['noted']})
        self.assertEqual(manifest['count'], 3)
        self.assertEqual(manifest['models'], {MODEL: 2, 'openai:gpt-6-luna': 1})

    def test_what_is_left_out_is_counted_by_reason(self):
        skipped = self.export()['skipped']
        self.assertEqual(skipped.get('guided'), 2)
        self.assertEqual(skipped.get('stale'), 1)
        self.assertEqual(skipped.get('scrub:tenant_host'), 1)
        self.assertEqual(skipped.get('scrub:tenant_address'), 1)  # the same record as the host: one record, each reason counted
        self.assertEqual(skipped.get('scrub:secret'), 1)
        # rules, manual, bank, seed and local-only records are never candidates, so they are not counted as skipped
        self.assertEqual(sum(skipped.values()), 6)

    def test_no_planted_string_is_in_the_output(self):
        self.export()
        with gzip.open(self.path, 'rt', encoding='utf-8') as f:
            text = f.read()
        with open(self.path + '.manifest.json', encoding='utf-8') as f:
            text += f.read()
        for value in SENSITIVE:
            self.assertNotIn(value.lower(), text.lower(), value)

    def test_a_line_carries_its_provenance_and_no_rendered_or_note_fields(self):
        self.export()
        _header, lines = read(self.path)
        line = lines[self.ids['clean']]
        cve = CVEEntry.objects.get(cve_id=self.ids['clean'])
        self.assertEqual(set(line), {'cve_id', 'source', 'model', 'schema_version', 'content_hash', 'written_at', 'strategy'})
        self.assertEqual((line['source'], line['model']), ('ai', MODEL))
        self.assertEqual(line['content_hash'], check_bank.content_hash(cve))
        self.assertNotIn('validation', line['strategy'])
        self.assertNotIn('revision_note', lines[self.ids['noted']]['strategy'])
        for check in line['strategy']['remote_checks'] + line['strategy'].get('local_checks', []):
            self.assertFalse({'how', 'commands'} & set(check))
        self.assertIn('ai-login-page', [c['id'] for c in line['strategy']['remote_checks']])

    def test_the_export_writes_nothing_to_the_database(self):
        with CaptureQueriesContext(connection) as queries:
            self.export()
        writes = [q['sql'] for q in queries.captured_queries if q['sql'].lstrip().upper().startswith(('INSERT', 'UPDATE', 'DELETE'))]
        self.assertEqual(writes, [])

    def test_the_manifest_agrees_with_the_file(self):
        manifest = self.export()
        with open(self.path, 'rb') as f:
            body = f.read()
        self.assertEqual(manifest['sha256'], hashlib.sha256(body).hexdigest())
        self.assertEqual(manifest['bytes'], len(body))
        header_and_lines = list(check_bank.read_lines(self.path))
        self.assertEqual(len(header_and_lines) - 1, manifest['count'])

    def test_content_hash_follows_what_a_record_is_written_from(self):
        cve = CVEEntry.objects.get(cve_id=self.ids['clean'])
        before = check_bank.content_hash(cve)
        cve.kev, cve.epss_reached, cve.references = False, True, [{'url': 'https://example.org/advisory'}]
        self.assertEqual(check_bank.content_hash(cve), before)  # feed timing flags do not change how a CVE is detected
        for field, value in (('original_description', 'a new description'), ('cvss_vector', 'CVSS:3.1/AV:L'),
                             ('affected', [{'vendor': 'f5', 'product': 'nginx', 'ranges': [{'fixed': '1.21.0'}]}])):
            changed = CVEEntry.objects.get(cve_id=self.ids['clean'])
            setattr(changed, field, value)
            self.assertNotEqual(check_bank.content_hash(changed), before, field)

    def test_an_unusable_strategy_is_left_out_as_invalid(self):
        row = CVEDetection.objects.get(cve_entry__cve_id=self.ids['clean'])
        CVEDetection.objects.filter(pk=row.pk).update(strategy={'safety': 'destructive', 'remote_checks': [CHECK]})
        self.assertEqual(self.export()['skipped'].get('invalid'), 1)

    def test_the_command_reports_counts_and_leaves_no_temporary_file(self):
        out = io.StringIO()
        call_command('export_check_bank', out=self.path, stdout=out)
        self.assertIn('3 record(s)', out.getvalue())
        self.assertIn('guided 2', out.getvalue())
        self.assertEqual(sorted(os.listdir(self.dir)), ['bank.jsonl.gz', 'bank.jsonl.gz.manifest.json'])

    def test_a_file_that_is_not_a_bank_is_refused(self):
        with gzip.open(self.path, 'wt') as f:
            f.write(json.dumps({'format': 1}) + '\n')
        with self.assertRaises(ValueError):
            list(check_bank.read_lines(self.path))
