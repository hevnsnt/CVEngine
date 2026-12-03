"""Export all hosts in the cvENGINE format (``format=cvengine``, agentapi/host_export_cvengine.py): a file that pastes straight into Add targets on another
cvENGINE and recreates the organization, its projects, targets with their host-only marks, its whole-domain exclusions, and the discovered hosts as
``=host`` lines. The round trip goes through the importer's own parser (``services.parse_org_text``) and, once, through the real Add targets route.

The fixture is the one of tests/test_host_export.py (organization Acme, projects Acme Web and Acme API, the documentation range treated as public).
"""
import io
import json
import zipfile
from unittest import mock

from django.contrib.auth.models import User
from django.test import Client
from django.utils import timezone

from agentapi import host_export, host_export_cvengine as cv
from agentapi import services as svc
from agentapi.auth import create_token
from cveFeed.models import HostExclusion
from dashboard.models import AuditLog, Org, OrgMembership, Project
from targetApp.models import Domain
from tests.test_agentapi import tool_call
from tests.test_host_export import FINDING, ORG, PROJECT, Base

CV = {'format': 'cvengine'}
NOTE = 'owner is the payments team, call 555 0100'
REASON = 'legal asked us to drop this one'


def entries_of(groups):
    return {name: list(entries) for name, entries in groups}


class CvBase(Base):
    def setUp(self):
        super().setUp()
        now = timezone.now()
        Domain.objects.create(name='app.example.com', project=self.web, insert_date=now, scope_mode=Domain.SCOPE_HOST,
                              alias='Billing front', note=NOTE)  # host only: written =app.example.com, and no alias or note leaves
        Domain.objects.create(name='mail.example.com', project=self.web, insert_date=now)  # a target that is also a discovered host: one line only
        Domain.objects.create(name='203.0.113.77', project=self.api, insert_date=now)
        Domain.objects.create(name='10.0.0.9', project=self.web, insert_date=now)  # a private address target: internal
        HostExclusion.objects.create(org=self.acme, host='notours.example.net', include_subdomains=True, reason=REASON)
        HostExclusion.objects.create(org=self.acme, host='single.example.org', reason=REASON)  # one name only: "-name" would mean the whole domain

    def export(self, who, path, **params):
        response = self.get(who, path, **{**CV, **params})
        self.assertEqual(response.status_code, 200, response.content[:300] if not response.streaming else '')
        data = b''.join(response.streaming_content) if response.streaming else response.content
        return response, data

    def text(self, who, path, **params):
        response, data = self.export(who, path, **params)
        self.assertEqual(response['X-Export-Parts'], '1')
        self.assertTrue(response['Content-Type'].startswith('text/plain'))
        return data.decode('utf-8')


class RoundTripTests(CvBase):
    def test_export_then_parse_gives_back_the_organization_projects_targets_marks_and_exclusions(self):
        text = self.text('boss', ORG, scope='all', archived='1')
        org, groups, errors = svc.parse_org_text(text, max_entries=svc.BULK_MAX_ENTRIES, max_projects=svc.BULK_MAX_PROJECTS)
        self.assertEqual(errors, [])
        self.assertEqual(org, 'Acme')
        got = entries_of(groups)
        self.assertEqual(sorted(got), ['Acme API', 'Acme Web'])
        for project in (self.web, self.api):
            stored = [('=' if d.scope_mode == Domain.SCOPE_HOST else '') + d.name for d in Domain.objects.filter(project=project).order_by('id')]
            self.assertEqual([e for e in got[project.name] if e in stored], stored, project.name)  # every target exactly as stored, in order, with its mark
        first = list(got)[0]  # the organization's exclusions sit under the first project of the file, once
        self.assertEqual([e for name in got for e in got[name] if e.startswith('-')], ['-notours.example.net'])
        self.assertIn('-notours.example.net', got[first])
        targets = set(Domain.objects.filter(project__org=self.acme).values_list('name', flat=True))
        hosts = {p: sorted(e for e in v if e.startswith('=') and e[1:] not in targets) for p, v in got.items()}
        self.assertEqual(sorted(hosts['Acme Web'] + hosts['Acme API']),
                         ['=10.0.0.5', '=api.example.com', '=intra.example.com', '=mixed.example.com', '=old.example.com', '=www.example.com'])
        self.assertIn('=api.example.com', hosts['Acme API'])
        self.assertIn('=intra.example.com', hosts['Acme Web'])
        # www.example.com was found in both projects: one line in the file, under the first project that has it
        self.assertEqual(sum(v.count('=www.example.com') for v in got.values()), 1)

    def test_a_host_already_named_by_a_target_line_is_not_written_again(self):
        text = self.text('boss', ORG, scope='all')
        lines = text.splitlines()
        self.assertIn('mail.example.com', lines)
        self.assertNotIn('=mail.example.com', lines)
        Domain.objects.create(name='10.0.0.5', project=self.api, insert_date=timezone.now())
        self.assertNotIn('=10.0.0.5', self.text('boss', ORG, scope='all').splitlines())

    def test_the_file_reads_as_its_parts_header_comments_organization_projects_then_discovered_hosts(self):
        lines = self.text('boss', PROJECT, scope='all').splitlines()
        self.assertTrue(lines[0].startswith('# cvENGINE import file'))
        comments = [line for line in lines if line.startswith('#') and not line.startswith('##') and line[1:2] == ' ']
        from django.conf import settings
        self.assertIn(f'# Source: cvENGINE {settings.CVENGINE_CURRENT_VERSION}, project Acme Web', comments)
        self.assertTrue(any(line.startswith('# Exported: ') and timezone.now().strftime('%Y-%m-%d') in line for line in comments))
        self.assertIn('# Hosts: internal hosts included, archived hosts left out', comments)
        self.assertEqual(lines.count('##Acme'), 1)
        web = lines.index('#Acme Web')
        self.assertLess(lines.index('##Acme'), web)
        self.assertLess(web, lines.index(cv.HOSTS_COMMENT))
        self.assertLess(lines.index(cv.HOSTS_COMMENT), lines.index('=www.example.com'))
        self.assertLess(lines.index('=app.example.com'), lines.index(cv.HOSTS_COMMENT))  # targets first, then the discovered hosts
        for line in lines:
            for dash in ('\u2013', '\u2014'):
                self.assertNotIn(dash, line)

    def test_a_project_name_that_starts_with_a_hash_a_space_or_a_backslash_is_escaped_and_read_back_exactly(self):
        for name in ('#1 Web', ' Lead', '\\Back', '##Two'):
            Project.objects.filter(pk=self.web.pk).update(name=name)
            text = self.text('boss', PROJECT)
            org, groups, errors = svc.parse_org_text(text)
            self.assertEqual((org, [g[0] for g in groups], errors), ('Acme', [name], []), repr(name))
        Org.objects.filter(pk=self.acme.pk).update(name='#Acme')
        self.assertEqual(svc.parse_org_text(self.text('boss', PROJECT))[0], '#Acme')

    def test_escape_and_unescape_agree_and_leave_a_plain_name_alone(self):
        for name in ('Acme Web', '#1', ' x', '\\x', '##y', 'a#b', 'x\\'):
            self.assertEqual(svc.unescape_name(cv.escape_name(name).strip()), name, repr(name))
        self.assertEqual(cv.escape_name('Acme Web'), 'Acme Web')
        self.assertEqual(cv.escape_name('line\nbreak'), 'line break')  # a header is one line

    def test_the_file_imports_through_add_targets_into_another_organization(self):
        """The real importer: a person of another organization pastes the file, and the same projects, targets, marks and hosts appear there."""
        text = self.text('boss', ORG)
        other = Org.objects.create(name='Import Co', slug='hx-import')
        user = User.objects.create_user('hx_importer', password='x')
        OrgMembership.objects.create(user=user, org=other, role='admin')
        _, token = create_token(user, 'import')
        response = Client().post('/api/v1/targets/bulk-org', json.dumps({'text': text, 'discover': False, 'mode': 'manual'}), content_type='application/json',
                                 HTTP_AUTHORIZATION=f'Bearer {token}')
        self.assertEqual(response.status_code, 201, response.content[:500])
        out = response.json()
        self.assertEqual(out['organization'], 'Import Co')  # Acme is not theirs: their own organization is used, as the importer always does
        self.assertEqual({p['project']: p['error'] for p in out['projects']}, {'Acme Web': None, 'Acme API': None})
        made = {p.name: p for p in Project.objects.filter(org=other)}
        self.assertEqual(set(made), {'Acme Web', 'Acme API'})
        names = lambda project: {(d.name, d.scope_mode == Domain.SCOPE_HOST) for d in Domain.objects.filter(project=project)}
        web = names(made['Acme Web'])
        self.assertIn(('app.example.com', True), web)
        self.assertIn(('hx-web.example.com', False), web)
        self.assertIn(('mixed.example.com', True), web)  # a discovered host comes in as exactly that host
        api = names(made['Acme API'])
        self.assertIn(('hx-api.example.com', False), api)
        self.assertIn(('api.example.com', True), api)
        self.assertEqual(len([n for n in web | api if n[0] == 'www.example.com']), 1)
        self.assertTrue(HostExclusion.objects.filter(org=other, host='notours.example.net', include_subdomains=True).exists())


class ScopeTests(CvBase):
    def test_internet_facing_only_leaves_out_internal_hosts_and_private_targets(self):
        lines = self.text('boss', PROJECT).splitlines()
        for gone in ('=intra.example.com', '=10.0.0.5', '10.0.0.9', '=old.example.com', '=gone.example.com'):
            self.assertNotIn(gone, lines)
        for kept in ('=www.example.com', '=mixed.example.com', 'mail.example.com', '=app.example.com', 'hx-web.example.com'):
            self.assertIn(kept, lines)
        self.assertIn('# Hosts: Internet-facing only, archived hosts left out', lines)

    def test_include_internal_and_archived_add_them(self):
        lines = self.text('boss', PROJECT, scope='all', archived='1').splitlines()
        for kept in ('=intra.example.com', '=10.0.0.5', '10.0.0.9', '=old.example.com'):
            self.assertIn(kept, lines)
        self.assertNotIn('=gone.example.com', lines)  # removed and excluded: never
        self.assertIn('# Hosts: internal hosts included, archived hosts included', lines)

    def test_an_organization_export_holds_only_the_projects_the_person_can_access(self):
        _, groups, _ = svc.parse_org_text(self.text('alice', ORG))
        self.assertEqual([g[0] for g in groups], ['Acme Web'])
        self.assertNotIn('hx-api.example.com', self.text('alice', ORG))
        self.assertNotIn('hidden.example.com', self.text('root', ORG, scope='all', archived='1'))


class SplitTests(CvBase):
    def setUp(self):
        super().setUp()
        for n in range(30):
            self.host(self.web, f'bulk{n:02d}.example.com', f'203.0.113.{120 + n}')

    def parts(self, response, data):
        self.assertEqual(response['Content-Type'], 'application/zip')
        self.assertTrue(response['Content-Disposition'].endswith('.zip"'))
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return [(name, zf.read(name).decode('utf-8')) for name in zf.namelist()]

    def test_one_file_when_under_the_limits(self):
        response, _ = self.export('boss', ORG)
        self.assertEqual((response['X-Export-Parts'], response['X-Export-Split']), ('1', ''))

    def test_over_the_entry_limit_it_is_split_into_numbered_files_each_importable_alone_and_together_the_same(self):
        whole = entries_of(svc.parse_org_text(self.text('boss', ORG, scope='all'))[1])
        small = {'entries': 7, 'projects': 50, 'exclusions': 100, 'chars': 10 ** 6, 'bytes': 10 ** 6}
        with mock.patch.object(cv, 'limits', return_value=small):
            response, data = self.export('boss', ORG, scope='all')
        parts = self.parts(response, data)
        self.assertGreater(len(parts), 1)
        self.assertEqual(response['X-Export-Parts'], str(len(parts)))
        self.assertIn('more than 7 entries', response['X-Export-Split'])
        joined = {}
        for n, (name, text) in enumerate(parts, 1):
            self.assertRegex(name, rf'^cvengine-import-hx-acme-\d{{4}}-\d{{2}}-\d{{2}}-part-0?{n}-of-0?{len(parts)}\.txt$')
            org, groups, errors = svc.parse_org_text(text, max_entries=7, max_projects=50)  # each part on its own, under the limits
            self.assertEqual((org, errors), ('Acme', []))
            self.assertIn(f'# Part {n} of {len(parts)}: this export was over the import limits (more than 7 entries)', text)
            self.assertTrue(all(entries for _, entries in groups), 'no part opens a project it adds nothing to')
            for project, entries in groups:
                joined.setdefault(project, []).extend(entries)
        self.assertEqual(joined, whole)

    def test_the_project_exclusion_and_size_limits_split_too(self):
        Project.objects.create(name='Acme Third', slug='hx-third', insert_date=timezone.now(), org=self.acme)
        for limit, word in (({'projects': 1}, 'more than 1 projects'), ({'exclusions': 1}, 'more than 1 exclusions'), ({'bytes': 1500}, 'more text than one paste')):
            HostExclusion.objects.get_or_create(org=self.acme, host='second.example.net', defaults={'include_subdomains': True})
            lim = {'entries': 10 ** 4, 'projects': 50, 'exclusions': 100, 'chars': 10 ** 6, 'bytes': 10 ** 6, **limit}
            with mock.patch.object(cv, 'limits', return_value=lim):
                response, data = self.export('boss', ORG, scope='all')
            parts = self.parts(response, data)
            self.assertIn(word, response['X-Export-Split'])
            for _, text in parts:
                _, groups, errors = svc.parse_org_text(text)
                self.assertEqual(errors, [])
                self.assertLessEqual(len(groups), lim['projects'])
                self.assertLessEqual(sum(e.startswith('-') for _, entries in groups for e in entries), lim['exclusions'])
                self.assertLessEqual(len(json.dumps(text, ensure_ascii=False).encode('utf-8')), lim['bytes'] + 100)

    def test_the_real_limits_are_the_importers(self):
        lim = cv.limits()
        self.assertEqual((lim['entries'], lim['projects'], lim['exclusions'], lim['chars']),
                         (svc.BULK_MAX_ENTRIES, svc.BULK_MAX_PROJECTS, svc.BULK_MAX_EXCLUSIONS, svc.MAX_TARGET_TEXT))
        from cvengine.input_guard import MAX_BODY
        self.assertLess(lim['bytes'], MAX_BODY)


class NoLeakTests(CvBase):
    def test_no_finding_note_owner_score_port_or_exclusion_reason_is_in_the_file(self):
        text = self.text('root', ORG, scope='all', archived='1')
        for secret in (FINDING, 'CVE-2099-7', 'nginx', '1.24.0', 'Postfix', 'snmp', NOTE, 'Billing front', REASON, 'single.example.org', 'heat', 'score'):
            self.assertNotIn(secret, text)
        for token in self.t.values():
            self.assertNotIn(token, text)
        for line in text.splitlines():  # every line is a comment, a header, a blank, or one importable entry
            if line and not line.startswith('#'):
                self.assertEqual(svc.parse_target_list(line), [line], line)

    def test_a_target_the_importer_could_not_read_back_is_left_out(self):
        Domain.objects.create(name='bad name,with comma', project=self.web, insert_date=timezone.now())
        lines = self.text('boss', PROJECT).splitlines()
        self.assertFalse(any('bad name' in line or 'with comma' in line for line in lines))


class ApiTests(CvBase):
    def test_the_file_name_type_and_audit(self):
        response, _ = self.export('boss', PROJECT, scope='all')
        today = timezone.now().strftime('%Y-%m-%d')
        self.assertEqual(response['Content-Disposition'], f'attachment; filename="cvengine-import-hx-web-{today}.txt"')
        row = AuditLog.objects.get(action='host.export')
        self.assertEqual(row.detail['format'], 'cvengine')

    def test_the_mcp_tool_returns_the_file_or_its_parts(self):
        error, out = tool_call(self.t['boss'], 'export_hosts', {'org': 'hx-acme', 'format': 'cvengine', 'scope': 'all'})
        self.assertFalse(error, out)
        self.assertEqual((out['format'], out['parts']), ('cvengine', 1))
        self.assertEqual(svc.parse_org_text(out['content'])[0], 'Acme')
        small = {'entries': 4, 'projects': 50, 'exclusions': 100, 'chars': 10 ** 6, 'bytes': 10 ** 6}
        with mock.patch.object(cv, 'limits', return_value=small):
            error, out = tool_call(self.t['boss'], 'export_hosts', {'org': 'hx-acme', 'format': 'cvengine', 'scope': 'all'})
        self.assertFalse(error, out)
        self.assertGreater(out['parts'], 1)
        self.assertNotIn('content', out)
        self.assertEqual(len(out['files']), out['parts'])
        self.assertIn('more than 4 entries', out['split_reason'])
        for part in out['files']:
            self.assertEqual(svc.parse_org_text(part['content'])[2], [])

    def test_too_big_for_an_mcp_answer_points_at_the_download(self):
        with mock.patch.object(host_export, 'MCP_MAX_BYTES', 50):
            error, text = tool_call(self.t['boss'], 'export_hosts', {'project': 'hx-web', 'format': 'cvengine'})
        self.assertTrue(error)
        self.assertIn('format=cvengine', text)

