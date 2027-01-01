"""The nuclei templates upstream published since the installed release (cveFeed.upstream_templates): found, judged by the read-only gate, kept as evidence or as
a draft that takes the whole road of a written check, and sent to a Sentinel only as the exact text every gate passed. No network, no scanner."""
import json
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.utils import timezone

from agentapi import ai_checks
from cveFeed import check_evidence, cve_decision, detection_author, templategen, templatevalidate, upstream_templates as ut
from cveFeed.models import AIJob, CVEDecision, CVEDetection, CVEEntry, CVEEvidence, GeneratedTemplate, IntelSource, UpstreamTemplate
from tests.test_template_validation import Base

FILES = Path(__file__).parent / 'fixtures' / 'upstream_templates'
COMMIT = 'b' * 40
GOOD, FLOW = 'CVE-2026-136858', 'CVE-2026-86934'


def line(cve, path=None):
    return json.dumps({'ID': cve, 'Info': {'Name': f'{cve} name', 'Severity': 'Critical'}, 'file_path': path or f'http/cves/2026/{cve}.yaml'})


class UpstreamBase(Base):
    def setUp(self):
        super().setUp()
        self.listing = '\n'.join((line(GOOD), line(FLOW), line('CVE-2026-1111'), line('CVE-2026-2222', '../../etc/passwd.yaml'), line('CVE-2026-3333', 'http/cves/../x.yaml'), 'not json', '[]'))
        self.etag, self.asked = '"one"', []
        self.good, self.flow = (CVEEntry.objects.create(cve_id=c, title=c, original_description='text', affected=[], references=[], kev=True, cvss=9.8, published_at=timezone.now())
                                for c in (GOOD, FLOW))

    def get(self, url, headers=None, **_kw):
        self.asked.append(url)
        status, body, out = 200, b'', {}
        if url == ut.LIST_URL:
            out = {'ETag': self.etag}
            if (headers or {}).get('If-None-Match') == self.etag:
                status = 304
            else:
                body = self.listing.encode()
        elif url == ut.COMMIT_URL:
            body = json.dumps({'sha': COMMIT}).encode()
        else:
            self.assertTrue(url.startswith(f'https://raw.githubusercontent.com/{ut.REPOSITORY}/{COMMIT}/'), url)  # a full commit, never a branch
            file = FILES / url.rsplit('/', 1)[-1]
            status, body = (200, file.read_bytes()) if file.exists() else (404, b'')
        reply = mock.Mock(status_code=status, headers=out)
        reply.iter_content = lambda size: iter([body])
        return reply


class SyncTests(UpstreamBase):
    def test_what_the_installed_release_lacks_is_kept_and_only_the_files_that_matter_are_read(self):
        out = ut.sync(get=self.get)
        self.assertEqual((out['status'], out['new'], out['judged'], out['drafts']), ('ok', 3, 2, 1))
        self.assertEqual({r.cve_id: r.verdict for r in UpstreamTemplate.objects.all()}, {GOOD: 'passes', FLOW: 'refused', 'CVE-2026-1111': 'listed'})
        good = UpstreamTemplate.objects.get(cve_id=GOOD)
        import hashlib
        self.assertEqual((good.commit, good.sha256), (COMMIT, hashlib.sha256((FILES / f'{GOOD}.yaml').read_bytes()).hexdigest()))
        self.assertIn('flow', UpstreamTemplate.objects.get(cve_id=FLOW).reason)
        self.assertEqual(ut.status()['known_exploited'], 2)

    def test_an_unchanged_list_costs_one_request_and_a_new_library_reads_it_again(self):
        ut.sync(get=self.get)
        self.asked.clear()
        ut.sync(get=self.get)
        self.assertEqual(self.asked, [ut.LIST_URL])
        installed = {'nuclei_templates': '', 'rules': 0, 'reasons': [], 'sha256': '', 'templates': {f'http/cves/2026/{GOOD}.yaml': {'id': GOOD}}}
        with mock.patch('cvengine_scanner.template_index.load', return_value=installed), mock.patch('cvengine_scanner.template_index.digest', return_value='f' * 64):
            out = ut.sync(get=self.get)
        self.assertEqual(out['gone'], 1)  # the release caught up
        self.assertFalse(UpstreamTemplate.objects.filter(cve_id=GOOD).exists())

    def test_an_outage_keeps_what_is_stored_and_says_so(self):
        ut.sync(get=self.get)

        def away(*_a, **_k):
            raise OSError('away')
        self.assertEqual(ut.sync(get=away)['status'], 'failed')
        self.assertEqual(UpstreamTemplate.objects.count(), 3)
        self.assertIn('OSError', IntelSource.objects.get(name=ut.SOURCE).last_error)

    def test_it_can_be_turned_off(self):
        with mock.patch.dict('os.environ', {'CVENGINE_UPSTREAM_TEMPLATES': '0'}):
            self.assertEqual(ut.sync(get=self.get), {'status': 'disabled'})
        self.assertEqual(self.asked, [])


class DraftTests(UpstreamBase):
    def test_the_draft_is_upstreams_check_with_only_the_signature_and_the_case_of_its_id_changed(self):
        ut.sync(get=self.get)
        draft = GeneratedTemplate.objects.get()
        raw = (FILES / f'{GOOD}.yaml').read_text()
        was, now = templategen.load_template(raw), templategen.load_template(draft.yaml)
        self.assertEqual({**was, 'id': was['id'].lower()}, now)
        self.assertNotIn('# digest', draft.yaml)
        self.assertEqual((draft.status, draft.template_id), ('draft', GOOD.lower()))
        self.assertIn(COMMIT, draft.validation_output)

    def test_it_waits_for_the_switch_and_then_needs_every_gate(self):
        from cveFeed.models import ReviewerSettings
        ut.sync(get=self.get)
        ReviewerSettings.objects.update(template_validation_enabled=False)
        self.run_validator()
        draft = GeneratedTemplate.objects.get()
        self.assertEqual((draft.status, draft.validation_reason), ('draft', templatevalidate.SWITCHED_OFF))
        self.assertIn('waits for a person', ut.words(ut.for_cve(GOOD)))
        ReviewerSettings.objects.update(template_validation_enabled=True)
        self.run_validator(sentinel=(True, 'ok', False, 'matched'))
        draft.refresh_from_db()
        self.assertEqual(draft.status, 'invalid')
        self.assertFalse(ut.usable(ut.for_cve(GOOD)))
        self.assertIn('did not pass validation', ut.words(ut.for_cve(GOOD)))

    def test_it_takes_nothing_from_the_days_budget_and_a_refused_one_does_not_hold_the_ai_back(self):
        ut.sync(get=self.get)
        self.assertEqual(templategen._written_since(timezone.now() - timedelta(days=1)), 0)
        GeneratedTemplate.objects.update(status='invalid')
        CVEDetection.objects.create(cve_entry=self.good, source='ai', strategy={'validation': {'remote_determinable': 'yes'}})
        templategen._generation_lease(CVEEntry.objects.get(pk=self.good.pk))  # raises when it does

    def test_a_refused_file_becomes_evidence_for_the_writer(self):
        ut.sync(get=self.get)
        pack = CVEEvidence.objects.get(cve_entry=self.flow)
        self.assertEqual(pack.sources[0]['source'], 'upstream check')
        self.assertIn('fmresultset.dtd', pack.sources[0]['text'])
        self.assertFalse(GeneratedTemplate.objects.filter(cve_entry=self.flow).exists())

    def test_a_judged_file_makes_the_decision_due_at_once(self):
        from dashboard.models import Org, Project
        org = Org.objects.create(name='U', slug='u')
        project = Project.objects.create(name='U', slug='u', org=org, insert_date=timezone.now())
        later = timezone.now() + timedelta(days=1)
        CVEDecision.objects.create(cve_entry=self.good, project=project, trigger='kev', kev=True, arrived_at=timezone.now(), recheck_at=later)
        ut.sync(get=self.get)
        self.assertLess(CVEDecision.objects.get().recheck_at, later)


class OwnerTests(UpstreamBase):
    """A draft for hosts that hide their version has no match, and still has an owner whose own Sentinel may check it."""

    def test_a_project_whose_hosts_run_the_product_owns_the_draft_and_no_other_does(self):
        from dashboard.models import Org, Project
        org = Org.objects.create(name='U', slug='u')
        runs, absent = (Project.objects.create(name=n, slug=n, org=org, insert_date=timezone.now()) for n in ('runs', 'absent'))
        draft = GeneratedTemplate.objects.create(cve_entry=self.good, template_id=GOOD.lower(), yaml='id: x', status='draft')
        self.assertEqual(ai_checks.draft_projects(draft.yaml), [])
        for project, hosts in ((runs, 2), (absent, 0)):
            CVEDecision.objects.create(cve_entry=self.good, project=project, trigger='kev', kev=True, arrived_at=timezone.now(), recheck_at=timezone.now(), checked_at=timezone.now(), hosts=hosts, unknown=hosts)
        self.assertEqual(ai_checks.draft_projects(draft.yaml), [runs.pk])
        self.assertEqual(ai_checks.binding_problem('validate', draft.yaml, runs, None), '')
        self.assertIn('not for a target of the project', ai_checks.binding_problem('validate', draft.yaml, absent, None))
        self.assertIn('names no hosts', ai_checks.binding_problem('validate', draft.yaml, runs, ['www.example.com']))


class AskedAgainTests(UpstreamBase):
    """A CVE that becomes known exploited long after the AI wrote its record: what was published since is read once more."""

    def test_the_record_is_asked_once_for_each_pack_of_texts(self):
        row = CVEDetection.objects.create(cve_entry=self.good, source='ai', ai_model='m', strategy={'remote_checks': [], 'local_checks': []}, ai_attempted_at=timezone.now())
        decision = CVEDecision(cve_entry=self.good, kev=True, unknown=1, outcome=cve_decision.HOST_ONLY)
        sources = [{'source': 'GitHub advisory', 'url': '', 'text': 'facts'}]
        CVEEvidence.objects.create(cve_entry=self.good, sources=sources, digest=check_evidence.digest(sources))

        def cve():
            return CVEEntry.objects.select_related('detection', 'evidence').get(pk=self.good.pk)
        with mock.patch.object(check_evidence, 'gather'), mock.patch.object(detection_author, 'ai_budget_left', return_value=5):
            self.assertEqual(cve_decision.work(cve(), decision, True), 'record')
            AIJob.objects.update(status='applied')
            self.assertEqual(cve_decision.work(cve(), decision, True), '')
        job = AIJob.objects.get()
        self.assertEqual((job.kind, job.context['record']), ('cve_detection', row.pk))
        self.assertIn('ADVISORY_TEXTS', [p.get('fence') for p in job.packet['parts']])

    def test_the_days_limit_holds(self):
        CVEDetection.objects.create(cve_entry=self.good, source='ai', ai_model='m', strategy={'remote_checks': [], 'local_checks': []}, ai_attempted_at=timezone.now())
        decision = CVEDecision(cve_entry=self.good, kev=True, unknown=1, outcome=cve_decision.HOST_ONLY)
        with mock.patch.object(check_evidence, 'gather') as read, mock.patch.object(detection_author, 'ai_budget_left', return_value=0):
            self.assertEqual(cve_decision.work(CVEEntry.objects.select_related('detection').get(pk=self.good.pk), decision, True), '')
        read.assert_not_called()
