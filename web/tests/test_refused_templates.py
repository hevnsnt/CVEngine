"""A community template the Sentinels refuse for its content is remembered by hash for seven days: resolve_template skips it, the scanner run
does not send it, and auto-tuning reads its repeated refusal as the task's fault, not the Sentinel's."""
import hashlib
import json
from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi.models import Agent, SentinelTask
from cveFeed import autotune, cve_decision, refused_templates, templategen, validation
from cveFeed.models import CVEEntry, TuningDecision
from dashboard.models import Org, Project
from tests.test_alerts_tell_the_truth import Base as SentinelBase
from tests.test_cve_decision import DecisionBase
from tests.test_proof_path import RANGE
from tests.test_validation import GET_TEMPLATE, using_index

REFUSAL = "refused: template not validated: a http block uses a key not on the allowlist: 'disable-path-automerge'"
RELATIVE = 'http/cves/2099/CVE-2099-1.yaml'
SHA = hashlib.sha256(GET_TEMPLATE.encode()).hexdigest()


def target(sha=SHA, host='a.example.com'):
    return {'mode': 'test', 'targets': [host], 'template_path': RELATIVE, 'template_sha256': sha}


class MemoryTests(TestCase):
    def setUp(self):
        refused_templates.forget()
        self.addCleanup(refused_templates.forget)
        org = Org.objects.get_or_create(slug='default', defaults={'name': 'Default'})[0]
        self.proj = Project.objects.create(name='p', slug='p-refused', org=org, insert_date=timezone.now())

    def task(self, error=REFUSAL, ago=timedelta(hours=1), status='failed', sha=SHA, kind='nuclei_validate'):
        return SentinelTask.objects.create(project=self.proj, kind=kind, target=target(sha), status=status, error=error, finished_at=timezone.now() - ago)

    def test_only_content_refusals_of_the_last_seven_days_are_remembered(self):
        self.task()
        self.task(sha='b' * 64, ago=timedelta(days=8))  # older than the window: tried again
        self.task(sha='c' * 64, error='refused: the task names a template the template index does not record with that hash; nothing was run')
        self.task(sha='d' * 64, status='done', error='')
        self.task(sha='e' * 64, kind='nmap')
        self.assertEqual(refused_templates.hashes(), frozenset({SHA}))
        self.assertTrue(refused_templates.refused(SHA.upper()))
        self.assertFalse(refused_templates.refused(''))

    def test_the_refusal_of_one_organizations_sentinel_is_its_own(self):
        other = Org.objects.create(name='Other', slug='other-org')
        theirs = Project.objects.create(name='o', slug='o-refused', org=other, insert_date=timezone.now())
        self.task()
        self.assertEqual(refused_templates.hashes(), frozenset())  # a server with two organizations: the others still try it
        self.assertTrue(refused_templates.refused(SHA, self.proj))
        self.assertTrue(refused_templates.refused(SHA, self.proj.pk))
        self.assertFalse(refused_templates.refused(SHA, theirs))
        SentinelTask.objects.create(project=theirs, kind='nuclei_validate', target=target(), status='failed', error=REFUSAL, finished_at=timezone.now())
        refused_templates.forget()
        self.assertTrue(refused_templates.refused(SHA))  # two organizations say so

    def test_the_refusal_of_the_builtin_scanner_counts_for_all(self):
        from django.contrib.auth import get_user_model
        from agentapi.auth import create_token
        Org.objects.create(name='Other', slug='other-org')
        token = create_token(get_user_model().objects.create_user('scanner', password='x'), 'n')[0]
        agent = Agent.objects.create(name='built-in', kind='scanner', token=token)
        row = self.task()
        SentinelTask.objects.filter(pk=row.pk).update(agent=agent)
        with mock.patch('agentapi.sentinel_broker.builtin_pk', return_value=agent.pk):
            self.assertTrue(refused_templates.refused(SHA))

    def test_few_queries_then_the_cache(self):
        self.task()
        with CaptureQueriesContext(connection) as first:
            refused_templates.hashes()
        with CaptureQueriesContext(connection) as second:
            for _ in range(20):
                refused_templates.refused(SHA)
        self.assertLessEqual(len(first), 3)  # the refusals, the built-in scanner, the number of organizations
        self.assertEqual(len(second), 0)

    def test_an_unreadable_table_remembers_nothing(self):
        with mock.patch.object(refused_templates, '_read', side_effect=RuntimeError('down')):
            self.assertEqual(refused_templates.hashes(), frozenset())


class ResolveTests(TestCase):
    def setUp(self):
        from dashboard.models import ScanPolicy
        ScanPolicy.objects.create(nuclei_all_templates=False)
        templategen.invalidate_template_index()
        self.addCleanup(templategen.invalidate_template_index)
        refused_templates.forget()
        self.addCleanup(refused_templates.forget)
        CVEEntry.objects.create(cve_id='CVE-2099-1', published_at=timezone.now())

    def test_a_refused_installed_template_is_skipped_and_others_are_not(self):
        with using_index({RELATIVE: GET_TEMPLATE}):
            self.assertEqual(validation.resolve_template('CVE-2099-1'), (templategen.INSTALLED_PREFIX + RELATIVE, ''))
            with mock.patch.object(refused_templates, 'hashes', return_value=frozenset({SHA})):
                path, reason = validation.resolve_template('CVE-2099-1')
            self.assertEqual((path, reason), ('', refused_templates.SKIP_REASON))
            with mock.patch.object(refused_templates, 'hashes', return_value=frozenset({'f' * 64})):
                self.assertEqual(validation.resolve_template('CVE-2099-1')[0], templategen.INSTALLED_PREFIX + RELATIVE)

    def test_the_scanner_run_does_not_send_a_refused_template(self):
        from agentapi import sentinel_dispatch
        with using_index({RELATIVE: GET_TEMPLATE}), mock.patch.object(refused_templates, 'hashes', return_value=frozenset({SHA})), \
                mock.patch.object(sentinel_dispatch, 'try_installed_template_test') as sent:
            outcomes = templategen._run_on_scanner(templategen.INSTALLED_PREFIX + RELATIVE, ['a.example.com'], Project(pk=1, slug='p'))
        sent.assert_not_called()
        self.assertEqual(len(outcomes), 1)
        self.assertTrue(outcomes[0]['error'].startswith('not tested: template skipped'))
        self.assertFalse(outcomes[0]['vulnerable'])


class OneOrganizationTests(DecisionBase):
    """One organization's Sentinels refuse the installed check. Its decision must not promise the check, and the other organization keeps it."""

    def setUp(self):
        super().setUp()
        refused_templates.forget()
        self.addCleanup(refused_templates.forget)
        templategen.invalidate_template_index()
        self.addCleanup(templategen.invalidate_template_index)
        self.theirs = Project.objects.create(name='Theirs', slug='theirs', org=Org.objects.create(name='Theirs', slug='theirs-org'), insert_date=timezone.now())
        self.cve_1 = CVEEntry.objects.create(cve_id='CVE-2099-1', cvss=7.5, kev=True, affected=RANGE, published_at=timezone.now(), title='nginx flaw', original_description='x')
        self.sub = self.host('hidden.example.com', '', '192.0.2.10')
        SentinelTask.objects.create(project=self.project, kind='nuclei_validate', target=target(), status='failed', error=REFUSAL, finished_at=timezone.now())

    def test_the_decision_says_why_and_promises_nothing(self):
        with using_index({RELATIVE: GET_TEMPLATE}):
            self.assertEqual(validation.resolve_template('CVE-2099-1', self.project.pk), ('', refused_templates.ORG_REASON))
            self.assertEqual(validation.resolve_template('CVE-2099-1', self.theirs)[1], '')
            self.assertEqual(validation.resolve_template('CVE-2099-1')[1], '')
            found = cve_decision.evaluate(self.cve_1, self.project.pk)
        text = json.dumps(found, default=str)
        self.assertNotIn('first in the validation queue', text)
        self.assertNotIn(found['outcome'], (cve_decision.INSTALLED_CHECK, cve_decision.CHECK_WRITING))
        self.assertIn("This organization's Sentinels refused the installed check", next(s for s in found['steps'] if s['step'] == 'c')['text'])

    def test_an_organization_without_a_project_does_not_count(self):
        self.theirs.delete()
        refused_templates.forget()
        with using_index({RELATIVE: GET_TEMPLATE}):
            self.assertEqual(validation.resolve_template('CVE-2099-1')[1], refused_templates.SKIP_REASON)
            found = cve_decision.evaluate(self.cve_1, self.project.pk)
        step = next(s for s in found['steps'] if s['step'] == 'c')['text']  # the same facts on a server with one organization: the check is there, and it was refused
        self.assertNotIn('No installed template', step)
        self.assertIn('does not run: the Sentinels refused this template', step)


class PauseTests(SentinelBase):
    def setUp(self):
        super().setUp()
        self.live(count=3)
        self.agent = Agent.objects.get(name='sentinel-1')

    # the pause rule is the same for every kind; nmap is one every live Sentinel of the fixture can run, so a pause is possible at all
    def refusals(self, shas, error=REFUSAL, kind='nmap'):
        SentinelTask.objects.bulk_create([SentinelTask(project=self.proj, kind=kind, target=target(sha), status='failed', error=error,
                                                       finished_at=timezone.now() - timedelta(minutes=20), agent=self.agent) for sha in shas])

    def test_one_sentinel_refusing_the_same_template_again_never_pauses_the_kind(self):
        self.refusals([SHA] * 5)
        self.assertEqual(autotune.pause_failing_kinds('auto', timezone.now()), [])
        self.assertFalse(TuningDecision.objects.filter(setting='sentinel_pause:nmap').exists())

    def test_three_different_refused_templates_on_one_sentinel_still_pause_it(self):
        self.refusals(['1' * 64, '2' * 64, '3' * 64])
        made = autotune.pause_failing_kinds('auto', timezone.now())
        self.assertEqual([(m['sentinel'], m['kind']) for m in made], [('sentinel-1', 'nmap')])

    def test_a_refusal_about_the_sentinel_itself_still_pauses(self):
        self.refusals([SHA] * 3, error='refused: this Sentinel has an old engine, and an AI-written check needs a newer one')
        made = autotune.pause_failing_kinds('auto', timezone.now())
        self.assertEqual([m['kind'] for m in made], ['nmap'])
