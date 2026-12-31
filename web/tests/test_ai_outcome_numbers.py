"""The AI numbers (cveFeed.ai_outcomes): whose they are, what counts as a decision and what it cost, and what the feed must still say."""
from datetime import timedelta

from django.contrib.auth.models import User
from django.core.cache import cache
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi.auth import create_token
from cveFeed import activity, ai_outcomes, proof
from cveFeed.models import AgentActivity, AIPriceRate, AIUsage, CVEMatch, FindingDecision, GeneratedTemplate
from dashboard.models import Org, Project
from startScan.models import IpAddress
from tests import test_reviewer
from tests.test_agentapi import call
from tests.test_ai_asked_once import Lab
from tests.test_tenancy import client_for


class NumbersTests(Lab):
    def setUp(self):
        super().setUp()
        cache.clear()
        AIPriceRate.objects.create(provider='anthropic', model='m', input_per_million_usd=100, output_per_million_usd=400, source_url='https://example.com', as_of='2026-01-01')

    def call(self, project=None, **over):
        AIUsage.objects.create(**{'provider': 'anthropic', 'model': 'm', 'stage': 'finding_review', 'status': 'succeeded', 'input_tokens': 1000, 'output_tokens': 1000,
                                  'project': project or self.project, 'started_at': timezone.now() - timedelta(minutes=5), **over})

    def test_the_checks_written_for_another_organization_are_not_in_this_projects_feed(self):
        org = Org.objects.create(name='Other', slug='other-tenant')
        other = Project.objects.create(name='Other', slug='other-tenant', org=org, insert_date=timezone.now())
        self.call()
        GeneratedTemplate.objects.create(cve_entry=self.cve_of(7801), template_id='t', yaml='id: t', status=GeneratedTemplate.STATUS_VALID, validated_at=timezone.now())
        AgentActivity.objects.all().delete()
        ai_outcomes.hourly()
        self.assertFalse(AgentActivity.objects.filter(project=other).exists())
        line = AgentActivity.objects.get(project=self.project)
        self.assertNotIn('1 written', line.message)  # this project has no match of that CVE and asked for no check

    def test_a_check_for_a_cve_of_this_project_is_in_its_feed(self):
        cve = self.cve_of(7802)
        self.finding(cve)
        GeneratedTemplate.objects.create(cve_entry=cve, template_id='t', yaml='id: t', status=GeneratedTemplate.STATUS_VALID, validated_at=timezone.now())
        AgentActivity.objects.all().delete()
        ai_outcomes.hourly()
        self.assertIn('1 written, 1 passed', AgentActivity.objects.get(project=self.project).message)

    def proven(self):
        match = self.finding()
        ai_outcomes.settle(self.project.pk)
        self.prove(match)
        self.assertEqual(ai_outcomes.settle(self.project.pk)['proven'], 1)
        return match

    def counted(self):
        return ai_outcomes.effectiveness(self.project.pk, now=timezone.now())['periods'][0]['proven']

    def test_a_proof_is_not_taken_back_because_its_check_did_not_run_again(self):
        match = self.proven()
        CVEMatch.objects.update(template_result='', template_id='', template_address='')  # a rescan's new copy of the match, not checked yet
        self.assertEqual(ai_outcomes.settle(self.project.pk)['proven'], 0)
        self.assertEqual(self.counted(), 1)
        self.prove(match)
        self.assertEqual(ai_outcomes.settle(self.project.pk)['proven'], 0)  # nor proven a second time
        self.assertEqual(self.counted(), 1)

    def test_what_the_proof_rule_does_not_call_proven_is_never_counted(self):
        """One definition (cveFeed.proof): a check's word with no stored answer of the host is no proof, in the decision, the hour's line or the measure."""
        match = self.finding()
        ai_outcomes.settle(self.project.pk)
        CVEMatch.objects.filter(pk=match.pk).update(template_result='vulnerable', template_id='lab-check')
        self.assertEqual(proof.facet_of(CVEMatch.objects.get(pk=match.pk)), 'might_be_affected')
        self.assertEqual(ai_outcomes.settle(self.project.pk), {'proven': 0, 'ruled_out': 0})
        self.assertEqual(self.counted(), 0)
        self.assertEqual(ai_outcomes.waiting(self.project.pk)['findings'], 1)  # it still waits for its fact

    def test_a_proof_of_an_address_the_host_left_is_taken_back(self):
        match = self.proven()
        self.sub.ip_addresses.set([IpAddress.objects.create(address='198.51.100.9')])
        self.assertEqual(proof.facet_of(CVEMatch.objects.get(pk=match.pk)), 'might_be_affected')
        self.assertEqual(ai_outcomes.settle(self.project.pk), {'proven': 0, 'ruled_out': 0})
        self.assertEqual(self.counted(), 0)
        self.prove(match)  # the check answers at the new address: one decision in the period, not two
        self.assertEqual((ai_outcomes.settle(self.project.pk)['proven'], self.counted()), (1, 1))

    def test_a_proof_that_was_only_a_version_read_is_taken_back(self):
        self.proven()
        CVEMatch.objects.update(template_result='version_only')  # what the update step recheck_installed_version_hits writes
        ai_outcomes.settle(self.project.pk)
        self.assertEqual(self.counted(), 0)

    def test_an_absence_is_not_counted_as_ruled_out(self):
        self.decided(ai_verdict='not_affected', ai_reason='Closed automatically: the host no longer matches this CVE (the version moved out of the affected '
                                                          'range or the product is gone).')
        self.assertEqual(ai_outcomes.effectiveness(self.project.pk)['periods'][0]['ruled_out'], 0)

    def test_the_facts_of_many_findings_are_read_without_a_question_each(self):
        def cost():
            with CaptureQueriesContext(connection) as seen:
                ai_outcomes.waiting(self.project.pk)
            return len(seen)
        self.finding(self.cve_of(7810))
        few = cost()
        for n in range(8):
            self.finding(self.cve_of(7811 + n))
        self.assertEqual(cost(), few)

    def test_a_finding_that_was_open_for_weeks_and_is_ruled_out_again_is_another_decision(self):
        self.decided(distro_status='patched')
        CVEMatch.objects.update(distro_status='')
        ai_outcomes.settle(self.project.pk)
        FindingDecision.objects.update(decided_at=timezone.now() - timedelta(days=20))
        CVEMatch.objects.update(distro_status='patched')
        self.assertEqual(ai_outcomes.settle(self.project.pk)['ruled_out'], 1)

    def test_a_flex_call_costs_half(self):
        self.call(service_tier='flex')
        self.assertEqual(ai_outcomes.effectiveness(self.project.pk)['periods'][0]['usd'], '0.2500')
        self.call()
        cache.clear()
        self.assertEqual(ai_outcomes.effectiveness(self.project.pk)['periods'][0]['usd'], '0.7500')

    def test_each_project_sees_its_own_calls_only(self):
        other = Project.objects.create(name='Two', slug='two', org=self.org, insert_date=timezone.now())
        self.call()
        self.call(other)
        self.call(other)
        self.assertEqual([ai_outcomes.effectiveness(p.pk)['periods'][0]['calls'] for p in (self.project, other)], [1, 2])

    def test_a_finding_that_flaps_is_counted_once(self):
        match = self.finding()
        ai_outcomes.settle(self.project.pk)
        total = 0
        for state in ('patched', '', 'patched', '', 'patched'):
            CVEMatch.objects.filter(pk=match.pk).update(distro_status=state)
            total += ai_outcomes.settle(self.project.pk)['ruled_out']
        self.assertEqual(total, 1)

    def decided(self, **change):
        match = self.finding()
        ai_outcomes.settle(self.project.pk)
        CVEMatch.objects.filter(pk=match.pk).update(**change)
        ai_outcomes.settle(self.project.pk)

    def test_the_cost_of_a_decision_is_not_given_when_part_of_the_calls_have_no_price(self):
        self.proven()
        self.call()
        for _ in range(9):
            self.call(model='claude-opus-unpriced', stage='host_review')
        day = ai_outcomes.effectiveness(self.project.pk)['periods'][0]
        self.assertEqual((day['calls'], day['unpriced_calls'], day['decisions']), (10, 9, 1))
        self.assertIsNone(day['usd_per_decision'], day)

    def test_what_a_person_closed_is_no_result_of_the_ai(self):
        user = User.objects.create_user('rs-person', password='x')
        self.decided(remediation_status='false_positive', remediation_by=user)
        self.assertEqual(ai_outcomes.effectiveness(self.project.pk)['periods'][0]['decisions'], 0)

    def test_no_decision_has_no_cost_per_decision(self):
        self.call()
        day = ai_outcomes.effectiveness(self.project.pk)['periods'][0]
        self.assertEqual((day['decisions'], day['usd_per_decision'], day['calls_per_decision'], day['usd']), (0, None, None, '0.5000'))


class FeedTests(Lab):
    def test_a_refused_plan_is_still_in_the_feed(self):
        for n, reason in enumerate(('The version decides it.', 'AI planning failed (provider_auth); generic external checks deferred.', 'The version decides it.')):
            entry = activity.log('confirm', f'Validation request #{n}: choosing permitted checks for CVE-2099-1', project=self.project, status='running')
            activity.settle(entry, 'done', f'Validation request #{n}: {reason}')  # tasks.validate_match_on_demand, as it is written there
        self.assertTrue(AgentActivity.objects.filter(message__contains='provider_auth').exists(), list(AgentActivity.objects.values_list('message', flat=True)))


class HttpTests(test_reviewer.Fixture):
    def test_another_tenant_reads_nothing(self):
        AIUsage.objects.create(provider='anthropic', model='m', stage='finding_review', status='succeeded', project=self.proj)
        org = Org.objects.create(name='Else', slug='else-org')
        Project.objects.create(name='Else', slug='else-proj', insert_date=timezone.now(), org=org)
        stranger = User.objects.create_user('numbers-stranger')
        _, raw = create_token(stranger, 'numbers-stranger')
        self.assertIn(call(raw, 'GET', '/api/v1/projects/rev-proj/ai/effectiveness')[0], (403, 404))
        self.assertNotEqual(client_for(stranger).get('/cve/api/settings/ai/usage?days=1&cost=0').status_code, 200)
        _, admin = create_token(self.admin, 'numbers-admin')
        status, data = call(admin, 'GET', '/api/v1/projects/rev-proj/ai/effectiveness')
        self.assertEqual((status, data['periods'][0]['calls']), (200, 1))
        self.assertNotIn('shared_stages', data['periods'][0])
