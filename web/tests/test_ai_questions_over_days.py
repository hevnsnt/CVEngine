"""AI questions over many days: outages in the middle of a batch, a real change of the words of a CVE, and a KEV listing after the day's questions are used."""
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.utils import timezone

from cveFeed import ai_value, precond_author, tasks, triage
from cveFeed.models import AIJob, AutomaticValidation, CVEDetection, CVEEntry, CVEMatch, HygieneFinding, OnDemandValidation, Triage, TriageCall
from cvengine.ai_providers import AIProviderError
from dashboard.models import AIProviderSettings
from tests import ai_queue
from tests.test_ai_asked_once import Lab
from tests.test_triage import reply

PLAN = '{"check_kinds": [], "generate_template": false, "reason": "The version decides it."}'
REAL_NOW = timezone.now


def later(days):
    return mock.patch('django.utils.timezone.now', side_effect=lambda: REAL_NOW() + timedelta(days=days))


class OutageTests(Lab):
    def test_an_outage_in_the_middle_of_a_batch_loses_no_finding(self):
        for n in range(12):
            self.finding(self.cve_of(7200 + n, title=f'nginx flaw {n}', cvss=7.0))
        triage.sweep(self.project.pk)
        fake = self.model()
        fake.complete.side_effect = [reply('likely')] * 5 + [AIProviderError('down', category='provider_rate_limit')] * 7
        ai_queue.serve(fake)
        states = sorted(Triage.objects.values_list('status', flat=True))
        self.assertEqual((states.count('triaged'), states.count('error')), (5, 7), states)
        fake.complete.side_effect = [reply('likely')] * 7
        triage.sweep(self.project.pk)
        ai_queue.serve(fake)
        self.assertEqual(set(Triage.objects.values_list('status', flat=True)), {'triaged'})

    def refused(self, match):
        triage.run_triage(triage.track([match]))
        ai_queue.serve(self.model('no', 'no'))
        self.assertEqual(Triage.objects.get(match=match).status, 'error')

    def test_a_refused_question_waits_a_week_and_a_bulk_model_change_asks_now(self):
        self.refused(self.finding())
        asked = {}
        for day in (1, 6):
            with later(day):
                asked[day] = triage.sweep(self.project.pk).get('asked', 0)
        self.assertEqual(asked, {1: 0, 6: 0})
        AIProviderSettings.objects.update(bulk_model='another-bulk-model', use_bulk_model=True)
        self.assertEqual(triage.sweep(self.project.pk).get('asked', 0), 1)

    def test_a_refused_question_is_asked_after_400_days(self):
        self.refused(self.finding())
        with later(400):
            self.assertEqual(triage.sweep(self.project.pk).get('asked', 0), 1)

    def test_a_kev_listing_asks_a_triaged_and_a_refused_finding_again(self):
        good, bad = self.finding(self.cve_of(7300)), self.finding(self.cve_of(7301, title='another'))
        triage.run_triage(triage.track([good]))
        ai_queue.serve(self.model(reply('likely')))
        self.refused(bad)
        CVEEntry.objects.update(kev=True)
        fresh = list(CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain'))
        self.assertEqual(triage.run_triage(triage.track(fresh))['asked'], 2)
        self.assertEqual(set(AIJob.objects.filter(status='queued').values_list('priority', flat=True)), {ai_value.KEV})


class PlanDays(Lab):
    def validate(self, match, fake):
        job = OnDemandValidation.objects.create(match=match, project=self.project, source='automatic')
        with mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda hosts, project=None: list(hosts)), \
                mock.patch('cveFeed.tasks.validate_match_on_demand.apply_async'):
            tasks.validate_match_on_demand(job.pk)
            ai_queue.serve(fake)
            job.refresh_from_db()
            if job.status == 'queued':
                tasks.validate_match_on_demand(job.pk)
                ai_queue.serve(fake)
        ago = timezone.now() - timedelta(days=1)
        OnDemandValidation.objects.filter(pk=job.pk).update(status='completed', finished_at=ago, created_at=ago)

    def test_seven_validations_of_unchanged_evidence(self):
        match = self.finding()
        fake = self.model()
        fake.complete.side_effect = lambda system, user: PLAN if 'VALIDATION_CONTEXT' in user else reply('likely')
        counts = []
        for _ in range(7):
            self.validate(match, fake)
            counts.append((AIJob.objects.filter(kind='validation_plan').count(), AIJob.objects.filter(kind='triage').count()))
        self.assertEqual(counts[1:], [counts[1]] * 6, counts)  # nothing more after the second
        self.assertLessEqual(counts[-1][0], 2, counts)
        self.assertLessEqual(counts[-1][1], 2, counts)


class WorthOfOtherKinds(Lab):
    def test_an_automatic_validation_of_a_hygiene_finding_is_low_value(self):
        root = User.objects.create_superuser('days-root', 'r@example.com', 'x')
        HygieneFinding.objects.create(domain=self.domain, host='www.example.com', check_name='spf_missing', severity=3, title='No SPF record')
        row, _ = triage.track(list(HygieneFinding.objects.select_related('domain')))[0]
        for source, want in (('automatic', ai_value.REST), ('host_review', ai_value.REST), ('manual', ai_value.PERSON)):
            AIJob.objects.all().delete()
            TriageCall.objects.all().delete()
            Triage.objects.update(status='pending', verdict=None)
            job = AutomaticValidation.objects.create(triage=row, project=self.project, source=source, signature=row.signature,
                                                     requested_by=root if source == 'manual' else None)
            with mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda hosts, project=None: list(hosts)):
                out = tasks.automatic_validate_finding(job.pk)
            asked = AIJob.objects.filter(kind='triage').first()
            self.assertIsNotNone(asked, (source, out))
            self.assertEqual(asked.priority, want, source)
            AutomaticValidation.objects.all().delete()


class CapTests(Lab):
    def caps(self):
        return mock.patch.object(triage, 'cap', side_effect=lambda name: {'TRIAGE_MAX_PER_PROJECT_DAY': 5}.get(name, 100))

    def test_a_kev_listing_is_triaged_although_lesser_findings_used_the_days_questions(self):
        for n in range(6):
            self.finding(self.cve_of(7400 + n, title=f'nginx flaw {n}'))
        fake = self.model()
        fake.complete.side_effect = lambda *a: reply('likely')
        with self.caps():
            self.assertGreaterEqual(triage.sweep(self.project.pk)['asked'], 4)  # one of the five is kept
            ai_queue.serve(fake)
            self.assertEqual(triage.sweep(self.project.pk)['asked'], 0)  # nothing is left for lesser ones
            kev = self.finding(self.cve_of(7499, title='listed at noon', kev=True))
            triage.sweep(self.project.pk)
            ai_queue.serve(fake)
        self.assertEqual(Triage.objects.get(match=kev).status, 'triaged')

    def test_a_kev_question_takes_a_place_of_lesser_ones_that_are_only_queued(self):
        """The lesser questions are queued and no call was made: they still hold all of the day's places."""
        for n in range(6):
            self.finding(self.cve_of(7500 + n, title=f'nginx flaw {n}'))
        with self.caps():
            triage.sweep(self.project.pk)
            kev = self.finding(self.cve_of(7599, title='listed at noon', kev=True))
            triage.sweep(self.project.pk)
        wanted = Triage.objects.get(match=kev).pk
        self.assertTrue(any(pk == wanted for job in AIJob.objects.filter(kind='triage') for pk, _ in job.context['rows']))


class Words(Lab):
    def setUp(self):
        super().setUp()
        self.row = CVEDetection.objects.create(cve_entry=self.cve, source='rules', strategy={'summary': 's'})
        self.finding()  # a precondition decides a match: a CVE no host has is not asked about
        patched = mock.patch.object(precond_author, 'budget_left', return_value=10)
        patched.start()
        self.addCleanup(patched.stop)

    def answered(self):
        self.assertEqual(precond_author.author_precond(), 1)
        AIJob.objects.update(status='applied', finished_at=timezone.now())
        precond_author.author_precond()
        AIJob.objects.all().delete()

    def test_words_changed_the_way_the_feed_writes_them_are_asked_again(self):
        self.answered()
        cve = CVEEntry.objects.get(pk=self.cve.pk)
        cve.original_description = 'The flaw is reached only through an example the administrator adds.'
        cve.save(update_fields=['original_description', 'synced_at'])
        self.assertEqual(precond_author.author_precond(), 1)

    def test_a_sync_with_the_same_words_asks_nothing(self):
        self.answered()
        for _ in range(3):
            CVEEntry.objects.get(pk=self.cve.pk).save()
            self.assertEqual(precond_author.author_precond(), 0)

    def test_a_long_outage_does_not_end_the_question(self):
        asked = 0
        for day in range(0, 40, 2):
            with later(day):
                asked += precond_author.author_precond()
                AIJob.objects.filter(status='queued').update(status='failed', error_category='provider_rate_limit', finished_at=timezone.now())
                AIJob.objects.filter(finished_at__lt=timezone.now() - timedelta(days=30)).delete()
        self.assertGreaterEqual(asked, 4)
