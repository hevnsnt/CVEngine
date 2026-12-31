"""When a question that was asked is asked again (docs/AI-REVIEWER.md, "Asked once"): another model, a week later, other words, an outage. And whose work
counts as a person's."""
import json
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from cveFeed import ai_value, precond_author, tasks, triage, validation_plan
from cveFeed.models import AIJob, CVEDetection, CVEEntry, CVEMatch, OnDemandValidation, Triage
from dashboard.models import AIProviderSettings
from startScan.models import ScanHistory, Subdomain
from tests import ai_queue
from tests.test_ai_asked_once import CHECKS, Lab
from tests.test_triage import reply


class TriageTests(Lab):
    def refused(self):
        match = self.finding()
        triage.run_triage(triage.track([match]))
        self.fake = self.model('no', 'no', reply('likely'), reply('likely'), reply('likely'))
        ai_queue.serve(self.fake)
        self.assertEqual(Triage.objects.get(match=match).status, 'error')
        return match

    def said(self, match, **change):
        """The row's diagnostic with ``change`` in it (None takes a key out)."""
        row = Triage.objects.get(match=match)
        data = {k: v for k, v in {**json.loads(row.reason), **change}.items() if v is not None}
        Triage.objects.filter(pk=row.pk).update(reason=json.dumps(data))

    def asked(self):
        return triage.sweep(self.project.pk).get('asked', 0)

    def test_another_model_after_two_unusable_answers_is_asked(self):
        self.refused()
        self.assertEqual(self.asked(), 0)
        AIProviderSettings.objects.update(model='a-better-model')
        self.assertEqual(self.asked(), 1)

    def test_the_same_model_is_asked_again_after_a_week_and_not_before(self):
        match = self.refused()
        self.said(match, time=(timezone.now() - timedelta(days=6)).isoformat())
        self.assertEqual(self.asked(), 0)
        self.said(match, time=(timezone.now() - timedelta(days=8)).isoformat())
        self.assertEqual(self.asked(), 1)

    def test_a_refusal_from_before_the_model_was_kept_is_asked_again(self):
        self.said(self.refused(), asked_with=None)
        self.assertEqual(self.asked(), 1)

    def test_a_kev_listing_after_two_unusable_answers_is_asked(self):
        match = self.refused()
        CVEEntry.objects.filter(pk=match.cve_entry_id).update(kev=True)
        fresh = CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=match.pk)
        self.assertEqual(triage.run_triage(triage.track([fresh]))['asked'], 1)

    def test_a_refused_row_takes_the_answer_the_same_question_got_later(self):
        first = self.refused()
        other = self.finding(sub=self.host('shop.example.com', '1.18.0', '192.0.2.11'))
        a, b = Triage.objects.get(match=first), Triage.objects.get(match=other)
        self.assertEqual(a.signature, b.signature, 'precondition: one question')
        self.assertEqual(triage.run_triage(triage.track([other]))['asked'], 1)
        ai_queue.serve(self.fake)
        b.refresh_from_db()
        self.assertEqual(b.status, 'triaged')
        triage.sweep(self.project.pk)
        triage.run_triage(triage.track([first]))
        a.refresh_from_db()
        self.assertEqual(a.status, 'triaged')  # the stored answer costs nothing
        self.assertFalse(AIJob.objects.filter(status='queued').exists())


class OwnChecksTests(Lab):
    """What the finding's own checks read is asked about once, and the model is shown it (``triage.ask_about_checks``)."""

    def step(self, result='version_changed', summary='nmap reports nginx 1.27.3', **over):
        return {'kind': 'nmap_sv', 'target': 'www.example.com', 'result': result, 'summary': summary, 'ran_at': timezone.now().isoformat(), **over}

    def after(self, match, *steps):
        """An automatic validation of ``match`` ended with ``steps``: whether it asks, and the row's question is answered if it does."""
        Triage.objects.filter(match=match).update(validation_steps=list(steps), validation_status='observed')
        row, d = triage.track([match])[0]
        asks = triage.ask_about_checks(row, d)
        self.asked = triage.run_triage(triage.track([match])).get('asked', 0)
        open_job = AIJob.objects.filter(kind='triage', status='queued').first()
        self.shown = json.dumps(open_job.packet['parts']) if open_job else ''
        ai_queue.serve(self.fake)
        return asks

    def setUp(self):
        super().setUp()
        self.fake = self.model(*[reply('likely')] * 9)
        self.found = self.finding()
        triage.run_triage(triage.track([self.found]))
        ai_queue.serve(self.fake)

    def test_a_new_reading_is_in_the_question_and_the_same_one_tomorrow_asks_nothing(self):
        self.assertTrue(self.after(self.found, self.step()))
        self.assertEqual(self.asked, 1)
        self.assertIn('nginx 1.27.3', self.shown)
        self.assertFalse(self.after(self.found, self.step()))  # the next day's check: another time, the same reading
        self.assertEqual(self.asked, 0)
        self.assertTrue(self.after(self.found, self.step(summary='nmap reports nginx 1.28.0')))
        self.assertEqual(self.asked, 1)

    def test_a_check_that_did_not_reproduce_it_is_asked_about(self):
        self.assertTrue(self.after(self.found, self.step(result='no_match', summary='the template did not match')))
        self.assertEqual(self.asked, 1)

    def test_a_version_read_again_and_a_check_that_did_not_run_are_no_news(self):
        for step in (self.step(result='observed', summary='nmap reports nginx 1.18.0'), self.step(result='reaffirmed', summary='nginx 1.18.0 is in range'),
                     self.step(result='failed', summary='timed out'), self.step(result='blocked', summary='out of scope')):
            self.assertFalse(self.after(self.found, step), step['result'])
            self.assertEqual(self.asked, 0)

    def test_a_rescan_of_the_same_evidence_asks_nothing_about_a_reading_that_was_read(self):
        self.after(self.found, self.step())
        again = Subdomain.objects.get(pk=self.found.subdomain_id)
        addresses = list(again.ip_addresses.all())
        again.pk, again.scan_history = None, ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        again.save()
        again.ip_addresses.set(addresses)
        copy = CVEMatch.objects.get(pk=self.found.pk)
        copy.pk, copy.subdomain = None, again
        copy.save()
        copy = CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=copy.pk)
        row, d = triage.track([copy])[0]
        self.assertEqual((row.status, row.review_nonce), ('triaged', Triage.objects.get(match=self.found).review_nonce))
        self.assertFalse(self.after(copy, self.step()))
        self.assertEqual(self.asked, 0)

    def test_an_answer_under_other_guidance_is_not_taken_for_this_question(self):
        self.after(self.found, self.step())
        row, d = triage.track([self.found])[0]
        before = triage.check_mark(row, d)
        CVEDetection.objects.create(cve_entry=self.cve, source='ai', strategy={'summary': 'Only with the example module.'})
        fresh = CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=self.found.pk)
        self.assertNotEqual(triage.check_mark(*triage.track([fresh])[0]), before)


class WorthTests(Lab):
    def worth(self, nonce):
        match = self.finding()
        row, d = triage.track([match])[0]
        self.assertEqual(triage._worth([(row, d)]), ai_value.REST)
        triage.request_fresh_review(row, d, nonce)
        return triage._worth(triage.track([match]))

    def test_an_automatic_validation_is_not_a_person(self):
        self.assertEqual(self.worth('4711'), ai_value.REST)  # what every validation used to set, whoever asked for it

    def test_a_changed_detection_record_is_not_a_person(self):
        self.assertEqual(self.worth(triage.STRATEGY_NONCE + 'abc'), ai_value.REST)

    def test_a_person_waits_for_a_day_not_for_ever(self):
        self.assertEqual(self.worth(triage.person_nonce(mock.Mock(pk=7))), ai_value.PERSON)
        row = Triage.objects.get()
        row.review_nonce = f'{triage.PERSON_NONCE}7:{int((timezone.now() - timedelta(days=2)).timestamp())}'
        self.assertFalse(triage.person_waits(row))

    def validated(self, source):
        match = self.finding()
        job = OnDemandValidation.objects.create(match=match, project=self.project, source=source)
        with mock.patch.object(validation_plan, 'plan', return_value=({'check_kinds': [], 'generate_template': False, 'reason': 'r', 'source': 'ai'}, True)) as plan, \
                mock.patch('cveFeed.validation_authority.require_authority'), \
                mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda hosts, project=None: list(hosts)):
            out = tasks.validate_match_on_demand(job.pk)
        asked = AIJob.objects.filter(kind='triage').first()
        self.assertIsNotNone(asked, out)
        return asked.priority, plan.call_args.kwargs['person']

    def test_the_real_automatic_validation_of_a_low_value_match_is_low_value_work(self):
        self.assertEqual(self.validated('automatic'), (ai_value.REST, False))

    def test_the_real_validation_a_person_asked_for_is_a_persons(self):
        self.assertEqual(self.validated('manual'), (ai_value.PERSON, True))


class PlanTests(Lab):
    def ask(self, row, person=False, checks=CHECKS):
        host = {'ports': [{'number': 443, 'product': 'nginx', 'version': '1.18.0'}]}
        return validation_plan.plan(self.project.pk, row, self.cve, {'source': 'port'}, checks, ('', 'no template'), host=host, person=person)[0]

    def test_a_person_who_waits_for_a_plan_the_system_asked_for_moves_it_up(self):
        row = Triage.objects.get(match=self.finding())
        job = self.ask(row)['job']
        self.assertEqual(AIJob.objects.get(pk=job).priority, ai_value.REST)
        self.assertEqual(self.ask(row, person=True)['job'], job)
        self.assertEqual(AIJob.objects.get(pk=job).priority, ai_value.PERSON)
        self.ask(row)
        self.assertEqual(AIJob.objects.get(pk=job).priority, ai_value.PERSON)  # and the system's next look does not move it back

    def answered(self):
        row = Triage.objects.get(match=self.finding())
        self.ask(row)
        ai_queue.serve(self.model({'check_kinds': ['nmap_sv'], 'generate_template': False, 'reason': 'The version decides it.'}))
        self.assertEqual(self.ask(row)['source'], 'ai')
        return row

    def test_other_words_of_the_cve_are_another_plan(self):
        row = self.answered()
        self.cve.original_description = 'The flaw is reached only through an example the administrator adds.'
        self.assertEqual(self.ask(row)['source'], 'pending')

    def test_other_checks_on_offer_are_another_plan(self):
        row = self.answered()
        self.assertEqual(self.ask(row, checks=[*CHECKS, {'kind': 'http_head', 'label': 'Read the headers'}])['source'], 'pending')

    def refused(self):
        row = Triage.objects.get(match=self.finding())
        self.ask(row)
        ai_queue.serve(self.model('no', 'no'))
        self.assertEqual(self.ask(row)['source'], 'policy_fallback')
        return row

    def test_another_model_after_two_unusable_plans_is_asked(self):
        row = self.refused()
        AIProviderSettings.objects.update(model='a-better-model')
        self.assertEqual(self.ask(row)['source'], 'pending')

    def test_the_same_model_is_asked_for_the_plan_again_after_a_week(self):
        row = self.refused()
        AIJob.objects.update(finished_at=timezone.now() - timedelta(days=6))
        self.assertEqual(self.ask(row)['source'], 'policy_fallback')
        AIJob.objects.update(finished_at=timezone.now() - timedelta(days=8))
        self.assertEqual(self.ask(row)['source'], 'pending')


class PreconditionTests(Lab):
    def setUp(self):
        super().setUp()
        self.row = CVEDetection.objects.create(cve_entry=self.cve, source='rules', strategy={'summary': 's'})
        self.finding()  # a precondition decides a match: a CVE no host has is not asked about
        patched = mock.patch.object(precond_author, 'budget_left', return_value=10)
        patched.start()
        self.addCleanup(patched.stop)

    def test_a_question_an_outage_ended_is_asked_again(self):
        self.assertEqual(precond_author.author_precond(), 1)
        AIJob.objects.update(status='failed', error_category='provider_rate_limit', finished_at=timezone.now())
        self.assertEqual(precond_author.author_precond(), 0)  # not in the same hour
        self.row.refresh_from_db()
        self.assertIsNone(self.row.precond_asked_at)  # nothing was answered
        AIJob.objects.update(finished_at=timezone.now() - timedelta(days=2))
        self.assertEqual(precond_author.author_precond(), 1)

    def test_a_question_that_keeps_failing_waits_until_its_jobs_are_gone(self):
        for _ in range(3):
            self.assertEqual(precond_author.author_precond(), 1)
            AIJob.objects.update(status='failed', finished_at=timezone.now() - timedelta(days=2))
        self.assertEqual(precond_author.author_precond(), 0)
        AIJob.objects.all().delete()  # after ai_jobs.KEEP
        self.assertEqual(precond_author.author_precond(), 1)

    def test_a_cve_whose_words_changed_is_asked_again(self):
        for kept in (True, False):  # while the finished job is there, and after it was deleted
            self.assertEqual(precond_author.author_precond(), 1)
            AIJob.objects.filter(status='queued').update(status='applied', finished_at=timezone.now())
            self.assertEqual(precond_author.author_precond(), 0)
            if not kept:
                AIJob.objects.all().delete()
            CVEEntry.objects.filter(pk=self.cve.pk).update(synced_at=timezone.now())  # the feed's daily refresh: the same words
            self.assertEqual(precond_author.author_precond(), 0)
            # every writer of a CVE's words moves synced_at (cveFeed.service_features rests on that too)
            CVEEntry.objects.filter(pk=self.cve.pk).update(original_description=f'It needs an example the administrator adds ({kept}).', synced_at=timezone.now())
        self.assertEqual(precond_author.author_precond(), 1)

    def test_two_unusable_rules_are_no_answer_for_another_model(self):
        self.assertEqual(precond_author.author_precond(), 1)
        job = AIJob.objects.get()
        AIJob.objects.update(status='applied', finished_at=timezone.now(), context={**job.context, 'unusable': True})
        self.assertEqual(precond_author.author_precond(), 0)
        AIProviderSettings.objects.update(model='a-better-model')
        self.assertEqual(precond_author.author_precond(), 1)
