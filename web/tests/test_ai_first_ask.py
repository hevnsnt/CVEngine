"""The host review is asked once: the request itself carries everything the answer must keep to, and a slip that decides nothing is put right here
instead of asking the whole host again on the main model (docs/AI-REVIEWER.md, "Asked once")."""
import json
from datetime import timedelta

from django.utils import timezone

from cveFeed import host_review, reviewer
from cveFeed.models import AIJob, CVEEntry, FindingReview, HostReview, HostState, Triage
from startScan.models import Port
from tests import ai_queue
from tests.test_host_review_job import HOST, Fixture

BLOCKS = {'anthropic': {'provider': 'anthropic', 'api_key': 'k', 'model': 'claude-opus-5-5'},
          'openai': {'provider': 'openai', 'api_key': 'k', 'model': 'gpt-6'},
          'openrouter': {'provider': 'openrouter', 'api_key': 'k', 'model': 'm'}}


class FirstRequestTests(Fixture):
    def request_body(self, job, block):
        """The body the reviewer container posts to the provider for this job, built by the container's own code."""
        jobs = ai_queue.container()
        from cvengine_reviewer import llm
        target = llm.Target(block)
        level = (llm.structured_levels(target, job['schema']) or ('none',))[0]
        return level, json.dumps(llm._request(target, job['system'], jobs.job_message(job), job['schema'], job['options'], None, None, level)[2])

    def test_a_provider_that_is_not_sent_the_schema_is_told_every_code_it_may_answer(self):
        self.match()
        job = self.queue().ai_job
        handed = {'system': job.packet['system'], 'parts': job.packet['parts'], 'schema': job.packet['schema'], 'options': job.packet['options']}
        for name, block in BLOCKS.items():
            level, body = self.request_body(handed, block)
            self.assertEqual(level, 'none', name)  # the schema is not in the request, so the prompt has to say it
            for code in (*reviewer.REASON_CODES, host_review.SAME_AS, *reviewer.VERDICTS, *reviewer.CONFIDENCES, *host_review.STEP_REASONS):
                self.assertIn(code, body, f'{name} is never told {code}')

    def test_the_prompt_names_every_code_with_its_meaning_and_asks_for_less_than_is_kept(self):
        self.assertEqual(set(host_review.REASON_WORDS), {*reviewer.REASON_CODES, host_review.SAME_AS})
        self.assertNotIn("the schema's codes", host_review.system_prompt())
        self.assertLess(host_review.NOTE_ASK, host_review.NOTE_CHARS)
        self.assertLess(host_review.HOST_NOTE_ASK, host_review.HOST_NOTE_CHARS)


class OneCallTests(Fixture):
    def slip(self):
        return self.body({'f1': {'verdict': 'true_open', 'confidence': 'high', 'reason_code': 'version_in_range', 'same_as': 'f1', 'note': 'word ' * 200}},
                         host_note='word ' * 300, reason='all_good')

    def test_a_long_note_an_unknown_reason_code_and_a_finding_that_names_itself_cost_no_second_call(self):
        self.match()
        review = self.deliver(self.queue(), self.slip())
        self.assertEqual((self.outcome, review.status), ('applied', 'applied'))
        job = AIJob.objects.get(pk=review.ai_job_id)
        self.assertEqual((job.stage, job.attempt), ('host_review', 1))
        row = FindingReview.objects.get(host_review=review)
        self.assertEqual((row.verdict, row.confidence, row.reason_code), ('true_open', 'high', 'other'))
        self.assertLessEqual(len(row.note), host_review.NOTE_CHARS)
        self.assertLessEqual(len(review.host_note), host_review.HOST_NOTE_CHARS)
        self.assertEqual(job.context['adjusted'], {'long_note': 2, 'reason_code': 2, 'same_as_itself': 1})  # counted, not hidden

    def test_what_the_reply_says_about_a_finding_is_never_guessed_and_why_a_repair_was_needed_is_kept(self):
        self.match()
        review = self.queue()
        self.deliver(review, self.body({'f1': ('closed', 'high')}))
        self.assertEqual(self.outcome, 'retry')
        job = AIJob.objects.get(pk=review.ai_job_id)
        self.assertEqual((job.stage, job.context['repair_reason']), ('host_review_repair', 'a verdict is not one of the verdicts'))
        self.assertFalse(FindingReview.objects.exists())


class UnchangedHostTests(Fixture):
    def due(self, now=None):
        return host_review.due_hosts(10, now or timezone.now())

    def test_a_check_that_is_only_queued_does_not_make_the_paid_answer_stale(self):
        match = self.match()
        review = self.queue()
        for status in ('pending', 'failed', 'skipped_blocked'):
            Triage.objects.filter(match=match).update(validation_status=status)
            state = HostState.objects.get(project=self.proj, host=HOST)
            self.assertTrue(host_review.same_state(state, host_review.open_rows(self.proj, HOST), review.state_key), status)
        review = self.deliver(review, self.body({'f1': ('true_open', 'high')}))
        self.assertEqual(review.status, 'applied')

    def test_a_check_that_answered_is_a_new_state(self):
        match = self.match()
        review = self.queue()
        Triage.objects.filter(match=match).update(validation_status='clean')
        self.assertEqual(self.deliver(review, self.body({'f1': ('true_open', 'high')})).status, 'stale')

    def test_a_review_stored_with_the_old_key_still_stands(self):
        match = self.match()
        Triage.objects.filter(match=match).update(validation_status='pending')
        review = self.deliver(self.queue(), self.body({'f1': ('true_open', 'high')}))
        state, rows = HostState.objects.get(project=self.proj, host=HOST), host_review.open_rows(self.proj, HOST)
        old = host_review._state_hash(host_review.services_digest(host_review._load_sub(state)), rows, '', settled=False, intelligence=False)
        self.assertNotEqual(old, review.state_key)
        HostReview.objects.filter(pk=review.pk).update(state_key=old, created_at=timezone.now() - timedelta(days=3))
        CVEEntry.objects.update(synced_at=timezone.now() - timedelta(days=4))  # the feed said nothing about its critical CVE since
        self.assertEqual(self.due(), [])

    def test_a_host_whose_two_replies_were_unusable_is_not_asked_again_until_it_changes(self):
        self.match()
        review = self.queue()
        self.deliver(review, text='no')
        review = self.deliver(review, text='no')
        self.assertEqual(review.status, 'failed')
        later = timezone.now() + timedelta(days=5)
        self.assertEqual(self.due(later), [])  # the same question on the same evidence
        Port.objects.filter(pk=self.port.pk).update(version='9.9')
        self.assertEqual(self.due(later), [(self.proj, HOST)])  # new evidence is a new question

    def test_a_person_may_still_ask_that_host_again(self):
        self.match()
        review = self.queue()
        self.deliver(review, text='no')
        self.deliver(review, text='no')
        self.assertEqual(self.queue().status, 'queued')
