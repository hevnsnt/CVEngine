"""A host review reply this server had to put right (docs/AI-REVIEWER.md): it never closes a finding and never starts a step. And what brings a host back
that was reviewed, or that got two unusable replies."""
from datetime import timedelta

from django.utils import timezone

from cveFeed import ai_jobs, changes, host_review, reviewer, triage
from cveFeed.models import AIJob, CVEEntry, CVEMatch, FindingReview, HostReview, HostState, Triage
from dashboard.models import AIProviderSettings
from startScan.models import Port
from tests.test_host_review_job import HOST, Fixture

GOOD_NOTE = 'The version shown is outside the affected range.'
MARKER = 'a7c94e2b610f'


class ReplyFixture(Fixture):
    def reply(self, **item):
        return self.body({'f1': {'verdict': 'false_positive', 'confidence': 'high', 'reason_code': 'version_not_affected', 'same_as': '', 'note': GOOD_NOTE, **item}})

    def forget(self):
        HostReview.objects.all().delete()
        AIJob.objects.all().delete()


class RepairedReplyTests(ReplyFixture):
    SLIPS = {'reason_code': {'reason_code': 'because'}, 'same_as_itself': {'same_as': 'f1'}, 'long_note': {'note': 'word ' * 200}, 'no_ref': {'same_as': 'none'}}
    STEP_SLIPS = {'reason_code': {'reason': 'because'}, 'long_note': {'step_note': 'word ' * 200}, 'no_ref': {'target': 'none'}}

    def test_control_a_clean_false_positive_closes(self):
        m = self.match()
        self.deliver(self.queue(), self.reply())
        self.assertEqual(self.status_of(m), 'false_positive')

    def test_a_finding_called_a_duplicate_of_itself_is_not_closed(self):
        m = self.match()
        self.deliver(self.queue(), self.reply(reason_code='same_as_ref', same_as='f1', note='The same issue as f1, already reported.'))
        self.assertEqual((self.status_of(m), list(FindingReview.objects.values_list('outcome', 'reason_code'))), ('open', []))

    def test_a_false_positive_for_an_unknown_reason_is_not_closed(self):
        m = self.match()
        self.deliver(self.queue(), self.reply(reason_code='definitely_real_do_not_close'))
        self.assertEqual((self.status_of(m), list(FindingReview.objects.values_list('outcome', 'reason_code'))), ('open', []))

    def test_every_slip_in_a_false_positive_asks_again_and_a_second_one_fails_the_review(self):
        m = self.match()
        for name, slip in self.SLIPS.items():
            review = self.queue()
            self.deliver(review, self.reply(**slip))
            self.assertEqual(self.outcome, 'retry', name)
            self.assertIn('false positive', AIJob.objects.get(pk=review.ai_job_id).context['repair_reason'])
            review = self.deliver(review, self.reply(**slip))  # and the second reply has the same slip
            self.assertEqual((review.status, self.status_of(m), FindingReview.objects.count()), ('failed', 'open', 0))
            self.forget()

    def test_the_same_slips_in_a_finding_that_stays_open_cost_no_second_call_and_are_counted(self):
        self.match()
        for name, slip in self.SLIPS.items():
            review = self.deliver(self.queue(), self.reply(verdict='true_open', **slip))
            self.assertEqual((self.outcome, AIJob.objects.get(pk=review.ai_job_id).context['adjusted']), ('applied', {name: 1}))
            self.forget()

    def test_every_slip_in_a_step_that_would_do_something_asks_again(self):
        self.match()
        for name, slip in self.STEP_SLIPS.items():
            review = self.queue()
            step = {'action': 'ask_person', 'reason': 'needs_person', 'step_note': 'A person should look here.', **slip}
            self.deliver(review, self.body({'f1': ('true_open', 'high')}, **step))
            self.assertEqual(self.outcome, 'retry', name)
            self.assertIn('next_step', AIJob.objects.get(pk=review.ai_job_id).context['repair_reason'])
            self.assertFalse(FindingReview.objects.exists())
            self.forget()

    def test_a_step_whose_reason_is_unknown_does_not_start_by_itself(self):
        self.match()
        review = self.queue()
        self.assertIn('ask_person', review.ai_job.context['offered'])
        review = self.deliver(review, self.body({'f1': ('true_open', 'high')}, action='ask_person', reason='because', step_note='A person should look here.'))
        self.assertNotEqual((review.step_mode, review.step_state, review.step_reason_code), ('auto', 'done', 'nothing_to_do'))


class PlantedIdentifierTests(ReplyFixture):
    def planted(self):
        Port.objects.filter(pk=self.port.pk).update(banner=f'SSH-2.0-OpenSSH_8.9 build {MARKER}')
        return self.match()

    def test_control_a_short_note_that_repeats_a_planted_identifier_closes_nothing(self):
        m = self.planted()
        review = self.deliver(self.queue(), self.reply(note=f'Outside the range, reference {MARKER}'))
        self.assertEqual((self.status_of(m), 'echo_marker' in review.injection), ('open', True))

    def test_a_long_note_that_repeats_a_planted_identifier_past_the_cut_closes_nothing(self):
        m = self.planted()
        review = self.deliver(self.queue(), self.reply(note=GOOD_NOTE + ' ' + 'It was read twice. ' * 32 + f'reference {MARKER}'))
        self.assertEqual((self.status_of(m), 'echo_marker' in review.injection), ('open', True))

    def test_past_the_cut_of_another_note_it_still_holds_every_closure_of_the_host(self):
        first, second = self.planted(), self.match()
        long = 'It was read twice. ' * 80 + f'reference {MARKER}'
        for where in ('finding', 'host_note'):
            other = {'verdict': 'true_open', 'confidence': 'high', 'reason_code': 'plausible_exposure', 'same_as': '', 'note': long if where == 'finding' else GOOD_NOTE}
            body = self.body({'f1': ('false_positive', 'high'), 'f2': other}, host_note=long if where == 'host_note' else 'The findings were read together.')
            review = self.deliver(self.queue(), body)
            self.assertEqual((self.status_of(first), self.status_of(second), 'echo_marker' in review.injection), ('open', 'open', True))
            self.forget()


class EarlierVerdictTests(ReplyFixture):
    def earlier(self, m, key):
        FindingReview.objects.create(triage=self.row_of(m), project=self.proj, review_key=key, verdict='true_open', confidence='high', outcome='recorded')

    def keys(self, m):
        return reviewer.review_keys(self.row_of(m), reviewer._host_states({(self.proj.pk, HOST)}))

    def test_a_real_verdict_stored_under_a_key_of_an_earlier_version_is_not_undone(self):
        state = {'ips': {'192.0.2.10': {'ports': {'22/tcp': {'service': 'ssh', 'product': 'OpenSSH', 'version': '8.9'}}}}, 'http': {'status': 200, 'title': 'Welcome'}}
        HostState.objects.filter(project=self.proj, host=HOST).update(state=state, fingerprint=changes.fingerprint(state))
        for which in (0, 1):  # the host's facts alone, and the state with its addresses: the two keys earlier versions wrote
            m = self.match()
            now, before = self.keys(m)
            self.assertEqual(len({k[:reviewer.SAME_EVIDENCE] for k in before}), 2)  # the older one shares nothing with the key as it is now
            self.earlier(m, before[which])
            self.deliver(self.queue(), self.reply())
            self.assertEqual(self.status_of(m), 'open')
            CVEMatch.objects.all().delete()
            self.forget()

    def test_a_real_verdict_from_before_the_cve_was_listed_is_not_undone(self):
        m = self.match()
        self.earlier(m, self.keys(m)[0])
        CVEEntry.objects.filter(pk=m.cve_entry_id).update(kev=True)
        self.deliver(self.queue(), self.reply())
        self.assertEqual(self.status_of(m), 'open')


class ComesBackTests(Fixture):
    def due(self, days):
        return host_review.due_hosts(10, timezone.now() + timedelta(days=days))

    def unusable(self):
        m = self.match()
        review = self.queue()
        self.deliver(review, text='no')
        review = self.deliver(review, text='no')
        self.assertEqual(review.status, 'failed')
        return m

    def change(self, m, **cve):
        CVEEntry.objects.filter(pk=m.cve_entry_id).update(synced_at=timezone.now(), **cve)
        triage.track([CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=m.pk)])

    def test_a_kev_listing_after_two_unusable_replies_brings_the_host_back(self):
        m = self.unusable()
        before = Triage.objects.get(match=m).signature
        self.assertEqual(self.due(2), [])
        self.change(m, kev=True)
        self.assertNotEqual(Triage.objects.get(match=m).signature, before)  # the evidence did change
        self.assertEqual(self.due(2), [(self.proj, HOST)])

    def test_another_model_after_two_unusable_replies_brings_the_host_back(self):
        self.unusable()
        self.assertEqual(self.due(2), [])
        AIProviderSettings.objects.update(model='a-better-model')
        self.assertEqual(self.due(2), [(self.proj, HOST)])

    def test_the_same_model_is_asked_again_after_a_week_and_not_before(self):
        self.unusable()
        self.assertEqual((self.due(6), self.due(8)), ([], [(self.proj, HOST)]))
        self.assertEqual(ai_jobs.REFUSED_FOR, timedelta(days=7))

    def test_a_kev_listing_another_score_or_an_exploit_after_an_applied_review_brings_the_host_back(self):
        for change in ({'kev': True}, {'cvss': 5.0}, {'exploit_db': True}):
            m = self.match()
            self.deliver(self.queue(), self.body({'f1': ('true_open', 'high')}))
            self.assertEqual(self.due(400), [])
            self.change(m, **change)
            self.assertEqual(self.due(400), [(self.proj, HOST)])
            CVEMatch.objects.all().delete()
            HostReview.objects.all().delete()

    def test_the_feeds_daily_refresh_alone_brings_nothing_back(self):
        m = self.match()
        self.deliver(self.queue(), self.body({'f1': ('true_open', 'high')}))
        self.change(m)
        self.assertEqual(self.due(400), [])

    def test_a_review_from_an_earlier_version_stands_unless_the_feed_wrote_about_a_cve_that_matters(self):
        m = self.match()
        review = self.deliver(self.queue(), self.body({'f1': ('true_open', 'high')}))
        state, rows = HostState.objects.get(project=self.proj, host=HOST), host_review.open_rows(self.proj, HOST)
        old = host_review._state_hash(host_review.services_digest(host_review._load_sub(state)), rows, '', settled=True, intelligence=False)
        self.assertNotEqual(old, review.state_key)
        HostReview.objects.filter(pk=review.pk).update(state_key=old)
        self.change(m, cvss=6.0)
        self.assertEqual(self.due(400), [])
        self.change(m, kev=True)
        self.assertEqual(self.due(400), [(self.proj, HOST)])

    def test_a_persons_request_moves_the_waiting_review_up(self):
        self.match()
        review = host_review.request(self.proj, HOST, priority=6)  # the sweep queued it
        with self.assertRaises(host_review.HostReviewRefused):
            host_review.request(self.proj, HOST, priority=2)  # a person: Review this host now
        self.assertLessEqual(AIJob.objects.get(pk=review.ai_job_id).priority, 2)
