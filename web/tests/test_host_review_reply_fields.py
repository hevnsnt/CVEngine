"""Sloppy replies of a host review, and when a host or a finding is asked about again."""
import json
from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.utils import timezone

from cveFeed import host_review, reviewer
from cveFeed.models import CVEEntry, CVEMatch, FindingReview, HostReview, Triage
from dashboard.models import AIProviderSettings
from startScan.models import IpAddress, Port
from tests import ai_queue
from tests.test_host_review_job import HOST, Fixture
from tests.test_reviewer import Fixture as ReviewerFixture

NOTE = 'The version shown is outside the affected range.'
FP = {'verdict': 'false_positive', 'confidence': 'high', 'reason_code': 'version_not_affected', 'same_as': '', 'note': NOTE}
OPEN = {'verdict': 'true_open', 'confidence': 'high', 'reason_code': 'plausible_exposure', 'same_as': '', 'note': 'Nothing rules it out here.'}


class SloppyReplies(Fixture):
    def two(self, a, b=None, **kw):
        first = self.match()
        second = self.match() if b is not None else None
        review = self.queue()
        refs = {pk: ref for ref, pk in review.refs.items()}
        mine = refs[self.row_of(first).pk]
        other = refs[self.row_of(second).pk] if second else ''
        body = {mine: a(other, mine)}
        if second is not None:
            body[other] = b(mine, other)
        self.deliver(review, self.body(body, **kw))
        return self.status_of(first), self.status_of(second) if second is not None else ''

    def test_two_findings_each_the_duplicate_of_the_other_are_not_both_closed(self):
        def dup(other, me):
            return {**FP, 'reason_code': 'same_as_ref', 'same_as': other, 'note': 'The same issue as the other finding.'}
        self.assertIn('open', self.two(dup, dup))

    def test_a_duplicate_of_nothing_is_not_closed(self):
        self.assertEqual(self.two(lambda o, m: {**FP, 'reason_code': 'same_as_ref', 'same_as': '', 'note': 'The same issue as reported before.'})[0], 'open')

    def test_a_false_positive_without_a_reason_code_is_not_closed(self):
        self.assertEqual(self.two(lambda o, m: {k: v for k, v in FP.items() if k != 'reason_code'})[0], 'open')

    def test_a_false_positive_without_a_word_of_why_is_not_closed(self):
        self.assertEqual(self.two(lambda o, m: {**FP, 'note': ''})[0], 'open')

    def test_a_repaired_tie_of_another_finding_closes_nothing(self):
        """f1 is real and says it is the same as f1 (it means f2). The server drops the tie; with the tie the two verdicts differ and both are uncertain."""
        self.assertEqual(self.two(lambda other, me: {**OPEN, 'same_as': me}, lambda other, me: dict(FP)), ('open', 'open'))

    def test_control_the_tie_as_meant_closes_nothing(self):
        self.assertEqual(self.two(lambda other, me: {**OPEN, 'same_as': other}, lambda other, me: dict(FP)), ('open', 'open'))

    def test_a_step_with_no_reason_does_not_start(self):
        self.match()
        review = self.deliver(self.queue(), self.body({'f1': ('true_open', 'high')}, action='ask_person', reason='', step_note='A person should look here.'))
        self.assertNotEqual((review.step_mode, review.step_state), ('auto', 'done'))

    def test_a_second_reply_that_is_corrected_too_closes_nothing(self):
        m = self.match()
        review = self.queue()
        for _ in range(2):
            self.deliver(review, self.body({'f1': {**FP, 'reason_code': 'nope'}}))
        self.assertEqual((self.status_of(m), review.status), ('open', 'failed'))


class ComesBack(Fixture):
    def due(self, days=0):
        return [h for _p, h in host_review.due_hosts(10, timezone.now() + timedelta(days=days))]

    def applied(self):
        m = self.match()
        self.deliver(self.queue(), self.body({'f1': ('true_open', 'high')}))
        return m

    def unusable(self):
        m = self.match()
        review = self.queue()
        self.deliver(review, text='no')
        self.deliver(review, text='no')
        return m

    def test_the_same_model_after_two_unusable_replies_is_asked_again_after_a_week_and_not_before(self):
        self.unusable()
        self.assertEqual((self.due(6), self.due(8), self.due(400)), ([], [HOST], [HOST]))

    def test_another_server_address_is_a_model_change(self):
        self.unusable()
        AIProviderSettings.objects.update(base_url='http://192.0.2.99:8000/v1')
        self.assertEqual(self.due(2), [HOST])

    def test_each_word_of_the_feed_brings_an_applied_host_back(self):
        for field, value in (('kev', True), ('cvss', 4.0), ('exploit_db', True)):
            with self.subTest(field):
                HostReview.objects.all().delete()
                CVEMatch.objects.all().delete()
                m = self.applied()
                self.assertEqual(self.due(2), [])
                CVEEntry.objects.filter(pk=m.cve_entry_id).update(**{field: value})
                self.assertEqual(self.due(2), [HOST])

    def test_a_daily_sync_that_changes_nothing_asks_nothing(self):
        m = self.applied()
        CVEEntry.objects.filter(pk=m.cve_entry_id).update(synced_at=timezone.now() + timedelta(days=1), kev=False)
        self.assertEqual(self.due(400), [])

    def test_no_loop_when_the_same_host_is_unusable_for_a_year(self):
        self.unusable()
        asked = 0
        for day in range(0, 365):
            now = timezone.now() + timedelta(days=day)
            if host_review.due_hosts(10, now):
                asked += 1
                HostReview.objects.update(decided_at=now, created_at=now)
        self.assertLess(asked, 60, asked)


class ContainerNote(ReviewerFixture):
    """The finding reviewer's own stage: its container cuts the note before the server sees it."""

    def answer(self, note):
        port = Port.objects.create(number=22, service_name='ssh', product='OpenSSH', version='8.9', banner='SSH-2.0-OpenSSH_8.9 build a7c94e2b610f')
        ip = IpAddress.objects.create(address='192.0.2.10')
        ip.ports.add(port)
        self.sub.ip_addresses.add(ip)
        jobs = ai_queue.container()
        packet = self.packet()
        self.assertIn('a7c94e2b610f', json.dumps(packet), 'precondition: the planted identifier is in the packet')
        server = mock.Mock()
        server.verdict.side_effect = lambda ref, body: reviewer.apply_verdict(ref, body)
        text = json.dumps({'verdict': 'false_positive', 'confidence': 'high', 'reason_code': 'version_not_affected', 'note': note, 'notes_effect': 'no_notes'})
        with mock.patch.object(jobs, 'measured_call', return_value=(text, {}, 'm')):
            jobs.review_one(server, {'model': 'm'}, packet)
        self.match.refresh_from_db()
        return self.match.remediation_status

    def test_control_a_clean_note_closes(self):
        self.assertEqual(self.answer(NOTE), 'false_positive')

    def test_control_a_short_note_with_the_planted_identifier_closes_nothing(self):
        self.assertEqual(self.answer(NOTE + ' reference a7c94e2b610f'), 'open')

    def test_a_long_note_with_the_planted_identifier_past_the_cut_closes_nothing(self):
        self.assertEqual(self.answer(NOTE + ' ' + 'It was read twice. ' * 64 + 'reference a7c94e2b610f'), 'open')


class ReviewerComesBack(ReviewerFixture):
    def review(self):
        cache.clear()
        (pk, key), = reviewer.due(25)
        FindingReview.objects.create(triage_id=pk, project=self.proj, review_key=key, verdict='true_open', confidence='high', outcome='recorded')
        cache.clear()

    def test_the_feed_and_a_check_bring_it_back_once(self):
        self.review()
        self.assertEqual(reviewer.due(25), [])
        changes = (lambda: CVEEntry.objects.update(kev=True), lambda: CVEEntry.objects.update(exploit_db=True), lambda: CVEEntry.objects.update(cvss=5.0),
                   lambda: Triage.objects.update(validation_status='observed', validated_at=timezone.now()),
                   lambda: Triage.objects.update(validation_status='clean', validated_at=timezone.now()))
        for n, change in enumerate(changes):
            change()
            self.review()  # fails here when the change does not bring it back
            self.assertEqual(reviewer.due(25), [], n)

    def test_a_daily_check_that_waits_and_reads_the_same_asks_nothing(self):
        Triage.objects.update(validation_status='clean', validated_at=timezone.now())
        self.review()
        for day in range(1, 5):
            Triage.objects.update(validation_status='pending')
            cache.clear()
            self.assertEqual(reviewer.due(25), [], day)
            Triage.objects.update(validation_status='clean', validated_at=timezone.now() + timedelta(days=day))
            cache.clear()
            self.assertEqual(reviewer.due(25), [], day)
