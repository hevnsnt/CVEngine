"""CVE guidance written by the model reached about a sixth of its daily limit: a run queued at most 100 questions (4,800 a day), the job queue
was handed out strictly by urgency so a standing triage backlog held every guidance question back for days, and the days left were computed
from the limit rather than the pace the model really answered at. These tests hold the fixes."""
from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import ai_jobs, detection, detection_author
from cveFeed.models import AIJob, CVEDetection, CVEEntry, CVEMatch
from tests import ai_queue
from tests.test_cve_detection import NGINX


def cve(n, **fields):
    values = {'cve_id': f'CVE-2099-88{n:02d}', 'title': 't', 'affected': NGINX, 'cvss': 5.0, 'published_at': timezone.now(),
              'original_description': 'd', **fields}
    return CVEEntry.objects.create(**values)


class PerRunTests(TestCase):
    def test_a_run_takes_its_share_of_a_large_limit(self):
        self.assertEqual(detection_author.per_run_for(30000), 625)  # 48 runs a day reach 30,000; the old ceiling of 100 stopped at 4,800
        self.assertEqual(detection_author.per_run_for(5000), 105)
        self.assertEqual(detection_author.per_run_for(10 ** 6), detection_author.PER_RUN_MAX)
        self.assertEqual((detection_author.per_run_for(3), detection_author.per_run_for(0)), (1, 0))


class QueueTopUpTests(TestCase):
    def setUp(self):
        for n in range(12):
            cve(n, kev=True)
        with mock.patch.object(detection, 'installed_template_ids', return_value=[]):
            detection_author.author_rules()
        ai_queue.configure(cve_guidance_daily=96)  # two a run

    def test_a_run_tops_the_queue_up_and_does_not_stack_it(self):
        self.assertEqual(detection_author.author_with_ai(), 2)
        self.assertEqual(detection_author.author_with_ai(), 2)  # two runs' share may wait
        self.assertEqual(detection_author.author_with_ai(), 0)  # the container has not reached them: nothing more is stacked on
        self.assertEqual(detection_author.queued_questions(), 4)
        AIJob.objects.filter(kind='cve_detection').order_by('id').first().delete()  # one was answered meanwhile
        self.assertEqual(detection_author.author_with_ai(), 1)

    def test_an_administrators_count_is_not_held_to_the_queue(self):
        self.assertEqual(detection_author.author_with_ai(), 2)
        self.assertEqual(detection_author.author_with_ai(), 2)
        self.assertEqual(detection_author.author_with_ai(per_run=3, within_budget=False), 3)


class PriorityTests(TestCase):
    def test_a_cve_on_a_host_ranks_with_the_known_exploited_ones(self):
        loud = cve(1, cvss=9.9)
        on_host = cve(2, cvss=4.0)
        kev = cve(3, cvss=3.0, kev=True)
        cve(4, cvss=9.0, local_only=True, kev=True)
        CVEMatch.objects.create(cve_entry=on_host, matched_product='nginx', confidence=.5)
        with mock.patch.object(detection, 'installed_template_ids', return_value=[]):
            detection_author.author_rules()
        ai_queue.configure(cve_guidance_daily=1000)
        self.assertEqual(detection_author.author_with_ai(per_run=4, within_budget=False), 4)
        order = list(AIJob.objects.filter(kind='cve_detection').order_by('id').values_list('context__record', flat=True))
        cves = dict(CVEDetection.objects.values_list('pk', 'cve_entry__cve_id'))
        self.assertEqual([cves[pk] for pk in order], [kev.cve_id, on_host.cve_id, loud.cve_id, 'CVE-2099-8804'])  # local-only last


class InUseTests(TestCase):
    """A model writes about a CVE when a host of this server matches it or it is known exploited. The rest of the catalogue keeps the rules' record."""

    def setUp(self):
        self.idle, self.matched, self.kev = cve(1, cvss=9.9, exploit_db=True), cve(2, cvss=4.0), cve(3, cvss=3.0, kev=True)
        CVEMatch.objects.create(cve_entry=self.matched, matched_product='nginx', confidence=.5)
        with mock.patch.object(detection, 'installed_template_ids', return_value=[]):
            detection_author.author_rules()
        ai_queue.configure(cve_guidance_daily=1000)

    def asked(self):
        cves = dict(CVEDetection.objects.values_list('pk', 'cve_entry__cve_id'))
        return {cves[pk] for pk in AIJob.objects.filter(kind='cve_detection', dedupe__endswith=':author').values_list('context__record', flat=True)}

    def test_a_run_asks_about_what_is_in_use_only(self):
        detection_author.author_with_ai()
        self.assertEqual(self.asked(), {self.matched.cve_id, self.kev.cve_id})
        self.assertEqual(detection_author.author_with_ai(), 0)
        self.assertTrue(CVEDetection.objects.get(cve_entry=self.idle).strategy)  # it keeps the record the rules wrote

    def test_a_first_match_and_a_kev_listing_bring_a_cve_in(self):
        other = cve(4)
        with mock.patch.object(detection, 'installed_template_ids', return_value=[]):
            detection_author.author_rules()
        detection_author.author_with_ai()
        CVEMatch.objects.create(cve_entry=self.idle, matched_product='nginx', confidence=.5)
        CVEEntry.objects.filter(pk=other.pk).update(kev=True)
        self.assertEqual(detection_author.author_with_ai(), 2)
        self.assertEqual(self.asked(), {c.cve_id for c in (self.idle, self.matched, self.kev, other)})

    def test_an_administrators_write_now_goes_on_into_the_rest(self):
        self.assertEqual(detection_author.author_with_ai(per_run=10, within_budget=False), 3)

    def test_a_revision_is_asked_only_for_what_is_in_use(self):
        CVEDetection.objects.update(ai_model='m', source='ai', ai_input_hash='old', ai_attempted_at=timezone.now() - timedelta(days=2))
        CVEEntry.objects.update(cvss=9.9, synced_at=timezone.now())
        self.assertEqual(detection_author.mark_changed_for_revision(), 2)
        self.assertIsNotNone(CVEDetection.objects.get(cve_entry=self.idle).ai_attempted_at)

    def test_a_precondition_is_asked_for_a_cve_with_an_open_match_only(self):
        from cveFeed import precond_author
        with mock.patch.object(precond_author, 'budget_left', return_value=10):
            self.assertEqual(precond_author.author_precond(), 1)
            self.assertEqual(AIJob.objects.get().context['cve'], self.matched.pk)
            AIJob.objects.all().delete()
            CVEMatch.objects.update(remediation_status='false_positive')
            self.assertEqual(precond_author.author_precond(), 0)


class ProgressTests(TestCase):
    def setUp(self):
        for n in range(10):
            cve(n, kev=True)
        with mock.patch.object(detection, 'installed_template_ids', return_value=[]):
            detection_author.author_rules()
        ai_queue.configure(cve_guidance_daily=30000)

    def answered(self, count, hours_ago=1):
        when = timezone.now() - timedelta(hours=hours_ago)
        for i in range(count):
            AIJob.objects.create(kind='cve_detection', stage='cve_detection', dedupe=f'cve_detection:{1000 + i}:author', status='applied',
                                 created_at=when, finished_at=when)

    def test_the_days_left_follow_the_pace_the_model_answered_at_not_the_limit(self):
        self.answered(4)
        self.answered(50, hours_ago=30)  # older than a day: not the pace
        got = detection_author.progress()
        self.assertEqual((got['ai_pending'], got['ai_answered_last_day'], got['days_left'], got['daily_budget']), (10, 4, 3, 30000))

    def test_a_queued_question_is_still_pending_and_no_answers_give_no_estimate(self):
        self.assertEqual(detection_author.author_with_ai(per_run=3, within_budget=False), 3)
        got = detection_author.progress()
        self.assertEqual((got['ai_pending'], got['ai_queued'], got['ai_last_day'], got['ai_answered_last_day']), (10, 3, 3, 0))
        self.assertIsNone(got['days_left'])  # nothing answered in the last day: no pace to estimate from

    def test_a_cve_nothing_here_has_is_not_waited_for(self):
        cve(50)
        with mock.patch.object(detection, 'installed_template_ids', return_value=[]):
            detection_author.author_rules()
        got = detection_author.progress()
        self.assertEqual((got['ai_pending'], got['ai_not_asked']), (10, 1))

    def test_nothing_pending_is_zero_days(self):
        CVEDetection.objects.update(ai_model='m', source='ai')
        self.assertEqual(detection_author.progress()['days_left'], 0)


class HandOutShareTests(TestCase):
    def setUp(self):
        ai_queue.configure()
        admit = mock.patch.object(ai_jobs, '_admit', return_value=True)  # the stages' own admission rules are their tests'
        admit.start()
        self.addCleanup(admit.stop)

    def queue(self, kind, priority, count, minutes_ago=0):
        when = timezone.now() - timedelta(minutes=minutes_ago)
        return [AIJob.objects.create(kind=kind, stage=kind, priority=priority, dedupe=f'{kind}:{priority}:{minutes_ago}:{i}', created_at=when,
                                     packet={'system': 's', 'parts': [{'text': 'q'}]}).pk for i in range(count)]

    def kinds(self, batch):
        return [job['kind'] for job in batch]

    def test_bulk_work_that_waited_gets_a_share_of_a_hand_out_under_a_standing_triage_backlog(self):
        self.queue('triage', 3, 30, minutes_ago=1)
        self.queue('cve_detection', 8, 10, minutes_ago=60 * 24)
        self.queue('template_generation', 7, 10, minutes_ago=60 * 24)
        batch = ai_jobs.next_jobs(8)
        # a quarter of the hand-out goes to writing checks first (ai_budget.check_share), a quarter to the bulk turn: the most urgent first, as before
        self.assertEqual(self.kinds(batch), ['triage'] * 4 + ['template_generation'] * 2 + ['cve_detection'] * 2)
        self.assertEqual(len(ai_jobs.next_jobs(20)), 20)

    def test_fresh_bulk_work_waits_behind_urgent_work_and_takes_what_it_leaves(self):
        self.queue('triage', 3, 30)
        self.queue('cve_detection', 8, 10)
        self.assertEqual(self.kinds(ai_jobs.next_jobs(8)), ['triage'] * 8)
        AIJob.objects.filter(kind='triage', status='queued').exclude(pk__in=AIJob.objects.filter(kind='triage', status='queued')
                                                                     .order_by('id').values('pk')[:3]).delete()
        self.assertEqual(self.kinds(ai_jobs.next_jobs(8)), ['triage'] * 3 + ['cve_detection'] * 5)

    def test_a_kind_its_stage_holds_back_gives_its_turn_to_the_next(self):
        self.queue('triage', 3, 30)
        self.queue('host_review', 6, 5, minutes_ago=60)
        self.queue('cve_detection', 8, 5, minutes_ago=60)
        with mock.patch.object(ai_jobs, '_admit', side_effect=lambda job: job.kind != 'host_review'):
            self.assertEqual(self.kinds(ai_jobs.next_jobs(8)), ['triage'] * 4 + ['cve_detection'] * 4)  # its check writing slots and its bulk turn

    def test_a_small_hand_out_serves_bulk_work_on_one_in_four(self):
        self.queue('triage', 3, 40)
        self.queue('cve_detection', 8, 10, minutes_ago=60)
        got = [self.kinds(ai_jobs.next_jobs(1))[0] for _ in range(8)]
        self.assertTrue(2 <= got.count('cve_detection') <= 4, got)  # its check writing slot and its bulk slot, each one hand-out in four
        self.assertGreaterEqual(got.count('triage'), 4)  # the urgent kinds keep the rest


    def test_every_waiting_bulk_kind_is_served_under_a_standing_triage_backlog(self):
        self.queue('triage', 3, 60, minutes_ago=1)
        for minutes, kind in ((300, 'cve_detection'), (240, 'host_review'), (180, 'local_checks'), (120, 'nuclei_targeting'),
                              (60, 'template_generation')):
            self.queue(kind, 7, 20, minutes_ago=minutes)
        served = set()
        for _ in range(5):  # two bulk slots a hand-out: in name order cve_detection and host_review took both, every time
            served |= set(self.kinds(ai_jobs.next_jobs(8)))
        self.assertTrue({'cve_detection', 'host_review', 'local_checks', 'nuclei_targeting', 'template_generation'} <= served, served)


class HeldReasonTests(TestCase):
    def test_a_backlog_is_named_as_one_not_as_a_retry_waiting(self):
        old = timezone.now() - timedelta(hours=2)
        for i in range(ai_jobs.BATCH_MAX + 1):
            AIJob.objects.create(kind='cve_detection', stage='cve_detection', priority=8, dedupe=f'cve_detection:{i}:author', created_at=old)
        why = ai_jobs.held_reason()
        self.assertIn('21 of them wait their turn', why)
        self.assertNotIn('a retry waiting', why)
