"""The AI pipeline health summary: per AI kind numbers and plain lines, Sentinel kinds paused after refusals, the KEV loop times, the notices it
raises (warnings only), the cache and a flat query count, and where it is shown (the AI usage answer and the system status)."""
from datetime import timedelta
from unittest import mock

from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi.models import Agent, SentinelTask
from cveFeed import pipeline_health as ph
from cveFeed.models import AdminAlert, AIJob, AIUsage, CVEEntry, CVEMatch, GeneratedTemplate
from dashboard.models import Org, Project


class Base(TestCase):
    def setUp(self):
        ph.forget()
        self.addCleanup(ph.forget)
        self.now = timezone.now()
        org = Org.objects.get_or_create(slug='default', defaults={'name': 'Default'})[0]
        self.proj = Project.objects.create(name='p', slug='p-health', org=org, insert_date=self.now)

    def jobs(self, kind, n, *, priority=8, status='queued', age=timedelta(hours=1), answered=None, stage=None):
        made = AIJob.objects.bulk_create([AIJob(kind=kind, stage=stage or kind, priority=priority, status=status, dedupe=f'{kind}-{status}-{i}-{age}',
                                                answered_at=(self.now - answered) if answered is not None else None) for i in range(n)])
        AIJob.objects.filter(pk__in=[j.pk for j in made]).update(created_at=self.now - age)

    def kev(self, name, *, published=timedelta(days=3), created=timedelta(days=3), match=None, tested=None, local_only=False):
        entry = CVEEntry.objects.create(cve_id=name, kev=True, published_at=self.now - published, local_only=local_only)
        CVEEntry.objects.filter(pk=entry.pk).update(created_at=self.now - created)
        if match is not None:
            m = CVEMatch.objects.create(cve_entry=entry, subdomain=None, matched_product='x', template_tested_at=(self.now - tested) if tested else None)
            CVEMatch.objects.filter(pk=m.pk).update(created_at=self.now - match)
        return entry


class KindTests(Base):
    def test_a_bulk_kind_with_no_answer_for_a_day_is_stalled_and_said_in_plain_words(self):
        self.jobs('cve_detection', 3, age=timedelta(days=2, hours=1))
        self.jobs('cve_detection', 2, status='applied', age=timedelta(days=3), answered=timedelta(days=2, hours=2))
        self.jobs('triage', 4, priority=3, age=timedelta(minutes=20))
        self.jobs('triage', 5, priority=3, status='applied', age=timedelta(minutes=30), answered=timedelta(minutes=10))
        AIUsage.objects.create(stage='triage', status='failed', error_category='provider_rate_limit', provider='anthropic', started_at=self.now)
        value = ph.build(self.now)
        rows = {k['kind']: k for k in value['kinds']}
        guide = rows['cve_detection']
        self.assertEqual((guide['state'], guide['stalled'], guide['bulk'], guide['queued'], guide['answered_last_day']), ('red', True, True, 3, 0))
        self.assertEqual(guide['line'], 'CVE guidance: 3 waiting, oldest 2 days, 0 answered in the last 24 hours, no answer for 2 days')
        triage = rows['triage']
        self.assertEqual((triage['state'], triage['bulk'], triage['answered_last_hour'], triage['rate_limited_last_day']), ('amber', False, 5, 1))
        self.assertIn("1 refused by the provider's rate limit", triage['line'])
        self.assertEqual(value['kinds'][0]['kind'], 'cve_detection')  # red first
        self.assertEqual(value['stalled_bulk_kinds'], ['cve_detection'])
        self.assertEqual(value['state'], 'red')
        numbers = ph.advisor_numbers(value)
        self.assertEqual(numbers['kinds']['cve_detection']['waiting'], 3)
        self.assertTrue(numbers['kinds']['cve_detection']['stalled'])
        self.assertEqual(numbers['rate_limited_last_day'], 1)

    def test_an_idle_kind_is_not_a_row_and_a_healthy_one_is_green(self):
        self.jobs('host_review', 2, status='applied', age=timedelta(days=5), answered=timedelta(days=4))
        self.jobs('validation_plan', 1, priority=2, age=timedelta(minutes=5))
        self.jobs('validation_plan', 1, priority=2, status='applied', answered=timedelta(minutes=2))
        value = ph.build(self.now)
        self.assertEqual([(k['kind'], k['state']) for k in value['kinds']], [('validation_plan', 'green')])
        self.assertEqual(value['state'], 'green')


class LoopTests(Base):
    def test_kev_times_and_the_kevs_matched_with_no_check(self):
        self.kev('CVE-2099-0001', match=timedelta(days=2))  # matched two days ago, never checked
        self.kev('CVE-2099-0002', created=timedelta(days=3), match=timedelta(days=2), tested=timedelta(days=2))  # checked one day after ingest
        self.kev('CVE-2099-0003', match=timedelta(hours=3))  # matched three hours ago: not a stall yet
        self.kev('CVE-2099-0004', match=timedelta(days=2), local_only=True)  # cannot be checked from outside
        self.kev('CVE-2099-0005', published=timedelta(days=60), match=timedelta(days=50))  # outside the window
        passed = self.kev('CVE-2099-0006', created=timedelta(days=4))
        GeneratedTemplate.objects.create(cve_entry=passed, status='valid', yaml='id: x', validated_at=self.now - timedelta(days=2))
        kev = ph.build(self.now)['kev']
        self.assertEqual((kev['kev'], kev['with_match'], kev['with_check']), (5, 4, 2))
        self.assertEqual([w['cve_id'] for w in kev['matched_without_check']], ['CVE-2099-0001'])
        self.assertEqual(kev['median_hours_to_check'], 36.0)  # 24 and 48 hours (one tested, one AI-written check passed)
        self.assertEqual(kev['median_hours_to_match'], 24.0)

    def test_a_kind_paused_after_refusals_is_listed(self):
        from django.contrib.auth.models import User

        from agentapi.auth import create_token
        token, _raw = create_token(User.objects.get_or_create(username='health-owner')[0], 'sentinel-a')
        agent = Agent.objects.create(token=token, name='sentinel-a', kind='scanner', status='active')
        until = (self.now + timedelta(hours=2)).isoformat()
        agent.managed_settings = {'pauses': {'value': {'nuclei_validate': {'until': until, 'by': 'auto-tuning', 'reason': 'failed 3 times', 'at': self.now.isoformat()},
                                                       'nmap': {'until': until, 'by': 'auto-tuning', 'reason': 'failed 3 times', 'at': self.now.isoformat()}}}}
        agent.save()
        SentinelTask.objects.bulk_create([SentinelTask(project=self.proj, kind='nuclei_validate', target={}, status='failed', agent=agent,
                                                       error='refused: template not validated: a key', finished_at=self.now - timedelta(hours=1)) for _ in range(3)])
        SentinelTask.objects.create(project=self.proj, kind='nmap', target={}, status='failed', agent=agent, error='boom', finished_at=self.now - timedelta(hours=1))
        paused = ph.build(self.now)['paused_for_refusals']
        self.assertEqual([(p['sentinel'], p['kind'], p['refusals']) for p in paused], [('sentinel-a', 'nuclei_validate', 3)])


class NoticeTests(Base):
    def stalled_world(self):
        self.jobs('template_generation', 2, priority=7, age=timedelta(days=3))
        self.kev('CVE-2099-0101', match=timedelta(days=2))

    def test_notices_open_as_warnings_refresh_and_resolve(self):
        self.stalled_world()
        with mock.patch('cveFeed.ai_jobs.serving', return_value=(True, '')):
            self.assertEqual(ph.sync_alerts(self.now), [ph.ALERT_STALLED, ph.ALERT_KEV])
            ph.forget()
            ph.sync_alerts(self.now)  # refreshed, not a second row
        open_ = AdminAlert.objects.filter(resolved_at__isnull=True, code__in=ph.ALERT_CODES)
        self.assertEqual(open_.count(), 2)
        self.assertEqual(set(open_.values_list('severity', flat=True)), {'warning'})
        kev = open_.get(code=ph.ALERT_KEV)
        self.assertIn('CVE-2099-0101', kev.detail)
        self.assertEqual(kev.facts['link']['href'], '/cve/setup/#ai-pipeline')
        AIJob.objects.all().delete()
        CVEMatch.objects.update(template_tested_at=self.now)
        ph.forget()
        with mock.patch('cveFeed.ai_jobs.serving', return_value=(True, '')):
            self.assertEqual(ph.sync_alerts(self.now), [])
        self.assertFalse(AdminAlert.objects.filter(resolved_at__isnull=True, code__in=ph.ALERT_CODES).exists())

    def test_no_stalled_notice_while_the_queue_is_not_served_at_all(self):
        self.jobs('template_generation', 2, priority=7, age=timedelta(days=3))
        with mock.patch('cveFeed.ai_jobs.serving', return_value=(False, 'the AI money limit is spent')):
            self.assertEqual(ph.sync_alerts(self.now), [])

    def test_the_half_hourly_operations_pass_brings_them_up_to_date(self):
        from cveFeed import reviewer
        with mock.patch.object(reviewer, 'ops_checks', return_value=[]), mock.patch.object(ph, 'sync_alerts') as synced:
            reviewer.run_ops_checks(self.now)
        synced.assert_called_once()


class CostTests(Base):
    def test_one_build_per_cache_window_and_a_flat_query_count(self):
        self.jobs('cve_detection', 3, age=timedelta(days=2))
        self.kev('CVE-2099-0201', match=timedelta(days=2))
        with CaptureQueriesContext(connection) as small:
            ph.build(self.now)
        for i in range(20):
            self.jobs(f'kind_{i % 4}', 5, age=timedelta(hours=i))
        for i in range(10):
            self.kev(f'CVE-2099-03{i:02d}', match=timedelta(days=2), tested=timedelta(days=1) if i % 2 else None)
        with CaptureQueriesContext(connection) as large:
            ph.build(self.now)
        self.assertEqual(len(small), len(large))
        self.assertLessEqual(len(large), 7)
        ph.forget()
        ph.summary(self.now)
        with CaptureQueriesContext(connection) as cached:
            for _ in range(10):
                ph.summary(self.now)
        self.assertEqual(len(cached), 0)

    def test_an_unreadable_table_is_an_error_value_not_an_exception(self):
        with mock.patch.object(ph, 'build', side_effect=RuntimeError('down')):
            value = ph.summary()
        self.assertEqual(value['state'], 'unknown')
        self.assertEqual(ph.notes(value), [])
        self.assertEqual(ph.advisor_numbers(value), {'unknown': value['error']})


class SurfaceTests(Base):
    def test_the_system_status_and_the_ai_usage_answer_carry_the_summary(self):
        from types import SimpleNamespace

        from agentapi import system_status
        from cveFeed import settings_api
        self.jobs('template_generation', 2, priority=7, age=timedelta(days=3))
        notes = []
        value = system_status._ai_pipeline(notes)
        self.assertEqual(value['stalled_bulk_kinds'], ['template_generation'])
        self.assertTrue(notes and notes[0].startswith('ai pipeline: Check drafts: 2 waiting'))
        self.assertIn('ai_pipeline', [p.name for p in system_status._system_probes(None)])
        answer = settings_api.ai_usage_get(SimpleNamespace(GET={'days': '1', 'cost': '0'}))
        self.assertEqual(answer['pipeline']['stalled_bulk_kinds'], ['template_generation'])

    def test_plain_words(self):
        self.assertEqual([ph.span_words(s) for s in (5, 60, 7200, 86400 * 2 + 5)], ['under a minute', '1 minute', '2 hours', '2 days'])
        self.assertEqual(ph.kind_words('cve_detection'), 'CVE guidance')
        self.assertEqual(ph.kind_words('new_kind'), 'New kind')
