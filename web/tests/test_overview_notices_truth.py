"""The Overview notices are true, short and useful.

An install showed a failure notice whose listed kinds added up to 377 failed under a total of 451, most of them tasks a Sentinel handed back as
outside its scope (also counted in a second notice) or cut off by a restart; a slot wait list that summed to 13 of 18; the AI budget twice, once
ending in two periods; a general notice titled with the strip's own heading over a wall of schedule names; a Dismiss button on some notices and not on
others; the same auto-tune link on two notices; and a lane restart notice pointing at a crash when the worker container had only been started again.
Example data only.
"""
import re
from datetime import timedelta
from unittest import mock

from django.test import SimpleTestCase
from django.utils import timezone

from agentapi import sentinel_broker
from agentapi.models import SentinelTask
from cveFeed import maintainer_checks, reviewer
from cveFeed.models import AdminAlert, TuningDecision
from tests.test_new_server_notices import Base, ago

R = sentinel_broker.RELEASED
SCOPE_PLAIN = f'{R}: example fleet: Not in what we may scan: add 203.0.113.9 in your example account'
STAGE = 'the stage stopped before the task finished'
NODE_RESTART = f'{R}: this Sentinel is not running the task (a lease left by a restart)'
BUSY = f'{R}: example fleet: refused (per_target)'
LIMIT = f'{R}: example fleet: refused (openvas_hosts)'
HOST_LIMIT = f'{R}: example fleet: refused (max_addresses)'


class ReasonWordsTests(SimpleTestCase):
    def test_a_refusal_code_is_put_in_words_and_never_shown(self):
        text = sentinel_broker.failure_reason(LIMIT)
        self.assertNotIn('openvas_hosts', text)
        self.assertIn('OpenVAS takes only addresses', text)
        self.assertNotIn('unknown_code', sentinel_broker.failure_reason(f'{R}: x: refused (unknown_code)'))

    def test_a_timeout_reads_as_stopped_reporting(self):
        self.assertEqual(sentinel_broker.failure_reason('the lease expired without a report'), 'the Sentinel stopped reporting before the task finished')

    def test_failure_text_numbers_add_up_and_say_what_is_not_counted(self):
        bad = [{'name': 'node', 'kind': k, 'n': n, 'done': d, 'reason': 'boom'} for k, n, d in
               [('openvas', 15, 0), ('nmap', 9, 100), ('naabu', 8, 50), ('nuclei_light', 7, 900), ('hygiene_check', 6, 200), ('identity_check', 5, 600)]]
        text = reviewer.failure_text(bad, 60, 3000, 1, restart_cut=45, scope_refused=306, waited=20, limit_refused=12)
        shown = sum(int(n) for n in re.findall(r'(?<!together): (\d+) failed, ', text))
        other = int(re.search(r'All other kinds together: ([\d,]+) failed, ([\d,]+) completed', text).group(1).replace(',', ''))
        self.assertEqual(shown + other, 60, text)
        other_done = int(re.search(r'All other kinds together: [\d,]+ failed, ([\d,]+) completed', text).group(1).replace(',', ''))
        self.assertEqual(other_done, 3000 - (0 + 100 + 50 + 900 + 200), text)
        self.assertIn('Failed means', text)
        self.assertIn('306 refused as outside the scan scope', text)
        self.assertIn('12 refused because the host limit is reached', text)
        self.assertIn('45 cut off by a restart', text)
        self.assertIn('20 that waited for a free slot', text)
        self.assertNotIn('node,', text)  # one Sentinel: not named on every line

    def test_no_dashes_or_double_periods(self):
        bad = [{'name': 'node', 'kind': 'nmap', 'n': 9, 'done': 1, 'reason': 'boom.'}]
        text = reviewer.failure_text(bad, 9, 1, 1)
        self.assertNotIn('..', text)
        self.assertFalse(re.search('[\u2013\u2014]| \x2d\x2d ', text))


class ClassificationTests(Base):
    def test_scope_busy_and_restart_hand_backs_are_not_failures(self):
        self.tasks(30, 'expired', 'nmap_udp', SCOPE_PLAIN, agent=False)
        self.tasks(20, 'expired', 'nuclei_light', STAGE, agent=False)
        self.tasks(6, 'expired', 'identity_check', NODE_RESTART, agent=False)
        self.tasks(9, 'expired', 'nuclei_light', BUSY, agent=False)
        self.tasks(100, 'done', 'nuclei_light')
        errors = self.check('sentinel_errors')
        self.assertEqual(errors['state'], 'ok', errors['detail'])
        refused = self.check('sentinel_scope_refusals')
        self.assertEqual(refused['facts']['refused'], 30)
        waiting = self.check('sentinel_waiting')
        self.assertEqual(waiting['facts']['by_kind'].get('nuclei_light'), 9)

    def test_a_kind_the_sentinel_refuses_for_its_own_limit_is_named_with_the_reason(self):
        self.tasks(15, 'expired', 'openvas', LIMIT)
        self.tasks(20, 'expired', 'nuclei_light', STAGE)
        self.tasks(200, 'done', 'nmap')
        found = self.check('sentinel_errors')
        self.assertEqual(found['state'], 'problem')
        self.assertEqual(found['facts']['failed'], 15)
        self.assertEqual(found['facts']['restart_cut'], 20)
        self.assertIn('OpenVAS takes only addresses', found['detail'])
        self.assertNotIn('openvas_hosts', found['detail'])
        self.assertIn('20 cut off by a restart', found['detail'])

    def test_a_host_limit_refusal_is_its_own_notice_and_not_a_failure(self):
        """A server past the host limit its Sentinel enforces had hundreds of tasks handed back for it, all counted as Sentinel failures in a
        critical notice no Sentinel could clear."""
        self.tasks(40, 'expired', 'identity_check', HOST_LIMIT, agent=False)
        self.tasks(12, 'expired', 'web_screenshot', HOST_LIMIT, agent=False)
        self.tasks(100, 'done', 'identity_check')
        errors = self.check('sentinel_errors')
        self.assertEqual(errors['state'], 'ok', errors['detail'])
        found = self.check('sentinel_limit_refusals')
        self.assertEqual(found['state'], 'warning')
        self.assertEqual(found['facts'], {'refused': 52, 'by_kind': {'identity_check': 40, 'web_screenshot': 12},
                                          'link': {'href': '/cve/sentinels/', 'label': 'To scan them, ask the person who runs your Sentinels to raise the limit'}})
        self.assertIn('Hosts already counted keep being scanned and nothing is deleted.', found['detail'])
        self.assertIn('ask the person who runs your Sentinels to raise the limit, or remove hosts you no longer use.', found['detail'])
        self.assertIn('In the last six hours 52 scan tasks waited for the limit', found['detail'])
        self.assertNotIn('max_addresses', found['detail'])
        self.assertFalse(re.search('[\u2013\u2014]| \x2d\x2d |\\.\\.', found['detail']))
        self.assertEqual(self.check('sentinel_scope_refusals')['facts']['refused'], 0)

    def test_an_install_names_who_raises_the_host_limit(self):
        """The notice says what to do and who to ask; an install that sells plans points it at its own page (CVENGINE_HOST_LIMIT_HELP)."""
        self.tasks(6, 'expired', 'nmap', HOST_LIMIT, agent=False)
        own = {'text': 'To scan them, ask us to raise your limit.', 'url': 'https://plans.example.com/account/#limit'}
        with self.settings(CVENGINE_HOST_LIMIT_HELP=own):
            found = self.check('sentinel_limit_refusals')
        self.assertEqual(found['facts']['link'], {'href': own['url'], 'label': own['text']})
        self.assertIn('To scan them, ask us to raise your limit, or remove hosts you no longer use.', found['detail'])
        for unsafe in ({'text': 'x', 'url': 'javascript:alert(1)'}, {'text': 'x', 'url': '//evil.example.com/'}, {'text': '', 'url': '/ok/'}, 'text'):
            with self.settings(CVENGINE_HOST_LIMIT_HELP=unsafe):
                self.assertEqual(reviewer.host_limit_help()[1], '/cve/sentinels/')

    def test_a_few_host_limit_refusals_beside_failures_are_said_apart(self):
        self.tasks(3, 'expired', 'identity_check', HOST_LIMIT, agent=False)
        self.tasks(30, 'failed', 'nmap', 'boom')
        self.tasks(10, 'done', 'nmap')
        self.assertEqual(self.check('sentinel_limit_refusals')['state'], 'ok')
        errors = self.check('sentinel_errors')
        self.assertEqual(errors['facts']['failed'], 30)
        self.assertIn('3 refused because the host limit is reached', errors['detail'])

    def test_the_scope_notice_names_domains_and_links_to_one_place(self):
        SentinelTask.objects.bulk_create([SentinelTask(project=self.proj, kind='nmap', target={}, host=f'h{i}.example.org', status='expired',
                                                       error=f'{R}: example fleet: Not in what we may scan: add h{i}.example.org in your example account',
                                                       finished_at=ago(hours=1)) for i in range(6)])
        found = self.check('sentinel_scope_refusals')
        self.assertIn('Not in what may be scanned: example.org.', found['detail'])
        self.assertEqual(found['facts']['link']['href'], '/cve/sentinels/')
        with self.settings(CVENGINE_SCOPE_HELP={'text': 'Add them in your account', 'url': 'https://example.com/account/#scope'}):
            found = self.check('sentinel_scope_refusals')
        self.assertEqual(found['facts']['link'], {'href': 'https://example.com/account/#scope', 'label': 'Add them in your account'})
        self.assertIn('Add them in your account; each scan then starts by itself.', found['detail'])
        with self.settings(CVENGINE_SCOPE_HELP={'text': 'x', 'url': 'javascript:alert(1)'}):  # only a path here or https
            self.assertEqual(reviewer.scope_help()[1], '/cve/sentinels/')


    def test_a_refused_address_of_a_name_in_scope_does_not_make_that_name_missing(self):
        SentinelTask.objects.bulk_create([SentinelTask(project=self.proj, kind='nmap', target={'addresses': ['198.18.0.7']}, host='mail.example.net',
                                                       ips=['198.18.0.7'], status='expired', error=f'{R}: example fleet: refused (out_of_scope)',
                                                       finished_at=ago(hours=1)) for _ in range(6)])
        found = self.check('sentinel_scope_refusals')
        self.assertNotIn('example.net', found['detail'])
        self.assertIn('1 other address was refused with no name in scope', found['detail'])
        self.assertIsNone(found['facts']['link'])  # nothing to add: no link to a place to add it

    def test_the_text_says_adding_an_address_of_a_known_name_is_not_the_fix(self):
        text = reviewer.scope_refusal_text(10, [{'kind': 'nmap', 'n': 10}], [], ['198.18.0.7'], 'Add them', {'198.18.0.7': 'mail.example.net'})
        self.assertIn('belong to host names in the inventory whose domain the Sentinel did not report missing (mail.example.net)', text)
        self.assertIn('adding the address is not the fix', text)


class SystemNoticeTests(SimpleTestCase):
    def test_lines_other_notices_say_are_left_out_and_the_title_is_its_own(self):
        problems = ['sentinels: 400 of the last 6000 Sentinel tasks in 24 hours failed or stopped reporting',
                    'ai: AI is waiting for the reviewer container: 520 AI jobs queued, the oldest for 161 minutes, because AI budget reached: $12.03 of $12.00 today, resumes 2026-12-04 00:00 UTC.',
                    'schedules: 12 scheduled jobs are overdue (ai jobs housekeeping, autotune, background full scan and 9 more)']
        shown = reviewer.system_problems_shown(problems)
        self.assertEqual(shown, problems[2:])
        title = reviewer.system_title(shown)
        self.assertEqual(title, '12 scheduled jobs are overdue')
        self.assertNotIn('reports problems', title)
        self.assertEqual(reviewer._problem_sentence(shown[0]), '12 scheduled jobs are overdue (ai jobs housekeeping, autotune, background full scan and 9 more).')

    def test_overdue_schedules_are_a_count_and_three_names(self):
        from agentapi.system_status import overdue_schedules_text
        names = [f'cvengine-job-{i}' for i in range(10)]
        self.assertEqual(overdue_schedules_text(names), 'schedules: 10 scheduled jobs are overdue (job 0, job 1, job 2 and 7 more)')
        self.assertEqual(overdue_schedules_text(['cvengine-cve-sync']), 'schedules: 1 scheduled job is overdue (cve sync)')

    def test_the_ai_wait_line_ends_with_one_period(self):
        from cveFeed import ai_jobs
        text = ai_jobs.waiting_message({'waiting_for_reviewer': True, 'queued': 3, 'oldest_minutes': 5, 'why': 'AI budget reached: $1.00 of $1.00 today, resumes 2026-12-04 00:00 UTC.'})
        self.assertTrue(text.endswith('UTC.') and not text.endswith('..'), text)


class RestartNoticeTests(SimpleTestCase):
    def lanes(self, last_starts, restarts=(11, 12, 12, 12)):  # one lane one start short, as the live lanes were
        return {'lanes': {'state': 'known', 'lanes': [{'lane': n, 'state': 'known', 'rss_mb': 300, 'limit_mb': 4096, 'percent_of_limit': 7.3,
                                                         'restarts_24h': count, 'last_restart': {'at': at, 'last_rss_mb': 300}}
                                                        for n, at, count in zip(('classic', 'discovery', 'cve_feed', 'validation_priority'), last_starts, restarts)]},
                'containers': {'state': 'unknown'}}

    def test_lanes_that_start_together_without_the_watchdog_are_a_container_start(self):
        now = timezone.now().timestamp()
        out = maintainer_checks.memory(self.lanes([now, now + 1, now, now + 30]), {'count': 0, 'rules': [], 'last_at': None})
        self.assertEqual((out['state'], out['severity']), ('warning', 'info'))
        self.assertIn('worker container itself is started again', out['detail'])
        self.assertIn('not a crash', out['detail'])
        self.assertNotIn('`', out['detail'])
        self.assertIn('together 12 times', out['detail'])
        self.assertEqual(maintainer_checks.memory(self.lanes([now] * 4, restarts=(3, 12, 12, 12)), {'count': 0})['state'], 'problem')  # far apart counts

    def test_lanes_restarting_apart_or_after_the_watchdog_are_not_called_a_container_start(self):
        now = timezone.now().timestamp()
        self.assertEqual(maintainer_checks.memory(self.lanes([now, now - 3600, now, now]), {'count': 0})['state'], 'problem')
        self.assertEqual(maintainer_checks.memory(self.lanes([now] * 4), {'count': 3, 'rules': ['R1'], 'last_at': now})['state'], 'problem')
        self.assertEqual(maintainer_checks.memory(self.lanes([now] * 4), None)['state'], 'problem')


class AlertListTests(Base):
    def alert(self, code, severity, **kw):
        return AdminAlert.objects.create(code=code, severity=severity, title=code, detail='d', facts=kw.pop('facts', {}), digest=code,
                                         first_seen=ago(hours=2), last_seen=timezone.now(), **kw)

    def test_a_live_fact_cannot_be_dismissed_and_says_so(self):
        a = self.alert('ai_budget', 'warning')
        row = {r['id']: r for r in reviewer.open_alerts()}[a.pk]
        self.assertFalse(row['dismissible'])
        self.assertTrue(row['live_note'])
        self.assertEqual(reviewer.dismiss_alert(a.pk, None), 'live')
        a.refresh_from_db()
        self.assertIsNone(a.dismissed_at)
        b = self.alert('sentinel_errors', 'critical')
        self.assertTrue({r['id']: r for r in reviewer.open_alerts()}[b.pk]['dismissible'])

    def test_red_first_and_one_auto_tune_link_only_for_a_kept_change(self):
        info = self.alert('sentinel_waiting', 'info')
        red = self.alert('memory', 'critical')
        kept = TuningDecision.objects.create(setting='x', mode='auto', source='controller', action='lower', applied=True,
                                             signals={'alerts': ['memory', 'sentinel_waiting']})
        rows = reviewer.open_alerts()
        self.assertEqual([r['id'] for r in rows][:2], [red.pk, info.pk])
        self.assertEqual([r['decision_id'] for r in rows if r['decision_id']], [kept.pk])  # once, on the red notice
        kept.applied = False
        kept.save()
        self.assertFalse([r for r in reviewer.open_alerts() if r['decision_id']])

    def test_a_notice_link_is_only_a_path_here_or_https(self):
        self.assertEqual(reviewer._alert_link({'link': {'href': '/cve/sentinels/', 'label': 'Add them'}}), {'href': '/cve/sentinels/', 'label': 'Add them'})
        self.assertIsNone(reviewer._alert_link({'link': {'href': 'javascript:x', 'label': 'x'}}))
        self.assertIsNone(reviewer._alert_link({'link': {'href': '//evil.example', 'label': 'x'}}))

    def test_the_dismiss_route_refuses_a_live_fact(self):
        a = self.alert('ai_budget', 'warning')
        from cveFeed import settings_api
        with self.assertRaises(settings_api.SettingsError) as caught:
            settings_api.alert_dismiss(mock.Mock(user=None), a.pk)
        self.assertEqual(caught.exception.status, 409)


class BudgetLineTests(SimpleTestCase):
    def test_the_strip_gets_the_resume_moment(self):
        from cveFeed import views
        state = {'message': 'AI budget reached: $12.03 of $12.00 today, resumes 2026-12-04 00:00 UTC.', 'reached': 'day', 'resumes': '2026-12-04'}
        with mock.patch('cveFeed.ai_budget.state', return_value=state):
            out = views.ai_budget_notice()
        self.assertEqual(out['ai_budget_resumes_at'], '2026-12-04T00:00:00+00:00')

    def test_the_page_scripts_render_the_budget_once_and_without_dismiss(self):
        from pathlib import Path
        static = Path(__file__).resolve().parents[1] / 'static' / 'cve'
        bar = (static / 'scannerbar.js').read_text()
        self.assertIn('It starts again ${when}.', bar)
        self.assertIn('live: true', bar)
        strip = (static / 'statusstrip.js').read_text()
        self.assertIn('Clears by itself once this is no longer true.', strip)
        alerts = (static / 'alertbar.js').read_text()
        self.assertIn('a.dismissible === false', alerts)
        self.assertIn('critical: 0, warning: 1, info: 2', alerts)
