"""The held checks after an independent review: a GET template that leaves code on the site, the ways a check the AI wrote could word a held request, and
the passes that were queued or handed out before the update. Nothing is sent anywhere: the tests read what the server would hand to a Sentinel."""
import re
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from agentapi import ai_checks, sentinel_broker
from agentapi import sentinel_dispatch as dispatch
from agentapi.models import SentinelTask, StageRun
from cveFeed import held_templates, outside_checks, templategen
from startScan.models import ScanHistory, Subdomain
from tests.fake_scanner import FakeScanner
from tests.test_fake_scanner import HOST, StageBase
from tests.test_held_checks import FLAG, GET_CHANGES, OWNER, Base, V, changing, picked
from tests.test_scanner_unavailable_stages import NoScannerBase
from tests.test_template_validation import GOOD as DRAFT

DEDE = V + 'dedecms/dedecms-rce.yaml'  # GET /plus/flink.php?dopost=save&c=... with a Referer that is PHP code: DedeCMS writes that code into its template cache


class CodeInTheCacheTests(Base):
    def test_no_pass_picks_it(self):
        asks = [('nuclei_deep', {}), ('nuclei_light', {}), ('nuclei_targeted', {'severities': ['high', 'critical']}),
                ('nuclei_targeted', {'tags': ['dedecms'], 'severities': ['critical']})]
        for kind, asked in asks:
            for target in self.sent(kind, **asked):
                self.assertNotIn(DEDE, picked(target), (kind, asked))


class DraftTests(Base):
    """A check the AI wrote that sends the request of a held template."""

    def draft(self, line):
        text = DRAFT.replace('"{{BaseURL}}/version"', line)
        self.assertIn(line, text)
        return text

    def test_the_same_request_in_other_words_is_refused(self):
        cve = re.search(r'(?i)CVE-\d+-\d+', DRAFT).group(0).upper()
        self.assertFalse(templategen.gate_problem(DRAFT, cve))  # control: the plain draft passes
        for line in ('"{{BaseURL}}/create_user/?username=%3Cscript%3Ealert(1)%3C/script%3E"',
                     '"{{BaseURL}}/plus/flink.php?dopost=save&c=id"',
                     '"{{BaseURL}}/OS/startup/x/../restore/restoreAdmin.php"',
                     '"{{BaseURL}}/OS/startup/x/y/../../restore/restoreAdmin.php"',
                     '"{{BaseURL}}/OS/startup/x/%2e%2e/restore/restoreAdmin.php"',
                     '"{{BaseURL}}/wp-admin/admin-post.php?do_reset\\x5fwordpress=1"',
                     '"{{BaseURL}}/wp-admin/admin-post.php?do_reset\\u005fwordpress=1"'):
            with self.subTest(line):
                self.assertIn(FLAG, ai_checks.approval_problem('test', self.draft(line)))
                self.assertTrue(templategen.gate_problem(self.draft(line), cve))

    def test_a_plain_read_with_a_step_back_still_passes(self):
        for line in ('"{{BaseURL}}/static/../../../../etc/passwd"', '"{{BaseURL}}/a/x/../version"', '"{{BaseURL}}/\\uZZZZ/\\U00110000"'):
            with self.subTest(line):
                self.assertEqual(outside_checks.owner_hold(text=self.draft(line)), '')

    def test_every_request_1_5_6_1_refused_is_still_refused(self):
        """One address for each request the hotfix knew, with nothing in it but what that rule named."""
        cve = re.search(r'(?i)CVE-\d+-\d+', DRAFT).group(0).upper()
        for address in ('/a?x=1&+config-create+/', '/logoff.cgi?session_id=../../x', '/Administrator.cms_changeDeviceContext', '/?x=getExcludedPackageNames().clear()',
                        '/?x=getExcludedClasses().clear()', '/cgi?x=setMobileSnapAttr', '/u?cmd=writeUploadDir', '/webshell/u?k=1', '/setup.cgi?todo=debug',
                        '/a?do_reset_wordpress=1', '/a?type=dev_name_apply', '/a?type=ap_tcps_apply', '/api/change_setting', '/a?action=createAdministrator',
                        '/combine.php?g=core', '/a?x=UploadFirmwareFile', '/access/set?param=1', '/remote_help-cgi?type=1', '/startup/restore/restoreAdmin',
                        '/list_base_config.php?template=x', '/a?x=ays_chatgpt_disconnect', '/?postie=get-mail', '/command.php?qry=1', '/dispatcher/invalidate.cache',
                        '/a?action=set_map_properties', '/server_ping.php?ip=>x', '/jmxconfigurator/reloadByURL', '/static_convert.php?x=>a',
                        '/a?x=knrAuthorListCustomSortSave', '/a?x=alg_wc_ev_verify_email', '/create_user/', '/flink.php?dopost=save'):
            with self.subTest(address):
                text = self.draft('"{{BaseURL}}%s"' % address)
                self.assertIn(FLAG, ai_checks.approval_problem('test', text))
                self.assertTrue(templategen.gate_problem(text, cve))


class AgainstTheHotfixTests(Base):
    """1.5.6.1 held every template that is not read-only and the 32 in ``GET_CHANGES``. What of that runs by itself now, and on what ground."""

    def test_what_1_5_6_1_held_runs_now_only_when_it_was_judged_or_only_reads(self):
        from collections import Counter

        from cvengine_scanner import template_index
        stopped = set(held_templates.held_paths())
        held_before = {p for p, e in template_index.load()['templates'].items() if template_index.reason(e, 'ro')} | set(GET_CHANGES)
        runs = held_before - stopped
        grounds = Counter(held_templates.state(p)[0] for p in runs)
        print('held by 1.5.6.1:', len(held_before), 'run now as shipped:', len(runs), dict(grounds),
              'of them web:', sum(p.startswith('http/') for p in runs))
        self.assertFalse(runs & set(GET_CHANGES))
        self.assertLessEqual(set(grounds), {held_templates.SAFE, held_templates.NOT_READ})


class QueueTests(StageBase, NoScannerBase):
    """Tasks made before the update, through the real broker and the real weekly stage."""

    def setUp(self):
        super().setUp()
        from cveFeed import tasks  # noqa: F401
        self.sub = Subdomain.objects.get(scan_history=self.scan, name=HOST)
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=2)
        Subdomain.objects.filter(pk=self.sub.pk).update(target_domain=self.domain)
        for patcher in (mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda names, **kw: names),
                        mock.patch('cveFeed.nuclei_scan.scan_targets', return_value=({HOST}, set(), set()))):
            patcher.start()
            self.addCleanup(patcher.stop)

    def sweep(self):
        from cveFeed.tasks import weekly_deep_nuclei
        return weekly_deep_nuclei()

    def test_a_queued_weekly_task_is_cancelled_once_and_the_host_gets_one_clean_task(self):
        self.no_real_sleep()
        clean = {'outcome': 'done', 'findings': []}
        with FakeScanner(kinds=['nuclei_deep'], responders={'nuclei_deep': clean}, async_stages=True) as fake:
            with mock.patch.dict('os.environ', OWNER):
                self.assertEqual(self.sweep()['status'], 'waiting')
            old = SentinelTask.objects.get()
            self.assertEqual((old.status, old.target['template_policy']['read_only'], old.target['tags']), ('queued', False, []))
            fake.drain()
            old.refresh_from_db()
            self.assertEqual((old.status, fake.served), ('expired', []))
            self.assertIn(held_templates.TASK_HELD, old.error)
            self.assertFalse(StageRun.objects.filter(state__in=('waiting', 'running', 'ready')).exists())
            for _ in range(4):
                self.sweep()
                fake.drain()
        made = list(SentinelTask.objects.order_by('id').values_list('status', flat=True))
        self.assertEqual(made, ['expired', 'done'])  # no loop: one cancelled, one served, then nothing is due
        new = SentinelTask.objects.order_by('-id').first()
        self.assertTrue(new.target['template_policy']['read_only'])
        self.assertEqual(changing(new.target), set())

    def handed_out(self, fake, owner):
        with mock.patch.dict('os.environ', OWNER if owner else {}):
            target = dispatch._nuclei_target('nuclei_deep', [HOST], {})
        return SentinelTask.objects.create(kind='nuclei_deep', project=self.project, scan=self.scan, target=target, status='claimed', agent=fake.agent,
                                           claimed_at=timezone.now(), lease_expires_at=timezone.now() + timedelta(minutes=5))

    def test_a_pass_handed_out_before_the_update_does_not_start(self):
        with FakeScanner(kinds=['nuclei_deep']) as fake:
            task = self.handed_out(fake, owner=True)
            with self.assertRaises(sentinel_broker.ApiError) as refused:
                sentinel_broker.accept_task(fake._ctx(), task.pk)
            self.assertEqual(refused.exception.status, 409)
            task.refresh_from_db()
            self.assertEqual(task.status, 'expired')
            self.assertIn(held_templates.TASK_HELD, task.error)

    def test_a_clean_pass_starts_and_so_does_a_held_one_the_owner_allows(self):
        with FakeScanner(kinds=['nuclei_deep']) as fake:
            self.assertTrue(sentinel_broker.accept_task(fake._ctx(), self.handed_out(fake, owner=False).pk)['accepted'])
            with mock.patch.dict('os.environ', OWNER):
                self.assertTrue(sentinel_broker.accept_task(fake._ctx(), self.handed_out(fake, owner=True).pk)['accepted'])
