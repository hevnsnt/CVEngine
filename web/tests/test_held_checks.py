"""A released server sends by itself no request that changes something on a host (cveFeed.held_templates), on every pass and every path that hands a template to
a scanner. Nothing is sent anywhere here: the tests read what the server would hand to a Sentinel, and pick the templates the way a Sentinel does."""
import re
import tempfile
from datetime import timedelta
from pathlib import Path
from unittest import mock

from cvengine_scanner import flags as scan_flags
from cvengine_scanner import template_index
from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi import ai_checks
from agentapi import sentinel_dispatch as dispatch
from agentapi.models import SentinelTask
from cveFeed import fix_retest, held_templates, nuclei_scan, templategen, triage, validation
from cveFeed.models import CVEEntry, CVEMatch, Triage
from dashboard.models import Org, Project, ScanPolicy
from scanEngine.models import EngineType
from startScan.models import IpAddress, Port, ScanHistory, Subdomain
from targetApp.models import Domain
from tests.test_template_validation import GOOD as DRAFT

FLAG = 'CVENGINE_ALLOW_OWNER_HELD_CHECKS'
# the one switch of 1.5.6.1 allowed everything; now the templates nobody judged need a second one, so "the owner allows it all" is both
OWNER = {FLAG: '1', 'CVENGINE_ALLOW_UNJUDGED_CHECKS': '1'}
SEVERITIES = scan_flags.NUCLEI_SEVERITIES.split(',')
C, V = 'http/cves/', 'http/vulnerabilities/'
WIPE = C + '2020/CVE-2020-36333.yaml'  # GET /wp-admin/admin-post.php?do_reset_wordpress=1
# read-only by method, and their request changes something: each text was read
GET_CHANGES = sorted([
    WIPE, C + '2024/CVE-2024-7120.yaml', V + 'topsec/topsec-topacm-rce.yaml', V + 'other/cacti-weathermap-file-write.yaml',
    'http/cnvd/2022/CNVD-2022-86535.yaml', 'http/misconfiguration/aem/aem-cached-pages.yaml',
    *(C + p + '.yaml' for p in ('2016/CVE-2016-7552', '2017/CVE-2017-12794', '2017/CVE-2017-15944', '2017/CVE-2017-5638', '2018/CVE-2018-11776',
                               '2018/CVE-2018-12675', '2018/CVE-2018-14933', '2018/CVE-2018-17431', '2020/CVE-2020-27866', '2021/CVE-2021-31249',
                               '2021/CVE-2021-31250', '2022/CVE-2022-24900', '2022/CVE-2022-25369', '2022/CVE-2022-27593', '2023/CVE-2023-46574',
                               '2024/CVE-2024-1212', '2024/CVE-2024-29972', '2024/CVE-2024-5910', '2024/CVE-2024-7714', '2026/CVE-2026-110706',
                               '2026/CVE-2026-27176')),
    *(V + p + '.yaml' for p in ('dedecms/dedecms-rce', 'other/hiboss-rce', 'springboot/springboot-actuators-jolokia-xxe', 'wordpress/knr-widget-xss',
                               'wordpress/wp-woocommerce-email-verification'))])
# known exploited, and they write: a new admin password, a web shell, an administrator, a deleted token, a session file
WRITES = [C + p + '.yaml' for p in ('2026/CVE-2026-116606', '2026/CVE-2026-23760', '2024/CVE-2024-6670', '2026/CVE-2026-105134', '2023/CVE-2023-42793',
                                    '2024/CVE-2024-4358', '2017/CVE-2017-12615', '2025/CVE-2025-24813')]


def writing(path):
    return bool(template_index.reason(template_index.entry_for(path), 'ro'))


def picked(target):
    """The templates a Sentinel picks for the web targets of a task: its approved set for the policy, then nuclei's own tag filter (client.tools). A contract 16
    Sentinel starts from the set the task names, runs of the ones that can write only those the task names too, and leaves out what it is told to, by path or by
    the start of the sha256 (template_index.reviewed_allows, whose last look, at the text of the file, needs the release and is not made here)."""
    credentials, policy = target.get('allow_credential_checks') is True, target['template_policy']
    out = {'dos'} | (set() if credentials else {'default-login', 'bruteforce'})
    tags = {t for t in target['tags'] if re.fullmatch(r'[a-z0-9][a-z0-9-]{0,39}', t)}
    if target['tags'] and not tags:
        return set()  # it refuses such a task
    reviewed = policy.get('reviewed')
    left_out, named = (set(reviewed['leave_out']), set(reviewed['writing'])) if reviewed else (set(), set())

    def told(path, entry):
        short = str(entry.get('sha256'))[:16]
        return path not in left_out and short not in left_out and (not reviewed or short in named or not template_index.reason(entry, 'ro'))
    return {path for path, entry in template_index.approved(reviewed['set'] != 'all' if reviewed else policy['read_only'], credentials).items()
            if not set(entry.get('tags') or ()) & out and (not tags or tags & set(entry.get('tags') or ())) and told(path, entry)}


def changing(target):
    """The templates of a task that may change something on a host. A contract 16 task may hold the ones judged to change nothing, whatever their method; the
    requests of ``GET_CHANGES`` and ``WRITES`` were read one by one and never belong in a task."""
    chosen = picked(target)
    fine = (held_templates.SAFE, held_templates.NOT_READ) if 'reviewed' in target['template_policy'] else ()
    return {p for p in chosen if writing(p) and held_templates.state(p)[0] not in fine} | (chosen & {*GET_CHANGES, *WRITES})


class Base(TestCase):
    def setUp(self):
        cache.clear()
        now = timezone.now()
        self.org = Org.objects.create(name='Held', slug='held')
        self.project = Project.objects.create(name='Held', slug='held', org=self.org, insert_date=now)
        self.domain = Domain.objects.create(name='example.com', project=self.project, insert_date=now)
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=EngineType.objects.create(engine_name='full', yaml_configuration='x'),
                                               start_scan_date=now, scan_status=2)
        self.sub = Subdomain.objects.create(name='www.example.com', target_domain=self.domain, scan_history=self.scan, discovered_date=now)
        address = IpAddress.objects.create(address='192.0.2.10')
        address.ports.add(Port.objects.create(number=443, service_name='https', state='open', protocol='tcp'))
        self.sub.ip_addresses.add(address)
        ScanPolicy.objects.all().delete()
        ScanPolicy.objects.create(nuclei_all_templates=True, allow_credential_checks=True)  # what a released server has stored
        for patched in (mock.patch('targetApp.target_types.is_scannable_ip', return_value=True), mock.patch('cveFeed.notify._send', return_value=False)):
            patched.start()
            self.addCleanup(patched.stop)

    def owner(self):
        return mock.patch.dict('os.environ', OWNER)

    def sent(self, kind, targets=('www.example.com', 'www.example.com:8443'), labels=None, internal=False, stream=None, **kwargs):
        """The targets of the tasks one pass sends."""
        out = []

        def fake_many(project, kind, chunks, prepare=None, **_kw):
            for index, chunk in enumerate(chunks):
                out.append(prepare(chunk)[0])
                yield index, {'findings': [], 'unreachable': []}
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'targets'
        path.write_text('\n'.join(targets), encoding='utf-8')
        with mock.patch.object(dispatch, 'dispatch_many', side_effect=fake_many), mock.patch.object(dispatch, 'any_scanner_for', return_value=True), \
                mock.patch('cveFeed.nuclei_services.labels_for', return_value=labels or {'www.example.com:8443': 'web'}):
            self.stream = dispatch.wrap_nuclei_stream(self.scan, kind, internal=internal)
            self.assertEqual(list(self.stream(str(path), **kwargs)), [])
        return out


class ListTests(SimpleTestCase):
    def test_the_list_is_what_is_held_and_each_is_a_read_only_web_template_of_the_pinned_release(self):
        from cveFeed import held_templates
        for path in GET_CHANGES:
            self.assertIsNotNone(template_index.entry_for(path), path)
            self.assertFalse(writing(path), path)  # the rules of the library call it read-only: only its verdict holds it
            self.assertIn(held_templates.state(path)[0], (held_templates.CHANGES, held_templates.UNSURE), path)
            self.assertIn(FLAG, held_templates.held(path), path)
            self.assertIn(held_templates.held_paths()[path], SEVERITIES, path)
        for path in WRITES:
            self.assertTrue(writing(path))
            self.assertTrue(held_templates.held(path), path)


class PassTests(Base):
    """The passes name tags and severities, and the Sentinel picks the templates."""

    def clean(self, targets):
        self.assertTrue(targets)
        for target in targets:
            self.assertIs(target['template_policy']['read_only'], True)
            self.assertEqual(changing(target), set(), target['tags'][:5])

    def test_the_light_pass(self):
        self.clean(self.sent('nuclei_light'))
        self.assertEqual(self.sent('nuclei_light')[0]['tags'], ['tech'])  # it picked none of the held ones: sent as it was
        self.clean(self.sent('nuclei_light', printer=True))

    def test_the_weekly_pass(self):
        self.clean(self.sent('nuclei_deep'))
        self.clean(self.sent('nuclei_deep', internal=True))

    def test_the_targeted_pass_by_every_tag_a_held_template_carries(self):
        for tag in sorted({t for path in GET_CHANGES + WRITES for t in template_index.entry_for(path)['tags']}):
            for target in self.sent('nuclei_targeted', tags=[tag]):
                self.assertEqual(changing(target), set(), tag)

    def test_the_targeted_pass_of_a_wordpress_host_and_by_severity(self):
        for asked in ({'tags': ['wordpress', 'wp-plugin', 'cms'], 'severities': ['high', 'critical']}, {'severities': ['critical']},
                      {'severities': ['medium', 'high', 'critical']}, {'tags': ['kev'], 'severities': ['critical']}):
            for target in self.sent('nuclei_targeted', **asked):
                held = {p for p in changing(target) if writing(p) or p in GET_CHANGES}
                self.assertEqual(held, set(), asked)
                self.assertEqual(target['severities'], asked.get('severities'))

    def test_the_pass_as_the_stage_runs_it(self):
        """run_nuclei, the function of the weekly and the targeted stage, with a person's force."""
        for tags in (None, ['wordpress']):
            out = []

            def fake_many(project, kind, chunks, prepare=None, **_kw):
                for index, chunk in enumerate(chunks):
                    out.append(prepare(chunk)[0])
                    yield index, {'findings': [], 'unreachable': []}
            with mock.patch.object(dispatch, 'dispatch_many', side_effect=fake_many), mock.patch.object(dispatch, 'any_scanner_for', return_value=True):
                nuclei_scan.run_nuclei(self.scan.pk, stream=dispatch.wrap_nuclei_stream(self.scan, 'nuclei_deep'), tags=tags, targets=[self.sub.name], force=True)
            self.clean(out)

    def test_the_signed_in_pass(self):
        items = [mock.Mock(url='https://www.example.com', credential=mock.Mock(pk=1))]
        with mock.patch.object(dispatch, 'dispatch_or_none', return_value={'findings': []}) as sent, \
                mock.patch('cveFeed.auth_checks.entries_for', return_value=[(items[0].credential, [])]):
            self.assertEqual(list(dispatch.signed_in_stream(self.scan, 'nuclei_deep')(items)), [])
        self.clean([sent.call_args.args[2]])

    def test_whatever_the_stored_policy_says(self):
        for every, credentials in ((True, True), (True, False), (False, True), (False, False)):
            ScanPolicy.objects.update(nuclei_all_templates=every, allow_credential_checks=credentials)
            for kind, asked in (('nuclei_light', {}), ('nuclei_deep', {}), ('nuclei_targeted', {'tags': ['wordpress', 'rce', 'default-login']})):
                self.clean(self.sent(kind, **asked))

    def test_the_owners_switch_restores_what_ran_before(self):
        for value in ('', '0', 'false', 'no'):
            with mock.patch.dict('os.environ', {FLAG: value}):
                self.clean(self.sent('nuclei_deep'))
        with self.owner():
            target, = self.sent('nuclei_deep')
            self.assertEqual((target['tags'], target['template_policy']['read_only'], target['template_policy']['rev']), ([], False, 'all-5-cred'))
            self.assertLessEqual({*GET_CHANGES, *WRITES}, picked(target))
            self.assertEqual(self.sent('nuclei_targeted', tags=['wordpress', 'cms'])[0]['tags'], ['cms', 'wordpress'])
            ScanPolicy.objects.update(nuclei_all_templates=False)  # the setting still counts: the switch only lifts the hold
            target, = self.sent('nuclei_deep')
            self.assertTrue(target['template_policy']['read_only'])
            self.assertIn(WIPE, picked(target))

    def test_the_weekly_pass_loses_few_of_the_read_only_templates(self):
        from cveFeed import held_templates
        target, = self.sent('nuclei_deep')
        everything = {p for p in picked({**target, 'tags': []}) if p.startswith('http/') and not set(template_index.entry_for(p).get('tags') or ()) & {'fuzz', 'local'}}
        missed = everything - set(held_templates.held_paths()) - picked(target)  # held now: the ones of 1.5.6.1 and the ones nobody judged
        self.assertLessEqual(set(GET_CHANGES), set(held_templates.held_paths()))
        self.assertEqual(missed, {p for p in held_templates.lost([], SEVERITIES, True, True) if p.startswith('http/')})
        self.assertGreater(len(everything), 6000)
        self.assertLessEqual(len(missed), 450)  # 401 of them: with the templates nobody judged held too, more plain reads share every tag with a held one
        from cvengine_scanner import contract
        from jsonschema import Draft202012Validator
        self.assertEqual(list(Draft202012Validator(contract.target_schema('nuclei_deep')).iter_errors(target)), [])
        self.assertLess(len(','.join(target['tags'])), 16000)  # 13,709 characters, since more templates are held

    def test_a_pass_never_grows_beyond_what_was_asked_for(self):
        for tags in (['cve'], ['rce'], ['apache', 'struts'], ['wordpress'], ['iot']):
            for target in self.sent('nuclei_targeted', tags=tags):
                self.assertLessEqual({p for p in picked(target) if p.startswith('http/')}, picked({**target, 'tags': tags}), tags)

    def test_a_pass_with_nothing_left_is_not_sent_and_is_not_read_as_scanned(self):
        """No tags at all means every template."""
        only = {WIPE: {'tags': ['lab-only'], 'sha256': 'b' * 64}, 'http/x.yaml': {'tags': ['lab-only'], 'sha256': 'a' * 64}}
        with mock.patch.object(template_index, 'approved', return_value=only), mock.patch.object(template_index, 'digest', return_value='lab'):
            self.assertEqual(self.sent('nuclei_targeted', tags=['lab-only']), [])
            self.assertEqual({row['target'] for row in self.stream.not_checked}, {'www.example.com', 'www.example.com:8443'})
            with self.assertRaises(ValueError):
                dispatch._nuclei_target('nuclei_targeted', ['www.example.com'], {'tags': ['lab-only']})

    def test_a_port_that_is_not_web_keeps_the_templates_of_its_protocol(self):
        web, rest = self.sent('nuclei_deep', targets=('www.example.com', 'www.example.com:22'), labels={'www.example.com:22': 'ssh'})
        self.assertEqual((web['targets'], rest['targets']), (['www.example.com'], ['www.example.com:22']))
        self.assertTrue(web['tags'])
        self.assertEqual((rest['tags'], rest['services']), ([], {'www.example.com:22': 'ssh'}))

    def test_many_service_ports_keep_their_limits_and_every_target_is_sent_once(self):
        """The web targets go in tasks of their own, so the rules of a task with service ports must still hold, and each task fits the contract."""
        from cvengine_scanner import contract
        from jsonschema import Draft202012Validator
        ports = [f'www.example.com:{n}' for n in range(30000, 30030)]
        targets = ['www.example.com', 'www.example.com:8443', *ports]
        tasks = self.sent('nuclei_deep', targets=targets, labels={'www.example.com:8443': 'web', **dict.fromkeys(ports, 'unknown')})
        self.assertEqual(len(tasks), 6)
        self.assertEqual(sorted(t for task in tasks for t in task['targets']), sorted(targets))
        for task in tasks:
            self.assertLessEqual(len([t for t in task['targets'] if t in ports]), scan_flags.NUCLEI_SERVICE_MAX_PORTS)
            self.assertEqual(task['budget'], scan_flags.NUCLEI_SERVICE_BUDGET)
            self.assertEqual(list(Draft202012Validator(contract.target_schema('nuclei_deep')).iter_errors(task)), [])
        self.assertEqual([bool(task['tags']) for task in tasks], [True] + [False] * 5)

    def test_a_service_port_no_check_exists_for_is_still_named(self):
        """The Sentinel's "no templates" answer to the task of the service ports, now that the web targets have their own."""
        labels = {'www.example.com': 'web', 'www.example.com:5432': 'postgres'}
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'targets'
        path.write_text('\n'.join(labels), encoding='utf-8')
        answers = (row for row in [(0, {'findings': []}), (1, {'findings': [], 'no_templates': True})])
        with mock.patch.object(dispatch, 'dispatch_many', return_value=answers), mock.patch.object(dispatch, 'any_scanner_for', return_value=True), \
                mock.patch('cveFeed.nuclei_services.labels_for', return_value=labels):
            stream = dispatch.wrap_nuclei_stream(self.scan, 'nuclei_deep')
            self.assertEqual(list(stream(str(path))), [])
        self.assertEqual([row['target'] for row in stream.not_checked], ['www.example.com:5432'])

    def test_a_task_stored_before_the_update_is_read_again_when_it_is_handed_out(self):
        from cveFeed import held_templates
        with self.owner():
            stored, = self.sent('nuclei_deep')
            self.assertFalse(held_templates.task_runs(stored))
        self.assertTrue(held_templates.task_runs(stored))
        self.assertTrue(held_templates.task_runs({**stored, 'template_policy': {**stored['template_policy'], 'read_only': True}}))  # it still picks the wipe
        # not read-only and no judged set: held as the release before 1.5.6 stored it too (no source). Not on a port that is not web: reviewed list only there
        self.assertFalse(held_templates.task_runs({**stored, 'targets': ['www.example.com:22'], 'services': {'www.example.com:22': 'ssh'}}))
        self.assertTrue(held_templates.task_runs({**stored, 'template_policy': {'rev': 'old', 'read_only': False}}))
        self.assertFalse(held_templates.task_runs(self.sent('nuclei_deep')[0]))
        self.assertFalse(held_templates.task_runs(self.sent('nuclei_light')[0]))


class CheckOfOneCveTests(Base):
    """The check of one CVE, validation, auto fire, a person's re-test and the AI host review name one template (``validation.resolve_template``)."""

    def test_a_held_template_is_never_chosen_and_the_reason_is_plain(self):
        for path in GET_CHANGES + WRITES:
            with self.subTest(path):
                chosen, why = validation.resolve_template(Path(path).stem) if '/cves/' in path else ('', validation.installed_approval(path)[1])
                self.assertEqual(chosen, '')
                self.assertTrue(validation.installed_approval(path)[1])
                self.assertIn(FLAG, why)
        self.assertIn('it wipes the WordPress database', validation.resolve_template('CVE-2020-36333')[1])
        with self.owner():
            for path in GET_CHANGES + WRITES:
                self.assertEqual(validation.installed_approval(path)[1], '', path)

    def test_no_test_of_one_leaves_the_server(self):
        for path in GET_CHANGES + WRITES:
            sha = template_index.entry_for(path)['sha256']
            with mock.patch.object(dispatch, 'dispatch_many', return_value=iter(())) as many, mock.patch.object(dispatch, 'dispatch_or_none') as one, \
                    mock.patch.object(dispatch, 'scanner_or_local', return_value=True), mock.patch.object(ai_checks, 'builtin_in_use', return_value=True), \
                    mock.patch('agentapi.sentinel_broker.installed_check_scanner', return_value=True):
                for run in (lambda: templategen.run_template(templategen.INSTALLED_PREFIX + path, ['www.example.com'], project=self.project),
                            lambda: dispatch.try_installed_template_test(path, sha, ['www.example.com'], self.project)[0]):
                    try:
                        outcomes = run()
                    except AttributeError:  # the empty iterator cannot be closed: the task was already asked for
                        outcomes = []
                    self.assertTrue(all(o.get('error') and not o['vulnerable'] for o in outcomes), path)
                many.assert_not_called()
                one.assert_not_called()

    def test_a_check_queued_before_the_update_is_refused_when_the_sentinel_asks(self):
        for path in (WIPE, WRITES[0]):
            task = SentinelTask(kind='nuclei_validate', project=self.project,
                                target=ai_checks.installed_target(path, template_index.entry_for(path)['sha256'], ['www.example.com']))
            for builtin in (True, False):
                self.assertIn(FLAG, ai_checks.task_problem(task, builtin=builtin))

    def test_auto_fire_and_validation_start_no_check_and_no_ai_draft_in_its_place(self):
        for cve_id in ('CVE-2020-36333', 'CVE-2026-116606'):
            cve = CVEEntry.objects.create(cve_id=cve_id, cvss=9.8, kev=True, affected=[], published_at=timezone.now())
            with mock.patch.object(templategen, '_test_chunk') as ran, mock.patch('cveFeed.ai_jobs.enqueue') as asked, \
                    mock.patch.object(templategen, 'not_remote_reason', return_value=''), mock.patch.object(templategen, 'banner_only_reason', return_value=''), \
                    mock.patch.object(templategen, 'undecided_reason', return_value=''), mock.patch.object(dispatch, 'nuclei_validate_ready'):
                out = templategen.run_cve_tests(cve, ['www.example.com'], ai=True, project=self.project.pk)
            ran.assert_not_called()
            asked.assert_not_called()
            self.assertEqual((out['source'], out['results']), ('none', []))
            self.assertIn('held', out['outcome']['code'])
            self.assertIn(FLAG, out['reason'])
            self.assertIn('is held', templategen.held_draft_reason(cve_id))  # also with AI-written checks on, on every path that asks for a draft


class WrittenCheckTests(Base):
    """A check the AI wrote is read-only by its gate; one that sends the request of a held template is refused too."""

    def draft(self, request):
        text = re.sub(r'\{\{BaseURL\}\}/[^\s"\']*', '{{BaseURL}}' + request.replace('\\', r'\\'), DRAFT, count=1)
        self.assertIn(request, text)
        return text

    def test_a_draft_with_a_held_request_passes_no_gate(self):
        for request in ('/wp-admin/admin-post.php?do_reset_wordpress=1', '/wp-admin/admin-post.php?do_reset%5Fwordpress=1',
                        '/OS/startup/restore//restoreAdmin.php', '/OS/startup/restore/./restoreAdmin.php', '/upgrade_handle.php?uploaddir=x&cmd=writeuploaddir',
                        '/plugins/weathermap/editor.php?mapname=poc.conf&action=set_map_properties'):
            with self.subTest(request):
                for mode in ('validate', 'test'):
                    self.assertIn(FLAG, ai_checks.approval_problem(mode, self.draft(request)))
        self.assertNotIn(FLAG, ai_checks.approval_problem('test', DRAFT))

    def test_a_text_that_writes_is_not_sent_whatever_the_setting_says(self):
        text = DRAFT.replace('method: GET', 'method: POST')
        self.assertNotEqual(text, DRAFT)
        self.assertTrue(ai_checks.approval_problem('test', text))


class FindingTests(Base):
    """A finding whose check is held never reads as checked and clean, and never as ruled out."""

    def tracked(self, cve_id='CVE-2026-116606', **kw):
        cve = CVEEntry.objects.create(cve_id=cve_id, cvss=9.8, kev=True, affected=[], published_at=timezone.now())
        match = CVEMatch.objects.create(cve_entry=cve, subdomain=self.sub, scan_history=self.scan, matched_product='Product', matched_version='1.0',
                                        version_in_range=True, source='tech', evidence={'range': {'fixed': '2.0'}}, **kw)
        loaded = CVEMatch.objects.filter(pk=match.pk).select_related('subdomain__target_domain', 'cve_entry')
        row, _ = triage.track(triage.with_cves(list(loaded)))[0]
        return match, row

    def step(self, result):
        return {'kind': 'nuclei_template', 'label': 'template check', 'display': 'x', 'target': 'www.example.com', 'ran_at': timezone.now().isoformat(),
                'result': result, 'summary': 'a stored answer', 'output_excerpt': '', 'error': ''}

    def run_validation(self, row, alone=True):
        planned = validation.plan_checks

        def plan(subject, signature, template=('', '')):
            checks, notes = planned(subject, signature, template)
            return ([] if alone else [c for c in checks if c and c['kind'] != 'nuclei_template']), notes
        ran = []

        def runner(check):
            ran.append(check['kind'])
            return {}
        with mock.patch.object(validation, 'plan_checks', side_effect=plan), mock.patch.object(validation, 'interpret', return_value={'status': 'observed', 'summary': 'a page'}), \
                mock.patch.object(triage, 'suggest_local_checks'), mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda names, **_kw: list(names)):
            stats = validation.run_validation(self.project.pk, [row.pk], runners={k: runner for k in validation.RUNNERS})
        row.refresh_from_db()
        return stats, ran

    def test_it_stays_open_and_undecided_with_the_reason(self):
        match, row = self.tracked()
        stats, ran = self.run_validation(row)
        self.assertEqual((ran, stats['ran'], stats['no_check']), ([], 0, 1))
        self.assertEqual(row.validation_status, 'no_check')
        self.assertIn(FLAG, row.validation_steps[0]['summary'])
        match.refresh_from_db()
        self.assertEqual((match.remediation_status, match.template_result or ''), ('open', ''))
        self.assertNotEqual(match.ai_verdict, 'not_affected')

    def test_a_proof_the_check_gave_before_is_kept(self):
        """The daily re-check replaced the stored hit with "no check": the proof was gone because the check was not run."""
        _match, row = self.tracked()
        Triage.objects.filter(pk=row.pk).update(validation_status='hit', validation_steps=[self.step('hit')], validated_at=timezone.now() - timedelta(days=3))
        _stats, ran = self.run_validation(row)
        self.assertEqual(ran, [])
        self.assertEqual(row.validation_status, 'hit')
        self.assertEqual([s['result'] for s in row.validation_steps], ['hit', 'blocked'])
        self.assertIn(FLAG, row.validation_steps[-1]['summary'])
        self.assertNotIn(row.pk, validation.due_ids(self.project.pk))  # settled for the usual window, so it does not crowd out the others

    def test_an_old_miss_of_the_held_check_no_longer_reads_as_clean(self):
        for alone, status in ((True, 'no_check'), (False, 'observed')):
            with self.subTest(alone=alone):
                CVEEntry.objects.all().delete()
                _match, row = self.tracked()
                Triage.objects.filter(pk=row.pk).update(validation_status='clean', validation_steps=[self.step('no_match')], validated_at=timezone.now() - timedelta(days=3))
                self.run_validation(row, alone=alone)
                self.assertEqual(row.validation_status, status)
                self.assertNotIn('no_match', [s['result'] for s in row.validation_steps])
                self.assertTrue(any(FLAG in s['summary'] for s in row.validation_steps))

    def test_a_retest_after_a_fix_is_not_verified_and_says_why(self):
        _match, row = self.tracked()
        finding = CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=row.match_id)
        subject, chosen, missing = fix_retest._planned(row, finding, [{'kind': 'nuclei_template', 'target': 'www.example.com'}])
        self.assertEqual((chosen, len(missing)), ([], 1))
        self.assertIn(FLAG, fix_retest._held_check(row, missing))

    def test_the_cve_page_says_the_check_is_held(self):
        from cveFeed import cve_explorer
        cve = CVEEntry.objects.create(cve_id='CVE-2026-116606', cvss=9.8, kev=True, affected=[], published_at=timezone.now())
        said = cve_explorer.coverage(cve, 1)
        self.assertNotEqual(said['state'], 'check')
        self.assertIn(FLAG, said['draft_note'])


class SettingsPageTests(Base):
    def test_the_answer_says_whether_the_owner_allows_them_and_the_page_uses_it(self):
        from django.test import Client
        admin = User.objects.create_superuser('root', 'root@example.com', 'x')
        client = Client()
        client.force_login(admin)
        got = client.get('/cve/api/settings/scan_policy')
        self.assertEqual(got.status_code, 200)
        self.assertEqual((got.json()['templates']['owner'], got.json()['nuclei_all_templates']), (False, True))
        with self.owner():
            self.assertIs(client.get('/cve/api/settings/scan_policy').json()['templates']['owner'], True)
        page = (Path(__file__).resolve().parents[1] / 'static' / 'cve' / 'settings.js').read_text(encoding='utf-8')
        self.assertIn('policy.templates', page)
        self.assertNotIn('By default scans run the whole template library', page)
