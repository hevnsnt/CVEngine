"""From a CVE to the exact hosts and to proof (cveFeed.proof, cveFeed.validation_gate): one CVE joins the KEV and every host that runs the product ends
in a decision; nothing is queued that could only be skipped or fail; a version in range alone never reads as proven."""
import datetime
from datetime import timedelta
from types import SimpleNamespace
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi.models import DnsReading
from cveFeed import hot_validation, kev_freshness, proof, tasks, templategen, templatevalidate, triage, validation, validation_gate
from cveFeed.models import AIJob, CVEDetection, CVEEntry, CVEMatch, GeneratedTemplate, OnDemandValidation, ReviewerSettings, Triage
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import IpAddress, Port, ScanHistory, Subdomain
from targetApp.models import Domain
from tests.test_template_validation import GOOD as DRAFT

RANGE = [{'product': 'nginx', 'vendor': 'nginx', 'ranges': [{'introduced': '1.0.0', 'fixed': '1.20.0'}]}]
MARKER = 'alias-traversal-marker'


def exchange(host):
    return {'host': host, 'matched-at': f'https://{host}/files../marker', 'matcher-name': 'marker',
            'request': f'GET /files../marker HTTP/1.1\r\nHost: {host}\r\nCookie: session=abcdef0123456789\r\n\r\n',
            'response': f'HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n{MARKER}', 'extracted-results': [MARKER]}


class Base(TestCase):
    def setUp(self):
        cache.clear()
        now = timezone.now()
        self.org = Org.objects.create(name='Proof', slug='proof')
        self.project = Project.objects.create(name='Proof', slug='proof', org=self.org, insert_date=now)
        self.domain = Domain.objects.create(name='example.com', project=self.project, insert_date=now)
        self.engine = EngineType.objects.create(engine_name='full', yaml_configuration='x')
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=now, scan_status=2)
        self.cve = CVEEntry.objects.create(cve_id='CVE-2099-7001', cvss=8.1, kev=False, affected=RANGE, published_at=now - timedelta(days=3),
                                           title='nginx path traversal', original_description='A remote attacker reads files outside the root of nginx.')
        for patched in (mock.patch('targetApp.target_types.is_scannable_ip', return_value=True), mock.patch('cveFeed.notify._send', return_value=False),
                        mock.patch('cveFeed.validation_gate.scanner_ready', return_value=True)):
            patched.start()
            self.addCleanup(patched.stop)

    def host(self, name, version, address):
        sub = Subdomain.objects.create(name=name, target_domain=self.domain, scan_history=self.scan, discovered_date=timezone.now())
        ip = IpAddress.objects.create(address=address)
        port = Port.objects.create(number=443, service_name='https', product='nginx', version=version, state='open', protocol='tcp',
                                   cpe='cpe:/a:nginx:nginx' + (f':{version}' if version else ''))
        ip.ports.add(port)
        sub.ip_addresses.add(ip)
        return sub

    def match(self, sub, version='1.18.0', in_range=True, cve=None, ip=None, **kw):
        address = ip or sub.ip_addresses.first().address
        if kw.get('template_result') == 'vulnerable':  # a confirmation keeps what the host answered
            kw['evidence'] = {'result': MARKER, **kw.get('evidence', {})}
        evidence = {'source': 'port', 'ip': address, 'port': 443, 'range': {'introduced': '1.0.0', 'fixed': '1.20.0'}, **kw.pop('evidence', {})}
        return CVEMatch.objects.create(cve_entry=cve or self.cve, subdomain=sub, scan_history=self.scan, matched_product='nginx', matched_version=version,
                                       version_in_range=in_range, source='port', evidence=evidence, **kw)

    def track(self, *matches):
        loaded = CVEMatch.objects.filter(pk__in=[m.pk for m in matches]).select_related('subdomain__target_domain', 'cve_entry')
        return [row for row, _ in triage.track(triage.with_cves(list(loaded)))]

    def decide(self, match, template=('', '')):
        match = CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=match.pk)
        return proof.decide(match, Triage.objects.filter(match=match).first(), template)


class FullPathTests(Base):
    """The CVE joins the KEV: one host in range, one fixed, one hiding its version."""

    def setUp(self):
        super().setUp()
        self.affected = self.host('affected.example.com', '1.18.0', '192.0.2.10')
        self.fixed = self.host('fixed.example.com', '1.24.0', '192.0.2.11')
        self.hidden = self.host('hidden.example.com', '', '192.0.2.12')

    def join_kev(self):
        self.cve.kev = True
        self.cve.intel = {'kev': {'cisa_kev': {'added': timezone.now().date().isoformat()}}}
        self.cve.save()
        with mock.patch('cveFeed.tasks.validate_match_on_demand.apply_async') as queued, mock.patch('cveFeed.tasks.read_for_decisions.delay') as reread, \
                mock.patch('cveFeed.triage.run_triage', return_value={'asked': 0}), self.captureOnCommitCallbacks(execute=True):
            out = tasks.chase_cves([self.cve.pk])
        return out, queued, reread

    def states(self):
        return {h['host']: h for h in proof.cve_path(self.cve, self.project.pk)['hosts']}

    def test_a_cve_joins_the_kev_and_every_host_gets_a_decision(self):
        out, queued, reread = self.join_kev()
        self.assertNotIn('error', out)
        self.assertGreaterEqual(out['queued'], 1)  # the host in range is first in the validation queue now, not at the next sweep
        self.assertTrue(any(self.hidden.pk in call.args[0] for call in reread.call_args_list))  # its version is asked for now
        states = self.states()
        self.assertEqual(states['fixed.example.com']['state'], proof.RULED_OUT)
        self.assertIn('1.24.0', states['fixed.example.com']['summary'])
        self.assertEqual((states['hidden.example.com']['state'], states['hidden.example.com']['fact']['key']), (proof.NEEDS_FACT, 'version'))
        self.assertIn('nginx version', states['hidden.example.com']['fact']['text'])
        affected = states['affected.example.com']
        self.assertEqual((affected['state'], affected['fact']['key']), (proof.NEEDS_FACT, 'flaw'))  # in range alone: never proven
        self.assertIn('not proof', affected['summary'])

        path = proof.cve_path(self.cve, self.project.pk)
        self.assertEqual((path['urgency'], path['considered'], path['proven'], path['ruled_out'], path['might_be_affected']), ('kev', 3, 0, 1, 2))
        for stamp in ('published', 'kev_listed', 'matched', 'decide_by'):
            self.assertTrue(path[stamp], stamp)
        late = proof.cve_path(self.cve, self.project.pk, now=timezone.now() + timedelta(days=30))
        self.assertGreaterEqual(late['overdue'], 1)

    def test_the_check_answers_and_the_version_arrives(self):
        self.join_kev()
        row = Triage.objects.get(match__subdomain=self.affected, match__cve_entry=self.cve)
        outcome = {'host': 'affected.example.com', 'vulnerable': True, 'hit': exchange('affected.example.com'), 'evidence': 'behavior'}
        shown = {'request': exchange('affected.example.com')['request'], 'response': exchange('affected.example.com')['response'],
                 'matched_at': 'https://affected.example.com/files../marker', 'matcher_name': 'marker', 'extracted_results': [MARKER]}

        def run(check):
            if check['kind'] != 'nuclei_template':
                return {'status': 'no_match', 'summary': 'nothing'}
            return {'status': 'hit', 'summary': 'the template matched (marker)', 'outcome': outcome, 'evidence': shown}
        validation.run_validation(self.project.pk, [row.pk], runners={k: run for k in validation.CHECK_KINDS},
                                  template_for=lambda _cve: ('/t/cve-2099-7001.yaml', ''))
        proven = self.states()['affected.example.com']
        self.assertEqual(proven['state'], proof.PROVEN)
        record = proven['proof']
        self.assertIn('GET /files../marker', record['sent'])
        self.assertIn(MARKER, record['came_back'])
        self.assertIn(MARKER, record['why'])
        self.assertEqual(record['check']['id'], 'cve-2099-7001')
        self.assertTrue(record['at'] and record['complete'])
        self.assertTrue(record['repeat'].startswith('curl '), record['repeat'])
        self.assertNotIn('abcdef0123456789', str(record))  # a credential is never kept in a record

        for version, state in (('1.24.0', proof.RULED_OUT), ('1.18.0', proof.NEEDS_FACT)):  # the hidden host's version arrives: decided again
            self.hidden.ip_addresses.first().ports.update(version=version, cpe=f'cpe:/a:nginx:nginx:{version}')
            with mock.patch('cveFeed.triage.run_triage', return_value={'asked': 0}):
                tasks.correlate_cve_rows([self.cve])
            self.assertEqual(self.states()['hidden.example.com']['state'], state, version)

    def test_only_an_urgent_cve_is_chased(self):
        with mock.patch('cveFeed.tasks.correlate_cve_rows') as correlated:
            self.assertEqual(proof.chase([self.cve.pk])['cves'], 0)
        correlated.assert_not_called()

    def test_the_api_gives_the_path_and_leads_with_what_is_proven(self):
        from agentapi import services as svc
        self.join_kev()
        other = self.host('zz-proven.example.com', '1.18.0', '192.0.2.13')
        low = CVEEntry.objects.create(cve_id='CVE-2099-7002', cvss=3.1, affected=RANGE, published_at=timezone.now())
        proven = self.match(other, cve=low, confidence=0.1, template_result='vulnerable', template_id='cve-2099-7002', template_tested_at=timezone.now())
        self.track(proven)
        ctx = svc.Ctx(user=User.objects.create_superuser('root', password='x'))
        listed = svc.list_matches(ctx, 'proof', {})['results']
        self.assertEqual((listed[0]['id'], listed[0]['proof']['state']), (proven.pk, 'proven'))
        self.assertTrue(all(r['proof']['label'] == 'Might be affected' for r in listed[1:] if r['proof']['state'] != 'ruled_out'))
        for group in ('none', 'cve', 'product'):
            first = svc.list_findings(ctx, 'proof', {'group': group})['results'][0]
            self.assertEqual((first['title'], first['proof']['state']), ('CVE-2099-7002', 'proven'), group)
        self.assertEqual([r['id'] for r in svc.list_findings(ctx, 'proof', {'proof': 'proven'})['results']], [proven.pk])
        self.assertNotIn(proven.pk, [r['id'] for r in svc.list_matches(ctx, 'proof', {'proof': 'might_be_affected'})['results']])
        path = svc.get_cve_path(ctx, 'proof', 'cve-2099-7001')
        self.assertEqual(path['considered'], 4)  # the new host runs nginx too
        detail = svc.finding_detail(ctx, 'proof', 'match', proven.pk)
        self.assertEqual((detail['proof']['state'], detail['proof']['proof']['complete']), ('proven', True))  # no finding is proven without a stored answer


class DecisionTests(Base):
    def setUp(self):
        super().setUp()
        self.cve.kev = True
        self.cve.save()
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')

    def test_strong_evidence_of_a_version_is_not_proof(self):
        for extra in ({'distro_status': 'vulnerable'}, {'template_result': templategen.VERSION_ONLY_RESULT}, {'template_result': 'no_match'}):
            match = self.match(self.sub, **extra)
            self.track(match)
            self.assertNotEqual(self.decide(match)['state'], proof.PROVEN, extra)
            match.delete()

    def test_a_feature_the_flaw_needs_is_the_missing_fact(self):
        match = self.match(self.sub)
        with mock.patch('cveFeed.match_explain.precondition_words', return_value=[{'state': 'unknown', 'label': 'HTTP/2'}]):
            found = self.decide(match)
        self.assertEqual((found['state'], found['fact']['key']), (proof.NEEDS_FACT, 'feature'))
        self.assertIn('HTTP/2', found['fact']['text'])

    def test_a_flaw_no_outside_check_can_prove_says_so_and_names_what_to_run(self):
        CVEDetection.objects.create(cve_entry=self.cve, strategy={'remote_checks': [], 'validation': {'remote_determinable': 'no'}})
        with mock.patch('cveFeed.templategen.not_remote_reason', return_value=templategen.NOT_REMOTE_REASON):
            found = self.decide(self.match(self.sub))
        self.assertEqual((found['state'], found['check']['by']), (proof.NOT_FROM_OUTSIDE, 'host'))
        self.assertIn('No check from outside', found['summary'])

    def test_a_version_the_host_hides_after_it_was_asked(self):
        match = self.match(self.sub, version='', in_range=None)
        (row,) = self.track(match)
        self.assertEqual(self.decide(match)['fact']['key'], 'version')
        Triage.objects.filter(pk=row.pk).update(validation_steps=[{'kind': 'nmap_sv', 'result': 'failed', 'summary': 'not run'}])
        self.assertEqual(self.decide(match)['state'], proof.NEEDS_FACT)  # a read that did not run is not an answer
        Triage.objects.filter(pk=row.pk).update(validation_steps=[{'kind': 'nmap_sv', 'result': 'observed', 'summary': 'nginx, no version'}])
        self.assertEqual(self.decide(match)['state'], proof.NOT_FROM_OUTSIDE)

    def test_a_check_no_sentinel_may_run_waits_for_the_owner(self):
        found = self.decide(self.match(self.sub), ('', f'{validation.HELD_TEMPLATE} (POST is not read-only)'))
        self.assertEqual((found['state'], found['check']['by']), (proof.NEEDS_FACT, 'owner'))


class GateTests(Base):
    """What could only be skipped or fail is never queued."""

    def setUp(self):
        super().setUp()
        self.cve.kev = True
        self.cve.save()
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        self.m = self.match(self.sub)
        (self.row,) = self.track(self.m)

    def sweep(self):
        with mock.patch('cveFeed.hot_validation._backfill_projects', return_value=0), mock.patch('cveFeed.tasks.validate_match_on_demand.apply_async') as queued:
            return hot_validation.sweep(), queued

    def test_an_out_of_scope_host_makes_no_job(self):
        with mock.patch('targetApp.target_types.scannable_hosts', return_value=[]):
            self.assertEqual(hot_validation.enqueue(self.row, 'fire'), 'held')
            stats, queued = self.sweep()
            self.assertEqual(validation.due_ids(self.project.pk), [])
        queued.assert_not_called()
        self.assertGreaterEqual(stats['held'], 1)
        self.assertFalse(OnDemandValidation.objects.exists())

    def test_no_live_sentinel_makes_no_job(self):
        with mock.patch('cveFeed.validation_gate.scanner_ready', return_value=False):
            stats, queued = self.sweep()
        queued.assert_not_called()
        self.assertGreaterEqual(stats['no_scanner'], 1)

    def test_a_kev_match_with_no_version_is_swept_first(self):
        hidden = self.match(self.host('hidden.example.com', '', '192.0.2.12'), version='', in_range=None)
        plain = CVEEntry.objects.create(cve_id='CVE-2099-7003', cvss=5.0, affected=RANGE, published_at=timezone.now())
        self.track(hidden, self.match(self.sub, cve=plain))
        with mock.patch('cveFeed.hot_validation._backfill_projects', return_value=0), mock.patch('cveFeed.tasks.validate_match_on_demand.apply_async'):
            stats = hot_validation.sweep(max_jobs=2)
        self.assertEqual(stats['proof'], 2)
        self.assertEqual(set(OnDemandValidation.objects.values_list('match_id', flat=True)), {self.m.pk, hidden.pk})

    def test_the_current_address_is_checked_not_the_one_it_was_found_on(self):
        CVEMatch.objects.filter(pk=self.m.pk).update(evidence={**self.m.evidence, 'ip': '192.0.2.99'})  # an address the host has left since
        _finding, subject = validation._read_finding(self.row)
        self.assertEqual((subject['ip'], subject['recorded_ip']), ('192.0.2.10', '192.0.2.99'))
        checks, _notes = validation.plan_checks(subject, 'sig', ('', ''))
        self.assertNotIn('192.0.2.99', str([c['target'] for c in checks] + [c['asset'] for c in checks]))

    def test_a_move_that_is_not_confirmed_yet_sends_no_port_check(self):
        DnsReading.objects.create(project=self.project, name='www.example.com', address='192.0.2.50', status='held', first_seen=timezone.now(), last_seen=timezone.now())
        self.assertEqual(validation_gate.current_ips(self.project.pk, 'www.example.com'), (set(), True))
        _finding, subject = validation._read_finding(self.row)
        checks, notes = validation.plan_checks(subject, 'sig', ('', ''))
        self.assertFalse([c for c in checks if c['kind'] == 'nmap_sv'])
        self.assertIn(validation.MOVED_NOTE, notes)

    def test_one_read_of_a_port_answers_for_every_cve_of_the_service(self):
        rows = [self.row]
        for n in range(3):
            cve = CVEEntry.objects.create(cve_id=f'CVE-2099-71{n:02}', cvss=9.8, kev=True, affected=RANGE, published_at=timezone.now())
            rows += self.track(self.match(self.sub, cve=cve))
        calls = []

        def run(check):
            calls.append(check['kind'])
            return {'status': 'observed', 'summary': 'nginx 1.18.0', 'observed': {'product': 'nginx', 'version': '1.18.0'}}
        validation.run_validation(self.project.pk, [r.pk for r in rows], runners={k: run for k in validation.CHECK_KINDS}, template_for=lambda _c: ('', ''))
        self.assertEqual(calls.count('nmap_sv'), 1)
        for row in Triage.objects.filter(pk__in=[r.pk for r in rows]):
            self.assertIn('reaffirmed', [s['result'] for s in row.validation_steps if s['kind'] == 'nmap_sv'])

    def test_a_failure_on_our_side_never_reads_as_tested(self):
        def run(_check):
            return validation._no_scanner(SimpleNamespace(kind='nmap_verify'))
        validation.run_validation(self.project.pk, [self.row.pk], runners={k: run for k in validation.CHECK_KINDS}, template_for=lambda _c: ('', ''))
        self.row.refresh_from_db()
        self.assertIsNone(self.row.validated_at)
        steps = [s for s in self.row.validation_steps if s['result'] == 'failed']
        self.assertTrue(steps)
        for step in steps:
            self.assertEqual((step['not_tested'], step['fault']), (True, 'cvengine'))

    def test_the_systems_own_work_leaves_the_days_ledger_alone(self):
        with mock.patch('cveFeed.tasks.validate_match_on_demand.apply_async'):
            self.assertEqual(hot_validation.enqueue(self.row, 'fire'), 'queued')
        calls = []

        def run(check):
            calls.append(check['kind'])
            return {'status': 'no_match', 'summary': 'nothing'}
        runners = {k: run for k in validation.CHECK_KINDS}
        validation.run_validation(self.project.pk, [self.row.pk], runners=runners)
        first = len(calls)
        self.assertGreaterEqual(first, 1)
        real = validation.run_validation
        with mock.patch('cveFeed.validation.run_validation', side_effect=lambda *a, **kw: real(*a, **{**kw, 'runners': runners})) as ran:
            tasks.validate_match_on_demand(OnDemandValidation.objects.get().pk)
        ran.assert_called()
        self.assertEqual(len(calls), first)  # the same checks ran today: reused, not sent to the host again


class HeldTemplateTests(SimpleTestCase):
    """The rule stands: a check that is not read-only never goes to a Sentinel. It is known before a check is planned."""

    def held(self, path, builtin=False):
        with mock.patch('agentapi.ai_checks.builtin_in_use', return_value=builtin):
            return validation.held_from_sentinels('nuclei-templates:' + path)

    def test_a_post_is_held_and_a_read_only_one_is_not(self):
        from cvengine_scanner import template_index
        entries = template_index.load()['templates']
        kev = {k: v for k, v in entries.items() if k.startswith('http/cves/')}
        writes = next(k for k, v in kev.items() if template_index.reason(v, 'ro'))
        reads = next(k for k, v in kev.items() if not template_index.reason(v, 'ro') and not template_index.reason(v, 'cred'))
        self.assertTrue(self.held(writes).startswith(validation.HELD_TEMPLATE))
        self.assertEqual(self.held(reads), '')
        self.assertEqual(self.held(writes, builtin=True), '')  # the built-in scanner runs what Settings allows, as before


class RedirectRuleTests(SimpleTestCase):
    def check(self, *lines, method='GET'):
        text = DRAFT.replace('method: GET', f'method: {method}').replace('    matchers-condition', ''.join(f'    {line}\n' for line in lines) + '    matchers-condition')
        return templategen.gate_problem(text, 'CVE-2099-1234')

    def test_a_bounded_redirect_on_the_same_host_runs_only_once_its_text_was_judged(self):
        self.assertIn('follows a redirect', self.check('host-redirects: true', 'max-redirects: 2'))
        with mock.patch('cveFeed.request_rule.judged', return_value=True):
            self.assertEqual(self.check('host-redirects: true', 'max-redirects: 2'), '')
        self.assertEqual(self.check('redirects: false'), '')

    def test_another_host_no_bound_a_long_chain_and_a_write_stay_refused(self):
        for lines in (('redirects: true', 'max-redirects: 2'), ('host-redirects: true',), ('host-redirects: true', 'max-redirects: 4'),
                      ('host-redirects: true', 'max-redirects: 0'), ('host-redirects: true', 'redirects: true', 'max-redirects: 1')):
            self.assertTrue(self.check(*lines), lines)
        self.assertTrue(self.check('host-redirects: true', 'max-redirects: 2', method='POST'))


class DraftRepairTests(TestCase):
    def setUp(self):
        cache.clear()
        self.cve = CVEEntry.objects.create(cve_id='CVE-2099-1234', title='t', original_description='ExampleApp 1.2.3 is affected', cvss=9.8, kev=True,
                                           affected=[], references=[], published_at=timezone.now())
        ReviewerSettings.current()
        ReviewerSettings.objects.update(template_validation_enabled=True)
        for patcher in (mock.patch('cveFeed.ai_jobs.ai_on', return_value=True), mock.patch('agentapi.sentinel_dispatch.nuclei_validate_ready'),
                        mock.patch('cveFeed.templategen.skip_draft_reason', return_value='')):
            patcher.start()
            self.addCleanup(patcher.stop)

    def draft(self, reason, text=DRAFT, status='invalid'):
        return GeneratedTemplate.objects.create(cve_entry=self.cve, template_id='cve-2099-1234', yaml=text, status=status, validation_reason=reason,
                                                validated_at=timezone.now())

    def test_a_draft_the_old_rule_refused_goes_back_into_validation_at_no_cost(self):
        row = self.draft("static check: forbidden key 'redirects'", DRAFT.replace('    matchers-condition', '    redirects: false\n    matchers-condition'))
        self.assertEqual(templatevalidate.repair_drafts(), {'returned': 1, 'asked': 0})
        row.refresh_from_db()
        self.assertEqual((row.status, row.validation_stage), ('draft', ''))
        self.assertFalse(AIJob.objects.exists())

    def test_a_failed_draft_is_written_again_from_the_exact_reason_up_to_the_limit(self):
        reason = 'it also matches the fixed release, so it would flag hosts that are not affected'
        self.draft(reason)
        self.assertEqual(templatevalidate.repair_drafts()['asked'], 1)
        job = AIJob.objects.get(kind='template_generation')
        self.assertIn(reason, str(job.packet))
        self.assertEqual(templatevalidate.repair_drafts()['asked'], 0)  # one is being written
        job.delete()
        for _ in range(templatevalidate.MAX_DRAFTS - 1):
            self.draft(reason)
        self.assertEqual(templatevalidate.repair_drafts(), {'returned': 0, 'asked': 0})

    def test_what_no_new_draft_can_mend_is_final(self):
        self.draft(templategen.FIXTURE_UNKNOWN_REASON)
        with mock.patch('cveFeed.check_evidence.read', return_value=[]) as read:  # looked for once, and nothing is published of it
            self.assertEqual(templatevalidate.repair_drafts(), {'returned': 0, 'asked': 0})
            self.assertEqual(templatevalidate.repair_drafts(), {'returned': 0, 'asked': 0})
        read.assert_called_once()

    def test_a_draft_that_waits_because_validation_is_off_says_so(self):
        ReviewerSettings.objects.update(template_validation_enabled=False)
        row = self.draft('', status='draft')
        templatevalidate.run_pending()
        row.refresh_from_db()
        self.assertEqual((row.status, row.validation_reason), ('draft', templatevalidate.SWITCHED_OFF))
        self.assertEqual(proof.check_work(), {'drafts_repaired': 0, 'checks_asked': 0, 'drafts_stored': 0})  # and no new one is asked for


class RereadTests(Base):
    def test_the_host_is_asked_once_a_day_for_the_same_cve_and_at_once_for_a_new_one(self):
        self.assertGreaterEqual(kev_freshness.REREAD_LOCK_SECONDS, datetime.timedelta(days=1).total_seconds())
        sub = self.host('held.example.com', '1.18.0', '192.0.2.77')
        with mock.patch('cveFeed.tasks.reread_stale_fingerprints.delay') as asked, self.captureOnCommitCallbacks(execute=True):
            self.assertEqual([kev_freshness.request_reread([sub.pk], cves) for cves in ([1], [1], [2], [1, 2], [2, 3])], [1, 0, 1, 0, 1])
        self.assertEqual(asked.call_count, 3)


class ReportWordsTests(SimpleTestCase):
    def test_a_version_read_again_in_range_is_not_called_proof_in_the_report(self):
        from cveFeed import report_data
        steps = [{'label': 'nmap', 'result': 'reaffirmed', 'ran_at': '2026-01-02'}, {'label': 'template', 'result': 'hit', 'ran_at': '2026-01-01'}]
        shown = report_data._proof(SimpleNamespace(match_id=1, validation_steps=steps))
        self.assertEqual([(s['label'], s['proved']) for s in shown], [('template', True), ('nmap', False)])
