"""Final review B3: when does a finding that is really fixed leave the host, and can a real one be lost. Each test states the rule, so a failure is the defect."""
import importlib
from unittest import mock

from cvengine_scanner import flags, template_index
from django.apps import apps
from django.contrib.auth.models import User
from django.core.cache import cache
from django.db import connection
from django.utils import timezone

from agentapi import services as svc
from agentapi.services import Ctx
from cveFeed import held_templates, kept_findings, not_seen, nuclei_scan, openvas_scan, tasks, templategen, triage
from cveFeed.models import CVEEntry, CVEMatch, ProbeObservation
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, Vulnerability
from targetApp.models import Domain
from tests.test_ai_asked_once import exchange
from tests.test_final_openvas import ITEM
from tests.test_final_stays import HOST, Base, stream, template

LINE = {'type': 'http', 'host': HOST, 'info': {'name': 'x', 'severity': 'high'}, 'response': 'y', 'template': 'x'}


class B(Base):
    def setUp(self):
        super().setUp()
        self.root = User.objects.create_superuser('fd', 'fd@example.test', 'x')

    def page(self):
        cache.clear()
        return {(h['target'], h['host']): (h['heat'], h['vuln_count']) for h in svc.list_hosts(Ctx(user=self.root), self.project.slug, {})['results']}

    def shown(self):
        return max((n for (_t, host), (_h, n) in self.page().items() if host == HOST), default=0)

    def next_scan(self):
        scan = self.begin()
        self.end(scan)
        return scan

    def deep(self, scan, lines=(), **said):
        with mock.patch('cveFeed.nuclei_fp.RunScreen.offer', return_value='keep'), mock.patch('cveFeed.nuclei_fp.RunScreen.prefetch'):
            return nuclei_scan._run_nuclei(scan.pk, stream(lines, **said), targets=[HOST], service_override='nuclei-deep-target:x', force=True)


class CveCheckTests(B):
    """The check of one CVE (source nuclei-cve): found, then really fixed."""

    def outcome(self, **more):
        templategen.record_outcomes(self.cve, [{'host': HOST, 'vulnerable': False, **more}], project=self.project.pk, template_id='lab-check')

    def prove_cve(self):
        self.match(self.sub)
        self.outcome(vulnerable=True, template_evidence=templategen.BEHAVIOR_EVIDENCE, hit={**exchange(HOST), 'template-id': 'lab-check'})
        row = Vulnerability.objects.get(source='nuclei-cve')
        self.assertEqual(self.shown(), 1, 'control')
        return row

    def test_the_same_check_runs_again_and_does_not_match(self):
        self.prove_cve()
        scan = self.next_scan()
        self.scan = scan
        self.match(scan.subdomain_set.get())
        self.outcome()  # the host was fixed: the check answers no match
        self.next_scan()
        self.assertEqual(self.shown(), 0, Vulnerability.objects.get(source='nuclei-cve').description[:60])

    def test_the_host_was_updated_so_the_cve_does_not_match_it_any_more(self):
        """The usual fix. No match of the CVE is made for the new version, so its check is never run on this host again."""
        row = self.prove_cve()
        Port.objects.update(version='1.24.0', cpe='cpe:/a:nginx:nginx:1.24.0')
        days = []
        for _day in range(5):
            self.next_scan()
            days.append(self.shown())
        row.refresh_from_db()
        print('FD-CVE', days, self.page(), row.description[:70], flush=True)
        self.assertEqual(days[-1], 0)


class OpenvasTests(B):
    def test_a_later_complete_scan_closes_it_while_another_scan_runs(self):
        CVEEntry.objects.create(cve_id='CVE-2026-1111', cvss=9.8, affected=[], published_at=timezone.now())
        openvas_scan.record_observations(self.project.pk, self.domain.pk, HOST, [ITEM], True, address='192.0.2.10')
        openvas_scan.apply_observations(self.sub)
        self.assertEqual(self.shown(), 1, 'control')
        scan = self.begin()
        openvas_scan.record_observations(self.project.pk, self.domain.pk, HOST, [], True, address='192.0.2.10')
        openvas_scan.apply_observations(self.sub)
        self.end(scan)
        self.assertEqual(self.shown(), 0)
        self.next_scan()
        self.assertEqual(self.shown(), 0)
        self.assertEqual(ProbeObservation.objects.get(host=HOST, probe=openvas_scan.PROBE).outcome, 'absent')


class DatabaseTests(B):
    def test_the_port_speaks_something_else_now(self):
        port = Port.objects.create(number=6379, service_name='redis', state='open', protocol='tcp')
        self.sub.ip_addresses.get().ports.add(port)
        self.found('db-exposure-redis', source='db_exposure', url='redis://192.0.2.10:6379')
        self.assertEqual(self.shown(), 1, 'control')
        Port.objects.filter(pk=port.pk).update(service_name='http', product='nginx', extra={'method': 'probed'})  # the service said so itself
        self.next_scan()
        self.assertEqual(self.shown(), 0)


class NucleiTests(B):
    def test_a_fixed_one_leaves_and_stays_away_through_many_scans(self):
        row, other = self.found(template()), self.found(template(held=True), name='held')
        self.next_scan()
        self.assertEqual(self.shown(), 2)
        self.deep(ScanHistory.objects.order_by('pk').last())
        for _day in range(4):
            self.next_scan()
            self.assertEqual(self.shown(), 1)
        self.assertEqual(Vulnerability.objects.count(), 2)
        row.refresh_from_db()
        other.refresh_from_db()
        self.assertTrue(row.open_status and other.open_status)

    def test_found_and_gone_by_turns_makes_no_copies(self):
        own = template()
        for turn in range(6):
            scan = self.next_scan()
            self.deep(scan, [{**LINE, 'template-id': own, 'matched-at': 'https://www.example.com/x'}] if turn % 2 == 0 else ())
            self.assertLessEqual(Vulnerability.objects.filter(source='nuclei').count(), 1)
            self.next_scan()
            self.assertEqual(self.shown(), int(turn % 2 == 0), turn)

    def test_the_tag_asks_the_ai_nothing_new(self):
        row = self.found(template())
        load = lambda: triage.vulnerabilities(Vulnerability.objects.filter(pk=row.pk))[0]
        before = triage.describe(load())
        not_seen.mark([row.pk])
        after = triage.describe(load())
        self.assertEqual(before['signature'], after['signature'])
        self.assertNotIn(not_seen.TAG, str(after['payload']), 'the model reads the tag')

    def test_what_nuclei_skips_by_itself_is_not_taken_as_asked(self):
        """``.nuclei-ignore`` leaves templates with these tags out unless a run names the tag (``held_templates._NEVER_ADDED``)."""
        runs = not_seen.asked(None, None, True)
        ignored = {'fuzz', 'local', 'txt-service', 'intrusive'}
        wrong = {i: sorted(tags & ignored) for i, (path, tags) in runs.items() if tags & ignored and path.startswith(not_seen.WEB_TYPES)}
        ids = [row.get('id') for row in template_index.load()['templates'].values()]
        oast = [i for i, (path, tags) in runs.items() if tags & {'oast', 'oob', 'interactsh'} and path.startswith(not_seen.WEB_TYPES)]
        print('FD-ASKED', len(runs), 'skipped by nuclei', len(wrong), list(wrong.items())[:5], 'ids used twice', len(ids) - len(set(ids)), 'oast', len(oast), flush=True)
        self.assertEqual(len(wrong), 0)


class NewerScanTests(B):
    """The weekly pass files on the scan that was the newest when it began. A daily scan can finish while it waits for its Sentinel."""

    def test_a_finding_the_weekly_pass_sees_again_stays_on_the_page(self):
        row = self.found(template(), matcher_name='', name='x')
        old = self.next_scan()
        new = self.next_scan()
        self.assertEqual((self.at(row), self.shown()), (new.pk, 1), 'control')
        self.deep(old, [{**LINE, 'template-id': row.template_id, 'matched-at': row.http_url}])
        self.assertEqual((self.at(row), self.shown()), (new.pk, 1))

    def test_a_pass_that_was_answered_from_today_moves_nothing_back(self):
        row = self.found(template())
        old = self.next_scan()
        new = self.next_scan()
        self.deep(old, known={HOST})
        self.assertEqual((self.at(row), self.shown()), (new.pk, 1))


class MigrationTests(B):
    def mark(self):
        editor = mock.Mock(connection=connection)
        importlib.import_module('cveFeed.migrations.0222_findings_already_off_the_page').mark(apps, editor)

    def test_what_a_page_shows_on_the_day_of_the_update_is_still_there_after_the_next_scan(self):
        """The project holds example.com and www.example.com as two targets, each with its own scans."""
        row = self.found('a-flaw')
        second = Domain.objects.create(name=HOST, project=self.project, insert_date=timezone.now())
        other = ScanHistory.objects.create(domain=second, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        sub = Subdomain.objects.create(name=HOST, target_domain=second, scan_history=other, discovered_date=timezone.now())
        sub.ip_addresses.set(self.sub.ip_addresses.all())
        before = self.page()
        self.mark()
        self.next_scan()
        print('FD-MIG', before, self.page(), flush=True)
        self.assertEqual(self.shown(), max(n for _h, n in before.values()))
        self.assertFalse(row.tags.exists())

    def test_a_real_one_marked_by_the_update_is_back_when_the_weekly_pass_sees_it(self):
        row = self.found(template(), matcher_name='', name='x')
        scan, _sub = self.later()
        self.assertEqual(self.shown(), 0, 'control: off the page before the update')
        self.mark()
        scan = self.next_scan()
        self.assertEqual(self.shown(), 0)
        self.deep(scan, [{**LINE, 'template-id': row.template_id, 'matched-at': row.http_url}])
        self.assertEqual(self.shown(), 1)


class QueueTests(B):
    def test_all_five_tries_fail_and_the_next_scan_brings_it(self):
        row = self.found('a-flaw')
        scan = self.begin()
        with mock.patch.object(kept_findings, '_move', side_effect=RuntimeError('x')), mock.patch.object(kept_findings, '_move_singly', side_effect=RuntimeError('x')):
            self.end(scan)
            with mock.patch.object(tasks.keep_findings, 'apply_async'):
                said = [tasks.keep_findings(scan.pk, n)['status'] for n in range(1, 6)]
        self.assertEqual((said, self.at(row), self.shown()), (['failed'] * 5, self.scan.pk, 0))
        scan = self.next_scan()
        self.assertEqual((self.at(row), self.shown()), (scan.pk, 1))

    def test_a_late_try_does_not_take_a_finding_back_from_a_newer_scan(self):
        row = self.found('a-flaw')
        scan = self.begin()
        with mock.patch.object(kept_findings, 'carry', return_value=0):
            self.end(scan)
        newer = self.next_scan()
        tasks.keep_findings(scan.pk)
        self.assertEqual((self.at(row), self.shown()), (newer.pk, 1))


assert flags and held_templates and IpAddress and CVEMatch
