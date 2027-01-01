"""A finding stays on its host until a check that looked for it again does not see it (cveFeed.kept_findings, cveFeed.not_seen)."""
import importlib
from unittest import mock

from cvengine_scanner import template_index
from django.apps import apps
from django.db import connection
from django.utils import timezone

from cveFeed import held_templates, kept_findings, not_seen, nuclei_scan, openvas_scan, tasks, triage
from cveFeed.models import CVEEntry, ProbeObservation
from cvengine.state_machines import SCAN, SUCCESS
from startScan.models import Port, ScanHistory, Vulnerability
from tests.test_final_openvas import ITEM
from tests.test_kept_findings import KeptBase

HOST = 'www.example.com'


def template(held=False):
    """The id of an installed read-only web template that is, or is not, held."""
    index = template_index.load()['templates']
    return next(index[path]['id'] for path in sorted(held_templates._approved(True, False)) if path.startswith('http/cves/') and bool(held_templates.held(path)) is held)


class Base(KeptBase):
    def found(self, template_id, source='nuclei', url='https://www.example.com/x', scan=None, **fields):
        return Vulnerability.objects.create(**{'source': source, 'template_id': template_id, 'name': 'x', 'severity': 3, 'open_status': True, 'target_domain': self.domain,
                                               'scan_history': scan or self.scan, 'subdomain': (scan or self.scan).subdomain_set.get(), 'discovered_date': timezone.now(),
                                               'description': 'text', 'response': 'y', 'http_url': url, **fields})

    def begin(self):
        scan, _sub = self.later()
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=1)
        scan.refresh_from_db()
        return scan

    def end(self, scan):
        SCAN.move(ScanHistory.objects.filter(pk=scan.pk), SUCCESS)
        kept_findings.carry(scan)

    def at(self, row):
        row.refresh_from_db()
        return row.scan_history_id


def stream(lines=(), **said):
    """A pass as a current Sentinel reports it: every target answered throughout and callbacks were on, unless ``said`` names something else."""
    def run(path, **kwargs):
        run.unreached, run.not_checked, run.waiting, run.known, run.refused = (said.get(k, set()) for k in ('unreached', 'not_checked', 'waiting', 'known', 'refused'))
        run.answered, run.callbacks = (said.get(k, {HOST}) for k in ('answered', 'callbacks'))
        return iter(lines)
    run.reviewed = True
    return run


class NucleiTests(Base):
    def weekly(self, **said):
        return nuclei_scan._run_nuclei(self.scan.pk, stream(**said), targets=[HOST], service_override='nuclei-deep-target:x', force=True)

    def test_a_weekly_pass_that_asked_and_did_not_see_it_ends_it_and_one_that_did_not_ask_does_not(self):
        asked, held, unknown = self.found(template()), self.found(template(held=True)), self.found('no-such-template')
        elsewhere = self.found(template(), url='https://www.example.com:8443/x')
        self.weekly()
        self.assertEqual([not_seen.TAG in row.tags.values_list('name', flat=True) for row in (asked, held, unknown, elsewhere)], [True, False, False, False])
        scan = self.begin()
        self.end(scan)
        self.assertEqual([self.at(row) == scan.pk for row in (asked, held, unknown)], [False, True, True])
        self.assertTrue(Vulnerability.objects.get(pk=asked.pk).open_status)  # nothing is closed by it

    def test_a_target_that_was_not_looked_at_ends_nothing(self):
        row = self.found(template())
        for name in ('unreached', 'known', 'waiting', 'refused'):
            self.weekly(**{name: {HOST}})
        self.weekly(not_checked=[{'target': HOST, 'reason': 'out of time'}])
        self.assertFalse(row.tags.exists())

    def test_a_pass_by_tag_answers_only_for_its_templates_and_never_for_chosen_severities(self):
        row = self.found(template())
        nuclei_scan._run_nuclei(self.scan.pk, stream(), targets=[HOST], tags=['nginx-no-such-tag'], force=True)
        nuclei_scan._run_nuclei(self.scan.pk, stream(), targets=[HOST], tags=['cve'], severities=['critical'], force=True)
        self.assertFalse(row.tags.exists())
        nuclei_scan._run_nuclei(self.scan.pk, stream(), targets=[HOST], tags=['cve'], force=True)
        self.assertTrue(row.tags.exists())

    def test_a_finding_that_is_reported_again_is_back(self):
        row = self.found(template(), matcher_name='')
        not_seen.mark([row.pk])
        line = {'template-id': row.template_id, 'template': 'x', 'type': 'http', 'host': HOST, 'matched-at': row.http_url, 'info': {'name': 'x', 'severity': 'high'}, 'response': 'y'}
        scan = self.begin()
        with mock.patch('cveFeed.nuclei_fp.RunScreen.offer', return_value='keep'), mock.patch('cveFeed.nuclei_fp.RunScreen.prefetch'):
            nuclei_scan._run_nuclei(scan.pk, stream([line]), targets=[HOST], force=True)
        self.assertEqual(self.at(row), scan.pk)
        self.assertFalse(row.tags.filter(name=not_seen.TAG).exists())

    def test_the_sentence_is_not_a_new_question_for_the_ai(self):
        row = self.found(template())
        before = triage.describe(row)['signature']
        self.end(self.begin())
        row.refresh_from_db()
        self.assertTrue(row.description.startswith('Last seen on '))
        self.assertEqual(triage.describe(row)['signature'], before)


class DatabaseTests(Base):
    def test_an_answer_ends_it_and_a_check_nobody_made_does_not(self):
        self.sub.ip_addresses.get().ports.add(Port.objects.create(number=6379, service_name='redis', state='open', protocol='tcp'))
        row = self.found('db-exposure-redis', source='db_exposure', url='redis://192.0.2.10:6379')
        scan = self.begin()
        self.end(scan)
        self.assertEqual(self.at(row), scan.pk)
        not_seen.after_database(self.project.pk, [self.sub], 'db-exposure-redis', 'redis://192.0.2.10:6379')
        self.end(self.begin())
        self.assertEqual(self.at(row), scan.pk)


class OpenvasAddressTests(Base):
    def test_the_match_says_when_and_where_openvas_looked(self):
        CVEEntry.objects.create(cve_id='CVE-2026-1111', cvss=9.8, affected=[], published_at=timezone.now())
        openvas_scan.record_observations(self.project.pk, self.domain.pk, HOST, [ITEM], True, address='192.0.2.10')
        observed = ProbeObservation.objects.get(host=HOST, probe=openvas_scan.PROBE)
        self.assertEqual(observed.address, '192.0.2.10')
        scan = self.begin()
        openvas_scan.apply_observations(scan.subdomain_set.get(), file=False)
        match = scan.subdomain_set.get().cve_matches.get(source='openvas')
        self.assertEqual((match.template_address, match.template_tested_at), ('192.0.2.10', observed.observed_at))
        self.assertFalse(Vulnerability.objects.filter(source='openvas').exists())  # the finding itself is not filed on a running scan


class RetryTests(Base):
    def test_one_by_one_and_then_queued(self):
        row = self.found('no-such-template')
        scan = self.begin()
        with mock.patch.object(kept_findings, '_move', side_effect=RuntimeError('x')), mock.patch.object(kept_findings, '_move_singly', side_effect=RuntimeError('x')), \
                mock.patch.object(tasks.keep_findings, 'apply_async') as sent, self.captureOnCommitCallbacks(execute=True):
            self.end(scan)
        self.assertEqual(sent.call_args.args, ((scan.pk,),))
        self.assertEqual(self.at(row), self.scan.pk)
        self.assertEqual(tasks.keep_findings(scan.pk), {'status': 'done', 'kept': 1})
        self.assertEqual(self.at(row), scan.pk)

    def test_the_task_comes_back_five_times_at_most(self):
        scan = self.begin()
        with mock.patch.object(kept_findings, 'keep_now', side_effect=RuntimeError('x')), mock.patch.object(tasks.keep_findings, 'apply_async') as sent:
            for tries in range(1, 6):
                tasks.keep_findings(scan.pk, tries)
        self.assertEqual([c.args[0] for c in sent.call_args_list], [(scan.pk, n) for n in range(2, 6)])


class UpdateTests(Base):
    def test_what_was_off_the_page_before_the_update_does_not_come_back(self):
        gone, other = self.found('old-one'), self.found('proof', source='node2shell')
        scan, _sub = self.later()
        shown = self.found('new-one', scan=scan)
        step = importlib.import_module('cveFeed.migrations.0222_findings_already_off_the_page')

        class Editor:
            pass
        Editor.connection = connection
        for _twice in range(2):
            step.mark(apps, Editor)
        self.assertEqual([row.tags.filter(name=not_seen.TAG).count() for row in (gone, other, shown)], [1, 0, 0])
        last = self.begin()
        self.end(last)
        self.assertEqual([self.at(row) == last.pk for row in (gone, other, shown)], [False, True, True])
        step.unmark(apps, Editor)
        self.assertFalse(gone.tags.exists())
