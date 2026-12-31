"""cvENGINE's own false-positive rules (cveFeed.fp_rules): CVE matches whose evidence already says they are not real close by rule, with no AI.

A distribution-patched build, a web server banner read from a CDN edge the host's DNS points at, and a version-only match cvENGINE's own check did
not reproduce each close as an automatic false positive with the reason in the note and an audit event. A match a person worked, one with hard
evidence or one the AI called real is never closed. Every closure reopens by itself when its rule stops holding, and a person reopens one with the
ordinary status change, after which no rule closes it again. The update runs the rules once over the stored matches (close_known_false_positives).
The AI reviewer's closing switches ship on (cveFeed 0200)."""
import importlib
import unittest
from io import StringIO
from unittest import mock

from django.contrib.auth.models import User
from django.core.management import call_command
from django.test import TestCase
from django.utils import timezone

from cveFeed import closure, counts, fp_rules, triage, upgrade_backfills
from cveFeed.models import CVEEntry, CVEMatch, FindingAuditEvent, FindingComment, ReviewerSettings, Triage
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain
from targetApp.models import Domain


class EdgeServerWordsTests(unittest.TestCase):
    def test_web_server_software_an_edge_runs_is_named_and_origin_products_are_not(self):
        for name in ('nginx', 'NGINX Open Source', 'OpenResty', 'Varnish', 'Apache Traffic Server', 'envoy', 'cloudflare', 'AkamaiGHost'):
            self.assertTrue(fp_rules.is_edge_server(name), name)
        for name in ('PHP', 'WordPress', 'jQuery', 'Apache Tomcat', 'Apache HTTP Server', 'OpenSSH', 'nginxlike', ''):
            self.assertFalse(fp_rules.is_edge_server(name), name)


class Fixture:
    """One project with a host behind Cloudflare (its CNAME) and a plain host. ``build`` makes the fixture whose counts the PR reports:
    one distribution-patched match, one edge banner match and two matches the check did not reproduce close; eight others stay open
    (two of them, worked or assigned by a person, are not even read)."""

    def setUp(self):
        org = Org.objects.create(name='Fp', slug='fp')
        self.project = Project.objects.create(name='Fp', slug='fp', insert_date=timezone.now(), org=org)
        self.domain = Domain.objects.create(name='fp.test', project=self.project, insert_date=timezone.now())
        engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=engine, scan_status=2, start_scan_date=timezone.now())
        self.edge = Subdomain.objects.create(name='www.fp.test', target_domain=self.domain, scan_history=self.scan,
                                             cname='www.fp.test.cdn.cloudflare.net')
        self.plain = Subdomain.objects.create(name='app.fp.test', target_domain=self.domain, scan_history=self.scan)
        self.user = User.objects.create_user('fp-person', password='x')
        self.n = 0

    def match(self, sub=None, product='nginx', version='1.18.0', **fields):
        self.n += 1
        cve = CVEEntry.objects.create(cve_id=f'CVE-2026-9{self.n:04d}', title='x', cvss=7.5, published_at=timezone.now())
        evidence = fields.pop('evidence', {'source': 'tech'})
        return CVEMatch.objects.create(cve_entry=cve, subdomain=sub or self.plain, source=fields.pop('source', 'tech'), matched_product=product,
                                       matched_version=version, version_in_range=True, confidence=0.6, evidence=evidence, **fields)

    def clean(self, match):
        Triage.objects.create(project=self.project, domain=self.domain, host=match.subdomain.name, kind='cve_match', match=match,
                              status='triaged', validation_status='clean')
        return match

    def build(self):
        m = self.match
        self.patched = m(product='OpenSSH', version='8.9p1', distro_status='patched', distro_fixed_version='1:8.9p1-3ubuntu0.10',
                         evidence={'source': 'port', 'distro': {'distro': 'ubuntu', 'package': 'openssh'}})
        self.edge_banner = m(self.edge)
        self.no_match = m(product='Apache Tomcat', version='9.0.1', template_result='no_match', template_id='CVE-2026-90003')
        self.validated_clean = self.clean(m(product='Jenkins', version='2.1'))
        # stay open
        self.vulnerable_build = m(product='OpenSSH', version='8.9p1', distro_status='vulnerable')
        self.origin_product = m(self.edge, product='PHP', version='7.4.3')
        self.edge_template_hit = m(self.edge, template_result='vulnerable')
        self.version_only = m(product='Grafana', version='10.2.3')
        self.worked = m(distro_status='patched', remediation_status='accepted_risk', remediation_by=self.user)
        self.assigned = m(template_result='no_match', assignee=self.user)
        self.ai_real = m(template_result='no_match', ai_verdict='affected')
        self.commented = m(distro_status='patched')
        FindingComment.objects.create(project=self.project, finding_kind='match', finding_id=self.commented.pk, author=self.user, text='looking')

    def state(self, match):
        return CVEMatch.objects.get(pk=match.pk)

    def kept(self):
        # a check that missed rules nothing out: those two stay open as well
        return (self.no_match, self.validated_clean, self.vulnerable_build, self.origin_product, self.edge_template_hit, self.version_only, self.worked, self.assigned, self.ai_real,
                self.commented)


class SweepTests(Fixture, TestCase):
    def setUp(self):
        super().setUp()
        self.build()

    def test_a_dry_run_counts_each_rule_and_writes_nothing(self):
        out = fp_rules.sweep()
        self.assertEqual(out, {'distro_backport': 1, 'cdn_edge': 1, 'not_reproduced': 0, 'reopened': 0, 'matches': 10})
        self.assertFalse(CVEMatch.objects.filter(remediation_status='false_positive').exists())

    def test_apply_closes_each_rule_with_its_reason_in_history_and_leaves_everything_else(self):
        out = fp_rules.sweep(apply_changes=True)
        self.assertEqual((out['distro_backport'], out['cdn_edge'], out['not_reproduced']), (1, 1, 0))
        for match, rule, words in ((self.patched, 'distro_backport', 'The ubuntu security tracker lists the fix 1:8.9p1-3ubuntu0.10'),
                                   (self.edge_banner, 'cdn_edge', 'answers through Cloudflare')):
            row = self.state(match)
            self.assertEqual((row.remediation_status, row.remediation_by_id), ('false_positive', None))
            self.assertTrue(row.remediation_note.startswith(fp_rules.PREFIX[rule]), row.remediation_note)
            self.assertIn(words, row.remediation_note)
            note, user, _when, automatic = closure.closure_of('match', row)
            self.assertEqual((note, user, automatic), (row.remediation_note, None, True))
            self.assertFalse(counts.match_is_live(row))
            event = FindingAuditEvent.objects.get(finding_kind='match', finding_id=match.pk)
            self.assertEqual((event.actor_id, event.after['by'], event.after['rule'], event.after['status']), (None, 'fp_rule', rule, 'false_positive'))
        for match in self.kept():
            self.assertEqual(self.state(match).remediation_status, match.remediation_status, match.matched_product)
        again = fp_rules.sweep(apply_changes=True)  # read again, and nothing moves: idempotent
        self.assertEqual(sum(again[k] for k in ('distro_backport', 'cdn_edge', 'not_reproduced', 'reopened')), 0)
        self.assertEqual(FindingAuditEvent.objects.filter(after__by='fp_rule').count(), 2)

    def test_a_closure_reopens_by_itself_when_its_rule_stops_holding(self):
        fp_rules.sweep(apply_changes=True)
        CVEMatch.objects.filter(pk=self.patched.pk).update(distro_status='vulnerable')  # the tracker now lists the build as affected
        # what an older release closed because one check missed opens again: no rule closes a match on a miss
        CVEMatch.objects.filter(pk=self.validated_clean.pk).update(remediation_status='false_positive', remediation_note=fp_rules.PREFIX['not_reproduced'] + ' x')
        out = fp_rules.sweep(apply_changes=True)
        self.assertEqual(out['reopened'], 2)
        for match in (self.patched, self.validated_clean):
            row = self.state(match)
            self.assertEqual(row.remediation_status, 'open')
            self.assertTrue(row.remediation_note.startswith('Reopened automatically:'))
            self.assertIn('Closed automatically:', row.remediation_note)  # the closure stays in the note's history
        self.assertEqual(FindingAuditEvent.objects.filter(after__by='fp_rule', after__status='open').count(), 2)
        self.assertEqual(self.state(self.edge_banner).remediation_status, 'false_positive')

    def test_a_person_reopens_a_closure_and_no_rule_closes_it_again(self):
        from agentapi import services
        fp_rules.sweep(apply_changes=True)
        row = self.state(self.edge_banner)
        services._apply_remediation(row, 'open', 'checked, it is ours', self.user)
        self.assertEqual(fp_rules.sweep(apply_changes=True)['cdn_edge'], 0)
        self.assertEqual(self.state(self.edge_banner).remediation_status, 'open')

    def test_the_actionable_findings_list_leaves_out_what_a_rule_closed(self):
        from agentapi import services
        fp_rules.sweep(apply_changes=True)
        listed = set(services._finding_sources(self.project, {'type': 'cve'})['cve'].values_list('pk', flat=True))
        self.assertFalse(listed & {self.patched.pk, self.edge_banner.pk})
        self.assertLessEqual({self.version_only.pk, self.no_match.pk, self.validated_clean.pk}, listed)
        closed = set(services._finding_sources(self.project, {'type': 'cve', 'status': 'false_positive'})['cve'].values_list('pk', flat=True))
        self.assertEqual(closed, {self.patched.pk, self.edge_banner.pk})

    def test_it_runs_once_after_the_update_and_by_hand(self):
        names = upgrade_backfills.BACKFILLS
        self.assertIn('close_known_false_positives', names)
        self.assertLess(names.index('close_known_false_positives'), names.index('rerate_findings'))
        out = StringIO()
        call_command('close_known_false_positives', stdout=out)
        self.assertIn('Dry run: 2 of 10 CVE matches would close (fixed by distribution backport 1, banner came from the CDN edge 1), '
                      '0 would reopen.', out.getvalue())
        out = StringIO()
        call_command('close_known_false_positives', apply=True, stdout=out)
        self.assertIn('Applied: 2 of 10', out.getvalue())


class WhereEvidenceChangesTests(Fixture, TestCase):
    """The rules run in the background once the work is committed: the task runs here in place of the broker."""

    def setUp(self):
        super().setUp()
        patcher = mock.patch('cveFeed.tasks.apply_fp_rules.delay', side_effect=lambda ids: fp_rules.apply_ids(ids))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_tracking_a_match_applies_the_rules(self):
        match = self.match(distro_status='patched')
        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            triage.track(triage.with_cves(CVEMatch.objects.filter(pk=match.pk).select_related('subdomain__target_domain')))
        self.assertEqual(self.state(match).remediation_status, 'open')  # nothing moves inside the triage pass itself
        for callback in callbacks:
            callback()
        self.assertEqual(fp_rules.closed_by(self.state(match)), 'distro_backport')

    def test_a_validation_that_did_not_reproduce_it_closes_nothing(self):
        from cveFeed import validation
        match = self.match(product='Jenkins', version='2.1')
        row = Triage.objects.create(project=self.project, domain=self.domain, host=self.plain.name, kind='cve_match', match=match, status='triaged')
        check = {'kind': 'nuclei_template', 'label': 'template', 'display': 'nuclei', 'target': self.plain.name, 'params': {}}
        with self.captureOnCommitCallbacks(execute=True):
            validation.apply_validation(row, check, {'status': 'no_match', 'summary': 'not vulnerable'})
        self.assertEqual(self.state(match).remediation_status, 'open')

    def test_a_template_miss_closes_nothing_and_what_one_closed_before_opens_again(self):
        from cveFeed import templategen
        match = self.match(product='Jenkins', version='2.1')
        with self.captureOnCommitCallbacks(execute=True):
            templategen.record_outcomes(match.cve_entry, [{'host': self.plain.name, 'vulnerable': False}], project=self.project.pk, template_id='t1')
        self.assertEqual((self.state(match).template_result, self.state(match).remediation_status), ('no_match', 'open'))
        CVEMatch.objects.filter(pk=match.pk).update(remediation_status='false_positive', remediation_note=fp_rules.PREFIX['not_reproduced'] + ' as 1.5.4 wrote it')
        out = StringIO()
        call_command('reopen_missed_checks', stdout=out)
        self.assertIn('would open 1 match', out.getvalue())
        self.assertEqual(self.state(match).remediation_status, 'false_positive')
        call_command('reopen_missed_checks', apply=True, stdout=out)
        self.assertEqual(self.state(match).remediation_status, 'open')


class TenancyTests(Fixture, TestCase):
    def test_a_rule_closure_writes_no_shared_verdict_and_touches_only_its_own_match(self):
        from cveFeed.models import MatchVerdict, TriageVerdict
        other_org = Org.objects.create(name='Other', slug='other')
        other = Project.objects.create(name='Other', slug='other', insert_date=timezone.now(), org=other_org)
        domain = Domain.objects.create(name='other.test', project=other, insert_date=timezone.now())
        scan = ScanHistory.objects.create(domain=domain, scan_type=self.scan.scan_type, scan_status=2, start_scan_date=timezone.now())
        twin_host = Subdomain.objects.create(name='app.other.test', target_domain=domain, scan_history=scan)
        mine = self.match(product='Widget Server', version='5.2', distro_status='patched', evidence={'source': 'port'})
        # the other tenant's match has the same CVE, product and version, but its own evidence says the build is not patched
        twin = CVEMatch.objects.create(cve_entry=mine.cve_entry, subdomain=twin_host, source='port', matched_product='Widget Server',
                                       matched_version='5.2', version_in_range=True, confidence=0.6, evidence={'source': 'port'})
        before = (MatchVerdict.objects.count(), TriageVerdict.objects.count())
        fp_rules.sweep(apply_changes=True)
        self.assertEqual(fp_rules.closed_by(self.state(mine)), 'distro_backport')
        self.assertEqual(self.state(twin).remediation_status, 'open')
        self.assertEqual((MatchVerdict.objects.count(), TriageVerdict.objects.count()), before)
        self.assertFalse(FindingAuditEvent.objects.filter(project=other).exists())


class ReviewerClosesByDefaultTests(TestCase):
    def test_a_new_row_closes_high_confidence_false_positives(self):
        row = ReviewerSettings.current()
        self.assertEqual((row.enabled, row.auto_close, row.host_review_auto_close), (False, True, True))  # the review itself stays off

    def test_the_migration_switches_only_rows_nobody_saved(self):
        from django.apps import apps
        user = User.objects.create_user('chooser', password='x')
        untouched = ReviewerSettings.objects.create(auto_close=False, host_review_auto_close=False)
        chosen = ReviewerSettings.objects.create(auto_close=False, host_review_auto_close=False, updated_by=user)
        importlib.import_module('cveFeed.migrations.0203_reviewer_closes_by_default').on_unless_chosen(apps, None)
        untouched.refresh_from_db()
        chosen.refresh_from_db()
        self.assertEqual((untouched.auto_close, untouched.host_review_auto_close), (True, True))
        self.assertEqual((chosen.auto_close, chosen.host_review_auto_close), (False, False))
