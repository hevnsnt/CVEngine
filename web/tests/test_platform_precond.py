"""Platform preconditions (issue 1160): a CVE List record's platforms, modules and CPEs kept by ``intel.convert_affected``, folded into operating
system families, and read against the host's OS guess. Only a confident mismatch closes a match, and the closure reopens when the reading
changes."""
from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import correlation, host_context, intel, os_detection, platform_precond, service_features, tasks
from cveFeed.models import CVEEntry, CVEMatch, Triage
from dashboard.models import Org, Project
from startScan.models import IpAddress, Subdomain
from targetApp.models import Domain

WINDOWS_ONLY = [{'vendor': 'Example', 'product': 'example-server', 'platforms': ['Windows'],
                 'versions': [{'version': '2.0', 'lessThan': '2.4.1', 'status': 'affected'}]}]
LINUX_ONLY = [{'vendor': 'Example', 'product': 'example-server', 'platforms': ['Linux'],
               'ranges': [{'introduced': '2.0', 'fixed': '2.4.1'}]}]


class FoldTests(SimpleTestCase):
    def test_operating_system_names_fold_into_their_family(self):
        for text, family in (('Windows', 'windows'), ('Microsoft Windows Server 2019', 'windows'), ('Linux', 'linux'),
                             ('Linux 5.x', 'linux'), ('Ubuntu 22.04', 'linux'), ('Red Hat Enterprise Linux', 'linux'),
                             ('Android', 'linux'), ('macOS', 'macos'), ('Mac OS X 10.15', 'macos'), ('FreeBSD', 'freebsd'),
                             ('OpenBSD', 'openbsd'), ('Solaris 11', 'solaris')):
            self.assertEqual(platform_precond.fold(text), family, text)

    def test_architectures_and_unknown_systems_name_no_family(self):
        for text in ('x86_64', 'ARM64', 'all', 'Embedded appliance', 'Cisco IOS XE', 'iOS', 'Windows Subsystem for Linux', ''):
            self.assertIsNone(platform_precond.fold(text), text)
        self.assertTrue(platform_precond.is_architecture('x86_64'))
        self.assertTrue(platform_precond.is_architecture('all'))
        self.assertFalse(platform_precond.is_architecture('Windows'))

    def test_operating_system_cpes_fold_and_application_cpes_read_target_sw(self):
        self.assertEqual(platform_precond.statement({'cpes': ['cpe:2.3:o:microsoft:windows_10:1809:*:*:*:*:*:x64:*']})['families'], ['windows'])
        self.assertEqual(platform_precond.statement({'cpes': ['cpe:/o:linux:linux_kernel:5.4']})['families'], ['linux'])
        self.assertEqual(platform_precond.statement({'cpes': ['cpe:2.3:a:example:example-server:*:*:*:*:*:windows:x64:*']})['families'], ['windows'])
        self.assertEqual(platform_precond.statement({'cpes': ['cpe:2.3:a:example:example-server:*:*:*:*:*:*:*:*']})['families'], [])
        self.assertEqual(platform_precond.statement({'cpes': ['cpe:2.3:o:vendor:mystery_os:1:*:*:*:*:*:*:*']})['families'], [])


class StatementTests(SimpleTestCase):
    def test_a_record_naming_two_families_restricts_nothing(self):
        found = platform_precond.statement({'platforms': ['Windows', 'Linux']})
        self.assertEqual((found['families'], found['restricted']), ([], False))
        self.assertIsNone(platform_precond.assess(found['families'], [], 'linux', 'OS guess: Linux', True))

    def test_an_architecture_only_record_restricts_nothing(self):
        found = platform_precond.statement({'platforms': ['x86_64']})
        self.assertEqual((found['families'], found['restricted']), ([], False))
        self.assertIsNone(platform_precond.assess([], [], 'linux', 'OS guess: Linux', True))

    def test_an_unknown_platform_next_to_a_known_one_restricts_nothing(self):
        self.assertEqual(platform_precond.statement({'platforms': ['Windows', 'Appliance firmware']})['families'], [])

    def test_a_record_with_no_platform_fields_has_no_statement(self):
        self.assertIsNone(platform_precond.statement({'vendor': 'Example', 'ranges': []}))


class AssessTests(SimpleTestCase):
    def test_a_confident_mismatch_rules_the_host_out(self):
        item = platform_precond.assess(['windows'], [], 'linux', 'OS guess: Linux 5.x', True)
        self.assertEqual(item['state'], 'ruled_out')

    def test_the_named_family_exposes_the_host(self):
        self.assertEqual(platform_precond.assess(['windows'], [], 'windows', 'OS guess: Windows', True)['state'], 'exposed')

    def test_an_unknown_or_low_confidence_host_is_unknown(self):
        self.assertEqual(platform_precond.assess(['windows'], [], '', '', False)['state'], 'unknown')
        self.assertEqual(platform_precond.assess(['windows'], [], 'linux', 'OS guess: Linux', False)['state'], 'unknown')

    def test_a_modules_only_record_is_unknown_never_closed(self):
        self.assertEqual(platform_precond.assess([], ['Auth'], 'linux', 'OS guess: Linux', True)['state'], 'unknown')

    def test_no_platform_and_no_module_is_no_precondition(self):
        self.assertIsNone(platform_precond.assess([], [], 'linux', 'OS guess: Linux', True))


class EdgeTests(SimpleTestCase):
    """A host behind a CDN, WAF or shared edge: its OS guess is the edge's, so it is unknown and never closes a match."""

    def host(self, accuracy=96):
        ip = SimpleNamespace(os_guess='Linux 5.x', os_accuracy=accuracy, fingerprint={}, reverse_pointer='')
        return SimpleNamespace(pk=1, is_cdn=True, cname='d111111abcdef8.cloudfront.net', name='www.example.com',
                               ip_addresses=SimpleNamespace(all=lambda: [ip]))

    def test_a_cdn_fronted_host_is_not_closed_on_the_edge_linux_guess(self):
        cve = SimpleNamespace(affected=[{'vendor': 'Microsoft', 'product': 'IIS', 'platforms': ['Windows'], 'versions': []}])
        with mock.patch.object(os_detection, 'unreliable', return_value=False), \
                mock.patch.object(host_context, 'edge_for', return_value={'fronted': True, 'verified': True, 'providers': ['cloudfront'], 'basis': []}):
            state, _items = platform_precond.states(cve, self.host())
        self.assertEqual(state, 'unknown')

    def test_the_same_guess_on_an_unfronted_host_still_rules_the_host_out(self):
        cve = SimpleNamespace(affected=[{'vendor': 'Microsoft', 'product': 'IIS', 'platforms': ['Windows'], 'versions': []}])
        with mock.patch.object(os_detection, 'unreliable', return_value=False), \
                mock.patch.object(host_context, 'edge_for', return_value={'fronted': False, 'verified': False, 'providers': [], 'basis': []}):
            state, _items = platform_precond.states(cve, self.host())
        self.assertEqual(state, 'ruled_out')


class ConvertAffectedTests(SimpleTestCase):
    def test_the_three_fields_are_kept(self):
        item = intel.convert_affected([{'vendor': 'Example', 'product': 'example-server', 'platforms': ['Windows'],
                                        'modules': ['Auth service'], 'cpes': ['cpe:2.3:a:example:example-server:*:*:*:*:*:windows:*:*'],
                                        'versions': [{'version': '2.0', 'lessThan': '2.4.1', 'status': 'affected'}]}])[0]
        self.assertEqual(item['platforms'], ['Windows'])
        self.assertEqual(item['modules'], ['Auth service'])
        self.assertEqual(item['cpes'], ['cpe:2.3:a:example:example-server:*:*:*:*:*:windows:*:*'])

    def test_nothing_is_added_when_the_fields_are_absent(self):
        item = intel.convert_affected([{'vendor': 'Example', 'product': 'example-server',
                                        'versions': [{'version': '2.0', 'lessThan': '2.4.1', 'status': 'affected'}]}])[0]
        self.assertFalse({'platforms', 'modules', 'cpes'} & set(item))

    def test_the_lists_are_bounded_and_cleaned(self):
        item = intel.convert_affected([{'vendor': 'Example', 'product': 'example-server', 'platforms': [f'Windows {n}' for n in range(20)] + [None, 5],
                                        'modules': ['x\x00y'], 'versions': []}])[0]
        self.assertEqual(len(item['platforms']), 12)
        self.assertEqual(item['modules'], ['x y'])


class HostTests(SimpleTestCase):
    def setUp(self):  # these tests read the guesses; the edge reading is EdgeTests' (a bare host has no edge to read)
        patcher = mock.patch.object(host_context, 'edge_for', return_value={'fronted': False, 'verified': False, 'providers': [], 'basis': []})
        patcher.start()
        self.addCleanup(patcher.stop)

    def ip(self, guess, accuracy, fingerprint=None):
        return SimpleNamespace(os_guess=guess, os_accuracy=accuracy, fingerprint=fingerprint or {})

    def host(self, *ips):
        return SimpleNamespace(pk=1, ip_addresses=SimpleNamespace(all=lambda: list(ips)))

    def test_a_confident_guess_names_the_family(self):
        with mock.patch.object(os_detection, 'unreliable', return_value=False):
            self.assertEqual(platform_precond.host_os(self.host(self.ip('Linux 5.x', 96)))[::2], ('linux', True))
            self.assertEqual(platform_precond.host_os(self.host(self.ip('Linux 5.x', 70)))[::2], ('linux', False))

    def test_guesses_that_disagree_or_name_no_family_are_not_read(self):
        with mock.patch.object(os_detection, 'unreliable', return_value=False):
            self.assertEqual(platform_precond.host_os(self.host(self.ip('Linux 5.x', 96), self.ip('Windows 10', 96)))[0], '')
            self.assertEqual(platform_precond.host_os(self.host(self.ip('Embedded device', 99)))[0], '')
            self.assertEqual(platform_precond.host_os(self.host()), ('', '', False))

    def test_a_guess_from_a_path_that_cannot_be_believed_is_not_read(self):
        with mock.patch.object(os_detection, 'unreliable', return_value=True):
            self.assertEqual(platform_precond.host_os(self.host(self.ip('Linux 5.x', 96)))[0], '')
            sentinel = self.ip('Linux 5.x', 96, {'os_source': 'sentinel'})
            self.assertEqual(platform_precond.host_os(self.host(sentinel))[0], 'linux')


class MatchTests(TestCase):
    def setUp(self):
        service_features.reset_index()
        self.addCleanup(service_features.reset_index)
        now = timezone.now()
        self.project = Project.objects.create(name='P', slug='pp', insert_date=now, org=Org.objects.create(name='P', slug='ppo'))
        self.domain = Domain.objects.create(name='example.test', project=self.project, insert_date=now)
        self.sub = Subdomain.objects.create(name='www.example.test', target_domain=self.domain)
        self.ip = IpAddress.objects.create(address='192.0.2.7', os_guess='Linux 5.x', os_accuracy=96)
        self.sub.ip_addresses.add(self.ip)
        self.cve = CVEEntry.objects.create(cve_id='CVE-2099-7001', status='PUBLISHED', affected=WINDOWS_ONLY, published_at=now,
                                           title='Example server flaw', original_description='A crafted request crashes the server.')
        patcher = mock.patch.object(os_detection, 'unreliable', return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def match(self, cve=None):
        return CVEMatch.objects.create(cve_entry=cve or self.cve, subdomain=self.sub, source='tech', matched_product='example-server',
                                       matched_version='2.3.0', version_in_range=True, confidence=0.85,
                                       evidence={'source': 'tech', 'raw_version': '2.3.0'})

    def fresh(self, match):
        return CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=match.pk)

    def set_accuracy(self, value):
        IpAddress.objects.filter(pk=self.ip.pk).update(os_accuracy=value)
        self.sub.__dict__.pop('_platform_os', None)
        self.sub = Subdomain.objects.get(pk=self.sub.pk)

    def test_a_confident_mismatch_closes_through_the_deterministic_path_and_records_the_state(self):
        match = self.match()
        reason = correlation.invalid_identity_reason(self.fresh(match))
        self.assertTrue(reason.startswith(platform_precond.CLOSED))
        self.assertIn('the host runs Linux', reason)
        self.assertTrue(correlation.close_invalid_correlation(self.fresh(match), reason))
        match = self.fresh(match)
        self.assertEqual((match.ai_verdict, match.ai_model, match.confidence), ('not_affected', 'deterministic-correlation', 0.0))
        self.assertEqual(Triage.objects.get(match=match).classification, 'not_applicable')
        self.assertTrue(platform_precond.is_closure(match))
        self.assertEqual(correlation.invalid_identity_reason(match), reason)

    def test_a_host_that_runs_the_named_system_is_not_closed(self):
        self.set_accuracy(96)
        IpAddress.objects.filter(pk=self.ip.pk).update(os_guess='Microsoft Windows 10')
        self.sub = Subdomain.objects.get(pk=self.sub.pk)
        self.assertEqual(correlation.invalid_identity_reason(self.match()), '')

    def test_a_low_confidence_guess_never_closes(self):
        self.set_accuracy(70)
        self.assertEqual(correlation.invalid_identity_reason(self.match()), '')

    def test_a_host_with_no_guess_never_closes(self):
        IpAddress.objects.filter(pk=self.ip.pk).update(os_guess='', os_accuracy=None)
        self.sub = Subdomain.objects.get(pk=self.sub.pk)
        self.assertEqual(correlation.invalid_identity_reason(self.match()), '')

    def test_an_entry_without_a_platform_keeps_the_match_open(self):
        mixed = WINDOWS_ONLY + [{'vendor': 'Example', 'product': 'example-agent', 'versions': [{'version': '1', 'status': 'affected'}]}]
        cve = CVEEntry.objects.create(cve_id='CVE-2099-7002', status='PUBLISHED', affected=mixed, published_at=timezone.now(), title='Mixed')
        self.assertEqual(correlation.invalid_identity_reason(self.match(cve)), '')

    def test_a_modules_only_record_never_closes(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2099-7003', status='PUBLISHED', published_at=timezone.now(), title='Modules',
                                      affected=[{'vendor': 'Example', 'product': 'example-server', 'modules': ['Auth'], 'versions': []}])
        self.assertEqual(correlation.invalid_identity_reason(self.match(cve)), '')

    def test_two_guesses_that_disagree_never_close(self):
        IpAddress.objects.create(address='192.0.2.8', os_guess='Windows 10', os_accuracy=96)
        other = IpAddress.objects.get(address='192.0.2.8')
        self.sub.ip_addresses.add(other)
        self.sub = Subdomain.objects.get(pk=self.sub.pk)
        self.assertEqual(correlation.invalid_identity_reason(self.match()), '')

    def test_evidence_states_what_the_host_says_without_a_boost(self):
        self.assertEqual(platform_precond.evidence_for(self.cve, self.sub), {'platform': {
            'state': 'ruled_out', 'detail': 'OS guess: Linux 5.x',
            'why': 'the advisory names Windows only, and the host runs Linux', 'boost': 0.0}})
        self.set_accuracy(70)
        self.assertEqual(platform_precond.evidence_for(self.cve, self.sub)['platform']['state'], 'unknown')

    def test_a_closure_reopens_when_the_reading_no_longer_rules_the_host_out(self):
        match = self.match()
        self.assertTrue(correlation.close_invalid_correlation(self.fresh(match), correlation.invalid_identity_reason(self.fresh(match))))
        match = self.fresh(match)
        base = service_features._base_confidence(match)  # what correlation gives the version: the closure set it to 0
        self.set_accuracy(70)
        self.assertTrue(platform_precond.reopen(self.fresh(match)))
        match = self.fresh(match)
        self.assertEqual((match.ai_verdict, match.ai_reason), ('', ''))
        self.assertEqual(match.confidence, base)
        self.assertEqual(Triage.objects.get(match=match).status, 'pending')
        self.assertFalse(platform_precond.reopen(match))  # nothing left to reopen

    def test_a_closure_that_still_holds_is_not_reopened(self):
        match = self.match()
        correlation.close_invalid_correlation(self.fresh(match), correlation.invalid_identity_reason(self.fresh(match)))
        self.assertFalse(platform_precond.reopen(self.fresh(match)))
        self.assertTrue(platform_precond.is_closure(self.fresh(match)))

    def test_the_periodic_sweep_closes_and_reopens_platform_matches(self):
        match = self.match()
        self.assertEqual(tasks.reconcile_invalid_correlations(limit=100)['closed'], 1)
        self.assertTrue(platform_precond.is_closure(self.fresh(match)))
        self.set_accuracy(70)
        counts = tasks.reconcile_invalid_correlations(limit=100)
        self.assertEqual(counts['reopened'], 1)
        self.assertEqual(self.fresh(match).ai_verdict, '')

    def test_a_service_feature_reevaluation_keeps_the_platform_state(self):
        match = self.match()
        match.evidence = {'preconditions': {'platform': {'state': 'ruled_out', 'detail': '', 'why': '', 'boost': 0.0}}}
        kept = service_features._keep_platform(match, {'http2': {'state': 'unknown'}})
        self.assertEqual(kept['platform']['state'], 'ruled_out')
        self.assertIn('http2', kept)

    def test_a_cdn_fronted_host_is_not_closed_on_the_edge_guess(self):
        Subdomain.objects.filter(pk=self.sub.pk).update(cname='d111111abcdef8.cloudfront.net', is_cdn=True)
        self.sub = Subdomain.objects.get(pk=self.sub.pk)
        self.assertEqual(correlation.invalid_identity_reason(self.match()), '')

    def test_a_closure_on_a_host_that_becomes_fronted_reopens_on_the_sweep(self):
        match = self.match()
        self.assertEqual(tasks.reconcile_invalid_correlations(limit=100)['closed'], 1)
        Subdomain.objects.filter(pk=self.sub.pk).update(cname='d111111abcdef8.cloudfront.net', is_cdn=True)
        self.assertEqual(tasks.reconcile_invalid_correlations(limit=100)['reopened'], 1)
        self.assertEqual(self.fresh(match).ai_verdict, '')

    def test_reopen_rewrites_the_stored_platform_state_and_keeps_the_other_preconditions(self):
        match = self.match()
        match.evidence = {'source': 'tech', 'preconditions': {
            'platform': {'state': 'ruled_out', 'detail': 'OS guess: Linux 5.x', 'why': 'x', 'boost': 0.0},
            'http2': {'state': 'exposed'}}}
        match.save(update_fields=['evidence'])
        self.assertTrue(correlation.close_invalid_correlation(self.fresh(match), correlation.invalid_identity_reason(self.fresh(match))))
        self.set_accuracy(70)
        self.assertTrue(platform_precond.reopen(self.fresh(match)))
        pre = (self.fresh(match).evidence or {}).get('preconditions', {})
        self.assertEqual(pre.get('platform', {}).get('state'), 'unknown')
        self.assertEqual(pre.get('http2'), {'state': 'exposed'})
