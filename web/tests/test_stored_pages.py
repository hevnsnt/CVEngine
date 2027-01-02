"""A version that stands on a page cvENGINE stored is read there before a decision says it is missing. In the order it was seen on a server: a TeamCity login page
without a version, the upstream check that did not match, the same page with a version, a person's Rescan host, the decision. No network, no scanner, no AI."""
import datetime
import time
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.utils import timezone

from agentapi import once_a_day, sentinel_adopt
from agentapi.models import SentinelTask
from cveFeed import cve_decision, hot_validation, probes, stored_pages, tasks, templatedsl, templategen, triage, validation
from cveFeed.models import CVEDecision, CVEDecisionRead, CVEEntry, CVEMatch, OnDemandValidation, ProbeObservation, Triage
from dashboard.models import AIProviderSettings
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, Vulnerability
from tests.test_upstream_templates import GOOD
from tests.test_upstream_untested import Hosts

HOST, ADDRESS = 'build.example.com', '192.0.2.10'
TEAMCITY = [{'product': 'TeamCity', 'vendor': 'JetBrains', 'ranges': [{'introduced': '0', 'fixed': '2026.1.7'}, {'introduced': '2026.2', 'fixed': '2026.2.3'}]}]
PLAIN = '<html><title>Log in to TeamCity</title><div id="loginPage">TeamCity</div></html>'


def login(version, build='222222'):
    return f'<html><title>Log in to TeamCity</title><span class="vWord">Version</span> {version} (build {build})</html>'


class Live(Hosts):
    def setUp(self):
        super().setUp()
        cache.clear()
        self.now = timezone.now()
        CVEEntry.objects.filter(pk=self.good.pk).update(affected=TEAMCITY, kev=True)
        self.good = CVEEntry.objects.get(pk=self.good.pk)
        self.other = CVEEntry.objects.create(cve_id='CVE-2026-20001', cvss=7.5, affected=[{'product': 'TeamCity', 'vendor': 'JetBrains', 'ranges': [{'introduced': '0', 'fixed': '2026.1.6'}]}],
                                             published_at=self.now, title='TeamCity flaw', original_description='A flaw in TeamCity.')
        AIProviderSettings.objects.update_or_create(pk=AIProviderSettings.objects.values_list('pk', flat=True).first(), defaults={'auto_fire': True})
        self.person, self.sent, self.fresh = User.objects.create_user('asks'), [], []
        for patched in (mock.patch('cveFeed.tasks.template_test_for_cve.delay', side_effect=lambda *args: self.sent.append(args)),
                        mock.patch('cveFeed.tasks.validate_match_on_demand.apply_async')):
            patched.start()
            self.addCleanup(patched.stop)
        self.pages = {HOST: self.answer(PLAIN)}

    def scan_with(self, text, hosts, project):
        self.fresh.append(once_a_day.asked_by_person())
        return super().scan_with(text, hosts, project)

    @staticmethod
    def answer(body, status=200):
        return {'status': status, 'headers': {'Content-Type': 'text/html'}, 'body': body}

    def ago(self, minutes):
        return self.now - datetime.timedelta(minutes=minutes)

    def scan_host(self, body, ago, person=False, path='/login.html', headers='', template='teamcity-login-panel', address=ADDRESS, lives=ADDRESS, port=443, request=None, at=None):
        """One scan of the host through the result road of a Sentinel: the panel template found the product on ``path`` and brought ``body``."""
        took = self.ago(ago)
        scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.scan.scan_type, start_scan_date=took, stop_scan_date=took + datetime.timedelta(minutes=4), scan_status=2,
                                          initiated_by=self.person if person else None, tasks=[])
        sub = Subdomain.objects.create(name=HOST, target_domain=self.domain, scan_history=scan, discovered_date=took)
        ip, made = IpAddress.objects.get_or_create(address=lives)
        if made:
            ip.ports.add(Port.objects.create(number=443, service_name='https', state='open', protocol='tcp'))
        sub.ip_addresses.add(ip)
        probes.apply_known(scan)
        where = f"https://{HOST}{'' if port == 443 else f':{port}'}{path}"
        finding = {'host': HOST, 'matched_at': at or where, 'template_id': template, 'name': 'TeamCity Login Panel - Detect', 'severity': 'info',
                   'tags': ['panel', 'jetbrains', 'teamcity'] if template == 'teamcity-login-panel' else ['misc'],
                   'request': request or f'GET {path} HTTP/1.1\r\nHost: {HOST}\r\n\r\n', 'response': f'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{headers}\r\n{body}', 'ip': address, 'port': str(port)}
        task = SentinelTask.objects.create(kind='nuclei_light', status='done', project=self.project, scan=scan, claimed_at=took, finished_at=took, target={'targets': [HOST]})
        sentinel_adopt._nuclei(task, {'findings': [finding]}, None)
        probes.recorrelate(sub)
        return sub

    def decision(self, cve=None):
        cve_decision.touch([(cve or self.good).pk])
        cve_decision.run()
        return CVEDecision.objects.get(cve_entry=cve or self.good, project=self.project)

    def checked(self, ago):
        """The upstream check ran on the host and did not match."""
        CVEMatch.objects.filter(cve_entry=self.good).update(template_result='no_match', template_id=GOOD.lower(), template_tested_at=self.ago(ago))
        CVEDecisionRead.objects.filter(decision__cve_entry=self.good).update(check_result='no_match', check_at=self.ago(ago))

    def first_hours(self):
        """08:38 the page without a version, the reads of the version brought none, 12:20 the check did not match."""
        self.scan_host(PLAIN, 300)
        self.usable()
        cve_decision.arrived([self.good.pk, self.other.pk])
        cve_decision.run()
        CVEDecisionRead.objects.update(done_at=self.ago(200), result='read')
        from cveFeed.models import GeneratedTemplate
        GeneratedTemplate.objects.update(validated_at=self.ago(100))
        self.checked(40)
        row = self.decision()
        self.assertEqual((row.outcome, row.affected, row.unknown), (cve_decision.HOST_ONLY, 0, 1), row.summary)
        self.assertIn('the host states no version', row.summary)
        self.assertEqual(self.panel().outcome, 'hidden')
        self.sent.clear()

    def panel(self):
        return ProbeObservation.objects.get(host=HOST, probe='vsrc:panel', kind='version')


class OrderTests(Live):
    def test_the_version_on_a_stored_page_decides(self):
        self.first_hours()
        self.scan_host(login('2026.1.5'), 20, person=True)
        self.assertEqual(self.panel().outcome, 'hidden')  # the panel template reads no version: what was seen on the server
        self.assertLessEqual(CVEDecision.objects.get(cve_entry=self.good).recheck_at, timezone.now())  # the page changed: due at once
        cve_decision.run()
        seen = self.panel()
        self.assertEqual((seen.version, seen.outcome, seen.port, seen.url, seen.address, seen.observed_at), ('2026.1.5', 'found', 443, '/login.html', ADDRESS, self.ago(20)))
        row = CVEDecision.objects.get(cve_entry=self.good, project=self.project)
        self.assertEqual((row.outcome, row.affected, row.not_affected, row.unknown), (cve_decision.AFFECTED, 1, 0, 0), row.summary)
        at = self.ago(20)
        self.assertIn(f'{HOST}: /login.html states {seen.product} 2026.1.5, read on {at:%B} {at.day}, {at.year} at {at:%H:%M} UTC.', row.summary)
        self.assertIn('which is no proof of the flaw itself', row.summary)
        self.assertNotIn('proven', row.summary)
        match = CVEMatch.objects.filter(cve_entry=self.good).latest('pk')
        self.assertEqual((match.matched_version, match.version_in_range), ('2026.1.5', True))
        self.assertEqual(self.decision(self.other).outcome, cve_decision.AFFECTED)  # every CVE of the product profits
        self.assertEqual(self.ran, [])  # no request was needed for it

    def test_the_version_disappears_again(self):
        self.test_the_version_on_a_stored_page_decides()
        self.scan_host(PLAIN, 10)
        seen = self.panel()
        self.assertEqual((seen.version, seen.outcome, seen.evidence['earlier']['version']), ('', 'hidden', '2026.1.5'))
        row = self.decision()
        self.assertEqual((row.affected, row.not_affected, row.unknown), (0, 0, 1), row.summary)

    def test_a_page_that_was_cut_takes_no_version_back(self):
        self.test_the_version_on_a_stored_page_decides()
        self.scan_host(PLAIN + 'x' * 9000, 10)
        self.assertEqual(self.panel().version, '2026.1.5')

    def test_the_version_becomes_a_fixed_one(self):
        self.test_the_version_on_a_stored_page_decides()
        self.scan_host(login('2026.1.7', '222300'), 10)
        self.assertEqual(self.panel().version, '2026.1.7')
        row = self.decision()
        self.assertEqual((row.outcome, row.affected, row.not_affected), (cve_decision.NOT_AFFECTED, 0, 1), row.summary)
        self.assertIn('/login.html states', row.summary)
        self.assertNotRegex(row.summary.lower(), r'\bsafe\b|secure')

    def test_a_version_read_on_an_address_the_host_has_left_says_nothing(self):
        self.test_the_version_on_a_stored_page_decides()
        self.scan_host('<title>Welcome</title>', 10, path='/', template='missing-header', address='192.0.2.44', lives='192.0.2.44')
        row = self.decision()
        self.assertEqual((row.affected, row.not_affected), (0, 0), row.summary)
        self.assertNotEqual(row.outcome, cve_decision.NOT_PRESENT)
        self.assertNotIn('/login.html states', row.summary)

    def test_an_ordinary_scan_after_it_changes_nothing(self):
        """The product without a version that older rows of the host still hold does not come back beside the version."""
        for version, want in (('2026.1.5', cve_decision.AFFECTED), ('2026.2.3', cve_decision.NOT_AFFECTED)):
            with self.subTest(version=version):
                cache.clear()
                if version == '2026.1.5':
                    self.first_hours()
                self.scan_host(login(version), 20 if version == '2026.1.5' else 12)
                self.assertEqual(self.decision().outcome, want)
                self.scan_host('<title>Welcome</title>', 15 if version == '2026.1.5' else 8, path='/', template='missing-header')
                row = self.decision()
                self.assertEqual((row.outcome, row.unknown), (want, 0), row.summary)

    def test_a_fixed_release_is_read_as_well(self):
        self.first_hours()
        self.scan_host(login('2026.2.3'), 20)
        row = self.decision()
        self.assertEqual((self.panel().version, row.outcome, row.affected, row.not_affected), ('2026.2.3', cve_decision.NOT_AFFECTED, 0, 1), row.summary)


class RefusedTests(Live):
    """What a stored page does not say."""

    def nothing(self, *args, **kw):
        self.first_hours()
        self.scan_host(*args, **kw)
        row = self.decision()
        self.assertEqual((self.panel().version, self.panel().outcome), ('', 'hidden'))
        self.assertEqual((row.affected, row.not_affected, row.unknown), (0, 0, 1), row.summary)

    def test_a_version_of_another_product(self):
        self.nothing('<title>Sign in</title>GitLab <span>Version</span> 2026.1.5', 20)

    def test_two_versions_on_one_page(self):
        self.nothing(login('2026.1.5') + '<span>Version</span> 2026.2.3', 20)

    def test_a_part_of_a_version(self):
        self.nothing(login('2026'), 20)

    def test_a_page_of_another_host(self):
        self.nothing(login('2026.1.5'), 20, at='https://other.example.com/login.html')

    def test_a_page_of_another_address(self):
        self.nothing(login('2026.1.5'), 20, address='192.0.2.99')

    def test_a_page_of_another_port(self):
        self.first_hours()
        self.scan_host(login('2026.1.5'), 20, port=8443, template='missing-header')
        self.assertEqual((stored_pages.read(self.good, self.project.pk, [HOST]), self.panel().version), (0, ''))
        self.scan_host(login('2026.1.5'), 15, template='missing-header')  # any finding of the right page is good enough
        self.assertEqual((stored_pages.read(self.good, self.project.pk, [HOST]), self.panel().version), (1, '2026.1.5'))

    def test_a_request_that_is_no_plain_get(self):
        self.nothing(login('2026.1.5'), 20, request=f'POST /login.html HTTP/1.1\r\nHost: {HOST}\r\n\r\na=1')

    def test_a_page_older_than_what_was_read_since(self):
        self.first_hours()
        self.scan_host(login('2026.1.5'), 20)
        ProbeObservation.objects.create(project=self.project, domain=self.domain, host=HOST, probe='vsrc:header', kind='version', product='TeamCity', version='2026.2.3', port=443, outcome='found',
                                        observed_at=self.ago(5))
        self.assertEqual(stored_pages.read(self.good, self.project.pk, [HOST]), 0)

    def test_a_finding_whose_page_was_replaced(self):
        self.first_hours()
        self.scan_host(login('2026.1.5'), 20)
        Vulnerability.objects.update(response='HTTP/1.1 200 OK\r\n\r\n' + login('2026.1.2'))
        self.assertEqual(stored_pages.read(self.good, self.project.pk, [HOST]), 0)

    def test_a_distribution_build_stays_open(self):
        self.first_hours()
        self.scan_host(login('2026.1.5'), 20, headers='Server: Apache/2.4.41 (Ubuntu)\r\nX-Build: 2026.1.5-1ubuntu1.2\r\n')
        row = self.decision()
        self.assertEqual((self.panel().version, self.panel().evidence.get('distribution')), ('2026.1.5', 'ubuntu'))
        self.assertEqual((row.affected, row.not_affected, row.unknown), (0, 0, 1), row.summary)
        self.assertIn('the distribution may have ported the fix back', row.summary)

    def test_a_pattern_that_never_ends_is_given_up(self):
        text = self.usable().yaml.replace("Version</span> ([0-9]+(?:\\.[0-9]+)+)", '((a+)+)$')
        page = stored_pages.Page(HOST, 443, '/login.html', self.now, ADDRESS, 200, {}, 'TeamCity Version</span>' + 'a' * 5000 + '!', True)
        began = time.monotonic()
        self.assertIsNone(stored_pages.read_page(text, page))
        self.assertLess(time.monotonic() - began, 10)
        self.assertIsNone(stored_pages.read_page(text, page))

    def test_the_comparison_is_the_only_thing_not_asked(self):
        text = self.usable().yaml
        for body, status, want in ((login('2026.1.5'), 200, '2026.1.5'), (login('2030.1'), 200, '2030.1'), (login('2026.1.5'), 404, None), (PLAIN, 200, None),
                                   ('TeamCity Version</span> soon', 200, '')):
            got = stored_pages.read_page(text, stored_pages.Page(HOST, 443, '/login.html', self.now, ADDRESS, status, {}, body, True))
            self.assertEqual(got and got['version'], want, body)
        with self.assertRaises(templatedsl.Unsupported):  # the evaluator itself is as strict as before
            templatedsl.true('compare_versions(v, "< 2")', {'v': '1-x'}, None)


class AgainTests(Live):
    """The check runs again when its answer is out of date."""

    def test_a_person_scans_the_host_again(self):
        self.first_hours()
        match = CVEMatch.objects.filter(cve_entry=self.good).first()
        if match is not None:
            CVEMatch.objects.filter(cve_entry=self.good).delete()
        self.assertEqual(self.decision().outcome, cve_decision.HOST_ONLY)
        self.sent.clear()
        with mock.patch('cveFeed.probes.recorrelate'):
            self.scan_host(PLAIN, 20, person=True)
        row = self.decision()
        self.assertEqual(row.outcome, cve_decision.UPSTREAM_CHECK, row.summary)
        self.assertIn('1 host was scanned again by a person since it ran, so it runs there once more.', row.summary)
        self.assertEqual([args[1] for args in self.sent], [[HOST]])
        self.pages[HOST] = self.answer(login('2026.1.5'))
        tasks.template_test_for_cve(*self.sent.pop())
        self.assertEqual(self.fresh, [True])  # not answered from the run before the person's scan
        self.assertEqual(self.decision().affected, 1)
        self.assertEqual(self.sent, [])
        templategen.run_template(templategen.find_existing_template(GOOD)[0], [HOST], project=self.project.pk)
        self.assertEqual(self.fresh, [True, False])  # once for one scan of a person

    def matched(self):
        self.first_hours()
        match = CVEMatch.objects.filter(cve_entry=self.good).latest('pk')
        row = triage.track(triage.with_cves(list(CVEMatch.objects.filter(pk=match.pk).select_related('subdomain__target_domain', 'cve_entry'))))[0][0]
        job = OnDemandValidation.objects.create(match=match, project=self.project, source='automatic', status='completed', evidence_signature=row.signature, finished_at=self.ago(40))
        OnDemandValidation.objects.filter(pk=job.pk).update(created_at=self.ago(41))
        Triage.objects.filter(pk=row.pk).update(validated_at=self.ago(40))
        return match, Triage.objects.select_related('match__cve_entry', 'match__subdomain').get(pk=row.pk)

    def test_a_match_is_validated_again_once_after_a_persons_scan(self):
        match, row = self.matched()
        self.assertEqual(stored_pages.rows_again([row]), {})
        ScanHistory.objects.filter(pk=match.subdomain.scan_history_id).update(initiated_by=self.person, stop_scan_date=self.ago(16))
        self.assertEqual(stored_pages.rows_again([row]), {row.pk: 'person'})
        self.assertEqual(hot_validation.enqueue(row, hot_validation.tier_for(row)), 'queued')
        self.assertEqual(stored_pages.rows_again([row]), {})

    def test_the_validation_of_the_match_sends_the_check_once_more(self):
        """The whole road of a match: neither the ledger nor the once-a-day guard answers it from the run before the person's scan."""
        match, row = self.matched()

        def validate():
            Triage.objects.filter(pk=row.pk).update(validation_steps=[], validation_status='pending')
            return validation.run_validation(self.project.pk, [row.pk], selected_kinds={'nuclei_template'})
        validate()
        self.assertEqual(self.fresh, [False])
        validate()
        self.assertEqual(self.fresh, [False])  # the same day: not again
        CVEMatch.objects.filter(pk=match.pk).update(template_tested_at=self.ago(40))
        ScanHistory.objects.filter(pk=match.subdomain.scan_history_id).update(initiated_by=self.person, stop_scan_date=self.ago(16))
        validate()
        self.assertEqual(self.fresh, [False, True])
        validate()
        self.assertEqual(self.fresh, [False, True])
        CVEDecision.objects.update(unknown=0)
        ScanHistory.objects.filter(pk=match.subdomain.scan_history_id).update(stop_scan_date=self.ago(1))
        validate()
        self.assertEqual(self.fresh, [False, True])  # no decision waits for it

    def test_a_changed_page_waits_for_the_day_to_be_over(self):
        _match, row = self.matched()
        ProbeObservation.objects.filter(probe=stored_pages.PROBE).update(evidence={'changed_at': self.ago(20).isoformat()})
        self.assertEqual(stored_pages.rows_again([row]), {row.pk: 'page'})
        self.assertEqual(hot_validation.enqueue(row, hot_validation.tier_for(row)), 'fresh')
        OnDemandValidation.objects.update(finished_at=self.now - datetime.timedelta(hours=25))
        self.assertEqual(hot_validation.enqueue(row, hot_validation.tier_for(row)), 'queued')

    def test_a_token_or_a_clock_on_the_page_is_no_change(self):
        self.scan_host(PLAIN + '<input value="a81f00c2">12:00', 30)
        self.scan_host(PLAIN + '<input value="99ab01ff">12:10', 20)
        note = ProbeObservation.objects.get(probe=stored_pages.PROBE)
        self.assertEqual((note.observed_at, note.evidence['changed_at']), (self.ago(20), self.ago(30).isoformat()))
        self.scan_host(login('2026.1.5'), 25)  # a result that is filed late
        self.assertEqual(ProbeObservation.objects.get(probe=stored_pages.PROBE).observed_at, self.ago(20))


class MarkTests(Live):
    """A build from before the fixed release is not that release."""

    def page(self, body, whole=True, headers=None):
        return stored_pages.Page(HOST, 443, '/login.html', self.now, ADDRESS, 200, headers or {}, body, whole)

    def version(self, body, **kw):
        got = stored_pages.read_page(self.usable().yaml, self.page(body, **kw))
        return got and got['version']

    def test_the_decision_on_a_build_before_the_fixed_release(self):
        """Seen by the reviewer: "2026.2.3 EAP 1" closed the match and the host was not affected. The fix is in 2026.2.3."""
        self.first_hours()
        for ago, body in ((20, login('2026.2.3 EAP 1')), (18, login('2026.2.3-rc1')), (16, login('2026.2.3-beta')), (14, login('2026.2.3').replace('</html>', ' <b>EAP</b></html>')),
                          (12, login('2026.2.3</span> <small class="label">Preview</small>'))):
            self.scan_host(body, ago, person=True)
            row = self.decision()
            self.assertEqual((row.affected, row.not_affected, row.unknown), (0, 0, 1), row.summary)
            self.assertEqual((self.panel().version, self.panel().outcome), ('', 'hidden'), body)
        self.scan_host(login('2026.2.3'), 10, person=True)  # the release itself: the numbers are the same, and the page says something else
        row = self.decision()
        self.assertEqual((self.panel().version, row.not_affected), ('2026.2.3', 1), row.summary)

    def test_which_marks_count(self):
        for after in (' EAP 1', '-rc1', '.RC2', '~rc1', ' (EAP)', '&nbsp;EAP', '</span><sup>beta</sup>', ' (build 222300) EAP', '-20260101-SNAPSHOT', '-SNAPSHOT', '-M1', '.M2', ' Milestone 2', '.dev4', '-dev',
                      '-nightly', ' Nightly Build', '-alpha.1', 'b1', '-b1', ' Preview 3', ' Early Access', ' Release Candidate', ' CR1', '-canary.4', '-ea', ' pre-release', ' &ndash; Beta',
                      '<!-- x --> rc', 'k'):
            self.assertEqual(self.version(f'TeamCity Version</span> 2026.2.3{after} <p>and more of the page, which goes on for a while</p>') or '', '', after)

    def test_what_is_no_mark(self):
        for after in ('', ' (build 222300)', '</span> (build 222300)', '-222300', '-b222300', ' GA', ' Final', '-SP1', '-p1', ' LTS', ' Developer Edition', ' Previous releases', ' Copyright', ' Release notes', '-hotfix2',
                      ' Devices', ' Mac'):
            self.assertEqual(self.version(f'TeamCity Version</span> 2026.2.3{after}'), '2026.2.3', after)

    def test_a_page_that_was_cut_right_behind_the_version(self):
        body = 'TeamCity Version</span> 2026.2.3'
        self.assertEqual(self.version(body), '2026.2.3')
        self.assertFalse(self.version(body, whole=False))  # " EAP 1" may have stood there
        self.assertEqual(self.version(body + ' (build 222300)</span> <p>and more of the page</p>', whole=False), '2026.2.3')

    def test_a_version_in_a_header_ends_with_its_line(self):
        for value, want in (('2026.2.3', '2026.2.3'), ('2026.2.3-rc1', '')):
            got = stored_pages._read_block(
                {'extractors': [{'type': 'regex', 'name': 'version', 'part': 'header', 'group': 1, 'regex': ['X-Version: ([0-9.]+)']}],
                 'matchers': [{'type': 'dsl', 'dsl': ['compare_versions(version, "< 2026.1.7")']}]},
                {'status': 200, 'headers': {'X-Version': value, 'Dev': 'x'}, 'body': ''}, *self.parts(), False)
            self.assertEqual(got['version'], want, value)

    @staticmethod
    def parts():
        from cveFeed import templatefixture
        from cveFeed.panel_versions import version_of
        return templatefixture, templategen, version_of


class NewestPageTests(Live):
    """An old version never stands beside a newer page that says something else."""

    def was(self, version, ago=30):
        self.first_hours()
        self.scan_host(login(version), ago)
        self.decision()
        self.assertEqual(self.panel().version, version)

    def test_the_template_has_another_name_now(self):
        """The copy of upstream's file gives way to the file of the next release: cve-2026-136858 is CVE-2026-136858 then."""
        from cveFeed.models import GeneratedTemplate
        self.was('2026.2.3')
        text = GeneratedTemplate.objects.first().yaml
        with mock.patch('cveFeed.stored_pages.templates_of', side_effect=lambda cve, project: [(cve.cve_id, text)]):
            self.scan_host(login('2026.1.5'), 10)
        self.assertEqual((self.panel().version, self.panel().evidence['page']['check']), ('2026.1.5', self.good.cve_id))
        row = self.decision()
        self.assertEqual((row.affected, row.not_affected), (1, 0), row.summary)

    def test_the_text_of_the_template_is_gone(self):
        for first, then, counts in (('2026.2.3', '2026.1.5', (1, 0)), ('2026.1.5', '2026.2.3', (0, 1))):
            for cut in ('', 'x' * 9000):  # a login page is often longer than what is kept
                with self.subTest(first=first, cut=bool(cut)):
                    self.reset()
                    self.was(first)
                    with mock.patch('cveFeed.stored_pages.templates_of', return_value=[]):
                        self.scan_host(login(then) + cut, 10)
                        row = self.decision()
                        self.assertEqual((self.panel().version, row.affected, row.not_affected), ('', 0, 0), row.summary)
                        self.assertNotIn('/login.html states', row.summary)
                    self.scan_host(login(then) + cut, 5)  # the same page, and the text is there again
                    row = self.decision()
                    self.assertEqual((self.panel().version, row.affected, row.not_affected), (then, *counts), row.summary)

    def reset(self):
        cache.clear()
        for model in (CVEDecisionRead, CVEDecision, OnDemandValidation, Triage, CVEMatch, ProbeObservation, Vulnerability, Subdomain, SentinelTask):
            model.objects.all().delete()

    def test_the_old_version_is_still_on_the_page(self):
        self.was('2026.1.5')
        with mock.patch('cveFeed.stored_pages.templates_of', return_value=[]):
            self.scan_host(login('2026.1.5') + '<p>jquery 3.6.0</p>', 10)
            self.assertEqual(self.panel().version, '2026.1.5')
            self.scan_host('<title>Maintenance</title>back soon', 8)  # not the product's page: it says nothing of the product
            self.assertEqual(self.panel().version, '2026.1.5')
            self.scan_host(login('2026.1.5 EAP 1'), 5)
            self.assertEqual(self.panel().version, '')

    def test_a_newer_page_whose_version_cannot_be_told(self):
        for body in (login('2026.2.3 EAP 1'), login('2026.1.5') + '<span>Version</span> 2026.2.3'):
            with self.subTest(body=body):
                self.reset()
                self.was('2026.2.3')
                self.scan_host(body, 10)
                row = self.decision()
                self.assertEqual((self.panel().version, row.affected, row.not_affected), ('', 0, 0), row.summary)

    def test_another_source_states_the_new_version_too(self):
        """The host was updated and nmap saw it first: the old version of the page goes, whoever else states one."""
        self.was('2026.1.5')
        Port.objects.filter(number=443).update(product='TeamCity', version='2026.2.3')
        self.scan_host(login('2026.2.3'), 10)
        row = self.decision()
        self.assertEqual((self.panel().version, row.affected, row.not_affected), ('2026.2.3', 0, 1), row.summary)

    def test_a_page_of_an_address_the_host_has_not(self):
        self.was('2026.1.5')
        self.scan_host(login('2026.2.3'), 10, address='192.0.2.99')
        self.assertEqual(self.panel().version, '2026.1.5')

    def test_a_page_a_sentinel_cut_takes_no_version_back(self):
        """A Sentinel's result keeps 4,096 characters of an answer, the finding 8,192: such a page went on."""
        from agentapi import sentinel_broker
        self.was('2026.1.5')
        raw = 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n' + PLAIN + 'x' * 9000 + login('2026.1.5')
        kept = sentinel_broker._evidence({'type': 'http', 'response': raw})['response']
        self.assertEqual(len(kept), sentinel_broker.MAX_EVIDENCE)
        self.scan_host(kept.partition('\r\n\r\n')[2], 10)
        self.assertEqual(self.panel().version, '2026.1.5')

    def test_a_match_that_a_page_closes_names_the_page(self):
        self.was('2026.1.5')
        self.assertEqual(CVEMatch.objects.filter(cve_entry=self.good).latest('pk').matched_version, '2026.1.5')
        self.scan_host(login('2026.2.3'), 10)
        row = self.decision()
        self.assertEqual((row.affected, row.not_affected), (0, 1), row.summary)
        self.assertRegex(row.summary, r'/login\.html states .*2026\.2\.3, read on ')

    def test_a_hostile_page_costs_little(self):
        text = self.usable().yaml
        for filler in ('11111111.', '1.', '1', '1.1-', '1.1.1.1.1.1 ', '<', '<a ', '1.1<'):
            body = (login('2026.1.5') + ' ' + filler * 8000)[:8100]
            began = time.process_time()
            stored_pages.read_page(text, stored_pages.Page(HOST, 443, '/login.html', self.now, ADDRESS, 200, {}, body, True))
            stored_pages._says('HTTP/1.1 200 OK\r\n\r\n' + body)
            self.assertLess(time.process_time() - began, 0.7, filler)
