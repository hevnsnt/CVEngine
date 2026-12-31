"""Every read of a changed host is made, also when the scanner was away at the first try."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from cveFeed import ledger, retest, scanner_wait, version_sources, web_identity, wpscan_scan
from cveFeed.models import DeferredRetest, ServiceRun
from startScan.models import IpAddress, Port, Technology
from tests import test_once_a_day_changed_hosts as theirs
from tests.fake_scanner import fixture
from tests.test_version_sources import by_path, responder

HOST = theirs.HOST


class WebIdentityTests(theirs.Aged):
    """The identity read of every web port (versions) meets the re-test of a changed host (once a day)."""

    def setUp(self):
        super().setUp()
        real = version_sources.run_for_scan
        for name in theirs.QueueTests.QUIET:
            self.start(mock.patch(f'cveFeed.{name}', side_effect=real) if name == 'version_sources.run_for_scan' else mock.patch(f'cveFeed.{name}', return_value={}))
        self.start(mock.patch('cveFeed.retest.dispatch_deferred_retests', return_value={'queued': 0}))
        self.start(mock.patch('cveFeed.waf_fingerprint.web_sites', return_value=[]))
        self.start(mock.patch('cveFeed.route_auth.host_allowed', return_value=True))
        self.source, sub = self.new_scan()
        ip = sub.ip_addresses.get()
        for number in (443, 8443):
            ip.ports.add(Port.objects.create(number=number, service_name='https', state='open', protocol='tcp', extra={}))
        self.tasks, self.server = [], 'nginx/1.18.0'

    def scanners(self, *kinds):
        def answer(task):
            page = {'status': 200, 'content_type': 'text/html', 'headers': {'server': self.server}, 'text': ''}
            return responder(self.tasks, by_path({'/': page}))(task)
        return self.fake(kinds=['dns_resolve', 'nuclei_light', 'nuclei_targeted', *kinds], responders={**theirs.RESPONDERS, 'version_read': answer})

    def reads(self):
        return sorted(e['base'] for t in self.tasks for e in t['target']['reads'] if '|web-identity|' in e['id'])

    def retest(self, signature):
        return theirs.QueueTests.retest(self, signature)

    def life(self, away):
        with self.scanners('version_read'):
            version_sources.run_for_scan(self.source.pk)
        self.assertEqual(len(self.reads()), 2)
        self.tasks.clear()
        self.later(hours=30)  # a day and more: nothing of today is in the way
        self.server = 'nginx/1.20.0'
        with self.scanners(*(() if away else ('version_read',))):
            self.retest('changed-1')
        self.later(hours=1)
        with self.scanners('version_read'):
            if DeferredRetest.objects.filter(status='pending').exists() or away:
                self.retest(scanner_wait.SIGNATURE)
            for _day in range(4):  # and the daily assessments after it
                self.later(hours=24, minutes=5)
                scan, _sub = self.new_scan()
                version_sources.run_for_scan(scan.pk)
        return self.reads()

    def test_control_the_web_ports_of_a_changed_host_are_read_again_when_a_scanner_is_there(self):
        self.assertEqual(self.life(away=False), [f'https://{HOST}', f'https://{HOST}:8443'])

    def test_the_web_ports_of_a_changed_host_are_read_again_when_the_scanner_was_away_for_an_hour(self):
        got = self.life(away=True)
        self.assertEqual(got, [f'https://{HOST}', f'https://{HOST}:8443'])

    def test_every_weekly_service_the_forced_stages_write_is_reopened(self):
        """What a re-test forces is what a waiting re-test must leave due."""
        services = (web_identity.SERVICE, web_identity.FAILED_SERVICE, web_identity.STATIC_SERVICE, version_sources.SERVICE)
        for service in services:
            ledger.record(service, [f'{HOST}|https://{HOST}:8443' if service.startswith('web') else HOST], self.project.pk)
        self.later(hours=1)
        ledger.reopen(self.source, timezone.now())
        self.assertEqual({s: ServiceRun.objects.get(service=s).status for s in services}, dict.fromkeys(services, 'due'))


class WordPressEndingsTests(theirs.Aged):
    """The guard answers the re-test with a run that ended another way than a plain good scan."""

    def life(self, result):
        for name, value in (('queue_quick', []), ('queue_thorough', 0), ('detect', {})):
            self.start(mock.patch(f'cveFeed.wpscan_scan.{name}', return_value=value))
        read = []
        with self.fake(kinds=['wpscan'], responders={'wpscan': lambda task: read.append(1) or result}):
            def run(**kw):
                scan, sub = self.new_scan()
                sub.technologies.add(Technology.objects.get_or_create(name='WordPress')[0])
                return wpscan_scan.run_wpscan(scan.pk, **kw)
            run()
            self.later(hours=4)
            run(force=True)
            at_once = len(read)
            for _ in range(3):
                self.later(hours=6)
                run()
            self.assertGreaterEqual(len(read), at_once)
            self.later(hours=4)
            run()
        return at_once, len(read)

    def ending(self, text, code):
        return fixture('wpscan', report={'scan_aborted': text}, returncode=code, stderr_tail='')

    def test_it_was_not_wordpress(self):
        self.assertEqual(self.life(self.ending('The remote website is up, but does not seem to be running WordPress.', 4))[1], 2)

    def test_it_sent_visitors_elsewhere(self):
        self.assertGreaterEqual(self.life(self.ending('The URL supplied redirects to https://other.example.net/. Use the --ignore-main-redirect option', 4))[1], 2)


class SecondTryTests(theirs.QueueTests):
    """The re-test of a change is lost before it starts: the broker refuses it once, so the first run counts as the second try."""

    def test_a_retest_the_broker_refused_once_still_reads_the_changed_host(self):
        with self.scanners('ssh_probe', 'waf', 'nuclei_light', 'nuclei_targeted'):
            self.read_this_morning()
            self.later(hours=30)
            row = DeferredRetest.objects.create(project=self.project, domain=self.domain, scan=self.source, host=HOST, signature='changed-1', attempts=1)
            DeferredRetest.objects.filter(pk=row.pk).update(created_at=timezone.now() - timedelta(minutes=5))
            self.retest('changed-1')
            self.assertEqual(self.states(), {theirs.ssh_scan.SERVICE: 'done', theirs.waf_fingerprint.SERVICE: 'done'})
            self.assertEqual((len(self.sent('ssh_probe')), len(self.sent('waf'))), (2, 2))


for _name in dir(theirs.QueueTests):  # not the builders' own tests a second time
    if _name.startswith('test_'):
        setattr(SecondTryTests, _name, None)
assert retest and IpAddress
