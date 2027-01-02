"""What a host shows after scans whose technology pass was lost, done in part, or done, through the whole pipeline: the cases of the review of January 2, 2027, in which
a second rule that kept products gave wrong answers. One rule keeps them now (``cveFeed.late_facts``)."""
import os
from datetime import timedelta
from unittest import mock

from django.db.models import F
from django.utils import timezone

from cveFeed import correlation, discovery, panel_versions, tech_links
from cveFeed.models import CVEEntry, CVEMatch, ProbeObservation, ServiceRun
from cvengine.resources import ScannerUnavailable
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, SubdomainTechnology, Vulnerability
from tests.test_sentinel_dispatch import DispatchBase

HOST, OTHER, IP, IP2 = 'www.example.test', 'app.example.test', '192.0.2.10', '192.0.2.99'
OLD, NEW, PAGE = (['Nginx:1.18.0'], ['1.18.0']), (['Nginx:1.27.0'], []), (['TeamCity'], [''])


def tech(product, version='', host=HOST, port=''):
    return {'host': f'{host}{port}', 'template-id': f'{product.lower()}-version', 'matched-at': f'https://{host}{port}', 'extracted-results': [version] if version else [],
            'info': {'name': product, 'severity': 'info'}}


def sees(*lines):
    return lambda path, **kwargs: iter(lines)


def lost(path, **kwargs):
    raise ScannerUnavailable('nuclei_light', 'the queue did not return a result in time')
    yield


class LostPassBase(DispatchBase):
    def setUp(self):
        super().setUp()
        self.addresses = {(HOST, IP)}
        for target, kw in (('cveFeed.tasks.run_hygiene_task.delay', {}), ('agentapi.probe_dispatch.resolve_for', {'side_effect': lambda *a, **k: set(self.addresses)}),
                           ('cveFeed.notify._send', {'return_value': True})):
            patch = mock.patch(target, **kw)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.dict(os.environ, {'CVENGINE_ASYNC_STAGES': '0', 'CVENGINE_SENTINEL_CLAIM_TIMEOUT': '5'})
        patch.start()
        self.addCleanup(patch.stop)
        Subdomain.objects.all().delete()
        IpAddress.objects.update(org=self.org)
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=2)
        correlation._INDEX_CACHE.update(key=None, value=None)
        for n, (product, fixed) in enumerate((('nginx', '1.20.0'), ('TeamCity', '2026.1.2'))):
            CVEEntry.objects.create(cve_id=f'CVE-2099-700{n}', kev=True, cvss=9.8, title=f'{product} bug', published_at=timezone.now(),
                                    affected=[{'product': product, 'ranges': [{'introduced': '1.0.0', 'fixed': fixed}]}])

    def scan_now(self, stream, names=(HOST,)):
        discovery.run_host_pipeline(self.domain.pk, list(names), retest=True, force=True, by_person=True, light_stream=stream)
        return self.shows(Subdomain.objects.filter(name=names[0]).order_by('-pk').first())

    def shows(self, row):
        """``(products, versions of the open matches)`` of the host as it is listed now."""
        found = CVEMatch.objects.filter(subdomain=row).exclude(ai_verdict='not_affected')
        return sorted(row.technologies.values_list('name', flat=True)), sorted(found.values_list('matched_version', flat=True))

    def days_pass(self, days):
        by = timedelta(days=days)
        for model, *fields in ((ServiceRun, 'finished_at'), (ProbeObservation, 'observed_at'), (SubdomainTechnology, 'observed_at'), (ScanHistory, 'start_scan_date', 'stop_scan_date'),
                               (CVEMatch, 'created_at')):
            model.objects.update(**{name: F(name) - by for name in fields})

    def port(self, number=443, **kw):
        port = Port.objects.create(**{'number': number, 'state': 'open', 'protocol': 'tcp', 'service_name': 'https', **kw})
        IpAddress.objects.get(address=IP).ports.add(port)
        return port

    def source(self, version):
        return ProbeObservation.objects.update_or_create(project=self.project, host=HOST, probe='vsrc:nginx', defaults={
            'domain': self.domain, 'kind': 'version', 'product': 'Nginx', 'version': version, 'outcome': 'found', 'observed_at': timezone.now()})


class TheNewerReadingWinsTests(LostPassBase):
    """1 and 2: the owner patched, and something read the fixed version while the technology pass was lost."""

    def test_nmap_read_the_fixed_version(self):
        self.assertEqual(self.scan_now(sees(tech('Nginx', '1.18.0'))), OLD)
        self.port(product='nginx', version='1.27.0', source='nmap')
        for scan in (2, 3):
            self.assertEqual(self.scan_now(lost)[1], [], scan)

    def test_a_version_source_read_the_fixed_version(self):
        self.assertEqual(self.scan_now(sees(tech('Nginx', '1.18.0'))), OLD)
        self.source('1.27.0')
        for scan in (2, 3):
            self.assertEqual(self.scan_now(lost), NEW, scan)

    def test_the_old_version_came_from_that_source(self):
        self.source('1.18.0')
        self.assertEqual(self.scan_now(sees()), OLD)
        self.source('1.27.0')
        for scan in (2, 3):
            self.assertEqual(self.scan_now(lost), NEW, scan)


class NothingStaysForEverTests(LostPassBase):
    """3, 4 and 5."""

    def test_a_version_read_long_ago(self):
        self.scan_now(sees(tech('Nginx', '1.18.0')))
        self.days_pass(20)
        self.assertEqual(self.scan_now(lost)[0], ['Nginx:1.18.0'])
        for _ in range(3):
            self.days_pass(60)
            self.assertEqual(self.scan_now(lost), ([], []))

    def test_a_closed_port(self):
        self.scan_now(sees())
        port = self.port(8443)
        self.assertEqual(self.scan_now(sees(tech('Nginx', '1.18.0', port=':8443'))), OLD)
        Port.objects.filter(pk=port.pk).update(state='closed')
        for stream in (lost, lost, lost, sees(), lost):
            row = self.scan_now(stream)
        self.assertEqual(row, ([], []))

    def test_a_closed_port_after_one_lost_pass(self):
        """The ports of the host are all closed, so nothing of its web server is left."""
        port = self.port(443)
        self.scan_now(sees(tech('Nginx', '1.18.0')))
        Port.objects.filter(pk=port.pk).update(state='closed')
        self.assertEqual(self.scan_now(lost), ([], []))

    def test_the_part_of_another_host_is_lost_each_time(self):
        self.addresses = {(HOST, IP), (OTHER, IP2)}
        IpAddress.objects.create(address=IP2, org=self.org)
        self.assertEqual(self.scan_now(sees(tech('Nginx', '1.18.0')), (HOST, OTHER)), OLD)

        def first_part(path, **kwargs):
            yield tech('Apache', '2.4.62')
            raise ScannerUnavailable('nuclei_light', 'the queue did not return a result in time')
        for _ in range(4):
            self.days_pass(7)
            row = self.scan_now(first_part, (HOST, OTHER))
        self.assertEqual(row, (['Apache:2.4.62'], []))

    def test_a_port_that_is_never_checked_to_the_end(self):
        """The main address was read to the end each time, without nginx."""
        self.scan_now(sees(tech('Nginx', '1.18.0')))
        self.port(8443)

        class Partly:
            unreached, not_checked = set(), [{'target': f'{HOST}:8443', 'reason': 'out of time'}]

            def __call__(self, path, **kwargs):
                return iter(())
        for _ in range(4):
            self.days_pass(7)
            row = self.scan_now(Partly())
        self.assertEqual(row, ([], []))


class WhatWasRightStaysRightTests(LostPassBase):
    def test_a_lost_pass_alone_takes_nothing(self):
        self.scan_now(sees(tech('Nginx', '1.18.0')))
        for _ in range(3):
            self.assertEqual(self.scan_now(lost), OLD)
        self.assertEqual(self.scan_now(sees()), ([], []))  # a pass that ran does

    def test_a_host_that_moved_keeps_nothing(self):
        self.scan_now(sees(tech('Nginx', '1.18.0')))
        self.addresses = {(HOST, IP2)}
        self.assertEqual(self.scan_now(lost), ([], []))

    def test_what_a_person_decided(self):
        for status in ('fixed', 'accepted_risk', 'false_positive', 'in_progress'):
            for model in (CVEMatch, Subdomain, ServiceRun):
                model.objects.all().delete()
            self.scan_now(sees(tech('Nginx', '1.18.0')))
            CVEMatch.objects.update(remediation_status=status, remediation_note='a person wrote this', remediation_updated_at=timezone.now())
            self.scan_now(lost)
            self.scan_now(lost)
            row = CVEMatch.objects.order_by('-subdomain_id').first()
            self.assertEqual((row.remediation_status, row.remediation_note), (status, 'a person wrote this'))


class TheLoginPageTests(LostPassBase):
    """3 and 6: a product only the weekly deep pass sees."""

    def setUp(self):
        super().setUp()
        self.scan_now(sees())
        row = Subdomain.objects.get(name=HOST)
        name = 'TeamCity Login Panel - Detect'
        line = {'host': HOST, 'template-id': 'teamcity-login-panel', 'matched-at': f'https://{HOST}/login.html', 'info': {'name': name, 'severity': 'info', 'tags': ['panel']}}
        index = {'teamcity-login-panel': {'name': name, 'vendor': 'jetbrains', 'product': 'teamcity', 'part': 'a'}}
        with mock.patch('cveFeed.nuclei_templates.panel_products', return_value=index):
            panels = panel_versions.Collector()
            panels.offer(line, row)
            panels.flush()
        Vulnerability.objects.create(name=name, template_id='teamcity-login-panel', severity=0, source='nuclei', open_status=True, subdomain=row, target_domain=self.domain,
                                     scan_history=row.scan_history, http_url=f'https://{HOST}/login.html', discovered_date=timezone.now())
        self.assertEqual(self.shows(row), PAGE)

    def test_passes_that_ran_do_not_look_for_it(self):
        for day in (5, 10, 15):
            self.days_pass(5)
            self.assertEqual(self.scan_now(sees()), PAGE, day)
        self.assertEqual(SubdomainTechnology.objects.filter(source=tech_links.PANEL).order_by('-subdomain_id').first().observed_at.date(), (timezone.now() - timedelta(days=15)).date())

    def test_it_ends_after_six_missed_rounds(self):
        for days, shown in ((5, PAGE), (5, PAGE), (30, PAGE), (5, ([], [])), (300, ([], []))):
            self.days_pass(days)
            self.assertEqual(self.scan_now(lost), shown, days)

    def test_the_host_moved_or_the_port_closed(self):
        port = self.port(443)
        self.assertEqual(self.scan_now(sees()), PAGE)
        Port.objects.filter(pk=port.pk).update(state='closed')
        self.assertEqual(self.scan_now(sees()), ([], []))
        Port.objects.filter(pk=port.pk).update(state='open')
        self.addresses = {(HOST, IP2)}
        self.assertEqual(self.scan_now(sees(tech('Apache', '2.4.62'))), (['Apache:2.4.62'], []))
