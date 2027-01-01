"""Final review B3: what the mark of migration 0222 costs, which old findings come back on the first day, what the report and the email say, and speed."""
import importlib
import time
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi import services as svc
from agentapi.services import Ctx
from cveFeed import held_templates, kept_findings, ledger, not_seen, nuclei_scan, triage, wpscan_scan
from cveFeed.models import CVEEntry, CVEMatch, Triage
from startScan.models import ScanHistory, Subdomain, Vulnerability
from tests.test_fb_kept import LOG
from tests.test_final_stays import HOST, stream, template
from tests.test_fd_stays import B as Shared

MIGRATION = 'cveFeed.migrations.0222_findings_already_off_the_page'


class B(Shared):
    def mark(self):
        return importlib.import_module(MIGRATION).mark(importlib.import_module('django.apps').apps, mock.Mock(connection=connection))


class VerdictTests(B):
    def test_the_mark_keeps_what_is_known_about_a_finding(self):
        row = self.found(template())
        load = lambda: triage.vulnerabilities(Vulnerability.objects.filter(pk=row.pk))
        (tri, _d), = triage.track(load())
        Triage.objects.filter(pk=tri.pk).update(status='triaged', classification='not_applicable', reason='r', validation_status='clean', validated_at=timezone.now())
        said = []
        for change in (lambda: not_seen.mark([row.pk]), lambda: not_seen.clear(row)):
            change()
            triage.track(load())
            tri.refresh_from_db()
            said.append((tri.status, tri.classification, tri.validation_status))
        print('FD-VERDICT', said, flush=True)
        self.assertEqual(said, [('triaged', 'not_applicable', 'clean')] * 2)


class FirstDayTests(B):
    def test_a_wordpress_finding_fixed_long_ago_does_not_come_back(self):
        """1.5.6.1 asked for the debug log in every WordPress scan. Fixed months ago: a later scan did not report it, the host page lost it, the row stayed open."""
        wpscan_scan.persist_report(self.scan, self.sub, 'https://www.example.com', LOG)
        row = Vulnerability.objects.get(template_id='wpscan:debug_log')
        later, sub = self.later()
        with mock.patch.object(kept_findings, 'carry', return_value=0):  # 1.5.6.1 moved nothing along: with today's code this setup would not be the old server's
            wpscan_scan.persist_report(later, sub, 'https://www.example.com', {'version': {'number': '6.5'}})
        ledger.record(wpscan_scan.SERVICE, [HOST], self.project.pk, later)
        row.refresh_from_db()
        self.assertEqual((row.open_status, self.shown()), (True, 0), 'control: off the page on the day before the update')
        self.mark()
        self.next_scan()
        row.refresh_from_db()
        print('FD-WP', self.shown(), (row.description or '')[:90], flush=True)
        self.assertEqual(self.shown(), 0)

    def test_two_targets_with_the_proposed_statement(self):
        from startScan.models import ScanHistory as Scans
        from targetApp.models import Domain
        row, gone = self.found('a-flaw'), None
        newest, sub = self.later()
        gone, row_on_page = row, self.found('b-flaw', scan=newest)
        second = Domain.objects.create(name=HOST, project=self.project, insert_date=timezone.now())
        other = Scans.objects.create(domain=second, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        copy = Subdomain.objects.create(name=HOST, target_domain=second, scan_history=other, discovered_date=timezone.now())
        copy.ip_addresses.set(self.sub.ip_addresses.all())
        self.mark()
        self.assertEqual((gone.tags.exists(), row_on_page.tags.exists()), (True, False))


class IgnoredTests(B):
    def test_count(self):
        runs = not_seen.asked(None, None, True)
        for tag in ('fuzz', 'local', 'privesc', 'txt-service', 'intrusive'):
            print('FD-IGNORED', tag, sum(tag in tags and path.startswith(not_seen.WEB_TYPES) for path, tags in runs.values()), flush=True)


class SpeedTests(B):
    def timed(self, name, work):
        cache.clear()
        started = time.monotonic()
        with CaptureQueriesContext(connection) as queries:
            out = work()
        slowest = max(queries.captured_queries, key=lambda q: float(q['time']), default={'time': 0, 'sql': ''})
        print('FD-SPEED', name, round(time.monotonic() - started, 2), 's', len(queries), 'statements, slowest', slowest['time'], slowest['sql'][:130].replace('\n', ' '), flush=True)
        return out

    def test_5000_nuclei_findings_on_one_host_and_300000_matches(self):
        now = timezone.now()
        cve = CVEEntry.objects.create(cve_id='CVE-2099-9999', cvss=5.0, title='t')
        kwargs = dict(cve_entry=cve, scan_history=self.scan, source='tech', matched_product='p', matched_version='1', confidence=0.5, evidence={'source': 'tech'})
        hosts = Subdomain.objects.bulk_create([Subdomain(name=f'h{n}.example.com', target_domain=self.domain, scan_history=self.scan, discovered_date=now) for n in range(1500)], batch_size=500)
        for start in range(200):
            CVEMatch.objects.bulk_create([CVEMatch(**{**kwargs, 'subdomain': h, 'matched_product': f'p{start}'}) for h in hosts], batch_size=1500)
        ids = [row['id'] for row in list(__import__('cvengine_scanner.template_index', fromlist=['load']).load()['templates'].values())[:5000]]
        Vulnerability.objects.bulk_create([Vulnerability(
            source='nuclei', template_id=i, name=f'n{n}', severity=3, open_status=True, target_domain=self.domain, scan_history=self.scan, subdomain=self.sub,
            http_url=f'https://www.example.com/{n}', description='x' * 500, response='y' * 3000, discovered_date=now) for n, i in enumerate(ids)], batch_size=500)
        # a filled server has fifty thousand more findings on its other hosts
        Vulnerability.objects.bulk_create([Vulnerability(
            source='nuclei', template_id=f't{n % 900}', name=f'o{n}', severity=2, open_status=True, target_domain=self.domain, scan_history=self.scan, subdomain=hosts[n % 1500],
            http_url=f'https://h/{n}', description='x', discovered_date=now) for n in range(50000)], batch_size=2000)
        with connection.cursor() as cursor:
            cursor.execute('ANALYZE')
        print('FD-SPEED filled', CVEMatch.objects.count(), 'matches', Vulnerability.objects.count(), 'findings', flush=True)
        scan = self.begin()
        self.timed('end of a one-host scan', lambda: self.end(scan))
        ctx = Ctx(user=self.root)
        self.timed('host page list, this host', lambda: svc.list_hosts(ctx, self.project.slug, {'q': HOST}))
        self.timed('what a weekly pass did not see', lambda: nuclei_scan._run_nuclei(scan.pk, stream(), targets=[HOST], service_override='nuclei-deep-target:x', force=True))
        scan = self.begin()
        self.timed('end of the scan after it', lambda: self.end(scan))
        full = self.begin()
        Subdomain.objects.bulk_create([Subdomain(name=h.name, target_domain=self.domain, scan_history=full, discovered_date=now) for h in hosts], batch_size=500)
        self.timed('end of a scan of 1500 hosts, 50000 findings', lambda: self.end(full))
        self.timed('migration 0222 on it', self.mark)
        self.timed('findings list', lambda: svc.list_findings(ctx, self.project.slug, {}))


assert held_templates and kept_findings and ScanHistory and User
