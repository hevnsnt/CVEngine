"""Recheck 3, part 1 (d917821f): migration 0222, and OpenVAS findings that can stay open for ever. Every test states the rule; a failing one is a defect."""
import importlib
import threading
import time
from unittest import mock

from cvengine_scanner import template_index
from django.apps import apps
from django.db import connection, connections, transaction
from django.test import TransactionTestCase
from django.utils import timezone

from cveFeed import held_templates, kept_findings, not_seen, openvas_scan, safe_tools
from cveFeed.correlation import latest_scan_q
from cveFeed.models import ProbeObservation
from startScan.models import EngineType, ScanHistory, Subdomain, Vulnerability
from targetApp.models import Domain
from tests.test_final_openvas import ITEM
from tests.test_final_stays import Base, template
from tests.test_reviewer_queue_scale import copies

STEP = importlib.import_module('cveFeed.migrations.0222_findings_already_off_the_page')


class Editor:
    connection = connection


def marked(row):
    return row.tags.filter(name=not_seen.TAG).exists()


class MigrationTests(Base):
    def on_a_page(self, row):
        return Vulnerability.objects.filter(pk=row.pk).filter(latest_scan_q('subdomain__')).exists()

    def test_a_finding_that_is_on_a_page_is_not_marked(self):
        """Two targets of one project hold the same host name: example.com, and www.example.com by itself."""
        row = self.found('no-such-template')
        other = Domain.objects.create(name='www.example.com', project=self.project, insert_date=timezone.now())
        scan = ScanHistory.objects.create(domain=other, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        copy = Subdomain.objects.create(name='www.example.com', target_domain=other, scan_history=scan, discovered_date=timezone.now())
        copy.ip_addresses.set(self.sub.ip_addresses.all())
        self.assertTrue(self.on_a_page(row))  # control: the definition of every list and count
        STEP.mark(apps, Editor)
        print('FR3 on a page and marked:', marked(row))
        self.assertFalse(marked(row))

    def test_a_finding_of_a_held_template_is_not_marked_as_looked_for(self):
        """Its check does not run any more, so its silence is no answer and nothing can take the mark off again."""
        held, runs = self.found(template(held=True)), self.found(template())
        self.later()
        STEP.mark(apps, Editor)
        last = self.begin()
        self.end(last)
        print('FR3 held template: marked', marked(held), 'follows the host', self.at(held) == last.pk, '| one that runs: marked', marked(runs))
        self.assertTrue(marked(runs))  # control
        self.assertFalse(marked(held))

    def test_a_finding_a_person_works_on_is_not_marked(self):
        row = self.found('no-such-template', remediation_status='in_progress')
        self.later()
        STEP.mark(apps, Editor)
        print('FR3 in progress: marked', marked(row))
        self.assertFalse(marked(row))

    def test_running_and_failed_scans_do_not_count(self):
        row = self.found('no-such-template')
        for status in (1, 0, 3, -1):
            scan, _sub = self.later()
            ScanHistory.objects.filter(pk=scan.pk).update(scan_status=status)
        STEP.mark(apps, Editor)
        self.assertFalse(marked(row))


class StaysOpenTests(Base):
    def scans(self, item, n=3):
        ProbeObservation.objects.all().delete()
        openvas_scan.record_observations(self.project.pk, self.domain.pk, self.sub.name, [item], True)
        target = {'excluded_families': openvas_scan.excluded_families(), **safe_tools.task_options('openvas')}
        for _n in range(n):  # complete scans after the flaw was fixed
            openvas_scan.record_observations(self.project.pk, self.domain.pk, self.sub.name, [], True, target=target)
        return ProbeObservation.objects.get(host=self.sub.name)

    def test_a_fixed_package_finding_closes_on_a_host_with_an_snmp_agent(self):
        """A package check of a signed-in scan reads the package list over SSH: SNMP has no part in it. It ran, and did not find the package any more."""
        item = {**ITEM, 'port': 'general/tcp', 'port_number': 0, 'family': 'Debian Local Security Checks', 'qod': 97, 'qod_type': 'package'}
        self.assertEqual(self.scans(item).outcome, 'absent')  # control: no SNMP agent
        self.sub.ip_addresses.get().ports.create(number=161, protocol='udp', state='open')
        got = self.scans(item)
        print('FR3 package finding, SNMP agent on the host:', got.outcome, openvas_scan.needs(got.evidence))
        self.assertEqual(got.outcome, 'absent')

    def test_what_a_silent_test_found_stays_and_says_why(self):
        got = self.scans({**ITEM, 'oid': '1.3.6.1.4.1.25623.1.0.155797', 'port': '5432/tcp', 'port_number': 5432, 'family': 'Databases'}, 10)
        print('FR3 silent after 10 complete scans:', got.outcome, openvas_scan.needs(got.evidence))
        with mock.patch.dict('os.environ', {safe_tools.OPENVAS: '1'}):
            self.assertEqual(self.scans({**ITEM, 'oid': '1.3.6.1.4.1.25623.1.0.155797', 'port': '5432/tcp', 'port_number': 5432, 'family': 'Databases'}).outcome, 'absent')
        self.assertEqual(got.outcome, 'found')


class TimeTests(TransactionTestCase):
    def test_300k(self):
        from dashboard.models import Org, Project
        now, n, hosts, scans = timezone.now(), 300_000, 1000, 30
        project = Project.objects.create(name='T', slug='t', insert_date=now, org=Org.objects.create(name='T', slug='t'))
        domain = Domain.objects.create(name='example.com', project=project, insert_date=now)
        engine = EngineType.objects.create(engine_name='e', yaml_configuration='x: 1')
        first = ScanHistory.objects.create(domain=domain, scan_type=engine, start_scan_date=now, scan_status=2)
        ids = copies(ScanHistory, first, scans)
        sub = Subdomain.objects.create(name='h', target_domain=domain, scan_history=first, discovered_date=now)
        subs = copies(Subdomain, sub, hosts * scans, name=f"'h' || (i % {hosts}) || '.example.com'", scan_history_id=f'{min(ids)} + (i - 1) / {hosts}')
        vuln = Vulnerability.objects.create(source='nuclei', template_id='t', name='x', severity=1, open_status=True, target_domain=domain, scan_history=first, subdomain=sub,
                                            discovered_date=now, http_url='https://h/', description='d' * 300, response='r' * 2000)
        copies(Vulnerability, vuln, n, subdomain_id=f'{min(subs)} + (i - 1) % {hosts * scans}', scan_history_id=f'{min(ids)} + ((i - 1) % {hosts * scans}) / {hosts}',
               http_url="'https://h/' || i")
        with connection.cursor() as c:
            c.execute('VACUUM ANALYZE')
        pk = Vulnerability.objects.order_by('id').values_list('pk', flat=True)[5]
        out = {}

        def other():
            time.sleep(0.4)
            try:
                with connections['default'].cursor() as c:
                    for name, text in (('change a finding', 'UPDATE "startScan_vulnerability" SET severity = 2 WHERE id = %s'), ('read', 'SELECT 1 FROM "startScan_vulnerability" WHERE id = %s'),
                                       ('tag', 'DELETE FROM "startScan_vulnerability_tags" WHERE vulnerability_id = %s AND vulnerabilitytags_id = -1')):
                        t = time.monotonic()
                        c.execute(text, [pk])
                        out[name] = round(time.monotonic() - t, 2)
            finally:
                connections['default'].close()
        thread = threading.Thread(target=other)
        with transaction.atomic():
            started = time.monotonic()
            thread.start()
            STEP.mark(apps, Editor)
            took = time.monotonic() - started
            with connection.cursor() as c:
                c.execute("""SELECT r.relname, string_agg(DISTINCT l.mode, ',') FROM pg_locks l JOIN pg_class r ON r.oid = l.relation WHERE l.pid = pg_backend_pid()
                             AND r.relkind = 'r' AND r.relname LIKE 'startScan%' GROUP BY 1 ORDER BY 1""")
                locks = c.fetchall()
            thread.join(30)
        tagged = Vulnerability.objects.filter(not_seen.q()).count()
        print(f'FR3 0222 on {n} findings: {took:.1f}s, marked {tagged}, locks {locks}, beside it {out}', flush=True)
        scan = ScanHistory.objects.get(pk=max(ids))
        started = time.monotonic()
        kept_findings.carry(scan)
        print(f'FR3 end of a scan with them: {time.monotonic() - started:.1f}s', flush=True)
        started = time.monotonic()
        STEP.unmark(apps, Editor)
        print(f'FR3 back: {time.monotonic() - started:.1f}s', flush=True)
        self.assertEqual(tagged, n - n // scans + 1 - (1 if Subdomain.objects.filter(name='h').count() == 1 else 0))
        self.assertLess(took, 60)
