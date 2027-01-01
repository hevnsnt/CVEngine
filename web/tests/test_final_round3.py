"""The third recheck: what ends a finding, what the update marks, and what every page says of one that was not seen again (cveFeed.not_seen, cve_fixed)."""
import importlib
import os
from datetime import timedelta
from unittest import mock

from django.apps import apps
from django.contrib.auth.models import User
from django.core.cache import cache
from django.db import connection
from django.utils import timezone

from agentapi import report_scope, sentinel_broker, sentinel_dispatch
from agentapi import services as svc
from agentapi.services import Ctx
from cveFeed import cve_fixed, finding_lifecycle, kept_findings, ledger, not_seen, report_data, report_digest, situations, templategen, wpscan_scan
from cveFeed.models import CVEMatch
from startScan.models import Port, ScanHistory, Subdomain, Vulnerability
from targetApp.models import Domain
from tests.test_ai_asked_once import exchange
from tests.test_fd_stays import LINE, B
from tests.test_final_stays import HOST, template

STEP = 'cveFeed.migrations.0222_findings_already_off_the_page'


def ended(row):
    row.refresh_from_db()
    return row.tags.filter(name=not_seen.TAG).exists()


class VersionTests(B):
    """A finding of the check of one CVE ends by the version only when that version is certain."""

    def setUp(self):
        super().setUp()
        self.match(self.sub)
        templategen.record_outcomes(self.cve, [{'host': HOST, 'vulnerable': True, 'template_evidence': templategen.BEHAVIOR_EVIDENCE,
                                                'hit': {**exchange(HOST), 'template-id': 'lab-check'}}], project=self.project.pk, template_id='lab-check')
        self.row = Vulnerability.objects.get(source='nuclei-cve')

    def after(self, **port):
        Port.objects.update(**port)
        scan = self.next_scan()
        return self.at(self.row) == scan.pk, ended(self.row)

    def test_a_version_outside_the_range_ends_it_and_says_which(self):
        self.assertEqual(self.after(version='1.24.0', cpe='cpe:/a:nginx:nginx:1.24.0'), (False, True))
        note = not_seen.note_of(self.row)
        self.assertIn('1.24.0', note['why'])
        self.assertIn(f'outside the range {self.cve.cve_id} affects', note['why'])
        self.assertTrue(self.row.open_status)  # nothing is closed by it

    def test_what_is_not_certain_ends_nothing(self):
        later = (timezone.now() + timedelta(hours=1)).isoformat()
        for name, port in (('the same version', {}), ('still inside', {'version': '1.19.9'}), ('no version', {'version': '', 'cpe': ''}),
                           ('only a line', {'version': '1.20'}), ('another product', {'product': 'OpenResty', 'version': '1.24.0', 'cpe': ''}),
                           ('a guess from the port number', {'version': '1.24.0', 'extra': {'method': 'table'}}),
                           ('read before the finding', {'version': '1.24.0', 'extra': {'text_at': {'product': (timezone.now() - timedelta(days=3)).isoformat()}}})):
            with self.subTest(name):
                Port.objects.update(product='nginx', version='1.18.0', cpe='cpe:/a:nginx:nginx:1.18.0', extra={})
                self.assertEqual(self.after(**port), (True, False))
        self.assertEqual(self.after(product='nginx', version='1.24.0', extra={'text_at': {'product': later}}), (False, True))  # control

    def test_a_name_a_model_mapped_ends_nothing(self):
        for m in CVEMatch.objects.all():
            CVEMatch.objects.filter(pk=m.pk).update(evidence={**m.evidence, 'name_mapping': 'ai'})
        self.assertEqual(self.after(version='1.24.0'), (True, False))

    def test_one_of_two_addresses_still_old_ends_nothing(self):
        second = self.host('b.example.com', '1.18.0', '192.0.2.11').ip_addresses.get()
        self.sub.ip_addresses.add(second)
        Port.objects.filter(ipaddress__address='192.0.2.10').update(version='1.24.0') if hasattr(Port, 'ipaddress') else \
            self.sub.ip_addresses.get(address='192.0.2.10').ports.update(version='1.24.0')
        Vulnerability.objects.filter(pk=self.row.pk).update(ip_address='')
        scan = self.next_scan()
        self.assertEqual((self.at(self.row), ended(self.row)), (scan.pk, False))

    def test_an_error_of_the_check_ends_nothing(self):
        scan = self.next_scan()
        self.scan = scan
        self.match(scan.subdomain_set.get())
        templategen.record_outcomes(self.cve, [{'host': HOST, 'vulnerable': False, 'error': 'some requests got no answer'}], project=self.project.pk, template_id='lab-check')
        self.assertFalse(ended(self.row))

    def test_a_confirmation_of_the_current_scan_stands(self):
        templategen.record_outcomes(self.cve, [{'host': HOST, 'vulnerable': False}], project=self.project.pk, template_id='lab-check')
        self.assertFalse(ended(self.row))


class OlderSentinelTests(B):
    """A Sentinel that does not say which targets answered throughout."""

    def missed(self, **said):
        self.deep(self.scan, **{'answered': set(), **said})

    def test_the_first_miss_only_notes_it_and_a_second_full_pass_ends_it(self):
        row = self.found(template())
        self.missed()
        self.assertFalse(ended(row))
        self.assertEqual(not_seen.note_of(row), {'day': timezone.now().date().isoformat(), 'why': not_seen.ONCE})
        self.missed()  # the same hour: one outage, one miss
        self.assertFalse(ended(row))
        first = timezone.now() - timedelta(days=7)
        Vulnerability.objects.filter(pk=row.pk).update(not_seen_at=first)
        self.scan = self.next_scan()
        self.assertEqual(self.at(row), self.scan.pk)  # still on its host after the first miss
        self.missed()
        self.assertTrue(ended(row))
        self.assertEqual(not_seen.note_of(row), {'day': first.date().isoformat(), 'why': not_seen.AGAIN})

    def test_a_finding_that_is_seen_again_loses_the_first_miss(self):
        row = self.found(template(), matcher_name='', name='x')
        self.missed()
        self.assertIsNotNone(not_seen.note_of(Vulnerability.objects.get(pk=row.pk)))
        self.deep(self.scan, [{**LINE, 'template-id': row.template_id, 'matched-at': row.http_url}])
        row.refresh_from_db()
        self.assertIsNone(not_seen.note_of(row))

    def test_a_host_the_sentinel_names_as_cut_off_ends_and_notes_nothing(self):
        row = self.found(template())
        self.deep(self.scan, not_checked=[{'target': HOST, 'reason': 'the host stopped answering'}], answered=set())
        row.refresh_from_db()
        self.assertEqual((ended(row), row.not_seen_at), (False, None))

    def test_a_callback_template_ends_only_when_callbacks_were_on(self):
        runs = not_seen.asked(None, None, True)
        own = next(i for i, (path, tags) in sorted(runs.items()) if tags & not_seen.CALLBACK and path.startswith('http/'))
        row = self.found(own)
        self.deep(self.scan, callbacks=set())
        row.refresh_from_db()
        self.assertEqual((ended(row), row.not_seen_at), (False, None))
        self.deep(self.scan)
        self.assertTrue(ended(row))

    def test_what_the_sentinel_says_reaches_the_pass(self):
        cleaned = sentinel_broker._clean_nuclei_result({'findings': [], 'answered': [HOST.upper(), 5, ''], 'callbacks': True})
        self.assertEqual((cleaned['answered'], cleaned['callbacks']), ([HOST], True))
        old = sentinel_broker._clean_nuclei_result({'findings': [], 'callbacks': 'yes'})
        self.assertFalse({'answered', 'callbacks'} & set(old))
        for data, want in ((cleaned, ({HOST}, {HOST, 'b.example.com'})), (old, (set(), set()))):
            said = mock.Mock()
            sentinel_dispatch._begin(said)
            sentinel_dispatch._said_of(said, data, [HOST, 'b.example.com'])
            self.assertEqual((said.answered, said.callbacks), want)


class UpdateTests(B):
    def mark(self):
        importlib.import_module(STEP).mark(apps, mock.Mock(connection=connection))

    def day_two(self):
        """The rows each host page shows, over every target."""
        from cveFeed.correlation import latest_scan_q
        return set(Vulnerability.objects.filter(latest_scan_q('subdomain__'), open_status=True).values_list('pk', flat=True))

    def test_nothing_on_a_page_goes_and_nothing_that_was_gone_comes_back(self):
        """Every source, two targets that hold the same host, and a target of its own; then the next scan of each."""
        sources = {'nuclei': template(), 'nuclei-cve': 'lab-check', 'db_exposure': 'db-exposure-redis', 'wpscan': 'wpscan:config_backup'}
        port = Port.objects.create(number=6379, service_name='redis', state='open', protocol='tcp')
        self.sub.ip_addresses.get().ports.add(port)

        def one_of_each(name, scan):
            return [self.found(own, source=source, name=f'CVE-2026-1111: {name}', scan=scan, target_domain=scan.domain,
                               url='redis://192.0.2.10:6379' if source == 'db_exposure' else f'https://www.example.com/{name}') for source, own in sources.items()]
        gone = one_of_each('gone', self.scan)
        newest, _sub = self.later()
        ledger.record(wpscan_scan.SERVICE, [HOST], self.project.pk, newest)
        shown = one_of_each('shown', newest)
        second = Domain.objects.create(name=HOST, project=self.project, insert_date=timezone.now())
        other = ScanHistory.objects.create(domain=second, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        copy = Subdomain.objects.create(name=HOST, target_domain=second, scan_history=other, discovered_date=timezone.now())
        copy.ip_addresses.set(self.sub.ip_addresses.all())
        shown.append(self.found(template(), name='second target', scan=other, target_domain=second, url='https://www.example.com/second'))
        before = self.day_two()
        self.assertEqual(before, {r.pk for r in shown}, 'control')
        self.mark()
        self.assertEqual({r.pk for r in (*gone, *shown) if ended(r)}, {r.pk for r in gone})
        for row in gone:
            self.assertEqual(not_seen.note_of(row)['day'], newest.start_scan_date.date().isoformat())
        for _scan in range(2):
            self.next_scan()
            self.assertEqual(self.day_two(), before)
        importlib.import_module(STEP).unmark(apps, mock.Mock(connection=connection))
        self.assertFalse(Vulnerability.objects.filter(not_seen_at__isnull=False).exists() or Vulnerability.objects.filter(not_seen.q()).exists())

    def test_held_templates_and_what_a_person_works_on_are_not_marked(self):
        held, runs = self.found(template(held=True)), self.found(template())
        status = self.found('a', remediation_status='accepted_risk')
        mine = self.found('b', assignee=self.root)
        self.later()
        self.mark()
        self.assertEqual([ended(r) for r in (held, runs, status, mine)], [False, True, False, False])

    def test_a_wordpress_finding_no_later_wordpress_scan_could_report_is_not_marked(self):
        row = self.found('wpscan:config_backup', source='wpscan')
        ledger.record(wpscan_scan.SERVICE, [HOST], self.project.pk, self.scan)
        self.later()
        self.mark()
        self.assertFalse(ended(row))


class PlaceTests(B):
    def test_a_finding_of_a_newer_scan_keeps_its_place_and_gets_the_new_evidence(self):
        row = self.found('a-flaw')
        old = self.scan
        new = self.next_scan()
        self.assertEqual(self.at(row), new.pk, 'control')
        lookup = {'target_domain': self.domain, 'scan_history': old, 'subdomain': old.subdomain_set.get(), 'endpoint': None}
        self.assertTrue(finding_lifecycle.move_onto(row, lookup, {'response': 'newer answer'}))
        self.assertEqual((self.at(row), row.subdomain.scan_history_id, row.response), (new.pk, new.pk, 'newer answer'))

    def test_the_rows_of_one_host_move_in_few_statements(self):
        hosts = [Subdomain.objects.create(name=f'h{n}.example.com', target_domain=self.domain, scan_history=self.scan, discovered_date=timezone.now()) for n in range(20)]
        for n in range(200):  # spread over the hosts, as a real table holds them
            Vulnerability.objects.create(source='nuclei', template_id=f't{n}', name='x', severity=3, open_status=True, target_domain=self.domain, scan_history=self.scan,
                                         subdomain=hosts[n % 20], discovered_date=timezone.now(), http_url=f'https://h{n % 20}.example.com/{n}')
        scan = self.begin()
        for host in hosts:
            Subdomain.objects.create(name=host.name, target_domain=self.domain, scan_history=scan, discovered_date=timezone.now())
        from django.test.utils import CaptureQueriesContext
        with CaptureQueriesContext(connection) as queries:
            self.end(scan)
        self.assertEqual(Vulnerability.objects.filter(scan_history=scan).count(), 200)
        moves = [q for q in queries.captured_queries if q['sql'].startswith('UPDATE "startScan_vulnerability"')]
        self.assertLessEqual(len(moves), 21)


class DatabaseTests(B):
    def kept(self, label, **port):
        row = self.found(f'db-exposure-{label}', source='db_exposure', url=f'{label}://192.0.2.10:7000')
        mine = Port.objects.create(number=7000, state='open', protocol='tcp', **port)
        self.sub.ip_addresses.get().ports.add(mine)
        sub = Subdomain.objects.get(pk=self.sub.pk)
        try:
            return kept_findings._there(row, sub)
        finally:
            row.delete()
            mine.delete()

    def test_only_a_probe_that_names_another_service_ends_it(self):
        probed, old = {'method': 'probed'}, (timezone.now() - timedelta(days=2)).isoformat()
        for want, label, port in ((False, 'redis', {'service_name': 'http', 'product': 'nginx', 'extra': probed}),
                                  (True, 'redis', {'service_name': 'http', 'product': 'nginx', 'extra': {'method': 'table'}}),
                                  (True, 'redis', {'service_name': 'unknown', 'extra': probed}),
                                  (True, 'redis', {'service_name': 'redis', 'product': 'Redis key-value store', 'extra': probed}),
                                  (True, 'mysql', {'service_name': 'mysql', 'product': 'MariaDB', 'extra': probed}),
                                  (True, 'elasticsearch', {'service_name': 'http', 'product': 'nginx', 'extra': probed}),
                                  (False, 'elasticsearch', {'service_name': 'ssh', 'product': 'OpenSSH', 'extra': probed}),
                                  (True, 'redis', {'service_name': 'http', 'product': 'nginx', 'extra': {**probed, 'text_at': {'product': old}}})):
            with self.subTest(label=label, **port):
                self.assertEqual(self.kept(label, **port), want)


class EveryPageSaysItTests(B):
    def test_the_list_the_page_of_the_finding_situations_the_email_and_the_report_say_the_day(self):
        row = self.found(template(), severity=4, name='Lab flaw')
        self.deep(self.scan)
        self.next_scan()
        cache.clear()
        ctx, day = Ctx(user=self.root), timezone.now().date().isoformat()
        words, note = f'not seen again on {day}', {'day': day, 'why': not_seen.AGAIN}
        self.assertEqual(self.shown(), 0)
        listed = svc.list_findings(ctx, self.project.slug, {'type': 'scanner'})['results']
        self.assertEqual([(r['not_seen'], words in r['note']) for r in listed], [(note, True)])  # not hidden
        self.assertEqual(svc.finding_detail(ctx, self.project.slug, 'vulnerability', row.pk)['not_seen'], note)
        self.assertEqual([v['not_seen'] for v in svc.list_vulnerabilities(ctx, self.project.slug, {})['results']], [note])
        place = situations.listing([self.project.pk])['results'][0]
        self.assertEqual([f['not_seen'] for f in place['findings']], [note])
        now = timezone.now() + timedelta(minutes=5)
        digest = report_digest.build(report_scope.resolve(ctx, project=self.project.slug), now - timedelta(days=7), now, 'weekly', now)
        self.assertEqual([t['not_seen'] for t in digest['top_findings']], [note])
        row.refresh_from_db()
        self.assertIn(words, report_data._vulnerability_entry(row, 'fire')['subtitle'])

    def test_the_sentences_of_situations_and_of_the_email_name_the_day(self):
        item = {'kind': 'vulnerability', 'id': 1, 'title': 'Lab flaw', 'tier': situations.PROVEN, 'not_seen': {'day': '2026-12-30', 'why': 'x'}}
        n = {tier: 0 for tier in (situations.PROVEN, situations.LIKELY, situations.HYGIENE, situations.EXPOSURE, situations.MINOR)}
        self.assertEqual(situations._headline(situations.PROVEN, [item], {**n, situations.PROVEN: 1}), 'Proven: Lab flaw (not seen again on 2026-12-30)')
        from cveFeed import report_brief
        entry = {'lead': {**item, 'cls': 'confirmed', 'what': 'finding'}, 'cls': 'confirmed', 'cves': [], 'members': [item]}
        with mock.patch.object(report_brief, '_sure', return_value=('Confirmed', 'Confirmed')), mock.patch.object(report_brief, '_host_of', return_value=HOST), \
                mock.patch.object(report_brief, '_link', return_value=''):
            self.assertIn('(not seen again on 2026-12-30).', report_brief._describe(entry, {}, '', 'p', 'P', {}, {})['what'])


assert os and User and cve_fixed
