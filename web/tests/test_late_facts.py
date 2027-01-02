"""What is known of a host counts for the row that is current now, whichever scan stored it (``cveFeed.late_facts``)."""
import inspect
from datetime import timedelta
from types import SimpleNamespace

from django.core.cache import cache
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi import sentinel_adopt
from agentapi.models import SentinelTask
from cveFeed import correlation, discovery, kept_findings, late_facts, ledger, not_seen, nuclei_scan, panel_versions, tech_links, threat
from cveFeed import cve_decision as cd
from cveFeed.models import CVEDecision, CVEMatch, GeneratedTemplate, HostState, ProbeObservation
from cveFeed.tasks import correlate_cves
from cvengine.tasks import parse_nuclei_result, save_vulnerability
from dashboard.models import Org, Project
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, SubdomainTechnology, Technology, Vulnerability
from targetApp.models import Domain
from tests.test_cve_decision import DecisionBase

TEAMCITY = [{'vendor': 'JetBrains', 'product': 'TeamCity', 'ranges': [{'introduced': '0', 'fixed': '2026.1.2'}]}]
NAME, ADDRESS = 'ci.example.com', '192.0.2.10'


def panel(host=NAME):
    return {'template-id': 'teamcity-login-panel', 'template': 'teamcity-login-panel', 'template-url': [], 'host': f'https://{host}', 'matched-at': f'https://{host}/login.html',
            'type': 'http', 'matcher-name': '', 'extracted-results': [], 'request': 'GET /login.html HTTP/1.1', 'response': 'HTTP/1.1 200 OK\r\n\r\n<title>Log in to TeamCity</title>',
            'info': {'name': 'TeamCity Login Panel - Detect', 'severity': 'info', 'description': '', 'reference': [], 'classification': {}, 'remediation': '',
                     'tags': ['panel', 'teamcity', 'jetbrains', 'detect', 'discovery'], 'metadata': {'vendor': 'jetbrains', 'product': 'teamcity'}}}


class LateBase(DecisionBase):
    """The day it was found, on a clock that reads 08:53 now: scan A ran from 08:23 to 08:29, scan B from 08:31 to 08:36, and the deep pass of A answered at 08:38."""

    def setUp(self):
        super().setUp()
        cache.clear()
        correlation._INDEX_CACHE.update(key=None, value=None)
        self.now = timezone.now()
        self.kev = [self.new(9800 + n, affected=TEAMCITY, kev=True, cvss=9.8, title='TeamCity flaw', published_at=self.now - timedelta(days=20)) for n in range(5)]
        ScanHistory.objects.all().delete()
        self.address = IpAddress.objects.create(address=ADDRESS)
        self.address.ports.add(Port.objects.create(number=443, service_name='https', state='open', protocol='tcp'))

    def at(self, clock):
        hours, minutes = clock.split(':')
        return self.now - timedelta(minutes=(8 * 60 + 53) - (int(hours) * 60 + int(minutes)))

    def scan_at(self, start, stop=None, domain=None, name=NAME, address=None, days=0):
        began = self.at(start) - timedelta(days=days)
        scan = ScanHistory.objects.create(domain=domain or self.domain, scan_type=self.engine, start_scan_date=began, scan_status=2 if stop else 1, tasks=['host_pipeline'],
                                          stop_scan_date=self.at(stop) - timedelta(days=days) if stop else None)
        sub = Subdomain.objects.create(name=name, target_domain=domain or self.domain, scan_history=scan, discovered_date=began)
        sub.ip_addresses.add(address or self.address)
        return scan, sub

    def task(self, scan, finished, kind='nuclei_deep'):
        return SentinelTask.objects.create(project=scan.domain.project, kind=kind, status='done', scan=scan, target={'targets': [NAME]}, claimed_at=self.at(finished) - timedelta(minutes=3),
                                           finished_at=self.at(finished))

    def deep(self, sub):
        """What the stage does with the one line of the deep pass: the finding, the panel reading, the technology and the matches, all on ``sub``."""
        line = panel(sub.name)
        found, _new = save_vulnerability(target_domain=sub.target_domain, scan_history=sub.scan_history, subdomain=sub, http_url=line['matched-at'], **parse_nuclei_result(line))
        panels = panel_versions.Collector()
        panels.offer(line, sub)
        panels.flush()
        return found

    def found(self):
        """The decisions of the five known exploited CVEs, after one run."""
        cd.arrived([c.pk for c in self.kev])
        CVEDecision.objects.update(recheck_at=self.now)
        self.assertEqual(self.run_once(now=timezone.now())['failed'], 0)
        return [self.row(c) for c in self.kev]

    def techs(self, sub):
        return sorted(sub.technologies.values_list('name', flat=True))

    def again(self, sub):
        return late_facts.bring([Subdomain.objects.get(pk=sub.pk)])

    def open_on(self, sub):
        return CVEMatch.objects.filter(subdomain=sub).exclude(ai_verdict='not_affected').count()


class ALateResultTests(LateBase):
    def late(self, address=None):
        a, old = self.scan_at('08:23', '08:29')
        _b, new = self.scan_at('08:31', '08:36', address=address)
        self.task(a, '08:38')
        return old, new, self.deep(old)

    def test_the_day_it_was_found(self):
        old, new, finding = self.late()
        self.assertEqual((self.techs(old), self.techs(new), self.open_on(old), self.open_on(new)), (['TeamCity'], [], 5, 0))
        for row in self.found():
            self.assertEqual((row.outcome, row.hosts, row.unknown), (cd.READ_QUEUED, 1, 1))  # the version is read for it now
        self.assertEqual(len(self.sent), 1)
        finding.refresh_from_db()
        self.assertEqual((self.techs(new), self.open_on(new), finding.subdomain_id, finding.scan_history_id), (['TeamCity'], 5, new.pk, new.scan_history_id))
        self.assertEqual(Vulnerability.objects.count(), 1)
        link, was = SubdomainTechnology.objects.get(subdomain=new), SubdomainTechnology.objects.get(subdomain=old)
        self.assertEqual((link.source, link.cpe, link.observed_at), (was.source, was.cpe, was.observed_at))
        before = CVEMatch.objects.count(), SubdomainTechnology.objects.count()
        self.assertEqual(late_facts.sweep(), 0)  # once
        self.assertEqual((CVEMatch.objects.count(), SubdomainTechnology.objects.count()), before)

    def test_a_decision_made_before_it_came_and_the_draft_that_waits_are_due(self):
        a, old = self.scan_at('08:23', '08:29')
        self.scan_at('08:31', '08:36')
        self.assertEqual({r.outcome for r in self.found()}, {cd.NOT_PRESENT})
        CVEDecision.objects.update(recheck_at=timezone.now() + timedelta(days=1))
        draft = GeneratedTemplate.objects.create(cve_entry=self.kev[0], yaml='id: x', status='draft', validation_next_at=timezone.now() + timedelta(minutes=25),
                                                 validation_reason='waiting: no host here runs the product this CVE names, so the check waits until one does')
        self.task(a, '08:38')
        self.deep(old)
        now = timezone.now()
        self.run_once(now=now)
        self.assertEqual({self.row(c).outcome for c in self.kev}, {cd.READ_QUEUED})
        draft.refresh_from_db()
        self.assertEqual(draft.validation_next_at, now)

    def test_it_comes_while_the_newer_scan_still_runs(self):
        """Before its hosts are matched, and after: the row has it when its scan ends at the latest."""
        a, old = self.scan_at('08:23', '08:29')
        b, new = self.scan_at('08:31')
        self.task(a, '08:38')
        self.deep(old)
        self.assertEqual(late_facts.sweep(), 0)  # a running scan is not touched
        self.assertEqual(late_facts.for_scan(b), 1)
        self.assertEqual((self.techs(new), self.open_on(new)), (['TeamCity'], 0))  # its own matching follows
        SubdomainTechnology.objects.filter(subdomain=new).delete()
        ScanHistory.objects.filter(pk=b.pk).update(scan_status=2, stop_scan_date=self.at('08:40'))
        self.assertEqual(late_facts.for_scan(b, match=True), 1)
        self.assertEqual((self.techs(new), self.open_on(new)), (['TeamCity'], 5))

    def test_a_host_that_moved_gets_nothing_from_the_old_address(self):
        """No product and no match. Nobody has read the new address, so the decision does not know what runs there."""
        _old, new, _finding = self.late(address=IpAddress.objects.create(address='192.0.2.99'))
        for row in self.found():
            self.assertEqual((row.hosts, row.affected, row.unknown, row.fact['key']), (1, 0, 1, 'still_runs'))
        self.assertEqual((self.techs(new), self.open_on(new)), ([], 0))

    def test_a_port_that_is_closed_now_gives_nothing(self):
        _old, new, _finding = self.late()
        self.address.ports.update(state='closed')
        self.assertEqual(self.again(new), {})

    def test_another_organization_gets_nothing(self):
        org = Org.objects.create(name='Foreign', slug='foreign')
        theirs = Project.objects.create(name='Foreign', slug='foreign', org=org, insert_date=self.now)
        domain = Domain.objects.create(name='example.com', project=theirs, insert_date=self.now)
        _b, foreign = self.scan_at('08:31', '08:36', domain=domain, address=IpAddress.objects.create(address=ADDRESS, org=org))
        _old, new, _finding = self.late()
        self.assertEqual({r.outcome for r in self.found()}, {cd.READ_QUEUED})
        self.assertEqual({self.row(c, theirs).outcome for c in self.kev}, {cd.NOT_PRESENT})
        self.assertEqual((self.techs(foreign), self.open_on(foreign), self.techs(new)), ([], 0, ['TeamCity']))

    def test_what_a_person_closed_stays_closed(self):
        old, new, finding = self.late()
        CVEMatch.objects.filter(subdomain=old, cve_entry=self.kev[0]).update(remediation_status='false_positive', remediation_note='not ours')
        late_facts.sweep()
        self.assertEqual(CVEMatch.objects.get(subdomain=new, cve_entry=self.kev[0]).remediation_status, 'false_positive')
        SubdomainTechnology.objects.filter(subdomain=new).delete()
        Vulnerability.objects.filter(pk=finding.pk).update(remediation_status='false_positive')
        self.assertEqual(self.again(new), {})  # a finding somebody dismissed is no reading of the product

    def test_an_archived_host_gets_nothing(self):
        self.late()
        HostState.objects.update_or_create(project=self.project, host=NAME, defaults={'archived_at': self.now, 'domain': self.domain})
        self.assertEqual(late_facts.sweep(), 0)
        self.assertEqual({r.outcome for r in self.found()}, {cd.NOT_PRESENT})

    def test_a_product_the_current_row_names_is_not_overwritten(self):
        _old, new, _finding = self.late()
        tech_links.link_host(new, [Technology.objects.create(name='TeamCity:2026.1.3')], tech_links.VERSION_SOURCE)
        self.assertEqual(self.again(new), {})
        self.assertEqual({r.outcome for r in self.found()}, {cd.NOT_AFFECTED})

    def test_no_alert_is_sent_twice(self):
        old, new, _finding = self.late()
        CVEMatch.objects.filter(subdomain=old).update(fire_notified_at=self.now, fire_notified_rule=threat.heat_signature())
        late_facts.sweep()
        self.assertEqual(CVEMatch.objects.filter(subdomain=new, fire_notified_at__isnull=False).count(), 5)


class TheNextScanTests(LateBase):
    """Only the weekly pass sees the login page, and an ordinary scan runs the light pass again."""

    def next_day(self):
        a, old = self.scan_at('08:23', '08:29', days=1)
        self.deep(old)
        ledger.record(nuclei_scan.LIGHT_SERVICE, [NAME], self.project.pk, a)
        b, new = self.scan_at('08:31')
        ledger.record(nuclei_scan.LIGHT_SERVICE, [NAME], self.project.pk, b)  # it ran again and names no TeamCity: no template of it does
        return old, b, new

    def finish(self, scan):
        """The end of the pipeline, in its order."""
        late_facts.for_scan(scan)
        correlate_cves(scan_history_id=scan.pk)
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=2, stop_scan_date=self.at('08:36'))
        scan.refresh_from_db()
        kept_findings.carry(scan)
        late_facts.for_scan(scan, match=True)

    def test_what_only_the_weekly_pass_sees_stays_on_the_host(self):
        old, b, new = self.next_day()
        self.finish(b)
        self.assertEqual((self.techs(new), self.open_on(new)), (['TeamCity'], 5))
        self.assertEqual({r.outcome for r in self.found()}, {cd.READ_QUEUED})
        self.assertFalse(CVEMatch.objects.filter(subdomain=old, resolved_in_host__isnull=False).exists())

    def test_the_pipeline_asks_before_it_matches_and_when_it_ends(self):
        source = inspect.getsource(discovery)
        self.assertLess(source.index('late_facts.for_scan(scan)'), source.index('result = correlate_cves('))
        self.assertLess(source.index('kept_findings.carry(scan)'), source.index('late_facts.for_scan(scan, match=True)'))

    def test_a_later_weekly_pass_that_does_not_see_it_ends_it(self):
        _old, b, new = self.next_day()
        not_seen.mark(Vulnerability.objects.values_list('pk', flat=True))
        self.finish(b)
        self.assertEqual((self.techs(new), self.open_on(new)), ([], 0))
        self.assertEqual({r.outcome for r in self.found()}, {cd.NOT_PRESENT})  # it was looked for and is gone

    def test_a_technology_of_the_light_pass_ends_when_that_pass_does_not_see_it(self):
        _a, old = self.scan_at('08:23', '08:29', days=1)
        tech_links.link_host(old, [Technology.objects.create(name='Jenkins')], tech_links.NUCLEI, now=self.now - timedelta(days=1))
        b, new = self.scan_at('08:31')
        self.assertEqual(self.again(new), {new.pk: ['Jenkins']})  # nobody asked again
        for status, brought in (('failed', {new.pk: ['Jenkins']}), ('done', {}), ('failed', {})):  # a pass that did not reach the host is no answer, and takes none back
            SubdomainTechnology.objects.filter(subdomain=new).delete()
            ledger.record(nuclei_scan.LIGHT_SERVICE, [NAME], self.project.pk, b, status)
            self.assertEqual(self.again(new), brought, status)

    def test_a_product_has_no_age_and_outlives_the_row_it_was_stored_on(self):
        """It is gone when its check looked again, not when time went by. The kept reading is enough when the older scan was deleted."""
        old, _b, new = self.next_day()
        ProbeObservation.objects.update(observed_at=self.now - timedelta(days=40))
        Vulnerability.objects.update(subdomain=new, scan_history=new.scan_history)
        old.scan_history.delete()
        self.assertEqual(self.again(new), {new.pk: ['TeamCity']})
        link = SubdomainTechnology.objects.get(subdomain=new)
        self.assertEqual((link.source, link.observed_at, 'teamcity' in link.cpe), (tech_links.PANEL, self.now - timedelta(days=40), True))

    def test_a_version_read_too_long_ago_is_not_known_and_never_absent(self):
        _a, old = self.scan_at('08:23', '08:29', days=40)
        tech_links.link_host(old, [Technology.objects.create(name='TeamCity:2025.11')], tech_links.NUCLEI, now=self.now - timedelta(days=40))
        ScanHistory.objects.filter(pk=old.scan_history_id).update(stop_scan_date=self.now)  # matched while it was fresh
        late_facts._match([old])
        self.assertEqual(self.open_on(old), 5)
        b, new = self.scan_at('08:31')
        self.finish(b)
        self.assertEqual((self.techs(new), self.open_on(new)), ([], 0))
        for row in self.found():
            self.assertEqual((row.hosts, row.affected, row.not_affected, row.unknown, row.fact['key']), (1, 0, 0, 1, 'still_runs'))
            self.assertIn('whether the host still runs TeamCity 2025.11', row.summary)
            self.assertNotIn('No current host', row.summary)
        self.assertEqual(self.sent, [])


class TheDecisionTests(LateBase):
    """An open match on an older row, without the technology or the task that made it."""

    def standing(self, **kw):
        _a, old = self.scan_at('08:23', '08:29', days=1)
        self.scan_at('08:31', '08:36')
        match = CVEMatch.objects.create(**{'cve_entry': self.kev[0], 'subdomain': old, 'scan_history': old.scan_history, 'source': 'product', 'matched_product': 'TeamCity', 'confidence': 0.4,
                                           'evidence': {'source': 'tech', 'seen_source': 'tech', 'source_id': 0}, **kw})
        return old, match

    def outcome(self):
        return cd.evaluate(self.kev[0], self.project.pk)

    def test_it_is_never_absent(self):
        self.standing()
        found = self.outcome()
        self.assertEqual((found['hosts'], found['unknown'], found['fact']['key']), (1, 1, 'still_runs'))

    def test_a_closed_one_says_nothing(self):
        _old, match = self.standing()
        for change in ({'ai_verdict': 'not_affected'}, {'remediation_status': 'fixed'}, {'remediation_status': 'false_positive'}, {'distro_status': 'patched'}):
            CVEMatch.objects.filter(pk=match.pk).update(**change)
            self.assertEqual(self.outcome()['outcome'], cd.NOT_PRESENT, change)
            CVEMatch.objects.filter(pk=match.pk).update(ai_verdict='', remediation_status='open')

    def test_a_port_that_names_something_else_now_has_answered(self):
        self.standing(source='port', evidence={'source': 'port', 'ip': ADDRESS, 'port': 443})
        self.assertEqual(self.outcome()['unknown'], 1)  # the port names nothing
        self.address.ports.update(product='Apache httpd')
        self.assertEqual(self.outcome()['outcome'], cd.NOT_PRESENT)

    def test_the_number_of_statements_does_not_follow_the_hosts(self):
        tech, costs = Technology.objects.create(name='Jenkins'), []
        for start, count in ((1, 1), (100, 60)):
            ids = []
            for n in range(start, start + count):
                ip = IpAddress.objects.create(address=f'198.51.100.{n}')
                _a, old = self.scan_at('08:23', '08:29', name=f'h{n}.example.com', address=ip)
                _b, new = self.scan_at('08:31', '08:36', name=f'h{n}.example.com', address=ip)
                tech_links.link_host(old, [tech], tech_links.NUCLEI)
                ids.append(new.pk)
            rows = list(Subdomain.objects.filter(pk__in=ids).select_related('target_domain').prefetch_related('technologies', 'ip_addresses__ports'))
            with CaptureQueriesContext(connection) as seen:
                self.assertEqual(len(late_facts.bring(rows)), count)
            costs.append(len(seen))
        self.assertEqual(costs[0], costs[1])


class AHeldResultTests(LateBase):
    """A result a Sentinel held: older than what was read since, it replaces nothing."""

    def adopt(self, kind, findings, scan, claimed):
        task = SentinelTask.objects.create(project=self.project, kind=kind, status='done', scan=scan, target={'targets': [NAME], 'addresses': [ADDRESS]}, claimed_at=claimed, finished_at=self.now)
        out = sentinel_adopt.adopt(task, {'findings': findings})
        self.assertTrue(out['adopted'], out)

    def light(self, matcher, **kw):
        return [{'template_id': 'tech-detect', 'name': 'Wappalyzer Technology Detection', 'severity': 'info', 'host': NAME, 'matched_at': f'https://{NAME}/', 'matcher_name': matcher,
                 'tags': ['tech'], **kw}]

    def test_a_technology_carries_the_time_it_was_read(self):
        a, old = self.scan_at('08:23', '08:29')
        b, new = self.scan_at('08:31', '08:36')
        ledger.record(nuclei_scan.LIGHT_SERVICE, [NAME], self.project.pk, b, at=self.at('08:35'))
        self.adopt('nuclei_light', self.light('jenkins'), a, self.at('08:25'))
        self.assertEqual(SubdomainTechnology.objects.get(subdomain=old).observed_at, self.at('08:25'))
        late_facts.sweep()
        self.assertEqual(self.techs(new), [])  # the light pass of the newer scan ran after it and did not see it

    def test_a_finding_a_later_pass_did_not_see_stays_so(self):
        a, old = self.scan_at('08:23', '08:29')
        finding, line = self.deep(old), panel()
        not_seen.mark([finding.pk])
        self.adopt('nuclei_deep', [{'template_id': line['template-id'], 'name': line['info']['name'], 'severity': 'info', 'host': line['host'], 'matched_at': line['matched-at'],
                                    'tags': line['info']['tags']}], a, self.at('08:20'))
        finding.refresh_from_db()
        self.assertIsNotNone(finding.not_seen_at)

    def test_ports_read_since_stand(self):
        a, _old = self.scan_at('08:23', '08:29')
        task = SimpleNamespace(claimed_at=self.at('08:25'), project_id=self.project.pk)
        for read, left in ((None, [ADDRESS]), ('08:20', [ADDRESS]), ('08:30', [])):
            if read:
                ledger.record('nmap-fast', [ADDRESS], self.project.pk, a, at=self.at(read))
            self.assertEqual(sentinel_adopt.not_read_since(task, 'nmap-fast', [ADDRESS]), left, read)

    def test_the_light_pass_stores_a_product_it_names_and_not_a_word_in_an_answer(self):
        """A hit whose matcher is the product gives the technology. The word in the answer of another hit gives none."""
        a, sub = self.scan_at('08:31', '08:36')
        self.adopt('nuclei_light', self.light('java', response='HTTP/1.1 401\r\nTeamCity-Node-Id: MAIN_SERVER'), a, self.at('08:33'))
        self.assertEqual(self.techs(sub), ['java'])
        self.adopt('nuclei_light', self.light('teamcity'), a, self.at('08:34'))
        self.assertEqual([t.lower() for t in self.techs(sub)], ['java', 'teamcity'])
