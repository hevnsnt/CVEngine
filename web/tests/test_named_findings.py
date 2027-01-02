"""A scanner finding that names a CVE, in the decision of the CVE and in the path of its hosts (``cveFeed.named_findings``)."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from cveFeed import cve_decision as cd
from cveFeed import proof
from cveFeed.models import AIJob, CVEDecision, CVEDecisionRead, CVEEntry, GeneratedTemplate
from dashboard.models import Org, Project
from startScan.models import CveId, IpAddress, Port, ScanHistory, Subdomain, Vulnerability
from targetApp.models import Domain
from tests.test_cve_decision import DecisionBase

WIDGET = [{'vendor': 'acme', 'product': 'Widget Server', 'ranges': [{'introduced': '0', 'fixed': '3.0'}]}]
PASSWD = {'request': 'GET /a/../../etc/passwd HTTP/1.1\r\nHost: www.example.com\r\n\r\n', 'response': 'HTTP/1.1 200 OK\r\n\r\nroot:x:0:0:root:/root:/bin/bash\n'}


class NamedBase(DecisionBase):
    def setUp(self):
        super().setUp()
        self.widget = self.new(9501, affected=WIDGET, title='Widget flaw')

    def bare(self, name, address='', domain=None, scan=None, **shown):
        """A host row, with an open port that shows ``shown`` (product, version) when given."""
        domain = domain or self.domain
        sub = Subdomain.objects.create(name=name, target_domain=domain, scan_history=scan or (self.scan if domain == self.domain else None), discovered_date=timezone.now())
        if address:
            ip = IpAddress.objects.filter(address=address).first() or IpAddress.objects.create(address=address)
            if shown:
                ip.ports.add(Port.objects.create(number=443, service_name='https', state='open', protocol='tcp', **shown))
            sub.ip_addresses.add(ip)
        return sub

    def finding(self, sub, cve=None, source='nuclei', **kw):
        cve = cve or self.widget
        found = Vulnerability.objects.create(**{'target_domain': sub.target_domain, 'scan_history': sub.scan_history, 'subdomain': sub, 'name': 'Widget flaw', 'severity': 4,
                                                'source': source, 'template_id': cve.cve_id, 'http_url': f'https://{sub.name}/', 'open_status': True,
                                                'discovered_date': timezone.now(), **kw})
        found.cve_ids.add(CveId.objects.get_or_create(name=cve.cve_id)[0])
        return found

    def decided(self, cve=None):
        cve = cve or self.widget
        cd.arrived([cve.pk])
        self.assertEqual(self.run_once()['failed'], 0)
        return self.row(cve)

    def nothing_started(self):
        self.assertEqual((self.sent, CVEDecisionRead.objects.count(), AIJob.objects.count(), GeneratedTemplate.objects.count()), ([], 0, 0, 0))


class AFindingIsAnAnswerTests(NamedBase):
    """Item 1: the host counts, the scanner is named, and the finding is said as what it is."""

    def test_a_finding_of_every_scanner_counts_its_host_and_names_the_scanner(self):
        for n, (source, by) in enumerate((('nuclei', 'nuclei'), ('nuclei-cve', 'nuclei'), ('wpscan', 'WPScan'), ('nmap', 'Nmap'), ('openvas', 'OpenVAS'), ('another-tool', 'another-tool'))):
            with self.subTest(source=source):
                cve = self.new(9510 + n, affected=WIDGET)
                self.finding(self.bare(f'h{n}.example.com', f'192.0.2.{40 + n}'), cve, source)
                row = self.decided(cve)
                self.assertEqual((row.outcome, row.hosts, row.affected, row.unknown, row.fact), (cd.AFFECTED, 1, 1, 0, None))
                self.assertEqual(row.summary, f'1 host runs it: 0 affected, 1 reported by {by}, 0 not affected, 0 not known. {by} reported "Widget flaw" on port 443. '
                                              'That is no proof of the flaw itself.')
                self.assertIn(f'{by} reported "Widget flaw" on port 443.', row.steps[0]['evidence'])
                self.assertNotIn('No current host', row.summary)

    def test_only_what_the_rules_for_findings_call_proven_is_proven(self):
        self.finding(self.bare('www.example.com', '192.0.2.40'), **PASSWD)
        self.finding(self.bare('shop.example.com', '192.0.2.41'), response='HTTP/1.1 200 OK\r\n\r\nWidget 2.0')
        row = self.decided()
        self.assertEqual((row.outcome, row.hosts, row.affected, row.unknown), (cd.AFFECTED, 2, 2, 0))
        self.assertIn('2 hosts run it: 1 affected (1 proven by a check), 1 reported by nuclei, 0 not affected, 0 not known.', row.summary)
        path = proof.cve_path(self.widget, self.project.pk)
        self.assertEqual((path['considered'], path['proven'], path['might_be_affected']), (2, 1, 1))
        by_name = {h['host']: h for h in path['hosts']}
        self.assertEqual(by_name['www.example.com']['state'], proof.PROVEN)
        self.assertIn('no proof of the flaw itself', by_name['shop.example.com']['summary'])

    def test_a_check_of_the_cve_whose_finding_is_stored_is_counted_by_the_rules_for_findings(self):
        """The answer of the check is also kept on the decision's read. It is one host, and proven only when its finding is."""
        sub = self.bare('www.example.com', '192.0.2.40')
        cd.arrived([self.widget.pk])
        read = CVEDecisionRead.objects.create(decision=CVEDecision.objects.get(cve_entry=self.widget, project=self.project), host=sub.name, subdomain_id=sub.pk, asked_at=timezone.now(),
                                              done_at=timezone.now(), result='read', check_result='vulnerable')
        found = self.finding(sub, source='nuclei-cve')
        self.assertIn('0 affected, 1 reported by nuclei', cd.evaluate(self.widget, self.project.pk, reads={sub.name: read})['summary'])
        Vulnerability.objects.filter(pk=found.pk).update(**PASSWD)
        self.assertIn('1 affected (1 proven by a check), 0 not affected', cd.evaluate(self.widget, self.project.pk, reads={sub.name: read})['summary'])

    def test_a_cve_without_a_product_or_a_score_is_answered_too(self):
        cve = self.new(9520, affected=[], cvss=None)
        self.finding(self.bare('www.example.com', '192.0.2.40'), cve, 'nuclei-cve', severity=0)  # a check of a CVE without a score is stored as informational
        self.assertEqual((self.decided(cve).outcome, self.row(cve).affected), (cd.AFFECTED, 1))

    def test_the_finding_stays_on_the_row_of_an_older_scan_and_its_name_can_be_written_in_lower_case(self):
        old = self.bare('www.example.com', '192.0.2.40')
        found = self.finding(old)
        found.cve_ids.set([CveId.objects.create(name=f' {self.widget.cve_id.lower()} ')])
        new = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        self.bare('www.example.com', '192.0.2.40', scan=new)
        self.assertEqual(self.decided().affected, 1)

    def test_two_scanners_on_one_host_are_one_host(self):
        sub = self.bare('www.example.com', '192.0.2.40')
        for source in ('nuclei', 'nuclei-cve', 'wpscan'):
            self.finding(sub, source=source)
        row = self.decided()
        self.assertEqual((row.hosts, row.affected), (1, 1))
        self.assertIn('0 affected, 1 reported by nuclei and WPScan, 0 not affected', row.summary)

    def test_a_decision_that_found_no_host_says_why_it_changed(self):
        self.assertEqual(self.decided().outcome, cd.NOT_PRESENT)
        self.finding(self.bare('www.example.com', '192.0.2.40'))
        cd.touch([self.widget.pk])
        row = self.decided()
        self.assertEqual((row.outcome, row.reopened, row.history[-1]['reason']), (cd.AFFECTED, 1, 'a scanner finding names the CVE on a host now'))

    def test_a_finding_its_check_did_not_see_again_says_so(self):
        self.finding(self.bare('www.example.com', '192.0.2.40'), not_seen_at=timezone.now())
        self.assertIn(f'(not seen again on {timezone.now().date().isoformat()})', self.decided().summary)


class WhatDoesNotCountTests(NamedBase):
    """Item 2: closed or dismissed findings, and hosts that are archived, excluded, out of scope or gone, by the rules the findings lists use."""

    def setUp(self):
        super().setUp()
        self.sub = self.bare('www.example.com', '192.0.2.40')
        self.found = self.finding(self.sub)
        self.assertEqual(self.decided().affected, 1)

    def assertNotCounted(self, outcome=cd.NOT_PRESENT):
        cd.touch([self.widget.pk])
        row = self.decided()
        self.assertEqual((row.outcome, row.hosts, row.affected), (outcome, 0, 0))
        self.assertNotIn('No current host', row.summary + str(row.steps))  # a finding was there: what it says is that it does not count
        self.assertIn('1 scanner finding that names it does not count', row.summary)
        path = proof.cve_path(self.widget, self.project.pk)
        self.assertEqual((path['considered'], path['findings_not_counted']), (0, 1))

    def test_a_closed_finding(self):
        rows = Vulnerability.objects.filter(pk=self.found.pk)
        for change in ({'open_status': False}, {'remediation_status': 'fixed'}, {'remediation_status': 'false_positive'}, {'remediation_status': 'accepted_risk'}):
            with self.subTest(change=change):
                rows.update(**{'open_status': True, 'remediation_status': 'open', **change})
                self.assertNotCounted()
        rows.update(open_status=True, remediation_status='in_progress')  # somebody works on it: still open
        cd.touch([self.widget.pk])
        self.assertEqual(self.decided().affected, 1)

    def test_a_finding_the_triage_dismissed(self):
        from cveFeed.models import Triage
        row = Triage.objects.create(vulnerability=self.found, project=self.project, kind='nuclei', host=self.sub.name, classification='likely_false_positive')
        self.assertNotCounted()
        Triage.objects.filter(pk=row.pk).update(classification='needs_validation')
        cd.touch([self.widget.pk])
        self.assertEqual(self.decided().affected, 1)

    def test_an_archived_host(self):
        from cveFeed.models import HostState
        HostState.objects.create(project=self.project, domain=self.domain, host='www.example.com', archived_at=timezone.now())
        self.assertNotCounted()

    def test_an_excluded_host(self):
        from cveFeed.models import HostExclusion
        for host, subtree in (('www.example.com', False), ('example.com', True)):
            with self.subTest(host=host):
                row = HostExclusion.objects.create(org=self.org, host=host, include_subdomains=subtree)
                self.assertNotCounted()
                HostExclusion.objects.filter(pk=row.pk).delete()

    def test_a_host_outside_the_scope_of_its_target(self):
        type(self.domain).objects.filter(pk=self.domain.pk).update(scope_mode='host')  # =example.com: no name under it
        self.assertNotCounted()

    def test_a_host_outside_the_scope_of_the_bug_bounty_program(self):
        from cveFeed.models import BountyAsset, BountyEngagement, BountyProgram
        program = BountyProgram.objects.create(platform='hackerone', handle='ex', name='Example')
        BountyAsset.objects.create(program=program, kind='wildcard', identifier='*.example.com', in_scope=True)
        BountyEngagement.objects.create(project=self.project, program=program, status='active')
        cd.touch([self.widget.pk])
        self.assertEqual(self.decided().affected, 1)
        BountyAsset.objects.create(program=program, kind='domain', identifier='www.example.com', in_scope=False)
        self.assertNotCounted()

    def test_a_host_the_latest_scan_does_not_hold(self):
        new = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        self.bare('other.example.com', '192.0.2.41', scan=new)
        self.assertNotCounted()

    def test_the_cve_that_names_no_product_says_it_too(self):
        type(self.widget).objects.filter(pk=self.widget.pk).update(affected=[])
        Vulnerability.objects.filter(pk=self.found.pk).update(remediation_status='false_positive')
        self.assertNotCounted(cd.NO_PRODUCT)


class AMatchAndAFindingTests(NamedBase):
    """Item 3: one host counts once, and where a reading and a scanner disagree the decision says what disagrees."""

    def setUp(self):
        super().setUp()
        self.nginx = self.new(9502)  # affected below 1.20.0

    def decided(self, cve=None):
        return super().decided(cve or self.nginx)

    def once(self, row):
        self.assertEqual(row.hosts, 1)
        self.assertEqual(row.affected + row.not_affected + row.unknown, 1)
        self.assertEqual(proof.cve_path(row.cve_entry, self.project.pk)['considered'], 1)

    def test_a_version_in_the_range_and_a_report_count_once(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.40')
        self.match(sub, cve=self.nginx)
        self.finding(sub, self.nginx, name='nginx flaw')
        row = self.decided()
        self.once(row)
        self.assertEqual((row.outcome, row.affected), (cd.AFFECTED, 1))
        self.assertIn('1 affected by version, 0 not affected', row.summary)
        self.assertIn('nuclei reported "nginx flaw" on port 443.', row.summary)

    def test_a_host_under_two_rows_and_one_for_its_address_counts_once(self):
        second = Domain.objects.create(name='www.example.com', project=self.project, insert_date=timezone.now())
        rows = [self.bare('www.example.com', '192.0.2.40'), self.bare('WWW.example.com', '192.0.2.40', domain=second), self.bare('192.0.2.40', '192.0.2.40')]
        for sub in rows:
            self.finding(sub, self.nginx)
        row = self.decided()
        self.once(row)
        self.assertEqual(row.affected, 1)
        Vulnerability.objects.filter(subdomain__in=rows[:2]).delete()  # the finding is filed under the address, the match under the name
        self.match(rows[0], cve=self.nginx)
        cd.touch([self.nginx.pk])
        self.once(self.decided())

    def test_a_version_outside_the_range_and_a_report_disagree(self):
        """Without a match (the inventory alone rules it out), with a match that a reading closed, and with one a person closed."""
        for n, close in enumerate((None, {'in_range': False}, {'remediation_status': 'false_positive', 'remediation_by': self.person()})):
            with self.subTest(close=close):
                cve = self.new(9530 + n)
                sub = self.host(f'h{n}.example.com', '1.24.0', f'192.0.2.{50 + n}')
                if close is not None:
                    self.match(sub, '1.24.0', cve=cve, **close)
                self.finding(sub, cve, name='nginx flaw')
                row = self.row_of(cve)
                self.assertEqual((row.outcome, row.hosts - row.not_affected, row.affected, row.unknown), (cd.AFFECTED, 1, 1, 0))
                self.assertIn('0 affected, 1 reported by nuclei', row.summary)
                self.assertIn(f'On h{n}.example.com the stored answer and the scanner disagree.', row.summary)
                self.assertIn('nuclei reported "nginx flaw" on port 443.', row.summary)
                self.assertIn('marked it a false positive' if n == 2 else 'outside the affected range', row.summary)
                self.assertEqual(row.summary.count('nuclei reported "nginx flaw"'), 1)
                self.assertIn('no proof of the flaw itself', row.summary)

    def person(self):
        from django.contrib.auth.models import User
        return User.objects.create(username='person')

    def row_of(self, cve):
        return super().decided(cve)

    def test_a_proven_finding_wins_over_the_version_and_says_what_disagrees(self):
        sub = self.host('www.example.com', '1.24.0', '192.0.2.40')
        self.finding(sub, self.nginx, **PASSWD)
        row = self.decided()
        self.once(row)
        self.assertIn('1 affected (1 proven by a check)', row.summary)
        self.assertIn('the stored answer and the scanner disagree. nginx 1.24.0 is outside the affected range.', row.summary)

    def test_a_distribution_build_keeps_its_treatment(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.40')
        match = self.match(sub, cve=self.nginx, evidence={'distro': {'distro': 'ubuntu', 'release': '22.04'}}, distro_status='unknown')
        before = self.decided()
        self.finding(sub, self.nginx, name='nginx flaw')
        cd.touch([self.nginx.pk])
        row = self.decided()
        self.once(row)
        self.assertEqual((row.outcome, row.unknown, row.fact), (before.outcome, 1, before.fact))  # open: only the host can tell
        self.assertEqual(row.fact['key'], 'distro_build')
        self.assertIn('nuclei reported "nginx flaw" on port 443.', row.steps[0]['evidence'])
        type(match).objects.filter(pk=match.pk).update(distro_status='patched', distro_fixed_version='1.18.0-6ubuntu14.4')
        cd.touch([self.nginx.pk])
        row = self.decided()
        self.once(row)
        self.assertEqual((row.outcome, row.not_affected), (cd.NOT_AFFECTED, 1))  # the distribution lists the build as fixed
        self.assertIn('nuclei reported "nginx flaw" on port 443. The distribution lists the installed nginx build as fixed', row.summary)

    def test_an_unknown_version_is_answered_by_the_report(self):
        sub = self.host('www.example.com', '', '192.0.2.40')
        self.finding(sub, self.nginx)
        row = self.decided()
        self.once(row)
        self.assertEqual((row.outcome, row.affected, row.fact, self.sent), (cd.AFFECTED, 1, None, []))

    def test_what_an_openvas_match_says_stands_for_its_finding(self):
        """A behavior that several vendors share is no answer, and its finding does not make it one."""
        from cveFeed.models import CVEMatch
        sub = self.bare('www.example.com', '192.0.2.40')
        match = CVEMatch.objects.create(cve_entry=self.nginx, subdomain=sub, scan_history=self.scan, source='openvas', matched_product='OpenVAS NVT 1.2.3 on 443/tcp', confidence=0.3,
                                        evidence={'source': 'openvas', 'oid': '1.2.3', 'nvt': 'nginx flaw', 'port': '443/tcp', 'qod': 70, 'generic_check': True})
        self.finding(sub, self.nginx, 'openvas')
        self.assertEqual(cd.evaluate(self.nginx, self.project.pk)['affected'], 0)
        match.delete()  # the match is not made again after some weeks, and the finding stays
        self.assertEqual(cd.evaluate(self.nginx, self.project.pk)['affected'], 1)


class AFindingComesLaterTests(NamedBase):
    """Item 4: a new or changed finding makes a decision that found no host due in the next run, also one the clock looks at no more."""

    def setUp(self):
        super().setUp()
        self.old = timezone.now() - timedelta(days=40)  # past RECHECK_FOR
        self.none, self.else_ = self.new(9503, affected=[]), self.new(9504, affected=WIDGET)
        cd.arrived([self.widget.pk, self.none.pk, self.else_.pk])
        CVEDecision.objects.update(arrived_at=self.old)
        self.run_once()
        self.assertEqual((self.row(self.widget).outcome, self.row(self.none).outcome), (cd.NOT_PRESENT, cd.NO_PRODUCT))
        self.assertEqual(set(CVEDecision.objects.values_list('recheck_at', flat=True)), {None})
        self.sub = self.bare('www.example.com', '192.0.2.40')
        self.later = timezone.now() + timedelta(minutes=5)

    def test_a_new_finding_reopens_the_decisions_of_its_cves_in_the_next_run_and_no_other(self):
        found = self.finding(self.sub)
        found.cve_ids.add(CveId.objects.create(name=self.none.cve_id))  # one finding, two CVEs
        out = self.run_once(now=self.later)
        self.assertEqual((out['reported'], out['decided']), (2, 2))
        for cve in (self.widget, self.none):
            row = self.row(cve)
            self.assertEqual((row.outcome, row.checked_at, row.reopened, row.history[-1]['reason']), (cd.AFFECTED, self.later, 1, 'a scanner finding names the CVE on a host now'))
        for row in [self.row(self.else_), *CVEDecision.objects.filter(project=self.other)]:
            self.assertEqual((row.outcome in (cd.NOT_PRESENT, cd.NO_PRODUCT), row.recheck_at), (True, None))
            self.assertLess(row.checked_at, self.later)
        self.assertEqual(self.run_once(now=self.later + timedelta(minutes=5))['reported'], 0)  # once, not at every run

    def test_a_changed_finding_and_a_host_that_counts_again_reopen_it_too(self):
        from cveFeed.models import HostState
        found = self.finding(self.sub, remediation_status='false_positive')
        state = HostState.objects.create(project=self.project, domain=self.domain, host='www.example.com', archived_at=timezone.now())
        self.assertEqual(self.run_once(now=self.later)['decided'], 0)  # closed, on an archived host
        Vulnerability.objects.filter(pk=found.pk).update(remediation_status='open')
        self.assertEqual(self.run_once(now=self.later)['decided'], 0)  # open, on an archived host
        HostState.objects.filter(pk=state.pk).update(archived_at=None)
        self.assertEqual(self.run_once(now=self.later)['decided'], 1)
        self.assertEqual(self.row(self.widget).outcome, cd.AFFECTED)

    def test_a_host_called_not_affected_is_looked_at_again_when_a_scanner_reports_it(self):
        nginx = self.new(9505)
        sub = self.host('fixed.example.com', '1.24.0', '192.0.2.41')
        self.assertEqual(self.decided(nginx).outcome, cd.NOT_AFFECTED)
        self.finding(sub, nginx, discovered_date=timezone.now() + timedelta(seconds=1))
        self.assertEqual(self.run_once(now=self.later)['reported'], 1)
        self.assertEqual(self.row(nginx).outcome, cd.AFFECTED)
        CVEDecision.objects.filter(cve_entry=nginx).update(outcome=cd.NOT_AFFECTED)
        self.assertEqual(cd.reported(self.later), 0)  # the finding is older than that decision: it was looked at

    def test_ten_thousand_decisions_and_findings_cost_what_ten_do(self):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        def fill(start, count):
            """``count`` decisions that found no host, and one finding for each of their CVEs: every second one is open."""
            ids = [f'CVE-2098-{100000 + n}' for n in range(start, start + count)]
            cves = CVEEntry.objects.bulk_create([CVEEntry(cve_id=i, affected=WIDGET, published_at=self.old) for i in ids], batch_size=1000)
            CVEDecision.objects.bulk_create([CVEDecision(cve_entry=c, project=self.project, outcome=cd.NOT_PRESENT, arrived_at=self.old, decided_at=self.old, checked_at=timezone.now())
                                             for c in cves], batch_size=1000)
            names = CveId.objects.bulk_create([CveId(name=i) for i in ids], batch_size=1000)
            found = Vulnerability.objects.bulk_create([Vulnerability(target_domain=self.domain, scan_history=self.scan, subdomain=self.sub, source='nuclei', template_id=i, name=i, severity=3,
                                                                     http_url='https://www.example.com/', discovered_date=self.old, open_status=n % 2 == 0) for n, i in enumerate(ids)], batch_size=1000)
            link = Vulnerability.cve_ids.through
            link.objects.bulk_create([link(vulnerability_id=v.pk, cveid_id=c.pk) for v, c in zip(found, names)], batch_size=1000)

        def cost():
            with CaptureQueriesContext(connection) as seen:
                due = cd.reported()
            return due, len(seen)
        fill(0, 10)
        few, statements = cost()
        fill(10, 9990)
        many, same = cost()
        self.assertEqual((few, many), (5, 4995))
        self.assertEqual(same, statements)
        self.assertLessEqual(statements, 12)
        self.assertEqual(CVEDecision.objects.filter(recheck_at__isnull=False).count(), 5000)


class OneProjectOnlyTests(NamedBase):
    """Item 5: a finding counts in the decision of its own project, never in another project or another organization that holds a host of the same name."""

    def setUp(self):
        super().setUp()
        self.foreign_org = Org.objects.create(name='Foreign', slug='foreign')
        self.foreign = Project.objects.create(name='Foreign', slug='foreign', org=self.foreign_org, insert_date=timezone.now())
        self.foreign_domain = Domain.objects.create(name='example.com', project=self.foreign, insert_date=timezone.now())
        self.sibling_domain = Domain.objects.create(name='www.example.com', project=self.other, insert_date=timezone.now())  # the same organization, another project
        self.mine, self.theirs = self.bare('www.example.com', '192.0.2.40'), self.bare('www.example.com', '192.0.2.40', domain=self.foreign_domain)
        self.sibling = self.bare('www.example.com', '192.0.2.40', domain=self.sibling_domain)

    def outcomes(self):
        return {row.project_id: (row.outcome, row.affected) for row in CVEDecision.objects.filter(cve_entry=self.widget)}

    def test_a_finding_of_another_organization_says_nothing_here(self):
        none = (cd.NOT_PRESENT, 0)
        self.decided()
        self.assertEqual(self.outcomes(), {self.project.pk: none, self.other.pk: none, self.foreign.pk: none})
        self.finding(self.theirs, name='Secret flaw of the other organization')
        self.assertEqual(cd.reported(), 1)
        self.decided()
        self.assertEqual(self.outcomes(), {self.project.pk: none, self.other.pk: none, self.foreign.pk: (cd.AFFECTED, 1)})
        for project in (self.project, self.other):
            row, path = self.row(self.widget, project), proof.cve_path(self.widget, project.pk)
            self.assertIn('No current host runs a product this CVE names.', row.summary)  # not even that there is a finding somewhere
            self.assertEqual((path['considered'], path['findings_not_counted']), (0, 0))
            self.assertNotIn('Secret', f'{row.summary} {row.steps} {path}')

    def test_each_project_gets_its_own_findings_in_one_batch(self):
        self.finding(self.mine, source='nuclei')
        self.finding(self.theirs, source='wpscan')
        self.finding(self.sibling, source='nmap', open_status=False)
        self.decided()
        self.assertEqual(self.outcomes(), {self.project.pk: (cd.AFFECTED, 1), self.other.pk: (cd.NOT_PRESENT, 0), self.foreign.pk: (cd.AFFECTED, 1)})
        self.assertIn('reported by nuclei,', self.row(self.widget).summary)
        self.assertIn('reported by WPScan,', self.row(self.widget, self.foreign).summary)

    def test_the_exclusions_and_the_archive_of_one_organization_do_not_reach_the_other(self):
        from cveFeed.models import HostExclusion, HostState
        self.finding(self.mine)
        self.finding(self.theirs)
        HostExclusion.objects.create(org=self.foreign_org, host='www.example.com')
        HostState.objects.create(project=self.other, domain=self.sibling_domain, host='www.example.com', archived_at=timezone.now())
        self.decided()
        self.assertEqual(self.outcomes(), {self.project.pk: (cd.AFFECTED, 1), self.other.pk: (cd.NOT_PRESENT, 0), self.foreign.pk: (cd.NOT_PRESENT, 0)})

    def test_the_api_gives_a_project_only_its_own(self):
        from types import SimpleNamespace

        from agentapi import services
        self.finding(self.theirs, name='Secret flaw of the other organization')
        with mock.patch.object(services, 'get_one_project', side_effect=lambda ctx, slug: (Project.objects.get(slug=slug), None)):
            said = {slug: services.get_cve_decision(SimpleNamespace(), slug, self.widget.cve_id) for slug in ('proof', 'foreign')}
        self.assertEqual((said['proof']['outcome'], said['foreign']['outcome']), (cd.NOT_PRESENT, cd.AFFECTED))
        self.assertNotIn('Secret', str(said['proof']))
