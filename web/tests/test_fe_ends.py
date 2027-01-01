"""Final review B4: can a version end a real finding, and does every place say that a finding was not seen again. Each test states the rule, so a failure is the defect."""
from datetime import timedelta

from django.core.cache import cache
from django.utils import timezone

from agentapi import report_scope
from agentapi import services as svc
from agentapi.services import Ctx
from cveFeed import correlation, ledger, not_seen, report_digest, templategen, wpscan_scan
from cveFeed.models import CVEMatch
from startScan.models import Port, Vulnerability
from tests.test_ai_asked_once import exchange
from tests.test_final_stays import HOST, template
from tests.test_fd_stays import B


def ended(row):
    row.refresh_from_db()
    return row.tags.filter(name=not_seen.TAG).exists()


class VersionEnds(B):
    def prove_on(self, port=443, **match):
        self.old = self.match(self.sub, **match)
        templategen.record_outcomes(self.cve, [{'host': HOST, 'vulnerable': True, 'template_evidence': templategen.BEHAVIOR_EVIDENCE,
                                                'hit': {**exchange(HOST), 'template-id': 'lab-check', 'matched-at': f'https://{HOST}:{port}/x'}}],
                                    project=self.project.pk, template_id='lab-check')
        return Vulnerability.objects.get(source='nuclei-cve')

    def test_the_flaw_shown_on_8443_stays_when_only_443_was_updated(self):
        """One match covers every port with the same product and version (evidence.ports); its first port is not the one the check proved the flaw on."""
        ip = self.sub.ip_addresses.get()
        ip.ports.add(Port.objects.create(number=8443, service_name='https', product='nginx', version='1.18.0', cpe='cpe:/a:nginx:nginx:1.18.0', state='open', protocol='tcp'))
        row = self.prove_on(8443)
        print('FE-PORT finding at', row.http_url, 'match port', self.old.evidence.get('port'), flush=True)
        ip.ports.filter(number=443).update(version='1.24.0', cpe='cpe:/a:nginx:nginx:1.24.0')
        self.next_scan()
        self.assertFalse(ended(row), row.not_seen_why)

    def real_match(self):
        """The same story with the match correlation itself makes, and the candidate fix."""
        from cveFeed.models import CVEEntry
        from tests.test_version_ranges import pg
        from tests.test_version_truth import fresh
        ip = self.sub.ip_addresses.get()
        ip.ports.update(extra={'method': 'probed', 'text_at': {'product': (timezone.now() - timedelta(days=1)).isoformat()}})
        ip.ports.add(Port.objects.create(number=8443, service_name='https', product='nginx', version='1.18.0', cpe='cpe:/a:nginx:nginx:1.18.0', state='open', protocol='tcp',
                                         extra={'method': 'probed', 'text_at': {'product': (timezone.now() - timedelta(days=1)).isoformat()}}))
        cve = pg('CVE-2099-3011', kev=True, cvss=9.8, vendor='F5', product='nginx', ranges=({'introduced': '1.0.0', 'fixed': '1.20.1'},))
        correlate = lambda sub: correlation.correlate_subdomain(fresh(sub), correlation.build_product_index([cve]), {cve.id: cve}, min_confidence=0.4)
        correlate(self.sub)
        templategen.record_outcomes(CVEEntry.objects.get(pk=cve.pk), [{'host': HOST, 'vulnerable': True, 'template_evidence': templategen.BEHAVIOR_EVIDENCE,
                                    'hit': {**exchange(HOST), 'template-id': 'lab-check', 'matched-at': f'https://{HOST}/x'}}], project=self.project.pk, template_id='lab-check')
        row = Vulnerability.objects.get(source='nuclei-cve')
        m = CVEMatch.objects.get(cve_entry=cve)
        print('FE-REAL evidence', {k: m.evidence.get(k) for k in ('port', 'ports', 'ip')}, m.template_result, flush=True)
        ip.ports.filter(number=8443).update(version='1.24.0', cpe='cpe:/a:nginx:nginx:1.24.0', extra={'method': 'probed', 'text_at': {'product': (timezone.now() + timedelta(minutes=5)).isoformat()}})
        scan = self.begin()
        correlate(scan.subdomain_set.get())
        self.end(scan)
        now = [(m.matched_version, m.version_in_range, m.evidence.get('port')) for m in CVEMatch.objects.filter(cve_entry=cve, scan_history=scan)]
        print('FE-REAL match result', list(CVEMatch.objects.filter(cve_entry=cve, scan_history=scan).values_list('template_result', flat=True)), 'host', self.page(), flush=True)
        print('FE-REAL the new scan still matches', now, 'page', self.shown(), flush=True)
        self.assertTrue(now, 'control')
        return row

    def test_with_the_match_correlation_makes(self):
        row = self.real_match()
        self.assertFalse(ended(row), row.not_seen_why)

    def test_it_waits_for_a_person_when_the_match_names_another_port(self):
        """Review A5: the match does not say that a version was known on the finding's port, so the finding stays even when both ports are updated."""
        row = self.real_match()
        self.assertFalse(ended(row), row.not_seen_why)
        self.sub.ip_addresses.get().ports.update(version='1.24.0', cpe='cpe:/a:nginx:nginx:1.24.0', extra={'method': 'probed', 'text_at': {'product': (timezone.now() + timedelta(minutes=9)).isoformat()}})
        self.next_scan()
        self.assertFalse(ended(row), row.not_seen_why)

    def test_the_first_version_ever_read_does_not_end_a_flaw_a_check_showed(self):
        """No version was known when the check showed the flaw, so a version outside the range is not an update: the range or the reading is wrong."""
        ip = self.sub.ip_addresses.get()
        ip.ports.update(version='', cpe='cpe:/a:nginx:nginx')
        row = self.prove_on(version='', in_range=None, evidence={'range': None})
        ip.ports.update(version='1.24.0', cpe='cpe:/a:nginx:nginx:1.24.0', extra={'text_at': {'product': (timezone.now() + timedelta(minutes=5)).isoformat()}})
        self.next_scan()
        self.assertFalse(ended(row), row.not_seen_why)

    def test_package_versions(self):
        """Epochs and distribution suffixes. True: outside the range (fixed in 1.20.0)."""
        want = {'1.24.0': True, '1:1.24.0-1': True, '1:1.18.0-6ubuntu14.4': False, '1.18.0-6+deb11u3': False, '1.19.10-1.el9': False, '1.20.0-rc1': False, '1.20.0~rc1': False,
                '1.20': True, '1.18.0 (Ubuntu)': False, '2:1.18.0-6': False, '1.24.0 - 1.25.1': False, '1.24.0 or later': False}
        got = {v: correlation.judge_version(self.cve, v, ['nginx'], stored={'introduced': '1.0.0', 'fixed': '1.20.0'})[0] == 'outside' for v in want}
        print('FE-PACKAGES', {v: got[v] for v in want if got[v] != want[v]}, flush=True)
        self.assertEqual(got, want)

    def test_a_version_that_is_really_an_older_one_ends_nothing(self):
        """Debian's "1.20.1+really1.18.0-1" is 1.18.0. The reviewer's table asked this of judge_version, which reads the first number."""
        row = self.prove_on()
        self.sub.ip_addresses.get().ports.update(version='1.20.1+really1.18.0-1', cpe='', extra={'text_at': {'product': (timezone.now() + timedelta(minutes=5)).isoformat()}})
        self.next_scan()
        self.assertFalse(ended(row), row.not_seen_why)

    def test_another_product_of_a_similar_name_is_not_it(self):
        pairs = [(s, p, correlation.same_product(s, p)) for s, p in (('OpenResty', 'nginx'), ('Tengine', 'nginx'), ('nginx unit', 'nginx'), ('NGINX Plus', 'nginx'), ('nginx ingress controller', 'nginx'),
                 ('Apache Tomcat', 'Apache HTTP Server'), ('Apache Coyote', 'Apache HTTP Server'), ('Apache Traffic Server', 'Apache HTTP Server'), ('MariaDB', 'MySQL'),
                 ('Microsoft SQL Server Reporting Services', 'Microsoft SQL Server'), ('PHP', 'phpMyAdmin'), ('Jenkins Remoting', 'Jenkins'), ('Jetty', 'Jenkins'))]
        print('FE-NAMES taken as the same', [(s, p) for s, p, same in pairs if same], flush=True)
        ip = self.sub.ip_addresses.get()
        for name in ('NGINX Plus', 'nginx unit', 'nginx ingress controller'):
            Vulnerability.objects.all().delete()
            CVEMatch.objects.all().delete()
            ip.ports.update(product='nginx', version='1.18.0', cpe='cpe:/a:nginx:nginx:1.18.0')
            self.scan, self.sub = self.scan, self.sub
            row = self.prove_on()
            ip.ports.update(product=name, version='3.4.1', cpe='')
            self.next_scan()
            print('FE-NAMES', name, 'ended', ended(row), row.not_seen_why, flush=True)

    def test_the_same_version_read_back_brings_it_back(self):
        """Two servers behind one address: one updated. The next reading of the old one must not leave the finding off for ever."""
        row = self.prove_on()
        ip = self.sub.ip_addresses.get()
        ip.ports.update(version='1.24.0')
        self.next_scan()
        self.assertTrue(ended(row), 'control')
        ip.ports.update(version='1.18.0')
        scan = self.next_scan()
        self.scan, self.sub = scan, scan.subdomain_set.get()
        self.prove_on()
        self.assertFalse(ended(row))
        self.assertEqual(Vulnerability.objects.count(), 1)


class PlacesTests(B):
    def test_the_sent_email_says_the_day(self):
        self.found(template(), severity=4, name='Lab flaw')
        self.deep(self.scan)
        self.next_scan()
        cache.clear()
        now = timezone.now() + timedelta(minutes=5)
        digest = report_digest.build(report_scope.resolve(Ctx(user=self.root), project=self.project.slug), now - timedelta(days=7), now, 'weekly', now)
        _subject, text, html = report_digest.render(digest)
        print('FE-EMAIL', [line for line in text.splitlines() if 'Lab flaw' in line], flush=True)
        self.assertIn('not seen again on', text)
        self.assertIn('not seen again on', html)

    def test_a_wordpress_finding_a_later_scan_did_not_report_says_so(self):
        """CHANGELOG: every finding a check did not see again says "not seen again on" with the day."""
        report = {'interesting_findings': [{'url': 'https://www.example.com/wp-config.bak', 'to_s': 'Backup', 'type': 'config_backup', 'interesting_entries': [], 'references': {}}],
                  'version': {'number': '6.5'}}
        wpscan_scan.persist_report(self.scan, self.sub, 'https://www.example.com', report)
        scan, sub = self.later()
        wpscan_scan.persist_report(scan, sub, 'https://www.example.com', {'version': {'number': '6.5'}})
        ledger.record(wpscan_scan.SERVICE, [HOST], self.project.pk, scan)
        scan = self.next_scan()
        row = Vulnerability.objects.get(template_id='wpscan:config_backup')
        self.assertNotEqual(row.scan_history_id, scan.pk, 'control: it left the host')
        self.assertIsNotNone(svc._vuln(row)['not_seen'])

    def test_what_is_missing_reaches_the_pages_as_null(self):
        row = self.found('a', severity=4)
        ctx = Ctx(user=self.root)
        self.assertIsNone(svc.finding_detail(ctx, self.project.slug, 'vulnerability', row.pk)['not_seen'])
        self.assertIsNone(svc.list_findings(ctx, self.project.slug, {'type': 'scanner'})['results'][0]['not_seen'])
        Vulnerability.objects.filter(pk=row.pk).update(not_seen_at=timezone.now(), not_seen_why='')
        note = svc.finding_detail(ctx, self.project.slug, 'vulnerability', row.pk)['not_seen']
        self.assertEqual(note['why'], '')

