"""The email report's "Needs you now" box backed by its items (cveFeed.needs_now), the counts that add up, the Fixed tile in words, and an attachment
that is announced only when the message carries it.

The scene is the reporting fixture's Acme organization (tests.test_reporting) emptied of findings, then given what a live install had on the week of the
report this was written for: one host a template check confirmed vulnerable to a CVE that is on no exploited list (so its heat is Ice), several hosts with
a likely (Smoke) CVE match, one with an open Smoke scanner finding that hangs on an earlier scan's copy of the host, and one with an expired certificate.
"""
import re
from datetime import timedelta
from unittest import mock

from django.core import mail
from django.core.cache import cache
from django.template.loader import render_to_string

from cveFeed.correlation import latest_scan_q
from cveFeed import archive_closure, needs_now, report_data, report_digest, report_digests, situations
from cveFeed.models import CVEEntry, CVEMatch, HygieneFinding, Triage
from startScan.models import IpAddress, ScanHistory, Subdomain, Vulnerability
from tests.test_report_email_digest import END, NOW, Base

HOUR = timedelta(hours=1)


class Scene(Base):
    def setUp(self):
        super().setUp()
        self.quiet()
        # confirmed by a check, on no exploited list: proven, and Ice under the KEV heat policy
        plain = CVEEntry.objects.create(cve_id='CVE-2099-4253', cvss=8.1, title='nginx flaw', published_at=NOW - timedelta(days=40),
                                        affected=[{'product': 'nginx', 'ranges': [{'fixed': '9.9.9'}]}])
        self.proven = CVEMatch.objects.create(cve_entry=plain, subdomain=self.www, matched_product='NGINX Open Source', matched_version='1.31.1', confidence=.9,
                                              source='port', version_in_range=True)
        Triage.objects.create(project=self.web, domain=self.domains['acme-web'], host=self.www.name, kind='cve_match', match=self.proven, status='triaged',
                              validation_status='hit', validation_steps=[{'result': 'hit', 'label': 'template check for CVE-2099-4253', 'ran_at': NOW.isoformat()}])
        # likely: a known-exploited CVE whose version alone says it is there (Smoke), on seven hosts, one CVE each
        self.likely_hosts = []
        for i in range(7):
            sub = self.host(f'likely{i}.acme.test', address=f'203.0.113.{60 + i}')
            CVEMatch.objects.create(cve_entry=self.kev(f'CVE-2099-42{i:02d}'), subdomain=sub, matched_product='nginx', matched_version='1.18.0', confidence=.9,
                                    source='port', version_in_range=True)
            self.likely_hosts.append(sub)
        # high-priority hygiene: an expired certificate on a host of the inventory
        self.cert_host = self.host('cert.acme.test', address='203.0.113.90')
        self.cert = HygieneFinding.objects.create(domain=self.domains['acme-web'], host='cert.acme.test', check_name='tls_expired', severity=4,
                                                  title='Certificate for cert.acme.test:443 expired 48 days ago')
        cache.clear()

    def digest(self, org=True, user=None, cadence='weekly'):
        cache.clear()
        return super().digest(org=org, user=user, cadence=cadence)


class NeedsListTests(Scene):
    def test_every_count_in_the_headline_has_its_hosts_listed(self):
        digest = self.digest()
        h, groups = digest['headline'], {g['key']: g for g in digest['needs_now']['groups']}
        self.assertEqual((h['proven'], h['likely'], h['hygiene_high']), (1, 7, 1))
        self.assertEqual({k: g['count'] for k, g in groups.items()}, {'proven': h['proven'], 'likely': h['likely'], 'hygiene': h['hygiene_high']})
        for g in groups.values():
            self.assertEqual(len(g['hosts']) + g['more'], g['count'], g['key'])  # every host counted is listed or in "and N more"
            for host in g['hosts']:
                self.assertTrue(host['items'], host)  # and every listed host names what it has
        # the status sentence's numbers are the lists' own
        headline = digest['status']['headline'] + ' ' + digest['status']['sub']
        self.assertIn('1 host has a confirmed vulnerability, and 7 more likely have one and need review.', headline)
        self.assertIn('1 host has a high-priority hygiene problem as well.', headline)
        self.assertEqual(len(groups['likely']['hosts']), needs_now.HOSTS_SHOWN)
        self.assertEqual(groups['likely']['more'], 2)

    def test_the_confirmed_host_names_its_finding_product_version_project_and_link(self):
        digest = self.digest()
        proven = digest['needs_now']['groups'][0]
        self.assertEqual(proven['key'], 'proven')
        host = proven['hosts'][0]
        self.assertEqual((host['host'], host['address'], host['label'], host['project']), ('www.acme.test', '203.0.113.5', 'www.acme.test (203.0.113.5)', 'Acme Web'))
        item = host['items'][0]
        self.assertEqual(item['text'], 'CVE-2099-4253 in NGINX Open Source 1.31.1')
        self.assertTrue(item['link'].endswith(f'/cve/acme-web/vulns/#match-{self.proven.pk}'), item['link'])
        # the host's name opens the finding the line asks the reader to fix, not the host page; the host page stays on host_link
        self.assertEqual(host['link'], item['link'])
        self.assertIn('/hosts/', host['host_link'])
        self.assertTrue(item['proof'].startswith('Confirmed by a template check for CVE-2099-4253 on '), item['proof'])
        # a CVE cvENGINE's own template reproduced on the host is Fire, KEV or not (audit item 3): no note is needed to explain it
        self.assertEqual(item['heat_note'], '')
        self.assertTrue(digest['needs_now']['link'].endswith('/cve/_all/situations/?org=acme-org'), digest['needs_now']['link'])

    def test_the_plain_text_and_the_html_carry_the_same_lists(self):
        digest = self.digest()
        _, text, html = report_digest.render(digest, None, 'a@example.org', 'https://x/u/')
        for body in (text, html):
            self.assertIn('www.acme.test (203.0.113.5)', body)
            self.assertIn('CVE-2099-4253 in NGINX Open Source 1.31.1', body)
            self.assertNotIn('Its heat is Ice', body)
            self.assertIn('cert.acme.test (203.0.113.90)', body)
            self.assertIn('Certificate for cert.acme.test:443 expired 48 days ago', body)
            self.assertIn('and 2 more hosts', body)
            for sub in self.likely_hosts[:needs_now.HOSTS_SHOWN]:
                self.assertIn(sub.name, body)
        self.assertIn('CONFIRMED BY A CHECK (1 host)', text)
        self.assertIn('LIKELY, NEEDS REVIEW (7 hosts)', text)
        self.assertIn('HIGH-PRIORITY HYGIENE (1 host)', text)

    def test_nothing_needs_you_lists_nothing(self):
        self.quiet()
        digest = self.digest()
        self.assertEqual(digest['needs_now']['groups'], [])
        _, text, html = report_digest.render(digest, None, 'a@example.org', 'https://x/u/')
        self.assertNotIn('CONFIRMED BY A CHECK', text)
        self.assertNotIn('Likely, needs review', html)


class OneDefinitionTests(Scene):
    def test_a_confirmed_finding_is_fire_and_leads_the_top_findings(self):
        digest = self.digest()
        self.assertEqual(digest['headline']['heat']['fire'], 1)  # reproduced on the host: Fire, KEV or not (audit item 3)
        first = digest['top_findings'][0]
        self.assertEqual((first['title'], first['heat'], first['proven']), ('CVE-2099-4253 in NGINX Open Source 1.31.1', 'fire', True))
        self.assertTrue(all(not f['proven'] for f in digest['top_findings'][1:]))
        _, text, html = report_digest.render(digest, None, 'a@example.org', 'https://x/u/')
        self.assertIn('- [FIRE] [CONFIRMED] CVE-2099-4253 in NGINX Open Source 1.31.1', text)
        self.assertIn('>confirmed</span>', html)

    def test_every_smoke_top_finding_is_on_a_host_the_box_counts(self):
        digest = self.digest()
        listed = {h['host'] for g in digest['needs_now']['groups'] for h in g['hosts']}
        for f in digest['top_findings']:
            if f['heat'] in ('fire', 'smoke'):
                self.assertTrue(set(f['hosts'] or [f['host']]) <= listed | {s.name for s in self.likely_hosts}, f)

    def test_an_open_scanner_finding_on_an_earlier_scans_copy_of_a_host_counts_on_that_host(self):
        """A scanner finding stays on the host row of the scan that first reported it; the Findings page and the heat line count it, so the box does."""
        self.quiet()
        old = self.scans['acme-web']
        new = ScanHistory.objects.create(domain=self.domains['acme-web'], scan_type=old.scan_type, scan_status=2, start_scan_date=NOW - HOUR, tasks=[])
        early = Subdomain.objects.create(target_domain=self.domains['acme-web'], scan_history=old, name='vpn.acme.test', score=1)
        current = Subdomain.objects.create(target_domain=self.domains['acme-web'], scan_history=new, name='vpn.acme.test', score=1)
        current.ip_addresses.add(IpAddress.objects.create(address='203.0.113.77'))
        Vulnerability.objects.create(subdomain=early, target_domain=self.domains['acme-web'], scan_history=old, name='OpenSSH Terrapin Attack', severity=2,
                                     source='nuclei', http_url='vpn.acme.test:22', discovered_date=NOW - timedelta(days=9))
        self.assertFalse(Subdomain.objects.filter(latest_scan_q(), pk=early.pk).exists())  # the finding hangs on a copy that is not the current one
        digest = self.digest(org=False)
        self.assertEqual(digest['headline']['heat']['smoke'], 1)
        likely = {g['key']: g for g in digest['needs_now']['groups']}['likely']
        self.assertEqual([h['host'] for h in likely['hosts']], ['vpn.acme.test'])
        self.assertEqual(likely['hosts'][0]['items'][0]['text'], 'OpenSSH Terrapin Attack')


    def test_a_host_only_absent_for_now_keeps_its_place_and_a_gone_one_leaves(self):
        """A host one full scan did not see still has its open findings, which the Findings page and the heat line count, so the box counts it; once it is
        gone by the rule that closes its findings (two full scans and a week), it leaves the box as its findings close."""
        self.quiet()
        domain, old = self.domains['acme-web'], self.scans['acme-web']
        ScanHistory.objects.filter(pk=old.pk).update(start_scan_date=NOW - timedelta(days=30))
        left = Subdomain.objects.create(target_domain=domain, scan_history=old, name='left.acme.test', score=1)
        Subdomain.objects.filter(pk=left.pk).update(discovered_date=NOW - timedelta(days=30))
        Vulnerability.objects.create(subdomain=left, target_domain=domain, scan_history=old, name='Open Proxy To Internal Network', severity=2, source='nuclei',
                                     http_url='https://left.acme.test/', discovered_date=NOW - timedelta(days=30))

        def full_scan(days_ago):
            scan = ScanHistory.objects.create(domain=domain, scan_type=old.scan_type, scan_status=2, start_scan_date=NOW - timedelta(days=days_ago), tasks=[])
            Subdomain.objects.create(target_domain=domain, scan_history=scan, name='www.acme.test', score=1)

        def likely_hosts():
            groups = {g['key']: g for g in self.digest(org=False)['needs_now']['groups']}
            return [h['host'] for h in groups['likely']['hosts']] if 'likely' in groups else []

        full_scan(2)  # one full scan missed it: absent, not gone
        self.assertEqual(likely_hosts(), ['left.acme.test'])
        full_scan(1)  # a second one, and it was last seen 30 days ago: gone, its findings close
        self.assertEqual(likely_hosts(), [])


class TotalsTests(Scene):
    def test_the_totals_add_up_and_the_total_is_said_once(self):
        digest = self.digest()
        h = digest['headline']
        line, issues = report_digest.totals_line(digest), report_digest.issues_line(digest)
        numbers = [int(n.replace(',', '')) for n in re.findall(r'[\d,]+(?=\s)', line)]
        total, parts = numbers[0], numbers[1:]
        self.assertEqual(total, sum(parts), line)
        self.assertEqual(total, h['open_findings'])
        self.assertEqual(parts[0], sum(h['heat'].values()))  # the heat line under it splits this part
        self.assertTrue(issues.startswith(f"They are {h['open_issues']:,} distinct issue"), issues)
        self.assertNotIn(f"{total:,} finding", issues)
        _, text, html = report_digest.render(digest, None, 'a@example.org', 'https://x/u/')
        self.assertEqual(text.count(f'{total:,} items are tracked'), 1, text)
        self.assertNotIn(f'{total:,} findings in', text)  # the old second line repeated the total

    def test_the_fixed_tile_says_how_the_findings_were_fixed(self):
        CVEMatch.objects.filter(subdomain=self.likely_hosts[0]).update(remediation_status='fixed', remediation_updated_at=NOW + HOUR, remediation_by=self.org_admin)
        CVEMatch.objects.filter(subdomain=self.likely_hosts[1]).update(remediation_status='fixed', remediation_updated_at=NOW + HOUR,
                                                                      remediation_note='Closed automatically: fixed version read.')
        HygieneFinding.objects.filter(pk=self.cert.pk).update(remediation_status='fixed', remediation_updated_at=NOW + HOUR,
                                                             remediation_note=archive_closure.GONE + ' (last seen Nov 2).')
        self.assertLess(NOW + HOUR, END)
        digest = self.digest()
        self.assertEqual(digest['headline']['fixed'], 3)
        tile = {t['label']: t for t in report_digest._tiles(digest)}['Fixed this week']
        self.assertEqual(tile['note'], '1 marked fixed by a person, 1 found fixed by a later scan, 1 closed because the host was archived or went away')
        _, text, _ = report_digest.render(digest, None, 'a@example.org', 'https://x/u/')
        self.assertIn('- Fixed this week: 3 (1 marked fixed by a person, 1 found fixed by a later scan, 1 closed because the host was archived or went away)', text)


class PdfTests(Scene):
    def test_the_findings_pdf_lists_the_same_hosts_under_the_same_sentence(self):
        digest = self.digest()
        scope = self.scope(org='acme-org')
        data = report_data.collect(scope.svc_scope(), now=END, org=self.org_a)
        self.assertEqual([(g['key'], g['count'], [h['host'] for h in g['hosts']]) for g in data['needs_now']['groups']],
                         [(g['key'], g['count'], [h['host'] for h in g['hosts']]) for g in digest['needs_now']['groups']])
        self.assertEqual(data['needs_now']['headline'], digest['status']['headline'])
        html = render_to_string('cveFeed/report.html', {'r': data})
        self.assertIn('Needs you now', html)
        self.assertIn('www.acme.test (203.0.113.5)', html)
        self.assertIn('CVE-2099-4253 in NGINX Open Source 1.31.1', html)

    def test_a_host_report_has_no_needs_section(self):
        data = report_data.collect(self.web, host='www.acme.test', now=END)
        self.assertIsNone(data['needs_now'])


class AttachmentTests(Scene):
    def sub(self):
        return self.make(org=True, attach='pdf')

    def run_attachment(self, content):
        def build_file(scope, kind, fmt, closed, path, now):
            with open(path, 'wb') as fh:
                fh.write(content)
        sub = self.sub()
        _, scope = report_digests.access_problem(sub)
        with mock.patch('cveFeed.report_export.build_file', side_effect=build_file):
            return sub, scope, report_digests._attachment(scope, sub, END)

    def test_an_empty_pdf_is_never_attached_or_announced(self):
        for content in (b'', b'<html>not a pdf</html>'):
            sub, scope, attachment = self.run_attachment(content)
            tuple_, info, code, _ = attachment
            self.assertIsNone(tuple_)
            self.assertEqual((info['state'], code), ('failed', 'failed'))
            _, text, html = report_digest.render(self.digest(), sub, 'a@example.org', 'https://x/u/', attachment=info)
            for body in (text, html):
                self.assertNotIn('is attached', body)
                self.assertIn('could not be attached this time', body)

    def test_a_real_pdf_is_attached_whole_and_the_email_gives_its_size(self):
        pdf = b'%PDF-1.7\n' + b'x' * 300_000 + b'\n%%EOF\n'
        sub, scope, attachment = self.run_attachment(pdf)
        tuple_, info, code, size = attachment
        self.assertEqual((info['state'], code, size, info['size']), ('attached', 'pdf', len(pdf), '293 KB'))
        mail.outbox = []
        from cveFeed.models import ReportDelivery
        delivery = ReportDelivery.objects.create(subscription=sub, period_start=END - timedelta(days=7), period_end=END, status='sending',
                                                 recipients=[{'email': 'a@example.org', 'status': 'pending', 'error': '', 'transient': False}])
        report_digests._send(delivery, sub, self.digest(), attachment, ['a@example.org'])
        message = mail.outbox[0]
        self.assertEqual(message.attachments[0][1], pdf)  # the whole file, not an empty part
        self.assertIn(f"The full PDF report is attached ({tuple_[0]}, 293 KB).", message.body)

    def test_a_message_without_the_file_never_says_attached(self):
        sub = self.sub()
        from cveFeed.models import ReportDelivery
        delivery = ReportDelivery.objects.create(subscription=sub, period_start=END - timedelta(days=7), period_end=END, status='sending',
                                                 recipients=[{'email': 'a@example.org', 'status': 'pending', 'error': '', 'transient': False}])
        mail.outbox = []
        report_digests._send(delivery, sub, self.digest(), (None, {'state': 'attached', 'kind': 'pdf', 'filename': 'x.pdf'}, 'pdf', 10), ['a@example.org'])
        self.assertNotIn('is attached', mail.outbox[0].body)
        self.assertEqual(mail.outbox[0].attachments, [])
        self.assertEqual(delivery.attachment, 'failed')


class SituationsAgreeTests(Scene):
    def test_the_overview_counts_the_same_hosts_the_email_lists(self):
        from cveFeed import overview
        ids = list(self.scope(org='acme-org').ids)
        cache.clear()
        counts = overview.host_counts(situations.ranked(ids)[0])
        groups = {g['key']: g['count'] for g in needs_now.build(ids, 'https://x')['groups']}
        self.assertEqual(groups, {k: counts[k] for k in ('proven', 'likely', 'hygiene') if counts[k]})
