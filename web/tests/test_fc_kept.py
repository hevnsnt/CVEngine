"""Final review B2: the new end of a scan, the new words, and every surface that repeats them. Each test states the rule, so a failure is the defect."""
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.utils import timezone

from agentapi import services as svc
from agentapi.report_scope import ReportScope
from agentapi.services import Ctx
from cveFeed import counts, kept_findings, openvas_scan, proof, report_csv, report_data, report_digest, situations, triage, wpscan_scan
from cveFeed.models import BountyEngagement, BountyProgram, CVEEntry, CVEMatch, ProbeObservation, Triage
from cvengine.state_machines import ABORTED, SCAN, SUCCESS
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, Vulnerability
from tests import test_fb_kept, test_kept_findings


class B(test_kept_findings.KeptBase):
    def setUp(self):
        super().setUp()
        self.root = User.objects.create_superuser('fc', 'fc@example.test', 'x')

    def page(self):
        return {h['host']: (h['heat'], h['vuln_count']) for h in svc.list_hosts(Ctx(user=self.root), self.project.slug, {})['results']}

    def begin(self, tasks=None):
        scan, sub = self.later()
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=1, **({'tasks': tasks} if tasks else {}))
        scan.refresh_from_db()
        return scan, sub

    def end(self, scan, status=SUCCESS):
        if SCAN.move(ScanHistory.objects.filter(pk=scan.pk), status) and status == SUCCESS:
            kept_findings.carry(scan)

    def moved(self, address='192.0.2.99'):
        scan, sub = self.later(addresses=False)
        ip, new = IpAddress.objects.get_or_create(address=address)
        if new:
            ip.ports.add(Port.objects.create(number=443, service_name='https', product='nginx', state='open', protocol='tcp'))
        sub.ip_addresses.add(ip)
        return scan, sub


class TwoEndsTests(B):
    """Two scans of one host end at once. Each reads before the other commits: READ COMMITTED gives the second writer the row as the first left it."""

    def both(self, tasks):
        self.prove()
        one, _s = self.begin(tasks)
        two, _s = self.begin(tasks)
        real, done = kept_findings._move, []

        def meanwhile(scan, batch):
            if not done:
                done.append(1)
                self.end(one)  # the earlier scan commits between the read and the write of the later one
            return real(scan, batch)
        with mock.patch.object(kept_findings, '_move', meanwhile):
            self.end(two)
        return self.finding().scan_history_id, two.pk, self.page()['www.example.com']

    def test_two_full_scans(self):
        row, newest, page = self.both(None)
        self.assertEqual((row, page), (newest, ('fire', 1)))

    def test_two_assessments(self):
        row, newest, page = self.both(['host_pipeline'])
        self.assertEqual((row, page), (newest, ('fire', 1)))

    def test_control_one_after_the_other_in_either_order(self):
        for first, second in ((0, 1), (1, 0)):
            Vulnerability.objects.all().delete()
            self.prove()
            scans = [self.begin(['host_pipeline'])[0], self.begin(['host_pipeline'])[0]]
            self.end(scans[first])
            self.end(scans[second])
            self.assertEqual(self.page()['www.example.com'], ('fire', 1), (first, second))


class EndTests(B):
    def test_an_error_while_moving_does_not_hide_the_finding(self):
        self.prove()
        scan, _sub = self.begin()
        with mock.patch.object(kept_findings, '_move', side_effect=RuntimeError('deadlock detected')):
            self.end(scan)
        self.assertEqual(self.page()['www.example.com'], ('fire', 1))

    def test_control_the_scan_after_such_an_error_brings_it_back(self):
        self.prove()
        scan, _sub = self.begin()
        with mock.patch.object(kept_findings, '_move', side_effect=RuntimeError('deadlock detected')):
            self.end(scan)
        scan, _sub = self.begin()
        self.end(scan)
        self.assertEqual(self.page()['www.example.com'], ('fire', 1))

    def test_stopped_and_failed(self):
        self.prove()
        for status in (ABORTED, 0):
            scan, _sub = self.begin()
            self.end(scan, status)
            self.assertEqual((self.page()['www.example.com'], counts.exposed_host_count()), (('fire', 1), 1))


class OpenvasBase(B):
    def found(self, qod=99, kind='exploit', days=0):
        CVEEntry.objects.get_or_create(cve_id='CVE-2099-4242', defaults={'cvss': 9.8, 'title': 'x'})
        evidence = {'oid': '1.3.6.1.4.1.25623.1.0.1', 'name': 'Flaw', 'family': 'Web', 'port': '443/tcp', 'severity': 9.8, 'threat': 'High', 'qod': qod,
                    'qod_type': kind, 'result': 'seen', 'cves': ['CVE-2099-4242'], 'urls': []}
        ProbeObservation.objects.create(project_id=self.project.pk, domain_id=self.domain.pk, host=self.sub.name, probe=openvas_scan.PROBE, port=443, kind=openvas_scan.OBS_KIND,
                                        product='1.3.6.1.4.1.25623.1.0.1', outcome='found', confidence=0.99, source='openvas', evidence=evidence, observed_at=timezone.now() - timedelta(days=days))
        openvas_scan.apply_observations(self.sub)
        self.enterContext(mock.patch.object(openvas_scan, '_enabled', return_value=True))

    def rows(self):
        row = Vulnerability.objects.get(source='openvas')
        return row, CVEMatch.objects.filter(source='openvas').order_by('-pk').first()


class OpenvasTests(OpenvasBase):
    def test_a_running_scan_takes_an_openvas_finding_off_the_page_before_anyone_looked(self):
        self.found()
        before = self.page()['www.example.com']
        scan, _sub = self.begin()
        openvas_scan.carry_forward(scan)
        during = self.page()['www.example.com']
        self.end(scan, ABORTED)
        self.assertEqual((during, self.page()['www.example.com']), (before, before))

    def test_a_result_of_the_old_address_does_not_prove_the_new_server(self):
        self.found()
        row, match = self.rows()
        self.assertEqual((proof.finding_shown(row), proof.facet_of(match)), (True, 'proven'), 'control')
        scan, _sub = self.moved()
        openvas_scan.carry_forward(scan)
        kept_findings.carry(scan)
        row, match = self.rows()
        self.assertEqual(match.scan_history_id, scan.pk, 'control')
        self.assertEqual((proof.finding_shown(row), proof.facet_of(match)), (False, 'might_be_affected'), (match.template_address, row.description[:60]))


class WordsAgreeTests(B):
    def test_a_validated_finding_of_a_server_the_name_left_is_last_seen_everywhere(self):
        self.prove()
        (tri, _d), = triage.track(triage.vulnerabilities(Vulnerability.objects.all()))
        Triage.objects.filter(pk=tri.pk).update(validation_status='hit', validated_at=timezone.now())
        scan, _sub = self.moved()
        kept_findings.carry(scan)
        row = self.finding()
        self.assertTrue(row.description.startswith('Last seen on'), 'control')
        proven = Vulnerability.objects.filter(pk=row.pk).filter(situations.vulnerability_proven_q()).exists()
        entry = report_data._vulnerability_entry(Vulnerability.objects.select_related('subdomain', 'target_domain', 'triage').get(pk=row.pk), 'smoke')
        self.assertEqual((proven, entry['confirmed']), (False, False), entry['basis'])

    def test_one_of_two_addresses_left_and_nobody_knows_which_answered(self):
        extra = IpAddress.objects.create(address='192.0.2.11')
        extra.ports.add(Port.objects.create(number=443, service_name='https', product='nginx', state='open', protocol='tcp'))
        self.sub.ip_addresses.add(extra)
        self.prove()
        self.assertFalse(self.finding().ip_address, 'control: two addresses, so none is stored')
        scan, _sub = self.moved('192.0.2.11')
        kept_findings.carry(scan)
        self.assertTrue(self.finding().description.startswith('Last seen on'), self.finding().description[:40])

    def surfaces(self):
        ctx = Ctx(user=self.root)
        now = timezone.now()
        scope = ReportScope.__new__(ReportScope)
        row = Vulnerability.objects.select_related('subdomain', 'target_domain').get(scan_history__isnull=False, source__in=kept_findings.SOURCES)
        out = {'situations': situations.listing([self.project.pk])['results'][0]['counts'] if situations.listing([self.project.pk])['results'] else {},
               'detail': svc._vuln(row)['description'][:20], 'report': report_data._vulnerability_entry(row, 'smoke')['description'][:20],
               'model': triage.describe(row)['payload']['description'][:20]}
        del scope, ctx, now
        return out

    def test_kept_and_proven_or_not_says_one_thing_on_every_surface(self):
        self.prove()
        scan, _sub = self.later()
        kept_findings.carry(scan)
        got = self.surfaces()
        self.assertEqual({got[k][:9] for k in ('detail', 'report', 'model')}, {'Proven on'}, got)
        self.assertEqual(got['situations'].get('proven'), 1, got)
        from django.core.cache import cache
        cache.clear()
        Vulnerability.objects.all().delete()
        Triage.objects.all().delete()
        scan, sub = self.later()
        wpscan_scan.persist_report(scan, sub, 'https://www.example.com', test_fb_kept.PLUGIN)
        scan, sub = self.later()
        kept_findings.carry(scan)
        got = self.surfaces()
        self.assertEqual({got[k][:12] for k in ('detail', 'report', 'model')}, {'Last seen on'}, got)
        self.assertEqual(got['situations'].get('proven', 0), 0, got)


class BountyTests(B):
    def test_a_bug_bounty_project_keeps_its_findings_and_nothing_is_asked(self):
        from agentapi.models import SentinelTask
        program = BountyProgram.objects.create(platform='hackerone', handle='acme', name='Acme')
        for confirmed in (True, False):
            BountyEngagement.objects.all().delete()
            Vulnerability.objects.all().delete()
            BountyEngagement.objects.create(project=self.project, program=program, status='active', automated_ok=confirmed, policy_ack_at=timezone.now() if confirmed else None,
                                            ack_content_hash=program.content_hash)
            self.prove()
            scan, _sub = self.begin()
            self.end(scan)
            self.assertEqual((self.finding().scan_history_id, self.page()['www.example.com']), (scan.pk, ('fire', 1)))
        self.assertEqual(SentinelTask.objects.count(), 0)


class OtherSourcesTests(B):
    """What the other checks found, when the next scan did not look for it."""

    def after(self, source, template_id, **kw):
        Vulnerability.objects.create(source=source, template_id=template_id, name='x', severity=4, open_status=True, target_domain=self.domain, scan_history=self.scan, subdomain=self.sub,
                                     discovered_date=timezone.now(), response='y', **kw)
        before = self.page()['www.example.com']
        scan, _sub = self.begin()
        self.end(scan)
        return before, self.page()['www.example.com']

    def test_an_open_redis_when_no_sentinel_took_the_database_check(self):
        self.sub.ip_addresses.get().ports.add(Port.objects.create(number=6379, service_name='redis', state='open', protocol='tcp'))
        before, after = self.after('db_exposure', 'db-exposure-redis', http_url='redis://192.0.2.10:6379')
        self.assertEqual(after, before)

    def test_a_nuclei_finding_of_the_weekly_pass(self):
        before, after = self.after('nuclei', 'some-flaw', http_url='https://www.example.com/x')
        self.assertEqual(after, before)


class EmailTests(B):
    def email(self):
        from django.core.cache import cache
        from agentapi import report_scope
        cache.clear()
        now = timezone.now() + timedelta(minutes=5)
        digest = report_digest.build(report_scope.resolve(Ctx(user=self.root), project=self.project.slug), now - timedelta(days=7), now, 'weekly', now)
        _subject, text, _html = report_digest.render(digest)
        return [(f['title'], f['proven'], f['risk']) for f in digest['top_findings']], text

    def test_the_weekly_email_about_kept_findings(self):
        self.prove()
        scan, _sub = self.later()
        kept_findings.carry(scan)
        top, text = self.email()
        self.assertEqual([p for _t, p, _r in top], [True], top)
        scan, _sub = self.moved()
        kept_findings.carry(scan)
        top, text = self.email()
        self.assertEqual([p for _t, p, _r in top], [False], (top, text[:1500]))
        Vulnerability.objects.all().delete()
        wpscan_scan.persist_report(scan, scan.subdomain_set.get(), 'https://www.example.com', test_fb_kept.PLUGIN)
        scan, _sub = self.moved()
        kept_findings.carry(scan)
        top, text = self.email()
        self.assertFalse([t for t in top if t[1]], top)


class ApiTests(B):
    """REST and MCP of a kept finding that was only last seen."""

    def call(self, method, path, body=None):
        from agentapi.auth import create_token
        from tests.test_reviewer import call
        if not hasattr(self, 'token'):
            self.token = create_token(self.root, 'fc')[1]
        return call(self.token, method, path, body)

    def test_rest_and_mcp(self):
        import json
        self.prove()
        scan, _sub = self.moved()
        kept_findings.carry(scan)
        row, slug = self.finding(), self.project.slug
        said = {}
        for path in (f'vulnerabilities', f'findings?kind=vulnerability', f'findings/vulnerability/{row.pk}', 'situations', 'hosts', 'triage'):
            status, data = self.call('GET', f'/api/v1/projects/{slug}/{path}')
            self.assertEqual(status, 200, (path, data))
            said[path] = json.dumps(data)
        for tool, args in (('list_vulnerabilities', {}), ('list_findings', {}), ('get_finding', {'kind': 'vulnerability', 'id': row.pk}), ('list_situations', {}), ('list_hosts', {})):
            status, data = self.call('POST', '/mcp/', {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': tool, 'arguments': {'project': slug, **args}}})
            said['mcp ' + tool] = json.dumps(data)
        wrong = {name: text[max(0, text.find('Proven on') - 60):][:160] for name, text in said.items() if 'Proven on' in text or 'isError\": true' in text or '"isError": true' in text}
        import re as _re
        print('FC-WORDS', {k: sorted(set(_re.findall(r'[^"]{0,40}(?:[Pp]roven|[Cc]onfirmed|reproduced)[^"]{0,30}', v)))[:8] for k, v in said.items()}, flush=True)
        print('FC-API', {k: ('Last seen on' in v, len(v)) for k, v in said.items()}, flush=True)
        self.assertEqual(wrong, {})
        self.assertNotIn('"lead": "proven"', said['situations'])


class DayTwoTests(B):
    """A finding of the weekly template pass, and the daily assessment the day after, whose own pass has other templates."""

    def test_the_weekly_finding_stays_on_the_host_page(self):
        from cveFeed import ledger, nuclei_scan
        Vulnerability.objects.create(source='nuclei', template_id='some-flaw', name='x', severity=4, open_status=True, target_domain=self.domain, scan_history=self.scan, subdomain=self.sub,
                                     discovered_date=timezone.now(), response='y', http_url='https://www.example.com/x')
        ledger.record('nuclei-deep-target:x', ['www.example.com'], self.project.pk, self.scan)
        before = self.page()['www.example.com']
        pages = []
        for _day in range(2):  # the first pass of the day asks; a second one inside 24 hours is answered from the ledger
            scan, _sub = self.begin()
            with mock.patch.object(nuclei_scan, 'scan_targets', return_value=({'www.example.com'}, set(), set())):
                out = nuclei_scan._run_nuclei(scan.pk, lambda path, **kw: iter(()), tags=['nginx'], targets=['www.example.com'])
            during = self.page()['www.example.com']
            self.end(scan)
            pages.append((during, self.page()['www.example.com'], out.get('reused')))
        print('FC-DAY2', before, pages, flush=True)
        self.assertEqual([p[:2] for p in pages], [(before, before)] * 2)


assert report_csv and report_digest and Subdomain
