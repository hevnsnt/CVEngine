"""More ways to break the proof rules than the reviews tried (cveFeed.proof, cveFeed.template_proof): other addresses, other ports, other closures, other kinds of
template. Nothing reads Proven without the flaw's own answer, no affected host reads Ruled out, and what nobody knows stays undecided."""
import io
import json
from unittest import mock

from django.core.cache import cache
from django.core.management import call_command
from django.db.models import Q, Value
from django.test import SimpleTestCase
from django.utils import timezone

from cveFeed import (
    check_outcome, correlation, emergency_rule, fp_rules, proof, report_csv, report_data, situations, tasks, template_proof, templategen, upgrade_backfills, validation,
)
from cveFeed.models import CVEDetection, CVEEntry, CVEMatch, GeneratedTemplate, Triage
from startScan.models import CveId, IpAddress, Port, Vulnerability, VulnerabilityTags
from tests.test_proof_path import Base

ROOT = 'uid=0(root) gid=0(root) groups=0(root)'
NGINX = {'product': 'nginx', 'vendor': 'nginx'}


def cve_like(affected):
    return CVEEntry(id=1, cve_id='CVE-2099-1', affected=affected)


class JudgeVersion(SimpleTestCase):
    """What the affected entries of a CVE say of a version that was read (correlation.judge_version)."""

    def of(self, version, *ranges, stored=None, name='nginx', product='nginx', builds=None):
        entry = {'product': product, 'vendor': '', 'ranges': list(ranges), **({'builds': builds} if builds else {})}
        return correlation.judge_version(cve_like([entry] if ranges or builds else [{'product': product}]), version, [name], stored=stored)[0]

    def test_each_verdict(self):
        fix = {'introduced': '1.0.0', 'fixed': '1.26.0'}
        for version, want in (('1.20.1', 'inside'), ('1.26.0', 'outside'), ('1.27.1', 'outside'), ('1.25.5', 'inside'), ('', ''), ('unknown', '')):
            with self.subTest(version):
                self.assertEqual(self.of(version, fix), want)

    def test_a_version_inside_another_range_of_the_cve_is_not_outside(self):
        """The range the match was made on is one of several: reading it alone called an affected 1.27.0 fixed."""
        first, second = {'introduced': '1.0.0', 'fixed': '1.26.0'}, {'introduced': '1.27.0', 'fixed': '1.27.3'}
        self.assertEqual(self.of('1.27.1', first, second, stored=first), 'inside')
        self.assertEqual(self.of('1.27.3', first, second, stored=first), 'outside')

    def test_a_version_that_names_only_the_line_is_on_neither_side(self):
        for version, rng in (('7.2', {'introduced': '7.2.0', 'fixed': '7.2.5'}), ('7.2', {'introduced': '6.0', 'lastAffected': '7.2.4'}), ('2.4', {'fixed': '2.4.50'})):
            with self.subTest(version, rng=rng):
                self.assertEqual(self.of(version, rng), 'unplaced')

    def test_no_range_is_said_as_no_range(self):
        self.assertEqual(self.of('1.20.1'), 'no_range')
        self.assertEqual(self.of('1.20.1', {'introduced': 'unspecified'}), 'no_range')
        self.assertEqual(self.of('1.20.1', {'introduced': '0'}), 'inside')  # "every version", exactly as a scan's correlation reads it
        self.assertEqual(self.of('1.20.1', name='nginx', product='another product'), 'no_range')

    def test_the_stored_range_decides_when_the_record_names_the_product_no_more(self):
        fix = {'introduced': '1.0.0', 'fixed': '1.26.0'}
        self.assertEqual(self.of('1.20.1', product='something else', stored=fix), 'inside')
        self.assertEqual(self.of('1.27.1', product='something else', stored=fix), 'outside')

    def test_a_listed_build_is_inside_and_a_version_off_a_closed_list_is_not(self):
        self.assertEqual(self.of('17.9.4', builds=['17.9.4'], name='ios xe', product='ios xe'), 'inside')
        self.assertEqual(self.of('17.9.5', builds=['17.9.4'], name='ios xe', product='ios xe'), 'outside')


class Answers(SimpleTestCase):
    """What a stored exchange shows by itself (template_proof.answer_shows)."""

    def test_the_answer_the_request_and_no_echo_are_all_needed(self):
        says = template_proof.answer_shows
        for sent, back in (('GET /?cmd=id HTTP/1.1', ROOT), ('POST / HTTP/1.1\r\n\r\n{"cmd":"id"}', ROOT), ('GET /..%2f..%2fetc%2fpasswd HTTP/1.1', 'root:x:0:0:root:/root:/bin/bash'),
                           ('GET /?f=c:/windows/win.ini HTTP/1.1', '; for 16-bit app support'), ('POST / HTTP/1.1\r\n\r\nwhoami', 'nt authority\\system')):
            with self.subTest(sent):
                self.assertTrue(says(sent, back))
        for sent, back in (('GET / HTTP/1.1', ROOT), ('GET /?id=5 HTTP/1.1', ROOT), (f'GET /?q={ROOT}&c=;id; HTTP/1.1', ROOT), ('GET /?cmd=id HTTP/1.1', 'Command not allowed: id'),
                           ('GET /etc/passwd HTTP/1.1', 'the file /etc/passwd was refused'), ('GET /?u=root:x:0:0:root:/root&f=/etc/passwd HTTP/1.1', 'root:x:0:0:root:/root:/bin/sh'),
                           ('', ROOT), ('GET /?cmd=id HTTP/1.1', '')):
            with self.subTest(sent, back=back):
                self.assertEqual(says(sent, back), '')

    def test_a_callback_needs_a_protocol(self):
        self.assertTrue(template_proof.answer_shows('', '', {'protocol': 'dns'}))
        for nothing in (None, {}, {'protocol': ''}, 'dns'):
            self.assertEqual(template_proof.answer_shows('', '', nothing), '')


class PinnedReviews(SimpleTestCase):
    """The reviews of the second round, each pinned to the text that was read."""

    def test_every_pin_names_a_text_of_the_release_and_a_review(self):
        reviews = json.loads(template_proof.REVIEWS.read_text(encoding='utf-8'))
        built = {row['id']: row for row in json.loads(template_proof.DATA.read_text(encoding='utf-8'))['templates']}
        for template_id, pin in reviews['pins'].items():
            with self.subTest(template_id):
                row = built[template_id]
                self.assertTrue(row['sha256'].endswith(pin))
                review = reviews['reviews'][row['path']]
                now = template_proof.installed(row['path'])
                self.assertEqual((now['proof'], now['basis'], now['why']), (review['proof'], template_proof.REVIEW, review['why']))
                self.assertEqual(template_id in template_proof.proof_ids(), review['proof'])
                self.assertNotIn(template_id, template_proof.unread_ids())
        rows = template_proof._data()['templates']
        self.assertEqual((len(rows), sum(r['proof'] for r in rows), sum(r['basis'] == template_proof.UNREAD for r in rows)), (595, 256, 263))  # docs/PIPELINE.md

    def test_a_pin_of_another_text_counts_for_nothing(self):
        import tempfile
        from pathlib import Path
        reviews = json.loads(template_proof.REVIEWS.read_text(encoding='utf-8'))
        reviews['pins']['CVE-2010-1871'] = '0' * 12
        template_proof._data.cache_clear()
        self.addCleanup(template_proof._data.cache_clear)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'reviews.json'
            path.write_text(json.dumps(reviews), encoding='utf-8')
            with mock.patch.object(template_proof, 'REVIEWS', path):
                row = next(r for r in template_proof._data()['templates'] if r['id'] == 'CVE-2010-1871')
        self.assertEqual((row['proof'], row['basis']), (False, template_proof.UNREAD))

    def test_a_template_that_matches_on_a_callback_alone_is_left_to_the_stored_callback(self):
        """Its answer shows nothing, so the template is no proof by itself: the callback that is stored decides."""
        for template_id in ('CVE-2016-1555', 'CVE-2020-7796', 'CVE-2021-1498', 'CVE-2021-26855', 'CVE-2022-30525', 'CVE-2024-21893'):
            self.assertIn(template_id, template_proof.unread_ids())


class Stored(Base):
    """A confirmation and its finding as an older release stored them."""

    def stored(self, cve_id, request, response, host='www.example.com', address='192.0.2.10', source='nuclei-cve', template_id=None, **vuln):
        cve = CVEEntry.objects.filter(cve_id=cve_id).first() or CVEEntry.objects.create(cve_id=cve_id, cvss=9.8, kev=True, affected=[], published_at=timezone.now())
        sub = self.host(host, '', address)
        template_id = template_id or cve_id
        m = self.match(sub, cve=cve, template_result='vulnerable', template_id=template_id, template_tested_at=timezone.now())
        CVEMatch.objects.filter(pk=m.pk).update(evidence={k: v for k, v in m.evidence.items() if k != 'result'})  # the answer is kept with the finding alone
        v = Vulnerability.objects.create(name=cve_id, severity=4, source=source, subdomain=sub, target_domain=self.domain, template_id=template_id, open_status=True,
                                         scan_history=self.scan, discovered_date=timezone.now(), request=request, response=response, **vuln)
        v.cve_ids.add(CveId.objects.get_or_create(name=cve_id)[0])
        self.track(m)
        return m, v

    def proven(self, v):
        """What Situations, the emergency rule and the one finding say: they must agree."""
        cache.clear()  # the listing is kept for a moment
        CVEEntry.objects.update(kev=True)  # so a proven one is an emergency
        ready = emergency_rule.items([self.project.pk], vulnerabilities=[v.pk])[0]
        one = proof.finding_shown(Vulnerability.objects.get(pk=v.pk))
        tier = Vulnerability.objects.annotate(tier=situations.finding_tier('vulnerability', Q(pk__in=[]))).get(pk=v.pk).tier
        self.assertEqual((bool(ready), tier == situations.PROVEN), (one, one))
        if not one and not CVEMatch.objects.filter(proof.shown_q()).exists():
            self.assertNotIn('Proven: ', json.dumps(situations.listing([self.project.pk]), default=str))
        return one


class Judged(Stored):
    def test_an_unread_template_whose_answer_is_the_output_of_the_command_is_proven_everywhere(self):
        m, v = self.stored('CVE-2021-38647', 'POST /wsman HTTP/1.1\r\n\r\n<p:command>id</p:command>', f'HTTP/1.1 200 OK\r\n\r\n{ROOT}')
        found = self.decide(m)
        self.assertEqual(found['state'], proof.PROVEN, found['summary'])
        self.assertTrue(self.proven(v))

    def test_an_unread_template_with_any_other_answer_says_nobody_judged_it(self):
        unread = template_proof.unread_ids()[0]
        m, v = self.stored(unread, 'GET / HTTP/1.1', 'HTTP/1.1 200 OK\r\n\r\n<title>Product</title>')
        found = self.decide(m)
        self.assertEqual((found['state'], found['fact']['key']), (proof.NEEDS_FACT, 'check_unjudged'), found['summary'])
        self.assertFalse(self.proven(v))
        call_command('recheck_installed_version_hits', '--apply', stdout=io.StringIO())
        m.refresh_from_db()
        v.refresh_from_db()
        self.assertEqual((m.template_result, v.remediation_status), ('vulnerable', 'open'))

    def test_a_callback_is_proof_for_an_unread_template_and_not_for_one_a_review_refused(self):
        call = {'protocol': 'dns', 'remote_address': '192.0.2.10', 'timestamp': '2026-12-31T00:00:00Z'}
        m, v = self.stored('CVE-2024-21893', 'POST / HTTP/1.1', '', oast_interaction=call)
        found = self.decide(m)
        self.assertEqual(found['state'], proof.PROVEN, found['summary'])
        self.assertIn('dns call from 192.0.2.10', found['proof']['came_back'])
        self.assertTrue(self.proven(v))
        m, v = self.stored('CVE-2020-2551', 'GET / HTTP/1.1', 'x', host='b.example.com', address='192.0.2.11', oast_interaction=call)
        self.assertNotEqual(self.decide(m)['state'], proof.PROVEN)
        self.assertFalse(proof.finding_shown(v))

    def test_a_check_known_to_show_nothing_is_still_corrected(self):
        m, v = self.stored('CVE-2020-2551', 'GET /console HTTP/1.1', 'HTTP/1.1 200 OK\r\n\r\nWebLogic 12.2.1.3')
        call_command('recheck_installed_version_hits', '--apply', stdout=io.StringIO())
        m.refresh_from_db()
        v.refresh_from_db()
        self.assertEqual((m.template_result, v.remediation_status), ('presence', 'false_positive'))

    def test_a_written_check_nobody_judged_is_left_alone(self):
        GeneratedTemplate.objects.create(cve_entry=self.cve, template_id='cve-2099-7001', status='valid', path='/x/cve-2099-7001.yaml',
                                         yaml='id: cve-2099-7001\ninfo: {name: x, severity: high}\nhttp:\n  - method: POST\n    path: ["{{BaseURL}}/x"]\n    matchers: [{type: word, words: ["debug console"]}]\n')
        m, v = self.stored('CVE-2099-7001', 'POST /x HTTP/1.1', 'HTTP/1.1 200 OK\r\n\r\ndebug console', template_id='cve-2099-7001')
        call_command('recheck_installed_version_hits', '--apply', stdout=io.StringIO())
        m.refresh_from_db()
        v.refresh_from_db()
        self.assertEqual((m.template_result, v.remediation_status), ('vulnerable', 'open'))
        self.assertNotEqual(self.decide(m)['state'], proof.PROVEN)

    def test_a_new_unread_hit_never_lowers_a_confirmation_and_files_its_answer(self):
        unread = next(i for i in template_proof.unread_ids() if i.startswith('CVE-'))
        m, v = self.stored(unread, 'GET / HTTP/1.1', 'HTTP/1.1 200 OK\r\n\r\nx')
        outcome = {'host': 'www.example.com', 'vulnerable': True, 'template_evidence': templategen.PRESENCE_EVIDENCE, 'unjudged': 'installed',
                   'hit': {'host': 'www.example.com', 'matched-at': 'https://www.example.com/', 'template-id': unread, 'request': 'GET /', 'response': 'x', 'info': {'name': unread, 'severity': 'high'}}}
        templategen.record_outcomes(m.cve_entry, [outcome], project=self.project.pk, template_id=unread)
        m.refresh_from_db()
        v.refresh_from_db()
        self.assertEqual((m.template_result, v.remediation_status), ('vulnerable', 'open'))


class ScannerFindings(Stored):
    """Every page asks one rule for a scanner finding that names a CVE."""

    def test_which_answers_count(self):
        proven = next(i for i in template_proof.proof_ids() if i.startswith('CVE-') and i not in template_proof.marks())
        cases = (('proof template', proven, 'nuclei', 'an answer', True), ('proof template, no answer', proven, 'nuclei', '', False),
                 ('unknown template', 'CVE-2099-7001', 'nuclei', 'an answer', False), ('refused template', 'CVE-2020-2551', 'nuclei', 'an answer', False),
                 ('bbot names a CVE', 'CVE-2099-7001', 'bbot', 'an answer', False), ('a person entered it', 'CVE-2099-7001', 'manual', '', False))
        for n, (what, cve_id, source, response, want) in enumerate(cases):
            with self.subTest(what):
                _m, v = self.stored(cve_id, 'GET / HTTP/1.1', response, host=f'c{n}.example.com', address=f'192.0.2.{40 + n}', source=source)
                CVEMatch.objects.all().delete()  # the finding alone
                self.assertEqual(self.proven(v), want)
                v.delete()

    def test_a_host_that_moved_and_a_hit_the_screen_could_not_rule_out(self):
        proven = next(i for i in template_proof.proof_ids() if i.startswith('CVE-') and i not in template_proof.marks())
        _m, v = self.stored(proven, 'GET / HTTP/1.1', 'an answer', source='nuclei', ip_address='192.0.2.10')
        self.assertTrue(self.proven(v))
        v.subdomain.ip_addresses.set([IpAddress.objects.create(address='198.51.100.7')])
        self.assertFalse(self.proven(v))
        v.subdomain.ip_addresses.set(IpAddress.objects.filter(address='192.0.2.10'))
        v.tags.add(VulnerabilityTags.objects.create(name='unscreened-same-body'))
        self.assertFalse(self.proven(v))

    def test_a_scanner_finding_folded_into_the_issue_of_a_cve_asks_for_no_guide_of_a_match(self):
        proven = next(i for i in template_proof.proof_ids() if i.startswith('CVE-') and i not in template_proof.marks())
        m, first = self.stored(proven, 'GET / HTTP/1.1', 'an answer', source='nuclei')
        CVEMatch.objects.filter(pk=m.pk).update(template_address='192.0.2.10', evidence={**m.evidence, 'result': 'an answer'})
        self.assertEqual(proof.facet_of(CVEMatch.objects.get(pk=m.pk)), 'proven')
        self.assertTrue(self.proven(first))
        other, _v = self.stored(proven, 'GET / HTTP/1.1', '', host='b.example.com', address='192.0.2.11', source='nuclei')
        other.delete()  # the second host has the scanner finding alone, and its answer was not kept
        with mock.patch('agentapi.services._confirm_guide', return_value=None) as guide:
            issue = next(i for i in report_data.collect(self.project)['issues'] if proven in i['title'])
        self.assertEqual({(m['kind'], m['confirmed']) for m in issue['members']}, {('cve', True), ('scanner', False)})  # precondition: one issue, only the match is confirmed
        self.assertEqual([c.args[0] for c in guide.call_args_list if not isinstance(c.args[0], CVEMatch)], [])

    def test_a_validation_hit_of_a_refused_template_is_not_proof(self):
        for n, (cve_id, want) in enumerate((('CVE-2020-2551', False), ('CVE-2099-7001', True))):
            _m, v = self.stored(cve_id, 'GET /', 'x', host=f'v{n}.example.com', address=f'192.0.2.{60 + n}', source='nuclei')
            Triage.objects.create(project=self.project, domain=self.domain, host=v.subdomain.name, kind='nuclei', vulnerability=v, validation_status='hit')
            with self.subTest(cve_id):
                self.assertEqual(self.proven(v), want)
                row = Vulnerability.objects.annotate(heat_rank=Value(3), sev=Value(4)).select_related('subdomain', 'target_domain__project').get(pk=v.pk)
                self.assertEqual(report_data._instance('scanner', row, False)['basis'], 'Confirmed' if want else 'Detected')
                self.assertEqual(report_csv._entry('scanner', row, '')['Basis'].startswith('Confirmed'), want)

    def test_an_openvas_package_result_is_no_proof_on_situations_either(self):
        for n, (qod_type, want) in enumerate((('package', False), ('registry', False), ('remote_active', False), ('exploit', True), ('remote_vul', True))):
            oid = f'openvas:1.3.6.{n}'
            m, v = self.stored('CVE-2099-7001', '', 'result', host=f'o{n}.example.com', address=f'192.0.2.{80 + n}', source='openvas', template_id=oid)
            CVEMatch.objects.filter(pk=m.pk).update(source='openvas', evidence={'qod_type': qod_type, 'qod': 97, 'result': 'seen', 'ip': f'192.0.2.{80 + n}'})
            v.tags.add(VulnerabilityTags.objects.get_or_create(name='qod-confirmed')[0])
            with self.subTest(qod_type):
                self.assertEqual(self.proven(v), want)
                self.assertEqual(proof.facet_of(CVEMatch.objects.get(pk=m.pk)) == 'proven', want)


class Places(Base):
    """The matched service is an address and a port."""

    def setUp(self):
        super().setUp()
        self.cve.kev = True
        self.cve.save()

    def correlate(self):
        with mock.patch('cveFeed.triage.run_triage', return_value={'asked': 0}):
            tasks.correlate_cve_rows([self.cve])

    def add(self, sub, address, version, number=443, state='open', **port):
        ip = IpAddress.objects.filter(address=address).first() or IpAddress.objects.create(address=address)
        ip.ports.add(Port.objects.create(number=number, service_name='https', product='nginx', version=version, state=state, protocol='tcp', cpe='cpe:/a:nginx:nginx' + (f':{version}' if version else ''), **port))
        sub.ip_addresses.add(ip)

    def read(self, m, *steps):
        row = Triage.objects.filter(match=m).first() or self.track(m)[0]
        now = timezone.now()
        row.validation_steps = [{'kind': kind, 'target': target, 'result': result, 'ran_at': (now + timezone.timedelta(hours=hours)).isoformat(), 'summary': 'read', **more}
                                for kind, target, result, hours, more in steps]
        proof.note_reading(row)
        row.save()
        return self.decide(m)['state']

    def test_which_reading_rules_the_match_out(self):
        fixed, bad = 'version_changed', 'reaffirmed'
        for name, steps, want in (
                ('the matched place, fixed', [('nmap_sv', '192.0.2.10:443', fixed, 1, {})], True),
                ('another address, fixed', [('nmap_sv', '192.0.2.11:443', fixed, 1, {})], False),
                ('another port of the address, fixed', [('nmap_sv', '192.0.2.10:8443', fixed, 1, {})], False),
                ('by name, the address not known', [('http_head', 'https://www.example.com/', fixed, 1, {})], False),
                ('by name, kept on the other address', [('http_head', 'https://www.example.com/', fixed, 1, {'ip': '192.0.2.11'})], False),
                ('by name, kept on the matched address', [('http_head', 'https://www.example.com/', fixed, 1, {'ip': '192.0.2.10'})], True),
                ('the matched place fixed, the other still affected', [('nmap_sv', '192.0.2.10:443', fixed, 1, {}), ('nmap_sv', '192.0.2.11:443', bad, 1, {})], False),
                ('two reads of one place disagree in one run', [('http_head', 'https://www.example.com/', bad, 1, {'ip': '192.0.2.10'}), ('nmap_sv', '192.0.2.10:443', fixed, 2, {})], False),
                ('an old affected read, a new fixed one', [('http_head', 'https://www.example.com/', bad, 1, {'ip': '192.0.2.10'}), ('nmap_sv', '192.0.2.10:443', fixed, 48, {})], True),
                ('fixed first, affected again', [('http_head', 'https://www.example.com/', fixed, 1, {'ip': '192.0.2.10'}), ('nmap_sv', '192.0.2.10:443', bad, 48, {})], False)):
            with self.subTest(name):
                sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
                sub.ip_addresses.add(IpAddress.objects.create(address='192.0.2.11'))
                m = self.match(sub)
                self.assertEqual(self.read(m, *steps) == proof.RULED_OUT, want)
                sub.delete()
                IpAddress.objects.all().delete()

    def test_the_other_address_has_the_fixed_build_and_the_affected_one_is_gone_from_the_inventory(self):
        for state in ('closed', 'filtered'):
            with self.subTest(state):
                sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
                self.add(sub, '192.0.2.11', '1.24.0')
                self.correlate()
                m = CVEMatch.objects.get(subdomain=sub, cve_entry=self.cve)
                self.track(m)
                Port.objects.filter(version='1.18.0').update(state=state)
                self.correlate()
                self.assertNotEqual(self.decide(m)['state'], proof.RULED_OUT)
                sub.delete()
                IpAddress.objects.all().delete()

    def test_the_matched_place_itself_read_as_fixed_rules_the_match_out(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        self.add(sub, '192.0.2.11', '1.24.0')
        self.correlate()
        m = CVEMatch.objects.get(subdomain=sub, cve_entry=self.cve)
        self.track(m)
        Port.objects.filter(version='1.18.0').update(version='1.25.0', cpe='cpe:/a:nginx:nginx:1.25.0')
        self.correlate()
        self.assertEqual(self.decide(m)['state'], proof.RULED_OUT)

    def test_a_technology_on_a_host_with_two_addresses_is_not_ruled_out(self):
        from startScan.models import Technology
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        sub.ip_addresses.add(IpAddress.objects.create(address='192.0.2.11'))
        m = self.match(sub)
        CVEMatch.objects.filter(pk=m.pk).update(source='tech', evidence={'source': 'tech', 'url': 'https://www.example.com/'})
        Port.objects.all().delete()
        sub.technologies.add(Technology.objects.create(name='nginx:1.24.0'))
        self.assertEqual(proof.reads_outside([CVEMatch.objects.get(pk=m.pk)]), set())
        sub.ip_addresses.remove(IpAddress.objects.get(address='192.0.2.11'))
        self.assertEqual(proof.reads_outside([CVEMatch.objects.get(pk=m.pk)]), {m.pk})

    def test_a_patched_copy_does_not_speak_for_an_unpatched_one(self):
        """Two copies of one version, one a build the distribution fixed: the row of the host is the one that is not fixed, whichever was read last."""
        base = {'template_result': '', 'version_in_range': True, 'evidence': {}}
        patched, plain = {**base, 'distro_status': 'patched'}, {**base, 'distro_status': 'no_data'}
        self.assertGreater(correlation._row_strength(plain), correlation._row_strength(patched))


class ReadAgain(Base):
    """A version that was read is judged by the ranges the CVE has now."""

    def unversioned(self, affected, address='192.0.2.10'):
        self.cve.affected, self.cve.kev = affected, True
        self.cve.save()
        m = self.match(self.host('www.example.com', '', address), version='', in_range=None)
        CVEMatch.objects.filter(pk=m.pk).update(source='product', evidence={'source': 'port', 'ip': address, 'port': 443, 'seen_source': 'port', 'raw_version': '', 'product_unversioned': True})
        return m, self.track(m)[0]

    def old_step(self, row, version, target='192.0.2.10:443'):
        """What the release before wrote: the summary alone says the version."""
        row.validation_steps = [{'kind': 'nmap_sv', 'target': target, 'result': 'observed', 'ran_at': timezone.now().isoformat(), 'summary': f'nmap reports nginx {version} (method probed)'}]
        row.save()

    def test_the_words_never_say_hidden_once_a_version_was_read(self):
        for affected, version, state, words in (
                ([{**NGINX, 'ranges': [{'introduced': '1.0.0', 'fixed': '1.26.0'}]}], '1.20.1', proof.NEEDS_FACT, 'nginx 1.20.1 was read on 192.0.2.10:443 and is inside the affected range'),
                ([{**NGINX}], '1.20.1', None, 'The CVE names no affected range for it'),
                ([{**NGINX, 'ranges': [{'introduced': '1.20.0', 'fixed': '1.20.4'}]}], '1.20', None, 'cannot place that version')):
            with self.subTest(words):
                m, row = self.unversioned(affected)
                self.old_step(row, version)
                proof.judge_readings(project_id=self.project.pk)
                for template in (('', ''), proof.LIGHT):
                    found = self.decide(m, template)
                    self.assertNotIn('hides', found['summary'])
                    self.assertIn(words, found['summary'])
                    self.assertNotIn(found['state'], (proof.PROVEN, proof.RULED_OUT))
                    self.assertNotEqual(found['fact']['key'], 'version')
                m.subdomain.delete()
                IpAddress.objects.all().delete()

    def test_an_old_reading_is_judged_after_the_update_and_again_when_the_range_changes(self):
        m, row = self.unversioned([{**NGINX, 'ranges': [{'introduced': '1.0.0', 'fixed': '1.26.0'}]}])
        self.old_step(row, '1.27.1')
        self.assertNotEqual(self.decide(m)['state'], proof.RULED_OUT)
        out = io.StringIO()
        call_command('judge_version_readings', stdout=out)
        self.assertIn('would change 1', out.getvalue())
        self.assertNotEqual(self.decide(m)['state'], proof.RULED_OUT)
        call_command('judge_version_readings', '--apply', stdout=io.StringIO())
        found = self.decide(m)
        self.assertEqual(found['state'], proof.RULED_OUT)
        self.assertIn('1.27.1', ' '.join(found['evidence']))
        self.cve.affected = [{**NGINX, 'ranges': [{'introduced': '1.0.0', 'fixed': '1.28.0'}]}]  # the advisory is widened: the ruling is taken back
        self.cve.save()
        proof.judge_readings(cves=[self.cve.pk])
        found = self.decide(m)
        self.assertNotEqual(found['state'], proof.RULED_OUT)
        self.assertIn('inside the affected range', found['summary'])

    def test_a_reading_of_another_address_rules_nothing_out_and_says_so(self):
        m, row = self.unversioned([{**NGINX, 'ranges': [{'introduced': '1.0.0', 'fixed': '1.26.0'}]}])
        m.subdomain.ip_addresses.add(IpAddress.objects.create(address='192.0.2.11'))
        self.old_step(row, '1.27.1', '192.0.2.11:443')
        proof.judge_readings()
        found = self.decide(m)
        self.assertNotIn(found['state'], (proof.PROVEN, proof.RULED_OUT))
        self.assertIn('not the service this was matched on', found['summary'])

    def test_a_validation_reads_another_range_of_the_cve(self):
        self.cve.affected = [{**NGINX, 'ranges': [{'introduced': '1.0.0', 'fixed': '1.20.0'}, {'introduced': '1.27.0', 'fixed': '1.27.3'}]}]
        self.cve.save()
        m = self.match(self.host('www.example.com', '1.18.0', '192.0.2.10'))
        (row,) = self.track(m)
        subject = validation.subject_for(row, CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=m.pk))
        said = validation.interpret(subject, {'kind': 'nmap_sv'}, {'status': 'observed', 'summary': 'nmap reports nginx 1.27.1', 'observed': {'product': 'nginx', 'version': '1.27.1'}})
        self.assertEqual((said['status'], said['read']['range']), ('reaffirmed', {'introduced': '1.27.0', 'fixed': '1.27.3'}))


class SmallerItems(Base):
    def test_a_held_check_is_the_reason_not_the_setting_of_the_written_ones(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2023-1389', cvss=8.8, kev=True, affected=[], published_at=timezone.now())
        CVEDetection.objects.create(cve_entry=cve, strategy={'remote_checks': [], 'validation': {'remote_determinable': 'yes', 'attack_vector': 'network'}})
        out = check_outcome.of(cve, validation.resolve_template(cve.cve_id))
        self.assertEqual(out['code'], check_outcome.HELD)
        self.assertIn('has not allowed it', out['text'])
        found = self.decide(self.match(self.host('www.example.com', '1.18.0', '192.0.2.10'), cve=cve), validation.resolve_template(cve.cve_id))
        self.assertEqual((found['state'], found['check']['by'], found['summary'].count('is held')), (proof.NEEDS_FACT, 'owner', 1), found['summary'])

    def test_missed_checks_open_again_in_bounded_runs_the_known_exploited_first(self):
        from cveFeed.models import AgentActivity
        kev = CVEEntry.objects.create(cve_id='CVE-2099-7100', cvss=5.0, kev=True, affected=self.cve.affected, published_at=timezone.now())
        ids = [self.match(self.host(f'h{n}.example.com', '1.18.0', f'192.0.2.{100 + n}'), cve=kev if n == 6 else None, template_result='no_match', template_id='x',
                          template_tested_at=timezone.now()).pk for n in range(7)]
        CVEMatch.objects.filter(pk__in=ids).update(remediation_status='false_positive', remediation_note=fp_rules.PREFIX[fp_rules.NOT_REPRODUCED] + ' x')
        opened, before = CVEMatch.objects.filter(pk__in=ids, remediation_status='open'), AgentActivity.objects.count()
        for want in (3, 6):
            with self.assertRaises(upgrade_backfills.Unfinished):
                call_command('reopen_missed_checks', '--apply', '--limit', '3', stdout=io.StringIO())
            self.assertEqual(opened.count(), want)
            self.assertTrue(opened.filter(pk=ids[6]).exists())
        call_command('reopen_missed_checks', '--apply', '--limit', '3', stdout=io.StringIO())
        self.assertEqual(opened.count(), 7)
        self.assertLessEqual(AgentActivity.objects.count() - before, 3)  # at most one line a run, with the number
