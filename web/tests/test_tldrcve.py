"""Issue 1013: tl;drCVE (https://tldrcve.com) as a threat-intel source. Its index is read daily, the page file of a write-up that names a matched
CVE is read for the affected conditions and fixed versions, AI triage gets it as a hint, the triage signature follows its verdict and update,
and the match detail shows it with its CC BY 4.0 credit. Fixtures are recorded answers (tests/fixtures/tldrcve/README.md)."""
import json
import os
import pathlib
import tempfile
from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import intel, triage
from cveFeed.models import CVEEntry, CVEMatch, IntelSource
from dashboard.models import Org, Project
from startScan.models import ScanHistory, Subdomain
from scanEngine.models import EngineType
from targetApp.models import Domain
from tests.test_intel import Resp, fake_get

FIXTURES = pathlib.Path(__file__).parent / 'fixtures' / 'tldrcve'
INDEX = (FIXTURES / 'cves.json').read_bytes()
PAGE = (FIXTURES / 'wp-rocket-rce.json').read_bytes()
CVE = 'CVE-2026-125812'  # WP Rocket RCE, the newest page of the recorded index
COMMANDS = [item['cmd'] for item in json.loads(PAGE)['affected'] if item.get('cmd')] + \
           [item['cmd'] for item in json.loads(PAGE)['do'] if item.get('cmd')]


class ParseTests(SimpleTestCase):
    def test_the_index_gives_each_cve_its_page_brief(self):
        data = intel.parse_tldrcve(INDEX)
        doc = json.loads(INDEX)
        named = {c for p in doc['pages'] for c in p['cves']}
        self.assertEqual(set(data), named)
        brief = data[CVE]
        self.assertEqual({k: brief[k] for k in ('slug', 'url', 'verdict', 'scare', 'scare_label', 'exploit', 'attacks', 'no_login', 'updated')},
                         {'slug': 'wp-rocket-rce', 'url': 'https://tldrcve.com/wp-rocket-rce/', 'verdict': 'if', 'scare': 2.8,
                          'scare_label': 'Check today', 'exploit': 'demonstrated', 'attacks': 'seen', 'no_login': True, 'updated': '2026-12-02'})
        self.assertTrue(brief['tldr'].startswith('WP Rocket, a WordPress caching plugin'))
        listed = [p for p in doc['pages'] if p['kev'] and p['cves']][0]
        self.assertEqual(data[listed['cves'][0]]['kev'], listed['kev']['added'])  # the index writes KEV as {added, due}

    def test_a_cve_two_pages_name_keeps_the_newest_page(self):
        raw = json.dumps({'pages': [{'slug': 'newer', 'cves': ['CVE-2099-0001'], 'verdict': 'now', 'updated': '2026-12-02'},
                                    {'slug': 'older', 'cves': ['CVE-2099-0001', 'CVE-2099-0002'], 'verdict': 'watch', 'updated': '2026-11-01'},
                                    {'slug': '../etc', 'cves': ['CVE-2099-0003']}, {'slug': 'odd', 'cves': ['CVE-2099-0004'], 'verdict': 'maybe', 'scare': 9}]})
        data = intel.parse_tldrcve(raw)
        self.assertEqual((data['CVE-2099-0001']['slug'], data['CVE-2099-0002']['slug']), ('newer', 'older'))
        self.assertNotIn('CVE-2099-0003', data)  # a slug that is not a plain page name is never fetched or linked
        self.assertEqual((data['CVE-2099-0004']['verdict'], data['CVE-2099-0004']['scare']), ('', None))

    def test_a_page_keeps_its_conditions_and_fixes_and_never_a_command(self):
        page = intel.parse_tldrcve_page(PAGE, 'wp-rocket-rce')
        self.assertEqual([a['label'] for a in page['affected']],
                         ['WP Rocket older than 3.24.2', 'A risky setting is on', 'Attackers can reach the site'])
        self.assertEqual(page['fixed_in'], [{'product': 'WP Rocket', 'line': '3.24', 'fixed': '3.24.2'}])
        self.assertEqual(page['updated'], '2026-12-02')
        text = json.dumps(page)
        self.assertTrue(COMMANDS)
        for command in COMMANDS:
            self.assertNotIn(command, text)
        self.assertNotIn('cmd', {k for a in page['affected'] for k in a})

    def test_a_page_file_that_is_not_the_page_asked_for_is_refused(self):
        with self.assertRaises(intel.SourceError):
            intel.parse_tldrcve_page(PAGE, 'usb2shell')

    def test_it_is_context_never_an_exploitation_signal(self):
        self.assertEqual(intel.SOURCES['tldrcve']['kind'], 'writeup')
        self.assertNotIn('tldrcve', intel.KEV_SOURCES + intel.EXPLOIT_SOURCES)
        self.assertEqual(intel.SOURCES['tldrcve']['every'].total_seconds(), 86400)  # refreshed daily
        brief = intel.parse_tldrcve(INDEX)[CVE]  # attacks seen, no login: still no KEV, exploit or EPSS flag
        self.assertEqual(intel.merged_flags({'kev': False, 'epssReached': False, 'exploitDb': False}, intel.intel_for(CVE, {'tldrcve': {CVE: brief}})),
                         (False, False, False))
        self.assertIn('tldrcve', intel.enabled_sources())


class Base(TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        patch = mock.patch.dict(os.environ, {'CVENGINE_INTEL_DIR': self.dir})
        patch.start()
        self.addCleanup(patch.stop)
        now = timezone.now()
        self.cve = CVEEntry.objects.create(cve_id=CVE, cvss=9.8, title='WP Rocket RCE', published_at=now, kev=False, epss_reached=False,
                                           exploit_db=False, affected=[{'product': 'wp-rocket', 'ranges': [{'introduced': '0', 'fixed': '3.24.2'}]}])
        org = Org.objects.create(name='T', slug='t')
        self.project = Project.objects.create(name='T', slug='t', org=org, insert_date=now)
        self.domain = Domain.objects.create(name='t.example', project=self.project, insert_date=now)
        engine = EngineType.objects.create(engine_name='full', yaml_configuration='x')
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=now, scan_status=2)
        self.requests = []

    def match(self, cve=None):
        sub = Subdomain.objects.create(name=f'www{Subdomain.objects.count()}.t.example', target_domain=self.domain, scan_history=self.scan)
        return CVEMatch.objects.create(cve_entry=cve or self.cve, subdomain=sub, matched_product='wp-rocket', matched_version='3.20',
                                       source='tech', version_in_range=True)

    def get(self, url, headers=None, page=None, index=None):
        self.requests.append(url)
        if url == intel.SOURCES['tldrcve']['url']:
            return Resp(body=index or INDEX, headers={'ETag': '"idx1"'})
        if url == intel.TLDRCVE_PAGE_URL.format(slug='wp-rocket-rce'):
            return page or Resp(body=PAGE)
        if url.startswith(intel.TLDRCVE_SITE):
            raise AssertionError(f'a page no matched CVE names was asked for: {url}')
        return fake_get(url, headers)

    def run_intel(self, **kw):
        with mock.patch('cveFeed.intel.cache_dir', return_value=self.dir), mock.patch('cveFeed.intel.time.sleep'), \
                mock.patch('cveFeed.intel._get', side_effect=lambda url, headers=None, get=None: self.get(url, headers, **kw)):
            return intel.run()


class RunTests(Base):
    def test_a_matched_cve_gets_the_index_brief_and_its_page(self):
        self.match()
        result = self.run_intel()
        self.assertEqual(result['errors'], {})
        self.assertEqual(result['sources']['tldrcve'], len(intel.parse_tldrcve(INDEX)))
        pages = [u for u in self.requests if u.startswith(intel.TLDRCVE_SITE) and u != intel.SOURCES['tldrcve']['url']]
        self.assertEqual(pages, ['https://tldrcve.com/wp-rocket-rce.json'])  # only the page of the matched CVE
        self.cve.refresh_from_db()
        writeup = self.cve.intel['tldrcve']
        self.assertEqual((writeup['verdict'], writeup['page']['fixed_in'][0]['fixed']), ('if', '3.24.2'))
        self.assertEqual((self.cve.kev, self.cve.exploit_db, self.cve.epss_reached), (False, False, False))  # a hint, never a signal
        for command in COMMANDS:
            self.assertNotIn(command, json.dumps(self.cve.intel))
        self.assertEqual(IntelSource.objects.get(name='tldrcve').etag, '"idx1"')

    def test_an_unmatched_cve_gets_the_brief_and_no_page_is_read(self):
        result = self.run_intel()
        self.assertEqual(result['errors'], {})
        self.cve.refresh_from_db()
        self.assertEqual(self.cve.intel['tldrcve']['slug'], 'wp-rocket-rce')
        self.assertNotIn('page', self.cve.intel['tldrcve'])
        self.assertEqual([u for u in self.requests if u.endswith('wp-rocket-rce.json')], [])

    def test_a_page_is_read_again_only_when_the_index_says_it_changed(self):
        self.match()
        self.run_intel()
        self.requests.clear()
        self.run_intel()  # the index is not due, the cached page is current
        self.assertEqual([u for u in self.requests if u.startswith(intel.TLDRCVE_SITE)], [])
        IntelSource.objects.filter(name='tldrcve').update(last_checked=timezone.now() - timezone.timedelta(days=2))
        doc = json.loads(INDEX)
        doc['pages'][0]['updated'], doc['pages'][0]['verdict'] = '2026-12-09', 'now'
        newer = json.loads(PAGE)
        newer['updated'] = '2026-12-09'
        self.run_intel(index=json.dumps(doc).encode(), page=Resp(body=json.dumps(newer).encode()))
        self.assertIn('https://tldrcve.com/wp-rocket-rce.json', self.requests)
        self.cve.refresh_from_db()
        self.assertEqual((self.cve.intel['tldrcve']['verdict'], self.cve.intel['tldrcve']['page']['updated']), ('now', '2026-12-09'))

    def test_a_failing_page_keeps_its_last_copy_and_is_reported(self):
        self.match()
        self.run_intel()
        IntelSource.objects.filter(name='tldrcve').update(last_checked=timezone.now() - timezone.timedelta(days=2))
        doc = json.loads(INDEX)
        doc['pages'][0]['updated'] = '2026-12-09'
        result = self.run_intel(index=json.dumps(doc).encode(), page=Resp(status=503))
        self.assertIn('wp-rocket-rce', result['errors']['tldrcve'])
        self.assertIn('503', result['errors']['tldrcve'])
        self.cve.refresh_from_db()
        self.assertEqual(self.cve.intel['tldrcve']['page']['fixed_in'][0]['fixed'], '3.24.2')  # the cached page is still shown

    def test_a_failing_index_keeps_its_cached_copy(self):
        self.match()
        self.run_intel()
        IntelSource.objects.filter(name='tldrcve').update(last_checked=timezone.now() - timezone.timedelta(days=2))
        original = self.get

        def broken(url, headers=None, **kw):
            if url == intel.SOURCES['tldrcve']['url']:
                return Resp(status=500)
            return original(url, headers, **kw)
        self.get = broken
        result = self.run_intel()
        self.assertIn('500', result['errors']['tldrcve'])
        self.cve.refresh_from_db()
        self.assertEqual(self.cve.intel['tldrcve']['verdict'], 'if')

    def test_page_reads_are_bounded_and_paced(self):
        index = {f'CVE-2099-{n:04d}': {'slug': f'page-{n}', 'updated': '2026-12-02'} for n in range(5)}
        for cve_id in index:
            self.match(CVEEntry.objects.create(cve_id=cve_id, cvss=5.0, published_at=timezone.now()))
        asked, slept = [], []

        def answer(url, headers=None, **_kw):
            asked.append(url)
            slug = url.rsplit('/', 1)[1][:-5]
            return Resp(body=json.dumps({'slug': slug, 'updated': '2026-12-02', 'affected': [], 'fixed_in': {}}).encode())
        with mock.patch('cveFeed.intel.cache_dir', return_value=self.dir), \
                mock.patch('cveFeed.intel._get', side_effect=lambda url, headers=None, get=None: answer(url, headers)):
            changed, error = intel.tldrcve_pages(index, sleep=slept.append, limit=3)
        self.assertEqual((changed, error, len(asked)), (True, '', 3))
        self.assertEqual(slept, [intel.TLDRCVE_PAGE_PAUSE] * 2)  # one at a time, a pause between two requests
        self.assertEqual(intel.TLDRCVE_PAGES_PER_RUN, 20)


class TriageTests(Base):
    def describe(self, match):
        return triage.describe_cve_match(CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=match.pk))

    def old_key(self, cve):  # the intelligence key before tl;drCVE was read
        import hashlib
        return hashlib.sha1(json.dumps([cve.affected, cve.cvss, cve.kev, cve.epss_reached, cve.exploit_db, cve.original_description or cve.summary],
                                       sort_keys=True, default=str).encode()).hexdigest()[:16]

    def test_the_triage_gets_the_write_up_as_a_hint_without_commands(self):
        m = self.match()
        self.assertNotIn('tldrcve', self.describe(m)['payload']['cve'])
        self.run_intel()
        hint = self.describe(m)['payload']['cve']['tldrcve']
        self.assertIn('the scan evidence above decides', hint['note'])
        self.assertEqual((hint['verdict'], hint['scare'], hint['needs']['no_login']), ('Patch now if', 2.8, True))
        self.assertEqual([a['condition'] for a in hint['affected_when_all_true']][:2], ['WP Rocket older than 3.24.2', 'A risky setting is on'])
        self.assertEqual(hint['fixed_in'], [{'product': 'WP Rocket', 'line': '3.24', 'fixed': '3.24.2'}])
        for command in COMMANDS:
            self.assertNotIn(command, json.dumps(hint))

    def test_the_signature_follows_the_verdict_and_the_update_and_nothing_else_moves(self):
        m = self.match()
        before = self.describe(m)['signature_fields']['intelligence']
        self.assertEqual(before, self.old_key(self.cve))  # a CVE with no write-up keeps the key it had: adding the source asks nothing
        self.run_intel()
        read = self.describe(m)['signature_fields']['intelligence']
        self.assertNotEqual(read, before)
        entry = CVEEntry.objects.get(pk=self.cve.pk)
        entry.intel['tldrcve']['tldr'] = 'reworded'
        entry.save(update_fields=['intel'])
        self.assertEqual(self.describe(m)['signature_fields']['intelligence'], read)  # wording alone does not ask again
        entry.intel['tldrcve']['verdict'] = 'now'
        entry.save(update_fields=['intel'])
        moved = self.describe(m)['signature_fields']['intelligence']
        self.assertNotEqual(moved, read)
        entry.intel['tldrcve']['page']['updated'] = '2026-12-09'
        entry.save(update_fields=['intel'])
        self.assertNotEqual(self.describe(m)['signature_fields']['intelligence'], moved)


class ViewTests(Base):
    def test_the_match_detail_carries_the_write_up_with_its_credit(self):
        from agentapi.services import _cve_context
        self.match()
        self.assertNotIn('tldrcve', _cve_context(self.cve))
        self.run_intel()
        view = _cve_context(CVEEntry.objects.get(pk=self.cve.pk))['tldrcve']
        self.assertEqual(view['url'], 'https://tldrcve.com/wp-rocket-rce/')
        self.assertEqual((view['verdict_label'], view['scare'], view['scare_label']), ('Patch now if', 2.8, 'Check today'))
        self.assertTrue(view['tldr'])
        self.assertEqual(len(view['affected']), 3)
        self.assertEqual(view['fixed_in'], [{'product': 'WP Rocket', 'line': '3.24', 'fixed': '3.24.2'}])
        self.assertEqual((view['license'], view['license_url']), ('CC BY 4.0', 'https://creativecommons.org/licenses/by/4.0/'))
        self.assertIn('tl;drCVE (tldrcve.com)', view['credit'])
        self.assertIn('check commands are left out', view['credit'])  # CC BY 4.0 3(a)(1)(B): say it was changed
        for command in COMMANDS:
            self.assertNotIn(command, json.dumps(view))


class CreditTests(SimpleTestCase):
    ROOT = pathlib.Path(__file__).resolve().parents[2]

    def test_the_about_page_credits_it(self):
        from cveFeed.software import DATA_SOURCES
        row = next(s for s in DATA_SOURCES if s['name'] == 'tl;drCVE')
        self.assertEqual(row['url'], 'https://tldrcve.com')
        self.assertIn('CC BY 4.0', row['purpose'] + row['detail'])
        self.assertIn('credit tldrcve.com', row['purpose'] + row['detail'])

    def test_third_party_md_credits_it(self):
        text = (self.ROOT / 'THIRD-PARTY.md').read_text()
        line = next(x for x in text.splitlines() if x.startswith('| [tl;drCVE]('))
        self.assertIn('CC BY 4.0', line)
        self.assertIn('creativecommons.org/licenses/by/4.0', line)
        self.assertIn('streichsbaer/tldrcve', line)
