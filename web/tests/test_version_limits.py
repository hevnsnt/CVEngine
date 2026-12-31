"""The limits a service record and the once a day rule stand on, each with a test that fails when the limit is taken away (a review broke them one by one and
no test noticed), and the ways an answer is refused when nobody can say which port, address or product gave it."""
import json
from datetime import timedelta
from unittest import mock

from billiard.exceptions import SoftTimeLimitExceeded
from django.contrib.auth.models import User
from django.core.cache import cache
from django.db import connection
from django.test import SimpleTestCase, TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from agentapi.auth import create_token
from cveFeed import (correlation, port_inventory, port_trim, probes, service_records, source_versions, upgrade_backfills, version_sources, web_answers, web_identity,
                     whole_text)
from cveFeed.models import BackgroundCursor, CVEMatch, ProbeObservation, RouteAuth
from dashboard.models import ProjectMembership
from startScan.models import IpAddress, Port, Subdomain
from tests.fake_scanner import FakeScanner
from tests.test_agentapi import call
from tests.test_version_ranges import pg
from tests.test_version_sources import VersionFixture, by_path, responder
from tests.test_version_truth import fresh, records

FRONT, ERROR = '/', web_identity.ERROR_PATH
NGINX_PAGE = {'status': 404, 'headers': {'server': 'nginx/1.27.5'}, 'text': '<hr><center>nginx/1.27.5</center>'}


def answers(server='', text='', status=200):
    return [{'path': p, 'status': status, 'headers': {'server': server} if server else {}, 'text': text} for p in (FRONT, ERROR)]


class WholeTextTests(SimpleTestCase):
    def test_a_cut_text_loses_its_last_word_and_a_whole_one_keeps_it(self):
        self.assertEqual(whole_text.whole('Apache/2.4.6 PHP/5.4.1', 22), 'Apache/2.4.6 ')
        self.assertEqual(whole_text.whole('Apache/2.4.6 PHP/5.4.1', 23), 'Apache/2.4.6 PHP/5.4.1')
        page = 'x' * (whole_text.PAGE - 24) + '<h3>Apache Tomcat/9.0.3'
        cut = whole_text.answer({'path': '/', 'status': 404, 'headers': {}, 'text': page + '0</h3>'[:1]})
        self.assertTrue(cut['cut'] and not cut['text'].endswith('9.0.30'))
        self.assertEqual(whole_text.answer(cut), cut)

    def test_a_cut_script_output_and_the_last_of_a_full_port_lose_their_last_word(self):
        port = Port(extra={'scripts': {'http-title': 'x' * (whole_text.SCRIPT - 7) + ' 9.0.30', 'http-server-header': 'nginx/1.2.3'}})
        got = whole_text.port_scripts(port)
        self.assertFalse(got['http-title'].endswith('9.0.30'))
        self.assertEqual(got['http-server-header'], 'nginx/1.2.3')


class LimitTests(VersionFixture, TestCase):
    def test_a_reading_older_than_ninety_days_is_history(self):
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        Port.objects.update(extra={'method': 'probed'}, product='')
        web_identity.store(fresh(sub), 443, answers('nginx/1.18.0'))
        self.assertEqual(records(sub)[(self.ADDRESS, 443, 'tcp')]['version'], '1.18.0')
        ProbeObservation.objects.update(observed_at=timezone.now() - timedelta(days=91))
        record = records(sub)[(self.ADDRESS, 443, 'tcp')]
        self.assertEqual((record['product'], record['version'], record['outcome']), ('', '', 'unidentified'))

    def test_an_address_that_answers_on_every_port_lists_every_port_but_the_ones_that_were_asked_and_said_nothing(self):
        """One rule for the whole product (cveFeed.port_flood): nobody asked these ports, so they are listed; a service probe asked them and heard nothing, so
        they are not; one of them says something, so it is back."""
        scan = self.host_scan(ports=((22, 'ssh', 'OpenSSH', '9.6p1', {'method': 'probed'}),), web=False)
        ip = scan.subdomain_set.get().ip_addresses.get()
        silent = Port.objects.bulk_create([Port(number=n, protocol='tcp', state='open', extra={}) for n in range(1000, 1055)])
        ip.ports.add(*silent[:10])
        self.assertEqual(len(records(scan.subdomain_set.get())), 11)
        ip.ports.add(*silent)
        self.assertEqual(len(records(scan.subdomain_set.get())), 56)  # not asked yet: any of them may be a service
        Port.objects.filter(pk__in=[p.pk for p in silent]).update(service_name='tcpwrapped', extra={'method': 'probed', 'asked': int(timezone.now().timestamp())})
        self.assertEqual(sorted(records(scan.subdomain_set.get())), [(self.ADDRESS, 22, 'tcp')])
        port_trim.settle()  # stored so, it reads the same
        self.assertEqual(sorted(records(scan.subdomain_set.get())), [(self.ADDRESS, 22, 'tcp')])
        port_inventory.persist_inventory([{'ip': self.ADDRESS, 'os_guess': '', 'service_probe': True, 'ports': [
            {'number': 1030, 'state': 'open', 'protocol': 'tcp', 'service_name': 'http', 'product': 'nginx', 'method': 'probed'}]}], org_id=ip.org_id)
        self.assertEqual(sorted(records(scan.subdomain_set.get())), [(self.ADDRESS, 22, 'tcp'), (self.ADDRESS, 1030, 'tcp')])

    def test_a_server_with_60_web_services_is_asked_on_every_port_it_may_be(self):
        """The web identity read counted more than 50 open ports as an address that answers on every port, and left the real services beyond 80 and 443 out."""
        many = tuple((n, 'http', '', '', {'method': 'probed'}) for n in (80, 443, *range(3000, 3058)))
        sub = fresh(self.host_scan(ports=many, web=False).subdomain_set.get())
        asked = web_identity.bases(sub)
        self.assertEqual((web_identity.MAX_BASES, len(asked)), (50, 50))
        self.assertEqual(asked, ['https://app.rt.test', 'http://app.rt.test', *(f'http://app.rt.test:{n}' for n in range(3000, 3048))])  # 443, 80, then by number
        Port.objects.filter(number__gte=3000).update(service_name='tcpwrapped', extra={'method': 'probed', 'asked': 1})
        self.assertEqual(len(web_identity.bases(fresh(sub))), 2)  # asked and silent, on an address that accepts everything: set aside


class PlacedTests(VersionFixture, TestCase):
    """Port 80 of a name that also serves 443."""
    def host(self):
        scan = self.host_scan(ports=((80, 'http', '', '', {'method': 'probed'}),), web=False)
        return fresh(scan.subdomain_set.get())

    def route(self, status, server='', location=''):
        RouteAuth.objects.create(project=self.project, domain=self.domain, auth_state='open', host='app.rt.test', url='http://app.rt.test/', path='/',
                                 http_status=status, redirect_to=location, evidence={'server': server, 'headers': {'server': server}}, checked_at=timezone.now())

    def read(self, own_port, table=None):
        table = table or {ERROR: NGINX_PAGE, FRONT: {**NGINX_PAGE, 'status': 200}}
        fake = FakeScanner(kinds=['version_read'], responders={'version_read': responder(self.vtasks, by_path(table), own_port=own_port)})
        with fake, mock.patch('cveFeed.probes.recorrelate', return_value=0):
            version_sources.run_for_scan(Subdomain.objects.get().scan_history_id, force=True)
        return records(Subdomain.objects.get())[(self.ADDRESS, 80, 'tcp')]

    def versions(self):
        return list(ProbeObservation.objects.exclude(version='').values_list('probe', 'port', 'version'))

    def test_a_sentinel_that_does_not_say_which_port_answered_gives_no_version(self):
        self.host()
        record = self.read(own_port=False)
        self.assertEqual((self.versions(), record['version']), ([], ''))
        self.assertIn('does not say which port answered', record['reason'])

    def test_one_that_stays_on_the_port_it_asked_is_believed(self):
        self.host()
        self.assertEqual(self.read(own_port=True)['version'], '1.27.5')

    def test_the_route_check_can_vouch_for_an_older_sentinel(self):
        self.host()
        self.route(200, 'nginx/1.27.5')
        self.assertEqual(self.read(own_port=False)['version'], '1.27.5')

    def test_it_does_not_vouch_for_an_answer_of_another_server(self):
        self.host()
        self.route(200, 'Apache')
        self.assertNotIn('1.27.5', [v for _probe, _port, v in self.versions() + [('', 0, self.read(own_port=False)['version'])]])

    def test_a_port_that_sends_everyone_elsewhere_is_not_asked_and_keeps_its_own_words(self):
        self.host()
        self.route(301, 'Apache/2.4.58', 'https://app.rt.test/')
        record = self.read(own_port=False)
        self.assertEqual([e for t in self.vtasks for e in t['target']['reads'] if '|web-identity|' in e['id']], [])
        self.assertEqual((record['product'], record['version']), ('Apache HTTP Server', '2.4.58'))

    def test_a_probe_of_an_older_sentinel_is_read_for_the_port_only_when_the_port_answers_for_itself(self):
        sub, entry = self.host(), {'probe': 'headers-root', 'target': {'base': 'http://app.rt.test'}}
        found = [probes._observation('version', 'nginx', '1.27.5', outcome='found', source='header:server')]
        self.assertEqual(probes.own_observations(sub, entry, found), [])
        self.assertEqual(probes.own_observations(sub, entry, found, own_port=True), found)
        self.route(200, 'nginx')
        self.assertEqual(probes.own_observations(fresh(sub), entry, found), found)
        loose = [probes._observation('version', 'Apache Tomcat', '9.0.1', outcome='found', source='body:tomcat-error-page')]
        self.assertEqual(probes.own_observations(fresh(sub), {**entry, 'probe': 'error-page'}, loose), [])  # its old rule read any page with the words


class SeveralAddressTests(VersionFixture, TestCase):
    def test_a_version_read_by_name_is_told_and_not_shown_as_the_ports(self):
        scan = self.host_scan(web=True)
        sub = scan.subdomain_set.get()
        Port.objects.update(product='nginx', version='', extra={'method': 'probed'})
        other = IpAddress.objects.create(address='203.0.113.6')
        other.ports.add(Port.objects.create(number=443, protocol='tcp', state='open', service_name='https', last_seen=timezone.now(), extra={'method': 'probed'}))
        sub.ip_addresses.add(other)
        web_identity.store(fresh(sub), 443, answers('nginx/1.27.5'))
        got = records(sub)
        self.assertEqual([got[(a, 443, 'tcp')]['version'] for a in (self.ADDRESS, '203.0.113.6')], ['', ''])
        self.assertIn('1.27.5 was read (web identity read), but the name has several addresses', got[(self.ADDRESS, 443, 'tcp')]['reason'])


class ReplacedTests(VersionFixture, TestCase):
    def test_a_tomcat_behind_the_nginx_that_speaks_for_it_is_not_taken_back(self):
        """Both were read in the same rounds: one does not replace the other."""
        sub = self.host_scan(web=True).subdomain_set.get()
        row = dict(project=self.project, domain=self.domain, host=sub.name, port=443, kind='version', outcome='found', confidence=0.95, evidence={})
        long_ago, lately = timezone.now() - timedelta(days=30), timezone.now() - timedelta(days=3)
        ProbeObservation.objects.create(**row, probe='error-page', product='Apache Tomcat', version='9.0.98', first_seen=long_ago, observed_at=lately)
        ProbeObservation.objects.create(**{**row, 'probe': web_identity.PROBE, 'product': 'nginx', 'outcome': 'hidden'}, first_seen=long_ago, observed_at=lately)
        web_identity.store(fresh(sub), 443, answers('nginx'))
        self.assertEqual(ProbeObservation.objects.get(product='Apache Tomcat').version, '9.0.98')
        ProbeObservation.objects.filter(product='Apache Tomcat').update(observed_at=timezone.now() - timedelta(days=15))
        web_identity.store(fresh(sub), 443, answers('nginx'))
        self.assertEqual(ProbeObservation.objects.get(product='Apache Tomcat').version, '')
        self.assertEqual(ProbeObservation.objects.get(product='Apache Tomcat').evidence['earlier']['version'], '9.0.98')


class UnknownVerdictTests(VersionFixture, TestCase):
    def test_the_open_match_stays_the_same_row_and_the_host_counts_it(self):
        scan = self.host_scan(ports=((5432, 'postgresql', 'PostgreSQL DB', '9.6.0 or later', {'method': 'probed'}),), web=False)
        sub, cve = scan.subdomain_set.get(), pg('CVE-2099-0201', cvss=8.8, ranges=({'introduced': '9.0', 'fixed': '13.4'},))
        held = CVEMatch.objects.create(cve_entry=cve, subdomain=sub, scan_history=scan, source='port', matched_product='PostgreSQL', matched_version='9.6.0 or later',
                                       version_in_range=True, confidence=0.85, evidence={'source': 'port', 'port': 5432, 'ip': self.ADDRESS})
        source_versions.catch_up_port_texts(apply=True)
        row, = CVEMatch.objects.all()
        self.assertEqual((row.pk, row.version_in_range, row.confidence, row.ai_verdict or ''), (held.pk, None, 0.4, ''))
        user = User.objects.create_user('reader', password='x')
        ProjectMembership.objects.create(user=user, project=self.project, role='user')
        host = call(create_token(user, 't')[1], 'GET', '/api/v1/projects/pr/hosts')[1]['results'][0]
        self.assertEqual((host['cve_likely'], host['cve_matches']), (1, 0))

    def test_a_match_the_range_cannot_decide_is_not_closed_when_no_row_replaces_it(self):
        scan = self.host_scan(ports=((5432, 'postgresql', 'PostgreSQL DB', '9.6.0 or later', {'method': 'probed'}),), web=False)
        sub, cve = scan.subdomain_set.get(), pg('CVE-2099-0202', cvss=8.8, ranges=({'introduced': '9.0', 'fixed': '13.4'},))
        held = CVEMatch.objects.create(cve_entry=cve, subdomain=sub, scan_history=scan, source='port', matched_product='PostgreSQL', version_in_range=True, confidence=0.85)
        correlation.correlate_subdomains(Subdomain.objects.filter(pk=sub.pk), correlation.build_product_index([cve]), {cve.id: cve}, min_confidence=0.6)
        held.refresh_from_db()
        self.assertEqual((held.ai_verdict or '', held.confidence), ('', 0.85))


class CatchUpTests(VersionFixture, TestCase):
    def hosts(self, count):
        scan = self.host_scan(web=False)
        Subdomain.objects.all().delete()
        for i in range(count):
            sub = Subdomain.objects.create(name=f'n{i}.rt.test', target_domain=self.domain, scan_history=scan)
            ip = IpAddress.objects.create(address=f'192.0.2.{i + 1}')
            ip.ports.add(Port.objects.create(number=8080, protocol='tcp', state='open', service_name='http', last_seen=timezone.now(),
                                             extra={'method': 'probed', 'scripts': {'http-title': 'Apache Tomcat/9.0.30'}}))
            sub.ip_addresses.add(ip)

    def read(self):
        return ProbeObservation.objects.filter(product='Apache Tomcat', version='9.0.30').count()

    def test_a_run_past_its_budget_keeps_its_place_and_the_next_goes_on(self):
        self.hosts(5)
        got = source_versions.catch_up_port_texts(apply=True, batch=2, seconds=0)
        self.assertEqual((got['finished'], got['hosts'], self.read()), (False, 2, 2))
        self.assertEqual(source_versions.catch_up_port_texts(apply=True, batch=2, seconds=0)['hosts'], 2)
        self.assertTrue(source_versions.catch_up_port_texts(apply=True, batch=2)['finished'])
        self.assertEqual((self.read(), BackgroundCursor.objects.filter(lane=source_versions.CATCH_UP_LANE).count()), (5, 0))

    def test_the_update_task_goes_on_without_counting_a_failure(self):
        self.hosts(3)
        with mock.patch.object(source_versions, 'CATCH_UP_SECONDS', 0), mock.patch.object(source_versions.catch_up_port_texts, '__defaults__', (False, 1, None)):
            self.assertEqual(upgrade_backfills.run_one('backfill_port_texts'), 'partial')
        self.assertFalse(BackgroundCursor.objects.filter(lane__startswith=upgrade_backfills.ATTEMPT_PREFIX).exists())
        self.assertEqual(upgrade_backfills.run_one('backfill_port_texts'), 'done')
        self.assertEqual(self.read(), 3)

    def test_the_workers_time_limit_is_not_swallowed_and_the_batch_is_read_again(self):
        self.hosts(3)
        real, calls = source_versions.nmap_readings, []

        def slow(sub, ports):
            calls.append(sub.pk)
            if len(calls) == 3:
                raise SoftTimeLimitExceeded()
            return real(sub, ports)
        with mock.patch.object(source_versions, 'nmap_readings', slow), self.assertRaises(SoftTimeLimitExceeded):
            source_versions.catch_up_port_texts(apply=True, batch=2)
        source_versions.catch_up_port_texts(apply=True, batch=2)
        self.assertEqual(self.read(), 3)

    def test_hosts_that_were_read_before_cost_no_query_of_their_own(self):
        self.hosts(20)
        source_versions.catch_up_port_texts(apply=True)
        with CaptureQueriesContext(connection) as seen:
            source_versions.catch_up_port_texts(apply=True)
        self.assertLess(len(seen), 25)


class ServicePageTests(VersionFixture, TestCase):
    def setUp(self):
        super().setUp()
        cache.clear()
        user = User.objects.create_user('m', password='x')
        ProjectMembership.objects.create(user=user, project=self.project, role='user')
        self.token = create_token(user, 't')[1]

    def ask(self, query=''):
        status, data = call(self.token, 'GET', f'/api/v1/projects/pr/services{query}')
        self.assertEqual(status, 200, data)
        return data

    def test_a_page_reads_the_records_of_its_own_hosts_only(self):
        CatchUpTests.hosts(self, 30)
        source_versions.catch_up_port_texts(apply=True)
        self.assertEqual((self.ask('?page_size=0')['count'], self.ask('?page_size=0')['results']), (30, []))
        real = service_records.load
        with mock.patch.object(service_records, 'load', side_effect=real) as load:
            data = self.ask('?page=2&page_size=10&q=tomcat')
        self.assertEqual([len(c.args[0]) for c in load.call_args_list], [10])
        self.assertEqual((len(data['results']), data['count'], data['next_page'], data['results'][0]['version']), (10, 30, 3, '9.0.30'))
        self.assertEqual(self.ask('?outcome=edge')['count'], 0)

    def test_what_is_kept_for_a_large_project_is_small(self):
        from agentapi import service_inventory
        CatchUpTests.hosts(self, 200)
        payload = service_inventory._compute(self.project)
        self.assertLess(len(json.dumps(payload)), 200 * 60)

    def test_no_cookie_value_is_shown_anywhere_on_the_host(self):
        dump = '\n  Server: Apache\n  Set-Cookie: sid=0123456789abcdef; Path=/; HttpOnly\n  \n'
        banner = 'SF-Port8081-TCP:V=7.95%r(GetRequest,60,"HTTP/1\\.1\\x20200\\x20OK\\r\\nSet-Cookie:\\x20sid=0123456789abcdef;\\x20Path=/\\r\\n\\r\\nok");'
        scan = self.host_scan(ports=((8081, 'http', 'Apache httpd', '', {'method': 'probed', 'scripts': {'http-headers': dump}}),), web=False)
        port = scan.subdomain_set.get().ip_addresses.get().ports.get()
        port.banner = banner
        port_inventory.store_servicefp(port)
        port.save()
        shown = json.dumps(call(self.token, 'GET', '/api/v1/projects/pr/hosts')[1], default=str)
        self.assertNotIn('0123456789abcdef', shown)
        self.assertIn('sid=[hidden]', shown)


class HeldAnswerTests(VersionFixture, TestCase):
    def test_the_front_page_an_entry_wants_is_the_one_read_today(self):
        from cveFeed import version_catalogue as catalogue
        sub = fresh(self.host_scan(web=True).subdomain_set.get())
        base = 'https://app.rt.test'
        request = catalogue.Request('/', read='text', find='<title>')
        self.assertIsNone(web_answers.held_answer(sub, base, request))
        with mock.patch.object(web_identity, '_wanted_fronts', return_value={443}):
            web_identity.store(sub, 443, answers(text='<html><title>Flowise</title>'))
        self.assertTrue(web_answers.held_answer(fresh(sub), base, request)['text'].startswith('<title>Flowise'))
        self.assertIsNone(web_answers.held_answer(fresh(sub), base, catalogue.Request('/api')))
        ProbeObservation.objects.update(observed_at=timezone.now() - timedelta(hours=25))
        self.assertIsNone(web_answers.held_answer(fresh(sub), base, request))
