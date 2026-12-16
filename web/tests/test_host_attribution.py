"""Host attribution: the confidence and the signals and flags behind it, on the host record, the REST host list and the MCP host tools.

The rule is ``cveFeed.attribution.evaluate`` (docs/ATTRIBUTION.md). The pure tests here cover every flag and every confidence level; the
wiring tests check that the REST and MCP answers carry the block, that another organization's token gets nothing, and that the host list
costs the same number of queries however many hosts it holds (no query per host).
"""
from datetime import datetime, timedelta, timezone

from django.contrib.auth.models import User
from django.db import connection
from django.test import SimpleTestCase, TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone as dj_timezone

from cveFeed import attribution
from cveFeed.models import HostState, TlsCertificate
from dashboard.models import Org, OrgMembership, Project, ProjectMembership
from startScan.models import IpAddress, Subdomain
from targetApp.models import Domain

NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
SEEN = NOW - timedelta(days=3)


def facts(**kw):
    base = {'name': 'www.example.com', 'domain': 'example.com', 'cname': '', 'webserver': '', 'cdn_name': '', 'is_cdn': False,
            'imported': False, 'discovered': NOW - timedelta(days=30), 'addresses': [], 'certificates': [], 'zombie': False, 'unresolved': False}
    base.update(kw)
    return base


def addr(address, **kw):
    return {'address': address, 'is_cdn': False, 'reverse_pointer': '', 'last_seen': SEEN, **kw}


def cert(names, port=443, chain_error='', not_after=None):
    return {'port': port, 'sans': list(names), 'subject': names[0] if names else '', 'chain_error': chain_error,
            'not_after': not_after or NOW + timedelta(days=90)}


class FlagTests(SimpleTestCase):
    def ev(self, **kw):
        return attribution.evaluate(facts(**kw), now=NOW)

    def test_shared_cdn_from_a_cdn_cname(self):
        out = self.ev(cname='d111.cloudfront.net', addresses=[addr('198.51.100.7')])
        self.assertIn('shared_cdn', out['flags'])
        self.assertTrue(any(s['type'] == 'cname' and 'Amazon CloudFront' in s['detail'] for s in out['signals']))

    def test_shared_cdn_from_an_address_in_a_published_edge_range(self):
        out = self.ev(addresses=[addr('104.16.1.1')])  # Cloudflare's published edge range
        self.assertIn('shared_cdn', out['flags'])
        self.assertTrue(any(s['type'] == 'netblock' and "Cloudflare's published edge range" in s['detail'] for s in out['signals']))

    def test_third_party_saas_from_a_paas_name(self):
        out = self.ev(cname='site.example.netlify.app', addresses=[addr('198.51.100.8')])
        self.assertIn('third_party_saas', out['flags'])
        self.assertNotIn('shared_cdn', out['flags'])

    def test_third_party_saas_from_a_vendor_service_range(self):
        out = self.ev(addresses=[addr('40.96.0.10')])  # Microsoft 365's published service range
        self.assertIn('third_party_saas', out['flags'])
        self.assertTrue(any('published service range' in s['detail'] for s in out['signals']))

    def test_ip_reassigned_when_the_address_serves_another_names_certificate(self):
        out = self.ev(addresses=[addr('198.51.100.9')], certificates=[cert(['other.example.org'])])
        self.assertIn('ip_reassigned', out['flags'])
        self.assertEqual(out['confidence'], 'low')

    def test_a_certificate_another_platform_serves_is_not_ip_reassigned(self):
        out = self.ev(cname='d111.cloudfront.net', addresses=[addr('198.51.100.7')], certificates=[cert(['other.example.org'])])
        self.assertNotIn('ip_reassigned', out['flags'])
        self.assertIn('shared_cdn', out['flags'])

    def test_dns_no_longer_resolves_from_the_lifecycle_the_record_keeps(self):
        out = self.ev(zombie=True)
        self.assertIn('dns_no_longer_resolves', out['flags'])
        self.assertEqual(out['confidence'], 'low')
        self.assertIn('its last address still answers', out['signals'][-1]['detail'])
        self.assertIn('dns_no_longer_resolves', self.ev(unresolved=True)['flags'])

    def test_a_name_that_resolves_is_not_flagged_as_gone(self):
        self.assertNotIn('dns_no_longer_resolves', self.ev(zombie=True, addresses=[addr('198.51.100.10')])['flags'])

    def test_flags_come_out_in_the_documented_order(self):
        out = self.ev(zombie=True, cname='x.netlify.app', addresses=[addr('104.16.1.1')])
        self.assertEqual(out['flags'], [f for f in attribution.FLAGS if f in out['flags']])


class ConfidenceTests(SimpleTestCase):
    def ev(self, **kw):
        return attribution.evaluate(facts(**kw), now=NOW)

    def test_high_with_name_resolving_and_a_valid_certificate(self):
        out = self.ev(addresses=[addr('198.51.100.20')], certificates=[cert(['www.example.com'])])
        self.assertEqual(out['confidence'], 'high')
        self.assertEqual(out['flags'], [])
        self.assertTrue(any(s['type'] == 'tls' and 'valid chain' in s['detail'] for s in out['signals']))

    def test_high_with_a_person_adding_the_name_and_it_resolving(self):
        self.assertEqual(self.ev(imported=True, addresses=[addr('198.51.100.21')])['confidence'], 'high')

    def test_medium_when_two_signals_stand_behind_a_shared_platform(self):
        out = self.ev(cname='d111.cloudfront.net', addresses=[addr('198.51.100.22')], certificates=[cert(['www.example.com'])])
        self.assertEqual(out['confidence'], 'medium')
        self.assertIn('shared_cdn', out['flags'])

    def test_single_weak_signal_is_low_and_still_listed(self):
        out = self.ev(addresses=[addr('198.51.100.23')])  # resolves, nothing else
        self.assertEqual(out['confidence'], 'low')
        self.assertEqual([s['type'] for s in out['signals']], ['dns', 'discovery'])
        self.assertEqual(out['flags'], [])

    def test_no_signal_at_all_is_low_not_dropped(self):
        out = attribution.evaluate(facts(discovered=None), now=NOW)
        self.assertEqual((out['confidence'], out['signals'], out['flags']), ('low', [], []))

    def test_a_serious_flag_makes_it_low_whatever_else_holds(self):
        out = self.ev(imported=True, addresses=[addr('198.51.100.24')], certificates=[cert(['other.example.org'])])
        self.assertIn('ip_reassigned', out['flags'])
        self.assertEqual(out['confidence'], 'low')

    def test_the_shared_flag_caps_high_at_medium(self):
        out = self.ev(imported=True, cname='site.example.netlify.app', addresses=[addr('198.51.100.25')], certificates=[cert(['www.example.com'])])
        self.assertEqual(out['confidence'], 'medium')

    def test_expired_and_untrusted_certificates_say_so_and_do_not_support(self):
        expired = self.ev(addresses=[addr('198.51.100.26')], certificates=[cert(['www.example.com'], not_after=NOW - timedelta(days=2))])
        self.assertTrue(any('expired on' in s['detail'] for s in expired['signals']))
        untrusted = self.ev(addresses=[addr('198.51.100.27')], certificates=[cert(['www.example.com'], chain_error='unable to get local issuer')])
        self.assertTrue(any('not trusted' in s['detail'] for s in untrusted['signals']))
        self.assertEqual(untrusted['confidence'], 'low')

    def test_wildcard_certificates_cover_one_label(self):
        self.assertTrue(attribution.covers('a.example.com', ['*.example.com']))
        self.assertFalse(attribution.covers('a.b.example.com', ['*.example.com']))
        self.assertTrue(attribution.covers('example.com', ['EXAMPLE.com.']))

    def test_a_subject_common_name_is_used_when_no_san_is_stored(self):
        self.assertEqual(attribution.certificate_names({'sans': [], 'subject': 'CN=www.example.com,O=Example'}), ['www.example.com'])

    def test_the_rule_is_deterministic(self):
        kw = dict(addresses=[addr('198.51.100.28')], certificates=[cert(['www.example.com'])])
        self.assertEqual(self.ev(**kw), self.ev(**kw))


class WiringTests(TestCase):
    """The REST host list, the MCP list_hosts and get_host answers, tenancy and the query count."""

    @classmethod
    def setUpTestData(cls):
        now = dj_timezone.now()
        org1, org2 = Org.objects.create(name='One', slug='one'), Org.objects.create(name='Two', slug='two')
        cls.pa = Project.objects.create(name='A', slug='proj-a', insert_date=now, org=org1)
        cls.pb = Project.objects.create(name='B', slug='proj-b', insert_date=now, org=org2)
        cls.da = Domain.objects.create(name='a.example', project=cls.pa, insert_date=now)
        cls.db = Domain.objects.create(name='b.example', project=cls.pb, insert_date=now)
        cls.alice = User.objects.create_user('alice', password='x')
        cls.bob = User.objects.create_user('bob', password='x')
        ProjectMembership.objects.create(user=cls.alice, project=cls.pa, role='user')
        OrgMembership.objects.create(user=cls.bob, org=org2, role='admin')
        from agentapi.auth import create_token
        _, cls.t_alice = create_token(cls.alice, 'agent')
        _, cls.t_bob = create_token(cls.bob, 'bob')
        cls.sub = Subdomain.objects.create(name='www.a.example', target_domain=cls.da, discovered_date=now)
        cls.ip = IpAddress.objects.create(address='198.51.100.50', reverse_pointer='')
        cls.sub.ip_addresses.add(cls.ip)
        TlsCertificate.objects.create(domain=cls.da, host='www.a.example', port=443, sans=['www.a.example'], not_after=now + timedelta(days=60))
        cls.other = Subdomain.objects.create(name='old.a.example', target_domain=cls.da, discovered_date=now, cname='x.netlify.app')
        HostState.objects.create(project=cls.pa, domain=cls.da, host='old.a.example', zombie_since=now)
        cls.bsub = Subdomain.objects.create(name='www.b.example', target_domain=cls.db, discovered_date=now)

    def rest_hosts(self, token=None, slug='proj-a'):
        from tests.test_agentapi import call
        return call(token or self.t_alice, 'GET', f'/api/v1/projects/{slug}/hosts')

    def test_rest_host_rows_carry_the_block(self):
        status, data = self.rest_hosts()
        self.assertEqual(status, 200)
        rows = {r['host']: r for r in data['results']}
        self.assertEqual(rows['www.a.example']['attribution']['confidence'], 'high')
        self.assertEqual(rows['old.a.example']['attribution']['confidence'], 'low')
        self.assertIn('dns_no_longer_resolves', rows['old.a.example']['attribution']['flags'])
        self.assertIn('third_party_saas', rows['old.a.example']['attribution']['flags'])
        for row in rows.values():
            self.assertEqual(set(row['attribution']), {'confidence', 'signals', 'flags'})
            self.assertTrue(all(set(s) == {'type', 'detail'} for s in row['attribution']['signals']))

    def test_mcp_list_hosts_and_get_host_carry_the_block(self):
        from tests.test_agentapi import tool_call
        error, data = tool_call(self.t_alice, 'list_hosts', {'project': 'proj-a'})
        self.assertFalse(error)
        rows = {r['host']: r for r in data['results']}
        self.assertEqual(rows['www.a.example']['attribution']['confidence'], 'high')
        error, host = tool_call(self.t_alice, 'search_hosts', {'project': 'proj-a', 'q': 'www.a.example'})
        self.assertFalse(error)
        self.assertEqual(host['results'][0]['attribution']['confidence'], 'high')

    def test_another_organizations_token_gets_no_hosts_and_no_block(self):
        status, data = self.rest_hosts(self.t_bob)
        self.assertIn(status, (403, 404))
        self.assertNotIn('www.a.example', str(data))
        self.assertNotIn('attribution', str(data))

    def test_the_host_list_costs_the_same_however_many_hosts_it_holds(self):
        from collections import Counter
        import re as _re

        def count():
            with CaptureQueriesContext(connection) as ctx:
                status, _ = self.rest_hosts()
            self.assertEqual(status, 200)
            return Counter(_re.sub(r'\d+', '?', q['sql'])[:160] for q in ctx.captured_queries)
        base = count()
        for i in range(12):
            name = f'extra{i}.a.example'
            sub = Subdomain.objects.create(name=name, target_domain=self.da, discovered_date=dj_timezone.now())
            sub.ip_addresses.add(IpAddress.objects.create(address=f'198.51.100.{100 + i}'))
            TlsCertificate.objects.create(domain=self.da, host=name, port=443, sans=[name])
        grown = count()
        extra = {sql: n - base.get(sql, 0) for sql, n in grown.items() if n > base.get(sql, 0)}
        self.assertEqual(extra, {}, 'the host list must not add a query per host: the statements that grew')
