"""What a discovery now keeps beyond hosts: bbot's confidence in each finding (used in the ranking) and the organization's inventory items (its Azure
tenant, affiliate domains, buckets, repositories, emails and ASNs), which were only lines of the live feed before."""
import copy

from django.test import TestCase

from agentapi import sentinel_stream as stream
from agentapi.models import SentinelTask
from cveFeed import threat
from cveFeed.discovery import persist_assets
from cveFeed.models import DiscoveredAsset, HostExclusion
from cveFeed.models import SecretFinding, SecretOccurrence
from cvengine.discovery_events import BbotResult
from cvengine.tasks import _persist_bbot_findings
from startScan.models import Subdomain, Vulnerability, VulnerabilityTags
from tests.test_sentinel_stream import TARGET
from tests.test_sentinels import build_world


def task(domain='a.example'):
    target = copy.deepcopy(TARGET)
    target['domain'] = domain
    target['scope']['in_scope_domains'] = [domain]
    return SentinelTask(kind='bbot_discovery', target=target)


def finding(**extra):
    return {'name': 'Dangling NS', 'informational': False, 'severity': 3, 'host': 'www.a.example', 'url': '', 'description': 'd',
            'module': 'baddns', **extra}


class CleanPartialTests(TestCase):
    def test_a_finding_keeps_bbots_confidence_and_nothing_else_in_its_place(self):
        out = stream.clean_partial(task(), {'seq': 1, 'findings': [finding(confidence='CONFIRMED'), finding(confidence='sure'), finding()]})
        self.assertEqual([f.get('confidence') for f in out['findings']], ['CONFIRMED', None, None])

    def test_inventory_items_are_kept_and_held_to_their_rules(self):
        assets = [
            {'kind': 'azure_tenant', 'value': 'a1b2', 'module': 'azure_tenant', 'detail': {'names': ['acme'], 'domains': ['acme.net']}},
            {'kind': 'affiliate_domain', 'value': 'acme-group.net', 'module': 'sslcert', 'detail': {}},
            {'kind': 'affiliate_domain', 'value': 'www.a.example', 'module': 'sslcert', 'detail': {}},  # in scope: a host, not an affiliate
            {'kind': 'email', 'value': 'Jane@a.example', 'module': 'hunterio', 'detail': {}},
            {'kind': 'email', 'value': 'someone@gmail.com', 'module': 'hunterio', 'detail': {}},  # not at one of the target's names
            {'kind': 'storage_bucket', 'value': 'https://acme.s3.amazonaws.com/', 'module': 'bucket_amazon', 'detail': {'provider': 'amazon', 'x y': 'z'}},
            {'kind': 'password', 'value': 'hunter2', 'module': 'x', 'detail': {}},  # not an inventory kind
        ]
        out = stream.clean_partial(task(), {'seq': 1, 'assets': assets})
        self.assertEqual([(a['kind'], a['value']) for a in out['assets']],
                         [('azure_tenant', 'a1b2'), ('affiliate_domain', 'acme-group.net'), ('email', 'jane@a.example'),
                          ('storage_bucket', 'https://acme.s3.amazonaws.com/')])
        self.assertEqual(out['assets'][3]['detail'], {'provider': 'amazon'})  # a key that is not a plain name is dropped


class PersistAssetsTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        build_world(cls)

    def test_new_items_are_created_and_seen_ones_refreshed(self):
        batch = [{'kind': 'code_repository', 'value': 'https://github.com/acme/api', 'module': 'github_org', 'detail': {'type': 'git'}},
                 {'kind': 'asn', 'value': 'AS64500', 'module': 'asn', 'detail': {'name': 'ACME'}},
                 {'kind': 'nonsense', 'value': 'x', 'module': '', 'detail': {}}]
        self.assertEqual(persist_assets(self.scan, batch), 2)
        first = DiscoveredAsset.objects.get(kind='asn')
        self.assertEqual((first.project_id, first.domain_id, first.scan_id), (self.pa.pk, self.da.pk, self.scan.pk))
        self.assertEqual(persist_assets(self.scan, [{**batch[1], 'detail': {'name': 'ACME CORP'}}]), 0)
        again = DiscoveredAsset.objects.get(kind='asn')
        self.assertEqual(again.detail, {'name': 'ACME CORP'})
        self.assertGreaterEqual(again.last_seen, first.last_seen)
        self.assertEqual(DiscoveredAsset.objects.count(), 2)

    def test_an_excluded_affiliate_domain_is_not_kept(self):
        HostExclusion.objects.create(org=self.org1, host='acme-group.net', include_subdomains=False)
        persist_assets(self.scan, [{'kind': 'affiliate_domain', 'value': 'acme-group.net', 'module': 'sslcert', 'detail': {}},
                                   {'kind': 'affiliate_domain', 'value': 'acme-holdings.org', 'module': 'sslcert', 'detail': {}}])
        self.assertEqual(list(DiscoveredAsset.objects.values_list('value', flat=True)), ['acme-holdings.org'])


class ConfidenceRankingTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        build_world(cls)

    def vuln(self, tag=None):
        v = Vulnerability.objects.create(scan_history=self.scan, target_domain=self.da, name='Dangling NS', severity=4, source='bbot', type='bbot',
                                         http_url=f'h{Vulnerability.objects.count()}.a.example')
        if tag:
            v.tags.add(VulnerabilityTags.objects.get_or_create(name=tag)[0])
        return v

    def test_a_finding_bbot_rates_low_waits_for_a_validation_and_the_others_do_not(self):
        low, confirmed, plain = self.vuln(threat.BBOT_LOW_CONFIDENCE_TAG), self.vuln('bbot-confidence-confirmed'), self.vuln()
        self.assertEqual([threat.validation_gated(v) for v in (low, confirmed, plain)], [True, False, False])
        gated = set(Vulnerability.objects.filter(threat.validation_gated_q()).values_list('pk', flat=True))
        self.assertEqual(gated & {low.pk, confirmed.pk, plain.pk}, {low.pk})


class TrufflehogSecretsTests(TestCase):
    """A secret trufflehog verified during discovery joins the secrets pipeline: it is filed in the secrets inventory, and the stored finding (its
    description and the exchange beside it) keeps only the mask."""

    @classmethod
    def setUpTestData(cls):
        build_world(cls)

    def test_a_verified_secret_is_filed_and_the_finding_keeps_only_the_mask(self):
        value = 'ghp_' + 'Zq7' * 12
        sub = Subdomain.objects.create(name='www.a.example', target_domain=self.da, scan_history=self.scan)
        result = BbotResult(findings=[{'name': 'Verified Secret Found', 'informational': False, 'severity': 3, 'host': 'www.a.example',
                                       'url': 'https://www.a.example/app.js', 'module': 'trufflehog', 'confidence': 'CONFIRMED',
                                       'description': f'Verified Secret Found. Secret Type: [Github] Raw result: [{value}] Details: []'}])
        _persist_bbot_findings(result, {'scan_history_id': self.scan.id, 'domain_id': self.da.id, 'subscan_id': None}, {'www.a.example': sub})
        vuln = Vulnerability.objects.get(source='bbot', template_id='trufflehog')
        self.assertNotIn(value, vuln.description)
        self.assertNotIn(value, vuln.response or '')
        self.assertEqual(set(vuln.tags.values_list('name', flat=True)) & {'bbot-confidence-confirmed'}, {'bbot-confidence-confirmed'})
        self.assertFalse(threat.validation_gated(vuln))
        self.assertEqual(SecretFinding.objects.filter(project_id=self.pa.pk).count(), 1)
        self.assertEqual(set(SecretOccurrence.objects.values_list('source', flat=True)), {'bbot'})
