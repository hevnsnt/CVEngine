"""The AI name mapping acceptor (cveFeed.alias_author): a proposal is used only when every name is one a scan reports, none is generic, every
name is the CVE vendor's, and it does not reach more hosts than the limit. Windows release lines never reach the model."""
import json

from django.test import SimpleTestCase, TestCase

from cveFeed import alias_author as A
from startScan.models import Subdomain
from tests.test_version_sources import VersionFixture

EXCHANGE = ('Microsoft', 'Microsoft Exchange Server Subscription Edition RTM')
BIGIP = ('F5', 'BIG-IP (LTM, AAM, APM, ASM)')


def vocab():
    """The shipped names plus the stored names the two audit inventories show for Exchange, BIG-IP and IIS."""
    v = A.shipped_vocabulary()
    return A.add_stored(v, technologies=('BigIP', 'BIGIP', 'Microsoft IIS:10.0', 'nginx:1.24.0', 'Outlook Web App', 'Windows Server'),
                        ports=(('Microsoft Exchange smtpd', 'cpe:/a:microsoft:exchange_server'), ('Microsoft IIS httpd', 'cpe:/a:microsoft:iis'),
                               ('Citrix NetScaler', ''), ('Cisco ASA', 'cpe:/a:cisco:adaptive_security_appliance_software')))


def proposal(product, *aliases, vendor='', confidence=0.85):
    return {'vendor': vendor, 'product': product, 'confidence': confidence,
            'aliases': [{'name': n, 'kind': k, 'vendor': v, 'match': m, 'why': 'test'} for n, k, v, m in aliases]}


class AcceptTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.vocab = vocab()

    def decide(self, product, aliases, vendor, hosts=lambda tokens: 3, **kw):
        return A.accept(proposal(product, *aliases, vendor=vendor, **{k: v for k, v in kw.items() if k == 'confidence'}),
                        vendor, product, self.vocab, hosts=hosts, **{k: v for k, v in kw.items() if k != 'confidence'})

    def test_exchange_banner_is_accepted_product_only(self):
        verdict = self.decide(EXCHANGE[1], [('Microsoft Exchange smtpd', 'service_banner', 'Microsoft', 'product_only')], EXCHANGE[0])
        self.assertEqual(verdict.status, A.ACCEPTED, verdict.reasons)
        self.assertEqual([(a['name'], a['token'], a['match']) for a in verdict.aliases],
                         [('Microsoft Exchange smtpd', 'microsoftexchangesmtpd', 'product_only')])
        self.assertEqual(verdict.hosts, 3)

    def test_bigip_line_is_accepted_from_the_stored_technology_name(self):
        verdict = self.decide(BIGIP[1], [('BigIP', 'technology', 'F5', 'product_only')], BIGIP[0])
        self.assertEqual(verdict.status, A.ACCEPTED, verdict.reasons)

    def test_a_name_the_hand_rules_already_connect_is_redundant(self):
        verdict = self.decide('BIG-IP', [('BigIP', 'technology', 'F5', 'product_only')], 'F5')
        self.assertEqual(verdict.status, A.REDUNDANT)
        self.assertEqual(verdict.dropped[0]['name'], 'BigIP')

    def test_a_hand_mapped_name_of_another_product_is_left_out_not_used(self):
        verdict = self.decide(EXCHANGE[1], [('Outlook Web App', 'technology', 'Microsoft', 'product_only'),
                                            ('Microsoft Exchange smtpd', 'service_banner', 'Microsoft', 'product_only')], EXCHANGE[0])
        self.assertEqual(verdict.status, A.ACCEPTED, verdict.reasons)
        self.assertEqual([a['name'] for a in verdict.aliases], ['Microsoft Exchange smtpd'])
        self.assertIn('hand table', verdict.dropped[0]['reason'])

    def test_an_invented_name_refuses_the_whole_proposal(self):
        verdict = self.decide(EXCHANGE[1], [('Microsoft Exchange smtpd', 'service_banner', 'Microsoft', 'product_only'),
                                            ('Exchange Hybrid Gateway Listener', 'service_banner', 'Microsoft', 'product_only')], EXCHANGE[0])
        self.assertEqual(verdict.status, A.REJECTED)
        self.assertEqual(verdict.aliases, [])
        self.assertIn('not a name the scanner reports', verdict.reasons[0])

    def test_generic_names_are_refused(self):
        for name in ('http', 'Web Server', 'Apache', 'Linux', 'Microsoft'):
            with self.subTest(name=name):
                verdict = self.decide('Apache Axis2/Java' if name == 'Apache' else BIGIP[1],
                                      [(name, 'technology', 'F5' if name != 'Apache' else 'Apache Software Foundation', 'product_only')],
                                      'Apache Software Foundation' if name == 'Apache' else 'F5')
                self.assertEqual(verdict.status, A.REJECTED, name)

    def test_a_vendor_name_alone_is_refused_when_the_product_is_not_that_name(self):
        verdict = self.decide('Apache Axis2/Java', [('Apache', 'http_server', 'Apache Software Foundation', 'product_only')],
                              'Apache Software Foundation')
        self.assertEqual(verdict.status, A.REJECTED)

    def test_cross_vendor_names_are_refused(self):
        cases = (
            [('Citrix NetScaler', 'technology', 'F5', 'product_only')],   # the hand table holds the name to Citrix
            [('Cisco ASA', 'service_banner', 'F5', 'product_only')],      # starts with another vendor's name
            [('BigIP', 'technology', 'Citrix', 'product_only')],          # the proposal itself says another vendor
            [('Microsoft IIS httpd', 'http_server', 'F5', 'product_only')],  # the fingerprints and the CPE say Microsoft
        )
        for aliases in cases:
            with self.subTest(aliases=aliases):
                self.assertEqual(self.decide(BIGIP[1], aliases, BIGIP[0]).status, A.REJECTED)

    def test_another_product_of_the_same_vendor_is_refused(self):
        catalog = {'nginx', 'bigip', 'exchangeserver'}
        verdict = A.accept(proposal(BIGIP[1], ('nginx', 'http_server', 'F5', 'product_only'), vendor='F5'), *BIGIP, self.vocab, catalog=catalog)
        self.assertEqual(verdict.status, A.REJECTED)  # nginx is F5's too: a vendor name and another product
        sharepoint = A.accept(proposal('SharePoint Enterprise Server', ('Microsoft Exchange smtpd', 'service_banner', 'Microsoft', 'product_only'),
                                       vendor='Microsoft'), 'Microsoft', 'SharePoint Enterprise Server', self.vocab,
                              catalog=catalog | {'microsoftexchangesmtpd'})
        self.assertEqual(sharepoint.status, A.REJECTED)
        self.assertIn('another product of the CVE catalog', sharepoint.reasons[0])
        # the product line's own family name is not another product
        ok = A.accept(proposal(BIGIP[1], ('BigIP', 'technology', 'F5', 'product_only'), vendor='F5'), *BIGIP, self.vocab, catalog=catalog,
                      hosts=lambda tokens: 2)
        self.assertEqual(ok.status, A.ACCEPTED, ok.reasons)

    def test_a_broad_proposal_is_held_for_a_person(self):
        verdict = self.decide(EXCHANGE[1], [('Microsoft Exchange smtpd', 'service_banner', 'Microsoft', 'product_only')], EXCHANGE[0],
                              hosts=lambda tokens: 400, max_hosts=50)
        self.assertEqual(verdict.status, A.HELD)
        self.assertIn('400 hosts', verdict.reasons[0])
        self.assertEqual(len(verdict.aliases), 1)  # kept, so a person can approve it as it is

    def test_low_confidence_and_no_vendor_are_held(self):
        low = self.decide(EXCHANGE[1], [('Microsoft Exchange smtpd', 'service_banner', 'Microsoft', 'product_only')], EXCHANGE[0],
                          confidence=0.3)
        self.assertEqual((low.status, low.confidence), (A.HELD, 0.3))
        none = self.decide('BIG-IP (LTM, AAM, APM, ASM)', [('BigIP', 'technology', '', 'product_only')], 'n/a')
        self.assertEqual(none.status, A.HELD)
        self.assertIn('names no vendor', none.reasons[0])

    def test_windows_release_lines_never_reach_the_model(self):
        for product in ('Windows 10 Version 1809', 'Windows Server 2019', 'Windows Server 2019 (Server Core installation)',
                        'Windows Server 2022', 'Windows 11 Version 24H2'):
            with self.subTest(product=product):
                self.assertIsNotNone(A.windows_release(product, 'Microsoft'), product)
                verdict = A.accept(proposal(product, ('Microsoft IIS httpd', 'http_server', 'Microsoft', 'product_only'), vendor='Microsoft'),
                                   'Microsoft', product, self.vocab)
                self.assertEqual(verdict.status, A.WINDOWS_PATH)
        for product in ('Windows 11 version 26H1', 'Windows Server 2028', 'Windows Server version 23H2'):  # lines the release table does not list yet
            self.assertIsNotNone(A.windows_release(product, 'Microsoft'), product)
        for product in ('Windows Admin Center', 'Windows SMB Server', 'Windows Defender', 'Microsoft Exchange Server 2019'):
            self.assertIsNone(A.windows_release(product, 'Microsoft'), product)
        self.assertIsNone(A.windows_release('Windows Server 2019', 'Acme'))
        self.assertIsNone(A.windows_release('Exchange Server 2019', 'Microsoft'))

    def test_schema_problems_refuse(self):
        good = proposal(EXCHANGE[1], ('Microsoft Exchange smtpd', 'service_banner', 'Microsoft', 'product_only'), vendor='Microsoft')
        broken = [
            'not json at all',
            '[1, 2]',
            {**good, 'confidence': 2},
            {**good, 'confidence': True},
            {k: v for k, v in good.items() if k != 'aliases'},
            {**good, 'aliases': [{**good['aliases'][0], 'kind': 'guess'}]},
            {**good, 'aliases': [{**good['aliases'][0], 'match': 'maybe'}]},
            {**good, 'aliases': [{**good['aliases'][0], 'name': 'x' * 200}]},
            {**good, 'aliases': [good['aliases'][0]] * (A.MAX_ALIASES + 1)},
            {**good, 'product': 'Microsoft SharePoint Server'},  # an answer about another product
        ]
        for value in broken:
            with self.subTest(value=str(value)[:60]):
                self.assertEqual(A.accept(value, *EXCHANGE, self.vocab).status, A.REJECTED)

    def test_text_answers_are_parsed_fenced_or_plain(self):
        good = proposal(EXCHANGE[1], ('Microsoft Exchange smtpd', 'service_banner', 'Microsoft', 'product_only'), vendor='Microsoft')
        for text in (json.dumps(good), '```json\n' + json.dumps(good) + '\n```'):
            self.assertEqual(A.accept(text, *EXCHANGE, self.vocab, hosts=lambda t: 1).status, A.ACCEPTED)

    def test_no_names_is_recorded_as_no_alias(self):
        verdict = A.accept(proposal(EXCHANGE[1], vendor='Microsoft'), *EXCHANGE, self.vocab)
        self.assertEqual(verdict.status, A.NO_ALIAS)

    def test_the_product_hash_is_stable_and_case_blind(self):
        self.assertEqual(A.product_hash('Microsoft', 'Exchange Server '), A.product_hash('microsoft', 'exchange server'))
        self.assertNotEqual(A.product_hash('Microsoft', 'Exchange Server'), A.product_hash('Microsoft', 'Exchange'))
        self.assertEqual(len(A.product_hash('F5', 'BIG-IP')), 64)


class VocabularyTests(SimpleTestCase):
    def test_shipped_names_come_from_the_fingerprints_and_the_hand_table(self):
        v = A.shipped_vocabulary()
        self.assertGreater(len(v), 300)
        self.assertIn('iis', v)                       # Recog's http_servers.xml
        self.assertIn('microsoft', v.vendors('iis'))
        self.assertIn('microsofthttpapi', v)          # the hand table
        self.assertNotIn('exchangehybridgatewaylistener', v)

    def test_stored_os_names_are_left_out(self):
        v = A.add_stored(A.Vocabulary(), technologies=('Windows Server 2019', 'Ubuntu', 'BigIP:16.1'), ports=(('Linux', ''),))
        self.assertIn('bigip', v)
        self.assertNotIn('ubuntu', v)
        self.assertNotIn('linux', v)

    def test_vendor_hints_list_only_observed_names(self):
        hints = vocab().for_vendor('Microsoft')
        self.assertIn('Microsoft Exchange smtpd', hints)
        self.assertNotIn('nginx', hints)


class InventoryTests(VersionFixture, TestCase):
    def test_vocabulary_and_host_counts_read_the_stored_inventory(self):
        self.host_scan(techs=('BigIP',), names=('lb1.example.test', 'lb2.example.test'), address='203.0.113.61')
        self.host_scan(ports=((25, 'smtp', 'Microsoft Exchange smtpd', ''),), names=('mail.example.test',), web=False, address='203.0.113.62')
        v = A.build_vocabulary()
        self.assertIn('stored', v.names['bigip']['sources'])
        self.assertIn('microsoftexchangesmtpd', v)
        self.assertEqual(A.inventory_hosts(v, ['bigip']), Subdomain.objects.filter(name__startswith='lb').count())
        self.assertEqual(A.inventory_hosts(v, ['microsoftexchangesmtpd']), 1)
        self.assertEqual(A.inventory_hosts(v, ['bigip', 'microsoftexchangesmtpd']), 3)
        self.assertEqual(A.inventory_hosts(v, ['nothingstoredhere']), 0)
        with self.assertNumQueries(2):
            A.inventory_hosts(v, ['bigip', 'microsoftexchangesmtpd'])
        verdict = A.accept(proposal(BIGIP[1], ('BigIP', 'technology', 'F5', 'product_only'), vendor='F5'), *BIGIP, v,
                           hosts=lambda tokens: A.inventory_hosts(v, tokens), max_hosts=1)
        self.assertEqual((verdict.status, verdict.hosts), (A.HELD, 2))
