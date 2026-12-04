"""Crypto readiness (cveFeed.crypto_readiness, agentapi.crypto_api; docs/CRYPTO-READINESS.md).

The readings come from real handshakes: testssl.sh 3.2.5 items recorded against pq.cloudflareresearch.com (the public post-quantum test endpoint)
and throwaway local OpenSSL servers (tests/fixtures/crypto_readiness/testssl.json), and the OpenSSL reports of the Sentinel's key exchange
handshake against the same servers (the Sentinel library's fixtures/key_exchange, read by its own parser). The CBOM export is validated against the
official CycloneDX 1.6 schema (tests/fixtures/cyclonedx, Apache License 2.0)."""
import csv
import io
import json
import os
from importlib import resources

import jsonschema
from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi import crypto_api, mcp
from agentapi.services import ApiError, Ctx
from cveFeed import counts, crypto_readiness as cr, report_data, tls_audit
from cveFeed.models import HygieneFinding, ProbeObservation
from dashboard.models import Org, Project, ProjectMembership
from targetApp.models import Domain

HERE = os.path.dirname(__file__)
with open(os.path.join(HERE, 'fixtures', 'crypto_readiness', 'testssl.json'), encoding='utf-8') as fh:
    TESTSSL = json.load(fh)


def handshake(name):
    """The Sentinel's ``key_exchange`` object for one recorded server, made by the Sentinel library's own parser."""
    from cvengine_scanner.probes import key_exchange
    text = resources.files('cvengine_scanner').joinpath('fixtures', 'key_exchange', f'{name}.txt').read_text(encoding='utf-8')
    return key_exchange.parse(text, 0)


def single(name, port=443, ip='203.0.113.10', project_id=1, domain_id=1, service='tls', kex_state='classical', group='X25519', broken=()):
    return {'service': service, 'name': name, 'port': port, 'ip': ip, 'project_id': project_id, 'domain_id': domain_id, 'kex_state': kex_state,
            'group': group, 'why': f'the server selected {group} when a client offered X25519MLKEM768 first', 'crypto': {}, 'broken': list(broken),
            'broken_findings': [], 'observed_at': timezone.now()}


def group(singles):
    """``cr.group_endpoints`` with no declared internal network (the pure tests open no database)."""
    return cr.group_endpoints(singles, internal=lambda project_id, name: False)


def cbom_validator():
    from referencing import Registry, Resource
    base = os.path.join(HERE, 'fixtures', 'cyclonedx')
    docs = {}
    for name in ('bom-1.6.schema.json', 'spdx.schema.json', 'jsf-0.82.schema.json'):
        with open(os.path.join(base, name), encoding='utf-8') as fh:
            docs[name] = json.load(fh)
    registry = Registry().with_resources([(f'http://cyclonedx.org/schema/{n}', Resource.from_contents(d)) for n, d in docs.items()])
    return jsonschema.Draft7Validator(docs['bom-1.6.schema.json'], registry=registry)


class ReadingTests(SimpleTestCase):
    """The state of each recorded server, from what a current Sentinel reports."""

    def state(self, name):
        return cr.tls_kex_state(cr.reading(TESTSSL[name], handshake(name)))

    def test_a_server_that_selects_the_hybrid_group_is_ready(self):
        self.assertEqual(self.state('cloudflare')[:2], ('ready', 'X25519MLKEM768'))
        self.assertEqual(self.state('hybrid')[:2], ('ready', 'X25519MLKEM768'))

    def test_a_server_that_supports_the_hybrid_group_but_prefers_x25519_is_classical(self):
        state, group, why = self.state('pref')
        self.assertEqual((state, group), ('classical', 'X25519'))
        self.assertIn('supports X25519MLKEM768 but selected X25519', why)

    def test_a_server_without_ml_kem_is_classical(self):
        self.assertEqual(self.state('classic')[:2], ('classical', 'X25519'))
        self.assertEqual(self.state('tls12')[:2], ('classical', 'X25519'))

    def test_a_handshake_that_did_not_complete_is_not_measured_and_legacy_tls_is_broken(self):
        crypto = cr.reading(TESTSSL['weak'], handshake('weak'))
        self.assertEqual(cr.tls_kex_state(crypto)[0], 'not_measured')
        protocols = tls_audit.evaluate(TESTSSL['weak'], 'weak.example.com:443').protocols
        self.assertEqual(cr.tls_broken(crypto, protocols), ['offers TLS 1.0', 'RSA key of 1024 bits', 'certificate signed with SHA1 with RSA'])

    def test_an_older_sentinel_is_never_read_as_classical(self):
        # contract 14 sends no key_exchange: testssl.sh's "No KEMs offered" alone is not the measurement
        for name in ('classic', 'tls12', 'weak'):
            self.assertEqual(cr.tls_kex_state(cr.reading(TESTSSL[name], None))[0], 'not_measured', name)
        # a hybrid group testssl.sh found is a fact: supported, and which group a browser gets is not measured
        self.assertEqual(cr.tls_kex_state(cr.reading(TESTSSL['pref'], None))[0], 'supported')
        # a testssl.sh too old to test KEMs at all, and an audit stored before this existed
        self.assertEqual(cr.tls_kex_state(cr.reading([i for i in TESTSSL['classic'] if i['id'] != 'FS_KEMs'], None))[0], 'not_measured')
        self.assertEqual(cr.tls_kex_state({})[0], 'not_measured')

    def test_the_certificate_keys_and_signatures_are_read_for_each_certificate(self):
        crypto = cr.reading(TESTSSL['cloudflare'], None)
        self.assertEqual(crypto['cert_keys'], ['RSA 2048 bits (exponent is 65537)', 'EC 256 bits (curve P-256)'])
        self.assertEqual(crypto['cert_signatures'], ['SHA256 with RSA', 'ECDSA with SHA256'])
        self.assertEqual(crypto['kems'], ['X25519MLKEM768'])

    def test_the_sentinel_cannot_claim_hybrid_for_a_classical_group(self):
        cleaned = cr.clean_key_exchange({'offered': ['X25519MLKEM768'], 'protocol': 'TLSv1.3', 'group': 'X25519', 'hybrid': True, 'lines': ['x' * 900]})
        self.assertFalse(cleaned['hybrid'])
        self.assertEqual(len(cleaned['lines'][0]), 200)
        self.assertFalse(cr.clean_key_exchange({'group': 'X25519Kyber768Draft00'})['hybrid'])  # the withdrawn draft is not FIPS 203
        self.assertEqual(cr.clean_key_exchange({'offered': [], 'error': 'no handshake', 'group': 'X25519MLKEM768'}), {'offered': [], 'error': 'no handshake'})
        self.assertIsNone(cr.clean_key_exchange('X25519MLKEM768'))

    def test_ssh_states(self):
        self.assertEqual(cr.ssh_kex_state(['mlkem768x25519-sha256', 'curve25519-sha256'])[:2], ('ready', 'mlkem768x25519-sha256'))
        self.assertEqual(cr.ssh_kex_state(['sntrup761x25519-sha512@openssh.com', 'curve25519-sha256'])[0], 'ready')
        self.assertEqual(cr.ssh_kex_state(['curve25519-sha256', 'diffie-hellman-group14-sha256'])[0], 'classical')
        self.assertEqual(cr.ssh_kex_state(None)[0], 'not_measured')
        self.assertEqual(cr.ssh_broken(['curve25519-sha256', 'diffie-hellman-group1-sha1'], ['ssh-ed25519', 'ssh-rsa']),
                         ['SHA-1 key exchange diffie-hellman-group1-sha1', 'host key signature ssh-rsa (SHA-1)'])
        self.assertEqual(cr.ssh_broken(['curve25519-sha256'], ['ssh-ed25519', 'rsa-sha2-512']), [])


class GroupingTests(SimpleTestCase):
    def test_one_terminator_serving_40_names_is_one_row_and_one_finding(self):
        rows = group([single(f'n{i:02}.example.com') for i in range(40)])
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(rows[0]['names']), 40)
        f = cr.finding_for(rows[0])
        self.assertEqual(f.check, 'pqc_kex_classical')
        self.assertEqual(f.severity, 1)
        self.assertEqual(f.title, 'Key exchange is not post-quantum on n00.example.com:443 (203.0.113.10) and 39 other names: traffic recorded today can be '
                                  'decrypted later')
        self.assertIn('The same TLS terminator serves 40 names, so this is one fix.', f.detail)
        self.assertIn('X25519MLKEM768', f.detail)
        self.assertIn('December 31, 2030', f.detail)
        self.assertEqual(f.evidence['names_total'], 40)
        self.assertTrue(f.evidence['planning'])

    def test_different_addresses_ports_and_readings_are_different_rows(self):
        rows = group([single('a.example.com'), single('b.example.com', ip='203.0.113.11'), single('c.example.com', port=8443),
                                   single('d.example.com', kex_state='ready', group='X25519MLKEM768')])
        self.assertEqual(len(rows), 4)

    def test_rows_are_worst_first_and_internet_facing_first(self):
        rows = group([single('ready.example.com', kex_state='ready', group='X25519MLKEM768'), single('lan.example.com', ip='10.0.0.5'),
                                   single('wan.example.com', ip='203.0.113.20'), single('old.example.com', ip='203.0.113.30', broken=['offers TLS 1.0'])])
        self.assertEqual([r['names'][0] for r in rows], ['old.example.com', 'wan.example.com', 'lan.example.com', 'ready.example.com'])
        self.assertEqual([r['state'] for r in rows], ['broken', 'classical', 'classical', 'ready'])

    def test_no_finding_for_an_internal_ready_supported_or_unmeasured_service(self):
        for s in (single('lan.example.com', ip='192.168.1.5'), single('r.example.com', kex_state='ready', group='X25519MLKEM768'),
                  single('s.example.com', kex_state='supported', group=''), single('n.example.com', kex_state='not_measured', group='')):
            self.assertIsNone(cr.finding_for(group([s])[0]), s['name'])

    def test_an_ssh_finding_names_the_openssh_fix(self):
        s = single('ssh.example.com', port=22, service='ssh', group='curve25519-sha256')
        f = cr.finding_for(group([s])[0])
        self.assertIn('mlkem768x25519-sha256', f.detail)
        self.assertEqual(f.host, 'ssh.example.com:22')


class ExportTests(SimpleTestCase):
    def rows(self):
        tls = single('www.example.com', kex_state='ready', group='X25519MLKEM768')
        tls['crypto'] = cr.reading(TESTSSL['cloudflare'], handshake('cloudflare'))
        old = single('=cmd|calc.example.com', ip='203.0.113.40', broken=['offers TLS 1.0'])
        old['crypto'] = cr.reading(TESTSSL['weak'], None)
        ssh = single('ssh.example.com', port=22, service='ssh', group='curve25519-sha256')
        ssh['crypto'] = {'kex': ['curve25519-sha256', 'ext-info-s', 'kex-strict-s-v00@openssh.com'], 'host_key_algorithms': ['ssh-ed25519'],
                         'host_keys': ['ssh-ed25519 256 bits']}
        return group([tls, old, ssh])

    def test_the_cbom_is_valid_cyclonedx_1_6(self):
        doc = cr.to_cbom(self.rows(), {1: 'acme'}, 'Acme')
        errors = sorted(cbom_validator().iter_errors(doc), key=lambda e: list(e.path))
        self.assertEqual([f'{list(e.path)}: {e.message}' for e in errors], [])
        self.assertEqual((doc['bomFormat'], doc['specVersion']), ('CycloneDX', '1.6'))
        names = {c['name']: c['cryptoProperties'] for c in doc['components']}
        self.assertEqual(names['X25519MLKEM768']['algorithmProperties']['primitive'], 'kem')
        self.assertEqual(names['X25519MLKEM768']['algorithmProperties']['nistQuantumSecurityLevel'], 3)
        self.assertEqual(names['curve25519-sha256']['algorithmProperties']['nistQuantumSecurityLevel'], 0)
        self.assertEqual(names['TLSv1.3']['protocolProperties'], {'type': 'tls', 'version': 'TLSv1.3'})
        self.assertEqual(len(doc['services']), 3)
        self.assertEqual(len(doc['dependencies']), 3)
        bad = json.loads(json.dumps(doc))
        bad['components'][0]['cryptoProperties']['assetType'] = 'teapot'  # the validator does refuse a file that is not CycloneDX
        self.assertTrue(list(cbom_validator().iter_errors(bad)))

    def test_the_csv_never_starts_a_cell_with_a_formula(self):
        text = cr.to_csv(self.rows(), {1: 'acme'})
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(len(rows), 3)
        self.assertEqual(list(rows[0]), list(cr.CSV_FIELDS))
        self.assertTrue(any(r['names'] == "'=cmd|calc.example.com" for r in rows))
        self.assertEqual(rows[0]['state'], 'broken')

    def test_the_signature_rollup_counts_families(self):
        s = cr.signatures(self.rows())
        self.assertEqual(s['tls_certificates'], {'ECDSA': 1, 'RSA': 2})
        self.assertEqual(s['ssh_host_keys'], {'Ed25519': 1})
        self.assertIn('ML-DSA (FIPS 204)', s['note'])


class Base(TestCase):
    def setUp(self):
        self.org = Org.objects.create(name='C', slug='cr-org')
        self.project = Project.objects.create(name='C', slug='cr-p', insert_date=timezone.now(), org=self.org)
        self.other = Project.objects.create(name='O', slug='cr-o', insert_date=timezone.now(), org=Org.objects.create(name='O', slug='cr-o-org'))
        self.domain = Domain.objects.create(name='example.com', project=self.project, insert_date=timezone.now())
        self.member = User.objects.create_user('cr-m', password='x')
        ProjectMembership.objects.create(user=self.member, project=self.project, role='user')
        self.outsider = User.objects.create_user('cr-x', password='x')
        ProjectMembership.objects.create(user=self.outsider, project=self.other, role='user')

    def audit(self, host, server, ip='203.0.113.10', port=443, sentinel=True):
        """Store one TLS audit the way tls_audit.sweep does, from the recorded report of ``server``."""
        items = TESTSSL[server]
        result = tls_audit.evaluate(items, f'{host}:{port}')
        tls_audit.record_observations(self.project.pk, self.domain.pk, host, port, result, ip, items=items,
                                      key_exchange=handshake(server) if sentinel else None)
        tls_audit.store(self.domain, host, port, result, f'{host}:{port}')

    def open_planning(self):
        return HygieneFinding.objects.filter(domain=self.domain, check_name=cr.CHECK, status='open')


class FindingTests(Base):
    def test_one_low_planning_finding_per_terminator_and_it_resolves_once_hybrid(self):
        for i in range(40):
            self.audit(f'n{i:02}.example.com', 'pref')
        rows = cr.endpoints([self.project.pk])
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]['state'], len(rows[0]['names'])), ('classical', 40))
        cr.refresh_findings(self.project.pk)
        self.assertEqual(self.open_planning().count(), 1)
        row = self.open_planning().get()
        self.assertEqual((row.severity, row.host), (1, 'n00.example.com:443'))
        # the terminator now selects the hybrid group: the same names, read again
        for i in range(40):
            self.audit(f'n{i:02}.example.com', 'hybrid')
        cr.refresh_findings(self.project.pk)
        self.assertEqual(self.open_planning().count(), 0)
        self.assertEqual(cr.summary([self.project.pk])['counts']['ready'], 1)

    def test_the_planning_finding_is_never_actionable_nor_in_the_report(self):
        self.audit('www.example.com', 'classic')
        cr.refresh_findings(self.project.pk)
        self.assertEqual(self.open_planning().count(), 1)
        qs = HygieneFinding.objects.filter(domain__project=self.project)
        self.assertFalse(counts.actionable_hygiene(qs).filter(check_name=cr.CHECK).exists())
        sources, _ = report_data._sources(self.project, False)
        self.assertFalse(sources['hygiene'].filter(check_name=cr.CHECK).exists())
        everything, _ = report_data._sources(self.project, True)
        self.assertTrue(everything['hygiene'].filter(check_name=cr.CHECK).exists())  # status=all still lists it
        self.assertEqual(cr.digest_line([self.project.pk]), '')  # classical only never reaches the weekly email

    def test_an_older_sentinel_shows_not_measured_and_files_nothing(self):
        self.audit('www.example.com', 'classic', sentinel=False)
        cr.refresh_findings(self.project.pk)
        rows = cr.endpoints([self.project.pk])
        self.assertEqual(rows[0]['state'], 'not_measured')
        self.assertIn('a Sentinel update measures it', rows[0]['why'])
        self.assertEqual(self.open_planning().count(), 0)

    def test_an_internal_terminator_is_in_the_view_without_a_finding(self):
        self.audit('intra.example.com', 'classic', ip='10.1.2.3')
        cr.refresh_findings(self.project.pk)
        self.assertEqual(cr.endpoints([self.project.pk])[0]['state'], 'classical')
        self.assertEqual(self.open_planning().count(), 0)

    def test_broken_crypto_reaches_the_weekly_email_in_one_line(self):
        self.audit('old.example.com', 'weak', ip='203.0.113.50')
        self.audit('www.example.com', 'classic')
        line = cr.digest_line([self.project.pk])
        self.assertTrue(line.startswith('Crypto readiness: 1 service uses cryptography that is broken today ('), line)
        self.assertIn('offers TLS 1.0', line)
        self.assertNotIn('quantum', line)

    def test_ssh_readings_from_the_inspection(self):
        now = timezone.now()
        for product, text in ((cr.SSH_KEX_ID, 'curve25519-sha256, diffie-hellman-group14-sha256'), (cr.SSH_HOSTKEY_ALGOS_ID, 'ssh-ed25519, rsa-sha2-512'),
                              (cr.SSH_HOSTKEYS_ID, 'ssh-ed25519 256 bits; ssh-rsa 3072 bits')):
            ProbeObservation.objects.create(project_id=self.project.pk, domain_id=self.domain.pk, host='git.example.com', probe='ssh-probe', port=22,
                                            kind='ssh', product=product, version='', variant='', url='', outcome='found', confidence=1.0,
                                            source='sshamble', evidence={'id': product, 'evidence': text, 'verified': True, 'address': '203.0.113.60'},
                                            observed_at=now)
        rows = cr.endpoints([self.project.pk])
        self.assertEqual((rows[0]['service'], rows[0]['state'], rows[0]['ip']), ('ssh', 'classical', '203.0.113.60'))
        self.assertEqual(rows[0]['crypto']['host_keys'], ['ssh-ed25519 256 bits', 'ssh-rsa 3072 bits'])
        cr.refresh_findings(self.project.pk)
        self.assertEqual(self.open_planning().get().host, 'git.example.com:22')


class ApiTests(Base):
    def setUp(self):
        super().setUp()
        self.audit('www.example.com', 'pref')
        self.audit('api.example.com', 'pref')
        self.audit('pq.example.com', 'cloudflare', ip='104.18.31.220')
        cr.refresh_findings(self.project.pk)

    def test_the_view_counts_and_links(self):
        d = crypto_api.readiness(Ctx(user=self.member, token=None), self.project.slug, {})
        self.assertEqual(d['services'], 2)
        self.assertEqual(d['counts']['classical'], 1)
        self.assertEqual(d['names']['classical'], 2)
        self.assertEqual(d['counts']['broken'], 1)  # the public test endpoint still offers TLS 1.0 and 1.1
        self.assertEqual(d['key_exchange']['ready'], 1)
        classical = next(r for r in d['rows'] if r['state'] == 'classical')
        self.assertEqual(classical['names'], ['api.example.com', 'www.example.com'])
        self.assertRegex(classical['finding_link'], r'^/cve/cr-p/vulns/#hygiene-\d+$')
        self.assertEqual([x['date'] for x in d['dates']][:3], ['2030-01-02', '2030-12-31', '2031-12-31'])
        json.dumps(d)  # the REST answer serializes
        only = crypto_api.readiness(Ctx(user=self.member, token=None), self.project.slug, {'state': 'classical'})
        self.assertEqual((only['count'], len(only['rows'])), (1, 1))
        with self.assertRaises(ApiError):
            crypto_api.readiness(Ctx(user=self.member, token=None), self.project.slug, {'state': 'quantum'})

    def test_another_organization_cannot_read_it(self):
        with self.assertRaises(ApiError):
            crypto_api.readiness(Ctx(user=self.outsider, token=None), self.project.slug, {})
        d = crypto_api.readiness(Ctx(user=self.outsider, token=None), '_all', {})
        self.assertEqual(d['services'], 0)

    def test_the_exports(self):
        ctx = Ctx(user=self.member, token=None)
        r = crypto_api.export_response(ctx, self.project.slug, {'format': 'csv'})
        self.assertEqual(r['Content-Type'], 'text/csv; charset=utf-8')
        self.assertEqual(r['X-Export-Services'], '2')
        r = crypto_api.export_response(ctx, self.project.slug, {'format': 'cbom'})
        self.assertEqual(r['Content-Type'], 'application/vnd.cyclonedx+json')
        doc = json.loads(r.content)
        self.assertEqual([f'{list(e.path)}: {e.message}' for e in cbom_validator().iter_errors(doc)], [])
        r = crypto_api.export_response(ctx, self.project.slug, {})  # JSON by default
        self.assertEqual(r['Content-Type'], 'application/json')
        self.assertEqual(json.loads(r.content)['schema'], 'cvengine.crypto-readiness/1')
        with self.assertRaises(ApiError):
            crypto_api.export_response(ctx, self.project.slug, {'format': 'xml'})

    def test_the_mcp_tool(self):
        self.assertIn('get_crypto_readiness', {t[0] for t in mcp.TOOLS})
        out = crypto_api.tool(Ctx(user=self.member, token=None), {'project': self.project.slug, 'format': 'cbom'})
        self.assertEqual(out['filename'][:16], 'crypto-cbom-cr-p')
        self.assertEqual(out['services'], 2)
        out = crypto_api.tool(Ctx(user=self.member, token=None), {'project': self.project.slug, 'service': 'tls'})
        self.assertEqual(out['services'], 2)


class BrokerTests(SimpleTestCase):
    def test_the_testssl_result_keeps_the_key_exchange_bounded_and_drops_the_rest(self):
        from agentapi.sentinel_broker import _clean_testssl_result
        body = {'items': TESTSSL['pref'], 'handshake': True, 'returncode': 0, 'key_exchange': dict(handshake('pref'), extra='x', hybrid=True)}
        cleaned = _clean_testssl_result(body)
        kx = cleaned['key_exchange']
        self.assertEqual((kx['group'], kx['hybrid'], kx['protocol']), ('X25519', False, 'TLSv1.3'))
        self.assertNotIn('extra', kx)
        self.assertNotIn('key_exchange', _clean_testssl_result({'items': TESTSSL['pref']}))  # an older Sentinel sends none
