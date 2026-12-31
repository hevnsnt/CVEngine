"""A fixed port beside an affected one, an appliance with no version in the default list, and an index build that was interrupted."""
from unittest import mock

from django.contrib.auth.models import User
from django.db import connection
from django.test import TransactionTestCase
from django.utils import timezone

from agentapi import services as svc
from cveFeed import proof, tasks, validation
from cveFeed.models import CVEEntry, CVEMatch
from startScan.models import Port, Technology
from tests.test_proof_path import Base


class Ports(Base):
    def setUp(self):
        super().setUp()
        self.cve.kev = True
        self.cve.save()

    def correlate(self, *cves):
        with mock.patch('cveFeed.triage.run_triage', return_value={'asked': 0}):
            tasks.correlate_cve_rows(list(cves) or [self.cve])

    def go(self, on443, on8443, page):
        sub = self.host('www.example.com', on443, '192.0.2.10')
        p = Port.objects.create(number=8443, service_name='https', product='nginx', version=on8443, state='open', protocol='tcp', cpe=f'cpe:/a:nginx:nginx:{on8443}')
        sub.ip_addresses.first().ports.add(p)
        self.correlate()
        m = CVEMatch.objects.get(subdomain=sub, cve_entry=self.cve)
        self.assertTrue(m.version_in_range)
        (row,) = self.track(m)

        def run(check):
            if check['kind'] == 'nmap_sv':
                v = on8443 if check['target'].endswith(':8443') else on443
            elif check['kind'] == 'fact_probe':
                v = page
            else:
                return {'status': 'no_match', 'summary': 'nothing'}
            if not v:
                return {'status': 'observed', 'summary': 'no version'}
            return {'status': 'observed', 'summary': f'nginx {v} on {check["target"]}', 'observed': {'product': 'nginx', 'version': v}, 'versions': [{'product': 'nginx', 'version': v}]}
        validation.run_validation(self.project.pk, [row.pk], runners={k: run for k in validation.CHECK_KINDS}, template_for=lambda _c: ('', 'no template covers this CVE'))
        row.refresh_from_db()
        steps = [(s['kind'], s['target'], s['result']) for s in row.validation_steps]
        found = self.decide(m)
        ids = set(CVEMatch.objects.filter(proof.facet_q('might_be_affected')).values_list('pk', flat=True))
        return m, steps, found, m.pk in ids

    def test_k1_affected_on_443_fixed_on_8443(self):
        _m, steps, found, _f = self.go('1.18.0', '1.24.0', '')
        self.assertNotEqual(found['state'], proof.RULED_OUT, (steps, found['summary']))

    def test_k2_affected_on_8443_fixed_front_on_443(self):
        _m, steps, found, _f = self.go('1.24.0', '1.18.0', '')
        self.assertNotEqual(found['state'], proof.RULED_OUT, (steps, found['summary']))

    def test_k3_badge_and_filter_agree(self):
        _m, steps, found, might = self.go('1.18.0', '1.24.0', '')
        self.assertEqual(found['state'] != proof.RULED_OUT, might, (found['state'], 'proof=might_be_affected lists it:', might, steps))


class DefaultView(Ports):
    def test_l1_kev_of_an_appliance_with_no_version_is_in_the_default_view(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2022-1388', cvss=9.8, kev=True, published_at=timezone.now(), title='BIG-IP iControl REST',
                                      affected=[{'vendor': 'F5', 'product': 'BIG-IP', 'ranges': [{'introduced': '13.1.0', 'fixed': '13.1.5'}]}])
        sub = self.host('vpn.example.com', '', '192.0.2.50')
        Port.objects.update(product='', cpe='')
        sub.technologies.add(Technology.objects.create(name='F5 BIG-IP'))
        self.correlate(cve)
        m = CVEMatch.objects.filter(cve_entry=cve).first()
        self.assertIsNotNone(m, 'no match was made')
        self.track(m)
        ctx = svc.Ctx(user=User.objects.create_superuser('root', password='x'))
        ids = lambda **p: [r['id'] for r in svc.list_findings(ctx, 'proof', {'type': 'cve', **p})['results']]
        self.assertIn(m.pk, ids(status='all'))
        self.assertIn(m.pk, ids(), ('evidence', m.evidence, 'status=review', ids(status='review')))


class HalfBuiltIndex(TransactionTestCase):
    def test_m1_the_migration_can_run_again_after_an_interrupted_build(self):
        import importlib
        mod = importlib.import_module('startScan.migrations.0039_port_product_idx')
        from django.db.migrations.executor import MigrationExecutor
        op = mod.Migration.operations[0]
        state = MigrationExecutor(connection).loader.project_state([('startScan', '0038_vulnerability_nuclei_fields')])
        after = state.clone()
        op.state_forwards('startScan', after)
        # what an interrupted CREATE INDEX CONCURRENTLY leaves: the index by that name, marked invalid
        with connection.cursor() as c:
            c.execute("UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'port_product_idx'::regclass")
        try:
            with connection.schema_editor(atomic=False) as editor:
                op.database_forwards('startScan', editor, state, after)
        finally:
            with connection.cursor() as c:
                c.execute("UPDATE pg_index SET indisvalid = true WHERE indexrelid = 'port_product_idx'::regclass")
