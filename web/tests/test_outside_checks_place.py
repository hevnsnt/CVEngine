"""What a ruling by the vendor's build list does to the finding, and whether it comes back (cveFeed.outside_checks.place)."""
from unittest import mock
from django.contrib.auth.models import User
from django.utils import timezone
from agentapi import services as svc
from cveFeed import outside_checks, proof, tasks
from cveFeed.models import CVEEntry, CVEMatch
from startScan.models import Port
from tests.test_proof_path import Base

class PlaceFlow(Base):
    def run_all(self, version):
        Port.objects.update(product='Apache Tomcat', version=version, cpe='')
        with mock.patch('cveFeed.triage.run_triage', return_value={'asked': 0}):
            tasks.correlate_cve_rows([self.t])

    def test_ruling_closes_and_reopens(self):
        self.t = CVEEntry.objects.create(cve_id='CVE-2020-1938', cvss=9.8, kev=True, published_at=timezone.now(), affected=[{'vendor': 'Apache', 'product': 'Apache Tomcat', 'ranges': []}])
        sub = self.host('www.example.com', '', '192.0.2.10')
        ctx = svc.Ctx(user=User.objects.create_superuser('root', password='x'))
        seen = []
        for v in ('9.0.30', '9.0.31', '9.0.30'):
            self.run_all(v)
            m = CVEMatch.objects.filter(cve_entry=self.t, subdomain=sub).first()
            seen.append((v, m and m.ai_verdict, m and m.remediation_status, self.decide(m)['state'], [r['id'] for r in svc.list_findings(ctx, 'proof', {'status': 'all', 'type': 'cve'})['results']] != []))
        self.assertEqual([s[3] == proof.RULED_OUT for s in seen], [False, True, False], seen)

    def test_distribution_packages(self):
        for cve, v, want in (('CVE-2021-40438', '2.4.41-4ubuntu3.14', None), ('CVE-2024-38475', '2.4.41-4ubuntu3.14', None), ('CVE-2024-38474', '2.4.59-1~deb12u1', None), ('CVE-2019-0211', '2.4.38-3+deb10u5', None),
                             ('CVE-2019-0211', '2.4.41-4ubuntu3.14', False), ('CVE-2021-41773', '2.4.49-1', None), ('CVE-2020-1938', '9.0.16-3ubuntu0.18.04.2', None), ('CVE-2016-8735', '9.0.0.M11', None),
                             ('CVE-2017-12617', '9.0.0.M27', None), ('CVE-2025-24813', '8.5.98', None), ('CVE-2026-123158', '10.6p1', None), ('CVE-2026-123158', '10.6p2', False), ('CVE-2023-3519', '12.1-65.25', None),
                             ('CVE-2025-5777', '13.0-92.31', None), ('CVE-2025-64446', '6.4.2', None), ('CVE-2024-3400', '10.2.9', None), ('CVE-2024-3400', '11.1.201', None)):
            with self.subTest(cve=cve, v=v):
                self.assertIs(outside_checks.place(cve, v), want)
