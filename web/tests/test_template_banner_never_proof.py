"""Installed templates of the pinned release that only read a version, a build or a page a patched host also serves, through the real recording path
(templategen._run_on_scanner, record_outcomes) to cveFeed.proof.decide. None of them may read Proven."""
from pathlib import Path
from unittest import mock

from django.utils import timezone

from cveFeed import proof, templategen, validation
from cveFeed.models import CVEEntry, CVEMatch
from tests.test_proof_path import Base

FIXTURES = Path(__file__).with_name('fixtures') / 'nuclei_templates'
CASES = {  # template, product, what a PATCHED host answers
    'CVE-2020-2551': ('http/cves/2020/CVE-2020-2551.yaml', 'WebLogic Server', 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>Oracle WebLogic Server Administration Console</title><p id="footerVersion">WebLogic Server Version: 12.2.1.4.0</p>'),
    'CVE-2021-22205': ('http/cves/2021/CVE-2021-22205.yaml', 'GitLab', 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<link href="/assets/application-015d088713b23c749d8be0118caeb21039491d9812c75c913f48d53559ab09df.css">'),
    'CVE-2019-11581': ('http/cves/2019/CVE-2019-11581.yaml', 'Jira', 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>Contact Site Administrators</h1> <span id="footer-build-information">(v7.12.0#712000)</span>'),
    'CVE-2019-11043': ('http/cves/2019/CVE-2019-11043.yaml', 'PHP', 'HTTP/1.1 200 OK\r\nX-Powered-By: PHP/7.2.10\r\n\r\nhello'),
    'CVE-2020-0618': ('http/cves/2020/CVE-2020-0618.yaml', 'SQL Server Reporting Services', 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<input type="submit" value="View Report">'),
    'CVE-2021-35587': ('http/cves/2021/CVE-2021-35587.yaml', 'Access Manager', 'HTTP/1.1 200 OK\r\nX-ORACLE-DMS-ECID: 1\r\n\r\n<link href="/oam/pages/css/general.css">'),
}


class BannerTests(Base):
    def test_a_banner_never_reads_proven(self):
        for n, (cve_id, (path, product, response)) in enumerate(CASES.items()):
            with self.subTest(cve_id):
                cve = CVEEntry.objects.create(cve_id=cve_id, cvss=9.8, kev=True, affected=[], published_at=timezone.now())
                self.assertTrue(validation.resolve_template(cve_id)[0].endswith(path), 'the product would run this template on a Sentinel')
                host = f'h{n}.example.com'
                m = self.match(self.host(host, '', f'192.0.2.{60 + n}'), cve=cve)
                CVEMatch.objects.filter(pk=m.pk).update(matched_product=product)
                self.track(m)
                hit = {'host': host, 'matched-at': f'https://{host}/', 'template-id': cve_id, 'request': f'GET / HTTP/1.1\r\nHost: {host}\r\n\r\n', 'response': response, 'info': {'name': cve_id, 'severity': 'critical'}, 'type': 'http'}
                with mock.patch.object(validation, 'installed_approval', return_value=({'sha256': 'a' * 64}, '')), \
                        mock.patch('agentapi.sentinel_dispatch.try_installed_template_test', return_value=([{'host': host, 'vulnerable': True, 'output': 'x', 'hit': hit}], (FIXTURES / path.rsplit('/', 1)[-1]).read_text())):
                    out = templategen._run_on_scanner(templategen.INSTALLED_PREFIX + path, [host], self.project.pk)
                templategen.record_outcomes(cve, out, project=self.project.pk, template_id=cve_id)
                found = self.decide(m)
                self.assertNotEqual(found['state'], proof.PROVEN, (out[0]['template_evidence'], (found['proof'] or {}).get('why')))
