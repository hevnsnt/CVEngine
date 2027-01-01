"""Second review: a version a validation reads on a known exploited match that had none. Does it decide the match, or does the page still say the version is not known?"""
from unittest import mock

from django.utils import timezone

from cveFeed import match_policy, proof, tasks, triage, validation
from cveFeed.correlation import UNVERSIONED_CONFIDENCE, UNVERSIONED_SOURCE
from cveFeed.models import CVEMatch, OnDemandValidation, Triage
from tests import ai_queue
from tests.test_ai_asked_once import Lab
from tests.test_triage import reply

PLAN = '{"check_kinds": ["nmap_sv"], "generate_template": false, "reason": "The version decides it."}'
RANGE = [{'product': 'nginx', 'vendor': 'nginx', 'ranges': [{'introduced': '1.0.0', 'fixed': '1.26.0'}]}]


class ReadVersion(Lab):
    def decided(self, version, source=UNVERSIONED_SOURCE):
        cve = self.cve_of(7700, kev=True, affected=RANGE)
        match = self.finding(cve)
        address = (match.evidence or {}).get('ip') or '192.0.2.10'
        evidence = {'source': 'port', 'ip': address, 'port': 443, 'seen_as': 'nginx', 'seen_source': 'port', 'raw_version': '', match_policy.UNVERSIONED_FLAG: True,
                    match_policy.PATCH_FLAG: True}  # what correlation._unversioned_rows writes: no range
        CVEMatch.objects.filter(pk=match.pk).update(source=source, confidence=UNVERSIONED_CONFIDENCE, matched_version='', version_in_range=None, evidence=evidence)
        triage.track([CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=match.pk)])
        job = OnDemandValidation.objects.create(match=match, project=self.project, source='automatic')
        fake = self.model()
        fake.complete.side_effect = lambda system, user: PLAN if 'VALIDATION_CONTEXT' in user else reply('needs_validation')
        port = {'number': 443, 'state': 'open', 'product': 'nginx', 'version': version, 'service_extra': '', 'service_name': 'https', 'cpe': '', 'method': 'probed'}
        check = {'kind': 'nmap_sv', 'service': 'nmap_sv:443', 'asset': 'www.example.com', 'params': {'ip': address, 'port': 443, 'project_id': self.project.pk}}
        real = validation.interpret
        seen = []

        def spy(subject, c, result):
            seen.append(real(subject, c, result))
            return seen[-1]
        with mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda hosts, project=None: list(hosts)), \
                mock.patch('targetApp.target_types.is_scannable_ip', return_value=True), mock.patch('cveFeed.tasks.validate_match_on_demand.apply_async'), \
                mock.patch('agentapi.sentinel_dispatch.nmap_verify_target', return_value={'address': address}), \
                mock.patch('agentapi.sentinel_dispatch.try_nmap_verify', return_value=[{'ports': [port]}]), mock.patch.object(validation, 'interpret', side_effect=spy):
            for _ in range(3):
                tasks.validate_match_on_demand(job.pk)
                ai_queue.serve(fake)
                job.refresh_from_db()
                if job.status != 'queued':
                    break
        row = Triage.objects.get(match=match)
        fresh = CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=match.pk)
        out = proof.decide(fresh, row)
        print('RS2-READ', version, job.status, [(s.get('status'), s.get('summary')) for s in seen], fresh.matched_version, fresh.version_in_range,
              {k: out.get(k) for k in ('state', 'text', 'fact')}, str(row.validation_steps)[:300], check['kind'], timezone.now().date(), flush=True)
        self.assertTrue(any('nginx ' + version in (s.get('summary') or '') for s in seen), 'precondition: the version was read')
        return out

    def test_a_fixed_version_read_by_the_validation_rules_the_host_out(self):
        out = self.decided('1.27.1')
        self.assertEqual(out['state'], proof.RULED_OUT, out)

    def test_an_affected_version_read_by_the_validation_is_known(self):
        out = self.decided('1.20.1')
        self.assertNotEqual((out.get('fact') or {}).get('key'), 'version', out)
