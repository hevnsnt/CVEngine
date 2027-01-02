"""The order found live, through the real pipeline: a deep pass, then an ordinary scan without one (``cveFeed.late_facts``)."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from agentapi.models import ScannerWork
from cveFeed import cve_decision as cd
from cveFeed import correlation, late_facts, not_seen, nuclei_scan
from cveFeed.discovery import run_host_pipeline
from cveFeed.models import CVEDecision, CVEEntry, CVEMatch, ProbeObservation, ServiceRun
from startScan.models import Subdomain, SubdomainTechnology, Vulnerability
from tests.test_late_facts import TEAMCITY
from tests.test_once_a_day import RESPONDERS, Base

NAME = 'h1.example.com'
LOGIN = {'template_id': 'teamcity-login-panel', 'name': 'TeamCity Login Panel - Detect', 'severity': 'info', 'host': f'https://{NAME}', 'matched_at': f'https://{NAME}/login.html',
         'tags': ['panel', 'teamcity', 'jetbrains', 'detect', 'discovery'], 'response': 'HTTP/1.1 200 OK\r\n\r\n<title>Log in to TeamCity</title>'}


class AnOrdinaryScanAfterADeepPassTests(Base):
    def setUp(self):
        super().setUp()
        correlation._INDEX_CACHE.update(key=None, value=None)
        self.cves = [CVEEntry.objects.create(cve_id=f'CVE-2099-98{n:02}', cvss=9.8, kev=True, affected=TEAMCITY, published_at=self.now - timedelta(days=20), title='TeamCity flaw',
                                             original_description='A remote attacker runs code.') for n in range(5)]
        self.start(mock.patch('cveFeed.tasks.read_for_decisions.delay'))

    def ordinary(self):
        """A person's check of the host: every stage, and no deep pass, which is weekly work of its own."""
        with self.fake(kinds=sorted(RESPONDERS)):
            out = run_host_pipeline(self.domain.pk, [NAME], by_person=True, force=True)
        self.assertEqual(out['error'], '')
        return Subdomain.objects.get(scan_history_id=out['scan_id'])

    def deep(self, sub, findings, **said):
        from agentapi import sentinel_dispatch
        ServiceRun.objects.filter(service='nuclei-deep-target:rev1').delete()
        answer = {'outcome': 'done', 'findings': findings, **(said or {'answered': [NAME]})}
        with self.fake(kinds=['nuclei_deep', 'route_probe'], responders={**RESPONDERS, 'nuclei_deep': lambda task: answer}):
            out = nuclei_scan.run_nuclei(sub.scan_history_id, targets=[NAME], service_override='nuclei-deep-target:rev1', stream=sentinel_dispatch.wrap_nuclei_stream(sub.scan_history, 'nuclei_deep'))
        self.assertNotIn('error', out)

    def has(self, sub):
        return 'TeamCity' in sub.technologies.values_list('name', flat=True), CVEMatch.objects.filter(subdomain=sub).exclude(ai_verdict='not_affected').count()

    def outcomes(self):
        cd.arrived([c.pk for c in self.cves])
        CVEDecision.objects.update(recheck_at=timezone.now())
        self.assertEqual(cd.run()['failed'], 0)
        return set(CVEDecision.objects.filter(project=self.project).values_list('outcome', flat=True))

    def test_the_product_the_matches_and_the_decisions_stay(self):
        first = self.ordinary()
        self.deep(first, [LOGIN])
        self.assertEqual(self.has(first), (True, 5))
        seen = SubdomainTechnology.objects.get(subdomain=first, technology__name='TeamCity').observed_at
        finding = Vulnerability.objects.get(template_id='teamcity-login-panel')
        for _ in range(2):  # and after the next one as well
            second = self.ordinary()
            finding.refresh_from_db()
            self.assertEqual((finding.subdomain_id, self.has(second)), (second.pk, (True, 5)))
            self.assertEqual(SubdomainTechnology.objects.get(subdomain=second, technology__name='TeamCity').observed_at, seen)  # when it was read, not when it was carried
            self.assertEqual(self.outcomes(), {cd.READ_QUEUED})
        self.assertEqual(Vulnerability.objects.filter(template_id='teamcity-login-panel').count(), 1)

    def test_it_is_gone_when_the_deep_pass_ran_again_and_did_not_see_it(self):
        """The whole pass, with the installed templates and the rule for what it asked."""
        first = self.ordinary()
        self.deep(first, [LOGIN])
        second = self.ordinary()
        self.assertEqual(self.has(second), (True, 5))
        self.deep(second, [])
        late_facts.sweep()  # the run five minutes later, before any other scan
        self.assertEqual(self.has(second), (False, 0))
        second = self.ordinary()
        self.assertEqual(self.has(second), (False, 0))
        self.assertEqual(self.outcomes(), {cd.NOT_PRESENT})
        self.assertTrue(ProbeObservation.objects.filter(product='TeamCity').exists())

    def test_a_sentinel_that_does_not_say_who_answered_needs_two_passes(self):
        """One miss of an older Sentinel may be a host that stopped answering. The product stays until the second pass, a week later."""
        row = self.ordinary()
        self.deep(row, [LOGIN])
        for passes, left in ((1, (True, 5)), (2, (False, 0))):
            ScannerWork.objects.all().delete()  # a week went by for the once-a-day guard
            self.deep(row, [], answered=[])
            Vulnerability.objects.filter(not_seen_at__isnull=False).update(not_seen_at=timezone.now() - 2 * not_seen.SECOND_PASS)
            row = self.ordinary()
            self.assertEqual(self.has(row), left, passes)
