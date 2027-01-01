"""The same question on the same evidence is asked once: a test for each AI stage (docs/AI-REVIEWER.md, "Asked once"). The host review's is in
tests.test_ai_first_ask."""
import json
from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.utils import timezone

from cveFeed import ai_jobs, detection_author, precond_author, proof, reviewer, templategen, triage, validation_plan
from cveFeed.finding_key import cve_key
from cveFeed.models import AIJob, CVEDetection, CVEEntry, CVEMatch, FindingReview, HostState, Triage, TriageCall
from startScan.models import ScanHistory, Subdomain
from tests import ai_queue
from tests.test_proof_path import Base, exchange

CHECKS = [{'kind': 'nmap_sv', 'label': 'Read the service version'}, {'kind': 'fact_probe', 'label': 'Version probes'}]


class Lab(Base):
    def setUp(self):
        super().setUp()
        ai_queue.configure('anthropic')
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')

    def cve_of(self, n, **over):
        values = {'cvss': 7.0, 'kev': False, 'affected': self.cve.affected, 'published_at': timezone.now() - timedelta(days=3), 'title': 'nginx flaw',
                  'original_description': 'A remote attacker reads files outside the root of nginx.', **over}
        return CVEEntry.objects.create(cve_id=f'CVE-2099-{n}', **values)

    def finding(self, cve=None, sub=None, **kw):
        sub = sub or self.sub
        found = self.match(sub, cve=cve, **kw)
        CVEMatch.objects.filter(pk=found.pk).update(finding_key=cve_key(self.project.pk, sub.name, (cve or self.cve).cve_id, 'port', 'nginx'))
        self.track(found)
        return CVEMatch.objects.select_related('cve_entry').get(pk=found.pk)

    def prove(self, match):
        """The way a finding becomes proven (cveFeed.proof): a check that shows the flaw matched on the host at the address it has now, and the answer is
        stored. Through the code that records a check's outcome, so a rule that asks for more of a proof fails here first."""
        templategen.record_outcomes(match.cve_entry, [{'host': match.subdomain.name, 'vulnerable': True, 'template_evidence': templategen.BEHAVIOR_EVIDENCE,
                                                       'hit': {**exchange(match.subdomain.name), 'template-id': 'lab-check'}}],
                                    project=self.project.pk, template_id='lab-check')
        self.assertEqual(proof.facet_of(CVEMatch.objects.get(pk=match.pk)), 'proven')

    def model(self, *answers):
        fake = mock.Mock()
        fake.name, fake.model = 'anthropic', 'm'
        fake.complete.side_effect = [a if isinstance(a, str) else json.dumps(a) for a in answers]
        return fake


# ------------------------------------------------------------------------------------------------------- asked once, stage by stage

class AskedFirstTests(Lab):
    def test_the_days_calls_go_to_the_undecided_known_exploited_match_not_to_the_oldest_rows(self):
        for n in range(3):
            self.finding(self.cve_of(7120 + n, cvss=9.9))
        kev = self.finding(self.cve_of(7129, cvss=5.0, kev=True))
        Triage.objects.exclude(match=kev).update(updated_at=timezone.now() - timedelta(days=20))  # the others have waited for weeks
        with mock.patch.object(triage, 'cap', side_effect=lambda name: 1 if name == 'TRIAGE_MAX_PER_RUN' else 1000):
            triage.sweep(self.project.pk, limit=2)
        self.assertEqual([pk for pk, _ in AIJob.objects.get(kind='triage').context['rows']], [Triage.objects.get(match=kev).pk])


class AskedOnceTests(Lab):
    def test_finding_triage_an_answered_question_and_a_rescans_copy(self):
        from tests.test_triage import reply
        match = self.finding()
        triage.run_triage(triage.track([match]))
        fake = self.model(reply('likely'), 'never read')
        ai_queue.serve(fake)
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        again = Subdomain.objects.create(name='www.example.com', target_domain=self.domain, scan_history=self.scan, discovered_date=timezone.now())
        again.ip_addresses.add(self.sub.ip_addresses.get())
        copy = self.match(again)  # the next scan writes the host and its match again
        triage.run_triage(triage.track(triage.with_cves([CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').get(pk=copy.pk)])))
        triage.sweep(self.project.pk)
        ai_queue.serve(fake)
        self.assertEqual(fake.complete.call_count, 1)

    def test_finding_triage_two_unusable_answers(self):
        match = self.finding()
        row = Triage.objects.get(match=match)
        fake = self.model('not an answer', 'not an answer either', 'never read')
        self.assertEqual(triage.run_triage(triage.track([match]))['asked'], 1)
        ai_queue.serve(fake)
        row.refresh_from_db()
        self.assertEqual((row.status, fake.complete.call_count), ('error', 2))
        for _ in range(3):  # three sweeps later: the same evidence, the same question
            triage.sweep(self.project.pk)
            self.assertEqual(triage.run_triage(triage.track([match])).get('asked'), 0)
        ai_queue.serve(fake)
        self.assertEqual(fake.complete.call_count, 2)

    def test_finding_triage_after_an_outage_is_asked_again(self):
        match = self.finding()
        triage.run_triage(triage.track([match]))
        job = AIJob.objects.get(kind='triage')
        job.status, job.answered_at, job.result = 'answered', timezone.now(), {'error': 'provider_network'}
        job.save()
        ai_jobs.apply(job.pk)
        self.assertEqual(triage.run_triage(triage.track([match]))['asked'], 1)  # nothing was answered

    def test_finding_review(self):
        self.finding()
        state = {'ips': {'192.0.2.10': {'ports': {'443/tcp': {'service': 'https', 'product': 'nginx', 'version': '1.18.0'}}}}, 'techs': ['nginx:1.18.0'],
                 'http': {'status': 200, 'title': 'Shop'}}
        row = HostState.objects.create(project=self.project, domain=self.domain, host='www.example.com', fingerprint='a' * 40, state=state)
        (pk, key), = reviewer.due(25)
        FindingReview.objects.create(triage_id=pk, project=self.project, review_key=key, verdict='true_open', confidence='high', outcome='recorded')
        HostState.objects.filter(pk=row.pk).update(fingerprint='b' * 40, state={**state, 'ips': {'192.0.2.99': state['ips']['192.0.2.10']}})
        cache.clear()
        self.assertEqual(reviewer.due(25), [])

    def plan(self, row, checks=CHECKS, summary='Read at 2026-12-30T10:00:00Z: nginx 1.18.0', ports=None):
        host = {'ports': ports or [{'number': 443, 'product': 'nginx', 'version': '1.18.0'}], 'earlier_checks': [{'at': str(timezone.now())}]}
        return validation_plan.plan(self.project.pk, row, self.cve, {'source': 'port'}, checks, ('', 'no template'), host=host,
                                    observations=[{'kind': 'http_head', 'result': 'reaffirmed', 'summary': summary}])[0]

    def test_validation_plan(self):
        row = Triage.objects.get(match=self.finding())
        self.assertEqual(self.plan(row)['source'], 'pending')
        fake = self.model({'check_kinds': ['nmap_sv'], 'generate_template': False, 'reason': 'The version decides it.'}, 'no', 'no', 'never read')
        ai_queue.serve(fake)
        AIJob.objects.update(finished_at=timezone.now() - timedelta(days=5))  # five daily re-checks later, the clock moved and nothing else
        self.assertEqual(self.plan(row, summary='Read at 2027-01-04T10:00:00Z: nginx 1.18.0')['source'], 'ai')
        self.assertEqual(fake.complete.call_count, 1)
        other = [{'number': 443, 'product': 'nginx', 'version': '1.20.0'}]
        self.assertEqual(self.plan(row, ports=other)['source'], 'pending')  # another version on the host is another question
        ai_queue.serve(fake)
        self.assertEqual(fake.complete.call_count, 3)
        self.assertEqual(self.plan(row, ports=other)['source'], 'policy_fallback')  # answered twice, unusably: not a third time
        self.assertFalse(AIJob.objects.filter(status='queued').exists())
        self.assertEqual(TriageCall.objects.filter(kind='validation_plan', status='running').count(), 0)

    def test_cve_detection(self):
        cve = self.cve_of(7100, kev=True, references=[{'url': f'https://example.com/{i}'} for i in range(6)])
        now = timezone.now()
        row = CVEDetection.objects.create(cve_entry=cve, source='rules', strategy={'summary': 's'})
        self.assertTrue(detection_author.enrich_with_ai(row))
        asked = AIJob.objects.get(kind='cve_detection').context['input_hash']  # what the record keeps with its answer
        CVEDetection.objects.filter(pk=row.pk).update(source='ai', ai_model='m', ai_attempted_at=now - timedelta(days=1), ai_input_hash=asked)
        CVEEntry.objects.filter(pk=cve.pk).update(references=[*cve.references, {'url': 'https://example.com/late'}], synced_at=now)
        self.assertEqual(detection_author.mark_changed_for_revision(), 0)  # the seventh reference is not shown to the model
        CVEEntry.objects.filter(pk=cve.pk).update(original_description='The flaw also needs the example module.')
        self.assertEqual(detection_author.mark_changed_for_revision(), 1)  # new words are
        row.refresh_from_db()
        self.assertIsNone(row.ai_attempted_at)

    def test_cve_detection_a_record_from_before_keeps_its_answer(self):
        cve = self.cve_of(7101, kev=True, synced_at=timezone.now())
        CVEDetection.objects.create(cve_entry=cve, source='ai', ai_model='m', strategy={'summary': 's'}, ai_attempted_at=timezone.now() - timedelta(days=1),
                                    ai_input_hash=detection_author.input_hash(cve))
        self.assertEqual(detection_author.mark_changed_for_revision(), 0)

    def test_cve_detection_the_precondition_question_outlives_its_job(self):
        CVEDetection.objects.create(cve_entry=self.cve, source='rules', strategy={'summary': 's'})
        CVEMatch.objects.create(cve_entry=self.cve, matched_product='nginx', confidence=.5)  # only a CVE with a match is asked about
        with mock.patch.object(precond_author, 'budget_left', return_value=10):
            self.assertEqual(precond_author.author_precond(), 1)
            AIJob.objects.update(status='applied')  # answered: no rule could be made of it
            self.assertEqual(precond_author.author_precond(), 0)
            AIJob.objects.all().delete()  # finished jobs are deleted after 30 days
            self.assertEqual(precond_author.author_precond(), 0)

    def test_cve_detection_a_precondition_question_nobody_answered_is_asked(self):
        CVEDetection.objects.create(cve_entry=self.cve, source='rules', strategy={'summary': 's'})
        CVEMatch.objects.create(cve_entry=self.cve, matched_product='nginx', confidence=.5)  # only a CVE with a match is asked about
        with mock.patch.object(precond_author, 'budget_left', return_value=10):
            precond_author.author_precond()
            AIJob.objects.update(status='expired')
            self.assertEqual(precond_author.author_precond(), 1)
