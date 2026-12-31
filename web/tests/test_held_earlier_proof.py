"""What a hold must not take from a finding: the proof an earlier scan gave, the way back for one that was closed, the reason of a re-test, and the next pass of a
host once its Sentinel can run more (cveFeed.held_templates)."""
import json
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.utils import timezone

from agentapi import ai_checks
from cveFeed import fix_retest, fp_rules, held_templates, ledger, nuclei_scan, proof, validation
from cveFeed.models import CVEEntry, CVEMatch, ServiceRun, Triage
from dashboard.models import ScanPolicy
from startScan.models import IpAddress, ScanHistory, Subdomain, Vulnerability
from tests import test_held_templates as held
from tests.test_proof_path import Base

CVE = 'CVE-2021-22986'  # known exploited F5 BIG-IP, judged "unsure": it ran before the update and is held now
TEXT = json.loads(Path(__file__).with_name('test_proof_third_review.json').read_text(encoding='utf-8'))[f'http/cves/2021/{CVE}.yaml']


class EarlierProofTests(Base):
    def setUp(self):
        super().setUp()
        ScanPolicy.objects.all().delete()
        self.enterContext(mock.patch.object(ai_checks, 'builtin_in_use', return_value=True))
        self.enterContext(mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda hosts, **_k: list(hosts)))
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        self.flaw = CVEEntry.objects.create(cve_id=CVE, cvss=9.8, kev=True, affected=[], published_at=timezone.now())

    def validate(self, m, allowed, others=True):
        """The daily validation through the real planner and template runner; the Sentinel's answer is the output of ``id``. ``allowed``: nothing is held, as before
        the update. ``others``: other checks of the host can run too."""
        host = 'www.example.com'
        hit = {'host': host, 'ip': '192.0.2.10', 'matched-at': f'https://{host}/mgmt/tm/util/bash', 'template-id': CVE, 'type': 'http', 'info': {'name': CVE, 'severity': 'critical'},
               'request': f'POST /mgmt/tm/util/bash HTTP/1.1\r\nHost: {host}\r\n\r\n{{"command":"run","utilCmdArgs":"-c id"}}',
               'response': 'HTTP/1.1 200 OK\r\n\r\n{"commandResult":"uid=0(root) gid=0(root) groups=0(root)"}'}
        planned = validation.plan_checks

        def plan(*args, **kw):
            checks, notes = planned(*args, **kw)
            return [c for c in checks if c and (others or c['kind'] == 'nuclei_template')], notes
        ServiceRun.objects.all().delete()  # a day later
        (row,) = self.track(m)
        with mock.patch.dict('os.environ', held.EVERYTHING if allowed else {}), mock.patch.object(validation, 'plan_checks', side_effect=plan), \
                mock.patch('agentapi.sentinel_dispatch.try_installed_template_test', return_value=([{'host': host, 'vulnerable': True, 'output': 'x', 'hit': hit}], TEXT)) as asked:
            validation.run_validation(self.project.pk, [row.pk], runners={k: lambda _check: {'status': 'observed', 'summary': 'a service answered'}
                                                                         for k in validation.CHECK_KINDS if k != 'nuclei_template'})
        m.refresh_from_db()
        return asked.call_count

    def next_scan(self, version='1.18.0', address=None):
        """The next scan: a new host row and a new match row, as correlation makes them."""
        old = self.sub
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        sub = Subdomain.objects.create(name=old.name, target_domain=self.domain, scan_history=self.scan, discovered_date=timezone.now())
        sub.ip_addresses.set([IpAddress.objects.create(address=address)] if address else old.ip_addresses.all())
        return self.match(sub, cve=self.flaw, version=version)

    def shown(self, m):
        found = self.decide(m, validation.resolve_template(CVE))
        return found['state'], found['summary']

    def proven_before(self):
        m = self.match(self.sub, cve=self.flaw)
        self.assertEqual(self.validate(m, True), 1)
        self.assertEqual(self.shown(m)[0], proof.PROVEN, self.shown(m)[1])
        return m

    def test_the_daily_validation_after_the_update_keeps_the_proof(self):
        for others in (True, False):
            m = self.proven_before()
            self.assertEqual(self.validate(m, False, others=others), 0)
            self.assertEqual(self.shown(m)[0], proof.PROVEN, self.shown(m)[1])
            row = Triage.objects.get(match=m)
            self.assertEqual(row.validation_status, 'hit')
            self.assertEqual([c['kind'] for c in fix_retest.proof_checks(row)], ['nuclei_template'])  # a later re-test still knows what proved it
            self.assertNotIn(row.pk, validation.due_ids(self.project.pk))
            m.delete()

    def test_the_next_scans_after_the_update_keep_the_proof_and_its_date(self):
        first = self.proven_before()
        for others in (True, False):
            new = self.next_scan()
            self.assertEqual(self.validate(new, False, others=others), 0)
            self.assertEqual(self.shown(new)[0], proof.PROVEN, self.shown(new)[1])
            self.assertEqual((new.template_id, new.template_tested_at, new.template_address), (CVE, first.template_tested_at, '192.0.2.10'))
            record = self.decide(new, validation.resolve_template(CVE))['proof']
            self.assertIn('uid=0(root)', json.dumps(record))

    def test_another_version_another_address_or_a_fix_does_not_inherit_the_proof(self):
        first = self.proven_before()
        for changed in ({'version': '1.19.0'}, {'address': '192.0.2.77'}):
            new = self.next_scan(**changed)
            self.validate(new, False)
            self.assertNotEqual(self.shown(new)[0], proof.PROVEN, changed)
            new.delete()
        CVEMatch.objects.filter(pk=first.pk).update(remediation_status='fixed')
        new = self.next_scan()
        self.validate(new, False)
        self.assertNotEqual(self.shown(new)[0], proof.PROVEN)

    def test_a_check_that_is_not_held_is_asked_again_instead(self):
        self.proven_before()
        new = self.next_scan()
        with mock.patch.object(proof, 'shown_before') as asked:
            self.assertEqual(self.validate(new, True), 1)
        asked.assert_not_called()

    def test_nothing_is_ruled_out_or_closed(self):
        m = self.proven_before()
        new = self.next_scan()
        self.validate(new, False)
        for x in (m, new):
            x.refresh_from_db()
            self.assertEqual(x.remediation_status, 'open')
            self.assertNotEqual(self.shown(x)[0], proof.RULED_OUT)
        self.assertTrue(all(Vulnerability.objects.filter(source='nuclei-cve').values_list('open_status', flat=True)))

    def test_a_retest_says_that_the_check_is_held_and_why(self):
        m = self.proven_before()
        CVEMatch.objects.filter(pk=m.pk).update(remediation_status='fixed')
        with mock.patch('cveFeed.tasks.retest_fixed_finding.delay'), mock.patch('cveFeed.tasks.retest_fixed_finding.apply_async'):
            job, _state = fix_retest.request(Triage.objects.get(match=m))
        out = fix_retest.run(job.pk)
        self.assertEqual(out['outcome'], fix_retest.NOT_VERIFIED)
        self.assertIn(f'is held: {held_templates.judgments()[f"http/cves/2021/{CVE}.yaml"]["why"]}', out['reason'])

    def test_one_closed_on_a_miss_of_a_check_that_is_held_now_opens_again(self):
        """An older release closed it as not reproduced. The host may have moved to another affected version since, and the check cannot say so any more."""
        for version in ('1.18.0', '1.19.0'):
            m = self.match(self.sub, cve=self.flaw)
            (row,) = self.track(m)
            CVEMatch.objects.filter(pk=m.pk).update(remediation_status='false_positive', remediation_note=f'{fp_rules.PREFIX[fp_rules.NOT_REPRODUCED]} The check missed.',
                                                    template_result='no_match', template_id=CVE, template_tested_at=timezone.now() - timedelta(days=3), matched_version=version)
            Triage.objects.filter(pk=row.pk).update(validation_status='clean', validated_at=timezone.now() - timedelta(days=3))
            m.refresh_from_db()
            self.assertEqual(self.validate(m, False), 0)
            fp_rules.apply_ids([m.pk])
            m.refresh_from_db()
            self.assertEqual(m.remediation_status, 'open')
            self.assertNotEqual(self.shown(m)[0], proof.RULED_OUT)
            m.delete()


class DueAgainTests(Base):
    """The pass of an older Sentinel covers a part of what a current one covers."""
    sentinel = held.SentinelAgeTests.sentinel

    def setUp(self):
        super().setUp()
        from cveFeed import tasks  # noqa: F401
        self.sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=2)
        self.enterContext(mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda names, **kw: list(names)))
        self.enterContext(mock.patch('cveFeed.nuclei_scan.scan_targets', return_value=({'www.example.com'}, set(), set())))

    def sweep(self):
        from cveFeed.tasks import weekly_deep_nuclei
        with mock.patch('cveFeed.nuclei_scan.run_nuclei', return_value={'findings': 0}):
            return weekly_deep_nuclei()['status']

    def days_later(self, days):
        for run in ServiceRun.objects.all():
            ServiceRun.objects.filter(pk=run.pk).update(finished_at=run.finished_at - timedelta(days=days))

    def test_a_host_an_older_sentinel_checked_is_due_when_the_sentinel_can_take_the_full_set(self):
        old = self.sentinel('old', 15)
        self.assertEqual([self.sweep(), self.sweep()], ['done', 'no_due_host'])
        old.info = {**old.info, 'contract_version': held_templates.REVIEWED_SINCE}
        old.save(update_fields=['info'])
        self.assertEqual(self.sweep(), 'no_due_host')  # the same day: a host is touched once a day at most
        self.days_later(2)
        self.assertEqual([self.sweep(), self.sweep()], ['done', 'no_due_host'])
        self.days_later(5)
        self.assertEqual(self.sweep(), 'no_due_host')  # the full pass counts for its seven days
        self.days_later(3)
        self.assertEqual(self.sweep(), 'done')

    def test_the_full_set_counts_also_when_only_an_older_sentinel_is_left(self):
        new = self.sentinel('new', held_templates.REVIEWED_SINCE)
        self.assertEqual(self.sweep(), 'done')
        type(new).objects.filter(pk=new.pk).update(status='revoked')
        self.sentinel('old', 15)
        self.assertFalse(nuclei_scan.full_set(self.project))
        self.assertEqual(self.sweep(), 'no_due_host')
        self.assertEqual(set(ledger.fresh(f'nuclei-deep-host:{nuclei_scan.approved_revision()}', ['www.example.com'], self.project.pk)), {'www.example.com'})
