"""What holds where two of the changes of this release meet: the once-a-day guard, real ports, proof and the host review's steps. Each part has its own tests; these
are for the seams, which none of them saw."""
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.utils import timezone

from agentapi import once_a_day, sentinel_adopt
from agentapi.models import ScannerWork, SentinelTask
from cveFeed import hot_validation, ledger, port_ask, probes, validation
from cveFeed.models import OnDemandValidation, ServiceRun
from cveFeed.validation_authority import by_person
from startScan.models import open_ports
from tests.test_once_a_day_changed_hosts import Aged
from tests.test_port_ask_limits import AskBase
from tests.test_proof_path import Base
from tests.test_real_ports import quiet


class TimedOutAddressTests(Aged):
    """An nmap task that finished one address and gave up on another, reported while nobody waited for it (sentinel_adopt)."""

    def test_the_address_nmap_gave_up_on_stays_due_although_the_result_is_confirmed_as_stored(self):
        target = {'addresses': ['192.0.2.10', '192.0.2.11']}
        result = {'outcome': 'done', 'hosts': [
            {'ip': '192.0.2.10', 'os_guess': '', 'ports': [{'number': 22, 'protocol': 'tcp', 'state': 'open', 'service_name': 'ssh', 'product': 'OpenSSH', 'method': 'probed'}]},
            {'ip': '192.0.2.11', 'os_guess': '', 'ports': [], 'timed_out': True}]}
        scan = self.scan()
        self.hosts(scan, 2)
        made = once_a_day.plan(self.project, 'nmap', target, scan=scan)
        task = SentinelTask.objects.create(project=self.project, scan=scan, kind='nmap', target=target, ips=target['addresses'], status='done',
                                           finished_at=timezone.now(), result=result)
        once_a_day.opened(task, made)
        once_a_day.ended([task.pk])
        self.assertTrue(sentinel_adopt.adopt(task, result)['adopted'])
        self.assertEqual(ScannerWork.objects.filter(stored_task=task.pk).count(), 2)  # what the task read is in the store, for both ...
        again = once_a_day.plan(self.project, 'nmap', target, scan=self.scan())
        self.assertEqual(again.target['addresses'], ['192.0.2.11'])  # ... and only the finished one is done for the day
        self.assertEqual(again.reused, {task.pk: ['192.0.2.10']})
        self.assertEqual(set(ServiceRun.objects.filter(service='nmap-fast', status='done').values_list('asset', flat=True)), {'192.0.2.10'})


class AskedOncePerDayTests(AskBase):
    """The run that asks open ports (cveFeed.port_ask) goes through the guard like every scanner: a port is one unit of work."""

    def test_a_port_is_asked_once_a_day_whoever_asks_and_another_port_of_the_address_is_its_own_work(self):
        ip = self.host('odd2.example.com', '192.0.2.41', [quiet(40001), quiet(40002)])[0]
        with self.scanner():
            self.assertEqual(port_ask.ask(ip, self.project.pk, [40001]), {40001})
            self.assertEqual(port_ask.ask(ip, self.project.pk, [40001]), {40001})  # answered from the store
            tasks = SentinelTask.objects.filter(kind='nmap_verify')
            self.assertEqual(tasks.count(), 1)
            port_ask.ask(ip, self.project.pk, [40002])
            self.assertEqual(tasks.count(), 2)
            ScannerWork.objects.update(finished_at=timezone.now() - timedelta(hours=25))
            port_ask.ask(ip, self.project.pk, [40001])
            self.assertEqual(tasks.count(), 3)

    def test_a_port_that_was_asked_is_not_due_again_the_next_day(self):
        ip = self.host('odd.example.com', '192.0.2.40', [quiet(40001)])[0]
        self.assertIn((ip.pk, [40001]), port_ask.due())
        with self.scanner(lambda task: {'outcome': 'done', 'xml': '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.0.2.40" addrtype="ipv4"/>'
                                        '<ports><port protocol="tcp" portid="40001"><state state="open"/><service name="tcpwrapped" method="probed"/></port></ports></host>'
                                        '<runstats><finished exit="success"/></runstats></nmaprun>'}):
            port_ask.ask(ip, self.project.pk, [40001])
        self.assertEqual([b for b in port_ask.due() if b[0] == ip.pk], [])
        self.assertEqual([p.number for p in open_ports(ip)], [40001])  # silent, on an address that does not accept everything: still listed


class SilentWebPortTests(Base):
    """A web port that named nothing is asked again after two weeks, unless its host changed."""

    def test_a_changed_host_is_asked_again_at_once(self):
        entry = {'probe': 'nmap-version-all', 'family': 'nmap', 'target': {'ip': '192.0.2.10', 'port': 443, 'service': 'https'}}
        asset = probes.asset_key('www.example.com', entry)
        self.assertFalse(probes._said_nothing(self.project.pk, 'www.example.com', entry))  # never asked
        ledger.record(probes.SERVICE, [asset], self.project.pk)
        self.assertTrue(probes._said_nothing(self.project.pk, 'www.example.com', entry))
        ServiceRun.objects.filter(service=probes.SERVICE).update(status=ledger.DUE)
        self.assertFalse(probes._said_nothing(self.project.pk, 'www.example.com', entry))


class ReadOfTodayTests(Base):
    """What a validation check read is kept for the host's other findings, but only when it was read now."""

    def run_check(self, read_at):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        row = self.track(self.match(sub))[0]
        check = validation._check('nmap_sv', 'x', ['x'], 'x', '192.0.2.10:443', '192.0.2.10:443', row.signature, 60)
        cache.clear()

        def runner(_check):
            if read_at:  # what the once-a-day guard says when it answers from an earlier run (ledger.answered)
                ledger._answers.get().read_at = read_at
            return {'status': 'no_match', 'summary': 'nothing new'}
        with mock.patch.object(validation, 'plan_checks', return_value=([check], [])), mock.patch.object(validation, '_keep_read') as kept, \
                mock.patch.object(validation, 'library_step', return_value=None):
            stats = validation.run_validation(self.project.pk, [row.pk], runners={'nmap_sv': runner})
        self.assertEqual(stats['ran'], 1, stats)
        row.refresh_from_db()
        return kept, row

    def test_a_read_made_now_is_kept(self):
        kept, _row = self.run_check(None)
        kept.assert_called_once()

    def test_an_answer_from_an_earlier_run_is_not_kept_as_a_new_read(self):
        """Kept, it would live a whole period from now, and the row would say it was read now."""
        earlier = timezone.now() - timedelta(hours=20)
        kept, row = self.run_check(earlier)
        kept.assert_not_called()
        self.assertEqual(row.validated_at, earlier)


class TakenOverJobTests(Base):
    """Proof work (``first``) and a person's step (``requested_by``) meet in one queued job."""

    def test_a_job_goes_up_for_proof_work_and_becomes_the_persons_who_asks_for_it(self):
        self.cve.kev = True
        self.cve.save()
        row = self.track(self.match(self.host('www.example.com', '1.18.0', '192.0.2.10')))[0]
        lane = hot_validation.tier_for(row)
        user = User.objects.create_user('asker', password='x')
        with mock.patch('cveFeed.tasks.validate_match_on_demand.apply_async') as sent:
            self.assertEqual(hot_validation.enqueue(row, lane), 'queued')
            job = OnDemandValidation.objects.get()
            OnDemandValidation.objects.update(priority=hot_validation.PRIORITY[hot_validation.ICE])
            self.assertNotEqual(hot_validation.enqueue(row, lane, first=True), 'inflight')
            job.refresh_from_db()
            self.assertEqual((job.priority, job.source, by_person(job)), (hot_validation.PRIORITY[hot_validation.FIRE], 'automatic', False))
            self.assertNotEqual(hot_validation.enqueue(row, lane, source='host_review', requested_by=user), 'inflight')
            job.refresh_from_db()
            self.assertEqual((job.priority, job.requested_by, by_person(job)), (hot_validation.PRIORITY[hot_validation.FIRE], user, True))
            self.assertEqual(hot_validation.enqueue(row, lane, first=True), 'inflight')  # nothing to gain: it stays the person's
            job.refresh_from_db()
            self.assertEqual(job.requested_by, user)
        self.assertEqual((OnDemandValidation.objects.count(), sent.call_count), (1, 3))
