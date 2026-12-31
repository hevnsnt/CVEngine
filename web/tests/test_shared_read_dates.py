"""Reads that several stages share, through the real dispatch: a reused read keeps the time it was made."""
from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.utils import timezone

from cveFeed import ledger, port_stage, validation
from cveFeed.models import ServiceRun
from startScan.models import IpAddress, Port
from tests.test_once_a_day import open_port
from tests.test_once_a_day_changed_hosts import Aged
from tests.test_proof_path import Base


class TimedOutAddressTests(Aged):
    """The port stage with one address nmap always gives up on, asked every half hour for a day."""

    def test_it_stays_due_keeps_its_ports_and_is_sent_five_times_a_day_at_most(self):
        def nmap(task):
            hosts = []
            for ip in task['target']['addresses']:
                late = ip == '192.0.2.11'
                hosts.append({'ip': ip, 'os_guess': '', 'ports': [open_port(443), {'number': 9999, 'protocol': 'tcp', 'state': 'open'}] if late else [open_port(443)],
                              **({'timed_out': True} if late else {})})
            return {'outcome': 'done', 'hosts': hosts}
        clock = [timezone.now()]
        self.start(mock.patch('django.utils.timezone.now', side_effect=lambda: clock[0]))
        with self.fake(kinds=['nmap'], responders={'nmap': nmap}) as fake, mock.patch('cveFeed.port_stage.enabled', return_value=False):
            for step in range(48):
                fake.heartbeat()
                scan = self.scan()
                self.hosts(scan, 2)
                if step == 0:
                    ip = IpAddress.objects.get(address='192.0.2.11')
                    for n in (443, 7777, 9999):
                        ip.ports.add(Port.objects.create(number=n, state='open', protocol='tcp', extra={}))
                port_stage.run_for_scan(scan.pk)
                self.assertEqual(ledger.fresh(port_stage.FAST_SERVICE, ['192.0.2.10', '192.0.2.11'], self.project.pk), {'192.0.2.10'}, step)
                clock[0] += timedelta(minutes=30)
        sent = [t['addresses'] for t in self.sent('nmap')]
        self.assertEqual(sum('192.0.2.10' in a for a in sent), 1)
        self.assertLessEqual(sum('192.0.2.11' in a for a in sent), 5)
        ports = {p.number: (p.state, p.product, bool((p.extra or {}).get('asked'))) for p in ip.ports.all()}
        self.assertEqual(ports[443][:2], ('open', 'nginx'))
        self.assertEqual((ports[7777], ports[9999]), (('open', '', False), ('open', '', False)))


class SharedReadTests(Base):
    """A read a check made this morning, handed to a finding that appeared after the host changed (docs/SENTINELS.md: the answer carries the time of the read behind it
    and is due again 24 hours after that read)."""

    def test_a_finding_answered_with_the_read_of_another_finding_is_due_24_hours_after_that_read(self):
        sub = self.host('www.example.com', '1.18.0', '192.0.2.10')
        row = self.track(self.match(sub))[0]
        cache.clear()
        asked, now = [], timezone.now()
        signature = iter(('a' * 40, 'b' * 40))

        def runner(_check):
            asked.append(1)
            return {'status': 'no_match', 'summary': 'nothing new'}

        def validate():
            check = validation._check('nmap_sv', 'x', ['x'], 'x', '192.0.2.10:443', '192.0.2.10:443', next(signature), 60)
            with mock.patch.object(validation, 'plan_checks', return_value=([check], [])), mock.patch.object(validation, 'library_step', return_value=None):
                stats = validation.run_validation(self.project.pk, [row.pk], runners={'nmap_sv': runner})
            row.refresh_from_db()
            return stats
        read = now - timedelta(hours=23)
        with mock.patch('django.utils.timezone.now', return_value=read):
            validate()
        stats = validate()  # new evidence: another key, answered by the read of 23 hours ago
        self.assertEqual((len(asked), stats['reused']), (1, 1))
        with mock.patch('django.utils.timezone.now', return_value=now + timedelta(hours=25)):  # control: a day after the answer it is due
            self.assertEqual(validation.due_ids(self.project.pk), [row.pk])
        with mock.patch('django.utils.timezone.now', return_value=now + timedelta(hours=2)):  # 25 hours after the read
            self.assertEqual(validation.due_ids(self.project.pk), [row.pk])


assert ServiceRun
