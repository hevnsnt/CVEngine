"""Asking every open port what runs there: probes that time out, answers that cannot be stored, and a port nobody asked stays visible."""
from datetime import timedelta
from unittest import mock

from django.db import DatabaseError
from django.utils import timezone

from cveFeed import port_ask, port_flood, port_inventory, port_trim
from startScan.models import Port, open_ports
from tests.test_port_ask_limits import HELD, SSH, AskBase, report
from tests.test_real_ports import quiet



def wrapped(number):
    return quiet(number, service_name='tcpwrapped', extra={'method': 'probed', 'asked': 1})


USUAL = [n for n in sorted(port_ask.USUAL_PORTS) if n not in (22, 80, 443, 515) and not 9100 <= n <= 9107]


class OneBadAddressTests(AskBase):
    """N2: something about one address goes wrong in every run. The address after it must still be asked."""

    def go(self, *patches, hours=6):
        self.host('bad.example.com', '192.0.2.40', [quiet(40001)])
        good, _ = self.host('good.example.com', '192.0.2.41', [quiet(40001)])
        outs = []
        with self.scanner():
            for patch in patches:
                patch.start()
                self.addCleanup(patch.stop)
            for _ in range(hours):
                try:
                    outs.append(port_ask.run())
                except Exception as exc:  # noqa: BLE001 - the celery task ends here
                    outs.append(repr(exc))
                self.an_hour_passes()
        return good.ports.get().product, outs

    def test_its_answer_cannot_be_stored(self):
        real = port_inventory.persist_inventory

        def persist(records, *args, **kw):
            if any(r['ip'] == '192.0.2.40' for r in records):
                raise DatabaseError('deadlock detected')
            return real(records, *args, **kw)
        product, outs = self.go(mock.patch('cveFeed.port_inventory.persist_inventory', side_effect=persist))
        self.assertEqual(product, 'OpenSSH', outs)

    def test_the_daily_settle_fails(self):
        claims = iter([True])  # its claim lasts a day whether the settle worked or not
        product, outs = self.go(mock.patch('cveFeed.ledger.sweep_claim', side_effect=lambda *a: next(claims, False)), mock.patch('cveFeed.port_trim.settle', side_effect=DatabaseError('canceling statement due to statement timeout')))
        self.assertEqual(product, 'OpenSSH', outs)


class PassNeverEndsTests(AskBase):
    """N1: 64 of the USUAL ports hold the line, so the fingerprint pass itself never ends for this address, whatever ports it is told."""

    def test_every_port_of_it_is_asked_by_the_background_run(self):
        ip, _ = self.host('held.example.com', '192.0.2.50', [quiet(22)] + [quiet(n) for n in USUAL[:64]])
        Port.objects.filter(ports=ip).update(last_seen=timezone.now() - timedelta(hours=2))

        def respond(task):
            ports = task['target']['ports']
            return report('192.0.2.50', ''.join(SSH.format(n=n) if n == 22 else HELD.format(n=n) for n in ports), late=len(ports) > 20)
        with self.scanner(respond):
            for _ in range(3):
                port_ask.run()
        self.assertEqual(ip.ports.get(number=22).product, 'OpenSSH')
        self.assertEqual([p.number for p in ip.ports.all() if port_flood.unasked(p)], [])


class VisibleTests(AskBase):
    """The rule: set aside only what a service probe asked and heard nothing from. A port nobody asked stays."""

    def test_trim_keeps_every_port_nobody_asked(self):
        """130 ports a discovery found on one server and nobody asked yet, and the update step that cuts long lists."""
        ip, _ = self.host('big.example.com', '192.0.2.60', [quiet(n) for n in range(30000, 30130)])
        port_trim.trim(apply=True)
        self.assertEqual(len(open_ports(ip)), 130)

    def test_a_closed_and_reopened_port_is_unasked_again_and_visible(self):
        """Set aside, then closed, then open again on an address that accepts everything."""
        port_trim.settle()
        victim = self.flooded.ports.filter(state='unproven', number__gte=1000).first()
        port_inventory.persist_inventory([{'ip': '192.0.2.10', 'os_guess': '', 'service_probe': True, 'status': 'up', 'scanned': {victim.number}, 'ports': [{'number': 80, 'state': 'open', 'protocol': 'tcp'}]}], org_id=self.org.pk)
        victim.refresh_from_db()
        self.assertEqual(victim.state, 'closed')
        port_inventory.persist_inventory([{'ip': '192.0.2.10', 'os_guess': '', 'ports': [{'number': victim.number, 'state': 'open', 'protocol': 'tcp'}]}], source='naabu', org_id=self.org.pk)
        port_trim.settle()
        victim.refresh_from_db()
        self.assertEqual((victim.state, port_flood.unasked(victim)), ('open', True))

    def test_a_silent_port_of_an_unfinished_probe_does_not_hide_the_others(self):
        """24 asked and silent, one more listed by a run the scanner gave up on: 25 would set all of them aside."""
        ip, _ = self.host('edge24.example.com', '192.0.2.61', [wrapped(n) for n in range(1000, 1024)] + [quiet(2000)])
        port_inventory.persist_inventory([{'ip': '192.0.2.61', 'os_guess': '', 'service_probe': True, 'timedout': True, 'scanned': None, 'ports': [
            {'number': 2000, 'state': 'open', 'protocol': 'tcp', 'service_name': 'cisco-sccp', 'method': 'table'}]}], org_id=self.org.pk)
        port_trim.settle()
        self.assertEqual(ip.ports.filter(state='unproven').count(), 0)
        self.assertTrue(port_flood.unasked(ip.ports.get(number=2000)))

    def test_a_print_port_is_never_set_aside(self):
        ip, _ = self.host('printer.example.com', '192.0.2.62', [wrapped(n) for n in range(1000, 1100)] + [quiet(9100)])
        port_inventory.persist_inventory([{'ip': '192.0.2.62', 'os_guess': '', 'service_probe': True, 'ports': [
            {'number': 9100, 'state': 'open', 'protocol': 'tcp', 'service_name': 'jetdirect', 'method': 'table'}]}], org_id=self.org.pk)
        port_trim.settle()
        self.assertEqual(ip.ports.get(number=9100).state, 'open')
