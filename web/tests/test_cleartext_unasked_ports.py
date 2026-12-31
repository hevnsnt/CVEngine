"""A finding on a service that answered stays open on a server with many ports nobody asked yet: only a port that was asked and said nothing counts against its address."""
from cveFeed import port_flood, port_stage
from cveFeed.models import HygieneFinding
from startScan.models import IpAddress, open_ports
from tests.hygiene_harness import run_hygiene
from tests.test_real_ports import Fixture, quiet


class ClearTextTests(Fixture):
    def telnet(self, name, address):
        return self.host(name, address, [quiet(23, service_name='telnet', product='Linux telnetd', extra={'method': 'probed', 'asked': 1}),
                                         quiet(443, service_name='https', product='nginx', extra={'method': 'probed', 'asked': 1})])[0]

    def finding(self, name):
        return HygieneFinding.objects.get(host=name, check_name='cleartext_telnet')

    def check(self, **kw):
        run_hygiene(self.domain.pk, probe=lambda *a, **k: None, emailer=lambda *a, **k: ([], False), mx=lambda *a, **k: False)

    def after(self, count):
        ip = self.telnet('old.example.com', '192.0.2.77')
        self.check()
        before = self.finding('old.example.com')
        self.assertEqual(before.status, 'open')
        port_stage.persist_open_ports({'192.0.2.77': [23, 443, *range(30000, 30000 + count)]}, self.org.pk)
        ip = IpAddress.objects.get(pk=ip.pk)
        self.assertEqual((len(open_ports(ip)), sum(map(port_flood.unasked, ip.ports.all()))), (count + 2, count))  # by the one rule: all services, nothing set aside
        self.check()
        after = self.finding('old.example.com')
        return after.status

    def test_control_ten_new_ports(self):
        self.assertEqual(self.after(10), 'open')

    def test_thirty_new_ports_nobody_asked_do_not_close_the_telnet_finding(self):
        self.assertEqual(self.after(30), 'open')

    def test_ports_nobody_asked_do_not_make_an_address_answer_on_every_port(self):
        self.host('big.example.com', '192.0.2.78', [quiet(443, product='nginx'), *[quiet(n) for n in range(30000, 30130)]])
        self.assertEqual([f.title for f in port_flood.findings_for(self.domain, hosts=['big.example.com'])], [])
