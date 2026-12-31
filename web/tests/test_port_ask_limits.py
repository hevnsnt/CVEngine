"""What asking a port may never cost: the common ports of its address, or the ports of another address. Through the real dispatch and a fake Sentinel that does
what the scanner did when it was measured. From the second independent review of the real ports change; the rest of the asking is in test_port_ask."""
import os
from datetime import timedelta
from unittest import mock

from django.db.models import Value
from django.utils import timezone

from agentapi import sentinel_adopt
from agentapi import sentinel_dispatch as dispatch
from agentapi.models import SentinelTask
from cveFeed import fullscan, ledger, port_ask, port_flood, port_inventory, port_stage, port_trim
from cveFeed.models import HostState
from cvengine import resources
from startScan.models import IpAddress, Port, open_ports
from tests.fake_scanner import FakeScanner
from tests.test_real_ports import Fixture, front_end, quiet, wrapped

XML = ('<?xml version="1.0"?><nmaprun scanner="nmap" version="7.95"><host{late}><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports>{ports}</ports></host>'
       '<runstats><finished exit="success"/></runstats></nmaprun>')
SSH = '<port protocol="tcp" portid="{n}"><state state="open"/><service name="ssh" product="OpenSSH" version="8.0" method="probed"/></port>'
HELD = '<port protocol="tcp" portid="{n}"><state state="open"/></port>'
VERIFY_LIMIT = 20  # measured: 20 ports that hold the line end inside the 240 seconds of a task, 30 do not, and then nothing is listed
PASS_LIMIT = 45    # measured: the same for the 8 minutes of a fingerprint pass: 45 end, 64 do not


def report(ip, ports, late=False):
    return {'outcome': 'done', 'xml': XML.format(ip=ip, ports=ports, late=' starttime="1" endtime="241" timedout="true"' if late else '')}


class AskBase(Fixture):
    ASKED = True

    def setUp(self):
        super().setUp()
        now = int(timezone.now().timestamp())
        for port in Port.objects.all():
            port.extra = {**(port.extra or {}), 'asked': now}
            port.save(update_fields=['extra'])
        for patch in (mock.patch.object(ledger, 'sweep_claim', return_value=False), mock.patch('cveFeed.port_ask.CLAIM_KEY', f'cvengine:port-ask:limits:{os.getpid()}'),
                      mock.patch('cvengine.resources.global_pause_requested', return_value=False), mock.patch('targetApp.target_types.is_scannable_ip', return_value=True),
                      mock.patch('cveFeed.hosting.shared_by_address', return_value={}), mock.patch('targetApp.target_types.blocked_address', return_value=False),
                      mock.patch('agentapi.agent_broker._limit'), mock.patch('agentapi.sentinel_broker._limit'),
                      mock.patch('agentapi.sentinel_broker.failing_kinds', return_value=set())):  # a kind withheld from a Sentinel that keeps failing is another matter
            patch.start()
            self.addCleanup(patch.stop)

    def answer(self, task):
        return report(task['target']['address'], ''.join(SSH.format(n=n) for n in task['target']['ports']))

    def scanner(self, respond=None, kind='nmap_verify', **kw):
        return FakeScanner(kinds=[kind], responders={kind: respond or self.answer}, **kw)

    def an_hour_passes(self):
        for port in Port.objects.filter(extra__ask__isnull=False):
            port.extra['ask']['next'] -= 3700
            port.save(update_fields=['extra'])


class OneBadAddressTests(AskBase):
    """An address whose task never ends well and one ordinary address after it."""

    def go(self, bad, hours=6):
        self.host('bad.example.com', '192.0.2.40', [quiet(40001)])
        good, _ = self.host('good.example.com', '192.0.2.41', [quiet(40001)])
        self.outs = []

        def respond(task):
            return {'outcome': 'error', 'error': 'nmap crashed'} if bad and task['target']['address'] == '192.0.2.40' else self.answer(task)
        with self.scanner(respond):
            for _ in range(hours):
                self.outs.append(port_ask.run())
                self.an_hour_passes()
        return good.ports.get().product

    def test_control_both_good(self):
        self.assertEqual(self.go(False), 'OpenSSH')

    def test_one_address_that_always_fails_does_not_stop_the_others_of_its_project(self):
        self.assertEqual(self.go(True), 'OpenSSH', f'{self.outs} {list(SentinelTask.objects.values_list("target__address", "status"))}')

    def test_the_first_run_already_reaches_the_good_one_and_the_failure_is_one_try_of_one_batch(self):
        self.assertEqual(self.go(True, hours=1), 'OpenSSH')
        bad = IpAddress.objects.get(address='192.0.2.40').ports.get()
        self.assertEqual((bad.state, bad.extra['ask']['n'], port_flood.unasked(bad)), ('open', 1, True))

    def test_a_task_the_sentinel_never_reports_is_a_try_too(self):
        ip, _ = self.host('bad.example.com', '192.0.2.40', [quiet(40001)])
        with FakeScanner(kinds=['nmap_verify'], mode='timeout'):
            port_ask.run()
        self.assertEqual(ip.ports.get().extra['ask']['n'], 1)

    def test_a_scanner_that_failed_on_the_first_address_is_asked_about_the_second(self):
        self.host('a.example.com', '192.0.2.74', [quiet(40001)])
        self.host('b.example.com', '192.0.2.75', [quiet(40001)])
        asked = []

        def fingerprint(ip, project, ports):
            asked.append(ip.address)
            if ip.address == '192.0.2.74':
                raise resources.ScannerUnavailable('nmap_verify', 'the Sentinel reported it failed')
            return []
        with mock.patch('cveFeed.fullscan._sentinel_fingerprint', side_effect=fingerprint):
            port_ask.run()
        self.assertEqual(asked, ['192.0.2.74', '192.0.2.75'])

    def test_no_scanner_and_no_free_one_are_no_try(self):
        ip, _ = self.host('a.example.com', '192.0.2.74', [quiet(40001)])
        self.assertEqual(port_ask.run()['waiting'], 1)  # none is enrolled
        self.assertEqual(ip.ports.get().extra['ask']['n'], 0)
        self.an_hour_passes()
        with FakeScanner(kinds=['nmap_verify'], mode='idle'):  # one is live and never takes the task
            out = port_ask.run()
        self.assertEqual((out['batches'], out['waiting'], ip.ports.get().extra['ask']['n']), (0, 1, 0))
        self.assertEqual(port_ask.due(), [])
        self.an_hour_passes()
        self.assertEqual(len(port_ask.due()), 1)


class HeldLineTests(AskBase):
    """``respond`` does what the scanner did against ports that accept and hold the line."""

    def respond(self, task):
        held = [n for n in task['target']['ports'] if n != 40022]
        if len(held) > VERIFY_LIMIT:
            return report(task['target']['address'], '', late=True)
        return report(task['target']['address'], ''.join(HELD.format(n=n) for n in held) + (SSH.format(n=40022) if 40022 in task['target']['ports'] else ''))

    def test_a_real_service_among_quiet_ports_is_identified_by_the_first_run(self):
        ip, _ = self.host('front.example.com', '192.0.2.50', [quiet(n) for n in range(40001, 40051)])
        with self.scanner(self.respond):
            out = port_ask.run()
        self.assertEqual(ip.ports.get(number=40022).product, 'OpenSSH', out)
        self.assertEqual(out['answered'], out['ports'])

    def test_new_ports_a_full_sweep_found_are_asked_in_batches_that_can_finish(self):
        ip, _ = self.host('front.example.com', '192.0.2.50', [quiet(n) for n in range(40001, 40046)])
        with self.scanner(self.respond) as fake:
            fullscan.investigate(ip, list(range(40001, 40046)), self.project.pk, pipeline=lambda domain_id, names: None)
        self.assertEqual([len(e['target']['ports']) for e in fake.served], [20, 20, 5])
        self.assertEqual(ip.ports.get(number=40022).product, 'OpenSSH')

    def test_a_batch_the_scanner_gave_up_on_keeps_what_it_did_read(self):
        ip, _ = self.host('front.example.com', '192.0.2.50', [quiet(40022), quiet(40023)])
        with self.scanner(lambda task: report('192.0.2.50', SSH.format(n=40022) + HELD.format(n=40023), late=True)):
            port_ask.run()
        ssh, other = ip.ports.get(number=40022), ip.ports.get(number=40023)
        self.assertEqual(ssh.product, 'OpenSSH')
        self.assertEqual((other.state, port_flood.unasked(other), other.extra['ask']['n']), ('open', True, 1))

    def test_how_long_until_every_port_of_the_measured_front_ends_was_asked(self):
        """30 front ends, 64 ports each that all hold the line. A firing every ten minutes, 165 seconds for a batch that ends and 241 for one that does not."""
        for n in range(30):
            self.host(f'f{n}.example.com', f'192.0.2.{100 + n}', front_end())
        self.counted()
        now = int(timezone.now().timestamp())
        for port in Port.objects.filter(service_name='tcpwrapped'):
            port.extra = {**port.extra, 'asked': now}
            port.save(update_fields=['extra'])
        port_trim.settle()
        clock, start, tasks = [0.0], timezone.now(), []

        def ask(ip, project, ports):
            held = len(ports) > VERIFY_LIMIT
            tasks.append(len(ports))
            clock[0] += 241 if held else 165
            heard = set() if held else set(ports)
            for port in ip.ports.filter(number__in=heard):
                port.extra = {'asked': int((start + timedelta(seconds=clock[0])).timestamp())}
                port.save(update_fields=['extra'])
            port_ask._try_again_later(ip, set(ports) - heard)
            return heard

        def left():
            return Port.objects.filter(state='open', service_name__isnull=True, extra__asked__isnull=True, ports__address__startswith='192.0.2.1', number__gte=10000).count()
        self.assertEqual(left(), 1920)
        with mock.patch('cveFeed.port_ask.ask', side_effect=ask), mock.patch('cveFeed.port_ask.time.monotonic', side_effect=lambda: clock[0]), \
                mock.patch('cveFeed.port_ask.timezone.now', side_effect=lambda: start + timedelta(seconds=clock[0])):
            while left() and clock[0] < 3 * 24 * 3600:
                fired = clock[0]
                port_ask.run()
                clock[0] = max(clock[0], fired + 600)
        print(f'\nMEASURED all asked after {clock[0] / 3600:.1f} hours, {len(tasks)} tasks')
        self.assertEqual((left(), len(tasks)), (0, 120))
        self.assertLess(clock[0], 8 * 3600)


class LoadTests(AskBase):
    def week(self, front):
        """The tasks of each day over the first nine, for 30 front ends and 650 ordinary addresses with one quiet high port each."""
        Port.objects.all().delete()  # not the shared hosts
        for n in range(30):
            self.host(f'f{n}.example.com', f'192.0.2.{100 + n}', front())
        for n in range(650):
            self.host(f'n{n}.example.com', f'198.51.{100 + n // 250}.{1 + n % 250}', [quiet(443, product='nginx', extra={'asked': 1}), quiet(40001)])
        self.counted()
        port_trim.settle()
        sent = []

        def ask(ip, project, ports):
            sent.append((ip.pk, len(ports)))
            at = int(port_ask.timezone.now().timestamp())
            port_trim._add_extra(list(ip.ports.filter(number__in=ports).values_list('pk', flat=True)), 'asked', Value(at))
            return set(ports)
        start, days = timezone.now(), []
        with mock.patch('cveFeed.port_ask.ask', side_effect=ask):
            for day in range(9):
                now = start + timedelta(days=day, minutes=day)
                if day % 7 == 0:  # the weekly pass asks these
                    usual = Port.objects.filter(number__in=port_ask.USUAL_PORTS, service_name='tcpwrapped').values_list('pk', flat=True)
                    port_trim._add_extra(list(usual), 'asked', Value(int(now.timestamp())))
                with mock.patch('cveFeed.port_ask.timezone.now', return_value=now):
                    sent.clear()
                    runs = 0
                    while runs < 144 and port_ask.run()['batches']:
                        runs += 1
                days.append(len(sent))
        return days

    def test_tasks_for_the_measured_inventory(self):
        """The ports nmap asked are among the usual ones, which the weekly fingerprint pass asks again: this run is left with the 64 others of each front end."""
        def front():
            usual = [n for n in sorted(port_ask.USUAL_PORTS) if n not in (80, 443, 515) and not 9100 <= n <= 9107]
            return [r for r in front_end() if r.service_name != 'tcpwrapped'] + [wrapped(n) for n in usual[:498]]
        days = self.week(front)
        print('\nMEASURED tasks a day, the asked ports among the usual ones:', days)
        self.assertEqual((days[0], days[7]), (30 * 4 + 650, 30 * 4 + 650))
        self.assertEqual(sum(days[1:7]), 0)

    def test_tasks_when_no_pass_asks_the_silent_ports_again(self):
        """The most it can be: the same shape with every silent port outside the usual thousand."""
        days = self.week(lambda: front_end())
        print('\nMEASURED tasks a day, none of the asked ports among the usual ones:', days)
        self.assertEqual((days[0], sum(days[1:7]), days[7]), (30 * 4 + 650, 0, 30 * 27 + 650))


class LayoutTests(AskBase):
    def test_new_layouts_of_real_servers_keep_every_port(self):
        for i, rows in enumerate(([quiet(n) for n in range(1, 1500)],  # found, nobody asked
                                  [quiet(n, extra={'asked': 1}) for n in range(30000, 30300)],  # asked, silent, none closed the line
                                  [quiet(n, product='nginx') for n in range(1, 31)] + [quiet(n, service_name='tcpwrapped', extra={'method': 'probed'}) for n in range(100, 200)],
                                  [quiet(n, service_name='http', extra={'method': 'table'}) for n in range(8000, 8100)])):
            with self.subTest(i=i):
                ip, _ = self.host(f's{i}.example.com', f'192.0.2.{60 + i}', rows)
                port_trim.settle()
                self.assertEqual(len(open_ports(IpAddress.objects.get(pk=ip.pk))), len(rows))

    def test_a_new_unasked_port_beside_a_flood_is_scanned(self):
        port_trim.settle()
        Port.objects.create(number=31000, state='open', protocol='tcp').ports.add(self.flooded)
        port_trim.settle()
        self.assertIn('edge.example.com:31000', self.targets())

    def test_a_port_read_while_settle_runs_is_not_left_hidden(self):
        """settle reads the ports, a fingerprint pass stores a product on one, settle writes its states."""
        victim, closed = self.flooded.ports.filter(service_name='tcpwrapped')[:2]
        real = port_trim._read_elsewhere

        def meanwhile(*a, **kw):
            Port.objects.filter(pk=victim.pk).update(product='Redis', service_name='redis')
            Port.objects.filter(pk=closed.pk).update(state='closed')
            return real(*a, **kw)
        with mock.patch('cveFeed.port_trim._read_elsewhere', side_effect=meanwhile):
            out = port_trim.settle()
        victim.refresh_from_db()
        closed.refresh_from_db()
        self.assertTrue(port_flood.proven(victim))
        self.assertEqual((victim.state, closed.state), ('open', 'closed'))
        self.assertEqual((out['set_aside'], out['unproven']), (560, 560))

    def test_a_port_settled_while_a_scan_stores_it_is_not_left_hidden(self):
        """The other way round: the scan reads the rows, settle sets this one port aside, the scan writes the product."""
        port_trim.settle()
        victim = Port.objects.create(number=31000, state='open', protocol='tcp')
        victim.ports.add(self.flooded)
        real = port_inventory.store_distro

        def meanwhile(port, info):
            Port.objects.filter(pk=victim.pk).update(extra={'asked': 1})
            port_trim.settle()
            self.assertEqual(Port.objects.get(pk=victim.pk).state, 'unproven')
            return real(port, info)
        with mock.patch('cveFeed.port_inventory.store_distro', side_effect=meanwhile):
            port_inventory.persist_inventory([{'ip': '192.0.2.10', 'os_guess': '', 'service_probe': True, 'ports': [
                {'number': victim.number, 'state': 'open', 'protocol': 'tcp', 'service_name': 'redis', 'product': 'Redis', 'method': 'probed'}]}], org_id=self.org.pk)
        victim.refresh_from_db()
        self.assertEqual((victim.product, victim.state), ('Redis', 'open'))


class PassTimeoutTests(AskBase):
    """The scanner gives an address of a fingerprint pass up after 8 minutes and then lists nothing for it. ``respond`` does that above ``PASS_LIMIT`` ports that
    hold the line, over all the ports the task names (``self.net``: the ones each address holds)."""

    def setUp(self):
        super().setUp()
        self.net = {}

    def respond(self, task):
        hosts = []
        for ip in task['target']['addresses']:
            named = set(task['target'].get('ports') or port_ask.USUAL_PORTS)
            late = len(named & self.net.get(ip, set())) > PASS_LIMIT
            hosts.append({'ip': ip, 'os_guess': '', 'timed_out': True, 'ports': []} if late else
                         {'ip': ip, 'os_guess': '', 'ports': [{'number': 22, 'protocol': 'tcp', 'state': 'open', 'service_name': 'ssh', 'product': 'OpenSSH', 'version': '8.0', 'method': 'probed'}]})
        return {'outcome': 'done', 'hosts': hosts}

    def server(self, name, address, held):
        self.net[address] = set(held)
        return self.host(name, address, [quiet(22), *[quiet(n) for n in held]])[0]

    def passes(self, addresses, times=1):
        with self.scanner(self.respond, kind='nmap') as fake:
            for _ in range(times):
                try:
                    dispatch.try_nmap(self.project, self.scan, addresses, org_id=self.org.pk)
                except resources.ScannerUnavailable:
                    pass
        return fake.served

    def test_control_few_quiet_ports(self):
        ip = self.server('srv.example.com', '192.0.2.50', range(40001, 40021))
        self.passes(['192.0.2.50'])
        self.assertEqual(ip.ports.get(number=22).product, 'OpenSSH')

    def test_the_usual_ports_of_an_address_with_many_quiet_ports_are_still_fingerprinted(self):
        ip = self.server('srv.example.com', '192.0.2.50', range(40001, 40101))
        self.passes(['192.0.2.50'], times=3)
        self.assertEqual(ip.ports.get(number=22).product, 'OpenSSH')

    def test_quiet_ports_of_one_address_do_not_add_up_with_the_usual_ones_or_with_a_neighbors(self):
        """A bound per address is not enough: a task has one list of ports for all its addresses, and an address may hold the line on usual ports already."""
        usual = sorted(n for n in port_ask.USUAL_PORTS if 1021 <= n <= 1100)[:40]
        ips = [self.server('srv.example.com', '192.0.2.50', [*usual, *range(40001, 40021)])]
        ips += [self.server(f'edge{n}.example.com', f'192.0.2.{51 + n}', range(41001 + 20 * n, 41021 + 20 * n)) for n in range(5)]
        for n in range(5):
            self.net[f'192.0.2.{51 + n}'] = set(range(40001, 42001))  # each accepts on every port
        self.passes([ip.address for ip in ips])
        self.assertEqual({ip.ports.get(number=22).product for ip in ips}, {'OpenSSH'})

    def test_the_pass_is_given_the_addresses_and_nothing_else(self):
        """What it was given before ports were asked at all, so it identifies what it did then."""
        self.server('srv.example.com', '192.0.2.50', range(40001, 40004))
        (served,) = self.passes(['192.0.2.50'])
        self.assertEqual(served['target'], {'addresses': ['192.0.2.50']})

    def test_quiet_ports_that_were_asked_today_are_not_asked_again_until_a_week_has_passed(self):
        """An ordinary server (nothing is set aside): its 64 quiet ports were all asked an hour ago."""
        at = int(timezone.now().timestamp()) - 3600
        ip, _ = self.host('srv.example.com', '192.0.2.51', [quiet(22, product='OpenSSH'), *[quiet(n, extra={'asked': at}) for n in range(40001, 40065)]])
        self.assertEqual(port_ask.due(), [])
        with mock.patch('cveFeed.port_ask.timezone.now', return_value=timezone.now() + timedelta(days=7)):
            self.assertIn(ip.pk, {ip_id for ip_id, _ports in port_ask.due()})
        with self.scanner(self.respond, kind='nmap') as fake:
            dispatch.try_nmap(self.project, self.scan, ['192.0.2.51'], org_id=self.org.pk)
        self.assertFalse(set(fake.served[0]['target'].get('ports') or ()) - port_ask.USUAL_PORTS)

    def test_a_pass_the_scanner_gave_up_on_keeps_what_it_read_closes_nothing_and_stays_due(self):
        ip, _ = self.host('srv.example.com', '192.0.2.50', [quiet(22), quiet(80), quiet(443)])
        read = {'number': 22, 'protocol': 'tcp', 'state': 'open', 'service_name': 'ssh', 'product': 'OpenSSH', 'version': '8.0', 'method': 'probed'}
        silent = {'number': 80, 'protocol': 'tcp', 'state': 'open', 'service_name': 'tcpwrapped', 'method': 'probed'}
        result = {'outcome': 'done', 'hosts': [{'ip': '192.0.2.50', 'os_guess': '', 'timed_out': True, 'ports': [read, silent], 'scanned_ranges': [[1, 1000]]}]}
        with self.scanner(lambda task: result, kind='nmap'), self.assertRaises(resources.ScannerUnavailable) as caught:
            dispatch.try_nmap(self.project, self.scan, ['192.0.2.50'], org_id=self.org.pk)
        self.assertEqual(caught.exception.done, [])
        rows = {p.number: p for p in ip.ports.all()}
        self.assertEqual((rows[22].product, rows[80].state, rows[443].state), ('OpenSSH', 'open', 'open'))
        self.assertTrue(port_flood.unasked(rows[80]))
        task = SentinelTask.objects.latest('pk')
        self.assertEqual(sentinel_adopt.adopt(task, task.result)['hosts'], 0)
        self.assertFalse(ledger.fresh(port_stage.FAST_SERVICE, ['192.0.2.50'], self.project.pk))

    def test_usual_ports_a_pass_never_got_to_are_asked_by_the_background_run(self):
        usual = sorted(n for n in port_ask.USUAL_PORTS if 1021 <= n <= 1100)[:60]
        ip = self.server('srv.example.com', '192.0.2.50', usual)
        self.passes(['192.0.2.50'])
        self.assertEqual(ip.ports.get(number=22).product, '')  # the pass gave up, as it did before
        Port.objects.filter(ports=ip).update(last_seen=timezone.now() - timedelta(hours=2))
        with self.scanner():
            port_ask.run()
        self.assertEqual(ip.ports.get(number=22).product, 'OpenSSH')


class ScopeTests(AskBase):
    def test_the_run_never_asks_an_address_that_left_the_scope(self):
        ip, _ = self.host('gone.example.com', '192.0.2.76', [quiet(40001)])
        self.assertEqual([i for i, _p in port_ask.due()], [ip.pk])
        HostState.objects.create(project=self.project, domain=self.domain, host='gone.example.com', archived_at=timezone.now())
        self.assertEqual(port_ask.due(), [])
        with self.scanner() as fake:
            self.assertEqual(port_ask.ask(ip, self.project.pk, [40001]), set())
            self.assertEqual(fake.served, [])

    def test_the_run_never_asks_a_do_not_scan_address(self):
        ip, _ = self.host('dns.example.com', '192.0.2.77', [quiet(40001)])
        with self.scanner() as fake, mock.patch('agentapi.sentinel_dispatch._refuse', side_effect=resources.AddressExcluded('excluded', 'do not scan')):
            port_ask.run()
            self.assertEqual(fake.served, [])
        self.assertEqual(ip.ports.get().extra['ask']['n'], 1)  # waits a day, then longer
