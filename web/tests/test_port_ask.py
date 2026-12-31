"""Every open port is asked what runs there, and a port set aside is asked again (cveFeed.port_ask): the whole life of a port, from the discovery that stores
its number to the targets built from it."""
import os
from datetime import timedelta
from unittest import mock

from cvengine_scanner.printers import PRINT_PORTS
from django.apps import apps
from django.utils import timezone

from agentapi import sentinel_dispatch as dispatch
from cveFeed import fullscan, ledger, port_ask, port_flood, port_inventory, port_stage, port_trim, route_auth
from cveFeed.apps import settle_ports
from cveFeed.models import RouteAuth
from cvengine.resources import AddressExcluded
from startScan.models import IpAddress, Port, open_ports
from tests.test_fullscan import xml
from tests.test_port_ask_limits import HELD, VERIFY_LIMIT, AskBase, report
from tests.test_real_ports import Fixture, front_end, quiet, wrapped



class LifeBase(AskBase):
    """A small internet: ``self.net`` is ``{address: {port: service name, None for one that accepts and closes, or HOLDS}}``. Its ports are asked through the
    real dispatch, by a fake Sentinel that lists nothing when more ports hold the line than its scanner gets through, as measured."""
    HOLDS = ''

    def setUp(self):
        super().setUp()
        self.net, self.asked = {}, []
        self.fake = self.scanner(self.respond).start_for(self)

    def answers(self, address, ports):
        known = self.net[address]
        return [{'number': n, 'state': 'open', 'protocol': 'tcp', 'service_name': known[n] or 'tcpwrapped', 'product': f'{known[n]} server' if known[n] else '',
                 'method': 'probed'} for n in ports if known.get(n, self.HOLDS) != self.HOLDS]

    def respond(self, task):
        address, ports = task['target']['address'], task['target']['ports']
        self.asked.append((address, list(ports)))
        holding = [n for n in ports if self.net[address].get(n) == self.HOLDS]
        if len(holding) > VERIFY_LIMIT:
            return report(address, '', late=True)
        named = ''.join('<port protocol="tcp" portid="{number}"><state state="open"/><service name="{service_name}" product="{product}" method="probed"/></port>'.format(**a)
                        for a in self.answers(address, ports))
        return report(address, named + ''.join(HELD.format(n=n) for n in holding))

    def discover(self, name, address, services):
        ip, sub = self.host(name, address, [])
        self.net[address] = services
        port_stage.persist_open_ports({address: sorted(services)}, self.org.pk)
        Port.objects.filter(ports=ip).update(last_seen=timezone.now() - timedelta(hours=2))
        self.counted()
        return ip, sub

    def pass_over(self, address):
        """The scan's fingerprint pass over the usual thousand ports, as an older Sentinel or a task with no port list runs it."""
        port_inventory.persist_inventory([{'ip': address, 'os_guess': '', 'service_probe': True, 'ports': self.answers(address, sorted(port_ask.USUAL_PORTS))}],
                                         org_id=self.org.pk)

    def ask_all(self):
        runs = 0
        while port_ask.run()['batches']:
            self.fake.heartbeat()  # a Sentinel that works reports in: how long the runs take on a slow machine does not make it offline
            runs += 1
            self.assertLess(runs, 50)
        return runs

    def aimed(self, name):
        return {int(t.rpartition(':')[2]) for t in self.targets() if t.startswith(f'{name}:')}

    def open(self, ip):
        return {p.number for p in open_ports(IpAddress.objects.get(pk=ip.pk))}


class WholeLifeTests(LifeBase):
    def test_a_real_server_with_60_services(self):
        services = {n: 'http' for n in range(3000, 3060)}
        ip, _ = self.discover('real.example.com', '192.0.2.70', services)
        self.assertEqual(self.aimed('real.example.com'), set(services))  # found, not asked yet: scanned
        self.pass_over('192.0.2.70')
        port_trim.settle()
        self.assertEqual((self.open(ip), self.aimed('real.example.com')), (set(services), set(services)))
        self.ask_all()
        self.assertEqual({p.product for p in ip.ports.all()}, {'http server'})
        self.assertEqual(self.aimed('real.example.com'), set(services))

    def test_a_host_with_services_on_high_ports(self):
        services = {22: 'ssh', **{n: 'http' for n in range(30101, 30400)}}
        ip, _ = self.discover('node.example.com', '192.0.2.71', services)
        self.pass_over('192.0.2.71')
        self.assertEqual(self.aimed('node.example.com'), set(services))
        self.assertEqual(self.ask_all(), 8)  # 299 ports nobody asked, 40 of one address per run
        self.assertTrue(all(len(ports) <= port_ask.BATCH for _address, ports in self.asked))
        self.assertEqual(ip.ports.filter(product='http server').count(), 299)
        self.assertEqual(self.aimed('node.example.com'), set(services))

    def test_a_front_end_with_3_real_services_among_500(self):
        real = {443: 'https', 8443: 'https', 30022: 'ssh'}
        usual = sorted(port_ask.USUAL_PORTS - PRINT_PORTS - {80, 443, 8443})[:437]
        high = [n for n in range(30001, 30062) if n != 30022]  # these hold the line
        ip, _ = self.discover('front.example.com', '192.0.2.72', {**dict.fromkeys(usual), **dict.fromkeys(high, self.HOLDS), **real})
        self.assertEqual(ip.ports.count(), 500)
        self.pass_over('192.0.2.72')
        self.assertEqual(self.aimed('front.example.com'), {8443, 30022, *high})  # asked and silent is gone, the high ones nobody asked are not
        self.ask_all()
        self.assertEqual((self.open(ip), self.aimed('front.example.com')), (set(real), {8443, 30022}))
        self.assertEqual(ip.ports.filter(state='unproven').count(), 497)

    def test_a_service_that_appears_behind_a_set_aside_port_is_found_within_a_week(self):
        Port.objects.all().delete()  # not the shared hosts: a week passes for them too
        ip, _ = self.discover('front.example.com', '192.0.2.72', {443: 'https', **dict.fromkeys(range(20101, 20201))})
        self.ask_all()
        self.assertEqual(self.open(ip), {443})
        self.net['192.0.2.72'][20150] = 'redis'
        self.asked.clear()
        self.assertEqual(self.ask_all(), 0)  # asked a moment ago
        later = timezone.now() + timedelta(days=port_ask.ASK_AGAIN_DAYS, minutes=1)
        with mock.patch('django.utils.timezone.now', side_effect=lambda: later), self.scanner(self.respond):
            self.ask_all()
        self.assertEqual((self.open(ip), self.aimed('front.example.com')), ({443, 20150}, {20150}))
        self.assertEqual(sorted(n for _address, ports in self.asked for n in ports), list(range(20101, 20201)))  # each once


class RunTests(LifeBase):
    def test_a_port_with_no_word_stays_a_service_and_is_tried_again_later_in_a_smaller_batch(self):
        ip, _ = self.discover('slow.example.com', '192.0.2.73', dict.fromkeys(range(40001, 40016), self.HOLDS))
        self.fake.responders['nmap_verify'] = lambda task: report('192.0.2.73', HELD.format(n=40001), late=True)
        out = port_ask.run()
        self.assertEqual((out['batches'], out['answered']), (1, 0))
        self.assertEqual(len(self.open(ip)), 15)
        self.assertFalse(any('asked' in p.extra for p in ip.ports.all()))
        self.assertEqual(port_ask.due(), [])
        with mock.patch('cveFeed.port_ask.timezone.now', return_value=timezone.now() + timedelta(days=1, minutes=1)):
            self.assertEqual([len(ports) for _ip, ports in port_ask.due()], [port_ask.RETRY_BATCH, 5])

    def test_an_excluded_address_holds_up_nobody(self):
        self.discover('a.example.com', '192.0.2.74', {40001: 'http'})
        self.discover('b.example.com', '192.0.2.75', {40001: 'http'})

        def refuse(project, kind, target, *rest, **kw):
            if target.get('address') == '192.0.2.74':
                raise AddressExcluded('excluded', 'on the do-not-scan list')
        with mock.patch('agentapi.sentinel_dispatch._refuse', side_effect=refuse):
            port_ask.run()
        self.assertEqual([address for address, _ports in self.asked], ['192.0.2.75'])

    def test_the_addresses_with_few_ports_do_not_wait_for_a_front_end(self):
        self.discover('front.example.com', '192.0.2.74', dict.fromkeys(range(40001, 40100), self.HOLDS))
        self.discover('srv.example.com', '192.0.2.75', {40001: 'http'})
        port_ask.run()
        self.assertEqual([(address, len(ports)) for address, ports in self.asked], [('192.0.2.75', 1), ('192.0.2.74', 20), ('192.0.2.74', 20)])

    def test_a_paused_server_and_the_switch_ask_nothing(self):
        self.discover('a.example.com', '192.0.2.74', {40001: 'http'})
        with mock.patch('cvengine.resources.global_pause_requested', return_value=True):
            self.assertIn('skipped', port_ask.run())
        with mock.patch.dict(os.environ, {'CVENGINE_PORT_ASK': '0'}):
            self.assertIn('skipped', port_ask.run())
            self.assertFalse(port_ask.kick())
        self.assertEqual(self.asked, [])

    def test_a_raw_print_port_is_never_asked(self):
        ip, _ = self.discover('printer.example.com', '192.0.2.74', {9100: 'jetdirect'})
        self.assertEqual(port_ask.due(), [])
        self.assertEqual(port_ask.ask(ip, self.project.pk, [9100]), set())
        self.assertEqual(self.asked, [])

    def test_a_manual_target_is_not_asked(self):
        self.discover('a.example.com', '192.0.2.74', {40001: 'http'})
        self.assertEqual(len(port_ask.due()), 1)
        self.domain.discovery_mode = self.domain.DISCOVERY_MANUAL
        self.domain.save(update_fields=['discovery_mode'])
        self.assertEqual(port_ask.due(), [])

    def test_the_firing_of_the_full_sweep_queues_one_run(self):
        from cveFeed.tasks import background_full_scan
        with mock.patch('cveFeed.tasks.ask_open_ports.apply_async') as queued, mock.patch.object(ledger, 'sweep_claim', side_effect=[True, False]):
            self.assertTrue(port_ask.kick())
            self.assertFalse(port_ask.kick())
        queued.assert_called_once()
        with mock.patch('cveFeed.fullscan.run', return_value={'swept': []}), mock.patch('cveFeed.udp_scan.kick'), mock.patch('cveFeed.port_ask.kick') as kick:
            self.assertEqual(background_full_scan(), {'swept': []})
        kick.assert_called_once()


class PassTests(LifeBase):
    def test_the_usual_ports_are_a_thousand(self):
        self.assertEqual(len(port_ask.USUAL_PORTS), 1000)

    def test_a_report_that_only_lists_ports_makes_none_silent(self):
        """And a closed port that opens again is unknown again: what the last probe did not hear says nothing about what listens there now."""
        ip, _ = self.host('front.example.com', '192.0.2.72', [wrapped(n) for n in range(1, 101)])
        port_trim.settle()
        Port.objects.filter(ports=ip, number=50).update(state='closed')
        found = [{'number': n, 'state': 'open', 'protocol': 'tcp', 'service_name': 'unknown', 'method': 'table'} for n in (50, 40001)]
        port_inventory.persist_inventory([{'ip': '192.0.2.72', 'os_guess': '', 'ports': found}], org_id=self.org.pk)
        rows = {p.number: p for p in ip.ports.filter(number__in=(50, 40001))}
        self.assertEqual({n: (p.state, port_flood.unasked(p)) for n, p in rows.items()}, {50: ('open', True), 40001: ('open', True)})


class ByNameTests(LifeBase):
    """A web port that answers only when it is asked by host name."""

    def test_the_route_check_asks_a_set_aside_web_port_by_name_once_a_week_and_an_answer_brings_it_back(self):
        port_trim.settle()
        self.assertNotIn(8443, self.open(self.flooded))
        root = 'https://edge.example.com:8443/'
        self.assertIn(root, route_auth._plan(self.scan)['edge.example.com'])
        ledger.record(route_auth.SERVICE, [root], project=self.project.pk)
        self.assertNotIn(root, route_auth._plan(self.scan).get('edge.example.com', []))
        RouteAuth.objects.create(project=self.project, domain=self.domain, host='edge.example.com', url=root, path='/', auth_state='open', http_status=200)
        port_trim.settle()
        self.assertIn(8443, self.open(self.flooded))
        self.assertIn('edge.example.com:8443', self.targets())


class UpgradeTests(Fixture):
    def test_a_port_set_aside_from_older_rows_is_due_a_week_after_it_was_last_seen(self):
        seen = timezone.now().replace(microsecond=0) - timedelta(days=3)
        port, unseen = self.flooded.ports.filter(service_name='tcpwrapped')[:2]
        Port.objects.filter(pk=port.pk).update(last_seen=seen)
        Port.objects.filter(pk=unseen.pk).update(last_seen=None)
        port_trim.settle()
        port.refresh_from_db()
        unseen.refresh_from_db()
        self.assertEqual((port.state, port.extra), ('unproven', {'method': 'probed', 'asked': int(seen.timestamp())}))
        self.assertAlmostEqual(unseen.extra['asked'], timezone.now().timestamp(), delta=600)

    def test_a_migrate_itself_settles_the_stored_ports(self):
        """Through the real command, so that a settle that is no longer connected to it fails."""
        from django.core.management import call_command
        self.assertFalse(Port.objects.filter(state='unproven').exists())
        call_command('migrate', verbosity=0, interactive=False)
        self.assertEqual(self.flooded.ports.filter(state='unproven').count(), 498)

    def test_a_migrate_settles_the_stored_ports_and_a_rollback_does_not(self):
        settle_ports(apps.get_app_config('cveFeed'), plan=[(None, True)])
        self.assertFalse(Port.objects.filter(state='unproven').exists())
        settle_ports(apps.get_app_config('cveFeed'), plan=[])
        self.assertEqual(self.flooded.ports.filter(state='unproven').count(), 498)
        self.assertEqual(self.flooded.ports.filter(state='open').count(), 66)

    def test_the_cut_of_a_stored_list_keeps_proven_then_unasked_ports(self):
        ip, _ = self.host('cut.example.com', '192.0.2.80',
                          [wrapped(n) for n in range(1, 151)] + [quiet(n) for n in range(40001, 40051)] + [quiet(50009, banner='220')])
        port_trim.trim(apply=True)
        self.assertEqual(set(ip.ports.values_list('number', flat=True)), {50009, *range(40001, 40051), *range(1, 50)})

    def test_a_sweep_report_keeps_every_named_port_over_the_limit(self):
        ports = ''.join(f'<port protocol="tcp" portid="{n}"><state state="open"/><service name="http" product="nginx" method="probed"/></port>' for n in range(1, 131))
        report = ('<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><ports>' + ports
                  + '</ports></host><runstats><finished exit="success"/></runstats></nmaprun>')
        (host,) = dispatch.nmap_hosts(report, '192.0.2.10')
        self.assertEqual(len(host['ports']), 130)

    def test_target_counts_of_the_measured_inventory(self):
        """30 front ends of the measured shape: the ports a template pass was aimed at before the rule, right after the update, and once all were asked."""
        for n in range(1, 31):
            self.host(f'f{n}.example.com', f'192.0.2.{100 + n}', front_end())
        self.counted()
        before = Port.objects.filter(ports__address__in=[f'192.0.2.{100 + n}' for n in range(1, 31)]).exclude(number__in=(80, 443)).count()

        def aimed():
            return sum(t.startswith('f') and ':' in t for t in self.targets())
        port_trim.settle()
        after_update = aimed()
        Port.objects.filter(service_name__isnull=True, extra={}).update(extra={'asked': 1})
        port_trim.settle()
        self.assertEqual((before, after_update, aimed()), (30 * 562, 30 * 64, 0))


class SweepTests(LifeBase):
    def sweep(self, ip, ports):
        report = xml(ip.address, [(n, 'unknown') for n in ports])
        with mock.patch('cveFeed.fullscan._sentinel_sweep', return_value=dispatch.nmap_hosts(report, ip.address)):
            return fullscan.sweep_ip(ip, pipeline=lambda domain_id, names: None)

    def test_the_full_sweep_asks_the_known_ports_nobody_asked_and_no_port_twice(self):
        services = dict.fromkeys([*range(30101, 30171), 40001], 'http')
        ip, _ = self.discover('node.example.com', '192.0.2.71', {n: s for n, s in services.items() if n != 40001})
        self.net['192.0.2.71'] = services
        self.assertTrue(self.sweep(ip, services)['ok'])
        self.assertEqual([len(ports) for _address, ports in self.asked], [1, 20, 20])  # the new port, then the known ones in two batches
        self.sweep(ip, services)
        self.assertEqual([len(ports) for _address, ports in self.asked], [1, 20, 20, 20, 10])
        self.assertEqual(ip.ports.filter(product='http server').count(), 71)
        self.asked.clear()
        self.sweep(ip, services)
        self.assertEqual(self.asked, [])
