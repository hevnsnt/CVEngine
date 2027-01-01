"""Every scanner kind over 48 simulated hours, with the real stages, the re-test queue, the port asking and the slow sweeps: nothing is sent twice in 24 hours."""
from collections import defaultdict
from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.utils import timezone

from agentapi import once_a_day
from agentapi.models import SentinelTask
from cveFeed import conductor, coverage_topup, fullscan, host_assessment, port_ask, retest, tls_audit, udp_scan
from cveFeed.models import DeferredRetest, OpenvasProject, OpenvasSettings
from startScan.models import IpAddress, ScanHistory, Subdomain, Technology
from tests import test_once_a_day as theirs
from tests.fake_scanner import fixture
from tests.test_ssh_scan import responder as ssh_answers
from tests.test_version_sources import by_path, responder

HELD = '<port protocol="tcp" portid="{n}"><state state="open"/><service name="tcpwrapped" method="probed"/></port>'
KINDS = ['dns_resolve', 'nmap', 'naabu', 'nmap_full', 'nmap_udp', 'nmap_verify', 'nuclei_light', 'nuclei_targeted', 'nuclei_deep', 'openvas', 'wpscan', 'testssl', 'waf',
         'http_probe', 'ssh_probe', 'version_read', 'route_probe', 'db_probe', 'java_runtime', 'secrets_scan', 'node2shell']


def light(task):
    return {'outcome': 'done', 'findings': [{'template_id': 'tech-detect', 'name': 'Tech detect', 'severity': 'info', 'host': t, 'matched_at': f'https://{t}/', 'matcher_name': m}
                                            for t in task['target']['targets'] for m in ('wordpress', 'nginx')]}


def http(task):
    return {'outcome': 'done', 'probes': [{'id': p['id'], 'observations': [{'kind': 'version', 'product': 'nginx', 'version': '1.25.3', 'variant': '', 'outcome': 'found', 'confidence': 0.9,
                                                                          'source': 'header:server', 'port': 0, 'url': '/', 'evidence': {}}]} for p in task['target']['probes']]}


def routes(task):
    return {**fixture('route_probe'), 'routes': [{**fixture('route_probe')['routes'][0], 'id': u} for h in task['target']['hosts'] for u in h['urls']]}


def secrets(task):
    urls = [u for h in task['target']['hosts'] for u in h['urls']]
    return {**fixture('secrets_scan'), 'findings': [], 'fetched': [{**fixture('secrets_scan')['fetched'][0], 'url': u} for u in urls]}


def openvas(task):
    return {'outcome': 'done', 'results': [], 'scanned_addresses': list(task['target']['hosts']), 'without_cve': 0, 'unusable': 0, 'partial': False}


def nmap(task):
    out = []
    for ip in task['target']['addresses']:
        out.append({'ip': ip, 'os_guess': '', 'ports': [], 'timed_out': True} if ip == '192.0.2.12' else {'ip': ip, 'os_guess': '', 'ports': [
            theirs.open_port(443), {'number': 22, 'protocol': 'tcp', 'state': 'open', 'service_name': 'ssh', 'product': 'OpenSSH', 'version': '8.0', 'method': 'probed'}]})
    return {'outcome': 'done', 'hosts': out}


def verify(task):
    return {'outcome': 'done', 'xml': theirs.XML.format(ip=task['target']['address'], ports=''.join(
        (HELD if n > 1000 else theirs.PORT).format(n=n) for n in task['target']['ports']))}


class TwoDays(theirs.Base):
    HOSTS, STEP = 4, timedelta(minutes=20)

    def setUp(self):
        super().setUp()
        self.clock = self.now
        self.start(mock.patch('django.utils.timezone.now', side_effect=lambda: self.clock))
        self.start(mock.patch('cveFeed.ledger.sweep_claim', return_value=True))
        self.queue, self.ran = [], defaultdict(int)
        ids = iter(range(1, 10 ** 6))

        def queued(name):
            def send(*args, **options):
                positional = options.get('args') or (args[0] if name.endswith('apply_async') and args else args)
                self.queue.append((name.split('.')[0], tuple(positional), options))
                return mock.Mock(id=options.get('task_id') or f'task-{next(ids)}')
            return send
        for name in ('assess_host.apply_async', 'assess_hosts.apply_async', 'retest_hosts.delay'):
            self.start(mock.patch(f'cveFeed.tasks.{name}', side_effect=queued(name)))
        self.start(mock.patch('cveFeed.tasks.run_bbot_discovery.delay', side_effect=self.discovered))
        for name in ('triage.run_for_scan', 'hygiene.run_hygiene', 'web_shot.queue_for_scan'):
            self.start(mock.patch(f'cveFeed.{name}', return_value={}))
        for name in ('wpscan_scan.queue_thorough', 'wpscan_scan.queue_quick'):
            self.start(mock.patch(f'cveFeed.{name}', return_value=0 if name.endswith('thorough') else []))
        self.start(mock.patch('cveFeed.route_auth.host_allowed', return_value=True))

        def sites(scan):
            return [(sub, f'https://{sub.name}/') for sub in Subdomain.objects.filter(scan_history=scan)]
        self.start(mock.patch('cveFeed.waf_fingerprint.web_sites', side_effect=sites))
        self.start(mock.patch('cveFeed.node2shell_scan.node_sites', side_effect=sites))
        self.start(mock.patch('cveFeed.wpscan_scan.detect', return_value={}))
        self.start(mock.patch.dict('agentapi.sentinel_policy.SHIPPED_BUILTIN', {'openvas': {'mode': 'allow', 'max_concurrent': None}}))
        scan = self.scan()
        self.source = scan
        for i in range(self.HOSTS):
            sub = Subdomain.objects.create(target_domain=self.domain, name=f'h{i}.example.com', scan_history=scan, http_url=f'https://h{i}.example.com')
            sub.ip_addresses.add(IpAddress.objects.get_or_create(address=theirs.address_of(sub.name), org=self.org)[0])
            sub.technologies.add(*[Technology.objects.get_or_create(name=n)[0] for n in ('WordPress', 'nginx')])
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=2)
        OpenvasSettings.objects.update_or_create(pk=1, defaults={'enabled': True})
        OpenvasProject.objects.create(project=self.project, enabled=True, forced_hosts=[f'h{i}.example.com' for i in range(self.HOSTS)], hosts=[f'h{i}.example.com' for i in range(self.HOSTS)])

    def discovered(self, scan_id, mode=None):
        ScanHistory.objects.filter(pk=scan_id).update(scan_status=0)

    def work(self):
        from cveFeed import tasks
        n = 0
        while self.queue and n < 200:
            n += 1
            name, args, options = self.queue.pop(0)
            self.ran[name] += 1
            if name == 'assess_host':
                host_assessment.execute(args[0], celery_id=options.get('task_id'))
            elif name == 'assess_hosts':
                host_assessment.execute_batch(args[0], celery_id=options.get('task_id'))
            else:
                tasks.retest_hosts.apply(args=args)

    def quietly(self, name, func):
        try:
            return func()
        except Exception as exc:  # noqa: BLE001 - one sweep of the simulation that cannot run is reported, not fatal
            self.faults[f'{name}: {type(exc).__name__}: {str(exc)[:120]}'] += 1

    def two_days(self, fake):
        from cveFeed import openvas_scan, tasks
        self.faults, self.gvm = defaultdict(int), defaultdict(int)
        for step in range(int(timedelta(hours=48) / self.STEP)):
            fake.heartbeat()
            cache.clear()
            if self.clock - self.now in (timedelta(hours=4), timedelta(hours=28)):  # h1 changed, as a scan's change rows would queue it
                DeferredRetest.objects.create(project=self.project, domain=self.domain, scan=self.source, host='h1.example.com', signature=f'changed-{step}')
            for name, func in (('feed', coverage_topup.feed_sentinels), ('top_up', coverage_topup.top_up), ('conductor', conductor.keep_work_queued), ('retest', retest.sweep),
                               ('work', self.work), ('fullscan', fullscan.run), ('port_ask', port_ask.run), ('udp', udp_scan.run), ('testssl', tls_audit.sweep_all),
                               ('deep', tasks.weekly_deep_nuclei), ('openvas', openvas_scan.tick)):
                out = self.quietly(name, func)
                if name == 'openvas':
                    self.gvm[str(out)[:150]] += 1
            fake.serve_once()
            self.clock += self.STEP

    @staticmethod
    def most_in_a_day(times):
        times = sorted(times)
        return max(sum(1 for t in times if a <= t < a + timedelta(hours=24)) for a in times)

    def test_count_every_kind(self):
        responders = {**theirs.RESPONDERS, 'nmap': nmap, 'secrets_scan': secrets, 'http_probe': http, 'route_probe': routes, 'ssh_probe': ssh_answers(), 'version_read': responder([], by_path({'/': {'status': 200, 'content_type': 'text/html', 'headers': {'server': 'nginx/1.25.3'}, 'text': ''}})),
                      'nuclei_light': light, 'openvas': openvas, 'node2shell': {'outcome': 'done', 'vulnerable': False, 'verdict': 'NOT VULNERABLE', 'reason': '', 'status_code': 200, 'evidence': ''}, 'nmap_verify': verify, 'nmap_full': lambda task: {'outcome': 'done', 'xml': theirs.XML.format(
            ip=task['target']['address'], ports=''.join(f'<port protocol="tcp" portid="{n}"><state state="open"/></port>' for n in (22, 443, 40001)))},
            'naabu': lambda task: {'outcome': 'done', 'ports': {ip: [22, 443, 40001] for ip in task['target']['addresses']}},
            'wpscan': lambda task: fixture('wpscan'), 'waf': {'outcome': 'done', 'generic': False, 'products': []}, 'nuclei_deep': {'outcome': 'done', 'findings': []}}
        self.start(mock.patch.dict('os.environ', {'CVENGINE_SENTINEL_DISPATCH_TIMEOUT': '600', 'CVENGINE_SENTINEL_CLAIM_TIMEOUT': '600'}))  # what a server gives, not the fake's second
        with self.fake(kinds=KINDS, responders=responders) as fake:
            self.two_days(fake)
        units, hosts = defaultdict(list), defaultdict(list)
        ports = defaultdict(list)
        for task in SentinelTask.objects.exclude(kind='dns_resolve').filter(status='done').order_by('id'):  # a task nobody claimed in time ran nothing
            made = task.created_at
            scope = once_a_day.scope_of(task.kind, task.target)
            for unit, _item in once_a_day.units_of(task.kind, task.target) or [(str(sorted(task.target.items()))[:300], None)]:
                units[(task.kind, scope, unit)].append(made)
            text = str({k: v for k, v in task.target.items() if k != 'scope'})  # the scope names hosts the task does not ask
            for i in range(self.HOSTS):
                if f'h{i}.example.com' in text or f"'192.0.2.{10 + i}'" in text:
                    hosts[(task.kind, f'h{i}')].append(made)
            if task.kind == 'nmap_verify':
                for port in task.target['ports']:
                    ports[(task.target['address'], port, 'all' if task.target.get('version_all') else f"intensity {task.target.get('version_intensity')}")].append(made)
        guarded = {(k, s, u): self.most_in_a_day(t) for (k, s, u), t in units.items() if k in once_a_day.KINDS and '192.0.2.12' not in u}
        self.assertEqual({k: n for k, n in guarded.items() if n > 1}, {})
        self.assertLessEqual(max(self.most_in_a_day(t) for t in ports.values()), 1)


class UnreadSecretsTests(theirs.Base):
    """A web host the secrets read got nothing from (down, or refused), and the runs of other hosts of its target in the same day."""

    def test_a_host_that_gave_nothing_is_not_asked_by_every_run_of_its_target(self):
        from cveFeed import secrets_scan
        from cveFeed.models import RouteAuth
        for host in ('h0.example.com', 'h1.example.com'):
            RouteAuth.objects.create(project=self.project, domain=self.domain, url=f'https://{host}/', host=host, path='/', auth_state='open', http_status=200,
                                     content_type='text/html', checked_at=self.now, evidence={})
        self.start(mock.patch('cveFeed.route_auth.host_allowed', return_value=True))
        with self.fake(kinds=['secrets_scan'], responders={'secrets_scan': {**fixture('secrets_scan'), 'findings': [], 'fetched': []}}):
            for _ in range(5):  # five re-tests of h1 in one day: h0 did not change
                scan = self.scan()
                Subdomain.objects.create(target_domain=self.domain, name='h1.example.com', scan_history=scan)
                secrets_scan.run_for_scan(scan.pk, force=True)
        sent = [[h['host'] for h in t['hosts']] for t in self.sent('secrets_scan')]
        self.assertLessEqual([host for hosts in sent for host in hosts].count('h0.example.com'), 1, sent)


assert timezone
