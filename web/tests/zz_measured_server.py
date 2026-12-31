"""Second review: a project of the measured shape (PLAN.md), for the upgrade run and the first day of the AI. No test in here."""
from datetime import timedelta

from django.db import connection
from django.test import TestCase
from django.utils import timezone

from cveFeed import fp_rules, match_policy, triage
from cveFeed.correlation import UNVERSIONED_CONFIDENCE, UNVERSIONED_SOURCE
from cveFeed.finding_key import cve_key
from cveFeed.models import CVEDetection, CVEEntry, CVEMatch, GeneratedTemplate, HostState, HygieneFinding, Triage, TriageVerdict
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import IpAddress, Port, ScanHistory, Subdomain
from targetApp.models import Domain

HOSTS, FLOODED, VERSIONED, NAMED, PLAIN = 1676, 30, 54, 342, 1306   # hosts; front ends; ports with a version, with a product alone, with neither
IN_RANGE, KEV_IN_RANGE, NO_VERSION, KEV_NO_VERSION, PENDING = 2505, 74, 805, 155, 2993
DRAFTS, INVALID, MISSED = 105, 32, 300
RANGE = [{'product': 'nginx', 'vendor': 'nginx', 'ranges': [{'introduced': '1.0.0', 'fixed': '1.26.0'}]}]


class Shape(TestCase):
    SCALE = 1.0

    def n(self, full):
        return max(1, round(full * self.SCALE))

    def setUp(self):
        now = timezone.now()
        self.org = Org.objects.create(name='Shape', slug='shape')
        self.project = Project.objects.create(name='Shape', slug='shape', org=self.org, insert_date=now)
        self.domain = Domain.objects.create(name='example.com', project=self.project, insert_date=now)
        engine = EngineType.objects.create(engine_name='shape', yaml_configuration='x', default_engine=True)
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=now - timedelta(days=1), scan_status=2, tasks=[], results_dir='x')
        self.hosts()
        self.cves()
        self.matches()
        self.rest()
        self.analyze()

    @staticmethod
    def analyze():
        with connection.cursor() as cursor:
            cursor.execute('ANALYZE')

    def hosts(self):
        total, flooded = self.n(HOSTS), self.n(FLOODED)
        self.subs = Subdomain.objects.bulk_create([Subdomain(name=f'h{i}.example.com', target_domain=self.domain, scan_history=self.scan, discovered_date=timezone.now())
                                                   for i in range(total)], batch_size=1000)
        ips = IpAddress.objects.bulk_create([IpAddress(address=f'198.{18 + i // 62500}.{i // 250 % 250}.{i % 250 + 1}', org=self.org) for i in range(total)], batch_size=1000)
        Subdomain.ip_addresses.through.objects.bulk_create([Subdomain.ip_addresses.through(subdomain=s, ipaddress=i) for s, i in zip(self.subs, ips, strict=True)], batch_size=2000)
        ports, owner = [], []

        def add(i, **kw):
            ports.append(Port(**{'state': 'open', 'protocol': 'tcp', 'ip_address': ips[i], **kw}))
            owner.append(ips[i])
        for i in range(flooded):
            add(i, number=443, service_name='https', extra={'method': 'probed', 'tunnel': 'ssl'})
            for number in range(10000, 10500):
                add(i, number=number, service_name='tcpwrapped', extra={'method': 'probed'})
            for number in range(20000, 20030):
                add(i, number=number, service_name='')
        self.versioned = range(flooded, flooded + self.n(VERSIONED))
        self.named = range(self.versioned.stop, self.versioned.stop + self.n(NAMED))
        for i in self.versioned:
            add(i, number=443, service_name='https', product='nginx', version=f'1.{10 + i % 15}.{i % 7}', cpe='cpe:/a:nginx:nginx', extra={'method': 'probed'})
        for i in self.named:
            add(i, number=443, service_name='https', product='nginx', cpe='cpe:/a:nginx:nginx', extra={'method': 'probed'})
        for j in range(self.n(PLAIN)):
            i = flooded + j % (total - flooded)
            add(i, number=8000 + j // (total - flooded), service_name='https' if j % 2 else 'http', extra={'method': 'table'})
        rows = Port.objects.bulk_create(ports, batch_size=2000)
        IpAddress.ports.through.objects.bulk_create([IpAddress.ports.through(ipaddress=ip, port=port) for ip, port in zip(owner, rows, strict=True)], batch_size=5000)
        from cveFeed import changes
        full = Subdomain.objects.prefetch_related('ip_addresses__ports', 'technologies').in_bulk([s.pk for s in self.subs])
        states = [(s.name, changes.host_state(full[s.pk])) for s in self.subs]
        HostState.objects.bulk_create([HostState(project=self.project, domain=self.domain, host=name, state=state, fingerprint=changes.fingerprint(state), scan=self.scan)
                                       for name, state in states], batch_size=1000)

    def cves(self):
        now = timezone.now()

        def cve(i, **kw):
            return CVEEntry(**{'cve_id': f'CVE-2097-{10000 + i}', 'cvss': 7.0 + (i % 25) / 10, 'kev': False, 'affected': RANGE, 'published_at': now - timedelta(days=30 + i),
                               'title': f'nginx flaw {i}', 'original_description': f'A remote attacker sends a request number {i} and reads files outside the root of nginx.', **kw})
        self.kev = CVEEntry.objects.bulk_create([cve(i, kev=True) for i in range(6)])
        self.other = CVEEntry.objects.bulk_create([cve(100 + i, exploit_db=i % 12 == 0) for i in range(60)])
        self.catalogue = CVEEntry.objects.bulk_create([cve(1000 + i, title=f'other product flaw {i}', affected=[{'product': f'product {i}', 'ranges': [{'fixed': '2.0'}]}],
                                                           kev=i % 20 == 0) for i in range(self.n(4000))], batch_size=1000)

    def match_row(self, i, cve, version, in_range, **kw):
        sub = self.subs[i]
        evidence = {'source': 'port', 'ip': f'198.{18 + i // 62500}.{i // 250 % 250}.{i % 250 + 1}', 'port': 443, 'range': {'introduced': '1.0.0', 'fixed': '1.26.0'}}
        if kw.get('source') == UNVERSIONED_SOURCE:
            evidence = {'source': 'port', 'ip': evidence['ip'], 'port': 443, 'seen_as': 'nginx', 'seen_source': 'port', 'raw_version': '', match_policy.UNVERSIONED_FLAG: True,
                        match_policy.PATCH_FLAG: True, 'note': 'seen without a version'}
        return CVEMatch(**{'cve_entry': cve, 'subdomain': sub, 'scan_history': self.scan, 'matched_product': 'nginx', 'matched_version': version, 'version_in_range': in_range,
                           'source': 'port', 'confidence': 0.8, 'evidence': evidence,
                           'finding_key': cve_key(self.project.pk, sub.name, cve.cve_id, kw.get('source', 'port'), 'nginx'), **kw})

    def matches(self):
        rows = []

        def spread(hosts, cves, count, version, in_range, **kw):
            pairs = [(i, c) for c in cves for i in hosts]
            for i, c in pairs[:count]:
                rows.append(self.match_row(i, c, version(i), in_range, **kw))

        def stated(i):
            return f'1.{10 + i % 15}.{i % 7}'
        spread(self.versioned, self.kev, self.n(KEV_IN_RANGE), stated, True)
        spread(self.versioned, self.other[:48], self.n(IN_RANGE - KEV_IN_RANGE), stated, True)
        # the policy closes a plain match with no version at the first look; what stays open is the row the correlation adds for a KEV or critical CVE
        # (correlation._unversioned_rows), so that is what the measured no-version matches are
        likely = {'source': UNVERSIONED_SOURCE, 'confidence': UNVERSIONED_CONFIDENCE}
        spread(self.named, self.kev, self.n(KEV_NO_VERSION), lambda i: '', None, **likely)
        spread(self.named, self.other[:8], self.n(NO_VERSION - KEV_NO_VERSION), lambda i: '', None, **likely)
        spread(self.versioned, self.other[48:], self.n(MISSED), stated, True, template_result='no_match', template_id='CVE-x', remediation_status='false_positive',
               remediation_note=fp_rules.PREFIX[fp_rules.NOT_REPRODUCED] + ' An older release closed it.')
        CVEMatch.objects.bulk_create(rows, batch_size=2000)

    def rest(self):
        found = list(CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain').order_by('pk'))
        for start in range(0, len(found), 500):
            triage.track(triage.with_cves(found[start:start + 500]))
        ids = list(Triage.objects.filter(match__remediation_status='open').order_by('match__cve_entry__kev', 'pk').values_list('pk', flat=True))
        done = ids[self.n(PENDING):]
        for row in Triage.objects.filter(pk__in=done):
            verdict = TriageVerdict.objects.filter(kind=row.kind, signature=row.signature).first() or TriageVerdict.objects.create(
                kind=row.kind, signature=row.signature, classification='needs_validation', reason='r', model='m')
            Triage.objects.filter(pk=row.pk).update(status='triaged', verdict=verdict, classification='needs_validation', reason='r')
        for i in range(self.n(FLOODED)):
            HygieneFinding.objects.create(domain=self.domain, host=self.subs[i].name, check_name='cleartext_telnet', severity=1, title='t', evidence={'port': 10023, 'ports': [10023]})
        CVEDetection.objects.bulk_create([CVEDetection(cve_entry=c, source='rules', strategy={'summary': 's'}, rules_at=timezone.now()) for c in (*self.kev, *self.other, *self.catalogue)],
                                         batch_size=1000)
        for j in range(self.n(DRAFTS + INVALID)):
            GeneratedTemplate.objects.create(cve_entry=(*self.kev, *self.other)[j % 66], template_id=f'gen-{j}', yaml=f'id: gen-{j}\ninfo:\n  name: x\n  severity: info\n',
                                             status='draft' if j < self.n(DRAFTS) else 'invalid', validation_output='' if j < self.n(DRAFTS) else 'static check: redirects')
