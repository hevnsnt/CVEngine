"""Reviewer, third pass, question 4: port_trim.settle on committed rows, with the planner statistics a server can have. Measures, and prints query plans."""
import threading
import time

from django.db import connection
from django.test import TransactionTestCase
from django.utils import timezone

from cveFeed import port_flood, port_trim
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import IpAddress, Port, ScanHistory, Subdomain
from targetApp.models import Domain

FRONTS, SILENT, NORMAL = 530, 562, 2000
LIMIT_MS = 90000


def other(*statements):
    """Run the statements on a connection of their own."""
    out = []

    def go():
        from django.db import connection as mine
        try:
            with mine.cursor() as cursor:
                for sql in statements:
                    cursor.execute(sql)
            out.append('ok')
        except Exception as exc:  # noqa: BLE001
            out.append(repr(exc))
        finally:
            mine.close()
    thread = threading.Thread(target=go)
    thread.start()
    thread.join()
    return out[0]


class Load(TransactionTestCase):
    TABLES = [m._meta.db_table for m in (Port, IpAddress.ports.through, IpAddress)]

    def sql(self, text, args=None):
        with connection.cursor() as cursor:
            cursor.execute(text, args)
            return cursor.fetchall() if cursor.description else None

    def base(self):
        now = timezone.now()
        org = Org.objects.create(name='S', slug='s')
        project = Project.objects.create(name='S', slug='s', insert_date=now, org=org)
        domain = Domain.objects.create(name='example.com', project=project, insert_date=now)
        engine = EngineType.objects.create(engine_name='s', yaml_configuration='x', default_engine=True)
        scan = ScanHistory.objects.create(domain=domain, scan_type=engine, start_scan_date=now, scan_status=2, tasks=[], results_dir='x')
        for table in self.TABLES:
            self.sql(f'ALTER TABLE "{table}" SET (autovacuum_enabled = false)')
        self.org, self.domain, self.scan = org, domain, scan

    def fill(self, fronts=FRONTS, normal=NORMAL):
        """``fronts`` addresses of 2 services and 562 asked, silent ports, and ``normal`` ones of 5 ports. Copied from one template row in the database."""
        ips = IpAddress.objects.bulk_create([IpAddress(address=f'10.{n // 65536}.{n // 256 % 256}.{n % 256}', org=self.org) for n in range(fronts + normal)])
        subs = Subdomain.objects.bulk_create([Subdomain(name=f'h{n}.example.com', target_domain=self.domain, scan_history=self.scan) for n in range(fronts + normal)])
        link = Subdomain.ip_addresses.through
        link.objects.bulk_create([link(subdomain_id=s.pk, ipaddress_id=i.pk) for s, i in zip(subs, ips)])
        port, through = self.TABLES[0], self.TABLES[1]
        seed = Port(number=1, protocol='tcp', state='open', service_name='tcpwrapped', last_seen=timezone.now(), extra={'method': 'probed', 'asked': 1, 'cpes': [], 'ostype': ''})
        seed.save()
        columns = [f.column for f in Port._meta.concrete_fields if f.column not in ('id', 'number', 'ip_address_id')]
        names = ', '.join(f'"{c}"' for c in columns)
        def copy(first, last, low, high):
            self.sql(f'INSERT INTO "{port}" (number, ip_address_id, {names}) SELECT n, i, ' + ', '.join(f's."{c}"' for c in columns)
                     + f' FROM "{port}" s, generate_series(%s, %s) i, generate_series(%s, %s) n WHERE s.id = %s', [first, last, low, high, seed.pk])
        first = min(i.pk for i in ips)
        copy(first, first + fronts - 1, 1000, 999 + SILENT)
        copy(first, first + fronts - 1, 80, 81)
        copy(first + fronts, first + fronts + normal - 1, 20, 24)
        self.sql(f'UPDATE "{port}" SET product = %s WHERE number < 1000 AND id <> %s', ['nginx', seed.pk])
        self.sql(f'INSERT INTO "{through}" (ipaddress_id, port_id) SELECT ip_address_id, id FROM "{port}" WHERE ip_address_id IS NOT NULL')

    def stats(self):
        return self.sql('SELECT relname, relpages, reltuples::bigint FROM pg_class WHERE relname = ANY(%s) ORDER BY 1', [self.TABLES])

    def plans(self):
        """The plan of the reads settle makes, as the planner would run them now (not run)."""
        from startScan.models import LISTENING_STATES, TCP_PROTOCOLS
        out, ids = [], list(IpAddress.objects.order_by('pk').values_list('pk', flat=True)[:50])
        through = IpAddress.ports.through
        from django.db.models import Count, Q
        rows = (through.objects.filter(port__state__in=LISTENING_STATES, port__protocol__in=TCP_PROTOCOLS, port__banner='', port__product='')
                .order_by().values('ipaddress_id').annotate(n=Count('port_id'), aside=Count('port_id', filter=Q(port__state='unproven'))).filter(Q(n__gte=25) | Q(aside__gt=0)))
        out.append(('candidates', rows.explain()))
        links = through.objects.filter(ipaddress_id__in=ids).values_list('ipaddress_id', 'port_id')
        out.append(('links of 50 addresses', links.explain()))
        pks = sorted(pk for _i, pk in links)[:port_flood.READ_CHUNK]
        out.append((f'{len(pks)} ports by key', '\n'.join(line[:160] for line in Port.objects.filter(pk__in=pks, state__in=LISTENING_STATES, protocol__in=TCP_PROTOCOLS).explain().splitlines())))
        return out

    def timed(self, what, **kw):
        slow = []

        def watch(execute, sql, params, many, context):
            began = time.monotonic()
            try:
                return execute(sql, params, many, context)
            finally:
                took = time.monotonic() - began
                if took > 1:
                    slow.append((round(took, 1), sql[:260]))
        self.sql('SET statement_timeout = %s', [LIMIT_MS])
        began, result = time.monotonic(), None
        try:
            with connection.execute_wrapper(watch):
                result = port_trim.settle(**kw)
        except Exception as exc:  # noqa: BLE001 - the measurement
            result = repr(exc)[:200]
        took = time.monotonic() - began
        self.sql('SET statement_timeout = 0')
        print(f'\nREVIEW3 {what}: {took:.1f} s, {result}\n  stats {self.stats()}\n  statements over 1 s: {slow}', flush=True)
        return took

    def show(self, what):
        for name, plan in self.plans():
            print(f'\nREVIEW3 plan [{what}] {name}:\n{plan}', flush=True)

    def reset(self):
        self.sql(f'UPDATE "{self.TABLES[0]}" SET state = %s WHERE state = %s', ['open', 'unproven'])

    def test_a_right_statistics(self):
        self.base()
        self.fill()
        print('\nREVIEW3 ports', Port.objects.count())
        other(*[f'VACUUM ANALYZE "{t}"' for t in self.TABLES])
        self.show('analyzed')
        self.timed('analyzed, first settle')
        self.timed('analyzed, second settle (nothing to change)')
        other(*[f'ANALYZE "{t}"' for t in self.TABLES])
        self.timed('analyzed again after the first, daily settle')

    def test_b_never_analyzed(self):
        self.base()
        self.fill()
        self.show('never analyzed')
        self.timed('never analyzed')

    def test_c_analyzed_while_the_import_was_not_committed(self):
        from django.db import transaction
        self.base()
        with transaction.atomic():
            self.fill()
            print('\nREVIEW3 other', other(*[f'ANALYZE "{t}"' for t in self.TABLES]))
        self.show('analyzed during an open import')
        self.timed('analyzed during an open import')

    def test_d_analyzed_when_small_then_grown(self):
        self.base()
        self.fill(1, 5)
        other(*[f'ANALYZE "{t}"' for t in self.TABLES])
        self.org_offset = IpAddress.objects.count()
        IpAddress.objects.all().delete()
        Port.objects.all().delete()
        Subdomain.objects.all().delete()
        self.fill()
        self.show('analyzed small')
        self.timed('analyzed small, then grown')

    def test_e_analyze_runs_all_the_time_while_it_settles(self):
        self.base()
        self.fill()
        other(*[f'VACUUM ANALYZE "{t}"' for t in self.TABLES])
        stop, rounds = threading.Event(), []

        def go():
            from django.db import connection as mine
            with mine.cursor() as cursor:
                while not stop.is_set():
                    for table in self.TABLES:
                        cursor.execute(f'ANALYZE "{table}"')
                    rounds.append(1)
            mine.close()
        thread = threading.Thread(target=go)
        thread.start()
        try:
            self.timed('ANALYZE from another connection all the time')
        finally:
            stop.set()
            thread.join()
        print('REVIEW3 rounds of ANALYZE', len(rounds))


class Bad(Load):
    """The stalled state again, smaller (150 front ends), and what would end the stall."""

    def bad(self):
        from django.db import transaction
        self.base()
        with transaction.atomic():
            self.fill(150, 500)
            other(*[f'ANALYZE "{t}"' for t in self.TABLES])

    def served_plan(self):
        from startScan.models import OPEN_PORT_STATES
        names = [f'h{n}.example.com' for n in range(50)]
        return Subdomain._base_manager.filter(target_domain__project=self.domain.project_id, name__in=names, ip_addresses__ports__state__in=OPEN_PORT_STATES).values_list(
            'name', 'ip_addresses__ports__number').distinct().explain()

    def test_f_as_it_is(self):
        self.bad()
        print('\nREVIEW3 plan [bad] served:\n' + self.served_plan())
        self.timed('150 front ends, bad statistics')

    def test_g_without_nested_loops(self):
        self.bad()
        self.sql('SET enable_nestloop = off')
        print('\nREVIEW3 plan [bad, no nested loops] served:\n' + self.served_plan())
        self.timed('150 front ends, bad statistics, enable_nestloop off')
        self.sql('RESET enable_nestloop')

    def test_h_analyzed_first(self):
        self.bad()
        began = time.monotonic()
        self.sql('ANALYZE ' + ', '.join(f'"{t}"' for t in self.TABLES))
        print(f'\nREVIEW3 ANALYZE took {time.monotonic() - began:.2f} s')
        print('\nREVIEW3 plan [right] served:\n' + self.served_plan())
        self.timed('150 front ends, ANALYZE run first')


for _name in [n for n in dir(Load) if n.startswith('test_')]:
    setattr(Bad, _name, None)
