"""Moving a whole project to another organization (Administration, Projects: cveFeed.project_move, POST /cve/api/admin/projects/<id>/move).

Every row of the project follows it and nothing of it stays keyed to the old organization; another project of the old organization is untouched;
access changes exactly as tenancy says (organization members lose or gain it, project members keep it); a name the new organization already uses
is refused with a plain sentence; a failure part way rolls everything back; the move is in the audit log of both organizations; and a large
project moves in a bounded number of statements that read a number of rows linear in its size, even when the planner's statistics are stale.
"""
import json
import time
from unittest import mock

from django.contrib.auth.models import User
from django.db import DatabaseError, connection, transaction
from django.test import RequestFactory
from django.test.utils import CaptureQueriesContext

from cveFeed import admin_api, project_move
from cveFeed.models import ExcludedAddress, HostExclusion
from dashboard.models import AuditLog, Org, OrgMembership, Project
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, SubScan, Vulnerability
from targetApp.models import Domain
from tenancy import roles
from tests.test_bounded_delete import Fixture, snapshot

# The tables a move may write: the rows that carry the organization (and the address rows' ports and links), the exclusions it copies, and the
# audit log. Every other table must be exactly as it was.
WRITES = {'dashboard.Project', 'targetApp.Domain', 'startScan.IpAddress', 'startScan.Port', 'startScan.IpAddress_ports',
          'startScan.Subdomain_ip_addresses', 'startScan.IpAddress_ip_subscan_ids', 'cveFeed.HostExclusion', 'cveFeed.ExcludedAddress',
          'dashboard.AuditLog'}


def whole_database():
    rows = snapshot()
    for model in (AuditLog, HostExclusion):  # left out of the shared snapshot; compared here too
        fields = [f.attname for f in model._meta.concrete_fields]
        rows[model._meta.label] = sorted(repr(r) for r in model._base_manager.order_by().values_list(*fields))
    return rows


class Base(Fixture):
    def setUp(self):
        super().setUp()
        self.root = User.objects.create_superuser('root', password='x')
        self.target, self.a1_scans = self.fill(self.a1, 'one.test')
        self.other, _ = self.fill(self.a2, 'two.test')
        self.fill(self.b1, 'three.test')

    def call(self, project, actor=None, **body):
        request = RequestFactory().post('/x', data=json.dumps(body), content_type='application/json')
        request.user = actor or self.root
        with self.captureOnCommitCallbacks(execute=True):
            response = admin_api.dispatch(request, f'projects/{project.pk}/move')
        return response.status_code, json.loads(response.content)

    def move(self, project=None, org=None, actor=None, **body):
        return self.call(project or self.a1, actor, org_id=(org or self.org_b).pk, confirm=True, **body)

    def hosts(self, project):
        return Subdomain._base_manager.filter(target_domain__project=project)

    def address(self, sub, address, ports=(), org=None):
        ip = IpAddress.objects.get_or_create(address=address, org=org or sub.target_domain.org)[0]
        sub.ip_addresses.add(ip)
        for number in ports:
            port = Port.objects.get_or_create(ip_address=ip, number=number, protocol='tcp', defaults={'service_name': f's{number}'})[0]
            ip.ports.add(port)
        return ip


class MoveTests(Base):
    def setUp(self):
        super().setUp()
        a1 = list(self.hosts(self.a1).order_by('pk'))
        a2 = list(self.hosts(self.a2).order_by('pk'))
        b1 = list(self.hosts(self.b1).order_by('pk'))
        self.only = self.address(a1[0], '192.0.2.1', ports=(22, 443))  # only the moved project uses it
        self.shared = self.address(a1[1], '192.0.2.2', ports=(80,))  # a host of A2 points at the same row
        a2[0].ip_addresses.add(self.shared)
        self.twin_old = self.address(a1[2], '192.0.2.3', ports=(25, 587))  # B already has a row of this address
        self.twin_new = self.address(b1[0], '192.0.2.3', ports=(25,))
        sub = SubScan.objects.create(scan_history=self.a1_scans[0], subdomain=a1[0], start_scan_date=self.a1_scans[0].start_scan_date, status=2)
        self.only.ip_subscan_ids.add(sub)
        self.shared.ip_subscan_ids.add(sub)

    def test_everything_follows_the_project_and_nothing_else_changes(self):
        before = whole_database()
        status, out = self.move()
        self.assertEqual(status, 200, out)
        self.assertEqual((out['moved'], out['org_name'], out['from_org_name']), (True, 'B', 'A'))
        after = whole_database()
        changed = sorted(label for label in set(before) | set(after) if before.get(label) != after.get(label))
        self.assertTrue(set(changed) <= WRITES, changed)  # hosts, scans, findings, notes, schedules, reports, tokens...: rows keyed by the project, untouched
        for label in set(before) - WRITES:
            self.assertEqual(after[label], before[label], label)
        self.a1.refresh_from_db()
        self.assertEqual(self.a1.org_id, self.org_b.pk)
        self.assertEqual(set(Domain._base_manager.filter(project=self.a1).values_list('org_id', flat=True)), {self.org_b.pk})
        # nothing of the project still points at a row of the old organization
        linked = IpAddress._base_manager.filter(ip_addresses__in=self.hosts(self.a1))
        self.assertEqual(set(linked.values_list('org_id', flat=True)), {self.org_b.pk})
        self.assertFalse(IpAddress._base_manager.filter(org=self.org_a, ip_subscan_ids__scan_history__domain__project=self.a1).exists())
        # the address only it used moved as it was, ports and all
        self.only.refresh_from_db()
        self.assertEqual(self.only.org_id, self.org_b.pk)
        self.assertEqual(sorted(self.only.ports.values_list('number', flat=True)), [22, 443])
        # the shared address stays with A2 in A; the moved hosts got their own copy in B, with its ports
        self.shared.refresh_from_db()
        self.assertEqual(self.shared.org_id, self.org_a.pk)
        self.assertTrue(self.shared.ip_addresses.filter(target_domain__project=self.a2).exists())
        self.assertFalse(self.shared.ip_addresses.filter(target_domain__project=self.a1).exists())
        copy = IpAddress._base_manager.get(org=self.org_b, address='192.0.2.2')
        self.assertEqual(list(copy.ports.values_list('number', flat=True)), [80])
        self.assertTrue(copy.ip_subscan_ids.exists())
        # an address B already had is reused: the ports it lacked are added, and the old row (only this project's) is gone
        self.assertFalse(IpAddress._base_manager.filter(pk=self.twin_old.pk).exists())
        self.assertFalse(Port._base_manager.filter(ip_address_id=self.twin_old.pk).exists())
        self.assertEqual(sorted(self.twin_new.ports.values_list('number', flat=True)), [25, 587])
        self.assertEqual(IpAddress._base_manager.filter(org=self.org_b, address='192.0.2.3').count(), 1)
        # the other project of the old organization is untouched
        self.a2.refresh_from_db()
        self.assertEqual(self.a2.org_id, self.org_a.pk)
        self.assertEqual(set(Domain._base_manager.filter(project=self.a2).values_list('org_id', flat=True)), {self.org_a.pk})
        connection.check_constraints()

    def test_the_audit_log_of_both_organizations_says_who_moved_what_from_where_to_where_and_when(self):
        self.move()
        rows = list(AuditLog.objects.filter(action='project.move').order_by('org_id'))
        self.assertEqual([r.org_id for r in rows], sorted([self.org_a.pk, self.org_b.pk]))
        for row in rows:
            self.assertEqual((row.actor_id, row.actor_name, row.target), (self.root.pk, 'root', 'A1'))
            self.assertEqual((row.detail['from_org'], row.detail['to_org'], row.detail['project_id']), ('A', 'B', self.a1.pk))
            self.assertIsNotNone(row.created_at)

    def test_a_preview_changes_nothing_and_only_confirm_true_moves(self):
        before = whole_database()
        status, out = self.call(self.a1, org_id=self.org_b.pk)
        self.assertEqual(status, 200)
        self.assertTrue(out['preview'])
        status, out = self.call(self.a1, org_id=self.org_b.pk, confirm='yes')
        self.assertTrue(out['preview'])
        self.assertEqual(whole_database(), before)

    def test_a_failure_part_way_rolls_everything_back_with_a_plain_sentence(self):
        before = whole_database()
        real = project_move._move_ips

        def then_fail(*args):
            real(*args)  # the address rows were rewritten; then the database refuses
            raise DatabaseError('canceling statement due to statement timeout')
        with mock.patch.object(project_move, '_move_ips', side_effect=then_fail), self.assertLogs('cveFeed.project_move', 'ERROR'):
            status, out = self.move()
        self.assertEqual(status, 500)
        self.assertEqual(out['error'], 'The move could not be finished, and nothing was changed. Try again; if it fails again, the server log says why.')
        self.assertEqual(whole_database(), before)


class AccessTests(Base):
    def test_the_sentence_counts_who_loses_and_gains_access_and_the_move_does_exactly_that(self):
        both = User.objects.create_user('both', password='x')
        OrgMembership.objects.create(user=both, org=self.org_a, role='user')
        OrgMembership.objects.create(user=both, org=self.org_b, role='user')
        gone = User.objects.create_user('gone', password='x', is_active=False)
        OrgMembership.objects.create(user=gone, org=self.org_a, role='user')
        status, out = self.call(self.a1, org_id=self.org_b.pk)
        self.assertEqual(status, 200)
        # admin, member and auditor of A lose it; pu keeps it (a role on the project); outsider (B) gains it; both and the App Admin see it anyway
        self.assertEqual((out['lose'], out['gain'], out['keep']), (3, 1, 1))
        self.assertEqual(out['sentence'], '3 people in A lose access, 1 person in B gains it.')
        for user in (self.admin, self.member, self.auditor):
            self.assertIn(self.a1.pk, roles.allowed_project_ids(user))
        self.assertNotIn(self.a1.pk, roles.allowed_project_ids(self.outsider))
        self.move()
        for user in (self.admin, self.member, self.auditor):
            self.assertNotIn(self.a1.pk, roles.allowed_project_ids(user), user.username)
            self.assertIn(self.a2.pk, roles.allowed_project_ids(user), user.username)
        for user in (self.outsider, self.proj_user, both):
            self.assertIn(self.a1.pk, roles.allowed_project_ids(user), user.username)
        self.a1.refresh_from_db()
        self.assertEqual(roles.effective_role(self.outsider, self.a1), 'admin')  # gained with their role in B

    def test_only_an_admin_of_both_organizations_may_move_and_a_stranger_gets_the_same_404_as_a_missing_project(self):
        before = whole_database()
        self.assertEqual(self.move(actor=self.admin), (404, {'error': 'organization not found'}))  # admin of A only
        self.assertEqual(self.move(actor=self.outsider), (404, {'error': 'project not found'}))  # admin of B only
        for user in (self.member, self.auditor, self.proj_user):
            status, _ = self.move(actor=user)
            self.assertEqual(status, 403)
        self.assertEqual(whole_database(), before)
        OrgMembership.objects.create(user=self.admin, org=self.org_b, role='admin')
        status, out = self.move(actor=self.admin)
        self.assertEqual((status, out['org_name']), (200, 'B'))

    def test_the_admin_list_shows_the_new_organization(self):
        self.move()
        listed = {p['name']: p['org_name'] for p in admin_api.projects_list(None, self.root)['results']}
        self.assertEqual(listed['A1'], 'B')


class RefusalTests(Base):
    def test_a_project_name_the_new_organization_has_is_refused_with_an_offer_to_rename(self):
        Project.objects.create(name='a1', slug='b-a1', insert_date=self.a1.insert_date, org=self.org_b)
        before = whole_database()
        status, out = self.move()
        self.assertEqual((status, out), (409, {'error': 'B already has a project named A1. Give this project another name to move it there.',
                                               'name_taken': True}))
        self.assertEqual(whole_database(), before)
        status, out = self.move(name='A1 West')
        self.assertEqual((status, out['name']), (200, 'A1 West'))
        self.a1.refresh_from_db()
        self.assertEqual((self.a1.name, self.a1.slug, self.a1.org_id), ('A1 West', 'a1', self.org_b.pk))
        self.assertEqual(AuditLog.objects.filter(action='project.move').first().detail['renamed_from'], 'A1')

    def test_a_target_the_new_organization_already_tracks_is_refused_and_nothing_changes(self):
        Domain.objects.create(name='one.test', project=self.b1, insert_date=self.a1.insert_date)
        before = whole_database()
        status, out = self.move()
        self.assertEqual(status, 409)
        self.assertEqual(out['error'], 'B already tracks the target one.test in its project B1. Remove it from one of the two projects, then move again.')
        self.assertEqual(whole_database(), before)

    def test_the_same_organization_and_one_being_deleted_are_refused(self):
        self.assertEqual(self.move(org=self.org_a), (400, {'error': 'A1 is already in A.'}))
        Org.objects.filter(pk=self.org_b.pk).update(deleting_at=self.a1.insert_date)
        self.assertEqual(self.move()[0], 409)


class SideEffectTests(Base):
    def test_queued_and_running_scans_are_stopped_once_the_move_commits(self):
        ScanHistory.objects.filter(pk=self.a1_scans[1].pk).update(scan_status=1)
        status, out = self.call(self.a1, org_id=self.org_b.pk)
        self.assertEqual(out['scans_stopped'], 1)
        self.assertIn('1 scan of it that is queued or running is stopped.', out['notes'])
        with mock.patch('cvengine.resources.request_abort'):
            self.move()
        self.assertEqual(ScanHistory.objects.get(pk=self.a1_scans[1].pk).scan_status, 3)

    def test_the_old_organizations_exclusions_that_cover_the_project_are_copied_and_the_rest_stay_behind(self):
        HostExclusion.objects.create(org=self.org_a, host='gone.one.test')
        HostExclusion.objects.create(org=self.org_a, host='test', include_subdomains=True)  # the whole domain the target sits under
        HostExclusion.objects.create(org=self.org_a, host='gone.two.test')  # A2's
        sub = self.hosts(self.a1).first()
        self.address(sub, '192.0.2.9')
        ExcludedAddress.objects.create(org=self.org_a, cidr='192.0.2.0/24')
        ExcludedAddress.objects.create(org=self.org_a, cidr='198.51.100.0/24')
        status, out = self.call(self.a1, org_id=self.org_b.pk)
        self.assertIn('3 never scan entries of A that cover its hosts are copied to B.', out['notes'])
        self.move()
        self.assertEqual(sorted(HostExclusion.objects.filter(org=self.org_b).values_list('host', 'include_subdomains')),
                         [('gone.one.test', False), ('test', True)])
        self.assertEqual(list(ExcludedAddress.objects.filter(org=self.org_b).values_list('cidr', flat=True)), ['192.0.2.0/24'])
        self.assertEqual(HostExclusion.objects.filter(org=self.org_a).count(), 3)  # the old organization keeps its own
        self.assertEqual(ExcludedAddress.objects.filter(org=self.org_a).count(), 2)


class LargeBase(Base):
    def grow(self, hosts):
        scan = self.a1_scans[0]
        subs = Subdomain.objects.bulk_create([Subdomain(target_domain=self.target, scan_history=scan, name=f'h{i}.one.test') for i in range(hosts)])
        Vulnerability.objects.bulk_create([Vulnerability(name='F', severity=2, subdomain=s, target_domain=self.target, scan_history=scan,
                                                         http_url=f'https://{s.name}/{n}') for s in subs for n in range(3)])
        ips = IpAddress.objects.bulk_create([IpAddress(org=self.org_a, address=f'10.{i // 250}.{i % 250}.1') for i in range(hosts)])
        link = Subdomain.ip_addresses.through
        link.objects.bulk_create([link(subdomain_id=s.pk, ipaddress_id=ip.pk) for s, ip in zip(subs, ips)])
        a2_host = self.hosts(self.a2).first()
        link.objects.bulk_create([link(subdomain_id=a2_host.pk, ipaddress_id=ip.pk) for ip in ips[: hosts // 2]])  # half are shared with A2
        twins = IpAddress.objects.bulk_create([IpAddress(org=self.org_b, address=ip.address) for ip in ips[hosts // 2: hosts // 2 + hosts // 4]])
        ports = Port.objects.bulk_create([Port(ip_address=ip, number=443, protocol='tcp') for ip in ips])
        IpAddress.ports.through.objects.bulk_create([IpAddress.ports.through(ipaddress_id=ip.pk, port_id=p.pk) for ip, p in zip(ips, ports)])
        return twins

    def statements(self):
        """``(statements, seconds, rows read, response, SQL)`` of one move."""
        read = rows_read()
        with CaptureQueriesContext(connection) as ctx:
            started = time.monotonic()
            status, out = self.move()
        took = time.monotonic() - started
        self.assertEqual(status, 200, out)
        return len(ctx.captured_queries), took, rows_read() - read, out, [q['sql'] for q in ctx.captured_queries]


class LargeProjectTests(LargeBase):

    def test_thousands_of_findings_move_in_a_bounded_number_of_statements(self):
        self.grow(1200)  # 3,600 findings and 1,200 addresses: 600 shared (copied), 300 already in B (merged), 300 only its own (moved)
        self.assertGreater(Vulnerability._base_manager.filter(target_domain__project=self.a1).count(), 3000)
        count, took, read, out, _sql = self.statements()
        self.assertEqual((out['moved'], out['copied'], out['merged']), (300, 600, 300))
        self.assertLess(count, 120, 'statements grow with batches of 500 addresses, never with hosts or findings')
        self.assertLess(read, ROWS_PER_HOST * 1200, 'rows read grow with the hosts, not with their square')
        self.assertLess(took, 60)
        self.assertEqual(set(IpAddress._base_manager.filter(ip_addresses__in=self.hosts(self.a1)).values_list('org_id', flat=True)), {self.org_b.pk})
        self.assertEqual(Port._base_manager.filter(ip_address__org=self.org_b, ip_address__address__startswith='10.').count(), 1200)

    def test_the_statement_count_does_not_grow_with_findings(self):
        self.grow(40)
        Vulnerability.objects.bulk_create([Vulnerability(name='G', severity=1, target_domain=self.target, scan_history=self.a1_scans[0],
                                                         http_url=f'https://one.test/{n}') for n in range(2000)])
        small, _, _, _, _ = self.statements()
        self.assertLess(small, 60)


# Rows a move may read per host of the project: about 15 when the planner's statistics are current or stale (each table read once by its keys,
# plus one read per batch of 500 addresses); a plan whose cost grows with the square of the links reads millions for 1,200 hosts.
ROWS_PER_HOST = 100
HOST_TABLES = ('startScan_ipaddress', 'startScan_subdomain', 'startScan_subdomain_ip_addresses', 'startScan_port', 'startScan_ipaddress_ports',
               'startScan_ipaddress_ip_subscan_ids', 'startScan_subscan', 'startScan_scanhistory', 'targetApp_domain')


def rows_read():
    """Rows this transaction has read so far, over every table (sequential and index reads): the same on any machine, unlike a time."""
    with connection.cursor() as cursor:
        cursor.execute('SELECT coalesce(sum(seq_tup_read + coalesce(idx_tup_fetch, 0)), 0) FROM pg_stat_xact_user_tables')
        return int(cursor.fetchone()[0])


class StaleStatisticsTests(LargeBase):
    """The CI stall and the risk on a real server: a project loaded in bulk before autovacuum analyzes the new rows. The planner then
    takes the host tables for nearly empty, and a join or correlated subquery over them becomes nested loops whose cost grows with the square
    of the project's links (30 minutes on a CI runner for 1,200 hosts; far past the statement timeout for a project with tens of thousands of
    host rows). The statistics are set to that state on purpose here, so the test does not depend on which tests ran before it."""

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()  # the rows are rolled back; the statistics this class wrote are not, so they are taken again from what is left
        with connection.cursor() as cursor:
            for table in HOST_TABLES:
                cursor.execute(f'VACUUM ANALYZE "{table}"')

    def stale(self, hosts):
        """Statistics taken while the tables held only dead rows of an earlier load, then the real load on top of them."""
        class Undo(Exception):
            pass
        try:
            with transaction.atomic():
                self.grow(hosts)
                raise Undo
        except Undo:
            pass
        with connection.cursor() as cursor:
            for table in HOST_TABLES:
                cursor.execute(f'ANALYZE "{table}"')
        self.grow(hosts)

    def test_a_large_move_reads_rows_linear_in_its_size_when_the_statistics_are_stale(self):
        self.stale(1200)
        count, took, read, out, sql = self.statements()
        self.assertEqual((out['moved'], out['copied'], out['merged']), (300, 600, 300))
        self.assertLess(count, 120)
        self.assertLess(read, ROWS_PER_HOST * 1200, 'rows read grow with the hosts, not with their square')
        self.assertLess(took, 60)
        self.assertEqual(set(IpAddress._base_manager.filter(ip_addresses__in=self.hosts(self.a1)).values_list('org_id', flat=True)), {self.org_b.pk})

    def test_no_statement_of_a_move_joins_the_host_tables(self):
        """Each statement over a host table reads that one table by a list of keys, so its plan cannot turn into nested loops."""
        self.grow(40)
        _count, _took, _read, _out, sql = self.statements()
        host = [q for q in sql if any(f'"{t}"' in q for t in HOST_TABLES)]
        self.assertTrue(host)
        for q in host:
            self.assertNotIn(' JOIN ', q)
            self.assertNotIn('EXISTS', q)
            self.assertLessEqual(q.count('SELECT'), 1, q)
