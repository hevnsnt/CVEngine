"""Second review: the six migrations of the combined branch on filled tables: rewrite or not, time, locks, a second try, old code still writing, and back."""
import time

from django.core.management import call_command
from django.db import connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.db.migrations.loader import MigrationLoader
from django.test import TransactionTestCase
from django.utils import timezone

from agentapi.models import SentinelTask
from cveFeed.models import CVEDetection, CVEEntry, CVEMatch, GeneratedTemplate
from dashboard.models import Org, Project
from startScan.models import Port
from tests.test_reviewer_queue_scale import copies

BEFORE = [('agentapi', '0027_sentineltask_autovacuum'), ('startScan', '0038_vulnerability_nuclei_fields'), ('cveFeed', '0216_weekly_nvd_crosscheck')]
STEPS = [('agentapi', '0028_scanner_work'), ('startScan', '0039_port_product_idx'), ('startScan', '0040_vulnerability_not_seen'), ('cveFeed', '0217_ai_spend'), ('cveFeed', '0218_precond_question'),
         ('cveFeed', '0219_aiusage_project_index'), ('cveFeed', '0220_proof_address_and_evidence'),
         ('cveFeed', '0221_probe_address'), ('cveFeed', '0222_findings_already_off_the_page')]
TABLES = ('cveFeed_aiusage', 'cveFeed_cvedetection', 'cveFeed_cvematch', 'cveFeed_generatedtemplate', 'startScan_port', 'agentapi_sentineltask', 'dashboard_project')
N = 300_000


def sql(text, *args):
    with connection.cursor() as cursor:
        cursor.execute(text, args or None)
        return cursor.fetchall() if cursor.description else None


def nodes():
    return {t: sql(f"SELECT pg_relation_filenode('\"{t}\"')")[0][0] for t in TABLES}


class CombinedMigrationTests(TransactionTestCase):
    def tearDown(self):
        executor = MigrationExecutor(connection)
        executor.migrate(executor.loader.graph.leaf_nodes())

    def back(self):
        MigrationExecutor(connection).migrate(BEFORE)

    def forward(self, target):
        MigrationExecutor(connection).migrate([target])

    def test_the_graph_has_one_leaf_per_app_and_nothing_is_missing(self):
        loader = MigrationLoader(connection)
        self.assertEqual(loader.detect_conflicts(), {})
        leaves = {}
        for app, name in loader.graph.leaf_nodes():
            leaves.setdefault(app, []).append(name)
        self.assertEqual([a for a, names in leaves.items() if len(names) > 1], [])
        self.assertEqual([leaves[a] for a in ('agentapi', 'startScan', 'cveFeed')], [['0028_scanner_work'], ['0040_vulnerability_not_seen'], ['0222_findings_already_off_the_page']])
        call_command('makemigrations', check=True, dry_run=True, verbosity=1)

    def fill(self):
        now = timezone.now()
        cve = CVEEntry.objects.create(cve_id='CVE-2098-0', cvss=5.0, published_at=now, affected=[])
        cves = copies(CVEEntry, cve, N, cve_id="'CVE-2098-' || i")
        match = CVEMatch.objects.create(cve_entry=cve, source='tech', matched_product='p', matched_version='1', confidence=0.5, evidence={'source': 'tech'})
        copies(CVEMatch, match, N, cve_entry_id=f'{min(cves)} + i - 1', finding_key="''")
        detection = CVEDetection.objects.create(cve_entry=cve, source='rules', strategy={'summary': 's' * 200})
        copies(CVEDetection, detection, N // 3, cve_entry_id=f'{min(cves)} + i - 1')
        port = Port.objects.create(number=443, service_name='https', product='nginx', state='open', protocol='tcp')
        copies(Port, port, N, number='1 + i % 65000', product="CASE WHEN i % 10 = 0 THEN 'product ' || (i % 500) ELSE '' END")
        project = Project.objects.create(name='M', slug='rs2-m', insert_date=now, org=Org.objects.create(name='M', slug='rs2-m'))
        task = SentinelTask.objects.create(kind='nmap', status='done', project=project)
        copies(SentinelTask, task, N // 3)
        sql(f"""INSERT INTO "cveFeed_aiusage" (provider, model, actual_model, stage, status, error_category, input_tokens, output_tokens, started_at)
                SELECT 'anthropic', 'm', '', 'finding_review', 'succeeded', '', 1, 1, now() - i * interval '1 second' FROM generate_series(1, {N}) i""")
        return cves

    def test_time_locks_and_rewrites_on_filled_tables(self):
        self.fill()
        self.back()
        for t in TABLES:
            sql(f'VACUUM ANALYZE "{t}"')
        before = nodes()
        for step in STEPS:
            atomic = MigrationLoader(connection).get_migration(*step).atomic
            locks = '(built concurrently: SHARE UPDATE EXCLUSIVE)'
            if atomic:
                with transaction.atomic():
                    self.forward(step)
                    locks = sql("""SELECT c.relname, string_agg(DISTINCT l.mode, ',') FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
                                   WHERE l.pid = pg_backend_pid() AND c.relkind = 'r' AND c.relname NOT LIKE 'pg_%%'
                                   AND l.mode IN ('AccessExclusiveLock', 'ExclusiveLock', 'ShareRowExclusiveLock', 'ShareLock') GROUP BY 1 ORDER BY 1""".replace('%%', '%'))
                    transaction.set_rollback(True)
            started = time.monotonic()
            self.forward(step)
            print(f'RS2-MIG {step[0]} {step[1]}: {time.monotonic() - started:.2f}s, locks {locks}', flush=True)
        after = nodes()
        self.assertEqual({t for t in TABLES if before[t] != after[t]}, set())
        for step in reversed([*BEFORE]):
            started = time.monotonic()
            MigrationExecutor(connection).migrate([step])
            print(f'RS2-MIG back to {step[0]} {step[1]}: {time.monotonic() - started:.2f}s', flush=True)

    def test_old_code_still_writes_after_the_new_schema(self):
        """The columns the version before names in its INSERTs, on the new schema: each new column must fill itself."""
        self.back()
        old = {t: [r[0] for r in sql("SELECT column_name FROM information_schema.columns WHERE table_name = %s AND column_name <> 'id'", t)] for t in TABLES}
        MigrationExecutor(connection).migrate(STEPS)
        for table in TABLES:
            rows = sql("SELECT column_name, is_nullable, column_default FROM information_schema.columns WHERE table_name = %s", table)
            bad = [c for c, null, default in rows if c not in old[table] and c != 'id' and null == 'NO' and default is None]
            self.assertEqual(bad, [], table)

    def test_each_step_runs_again_after_it_was_cut_short(self):
        self.back()
        # 0217, 0218, 0220 and 0028: one transaction each. Cut short, nothing is left; the second try is a first one
        for step in STEPS:
            migration = MigrationLoader(connection).get_migration(*step)
            if migration.atomic:
                with self.assertRaises(RuntimeError), transaction.atomic():
                    self.forward(step)
                    raise RuntimeError('the server stopped')
            elif step[0] == 'startScan':
                sql('CREATE INDEX port_product_idx ON "startScan_port" (product) WHERE NOT (product = \'\')')
                sql("UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'port_product_idx'::regclass")
            else:
                sql('CREATE INDEX aiusage_project_time_idx ON "cveFeed_aiusage" (project_id, started_at)')
                sql("UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'aiusage_project_time_idx'::regclass")
            self.forward(step)
        for name in ('port_product_idx', 'aiusage_project_time_idx'):
            self.assertEqual(sql('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(%s)', name), [(True,)], name)

    def test_the_0217_a_test_server_ran_before_the_split_moves_on(self):
        """A server that ran an early 0217 of the stream (columns, table and index in one migration) has the index already: 0219 keeps it."""
        self.back()
        self.forward(('cveFeed', '0218_precond_question'))
        sql('CREATE INDEX aiusage_project_time_idx ON "cveFeed_aiusage" (project_id, started_at)')
        self.forward(('cveFeed', '0220_proof_address_and_evidence'))

    def test_going_back_keeps_the_rows_of_the_old_tables(self):
        cve = CVEEntry.objects.create(cve_id='CVE-2098-1', cvss=5.0, published_at=timezone.now(), affected=[])
        GeneratedTemplate.objects.create(cve_entry=cve, template_id='x', yaml='id: x')
        CVEMatch.objects.create(cve_entry=cve, source='tech', matched_product='p', matched_version='1', confidence=0.5, evidence={}, template_address='192.0.2.1')
        self.back()
        MigrationExecutor(connection).migrate(STEPS)
        self.assertEqual((CVEMatch.objects.get().template_address, GeneratedTemplate.objects.get().shows_flaw), ('', None))
