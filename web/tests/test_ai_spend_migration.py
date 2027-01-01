"""Migrations cveFeed 0217 to 0219 (what an AI call was for, decisions, the precondition question): no rewrite of a filled table, and an interrupted run is
finished by running ``migrate`` again."""
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TransactionTestCase

BEFORE, SPEND, WORDS, INDEX = (('cveFeed', name) for name in ('0216_weekly_nvd_crosscheck', '0217_ai_spend', '0218_precond_question', '0219_aiusage_project_index'))
NAME = 'aiusage_project_time_idx'
ROWS = 20_000


def one(sql):
    with connection.cursor() as cursor:
        cursor.execute(sql)
        return cursor.fetchone() if cursor.description else None


def valid():
    found = one(f"SELECT i.indisvalid FROM pg_index i WHERE i.indexrelid = to_regclass('\"{NAME}\"')")
    return found[0] if found else None


class SpendMigrationTests(TransactionTestCase):
    def tearDown(self):
        executor = MigrationExecutor(connection)
        if SPEND not in executor.loader.applied_migrations:  # a failed test left part of it: put the tables back as they were
            one(f'DROP INDEX IF EXISTS {NAME}')
            one('ALTER TABLE "cveFeed_aiusage" DROP COLUMN IF EXISTS project_id')
            one('ALTER TABLE "cveFeed_cvedetection" DROP COLUMN IF EXISTS precond_asked_at')
            one('DROP TABLE IF EXISTS "cveFeed_findingdecision"')
        executor = MigrationExecutor(connection)
        executor.migrate(executor.loader.graph.leaf_nodes())

    def to(self, target):
        MigrationExecutor(connection).migrate([target])

    def test_no_rewrite_on_a_filled_table(self):
        self.to(BEFORE)
        one(f"""INSERT INTO "cveFeed_aiusage" (provider, model, actual_model, stage, status, error_category, input_tokens, output_tokens, started_at)
                SELECT 'anthropic', 'm', '', 'finding_review', 'succeeded', '', 1, 1, now() - i * interval '1 second' FROM generate_series(1, {ROWS}) i""")
        node = one("SELECT pg_relation_filenode('\"cveFeed_aiusage\"')")
        self.to(INDEX)
        self.assertEqual(node, one("SELECT pg_relation_filenode('\"cveFeed_aiusage\"')"))
        self.assertTrue(valid())

    def test_the_columns_run_again_after_an_interruption(self):
        """Each statement of the migration in turn is the last one before the process stops."""
        steps = len(MigrationExecutor(connection).loader.get_migration(*SPEND).operations)
        for stop in range(1, steps):
            with self.subTest(stop=stop):
                self.to(BEFORE)
                executor = MigrationExecutor(connection)
                migration = executor.loader.get_migration(*SPEND)
                state = executor.loader.project_state([BEFORE])
                try:
                    with connection.schema_editor(atomic=migration.atomic) as editor:
                        for operation in migration.operations[:stop]:
                            after = state.clone()
                            operation.state_forwards('cveFeed', after)
                            operation.database_forwards('cveFeed', editor, state, after)
                            state = after
                        raise KeyboardInterrupt
                except KeyboardInterrupt:
                    pass
                self.to(SPEND)

    def test_an_index_build_that_was_interrupted_is_built_again_and_a_finished_one_is_kept(self):
        self.to(WORDS)
        one(f'CREATE INDEX "{NAME}" ON "cveFeed_aiusage" ("project_id", "started_at")')
        one(f"UPDATE pg_index SET indisvalid = false WHERE indexrelid = to_regclass('\"{NAME}\"')")  # what a stopped CONCURRENTLY build leaves behind
        self.assertIs(valid(), False)
        self.to(INDEX)
        self.assertIs(valid(), True)
        self.to(WORDS)
        self.assertIsNone(valid())  # backwards takes it away
        one(f'CREATE INDEX "{NAME}" ON "cveFeed_aiusage" ("project_id", "started_at")')  # built, but the run stopped before it was recorded
        self.to(INDEX)
        self.assertIs(valid(), True)
