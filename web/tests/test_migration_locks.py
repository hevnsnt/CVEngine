"""A migration that needs a table for itself does not hold up the server behind a long query (``cvengine.migration_locks``)."""
import secrets
import threading
import time
from unittest import mock

from django.db import connection, transaction
from django.db.utils import OperationalError
from django.test import SimpleTestCase, TransactionTestCase

from cvengine import migration_locks

TABLE = 'cveFeed_cvedetection'


class Reader(threading.Thread):
    """Another connection that reads the table and keeps its transaction open until it is told to end (a long report)."""

    def __init__(self):
        super().__init__(daemon=True)
        self.reads, self.end = threading.Event(), threading.Event()

    def run(self):
        try:
            with transaction.atomic(), connection.cursor() as cursor:
                cursor.execute(f'SELECT count(*) FROM "{TABLE}"')
                self.reads.set()
                self.end.wait(30)
        finally:
            connection.close()


def one_read(took):
    began = time.monotonic()
    try:
        with connection.cursor() as cursor:
            cursor.execute(f'SELECT count(*) FROM "{TABLE}"')
        took.append(time.monotonic() - began)
    finally:
        connection.close()


class LockTests(TransactionTestCase):
    def migrate(self, tables=(TABLE,)):
        with connection.schema_editor(atomic=True) as editor:
            migration_locks.take(exclusive=tables).code(None, editor)
            with connection.cursor() as cursor:
                cursor.execute("SELECT mode FROM pg_locks WHERE pid = pg_backend_pid() AND relation = %s::regclass AND granted", [f'"{TABLE}"'])
                modes = {mode for (mode,) in cursor.fetchall()}
                cursor.execute('SHOW lock_timeout')
                return modes, cursor.fetchone()[0]

    def test_the_locks_are_held_until_the_migration_ends_and_the_timeout_is_back(self):
        modes, timeout = self.migrate()
        self.assertIn('AccessExclusiveLock', modes)
        self.assertEqual(timeout, '0')

    def test_a_query_of_the_server_waits_for_one_try_only_and_the_migration_gets_its_turn(self):
        long = Reader()
        long.start()
        self.assertTrue(long.reads.wait(10))
        took, readers = [], []
        with mock.patch.multiple(migration_locks, WAIT_MS=300, PAUSE=.3, TRIES=100):
            def server():
                time.sleep(.1)
                for _ in range(4):
                    readers.append(threading.Thread(target=one_read, args=(took,)))
                    readers[-1].start()
                    time.sleep(.25)
                self.done_before = len(took)
                long.end.set()
            other = threading.Thread(target=server)
            other.start()
            modes, _timeout = self.migrate()
            other.join()
        for reader in readers:
            reader.join()
        self.assertIn('AccessExclusiveLock', modes)
        self.assertGreater(self.done_before, 0)  # the server went on reading while the long query was still running
        self.assertEqual(len(took), 4)
        self.assertLess(max(took), 2)

    def test_it_gives_up_with_nothing_changed(self):
        long = Reader()
        long.start()
        self.assertTrue(long.reads.wait(10))
        try:
            with mock.patch.multiple(migration_locks, WAIT_MS=50, PAUSE=.01, TRIES=3), self.assertRaises(OperationalError):
                self.migrate()
        finally:
            long.end.set()
            long.join()

    def test_another_error_is_not_tried_again(self):
        with mock.patch.object(migration_locks.time, 'sleep') as slept, self.assertRaises(Exception):
            self.migrate(tables=('no_such_table',))
        slept.assert_not_called()

    def test_a_role_that_owns_the_tables_and_is_no_superuser_may_take_the_locks(self):
        """``migrate`` runs as the owner role (``cvengine.db_roles``), which is not a superuser on every install."""
        role, exclusive, shared = (f'locks_{name}_{secrets.token_hex(4)}' for name in ('role', 'a', 'b'))
        with connection.schema_editor(atomic=True) as editor, connection.cursor() as cursor:
            cursor.execute(f'CREATE ROLE {role} NOLOGIN NOSUPERUSER')
            for table in (exclusive, shared):
                cursor.execute(f'CREATE TABLE {table} (id int)')
                cursor.execute(f'ALTER TABLE {table} OWNER TO {role}')
            cursor.execute(f'SET LOCAL ROLE {role}')
            migration_locks.take(exclusive=[exclusive], shared=[shared]).code(None, editor)
            cursor.execute("SELECT current_user, current_setting('is_superuser')")
            self.assertEqual(cursor.fetchone(), (role, 'off'))
            cursor.execute('SELECT relation::regclass::text, mode FROM pg_locks WHERE pid = pg_backend_pid() AND relation = ANY(%s::regclass[]) AND granted', [[exclusive, shared]])
            held = set(cursor.fetchall())
            transaction.set_rollback(True)  # the role and the tables go with it
        self.assertLessEqual({(exclusive, 'AccessExclusiveLock'), (shared, 'ShareRowExclusiveLock')}, held)


class NewMigrationTests(SimpleTestCase):
    def test_every_new_migration_that_alters_a_table_takes_its_locks_first(self):
        import importlib
        for name in ('cveFeed.migrations.0217_ai_spend', 'cveFeed.migrations.0218_precond_question', 'cveFeed.migrations.0220_proof_address_and_evidence',
                     'cveFeed.migrations.0221_probe_address',
                     'agentapi.migrations.0028_scanner_work'):
            migration = importlib.import_module(name).Migration
            self.assertTrue(migration.atomic, name)
            self.assertIn('migration_locks', migration.operations[0].code.__module__, name)
