"""Locks a migration needs, taken without holding up the server.

``ALTER TABLE`` waits for every query that reads the table, and every later query waits behind it: with one long report running, adding a column stopped the
whole table until the report was over. ``take`` asks for the locks for a moment, lets go when it does not get them, and asks again a little later, so the queries of the
server run in between. Put it first in an atomic migration: the locks are then held until its transaction ends, which is short, because no row is rewritten.
"""
import logging
import time

from django.db import migrations, transaction
from django.db.utils import OperationalError

logger = logging.getLogger(__name__)

WAIT_MS = 2000   # one try: the longest a query of the server can be held up behind the migration
PAUSE = 3        # seconds between two tries
TRIES = 200      # about 15 minutes, then the migration fails with nothing changed, and ``migrate`` run again starts it over


def _lock(schema_editor, exclusive, shared):
    quote = schema_editor.quote_name
    with transaction.atomic(schema_editor.connection.alias), schema_editor.connection.cursor() as cursor:
        cursor.execute("SELECT set_config('lock_timeout', %s, true)", [f'{WAIT_MS}ms'])
        # the tables other rows point at first, then the ones that change: the same order in every migration
        for tables, mode in ((shared, 'SHARE ROW EXCLUSIVE'), (exclusive, 'ACCESS EXCLUSIVE')):
            if tables:
                cursor.execute(f'LOCK TABLE {", ".join(map(quote, sorted(tables)))} IN {mode} MODE')
        cursor.execute("SELECT set_config('lock_timeout', '0', true)")


def take(exclusive=(), shared=()):
    """The operation: ``exclusive`` are the tables the migration alters, ``shared`` the ones a new foreign key points at (they are still read meanwhile)."""
    def run(apps, schema_editor):
        for attempt in range(1, TRIES + 1):
            try:
                return _lock(schema_editor, exclusive, shared)
            except OperationalError as exc:
                if (getattr(exc.__cause__, 'sqlstate', None) or getattr(exc.__cause__, 'pgcode', None)) != '55P03' or attempt == TRIES:  # 55P03: lock_not_available
                    raise
                if attempt % 10 == 1:
                    logger.warning('migration: %s in use by a long query, asking again every %s seconds', ', '.join(sorted({*exclusive, *shared})), PAUSE)
                time.sleep(PAUSE)
    return migrations.RunPython(run, run)
