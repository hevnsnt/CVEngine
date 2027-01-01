"""The index the per project AI numbers read (cveFeed.ai_outcomes): ``AIUsage`` by project and time.

Built CONCURRENTLY, so recording a call is never blocked, and alone in its migration: a concurrent build cannot run inside a transaction, and
nothing else here could be left half done. An interrupted build leaves an invalid index behind. ``migrate`` run again drops that one and builds
it anew; an index that is already there and valid is kept.
"""
from django.db import migrations, models

NAME = 'aiusage_project_time_idx'


def build(apps, schema_editor):
    with schema_editor.connection.cursor() as cursor:
        cursor.execute('SELECT i.indisvalid FROM pg_index i WHERE i.indexrelid = to_regclass(%s)', [f'"{NAME}"'])
        found = cursor.fetchone()
        if found is not None and not found[0]:
            cursor.execute(f'DROP INDEX CONCURRENTLY IF EXISTS "{NAME}"')
        cursor.execute(f'CREATE INDEX CONCURRENTLY IF NOT EXISTS "{NAME}" ON "cveFeed_aiusage" ("project_id", "started_at")')


def drop(apps, schema_editor):
    with schema_editor.connection.cursor() as cursor:
        cursor.execute(f'DROP INDEX CONCURRENTLY IF EXISTS "{NAME}"')


class Migration(migrations.Migration):
    atomic = False  # the index is built CONCURRENTLY

    dependencies = [('cveFeed', '0218_precond_question')]

    operations = [
        migrations.SeparateDatabaseAndState(
            database_operations=[migrations.RunPython(build, drop)],
            state_operations=[migrations.AddIndex(model_name='aiusage', index=models.Index(fields=['project', 'started_at'], name=NAME))],
        ),
    ]
