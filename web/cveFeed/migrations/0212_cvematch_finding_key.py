"""The stable finding key of every CVE match (issue 1117, cveFeed.finding_key).

1. ``finding_key`` is added as a column with a database default of empty: no row is rewritten by the column itself.
2. The keys of the rows that have none are computed in SQL, in batches of 2,000 primary keys. Each batch is its own statement
   (the migration is not atomic), so a long backfill never holds one long transaction, and a run that stops part way is finished by
   the next ``migrate``: the batches only touch rows whose key is still empty, so a second run changes nothing (idempotent) and a
   run that stops part way starts where the keys stop (resumable). The SQL is the rule of cveFeed.finding_key as it stands here.
3. The index is built CONCURRENTLY after the keys are in, so the build reads the finished column.

Going back: the column and the index stay, the previous release ignores them, and the keys it does not write go stale only for
the rows it re-correlates (it writes no key). An interrupted index build leaves an invalid index: run
``DROP INDEX CONCURRENTLY IF EXISTS cvematch_finding_key_idx;`` and ``migrate`` again.
"""
from django.contrib.postgres.operations import AddIndexConcurrently
from django.db import migrations, models

BATCH = 2000  # primary keys per statement

# cveFeed.finding_key.cve_key, in SQL: 'v1|project|host|cve|cve_id|source|product', with the product reduced to letters and digits first
# (the order matters: the lower case of a symbol outside ASCII can be an ASCII letter, and the reduction removes it first).
BACKFILL_SQL = """
UPDATE "cveFeed_cvematch" AS m
SET finding_key = encode(sha256(convert_to(
        'v1|' || COALESCE(d.project_id::text, '') || '|' || lower(s.name) || '|cve|' || e.cve_id || '|' || m.source || '|'
        || lower(regexp_replace(m.matched_product, '[^a-zA-Z0-9]', '', 'g')), 'UTF8')), 'hex')
FROM "startScan_subdomain" AS s
LEFT JOIN "targetApp_domain" AS d ON d.id = s.target_domain_id, "cveFeed_cveentry" AS e
WHERE s.id = m.subdomain_id AND e.id = m.cve_entry_id
  AND m.id > %s AND m.id <= %s AND m.finding_key = ''
"""


def backfill_keys(apps, schema_editor):
    """Fill the empty keys, batch by batch, by primary key. Returns nothing; a rerun finds no empty key and writes nothing."""
    with schema_editor.connection.cursor() as cursor:
        cursor.execute('SELECT COALESCE(MIN(id), 1), COALESCE(MAX(id), 0) FROM "cveFeed_cvematch"')
        low, high = cursor.fetchone()
        start = low - 1
        while start < high:
            end = start + BATCH
            cursor.execute(BACKFILL_SQL, [start, end])
            start = end


class Migration(migrations.Migration):
    """The finding key of every CVE match: one column, a batched backfill of the rows that have none, and an index on it."""

    atomic = False  # the backfill commits batch by batch, and the index is built CONCURRENTLY

    dependencies = [('cveFeed', '0211_generatedtemplate_input_hash')]

    operations = [
        migrations.AddField(
            model_name='cvematch',
            name='finding_key',
            field=models.CharField(blank=True, db_default='', default='', max_length=64),
        ),
        migrations.RunPython(backfill_keys, migrations.RunPython.noop, elidable=False),
        AddIndexConcurrently(
            model_name='cvematch',
            index=models.Index(fields=['finding_key'], name='cvematch_finding_key_idx'),
        ),
    ]
