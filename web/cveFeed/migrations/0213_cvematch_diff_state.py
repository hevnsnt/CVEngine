"""The diff state of each CVE match against the previous scan of its host (issue 1117, cveFeed.finding_diff).

1. ``diff_state`` (database default empty) and ``resolved_in_host`` (nullable) are added: metadata only, no row is rewritten.
2. The index on ``resolved_in_host`` is built CONCURRENTLY, outside a transaction, so the build takes no lock that stops the scans.
Nothing is backfilled: a copy written before this release has no state until its host is scanned again. Going back leaves the columns and
the index as they are; the previous release ignores them.
"""
from django.contrib.postgres.operations import AddIndexConcurrently
from django.db import migrations, models


class Migration(migrations.Migration):
    """The diff state columns of the CVE matches and the index of the resolved marks."""

    atomic = False  # the index is built CONCURRENTLY

    dependencies = [('cveFeed', '0212_cvematch_finding_key')]

    operations = [
        migrations.AddField(
            model_name='cvematch',
            name='diff_state',
            field=models.CharField(blank=True, db_default='', default='', max_length=12),
        ),
        migrations.AddField(
            model_name='cvematch',
            name='resolved_in_host',
            field=models.PositiveBigIntegerField(blank=True, db_index=False, null=True),
        ),
        AddIndexConcurrently(
            model_name='cvematch',
            index=models.Index(fields=['resolved_in_host'], name='cvematch_resolved_host_idx'),
        ),
    ]
