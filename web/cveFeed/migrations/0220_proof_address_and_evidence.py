from django.db import migrations, models

from cvengine import migration_locks


class Migration(migrations.Migration):
    """The address a check confirmed a CVE match on, and whether an AI-written check is known to show the flaw (cveFeed.proof). Two columns, no data: the
    update step ``recheck_installed_version_hits`` fills the second one. ``db_default``: old code still inserting rows during an update."""

    dependencies = [
        ('cveFeed', '0219_aiusage_project_index'),
    ]

    operations = [
        migration_locks.take(exclusive=['cveFeed_cvematch', 'cveFeed_generatedtemplate']),
        migrations.AddField(
            model_name='cvematch',
            name='template_address',
            field=models.CharField(blank=True, db_default='', default='', max_length=64),
        ),
        migrations.AddField(
            model_name='generatedtemplate',
            name='shows_flaw',
            field=models.BooleanField(blank=True, null=True),
        ),
    ]
