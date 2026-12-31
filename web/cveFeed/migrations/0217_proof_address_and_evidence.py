from django.db import migrations, models


class Migration(migrations.Migration):
    """The address a check confirmed a CVE match on, and whether an AI-written check is known to show the flaw (cveFeed.proof). Two columns, no data: the
    update step ``recheck_installed_version_hits`` fills the second one. ``db_default``: old code still inserting rows during an update."""

    dependencies = [
        ('cveFeed', '0216_weekly_nvd_crosscheck'),
    ]

    operations = [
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
