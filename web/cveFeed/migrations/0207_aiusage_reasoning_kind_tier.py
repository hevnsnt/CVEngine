from django.db import migrations, models


class Migration(migrations.Migration):
    """AIUsage records the reasoning tokens of a call, the finding kind of a triage call and the service tier the provider billed. Added with
    database defaults, so the ledger table is not rewritten and an older process that inserts without them still works."""

    dependencies = [
        ('cveFeed', '0206_connected_sources'),
    ]

    operations = [
        migrations.AddField(model_name='aiusage', name='reasoning_tokens', field=models.PositiveIntegerField(blank=True, null=True)),
        migrations.AddField(model_name='aiusage', name='finding_kind',
                            field=models.CharField(blank=True, db_default='', default='', max_length=16)),
        migrations.AddField(model_name='aiusage', name='service_tier',
                            field=models.CharField(blank=True, db_default='', default='', max_length=16)),
    ]
