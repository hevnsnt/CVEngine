from django.db import migrations, models

from cvengine import migration_locks


class Migration(migrations.Migration):
    """Which upstream file a draft was made from. Two columns with a database default, no data."""

    dependencies = [('cveFeed', '0225_decision_read_tries')]

    operations = [
        migration_locks.take(exclusive=['cveFeed_generatedtemplate']),
        migrations.AddField(model_name='generatedtemplate', name='upstream_path', field=models.CharField(blank=True, db_default='', default='', max_length=300)),
        migrations.AddField(model_name='generatedtemplate', name='upstream_sha256', field=models.CharField(blank=True, db_default='', default='', max_length=64)),
    ]
