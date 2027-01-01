from django.db import migrations, models

from cvengine import migration_locks


class Migration(migrations.Migration):
    """A read a decision asked for counts its tries, and the last read of a host is found by its name. The table is new in 0223 and small."""

    dependencies = [('cveFeed', '0224_template_validation_on')]

    operations = [
        migration_locks.take(exclusive=['cveFeed_cvedecisionread']),
        migrations.AddField(model_name='cvedecisionread', name='tries', field=models.PositiveSmallIntegerField(db_default=0, default=0)),
        migrations.AddField(model_name='cvedecisionread', name='not_before', field=models.DateTimeField(blank=True, null=True)),
        migrations.AddIndex(model_name='cvedecisionread', index=models.Index(fields=['host', 'done_at'], name='cvedecisionread_host_idx')),
    ]
