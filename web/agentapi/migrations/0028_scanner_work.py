import django.db.models.deletion
import django.db.models.functions.datetime
import django.utils.timezone
from django.db import migrations, models

from cvengine import migration_locks


class Migration(migrations.Migration):
    """The state of the once-a-day guard (``agentapi.once_a_day``): one row per unit of scanner work. A new, empty table: no existing row is read or changed.

    The link to the task is not enforced by the database: after a rollback, 1.5.6.1 deletes old tasks and does not know this table."""

    dependencies = [
        ('agentapi', '0027_sentineltask_autovacuum'),
    ]

    operations = [
        migration_locks.take(shared=['agentapi_sentineltask']),
        migrations.CreateModel(
            name='ScannerWork',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('key', models.CharField(max_length=1000, unique=True)),
                ('kind', models.CharField(max_length=20)),
                ('unit', models.CharField(max_length=255)),
                ('finished_at', models.DateTimeField(blank=True, null=True)),
                ('stored_task', models.BigIntegerField(blank=True, null=True)),
                ('open_task', models.BigIntegerField(blank=True, null=True)),
                ('misses', models.PositiveSmallIntegerField(db_default=0, default=0)),
                ('retry_at', models.DateTimeField(blank=True, null=True)),
                ('broke', models.BooleanField(db_default=False, default=False)),
                ('updated_at', models.DateTimeField(db_default=django.db.models.functions.datetime.Now(), default=django.utils.timezone.now)),
                ('task', models.ForeignKey(blank=True, db_constraint=False, null=True, on_delete=django.db.models.deletion.CASCADE, related_name='+', to='agentapi.sentineltask')),
            ],
            options={
                'indexes': [models.Index(condition=models.Q(('open_task__isnull', False)), fields=['open_task'], name='scannerwork_open_idx'),
                            models.Index(fields=['updated_at'], name='scannerwork_updated_idx')],
            },
        ),
    ]
