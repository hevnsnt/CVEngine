"""What the AI calls were spent on (cveFeed.ai_outcomes) and one question per CVE (cveFeed.precond_author).

1. ``AIUsage.project``: the project a call was made for. Nullable and not backfilled: a call recorded before this release has no project and is
   shown as shared work.
2. ``CVEDetection.precond_asked_at``: when the model was asked for the CVE's precondition rule. Nullable; the authoring pass fills it for the
   CVEs whose question is still in the job table.
3. ``FindingDecision``: a new, empty table (when an open finding was proven or ruled out).

Both links to the project are not enforced by the database: after a rollback, 1.5.6.1 deletes projects and does not know these columns.

One transaction: interrupted, nothing of it is there and ``migrate`` starts it over. The index on (project, started_at) is built in 0219, alone.
"""
import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models

from cvengine import migration_locks


class Migration(migrations.Migration):
    dependencies = [('cveFeed', '0216_weekly_nvd_crosscheck'), ('dashboard', '0046_ai_alias_names_per_day')]

    operations = [
        migration_locks.take(exclusive=['cveFeed_aiusage', 'cveFeed_cvedetection'], shared=['dashboard_project']),
        migrations.AddField(
            model_name='aiusage',
            name='project',
            field=models.ForeignKey(blank=True, db_constraint=False, db_index=False, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+',
                                    to='dashboard.project'),
        ),
        migrations.AddField(
            model_name='cvedetection',
            name='precond_asked_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.CreateModel(
            name='FindingDecision',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('key', models.CharField(max_length=64)),
                ('state', models.CharField(default='open', max_length=10)),
                ('decided_at', models.DateTimeField(blank=True, null=True)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('project', models.ForeignKey(db_constraint=False, db_index=False, on_delete=django.db.models.deletion.CASCADE, related_name='+', to='dashboard.project')),
            ],
            options={
                'indexes': [models.Index(fields=['project', 'decided_at'], name='findingdecision_at_idx')],
                'constraints': [models.UniqueConstraint(fields=('project', 'key'), name='uniq_findingdecision_project_key')],
            },
        ),
    ]
