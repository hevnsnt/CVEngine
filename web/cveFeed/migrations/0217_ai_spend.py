"""What the AI calls were spent on (cveFeed.ai_outcomes) and one question per CVE (cveFeed.precond_author).

1. ``AIUsage.project``: the project a call was made for. Nullable and not backfilled: a call recorded before this release has no project and is
   shown as shared work.
2. ``CVEDetection.precond_asked_at``: when the model was asked for the CVE's precondition rule. Nullable; the authoring pass fills it for the
   CVEs whose question is still in the job table.
3. The index on (project, started_at) is built CONCURRENTLY, outside a transaction, so recording a call is never blocked.
4. ``FindingDecision``: a new, empty table (when an open finding was proven or ruled out).
"""
import django.db.models.deletion
import django.utils.timezone
from django.contrib.postgres.operations import AddIndexConcurrently
from django.db import migrations, models


class Migration(migrations.Migration):
    atomic = False  # the index is built CONCURRENTLY

    dependencies = [('cveFeed', '0216_weekly_nvd_crosscheck'), ('dashboard', '0046_ai_alias_names_per_day')]

    operations = [
        migrations.AddField(
            model_name='aiusage',
            name='project',
            field=models.ForeignKey(blank=True, db_index=False, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+',
                                    to='dashboard.project'),
        ),
        migrations.AddField(
            model_name='cvedetection',
            name='precond_asked_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        AddIndexConcurrently(
            model_name='aiusage',
            index=models.Index(fields=['project', 'started_at'], name='aiusage_project_time_idx'),
        ),
        migrations.CreateModel(
            name='FindingDecision',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('key', models.CharField(max_length=64)),
                ('state', models.CharField(default='open', max_length=10)),
                ('decided_at', models.DateTimeField(blank=True, null=True)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('project', models.ForeignKey(db_index=False, on_delete=django.db.models.deletion.CASCADE, related_name='+', to='dashboard.project')),
            ],
            options={
                'indexes': [models.Index(fields=['project', 'decided_at'], name='findingdecision_at_idx')],
                'constraints': [models.UniqueConstraint(fields=('project', 'key'), name='uniq_findingdecision_project_key')],
            },
        ),
    ]
