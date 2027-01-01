import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models


TASKS = (('cvengine-cve-decisions', 'decide_new_cves', 5, 'minutes'), ('cvengine-upstream-templates', 'sync_upstream_templates', 3, 'hours'))


def schedule(apps, schema_editor):
    """Every 5 minutes: decide the CVEs that arrived (cveFeed.cve_decision). Every 3 hours: what upstream published (cveFeed.upstream_templates)."""
    Interval = apps.get_model('django_celery_beat', 'IntervalSchedule')
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')
    for name, task, every, period in TASKS:
        interval = Interval.objects.filter(every=every, period=period).first() or Interval.objects.create(every=every, period=period)
        PeriodicTask.objects.get_or_create(name=name, defaults={'task': task, 'interval': interval, 'enabled': True, 'queue': 'cve_feed_queue'})


def unschedule(apps, schema_editor):
    apps.get_model('django_celery_beat', 'PeriodicTask').objects.filter(name__in=[row[0] for row in TASKS]).delete()


class Migration(migrations.Migration):

    dependencies = [
        ('cveFeed', '0222_findings_already_off_the_page'),
        ('dashboard', '0046_ai_alias_names_per_day'),
        ('django_celery_beat', '0001_initial'),
    ]

    operations = [
        migrations.CreateModel(
            name='CVEDecision',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('trigger', models.CharField(default='published', max_length=12)),
                ('kev', models.BooleanField(default=False)),
                ('arrived_at', models.DateTimeField()),
                ('decided_at', models.DateTimeField(blank=True, null=True)),
                ('changed_at', models.DateTimeField(blank=True, null=True)),
                ('checked_at', models.DateTimeField(blank=True, null=True)),
                ('recheck_at', models.DateTimeField(blank=True, null=True)),
                ('outcome', models.CharField(blank=True, default='', max_length=20)),
                ('step', models.CharField(blank=True, default='', max_length=1)),
                ('summary', models.TextField(blank=True, default='')),
                ('steps', models.JSONField(blank=True, default=list)),
                ('fact', models.JSONField(blank=True, null=True)),
                ('hosts', models.PositiveIntegerField(default=0)),
                ('affected', models.PositiveIntegerField(default=0)),
                ('not_affected', models.PositiveIntegerField(default=0)),
                ('unknown', models.PositiveIntegerField(default=0)),
                ('reopened', models.PositiveIntegerField(default=0)),
                ('history', models.JSONField(blank=True, default=list)),
                ('cve_entry', models.ForeignKey(db_constraint=False, on_delete=django.db.models.deletion.CASCADE, related_name='decisions', to='cveFeed.cveentry')),
                ('project', models.ForeignKey(db_constraint=False, db_index=False, on_delete=django.db.models.deletion.CASCADE, related_name='+', to='dashboard.project')),
            ],
        ),
        migrations.CreateModel(
            name='CVEDecisionRead',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('host', models.CharField(max_length=1000)),
                ('subdomain_id', models.PositiveBigIntegerField()),
                ('fact', models.CharField(default='version', max_length=32)),
                ('asked_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('sent_at', models.DateTimeField(blank=True, null=True)),
                ('done_at', models.DateTimeField(blank=True, null=True)),
                ('result', models.CharField(blank=True, default='', max_length=16)),
                ('note', models.CharField(blank=True, default='', max_length=300)),
                ('check_result', models.CharField(blank=True, default='', max_length=16)),
                ('check_at', models.DateTimeField(blank=True, null=True)),
                ('decision', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='reads', to='cveFeed.cvedecision')),
            ],
        ),
        migrations.CreateModel(
            name='CVEEvidence',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('sources', models.JSONField(blank=True, default=list)),
                ('digest', models.CharField(blank=True, default='', max_length=16)),
                ('asked', models.CharField(blank=True, default='', max_length=16)),
                ('read_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('cve_entry', models.OneToOneField(db_constraint=False, on_delete=django.db.models.deletion.CASCADE, related_name='evidence', to='cveFeed.cveentry')),
            ],
        ),
        migrations.CreateModel(
            name='UpstreamTemplate',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('cve_id', models.CharField(db_index=True, max_length=32)),
                ('path', models.CharField(max_length=300, unique=True)),
                ('name', models.CharField(blank=True, default='', max_length=300)),
                ('severity', models.CharField(blank=True, default='', max_length=16)),
                ('commit', models.CharField(blank=True, default='', max_length=40)),
                ('sha256', models.CharField(blank=True, default='', max_length=64)),
                ('text', models.TextField(blank=True, default='')),
                ('verdict', models.CharField(default='listed', max_length=10)),
                ('reason', models.CharField(blank=True, default='', max_length=400)),
                ('evidence', models.CharField(blank=True, default='', max_length=16)),
                ('first_seen_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('judged_at', models.DateTimeField(blank=True, null=True)),
                ('draft', models.ForeignKey(blank=True, db_constraint=False, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='cveFeed.generatedtemplate')),
            ],
        ),
        migrations.AddIndex(
            model_name='cvedecision',
            index=models.Index(fields=['recheck_at'], name='cvedecision_due_idx'),
        ),
        migrations.AddIndex(
            model_name='cvedecision',
            index=models.Index(fields=['project', 'outcome'], name='cvedecision_outcome_idx'),
        ),
        migrations.AddIndex(
            model_name='cvedecision',
            index=models.Index(fields=['arrived_at'], name='cvedecision_arrived_idx'),
        ),
        migrations.AddConstraint(
            model_name='cvedecision',
            constraint=models.UniqueConstraint(fields=('cve_entry', 'project'), name='uniq_cvedecision'),
        ),
        migrations.AddIndex(
            model_name='cvedecisionread',
            index=models.Index(fields=['subdomain_id'], name='cvedecisionread_sub_idx'),
        ),
        migrations.AddIndex(
            model_name='cvedecisionread',
            index=models.Index(condition=models.Q(('done_at__isnull', True)), fields=['asked_at'], name='cvedecisionread_open_idx'),
        ),
        migrations.AddConstraint(
            model_name='cvedecisionread',
            constraint=models.UniqueConstraint(fields=('decision', 'host'), name='uniq_cvedecisionread'),
        ),
        migrations.RunPython(schedule, unschedule),
    ]
