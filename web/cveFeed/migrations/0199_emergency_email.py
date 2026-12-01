import django.db.models.deletion
import django.utils.timezone
from django.conf import settings
from django.db import migrations, models

# Emergency emails (cveFeed.emergency_email, #954): the project switch and extra addresses (with database defaults, so the previous release's
# inserts of project settings still work after a rollback), each person's choice, the events waiting for their email, and the beat row that sends
# them every minute. Nothing is sent until outgoing mail is set up (Settings, Email).


def schedule(apps, schema_editor):
    Interval = apps.get_model('django_celery_beat', 'IntervalSchedule')
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')
    interval, _ = Interval.objects.get_or_create(every=1, period='minutes')
    PeriodicTask.objects.get_or_create(
        name='cvengine-emergency-emails',
        defaults={'task': 'send_emergency_emails', 'interval': interval, 'enabled': True, 'queue': 'report_queue'})


def unschedule(apps, schema_editor):
    apps.get_model('django_celery_beat', 'PeriodicTask').objects.filter(name='cvengine-emergency-emails').delete()


class Migration(migrations.Migration):

    dependencies = [
        ('cveFeed', '0198_legal_hold'),
        ('dashboard', '0040_ai_budget_bulk_model'),
        ('django_celery_beat', '0001_initial'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.AddField(
            model_name='projectsettings',
            name='emergency_email',
            field=models.BooleanField(db_default=True, default=True),
        ),
        migrations.AddField(
            model_name='projectsettings',
            name='emergency_opted_out',
            field=models.JSONField(blank=True, db_default=models.Value([], output_field=models.JSONField()), default=list),
        ),
        migrations.AddField(
            model_name='projectsettings',
            name='emergency_recipients',
            field=models.JSONField(blank=True, db_default=models.Value([], output_field=models.JSONField()), default=list),
        ),
        migrations.CreateModel(
            name='AlertPreference',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('emergency_email', models.BooleanField(db_default=True, default=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('user', models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name='alert_preference', to=settings.AUTH_USER_MODEL)),
            ],
        ),
        migrations.CreateModel(
            name='EmergencyAlert',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('kind', models.CharField(max_length=12)),
                ('cve_ids', models.JSONField(blank=True, default=list)),
                ('hosts', models.JSONField(blank=True, default=list)),
                ('kev', models.BooleanField(default=False)),
                ('exploit', models.BooleanField(default=False)),
                ('match_count', models.PositiveIntegerField(default=0)),
                ('host_count', models.PositiveIntegerField(default=0)),
                ('status', models.CharField(default='pending', max_length=10)),
                ('detail', models.CharField(blank=True, default='', max_length=200)),
                ('recipients', models.PositiveSmallIntegerField(default=0)),
                ('attempts', models.PositiveSmallIntegerField(default=0)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('sent_at', models.DateTimeField(blank=True, null=True)),
                ('project', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='+', to='dashboard.project')),
            ],
            options={
                'indexes': [models.Index(fields=['status', 'created_at'], name='emergencyalert_status_idx'),
                            models.Index(fields=['project', 'sent_at'], name='emergencyalert_sent_idx')],
            },
        ),
        migrations.RunPython(schedule, unschedule),
    ]
