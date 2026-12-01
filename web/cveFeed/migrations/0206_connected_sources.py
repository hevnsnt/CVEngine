import cvengine.crypto_fields
import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models

# Connected sources (cveFeed.sources, docs/SOURCES.md): two new tables that start empty (a project's connected sources, and the GitHub Apps
# customers create from their server), two columns on the place a secret was seen (the source it was found in, nullable, and its locator, with
# a database default of empty) and a database default of empty on that place's host, so a secret found in a source needs no host. The beat row
# `cvengine-source-token-expiry` deletes expired source credentials every 15 minutes and hands the sources that are due to a Sentinel.


def schedule(apps, schema_editor):
    Interval = apps.get_model('django_celery_beat', 'IntervalSchedule')
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')
    interval, _ = Interval.objects.get_or_create(every=15, period='minutes')
    PeriodicTask.objects.get_or_create(
        name='cvengine-source-token-expiry',
        defaults={'task': 'expire_source_tokens', 'interval': interval, 'enabled': True, 'queue': 'report_queue'})


def unschedule(apps, schema_editor):
    apps.get_model('django_celery_beat', 'PeriodicTask').objects.filter(name='cvengine-source-token-expiry').delete()


class Migration(migrations.Migration):

    dependencies = [
        ('cveFeed', '0205_discoveredasset'),
        ('dashboard', '0042_credential_checks_on'),
        ('django_celery_beat', '0001_initial'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.AddField(
            model_name='secretoccurrence',
            name='locator',
            field=models.JSONField(blank=True, db_default=models.Value({}, output_field=models.JSONField()), default=dict),
        ),
        migrations.AlterField(
            model_name='secretoccurrence',
            name='host',
            field=models.CharField(blank=True, db_default='', default='', max_length=255),
        ),
        migrations.CreateModel(
            name='GitHubAppRegistration',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('app_id', models.BigIntegerField()),
                ('slug', models.CharField(max_length=120)),
                ('name', models.CharField(max_length=120)),
                ('owner_login', models.CharField(blank=True, default='', max_length=120)),
                ('owner_type', models.CharField(blank=True, default='', max_length=20)),
                ('html_url', models.CharField(blank=True, default='', max_length=300)),
                ('client_id', models.CharField(blank=True, default='', max_length=80)),
                ('permissions', models.JSONField(blank=True, default=dict)),
                ('private_key', cvengine.crypto_fields.EncryptedTextField(blank=True, null=True)),
                ('client_secret', cvengine.crypto_fields.EncryptedTextField(blank=True, null=True)),
                ('webhook_secret', cvengine.crypto_fields.EncryptedTextField(blank=True, null=True)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('created_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to=settings.AUTH_USER_MODEL)),
                ('project', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='+', to='dashboard.project')),
            ],
        ),
        migrations.CreateModel(
            name='SourceConnection',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('kind', models.CharField(max_length=20)),
                ('label', models.CharField(max_length=120)),
                ('config', models.JSONField(blank=True, default=dict)),
                ('auth', models.CharField(max_length=20)),
                ('secret', cvengine.crypto_fields.EncryptedJSONField(blank=True, default=dict)),
                ('masked', models.CharField(blank=True, default='', max_length=80)),
                ('installation_id', models.BigIntegerField(blank=True, null=True)),
                ('role_arn', models.CharField(blank=True, default='', max_length=300)),
                ('external_id', models.CharField(blank=True, default='', max_length=80)),
                ('identity', models.JSONField(blank=True, default=dict)),
                ('scopes', models.JSONField(blank=True, default=list)),
                ('expires_at', models.DateTimeField(blank=True, null=True)),
                ('status', models.CharField(default='connected', max_length=20)),
                ('status_reason', models.CharField(blank=True, default='', max_length=300)),
                ('checked_at', models.DateTimeField(blank=True, null=True)),
                ('token_deleted_at', models.DateTimeField(blank=True, null=True)),
                ('scan_requested_at', models.DateTimeField(blank=True, null=True)),
                ('last_scan_at', models.DateTimeField(blank=True, null=True)),
                ('scan_state', models.JSONField(blank=True, db_default=models.Value({}, output_field=models.JSONField()), default=dict)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('created_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to=settings.AUTH_USER_MODEL)),
                ('github_app', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='connections', to='cveFeed.githubappregistration')),
                ('project', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='+', to='dashboard.project')),
            ],
            options={
                'ordering': ['kind', 'label', 'id'],
            },
        ),
        migrations.AddField(
            model_name='secretoccurrence',
            name='source_connection',
            field=models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='occurrences', to='cveFeed.sourceconnection'),
        ),
        migrations.AddConstraint(
            model_name='githubappregistration',
            constraint=models.UniqueConstraint(fields=('project', 'app_id'), name='uniq_ghapp_project_app'),
        ),
        migrations.AddIndex(
            model_name='sourceconnection',
            index=models.Index(fields=['project', 'kind'], name='sourceconn_proj_kind_idx'),
        ),
        migrations.AddIndex(
            model_name='sourceconnection',
            index=models.Index(fields=['expires_at'], name='sourceconn_expires_idx'),
        ),
        migrations.RunPython(schedule, unschedule),
    ]
