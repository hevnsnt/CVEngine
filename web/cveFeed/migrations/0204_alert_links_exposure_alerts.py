import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models

# Alerts that link to exactly what they name (cveFeed.alert_links) and emergency alerts for proven exposures (cveFeed.exposure_alerts): the
# AlertLink rows a chat message or an emergency email opens, the ledger of exposure findings already alerted, and two columns on the emergency
# events (with a database default for the list, so the previous release's inserts still work after a rollback).


class Migration(migrations.Migration):

    dependencies = [
        ('cveFeed', '0203_reviewer_closes_by_default'),
    ]

    operations = [
        migrations.CreateModel(
            name='AlertLink',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('project_id', models.BigIntegerField(blank=True, null=True)),
                ('kind', models.CharField(max_length=16)),
                ('match_ids', models.JSONField(blank=True, default=list)),
                ('vulnerability_ids', models.JSONField(blank=True, default=list)),
                ('hygiene_ids', models.JSONField(blank=True, default=list)),
                ('created_at', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
            ],
        ),
        migrations.CreateModel(
            name='ExposureAnnounced',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('source', models.CharField(max_length=13)),
                ('item_id', models.BigIntegerField()),
                ('kind', models.CharField(max_length=12)),
                ('project_id', models.BigIntegerField(null=True)),
                ('announced_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('sent', models.BooleanField(default=False)),
            ],
            options={
                'constraints': [models.UniqueConstraint(fields=('source', 'item_id'), name='exposure_announced_uniq')],
            },
        ),
        migrations.AddField(
            model_name='emergencyalert',
            name='labels',
            field=models.JSONField(blank=True, db_default=models.Value([], output_field=models.JSONField()), default=list),
        ),
        migrations.AddField(
            model_name='emergencyalert',
            name='link',
            field=models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='cveFeed.alertlink'),
        ),
    ]
