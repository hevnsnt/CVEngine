import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):
    """The organization's inventory items from discovery (cveFeed.DiscoveredAsset): its Azure tenant, affiliate domains, storage buckets, code
    repositories, email addresses and networks, which were only lines of the live feed before. A new table, so the previous release ignores it."""

    dependencies = [
        ('cveFeed', '0204_alert_links_exposure_alerts'),
        ('dashboard', '0041_oidc_identity'),
        ('startScan', '0037_subdomain_lower_name_idx'),
        ('targetApp', '0009_domain_display_name_printer'),
    ]

    operations = [
        migrations.CreateModel(
            name='DiscoveredAsset',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('kind', models.CharField(max_length=24)),
                ('value', models.CharField(max_length=500)),
                ('detail', models.JSONField(blank=True, default=dict)),
                ('module', models.CharField(blank=True, default='', max_length=64)),
                ('first_seen', models.DateTimeField(default=django.utils.timezone.now)),
                ('last_seen', models.DateTimeField(default=django.utils.timezone.now)),
                ('domain', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='+', to='targetApp.domain')),
                ('project', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='+', to='dashboard.project')),
                ('scan', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='startScan.scanhistory')),
            ],
            options={
                'ordering': ['kind', 'value'],
                'indexes': [models.Index(fields=['project', 'kind'], name='discasset_proj_kind_idx')],
                'constraints': [models.UniqueConstraint(fields=('domain', 'kind', 'value'), name='discasset_dom_kind_value_uniq')],
            },
        ),
    ]
