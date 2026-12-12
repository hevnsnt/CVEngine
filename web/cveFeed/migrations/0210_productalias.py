from django.db import migrations, models


class Migration(migrations.Migration):
    """Product name mappings written by the AI model and checked by rules (cveFeed.alias_author, docs/ALIAS-AUTHOR.md). A new table only."""

    dependencies = [('cveFeed', '0209_recorrelate_windows_candidates')]

    operations = [
        migrations.CreateModel(
            name='ProductAlias',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('vendor', models.CharField(blank=True, default='', max_length=200)),
                ('product', models.CharField(max_length=255)),
                ('product_hash', models.CharField(max_length=64, unique=True)),
                ('status', models.CharField(db_index=True, default='queued', max_length=16)),
                ('reasons', models.JSONField(blank=True, default=list)),
                ('aliases', models.JSONField(blank=True, default=list)),
                ('dropped', models.JSONField(blank=True, default=list)),
                ('confidence', models.FloatField(default=0.0)),
                ('hosts', models.IntegerField(default=0)),
                ('source', models.CharField(default='ai', max_length=8)),
                ('model', models.CharField(blank=True, default='', max_length=200)),
                ('prompt_version', models.CharField(blank=True, default='', max_length=32)),
                ('enabled', models.BooleanField(default=True)),
                ('edited_by', models.CharField(blank=True, default='', max_length=150)),
                ('cves', models.IntegerField(default=0)),
                ('kev', models.IntegerField(default=0)),
                ('recent', models.IntegerField(default=0)),
                ('attempts', models.IntegerField(default=0)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
            ],
            options={'verbose_name': 'product name mapping', 'indexes': [models.Index(fields=['status', 'enabled'], name='productalias_status_idx')]},
        ),
    ]
