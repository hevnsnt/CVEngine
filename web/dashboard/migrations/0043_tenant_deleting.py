from django.db import migrations, models


class Migration(migrations.Migration):
    """A project or organization being deleted in the background (cveFeed.tenant_delete): the time its deletion started. Nullable, so the
    previous release reads and writes these tables as before."""
    dependencies = [('dashboard', '0042_credential_checks_on')]
    operations = [
        migrations.AddField(model_name='org', name='deleting_at', field=models.DateTimeField(blank=True, null=True)),
        migrations.AddField(model_name='project', name='deleting_at', field=models.DateTimeField(blank=True, null=True)),
    ]
