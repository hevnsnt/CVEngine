from django.db import migrations, models


def turn_on(apps, schema_editor):
    """Both switches shipped off and no record says a person chose off, so every row takes the new default. A person turns either off again in the
    project's Host inventory dialog or its Tailscale card."""
    apps.get_model('cveFeed', 'ProjectSettings').objects.filter(inventory_create_hosts=False).update(inventory_create_hosts=True)
    apps.get_model('cveFeed', 'TailscaleLink').objects.filter(auto_scan=False).update(auto_scan=True)


class Migration(migrations.Migration):
    """Two checks on by default: a host that reports its own inventory is added as a target (within the checks of ``agentapi.inventory._may_create``),
    and a connected tailnet's new and changed devices are scanned (only while the scanner can reach the tailnet, ``scan_reachable``)."""
    dependencies = [('cveFeed', '0200_secret_value_access')]
    operations = [
        migrations.AlterField(model_name='projectsettings', name='inventory_create_hosts', field=models.BooleanField(default=True, db_default=True)),
        migrations.AlterField(model_name='tailscalelink', name='auto_scan', field=models.BooleanField(default=True, db_default=True)),
        migrations.RunPython(turn_on, migrations.RunPython.noop),
    ]
