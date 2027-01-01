from django.db import migrations, models


def switch_on(apps, schema_editor):
    """Installs that already have a settings row are switched on too. A person can switch it off afterwards in Settings > AI model."""
    apps.get_model('cveFeed', 'ReviewerSettings').objects.filter(template_validation_enabled=False).update(template_validation_enabled=True)


class Migration(migrations.Migration):

    dependencies = [('cveFeed', '0223_cve_decisions')]

    operations = [
        migrations.AlterField(
            model_name='reviewersettings',
            name='template_validation_enabled',
            field=models.BooleanField(db_default=True, default=True),
        ),
        migrations.RunPython(switch_on, migrations.RunPython.noop),
    ]
