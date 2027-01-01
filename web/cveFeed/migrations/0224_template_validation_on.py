from django.db import migrations, models

from cvengine import migration_locks

DONE = 'template-validation-0224'  # a BackgroundCursor row: the switch was turned on here once, and no later run touches what a person chose since


def switch_on(apps, schema_editor):
    """Installs that already have a settings row are switched on too, once. A person can switch it off afterwards in Settings > AI model, and then it stays off:
    also when this migration is undone and applied again."""
    if apps.get_model('cveFeed', 'BackgroundCursor').objects.get_or_create(lane=DONE)[1]:
        apps.get_model('cveFeed', 'ReviewerSettings').objects.filter(template_validation_enabled=False).update(template_validation_enabled=True)


def keep_the_choice(apps, schema_editor):
    """Undone: the setting stays as it is, and applying this again changes nothing (an install that applied it before the mark existed gets the mark here)."""
    apps.get_model('cveFeed', 'BackgroundCursor').objects.get_or_create(lane=DONE)


class Migration(migrations.Migration):

    dependencies = [('cveFeed', '0223_cve_decisions')]

    operations = [
        migration_locks.take(exclusive=['cveFeed_reviewersettings']),
        migrations.AlterField(
            model_name='reviewersettings',
            name='template_validation_enabled',
            field=models.BooleanField(db_default=True, default=True),
        ),
        migrations.RunPython(switch_on, keep_the_choice),
    ]
