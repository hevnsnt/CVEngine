"""The AI reviewer closes a high-confidence false positive by default (DEFENDER-FRICTION-AUDIT items 12 and 29).

``ReviewerSettings.auto_close`` and ``host_review_auto_close`` default to on: once a person switches the review on, a false positive the reviewer
calls with high confidence, and that passes the server's own checks (``reviewer.close_gate``: no hard evidence, nobody worked the finding, no text
aimed at AI, no earlier real verdict on the same evidence), is closed with its reason and can be reopened. The review itself stays off until a person
switches it on, so this starts no AI call. A row a person saved (``updated_by`` set) keeps exactly what they chose; only a row nobody ever saved is
switched to the new defaults.
"""
from django.db import migrations, models


def on_unless_chosen(apps, schema_editor):
    ReviewerSettings = apps.get_model('cveFeed', 'ReviewerSettings')
    ReviewerSettings.objects.filter(updated_by__isnull=True).update(auto_close=True, host_review_auto_close=True)


class Migration(migrations.Migration):

    dependencies = [('cveFeed', '0202_routeauth_sensitive_items')]

    operations = [
        migrations.AlterField(
            model_name='reviewersettings',
            name='auto_close',
            field=models.BooleanField(default=True),
        ),
        migrations.AlterField(
            model_name='reviewersettings',
            name='host_review_auto_close',
            field=models.BooleanField(db_default=True, default=True),
        ),
        migrations.RunPython(on_unless_chosen, migrations.RunPython.noop),
    ]
