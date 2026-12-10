from django.db import migrations, models


class Migration(migrations.Migration):
    """The per-person state of gentle reminders (cveFeed.wp_token_nudge: the day the WordPress token reminder was last shown, and until when it is
    hidden). A database default of an empty object, so the previous release reads and writes the table as before."""
    dependencies = [('dashboard', '0043_tenant_deleting')]
    operations = [
        migrations.AddField(model_name='userprofile', name='nudges', field=models.JSONField(blank=True, db_default={}, default=dict)),
    ]
