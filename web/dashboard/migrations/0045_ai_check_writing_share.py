from django.db import migrations, models


class Migration(migrations.Migration):
    """The share of the daily AI dollars and of each AI job hand-out reserved for writing checks (cveFeed.ai_budget.check_share). Nullable:
    empty means the default, so the previous release reads and writes the AI settings as before."""
    dependencies = [('dashboard', '0044_userprofile_nudges')]
    operations = [
        migrations.AddField(model_name='aiprovidersettings', name='check_writing_share', field=models.PositiveSmallIntegerField(blank=True, null=True)),
    ]
