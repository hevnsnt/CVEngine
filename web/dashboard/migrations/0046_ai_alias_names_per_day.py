from django.db import migrations, models


class Migration(migrations.Migration):
    """How many CVE product names the model is asked to map a day (cveFeed.alias_author, docs/ALIAS-AUTHOR.md). A database default of 300,
    so the previous release reads and writes the AI settings as before."""
    dependencies = [('dashboard', '0045_ai_check_writing_share')]
    operations = [
        migrations.AddField(model_name='aiprovidersettings', name='alias_names_per_day',
                            field=models.PositiveIntegerField(db_default=300, default=300)),
    ]
