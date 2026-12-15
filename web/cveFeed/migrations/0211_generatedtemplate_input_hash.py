from django.db import migrations, models


class Migration(migrations.Migration):
    """The hash of the CVE data and detection record an AI-written check was drafted from (templategen.draft_input_hash). A column with a
    database default of empty: no row is rewritten, and a draft stored before it holds its CVE for TEMPLATE_GEN_CVE_DAYS as before."""

    dependencies = [('cveFeed', '0210_productalias')]

    operations = [
        migrations.AddField(
            model_name='generatedtemplate',
            name='input_hash',
            field=models.CharField(blank=True, db_default='', default='', max_length=16),
        ),
    ]
