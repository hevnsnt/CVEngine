"""The words a CVE's precondition question was answered for (``CVEDetection.precond_question``, cveFeed.precond_author): an advisory whose words changed is
asked again. A column with a database default of empty: no row is rewritten, and an empty one means "answered for the words as they are"."""
from django.db import migrations, models

from cvengine import migration_locks


class Migration(migrations.Migration):
    dependencies = [('cveFeed', '0217_ai_spend')]

    operations = [
        migration_locks.take(exclusive=['cveFeed_cvedetection']),
        migrations.AddField(
            model_name='cvedetection',
            name='precond_question',
            field=models.CharField(blank=True, db_default='', default='', max_length=40),
        ),
    ]
