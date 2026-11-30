from django.db import migrations, models
from django.db.models import Value

import cvengine.crypto_fields

# An exposed secret keeps its value, encrypted at rest with the field key, for the team to copy and hand to the credential's owner, and the
# access summary Kingfisher maps for a credential validated active (cveFeed.secret_triage). Both columns are nullable or have a database
# default, so the previous release's inserts still work after a rollback. Existing rows are re-checked and the restricted ones closed by the
# update step recheck_secrets (cveFeed.upgrade_backfills), not here: a check needs the scanner.


class Migration(migrations.Migration):

    dependencies = [
        ('cveFeed', '0199_emergency_email'),
    ]

    operations = [
        migrations.AddField(
            model_name='secretfinding',
            name='access',
            field=models.JSONField(blank=True, db_default=Value({}, output_field=models.JSONField()), default=dict),
        ),
        migrations.AddField(
            model_name='secretfinding',
            name='value',
            field=cvengine.crypto_fields.EncryptedTextField(blank=True, null=True),
        ),
    ]
