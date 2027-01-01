from django.db import migrations, models

from cvengine import migration_locks


class Migration(migrations.Migration):
    """The address a probe read its fact on (``cveFeed.probes.record``): a version read on the server a name pointed to before is not the new server's
    (``cveFeed.service_records``). One column, no data: '' is not known, as for every row stored before. ``db_default``: old code still inserting rows during an
    update, or after a rollback."""

    dependencies = [
        ('cveFeed', '0220_proof_address_and_evidence'),
    ]

    operations = [
        migration_locks.take(exclusive=['cveFeed_probeobservation']),
        migrations.AddField(
            model_name='probeobservation',
            name='address',
            field=models.CharField(blank=True, db_default='', default='', max_length=64),
        ),
    ]
