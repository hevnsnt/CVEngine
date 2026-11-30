import cvengine.crypto_fields
from django.db import migrations


class Migration(migrations.Migration):
    """The values of the personal data and internal names a route serves (``RouteAuth.sensitive_items``), encrypted, so the people who can see the
    finding read whose data leaked without fetching the page again. Nullable: the previous release's inserts leave it out."""
    dependencies = [('cveFeed', '0200_defaults_on')]
    operations = [
        migrations.AddField(model_name='routeauth', name='sensitive_items',
                            field=cvengine.crypto_fields.EncryptedJSONField(blank=True, default=dict, null=True)),
    ]
