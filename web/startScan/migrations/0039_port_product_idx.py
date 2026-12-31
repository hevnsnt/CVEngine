from django.contrib.postgres.operations import AddIndexConcurrently
from django.db import migrations, models


class Migration(migrations.Migration):
    """An index of the product names port readings hold (rows with no product left out). ``cveFeed.proof.survey`` asks which hosts of a project run the
    product a CVE names: it reads each distinct product name once from this index, then only the ports that carry one that matches. Without it the
    question read every port row. Built CONCURRENTLY, outside a transaction like 0037. Index only: no column, no data."""

    atomic = False

    dependencies = [
        ('startScan', '0038_vulnerability_nuclei_fields'),
    ]

    operations = [
        AddIndexConcurrently(
            model_name='port',
            index=models.Index(fields=['product'], condition=~models.Q(product=''), name='port_product_idx'),
        ),
    ]
