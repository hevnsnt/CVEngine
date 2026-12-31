from django.contrib.postgres.operations import AddIndexConcurrently
from django.db import migrations, models


class BuildIndex(AddIndexConcurrently):
    """``AddIndexConcurrently`` that can run again. A build that was cut short leaves the index by its name, marked invalid, and the next try failed on
    that name. The migration is recorded only when it finished, so whatever has the name now is dropped first and built again."""

    def database_forwards(self, app_label, schema_editor, from_state, to_state):
        if self.allow_migrate_model(schema_editor.connection.alias, to_state.apps.get_model(app_label, self.model_name)):
            schema_editor.execute('DROP INDEX CONCURRENTLY IF EXISTS ' + schema_editor.quote_name(self.index.name))
        super().database_forwards(app_label, schema_editor, from_state, to_state)


class Migration(migrations.Migration):
    """An index of the product names port readings hold (rows with no product left out). ``cveFeed.proof.survey`` asks which hosts of a project run the
    product a CVE names: it reads each distinct product name once from this index, then only the ports that carry one that matches. Without it the
    question read every port row. Built CONCURRENTLY, outside a transaction like 0037, and safe to run again after
    an interrupted build (``BuildIndex``). Index only: no column, no data."""

    atomic = False

    dependencies = [
        ('startScan', '0038_vulnerability_nuclei_fields'),
    ]

    operations = [
        BuildIndex(
            model_name='port',
            index=models.Index(fields=['product'], condition=~models.Q(product=''), name='port_product_idx'),
        ),
    ]
