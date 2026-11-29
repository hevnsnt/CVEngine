from django.db import migrations, models
import django.utils.timezone

# Counsel's log retention rulings (cveFeed.legal_holds):
# - ApiCall.project: the project a /projects/{slug}/ route named, so a legal hold on a project keeps its REST calls. Added with a database
#   default, so the previous release's inserts (which omit it) still work after a rollback, and adding it rewrites no row (the append only
#   trigger fires on row updates, not on this).
# - LegalHold: a hold on one project or one API key.
# - The append only trigger also lets a lawful erasure delete a young row: `manage.py erase_log_rows` sets SET LOCAL cvengine.lawful_erasure
#   in its own transaction and writes the legal.erasure audit row in the same transaction. UPDATE stays refused for everyone.
APPEND_ONLY = r"""
CREATE OR REPLACE FUNCTION cvefeed_apicall_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'cveFeed_apicall is append only: rows are never updated';
    END IF;
    IF OLD.at > now() - interval '90 days'
       AND coalesce(current_setting('cvengine.factory_reset', true), '') <> 'on'
       AND coalesce(current_setting('cvengine.lawful_erasure', true), '') <> 'on' THEN
        RAISE EXCEPTION 'cveFeed_apicall rows are deleted only once older than 90 days';
    END IF;
    RETURN OLD;
END;
$$;
"""
PREVIOUS = r"""
CREATE OR REPLACE FUNCTION cvefeed_apicall_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'cveFeed_apicall is append only: rows are never updated';
    END IF;
    IF OLD.at > now() - interval '90 days' AND coalesce(current_setting('cvengine.factory_reset', true), '') <> 'on' THEN
        RAISE EXCEPTION 'cveFeed_apicall rows are deleted only once older than 90 days';
    END IF;
    RETURN OLD;
END;
$$;
"""


class Migration(migrations.Migration):

    dependencies = [
        ("cveFeed", "0197_apicall"),
    ]

    operations = [
        migrations.AddField(
            model_name="apicall",
            name="project",
            field=models.CharField(blank=True, db_default="", default="", max_length=100),
        ),
        migrations.CreateModel(
            name="LegalHold",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("kind", models.CharField(choices=[("project", "project"), ("token", "API key")], max_length=10)),
                ("project", models.CharField(blank=True, default="", max_length=100)),
                ("token_id", models.BigIntegerField(blank=True, null=True)),
                ("token_name", models.CharField(blank=True, default="", max_length=100)),
                ("reason", models.CharField(max_length=500)),
                ("reference", models.CharField(max_length=200)),
                ("placed_by", models.CharField(max_length=150)),
                ("placed_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("cleared_at", models.DateTimeField(blank=True, null=True)),
                ("cleared_by", models.CharField(blank=True, default="", max_length=150)),
                ("clear_reason", models.CharField(blank=True, default="", max_length=500)),
            ],
            options={
                "ordering": ["-id"],
            },
        ),
        migrations.RunSQL(APPEND_ONLY, PREVIOUS),
    ]
