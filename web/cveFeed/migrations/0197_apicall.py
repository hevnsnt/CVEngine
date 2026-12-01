from django.db import migrations, models
import django.utils.timezone

# The REST call log (agentapi.api_log) is append only. The model refuses an update; these triggers make the database refuse one too, from any
# role, and refuse a DELETE of a row younger than 90 days (api_log.MIN_RETENTION_DAYS), so a row leaves only by age, in the weekly maintenance.
# The one exception is the factory reset, which wipes every log in its own transaction after SET LOCAL cvengine.factory_reset (cveFeed.factory_reset).
APPEND_ONLY = r"""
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
CREATE TRIGGER cvefeed_apicall_append_only BEFORE UPDATE OR DELETE ON "cveFeed_apicall"
    FOR EACH ROW EXECUTE FUNCTION cvefeed_apicall_append_only();
"""
DROP = r"""
DROP TRIGGER IF EXISTS cvefeed_apicall_append_only ON "cveFeed_apicall";
DROP FUNCTION IF EXISTS cvefeed_apicall_append_only();
"""


class Migration(migrations.Migration):

    dependencies = [
        ("cveFeed", "0196_authcredential_allow_external_sentinels"),
    ]

    operations = [
        migrations.CreateModel(
            name="ApiCall",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("at", models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                ("token_id", models.BigIntegerField(blank=True, null=True)),
                ("token_name", models.CharField(blank=True, default="", max_length=100)),
                ("user_id", models.BigIntegerField(blank=True, null=True)),
                ("username", models.CharField(blank=True, default="", max_length=150)),
                ("method", models.CharField(max_length=8)),
                ("path", models.CharField(max_length=200)),
                ("status", models.PositiveSmallIntegerField()),
                ("duration_ms", models.PositiveIntegerField(default=0)),
            ],
            options={
                "indexes": [
                    models.Index(fields=["token_id", "-at"], name="apicall_token_at"),
                    models.Index(fields=["user_id", "-at"], name="apicall_user_at"),
                ],
            },
        ),
        migrations.RunSQL(APPEND_ONLY, DROP),
    ]
