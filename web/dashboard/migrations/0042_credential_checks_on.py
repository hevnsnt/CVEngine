from django.db import migrations, models


def turn_on(apps, schema_editor):
    """Turn the checks that try vendor default logins on, unless a person chose off: an audit entry of the Settings switch, or the answer "No" to the
    update question about them. 0036 set every row off, so off alone is not a choice. Raw SQL for the answer table: it belongs to another app, and
    this migration reads it only when it exists."""
    ScanPolicy = apps.get_model('dashboard', 'ScanPolicy')
    AuditLog = apps.get_model('dashboard', 'AuditLog')
    if AuditLog.objects.filter(action='scan_policy.allow_credential_checks').exists():
        return
    with schema_editor.connection.cursor() as cursor:
        cursor.execute("SELECT to_regclass('\"cveFeed_setupanswer\"') IS NOT NULL")
        if cursor.fetchone()[0]:
            cursor.execute("SELECT 1 FROM \"cveFeed_setupanswer\" WHERE key = 'credential_checks' AND answer = 'off'")
            if cursor.fetchone():
                return
    ScanPolicy.objects.filter(allow_credential_checks=False).update(allow_credential_checks=True)


class Migration(migrations.Migration):
    """Default logins are among the most used ways in, so the checks that try them (Nuclei's default-login and bruteforce templates) are on by default.
    A new install starts on; an upgraded install is turned on unless a person turned them off (``turn_on``)."""
    dependencies = [('dashboard', '0041_oidc_identity')]
    operations = [
        migrations.AlterField(model_name='scanpolicy', name='allow_credential_checks', field=models.BooleanField(default=True, db_default=True)),
        migrations.RunPython(turn_on, migrations.RunPython.noop),
    ]
