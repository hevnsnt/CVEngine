from django.db import migrations

BATCH = 1000


def mark_for_recorrelation(apps, schema_editor):
    """No schema change. The HTTP.sys, Windows release and .NET Framework patch level candidates now leave out a name on a vendor's own service
    (a tenant's autodiscover name on Microsoft 365), a port of a platform's shared address and a remote management listener, and a candidate
    whose Windows release was not read is named after the component. The CVEs that hold such an open candidate are marked for re-correlation,
    so the next ``correlate_refreshed_cves`` run (queued by the half hourly feed sync) judges them again and closes the candidates that no
    longer stand, with the reason. No match is written here."""
    CVEMatch = apps.get_model('cveFeed', 'CVEMatch')
    CVEEntry = apps.get_model('cveFeed', 'CVEEntry')
    open_ = CVEMatch.objects.exclude(ai_verdict='not_affected')
    ids = set(open_.filter(source='windows').values_list('cve_entry_id', flat=True).distinct())
    ids |= set(open_.filter(source='runtime', evidence__has_key='patch_level_unknown').values_list('cve_entry_id', flat=True).distinct())
    ids = sorted(ids)
    for start in range(0, len(ids), BATCH):
        CVEEntry.objects.filter(pk__in=ids[start:start + BATCH]).update(needs_recorrelation=True)


class Migration(migrations.Migration):

    dependencies = [('cveFeed', '0208_findingreview_key_without_screenshot')]

    operations = [migrations.RunPython(mark_for_recorrelation, migrations.RunPython.noop)]
