from django.db import migrations

TAG = 'not-seen-again'  # cveFeed.not_seen.TAG


def mark(apps, schema_editor):
    """The open findings of the nuclei passes, the CVE check and the database check that are not on the newest finished scan of their host: no page of the host shows
    them any more, most because the flaw was fixed. From this version on such a finding stays on its host until a check looks for it and does not see it
    (``cveFeed.kept_findings``), and without the mark the next scan would bring back every one a host ever had. One that a check reports again loses the mark."""
    Vulnerability, Tags = apps.get_model('startScan', 'Vulnerability'), apps.get_model('startScan', 'VulnerabilityTags')
    tag, _made = Tags.objects.get_or_create(name=TAG)
    names = {'vuln': Vulnerability._meta.db_table, 'link': Vulnerability.tags.through._meta.db_table, 'sub': apps.get_model('startScan', 'Subdomain')._meta.db_table,
             'scan': apps.get_model('startScan', 'ScanHistory')._meta.db_table, 'domain': apps.get_model('targetApp', 'Domain')._meta.db_table}
    with schema_editor.connection.cursor() as cursor:
        cursor.execute('''
            WITH newest AS (
                SELECT d.project_id, s.name, max(s.scan_history_id) AS scan_id FROM "{sub}" s
                JOIN "{domain}" d ON d.id = s.target_domain_id JOIN "{scan}" h ON h.id = s.scan_history_id AND h.scan_status = 2 GROUP BY d.project_id, s.name)
            INSERT INTO "{link}" (vulnerability_id, vulnerabilitytags_id)
            SELECT v.id, %s FROM "{vuln}" v JOIN "{sub}" s ON s.id = v.subdomain_id JOIN "{domain}" d ON d.id = s.target_domain_id
            JOIN newest n ON n.project_id IS NOT DISTINCT FROM d.project_id AND n.name = s.name
            WHERE v.open_status AND v.source IN ('nuclei', 'nuclei-cve', 'db_exposure') AND v.scan_history_id < n.scan_id
            ON CONFLICT DO NOTHING'''.format(**names), [tag.pk])


def unmark(apps, schema_editor):
    apps.get_model('startScan', 'VulnerabilityTags').objects.filter(name=TAG).delete()


class Migration(migrations.Migration):
    """Data only, one statement; no table is altered."""

    dependencies = [
        ('cveFeed', '0221_probe_address'),
        ('startScan', '0039_port_product_idx'),
    ]

    operations = [migrations.RunPython(mark, unmark)]
