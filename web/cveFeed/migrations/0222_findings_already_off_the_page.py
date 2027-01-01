from django.db import migrations

TAG = 'not-seen-again'  # cveFeed.not_seen.TAG
WHY = 'It was not on the newest finished scan of its host when cvENGINE was updated.'
WHY_WORDPRESS = 'A later WordPress scan of this host, before cvENGINE was updated, did not report it.'


def held_ids():
    """The ids of the installed templates that do not run by themselves now: nothing looks for what they found, so their silence is no answer."""
    from cvengine_scanner import template_index

    from cveFeed import held_templates
    index = template_index.load()['templates']
    return sorted({index[path]['id'] for path in held_templates.held_paths() if (index.get(path) or {}).get('id')})


def mark(apps, schema_editor):
    """The open findings of the nuclei passes, the CVE check, the database check and the WordPress scan that are not on the newest finished scan of their host in
    their own target: no page of the host shows them any more, most because the flaw was fixed. From this version on such a finding stays on its host until a
    check looks for it and does not see it (``cveFeed.kept_findings``), and without the mark the next scan would bring back every one a host ever had. One that a
    check reports again loses the mark.

    Not marked: one that a page shows, one of a held template, one a person gave a status or an assignee, and a WordPress finding that no later finished
    WordPress scan of the host could have reported. The day is the one of the newest scan (``Vulnerability.not_seen_at``)."""
    Vulnerability, Tags = apps.get_model('startScan', 'Vulnerability'), apps.get_model('startScan', 'VulnerabilityTags')
    tag, _made = Tags.objects.get_or_create(name=TAG)
    names = {'vuln': Vulnerability._meta.db_table, 'link': Vulnerability.tags.through._meta.db_table, 'sub': apps.get_model('startScan', 'Subdomain')._meta.db_table,
             'scan': apps.get_model('startScan', 'ScanHistory')._meta.db_table, 'domain': apps.get_model('targetApp', 'Domain')._meta.db_table,
             'run': apps.get_model('cveFeed', 'ServiceRun')._meta.db_table}
    with schema_editor.connection.cursor() as cursor:
        cursor.execute('''
            WITH newest AS (
                SELECT s.target_domain_id, s.name, max(s.scan_history_id) AS scan_id FROM "{sub}" s
                JOIN "{scan}" h ON h.id = s.scan_history_id AND h.scan_status = 2 GROUP BY s.target_domain_id, s.name),
            gone AS MATERIALIZED (
                SELECT v.id, v.source, h.start_scan_date AS day FROM "{vuln}" v JOIN "{sub}" s ON s.id = v.subdomain_id JOIN "{domain}" d ON d.id = s.target_domain_id
                JOIN newest n ON n.target_domain_id = s.target_domain_id AND n.name = s.name JOIN "{scan}" h ON h.id = n.scan_id
                WHERE v.open_status AND v.scan_history_id < n.scan_id AND v.remediation_status = 'open' AND v.assignee_id IS NULL
                AND (v.source = 'db_exposure' OR (v.source IN ('nuclei', 'nuclei-cve') AND NOT COALESCE(v.template_id, '') = ANY(%s))
                     OR (v.source = 'wpscan' AND EXISTS (SELECT 1 FROM "{run}" r WHERE r.service = 'wpscan' AND r.status = 'done' AND r.project_id = d.project_id
                                                         AND r.asset = left(lower(s.name), 255) AND r.scan_id > v.scan_history_id)))),
            linked AS (
                INSERT INTO "{link}" (vulnerability_id, vulnerabilitytags_id) SELECT id, %s FROM gone ON CONFLICT DO NOTHING)
            UPDATE "{vuln}" v SET not_seen_at = gone.day, not_seen_why = CASE WHEN gone.source = 'wpscan' THEN %s ELSE %s END
            FROM gone WHERE gone.id = v.id'''.format(**names), [held_ids(), tag.pk, WHY_WORDPRESS, WHY])


def unmark(apps, schema_editor):
    apps.get_model('startScan', 'VulnerabilityTags').objects.filter(name=TAG).delete()
    apps.get_model('startScan', 'Vulnerability').objects.filter(not_seen_at__isnull=False).update(not_seen_at=None, not_seen_why='')


class Migration(migrations.Migration):
    """Data only, one statement; no table is altered."""

    dependencies = [
        ('cveFeed', '0221_probe_address'),
        ('startScan', '0040_vulnerability_not_seen'),
    ]

    operations = [migrations.RunPython(mark, unmark)]
