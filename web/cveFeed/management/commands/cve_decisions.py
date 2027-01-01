"""How long new CVEs waited for a decision and how they ended, over every project of this server (cveFeed.cve_decision). Reads only."""
import json

from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = 'The time from the arrival of a CVE to its decision, and the share of each outcome, for the last 30 days. Reads only.'

    def add_arguments(self, parser):
        parser.add_argument('--json', action='store_true', help='print the rows as JSON')
        parser.add_argument('--sql', action='store_true', help='print the statement instead of running it')

    def handle(self, *args, **options):
        from cveFeed import cve_decision, upstream_templates
        if options['sql']:
            self.stdout.write(cve_decision.MEASURE_SQL)
            return
        rows, upstream = cve_decision.status(), upstream_templates.status()
        if options['json']:
            self.stdout.write(json.dumps({'decisions': rows, 'upstream_templates': upstream}))
            return
        if not rows:
            self.stdout.write('No CVE arrived in the last 30 days.')
        for row in rows:
            self.stdout.write(f"{row['cves']}: {row['outcome']} {row['decisions']:,} ({row['share_percent']}%), median {row['median_minutes']} min, 95% within {row['p95_minutes']} min, "
                              f"{row['later_than_an_hour']:,} later than an hour, reopened {row['reopened']:,} times")
        self.stdout.write(f"Upstream templates the installed release lacks: {upstream['missing']:,}, {upstream['known_exploited']:,} of them for known exploited CVEs; "
                          f"{upstream['passes']:,} pass the read-only gate, {upstream['refused']:,} do not, {upstream['not_judged']:,} are not judged")
