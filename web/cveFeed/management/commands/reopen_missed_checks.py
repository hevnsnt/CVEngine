"""Open again the CVE matches an older release closed because one check missed (cveFeed.fp_rules, ``not_reproduced``).

A check that ran and missed rules nothing out, so it closes nothing any more. The rules open each of those matches by themselves on the next pass over
its host; this does it at once for all of them. A match a person closed is not touched. A dry run by default; run once by itself after the update.

    python3 manage.py reopen_missed_checks
    python3 manage.py reopen_missed_checks --apply [--project slug]
"""
from django.core.management.base import BaseCommand

from ._finding_backfill import add_arguments, projects


class Command(BaseCommand):
    help = 'Open again the CVE matches that were closed because a check missed (a dry run unless --apply).'

    def add_arguments(self, parser):
        add_arguments(parser)

    def handle(self, *args, **opts):
        from cveFeed import fp_rules
        from cveFeed.models import CVEMatch
        count = 0
        for project in projects(opts):
            ids = list(CVEMatch._base_manager.filter(subdomain__target_domain__project=project, remediation_status='false_positive', remediation_by__isnull=True,
                                                     remediation_note__startswith=fp_rules.PREFIX[fp_rules.NOT_REPRODUCED]).order_by('pk').values_list('pk', flat=True))
            if opts['apply']:
                for start in range(0, len(ids), fp_rules.CHUNK):
                    count += fp_rules.apply_ids(ids[start:start + fp_rules.CHUNK])['reopened']
            else:
                count += len(ids)
        self.stdout.write(self.style.SUCCESS(f"{'opened' if opts['apply'] else 'would open'} {count} match(es) again that one missed check had closed"))
