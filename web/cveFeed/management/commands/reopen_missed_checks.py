"""Open again the CVE matches an older release closed because one check missed (cveFeed.fp_rules, ``not_reproduced``).

A check that ran and missed rules nothing out, so it closes nothing any more. The rules open each of those matches by themselves on the next pass over
its host; this does it for all of them. A match a person closed is not touched. A dry run by default; run once by itself after the update.

One run opens at most ``--limit`` matches (``PER_RUN``), the known exploited ones first, and the project's activity line says how many. With some left it
stops with ``upgrade_backfills.Unfinished``, which says how many opened and how many are left, and the next run of the update list goes on.

    python3 manage.py reopen_missed_checks
    python3 manage.py reopen_missed_checks --apply [--project slug] [--limit 500]
"""
from django.core.management.base import BaseCommand

from ._finding_backfill import add_arguments, projects

PER_RUN = 500


class Command(BaseCommand):
    help = 'Open again the CVE matches that were closed because a check missed (a dry run unless --apply).'

    def add_arguments(self, parser):
        add_arguments(parser)
        parser.add_argument('--limit', type=int, default=PER_RUN, help=f'The most matches one run opens, over all projects (default {PER_RUN}).')

    def handle(self, *args, **opts):
        from cveFeed import fp_rules, upgrade_backfills
        from cveFeed.models import CVEMatch
        limit, count, left = max(1, opts['limit']), 0, 0
        for project in projects(opts):
            ids = list(CVEMatch._base_manager.filter(subdomain__target_domain__project=project, remediation_status='false_positive', remediation_by__isnull=True,
                                                     remediation_note__startswith=fp_rules.PREFIX[fp_rules.NOT_REPRODUCED])
                       .order_by('-cve_entry__kev', '-cve_entry__cvss', 'pk').values_list('pk', flat=True))
            if not opts['apply']:
                count += len(ids)
                continue
            tried = opened = 0
            while tried < len(ids) and count + opened < limit:
                part = ids[tried:tried + min(fp_rules.CHUNK, limit - count - opened)]
                opened += fp_rules.apply_ids(part)['reopened']
                tried += len(part)
            count, left = count + opened, left + len(ids) - tried  # ``fp_rules.write`` writes the project's activity line, with the number
        self.stdout.write(self.style.SUCCESS(f"{'opened' if opts['apply'] else 'would open'} {count} match(es) again that one missed check had closed"
                                             + (f', {left} left for the next run' if left else '')))
        if left:
            raise upgrade_backfills.Unfinished(f'{count} matches opened again in this run and {left} more to go; the next run goes on from there.')
