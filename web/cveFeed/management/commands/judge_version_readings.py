"""Judge the versions earlier validations read against the affected ranges of their CVEs (cveFeed.proof.judge_readings).

A validation of an older release compared the version it read with one range only, the one the match was made on. A match that carried none stayed undecided
although the version was read, and a version inside another range of the CVE was called outside. This reads the stored steps again: a fixed version of the
matched service rules the match out, with the reading stored, an affected one is named as such, and a ruling that no longer holds is taken back. It sends
nothing to a host and closes nothing. A dry run by default; run once by itself after the update.

    python3 manage.py judge_version_readings
    python3 manage.py judge_version_readings --apply [--project slug]
"""
from django.core.management.base import BaseCommand

from ._finding_backfill import add_arguments, projects


class Command(BaseCommand):
    help = 'Judge the versions earlier validations read against the ranges of their CVEs (a dry run unless --apply).'

    def add_arguments(self, parser):
        add_arguments(parser)

    def handle(self, *args, **opts):
        from cveFeed import proof
        total = {'read': 0, 'changed': 0, 'ruled_out': 0}
        for project in projects(opts):
            out = proof.judge_readings(project_id=project.pk, apply=opts['apply'])
            total = {key: total[key] + out[key] for key in total}
        self.stdout.write(self.style.SUCCESS(f"{'changed' if opts['apply'] else 'would change'} {total['changed']} of {total['read']} finding(s) with a version that was read, "
                                             f"{total['ruled_out']} of them ruled out by it"))
