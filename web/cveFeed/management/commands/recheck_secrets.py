"""Re-check the stored exposed secrets after the update that brought credential triage (cveFeed.secret_triage.recheck has the rules): close
the restricted and unusable ones as false positives from what is already known, re-rate the rest, and queue a validating secrets scan of every
host that still serves an open secret, so each credential is checked with its provider, its value is stored and an active one's access is
mapped. Run once as an update step (cveFeed.upgrade_backfills). A dry run by default.

    python3 manage.py recheck_secrets
    python3 manage.py recheck_secrets --apply
"""
from django.core.management.base import BaseCommand

from cveFeed import secret_triage


class Command(BaseCommand):
    help = 'Re-check the stored exposed secrets: close the restricted ones, re-rate the rest, queue their check (a dry run unless --apply).'

    def add_arguments(self, parser):
        parser.add_argument('--apply', action='store_true', help='Save and queue. Without it the command only says what it would do.')
        parser.add_argument('--dry-run', action='store_true', help='the default; accepted for clarity')

    def handle(self, *args, **opts):
        secret_triage.recheck(apply=bool(opts['apply']) and not opts['dry_run'], write=self.stdout.write)
