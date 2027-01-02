"""Give the stored CVEs whose list of fixed releases was read as its oldest fix the whole list (cveFeed.intel.repair_fix_lists, cveFeed.fix_lists).

JetBrains writes CVE-2026-63077 (TeamCity, known exploited) as ``lessThan: "2026.1.3, 2025.11.7"``: one fix per release line. Older releases stored
``fixed: 2025.11.7`` alone, so TeamCity 2026.1.2 read "not affected". The same list written as ``changes`` (Palo Alto's, HashiCorp's, Erlang's and nginx's
records) ended at its oldest fix too. A stored range does not show what was lost, so the release names the CVEs whose record has such a list
(``data/fix_list_cves.json``, 514 of the whole CVE List); this reads the CVE List record of those that are stored here, and of the CVEs published since the
list was made that are known exploited or name several versions in a row. A changed CVE is marked for re-correlation and its "not affected" decisions are due.

A dry run by default: it counts the CVEs whose record it would read. With --apply it reads them in bounded passes (--limit records each) from where the last
run stopped, as repair_open_ranges does (the same waits for a record GitHub does not serve at once, the same restart of the walk when one still fails).

    python3 manage.py repair_fix_lists
    python3 manage.py repair_fix_lists --apply
"""
from django.core.management.base import BaseCommand, CommandError

from cveFeed import intel


class Command(BaseCommand):
    help = "Read lists of fixed releases that were stored as their oldest fix again, on stored CVEs (a dry run unless --apply)."

    def add_arguments(self, parser):
        parser.add_argument("--apply", action="store_true", help="Read the records and write the ranges. Without it the command only counts.")
        parser.add_argument("--limit", type=int, default=200, help="CVE List records to read per pass. Default 200.")
        parser.add_argument("--passes", type=int, default=100, help="Most passes in this run. Default 100.")
        parser.add_argument("--reset", action="store_true", help="Start from the first stored CVE instead of where the last run stopped.")

    def handle(self, *args, **opts):
        if opts["reset"]:
            intel.reset_fix_lists()
        if not opts["apply"]:
            count = intel.fix_list_candidates().count()
            self.stdout.write(self.style.SUCCESS(f"dry run: {count} stored CVEs would have their CVE List record read for a list of fixed releases "
                                                 "(run again with --apply)"))
            return
        total = {"scanned": 0, "updated": 0, "failed": 0, "skipped": 0}
        failed_ids, skipped_ids = [], []
        for _ in range(max(1, opts["passes"])):
            out = intel.repair_fix_lists(limit=max(1, opts["limit"]))
            for key in total:
                total[key] += out[key]
            failed_ids += out["failed_ids"]
            skipped_ids += out["skipped_ids"]
            if out["done"]:
                break
        summary = (f"lists of fixes: {total['scanned']} CVEs looked at, {total['updated']} got the fix of every release line and were marked for "
                   f"re-correlation, {total['failed']} records unreadable")
        if skipped_ids:
            summary += f", {total['skipped']} left as stored because their record cannot be read ({', '.join(skipped_ids[:10])})"
        if failed_ids:
            intel.reset_fix_lists()  # the next run walks again; a CVE that got its list is not changed twice
            raise CommandError(summary + f" ({', '.join(failed_ids[:10])}); the walk starts again at the next run")
        self.stdout.write(self.style.SUCCESS(summary))
