"""Widen stored CVE ranges from NVD's CPE applicability, per release branch (cveFeed.range_crosscheck, issue 1161).

Covers the CVEs that already have a match. A dry run unless --apply: it lists the CVEs whose stored ranges would widen and writes nothing
but the NVD cache. With --apply the widened ranges are written and each changed CVE is marked for re-correlation. NVD is sent the CVE ID
only, one request at a time, and each record is cached on disk. CVENGINE_NVD_API_KEY raises NVD's keyless rate limit.

    python3 manage.py crosscheck_nvd
    python3 manage.py crosscheck_nvd --apply
"""
from django.core.management.base import BaseCommand

from cveFeed import range_crosscheck


class Command(BaseCommand):
    help = "Widen stored CVE ranges from NVD's CPE applicability, per release branch (a dry run unless --apply)."

    def add_arguments(self, parser):
        parser.add_argument("--apply", action="store_true", help="Write the widened ranges. Without it the command only reports.")

    def handle(self, *args, **opts):
        result = range_crosscheck.backfill(apply=opts["apply"])
        verb = "widened" if opts["apply"] else "would widen"
        for cve_id, changed in sorted(result["cves"].items()):
            self.stdout.write(f"{verb} {cve_id}: {changed} range(s)")
        for cve_id in result["failed"]:
            self.stdout.write(self.style.WARNING(f"NVD did not answer for {cve_id}: left as stored"))
        if not result["cves"]:
            self.stdout.write(self.style.SUCCESS("nothing to widen: every stored range already matches NVD's branches"))
        elif not opts["apply"]:
            self.stdout.write(self.style.SUCCESS("dry run: nothing was written (run again with --apply)"))
        else:
            self.stdout.write(self.style.SUCCESS("marked for re-correlation; the next correlate_refreshed_cves run matches them"))
