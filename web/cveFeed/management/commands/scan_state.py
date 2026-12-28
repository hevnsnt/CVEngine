"""Print the scan state the server reports in its health document (cveFeed/scan_state.py), as one JSON line.

    python3 manage.py scan_state

The overlay's cvl-health.sh runs it inside the web container and takes the last line, the same way it reads cvl_firstday. Nothing is changed.
"""
import json

from django.core.management.base import BaseCommand

from cveFeed.scan_state import scan_state


class Command(BaseCommand):
    help = "Print the watchdog's scan state as the health document's scans object: one JSON line."

    def handle(self, *args, **options):
        self.stdout.write(json.dumps(scan_state()))
