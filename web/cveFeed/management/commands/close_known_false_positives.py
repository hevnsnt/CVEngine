"""Apply cvENGINE's own false-positive rules (cveFeed.fp_rules) to the CVE matches already stored: the one-time pass an update runs.

Closes, as automatic false positives with the reason in the note, the open CVE matches of the current inventory that nobody worked and that

* the distribution's tracker lists as fixed in the build the host runs (``distro_backport``),
* rest on a web server banner read from a CDN, WAF or hosting edge the host's DNS points at (``cdn_edge``),
* rest on a version string alone and that cvENGINE's own check did not reproduce (``not_reproduced``),

and reopens any match such a rule closed that it no longer holds for. Each closure is in the finding's audit trail and the activity feed, and a person
reopens one with the ordinary status change. Idempotent. A dry run by default (counts per rule); ``--apply`` writes. Runs once by itself after the
update (``cveFeed.upgrade_backfills``).

    python3 manage.py close_known_false_positives
    python3 manage.py close_known_false_positives --apply [--project slug]
"""
from django.core.management.base import BaseCommand

from ._finding_backfill import add_arguments, projects


class Command(BaseCommand):
    help = ("Close the CVE matches cvENGINE's own rules show are not real (distribution backport, CDN edge banner, not reproduced by "
            'its own check), and reopen the ones a rule closed that it no longer holds for. A dry run by default: --apply writes.')

    def add_arguments(self, parser):
        add_arguments(parser)

    def handle(self, *args, **opts):
        from cveFeed import fp_rules
        apply = bool(opts['apply'])
        chosen = [p.pk for p in projects(opts)] if opts.get('project') else None
        out = fp_rules.sweep(apply_changes=apply, project_ids=chosen)
        parts = ', '.join(f'{fp_rules.LABELS[rule]} {out[rule]}' for rule in fp_rules.CLOSING)
        total = sum(out[rule] for rule in fp_rules.CLOSING)
        if apply:
            self.stdout.write(f'Applied: {total} of {out["matches"]} CVE matches closed ({parts}), {out["reopened"]} reopened.')
        else:
            self.stdout.write(f'Dry run: {total} of {out["matches"]} CVE matches would close ({parts}), {out["reopened"]} would reopen.')
