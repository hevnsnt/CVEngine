from django.core.management.base import BaseCommand

from cveFeed import source_versions


class Command(BaseCommand):
    help = ('Read the page titles, Server headers, greetings and service fingerprints every current host\'s ports already store as product and version readings '
            '(cveFeed.source_versions, cveFeed.service_signatures), fill each host\'s web server field from the answers stored for its web ports, then correlate '
            'the hosts that moved and those whose port states only a range of versions. No request is made. A dry run by default: --apply writes.')

    def add_arguments(self, parser):
        parser.add_argument('--apply', action='store_true', help='write the readings and the matches (default: dry run, nothing written)')
        parser.add_argument('--dry-run', action='store_true', help='the default; accepted for clarity')

    def handle(self, *args, **options):
        apply = bool(options['apply']) and not options['dry_run']
        out = source_versions.catch_up_port_texts(apply=apply)
        self.stdout.write(f'Applied: {out["hosts"]} hosts; {out["readings"]} port readings held, {out["webservers"]} web server fields filled, '
                          f'{out["matches"]} CVE matches.' if apply
                          else f'Dry run: {out["hosts"]} hosts would have the text their ports store read and be correlated where it changes.')
