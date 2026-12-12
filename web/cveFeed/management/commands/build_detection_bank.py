from django.core.management.base import BaseCommand, CommandError

from cveFeed import check_bank


class Command(BaseCommand):
    help = ('Merge check bank exports (manage.py export_check_bank, each with its .manifest.json beside it) into the one bank file servers '
            'fetch: every line validated again, one record per CVE and one name mapping per product. Uses no database (docs/CHECK-BANK.md).')

    def add_arguments(self, parser):
        parser.add_argument('inputs', nargs='+', help='export files')
        parser.add_argument('--out', default='detection-bank.jsonl.gz', help='file to write (default detection-bank.jsonl.gz)')

    def handle(self, *args, **options):
        try:
            manifest = check_bank.build_bank(options['inputs'], options['out'])
        except (OSError, ValueError) as exc:
            raise CommandError(str(exc)) from None
        merged = ', '.join(f'{k} {v}' for k, v in manifest['merged'].items())
        self.stdout.write(f"{options['out']}: {manifest['count']} record(s), {manifest['aliases']} name mapping(s), {manifest['bytes']} bytes, sha256 {manifest['sha256']}; {merged}")
