from django.core.management.base import BaseCommand

from cveFeed import check_bank


class Command(BaseCommand):
    help = ('Write the detection records the AI model of this server wrote as a check bank file (docs/CHECK-BANK.md). Reads only: nothing in '
            'the database changes. Writes <out> and <out>.manifest.json (count, size, sha256, what was left out and why). Rules, manual and '
            'guided records, records whose CVE changed since the model read them, local-only CVEs and any record that names this server or '
            'looks like a secret stay out. The product name mappings this server\'s model wrote and the rules accepted, untouched by an '
            'administrator, follow as alias lines (public product names only); --no-aliases leaves them out.')

    def add_arguments(self, parser):
        parser.add_argument('--no-aliases', action='store_true', help='write the detection records only')
        parser.add_argument('--out', default='detection-bank.jsonl.gz', help='file to write (default detection-bank.jsonl.gz in the working directory)')

    def handle(self, *args, **options):
        manifest = check_bank.export_bank(options['out'], aliases=not options['no_aliases'])
        skipped = ', '.join(f'{k} {v}' for k, v in sorted(manifest['skipped'].items())) or 'none'
        models = ', '.join(f'{k} {v}' for k, v in sorted(manifest['models'].items())) or 'none'
        self.stdout.write(f"{options['out']}: {manifest['count']} record(s), {manifest['bytes']} bytes, sha256 {manifest['sha256']}")
        self.stdout.write(f'by model: {models}')
        self.stdout.write(f'left out: {skipped}')
        alias_skipped = ', '.join(f'{k} {v}' for k, v in sorted(manifest['alias_skipped'].items())) or 'none'
        self.stdout.write(f"name mappings: {manifest['aliases']}, left out: {alias_skipped}")
