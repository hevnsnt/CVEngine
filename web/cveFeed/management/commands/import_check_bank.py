from django.core.management.base import BaseCommand, CommandError

from cveFeed import check_bank


class Command(BaseCommand):
    help = ('Import the shared check bank (docs/CHECK-BANK.md): detection records the AI model of another server wrote, each validated again here '
            'and used only for a CVE whose data matches and that has no record written by a person or by the model of this server. With --file, a '
            'local bank file with its .manifest.json beside it; otherwise the published bank (CVENGINE_CHECK_BANK_URL).')

    def add_arguments(self, parser):
        parser.add_argument('--file', help='a local bank file; <file>.manifest.json must be beside it')
        parser.add_argument('--seconds', type=int, default=3600, help='stop after this long; the next run resumes (default 3600)')

    def handle(self, *args, **options):
        if options['file']:
            try:
                manifest = check_bank.verify_file(options['file'])
            except (OSError, ValueError) as exc:
                raise CommandError(str(exc)) from None
            counts = check_bank.import_bank(options['file'], manifest['sha256'], seconds=options['seconds'])
        else:
            check_bank._set(check_bank.LANE_DONE, 0)  # a run by hand looks at the published file now, not after a day
            counts = check_bank.run_scheduled(seconds=options['seconds'])
        self.stdout.write(', '.join(f'{k} {v}' for k, v in counts.items()))
