from django.core.management.base import BaseCommand

from cveFeed import port_trim


class Command(BaseCommand):
    help = ('Set aside the ports that are not services: on an address that accepts connections on every port, an open TCP port that was asked what runs there '
            'and said nothing is no longer scanned, counted or listed (the row stays, in state unproven), and a low finding that rests on such a port alone, '
            'with no evidence of its own, closes. A dry run by default: --apply writes.')

    def add_arguments(self, parser):
        parser.add_argument('--apply', action='store_true', help='write the changes (default: dry run, nothing written)')
        parser.add_argument('--dry-run', action='store_true', help='the default; accepted for clarity')

    def handle(self, *args, **options):
        apply = bool(options['apply']) and not options['dry_run']
        out = port_trim.settle(apply=apply)
        self.stdout.write(f'{"Applied" if apply else "Dry run"}: {out["addresses"]} addresses accept connections on every port, with {out["services"]} real '
                          f'services; {out["set_aside"]} of their {out["unproven"]} unproven ports {"set aside" if apply else "would be set aside"}, '
                          f'{out["restored"]} {"counted" if apply else "would be counted"} again, {out["kept"]} kept because a check read them or an open finding rests on them, '
                          f'{out["closed"]} findings {"closed" if apply else "would close"}.')
