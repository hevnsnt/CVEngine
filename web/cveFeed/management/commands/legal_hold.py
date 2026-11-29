"""Place, clear or list legal holds on the log tables (cveFeed.legal_holds).

  python manage.py legal_hold list
  python manage.py legal_hold place --project SLUG --reason "..." --reference "Case 24-123" --by "Jane Admin"
  python manage.py legal_hold place --token-id 42 --reason "..." --reference "..." --by "Jane Admin"
  python manage.py legal_hold clear 7 --reason "case closed" --by "Jane Admin"

While a hold is in force, the REST and MCP call logs and the audit rows of that project or API key are kept past their normal retention,
live and in the weekly archives. Each place and clear writes an audit row (legal.hold.place, legal.hold.clear) naming who and why.
"""
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = 'Place, clear or list legal holds that keep a project or API key\'s log rows past their normal retention.'

    def add_arguments(self, parser):
        sub = parser.add_subparsers(dest='step', required=True)
        sub.add_parser('list', help='holds in force (add --all for cleared ones too)').add_argument('--all', action='store_true')
        place = sub.add_parser('place', help='place a hold on one project or one API key')
        what = place.add_mutually_exclusive_group(required=True)
        what.add_argument('--project', help='the project slug')
        what.add_argument('--token-id', type=int, help='the API key id (Administration, API keys)')
        place.add_argument('--reason', required=True)
        place.add_argument('--reference', required=True, help='the court order, case or request reference')
        place.add_argument('--by', required=True, help='your name, as the record keeps it')
        clear = sub.add_parser('clear', help='clear a hold')
        clear.add_argument('hold_id', type=int)
        clear.add_argument('--reason', required=True)
        clear.add_argument('--by', required=True)

    def handle(self, *args, **opts):
        from cveFeed import legal_holds
        from cveFeed.models import LegalHold
        try:
            if opts['step'] == 'place':
                hold = legal_holds.place(by=opts['by'], reason=opts['reason'], reference=opts['reference'], project=opts.get('project'),
                                         token_id=opts.get('token_id'))
                self.stdout.write(f'placed hold {hold.pk} on {self._what(hold)} (reference {hold.reference})')
            elif opts['step'] == 'clear':
                hold = legal_holds.clear(opts['hold_id'], by=opts['by'], reason=opts['reason'])
                self.stdout.write(f'cleared hold {hold.pk} on {self._what(hold)}')
            else:
                holds = LegalHold.objects.all() if opts.get('all') else LegalHold.objects.filter(cleared_at__isnull=True)
                rows = list(holds.order_by('id'))
                if not rows:
                    self.stdout.write('no legal holds' + ('' if opts.get('all') else ' in force'))
                for hold in rows:
                    state = f'cleared {hold.cleared_at:%Y-%m-%d} by {hold.cleared_by}' if hold.cleared_at else 'in force'
                    self.stdout.write(f'{hold.pk}\t{self._what(hold)}\t{state}\tplaced {hold.placed_at:%Y-%m-%d} by {hold.placed_by}\t'
                                      f'{hold.reference}\t{hold.reason}')
        except legal_holds.HoldError as e:
            raise CommandError(str(e)) from e

    @staticmethod
    def _what(hold):
        return f'project {hold.project}' if hold.kind == 'project' else f'API key {hold.token_id} ({hold.token_name or "name unknown"})'
