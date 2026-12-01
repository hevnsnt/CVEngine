"""Delete log rows before their retention ends, for a court order or a lawful erasure request (cveFeed.legal_holds.erase).

  python manage.py erase_log_rows --table apicall --table mcpcall --table audit --username jdoe \\
      --reason "erasure request from the account holder" --reference "DSR-2026-014" --by "Jane Admin"          # counts only
  python manage.py erase_log_rows ... --confirm                                                                  # deletes

Tables: apicall (REST call log), mcpcall (MCP call log), audit (audit log). Select rows with any of --id, --token-id, --user-id, --username,
--project, --since and --until (all given must match). Without --confirm nothing is deleted: the command prints what would go. With it, the
matching rows are deleted from the live tables and from the weekly archives, and one legal.erasure audit row records who ran it, why, the
reference, the selection (a username only as a hash) and the counts, in the same transaction. Rows under a legal hold are never erased: clear
the hold first (manage.py legal_hold clear). Audit rows that are legal records (authorization to scan, opt-outs) are left unless
--include-legal-records is given; the legal.* rows (holds and earlier erasures) are never erased.
"""
import json

from django.core.management.base import BaseCommand, CommandError

TABLE_NAMES = {'apicall': 'ApiCall', 'mcpcall': 'McpCall', 'audit': 'AuditLog'}


class Command(BaseCommand):
    help = 'Delete log rows early for a court order or a lawful erasure request, with an audit record of who, why and the reference.'

    def add_arguments(self, parser):
        parser.add_argument('--table', action='append', choices=sorted(TABLE_NAMES), required=True, help='repeat for several tables')
        parser.add_argument('--id', dest='ids', action='append', type=int, help='a row id (repeat for several)')
        parser.add_argument('--token-id', type=int)
        parser.add_argument('--user-id', type=int)
        parser.add_argument('--username')
        parser.add_argument('--project', help='a project slug')
        parser.add_argument('--since', help='ISO date or time, inclusive')
        parser.add_argument('--until', help='ISO date or time, exclusive')
        parser.add_argument('--reason', required=True)
        parser.add_argument('--reference', required=True, help='the court order or request reference')
        parser.add_argument('--by', required=True, help='your name, as the record keeps it')
        parser.add_argument('--include-legal-records', action='store_true')
        parser.add_argument('--confirm', action='store_true', help='really delete; without it the command only counts')

    def handle(self, *args, **opts):
        from cveFeed import legal_holds
        tables = [TABLE_NAMES[t] for t in dict.fromkeys(opts['table'])]
        try:
            filters = legal_holds.normalise_filters(ids=opts.get('ids'), token_id=opts.get('token_id'), user_id=opts.get('user_id'),
                                                    username=opts.get('username'), project=opts.get('project'), since=opts.get('since'),
                                                    until=opts.get('until'))
        except ValueError as e:
            raise CommandError(f'bad selector: {e}') from e
        if not filters:
            raise CommandError('name at least one selector (--id, --token-id, --user-id, --username, --project, --since, --until)')
        for key in ('reason', 'reference', 'by'):
            if not str(opts.get(key) or '').strip():
                raise CommandError(f'--{key} is required')
        include = opts.get('include_legal_records', False)
        if not opts.get('confirm'):
            plan = legal_holds.plan_erasure(tables, filters, include_legal_records=include)
            self.stdout.write('would erase (nothing deleted; add --confirm):\n' + json.dumps(plan, indent=2, sort_keys=True))
            return
        try:
            result = legal_holds.erase(tables, filters, by=opts['by'], reason=opts['reason'], reference=opts['reference'],
                                       include_legal_records=include)
        except legal_holds.HoldError as e:
            raise CommandError(str(e)) from e
        self.stdout.write('erased:\n' + json.dumps(result, indent=2, sort_keys=True))
