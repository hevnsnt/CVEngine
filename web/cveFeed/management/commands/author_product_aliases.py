import json

from django.core.management.base import BaseCommand

from cveFeed import alias_author


class Command(BaseCommand):
    help = ('Product name mappings written by AI and checked by rules (docs/ALIAS-AUTHOR.md). --estimate lists the names that would be asked '
            'and what asking each once would cost, without asking the model, for both scopes: every unmapped name, and only the names with a '
            'CVE that can give a likely row (the default; CVENGINE_ALIAS_ALL_NAMES=1 widens it). --queue asks now: one scheduled run, within the daily cap and '
            'the AI dollar limits.')

    def add_arguments(self, parser):
        parser.add_argument('--estimate', action='store_true', help='count the names and price them; no model call')
        parser.add_argument('--queue', action='store_true', help='queue one run of questions now (needs an AI provider)')

    def handle(self, *args, **options):
        if options['queue']:
            self.stdout.write(json.dumps(alias_author.run(), default=str))
            return
        out = alias_author.estimate()
        self.stdout.write(f"names to ask: {out['names_all']} with every unmapped name, {out['names_likely']} with only the names whose CVEs can "
                          f"give a likely row (USD {out['usd_all']} before, USD {out['usd_likely']} after); in force: {out['scope']}, "
                          f"{out['names']} names, USD {out['usd']}")
        self.stdout.write(json.dumps(out, default=str, indent=1))
