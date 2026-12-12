import json

from django.core.management.base import BaseCommand

from cveFeed import alias_author


class Command(BaseCommand):
    help = ('Product name mappings written by AI and checked by rules (docs/ALIAS-AUTHOR.md). --estimate lists the names that would be asked '
            'and what asking each once would cost, without asking the model. --queue asks now: one scheduled run, within the daily cap and '
            'the AI dollar limits.')

    def add_arguments(self, parser):
        parser.add_argument('--estimate', action='store_true', help='count the names and price them; no model call')
        parser.add_argument('--queue', action='store_true', help='queue one run of questions now (needs an AI provider)')

    def handle(self, *args, **options):
        if options['queue']:
            self.stdout.write(json.dumps(alias_author.run(), default=str))
            return
        self.stdout.write(json.dumps(alias_author.estimate(), default=str, indent=1))
