"""Compare a candidate model with the current one on this install's own findings, offline (cveFeed.ai_compare). Changes nothing.

    python3 manage.py ai_compare build --out packets.jsonl
    python3 manage.py ai_compare send --packets packets.jsonl --out replies.jsonl --url https://RESOURCE.openai.azure.com/openai/v1/chat/completions \\
        --key-file key.env --model gpt-6-luna --triage-effort none --review-effort low --price 0.10,0.01,0.50 --max-usd 9
    python3 manage.py ai_compare score --packets packets.jsonl --replies replies.jsonl [--against other-replies.jsonl] --out report.json

The packets and replies hold finding evidence: keep them on this machine. ``send`` stops before the spend passes ``--max-usd``.
"""
import json

from django.core.management.base import BaseCommand, CommandError

from cveFeed import ai_compare


class Command(BaseCommand):
    help = 'Offline comparison of AI models on this install\'s findings: build packets, send them, score the replies (writes nothing).'

    def add_arguments(self, parser):
        parser.add_argument('step', choices=('build', 'send', 'score'))
        parser.add_argument('--out', required=True, help='The file to write (JSON lines for build and send, JSON for score).')
        parser.add_argument('--packets', help='The packets build wrote.')
        parser.add_argument('--seed', type=int, default=20261205)
        parser.add_argument('--url', help='An OpenAI-compatible chat completions URL.')
        parser.add_argument('--key-file', help='A file readable by its owner only, holding the API key.')
        parser.add_argument('--auth', choices=('api-key', 'bearer'), default='api-key', help='api-key for Azure OpenAI, bearer for OpenAI or a gateway.')
        parser.add_argument('--model')
        parser.add_argument('--triage-effort', default='none', choices=tuple(ai_compare.REASONING_ROOM))
        parser.add_argument('--review-effort', default='low', choices=tuple(ai_compare.REASONING_ROOM))
        parser.add_argument('--price', help='USD per million tokens: input,cached input,output.')
        parser.add_argument('--max-usd', type=float, help='Stop before the spend of this run passes this amount.')
        parser.add_argument('--spent', type=float, default=0.0, help='Spend already made under the same limit (earlier runs).')
        parser.add_argument('--workers', type=int, default=4)
        parser.add_argument('--replies')
        parser.add_argument('--against', help='Another run\'s replies on the same packets (run-to-run agreement).')

    def handle(self, *args, **o):
        if o['step'] == 'build':
            n = ai_compare.build(o['out'], seed=o['seed'], log=self.stdout.write)
            self.stdout.write(self.style.SUCCESS(f'{n} packets written to {o["out"]}'))
            return
        if not o['packets']:
            raise CommandError('--packets is required')
        packets = [json.loads(line) for line in open(o['packets'])]
        if o['step'] == 'send':
            missing = [name for name in ('url', 'key_file', 'model', 'price', 'max_usd') if o.get(name) in (None, '')]
            if missing:
                raise CommandError('send needs ' + ', '.join('--' + m.replace('_', '-') for m in missing))
            try:
                price = tuple(float(x) for x in o['price'].split(','))
                assert len(price) == 3
            except (ValueError, AssertionError):
                raise CommandError('--price is input,cached,output in USD per million tokens') from None
            try:
                key = ai_compare.read_key(o['key_file'])
            except (OSError, ValueError) as error:
                raise CommandError(str(error)) from None
            ai_compare.send(packets, o['out'], o['url'], key, o['model'], {'triage': o['triage_effort'], 'review': o['review_effort']}, price,
                            o['max_usd'], spent=o['spent'], workers=o['workers'], header=o['auth'], log=self.stdout.write)
            return
        if not o['replies']:
            raise CommandError('--replies is required')
        against = ai_compare.read_replies(o['against']) if o['against'] else None
        report, disagreements = ai_compare.score(packets, ai_compare.read_replies(o['replies']), against)
        with open(o['out'], 'w') as f:
            json.dump({**report, 'disagreements': disagreements}, f, indent=1)
        t, v = report['triage'], report['review']
        self.stdout.write(f"triage: {t.get('n', 0)} answered, decision agreement {t['group_agree_pct']}%, exact {t['exact_agree_pct']}%, "
                          f"missed real {t.get('missed_real', 0)} ({t.get('missed_real_hot', 0)} critical, high or KEV), invalid {t.get('invalid', 0)}")
        self.stdout.write(f"review: {v.get('n', 0)} answered, closures agreed {v['closed_agree_pct']}%, closes on real {v.get('close_on_real', 0)} "
                          f"({v.get('close_on_real_hot', 0)} critical, high or KEV), invalid {v.get('invalid', 0)}; spend ${report['usd']}")
