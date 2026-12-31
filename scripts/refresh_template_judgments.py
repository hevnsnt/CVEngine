#!/usr/bin/env python3
"""Rebuild what cvENGINE knows about which installed nuclei templates can change a host (web/cveFeed/held_templates.py).

  python3 scripts/refresh_template_judgments.py --templates DIR [--write]     DIR holds the pinned nuclei-templates release
  python3 scripts/refresh_template_judgments.py --docs [--write]              only the table in docs/CHECK-BANK.md

Two files:

* web/cveFeed/data/template_judgments.json is not made by this script: one entry per template whose text was judged (by the build, an AI model, not by a person),
  with the sha256 of that text, the verdict
  (``changes``, ``does not change``, ``unsure``) and one sentence of why. This script never adds or changes a verdict. It says which entries no longer fit the
  release (the text changed, so the template is unjudged again) and which known exploited templates that can write have none.
* web/cveFeed/data/template_reads.json is made here: the templates that the scanner library does not call read-only (they repeat a request with a list of
  values, wait for a callback and so on) and that still send nothing but GET and HEAD requests, DNS questions or TLS handshakes. Whatever is in neither file and
  is not read-only by the library's own rule is held as not yet judged, so a new release starts held, never running.

This only reads files. It runs no template and sends nothing. Needs PyYAML and the scanner library (web/requirements.txt).
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / 'web' / 'cveFeed' / 'data'
JUDGMENTS, READS, DOCS = DATA / 'template_judgments.json', DATA / 'template_reads.json', ROOT / 'docs' / 'CHECK-BANK.md'
VERDICTS = ('changes', 'does not change', 'unsure')
START, END = '<!-- held templates: start (scripts/refresh_template_judgments.py --docs) -->', '<!-- held templates: end -->'

READING_METHODS = {'GET', 'HEAD'}
# the parts of a template that only read: http blocks are looked at request by request, dns asks a question, ssl shakes hands, whois looks a name up
READING_KEYS = {'id', 'info', 'variables', 'constants', 'http', 'requests', 'dns', 'ssl', 'whois', 'self-contained', 'stop-at-first-match', 'flow', 'signature'}
# a method named in a header or a field, which some servers follow instead of the method of the request
_OVERRIDE = re.compile(r'(?i)x-(?:http-)?method(?:-override)?["\']?\s*:|__requestverb|[?&]_method=|[?&]x-http-method')
# a second request inside the text of the first one (request smuggling, a pipeline)
_INNER = re.compile(r'(?m)(?:^|\\r\\n|\\n)\s*([A-Z]{3,12})\s+\S+\s+HTTP/\d')


def _load(text):
    import yaml
    try:
        return yaml.load(text, Loader=getattr(yaml, 'CSafeLoader', yaml.SafeLoader))
    except (yaml.YAMLError, RecursionError, ValueError):
        return None


def writes(text):
    """Why the template ``text`` can do more than read, or '': a request with a method other than GET or HEAD, a method override, or a protocol that can send
    anything (code, javascript, headless, tcp and the rest). A text that cannot be read can do anything."""
    doc = _load(text)
    if not isinstance(doc, dict):
        return 'its text cannot be read'
    other = sorted(str(key) for key in doc if str(key) not in READING_KEYS)
    if other:
        return f'it uses {", ".join(other)}'
    blocks = []
    for key in ('http', 'requests'):
        value = doc.get(key) or []
        if not isinstance(value, list) or not all(isinstance(block, dict) for block in value):
            return 'its requests cannot be read'
        blocks += value
    if not blocks and not {'dns', 'ssl', 'whois'} & set(doc):
        return 'it names no request'
    for block in blocks:
        if block.get('fuzzing'):
            return 'it fuzzes'
        if _OVERRIDE.search(json.dumps(block, default=str)):
            return 'it names another method in a header or a field'
        raws = block.get('raw') or []
        raws = [raws] if isinstance(raws, str) else raws
        methods = [str(block.get('method', 'GET')).upper()] if not raws or block.get('path') else []
        for raw in raws:
            lines = [line for line in str(raw).strip().splitlines() if not line.strip().startswith('@')]
            methods.append((' '.join(lines[:1]).split(None, 1) or ['?'])[0].upper())
            methods += _INNER.findall('\n'.join(lines))
        bad = sorted(set(methods) - READING_METHODS)
        if bad:
            return f'it sends {", ".join(bad)}'
    return ''


def reads(texts, index):
    """``{path: first 16 characters of the sha256}`` of the templates that only read and that the library's own rule does not already call read-only."""
    return {path: entry['sha256'][:16] for path, entry in sorted(index['templates'].items())
            if 'ro' in entry and 'refuse' not in entry and path in texts and not writes(texts[path])}


def table(judged):
    """The rows of docs/CHECK-BANK.md: every template that is held because of its verdict."""
    rows = ['| Template | What it does |', '| --- | --- |']
    for path, row in sorted(judged.items(), key=lambda item: (item[0].rsplit('/', 1)[-1], item[0])):
        if row['verdict'] != 'does not change':
            rows.append(f"| {path.rsplit('/', 1)[-1][:-5]} | {row['why'][0].upper()}{row['why'][1:]}.{' Not certain, so it is held.' if row['verdict'] == 'unsure' else ''} |")
    return '\n'.join(rows)


def with_table(text, judged):
    before, rest = text.split(START)
    return f'{before}{START}\n\n{table(judged)}\n\n{END}{rest.split(END)[1]}'


def dump(data, key):
    """One template a line, so a change reads as a diff of the templates it is about."""
    head = [f'{json.dumps(name)}: {json.dumps(value)},' for name, value in data.items() if name != key]
    items = sorted(data[key].items())
    return '\n'.join(['{', *head, f'"{key}": {{', *(f'{json.dumps(path)}: {json.dumps(row, sort_keys=True)}{"," if n < len(items) - 1 else ""}'
                                                    for n, (path, row) in enumerate(items)), '}}']) + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--templates', help='a directory holding the pinned nuclei-templates release')
    parser.add_argument('--docs', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args(argv)
    judged = json.loads(JUDGMENTS.read_text(encoding='utf-8'))
    if args.docs:
        text = DOCS.read_text(encoding='utf-8')
        new = with_table(text, judged['templates'])
        if args.write:
            DOCS.write_text(new, encoding='utf-8')
        print('the table is up to date' if new == text else 'the table was written' if args.write else 'the table is out of date')
        return 0 if args.write or new == text else 1
    if not args.templates:
        parser.error('name --templates or --docs')
    from cvengine_scanner import template_index
    index, texts = template_index.load(), {}
    for path, entry in index['templates'].items():
        file = Path(args.templates, *path.split('/'))
        raw = file.read_bytes() if file.is_file() else b''
        if hashlib.sha256(raw).hexdigest() == entry['sha256']:
            texts[path] = raw.decode('utf-8', 'replace')
    found = reads(texts, index)
    for path, row in sorted(judged['templates'].items()):
        now = index['templates'].get(path)
        if now is None or now['sha256'] != row['sha256']:
            print(f'{"not in this release" if now is None else "the text changed, read it again"}: {path}')
    for path in sorted(texts):
        tags = index['templates'][path].get('tags') or ()
        if 'kev' in tags and path not in judged['templates'] and path.startswith('http/') and writes(texts[path]):
            print(f'known exploited, can write, not judged: {path}')
    print(f"{index['nuclei_templates']}: {len(texts):,} of {len(index['templates']):,} texts read, {len(found):,} only read beyond the library's read-only set")
    if args.write:
        READS.write_text(dump({'about': 'Made by scripts/refresh_template_judgments.py from the methods and protocols a template names: templates outside the read-only set '
                                        'of the scanner library that send only GET and HEAD requests, DNS questions or TLS handshakes. Not judged, and not read one by one.',
                               'nuclei_templates': index['nuclei_templates'], 'templates': found}, 'templates'), encoding='utf-8')
    return 0


if __name__ == '__main__':
    sys.exit(main())
