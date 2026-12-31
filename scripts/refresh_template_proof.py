#!/usr/bin/env python3
"""Build web/cveFeed/data/template_proof.json: for every known exploited template of the pinned nuclei-templates release, whether a hit of it is proof.

    python3 scripts/refresh_template_proof.py --library PATH_OF_THE_SCANNER_LIBRARY --templates PATH_OF_A_NUCLEI_TEMPLATES_CHECKOUT [--accept-changed]

The verdicts come from the strict rule (cveFeed.template_proof.rule_reason) and from what a review of the text wrote in web/cveFeed/data/template_proof_reviews.json. A
review holds for the text it was written for: when a new release changed that text the review is left out and named, until someone read the new text and
ran this with --accept-changed. A text that is missing, or that is not the one the template index records, is never proof. Reads files only.
``--templates`` may also be a JSON file that maps each path to its text.
"""
import argparse
import hashlib
import json
import sys
import types
from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / 'web'
DATA = WEB / 'cveFeed' / 'data'


def text_reader(source):
    if source.is_file():
        texts = json.loads(source.read_text(encoding='utf-8'))
        return texts.get
    return lambda path: (source / path).read_text(encoding='utf-8') if (source / path).is_file() else None


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--library', required=True, type=Path, help='the folder that holds the cvengine_scanner package')
    parser.add_argument('--templates', required=True, type=Path)
    parser.add_argument('--accept-changed', action='store_true')
    opts = parser.parse_args()
    sys.path.insert(0, str(opts.library))
    package = types.ModuleType('cveFeed')  # the rule needs no Django: only its own module and the YAML loader beside it
    package.__path__ = [str(WEB / 'cveFeed')]
    sys.modules['cveFeed'] = package
    from cvengine_scanner import template_index

    from cveFeed import template_proof
    reviews = json.loads((DATA / 'template_proof_reviews.json').read_text(encoding='utf-8'))
    target = DATA / 'template_proof.json'
    before = {row['path']: row for row in json.loads(target.read_text(encoding='utf-8'))['templates']} if target.exists() else {}
    read, index = text_reader(opts.templates), template_index.load()['templates']
    rows, changed, missing = [], [], []
    for path in sorted(p for p, entry in index.items() if 'kev' in (entry.get('tags') or []) and str(entry.get('id') or '').upper().startswith('CVE-')):
        entry, text, review = index[path], read(path), reviews['reviews'].get(path)
        if text is None or hashlib.sha256(text.encode('utf-8')).hexdigest() != entry['sha256']:
            missing.append(path)
            text = None
        row = {'id': entry['id'], 'path': path, 'sha256': entry['sha256'], 'proof': False, 'basis': template_proof.UNREAD, 'why': template_proof.UNREAD_WHY, 'must': ''}
        old, pin = before.get(path), reviews['pins'].get(entry['id'])
        if review and pin and not entry['sha256'].endswith(pin):  # read the new text, then write its pin
            changed.append(path)
            review = None
        elif review and old and old['basis'] == template_proof.REVIEW and old['sha256'] != entry['sha256'] and not opts.accept_changed:
            changed.append(path)
            review = None
        if text is not None and review:
            row.update(proof=review['proof'], basis=template_proof.REVIEW, why=review['why'], must=review.get('must', ''))
        elif text is not None and (why := template_proof.rule_reason(text)):
            row.update(proof=True, basis=template_proof.RULE, why=why)
        rows.append(row)
    out = {'about': 'Built by scripts/refresh_template_proof.py. Whether a hit of an installed known exploited template is proof (cveFeed.template_proof).',
           'nuclei_templates': template_index.release(), 'bank': reviews['bank'], 'templates': rows}
    lines = json.dumps({k: v for k, v in out.items() if k != 'templates'}, indent=1)[:-2]
    target.write_text(lines + ',\n "templates": [\n  ' + ',\n  '.join(json.dumps(r) for r in rows) + '\n ]\n}\n', encoding='utf-8')
    by = {b: sum(r['basis'] == b for r in rows) for b in (template_proof.RULE, template_proof.REVIEW, template_proof.UNREAD)}
    print(f"{len(rows)} templates: {sum(r['proof'] for r in rows)} are proof, {sum(not r['proof'] for r in rows)} are not. By basis: {by}")
    print('reviews left out because the text changed:', changed or 'none')
    print('texts missing or not the indexed ones:', missing or 'none')


if __name__ == '__main__':
    main()
