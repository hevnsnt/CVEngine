"""User-visible copy is American English: the pages, the scripts' messages, API and MCP text, finding and report text, and the docs.

The check reads only what a person reads: template text and readable attributes, string literals that read as words (a space between words,
or a capitalized word), and documentation prose outside code spans and code blocks. Comments, docstrings and identifiers are not read, and
names that installed servers hold stay as they are: module and function names (``tls_catalogue``, ``normalise_sighting``), routes, settings
and environment names (``CVENGINE_BOUNTY_CATALOGUE``), and stored values. ``KEPT`` lists the stored values that read like words, with why.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / 'web'

BRITISH = re.compile(r'\b(' + '|'.join((
    r'centre[sd]?', r'colour(s|ed|ing|ful)?', r'organis(e|ed|es|ing|ation|ations)', r'optimis(e|ed|es|ing|ation)', r'prioritis(e|ed|es|ing)',
    r'recognis(e|ed|es|ing|able)', r'licence[sd]?', r'behaviour(s|al)?', r'favour(s|ed|ing|able|ite|ites)?', r'catalogue[sd]?', r'cancell(ed|ing)',
    r'enrol(s|ment|ments)?', r'analys(e|ed|ing)', r'defence[s]?', r'programme[sd]?', r'whilst', r'amongst', r'labell(ed|ing)', r'modell(ed|ing)',
    r'signall(ed|ing)', r'grey', r'ageing', r'utilis(e|ed|es|ing|ation)', r'summaris(e|ed|es|ing|ation)', r'synchronis(e|ed|es|ing)',
    r'normalis(e|ed|es|ing|ation)', r'sanitis(e|ed|es|ing|er)', r'authoris(e|ed|es|ing|ation)', r'customis(e|ed|es|ing|ation)',
    r'minimis(e|ed|es|ing)', r'maximis(e|ed|es|ing)', r'realis(e|ed|es|ing)', r'apologis(e|ed|es|ing)', r'serialis(e|ed|es|ing|ation)',
    r'honour(s|ed|ing|able)?', r'neighbour(s|ing|hood)?', r'artefact[s]?', r'judgement[s]?', r'fulfil(s|ment)?', r'learnt',
)) + r')\b', re.I)

# Stored or wire values that read like words. Changing them would break rows and clients that already hold them.
KEPT = (
    re.compile(r'cancelled by a person'),  # SentinelTask/AgentTask.error marker the brokers and the reviewer match on
    re.compile(r"\bcancelled: "),  # the reason prefix a refused task stores (address_guard, sentinel_broker)
    re.compile(r'\b(failed|completed|done), cancelled\b|\bcancelled\)'),  # the task status enum, value 'cancelled'
    re.compile(r'version or behaviour'),  # the generated-template evidence value 'behaviour' (API filter and field value)
)

SQL = re.compile(r'^\s*(SELECT|UPDATE|INSERT|DELETE|WITH)\b|\b(FROM|WHERE)\s+[a-z_]+')
LIT = re.compile(r"'((?:[^'\\\n]|\\.)*)'|\"((?:[^\"\\\n]|\\.)*)\"|`((?:[^`\\]|\\.)*)`")


def is_copy(text):
    return not SQL.search(text) and bool(re.search(r'[A-Za-z]\s+[A-Za-z]', text) or re.match(r'^[A-Z][a-z]+\b', text))


def hits(text):
    for keep in KEPT:
        text = keep.sub(' ', text)
    text = re.sub(r'`[^`]*`', ' ', text)
    text = re.sub(r'\S*[/_]\S*|\{[^}]*\}', ' ', text)  # paths, snake_case names and format fields are identifiers
    return [m.group(0) for m in BRITISH.finditer(text)]


def py_copy(src):
    src = re.sub(r'("""|\'\'\')[\s\S]*?\1', '', src)
    src = re.sub(r'(^\s*|\s\s)#.*$', r'\1', src, flags=re.M)
    return [m.group(1) if m.group(1) is not None else m.group(2) for m in LIT.finditer(src) if m.group(3) is None
            and is_copy(m.group(1) if m.group(1) is not None else m.group(2))]


def js_copy(src):
    src = re.sub(r'/\*[\s\S]*?\*/', '', src)
    src = re.sub(r'(^|[^:\'"`\\])//.*$', r'\1', src, flags=re.M)
    return [lit for lit in (m.group(1) or m.group(2) or m.group(3) or '' for m in LIT.finditer(src)) if is_copy(lit)]


def html_copy(src):
    src = re.sub(r'<!--[\s\S]*?--!?>|\{#[\s\S]*?#\}|\{%\s*comment\s*%\}[\s\S]*?\{%\s*endcomment\s*%\}', '', src)
    src = re.sub(r'<style\b[\s\S]*?</style[^>]*>', '', src, flags=re.I)
    out = [lit for m in re.finditer(r'<script\b[^>]*>([\s\S]*?)</script[^>]*>', src, re.I) for lit in js_copy(m.group(1))]
    body = re.sub(r'<script\b[\s\S]*?</script[^>]*>', '', src, flags=re.I)
    out += [m.group(2) for m in re.finditer(r'\b(alt|title|aria-label|placeholder|data-tip)="([^"]*)"', body)]
    out.append(re.sub(r'<[^>]*>', ' ', re.sub(r'\{%[\s\S]*?%\}|\{\{[\s\S]*?\}\}', ' ', body)))
    return out


def md_copy(src):
    return [re.sub(r'```[\s\S]*?```', ' ', src)]


def files():
    skip = ('/tests/', '/migrations/', '/vendor/', '/node_modules/')
    for path in sorted(WEB.rglob('*')):
        rel = str(path.relative_to(ROOT))
        if not path.is_file() or any(s in '/' + rel for s in skip):
            continue
        if path.suffix == '.py':
            yield rel, py_copy
        elif path.suffix == '.html':
            yield rel, html_copy
        elif path.suffix == '.js' and rel.startswith('web/static/'):
            yield rel, js_copy
    for path in sorted((ROOT / 'docs').rglob('*.md')):
        yield str(path.relative_to(ROOT)), md_copy
    yield 'README.md', md_copy


class AmericanEnglishTests(unittest.TestCase):
    def test_the_check_reads_copy_and_leaves_names_alone(self):
        self.assertEqual(hits('The rule is in the secrets catalogue.'), ['catalogue'])
        self.assertEqual(hits('Sign-in was cancelled, the colour is grey'), ['cancelled', 'colour', 'grey'])
        self.assertEqual(hits('see tls_catalogue.py and CVENGINE_BOUNTY_CATALOGUE or `normalise_sighting`'), [])
        self.assertEqual(hits("expire(task, 'cancelled by a person') and status (queued, failed, cancelled)"), [])
        self.assertEqual(hits('The scanner enrolls and is enrolled.'), [])
        self.assertEqual(py_copy("x = 'cancelled'  # the colour\ny = 'The colour'\n\"\"\"A docstring with behaviour.\"\"\""), ['The colour'])

    def test_user_visible_copy_is_american_english(self):
        bad = []
        for rel, read in files():
            try:
                src = (ROOT / rel).read_text(encoding='utf-8')
            except (UnicodeDecodeError, FileNotFoundError):
                continue
            for text in read(src):
                for word in hits(text):
                    bad.append(f'{rel}: {word}: {" ".join(text.split())[:120]}')
        self.assertEqual(bad, [], 'Use American spelling in copy people read:\n' + '\n'.join(sorted(set(bad))))


if __name__ == '__main__':
    unittest.main()
