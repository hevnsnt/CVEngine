"""No customer name appears in the repository: not in code, comments, tests, fixtures, docs or the CHANGELOG. Examples use made-up
names (Acme, Globex, Initech, example.com, *.example hosts).

The names are stored only as sha256 digests of their lowercase spelling, so this list is not itself a leak. Every text file is split
into lowercase letter and digit runs (so ``a.b-c_d`` gives ``a``, ``b``, ``c``, ``d``); each run is checked whole, and each run is also
checked for any slice of 5 to 32 characters, which finds a name inside a longer word or a joined host label.

To add a name, run this one line with the name as one lowercase word (no spaces or dots), and paste the printed digest into
CUSTOMER_NAME_DIGESTS. Never write the name itself into the repository, a commit message or a PR:

    python3 -c "import hashlib,getpass; print(hashlib.sha256(getpass.getpass('name: ').strip().lower().encode()).hexdigest())"

When this test fails, replace the name in the file it reports with a made-up one; never remove a digest to make it pass.
"""
import hashlib
import os
import re
import unittest
from unittest import mock

from django.conf import settings

# customer names, hashed so the list itself is not a leak
CUSTOMER_NAME_DIGESTS = frozenset({
    '86d625ecfd684082637fae24012f5cf86b8af2d6d724280822a30ff91d37f017',
    '0377383ec4961ad215e1ad655afdc9e4b0cc3102f1762cbb4cb74c22721b7d7c',
    '6f2cc1d88b31a607286795e71435e945b7e940a39172cb345215518d4e11ee1a',
    'b8eec51e524d1aee6aabd14a871e7ae7820efe4db7ae5f52ebd861193709b589',
    'd7feb900e6b02c9a74f9d06c7b6785847e0a84b0803c2bf59b5782886e29356d',
    '057f6199f05491f250451f9a19dca485d8f79a35f39dd55258bc415316c758b4',
    'a6389b6a62ca1a4e2bea09dbe934737fdb532059f4bb9c224315db6575fd5acf',
    '676cb75018edccf10fce6f376f2124e02c3293fa3fe8f953c75386198c714514',
    '1443b0215715d16d2edd70428eae588e2dc1b9a710f573e4f8b132f5a6e64fce',
    '11a3ecd249ebe1fa1c18bdbc693ddb662ee1a3d2adc7ce017988d300f465a0bb',
    '16da073edd98163200f20892c89fd53715ee2d95d561c02d40d4c9ca4839f31f',
    '7566dc419e1ee33554a158cf59f5c55e724eaffbe434fb8c16476e60a8db9213',
    '1f2b46996530519a60dbeb36d162420f36028361935fd88e3a187f311c9b05df',
    'b1598996bf03e22fb29b4217a1fa58e62305b4875a285cdfd627b79564b16760',
})

SLICE_MIN, SLICE_MAX = 5, 32
TOKEN = re.compile(r'[a-z0-9]+')
SKIP_DIRS = {'.git', 'node_modules', '__pycache__', '.venv', 'venv'}
# Third-party fingerprint data copied as published: it names hardware makers, which can share a word with a customer.
SKIP_PREFIXES = ('web/cveFeed/data/recog/',)
MAX_BYTES = 20 * 1024 * 1024


def _repo_root():
    return os.path.dirname(os.path.abspath(str(settings.BASE_DIR)))


def _digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _hits(token, seen):
    """True when the token, or any slice of it, is a listed name. ``seen`` caches tokens already judged."""
    if token in seen:
        return seen[token]
    hit = _digest(token) in CUSTOMER_NAME_DIGESTS
    if not hit and len(token) > SLICE_MIN:
        for size in range(SLICE_MIN, min(SLICE_MAX, len(token) - 1) + 1):
            if any(_digest(token[i:i + size]) in CUSTOMER_NAME_DIGESTS for i in range(len(token) - size + 1)):
                hit = True
                break
    seen[token] = hit
    return hit


def _text_files(root):
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = os.path.join(folder, name)
            rel = os.path.relpath(path, root).replace(os.sep, '/')
            if rel.startswith(SKIP_PREFIXES) or os.path.islink(path):
                continue
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    continue
                with open(path, 'rb') as fh:
                    data = fh.read()
            except OSError:
                continue
            if b'\0' in data:
                continue  # binary: an image or archive
            yield rel, data.decode('utf-8', errors='replace')


def find_customer_names(root):
    seen, found = {}, []
    for rel, text in _text_files(root):
        for number, line in enumerate(text.lower().splitlines(), 1):
            if any(_hits(token, seen) for token in TOKEN.findall(line)):
                found.append(f'{rel}:{number}')
    return found


class HelperTests(unittest.TestCase):
    """The checker itself, run on a made-up word so no real name is needed here."""

    def named(self, text):
        return any(_hits(token, {}) for token in TOKEN.findall(text.lower()))

    def test_whole_token_slice_and_separators(self):
        with mock.patch(f'{__name__}.CUSTOMER_NAME_DIGESTS', frozenset({_digest('initechx')})):
            for text in ('InitechX', 'mail.initechx.example', 'a-initechx-b', 'my_initechx_co', 'BigInitechXCorp', '/cve/initechx/hosts/'):
                self.assertTrue(self.named(text), text)
            for text in ('initech x', 'initech-x.example', 'globex.example'):
                self.assertFalse(self.named(text), text)


class NoCustomerNameTests(unittest.TestCase):
    def test_no_tracked_text_file_names_a_customer(self):
        found = find_customer_names(_repo_root())
        self.assertEqual(found, [], 'a customer name is in these lines: replace it with a made-up name (Acme, Globex, *.example)')

