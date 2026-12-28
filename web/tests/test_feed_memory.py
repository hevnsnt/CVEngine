"""An idle feed worker gives back the memory a large feed parse took.

Two mechanisms keep a worker's memory after a parse is dropped. glibc raises its mmap threshold after the first large free, so later large
buffers come from the heap and their pages stay with the process (``MALLOC_MMAP_THRESHOLD_`` in celery-entrypoint.sh pins it; the idle timer's
``malloc_trim`` in cvengine/memory_return.py gives back what is free). A parsed JSON tree is also freed in pieces that small survivors pin
(cveFeed/intel.py ``iter_members`` decodes one member at a time, so the tree never exists).

The memory tests run in a fresh process, so the heap of this test run does not decide the numbers.
"""
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase

from cveFeed import intel
from cvengine import memory_return

WEB = Path(__file__).resolve().parent.parent
SCRIPT = WEB / 'celery-entrypoint.sh'


class MetasploitMembersTests(SimpleTestCase):
    def test_the_references_come_out_as_a_whole_document_parse_gives_them(self):
        members = {
            'exploit_a': {'fullname': 'exploit/multi/http/a', 'references': ['CVE-2021-44228', 'URL-https://example.com']},
            'exploit_b': {'fullname': 'exploit/linux/local/b', 'references': ['cve-2020-0001', 'CVE-2020-0002']},
            'key with "quotes" and \\ slash': {'fullname': 'auxiliary/x', 'references': ['CVE-2019-1111']},
            'not_a_module': 'text',
            'nulled': None,
        }
        expected = {'CVE-2021-44228': ['exploit/multi/http/a'], 'CVE-2020-0001': ['exploit/linux/local/b'],
                    'CVE-2020-0002': ['exploit/linux/local/b'], 'CVE-2019-1111': ['auxiliary/x']}
        self.assertEqual(intel.parse_metasploit(json.dumps(members).encode()), expected)

    def test_an_empty_or_blank_object_has_no_modules(self):
        self.assertEqual(intel.parse_metasploit(b'{}'), {})
        self.assertEqual(intel.parse_metasploit(b' {\n} \n'), {})

    def test_members_are_read_with_their_keys_unescaped(self):
        self.assertEqual(list(intel.iter_members('{ "a\\"b": 1 , "c" : [1, 2] }')), [('a"b', 1), ('c', [1, 2])])

    def test_a_file_that_is_not_one_object_is_refused_as_json_would_refuse_it(self):
        for bad in (b'', b'[]', b'{"a": {}} trailing', b'{"a": {},}', b'{"a": {"fullname":', b'{"a" {}}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                intel.parse_metasploit(bad)


def fresh_process(code, extra_env=None):
    """Run ``code`` in a new Python process with this project's settings and return its last printed line.

    The process runs on glibc's default allocator settings unless ``extra_env`` says otherwise (the worker's own setting is the entrypoint's)."""
    env = dict(os.environ, DJANGO_SETTINGS_MODULE='cvengine.settings')
    env.pop('MALLOC_MMAP_THRESHOLD_', None)
    env.update(extra_env or {})
    header = textwrap.dedent('''
        import gc, json, os
        import django
        django.setup()
        from cveFeed import intel
        from cvengine import gevent_gc

        def rss():
            with open('/proc/self/statm') as handle:
                return int(handle.read().split()[1]) * os.sysconf('SC_PAGE_SIZE') / (1 << 20)

        def metasploit_file(modules=8000):
            def module(i):
                return {'name': f'mod_{i}', 'fullname': f'exploit/linux/http/vendor_{i}_rce', 'rank': i % 7,
                        'description': ('Synthetic module description text. ' * 12).strip(), 'author': [f'author{i}', f'other{i}'],
                        'references': [f'CVE-2{i % 9}{i % 10}{i % 7}-{1000 + i}', f'URL-https://example.com/{i}', f'MSB-MS{i:05d}']
                                      + [f'EDB-{i * 3 + k}' for k in range(4)],
                        'platform': ['linux', 'windows'], 'arch': ['x86', 'x64', 'armle'],
                        'targets': [{'name': f't{k}', 'ret': 0x41414141 + k, 'opts': {'a': 'b' * 40}} for k in range(4)],
                        'options': {f'opt{k}': {'type': 'string', 'required': True, 'desc': 'x' * 120} for k in range(5)}}
            return json.dumps({f'exploit/linux/http/vendor_{i}': module(i) for i in range(modules)}).encode()
        ''')
    done = subprocess.run([sys.executable, '-c', header + textwrap.dedent(code)], cwd=WEB, env=env, capture_output=True, text=True, timeout=600)
    if done.returncode:
        raise AssertionError(done.stderr[-3000:])
    return done.stdout.strip().splitlines()[-1]


class FeedParseMemoryTests(SimpleTestCase):
    MEGABYTES_KEPT = 8  # what the idle worker may keep beyond its start after parsing: the results are dropped, so this is allocator noise

    def test_an_idle_worker_gives_back_what_its_feed_parses_left_in_the_heap(self):
        # the idle timer's ticks (cvengine/gevent_gc.py) after feed parses that were dropped, on glibc's default allocator settings
        growth = float(fresh_process('''
            raw = metasploit_file()
            gc.collect(); start = rss()
            for _ in range(2):
                out = intel.parse_metasploit(raw)
                del out
                gevent_gc.tick()
                gevent_gc.tick()
            print(round(rss() - start, 1))
            '''))
        self.assertLess(growth, self.MEGABYTES_KEPT, f'idle after two feed parses still holds {growth} MB')

    def test_a_worker_started_with_the_entrypoints_allocator_setting_keeps_nothing_after_a_parse(self):
        growth = float(fresh_process('''
            raw = metasploit_file()
            gc.collect(); start = rss()
            for _ in range(2):
                out = intel.parse_metasploit(raw)
                del out
                gc.collect()
            print(round(rss() - start, 1))
            ''', extra_env={'MALLOC_MMAP_THRESHOLD_': '131072'}))
        self.assertLess(growth, self.MEGABYTES_KEPT, f'two parses with the pinned mmap threshold still hold {growth} MB')

    def test_release_is_false_where_the_allocator_has_no_trim(self):
        with mock.patch.object(memory_return, '_trimmer', return_value=None):
            self.assertFalse(memory_return.release())


class WorkerMallocConfigTests(SimpleTestCase):
    def test_the_worker_processes_get_a_fixed_mmap_threshold_unless_the_operator_sets_one(self):
        text = SCRIPT.read_text()
        body = text[text.index('echo "Starting Celery Workers..."'):text.index('# --- start_lanes')] + 'echo "MMAP=$MALLOC_MMAP_THRESHOLD_"\n'
        for preset, expected in ((None, '131072'), ('262144', '262144')):
            env = {k: v for k, v in os.environ.items() if k != 'MALLOC_MMAP_THRESHOLD_'}
            if preset is not None:
                env['MALLOC_MMAP_THRESHOLD_'] = preset
            out = subprocess.run(['bash', '-c', body], capture_output=True, text=True, env=env, check=True).stdout
            self.assertIn(f'MMAP={expected}', out)
