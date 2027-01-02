"""The nuclei expressions of a template's matchers, evaluated on a fixture response without running anything.

``templatefixture`` could test word, regex, status, binary and size matchers. A ``dsl`` matcher ended the draft with "cannot be tested offline", although
the allowlist lets a check use one and most upstream templates do. This evaluates the small part of the language the allowlist accepts
(``check_allowlist.FUNCTIONS`` that only compute on their arguments, comparison, logic, parentheses) the way the scanner does. Whatever it is not sure of
raises ``Unsupported``, so a draft is refused and never trusted blind. It makes the offline test wider, not the gate: every other gate stays in front of it.
"""
import base64
import binascii
import hashlib
import re
from urllib.parse import quote, unquote

from cveFeed import check_allowlist

MAX_TEXT = 200_000


class Unsupported(Exception):
    """The expression uses something this evaluator does not know for certain."""


def _unescape(raw):
    """A string literal as the scanner reads it: a backslash gives the character after it, so ``\\\\d`` is ``\\d`` and ``\\d`` is ``d``."""
    return re.sub(r'\\(.)', r'\1', raw[1:-1], flags=re.S)


def _tokens(expr):
    out, pos = [], 0
    while pos < len(expr):
        found = check_allowlist._TOKEN.match(expr, pos)
        if found is None:
            raise Unsupported(f'the character {expr[pos]!r} in an expression')
        pos = found.end()
        if found.lastgroup:
            out.append((found.lastgroup, found.group(found.lastgroup)))
    return out


def _text(value):
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _version(text):
    """The numbers of a plain version, or None: a letter, a build or a pre-release is not compared here."""
    found = re.fullmatch(r'\s*v?(\d{1,9}(?:\.\d{1,9}){0,5})\s*', text)
    return tuple(int(n) for n in found.group(1).split('.')) if found else None


def _compare(version, *constraints):
    have = _version(_text(version))
    if have is None:
        if not _text(version).strip():
            return False  # the scanner has no version to compare: no match
        raise Unsupported('compare_versions of a version that is not plain numbers')
    for text in constraints:
        for one in _text(text).split(','):
            found = re.fullmatch(r'\s*(<=|>=|==|=|!=|<|>)?\s*(\S+)\s*', one)
            want = _version(found.group(2)) if found else None
            if want is None:
                raise Unsupported(f'compare_versions with {one[:40]!r}')
            size = max(len(have), len(want))
            a, b = have + (0,) * (size - len(have)), want + (0,) * (size - len(want))
            if not {'<': a < b, '>': a > b, '<=': a <= b, '>=': a >= b, '!=': a != b}.get(found.group(1) or '=', a == b):
                return False
    return True


def _decode(call, text):
    try:
        return call(_text(text)).decode('latin-1')
    except (binascii.Error, ValueError):
        raise Unsupported('a value that cannot be decoded') from None


def _functions(regex):
    def strings(call):
        return lambda *args: call(*map(_text, args))
    return {
        'contains': strings(lambda text, part: part in text), 'contains_all': strings(lambda text, *parts: all(p in text for p in parts)),
        'contains_any': strings(lambda text, *parts: any(p in text for p in parts)), 'starts_with': strings(lambda text, *parts: text.startswith(parts)),
        'ends_with': strings(lambda text, *parts: text.endswith(parts)), 'equals_any': strings(lambda text, *parts: text in parts),
        'line_starts_with': strings(lambda text, *parts: any(line.startswith(parts) for line in text.split('\n'))),
        'line_ends_with': strings(lambda text, *parts: any(line.endswith(parts) for line in text.split('\n'))),
        'regex': strings(lambda pattern, text: regex(pattern, text)), 'regex_all': strings(lambda text, *patterns: all(regex(p, text) for p in patterns)),
        'regex_any': strings(lambda text, *patterns: any(regex(p, text) for p in patterns)), 'compare_versions': _compare,
        'len': lambda value: float(len(_text(value).encode('utf-8', 'replace'))), 'to_lower': strings(str.lower), 'to_upper': strings(str.upper),
        'trim': strings(lambda text, chars: text.strip(chars)), 'trim_left': strings(lambda text, chars: text.lstrip(chars)), 'trim_right': strings(lambda text, chars: text.rstrip(chars)),
        'trim_space': strings(str.strip), 'trim_prefix': strings(str.removeprefix), 'trim_suffix': strings(str.removesuffix),
        'replace': strings(lambda text, old, new: text.replace(old, new)[:MAX_TEXT]), 'reverse': strings(lambda text: text[::-1]), 'concat': strings(lambda *parts: ''.join(parts)[:MAX_TEXT]),
        'to_string': _text, 'to_number': _number, 'base64': strings(lambda text: base64.b64encode(text.encode()).decode()), 'base64_decode': lambda text: _decode(base64.b64decode, text),
        'hex_encode': strings(lambda text: text.encode().hex()), 'hex_decode': lambda text: _decode(binascii.unhexlify, text), 'url_encode': strings(lambda text: quote(text, safe='')),
        'url_decode': strings(unquote), 'md5': strings(lambda text: hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()),
        'sha1': strings(lambda text: hashlib.sha1(text.encode(), usedforsecurity=False).hexdigest()), 'sha256': strings(lambda text: hashlib.sha256(text.encode()).hexdigest()),
    }


def _number(value):
    try:
        return float(_text(value))
    except ValueError:
        raise Unsupported('a text that is not a number') from None


class _Reader:
    def __init__(self, expr, names, regex, functions=None):
        self.tokens, self.at, self.names, self.functions = _tokens(expr), 0, names, {**_functions(regex), **(functions or {})}

    def peek(self):
        return self.tokens[self.at] if self.at < len(self.tokens) else ('end', '')

    def take(self, *ops):
        kind, value = self.peek()
        if kind == 'op' and value in ops:
            self.at += 1
            return value
        return ''

    def need(self, op):
        if not self.take(op):
            raise Unsupported(f'an expression without the {op!r} it needs')

    def any_of(self):
        out = self.all_of()
        while self.take('||'):
            right = self.all_of()  # both sides are read: a part that is not understood is never skipped
            out = _bool(out) or _bool(right)
        return out

    def all_of(self):
        out = self.compared()
        while self.take('&&'):
            right = self.compared()
            out = _bool(out) and _bool(right)
        return out

    def compared(self):
        left = self.added()
        op = self.take('==', '!=', '>=', '<=', '>', '<')
        if not op:
            return left
        right = self.added()
        if op in ('==', '!='):
            if type(left) is not type(right):
                raise Unsupported('a comparison of two kinds of value')
            return (left == right) is (op == '==')
        if not isinstance(left, float) or not isinstance(right, float):
            raise Unsupported('an order of two values that are not numbers')
        return {'>=': left >= right, '<=': left <= right, '>': left > right, '<': left < right}[op]

    def added(self):
        out = self.one()
        while op := self.take('+', '-'):
            right = self.one()
            if isinstance(out, float) and isinstance(right, float):
                out = out + right if op == '+' else out - right
            elif op == '+' and isinstance(out, str) and isinstance(right, str):
                out = (out + right)[:MAX_TEXT]
            else:
                raise Unsupported('a sum of two kinds of value')
        return out

    def one(self):
        if self.take('!'):
            return not _bool(self.one())
        if self.take('('):
            out = self.any_of()
            self.need(')')
            return out
        kind, value = self.peek()
        self.at += 1
        if kind == 'str':
            return _unescape(value)
        if kind == 'num':
            return float(value)
        if kind != 'id':
            raise Unsupported(f'{value or "the end"!r} in an expression')
        if self.take('('):
            args = []
            if not self.take(')'):
                args.append(self.any_of())
                while self.take(','):
                    args.append(self.any_of())
                self.need(')')
            if value not in self.functions:
                raise Unsupported(f'the helper {value}()')
            try:
                return self.functions[value](*args)
            except TypeError:
                raise Unsupported(f'the helper {value}() with {len(args)} values') from None
        if value in ('true', 'false'):
            return value == 'true'
        if value not in self.names:
            raise Unsupported(f'the name {value!r}')
        return self.names[value]


def _bool(value):
    if not isinstance(value, bool):
        raise Unsupported('a value where a condition is needed')
    return value


def true(expr, names, regex, functions=None):
    """Whether the expression holds. ``names``: ``{name: text or float}`` of the response and the template's own variables. ``regex(pattern, text)``: the
    caller's bounded regular expression search. ``functions``: helpers that take the place of the ones here."""
    reader = _Reader(expr, names, regex, functions)
    out = _bool(reader.any_of())
    if reader.peek()[0] != 'end':
        raise Unsupported(f'{reader.peek()[1]!r} in an expression')
    return out
