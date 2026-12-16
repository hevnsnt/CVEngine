"""The stable identity of a CVE match (issue 1117: one finding, one key, across rescans).

Every scan stores its hosts again (``startScan.Subdomain`` has one row per scan), so each rescan wrote a new ``CVEMatch`` row with a new
numeric id for the same CVE on the same host. The key names the finding itself, not the row: the project, the host name (case
folded), the kind (``cve``), the CVE id, the source and the product name with everything but letters and digits removed. A version
is not part of it: a version that moved is the same finding, which a later scan reports as ``changed``. The same CVE matched by
two products on one host has two keys, and so does one product seen by two sources.

The rule is written twice on purpose: here, for the correlation and the API, and in the 0212 migration, which copies it as it
stands then (a migration keeps the rule it was written with). ``tests.test_finding_key`` proves the two agree on the database.
Change the rule only by adding a new ``VERSION`` and a migration that rewrites the keys; a key is stored, compared and shown.
"""
import hashlib
import re

VERSION = 'v1'
KIND = 'cve'
_NOT_ALNUM = re.compile(r'[^a-zA-Z0-9]')


def product_key(product):
    """The product name as the key reads it: ASCII letters and digits only, in lower case. ``NGINX Open Source`` and ``nginx-open_source``
    are the same product for the key; ``nginx`` and ``nginx plus`` are not."""
    return _NOT_ALNUM.sub('', product or '').lower()


def host_key(name):
    """The host name as the key reads it: lower case, as stored otherwise."""
    return (name or '').lower()


def cve_key(project_id, host, cve_id, source, product):
    """The stable key of one CVE match: a SHA-256 hex digest of the canonical basis, 64 characters. Two organizations never share a key,
    because the project is part of the basis (a project belongs to one organization)."""
    basis = '|'.join((VERSION, '' if project_id is None else str(project_id), host_key(host), KIND, cve_id or '', source or '',
                      product_key(product)))
    return hashlib.sha256(basis.encode('utf-8')).hexdigest()


def is_key(value):
    """Whether ``value`` has the shape of a key (64 lower-case hex digits): a filter value is checked before it reaches the database."""
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None
