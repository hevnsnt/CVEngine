"""Whether the service a finding of the single CVE check was made on has a version outside the range of its CVE now.

The check of one CVE (source ``nuclei-cve``) is sent to a host while the CVE matches it. An update is the usual fix, and after it the CVE does not match any more, so
the check never runs there again and nothing it could say would end the finding. What ends it is the version itself, read from the same service after the finding
was made (``cveFeed.service_records``) and judged by the CVE's own ranges (``correlation.judge_version``).

Only a reliable version counts: the product the match was made for, read on the finding's own port with one version and no other reading beside it, on every
address of the host that has the port. No version, a range, a release line, two versions, a name a model mapped, a reading older than the finding: nothing ends,
the finding wins. Nor does the first version ever read: when none was known as the check showed the flaw, one outside the range is no update. A match that names
other ports only does not say that one was known on the finding's port.
"""
import re

from django.db.models import Q

CVE = re.compile(r'^(CVE-\d{4}-\d{4,7})\b')
TRUST = 0.8  # a version the service stated, not one inferred (``service_records.fact``)


def cve_of(row):
    found = CVE.match(row.name or '')
    return found.group(1) if found else ''


def _readings(record):
    """``(product, version, read_at, certain)`` of everything a service record names on its port, what listens there first."""
    yield (record['product'], record['version'], record['read_at'],
           bool(record['outcome'] == 'version' and not record['conflicts'] and record['confidence'] >= TRUST))
    for part in record['components']:
        yield part['product'], part['version'], part['read_at'], bool(part.get('certain'))


def _made_on(rows):
    """``{(host, CVE id): [CVEMatch]}``: the matches the check confirmed, else every match of that CVE on the host."""
    from cveFeed.models import CVEMatch
    names, cves = {r.subdomain.name for r in rows}, {cve_of(r) for r in rows} - {''}
    projects = {r.target_domain.project_id for r in rows if r.target_domain_id}
    out = {}
    for m in CVEMatch.objects.filter(Q(subdomain__target_domain__project_id__in=projects), cve_entry__cve_id__in=cves, subdomain__name__in=names) \
            .select_related('cve_entry', 'subdomain').order_by('-pk'):
        out.setdefault((m.subdomain.name.lower(), m.cve_entry.cve_id), []).append(m)
    return {key: [m for m in found if m.template_result == 'vulnerable'] or found for key, found in out.items()}


def _outside(row, match, records):
    """The product, version and day it was read, when ``records`` (``{(address, port, protocol): record}``) settle that ``row`` is fixed, else None."""
    from django.utils.dateparse import parse_datetime

    from cveFeed import correlation, kept_findings
    evidence = match.evidence if isinstance(match.evidence, dict) else {}
    if evidence.get('name_mapping') == 'ai' or not match.matched_product or not match.matched_version:
        return None
    port = kept_findings._endpoint(row)[1] or evidence.get('port')  # one match stands for every port with its version and can name only one
    named = evidence.get('ports') or ([evidence['port']] if evidence.get('port') else [])
    if named and str(port) not in {str(p) for p in named}:
        return None  # the known version was another port's, so this may be the first one ever read here
    here = [record for (address, number, protocol), record in records.items() if str(number) == str(port) and protocol.startswith('tcp')
            and (not row.ip_address or address == row.ip_address or row.ip_address not in {a for a, _n, _p in records})]
    read = None
    for record in here:
        mine = [r for r in _readings(record) if r[0] and correlation.same_product(r[0], match.matched_product)]
        if len(mine) != 1:
            return None
        product, version, at, certain = mine[0]
        when = parse_datetime(at) if at else None
        made = match.template_tested_at or row.discovered_date
        if not certain or not version or '+really' in version or (when and made and when < made) or (when is None and version == match.matched_version):
            return None  # not sure, the version the flaw was shown on, or Debian's "1.20.1+really1.18.0", which is the second number
        if version == match.matched_version or correlation.judge_version(match.cve_entry, version, [match.matched_product, product], stored=evidence.get('range'))[0] != 'outside':
            return None
        read = (product, version, when)
    return read


def fixed(rows, subs):
    """``{finding id: why, in words}`` of the findings ``rows`` (source ``nuclei-cve``) whose service runs a version outside the range of the CVE now. ``subs``:
    ``{lower case host name: its current host row}``, addresses and ports prefetched."""
    from cveFeed import service_records
    rows = [r for r in rows if cve_of(r) and r.subdomain_id and r.subdomain.name.lower() in subs]
    if not rows:
        return {}
    made_on = _made_on(rows)
    records = service_records.load(list({subs[r.subdomain.name.lower()].pk: subs[r.subdomain.name.lower()] for r in rows}.values()))
    out = {}
    for row in rows:
        host, cve = row.subdomain.name.lower(), cve_of(row)
        found = [_outside(row, m, records.get(subs[host].pk) or {}) for m in made_on.get((host, cve), ())]
        if found and all(found):
            product, version, when = found[0]
            day = f' on {when.date().isoformat()}' if when else ''
            out[row.pk] = f'{product} {version} was read on this service{day}. That version is outside the range {cve} affects.'
    return out
