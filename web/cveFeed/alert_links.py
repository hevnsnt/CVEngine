"""Links from an alert to exactly the findings it names.

An emergency email or a chat message names a few findings and counts the rest. Its link opens the Findings list filtered to every finding the
alert was about (``?alert=<id>``, several ids comma separated for a summary email), never the whole list: ``create`` stores the ids as one
``AlertLink`` row and ``url`` builds the address. The Findings list (``agentapi.services.list_findings``) keeps only those ids
(``narrow``), on top of the reader's own project scope, so a link shows nothing of a project its reader may not see.

The link asks for ``status=all`` and one row per host (``group=none``), so a finding closed since the alert still shows, and the count on the
page is the count in the alert. Rows are deleted after ``KEEP_DAYS``; an older link then opens an empty list that says the alert has expired.
"""
import logging
from datetime import timedelta
from urllib.parse import quote

from django.utils import timezone

logger = logging.getLogger(__name__)

KEEP_DAYS = 90  # an alert's link keeps working this long
MAX_IDS = 20  # alert ids one link may name (a summary email names one per event)
ALL = '_all'  # the all-projects view's slug (agentapi.services.AllProjects)
SOURCES = {'cve': 'match_ids', 'scanner': 'vulnerability_ids', 'hygiene': 'hygiene_ids'}  # Findings list type -> the ids it keeps


def _ids(values):
    return sorted({int(v) for v in values or () if v})


def create(kind, project_id=None, matches=(), vulnerabilities=(), hygiene=()):
    """Store the findings one alert names. Returns the ``AlertLink`` or None (nothing to link, or the write failed). Never raises."""
    try:
        from cveFeed.models import AlertLink
        match_ids, vuln_ids, hyg_ids = _ids(matches), _ids(vulnerabilities), _ids(hygiene)
        if not (match_ids or vuln_ids or hyg_ids):
            return None
        return AlertLink.objects.create(project_id=project_id, kind=str(kind)[:16], match_ids=match_ids, vulnerability_ids=vuln_ids,
                                        hygiene_ids=hyg_ids)
    except Exception as exc:  # noqa: BLE001 - a missing link never stops the alert it rides on
        logger.warning('could not store an alert link (%s)', type(exc).__name__)
        return None


def project_of_matches(match_ids):
    """The one project these CVE matches belong to, or None when they span several (the link then opens the all-projects view)."""
    from cveFeed.models import CVEMatch
    projects = set(CVEMatch.objects.filter(pk__in=list(match_ids)[:5000]).values_list('subdomain__target_domain__project_id', flat=True)
                   .distinct()[:2])
    return next(iter(projects)) if len(projects) == 1 else None


def matches_of_hits(hits):
    """``{project id: [CVEMatch ids]}``: the current matches (``correlation.latest_scan_q``) of template hits, each (CVE id, host, project id).
    A hit with no stored match has nothing to link and is left out."""
    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import CVEMatch
    wanted = {(str(c).upper(), str(h), p) for c, h, p in hits or () if p}
    if not wanted:
        return {}
    rows = (CVEMatch.objects.filter(cve_entry__cve_id__in={c for c, _h, _p in wanted}, subdomain__name__in={h for _c, h, _p in wanted},
                                    subdomain__target_domain__project_id__in={p for _c, _h, p in wanted}).filter(latest_scan_q('subdomain__'))
            .values_list('pk', 'cve_entry__cve_id', 'subdomain__name', 'subdomain__target_domain__project_id'))
    out = {}
    for pk, cve, host, project in rows:
        if (str(cve).upper(), host, project) in wanted:
            out.setdefault(project, []).append(pk)
    return out


def url(links, project=None, base=None):
    """The address of the Findings list filtered to ``links`` (AlertLink rows or their ids) in ``project`` (a Project, a slug, or None for the
    all-projects view). None when there is nothing to link."""
    ids = [getattr(link, 'pk', link) for link in links or () if link]
    ids = [str(int(i)) for i in ids if i][:MAX_IDS]
    if not ids:
        return None
    if base is None:
        from cveFeed import mailer
        base = mailer.base_url()
    slug = getattr(project, 'slug', project) or ALL
    return f'{base}/cve/{quote(str(slug))}/vulns/?alert={",".join(ids)}&status=all&group=none'


def url_for_project_id(links, project_id, base=None):
    """``url`` for a project id (None: all projects)."""
    slug = None
    if project_id:
        from dashboard.models import Project
        slug = Project.objects.filter(pk=project_id).values_list('slug', flat=True).first()
    return url(links, slug, base)


def parse(value):
    """The alert ids of a ``?alert=`` value: digits, comma separated, at most MAX_IDS. Anything else is ignored."""
    out = []
    for part in str(value or '').split(',')[:MAX_IDS]:
        part = part.strip()
        if part.isdigit() and len(part) < 19:
            out.append(int(part))
    return sorted(set(out))


def items(alert_ids):
    """``{type: [ids]}`` (the Findings list's types: cve, scanner, hygiene) of the alerts ``alert_ids`` together."""
    from cveFeed.models import AlertLink
    out = {key: set() for key in SOURCES}
    for row in AlertLink.objects.filter(pk__in=[i for i in alert_ids if i]).values(*SOURCES.values()):
        for key, field in SOURCES.items():
            out[key] |= set(row[field] or ())
    return {key: sorted(ids) for key, ids in out.items()}


def narrow(sources, value):
    """``sources`` (the Findings list's querysets by type) cut to the findings of the alerts named in ``value`` (the ``?alert=`` parameter).
    A type the alerts name nothing of is emptied, so the list and its counts show exactly the alert's findings."""
    wanted = items(parse(value))
    return {key: qs.filter(pk__in=wanted.get(key) or []) for key, qs in sources.items()}


def merge(alert_ids, project_id=None):
    """One new AlertLink holding the findings of every alert in ``alert_ids`` (a summary of many events). Returns its id, or None."""
    wanted = items(alert_ids)
    link = create('summary', project_id, wanted['cve'], wanted['scanner'], wanted['hygiene'])
    return link.pk if link else None


KEY_KINDS = {'match': 'cve', 'vulnerability': 'scanner', 'hygiene': 'hygiene'}  # a finding's key on the Findings page (match-12) -> its list type
MAX_KEYS = 200  # findings one ``?ids=`` link may name (a score line, a digest row); a longer set links to a broader view instead
MAX_KEYS_CHARS = 3000  # and its value stays well under the 4 KB request line a worker reads


def keys_value(matches=(), vulnerabilities=(), hygiene=()):
    """The ``?ids=`` value naming exactly these findings (``match-12,vulnerability-3,hygiene-9``), or None when there are more than MAX_KEYS
    or the value would be longer than MAX_KEYS_CHARS: the caller then links to a broader view."""
    keys = [f'match-{i}' for i in _ids(matches)] + [f'vulnerability-{i}' for i in _ids(vulnerabilities)] + [f'hygiene-{i}' for i in _ids(hygiene)]
    value = ','.join(keys)
    return value if keys and len(keys) <= MAX_KEYS and len(value) <= MAX_KEYS_CHARS else None


def findings_href(slug, value):
    """The Findings list of ``slug`` (None: all projects) holding exactly the findings of an ``ids`` value, every status, one row per host."""
    return f'/cve/{quote(str(slug or ALL))}/vulns/?ids={value}&status=all&group=none'


def parse_keys(value):
    """``{type: [ids]}`` (cve, scanner, hygiene) of an ``?ids=`` value; anything that is not a finding key is ignored, at most MAX_KEYS."""
    out = {key: set() for key in SOURCES}
    for part in str(value or '').split(',')[:MAX_KEYS]:
        kind, _, number = part.strip().partition('-')
        if kind in KEY_KINDS and number.isdigit() and len(number) < 19:
            out[KEY_KINDS[kind]].add(int(number))
    return {key: sorted(ids) for key, ids in out.items()}


def narrow_keys(sources, value):
    """``sources`` cut to the findings an ``?ids=`` value names (a score line's or a digest row's link to its full list)."""
    wanted = parse_keys(value)
    return {key: qs.filter(pk__in=wanted.get(key) or []) for key, qs in sources.items()}


def prune(now=None):
    """Delete links older than KEEP_DAYS. Returns how many."""
    from cveFeed.models import AlertLink
    now = now or timezone.now()
    return AlertLink.objects.filter(created_at__lt=now - timedelta(days=KEEP_DAYS)).delete()[0]


CLOSED_SHOWN = 20  # closed findings an alert's page names
_NOTE_PREFIXES = ('Resolved automatically: ', 'Closed automatically: ')
_PLAIN = {'a later check no longer finds this.': 'a later check no longer found it',
          'a later scan of this host no longer reports this finding.': 'a later scan of the host no longer found it'}


def _span(seconds):
    """'4 hours', '1 day', '25 minutes': how long after the alert a finding closed, in the largest whole unit."""
    seconds = max(0, int(seconds))
    for size, word in ((86400, 'day'), (3600, 'hour'), (60, 'minute')):
        if seconds >= size:
            n = seconds // size
            return f'{n} {word}{"" if n == 1 else "s"}'
    return 'less than a minute'


def _plain(note):
    text = str(note or '').strip()
    for prefix in _NOTE_PREFIXES:
        if text.startswith(prefix):
            text = text[len(prefix):]
    text = _PLAIN.get(text, text.rstrip('.'))
    return text[:1].lower() + text[1:] if text else 'it was closed'


def closed_since(value, sources):
    """What closed since the alerts named in ``value`` (the ``?alert=`` parameter) were sent: ``[{kind, id, host, title, text}]``, at most
    CLOSED_SHOWN, where ``text`` reads \"Closed 4 hours later: a later check no longer found it.\" The findings are read through ``sources`` (the
    reader's own scoped Findings querysets, already cut to the alerts), so nothing of a project the reader cannot see is named. An old email's
    reader learns from the page it opens that the finding has closed, and why."""
    from cveFeed.closure import closure_of
    from cveFeed.models import AlertLink
    ids = parse(value)
    sent = AlertLink.objects.filter(pk__in=ids).order_by('created_at').values_list('created_at', flat=True).first()
    kinds = {'cve': 'match', 'scanner': 'vulnerability', 'hygiene': 'hygiene'}
    out = []
    for key, qs in sources.items():
        for obj in qs.order_by('pk')[:500]:
            note, _user, when, _automatic = closure_of(kinds[key], obj)
            if note is None:
                continue
            later = f' {_span((when - sent).total_seconds())} later' if when and sent and when >= sent else ''
            host = getattr(obj, 'host', '') or getattr(getattr(obj, 'subdomain', None), 'name', '') or ''
            title = getattr(obj, 'title', '') or getattr(obj, 'name', '') or str(getattr(getattr(obj, 'cve_entry', None), 'cve_id', '') or '')
            out.append({'kind': kinds[key], 'id': obj.pk, 'host': host, 'title': str(title)[:200], 'text': f'Closed{later}: {_plain(note)}.'})
            if len(out) >= CLOSED_SHOWN:
                return out
    return out
