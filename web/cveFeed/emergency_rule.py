"""What counts as an emergency: the one rule behind the emergency email and the Emergency mark on the Overview (docs/REPORTING.md).

An emergency email is the loudest thing cvENGINE does, so it goes out only for a finding that is all three of:

- confirmed by hard evidence, not a guess (a version match, a port number, a severity label are guesses);
- not a hygiene finding (cleartext services, open ports, certificates, headers, mail records, many-port notes, buckets: anything of kind
  hygiene stays on the front page and in the weekly report, whatever its heat);
- a real, immediate, material risk to the company.

``KINDS`` lists the findings that qualify. It is kept short on purpose:

- ``secret``: a credential validation showed is live and has broad access (a key that validated as locked down, restricted or revoked is
  never one);
- ``exploited_cve``: a CVE a check reproduced on the host (a validation hit, or a template that showed the flaw) that is on the CISA KEV list or
  has a public exploit;
- ``takeover``: a subdomain takeover cvENGINE's own DNS check confirmed (the name points at a resource anyone can claim);
- ``open_database``: a database the check logged in to without any credentials.

A finding the AI reviewer disputes (a high-confidence false positive) or rated not affected never qualifies, and neither does a finding a person
dismissed or closed. Every surface asks this module: the email checks each finding again right before it sends (``items``), and the Overview,
Situations and the REST and MCP rows carry ``emergency`` from ``kind_of`` on the same ranking rows, so an email never names a finding the front
page does not mark.

A finding that may still be confirmed (a fire CVE match whose validation has not run yet, a dangling DNS record cvENGINE's own check has not rated)
waits ``VERIFY_WAIT``, one verification pass, and is dropped when it is still unconfirmed then.
"""
from datetime import timedelta

KINDS = {
    'secret': 'A live credential with broad access: validation showed it works.',
    'exploited_cve': 'A CVE a check reproduced on the host, on the CISA KEV list or with a public exploit.',
    'takeover': "A subdomain takeover cvENGINE's own DNS check confirmed: anyone can claim what the name points at.",
    'open_database': 'A database the check logged in to without any credentials.',
}
VERIFY_WAIT = timedelta(hours=1)  # one verification pass: how long an unconfirmed finding of an event may keep it waiting
SOURCES = ('match', 'vulnerability', 'secret')  # a hygiene finding is never an emergency


def kind_of(source, row, disputed=()):
    """The ``KINDS`` key of one ranking row (``situations`` values: ``tier``, ``source``, ``name``, the KEV and exploit flags, ``triage__id``), or None.
    ``source`` is ``match``, ``vulnerability``, ``hygiene`` or ``secret``; ``disputed`` the Triage ids the AI reviewer disputes."""
    from cveFeed import situations
    if source not in SOURCES or row.get('tier') != situations.PROVEN:
        return None
    if source == 'secret':
        return 'secret'
    if row.get('triage__id') is not None and row.get('triage__id') in disputed:
        return None
    if source == 'match':
        if situations.is_config_hygiene('match', row.get('cve_entry__cve_id')):
            return None
        return 'exploited_cve' if row.get('cve_entry__kev') or row.get('cve_entry__exploit_db') else None
    name = (row.get('name') or '').lower()
    if row.get('source') == situations.SOURCE_DB:
        return 'open_database'
    if name.startswith(situations.DANGLING_NAMES):
        return 'takeover'  # PROVEN only when cvENGINE's own check rated it claimable (situations._takeover_q) or a validation hit it
    if row.get('kev') and not situations.is_config_hygiene('vulnerability', name):
        return 'exploited_cve'  # a scanner finding whose CVE a template reproduced, on the KEV
    return None


def _rows(project_ids, source, pks, disputed):
    from cveFeed import situations
    if not pks:
        return []
    sources = situations._sources(list(project_ids), disputed, tiers=False)
    if source == 'secret':
        return list(situations._values('secret', sources['secret'].filter(finding_id__in=sorted(pks))))
    return situations._ranking_values(source, sources[source].filter(pk__in=sorted(pks)), disputed)


def items(project_ids, matches=(), vulnerabilities=(), secrets=()):
    """``(ready, waiting)`` for the named findings, read now: ``ready`` is ``{(source, id): kind}`` of the ones that qualify (``kind_of``) and that the
    ranking holds (open, not dismissed, not on an archived host); ``waiting`` the ``{(source, id)}`` that are still open and may yet be confirmed
    within one verification pass. Anything else (closed, hygiene, a guess that cannot become proof) is in neither."""
    from cveFeed import situations
    disputed = set(situations.disputed_ids())
    ready, waiting = {}, set()
    wanted = {'match': {int(i) for i in matches or ()}, 'vulnerability': {int(i) for i in vulnerabilities or ()}, 'secret': {int(i) for i in secrets or ()}}
    for source in SOURCES:
        for row in _rows(project_ids, source, wanted[source], disputed):
            pk = row['finding_id'] if source == 'secret' else row['pk']
            kind = kind_of(source, row, disputed)
            if kind:
                ready[(source, pk)] = kind
            elif _may_confirm(source, row, disputed):
                waiting.add((source, pk))
    return ready, waiting


def _may_confirm(source, row, disputed):
    """Whether an unconfirmed finding may still qualify after one verification pass: a CVE match on the KEV or with an exploit whose check has not
    reproduced it yet, or a dangling DNS record cvENGINE's own check has not rated yet."""
    from cveFeed import situations
    if row.get('triage__id') is not None and row.get('triage__id') in disputed:
        return False
    if source == 'match':
        return bool(row.get('cve_entry__kev') or row.get('cve_entry__exploit_db')) and row.get('tier') in (situations.LIKELY, situations.PROVEN)
    if source == 'vulnerability':
        return (row.get('name') or '').lower().startswith(situations.DANGLING_NAMES) and (row.get('sev') or 0) >= situations.HIGH_SEVERITY
    return False
