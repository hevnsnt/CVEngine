"""Situations: what needs a person, one host at a time, ranked.

A **situation** is one host of a project together with everything open on it that needs a person, in five tiers:

1. **proven**: a CVE match or scanner finding that one of cvENGINE's own checks reproduced (``Triage.validation_status == 'hit'``, the "Proven
   on this host" card), a CVE a template check confirmed on the host (reproduced is fire, ``cveFeed.threat``: a CVE match whose template hit
   showed the flaw, a scanner finding that names a CVE and is its own proof, a TLS audit result that names a CVE and was confirmed), and an
   exposure cvENGINE observed directly rather than inferred from a version (``OBSERVED``): a database that answered without credentials
   (``source == 'db_exposure'``), a dangling DNS record or storage reference whose target anyone can claim (rated high or critical), a bucket or
   Firebase database that lists or reads anonymously (whatever its severity: a bucket whose owner is only guessed is rated medium, and that
   doubt is context the finding's title states, not a reason to rank it lower), and a secret validation showed live (high or critical);
   unless a person set its heat to ice. ``finding_tier`` is this rule in SQL for every surface (this page, the weekly email, the findings PDF);
2. **likely**: a CVE match or scanner finding that shows fire or smoke (``cveFeed.threat``: the one definition of heat, including a heat a
   person set by hand), not proven, and not called a false positive by the AI reviewer;
3. **hygiene, high** (``HYGIENE``): the hygiene slips that cost something now, and an exposed secret. An expired certificate, a certificate that
   expires within 7 days (the ``tls_expired`` and ``tls_expiring`` checks at high severity or worse, which the hygiene rating has not lowered for a
   development host or a managed platform), a mail domain anyone can spoof (``dmarc_missing`` on a domain that receives mail, or an SPF record that
   allows every sender: ``spf_allow_all``) and an exposed secret that counts (not public by design, accepted, revoked or a false positive), unless
   one of these is proven above;
4. **exposure**: a dangling DNS record nobody is known to be able to take over, an open admin or cleartext service (Telnet, FTP, r-services, a
   tailnet admin port);
5. **minor**: everything else that is still open: other hygiene findings and ice-heat matches and findings.

What is closed is not part of it: fixed, accepted risk, false positive (``cveFeed.closure.CLOSED``), a CVE match the AI ruled out, a scanner
finding the scans no longer see, informational findings. Nor is an archived host (``counts.archived_host_q``: archiving closed its findings). The sets are the Overview's own: ``counts.exposed_matches``,
``counts.actionable_findings``, ``counts.actionable_hygiene``, so every host the Overview calls exposed has a situation (``tests/test_situations.py``).
A situation can exist for a host with only hygiene findings, which the Overview does not call exposed.

**One host** is what the Hosts page calls one host: names that resolve to exactly the same addresses are one situation, named like the Hosts
page names it (``agentapi.services._one_per_host``); the other names are ``also_known_as``.

**The rank rule** (the order is the same in the page, REST and MCP, the Fix first box, the weekly email and the PDF; position 1 is the first
thing to look at). A host is ranked by its single worst finding, judged on that finding's OWN evidence, severity and KEV listing (``lead_of_row``):
two findings are never combined, so a proven weak cipher beside a likely KEV CVE is ranked as the KEV CVE, not as "proven and known exploited".
A situation sorts by, in order (``lead_key``):

1. the **urgency** of that finding (``urgency``): a proven exploitable flaw or an exposure observed directly (a reproduced CVE, an open database,
   a takeover, a public bucket, a live secret); a likely CVE on the KEV; proven configuration hygiene (``CONFIG_HYGIENE_WORDS``: weak ciphers, an old
   TLS or SSL version, renegotiation, the Lucky Thirteen and BREACH preconditions, TRACE) together with high hygiene; any other likely finding;
   exposure; minor;
2. that finding's severity (a CVE by its CVSS band, as the Findings list bands it);
3. that finding's own CVE on the KEV, yes before no (``threat.finding_kev_expr`` for a scanner finding);
4. internet-facing before inside a declared internal network (``cveFeed.internal_view``);
5. the host's business criticality as a person set it (``HostProfile.criticality``: critical, high, medium, then low; unknown ranks as medium);
6. how many of its findings share that urgency, more first;
7. the oldest open item, oldest first (age breaks ties);
8. the host name, then the project id, so the order is total and the same data always gives the same list.

A heat a person set by hand is respected in the tiers: ice moves an item to minor (even a proven one), fire or smoke makes it at least likely.
The reason for the rank is the same facts about that one finding in one short phrase (``rank_reason``).

**The narrative** is two to four plain sentences built by code from the data (no model): what the host is, what is proven or likely and how, what
is exposed, and what to do first. Same data, same text. Free text that came from a scan (a banner, a finding name) is stripped of control and
invisible characters and cut short (``clean``), and a banner is used only when it looks like a product name (``product``), so a hostile string can
neither break a page nor talk to an agent; the page draws every field with ``textContent``.

The ``tier`` of a situation (``top``, what the ``tier`` filter keeps) is its worst tier by number, ``lead`` is the tier of the finding that decides its rank above.

Set-based: one pass over the four sources (matches, scanner findings, hygiene findings, secrets: one query each, row by row) gives each host's counts
and its first ``LIST_ITEMS`` items, the two inventory queries give the hosts, and one small query reads which findings the AI reviewer demotes
(``disputed_ids``). A list page reads no items of its own; the detail of a host reads its items (at most ``DETAIL_ITEMS``, one windowed query per
source). The number of queries does not depend on the number of hosts.
"""
import re
from collections import defaultdict

from django.db.models import BooleanField, Case, F, IntegerField, Max, Q, Value, When, Window
from django.db.models.functions import Coalesce, Lower, RowNumber

from cveFeed import counts, emergency_rule
from cveFeed.closure import CLOSED, _CONTROL
from cveFeed.threat import CRITICAL_CVSS, FIRE, HEAT_RANK, HIGH_CVSS, ICE, SMOKE, VALIDATION_HIT

PROVEN, LIKELY, HYGIENE, EXPOSURE, MINOR = 4, 3, 2, 1, 0
TIER_NAMES = {PROVEN: 'proven', LIKELY: 'likely', HYGIENE: 'hygiene', EXPOSURE: 'exposure', MINOR: 'minor'}
TIER_ORDER = (PROVEN, LIKELY, HYGIENE, EXPOSURE, MINOR)
TIER_PHRASE = {PROVEN: 'Proven by a check', LIKELY: 'Likely real', HYGIENE: 'High-priority hygiene', EXPOSURE: 'Exposed', MINOR: 'Lower priority only'}

LIST_ITEMS = 12  # items of one host a list row carries
DETAIL_ITEMS = 200  # items of one host the detail carries
TEXT_MAX = 160  # characters of any text that came from a scan
TITLE_MAX = 160  # a finding title; a surface with less room shortens it at a word boundary (shorten)
HEAT_NAMES = {rank: name for name, rank in HEAT_RANK.items()}

# hygiene findings that are an open service (cveFeed.cleartext, cveFeed.tailscale_checks), not a configuration slip
EXPOSURE_HYGIENE = ('cleartext_telnet', 'cleartext_ftp', 'cleartext_rservices', 'ts_remote_admin_exposed')
# the hygiene findings that rank as HYGIENE (high hygiene): see the module text. Severity is the one the hygiene rating left (cveFeed.hygiene_rating lowers an
# expired certificate of a development host and a vendor's own endpoint), so only a certificate that really is a problem now counts.
HIGH_SEVERITY = 3
HYGIENE_WHAT = {'tls_expired': 'cert_expired', 'tls_expiring': 'cert_expiring', 'dmarc_missing': 'mail', 'spf_allow_all': 'mail'}
SOURCE_DB = 'db_exposure'
DANGLING_NAMES = ('dangling ns', 'dangling cname')  # the names the dangling-DNS check gives its findings (cveFeed.dangling_dns)
# hygiene findings that are an exposure cvENGINE observed directly (cveFeed.bucket_scan). A bucket or database that answered an anonymous read is
# proven whatever its severity (the bucket check rates one whose owner it only guessed medium: ownership is context, the exposure was observed);
# a dangling storage reference is proven when rated high or critical (its target is claimable), as a dangling DNS record is
OBSERVED_HYGIENE = {'bkt_listing': 'bucket', 'bkt_firebase_read': 'bucket', 'bkt_takeover': 'dns'}
PUBLIC_READ_HYGIENE = ('bkt_firebase_read', 'bkt_listing')
TLS_AUDIT_PREFIX, TLS_CONFIRMED = 'tlsa_', 'confirmed'  # cveFeed.tls_audit: its check names, and a test that answered plainly vulnerable
SECRET_LIVE = 'live'  # cveFeed.secrets_catalog: validation showed the secret works
# HostProfile.criticality as a rank (higher first); unknown, the default, ranks with medium so marking a host low moves it down
CRITICALITY_RANK = {'critical': 4, 'high': 3, 'medium': 2, 'unknown': 2, 'low': 1}

# The urgency of ONE finding, higher first: the rank class every surface orders by (this page, the Fix first box, the weekly email, the PDF).
# A proven exploitable flaw or an exposure observed directly; a likely CVE on the KEV; proven configuration hygiene and high hygiene; any other
# likely finding; exposure; the rest. A host takes the urgency of its single worst finding, judged on that finding's own evidence, severity
# and KEV listing, never on a mix of two findings (a proven weak cipher beside a likely KEV CVE is not "proven and known exploited").
U_PROVEN, U_LIKELY_KEV, U_HYGIENE, U_LIKELY, U_EXPOSURE, U_MINOR = 5, 4, 3, 2, 1, 0
# What a check can prove that is still configuration hygiene, not an exploitable flaw: weak or export ciphers, an old protocol version, TLS
# renegotiation, the preconditions the TLS audit reports (Lucky Thirteen, BREACH, BEAST, CRIME, SWEET32, POODLE, RC4) and HTTP TRACE. A proven one
# ranks with hygiene, below a likely KEV CVE. Matched as lowercase substrings of a CVE id, a scanner finding's name or a hygiene finding's
# title, the same test in Python and in SQL (``icontains``), so every surface classes a finding alike.
CONFIG_HYGIENE_CVES = ('cve-2003-1567', 'cve-2004-2320', 'cve-2009-3555', 'cve-2010-0386', 'cve-2011-1473', 'cve-2011-3389', 'cve-2012-4929',
                       'cve-2013-0169', 'cve-2013-2566', 'cve-2013-3587', 'cve-2014-3566', 'cve-2014-8730', 'cve-2015-0204', 'cve-2015-2808',
                       'cve-2015-4000', 'cve-2016-2183', 'cve-2016-6329')
CONFIG_HYGIENE_WORDS = CONFIG_HYGIENE_CVES + (
    'weak cipher', 'cipher suites', '3des', 'idea cipher', 'rc4', 'sweet32', 'export cipher', 'export-grade', 'tlsv1.0', 'tlsv1.1', 'tls 1.0',
    'tls 1.1', 'sslv2', 'sslv3', 'ssl 2.0', 'ssl 3.0', 'deprecated ssl', 'deprecated tls', 'renegotiation', 'lucky thirteen', 'lucky13',
    'lucky 13', 'poodle', 'beast,', 'beast (', 'crime,', 'breach,', 'breach (', 'tls compression', 'http compression', 'trace/track',
    'trace method', 'http trace', 'debugging methods')
URGENCY_PHRASE = {U_PROVEN: 'Proven by a check', U_LIKELY_KEV: 'Likely real', U_LIKELY: 'Likely real', U_EXPOSURE: 'Exposed', U_MINOR: 'Lower priority only'}


# What one finding asks of the reader, the one rule behind the weekly email's and the PDF's brief (``cveFeed.report_brief``) and the Overview's
# status sentence (``overview.host_class``):
# - ``confirmed``: a proven finding (``PROVEN``) that is not configuration hygiene, on a name the company runs: a check reproduced the flaw, or
#   cvENGINE observed the exposure directly (an open database, a public bucket, a live secret);
# - ``likely``: a likely finding (``LIKELY``) on a name the company runs: a version match or a scanner sign nothing has reproduced yet;
# - ``hygiene``: a setting to fix: proven configuration hygiene (weak ciphers, old TLS, renegotiation) and high-priority hygiene (certificates, mail);
# - ``check_owner``: any of those on a name of a vendor's shared platform (``hosting.vendor_platform``: a SaaS, PaaS, CDN or storage name) or a
#   bucket whose owner the bucket check only guessed. It is never counted as confirmed or likely and never reaches a headline: the reader is asked
#   to check whether it is theirs.
# Exposure and minor findings have no class: they stay on the Situations and Findings pages.
CONFIRMED_CLASS, LIKELY_CLASS, HYGIENE_CLASS, CHECK_OWNER_CLASS = 'confirmed', 'likely', 'hygiene', 'check_owner'
BRIEF_CLASSES = (CONFIRMED_CLASS, LIKELY_CLASS, HYGIENE_CLASS, CHECK_OWNER_CLASS)


def _vendor(name):
    from cveFeed import hosting
    return hosting.vendor_platform(name)


def vendor_q(field):
    """``hosting.vendor_platform`` over the host name column ``field`` in SQL: the row's name is on a vendor's shared platform."""
    from cveFeed import hosting
    q = Q(pk__in=[])
    suffixes = [sfx for sfx, _provider, kind in hosting.PLATFORM_SUFFIXES if kind in hosting.SHARED_KINDS] + [sfx for sfx, _p in hosting.STORAGE_SUFFIXES]
    for sfx in suffixes:
        q |= Q(**{f'{field}__iexact': sfx}) | Q(**{f'{field}__iendswith': '.' + sfx})
    return q | Q(**{f'{field}__iregex': r'(^|\.)s3[.-][a-z0-9-]+\.amazonaws\.com(:[0-9]+)?$'})


def owner_unknown(name, guess=False):
    """Whether a finding on ``name`` is one the company may not own: a vendor's shared platform, or a bucket whose owner was only guessed."""
    return bool(guess or _vendor(name))


def finding_class(tier, urgency_, name='', guess=False):
    """The class of one finding (see ``BRIEF_CLASSES``) from its tier, its urgency (``urgency``), the name it was found on and whether its owner was
    only guessed; None for an exposure or a minor finding."""
    if tier not in (PROVEN, LIKELY, HYGIENE):
        return None
    if guess or _vendor(name):
        return CHECK_OWNER_CLASS
    if tier == PROVEN and urgency_ == U_PROVEN:
        return CONFIRMED_CLASS
    if tier == LIKELY:
        return LIKELY_CLASS
    return HYGIENE_CLASS


def row_class(kind, r):
    """``finding_class`` of one values row of ``kind`` as the ranking reads it (``FIELDS``)."""
    guess = kind == 'hygiene' and bool(OWNERSHIP_HEDGE.search(r.get('title') or ''))
    return finding_class(r.get('tier', HYGIENE), row_urgency(kind, r), r.get('lname') or '', guess)


def config_hygiene_text(text):
    """Whether ``text`` (a CVE id, a scanner finding's name, a hygiene finding's title) names configuration hygiene (``CONFIG_HYGIENE_WORDS``)."""
    text = str(text or '').lower()
    return any(word in text for word in CONFIG_HYGIENE_WORDS)


def config_hygiene_q(field):
    """``config_hygiene_text`` over ``field`` in SQL."""
    q = Q(pk__in=[])
    for word in CONFIG_HYGIENE_WORDS:
        q |= Q(**{f'{field}__icontains': word})
    return q


CONFIG_FIELD = {'match': 'cve_entry__cve_id', 'cve': 'cve_entry__cve_id', 'vulnerability': 'name', 'scanner': 'name', 'hygiene': 'title'}


def is_config_hygiene(kind, text, check_name=''):
    """Whether one finding of ``kind`` is configuration hygiene: its text names it, and it is not an exposure observed directly (a bucket, a
    takeover) or a secret."""
    if kind == 'secret' or check_name in OBSERVED_HYGIENE:
        return False
    return config_hygiene_text(text)


def urgency(tier, kev=False, config=False):
    """The urgency of one finding (``U_PROVEN`` ... ``U_MINOR``) from its own tier, its own KEV listing and whether it is configuration hygiene."""
    if tier == PROVEN:
        return U_HYGIENE if config else U_PROVEN
    if tier == LIKELY:
        return U_LIKELY_KEV if kev else U_LIKELY
    return {HYGIENE: U_HYGIENE, EXPOSURE: U_EXPOSURE}.get(tier, U_MINOR)


def row_urgency(kind, r):
    """``urgency`` of one values row of ``kind`` as the ranking reads it (``FIELDS``)."""
    tier = r.get('tier', HYGIENE)
    if tier == PROVEN:
        text = r.get('cve_entry__cve_id') if kind == 'match' else r.get('name') if kind == 'vulnerability' else r.get('title')
        config = is_config_hygiene(kind, text, r.get('check_name') or '')
    else:
        config = False
    return urgency(tier, row_kev(kind, r), config)


def row_kev(kind, r):
    """Whether one values row's OWN CVE is on the KEV: a CVE match's entry, a scanner finding's named CVEs (``threat.finding_kev_expr``)."""
    return bool(r.get('cve_entry__kev') if kind == 'match' else r.get('kev') if kind == 'vulnerability' else False)


def kev_expr(kind):
    """``row_kev`` in SQL, as a Q."""
    from cveFeed.threat import finding_kev_expr
    if kind in ('match', 'cve'):
        return Q(cve_entry__kev=True)
    if kind in ('vulnerability', 'scanner'):
        return Q(finding_kev_expr())
    return Q(pk__in=[])


def urgency_expr(kind, tier='tier'):
    """``urgency`` of the rows of a queryset of ``kind`` in SQL, over its tier column ``tier``: what the email's top findings, the PDF and the
    detail's windowed read order by, the same value ``row_urgency`` gives in Python."""
    config = config_hygiene_q(CONFIG_FIELD[kind])
    if kind == 'hygiene':
        config &= ~Q(check_name__in=sorted(OBSERVED_HYGIENE))
    t = {v: Q(**{tier: v}) for v in TIER_ORDER}
    return Case(When(t[PROVEN] & ~config, then=Value(U_PROVEN)), When(t[PROVEN], then=Value(U_HYGIENE)),
                When(t[LIKELY] & kev_expr(kind), then=Value(U_LIKELY_KEV)), When(t[HYGIENE], then=Value(U_HYGIENE)),
                When(t[LIKELY], then=Value(U_LIKELY)), When(t[EXPOSURE], then=Value(U_EXPOSURE)), default=Value(U_MINOR),
                output_field=IntegerField())

_PRODUCT = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 ._/+()-]{0,59}$')
_SPACES = re.compile(r'\s+')


def clean(value, limit=TEXT_MAX):
    """``value`` as one line of plain text: control, line-break, zero-width and bidirectional-override characters become a space, runs of
    white space one space, at most ``limit`` characters. Everything a scan wrote that reaches a narrative goes through here."""
    text = _SPACES.sub(' ', _CONTROL.sub(' ', str(value or ''))).strip()
    return text[:limit].rstrip()


def shorten(value, limit):
    """``value`` as one clean line of at most ``limit`` characters, cut at a word boundary and ended with an ellipsis when it is longer, never inside a
    word or inside a bracket it opened ("(name guess, own." was a title cut at a fixed width)."""
    text = clean(value, 4000)
    if len(text) <= limit:
        return text
    cut = text[:limit - 1]
    space = cut.rfind(' ')
    if space >= limit // 2:
        cut = cut[:space]
    if cut.count('(') > cut.count(')'):
        cut = cut[:cut.rfind('(')]
    return cut.rstrip(' ,;:(-') + '\u2026'


# The bucket check's hedge on a bucket it found by guessing a name (cveFeed.bucket_scan): ownership is context, shown quietly on the finding itself
# (report_data._ownership words it), never in a title a list or a headline names the finding by. The exposure was observed either way.
OWNERSHIP_HEDGE = re.compile(r'\s*\((?:name guess, )?ownership unconfirmed\)\s*$', re.I)


def product(value):
    """A web server or product name as a banner gives it ('nginx/1.18.0 (Ubuntu)'), or '' when it is anything else: a banner is the host's own
    words and is told in the narrative only when it is a plain name."""
    text = clean(value, 60)
    return text if text and _PRODUCT.match(text) else ''


# ----------------------------------------------------------------------------------------------------------------- the four sources

def _cve_band():
    return Case(When(cve_entry__cvss__gte=CRITICAL_CVSS, then=Value(4)), When(cve_entry__cvss__gte=HIGH_CVSS, then=Value(3)),
                When(cve_entry__cvss__gte=4.0, then=Value(2)), default=Value(1), output_field=IntegerField())


def _tier_case(proven, manual_ice, manual_hot, likely, exposure=None, hygiene=None):
    whens = [When(manual_ice, then=Value(MINOR)), When(proven, then=Value(PROVEN))]
    if hygiene is not None:
        whens.append(When(hygiene, then=Value(HYGIENE)))
    if exposure is not None:
        whens.append(When(exposure, then=Value(EXPOSURE)))
    whens.append(When(manual_hot | likely, then=Value(LIKELY)))
    return Case(*whens, default=Value(MINOR), output_field=IntegerField())


def _disputed():
    """The AI reviewer's newest verdict is false positive with high confidence and the server did not close the finding for a reason that is
    not about the evidence (a person worked it, a critical scanner finding, closing switched off), and no retest reproduced it: as a flag,
    never NULL. A verdict the server refused because of hard evidence, a floor, or text aimed at an AI in the evidence, one the model was not
    sure of, and a finding a retest reopened never demote it: the ranking does not follow a model the server itself did not believe."""
    from cveFeed import reviewer
    refused_for_evidence = (Q(review_outcome='disputed') | Q(review_held__startswith='hard evidence') | Q(review_held__startswith='its evidence carries text')
                            | Q(review_held__startswith='contradicts the earlier verdict') | Q(review_held__startswith='the host review does not close')
                            | Q(review_held__contains=reviewer.OTHER_HOSTS_SAID_REAL))  # earlier real verdicts of other hosts on the same evidence hold it; so does a host review's closure an earlier real verdict holds
    from django.db.models import Exists
    from cveFeed.models import ReviewerSettings
    # a verdict of the AI's review of a whole host moves nothing in the ranking while the host review may not close findings by itself (whatever the finding review's own
    # closing switch says and whoever worked the finding): it is an opinion waiting for a person
    # (read inside the same query: the switch costs no round trip)
    flagged = (Q(review_injection__isnull=False) & ~Q(review_injection=[])) | (Q(review_host__isnull=False) & ~Exists(ReviewerSettings.objects.filter(host_review_auto_close=True)))  # a review that found planted text in the evidence moves nothing, whatever else held it
    return Case(When(Q(review_verdict='false_positive', review_confidence='high') & ~Q(review_outcome='closed') & ~refused_for_evidence & ~flagged
                     & ~Q(triage__retest_state='still_reproduces'), then=Value(True)), default=Value(False), output_field=BooleanField())


def disputed_ids():
    """The ids of the Triage rows ``_disputed`` holds true for, in one small statement. Only a finding with a non-refused high-confidence false-positive review
    can be one (a few dozen rows), so the rule runs over those instead of as a dozen correlated subqueries per finding in every ranking statement (they cost
    the planner and the ORM's compiler more than the rows did). Not a cache: read once per ranking or item read, inside the same computation."""
    from cveFeed import reviewer
    from cveFeed.models import FindingReview
    candidates = FindingReview.objects.filter(verdict='false_positive', confidence='high').exclude(outcome=reviewer.REFUSED).values('triage_id')
    newest = (FindingReview.objects.filter(triage_id__in=candidates).exclude(outcome=reviewer.REFUSED).order_by('triage_id', '-created_at', '-id')
              .distinct('triage_id').values('pk'))  # each candidate's newest review, as ``reviewer.newest_review_q`` picks it
    qs = FindingReview.objects.filter(pk__in=newest).annotate(review_verdict=F('verdict'), review_confidence=F('confidence'), review_outcome=F('outcome'),
                                                             review_held=F('held_reason'), review_injection=F('injection'), review_host=F('host_review_id'))
    return sorted(qs.annotate(disputed=_disputed()).filter(disputed=True).values_list('triage_id', flat=True))


def _disputed_flag(ids):
    """``_disputed`` as a flag over findings that reach their Triage row through ``triage__``, from ``disputed_ids``."""
    if not ids:
        return Value(False, output_field=BooleanField())
    return Case(When(triage__id__in=list(ids), then=Value(True)), default=Value(False), output_field=BooleanField())


def _match_rows(ids):
    """The Overview's exposed CVE matches of the projects, annotated with ``pid``, ``lname``, ``sev``, ``heat`` and ``first`` (no tier)."""
    from cveFeed.threat import match_heat_rank_expr
    qs = counts.exposed_matches().filter(subdomain__target_domain__project_id__in=ids).filter(~counts.archived_host_q('subdomain__')).order_by()
    return qs.annotate(pid=F('subdomain__target_domain__project_id'), lname=Lower('subdomain__name'), heat=match_heat_rank_expr(), sev=_cve_band(),
                       first=Coalesce('triage__first_seen', 'created_at'))


def _matches(ids, disputed=None):
    """``_match_rows`` annotated with ``disputed`` and ``tier`` too. ``disputed``: ``disputed_ids()`` when the caller has read it already."""
    qs = _match_rows(ids)
    qs = qs.annotate(disputed=_disputed_flag(disputed_ids() if disputed is None else disputed))
    return qs.annotate(tier=finding_tier('match', Q(disputed=False, heat__gte=HEAT_RANK[SMOKE]))), Q(triage__heat_override__in=(FIRE, SMOKE, ICE))


def _dangling_q():
    q = Q(pk__in=[])
    for prefix in DANGLING_NAMES:
        q |= Q(name__istartswith=prefix)
    return q


def _exposure_q():
    return Q(source=SOURCE_DB) | _dangling_q()


def _observed_q():
    """A scanner finding that is an exposure cvENGINE observed directly, so it is proven: a database that answered without credentials, an SSH session opened
    without a valid sign-in, a dangling DNS record whose target anyone can claim (``_takeover_q``)."""
    from cveFeed.proof import ssh_session_q
    return Q(source=SOURCE_DB) | ssh_session_q() | _takeover_q()


def _template_confirmed_vuln_q():
    """A scanner finding that names a CVE and whose stored answer shows the flaw (``cveFeed.proof.finding_shown_q``, the one rule for every page)."""
    from django.db.models import CharField, Exists, Func, OuterRef
    from django.db.models.functions import Upper

    from cveFeed.proof import finding_shown_q
    from cveFeed.threat import CVE_NAME_BLANKS
    from startScan.models import CveId
    trimmed = Func(F('name'), Value(CVE_NAME_BLANKS), function='BTRIM', output_field=CharField())
    names = CveId.objects.filter(cve_ids=OuterRef('pk')).annotate(upper=Upper(trimmed)).exclude(upper='')
    return Q(Exists(names)) & finding_shown_q()


def match_proven_q():
    """A CVE match that is proven: a check showed the flaw itself on the host as it is now (``cveFeed.proof.shown_q``), as every other page says it."""
    from cveFeed.proof import shown_q
    return shown_q()


def vulnerability_proven_q():
    """A scanner finding that is proven: a validation hit (``cveFeed.proof.finding_hit_q``), an exposure observed directly (``_observed_q``) or a CVE whose flaw
    the stored answer shows (``_template_confirmed_vuln_q``)."""
    from cveFeed.proof import finding_hit_q
    return finding_hit_q() | _observed_q() | _template_confirmed_vuln_q()


def finding_tier(kind, likely):
    """The Situations tier of a CVE match (``kind`` 'cve' or 'match') or a scanner finding ('scanner' or 'vulnerability') in SQL: the one rule this page,
    the weekly email's top findings and the findings PDF all rank by. ``likely``: the caller's Q for "smoke or worse and the AI reviewer does not
    dispute it" over its own heat column. A heat a person set to ice is minor; proven (``match_proven_q``, ``vulnerability_proven_q``); a scanner
    finding's other exposure (``_exposure_q``) is exposure; a heat a person set to fire or smoke, or ``likely``, is likely."""
    manual_ice, manual_hot = Q(triage__heat_override=ICE), Q(triage__heat_override__in=(FIRE, SMOKE))
    if kind in ('cve', 'match'):
        return _tier_case(match_proven_q(), manual_ice, manual_hot, likely)
    return _tier_case(vulnerability_proven_q(), manual_ice, manual_hot, likely, exposure=_exposure_q())


def _observed_hygiene_q():
    """A hygiene finding that is an exposure cvENGINE observed directly (``OBSERVED_HYGIENE``): a bucket or database anyone can read, whatever its
    severity, and a dangling storage reference rated high or critical. Proven."""
    return Q(check_name__in=PUBLIC_READ_HYGIENE) | Q(check_name__in=sorted(set(OBSERVED_HYGIENE) - set(PUBLIC_READ_HYGIENE)), severity__gte=HIGH_SEVERITY)


def _template_confirmed_hygiene_q():
    """A TLS audit finding that names a CVE and that the test confirmed (``tls_audit.build_finding``: ``evidence['confidence']`` is confirmed, its
    title says "confirmed on host:port"): the check reproduced the CVE on the host, so it is proven, as a CVE match a template confirmed is."""
    return (Q(check_name__startswith=TLS_AUDIT_PREFIX, evidence__confidence=TLS_CONFIRMED, evidence__has_key='cve')
            & ~Q(evidence__cve=[]))


def hygiene_tier():
    """The Situations tier of a hygiene finding in SQL (see the module text), for every surface that ranks one."""
    return Case(When(_observed_hygiene_q() | _template_confirmed_hygiene_q(), then=Value(PROVEN)), When(check_name__in=EXPOSURE_HYGIENE, then=Value(EXPOSURE)),
                When(_high_hygiene_q(), then=Value(HYGIENE)), default=Value(MINOR), output_field=IntegerField())


def hygiene_tiers(ids, pks=None):
    """``{hygiene finding id: tier}`` for the open hygiene findings of the projects ``ids`` this page holds (``_hygiene``), one query; ``pks`` limits
    it. A finding the page does not hold (closed, dismissed, on an archived host) is not in it: the email and the PDF rank it lowest."""
    qs = _hygiene(sorted(ids))
    if pks is not None:
        qs = qs.filter(pk__in=sorted(set(pks)))
    return dict(qs.values_list('pk', 'tier'))


def _takeover_q():
    """A dangling DNS record cvENGINE's own check rated high or critical: its target is one anyone can claim (cveFeed.dangling_dns), not merely a stale
    record. The rating is proof only when the check ran (its note is in the description, ``dangling_dns.NOTE_MARKER``): the discovery tool's own
    rating of a record nobody checked is a lead, an exposure, never a proven takeover."""
    from cveFeed.dangling_dns import NOTE_MARKER
    return _dangling_q() & Q(severity__gte=HIGH_SEVERITY) & Q(description__contains=NOTE_MARKER)


def _vuln_rows(ids):
    """The actionable scanner findings of the projects (the Findings page's own set), annotated with ``pid``, ``lname``, ``sev``, ``heat`` and ``first``
    (no tier). A scanner finding stays on the host row of the scan that first reported it while later scans keep seeing it, so it is read by its host's
    name, not by its row: a filter to the current scan's rows left out an open Smoke finding the Findings page, the heat line and the email's top
    findings all show (a live install counted 9 of its 399 open scanner findings). A name gone from the inventory is left out by ``_gone``."""
    from cveFeed.threat import finding_heat_rank_expr, finding_kev_expr
    from startScan.models import Vulnerability
    qs = counts.actionable_findings(Vulnerability.objects.filter(subdomain__isnull=False, target_domain__project_id__in=ids)).filter(
        ~counts.archived_host_q('subdomain__')).order_by()
    return qs.annotate(
        pid=F('target_domain__project_id'), lname=Lower('subdomain__name'), heat=finding_heat_rank_expr(), sev=F('severity'),
        first=Coalesce('triage__first_seen', 'discovered_date'), kev=finding_kev_expr())


def _vulns(ids, disputed=None):
    """``_vuln_rows`` annotated with ``disputed`` and ``tier`` too."""
    qs = _vuln_rows(ids)
    qs = qs.annotate(disputed=_disputed_flag(disputed_ids() if disputed is None else disputed))
    return qs.annotate(tier=finding_tier('vulnerability', Q(disputed=False, heat__gte=HEAT_RANK[SMOKE]))), Q(triage__heat_override__in=(FIRE, SMOKE, ICE))


def _high_hygiene_q():
    """The hygiene findings that are HYGIENE (see the module text): an expired certificate or one that expires within 7 days, a mail domain anyone can spoof."""
    return (Q(check_name__in=('tls_expired', 'tls_expiring'), severity__gte=HIGH_SEVERITY)
            | Q(check_name='dmarc_missing', severity__gte=HIGH_SEVERITY) | Q(check_name='spf_allow_all'))


def _hygiene(ids):
    from cveFeed.models import HygieneFinding
    qs = counts.actionable_hygiene(HygieneFinding.objects.filter(domain__project_id__in=ids)).filter(~_archived_named('domain__project_id')).order_by()
    return qs.annotate(pid=F('domain__project_id'), lname=Lower('host'), sev=F('severity'), first=F('first_seen'), heat=Value(0, output_field=IntegerField()),
                       tier=hygiene_tier())


def _secrets(ids):
    """One row per (secret, host) that counts: the Hosts page's Secrets chip, minus the secrets no person needs to act on. An exposed secret is high hygiene;
    one validation showed live, rated high or critical, is proven (a working credential anyone can read)."""
    from cveFeed import secrets_catalog
    from cveFeed.models import SecretOccurrence
    qs = (SecretOccurrence.objects.filter(project_id__in=ids, retired_at__isnull=True, finding__severity__gte=1).exclude(finding__status__in=secrets_catalog.QUIET_STATUSES)
          .exclude(finding__remediation_status__in=CLOSED).filter(~_archived_named('project_id')).order_by())
    return qs.annotate(pid=F('project_id'), lname=Lower('host'), sev=F('finding__severity'), first=F('finding__first_seen'), heat=Value(0, output_field=IntegerField()),
                       tier=Case(When(finding__status=SECRET_LIVE, finding__severity__gte=HIGH_SEVERITY, then=Value(PROVEN)), default=Value(HYGIENE),
                                 output_field=IntegerField()))


def _archived_named(project):
    """A Q over rows that name their host in ``host`` (a hygiene finding, a secret's occurrence) and reach its project through ``project``: the host
    is archived (``counts.archived_host_q`` for a host row). Part of the grouped query, not a query of its own."""
    from django.db.models import Exists, OuterRef

    from cveFeed.models import HostState
    return Q(Exists(HostState.objects.filter(project_id=OuterRef(project), host=Lower(OuterRef('host')), archived_at__isnull=False)))


MANUAL_HEAT = (FIRE, SMOKE, ICE)  # a heat a person set: the ``set_by_you`` of an item and the ``manual`` count of a host
FIELDS = {  # what one row of each source carries: enough to count its host (``_aggregate``) and to draw it as an item (``ITEM_OF``)
    'match': ('pk', 'pid', 'lname', 'tier', 'sev', 'heat', 'first', 'cve_entry__cve_id', 'cve_entry__kev', 'cve_entry__exploit_db', 'matched_product', 'matched_version',
              'triage__heat_override', 'triage__id'),
    'vulnerability': ('pk', 'pid', 'lname', 'tier', 'sev', 'heat', 'first', 'name', 'source', 'kev', 'triage__heat_override', 'triage__id', 'not_seen_at', 'not_seen_why'),
    'hygiene': ('pk', 'pid', 'lname', 'tier', 'sev', 'heat', 'first', 'title', 'check_name'),
    'secret': ('pid', 'lname', 'finding_id', 'finding__masked', 'finding__provider', 'finding__kind', 'sev', 'first', 'tier'),
}
KINDS = ('match', 'vulnerability', 'hygiene', 'secret')


def _sources(ids, disputed, tiers=True):
    """``{kind: queryset}`` of the four sources of the projects, ``disputed`` from ``disputed_ids``. ``tiers=False``: a match and a scanner finding without
    their SQL tier (``_ranking_values`` works it out)."""
    if not tiers:
        return {'match': _match_rows(ids), 'vulnerability': _vuln_rows(ids), 'hygiene': _hygiene(ids), 'secret': _secrets(ids)}
    return {'match': _matches(ids, disputed)[0], 'vulnerability': _vulns(ids, disputed)[0], 'hygiene': _hygiene(ids), 'secret': _secrets(ids)}


def _values(kind, qs):
    """The rows of one source as ``FIELDS`` names them: one per finding, and one per secret and host for a secret (the Hosts page's Secrets chip),
    in the order the items of a host are cut in."""
    if kind == 'secret':
        return _secret_rows(qs.order_by('pid', 'lname', '-finding__severity', 'finding_id').values(*FIELDS[kind]).distinct())
    return qs.values(*FIELDS[kind])


def _flag(q):
    return Case(When(q, then=Value(True)), default=Value(False), output_field=BooleanField())


SCANNERS = ('nuclei', 'nuclei-cve', 'openvas', 'node2shell')  # the sources whose finding can name a CVE its stored answer shows (``cveFeed.proof.finding_shown_q``)


def _ranking_values(kind, qs, disputed):
    """``_values`` for the ranking's one pass. A match's and a scanner finding's tier is worked out here from the columns ``_tier_case`` reads
    (``tier_of``) instead of in SQL: the tier CASE repeats the whole heat expression (a dozen subqueries for a scanner finding), so Postgres planned
    it twice per statement. The exposure and observed tests stay SQL (``exposed``, ``observed``), so a name is matched exactly as before."""
    if kind not in ('match', 'vulnerability'):
        return list(_values(kind, qs))
    fields = [f for f in FIELDS[kind] if f != 'tier'] + ['triage__validation_status']
    if kind == 'match':
        # the two priority reads (``row_priority``): the KEV record's ransomware flag, and the release a candidate sits on (no update listed)
        qs = qs.annotate(priority_ransom=Case(When(cve_entry__intel__kev__cisa_kev__ransomware=True, then=Value(True)), default=Value(False),
                                              output_field=BooleanField()),
                         priority_platform=Case(When(evidence__no_update_listed=True, then=Value(True)), default=Value(False),
                                                output_field=BooleanField()))
        fields += ['pk', 'template_result', 'priority_ransom', 'priority_platform']
    if kind == 'vulnerability':
        qs = qs.annotate(observed=_flag(_observed_q()), exposed=_flag(_exposure_q()))
        fields += ['observed', 'exposed']
    rows = list(qs.values(*fields))
    from cveFeed import proof
    if kind == 'match':  # the proof rule is asked for the few rows a check confirmed, not once per row of the inventory (``match_proven_q``)
        shown = proof.shown_among([r['pk'] for r in rows if r['template_result'] == 'vulnerable' or r['triage__validation_status'] == VALIDATION_HIT])
        for r in rows:
            r['shown'] = r['pk'] in shown
    if kind == 'vulnerability':  # the same: ``vulnerability_proven_q`` for the rows one statement can still prove
        from startScan.models import Vulnerability
        asked = [r['pk'] for r in rows if not r['observed'] and (r['source'] in SCANNERS or r['triage__validation_status'] == VALIDATION_HIT)]
        shown = set(Vulnerability._base_manager.filter(proof._among('', asked)).filter(vulnerability_proven_q()).order_by().values_list('pk', flat=True)) if asked else ()
        for r in rows:
            r['shown'] = r['pk'] in shown
    disputed = set(disputed)
    for r in rows:
        r['tier'] = tier_of(r, disputed)
    return rows


def tier_of(row, disputed):
    """The tier of one match or scanner finding row, exactly as ``finding_tier`` gives it in SQL (``tests/test_situations_fast.py`` compares the two): a heat a
    person set to ice is minor, a check that showed the flaw (``shown``: ``match_proven_q``, ``vulnerability_proven_q``) and an exposure observed directly
    (``observed``: an open database, a takeover-able dangling record) proven, any
    other exposure exposure, then likely when a person set
    fire or smoke or the heat is smoke or worse and the AI reviewer does not demote it (``disputed``: ``disputed_ids``)."""
    override = row['triage__heat_override']
    if override == ICE:
        return MINOR
    if (row['shown'] if 'shown' in row else row['triage__validation_status'] == VALIDATION_HIT) or row.get('observed'):
        return PROVEN
    if row.get('exposed'):
        return EXPOSURE
    heat = row['heat']
    if override in (FIRE, SMOKE) or (row['triage__id'] not in disputed and heat is not None and heat >= HEAT_RANK[SMOKE]):
        return LIKELY
    return MINOR


def _aggregate(rows):
    """``[(pid, lname, tier, n, worst, oldest, kev, manual)]``: one source's rows counted by host and tier, as a GROUP BY would (``n`` rows, the
    highest ``sev`` and the oldest ``first`` ignoring blanks, ``kev`` known-exploited CVE matches, ``manual`` rows whose heat a person set)."""
    acc = {}
    for r in rows:
        key = (r['pid'], r['lname'], r['tier'] if 'tier' in r else HYGIENE)
        a = acc.get(key)
        if a is None:
            a = acc[key] = [0, None, None, 0, 0]
        a[0] += 1
        sev, first = r['sev'], r['first']
        if sev is not None and (a[1] is None or sev > a[1]):
            a[1] = sev
        if first is not None and (a[2] is None or first < a[2]):
            a[2] = first
        if r.get('cve_entry__kev'):
            a[3] += 1
        if r.get('triage__heat_override') in MANUAL_HEAT:
            a[4] += 1
    for (pid, lname, tier), (n, worst, oldest, kev, manual) in acc.items():
        yield pid, lname, tier, n, worst or 0, oldest, kev, manual


def _secret_rows(rows):
    """The rows of a secrets values query in its order, one per (project, host, secret)."""
    seen = set()
    for r in rows:
        key = (r['pid'], r['lname'], r['finding_id'])
        if key not in seen:
            seen.add(key)
            yield r


def _desc(value):
    return (0, 0) if value is None else (1, -value)  # Postgres DESC puts NULL first


def _row_order(kind):
    """The order a host's items of one source of ``kind`` are cut in (``_windowed``: urgency, severity and heat descending, oldest first with blanks
    last, then the id)."""
    def key(r):
        first = r['first']
        return (-row_urgency(kind, r), _desc(r['sev']), _desc(r['heat']), (1, 0) if first is None else (0, first), r['pk'])
    return key


def _secret_order(r):
    return (_desc(r['sev']), r['finding_id'])


# ----------------------------------------------------------------------------------------------------------------- hosts

def _inventory(ids):
    """``(inventory, reps)``: ``inventory`` is the current inventory's hosts by name (``host_resolver.Inventory``: the one answer to "which host is this
    name", aliases and ``name:port`` included), ``reps`` is ``{host row id: {id, name, pid, http, server}}``, one entry per host exactly as the Hosts page
    lists them. Two queries however many hosts."""
    from cveFeed import host_resolver
    from startScan.models import Subdomain
    inventory = host_resolver.Inventory(ids)
    rep_ids = {rep['id'] for rep in inventory.hosts.values()}
    reps = {r['id']: {'id': r['id'], 'name': r['name'], 'pid': r['target_domain__project_id'], 'http': r['http_status'] or 0, 'server': r['webserver'] or ''}
            for r in Subdomain.objects.filter(pk__in=sorted(rep_ids)).values('id', 'name', 'target_domain__project_id', 'http_status', 'webserver')} \
        if rep_ids else {}
    return inventory, reps


# ----------------------------------------------------------------------------------------------------------------- ranking and words

def _scope_word(internal):
    return 'internal' if internal else 'internet-facing'


def _reason(best, internal, criticality='unknown'):
    """Why a host ranks where it does, in one short phrase about its single worst finding ``best`` (``lead_of_row``) and the host's own facts."""
    u, _sev, kev, tier, manual = best[:5]
    prio = best[5] if len(best) > 5 else 0
    if u == U_HYGIENE:
        parts = ['Proven configuration weakness' if tier == PROVEN else TIER_PHRASE[HYGIENE]]
    else:
        parts = [URGENCY_PHRASE[u]]
    if kev:
        parts.append('known exploited')
    if prio == PRIORITY_RANSOMWARE:
        parts.append('used in ransomware campaigns')
    elif prio == PRIORITY_NO_UPDATE:
        parts.append('no update listed for its Windows release')
    parts.append(_scope_word(internal))
    if criticality in ('critical', 'high', 'low'):
        parts.append(f'{criticality} criticality host')
    if manual:
        parts.append('heat set by you')
    return ', '.join(parts)


def _is_internal(pid, names):
    from cveFeed import internal_view
    return any(internal_view.is_internal(pid, n) for n in names)


def _build_groups(ids):
    """``(groups, hosts)``: every situation of the projects (not yet in rank order) and the number of hosts of the inventory. A finding is grouped
    under the host the Hosts page lists for its name (``host_resolver``): ``name:443`` under ``name``, an alias under the host it is folded into. A name
    that was a host and is gone from the current inventory (``_gone``: missed long enough that its findings close, ``archive_closure.close_gone``) has
    no situation; one only absent for now keeps it, because its findings are still open. A name that never was a host (a DNS record, a mail domain) keeps one, linked to its first finding.

    One pass: each source is read once, row by row (``_sources``), and the same rows give each host's counts and its first ``LIST_ITEMS`` items
    (``items``, what a list row shows), so a list page reads no items of its own."""
    from cveFeed import host_resolver
    inventory, reps = _inventory(ids)
    groups = {}

    def group_of(pid, lname):
        found = inventory.resolve(pid, lname)
        gid = found['id'] if found else (pid, host_resolver.base_name(lname))
        g = groups.get(gid)
        if g is None:
            g = groups[gid] = {'pid': pid, 'rep': reps.get(found['id']) if found else None, 'names': set(), 'n': dict.fromkeys(TIER_ORDER, 0),
                               'sev': dict.fromkeys(TIER_ORDER, 0), 'kev': 0, 'manual': 0, 'oldest': None, 'best': None, 'at': {},
                               'c': dict.fromkeys(BRIEF_CLASSES, 0)}
        g['names'].add(lname)  # as the findings store it (``name:443`` too): the items are read by it
        return g

    def add(rows):
        for pid, lname, tier, n, worst, oldest, kev, manual in rows:
            g = group_of(pid, lname)
            g['n'][tier] += n
            g['sev'][tier] = max(g['sev'][tier], worst)
            g['manual'] += manual
            if tier >= LIKELY:
                g['kev'] += kev
            if oldest is not None and (g['oldest'] is None or oldest < g['oldest']):
                g['oldest'] = oldest

    disputed = disputed_ids()
    rows = {kind: _ranking_values(kind, qs, disputed) for kind, qs in _sources(ids, disputed, tiers=False).items()}
    for kind in KINDS:
        add(_aggregate(rows[kind]))
        per_name = defaultdict(list)
        for r in rows[kind]:
            per_name[(r['pid'], r['lname'])].append((kind, r))
        for (pid, lname), kind_rows in per_name.items():
            best, at = host_lead(kind_rows)
            g = group_of(pid, lname)
            g['best'] = best if g['best'] is None or best > g['best'] else g['best']
            for u, count in at.items():
                g['at'][u] = g['at'].get(u, 0) + count
            for k, r in kind_rows:  # what each finding asks of the reader (row_class): the Overview's counts and the report brief read it
                cls = row_class(k, r)
                if cls:
                    g['c'][cls] += 1
    by_rep = defaultdict(set)
    for (pid, name), found in inventory.hosts.items():
        by_rep[found['id']].add(name)
    gone = _gone(groups)
    out = []
    for gid, g in groups.items():
        rep = g['rep']
        shown = {host_resolver.base_name(n) for n in g['names']}
        first = min(shown)
        if rep is None and (g['pid'], first) in gone:
            continue
        g['name'] = rep['name'] if rep else first
        g['all'] = shown | (by_rep[gid] if rep else set())
        g['also'] = sorted(g['all'] - {g['name'].lower()})
        out.append(g)
    items = _items_from_rows(rows, LIST_ITEMS, {(g['pid'], lname) for g in out for lname in g['names']}, set(disputed))
    levels = criticality_levels(ids)
    for g in out:
        g['items'] = _items_of(g, items)[:LIST_ITEMS]
        g['criticality'] = max((levels.get((g['pid'], n), 'unknown') for n in g['all']), key=CRITICALITY_RANK.get, default='unknown')
    _add_proof([g['items'] for g in out])
    return out, len(reps)


def criticality_levels(ids):
    """``{(project id, lowercase host): criticality}`` of the hosts a person gave a criticality other than unknown (``HostProfile``): one query."""
    from cveFeed.models import HostProfile
    return {(pid, (host or '').lower()): level for pid, host, level in
            HostProfile.objects.filter(project_id__in=list(ids)).exclude(criticality='unknown').values_list('project_id', 'host', 'criticality')}


def _gone(groups):
    """``{(project id, name)}`` of the groups with no host that name a host row of their project and are gone from it: missed by enough full scans for
    long enough that their findings close (``host_resolver.gone_names``, the rule of ``archive_closure.close_gone``). A name only absent for now (one
    lighter scan, a target still scanning, a target's own name) keeps its situation, because its findings stay open and every list counts them. One
    query, plus the absence reads only when such a group names a host row."""
    from cveFeed import host_resolver
    from startScan.models import Subdomain
    unresolved = defaultdict(set)
    for g in groups.values():
        if g['rep'] is None:
            unresolved[g['pid']] |= {host_resolver.base_name(n) for n in g['names']}
    if not unresolved:
        return set()
    q = Q(pk__in=[])
    for pid, names in unresolved.items():
        q |= Q(target_domain__project_id=pid, name__in=sorted(names))
    hosts = defaultdict(set)
    for pid, name in Subdomain.objects.filter(q).values_list('target_domain__project_id', 'name').distinct():
        hosts[pid].add(host_resolver.normalize(name))
    if not hosts:
        return set()
    return set(host_resolver.gone_names(sorted(hosts), hosts))


PRIORITY_RANSOMWARE, PRIORITY_NO_UPDATE = 2, 1  # ``row_priority``: a CVE CISA lists as used in ransomware campaigns; a Windows release no update reaches


def row_priority(kind, r):
    """How far a likely finding goes ahead of its urgency peers (``lead_key``): 2 for a KEV CVE that CISA lists as used in ransomware campaigns
    (``priority_ransom``, read from the KEV record), 1 for a candidate on a Windows release the advisory lists no update for (``priority_platform``).
    Only a likely match takes it: a proven finding already ranks by its proof, and every other kind keeps its urgency alone."""
    if kind != 'match' or r.get('tier') != LIKELY:
        return 0
    if r.get('priority_ransom') and row_kev(kind, r):
        return PRIORITY_RANSOMWARE
    return PRIORITY_NO_UPDATE if r.get('priority_platform') else 0


def lead_of_row(kind, r):
    """``(urgency, severity, kev, tier, manual, priority)`` of one finding row, all of them that finding's own: a host's rank is the largest of these
    over its findings (``lead_key``), so its rank and its reason always describe one finding."""
    return (row_urgency(kind, r), r.get('sev') or 0, int(row_kev(kind, r)), r.get('tier', HYGIENE), int(r.get('triage__heat_override') in MANUAL_HEAT),
            row_priority(kind, r))


def host_lead(kind_rows):
    """``(best, at)`` of one host from its ``(kind, values row)`` pairs: ``best`` its single worst finding (the largest ``lead_of_row``), ``at``
    ``{urgency: findings}``. ``best`` is None for no rows."""
    best, at = None, {}
    for kind, r in kind_rows:
        cand = lead_of_row(kind, r)
        if best is None or cand > best:
            best = cand
        at[cand[0]] = at.get(cand[0], 0) + 1
    return best, at


def lead_key(best, at, internal, criticality, oldest, name, pid):
    """The rank key of a host (smaller first) from its single worst finding ``best`` (``lead_of_row``): that finding's urgency, its severity and its
    KEV listing, then internet-facing before internal, the criticality a person set, how many findings share that urgency, the oldest open item,
    the name and the project. ``at``: ``{urgency: findings}`` of the host."""
    u, sev, kev = best[:3] if best else (U_MINOR, 0, 0)
    prio = best[5] if best and len(best) > 5 else 0  # a cache written before the priority read has none: no priority
    return (-u, -prio, -sev, -kev, 1 if internal else 0, -CRITICALITY_RANK.get(criticality, 2), -(at or {}).get(u, 0),
            oldest.timestamp() if oldest else float('inf'), name.lower(), pid)


def _finish(g):
    """Rank key, tier, lead, counts and reason of one group: the lead and the reason are its single worst finding's (``lead_of_row``)."""
    n = g['n']
    top = next(t for t in TIER_ORDER if n[t]) if any(n.values()) else MINOR
    g['top'] = top
    best = g.get('best') or (U_MINOR, 0, 0, top, 0)
    g['lead'] = best[3]
    g['internal'] = _is_internal(g['pid'], g['all'])
    criticality = g.get('criticality', 'unknown')
    g['key'] = lead_key(best, g.get('at'), g['internal'], criticality, g['oldest'], g['name'], g['pid'])
    g['reason'] = _reason(best, g['internal'], criticality)
    g['counts'] = {TIER_NAMES[t]: n[t] for t in TIER_ORDER}
    return g


# ----------------------------------------------------------------------------------------------------------------- items

def _wanted(groups):
    """Q-free description of the hosts whose items are read: ``{pid: sorted names}``."""
    out = defaultdict(set)
    for g in groups:
        out[g['pid']] |= g['names']
    return out


def _host_filter(wanted, pid='pid', lname='lname'):
    q = Q(pk__in=[])
    for p, names in wanted.items():
        q |= Q(**{pid: p, f'{lname}__in': sorted(names)})
    return q


def _windowed(kind, qs, wanted, cap, extra_order=()):
    qs = qs.filter(_host_filter(wanted)).annotate(urgency=urgency_expr(kind))
    order = [F('urgency').desc(), F('sev').desc(), F('heat').desc(), F('first').asc(nulls_last=True), *extra_order, F('pk').asc()]
    return qs.annotate(rn=Window(RowNumber(), partition_by=[F('pid'), F('lname')], order_by=order)).filter(rn__lte=cap)


def _item(kind, pk, title, tier, sev, heat, first, what, **extra):
    return {'kind': kind, 'id': pk, 'title': shorten(title, TITLE_MAX) or kind, 'tier': tier, 'severity_n': sev or 0, 'heat_n': heat or 0, 'first': first,
            'what': what, **extra}


def _match_item(r):
    return _item('match', r['pk'], r['cve_entry__cve_id'], r['tier'], r['sev'], r['heat'], r['first'], 'cve', kev=bool(r['cve_entry__kev']),
                 product=product(r['matched_product']), version=clean(r.get('matched_version'), 40), manual=bool(r['triage__heat_override']), triage=r['triage__id'])


def _vulnerability_item(r):
    name = (r['name'] or '').lower()
    what = 'database' if r['source'] == SOURCE_DB else 'dns' if name.startswith(DANGLING_NAMES) and r['tier'] in (PROVEN, EXPOSURE, HYGIENE) else 'finding'
    from cveFeed import not_seen
    missed = not_seen.note_of(r)
    return _item('vulnerability', r['pk'], r['name'], r['tier'], r['sev'], r['heat'], r['first'], what, kev=bool(r.get('kev')), manual=bool(r['triage__heat_override']),
                 triage=r['triage__id'], **({'not_seen': missed} if missed else {}))


def _named(item):
    """An item's title as a sentence names it: with the day its check looked again and did not see it, when that is so (``cveFeed.not_seen``)."""
    from cveFeed import not_seen
    missed = not_seen.text_of(item.get('not_seen'))
    return f"{item['title']} ({missed})" if missed else item['title']


def _hygiene_item(r):
    what = (HYGIENE_WHAT.get(r['check_name'], 'hygiene') if r['tier'] == HYGIENE else 'admin' if r['tier'] == EXPOSURE
            else OBSERVED_HYGIENE.get(r['check_name'], 'hygiene') if r['tier'] == PROVEN else 'hygiene')
    return _item('hygiene', r['pk'], OWNERSHIP_HEDGE.sub('', r['title'] or ''), r['tier'], r['sev'], 0, r['first'], what, check=r['check_name'],
                 guess=bool(OWNERSHIP_HEDGE.search(r['title'] or '')))


def _secret_item(r):
    label = ' '.join(filter(None, [clean(r['finding__provider'], 40) or clean(r['finding__kind'], 40), 'secret', clean(r['finding__masked'], 40)]))
    return _item('secret', r['finding_id'], label, r.get('tier', HYGIENE), r['sev'], 0, r['first'], 'secret')


ITEM_OF = {'match': _match_item, 'vulnerability': _vulnerability_item, 'hygiene': _hygiene_item, 'secret': _secret_item}


def _items_from_rows(rows, cap, keys=None, disputed=()):
    """``{(pid, lname): [item]}`` from the rows of each source (``{kind: [values row]}``): at most ``cap`` of each host's items per source, cut in the
    order the windowed read cuts them (``_row_order``; a secret by severity, then id), each host's list in item order (``_item_key``), no proof yet.
    ``keys``: only these hosts."""
    per = defaultdict(lambda: defaultdict(list))
    for kind in KINDS:
        for r in rows.get(kind, ()):
            key = (r['pid'], r['lname'])
            if keys is None or key in keys:
                per[key][kind].append(r)
    items = {}
    for key, by_kind in per.items():
        out = []
        for kind, rows_ in by_kind.items():
            rows_.sort(key=_secret_order if kind == 'secret' else _row_order(kind))
            out += [{**ITEM_OF[kind](r), 'urgency': row_urgency(kind, r), 'on': r['lname'], 'cls': row_class(kind, r),  # ``on``: the name the finding is stored under (``name:443``, an alias)
                     'emergency': emergency_rule.kind_of(kind, r, disputed)} for r in rows_[:cap]]  # the emergency email's own rule
        out.sort(key=_item_key)
        items[key] = out
    _name_products(items.values())
    return items


def _name_products(item_lists):
    """The product of each OpenVAS match, whose stored name is the number of its test: one query, and none when there is no such match."""
    from cveFeed import openvas_scan
    from cveFeed.models import CVEMatch
    keyed = {i['id']: i for rows_ in item_lists for i in rows_ if i['kind'] == 'match' and (i.get('product') or '').startswith(openvas_scan.KEY_PREFIX)}
    for m in CVEMatch.objects.filter(pk__in=list(keyed), source=openvas_scan.SOURCE).select_related('cve_entry').only('id', 'source', 'matched_product', 'evidence', 'cve_entry__affected') if keyed else ():
        keyed[m.pk]['product'] = product(openvas_scan.product_of(m))


def _add_proof(item_lists):
    """Set ``proof`` on every item of ``item_lists``: the newest check that reproduced a proven item (``validation_steps`` read in one query, only for
    the proven items), None for the others."""
    from cveFeed.models import Triage
    proven = sorted({i['triage'] for rows_ in item_lists for i in rows_ if i['tier'] == PROVEN and i.get('triage')})
    steps = dict(Triage.objects.filter(pk__in=proven).values_list('pk', 'validation_steps')) if proven else {}
    for rows_ in item_lists:
        for i in rows_:
            i['proof'] = _proof(steps.get(i.get('triage'))) if i['tier'] == PROVEN else None


def _read_items(groups, cap):
    """``{(pid, lname): [item]}`` for the hosts of ``groups``: at most ``cap`` of each host's items per source, read in one query per source (the
    detail of one host, and a list served from a ranking that carries no items)."""
    wanted = _wanted(groups)
    ids = list(wanted)
    disputed = disputed_ids()
    sources = _sources(ids, disputed)
    rows = {kind: list(_values(kind, _windowed(kind, sources[kind], wanted, cap))) for kind in ('match', 'vulnerability', 'hygiene')}
    rows['secret'] = list(_values('secret', sources['secret'].filter(_host_filter(wanted))))
    items = _items_from_rows(rows, cap, disputed=set(disputed))
    _add_proof(items.values())
    return items


def _item_key(i):
    """The order of a host's items, the order hosts are ranked in (``lead_key``): its first item is the finding its rank, reason and first action are about."""
    u = i['urgency'] if 'urgency' in i else urgency(i['tier'], bool(i.get('kev')))
    return (-u, -i['severity_n'], -int(bool(i.get('kev'))), -i['heat_n'], i['first'].timestamp() if i['first'] else float('inf'),
            ('match', 'vulnerability', 'hygiene', 'secret').index(i['kind']), i['id'])


def _proof(steps):
    """The newest check that reproduced a finding (as ``static/cve/finding-glance-logic.js proofOf`` reads it): ``{check, at}``, or None."""
    hits = [s for s in (steps or []) if isinstance(s, dict) and s.get('result') == 'hit']
    if not hits:
        return None
    latest = max(hits, key=lambda s: str(s.get('ran_at') or ''))
    return {'check': clean(latest.get('label') or latest.get('kind') or 'a check', 60), 'at': clean(latest.get('ran_at'), 40) or None}


# ----------------------------------------------------------------------------------------------------------------- narrative

def _more(n):
    return f' and {n - 1} more' if n > 1 else ''


def _plural(n, one, many):
    return f'{n} {one if n == 1 else many}'


EXPOSURE_WORDS = {'database': 'an open database port', 'dns': 'a dangling DNS record', 'admin': 'an open admin or cleartext service', 'finding': 'an exposed service'}
HYGIENE_WORDS = {'cert_expired': 'an expired certificate', 'cert_expiring': 'a certificate that expires within a week', 'mail': 'a mail domain that anyone can spoof',
                 'dns': 'a dangling DNS record that someone could take over', 'secret': 'a secret that anyone can read'}
TOP = 5  # the items the words are built from: the same first five in a list row (12 items) and in the detail (200), so the text is the same in both


def _exposed_phrase(exposed, total, words=EXPOSURE_WORDS):
    """'an open database port and a dangling DNS record (3 in all)': the kinds among the top items, in a fixed order, and how many there are in all."""
    kinds = [words[what] for what in words if any(i['what'] == what for i in exposed)]
    if not kinds:
        return ''
    text = ' and '.join([', '.join(kinds[:-1]), kinds[-1]] if len(kinds) > 2 else kinds)
    return f'{text} ({total} in all)' if total > len(kinds) else text


def _action(item):
    """The first thing to do, one imperative phrase, from the top item."""
    kind, what, title = item['kind'], item['what'], item['title']
    if kind == 'match':
        return f"Update {item['product']} (fixes {title})" if item.get('product') else f'Update the software behind {title}'
    if kind == 'secret':
        return 'Revoke the exposed secret and issue a new one'
    if what == 'database':
        return 'Close the open database port or require a login'
    if what == 'dns':
        return 'Remove the dangling DNS record or claim its target'
    if what == 'bucket':
        return f'Block anonymous access: {title}'
    if what == 'cert_expired':
        return 'Renew the certificate'
    if what == 'cert_expiring':
        return 'Renew the certificate before it expires'
    if what == 'mail':
        return 'Publish SPF and DMARC records that reject spoofed mail'
    if what == 'admin':
        return f'Close or restrict the open service: {title}'
    return f'Fix {title}'


def _headline(top, shown, n):
    if not shown:
        return _plural(sum(n.values()), 'item needs a person', 'items need a person')
    shown = shown[:TOP]
    first = shown[0]
    if top == PROVEN:
        return f"Proven: {_named(first)}{_more(n[PROVEN])}"
    if top == LIKELY:
        return f"Likely real: {_named(first)}{_more(n[LIKELY])}"
    if top == HYGIENE:
        return f"Fix soon: {_exposed_phrase([i for i in shown if i['tier'] == HYGIENE], n[HYGIENE], HYGIENE_WORDS) or _plural(n[HYGIENE], 'item', 'items')}"
    if top == EXPOSURE:
        return f"Exposed: {_exposed_phrase([i for i in shown if i['tier'] == EXPOSURE], n[EXPOSURE]) or _plural(n[EXPOSURE], 'item', 'items')}"
    return _plural(n[MINOR], 'lower-priority item', 'lower-priority items')


def _what_it_is(g):
    rep = g['rep']
    scope = _scope_word(g['internal'])
    if rep is None:
        return f"{g['name']} is a name with open findings and no scanned host record."
    kind = 'web server' if rep['http'] else 'host'
    server = product(rep['server'])
    return f"{g['name']} is an {scope} {kind}{f' running {server}' if server else ''}."


def narrative(g, items):
    """Two to four plain sentences from a group's numbers and its top items: what the host is, what is proven or likely, what is exposed, what to do first."""
    n, top = g['n'], g['lead']
    items = items[:TOP]
    parts = [_what_it_is(g)]
    proven = [i for i in items if i['tier'] == PROVEN]
    likely = [i for i in items if i['tier'] == LIKELY]
    if top == PROVEN and proven:
        first = proven[0]
        how = f" ({first['proof']['check']}{', ' + first['proof']['at'][:10] if first['proof'].get('at') else ''})" if first.get('proof') else ''
        kev = ', and it is on the known-exploited list' if first.get('kev') else ''
        parts.append(f"A check reproduced {_named(first)}{_more(n[PROVEN])} on it{how}{kev}.")
    elif top == LIKELY and likely:
        first = likely[0]
        kev = ' (on the known-exploited list)' if first.get('kev') else ''
        lead = 'Nothing is proven yet, but ' if not n[PROVEN] else ''
        if n[LIKELY] == 1:
            parts.append(f"{lead}1 finding looks real: {_named(first)}{kev}.")
        else:
            parts.append(f"{lead}{n[LIKELY]} findings look real, the first being {_named(first)}{kev}.")
    elif top == HYGIENE:
        phrase = _exposed_phrase([i for i in items if i['tier'] == HYGIENE], n[HYGIENE], HYGIENE_WORDS)
        parts.append(f"It has {phrase}." if phrase else f"It has {_plural(n[HYGIENE], 'high-priority hygiene issue', 'high-priority hygiene issues')}.")
        if n[LIKELY]:
            parts.append(f"{'' if n[PROVEN] else 'Nothing is proven yet, but '}{_plural(n[LIKELY], 'finding looks', 'findings look')} real.")
    elif top == MINOR:
        parts.append(f"Only lower-priority items are open ({n[MINOR]}).")
    if n[PROVEN] and top != PROVEN:
        # a proven finding that ranks lower than the lead (configuration hygiene) is still told, as what it is
        parts.append(f"A check also confirmed {_plural(n[PROVEN], 'configuration weakness', 'configuration weaknesses')}, which rank below it.")
    if n[HYGIENE] and top in (PROVEN, LIKELY):
        parts.append(f"It also has {_plural(n[HYGIENE], 'high-priority hygiene issue', 'high-priority hygiene issues')}.")
    exposed = [i for i in items if i['tier'] == EXPOSURE]
    if n[EXPOSURE]:
        phrase = _exposed_phrase(exposed, n[EXPOSURE])
        also = 'also ' if top in (PROVEN, LIKELY, HYGIENE) else ''
        parts.append(f"It {also}exposes {phrase}." if phrase else f"It also has {_plural(n[EXPOSURE], 'exposed item', 'exposed items')}.")
    parts.append(f"Do this first: {_action(items[0]) if items else 'look at the open findings'}.")
    return ' '.join(parts)


# ----------------------------------------------------------------------------------------------------------------- the result

def _link(slug, item):
    if item['kind'] == 'secret':
        return f"/cve/{slug}/secrets/?open={item['id']}"
    # a hygiene finding opens on the Findings page too: the Hygiene page is a table that cannot open one finding by its anchor
    return f"/cve/{slug}/vulns/#{item['kind']}-{item['id']}"


# ----------------------------------------------------------------------------------------------------------------- the fix of one finding

FIX_TEXT_MAX = 110  # characters of the one-line sentence that names a row's lead finding (the Fix first card, the email)
FIX_LABEL_MAX = 24  # characters of a short action; a longer product name reads "Update the software"


def _has(text, word):
    return re.search(r'(?<![a-z0-9])' + re.escape(word) + r'(?![a-z0-9])', text) is not None


# What to do about configuration hygiene, from the words of the finding's title (the words ``CONFIG_HYGIENE_WORDS`` classes it by): the first match wins.
_CONFIG_ACTIONS = (
    (('renegotiation', 'cve-2009-3555', 'cve-2011-1473'), 'Disable renegotiation'),
    (('rc4', 'cve-2013-2566', 'cve-2015-2808'), 'Disable RC4'),
    (('export cipher', 'export-grade', 'cve-2015-0204', 'cve-2015-4000'), 'Disable export ciphers'),
    (('sweet32', 'cve-2016-2183', 'cve-2016-6329'), 'Disable 3DES'),
    (('poodle', 'sslv3', 'ssl 3.0', 'sslv2', 'ssl 2.0', 'deprecated ssl', 'cve-2014-3566', 'cve-2014-8730'), 'Turn off SSL'),
    (('tlsv1.0', 'tlsv1.1', 'tls 1.0', 'tls 1.1', 'deprecated tls', 'beast', 'cve-2011-3389'), 'Turn off TLS 1.0 and 1.1'),
    (('lucky thirteen', 'lucky13', 'lucky 13', 'cve-2013-0169'), 'Disable CBC ciphers'),
    (('breach', 'http compression', 'cve-2013-3587'), 'Disable HTTP compression'),
    (('crime', 'tls compression', 'cve-2012-4929'), 'Disable TLS compression'),
    (('trace', 'track', 'debugging methods', 'cve-2003-1567', 'cve-2004-2320', 'cve-2010-0386'), 'Disable HTTP TRACE'),
    (('weak cipher', 'cipher suites', 'cipher suite'), 'Remove weak ciphers'),
    (('hsts',), 'Turn on HSTS'),
    (('caa',), 'Add a CAA record'),
    (('dnssec',), 'Turn on DNSSEC'),
    (('spf', 'dmarc', 'dkim'), 'Publish SPF and DMARC'),
    (('telnet', 'ftp', 'cleartext'), 'Close the service'),
    (('certificate',), 'Replace the certificate'),
)


def fix_label(item):
    """The short action for one finding, a verb and its object ("Update nginx", "Disable 3DES and IDEA", "Make the bucket private"), at most
    ``FIX_LABEL_MAX`` characters: the button a list shows beside the finding. ``_action`` is the longer phrase the narrative uses."""
    kind, what = item['kind'], item.get('what')
    fixed = {'secret': 'Revoke the secret'}.get(kind) or {
        'database': 'Close the database port', 'dns': 'Remove the DNS record', 'bucket': 'Make the bucket private',
        'cert_expired': 'Renew the certificate', 'cert_expiring': 'Renew the certificate', 'mail': 'Publish SPF and DMARC',
        'admin': 'Close the service'}.get(what)
    if fixed:
        return fixed
    text = (item.get('title') or '').lower()
    weak = [name for name, word in (('3DES', '3des'), ('IDEA', 'idea')) if _has(text, word)]
    if weak:
        return f"Disable {' and '.join(weak)}"
    for words, label in _CONFIG_ACTIONS:
        if any(_has(text, w) for w in words):
            return label
    if kind == 'match':
        name = item.get('product') or ''
        return f'Update {name}' if name and len(name) <= FIX_LABEL_MAX - 7 else 'Update the software'
    return 'See how to fix'


def _drop_host(text, names):
    """``text`` without the host the row names already: "on host:443" or "for host:443" inside it, "host:443 " at its start."""
    for name in sorted(names, key=len, reverse=True):
        port = r'(?::\d+)?'
        text = re.sub(r'\s+(?:on|for)\s+' + re.escape(name) + port + r'(?=[\s,.;:)]|$)', '', text, flags=re.I)
        text = re.sub(r'^' + re.escape(name) + port + r':?\s+', '', text, flags=re.I)
    return ' '.join(text.split()).strip(' ,;:')


def fix_text(item, host=''):
    """One plain sentence naming one finding: "CVE-2021-41773 in Apache HTTP Server 2.4.49, known to be exploited.", a scanner finding's or a
    hygiene finding's own title (without the host the row names already). ``(sentence, full)``: ``sentence`` is cut at a word boundary to
    ``FIX_TEXT_MAX`` characters, ``full`` the whole sentence for a tooltip."""
    kind, title = item['kind'], item.get('title') or ''
    if kind == 'match':
        product_ = ' '.join(x for x in (item.get('product') or '', item.get('version') or '') if x)
        text = f'{title} in {product_}' if product_ else title
        if item.get('kev'):
            text += ', known to be exploited'
    elif kind == 'secret':
        text = f'Exposed {title}'
    else:
        if kind == 'vulnerability':
            from cveFeed.report_data import finding_title
            text = finding_title(title)
        else:
            text = title
        text = _drop_host(text, {n.split(':')[0].lower() for n in (host, item.get('on') or '') if n})
    text = clean(text, 400).rstrip(' .')
    if not text:
        text = 'An open finding'
    text = text[:1].upper() + text[1:]
    full = f'{text}.'
    short = shorten(full, FIX_TEXT_MAX)
    return short, full


def fix_of(slug, item, host=''):
    """``{kind, id, label, text, text_full, link, config}`` for a row's lead finding: what to do (``fix_label``), the sentence that names it (``fix_text``),
    the link that opens exactly that finding (``_link``), and whether it is a proven configuration weakness (``config``: it ranks with hygiene, see
    ``is_config_hygiene``). None when the row has no finding."""
    if not item:
        return None
    text, full = fix_text(item, host)
    config = item.get('tier') == PROVEN and is_config_hygiene(item['kind'], item.get('title') or '', item.get('check') or '')
    return {'kind': item['kind'], 'id': item['id'], 'label': fix_label(item), 'text': text, 'text_full': full, 'link': _link(slug, item), 'config': bool(config)}


def _host_link(slug, rep, shown):
    """Where a situation's host name leads: the host on the Hosts page (``host_resolver.host_link``), or, for a name that is not a host of the
    inventory, its first finding (an empty Hosts search helps nobody)."""
    from cveFeed import host_resolver
    if rep is not None:
        return host_resolver.host_link(slug, rep)
    return _link(slug, shown[0]) if shown else f'/cve/{slug}/vulns/'


def _row(g, items, rank, slug, project_name, cap):
    from agentapi.services import SEVERITY_NAMES
    shown = items[:cap]
    rep = g['rep']
    return {
        'rank': rank, 'project': slug, 'project_name': project_name, 'host': g['name'], 'also_known_as': [n for n in g['also'] if n != g['name']],
        'host_id': rep['id'] if rep else None, 'host_link': _host_link(slug, rep, shown), 'internal': g['internal'],
        'criticality': g.get('criticality', 'unknown'),
        'headline': clean(_headline(g['lead'], items, g['n']), 200), 'rank_reason': g['reason'], 'counts': g['counts'], 'lead': TIER_NAMES[g['lead']],
        'first_action': clean(_action(items[0]) if items else 'Look at the open findings', 200), 'narrative': narrative(g, items),
        'fix': fix_of(slug, items[0] if items else None, g['name']),
        'oldest': g['oldest'].isoformat() if g['oldest'] else None,
        'findings_total': sum(g['n'].values()), 'findings_truncated': sum(g['n'].values()) > len(shown),
        'findings': [{'kind': i['kind'], 'id': i['id'], 'title': i['title'], 'tier': TIER_NAMES[i['tier']], 'severity': SEVERITY_NAMES.get(i['severity_n'], str(i['severity_n'])),
                      'heat': HEAT_NAMES.get(i['heat_n'], ''), 'known_exploited': bool(i.get('kev')), 'set_by_you': bool(i.get('manual')),
                      'first_seen': i['first'].isoformat() if i['first'] else None, 'proof': i.get('proof'), 'link': _link(slug, i),
                      'emergency': i.get('emergency') or '', 'not_seen': i.get('not_seen')} for i in shown],
        # the first of the host's findings that the emergency email's rule (cveFeed.emergency_rule) qualifies, '' for none: what an email may name
        'emergency': next((i['emergency'] for i in items if i.get('emergency')), ''),
    }


def _scope_info(ids):
    from dashboard.models import Project
    return {p['id']: (p['slug'], p['name']) for p in Project.objects.filter(id__in=ids).values('id', 'slug', 'name')}


def _last_scan(ids):
    from startScan.models import ScanHistory
    return ScanHistory.objects.filter(domain__project_id__in=ids, scan_status=2).aggregate(at=Max('start_scan_date'))['at']


SITUATIONS_SECONDS = 10  # how long one scope's ranking is shared (a finding closed or reopened drops it at once: the revision bump)


def _rank(ids):
    groups, hosts = _build_groups(list(ids))
    for g in groups:
        _finish(g)
    groups.sort(key=lambda g: g['key'])
    return groups, hosts


def ranked(ids):
    """Every situation of the projects in rank order, each with the first ``LIST_ITEMS`` items a list row shows: ``(groups, hosts)``. Ranking every host
    is the dear part (the host collapse, one pass over all findings, a sort), and the list, the detail of a host and the REST and MCP calls all need all of
    it, so it is a shared snapshot (``cveFeed.snapshot_cache``: one request computes while the others read the last copy, a finding closed drops it) keyed
    by the project ids and the caller's allowed projects. Only the detail of a host reads its items per request (``_read_items``, up to ``DETAIL_ITEMS``)."""
    from cveFeed import snapshot_cache
    ids = sorted(ids)
    scope = snapshot_cache.scope_hash('situations', ids)
    return snapshot_cache.snapshot('situations', scope, lambda: _rank(ids), SITUATIONS_SECONDS, etag_of=lambda _ranking: '')['payload']


WORST_AT_LEAST = {'all': MINOR, 'exposure': EXPOSURE, 'hygiene': HYGIENE, 'likely': LIKELY, 'proven': PROVEN}  # the ``tier`` filter: keep a situation whose worst tier is at least this


def listing(ids, q='', page=1, size=50, tier='all', info=None):
    """The list answer: ``{count, page, page_size, state, hosts, last_scan_at, situations, results}``. ``state`` is ``attention`` (something needs you,
    even when the search matches none of it), ``clear`` (hosts were scanned and nothing needs you) or ``unscanned`` (no host has been scanned).
    ``info``: ``{project id: (slug, name)}`` of ``ids`` when the caller has read them already (``_scope_info``)."""
    ids = list(ids)
    groups, hosts = ranked(ids)
    total = len(groups)
    wanted = q.strip().lower()
    floor = WORST_AT_LEAST[tier]
    hits = [(i + 1, g) for i, g in enumerate(groups) if g['top'] >= floor and (not wanted or any(wanted in n for n in g['all']))]
    state = 'attention' if total else ('clear' if hosts else 'unscanned')
    slice_ = hits[(page - 1) * size:page * size] if size else []
    out = {'count': len(hits), 'page': page, 'page_size': size, 'state': state, 'hosts': hosts, 'situations': total,
           'last_scan_at': None, 'results': []}
    if not total and hosts:
        last = _last_scan(ids)
        out['last_scan_at'] = last.isoformat() if last else None
    if slice_:
        info = _scope_info(ids) if info is None else info
        # the ranking carries each host's list items; one cached by an older release does not, and its page reads them as before
        items = None if all('items' in g for _, g in slice_) else _read_items([g for _, g in slice_], LIST_ITEMS)
        for rank, g in slice_:
            out['results'].append(_row(g, g['items'] if items is None else _items_of(g, items), rank, *info.get(g['pid'], ('', '')), LIST_ITEMS))
    return out


def _items_of(g, items):
    merged = []
    for lname in g['names']:
        merged += items.get((g['pid'], lname), [])
    merged.sort(key=_item_key)
    return merged


def one(ids, host):
    """The situation of ``host`` (a name of it) with up to ``DETAIL_ITEMS`` items, or None when nothing needs a person there."""
    ids = list(ids)
    groups, _ = ranked(ids)
    from cveFeed import host_resolver
    wanted = host_resolver.base_name(host)
    for rank, g in enumerate(groups, 1):
        if wanted in g['all']:
            items = _read_items([g], DETAIL_ITEMS)
            info = _scope_info(ids)
            return _row(g, _items_of(g, items), rank, *info.get(g['pid'], ('', '')), DETAIL_ITEMS)
    return None


def new_worth_a_look(ids, start, end):
    """How many items first seen in ``[start, end)`` are in the proven, likely or high-hygiene tiers (a CVE match, a scanner finding or a hygiene finding): what is
    new and worth a person's look, not every new low-level item. The sets are the ranking's own (same tiers, same closed rules)."""
    ids = list(ids)
    if not ids:
        return 0
    total, disputed = 0, disputed_ids()
    for qs in (_matches(ids, disputed)[0], _vulns(ids, disputed)[0], _hygiene(ids)):
        total += qs.filter(tier__gte=HYGIENE, first__gte=start, first__lt=end).count()
    return total


def last_scan(ids):
    """When the newest finished scan of these projects started (``None`` when none has finished): the Overview says when nothing was scanned lately."""
    return _last_scan(list(ids))
