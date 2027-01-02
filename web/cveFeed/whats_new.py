"""New in cvENGINE: the few product changes a report reader would care about, shown once in the first email report after the server was updated.

``RELEASES`` is the curated list, kept by hand and reviewed with each release: per release, one to four plain one-liners for a security team, each
backed by a line of CHANGELOG.md (the comment above it quotes the start of that line). Only features that help the reader go here: no fixes of internal
plumbing, no dependency updates, and no version numbers in the text (the reader never sees a version here). ``link`` names a page of the email's
``links`` (``report_digest._links``) when one exists.

``for_subscription`` decides whether a report shows the block: when the server's version (``settings.CVENGINE_CURRENT_VERSION``) differs from the
version the last real email of the same subscription was made by (``ReportDelivery.summary['version']``, written at every send), it returns the
entries of the releases after that version up to this one, newest first, at most ``SHOWN``. A test send and a preview read the same last real email
and record nothing, so they show what the next real email will. The first email of a subscription shows none (there is nothing it is new since).
"""
import re

SHOWN = 4

RELEASES = {
    '1.5.6.4': [
        # CHANGELOG v1.5.6.4, Fixed: "**An open CVE match stays open when the technology pass did not run.**"
        {'text': 'An open CVE match stays open when a scan could not look at the host. It was sometimes listed as resolved.', 'link': 'findings'},
        # CHANGELOG v1.5.6.4, Fixed: "**Scan work waits two minutes for a scanner.**"
        {'text': 'A scanner that does not ask for work for a minute no longer costs a scan that check.', 'link': 'overview'},
    ],
    '1.5.6.3': [
        # CHANGELOG v1.5.6.3, Security: "**A check may not name its own host or port.**"
        {'text': 'Every step of a check now goes to the host being checked. A check that names another host or port is refused.', 'link': 'findings'},
    ],
    '1.5.6.2': [
        # CHANGELOG v1.5.6.2, Security: "**A check that nobody judged sends one plain page and nothing else.**"
        {'text': 'A check written by the AI now runs only if it reads one plain page. Anything more waits until it has been judged.', 'link': 'findings'},
    ],
    '1.5.6.1': [
        # CHANGELOG v1.5.6.1, Security: "**Scans no longer run checks that change something on a host.**"
        {'text': 'Scans now run only checks that read. A flaw whose only check would change the host stays open until it is decided another way.', 'link': 'findings'},
    ],
    '1.5.6': [
        # CHANGELOG v1.5.6, Fixed: "**An idle CVE feed worker gives its memory back.**"
        {'text': 'Scans no longer stay paused because a background feed worker kept its memory.', 'link': 'findings'},
    ],
    '1.5.5': [
        # CHANGELOG v1.5.5, Sentinel: "**The built-in scanner and the server's scanner library pin Sentinel v1.5.2**" (the FortiWeb check, CVE-2026-142383)
        {'text': 'A new check finds the exploited Fortinet FortiWeb authentication bypass, which CISA lists as exploited.', 'link': 'findings'},
    ],
    '1.5.4.2': [
        # CHANGELOG v1.5.4.2, Added: "**An advisory's operating system now rules a host out when cvENGINE is sure of the host's system (issue 1160).**"
        {'text': 'A flaw that exists on one operating system no longer shows on a host that clearly runs another.', 'link': 'findings'},
        # CHANGELOG v1.5.4.2, Fixed: "**MiCollab, Barracuda Email Security Gateway and Cisco ASA labels that leave the vendor out reach their CVEs.**"
        {'text': 'More MiCollab, Barracuda Email Security Gateway and Cisco ASA hosts now show their exploited CVEs.', 'link': 'findings'},
        # CHANGELOG v1.5.4.2, Fixed: "**A reused scanner finding moves onto the new scan instead of leaving a duplicate open row (issue 1157).**"
        {'text': 'A finding reused between scans stays as one open row instead of a new copy each time.', 'link': 'findings'},
        # CHANGELOG v1.5.4.2, Added: "**Optional review policies for the AI stages that judge findings (issue 1159).**"
        {'text': 'You can now tell the AI what counts as enough evidence, for the server, an organization or a project.', 'link': ''},
    ],
    '1.5.4.1': [
        # CHANGELOG v1.5.4.1, Fixed: "**A finding keeps one identity across rescans.**"
        {'text': 'A finding now keeps one identity across rescans, so your marks stay on it, and each says if it is new, changed or resolved.', 'link': 'findings'},
        # CHANGELOG v1.5.4.1, Fixed: "**An open-ended version range that names its fix is no longer read as affected on every later release.**"
        {'text': 'A patched host no longer shows as affected when an advisory gives only a start version and names the fix for that branch.', 'link': 'findings'},
        # CHANGELOG v1.5.4.1, Fixed: "**KEV and critical CVEs show on hosts whose product has no version.**"
        {'text': 'KEV and critical CVEs now show on hosts whose product has no version, as likely matches to check by hand.', 'link': 'findings'},
        # CHANGELOG v1.5.4.1, Fixed: "**The NemesIIS note on a threat card says what to do.**"
        {'text': 'The NemesIIS threat card now says what to do, including how to check a patched server that may already be compromised.', 'link': ''},
    ],
    '1.5.4': [
        # CHANGELOG v1.5.4, Added: "**Servers import the shared check bank instead of paying to write the same records again.**"
        {'text': 'Servers now share the detection records AI already wrote, so a new server starts with thousands of CVE checks in place.', 'link': ''},
        # CHANGELOG v1.5.4, Fixed: "**CVE guidance written by the model now reaches its daily limit.**"
        {'text': 'AI background work now gets a fair share of the queue, so CVE guidance keeps up with its daily limit.', 'link': ''},
    ],
    '1.5.3.4': [
        # CHANGELOG v1.5.3.4, Fixed: "**Every threat and match names its CVE, every host is a link, and a likely match can be closed.**"
        {'text': 'Each threat now lists its CVEs one by one, and every host name and address opens that host\'s page.', 'link': 'overview'},
        {'text': 'Likely matches, whose version cannot be read from outside, are counted on the host page and can now be closed.', 'link': 'findings'},
        # CHANGELOG v1.5.3.4, Fixed: "**Route checks no longer hold the database for minutes on a large project.**"
        {'text': 'Scans on large servers no longer slow down when many hosts are checked.', 'link': ''},
    ],
    '1.5.3.3': [
        # CHANGELOG v1.5.3.3, Fixed: "**The weekly and monthly email says what each issue is and what to do, and calls only real vulnerabilities confirmed.**"
        {'text': 'This email now opens with what needs you, in the order to act, and says how sure cvENGINE is of each item.', 'link': 'reporting'},
        # CHANGELOG v1.5.3.3, Added: "**HTTP.sys CVEs reach the Windows web servers that answer through HTTP.sys.**" and Fixed: "**.NET Framework CVEs reach the
        # hosts that run ASP.NET.**"
        {'text': 'IIS and ASP.NET servers are now matched to Windows and .NET flaws such as IIS2BLEED and NemesIIS, leaving Microsoft 365 names out.',
         'link': 'findings'},
        # CHANGELOG v1.5.3.3, Added: "**WordPress sites say when their plugins and themes were not checked, and cvENGINE asks for the token that checks them.**"
        {'text': 'WordPress sites say when their plugins were not checked, and cvENGINE reminds you to add the API token that checks them.', 'link': ''},
        # CHANGELOG v1.5.3.3, Added: "**Administration, People shows what each person can see.**"
        {'text': 'Administration, People shows which organizations and projects each person can see.', 'link': ''},
    ],
    '1.5.3.2': [
        # CHANGELOG v1.5.3.2, Added: "The Overview's Health group has a Post-quantum readiness row: one count per state (post-quantum ready, ..."
        {'text': 'The Overview shows which of your internet-facing services are ready for post-quantum encryption and which are broken today.',
         'link': 'overview'},
        # CHANGELOG v1.5.3.2, Highlights: "**The AI finding review keeps closing false positives.**"
        {'text': 'The AI review keeps closing false positives on a busy server, so fewer findings that are not real reach you.', 'link': ''},
    ],
    '1.5.3.1': [
        # CHANGELOG v1.5.3.1, Highlights: "**An emergency email is only for an actual emergency.** A dangling DNS record ... no longer sends one"
        {'text': 'Emergency emails go out only for a confirmed, immediate risk, never for a DNS record that merely could be claimed.', 'link': ''},
    ],
    '1.5.3': [
        # CHANGELOG v1.5.3, Added: "**Crypto readiness.** A new Findings tab (`/cve/<project>/crypto/`) says, for every TLS terminator and SSH server ..."
        {'text': 'A Crypto readiness page shows, for every TLS and SSH service, whether its encryption is broken today or ready for what comes next.',
         'link': 'crypto'},
        # CHANGELOG v1.5.3, Highlights: "**Reports list only what affects you.**"
        {'text': 'The most important vulnerabilities of the week now list only the ones that touch your own hosts.', 'link': ''},
    ],
    '1.5.2': [
        # CHANGELOG v1.5.2, Added: "**tl;drCVE write-ups on matched CVEs** (issue 1013, ...)"
        {'text': 'A CVE that matches one of your hosts now carries a plain-English write-up of what it is and how worried to be.', 'link': ''},
    ],
    '1.5.1': [
        # CHANGELOG v1.5.1, Highlights: "**Exposed keys, triaged.** Every exposed credential is checked live with its provider by default ..."
        {'text': 'Exposed keys are tested with their provider, so you know which ones still work and what they can reach.', 'link': ''},
        # CHANGELOG v1.5.1, Highlights: "**Fewer false positives.** A fix the distribution backported, a banner read from the CDN edge, ..."
        {'text': 'Known false positives, such as a fix your Linux vendor backported, now close by rule with the reason shown.', 'link': ''},
        # CHANGELOG v1.5.1, Added: "**Single sign-on with any OpenID Connect provider.**"
        {'text': 'Your team can sign in with your company single sign-on, through any OpenID Connect provider.', 'link': ''},
    ],
    '1.5.0': [
        # CHANGELOG v1.5.0, Highlights: "**Reports you can hand to someone.** A new Reporting page makes a findings report or a hosts report ..."
        {'text': 'A Reporting page makes findings and hosts reports as PDF or CSV and sends weekly or monthly email reports.', 'link': 'reporting'},
        # CHANGELOG v1.5.0, Highlights: "**One row per fix.** CVE matches that rest on one version reading are one row per product and version of a host"
        {'text': 'CVE matches that one upgrade fixes are one row, so your list reads as fixes instead of dozens of findings.', 'link': ''},
    ],
}


def parse(version):
    """``(1, 5, 3, 2)`` from ``v1.5.3.2`` or ``1.5.3.2``; None for anything else."""
    m = re.fullmatch(r'v?(\d+(?:\.\d+){1,3})', str(version or '').strip())
    return tuple(int(x) for x in m.group(1).split('.')) if m else None


def current():
    from django.conf import settings
    return str(getattr(settings, 'CVENGINE_CURRENT_VERSION', '') or '')


def since(last, now):
    """The entries of the releases after ``last`` up to ``now`` (version strings), newest release first, at most ``SHOWN``. ``last`` None: the entries of
    ``now``'s own release only (the last email predates this record, so how far back to go is unknown)."""
    top = parse(now)
    if top is None:
        return []
    low = parse(last) if last else None
    picked = []
    for release in sorted(RELEASES, key=parse, reverse=True):
        v = parse(release)
        if v > top:
            continue
        if low is None and v != top:
            continue
        if low is not None and v <= low:
            continue
        picked += RELEASES[release]
    return picked[:SHOWN]


def last_reported(sub, before=None):
    """``(found, version)`` of the last real email the subscription sent: ``found`` False when it never sent one, ``version`` '' when that email
    predates the record. ``before``: the start of the period being reported."""
    from cveFeed.models import ReportDelivery
    if sub is None or not getattr(sub, 'pk', None):
        return False, ''
    rows = ReportDelivery.objects.filter(subscription_id=sub.pk, test=False, status__in=('sent', 'partial'))
    if before is not None:  # an earlier period's email: a retry of this period reads the same one as its first try did
        rows = rows.filter(period_start__lt=before)
    row = (rows.order_by('-period_start', '-id')
           .values_list('summary', flat=True).first())
    if row is None:
        return False, ''
    return True, str((row or {}).get('version') or '')


def for_subscription(sub, links=None, before=None):
    """``[{'text', 'link'}]`` for the report of ``sub`` (see the module text): empty unless the server changed version since the last real email."""
    found, last = last_reported(sub, before)
    now = current()
    if not found or (last and parse(last) == parse(now)):
        return []
    links = links or {}
    return [{'text': e['text'], 'link': links.get(e['link'], '') if e['link'] else ''} for e in since(last or None, now)]
