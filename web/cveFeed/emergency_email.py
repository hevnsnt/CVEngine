"""Emergency emails: an email to a project's people when a CVE turns fire on one of its hosts, or a check proves a high-risk exposure
(docs/NOTIFICATIONS.md).

The events are the fire pages of ``cveFeed.notify``: a new fire-tier match, a match that evidence confirmed (``fire_confirmed``), a proven match whose
CVE joined a known exploited list or gained a known exploit (``cves_turned_hot``), and a template test that confirmed a host vulnerable (``template_hits``). Each
page claims its matches once per heat rule before it sends, and ``record`` is called with what that page claimed, so a rescan, a heat policy switch
or a backlog never makes a second email about the same match. A match a person re-rated by hand is not emailed: the person who raised it knows.
Proven exposures that are not CVEs (an open database) come from ``cveFeed.exposure_alerts`` through ``record_exposures``, claimed once per finding the same way, and go through the same hold, limits and
unsubscribe.

Each event stores every match or finding it is about (``AlertLink``, ``cveFeed.alert_links``), and the email's link opens the Findings list filtered
to exactly those, a summary to the findings of all its events. The email names ``SHOWN`` of each list and counts the rest.

``record`` only writes an ``EmergencyAlert`` row per project (it never sends and never raises). The beat task ``send_emergency_emails`` runs
``send_due`` every minute:

- an event waits until its project has had no new event for ``HOLD`` (at most ``MAX_WAIT`` after the first), so a burst becomes one email;
- up to ``DIGEST_AFTER`` waiting events of a project go as one email each; more than that go as one summary;
- a project gets at most ``MAX_PER_HOUR`` emails an hour; what arrives beyond that waits and goes as one summary when the hour allows.

Who gets it: the project's people (its members and the members of its organization), active, with an email address, who have not turned
emergency emails off (``AlertPreference``), plus the extra addresses set for the project that have not unsubscribed. An App Admin is emailed
only for a project with no people of its own, so a server run by one person still hears about its hosts. Nothing is sent while outgoing mail
is off (Settings, Email) or the project has switched emergency emails off; such events are marked skipped and never sent later.

Each message names one project's CVEs and hosts only, goes to one address, and carries its own unsubscribe link (``/unsubscribe/em.<token>/``,
the page of the email reports) and the List-Unsubscribe headers.

The gate (``cveFeed.emergency_rule``, docs/REPORTING.md). Right before an email goes out, every finding of its events is read again through the
rule the Overview marks emergencies by: only a confirmed finding that is not hygiene and is a real, immediate risk is named. A finding that may still
be confirmed keeps its event waiting for one verification pass (``emergency_rule.VERIFY_WAIT``); a finding that closed, was dismissed or stayed
unconfirmed is left out, and an event left with nothing is skipped with its reason, so nothing is sent. Each finding is emailed once, ever
(``_ledger``), and a project gets at most one email an hour, which combines everything due.
"""
import hashlib
import logging
import re
from datetime import timedelta

from django.core import signing
from django.db import transaction
from django.db.models import Q
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone

from cveFeed import mailer

logger = logging.getLogger(__name__)

HOLD = timedelta(minutes=2)  # a project's events wait until it has been quiet this long, so a burst becomes one email
MAX_WAIT = timedelta(minutes=10)  # ...but never longer than this after the first of them
DIGEST_AFTER = 1  # more waiting events than this in one project go as one combined email
MAX_PER_HOUR = 1  # emails per project per hour: whatever is due goes as one combined email, the rest waits for the next hour
MAX_RECIPIENTS = 50  # addresses one email goes to
MAX_EXTRA = 10  # extra addresses a project may add beside its people
MAX_ATTEMPTS = 3  # sends of an event that reached nobody for a passing reason (the mail server was down)
KEEP = 5000  # CVEs and hosts stored per event: all of them (one page claims at most notify.MAX_MARK matches)
SHOWN = 5  # CVEs and hosts named in an email; the count says the rest
KEEP_DAYS = 30  # events are deleted after this many days
STUCK_AFTER = timedelta(hours=1)  # a send still running after this lost its worker: it is never retried, so nobody gets it twice
SALT = 'cvengine.emergency-unsubscribe'
TOKEN_PREFIX = 'em.'
REASONS = {
    'new': 'A new match puts this on your hosts at fire: the CVE is exploited or has a known exploit, and the scan found evidence of the flaw.',
    'confirmed': 'New evidence confirmed the flaw on these hosts, so they are now fire.',
    'turned_hot': 'The CVE just joined a known exploited list or gained a known exploit, and it was already proven on these hosts.',
    'template': 'A template test confirmed these hosts are vulnerable.',
    'db_exposure': 'A check logged in to this database without any credentials: anyone who can reach it can read it.',
    'takeover': 'A DNS record or a storage reference points at a cloud resource nobody owns: anyone can claim it and serve content under your name.',
    'bucket': 'Cloud storage of yours answers anyone without credentials, and what it holds looks sensitive (backups, dumps or keys).',
    'admin': 'A remote administration service answers where it should not (Telnet or rlogin on a public address, or a tailnet admin port).',
    'secret': ('A credential these hosts serve was validated active by the service that issued it, with broad access (admin, writes or reads of '
               'sensitive data): anyone who reads the page can use it. Rotate it at the provider now, then remove it from what the site serves.'),
}
EXPOSURE_KINDS = ('db_exposure', 'takeover', 'bucket', 'admin')  # cveFeed.exposure_alerts; the others are CVE fire events
EXPOSURE_WORDS = {'db_exposure': ('open database', 'open databases'), 'takeover': ('subdomain takeover', 'subdomain takeovers'),
                  'bucket': ('public bucket with sensitive files', 'public buckets with sensitive files'),
                  'admin': ('exposed admin service', 'exposed admin services')}
_SAFE = re.compile(r'[^A-Za-z0-9.:_-]')
_LABEL = re.compile(r'[\x00-\x1f\x7f]+')


def _clean(value, limit=100):
    return _SAFE.sub('?', str(value))[:limit]


def _label(value, limit=80):
    return _LABEL.sub(' ', str(value)).strip()[:limit]


# Recording an event.

def _enabled_projects(project_ids):
    from cveFeed.models import ProjectSettings
    off = set(ProjectSettings.objects.filter(project_id__in=project_ids, emergency_email=False).values_list('project_id', flat=True))
    return [p for p in project_ids if p not in off]


def _store(kind, triples, matches_by_project=None):
    """One ``EmergencyAlert`` per project from ``triples`` of (project id, CVE id, host name), each with the link to its matches
    (``matches_by_project``: {project id: [match ids]}). Returns how many were written."""
    from cveFeed import alert_links
    from cveFeed.models import CVEEntry, EmergencyAlert
    by_project = {}
    for project_id, cve, host in triples:
        if project_id and cve and host:
            by_project.setdefault(project_id, []).append((str(cve) if kind == 'secret' else str(cve).upper(), str(host)))
    projects = _enabled_projects(list(by_project))
    if not projects:
        return 0
    wanted = {cve for p in projects for cve, _h in by_project[p]}
    info = {c: (cvss or 0, bool(kev), bool(exploit)) for c, cvss, kev, exploit in
            CVEEntry.objects.filter(cve_id__in=wanted).values_list('cve_id', 'cvss', 'kev', 'exploit_db')}
    written = 0
    for project_id in projects:
        pairs = list(dict.fromkeys(by_project[project_id]))
        pairs.sort(key=lambda pair: (-float(info.get(pair[0], (0, False, False))[0] or 0), pair[0], pair[1]))
        cves = list(dict.fromkeys(c for c, _h in pairs))
        hosts = list(dict.fromkeys(h for _c, h in pairs))
        link = alert_links.create(kind, project_id, (matches_by_project or {}).get(project_id, ()))
        EmergencyAlert.objects.create(project_id=project_id, kind=kind, cve_ids=cves[:KEEP], hosts=hosts[:KEEP], link=link,
                                      kev=any(info.get(c, (0, False, False))[1] for c in cves),
                                      exploit=any(info.get(c, (0, False, False))[2] for c in cves),
                                      match_count=len(pairs), host_count=len(hosts))
        written += 1
    return written


def record(kind, match_ids):
    """Record the CVE matches a fire page just claimed (``match_ids``) as one event per project. Never raises."""
    try:
        from cveFeed.models import CVEMatch
        ids = sorted({int(i) for i in match_ids or () if i})
        if not ids:
            return 0
        rows = list(CVEMatch.objects.filter(pk__in=ids, subdomain__isnull=False)
                    .values_list('subdomain__target_domain__project_id', 'cve_entry__cve_id', 'subdomain__name', 'pk'))
        by_project = {}
        for project_id, _cve, _host, pk in rows:
            by_project.setdefault(project_id, []).append(pk)
        return _store(kind, [row[:3] for row in rows], by_project)
    except Exception as exc:  # noqa: BLE001 - an emergency email never stops the page it rides on
        logger.warning('could not record an emergency email event (%s)', type(exc).__name__)
        return 0


def record_hits(hits):
    """Record template hits, each (CVE id, host, project id), as one event per project. Never raises."""
    try:
        from cveFeed.models import EmergencyAlert
        triples = [(project, str(cve).upper(), str(host)) for cve, host, project in hits or () if project]
        if not triples:
            return 0
        # a template hit is not claimed like a match: a re-test of the same CVE on the same host must not email again within KEEP_DAYS
        seen = set()
        for project, cves, hosts in (EmergencyAlert.objects.filter(kind='template', project_id__in={p for p, _c, _h in triples},
                                                                   created_at__gte=timezone.now() - timedelta(days=KEEP_DAYS))
                                     .values_list('project_id', 'cve_ids', 'hosts')):
            if len(cves) == 1:
                seen |= {(project, cves[0], h) for h in hosts}
            elif len(hosts) == 1:
                seen |= {(project, c, hosts[0]) for c in cves}
        fresh = [t for t in triples if t not in seen]
        from cveFeed import alert_links
        return _store('template', fresh, alert_links.matches_of_hits([(c, h, p) for p, c, h in fresh]))
    except Exception as exc:  # noqa: BLE001
        logger.warning('could not record an emergency email event (%s)', type(exc).__name__)
        return 0


def record_secrets(project_id, secrets):
    """Record credentials that just turned Fire (active with broad access, ``cveFeed.secret_triage``; ``secrets``: (inventory row, hosts) each, from
    ``cveFeed.secrets_scan``) as one event of kind ``secret`` for the project. ``cve_ids`` then holds one line per credential: its kind, its masked
    value and ``#<inventory id>`` (the link to the finding), never the value. A credential turns Fire once, so it is emailed once. Never raises."""
    try:
        triples = [(project_id, f'{row.kind} {row.masked} #{row.pk}'[:120], host) for row, hosts in secrets or () for host in hosts or ()]
        return _store('secret', triples)
    except Exception as exc:  # noqa: BLE001
        logger.warning('could not record an emergency email event (%s)', type(exc).__name__)
        return 0


def record_exposures(kind, project_id, items):
    """Record the exposure findings ``cveFeed.exposure_alerts`` just claimed for one project and kind as one event. ``items`` are dicts with
    ``source`` (vulnerability or hygiene), ``id``, ``host`` and ``label``, worst first. Never raises."""
    try:
        from cveFeed import alert_links
        from cveFeed.models import EmergencyAlert
        if kind not in EXPOSURE_KINDS or not items or not _enabled_projects([project_id]):
            return 0
        hosts = list(dict.fromkeys(str(i['host']) for i in items if i.get('host')))
        labels = [f"{_label(i['label'], 120)} on {_clean(i['host'], 200)}" for i in items][:KEEP]
        link = alert_links.create(kind, project_id, vulnerabilities=[i['id'] for i in items if i['source'] == 'vulnerability'],
                                  hygiene=[i['id'] for i in items if i['source'] == 'hygiene'])
        EmergencyAlert.objects.create(project_id=project_id, kind=kind, hosts=hosts[:KEEP], labels=labels, link=link,
                                      match_count=len(items), host_count=len(hosts))
        return 1
    except Exception as exc:  # noqa: BLE001 - an emergency email never stops the sweep it rides on
        logger.warning('could not record an emergency email event (%s)', type(exc).__name__)
        return 0


_SECRET_ID = re.compile(r'#(\d+)$')


# Who gets it.

def _hash(email):
    return hashlib.sha256(email.strip().lower().encode('utf-8')).hexdigest()[:20]


def people(project):
    """The active users who may receive the project's emergency emails before any opt-out: its members and its organization's members, or the
    App Admins when it has none."""
    from django.contrib.auth.models import User
    members = Q(project_memberships__project=project)
    if project.org_id:
        members |= Q(org_memberships__org_id=project.org_id)
    users = list(User.objects.filter(members, is_active=True).distinct().order_by('pk'))
    if not users:
        users = list(User.objects.filter(is_active=True, is_superuser=True).order_by('pk'))
    return users


def recipients(project, settings_row=None):
    """``[(email, user or None)]``: who an emergency email of ``project`` goes to now, at most MAX_RECIPIENTS, one entry per address."""
    from cveFeed.models import AlertPreference, ProjectSettings
    row = settings_row if settings_row is not None else ProjectSettings.objects.filter(project=project).first()
    users = people(project)
    off = set(AlertPreference.objects.filter(user__in=users, emergency_email=False).values_list('user_id', flat=True))
    out = {}
    for user in users:
        email = (user.email or '').strip()
        if user.pk not in off and mailer.EMAIL_RE.match(email) and email.lower() not in out:
            out[email.lower()] = (email, user)
    opted_out = {str(e).lower() for e in ((row.emergency_opted_out if row else None) or [])}
    for email in (row.emergency_recipients if row else None) or []:
        email = str(email).strip()
        if mailer.EMAIL_RE.match(email) and email.lower() not in out and email.lower() not in opted_out:
            out[email.lower()] = (email, None)
    return list(out.values())[:MAX_RECIPIENTS]


# Unsubscribe links.

def unsubscribe_token(project, email, user=None):
    """A person's link turns their emergency emails off everywhere (My account turns them back on); an extra address's link takes it off the
    project's list. The token names the address by a hash, so a changed account address voids old links."""
    data = {'u': user.pk, 'r': _hash(email)} if user is not None else {'p': project.pk, 'r': _hash(email)}
    return TOKEN_PREFIX + signing.dumps(data, salt=SALT, compress=True)


def unsubscribe_url(project, email, user=None):
    return f'{mailer.base_url()}{reverse("report_unsubscribe", args=[unsubscribe_token(project, email, user)])}'


def read_token(token):
    """``('user', user, email)`` or ``('extra', project, email)`` for a valid token, else None."""
    from django.contrib.auth.models import User

    from cveFeed.models import ProjectSettings
    if not str(token).startswith(TOKEN_PREFIX):
        return None
    try:
        data = signing.loads(str(token)[len(TOKEN_PREFIX):600], salt=SALT)
        if 'u' in data:
            user = User.objects.filter(pk=int(data['u'])).first()
            if user is None or not user.email or _hash(user.email) != data.get('r'):
                return None
            return 'user', user, user.email
        row = ProjectSettings.objects.select_related('project').filter(project_id=int(data['p'])).first()
    except (signing.BadSignature, KeyError, TypeError, ValueError):
        return None
    if row is None:
        return None
    email = next((e for e in row.emergency_recipients or [] if _hash(str(e)) == data.get('r')), None)
    return ('extra', row.project, email) if email else None


def unsubscribe(found):
    """Apply a valid token's opt-out. Returns the sentence the page shows."""
    from cveFeed.models import AlertPreference, ProjectSettings
    kind, owner, email = found
    if kind == 'user':
        AlertPreference.objects.update_or_create(user=owner, defaults={'emergency_email': False})
        _audit(None, 'emergency_email.unsubscribe', email, who='member')
        return 'You will not get emergency emails any more. You can turn them back on under My account.'
    with transaction.atomic():
        row = ProjectSettings.objects.select_for_update().get(project=owner)
        if email in (row.emergency_recipients or []):
            row.emergency_recipients = [e for e in row.emergency_recipients if e != email]
            row.emergency_opted_out = [*(row.emergency_opted_out or []), email][-50:]
            row.save(update_fields=['emergency_recipients', 'emergency_opted_out', 'updated_at'])
    _audit(owner, 'emergency_email.unsubscribe', email, who='extra address')
    return f'This address will not get the emergency emails of {owner.name} any more.'


def _audit(project, action, email, **detail):
    try:
        from dashboard.models import AuditLog
        AuditLog.objects.create(actor=None, actor_name=email[:150], action=action, target=(project.name if project else 'emergency emails')[:300],
                                org_id=project.org_id if project else None, detail={'project': project.pk if project else None, **detail})
    except Exception as exc:  # noqa: BLE001 - the opt-out itself is saved; the trail is best effort
        logger.warning('could not audit an emergency email opt-out (%s)', type(exc).__name__)


# The email.

def _more(items, total):
    shown = [str(i) for i in items[:SHOWN]]
    rest = max(0, total - len(shown))
    return shown, rest


def _exposure_words(event):
    one, many = EXPOSURE_WORDS.get(event.kind, ('exposure', 'exposures'))
    count = event.match_count or len(event.labels or ())
    return f'{"an" if one[0] in "aeiou" else "a"} {one}' if count == 1 else f'{count} {many}'


def content(project, events):
    """The words of one email about ``events`` (one event, or several as a summary): a dict for the templates, with ``subject``."""
    cves = list(dict.fromkeys(c for e in events for c in e.cve_ids))
    labels = [label for e in events for label in (e.labels or ())]
    hosts = list(dict.fromkeys(h for e in events for h in e.hosts))
    host_total = events[0].host_count if len(events) == 1 else len(hosts)  # a summary counts the hosts its events name
    cve_total = len(cves)
    label_total = sum(max(e.match_count, len(e.labels or ())) for e in events if e.kind in EXPOSURE_KINDS)
    name = _label(project.name)
    hosts_word = f'{host_total} host{"" if host_total == 1 else "s"}'
    exposure = events[0].kind in EXPOSURE_KINDS
    secret = all(e.kind == 'secret' for e in events)
    if secret:  # each line is "<kind> <masked value> #<id>": the mask and a link to the finding, never the value
        first = _label(_SECRET_ID.sub('', cves[0]).strip(), 100) if cves else 'credential'
        kinds = f'{cve_total} live credentials with broad access' if cve_total != 1 else f'a live {first} with broad access'
        subject = f'Emergency: {kinds} on {hosts_word} in {name}'
        headline = f'{kinds[:1].upper() + kinds[1:]} on {hosts_word}'
        reasons = [REASONS['secret']]
    elif len(events) > 1:
        what = 'fire events' if not any(e.kind in EXPOSURE_KINDS for e in events) else 'emergency events'
        subject = f'Emergency: {len(events)} {what} in {name}'
        headline = f'{len(events)} {what} in {name}'
        reasons = list(dict.fromkeys(REASONS.get(e.kind, '') for e in events))
    elif exposure:
        words = _exposure_words(events[0])
        subject = f'Emergency: {words} on {hosts_word} in {name}'
        headline = f'{words[0].upper()}{words[1:]} on {hosts_word}'
        reasons = [REASONS.get(events[0].kind, '')]
    elif cve_total == 1:
        subject = f'Emergency: {_clean(cves[0])} on {hosts_word} in {name}'
        headline = f'{_clean(cves[0])} is fire on {hosts_word}'
        reasons = [REASONS.get(events[0].kind, '')]
    else:
        subject = f'Emergency: {cve_total} fire-tier CVEs on {hosts_word} in {name}'
        headline = f'{cve_total} fire-tier CVEs on {hosts_word}'
        reasons = [REASONS.get(events[0].kind, '')]
    flags = [text for on, text in ((any(e.kev for e in events), 'Listed as exploited in the wild'), (any(e.exploit for e in events), 'Known exploit')) if on]
    shown_cves, more_cves = _more([_label(_SECRET_ID.sub('', c).strip(), 100) if secret else _clean(c) for c in cves], cve_total)
    shown_hosts, more_hosts = _more([_clean(h, 200) for h in hosts], host_total)
    shown_labels, more_labels = _more(labels, label_total)
    from urllib.parse import quote

    from cveFeed import alert_links, secret_triage
    base = mailer.base_url()
    # exactly what the email counts: the Findings list filtered to the events' own matches and findings (an event written before the links
    # existed has none and falls back to the match list, narrowed to its CVE when there is one). A credential event links to its secret
    # (``secret_triage.link``), or to the project's secrets when it names several.
    link_ids, link = [e.link_id for e in events if e.link_id], None
    if not secret and link_ids and len(link_ids) == len(events):  # every event knows its findings
        if len(link_ids) > alert_links.MAX_IDS:  # a long summary: one link row holding every event's findings, so the address stays short
            link_ids = [alert_links.merge(link_ids, project.pk)]
        link = alert_links.url(link_ids, project, base)
    if link is None:
        found = _SECRET_ID.search(cves[0]) if secret and cve_total == 1 else None
        link = (secret_triage.link(project.slug, int(found.group(1)), base) if found else f'{base}/cve/{quote(project.slug)}/secrets/' if secret else
                f'{base}/cve/{quote(project.slug)}/matches/' + (f'?cve={quote(cves[0])}' if cve_total == 1 else ''))
    first = _single_finding(events)
    if first and link and '#' not in link and '/vulns/' in link:  # one finding: the page opens on it
        link = f'{link}#{first[0]}-{first[1]}'
    action = _action(events)
    subject = f'{subject}: {action[:1].lower()}{action[1:]}' if action else subject
    preheader = f'{headline} in {name}. {action}. The page shows the proof, and says so if the finding closes later.' if action else \
        f'{headline} in {name}. The page shows the proof, and says so if the finding closes later.'
    return {'subject': _label(subject, 200), 'headline': headline, 'project': name, 'reasons': [r for r in reasons if r], 'flags': flags,
            'action': action, 'preheader': preheader,
            'cves': shown_cves, 'more_cves': more_cves, 'hosts': shown_hosts, 'more_hosts': more_hosts, 'link': link,
            'findings': shown_labels, 'more_findings': more_labels,
            'summary': len(events) > 1, 'events': len(events), 'secret': secret, 'account': f'{base}{reverse("cve_account")}', 'instance': mailer._instance(mailer.row())}


ACTIONS = {'secret': 'Rotate the credential now', 'db_exposure': 'Close the database to the internet now',
           'takeover': 'Remove the DNS record or claim its target now', 'new': 'Patch or isolate the host now', 'confirmed': 'Patch or isolate the host now',
           'turned_hot': 'Patch or isolate the host now', 'template': 'Patch or isolate the host now'}


def _action(events):
    """What to do, one imperative phrase: the action of the events' kind, or a general one for a mix of kinds."""
    kinds = {e.kind for e in events}
    if len(kinds) == 1:
        return ACTIONS.get(next(iter(kinds)), '')
    return 'Open each finding and act on it now'


def _single_finding(events):
    """``(kind, id)`` (the Findings page's key: match, vulnerability) when the events name exactly one finding, else None."""
    if len(events) != 1 or events[0].kind == 'secret' or not events[0].link_id:
        return None
    from cveFeed import alert_links
    got = alert_links.items([events[0].link_id])
    keys = [('match', i) for i in got['cve']] + [('vulnerability', i) for i in got['scanner']] + [('hygiene', i) for i in got['hygiene']]
    return keys[0] if len(keys) == 1 else None


def _messages(cfg, project, events, people_):
    words = content(project, events)
    list_id = f'"cvENGINE emergency emails" <emergency-{project.pk}.{words["instance"].replace(":", ".")}>'
    out = []
    for email, user in people_:
        url = unsubscribe_url(project, email, user)
        ctx = {**words, 'unsubscribe_url': url, 'member': user is not None}
        message = mailer.digest_message(cfg, email, words['subject'], render_to_string('cveFeed/email/emergency.txt', ctx),
                                        render_to_string('cveFeed/email/emergency.html', ctx), url, list_id)
        message.extra_headers['X-Priority'] = '1'
        out.append(message)
    return out


# The gate: what an event may still name when its email goes out (cveFeed.emergency_rule).

LEDGER = {'match': 'mail:match', 'vulnerability': 'mail:vuln', 'secret': 'mail:secret'}  # ExposureAnnounced.source of a finding already emailed
HYGIENE_KINDS = ('admin', 'bucket')  # events an older release recorded for hygiene findings: never sent
DANGLING_KINDS = ('takeover',)  # events an older release recorded for a dangling DNS record: never sent (cveFeed.emergency_rule)
WHY_SKIPPED = {
    'closed': 'nothing sent: every finding it named closed or was dismissed before the email went out',
    'hygiene': 'nothing sent: hygiene findings are not emergencies; they stay on the front page and in the weekly report',
    'unconfirmed': 'nothing sent: not confirmed within one verification pass; it stays on the front page and in the weekly report',
    'emailed': 'nothing sent: every finding it named was already in an emergency email',
    'unknown': 'nothing sent: the event does not say which findings it is about, so they cannot be checked again',
    'dangling': ('nothing sent: a dangling DNS record shows a name that could be claimed, not a takeover that happened; it stays on the front page '
                 'and in the weekly report'),
}


def _event_items(event):
    """``{source: {ids}}`` of the findings one event names (its link; a credential event's ``#id`` lines), or None when it names none it can be checked by."""
    from cveFeed import alert_links
    out = {'match': set(), 'vulnerability': set(), 'hygiene': set(), 'secret': set()}
    if event.kind == 'secret':
        for line in event.cve_ids or ():
            found = _SECRET_ID.search(str(line))
            if found:
                out['secret'].add(int(found.group(1)))
    elif event.link_id:
        got = alert_links.items([event.link_id])
        out['match'], out['vulnerability'], out['hygiene'] = set(got['cve']), set(got['scanner']), set(got['hygiene'])
    return out if any(out.values()) else None


def _emailed(keys):
    """The ``(source, id)`` among ``keys`` that an earlier emergency email named."""
    from cveFeed.models import ExposureAnnounced
    out = set()
    for source, ledger in LEDGER.items():
        ids = [pk for s_, pk in keys if s_ == source]
        if ids:
            out |= {(source, pk) for pk in ExposureAnnounced.objects.filter(source=ledger, item_id__in=ids).values_list('item_id', flat=True)}
    return out


def gate(event, now):
    """``('send', {(source, id): kind})``, ``('wait', None)`` or ``('skip', reason)`` for one pending event, read now (see the module text)."""
    from cveFeed import emergency_rule
    named = _event_items(event)
    if event.kind in HYGIENE_KINDS or (named is not None and named['hygiene'] and not (named['match'] or named['vulnerability'] or named['secret'])):
        return 'skip', WHY_SKIPPED['hygiene']
    if event.kind in DANGLING_KINDS:
        return 'skip', WHY_SKIPPED['dangling']
    if named is None:
        return 'skip', WHY_SKIPPED['unknown']
    ready, waiting = emergency_rule.items([event.project_id], matches=named['match'], vulnerabilities=named['vulnerability'], secrets=named['secret'])
    emailed = _emailed(set(ready) | waiting)
    ready = {key: kind for key, kind in ready.items() if key not in emailed}
    waiting -= emailed
    if waiting and event.created_at > now - emergency_rule.VERIFY_WAIT:
        return 'wait', None
    if ready:
        return 'send', ready
    if emailed and not waiting:
        return 'skip', WHY_SKIPPED['emailed']
    return 'skip', WHY_SKIPPED['unconfirmed' if waiting or _still_open(named, event.project_id) else 'closed']


def _still_open(named, project_id):
    """Whether any finding the event names is still listed by the ranking (open, not dismissed), whatever its tier."""
    from cveFeed import situations
    sources = situations._sources([project_id], [], tiers=False)
    return any(sources[kind].filter(**({'finding_id__in': sorted(ids)} if kind == 'secret' else {'pk__in': sorted(ids)})).exists()
               for kind, ids in named.items() if ids)


def narrow(event, ready):
    """Make ``event`` name exactly the findings of ``ready`` (``gate``'s answer) when it named more: its CVEs, hosts, lines and link are rebuilt
    from those findings, so the email names only what the front page marks. Saves the event when it changed."""
    from cveFeed import alert_links
    named = _event_items(event) or {}
    keep = {source: {pk for s_, pk in ready if s_ == source} for source in ('match', 'vulnerability', 'secret')}
    if all(keep[source] == set(named.get(source) or ()) for source in keep) and not named.get('hygiene'):
        return event
    if event.kind == 'secret':
        event.cve_ids = [line for line in event.cve_ids or () if (_SECRET_ID.search(str(line)) and int(_SECRET_ID.search(str(line)).group(1)) in keep['secret'])]
        event.match_count = len(event.cve_ids)
    elif keep['match']:
        from cveFeed.models import CVEEntry, CVEMatch
        rows = list(CVEMatch.objects.filter(pk__in=sorted(keep['match'])).values_list('cve_entry__cve_id', 'subdomain__name'))
        info = {c: (cvss or 0, bool(kev), bool(exploit)) for c, cvss, kev, exploit in
                CVEEntry.objects.filter(cve_id__in={c for c, _h in rows}).values_list('cve_id', 'cvss', 'kev', 'exploit_db')}
        rows.sort(key=lambda pair: (-float(info.get(pair[0], (0, False, False))[0] or 0), str(pair[0]), str(pair[1])))
        event.cve_ids = list(dict.fromkeys(str(c).upper() for c, _h in rows))[:KEEP]
        event.hosts = list(dict.fromkeys(str(h) for _c, h in rows if h))[:KEEP]
        event.kev = any(info.get(c, (0, False, False))[1] for c, _h in rows)
        event.exploit = any(info.get(c, (0, False, False))[2] for c, _h in rows)
        event.match_count = len(rows)
    else:
        from cveFeed import exposure_alerts
        items = exposure_alerts._items('vulnerability', sorted(keep['vulnerability']))
        event.labels = [f"{_label(i['label'], 120)} on {_clean(i['host'], 200)}" for i in items][:KEEP]
        event.hosts = list(dict.fromkeys(str(i['host']) for i in items if i.get('host')))[:KEEP]
        event.match_count = len(items)
    if event.kind != 'secret':
        event.host_count = len(event.hosts)
        event.link = alert_links.create(event.kind, event.project_id, matches=keep['match'], vulnerabilities=keep['vulnerability'])
    else:
        event.host_count = len(event.hosts)
    event.save(update_fields=['cve_ids', 'hosts', 'labels', 'kev', 'exploit', 'match_count', 'host_count', 'link'])
    return event


def _ledger(rows, readies, now):
    """Claim the findings these events name as emailed (a unique key: two workers never both email one). Returns ``{event id: ready}`` cut to the
    findings THIS call claimed: a finding is in at most one emergency email, ever."""
    from cveFeed.models import ExposureAnnounced
    wanted = [(row, key, kind) for row in rows for key, kind in readies.get(row.pk, {}).items()]
    ExposureAnnounced.objects.bulk_create([ExposureAnnounced(source=LEDGER[key[0]], item_id=key[1], kind=kind[:12], project_id=row.project_id,
                                                             announced_at=now, sent=True) for row, key, kind in wanted], ignore_conflicts=True)
    mine = set()
    for source, ledger in LEDGER.items():
        ids = [key[1] for _r, key, _k in wanted if key[0] == source]
        if ids:
            mine |= {(source, pk) for pk in ExposureAnnounced.objects.filter(source=ledger, item_id__in=ids, announced_at=now).values_list('item_id', flat=True)}
    return {row.pk: {key: kind for key, kind in readies.get(row.pk, {}).items() if key in mine} for row in rows}


# The beat.

def _due(rows, now):
    """True when a project's waiting events (oldest first) should go now: quiet for HOLD, or the first has waited MAX_WAIT."""
    return rows[-1].created_at <= now - HOLD or rows[0].created_at <= now - MAX_WAIT


def _sent_last_hour(project_id, now):
    """Emails the project got in the last hour: one per event sent alone, one per summary (its events share one ``sent_at``)."""
    from cveFeed.models import EmergencyAlert
    recent = EmergencyAlert.objects.filter(project_id=project_id, sent_at__gte=now - timedelta(hours=1))
    return recent.filter(status__in=('sent', 'sending')).count() + recent.filter(status='digested').values('sent_at').distinct().count()


def _finish(ids, status, now, detail='', recipients_=0, sent_at=None):
    from cveFeed.models import EmergencyAlert
    EmergencyAlert.objects.filter(pk__in=ids).update(status=status, detail=detail[:200], recipients=recipients_, sent_at=sent_at)


def _send_group(cfg, project, rows, status, now):
    """Send one email about ``rows`` (claimed as ``sending``) to every recipient and record the outcome. Returns the status written."""
    from cveFeed.models import EmergencyAlert
    ids = [r.pk for r in rows]
    people_ = recipients(project)
    if not people_:
        _finish(ids, 'skipped', now, 'no one to send to: every person turned emergency emails off or has no email address')
        return 'skipped'
    results = mailer.send_many(_messages(cfg, project, rows, people_), cfg)
    sent = sum(1 for ok, _e, _t in results if ok)
    if sent:
        failed = len(results) - sent
        detail = '' if not failed else f'{failed} of {len(results)} addresses failed: {next(e for ok, e, _t in results if not ok)}'
        _finish(ids, status, now, detail, sent, now)
        _activity(project, rows, sent)
        return status
    error = next((e for ok, e, _t in results if not ok), 'the message could not be sent')
    transient = any(t for ok, _e, t in results if not ok)
    attempts = max(r.attempts for r in rows) + 1
    if transient and attempts < MAX_ATTEMPTS:  # nothing was delivered: put them back, the next run tries again
        EmergencyAlert.objects.filter(pk__in=ids).update(status='pending', attempts=attempts, detail=error[:200], sent_at=None)
        return 'retry'
    EmergencyAlert.objects.filter(pk__in=ids).update(attempts=attempts)
    _finish(ids, 'failed', now, error)
    return 'failed'


def _activity(project, rows, sent):
    try:
        from cveFeed import activity
        what = 'summary' if len(rows) > 1 else 'email'
        activity.log('emergency_email', f'Emergency {what} sent to {sent} address{"" if sent == 1 else "es"}', project=project.pk)
    except Exception:  # noqa: BLE001 - the activity line is a courtesy
        pass


def _claim(rows, now):
    """Move ``rows`` from pending to sending (with ``sent_at`` now, which also counts them against the hourly limit). Returns the rows this call took."""
    from cveFeed.models import EmergencyAlert
    ids = [r.pk for r in rows]
    EmergencyAlert.objects.filter(pk__in=ids, status='pending').update(status='sending', sent_at=now)
    return [r for r in EmergencyAlert.objects.filter(pk__in=ids, status='sending', sent_at=now).order_by('created_at', 'id')]


def send_due(now=None):
    """Send the emergency emails whose time has come. Returns counts by outcome. One run at a time (the task holds a cache lock)."""
    from dashboard.models import Project

    from cveFeed.models import EmergencyAlert, ProjectSettings
    now = now or timezone.now()
    out = {'sent': 0, 'digested': 0, 'skipped': 0, 'failed': 0, 'retry': 0, 'waiting': 0}
    EmergencyAlert.objects.filter(created_at__lt=now - timedelta(days=KEEP_DAYS)).delete()
    from cveFeed import alert_links
    alert_links.prune(now)
    EmergencyAlert.objects.filter(status='sending', sent_at__lt=now - STUCK_AFTER).update(
        status='failed', detail='interrupted while sending; not retried so nobody gets it twice')
    cfg = mailer.row()
    ready = mailer.ready(cfg)
    project_ids = list(EmergencyAlert.objects.filter(status='pending').values_list('project_id', flat=True).distinct())
    for project_id in project_ids:
        rows = list(EmergencyAlert.objects.filter(status='pending', project_id=project_id).order_by('created_at', 'id'))
        if not rows:
            continue
        ids = [r.pk for r in rows]
        if not ready:
            _finish(ids, 'skipped', now, 'outgoing mail is not set up (Settings, Email)')
            out['skipped'] += len(ids)
            continue
        setting = ProjectSettings.objects.filter(project_id=project_id).first()
        if setting is not None and not setting.emergency_email:
            _finish(ids, 'skipped', now, 'emergency emails are off for this project')
            out['skipped'] += len(ids)
            continue
        rows, readies = _gated(rows, now, out)
        if not rows:
            continue
        ids = [r.pk for r in rows]
        if not _due(rows, now):
            out['waiting'] += len(ids)
            continue
        budget = MAX_PER_HOUR - _sent_last_hour(project_id, now)
        if budget <= 0:
            out['waiting'] += len(ids)
            continue
        project = Project.objects.filter(pk=project_id).first()
        if project is None:
            continue
        rows = _claim(rows, now)
        if not rows:
            continue
        mine = _ledger(rows, readies, now)
        for row in [r for r in rows if not mine.get(r.pk)]:  # another run emailed its findings meanwhile
            _finish([row.pk], 'skipped', now, WHY_SKIPPED['emailed'])
            out['skipped'] += 1
        rows = [narrow(r, mine[r.pk]) for r in rows if mine.get(r.pk)]
        if not rows:
            continue
        result = _send_group(cfg, project, rows, 'digested' if len(rows) > DIGEST_AFTER else 'sent', now)  # one combined email
        out[result] = out.get(result, 0) + len(rows)
        if result == 'retry':  # nothing was delivered: the findings may be emailed by the next try
            _unledger(mine)
    return out


def _gated(rows, now, out):
    """``(rows to send, {event id: ready})``: each pending event through ``gate``. A skipped event is finished with its reason now; a waiting one
    stays pending; one that names more than is ready is narrowed when it goes."""
    keep, readies = [], {}
    for row in rows:
        verdict, value = gate(row, now)
        if verdict == 'skip':
            _finish([row.pk], 'skipped', now, value)
            out['skipped'] += 1
        elif verdict == 'wait':
            out['waiting'] += 1
        else:
            keep.append(row)
            readies[row.pk] = value
    return keep, readies


def _unledger(mine):
    from cveFeed.models import ExposureAnnounced
    for source, ledger in LEDGER.items():
        ids = [pk for ready in mine.values() for (s_, pk) in ready if s_ == source]
        if ids:
            ExposureAnnounced.objects.filter(source=ledger, item_id__in=ids).delete()
