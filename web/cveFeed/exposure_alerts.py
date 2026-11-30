"""Emergency alerts for proven high-risk exposures that are not CVEs (docs/NOTIFICATIONS.md).

The fire pages of ``cveFeed.notify`` cover CVE matches. This module covers the findings where a check proved the exposure directly, so a person
should hear about them at once rather than find them in a list:

- ``db_exposure``: a database the check logged in to without credentials (``source='db_exposure'``, always critical);
- ``takeover``: a dangling DNS record whose target anyone can claim (the dangling-DNS check rated it high or critical, ``situations._takeover_q``),
  or a storage bucket name a host points at that nobody has registered (``bkt_takeover`` at high);
- ``bucket``: a storage bucket that lists its objects to anyone and holds names that look like backups, database dumps or keys (``bkt_listing`` at
  critical), or a Firebase database anyone can read that carries the project's name (``bkt_firebase_read`` at high);
- ``admin``: a remote administration service open on a public address (Telnet or the r-services at high, ``cleartext_*``) or on a tailnet
  (``ts_remote_admin_exposed`` at high). Cleartext FTP is a file service, not administration, and stays in the lists only.

Only findings the Findings page calls actionable are alerted (open, not closed, not dismissed by triage, not on an archived host). Each finding is
alerted once: ``sweep`` claims it in ``ExposureAnnounced`` (a unique key, so two workers never both send it) before anything goes out. When this
starts on a server for the first time, everything already open is marked without a message (``baseline``): the alerts are about what is new.

What one sweep claimed goes out as one chat message (``send_vuln_notif``, like the CVE fire pages) and, per project and kind, one emergency email
event (``emergency_email.record_exposures``), which the emergency email beat sends with the same hold, hourly limit, summary and unsubscribe as
the CVE events. Both link to exactly the findings they name (``cveFeed.alert_links``). The sweep runs at the start of every emergency email run
(the ``send_emergency_emails`` beat task, every minute).
"""
import logging

from django.db.models import Q

logger = logging.getLogger(__name__)

HIGH, CRITICAL = 3, 4
BASELINE_LANE = 'exposure_alerts'  # BackgroundCursor: present once the backlog was marked
MAX_PER_SWEEP = 500  # findings of one kind one sweep claims; the rest wait for the next minute
ADMIN_CHECKS = ('cleartext_telnet', 'cleartext_rservices', 'ts_remote_admin_exposed')
KIND_ORDER = ('db_exposure', 'takeover', 'bucket', 'admin')
PHRASE = {'db_exposure': 'open database', 'takeover': 'takeover', 'bucket': 'public bucket', 'admin': 'exposed admin service'}


def _candidates():
    """``(kind, source, queryset)`` for every kind, the querysets holding the findings that would alert now."""
    from cveFeed import counts, situations
    from cveFeed.models import HygieneFinding
    from startScan.models import Vulnerability
    vulns = counts.actionable_findings(Vulnerability.objects.filter(subdomain__isnull=False)).filter(~counts.archived_host_q('subdomain__'))
    hygiene = counts.actionable_hygiene(HygieneFinding.objects.all(), severity=HIGH)
    return [
        ('db_exposure', 'vulnerability', vulns.filter(source=situations.SOURCE_DB, severity__gte=HIGH)),
        ('takeover', 'vulnerability', vulns.filter(situations._takeover_q())),
        ('takeover', 'hygiene', hygiene.filter(check_name='bkt_takeover')),
        ('bucket', 'hygiene', hygiene.filter(Q(check_name='bkt_listing', severity__gte=CRITICAL) | Q(check_name='bkt_firebase_read'))),
        ('admin', 'hygiene', hygiene.filter(check_name__in=ADMIN_CHECKS)),
    ]


def _unannounced(qs, source):
    from cveFeed.models import ExposureAnnounced
    return qs.exclude(pk__in=ExposureAnnounced.objects.filter(source=source).values('item_id'))


def baseline():
    """Mark every finding that would alert now as alerted, without a message, once per server. Returns how many it marked (0 when done before)."""
    from django.db import transaction

    from cveFeed.models import BackgroundCursor, ExposureAnnounced
    if BackgroundCursor.objects.filter(lane=BASELINE_LANE).exists():
        return 0
    marked = 0
    with transaction.atomic():
        _cursor, created = BackgroundCursor.objects.select_for_update().get_or_create(lane=BASELINE_LANE)
        if not created:
            return 0
        for kind, source, qs in _candidates():
            rows = [ExposureAnnounced(source=source, item_id=pk, kind=kind, project_id=project, sent=False)
                    for pk, project in _unannounced(qs, source).values_list('pk', _project_field(source))]
            ExposureAnnounced.objects.bulk_create(rows, ignore_conflicts=True, batch_size=1000)
            marked += len(rows)
    if marked:
        logger.info('exposure alerts: %d open exposures marked as alerted when the alerts started (the backlog pages nothing)', marked)
    return marked


def _project_field(source):
    return 'target_domain__project_id' if source == 'vulnerability' else 'domain__project_id'


def _claim(kind, source, ids, projects, now):
    """Claim these findings (guarded by the unique key) and return the ids THIS call claimed."""
    from cveFeed.models import ExposureAnnounced
    ExposureAnnounced.objects.bulk_create([ExposureAnnounced(source=source, item_id=pk, kind=kind, project_id=projects.get(pk), announced_at=now,
                                                             sent=True) for pk in ids], ignore_conflicts=True)
    return set(ExposureAnnounced.objects.filter(source=source, item_id__in=ids, announced_at=now).values_list('item_id', flat=True))


def _clean(value, limit=120):
    from cveFeed.situations import clean
    return clean(value, limit)


def _items(source, ids):
    """``[{source, id, project, host, label, severity}]`` of these findings, worst first."""
    from cveFeed.models import HygieneFinding
    from startScan.models import Vulnerability
    out = []
    if source == 'vulnerability':
        for pk, project, host, name, severity in (Vulnerability.objects.filter(pk__in=ids)
                                                  .values_list('pk', 'target_domain__project_id', 'subdomain__name', 'name', 'severity')):
            out.append({'source': source, 'id': pk, 'project': project, 'host': host or '', 'label': _clean(name), 'severity': severity or 0})
    else:
        for pk, project, host, title, severity in (HygieneFinding.objects.filter(pk__in=ids)
                                                   .values_list('pk', 'domain__project_id', 'host', 'title', 'severity')):
            out.append({'source': source, 'id': pk, 'project': project, 'host': host or '', 'label': _clean(title), 'severity': severity or 0})
    out.sort(key=lambda i: (-i['severity'], i['host'], i['id']))
    return out


def sweep(now=None):
    """Alert the exposure findings not alerted yet: one chat message for all of them, one emergency email event per project and kind. Returns
    ``{kind: count}`` of what it claimed. Never raises."""
    from django.utils import timezone
    try:
        baseline()
        now = now or timezone.now()
        claimed = {kind: [] for kind in KIND_ORDER}
        for kind, source, qs in _candidates():
            rows = list(_unannounced(qs, source).order_by('-severity', 'pk').values_list('pk', _project_field(source))[:MAX_PER_SWEEP])
            if not rows:
                continue
            projects = dict(rows)
            got = _claim(kind, source, list(projects), projects, now)
            claimed[kind] += _items(source, sorted(got))
        claimed = {kind: items for kind, items in claimed.items() if items}
        if not claimed:
            return {}
        from cveFeed import emergency_email
        for kind, items in claimed.items():
            by_project = {}
            for item in items:
                by_project.setdefault(item['project'], []).append(item)
            for project, group in by_project.items():
                if project:
                    emergency_email.record_exposures(kind, project, group)
        _chat(claimed)
        return {kind: len(items) for kind, items in claimed.items()}
    except Exception as exc:  # noqa: BLE001 - the sweep never stops the emergency email run it rides on
        logger.warning('exposure alert sweep failed (%s)', type(exc).__name__)
        return {}


def _chat(claimed):
    """One chat message for what one sweep claimed, naming a few and linking to all of them."""
    from cveFeed import notify
    items = [item for kind in KIND_ORDER for item in claimed.get(kind, ())]
    total = len(items)
    hosts = len({(i['project'], i['host']) for i in items})
    kinds = ', '.join(f'{len(claimed[k])} {PHRASE[k]}{"s" if len(claimed[k]) != 1 else ""}' for k in KIND_ORDER if k in claimed)
    shown = '; '.join(f'{notify._label(i["label"])} on {notify._name(i["host"])}' for i in items[:notify.SAMPLE])
    more = total - min(total, notify.SAMPLE)
    projects = {i['project'] for i in items}
    link = notify.link_for('exposure', project_id=next(iter(projects)) if len(projects) == 1 else None,
                           vulnerabilities=[i['id'] for i in items if i['source'] == 'vulnerability'],
                           hygiene=[i['id'] for i in items if i['source'] == 'hygiene'])
    text = (f'CVEngine: {total} high-risk exposure{"s" if total != 1 else ""} proven on {hosts} host{"s" if hosts != 1 else ""} ({kinds}): '
            f'{shown}{f" and {more} more" if more > 0 else ""}')
    return notify._send(notify.with_link(text, link, total), 'send_vuln_notif')
