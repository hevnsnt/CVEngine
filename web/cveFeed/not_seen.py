"""A scanner finding whose check ran again and did not report it.

``cveFeed.kept_findings`` keeps an open finding on its host until somebody looked for it again and did not see it. For the nuclei passes, the check of one CVE
and the database check this is where that is written down: the day (``Vulnerability.not_seen_at``), how it was learned (``not_seen_why``) and, once it is certain
enough, the tag ``TAG``. Nothing is closed by it. A finding with the tag does not follow the host to its next scan; the findings list, Situations, the email and the
API keep showing it, with the day beside it (``note_of``). All of it goes when a check reports the finding again (``cvengine.tasks.save_vulnerability``).

A pass says it only of what it is known to have asked: the target was reached, and the template is one the pass runs (``asked``). When that is not certain the
finding stays. The daily passes ask for a few templates by tag, so most findings of the weekly pass are answered by the next weekly pass.

A host can stop answering in the middle of a pass. A Sentinel that says which targets answered every request (``answered`` of its result) is believed at the first
miss. For any other target, and for every target of an older Sentinel, the first miss only notes the day, and a second full pass at least ``SECOND_PASS`` later
ends the finding.
"""
import logging
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

logger = logging.getLogger(__name__)

TAG = 'not-seen-again'
# The template types a web target gets (``flags.nuclei_web_flags`` leaves the raw ones out). Any other type is not taken as asked.
WEB_TYPES = ('http/', 'ssl/', 'dns/')
# Templates nuclei leaves out by itself (its own ignore file) unless the run names the tag.
LEFT_OUT_BY_NUCLEI = frozenset({'fuzz', 'local', 'txt-service', 'bruteforce', 'dos', 'intrusive'})
# Templates that need the target to call back: with callbacks off they run and can see nothing.
CALLBACK = frozenset({'oast', 'oob', 'interactsh'})
SECOND_PASS = timedelta(hours=20)  # two passes of one outage are one miss
WHY_LEN = 300
AGAIN = 'Its check ran again on this host and did not report it.'
ONCE = 'Its check ran again on this host and did not report it, but it is not certain that the host answered every request. A second full pass decides.'


def q():
    """A finding with the tag, over ``startScan.Vulnerability`` rows."""
    from django.db.models import Exists, OuterRef, Q
    from startScan.models import VulnerabilityTags
    return Q(Exists(VulnerabilityTags.objects.filter(vuln_tags=OuterRef('pk'), name=TAG)))


def note_of(row):
    """``{'day', 'why'}`` of a finding (a row, or a ``values`` dict with both columns) that a check looked for and did not see, or None. What every page, the
    email and the API show beside it."""
    def read(name):
        return row.get(name) if isinstance(row, dict) else getattr(row, name, None)
    when = read('not_seen_at')
    return {'day': when.date().isoformat(), 'why': read('not_seen_why') or ''} if when else None


def text_of(note):
    """The note in a few words, for a title or a line of text: ``not seen again on 2026-12-31``."""
    return f'not seen again on {note["day"]}' if note else ''


def mark(ids, why=AGAIN):
    """These open findings are not there any more, as far as a check can tell: tag them, with the day and ``why``. Returns how many."""
    from startScan.models import Vulnerability, VulnerabilityTags
    ids = list(ids)
    if not ids:
        return 0
    tag, _made = VulnerabilityTags.objects.get_or_create(name=TAG)
    link = Vulnerability.tags.through
    link.objects.bulk_create([link(vulnerability_id=pk, vulnerabilitytags_id=tag.pk) for pk in ids], ignore_conflicts=True)
    rows = Vulnerability._base_manager.filter(pk__in=ids)
    rows.filter(not_seen_at__isnull=True).update(not_seen_at=timezone.now())  # the first day it was missed stays
    rows.update(not_seen_why=why[:WHY_LEN])
    return len(ids)


def note(ids, why=ONCE):
    """The day these were missed, and no tag: a first miss that is not certain, or a WordPress finding, whose own rule (``kept_findings._answered``) is asked anew at
    every scan."""
    from startScan.models import Vulnerability
    return Vulnerability._base_manager.filter(pk__in=list(ids), not_seen_at__isnull=True).update(not_seen_at=timezone.now(), not_seen_why=why)


def clear(vuln):
    """A check reports ``vuln`` again."""
    from startScan.models import Vulnerability
    Vulnerability.tags.through.objects.filter(vulnerability_id=vuln.pk, vulnerabilitytags__name=TAG).delete()
    Vulnerability._base_manager.filter(pk=vuln.pk, not_seen_at__isnull=False).update(not_seen_at=None, not_seen_why='')
    vuln.not_seen_at, vuln.not_seen_why = None, ''  # the caller saves this object again


def asked(tags, severities, full):
    """``{template id: (path, tags)}`` of the installed templates a pass with these tags (none: every template) certainly runs on a web target. ``full``: a
    Sentinel that knows the judged set ran it, else the smaller set (``held_templates.policy_for``). Nothing for a pass of chosen severities: the index does not
    hold a template's severity."""
    from cvengine_scanner import flags, template_index

    from cveFeed import held_templates, nuclei_scan, outside_checks
    if severities and not set(flags.NUCLEI_SEVERITIES.split(',')) <= set(severities):
        return {}
    read_only, credentials = nuclei_scan.policy_flags()
    send = {str(t).lower() for t in tags or ()}
    if not full and not outside_checks.unjudged_allowed():
        read_only = True
        if held_templates.selected(tags, severities, read_only, credentials):
            send = set(held_templates.sweep_tags(tags, severities, read_only, credentials))
            if not send:
                return {}
    index, stopped = template_index.load()['templates'], held_templates.held_paths()
    return {index[path]['id']: (path, own) for path, own in held_templates._approved(read_only, credentials).items()
            if path not in stopped and index[path].get('id') and (not send or own & send) and not (own & LEFT_OUT_BY_NUCLEI - send)}


def target_of(name, url):
    """The target string of a pass that looks at ``url`` of the host ``name``: the bare name for an ordinary web port."""
    from cvengine_scanner import flags

    from cveFeed.kept_findings import port_of
    number = port_of(url)
    return name if number is None or number in flags.NUCLEI_DEFAULT_PORTS else f'{name}:{number}'


def after_pass(project, reached, reported, tags, severities, full, labels=None, signed=False, answered=(), callbacks=()):
    """A nuclei pass looked at the targets ``reached`` and reported the findings ``reported`` (ids): mark or note the open ones it asked for and did not see.
    ``labels``: what speaks on each ``host:port`` (``nuclei_services.labels_for``). ``signed``: the pass was signed in, and only such a one answers for what is
    seen signed in. ``answered``: the targets whose Sentinel says that they answered every request. ``callbacks``: the targets whose Sentinel says that
    callback checks were on. Never raises: an error leaves the findings where they are."""
    try:
        with transaction.atomic():
            return _after_pass(project, reached, reported, tags, severities, full, labels or {}, signed, _lower(answered), _lower(callbacks))
    except Exception:  # noqa: BLE001
        logger.exception('could not note which findings a nuclei pass did not see again')
        return 0


def _lower(targets):
    return {str(t).strip().lower() for t in targets or ()}


def _after_pass(project, reached, reported, tags, severities, full, labels, signed, answered, callbacks):
    from cvengine_scanner import flags, nuclei_allowlist

    from cveFeed import auth_checks
    from startScan.models import Vulnerability
    targets = _lower(reached)
    names = {flags.host_of({'host': t}) for t in reached} - {''}
    if not names:
        return 0
    rows = Vulnerability._base_manager.filter(target_domain__project_id=project, subdomain__name__in=names, source='nuclei', open_status=True) \
        .exclude(pk__in=list(reported)).exclude(q())
    seen_signed_in = set(rows.filter(tags__name=auth_checks.SEEN_TAG).values_list('pk', flat=True))
    rows = list(rows.values_list('pk', 'subdomain__name', 'http_url', 'template_id', 'not_seen_at'))
    if not rows:
        return 0
    runs = asked(tags, severities, full)
    listed = nuclei_allowlist.load_allowlist()['templates']
    classes = {t.strip().lower(): label for t, label in labels.items()}
    wanted = {str(t).lower() for t in tags or ()}
    before = timezone.now() - SECOND_PASS
    gone, first = [], []
    for pk, name, url, template, missed in rows:
        target = target_of(name, url).lower()
        if target not in targets or (pk in seen_signed_in) != signed:
            continue
        key = flags.nuclei_label_key(target)
        service = flags.NUCLEI_WEB if key is None else flags.nuclei_service_class(key[1], classes.get(target))
        if service == flags.NUCLEI_WEB:
            path, own = runs.get(template) or ('', frozenset())
            looked = path.startswith(WEB_TYPES) and (target in callbacks or not set(own) & CALLBACK)
        else:  # a port that is not web gets the listed templates of its own service
            looked = not wanted and not severities and service in ((listed.get(template) or {}).get('classes') or ())
        if looked:
            (gone if target in answered or (missed is not None and missed <= before) else first).append(pk)
    note(first)
    return mark(gone)


def after_check(project, source, template_id, hosts):
    """One check by itself (``source``, ``template_id``) got an answer on ``hosts``, and it was not that finding."""
    from startScan.models import Vulnerability
    if not hosts or not template_id or project is None:
        return 0
    try:
        with transaction.atomic():
            return mark(Vulnerability._base_manager.filter(target_domain__project_id=project, subdomain__name__in=list(hosts), source=source, template_id=template_id,
                                                           open_status=True).exclude(q()).values_list('pk', flat=True))
    except Exception:  # noqa: BLE001
        logger.exception('could not note that %s was not seen again', template_id)
        return 0


def after_database(project, subs, template_id, url):
    """The database check got an answer from ``url`` and it asks for credentials now."""
    from startScan.models import Vulnerability
    try:
        with transaction.atomic():
            return mark(Vulnerability._base_manager.filter(target_domain__project_id=project, subdomain__name__in=[s.name for s in subs], source='db_exposure',
                                                           template_id=template_id, http_url=url, open_status=True).exclude(q()).values_list('pk', flat=True),
                        'The service asks for a login now.')
    except Exception:  # noqa: BLE001
        logger.exception('could not note that %s is closed now', url)
        return 0
