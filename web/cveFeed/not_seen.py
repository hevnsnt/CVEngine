"""A scanner finding whose check ran again and did not report it.

``cveFeed.kept_findings`` keeps an open finding on its host until somebody looked for it again and did not see it. For the nuclei passes, the check of one CVE
and the database check this is where that is written down: the tag ``TAG`` on the finding. Nothing is closed by it. The finding just does not follow the host to its
next scan, and the tag goes when a check reports the finding again (``cvengine.tasks.save_vulnerability``).

A pass says it only of what it is known to have asked: the target was reached, and the template is one the pass runs (``asked``). When that is not certain the
finding stays. The daily passes ask for a few templates by tag, so most findings of the weekly pass are answered by the next weekly pass.
"""
import logging

from django.db import transaction

logger = logging.getLogger(__name__)

TAG = 'not-seen-again'
# The template types a web target gets (``flags.nuclei_web_flags`` leaves the raw ones out). Any other type is not taken as asked.
WEB_TYPES = ('http/', 'ssl/', 'dns/')


def q():
    """A finding with the tag, over ``startScan.Vulnerability`` rows."""
    from django.db.models import Exists, OuterRef, Q
    from startScan.models import VulnerabilityTags
    return Q(Exists(VulnerabilityTags.objects.filter(vuln_tags=OuterRef('pk'), name=TAG)))


def mark(ids):
    """Tag the findings ``ids``. Returns how many."""
    from startScan.models import Vulnerability, VulnerabilityTags
    ids = list(ids)
    if not ids:
        return 0
    tag, _made = VulnerabilityTags.objects.get_or_create(name=TAG)
    link = Vulnerability.tags.through
    link.objects.bulk_create([link(vulnerability_id=pk, vulnerabilitytags_id=tag.pk) for pk in ids], ignore_conflicts=True)
    return len(ids)


def clear(vuln):
    """A check reports ``vuln`` again."""
    from startScan.models import Vulnerability
    Vulnerability.tags.through.objects.filter(vulnerability_id=vuln.pk, vulnerabilitytags__name=TAG).delete()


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
            if path not in stopped and index[path].get('id') and (not send or own & send)}


def target_of(name, url):
    """The target string of a pass that looks at ``url`` of the host ``name``: the bare name for an ordinary web port."""
    from cvengine_scanner import flags

    from cveFeed.kept_findings import port_of
    number = port_of(url)
    return name if number is None or number in flags.NUCLEI_DEFAULT_PORTS else f'{name}:{number}'


def after_pass(project, reached, reported, tags, severities, full, labels=None, signed=False):
    """A nuclei pass looked at the targets ``reached`` and reported the findings ``reported`` (ids): tag the open ones it asked for and did not see. ``labels``: what
    speaks on each ``host:port`` (``nuclei_services.labels_for``). ``signed``: the pass was signed in, and only such a one answers for what is seen signed in. Never
    raises: an error leaves the findings where they are."""
    try:
        with transaction.atomic():
            return _after_pass(project, reached, reported, tags, severities, full, labels or {}, signed)
    except Exception:  # noqa: BLE001
        logger.exception('could not note which findings a nuclei pass did not see again')
        return 0


def _after_pass(project, reached, reported, tags, severities, full, labels, signed):
    from cvengine_scanner import flags, nuclei_allowlist

    from cveFeed import auth_checks
    from startScan.models import Vulnerability
    targets = {t.strip().lower() for t in reached}
    names = {flags.host_of({'host': t}) for t in reached} - {''}
    if not names:
        return 0
    rows = Vulnerability._base_manager.filter(target_domain__project_id=project, subdomain__name__in=names, source='nuclei', open_status=True) \
        .exclude(pk__in=list(reported)).exclude(q())
    seen_signed_in = set(rows.filter(tags__name=auth_checks.SEEN_TAG).values_list('pk', flat=True))
    rows = list(rows.values_list('pk', 'subdomain__name', 'http_url', 'template_id'))
    if not rows:
        return 0
    runs = asked(tags, severities, full)
    listed = nuclei_allowlist.load_allowlist()['templates']
    classes = {t.strip().lower(): label for t, label in labels.items()}
    wanted = {str(t).lower() for t in tags or ()}
    gone = []
    for pk, name, url, template in rows:
        target = target_of(name, url).lower()
        if target not in targets or (pk in seen_signed_in) != signed:
            continue
        key = flags.nuclei_label_key(target)
        service = flags.NUCLEI_WEB if key is None else flags.nuclei_service_class(key[1], classes.get(target))
        if service == flags.NUCLEI_WEB:
            if template in runs and runs[template][0].startswith(WEB_TYPES):
                gone.append(pk)
        elif not wanted and not severities and service in ((listed.get(template) or {}).get('classes') or ()):
            gone.append(pk)  # a port that is not web gets the listed templates of its own service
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
                                                           template_id=template_id, http_url=url, open_status=True).exclude(q()).values_list('pk', flat=True))
    except Exception:  # noqa: BLE001
        logger.exception('could not note that %s is closed now', url)
        return 0
