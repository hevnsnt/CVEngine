"""What becomes of the check of one CVE, in one of six words, so no path ends at "no check was written":

* ``exists``: a check that may run is there.
* ``writing``: one is being written or validated, or is next in line (the CVE's record first, the day's budget, a Sentinel that can try it).
* ``cannot``: none can be written, with the reason. A person on the host settles it, or the version does.
* ``waits_for_setting``: a check is drafted, or could be, and nothing may validate it until a person turns on "Validate AI-written checks" in Settings.
* ``held``: the installed check would change something on the host, so it waits for the owner of the server, and no other check exists or is coming.
* ``waits_for_release``: a check was written and approved earlier, and the rule for a text nobody judged stops it (``validation.waits_for``). Only the cvENGINE
  maintainers can allow it, in a release, so it covers nothing until then.

``of`` works it out from what is stored and changes nothing. ``say`` writes the activity line, only when the outcome of the CVE in that project changed: the same
answer every half hour is not news. While the setting is off that is one line per project, with the number of drafts and CVEs that wait
(``waiting``), never one per CVE.
"""
import hashlib
from datetime import timedelta

from django.utils import timezone

EXISTS, WRITING, CANNOT, WAITS, HELD, STOPPED = 'exists', 'writing', 'cannot', 'waits_for_setting', 'held', 'waits_for_release'
NONE_COMES = (CANNOT, WAITS, HELD, STOPPED)  # the outcomes in which no model is asked for a check
SETTING = 'Settings, AI model, Validate AI-written checks'
WAITS_TEXT = f'A check waits: validation of AI-written checks is off. Only a person can turn it on ({SETTING}).'
SAID_FOR = 30 * 86400      # an outcome said once is not said again for this long unless it changes
WAITING_SECONDS = 600      # how long one count of what waits is shared
MAX_WAITING_CVES = 2000    # the undecided CVEs of a project one count looks at


def _out(code, text, reason='', template=''):
    return {'code': code, 'text': text, 'reason': reason, 'template': template}


def of(cve, template=None, ai=None):
    """The outcome of ``cve``: ``{code, text, reason, template}``. ``template`` is ``validation.resolve_template`` of the CVE when the caller has it, ``ai``
    whether an AI provider is on. Kept on the CVE object: many matches of one CVE share one answer. A check only one organization's Sentinels refuse is the
    exception: it is that organization's answer alone, so it is not kept."""
    from cveFeed import refused_templates
    if template is not None and template[1] == refused_templates.ORG_REASON:
        why = refused_templates.ORG_REASON.split(': ', 1)[1]
        return _out(CANNOT, f'{why[0].upper()}{why[1:]}.', why)
    kept = getattr(cve, '_check_outcome', None)
    if kept is None:
        kept = cve._check_outcome = _work_out(cve, template, ai)
    return kept


def _work_out(cve, template, ai):
    """``_written``, and that the installed check is held (``cveFeed.held_templates``) when no other check exists or is coming: that is the reason then, not the
    setting of the AI-written ones."""
    from cveFeed import held_templates, safe_tools, validation
    template = template if template is not None else validation.resolve_template(cve.cve_id)
    out = _written(cve, template, ai)
    held = '' if template[0] or out['template'] or out['code'] in (EXISTS, WRITING) else held_templates.for_cve(cve.cve_id)
    off = safe_tools.off_for_cve(cve.cve_id)
    said = f' Not tested: {off}.' if off else ''
    return _out(HELD, f'The installed check is held: {held}.{said}', held) if held else {**out, 'text': out['text'] + said}


def _written(cve, template, ai):
    from cveFeed import ai_jobs, outside_checks, templategen, templatevalidate, validation
    from cveFeed.models import AIJob, GeneratedTemplate
    path = template[0]
    found = outside_checks.entry(cve.cve_id)
    if path:
        name = path.rsplit('/', 1)[-1]
        weak = templategen.installed_shows_no_flaw(path)
        if weak:
            why = found['why'] if found and not outside_checks.can_prove(found) else 'A version in range is not proof.'
            return _out(CANNOT, f'The {templategen.publisher(path)} check {name} cannot prove the flaw. {weak} {why}', why, name)
        return _out(EXISTS, f'The check {name} runs on a Sentinel.', template=name)
    on = templatevalidate.enabled()
    written = list(GeneratedTemplate.objects.filter(cve_entry=cve).order_by('-created_at', '-id')[:10])
    for row in written:
        row.cve_entry = cve  # the row in hand: nothing is read again for it
    stopped = next((why for why in map(validation.waits_for, written) if why), '')
    rows = [{key: getattr(row, key) for key in ('status', 'template_id', 'validation_reason', 'input_hash', 'created_at', 'upstream_path')} for row in written]
    draft = next((r for r in rows if r['status'] == GeneratedTemplate.STATUS_DRAFT), None)
    if draft:
        said = 'The check upstream published is being validated.' if draft['upstream_path'] else 'A check is written and is being validated.'
        return (_out(WRITING, said, template=draft['template_id']) if on
                else _out(WAITS, WAITS_TEXT, templatevalidate.SWITCHED_OFF, draft['template_id']))
    if stopped:  # no other one is asked for: a check with the id of the CVE is installed, and one id always means one text
        return _out(STOPPED, f'The check written for this CVE is waiting: {stopped}.', stopped)
    if on and AIJob.objects.filter(kind='template_generation', dedupe=f'template:{cve.pk}', status__in=AIJob.OPEN).exists():
        return _out(WRITING, 'A check is being written.')
    if found and not outside_checks.can_prove(found):
        return _out(CANNOT, f"No check from outside can prove it. {found['why']}", found['why'])
    skip = templategen.skip_draft_reason(cve)
    if skip and skip != templategen.NO_RECORD_REASON:
        return _out(CANNOT, f'No check is written: {skip}.', skip)
    held = templategen.fixture_hold_reason(cve, rows=rows)
    if held:
        return _out(CANNOT, f'No check is written: {held}.', held)
    recent = [r for r in rows if r['status'] in (GeneratedTemplate.STATUS_INVALID, GeneratedTemplate.STATUS_EXPIRED)]
    if len(recent) >= templatevalidate.MAX_DRAFTS:
        why = (templategen.in_todays_words(recent[0]['validation_reason']) or 'the gates refused it')[:200]
        return _out(CANNOT, f'{len(recent)} checks were written and none passed. The last reason: {why}.', why)
    if skip:
        return _out(WRITING, 'The record that says how to tell an affected host is written first, then the check.', skip)
    if not on:
        return _out(WAITS, WAITS_TEXT, templatevalidate.SWITCHED_OFF)
    if not (ai_jobs.ai_on() if ai is None else ai):
        return _out(CANNOT, 'No check is written: no AI provider is set (Settings, AI model).', 'no AI provider is set')
    return _out(WRITING, 'A check is next in line to be written.')


def _project_id(project):
    return getattr(project, 'pk', project) or 0


def say(cve, outcome, project=None):
    """The activity line of an outcome that is not ``exists``, once per change. Returns whether a line was written."""
    from django.core.cache import cache

    from cveFeed import activity
    pid = _project_id(project)
    if outcome['code'] == EXISTS:
        return False
    if outcome['code'] == WAITS:
        return say_waiting(project)
    stamp = hashlib.sha256(f"{outcome['code']}:{outcome['text']}".encode()).hexdigest()[:16]
    key = f'cvengine:check-outcome:{pid}:{cve.pk}'
    if cache.get(key) == stamp:
        return False
    cache.set(key, stamp, SAID_FOR)
    activity.log('write_check', f"{cve.cve_id}: {outcome['text']}", project=project, cve_id=cve.cve_id, outcome=outcome['code'])
    return True


def _undecided(project_ids):
    """The CVE matches of these projects a check is worth writing for: current, undecided, known exploited or critical with a public exploit."""
    from django.db.models import Q

    from cveFeed import hot_validation
    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import CVEMatch
    urgent = Q(cve_entry__kev=True) | Q(cve_entry__exploit_db=True, cve_entry__cvss__gte=hot_validation.CRITICAL)
    return CVEMatch.objects.filter(urgent & hot_validation.undecided_q('') & latest_scan_q('subdomain__'),
                                   subdomain__target_domain__project_id__in=project_ids)


def _writable(cve):
    """Whether a check could be written for a CVE that has none: the answer of ``of`` for a CVE nothing was tried on, without its queries."""
    from cveFeed import outside_checks, templategen, validation
    found = outside_checks.entry(cve.cve_id)
    if found and not outside_checks.can_prove(found):
        return False
    return not templategen.skip_draft_reason(cve) and not validation.resolve_template(cve.cve_id)[0]


def _count(project_ids):
    from cveFeed import templatevalidate
    from cveFeed.models import CVEEntry, CVEMatch, GeneratedTemplate
    on = templatevalidate.enabled()
    out = {'on': on, 'drafts': 0, 'cves': 0, 'partial': False, 'setting': SETTING, 'text': ''}
    if on:
        return out
    ids = list(_undecided(project_ids).order_by().values_list('cve_entry_id', flat=True).distinct()[:MAX_WAITING_CVES + 1])
    out['partial'] = len(ids) > MAX_WAITING_CVES
    tried = set(GeneratedTemplate.objects.filter(cve_entry_id__in=ids).values_list('cve_entry_id', flat=True))
    waiting = {cve.pk for cve in CVEEntry.objects.filter(pk__in=ids[:MAX_WAITING_CVES]).select_related('detection')
               if _writable(cve) and (cve.pk not in tried or of(cve)['code'] == WAITS)}
    drafts = GeneratedTemplate.objects.filter(status=GeneratedTemplate.STATUS_DRAFT).filter(
        cve_entry_id__in=CVEMatch.objects.filter(subdomain__target_domain__project_id__in=project_ids).values('cve_entry_id'))
    held = set(drafts.values_list('cve_entry_id', flat=True))
    out.update(drafts=drafts.count(), cves=len(waiting | held))
    if out['cves']:
        least = 'at least ' if out['partial'] else ''
        out['text'] = (f"Validation of AI-written checks is off. {out['drafts']} drafted check{'' if out['drafts'] == 1 else 's'} and {least}{out['cves']} "
                       f"CVE{'' if out['cves'] == 1 else 's'} of {'this project' if len(project_ids) == 1 else 'these projects'} wait for it. Only a person can turn it on: {SETTING}.")
    return out


def waiting(project_ids):
    """What waits for the person-only setting in these projects: ``{on, drafts, cves, partial, setting, text}``. ``text`` is empty when nothing waits. Shared for
    ten minutes; the setting itself is read every time, so turning it on shows at once."""
    from django.core.cache import cache

    from cveFeed import templatevalidate
    ids = sorted({int(i) for i in project_ids})
    if templatevalidate.enabled() or not ids:
        return {'on': templatevalidate.enabled(), 'drafts': 0, 'cves': 0, 'partial': False, 'setting': SETTING, 'text': ''}
    key = 'cvengine:checks-waiting:' + hashlib.sha256(','.join(map(str, ids)).encode()).hexdigest()[:20]  # named by the projects themselves: nothing is shared
    return cache.get_or_set(key, lambda: _count(ids), WAITING_SECONDS)


def say_waiting(project):
    """One line a day per project while the setting is off and something waits for it. Returns whether a line was written."""
    from django.core.cache import cache

    from cveFeed import activity
    pid = _project_id(project)
    if not pid or not cache.add(f'cvengine:checks-waiting-said:{pid}', timezone.now().isoformat(), int(timedelta(days=1).total_seconds())):
        return False
    found = waiting([pid])
    if not found['text']:
        return False
    activity.log('write_check', found['text'], project=project, outcome=WAITS, drafts=found['drafts'], cves=found['cves'])
    return True
