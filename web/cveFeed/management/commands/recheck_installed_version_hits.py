"""Correct the confirmations stored by a check that is known not to show the flaw (cveFeed.template_proof).

Many CVE templates match when a page states a version in the affected range, or when a page of the product is there, and never ask for the flaw. A hit of
one was recorded as ``template_result='vulnerable'``, which reads as proven. A new hit is recorded as a version or a presence read; this command does the
same for the matches already stored, by an installed template and by an AI-written one. What decides is what is known of the template and the answer that
was stored: a template that shows the flaw keeps its confirmation, unless its answer was kept whole and lacks the mark that makes it proof. A check nobody
has judged is unknown, not no, so its confirmation and its finding are left alone, and so is any whose stored answer shows the flaw by itself.

Nothing a person worked is touched: a match with an owner, a comment, a decision or a validation someone asked for stays as it is, and so does a finding.
A match another check confirmed by itself keeps that proof and its finding (``templategen.version_hit_corrected``). For the rest, the finding that hit
filed closes as a false positive and the match stays open, undecided, on its version. ``cveFeed.proof`` reads what is left alone correctly either way: the
page does not say Proven on such a hit. A dry run by default; run once by itself after the update (``cveFeed.upgrade_backfills``).

    python3 manage.py recheck_installed_version_hits
    python3 manage.py recheck_installed_version_hits --apply [--project slug]
"""
import os

from django.core.management.base import BaseCommand

from ._finding_backfill import add_arguments, line, projects

KEYS = ('version_only', 'findings_closed', 'left_to_people')


def _installed(cve_id):
    """``{template id: (what is known, or None, whether upstream tags it as a version check)}`` of the installed templates of a CVE."""
    from cveFeed import template_proof, templategen
    from cvengine_scanner import template_index
    out = {}
    for path in templategen.find_existing_template(cve_id, roots=[os.devnull]):
        relative = templategen.installed_relative(path)
        if relative is not None:
            tags = set((template_index.entry_for(relative) or {}).get('tags') or [])
            out[os.path.basename(path)[:-5]] = (template_proof.installed(relative), bool(tags & templategen.VERSION_TAGS))
    return out


def reading(match, installed, project_id):
    """What the stored confirmation of ``match`` is KNOWN to be: VERSION_ONLY_RESULT, PRESENCE_RESULT, or '' when it stands or when nothing is known."""
    from cveFeed import template_proof, templategen
    from cveFeed.models import GeneratedTemplate
    hit = templategen.stored_hit(project_id, match.subdomain.name, match.cve_entry.cve_id, [match.template_id], [match.pk]) or {}
    kept = hit.get('response')
    if template_proof.answer_shows(hit.get('request'), kept, hit.get('interaction')):
        return ''  # the answer itself shows the flaw, whatever is said of the check
    written = GeneratedTemplate.objects.filter(template_id=match.template_id).exclude(yaml='').order_by('-id').first()
    if written is not None:  # a check nobody judged is unknown, not no: only one that is decided by a version is known to show no flaw
        return templategen.VERSION_ONLY_RESULT if templategen.written_evidence(written.yaml) == templategen.VERSION_EVIDENCE else ''
    if match.template_id not in installed:
        return ''  # another tester's, or a check that is gone: nothing here can judge it
    known, tagged = installed[match.template_id]
    if known is not None and known['proof']:
        lacks = kept and known['must'] and not template_proof.cut(kept) and not template_proof.response_shows(known, kept)
        return templategen.PRESENCE_RESULT if lacks else ''
    if tagged:
        return templategen.VERSION_ONLY_RESULT
    # nobody read it, or its text is not here to judge: left alone. ``cveFeed.proof`` says the finding is undecided, and why
    return '' if known is None or known['basis'] == template_proof.UNREAD else templategen.PRESENCE_RESULT


def worked(match, busy):
    return bool(match.remediation_status != 'open' or match.remediation_by_id or match.assignee_id or match.pk in busy)


def recheck(project, apply=False):
    """The counts for one project, correcting the hits when ``apply``."""
    from cveFeed import fp_rules, templategen
    from cveFeed.models import CVEEntry, CVEMatch
    counts, known, groups = dict.fromkeys(KEYS, 0), {}, {}
    rows = list(CVEMatch.objects.filter(subdomain__target_domain__project=project, template_result='vulnerable').exclude(template_id='')
                .select_related('subdomain', 'cve_entry').order_by('pk'))
    busy = fp_rules._worked_on([m.pk for m in rows])
    for match in rows:
        cve_id = match.cve_entry.cve_id
        if cve_id not in known:
            known[cve_id] = _installed(cve_id)
        result = reading(match, known[cve_id], project.pk)
        if not result:
            continue
        if worked(match, busy):
            counts['left_to_people'] += 1
            continue
        groups.setdefault((match.cve_entry_id, match.subdomain.name, match.template_id, result), []).append(match.pk)
    for (cve_pk, host, template_id, result), ids in sorted(groups.items()):
        counts['version_only'] += len(ids)
        if apply:
            CVEMatch.objects.filter(pk__in=ids, template_result='vulnerable', template_id=template_id).update(template_result=result)
            counts['findings_closed'] += len(templategen.version_hit_corrected(CVEEntry.objects.get(pk=cve_pk), host, project.pk, {template_id}, ids))
    return counts


def judge_written():
    """Whether each AI-written check stored before the column existed shows the flaw (``GeneratedTemplate.shows_flaw``). It never lowers a known one."""
    from cveFeed.models import GeneratedTemplate
    done = 0
    for row in GeneratedTemplate.objects.filter(shows_flaw__isnull=True).iterator(chunk_size=200):
        row.save(update_fields=['shows_flaw'])
        done += 1
    return done


class Command(BaseCommand):
    help = 'Correct the confirmations stored by checks that are not known to show the flaw (a dry run unless --apply).'

    def add_arguments(self, parser):
        add_arguments(parser)

    def handle(self, *args, **opts):
        total = dict.fromkeys(KEYS, 0)
        if opts['apply']:
            judge_written()
        for project in projects(opts):
            counts = recheck(project, apply=opts['apply'])
            total = {key: total[key] + counts[key] for key in total}
            if counts['version_only'] or counts['left_to_people']:
                self.stdout.write(line(project, counts))
        verb = 'corrected' if opts['apply'] else 'would correct'
        self.stdout.write(self.style.SUCCESS(f"{verb} {total['version_only']} confirmation(s) by a check that does not show the flaw"
                                             + (f", closed {total['findings_closed']} finding(s)" if opts['apply'] else '')
                                             + (f", left {total['left_to_people']} that a person works" if total['left_to_people'] else '')))
