"""Correct the confirmations an installed nuclei template recorded that only read a version (cveFeed.templategen.installed_version_only).

Upstream tags some CVE templates as version checks: they match when the version a page states is in the affected range, and never ask for the flaw. A hit
of one was recorded as ``template_result='vulnerable'``, which reads as proven. A new hit is read as a version read; this command does the same for the
matches already stored. What follows is what follows for an AI-written check (``templategen.version_hit_corrected``): the finding that hit filed closes as
a false positive unless a person changed it, and the match stays open, undecided, on its version. Its remediation status is never touched. A dry run by
default; run once by itself after the update (``cveFeed.upgrade_backfills``).

    python3 manage.py recheck_installed_version_hits
    python3 manage.py recheck_installed_version_hits --apply [--project slug]
"""
import os

from django.core.management.base import BaseCommand

from ._finding_backfill import add_arguments, line, projects


def recheck(project, apply=False):
    """The counts for one project, correcting the version hits when ``apply``."""
    from cveFeed import templategen
    from cveFeed.models import CVEEntry, CVEMatch
    counts = {'version_only': 0, 'findings_closed': 0}
    groups, tagged = {}, {}
    for pk, cve_pk, cve_id, host, template_id in (CVEMatch.objects.filter(subdomain__target_domain__project=project, template_result='vulnerable')
                                                  .exclude(template_id='')
                                                  .values_list('pk', 'cve_entry_id', 'cve_entry__cve_id', 'subdomain__name', 'template_id')):
        if cve_id not in tagged:  # the ids of the installed templates of the CVE that are version checks, as ``record_outcomes`` stores them
            tagged[cve_id] = {os.path.basename(path)[:-5] for path in templategen.find_existing_template(cve_id, roots=[os.devnull])
                              if templategen.installed_version_only(path)}
        if template_id in tagged[cve_id]:
            groups.setdefault((cve_pk, host, template_id), []).append(pk)
    for (cve_pk, host, template_id), ids in sorted(groups.items()):
        counts['version_only'] += len(ids)
        if apply:
            CVEMatch.objects.filter(pk__in=ids, template_result='vulnerable', template_id=template_id).update(template_result=templategen.VERSION_ONLY_RESULT)
            counts['findings_closed'] += len(templategen.version_hit_corrected(CVEEntry.objects.get(pk=cve_pk), host, project.pk, {template_id}, ids))
    return counts


class Command(BaseCommand):
    help = 'Correct the confirmations installed templates recorded that only read a version (a dry run unless --apply).'

    def add_arguments(self, parser):
        add_arguments(parser)

    def handle(self, *args, **opts):
        total = {'version_only': 0, 'findings_closed': 0}
        for project in projects(opts):
            counts = recheck(project, apply=opts['apply'])
            total = {key: total[key] + counts[key] for key in total}
            if counts['version_only']:
                self.stdout.write(line(project, counts))
        verb = 'corrected' if opts['apply'] else 'would correct'
        self.stdout.write(self.style.SUCCESS(f"{verb} {total['version_only']} confirmation(s) by an installed check that only reads a version"
                                             + (f", closed {total['findings_closed']} finding(s)" if opts['apply'] else '')))
