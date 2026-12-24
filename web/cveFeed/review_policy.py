"""The optional review policies of the AI finding stages (issue 1159): one plain-text policy for the server, one for each organization and one
for each project. The text is appended to the system prompt of the stages that judge findings (cvengine.ai_prompts.with_policies); nothing
else about a prompt changes, and an empty policy leaves every prompt byte for byte as it is.

What depends on it:
  * the prompts: ``ai_jobs.enqueue`` applies the layers of the job's project to the stages in ``POLICY_STAGES``; the finding-review packet
    carries them (``packet_layers``) only when one is set, so older reviewer containers are unaffected;
  * the stored answers: the organization and project layers (``basis_for``) join the triage signature and the reviewer's review key, so
    projects with different policies never share an answer. The server layer is in neither;
  * the records: ``hashes_for`` gives a short hash per layer, stored on TriageVerdict, FindingReview and HostReview, so a verdict can be
    traced to the text it was reached under.

Only a person sets a policy (cveFeed.settings_api for the server, cveFeed.admin_api for organizations and projects); an agent is refused there.
"""
import hashlib

from django.core.cache import cache

from cvengine import ai_prompts

CACHE_KEY = 'cvengine:review_policy:basis:{}'  # the organization and project part of a project's keys, cached per project
CACHE_SECONDS = 300
# the stages whose system prompt carries the policies (ai_jobs.enqueue); the finding review gets them in its packet instead
POLICY_STAGES = frozenset(('finding_triage', 'finding_triage_repair', 'host_review', 'host_review_repair'))


def digest(applied):
    """The short hash of an applied policy text (what a record stores)."""
    return hashlib.sha256(applied.encode()).hexdigest()[:12]


def text_hash(text):
    """The short hash of a stored policy text: '' when nothing applies (what the records and the audit trail hold instead of the text)."""
    applied = ai_prompts.applied_policy(text)
    return digest(applied) if applied else ''


def validate(text):
    """The policy as it is stored, or ValueError with the reason. Text only, at most POLICY_MAX characters, and no section marker (a marker
    would be removed from the prompt anyway, so a text that carries one is refused rather than silently changed)."""
    if not isinstance(text, str):
        raise ValueError('the review policy is text')
    cleaned = ai_prompts.clean_policy(text).strip()
    if len(cleaned) > ai_prompts.POLICY_MAX:
        raise ValueError(f'the review policy is at most {ai_prompts.POLICY_MAX} characters')
    if ai_prompts.POLICY_MARK.search(cleaned):
        raise ValueError('the review policy cannot contain a section marker (a line of = signs with BEGIN or END and POLICY)')
    return cleaned


def server_text():
    from cveFeed.models import ReviewerSettings
    return ReviewerSettings.current().review_policy or ''


def _stored(project_id):
    """(organization text, project text) of the project, in one read: each is '' where none is set. A project's organization has at most one
    policy and so does the project, so the join gives one row."""
    from dashboard.models import Project
    row = Project.all_objects.filter(pk=project_id).values_list('org__review_policies__text', 'review_policies__text').first() if project_id else None
    org_text, project_text = row or (None, None)
    return org_text or '', project_text or ''


def _texts(project_id):
    """The stored text of each layer that applies to the project (empty strings where none is set)."""
    org_text, project_text = _stored(project_id)
    return {'server': server_text(), 'organization': org_text, 'project': project_text}


def _applied(project_id):
    """{layer: applied text} of the layers that are set for the project."""
    out = {}
    for name, text in _texts(getattr(project_id, 'pk', project_id)).items():
        applied = ai_prompts.applied_policy(text)
        if applied:
            out[name] = applied
    return out


def layers_for(project_id):
    """{layer: applied text} for the layers set for the project: what ``with_policies`` takes. Empty when none is set."""
    return _applied(project_id)


def hashes_for(project_id):
    """{layer: short hash} for the layers set for the project (the records store it). Empty when none is set."""
    return {name: digest(text) for name, text in _applied(project_id).items()}


def basis_for(project_id):
    """The part of a project's triage signature and review key that its organization and project policies add: '' when neither is set, so
    those keys stay as they were. The server layer is not in it, so a change to the server policy asks nothing again."""
    if not project_id:
        return ''
    key = CACHE_KEY.format(getattr(project_id, 'pk', project_id))
    cached = cache.get(key)
    if cached is not None:
        return cached
    org_text, project_text = _stored(getattr(project_id, 'pk', project_id))  # the server layer is in no key: not read here
    parts = {'organization': ai_prompts.applied_policy(org_text), 'project': ai_prompts.applied_policy(project_text)}
    out = '|'.join(f'{name}:{digest(text)}' for name, text in parts.items() if text)
    cache.set(key, out, CACHE_SECONDS)
    return out


def _invalidate(project_ids):
    cache.delete_many([CACHE_KEY.format(p) for p in project_ids if p])


def set_organization(org, text, actor):
    """Save the organization's policy (``text`` already validated) and drop the cached keys of its projects. Returns the new row."""
    from cveFeed.models import ReviewPolicy
    from dashboard.models import Project
    row, _ = ReviewPolicy.objects.update_or_create(org=org, defaults={'text': text, 'updated_by': actor if getattr(actor, 'pk', None) else None})
    _invalidate(Project.all_objects.filter(org_id=org.pk).values_list('pk', flat=True))
    return row


def set_project(project, text, actor):
    """Save the project's policy (``text`` already validated) and drop its cached keys. Returns the new row."""
    from cveFeed.models import ReviewPolicy
    row, _ = ReviewPolicy.objects.update_or_create(project=project, defaults={'text': text, 'updated_by': actor if getattr(actor, 'pk', None) else None})
    _invalidate([project.pk])
    return row

