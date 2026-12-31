"""The effectiveness of the AI work over the REST API and MCP (cveFeed.ai_outcomes): what was decided in a project, and what each decision cost.

Read-only. A member of the project sees the project's own calls; what the whole server spends on work every project shares is on the
administrator's AI usage page only."""
from agentapi import services as svc
from agentapi.services import ApiError


def effectiveness(ctx, slug):
    from cveFeed import ai_outcomes
    project, _role = svc.get_project(ctx, slug)
    if svc._is_all(project):
        raise ApiError(400, 'name one project: the measure is per project')
    return {'project': project.slug, **ai_outcomes.effectiveness(project.pk)}
