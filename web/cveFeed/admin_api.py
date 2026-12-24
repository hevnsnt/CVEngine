"""Administration API behind /cve/admin/ (session + CSRF, never part of the agent API).

Who may do what:
  App Admin (superuser)  anything: any account, create/rename/delete organizations and projects, move a project to another organization, timings.
  Org Admin              accounts that belong to their organizations (create, reset password, reset MFA, enable or
                         disable), memberships in their org or its projects, MFA status, create/delete their projects, and
                         move a project between two organizations they both administer.
  everyone else          403.
Every handler checks the specific org it touches, so an Org Admin of A can never reach B.
"""
import time
import json
import re
import secrets

from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.db import transaction
from django.http import JsonResponse
from django.utils import timezone
from django.utils.text import slugify

from dashboard.models import (ApiCredential, AuditLog, Org, OrgMembership, Project, ProjectMembership, SystemTimings,
                              UserProfile)
from tenancy import audit as audit_trail, roles
from cveFeed import bounty_switch, mailer, openvas_admin, probe_cache


class AdminError(Exception):
    def __init__(self, status, message, **extra):
        super().__init__(message)
        self.status, self.message, self.extra = status, message, extra


def _body(request):
    try:
        data = json.loads(request.body or b'{}')
    except ValueError:  # JSONDecodeError, and UnicodeDecodeError for a body that is not UTF-8
        raise AdminError(400, 'body must be valid JSON')
    return data if isinstance(data, dict) else {}


def audit(actor, action, target='', org=None, **detail):
    AuditLog.objects.create(actor=actor if getattr(actor, 'pk', None) else None, actor_name=actor.username, action=action, target=target[:300],
                            org_id=getattr(org, 'pk', org), detail={**detail, **audit_trail.token_detail()})


def temp_password():
    return secrets.token_urlsafe(12)


def _need_org(actor, org_id):
    org = Org.objects.filter(pk=org_id).first() if str(org_id).isdigit() else None
    if not org or not roles.can_manage_org(actor, org.pk):
        raise AdminError(404, 'organization not found')  # same answer whether it is missing or not yours
    return org


def _need_user(actor, user_id, credentials=False):
    user = User.objects.filter(pk=user_id).first() if str(user_id).isdigit() else None
    if not user or not roles.can_manage_user(actor, user):
        raise AdminError(404, 'user not found')
    if credentials and not roles.can_manage_credentials(actor, user):
        raise AdminError(403, 'this account is out of your reach (it belongs to an organization you do not administer, or holds bug bounty access); ask an App Admin')
    return user


def _revoke_tokens(user):
    """A password or MFA reset must also cut off bearer tokens, which otherwise keep working."""
    from agentapi import agent_broker
    from dashboard.models import ApiToken
    from cvengine.usage_stamps import durable_commit
    ids = list(ApiToken.objects.filter(user=user, revoked=False).values_list('pk', flat=True))
    with durable_commit():  # a revocation a crash could undo would let the token in again
        ApiToken.objects.filter(pk__in=ids).update(revoked=True)
    agent_broker.release_for_tokens(ids)  # the agents' leases go back to the queue now, not when they run out


def _profile(user):
    return UserProfile.objects.get_or_create(user=user)[0]


# --- serialisation ----------------------------------------------------------------------

def _prefetched(u, name):
    """The rows ``users_list`` prefetched for ``u`` under ``name``, or None when it did not (every other caller of ``user_dict``)."""
    return getattr(u, '_prefetched_objects_cache', {}).get(name)


def org_project_counts(org_ids):
    """Live projects per organization for ``org_ids``, in one statement: the "all N projects" of an Org Member's scope."""
    from django.db.models import Count
    return dict(Project.objects.filter(org_id__in=org_ids).values('org_id').annotate(n=Count('id')).values_list('org_id', 'n'))


def _scope(u, org_rows, project_rows, counts):
    """What ``u`` can see, in plain words, built only from the memberships the viewer may see (``org_rows`` and ``project_rows`` are
    already limited to the viewer's organizations, so a name from any other organization never reaches this). An App Admin sees everything;
    otherwise the organizations they hold a role in (with how many projects each has), then the projects they hold a role in outside those
    organizations. An invited person already holds their roles, so this is what they will see once they sign in."""
    if u.is_superuser:
        return {'everything': True, 'orgs': [], 'projects': [], 'summary': 'Everything'}
    orgs = sorted({m.org_id: m.org for m in org_rows if m.org.deleting_at is None}.values(), key=lambda o: (o.name.lower(), o.pk))
    covered = {o.pk for o in orgs}
    projects = sorted({m.project_id: m.project for m in project_rows
                       if m.project.deleting_at is None and m.project.org_id not in covered}.values(),
                      key=lambda p: ((p.org.name.lower() if p.org else ''), p.name.lower(), p.pk))
    org_items = [{'id': o.pk, 'name': o.name, 'projects': counts.get(o.pk, 0)} for o in orgs]
    project_items = [{'id': p.pk, 'name': p.name, 'org_id': p.org_id, 'org_name': p.org.name if p.org else ''} for p in projects]
    names = [o['name'] for o in org_items] + [p['name'] for p in project_items]
    if not names:
        summary = 'Nothing yet'
    elif len(names) <= 2:
        summary = ' and '.join(names)
    else:
        summary = f'{names[0]}, {names[1]} and {len(names) - 2} more'
    return {'everything': False, 'orgs': org_items, 'projects': project_items, 'summary': summary}


def user_dict(actor, u, managed=None, counts=None):
    """``managed``: ``roles.managed_org_ids(actor)`` when the caller already read it; ``counts``: ``org_project_counts(managed)`` likewise.
    A user from ``users_list`` comes with their memberships and profile prefetched, so a list of 500 users is a handful of queries instead
    of four per user."""
    managed = roles.managed_org_ids(actor) if managed is None else managed
    memberships = []
    org_rows = _prefetched(u, 'org_memberships')
    project_rows = _prefetched(u, 'project_memberships')
    seen_orgs, seen_projects = [], []
    for m in (OrgMembership.objects.filter(user=u).select_related('org') if org_rows is None else org_rows):
        if actor.is_superuser or m.org_id in managed:
            seen_orgs.append(m)
            memberships.append({'kind': 'org', 'id': m.id, 'scope_id': m.org_id, 'scope_name': m.org.name, 'role': m.role,
                                'label': roles.ROLE_LABELS.get(('org', m.role), m.role)})
    for m in (ProjectMembership.objects.filter(user=u).select_related('project__org') if project_rows is None else project_rows):
        if actor.is_superuser or m.project.org_id in managed:
            seen_projects.append(m)
            memberships.append({'kind': 'project', 'id': m.id, 'scope_id': m.project_id,
                                'scope_name': f'{m.project.name}' + (f' ({m.project.org.name})' if m.project.org else ''),
                                'role': m.role, 'label': roles.ROLE_LABELS.get(('project', m.role), m.role)})
    if counts is None:
        counts = org_project_counts({m.org_id for m in seen_orgs}) if seen_orgs and not u.is_superuser else {}
    scope = _scope(u, seen_orgs, seen_projects, counts)
    if getattr(u, '_profile_read', False):
        p = u._profile
    else:
        p = UserProfile.objects.filter(user=u).first()
    return {'id': u.id, 'username': u.username, 'first_name': u.first_name, 'last_name': u.last_name,
            'name': u.get_full_name() or u.username, 'email': u.email, 'is_active': u.is_active, 'is_superuser': u.is_superuser,
            'last_login': u.last_login.isoformat() if u.last_login else None, 'date_joined': u.date_joined.isoformat(),
            'mfa_enabled': bool(p and p.mfa_enabled), 'bugbounty_enabled': bounty_switch.enabled() and (u.is_superuser or bool(p and p.bugbounty_enabled)),
            'must_change_password': bool(p and p.must_change_password), 'memberships': memberships, 'scope': scope,
            'invite_pending': bool(p and p.must_change_password) and not u.has_usable_password(),
            'role_label': 'App Admin' if u.is_superuser else (memberships[0]['label'] if memberships else 'No access')}


def org_dict(o):
    return {'id': o.id, 'name': o.name, 'slug': o.slug, 'require_mfa': o.require_mfa, 'deleting': o.deleting_at is not None,
            'projects': [{'id': p.id, 'name': p.name, 'slug': p.slug} for p in o.projects.order_by('name')],
            'members': OrgMembership.objects.filter(org=o).count(), 'admins': OrgMembership.objects.filter(org=o, role='admin').count()}


# --- users ------------------------------------------------------------------------------

def users_list(request, actor):
    qs = User.objects.all() if actor.is_superuser else roles.users_in_orgs(roles.managed_org_ids(actor))
    q = request.GET.get('q', '').strip()
    if q:
        qs = qs.filter(username__icontains=q) | qs.filter(email__icontains=q) | qs.filter(first_name__icontains=q) | qs.filter(last_name__icontains=q)
    from django.db.models import Prefetch
    users = list(qs.distinct().order_by('username')
                 .prefetch_related(Prefetch('org_memberships', queryset=OrgMembership.objects.select_related('org').order_by('id')),
                                   Prefetch('project_memberships', queryset=ProjectMembership.objects.select_related('project__org').order_by('id')))[:500])
    profiles = {p.user_id: p for p in UserProfile.objects.filter(user__in=[u.pk for u in users])}
    for u in users:
        u._profile, u._profile_read = profiles.get(u.pk), True
    managed = roles.managed_org_ids(actor)
    counts = org_project_counts(managed) if users else {}
    return {'results': [user_dict(actor, u, managed, counts) for u in users], 'actor': {'is_superuser': actor.is_superuser, 'id': actor.id, 'bounty_available': bounty_switch.enabled()},
            'email_ready': mailer.ready()}


def _membership_target(actor, scope, scope_id, role):
    if not isinstance(scope, str) or not isinstance(role, str):
        raise AdminError(400, 'scope and role must be text, such as "org" and "user"')
    if scope not in roles.ASSIGNABLE or role not in roles.ASSIGNABLE[scope]:
        raise AdminError(400, f'role must be one of {", ".join(roles.ASSIGNABLE.get(scope, ()))} for a {scope}')
    if scope == 'org':
        org = _need_org(actor, scope_id)
        return org, org
    project = Project.objects.filter(pk=scope_id).select_related('org').first() if str(scope_id).isdigit() else None
    if not project or not project.org_id or not roles.can_manage_org(actor, project.org_id):
        raise AdminError(404, 'project not found')
    return project, project.org


def _grant(scope, target, user, role):
    if scope == 'org':
        OrgMembership.objects.update_or_create(user=user, org=target, defaults={'role': role})
    else:
        ProjectMembership.objects.update_or_create(user=user, project=target, defaults={'role': role})


@transaction.atomic
def _create_user(actor, data, invite):
    """Create the account and its first access. With ``invite`` the account has no usable password until its owner chooses one from
    the emailed link; otherwise it gets the password the administrator typed, or a temporary one they hand over."""
    username = str(data.get('username', '')).strip()
    if not re.fullmatch(r'[\w.@+-]{3,150}', username):
        raise AdminError(400, 'username must be 3 or more letters, digits or . @ + - _')
    if User.objects.filter(username__iexact=username).exists():
        raise AdminError(409, 'that username is taken')
    scope, role = data.get('scope', 'org'), data.get('role', 'user')
    target, org = _membership_target(actor, scope, data.get('scope_id'), role)
    password = None
    if not invite:
        password = str(data.get('password') or '').strip() or temp_password()
        try:
            validate_password(password)
        except ValidationError as exc:
            raise AdminError(400, ' '.join(exc.messages))
    user = User.objects.create_user(username=username, password=password, email=str(data.get('email', '')).strip()[:254],
                                    first_name=str(data.get('first_name', '')).strip()[:150],
                                    last_name=str(data.get('last_name', '')).strip()[:150])
    _grant(scope, target, user, role)
    profile = _profile(user)
    profile.must_change_password, profile.onboarded = True, True  # only the app admin goes through the setup wizard
    profile.save(update_fields=['must_change_password', 'onboarded'])
    audit(actor, 'user.create', username, org=org, scope=scope, role=role)
    return user, password


def _send_invitation(actor, user):
    """Email ``user`` their onboarding message. When it cannot be sent the account gets a temporary password instead, which is
    returned so the administrator can hand it over; nobody is left with an account they have no way into."""
    ok, error = mailer.send_onboarding(user, actor)
    if ok:
        audit_trail.record_for_user(actor, 'user.invite_sent', user)
        return {'invited': True}
    password = temp_password()
    user.set_password(password)
    user.save(update_fields=['password'])
    audit_trail.record_for_user(actor, 'user.invite_failed', user, reason=error)
    return {'invited': False, 'invite_error': error, 'temporary_password': password}


def users_create(request, actor):
    data = _body(request)
    email = str(data.get('email', '')).strip()
    if email and not mailer.EMAIL_RE.match(email):
        raise AdminError(400, 'that does not look like an email address')
    # an invitation replaces a password: it is sent when mail is set up, the person has an address and no password was typed
    invite = bool(data.get('send_invite', True)) and bool(email) and not str(data.get('password') or '').strip() and mailer.ready()
    user, password = _create_user(actor, data, invite)
    if not invite:
        return {**user_dict(actor, user), 'invited': False, 'temporary_password': password}, 201
    result = _send_invitation(actor, user)
    return {**user_dict(actor, user), **result}, 201


def users_resend_invite(request, actor, user_id):
    """Send a person who has not chosen a password yet (a new account, or one reset and not yet answered) a fresh email. Earlier
    links stop working: the account's credentials change, and the links are bound to them."""
    user = _need_user(actor, user_id, credentials=True)
    profile = _profile(user)
    if not profile.must_change_password:
        raise AdminError(409, 'this person already chose a password; use Reset password if they are locked out')
    if not mailer.ready():
        raise AdminError(409, 'set up outgoing mail first (Settings, Email)')
    if not mailer.EMAIL_RE.match(user.email or ''):
        raise AdminError(409, 'this account has no valid email address; add one first')
    user.set_unusable_password()
    user.save(update_fields=['password'])
    _revoke_tokens(user)
    result = _send_invitation(actor, user)
    return {**user_dict(actor, user), **result}


def users_update(request, actor, user_id):
    data = _body(request)
    # The email address receives password-reset invitations. Changing it is a
    # credential operation for a user who may also belong to another org.
    user = _need_user(actor, user_id, credentials='is_active' in data or 'email' in data)
    if 'email' in data:
        email = str(data['email']).strip()
        if email and not mailer.EMAIL_RE.match(email):
            raise AdminError(400, 'that does not look like an email address')
    if 'is_active' in data:
        if not isinstance(data['is_active'], bool):
            raise AdminError(400, 'is_active must be true or false')
        if user.pk == actor.pk and not data['is_active']:
            raise AdminError(409, 'you cannot disable your own account')
        user.is_active = data['is_active']
    for field, limit in (('first_name', 150), ('last_name', 150), ('email', 254)):
        if field in data:
            setattr(user, field, str(data[field]).strip()[:limit])
    user.save()
    audit_trail.record_for_user(actor, 'user.update', user, fields=sorted(data))
    return user_dict(actor, user)


def users_bug_bounty(request, actor, user_id):
    """Authorize or withdraw one user's bug bounty access. Only an App Admin may: an Org Admin can manage the user's other settings
    but cannot grant a feature that sends data to outside platforms. App Admins have the access without a flag."""
    if not bounty_switch.enabled():
        raise AdminError(404, bounty_switch.REASON)
    if not actor.is_superuser:
        raise AdminError(403, 'only an App Admin can authorize bug bounty access')
    data = _body(request)
    if not isinstance(data.get('enabled'), bool):
        raise AdminError(400, 'enabled must be true or false')
    user = User.objects.filter(pk=user_id).first() if str(user_id).isdigit() else None
    if not user:
        raise AdminError(404, 'user not found')
    if user.is_superuser:
        raise AdminError(409, 'App Admins always have bug bounty access')
    profile = _profile(user)
    before = bool(profile.bugbounty_enabled)
    profile.bugbounty_enabled = data['enabled']
    profile.save(update_fields=['bugbounty_enabled'])
    audit_trail.record_for_user(actor, 'user.bugbounty_grant' if data['enabled'] else 'user.bugbounty_revoke', user, before=before, after=data['enabled'])
    return user_dict(actor, user)


def users_reset_password(request, actor, user_id):
    """Lock the account out of its old password and let the person choose a new one: by an emailed link when mail is set up and the
    account has an address, else by a temporary password the administrator hands over."""
    user = _need_user(actor, user_id, credentials=True)
    by_email = mailer.ready() and bool(mailer.EMAIL_RE.match(user.email or ''))
    password = None if by_email else temp_password()
    if by_email:
        user.set_unusable_password()
    else:
        user.set_password(password)
    user.save()  # either way the user's existing sessions end
    profile = _profile(user)
    profile.must_change_password = True
    profile.save(update_fields=['must_change_password'])
    _revoke_tokens(user)
    audit_trail.record_for_user(actor, 'user.reset_password', user, by_email=by_email)
    if not by_email:
        return {'username': user.username, 'invited': False, 'temporary_password': password}
    return {'username': user.username, 'email': user.email, **_send_invitation(actor, user)}


def users_reset_mfa(request, actor, user_id):
    user = _need_user(actor, user_id, credentials=True)
    profile = _profile(user)
    profile.mfa_enabled, profile.mfa_secret, profile.recovery_codes, profile.mfa_last_step = False, '', [], 0
    profile.save()
    _revoke_tokens(user)
    audit_trail.record_for_user(actor, 'user.reset_mfa', user)
    return user_dict(actor, user)


def users_delete(request, actor, user_id):
    if not actor.is_superuser:
        raise AdminError(403, 'only an App Admin can delete accounts; remove the user from your organization instead')
    user = User.objects.filter(pk=user_id).first() if str(user_id).isdigit() else None
    if not user:
        raise AdminError(404, 'user not found')
    if user.pk == actor.pk:
        raise AdminError(409, 'you cannot delete your own account')
    if user.is_superuser and User.objects.filter(is_superuser=True, is_active=True).count() <= 1:
        raise AdminError(409, 'this is the last App Admin')
    name, org_ids = user.username, sorted(roles.user_org_ids(user)) or [None]  # read before the memberships go with the account
    user.delete()
    for org_id in org_ids:
        audit(actor, 'user.delete', name, org=org_id)
    return {'deleted': True}


# --- memberships ----------------------------------------------------------------------------

def memberships_set(request, actor):
    data = _body(request)
    user = User.objects.filter(pk=data['user_id']).first() if str(data.get('user_id', '')).isdigit() else \
        User.objects.filter(username__iexact=str(data.get('username', '')).strip()).first()
    if not user or user.is_superuser or not roles.can_grant_membership_to(actor, user):
        # same 404 whether the user does not exist or is simply out of reach: no existence oracle
        raise AdminError(404, 'user not found')
    scope, role = data.get('scope'), data.get('role')
    target, org = _membership_target(actor, scope, data.get('scope_id'), role)
    if scope == 'org' and user.pk == actor.pk and not actor.is_superuser and role != 'admin':
        raise AdminError(409, 'you cannot lower your own Org Admin role')
    _grant(scope, target, user, role)
    audit(actor, 'membership.set', f'{user.username} -> {target}', org=org, scope=scope, role=role)
    return user_dict(actor, user)


def memberships_delete(request, actor, scope, membership_id):
    model = {'org': OrgMembership, 'project': ProjectMembership}.get(scope)
    m = model.objects.filter(pk=membership_id).select_related('user').first() if model and str(membership_id).isdigit() else None
    org = (m.org if scope == 'org' else m.project.org) if m else None
    if not m or not org or not roles.can_manage_org(actor, org.pk):
        raise AdminError(404, 'membership not found')
    if scope == 'org' and m.user_id == actor.pk and not actor.is_superuser:
        raise AdminError(409, 'you cannot remove your own Org Admin membership')
    who = m.user.username
    m.delete()
    audit(actor, 'membership.remove', who, org=org, scope=scope)
    return {'deleted': True}


# --- organizations ------------------------------------------------------------------------------

def orgs_list(request, actor):
    qs = Org.objects.filter(pk__in=roles.managed_org_ids(actor)).order_by('name')
    return {'results': [org_dict(o) for o in qs]}


def _unique_slug(model, name, fallback):
    base = slugify(name)[:50] or fallback
    slug, n = base, 2
    while model._base_manager.filter(slug=slug).exists():  # unscoped, so a hidden project's slug still counts
        slug, n = f'{base}-{n}', n + 1
    return slug


def orgs_create(request, actor):
    if not actor.is_superuser:
        raise AdminError(403, 'only an App Admin can create organizations')
    name = str(_body(request).get('name', '')).strip()[:100]
    if len(name) < 2:
        raise AdminError(400, 'give the organization a name')
    org = Org.objects.create(name=name, slug=_unique_slug(Org, name, 'org'))
    audit(actor, 'org.create', name, org=org)
    return org_dict(org), 201


def orgs_update(request, actor, org_id):
    org = _need_org(actor, org_id)
    data = _body(request)
    if 'name' in data:
        name = str(data['name']).strip()[:100]
        if len(name) < 2:
            raise AdminError(400, 'give the organization a name')
        org.name = name
    if 'require_mfa' in data:
        org.require_mfa = bool(data['require_mfa'])
    org.save()
    audit(actor, 'org.update', org.name, org=org, fields=sorted(data))
    return org_dict(org)


def org_api_credentials_list(request, actor, org_id):
    """What services are configured for this organization, never the secrets themselves."""
    from cveFeed.api_credentials import SERVICES, service_entry
    org = _need_org(actor, org_id)
    rows = {c.service: c for c in ApiCredential.objects.filter(org=org)}
    return {'results': [service_entry(service, label, fields, rows.get(service)) for service, (label, fields, _) in SERVICES.items()]}


def org_api_credential_set(request, actor, org_id, service):
    """Save (or update) this organization's key for ``service``. A blank field keeps what was stored."""
    from cveFeed.api_credentials import RETIRED, SERVICES
    org = _need_org(actor, org_id)
    if service not in SERVICES:
        raise AdminError(404, f'unknown service {service!r}')
    if service in RETIRED:
        raise AdminError(410, RETIRED[service])
    data = _body(request)
    _, fields, _ = SERVICES[service]
    cred = ApiCredential.objects.filter(org=org, service=service).first() or ApiCredential(org=org, service=service)
    value = dict(cred.value or {})
    for name, _label, _secret in fields:
        if data.get(name) and str(data[name]).strip():
            value[name] = str(data[name]).strip()[:500]
    if not value:  # never store an empty row: it would show as configured while feeding nothing to the discovery
        raise AdminError(400, 'enter a value to save')
    cred.value = value
    cred.save()
    audit(actor, 'org.api_key.set', service, org=org)
    out = {'service': service}
    from cveFeed import wp_token_nudge
    if wp_token_nudge.is_token_service(service):  # the WordPress sites not checked for want of it are queued now
        out['wordpress_sites_queued'] = wp_token_nudge.token_changed(set(Project.objects.filter(org=org).values_list('id', flat=True)), saved=True)
    return out


def org_api_credential_delete(request, actor, org_id, service):
    org = _need_org(actor, org_id)
    ApiCredential.objects.filter(org=org, service=service).delete()
    audit(actor, 'org.api_key.remove', service, org=org)
    from cveFeed import wp_token_nudge
    if wp_token_nudge.is_token_service(service):
        wp_token_nudge.token_changed(set(), saved=False)
    return {'deleted': True}


def org_excluded_addresses_list(request, actor, org_id):
    """The organization's \"Addresses we must never scan\" list (organization admins and App Admins only: the same answer for a missing org and one that is not yours)."""
    from agentapi import excluded_addresses
    org = _need_org(actor, org_id)
    return excluded_addresses.list_rows(org.pk)


def org_excluded_addresses_add(request, actor, org_id):
    """Add one address or network; body {cidr, note, confirm_broad}. A network broader than /8 (IPv4) or /32 (IPv6) needs ``confirm_broad: true``."""
    from agentapi import excluded_addresses
    org = _need_org(actor, org_id)
    data = _body(request)
    try:
        row, cancelled = excluded_addresses.add(actor, org, data.get('cidr'), data.get('note', ''), data.get('confirm_broad'))
    except excluded_addresses.EntryError as exc:
        raise AdminError(exc.status, exc.message) from None
    return {**excluded_addresses._row(row), 'cancelled_tasks': cancelled}, 201


def org_excluded_addresses_remove(request, actor, org_id, entry_id):
    from agentapi import excluded_addresses
    org = _need_org(actor, org_id)
    try:
        cidr = excluded_addresses.remove(actor, org, entry_id)
    except excluded_addresses.EntryError as exc:
        raise AdminError(exc.status, exc.message) from None
    return {'removed': cidr}


def orgs_delete(request, actor, org_id):
    if not actor.is_superuser:
        raise AdminError(403, 'only an App Admin can delete organizations')
    org = Org.objects.filter(pk=org_id).first() if str(org_id).isdigit() else None
    if not org:
        raise AdminError(404, 'organization not found')
    data = _body(request)
    if data.get('confirm') != org.name:
        raise AdminError(400, 'type the organization name to confirm')
    projects = Project.all_objects.filter(org=org).count()
    if projects and not data.get('delete_projects'):
        raise AdminError(409, f'it still has {projects} project(s); delete them too to continue')
    # Marked at once (it and its projects leave every list and no Sentinel works for them), then deleted by a background job in small batches
    # (cveFeed.tenant_delete): a large organization never holds the request, or a lock a Sentinel waits on, for long. Asking again resumes it.
    from cveFeed import tenant_delete
    tenant_delete.start_org(actor, org)
    return {'deleting': True, 'id': org.pk, 'name': org.name, 'projects': projects}, 202


# --- projects ------------------------------------------------------------------------------------

def projects_list(request, actor):
    # every project, those being deleted included (``deleting``): administration shows them as "Deleting NAME..." until the job removes them
    qs = Project.all_objects.filter(org_id__in=roles.managed_org_ids(actor)).select_related('org').order_by('org__name', 'name')
    return {'results': [{'id': p.id, 'name': p.name, 'slug': p.slug, 'org_id': p.org_id, 'org_name': p.org.name, 'deleting': p.deleting_at is not None}
                        for p in qs]}


def projects_create(request, actor):
    data = _body(request)
    org = _need_org(actor, data.get('org_id'))
    if org.deleting_at is not None:
        raise AdminError(409, 'this organization is being deleted')
    name = str(data.get('name', '')).strip()[:100]
    if len(name) < 2:
        raise AdminError(400, 'give the project a name')
    if roles.is_reserved_project(name):
        raise AdminError(400, f'"{roles.ALL_PROJECTS}" is reserved for the all-projects view; choose another name')
    project = Project.objects.create(name=name, slug=_unique_slug(Project, name, 'project'), insert_date=timezone.now(), org=org)
    audit(actor, 'project.create', name, org=org)
    return {'id': project.id, 'name': project.name, 'slug': project.slug, 'org_id': org.id, 'org_name': org.name}, 201


def projects_delete(request, actor, project_id):
    # all_objects: a project already being deleted can be asked for again, which queues its job again (a deletion an older release left part way too)
    project = Project.all_objects.filter(pk=project_id).select_related('org').first() if str(project_id).isdigit() else None
    if not project or not project.org_id or not roles.can_manage_org(actor, project.org_id):
        raise AdminError(404, 'project not found')
    if _body(request).get('confirm') != project.name:
        raise AdminError(400, 'type the project name to confirm')
    # Marked at once (it leaves every list and page, and no Sentinel works for it), then deleted by a background job in small batches
    # (cveFeed.tenant_delete): a project of any size never holds the request, or a lock a Sentinel waits on, for long
    from cveFeed import tenant_delete
    tenant_delete.start_project(actor, project)
    return {'deleting': True, 'id': project.pk, 'name': project.name}, 202


def projects_move(request, actor, project_id):
    """Move a project, with everything under it, to another organization (cveFeed.project_move). Body {org_id, name, confirm}: without
    ``confirm`` it only answers what would change (who loses and gains access, as one sentence); with ``confirm: true`` it moves. The caller must
    administer both organizations. ``name`` renames it on the way, for a name the new organization already uses."""
    from cveFeed import project_move
    project = Project.all_objects.filter(pk=project_id).select_related('org').first() if str(project_id).isdigit() else None
    if not project or not project.org_id or not roles.can_manage_org(actor, project.org_id):
        raise AdminError(404, 'project not found')
    data = _body(request)
    dest = _need_org(actor, data.get('org_id'))
    try:
        if data.get('confirm') is True:
            return project_move.move(actor, project, dest, data.get('name'))
        return project_move.plan(project, dest, data.get('name'))
    except project_move.MoveError as exc:
        raise AdminError(exc.status, exc.message, **exc.extra) from None


# --- timings (App Admin) --------------------------------------------------------------------------

TIMING_LIMITS = {'cve_sync_minutes': (5, 1440), 'hygiene_hour_utc': (0, 23), 'ct_watch_minutes': (5, 1440),
                 'discovery_timeout_hours': (1, 48), 'nuclei_timeout_hours': (1, 24)}


TIMING_SWITCHES = ('ct_fallback_source',)  # on or off: a lookup crt.sh cannot answer asks Cert Spotter (cveFeed.ctmonitor)


# --- review policies (issue 1159): plain text appended to the AI finding stages' prompts, per organization and per project. A person writes
# them here; an agent is refused. The server's own policy is in Settings > AI reviewer (settings_api).

def _policy_writer(request):
    """Refuses a policy change from an agent or an API token, whatever the text: the change is a person's."""
    if getattr(request, 'api_token', None) or getattr(request, 'via_agent', False):
        raise AdminError(403, 'a review policy is written by a person, in Administration in the web interface; an agent may not change it')


def _policy_text(data):
    from cveFeed import review_policy
    if 'text' not in data:
        raise AdminError(400, 'text is the review policy (plain text, empty to clear it)')
    try:
        return review_policy.validate(data['text'])
    except ValueError as exc:
        raise AdminError(400, str(exc))


def _policy_out(text, layer):
    from cveFeed import review_policy
    from cvengine import ai_prompts
    return {'layer': layer, 'text': text or '', 'hash': review_policy.text_hash(text or ''), 'length': len(text or ''), 'max': ai_prompts.POLICY_MAX}


def _stored_policy(**scope):
    from cveFeed.models import ReviewPolicy
    return ReviewPolicy.objects.filter(**scope).values_list('text', flat=True).first() or ''


def org_review_policy_get(request, actor, org_id):
    org = _need_org(actor, org_id)
    return _policy_out(_stored_policy(org=org), 'organization')


def org_review_policy_set(request, actor, org_id):
    """Save this organization's review policy (body {text}). Only an organization administrator or an App Admin, and only a person."""
    from cveFeed import review_policy
    org = _need_org(actor, org_id)
    _policy_writer(request)
    text = _policy_text(_body(request))
    previous = review_policy.text_hash(_stored_policy(org=org))
    review_policy.set_organization(org, text, actor)
    audit(actor, 'org.review_policy', org.name, org=org, layer='organization', policy_hash=review_policy.text_hash(text), previous_hash=previous,
          length=len(text))
    return _policy_out(text, 'organization')


def _need_project(actor, project_id):
    """The project if the actor may administer it (an App Admin, or an administrator of its organization or of the project). A missing project
    and one the actor may not administer give the same answer."""
    project = Project.objects.filter(pk=project_id).first() if str(project_id).isdigit() else None
    if project is None or (not actor.is_superuser and roles.effective_role(actor, project) != roles.ADMIN):
        raise AdminError(404, 'project not found')
    return project


def project_review_policy_get(request, actor, project_id):
    project = _need_project(actor, project_id)
    return _policy_out(_stored_policy(project=project), 'project')


def project_review_policy_set(request, actor, project_id):
    """Save this project's review policy (body {text}). Only a person who administers the project."""
    from cveFeed import review_policy
    project = _need_project(actor, project_id)
    _policy_writer(request)
    text = _policy_text(_body(request))
    previous = review_policy.text_hash(_stored_policy(project=project))
    review_policy.set_project(project, text, actor)
    audit(actor, 'project.review_policy', project.name, org=project.org, layer='project', policy_hash=review_policy.text_hash(text),
          previous_hash=previous, length=len(text))
    return _policy_out(text, 'project')


def timings_get(request, actor):
    t = SystemTimings.current()
    from cveFeed import ctmonitor
    from cveFeed import ct_health
    from cveFeed import license_safe
    try:
        ct_line = ct_health.summary()['line']  # how the watch is doing: two small reads of the daily rollup
    except Exception:  # noqa: BLE001 - the timings page must open whatever the rollup says
        ct_line = ''
    return {**{k: getattr(t, k) for k in TIMING_LIMITS}, **{k: bool(getattr(t, k)) for k in TIMING_SWITCHES}, 'limits': TIMING_LIMITS,
            'ct_fallback_forced_off': not ctmonitor.fallback_enabled() and bool(t.ct_fallback_source), 'ct_watch_status': ct_line,
            'hosted_license_safe': license_safe.enabled()}


def apply_timings(t):
    """Push the schedule-related timings into celery beat. Each task is saved, not bulk-updated: beat reloads its schedule only when
    ``PeriodicTasks.last_update`` moves, which a ``QuerySet.update`` never does (a value whose schedule row already exists would be ignored)."""
    from django_celery_beat.models import CrontabSchedule, IntervalSchedule, PeriodicTask
    interval, _ = IntervalSchedule.objects.get_or_create(every=t.cve_sync_minutes, period='minutes')
    crontab, _ = CrontabSchedule.objects.get_or_create(minute='17', hour=str(t.hygiene_hour_utc), day_of_week='*',
                                                       day_of_month='*', month_of_year='*')
    ct_interval, _ = IntervalSchedule.objects.get_or_create(every=t.ct_watch_minutes, period='minutes')
    for name, field, schedule in (('cvengine-cve-sync', 'interval', interval), ('cvengine-hygiene-daily', 'crontab', crontab),
                                  ('cvengine-ct-watch', 'interval', ct_interval)):
        for task in PeriodicTask.objects.filter(name=name):
            if getattr(task, f'{field}_id') != schedule.pk:
                setattr(task, field, schedule)
                task.save()


def timings_put(request, actor):
    if not actor.is_superuser:
        raise AdminError(403, 'only an App Admin can change timings')
    data = _body(request)
    t = SystemTimings.objects.first() or SystemTimings()
    for key, (low, high) in TIMING_LIMITS.items():
        if key in data:
            try:
                value = int(data[key])
            except (TypeError, ValueError):
                raise AdminError(400, f'{key} must be a number')
            if not low <= value <= high:
                raise AdminError(400, f'{key} must be between {low} and {high}')
            setattr(t, key, value)
    for key in TIMING_SWITCHES:
        if key in data:
            if not isinstance(data[key], bool):
                raise AdminError(400, f'{key} must be true or false')
            setattr(t, key, data[key])
    t.save()
    apply_timings(t)
    audit(actor, 'timings.update', '', **{k: getattr(t, k) for k in (*TIMING_LIMITS, *TIMING_SWITCHES)})
    return timings_get(request, actor)


def audit_list(request, actor):
    qs = AuditLog.objects.all() if actor.is_superuser else AuditLog.objects.filter(org_id__in=roles.managed_org_ids(actor))
    return {'results': [{'id': a.id, 'actor': a.actor_name, 'action': a.action, 'target': a.target, 'detail': a.detail,
                         'at': a.created_at.isoformat()} for a in qs[:200]]}


def api_calls_list(request, actor):
    """The REST call log (``agentapi.api_log``), newest first, at most 200 rows: App Admins only, because a key's calls span organizations.
    ``?token=<id>`` narrows it to one key and ``?refused=1`` to refused requests (status 400 and above, 403, 404 and 429 among them)."""
    from cveFeed.models import ApiCall
    from agentapi import api_log, token_limit
    if not actor.is_superuser:
        raise AdminError(403, 'App Admins only: the REST call log spans every organization')
    qs = ApiCall.objects.all()
    token = request.GET.get('token', '').strip()
    if token:
        if not token.isdecimal() or len(token) > 18:
            raise AdminError(400, 'token must be a key id')
        qs = qs.filter(token_id=int(token))
    if request.GET.get('refused') == '1':
        qs = qs.filter(status__gte=400)
    window, seconds, daily = token_limit.limits()
    return {'results': [{'id': c.id, 'at': c.at.isoformat(), 'token_id': c.token_id, 'token_name': c.token_name, 'username': c.username,
                         'method': c.method, 'path': c.path, 'status': c.status, 'duration_ms': c.duration_ms}
                        for c in qs.order_by('-at', '-id')[:200]],
            'retention_days': api_log.retention_days(),
            'read_limit': {'window_limit': window, 'window_seconds': seconds, 'daily_limit': daily}}


def _safe_activity_text(value):
    """Keep a useful short line while suppressing common credential shapes in older activity."""
    value = str(value or '')[:500]
    value = re.sub(r'(?i)\bBearer\s+[A-Za-z0-9._~+/-]+', 'Bearer [redacted]', value)
    value = re.sub(r'(?i)\b(authorization|api[_-]?key|token|password|secret)\b\s*[:=]\s*[^\s,;]+',
                   r'\1=[redacted]', value)
    value = re.sub(r'(?i)\bsk-ant-[A-Za-z0-9_-]+', '[redacted]', value)
    return value


def activity_list(request, actor):
    """A bounded page of retained activity. Org admins see only their organizations; raw detail is never returned."""
    from django.db.models import Q
    from django.utils.dateparse import parse_datetime
    from cveFeed.models import AgentActivity

    params = request.GET
    try:
        page = int(params.get('page', 1))
        page_size = int(params.get('page_size', 100))
    except (TypeError, ValueError):
        raise AdminError(400, 'page and page_size must be integers')
    if page < 1 or not 1 <= page_size <= 200:
        raise AdminError(400, 'page must be positive and page_size must be from 1 to 200')
    qs = AgentActivity.objects.select_related('project')
    if not actor.is_superuser:
        qs = qs.filter(project__org_id__in=roles.managed_org_ids(actor))
    project = params.get('project', '').strip()
    if project:
        qs = qs.filter(project__slug=project)
    kind = params.get('kind', '').strip()
    if kind:
        if kind not in AgentActivity.KINDS:
            raise AdminError(400, 'unknown activity kind')
        qs = qs.filter(kind=kind)
    if params.get('errors') == '1':
        qs = qs.filter(status='failed')
    stage = params.get('stage', '').strip()[:64]
    if stage:
        qs = qs.filter(detail__stage=stage)
    for key in ('job_id', 'finding_id'):
        value = params.get(key, '').strip()
        if value:
            if not value.isdecimal():
                raise AdminError(400, f'{key} must be a positive integer')
            qs = qs.filter(**{f'detail__{key}': int(value)})
    query = params.get('q', '').strip()[:100]
    if query:
        qs = qs.filter(Q(message__icontains=query) | Q(cve_id__icontains=query))
    for key, op in (('from', 'gte'), ('to', 'lte')):
        value = params.get(key, '').strip()
        if value:
            try:
                when = parse_datetime(value)
            except ValueError:  # well formed but impossible, e.g. month 13
                when = None
            if when is None or timezone.is_naive(when):
                raise AdminError(400, f'{key} must be an ISO timestamp with timezone')
            qs = qs.filter(**{f'created_at__{op}': when})
    count = qs.count()
    start = (page - 1) * page_size
    rows = []
    diagnostic_fields = ('id', 'time', 'stage', 'category', 'failure_code', 'finding_kind',
                         'provider', 'model', 'http_status', 'stop_reason',
                         'output_length', 'attempt_id', 'job_id', 'finding_id', 'stack', 'outcome', 'action')
    for item in qs.order_by('-id')[start:start + page_size]:
        raw_diagnostic = (item.detail or {}).get('diagnostic')
        diagnostic = ({key: _safe_activity_text(value) for key in diagnostic_fields
                       if (value := raw_diagnostic.get(key)) is not None}
                      if isinstance(raw_diagnostic, dict) else None)
        rows.append({'id': item.pk, 'at': item.created_at.isoformat(), 'status': item.status,
                     'kind': item.kind, 'project': item.project.slug if item.project else None,
                     'message': _safe_activity_text(item.message), 'diagnostic': diagnostic})
    return {'count': count, 'page': page, 'page_size': page_size, 'results': rows}


# django-celery-beat's scheduler writes a task's last_run_at to the database only every three minutes (its sync interval), so a task that
# runs every minute shows a last run up to three minutes old while it is dispatching on time: a schedule is late only past that and a margin.
BEAT_FLUSH_SECONDS = 300
BEAT_SILENT_SECONDS = 120


WORKERS = {'discovery_worker': 'discovery_queue', 'cve_feed_worker': 'cve_feed_queue',
           'validation_priority_worker': 'validation_priority_queue', 'classic_worker': 'api_queue'}  # the layout of celery-entrypoint.sh
WORKER_PROBE_KEY = 'cvengine:admin:worker-probe'
WORKER_PROBE_SECONDS = 30  # the workers' answer is served this long without asking again (and older ones at once, refreshed behind the request)


WORKER_PING_SECONDS = 10  # one ping waits this long for a busy worker (it was 5: a worker under load missed it and was reported as missing)
WORKER_PING_TRIES = 3  # a worker that did not answer is asked again, up to this many pings in all, spaced WORKER_PING_GAP apart (about 30 seconds)
WORKER_PING_GAP = 10
WORKER_MISS_KEY = 'cvengine:admin:worker-miss'
WORKER_MISS_EVALUATIONS = 2  # a worker is reported missing only when it was missing in this many probes in a row (about two minutes: one probe is about a minute)


def _pause(seconds):
    time.sleep(seconds)


def _ask_workers(app, quick):
    inspector = app.control.inspect(timeout=WORKER_PING_SECONDS, limit=len(WORKERS) if quick else None)
    return {name: [q.get('name') for q in qs or []] for name, qs in (inspector.active_queues() or {}).items()}


def _absent(queues):
    """The required workers (``WORKERS``) none of whose replies names their queue."""
    def has(prefix, queue):
        return any(prefix in str(name).split('@') and queue in (qs or []) for name, qs in queues.items())
    return [prefix for prefix, queue in WORKERS.items() if not has(prefix, queue)]


def _confirm_misses(missing):
    """Count, per required worker, the probes in a row that found it missing, and return ``(counts, confirmed)``: ``confirmed`` are the workers missing in
    ``WORKER_MISS_EVALUATIONS`` probes in a row. A worker that answered resets its count, so one busy moment is never a problem."""
    from django.core.cache import cache
    try:
        held = cache.get(WORKER_MISS_KEY) or {}
    except Exception:  # noqa: BLE001
        held = {}
    counts = {w: int(held.get(w, 0)) + 1 for w in missing}
    try:
        cache.set(WORKER_MISS_KEY, counts, 900)
    except Exception:  # noqa: BLE001
        pass
    return counts, [w for w, n in counts.items() if n >= WORKER_MISS_EVALUATIONS]


def _inspect_workers(app, quick=False):
    """What the workers say, as plain counts and names (task arguments never leave the worker): ``{'queues': {worker: [queue names]}, 'active': {worker:
    running tasks}, 'active_warning': text, 'pings': how many pings were sent, 'seconds': how long they took, 'confirmed': [workers missing in
    ``WORKER_MISS_EVALUATIONS`` probes in a row]}``. A busy worker can miss one ping, so a required worker that did not answer is asked again (up to
    ``WORKER_PING_TRIES`` pings over about 30 seconds, ``WORKER_PING_SECONDS`` each) and what any ping heard is kept; only the probes that still find
    it missing, twice in a row (``_confirm_misses``), make it a problem. ``cveFeed.probe_cache`` keeps all of this off the request path; the one request
    with nothing held (``quick``) sends one ping and confirms nothing."""
    started = time.time()
    queues = _ask_workers(app, quick)
    pings = 1
    while not quick and pings < WORKER_PING_TRIES and _absent(queues):
        _pause(WORKER_PING_GAP)
        for name, qs in _ask_workers(app, False).items():
            queues[name] = sorted(set(queues.get(name) or []) | set(qs))
        pings += 1
    active, warning = {}, ''
    if queues:
        try:
            active = {name: len(tasks or []) for name, tasks in (app.control.inspect(timeout=WORKER_PING_SECONDS, destination=list(queues)).active() or {}).items()}
        except Exception:  # queue routing remains observable even if the active-task query times out
            warning = ' Active-task inspection did not respond.'
    confirmed = [] if quick else _confirm_misses(_absent(queues))[1]
    return {'queues': queues, 'active': active, 'active_warning': warning, 'pings': pings, 'seconds': int(time.time() - started), 'confirmed': confirmed}


def scheduler_health(request, actor):
    """Bounded, read-only scheduler and worker snapshot for the App Admin.

    Beat's database timestamp proves dispatch, not execution or process liveness. Worker
    inspection has a short timeout and returns counts only; task arguments never leave
    the worker or appear in this response.
    """
    if not actor.is_superuser:
        raise AdminError(403, 'App Admin only')
    from datetime import datetime, timedelta, timezone as dt_timezone
    from django_celery_beat.models import PeriodicTask
    from cveFeed.models import (AutomaticValidation, DeferredRetest, OnDemandValidation, AgentActivity,
                                ArchiveRediscovery, InactiveArchiveReview, HostAssessment, HostState)
    from cvengine.celery import app
    from startScan.models import ScanHistory

    now = timezone.now()
    schedules = []
    for task in PeriodicTask.objects.filter(enabled=True).select_related('interval').order_by('name')[:100]:
        next_due = None
        if task.interval_id and task.last_run_at:
            interval = task.interval
            seconds = (interval.every * {'days': 86400, 'hours': 3600, 'minutes': 60,
                                         'seconds': 1, 'microseconds': 0.000001}.get(interval.period, 0))
            if seconds:
                next_due = task.last_run_at + timedelta(seconds=seconds)
        overdue = bool(next_due and next_due < now - timedelta(seconds=BEAT_FLUSH_SECONDS))
        schedules.append({'name': task.name, 'task': task.task, 'queue': task.queue or 'default',
                          'last_dispatch': task.last_run_at.isoformat() if task.last_run_at else None,
                          'next_due': next_due.isoformat() if next_due else None,
                          'next_due_state': 'past_due_unconfirmed' if overdue else ('estimated' if next_due else 'unknown'),
                          'dispatch_count': task.total_run_count,
                          'next_due_note': None if next_due else 'unknown for this schedule'})
    expected = WORKERS
    worker_state = 'unknown'
    worker_note = 'No worker replied to the inspection within 5 seconds (all busy, or none running).'
    workers = []
    workers_checked = None
    try:
        probe, workers_checked = probe_cache.cached_probe(WORKER_PROBE_KEY, lambda: _inspect_workers(app), fresh=WORKER_PROBE_SECONDS,
                                                              first=lambda: _inspect_workers(app, quick=True))
        queues, active, active_warning = probe['queues'], probe['active'], probe['active_warning']
        confirmed = set(probe.get('confirmed') or [])

        def is_worker_name(name, prefix):
            # Celery deployments use both worker@host and celery@worker hostnames.
            return prefix in str(name).split('@')
        for prefix, queue in expected.items():
            names = [name for name in queues if is_worker_name(name, prefix)]
            consuming = (any(queue in (queues.get(name) or []) for name in names) if names else None)
            workers.append({'worker': prefix, 'queue': queue, 'responding': bool(names), 'consuming': consuming,
                            'reply': 'consuming' if consuming else ('replied_without_queue' if names else 'no_reply_within_5s'),
                            'active': sum(active.get(name) or 0 for name in names) if active and names else None})
        missing = [row['worker'] for row in workers if row['consuming'] is not True]
        unconfirmed = [w for w in missing if w not in confirmed]
        missing = [w for w in missing if w in confirmed]  # one missed ping is not a missing consumer: only a worker missing probe after probe is
        silent = [row['worker'] for row in workers if row['reply'] == 'no_reply_within_5s' and row['worker'] in missing]
        without_queue = [row['worker'] for row in workers if row['reply'] == 'replied_without_queue' and row['worker'] in missing]
        worker_state = 'degraded' if missing else 'responding'
        pings = probe.get('pings', 1)
        tried = (f" Tried: no reply to {pings} ping{'s' if pings != 1 else ''} over {probe.get('seconds', 0)} s ({WORKER_PING_SECONDS} s each), "
                 f"in {WORKER_MISS_EVALUATIONS} checks in a row, and no consumer on the queue.")
        detail = ''.join([f" No reply from: {', '.join(silent)}." if silent else '',
                          f" Replied without its queue: {', '.join(without_queue)}." if without_queue else '', tried])
        if missing and not queues:  # nothing replied at all, probe after probe
            worker_state, worker_note = 'unknown', 'No worker replied to the inspection (all busy, or none running).' + tried + active_warning
        elif missing:
            worker_note = 'Missing or unconfirmed required queue consumers: ' + ', '.join(missing) + '.' + detail + active_warning
        else:
            worker_note = ('Required queue names were reported by workers; this does not prove scheduled tasks executed.'
                           + (f" {', '.join(unconfirmed)} did not answer the last check; confirming before this is a problem." if unconfirmed else '')
                           + active_warning)
    except Exception as exc:  # noqa: BLE001 - expose a safe category, never raw broker addresses or credentials
        worker_note = ('Worker inspection failed (broker connection).' if isinstance(exc, (ConnectionError, OSError))
                       else 'Worker inspection failed (internal error).')

    jobs = {}
    for label, model in (('manual_validation', OnDemandValidation), ('automatic_validation', AutomaticValidation),
                         ('deferred_retest', DeferredRetest)):
        qs = model.objects.filter(status__in=['pending', 'dispatching', 'queued', 'running'])
        oldest = qs.order_by('created_at').values_list('created_at', flat=True).first()
        jobs[label] = {'pending': qs.count(), 'oldest': oldest.isoformat() if oldest else None}
    jobs['scans'] = {'pending': ScanHistory.objects.filter(scan_status=-1).count(),
                     'running': ScanHistory.objects.filter(scan_status=1).count()}
    host_jobs = HostAssessment.objects.filter(status__in=('queued', 'running'))
    oldest_host = host_jobs.order_by('created_at').values_list('created_at', flat=True).first()
    jobs['host_assessment'] = {'pending': host_jobs.count(), 'oldest': oldest_host.isoformat() if oldest_host else None}
    activity = {'running': None, 'done': None, 'failed': None}
    for row in AgentActivity.objects.order_by('-id').values('created_at', 'kind', 'status')[:1000]:
        if row['status'] in activity and activity[row['status']] is None:
            activity[row['status']] = {'at': row['created_at'].isoformat(), 'stage': row['kind']}
    from cveFeed.scan_control import pause_requested
    latest_archive = ArchiveRediscovery.objects.order_by('-id').first()
    archive = {'archived_hosts': HostState.objects.filter(archived_at__isnull=False).count(),
               'run_id': latest_archive.pk if latest_archive else None,
               'status': latest_archive.status if latest_archive else 'never_run',
               'checked': latest_archive.checked if latest_archive else 0,
               'total_at_start': latest_archive.total if latest_archive else 0,
               'reactivated': latest_archive.reactivated if latest_archive else 0,
               'deferred': latest_archive.deferred if latest_archive else 0,
               'errors': latest_archive.errors if latest_archive else 0,
               'cursor': latest_archive.cursor_hoststate_id if latest_archive else 0,
               'finished_at': latest_archive.finished_at.isoformat() if latest_archive and latest_archive.finished_at else None}
    latest_inactive = InactiveArchiveReview.objects.order_by('-id').first()
    inactive = {'retired_unarchived': HostState.objects.filter(retired_at__isnull=False,
                         archived_at__isnull=True).count(),
                'run_id': latest_inactive.pk if latest_inactive else None,
                'status': latest_inactive.status if latest_inactive else 'never_run',
                'checked': latest_inactive.checked if latest_inactive else 0,
                'archived': latest_inactive.archived if latest_inactive else 0,
                'reactivated': latest_inactive.reactivated if latest_inactive else 0,
                'deferred': latest_inactive.deferred if latest_inactive else 0,
                'errors': latest_inactive.errors if latest_inactive else 0,
                'cursor': latest_inactive.cursor_hoststate_id if latest_inactive else 0}
    from cveFeed.scan_control import beat_heartbeat
    ticked = beat_heartbeat()
    age = int(now.timestamp() - ticked) if ticked else None
    # beat writes its heartbeat every few seconds: silent for two minutes means it is not running (the schedule rows' last_run_at lags
    # by minutes even when it is); no heartbeat at all means beat predates it or Redis cannot be read, which proves nothing
    beat = {'state': 'unknown' if age is None else ('running' if age <= BEAT_SILENT_SECONDS else 'silent'), 'seconds_since_tick': age}
    return {'at': now.isoformat(), 'workers_state': worker_state, 'worker_note': worker_note, 'workers': workers,
            'workers_checked_at': datetime.fromtimestamp(workers_checked, tz=dt_timezone.utc).isoformat() if workers_checked else None, 'beat': beat,
            'scanning_paused': pause_requested(), 'archive_rediscovery': archive,
            'inactive_archive_review': inactive,
            'scheduler_process': 'unknown', 'scheduler_note': 'Last dispatch comes from Beat; this web request cannot inspect its process.',
            'schedules': schedules, 'jobs': jobs, 'last_activity': activity, 'activity_window': 1000}


def scan_control_get(request, actor):
    if not actor.is_superuser:
        raise AdminError(403, 'App Admin only')
    from cveFeed.models import ScanControl
    from startScan.models import ScanHistory
    from cvengine.celery import app

    row = ScanControl.current()
    active = None
    if row.paused:
        try:
            replies = app.control.inspect(timeout=2).active()
            if isinstance(replies, dict) and replies:
                active = sum(len(tasks) for tasks in replies.values() if isinstance(tasks, list))
        except Exception:
            pass
    return {'paused': row.paused, 'state': ('error' if row.last_error else
            'stopping' if row.paused and active is not None and active > 0 else
            'paused' if row.paused and active == 0 else
            'pause_requested' if row.paused else 'running'),
            'active_worker_tasks': active, 'tracked_running_scans': ScanHistory.objects.filter(scan_status=1).count(),
            'reason': row.reason, 'actor': row.actor, 'changed_at': row.changed_at.isoformat(),
            'last_error': row.last_error,
            'note': 'Worker inspection is unavailable; active process shutdown is unconfirmed.' if row.paused and active is None else
                    'Stopped scans remain stopped; queued jobs resume when scanning resumes.'}


def watchdog_get(request, actor):
    """The outer watchdog for the Watchdog panel of the Scanners page (App Admin only): each rule's state in words, the last 20 actions and what it changed (cveFeed.watchdog.view)."""
    if not actor.is_superuser:
        raise AdminError(403, 'App Admin only')
    from cveFeed import watchdog
    return watchdog.view()


def watchdog_set(request, actor):
    """Switch the watchdog (``{"enabled": bool}``, the Watchdog instance setting) or one rule (``{"rule": "R1", "enabled": bool}``) on or off."""
    if not actor.is_superuser:
        raise AdminError(403, 'App Admin only')
    from cveFeed import watchdog
    body = _body(request)
    if not isinstance(body.get('enabled'), bool):
        raise AdminError(400, 'enabled must be true or false')
    rule = body.get('rule')
    if rule is not None and (not isinstance(rule, str) or rule not in watchdog.BY_CODE):
        raise AdminError(400, 'unknown rule')
    watchdog.set_enabled(rule, body['enabled'], actor)
    return watchdog.view()


def scan_control_set(request, actor):
    if not actor.is_superuser:
        raise AdminError(403, 'App Admin only')
    from cveFeed.models import ScanControl
    from cveFeed.scan_control import abort_running_scans, updater_idle

    body = _body(request)
    action = body.get('action')
    if action not in ('pause', 'resume') or body.get('confirm') != {'pause': 'Pause all scanning', 'resume': 'Resume scanning'}.get(action):
        raise AdminError(400, 'confirm the exact global scanning action')
    if action == 'resume':
        from cveFeed import updater
        if updater.update_in_progress():  # the host script's own lock is outside this container; its phase file is what we can see
            raise AdminError(409, 'An update is running; scanning cannot resume until it finishes')
        try:
            with updater_idle(), transaction.atomic():
                row = ScanControl.current()
                row = ScanControl.objects.select_for_update().get(pk=row.pk)
                if row.paused:
                    row.paused, row.paused_by_update, row.reason, row.actor, row.changed_at, row.last_error = \
                        False, False, '', actor.username, timezone.now(), ''
                    from cveFeed import scan_control
                    row.save(update_fields=['paused', 'paused_by_update', 'reason', 'actor', 'changed_at', 'last_error',
                                            *scan_control.close_update_window(row, row.changed_at)])  # a failed update's open window ends with the pause
                    audit(actor, 'scanning.resume', 'all projects')
        except (OSError, RuntimeError) as exc:
            raise AdminError(409, 'An update is running or its lock is unavailable; scanning cannot resume yet') from exc
    else:
        with transaction.atomic():
            row = ScanControl.current()
            row = ScanControl.objects.select_for_update().get(pk=row.pk)
            if not row.paused or row.paused_by_update:  # an operator's pause is theirs to lift, never the update's
                row.paused, row.paused_by_update, row.reason, row.actor, row.changed_at, row.last_error = \
                    True, False, 'Paused by App Admin', actor.username, timezone.now(), ''
                row.save(update_fields=['paused', 'paused_by_update', 'reason', 'actor', 'changed_at', 'last_error'])
                audit(actor, 'scanning.pause', 'all projects')
            elif row.last_error:
                row.last_error = ''
                row.save(update_fields=['last_error'])
        try:
            abort_running_scans(actor)
        except Exception:
            ScanControl.objects.filter(pk=1).update(last_error='Some active scans could not be stopped; inspect worker activity.')
    return scan_control_get(request, actor)


# --- routing --------------------------------------------------------------------------------------

ROUTES = [
    ('GET', r'users', users_list), ('POST', r'users', users_create),
    ('PATCH', r'users/(?P<user_id>\d+)', users_update), ('DELETE', r'users/(?P<user_id>\d+)', users_delete),
    ('PUT', r'users/(?P<user_id>\d+)/bug-bounty', users_bug_bounty),
    ('POST', r'users/(?P<user_id>\d+)/reset-password', users_reset_password),
    ('POST', r'users/(?P<user_id>\d+)/resend-invite', users_resend_invite),
    ('POST', r'users/(?P<user_id>\d+)/reset-mfa', users_reset_mfa),
    ('POST', r'memberships', memberships_set),
    ('DELETE', r'memberships/(?P<scope>org|project)/(?P<membership_id>\d+)', memberships_delete),
    ('GET', r'orgs', orgs_list), ('POST', r'orgs', orgs_create),
    ('PATCH', r'orgs/(?P<org_id>\d+)', orgs_update), ('DELETE', r'orgs/(?P<org_id>\d+)', orgs_delete),
    ('GET', r'orgs/(?P<org_id>\d+)/api-keys', org_api_credentials_list),
    ('PUT', r'orgs/(?P<org_id>\d+)/api-keys/(?P<service>[-\w]+)', org_api_credential_set),
    ('DELETE', r'orgs/(?P<org_id>\d+)/api-keys/(?P<service>[-\w]+)', org_api_credential_delete),
    ('GET', r'orgs/(?P<org_id>\d+)/excluded-addresses', org_excluded_addresses_list),
    ('POST', r'orgs/(?P<org_id>\d+)/excluded-addresses', org_excluded_addresses_add),
    ('DELETE', r'orgs/(?P<org_id>\d+)/excluded-addresses/(?P<entry_id>\d+)', org_excluded_addresses_remove),
    ('GET', r'orgs/(?P<org_id>\d+)/review-policy', org_review_policy_get), ('PUT', r'orgs/(?P<org_id>\d+)/review-policy', org_review_policy_set),
    ('GET', r'projects', projects_list), ('POST', r'projects', projects_create),
    ('GET', r'projects/(?P<project_id>\d+)/review-policy', project_review_policy_get), ('PUT', r'projects/(?P<project_id>\d+)/review-policy', project_review_policy_set),
    ('DELETE', r'projects/(?P<project_id>\d+)', projects_delete),
    ('POST', r'projects/(?P<project_id>\d+)/move', projects_move),
    ('GET', r'timings', timings_get), ('PUT', r'timings', timings_put),
    ('GET', r'audit', audit_list),
    ('GET', r'api-calls', api_calls_list),
    ('GET', r'activity', activity_list),
    ('GET', r'health', scheduler_health),
    ('GET', r'scan-control', scan_control_get), ('POST', r'scan-control', scan_control_set),
    ('GET', r'watchdog', watchdog_get), ('POST', r'watchdog', watchdog_set),
    ('GET', r'openvas', lambda r, actor, **k: openvas_admin.admin_get(r, actor)), ('PUT', r'openvas', lambda r, actor, **k: openvas_admin.admin_put(r, actor)),
]
COMPILED = [(m, re.compile(f'^{p}/?$'), fn) for m, p, fn in ROUTES]


def dispatch(request, path):
    actor = request.user
    if not (actor.is_authenticated and roles.is_admin_anywhere(actor)):
        return JsonResponse({'error': 'administrators only'}, status=403)
    path, methods = path.strip('/'), []
    for method, regex, fn in COMPILED:
        match = regex.match(path)
        if not match:
            continue
        methods.append(method)
        if method != request.method:
            continue
        try:
            result = fn(request, actor, **match.groupdict())
        except AdminError as exc:
            return JsonResponse({'error': exc.message, **getattr(exc, 'extra', {})}, status=exc.status)
        data, status = result if isinstance(result, tuple) else (result, 200)
        return JsonResponse(data, status=status)
    return JsonResponse({'error': 'method not allowed' if methods else 'not found'}, status=405 if methods else 404)
