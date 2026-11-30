"""Link, unlink or list a user's single sign-on accounts (tenancy.oidc, docs/OIDC.md).

An administrator links a provider account to a user when the emails differ or email matching is off:

    docker compose exec -T web python3 manage.py oidc_link USERNAME --subject SUB
    docker compose exec -T web python3 manage.py oidc_link USERNAME --unlink --subject SUB
    docker compose exec -T web python3 manage.py oidc_link USERNAME --list

The subject is the provider's ``sub`` claim for that person: the audit log's account.oidc_refused row of their refused sign-in records it
with the email. The issuer is CVENGINE_OIDC_ISSUER unless ``--issuer`` names another. Each change is audited.
"""
from django.contrib.auth.models import User
from django.core.management.base import BaseCommand, CommandError
from django.db import IntegrityError, transaction

from dashboard.models import OidcIdentity
from tenancy import audit, oidc


class Command(BaseCommand):
    help = 'Link, unlink or list the single sign-on (OpenID Connect) accounts of a user.'

    def add_arguments(self, parser):
        parser.add_argument('username')
        parser.add_argument('--subject', default='', help="the provider's sub claim for this person")
        parser.add_argument('--issuer', default='', help='the provider issuer URL (default: CVENGINE_OIDC_ISSUER)')
        parser.add_argument('--unlink', action='store_true', help='remove the link instead of adding it')
        parser.add_argument('--list', action='store_true', help="print the user's links")

    def handle(self, *args, **opts):
        user = User.objects.filter(username=opts['username']).first()
        if user is None:
            raise CommandError(f"no user named {opts['username']!r}")
        if opts['list']:
            for row in OidcIdentity.objects.filter(user=user).order_by('id'):
                self.stdout.write(f'{row.issuer}\t{row.subject}\t{row.email}\t{row.last_login_at or "never"}')
            return
        issuer = (opts['issuer'] or oidc.issuer()).rstrip('/')
        subject = opts['subject'].strip()
        if not issuer or not subject:
            raise CommandError('give --subject, and --issuer when CVENGINE_OIDC_ISSUER is not set')
        if opts['unlink']:
            deleted, _ = OidcIdentity.objects.filter(user=user, issuer=issuer, subject=subject).delete()
            if not deleted:
                raise CommandError('no such link')
            audit.record_for_user(None, 'account.oidc_unlinked', user, issuer=issuer, via='admin')
            self.stdout.write(f'Unlinked {subject} from {user.username}.')
            return
        try:
            with transaction.atomic():
                OidcIdentity.objects.create(user=user, issuer=issuer, subject=subject)
        except IntegrityError:
            raise CommandError('that provider account is already linked to a user; unlink it first') from None
        audit.record_for_user(None, 'account.oidc_linked', user, issuer=issuer, via='admin')
        self.stdout.write(f'Linked {subject} to {user.username}.')
