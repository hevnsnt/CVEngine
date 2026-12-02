"""Database sessions that do not store the session key.

Django's database backend keeps the cookie value itself as the row's primary key, so a copy of the ``django_session`` table (a backup, a
read-only SQL injection) is a list of working logins. Here the row is keyed by a keyed hash of the cookie value (HMAC with the Django
secret, 160 bits), so the table identifies sessions without being able to impersonate them. The cookie, its lifetime and everything the
application does with ``request.session`` are unchanged.

Settings save the session on every request (``SESSION_SAVE_EVERY_REQUEST``, so the 12 hour lifetime runs from the last request). A request
that changed nothing in the session only moves its expiry: it never writes back the values it read when it started. A page's poll that was
still running when the person moved on (a slow count, a request the browser abandoned) would otherwise put back the old project or
organization choice over the one the next page has just saved."""
import hashlib
import hmac
import logging

from django.conf import settings
from django.contrib.sessions.backends import db
from django.contrib.sessions.backends.base import UpdateError
from django.db import router, transaction
from django.core.exceptions import SuspiciousOperation
from django.utils import timezone

logger = logging.getLogger(__name__)


def db_key(session_key):
    """The value stored in ``django_session.session_key`` for a cookie value (40 hex characters; a cookie value is 32 characters)."""
    return hmac.new(settings.SECRET_KEY.encode(), b'cvengine/session/v1:' + session_key.encode(), hashlib.sha256).hexdigest()[:40]


class SessionStore(db.SessionStore):
    def _get_session_from_db(self):
        try:
            return self.model.objects.get(session_key=db_key(self.session_key), expire_date__gt=timezone.now())
        except (self.model.DoesNotExist, SuspiciousOperation) as exc:
            if isinstance(exc, SuspiciousOperation):
                logging.getLogger('django.security.%s' % exc.__class__.__name__).warning(str(exc))
            self._session_key = None

    def exists(self, session_key):
        return self.model.objects.filter(session_key=db_key(session_key)).exists()

    def create_model_instance(self, data):
        return self.model(session_key=db_key(self._get_or_create_session_key()), session_data=self.encode(data),
                          expire_date=self.get_expiry_date())

    def delete(self, session_key=None):
        session_key = session_key or self.session_key
        if session_key is None:
            return
        self.model.objects.filter(session_key=db_key(session_key)).delete()

    def save(self, must_create=False):
        if must_create or self.modified or self.session_key is None or getattr(self, '_session_cache', None) is None:
            return super().save(must_create=must_create)
        using = router.db_for_write(self.model, instance=None)
        with transaction.atomic(using=using):  # the same statements as a full save: one UPDATE in its own savepoint
            moved = self.model.objects.using(using).filter(session_key=db_key(self.session_key)).update(expire_date=self.get_expiry_date())
        if not moved:
            raise UpdateError  # the session ended meanwhile (signed out, flushed): the same answer as Django's forced update of a missing row
