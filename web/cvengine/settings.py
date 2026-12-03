import environ

env = environ.FileAwareEnv()

import mimetypes
import os
import re

from cvengine.init import first_run
from cvengine.utilities import CVEngineTaskFormatter

mimetypes.add_type("text/javascript", ".js", True)
mimetypes.add_type("text/css", ".css", True)

# !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
#       CVENGINE CONFIGURATIONS
# !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Take environment variables from .env file
environ.Env.read_env(os.path.join(BASE_DIR, os.pardir, '.env'))

# Root env vars
CVENGINE_HOME = env('CVENGINE_HOME', default='/usr/src/app')
CVENGINE_RESULTS = env('CVENGINE_RESULTS', default=f'{CVENGINE_HOME}/scan_results')
# The host's web/ folder where it is not the source folder: production runs the image's own copy of the source and mounts web/ at this path for the
# update channel's files and the Django secret (docker-compose.yml sets it and CVENGINE_HOME to /var/lib/cvengine/web). Empty: the source folder.
CVENGINE_HOST_DIR = env('CVENGINE_HOST_DIR', default='')

# Common env vars
DEBUG = env.bool('DEBUG', default=False)
# Production is served behind HTTPS. Cookies must not accompany a request to the HTTP redirect listener.
SESSION_COOKIE_SECURE = not DEBUG
SESSION_ENGINE = 'cvengine.hashed_sessions'  # the table stores a keyed hash of the cookie value, never the value
# A session ends after 12 hours without a request (Django's default was 14 days from sign-in, however long the browser sat idle). Each request
# that carries a session saves it again, so the 12 hours start over while the user is active.
SESSION_COOKIE_AGE = 12 * 60 * 60
SESSION_SAVE_EVERY_REQUEST = True
CSRF_COOKIE_SECURE = not DEBUG
# Start with a short HSTS lifetime. Operators can raise it after confirming
# their public TLS path; never preload or include sibling subdomains implicitly.
SECURE_HSTS_SECONDS = env.int('CVENGINE_HSTS_SECONDS', default=0 if DEBUG else 3600)
DOMAIN_NAME = env('DOMAIN_NAME', default='localhost:8000')
# A public address in front of this server that is not DOMAIN_NAME (a hosted server's shared host): Sentinel enrollments, email links, the MCP
# address and the API keys and Sentinels pages use it when set (cvengine.public_url).
CVENGINE_PUBLIC_API_URL = env('CVENGINE_PUBLIC_API_URL', default='')
SECRET_FILE = os.path.join(CVENGINE_HOME, 'secret')

# Globals
from urllib.parse import urlsplit

# Host headers are used when Django builds links. Trust only the configured site
# and loopback health checks; extra public aliases must be listed explicitly.
try:
    _site_host = urlsplit('//' + DOMAIN_NAME).hostname or ''
except ValueError:
    _site_host = ''
ALLOWED_HOSTS = list(dict.fromkeys(host for host in (
    _site_host, 'localhost', '127.0.0.1', '[::1]',
    *(item.strip() for item in env('CVENGINE_ALLOWED_HOSTS', default='').split(',')),
    # the built-in scanner and the AI reviewer containers reach this server by its compose service name; both are on by default, and the name is
    # left out only when both are switched off (agentapi.builtin_scanner, cveFeed.reviewer)
    *(['web'] if any(env(name, default='1').strip().lower() not in ('0', 'false', 'no', 'off')
                     for name in ('CVENGINE_BUILTIN_SCANNER', 'CVENGINE_REVIEWER')) else []),
) if host))
# Behind a TLS-terminating proxy Django sees plain http, while browsers send "Origin: https://<site>"; since Django 4
# that mismatch fails every POST with "CSRF verification failed". The shipped nginx overwrites X-Forwarded-Proto itself, so
# the app trusts it and the shipped setup works without any configuration. For any other public address (another
# hostname, a CDN, your own proxy) list the https origin(s), comma separated:
# CVENGINE_CSRF_TRUSTED_ORIGINS=https://scanner.example.com
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
CSRF_TRUSTED_ORIGINS = [o.strip() for o in env('CVENGINE_CSRF_TRUSTED_ORIGINS', default='').split(',') if o.strip()]
CSRF_FAILURE_VIEW = 'cvengine.csrf.csrf_failure'
SECRET_KEY = first_run(SECRET_FILE, BASE_DIR)

# cvENGINE version
# reads current version from a file called .version
VERSION_FILE = os.path.join(BASE_DIR, '.version')
if os.path.exists(VERSION_FILE):
    with open(VERSION_FILE, 'r') as f:
        _version = f.read().strip()
else:
    _version = 'unknown'

# removes v from _version if exists
if _version.startswith('v'):
    _version = _version[1:]

CVENGINE_CURRENT_VERSION = _version

# An optional name for a release ("camstork edition"), read from a file called .edition next to .version; empty when there is none. A
# release's notes carry it too: see the edition comment of its CHANGELOG section, which the release workflow puts in the release title.
EDITION_FILE = os.path.join(BASE_DIR, '.edition')
CVENGINE_EDITION = ''
if os.path.exists(EDITION_FILE):
    with open(EDITION_FILE, 'r') as f:
        _edition = f.read().strip()
    if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 .-]{0,39}', _edition):
        CVENGINE_EDITION = _edition

# Databases
# Two database roles (cvengine/db_roles.py, docs/CONFIGURATION.md "Database roles"). At run time web, celery and celery-beat connect as the least
# privilege app role (CVENGINE_DB_APP_USER, default cvengine_app, with CVENGINE_DB_APP_PASSWORD). The owner role (POSTGRES_USER) is used only by
# the migrations and the other commands in db_roles.OWNER_COMMANDS, by a process started with CVENGINE_DB_ROLE=owner, and as the fallback when
# no app password is set or the container's entrypoint found that the app role cannot log in yet. DATABASE_ROLE says which one this process uses.
from cvengine import db_roles as _db_roles
import sys as _sys
_DB_CREDENTIALS = _db_roles.resolve(os.environ, _sys.argv)
DATABASE_ROLE = _DB_CREDENTIALS['role']
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': env('POSTGRES_DB'),
        'USER': _DB_CREDENTIALS['user'] if DATABASE_ROLE == 'app' else env('POSTGRES_USER'),
        'PASSWORD': _DB_CREDENTIALS['password'] if DATABASE_ROLE == 'app' else env('POSTGRES_PASSWORD'),
        'HOST': env('POSTGRES_HOST'),
        'PORT': env('POSTGRES_PORT'),
        # No JIT. CVEngine's host queries are large (one row per host: window functions, a dozen correlated subqueries) and Postgres
        # overestimates their cost, so it compiled each one with LLVM before running it: a 0.1 s query took 2 s here and up to a minute
        # on a busy 3-core server, which is what made a 2,000-host project's dashboard slow to open. The queries themselves are cheap.
        # The web service gives every statement at most CVENGINE_WEB_STATEMENT_TIMEOUT_MS (docker-compose.yml: 30000; 0 = no limit, the default for the workers
        # and the watchdog, whose long statements are by design). Without it a slow search kept running in Postgres after the client gave up (review 2 F2).
        'OPTIONS': {'options': '-c jit=off' + (f' -c statement_timeout={env.int("CVENGINE_WEB_STATEMENT_TIMEOUT_MS", default=0)}'
                                              if env.int('CVENGINE_WEB_STATEMENT_TIMEOUT_MS', default=0) > 0 else '')},
        # A new connection costs 3.8 ms and a backend process on the database (a dozen Sentinels and a few browsers polling every few seconds opened and
        # closed one per request). The web container sets this to 60 (docker-compose.yml): its 2 x 8 threads then hold at most 16 connections. Left at 0 for the
        # Celery workers, whose gevent greenlets would each keep one.
        'CONN_MAX_AGE': env.int('CVENGINE_DB_CONN_MAX_AGE', default=0),
        'CONN_HEALTH_CHECKS': env.int('CVENGINE_DB_CONN_MAX_AGE', default=0) > 0,  # a ping before reuse; with 0 (workers, tests) it would only add a statement
        # 'OPTIONS':{
        #     'sslmode':'verify-full',
        #     'sslrootcert': os.path.join(BASE_DIR, 'ca-certificate.crt')
        # }
    }
}

# Application definition
INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'django.contrib.humanize',
    # Django 6.0 requires it for ArrayField (postgres.E005); it adds the Postgres field types and lookups only, no tables
    'django.contrib.postgres',
    'rest_framework',
    'dashboard.apps.DashboardConfig',
    'targetApp.apps.TargetappConfig',
    'scanEngine.apps.ScanengineConfig',
    'startScan.apps.StartscanConfig',
    'recon_note.apps.ReconNoteConfig',
    'cveFeed.apps.CveFeedConfig',
    'agentapi.apps.AgentapiConfig',
    'django_ace',
    'django_celery_beat',
    'mathfilters',
    'rolepermissions'
]
MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'cvengine.ip_allowlist.IpAllowlistMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'agentapi.auth.AgentTokenMiddleware',
    'cvengine.input_guard.InputGuardMiddleware',
    'login_required.middleware.LoginRequiredMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'tenancy.middleware.TenancyMiddleware',
    'tenancy.middleware.RetireClassicUiMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'cvengine.middleware.ContentSecurityPolicyMiddleware',
    'cvengine.middleware.HtmlRevalidateMiddleware',
    'cvengine.schema_guard.SchemaBehindMiddleware',
]
TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [(os.path.join(BASE_DIR, 'templates'))],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
                'cvengine.context_processors.version_context',
            ],
    },
}]
ROOT_URLCONF = 'cvengine.urls'
REST_FRAMEWORK = {  # no DRF view is left (the REST API is agentapi); only tenancy.drf's scoping backend remains
    'DEFAULT_FILTER_BACKENDS': (
        'tenancy.drf.ProjectScopeFilterBackend',
    ),
}
WSGI_APPLICATION = 'cvengine.wsgi.application'

# Password validation
# https://docs.djangoproject.com/en/2.2/ref/settings/#auth-password-validators
AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.' +
                'UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.' +
                'MinimumLengthValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.' +
                'CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.' +
                'NumericPasswordValidator',
    },
]


# Internationalization
# https://docs.djangoproject.com/en/2.2/topics/i18n/
LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True

MEDIA_URL = '/media/'
MEDIA_ROOT = '/usr/src/scan_results/'
FILE_UPLOAD_MAX_MEMORY_SIZE = 100000000
FILE_UPLOAD_PERMISSIONS = 0o644
STATIC_URL = '/staticfiles/'
STATIC_ROOT = os.path.join(BASE_DIR, 'staticfiles')
STATICFILES_DIRS = [
    os.path.join(BASE_DIR, "static"),
]

LOGIN_REQUIRED_IGNORE_VIEW_NAMES = [
    'login',
    'oidc_start',  # single sign-on: the start link and the provider's return (tenancy/oidc_views.py)
    'oidc_callback',
    'mfa_verify',
    'admin_login_redirect',
    'invite',
    'report_unsubscribe',
    'client_address_probe',  # answers 204 to anyone; records an address only for a token the server issued (cvengine/client_probe.py)
]

# A Sentinel's very first call has no bearer token and no session yet: it authenticates with a one-time enrollment
# secret instead (agentapi.sentinel_broker.bootstrap), checked by the route itself. Every other /api/v1/ and /mcp/
# path still requires a bearer token or a signed-in session, enforced by agentapi.auth.AgentTokenMiddleware.
LOGIN_REQUIRED_IGNORE_PATHS = [
    r'^/api/v1/sentinels/bootstrap/?$',
]

LOGIN_URL = 'login'
LOGIN_REDIRECT_URL = 'cve_dashboard'
LOGOUT_REDIRECT_URL = 'login'

'''
CELERY settings
'''
CELERY_BROKER_URL = env("CELERY_BROKER", default="redis://redis:6379/0")
CELERY_RESULT_BACKEND = env("CELERY_BROKER", default="redis://redis:6379/0")
CELERY_ENABLE_UTC = False
CELERY_TIMEZONE = 'UTC'
CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP = True
# Scans run for hours and a bulk add queues dozens. A worker takes one task at a time instead of reserving a batch it cannot
# start for hours, and Redis waits hours (not its default hour) before it hands an unacknowledged task to someone else;
# otherwise queued discoveries are delivered twice and run in parallel. A worker that dies mid-pipeline gives its target
# back after CELERY_VISIBILITY_TIMEOUT seconds (12h by default); the domain lock and the service ledger make a redelivered
# pipeline safe.
CELERY_WORKER_PREFETCH_MULTIPLIER = 1
CELERY_BROKER_TRANSPORT_OPTIONS = {'visibility_timeout': env.int('CELERY_VISIBILITY_TIMEOUT', default=12 * 3600)}

# The Live screen's snapshot refresher (cveFeed/live_refresh.py). Unlike the schedules a migration creates, this one is written by beat itself at
# every start, so its cadence follows CVENGINE_LIVE_REFRESH_SECONDS and its row is switched off by CVENGINE_LIVE_REFRESH=0 (cvengine/livecache_config.py).
from cvengine import livecache_config as _livecache  # noqa: E402

# the stage runs' safety net (agentapi.stage_runs.tick): a stage that waits on Sentinels without its worker is driven by its own countdown; this
# re-drives what a restart or a lost message left behind. The message expires after two minutes, so a stopped worker gets no backlog of ticks.
from celery.schedules import schedule as _every  # noqa: E402
CELERY_BEAT_SCHEDULE = {'cvengine-live-refresh': _livecache.beat_entry(),
                        'cvengine-stage-runs': {'task': 'stage_runs_tick', 'schedule': _every(run_every=60),
                                                'options': {'queue': 'cve_feed_queue', 'expire_seconds': 120}}}
# Celery's own result cleanup. django_celery_beat writes this row at every start with no queue, so its daily message went to the default
# 'celery' queue that no worker lane consumes and stayed there, one more each day. Naming it here (written after the default, same name)
# gives the row a queue a lane takes. With the Redis result backend the task finds nothing to delete; it only has to be consumed.
from celery.schedules import crontab as _crontab  # noqa: E402
CELERY_BEAT_SCHEDULE['celery.backend_cleanup'] = {'task': 'celery.backend_cleanup', 'schedule': _crontab(minute='0', hour='4'),
                                                  'options': {'queue': 'cve_feed_queue', 'expire_seconds': 12 * 3600}}

'''
ROLES and PERMISSIONS
'''
ROLEPERMISSIONS_MODULE = 'cvengine.roles'
ROLEPERMISSIONS_REDIRECT_TO_LOGIN = True

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

'''
LOGGING settings
'''
# Where errors.log, db.log and celery.log are written (every line also goes to the container log). Empty: the working directory, as always (the
# tests, a checkout). The image sets /home/cvengine/logs: the application source is read only to the account the containers run as (web/Dockerfile).
CVENGINE_LOG_DIR = env('CVENGINE_LOG_DIR', default='')
LOGGING = {
    'version': 1,
    # False: this configuration is applied more than once in a process (django.setup() runs again when cvengine.celery is imported and when a
    # Celery worker starts, and the setup_logging handler runs it a third time). True switched off every module logger that already existed at
    # that moment, so a worker lost the log lines of cvengine.ai_providers, cveFeed.templategen and others, and a test run that started the
    # Celery loader silenced cveFeed.correlation and cveFeed.nuclei_scan for the rest of its process.
    'disable_existing_loggers': False,
    'handlers': {
        'file': {
            'level': 'ERROR',
            'class': 'logging.FileHandler',
            'filename': os.path.join(CVENGINE_LOG_DIR, 'errors.log'),
        },
        'null': {
            'class': 'logging.NullHandler'
        },
        'default': {
            'class': 'logging.StreamHandler',
            'formatter': 'default',
        },
        'brief': {
            'class': 'logging.StreamHandler',
            'formatter': 'brief'
        },
        'console': {
            'class': 'logging.StreamHandler',
            'formatter': 'brief'
        },
        'task': {
            'class': 'logging.StreamHandler',
            'formatter': 'task'
        },
        'db': {
            'class': 'logging.handlers.RotatingFileHandler',
            'formatter': 'brief',
            'filename': os.path.join(CVENGINE_LOG_DIR, 'db.log'),
            'maxBytes': 1024,
            'backupCount': 3
        },
        'celery': {
            'class': 'logging.handlers.RotatingFileHandler',
            'formatter': 'simple',
            'filename': os.path.join(CVENGINE_LOG_DIR, 'celery.log'),
            'maxBytes': 1024 * 1024 * 100,  # 100 mb
            'backupCount': 3,
        },
    },
    'formatters': {
        'default': {
            'format': '%(message)s'
        },
        'brief': {
            'format': '%(name)-10s | %(message)s'
        },
        'task': {
            '()': lambda : CVEngineTaskFormatter('%(task_name)-34s | %(levelname)s | %(message)s')
        },
        'simple': {
            'format': '%(levelname)s %(message)s',
            'datefmt': '%y %b %d, %H:%M:%S',
        }
    },
    'loggers': {
        'django': {
            'handlers': ['file'],
            'level': 'ERROR',  # 500 tracebacks (django.request) and security errors (django.security.*) are ERROR records; CRITICAL hid them all
            'propagate': True,
        },
        '': {
            'handlers': ['brief'],
            'level': 'DEBUG' if DEBUG else 'INFO',
            'propagate': False
        },
        'celery': {
            'handlers': ['celery'],
            'level': 'DEBUG' if DEBUG else 'ERROR',
        },
        'celery.app.trace': {
            'handlers': ['null'],
            'propagate': False,
        },
        'celery.task': {
            'handlers': ['task'],
            'propagate': False
        },
        'celery.worker': {
            'handlers': ['null'],
            'propagate': False,
        },
        'django.server': {
            'handlers': ['console'],
            'propagate': False
        },
        'django.db.backends': {
            'handlers': ['db'],
            'level': 'INFO',
            'propagate': False
        },
        'cvengine.tasks': {
            'handlers': ['task'],
            'level': 'DEBUG' if DEBUG else 'INFO',
            'propagate': False
        }
    },
}

'''
File upload settings
'''
# A finite cap on form fields (Django's own default is 1000): a body of `a=&a=&...` costs CPU linear in the field count, and /login/ takes
# one without authentication. Set above the default so the larger bulk forms still post.
DATA_UPLOAD_MAX_NUMBER_FIELDS = 5000
# nginx caps every request at 4 MB except a Sentinel's task result and partial batches (24 MB, config/nginx/cvengine.conf); the application accepts what nginx lets through
DATA_UPLOAD_MAX_MEMORY_SIZE = 24 * 1024 * 1024

'''
    Caching Settings
'''


def _cache_url():
    """The shared cache: Redis, on the database after the broker's (CACHE_URL overrides). It holds the lockout counters, so it must
    be shared by every web worker and survive a worker restart; a database of its own keeps ``cache.clear()`` (factory reset) from
    wiping the Celery broker."""
    explicit = env('CACHE_URL', default='')
    if explicit:
        return explicit
    from urllib.parse import urlsplit, urlunsplit
    parts = urlsplit(env('CELERY_BROKER', default='redis://redis:6379/0'))
    try:
        db = int((parts.path or '/0').lstrip('/') or 0) + 1
    except ValueError:
        db = 1
    return urlunsplit((parts.scheme, parts.netloc, f'/{db}', '', ''))


# The read limit of each API key over REST and MCP (agentapi.token_limit): at most CVENGINE_TOKEN_READ_LIMIT reads in
# CVENGINE_TOKEN_READ_WINDOW_SECONDS and CVENGINE_TOKEN_DAILY_READ_LIMIT in a day (UTC). 0 turns a limit off. Sessions, Sentinels and the AI reviewer are not counted.
CVENGINE_TOKEN_READ_LIMIT = env.int('CVENGINE_TOKEN_READ_LIMIT', default=600)
CVENGINE_TOKEN_READ_WINDOW_SECONDS = env.int('CVENGINE_TOKEN_READ_WINDOW_SECONDS', default=600)
CVENGINE_TOKEN_DAILY_READ_LIMIT = env.int('CVENGINE_TOKEN_DAILY_READ_LIMIT', default=20000)

# `manage.py test --parallel` gives every worker Redis databases of its own (see cvengine/test_runner.py)
TEST_RUNNER = 'cvengine.test_runner.IsolatedRedisRunner'

CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.redis.RedisCache',
        'LOCATION': _cache_url(),
        'TIMEOUT': 60 * 30,  # 30 minutes caching will be used
        # Every pickled value is signed and a value without a valid signature is never unpickled (cvengine/cache_serializer.py), so write
        # access to Redis is not code execution here. VERSION 2 keeps these signed values apart from the unsigned ones of earlier releases:
        # an update starts with an empty cache, as after a Redis restart, and a rollback never reads a signed value.
        'VERSION': 2,
        'OPTIONS': {'serializer': 'cvengine.cache_serializer.SignedRedisSerializer'},
    }
}
