"""Tour-only seed: exposed credentials for the 1.5.1 README tour, filed through the product's own inventory code (``cveFeed.secrets_inventory.record``)
as a secrets scan that validated them would file them. Run AFTER the rebranded copy of scripts/demo/seed_demo.py and seed_tour_projects.py, in the
same database (scripts/demo/make_gif.sh does all three; the CI UI gates do not):

    python3 manage.py shell < ../scripts/demo/seed_tour_secrets.py

Everything is made up: the tokens are built here from a fixed seed and were never issued by any provider, and the account and identity names are
invented. Never run it against a real install.
"""
import random
import string

from django.utils import timezone

from cveFeed import scoring, secrets_inventory
from dashboard.models import Project
from startScan.models import Subdomain

random.seed(151)
NOW = timezone.now()
project = Project.objects.get(slug='quillfern-group')


def token(prefix, n):
    """A token-shaped value no provider ever issued: the prefix and random letters and digits from the fixed seed."""
    return prefix + ''.join(random.choice(string.ascii_letters + string.digits) for _ in range(n))


NAMES = ('jenkins.quillfern-example.com', 'status.quillfern-sites-example.com', 'portal.quillfern-example.com')  # web hosts of the rebranded seed
rows = {s.name: s for s in Subdomain.objects.filter(target_domain__project=project, name__in=NAMES)}
assert len(rows) == len(NAMES), 'run the rebranded seed_demo.py first'
hosts = [(n, rows[n].target_domain_id, rows[n].scan_history_id) for n in NAMES]
SECRETS = [
    # (host index, path, line, rule, value, outcome, access, meta, context)
    (0, '/static/js/deploy.js', 41, 'kingfisher.github.1', token('gh' + 'p_', 36), 'verified_active',
     {'provider': 'github', 'account': 'quillfern-eng', 'identity': 'release-bot', 'access_type': 'user', 'risk': 'critical',
      'counts': {'admin': 2, 'privilege_escalation': 0, 'risky': 3, 'read_only': 4},
      'permissions': {'admin': ['admin:org', 'delete_repo'], 'risky': ['repo:write', 'workflow', 'packages:write'], 'read_only': ['read:user', 'read:org']},
      'resources': 48, 'scopes': ['admin:org', 'delete_repo', 'repo', 'workflow', 'write:packages']}, None,
     'const RELEASE_TOKEN = "{v}"; // TODO move to the CI vault'),
    (1, '/assets/app.min.js', 7, 'kingfisher.slack.2', token('xo' + 'xb-', 48), 'verified_active',
     {'provider': 'slack', 'account': 'Quillfern Group', 'identity': 'status-notifier', 'access_type': 'bot', 'risk': 'medium',
      'counts': {'read_only': 3}, 'permissions': {'read_only': ['channels:read', 'users:read', 'team:read']}, 'resources': 12}, None,
     'notify:{token:"{v}",channel:"#ops"}'),
    (2, '/maps.html', 112, 'kingfisher.google.1', token('AI' + 'za', 35), 'verified_active', None,
     {'active_google_key': True, 'restriction': 'http_referrer'}, '<script src="https://maps.example.invalid/js?key={v}"></script>'),
]
for idx, path, line, rule, value, outcome, access, meta, context in SECRETS:
    host, domain_id, scan_id = hosts[idx]
    secrets_inventory.record(project.pk, host=host, url=f'https://{host}{path}', source='kingfisher', rule_id=rule, value=value, domain_id=domain_id,
                             scan_id=scan_id, line=line, outcome=outcome, meta=meta, now=NOW, context=context.replace('{v}', value), access=access)
scoring.rescore_quietly(project.pk, sorted({h[0] for h in hosts[:3]}))
print('seeded', len(SECRETS), 'exposed credentials on', ', '.join(h[0] for h in hosts[:3]))
