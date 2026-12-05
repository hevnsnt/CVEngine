"""Tour-only seed: TLS and SSH readings for the 1.5.3 README tour's Crypto readiness scene, stored through the product's own code (``cveFeed.tls_audit``
and ``ProbeObservation`` rows as the SSH inspection writes them), then ``crypto_readiness.refresh_findings``, as a scan with a Sentinel of contract 15
would leave them. Run AFTER the rebranded copy of scripts/demo/seed_demo.py and seed_tour_projects.py, in the same database (scripts/demo/make_gif.sh does
it; the CI UI gates do not):

    python3 manage.py shell < ../scripts/demo/seed_tour_crypto.py

The testssl.sh items and the OpenSSL handshakes are the recorded fixtures the crypto readiness tests read (web/tests/fixtures/crypto_readiness and the
Sentinel library's fixtures/key_exchange: real handshakes with throwaway local OpenSSL servers and the public post-quantum test endpoint); the host names
are the demo company's own made-up names and the addresses are documentation addresses. Never run it against a real install.
"""
import json
import os
import re
from importlib import resources

from django.conf import settings
from django.utils import timezone

from cveFeed import crypto_readiness as cr, tls_audit
from cveFeed.models import ProbeObservation
from dashboard.models import Project
from startScan.models import Subdomain

NOW = timezone.now()
project = Project.objects.get(slug='quillfern-group')
with open(os.path.join(settings.BASE_DIR, 'tests', 'fixtures', 'crypto_readiness', 'testssl.json'), encoding='utf-8') as fh:
    TESTSSL = json.load(fh)


def handshake(server):
    """The Sentinel's ``key_exchange`` object for one recorded server, made by the Sentinel library's own parser."""
    from cvengine_scanner.probes import key_exchange
    text = resources.files('cvengine_scanner').joinpath('fixtures', 'key_exchange', f'{server}.txt').read_text(encoding='utf-8')
    return key_exchange.parse(text, 0)


# the company's named web hosts (the internal ones go by their address), in name order
NAMED = re.compile(r'[a-z][a-z0-9.-]*example\.com')
subs = [s for s in Subdomain.objects.filter(target_domain__project=project).select_related('target_domain').order_by('name') if NAMED.fullmatch(s.name)]
assert len(subs) >= 10, 'run the rebranded seed_demo.py first'
# (recorded server, how many hosts): classical only is the common case today, two are ready, one still offers the old TLS versions
PLAN = [('pref', 3), ('classic', 2), ('tls12', 1), ('cloudflare', 1), ('hybrid', 1)]
i = 0
for server, count in PLAN:
    for _ in range(count):
        sub = subs[i]
        ip = f'203.0.113.{20 + i}'
        items = TESTSSL[server]
        result = tls_audit.evaluate(items, f'{sub.name}:443')
        tls_audit.record_observations(project.pk, sub.target_domain_id, sub.name, 443, result, ip, items=items, key_exchange=handshake(server))
        tls_audit.store(sub.target_domain, sub.name, 443, result, f'{sub.name}:443')
        i += 1

# two SSH servers as the SSH inspection reads them: one classical, one offering the post-quantum hybrid key exchange
for sub, kex in ((subs[i], 'curve25519-sha256, diffie-hellman-group14-sha256'), (subs[i + 1], 'mlkem768x25519-sha256, sntrup761x25519-sha512, curve25519-sha256')):
    for product, text in ((cr.SSH_KEX_ID, kex), (cr.SSH_HOSTKEY_ALGOS_ID, 'ssh-ed25519, rsa-sha2-512'), (cr.SSH_HOSTKEYS_ID, 'ssh-ed25519 256 bits; ssh-rsa 3072 bits')):
        ProbeObservation.objects.create(project_id=project.pk, domain_id=sub.target_domain_id, host=sub.name, probe='ssh-probe', port=22, kind='ssh',
                                        product=product, version='', variant='', url='', outcome='found', confidence=1.0, source='sshamble',
                                        evidence={'id': product, 'evidence': text, 'verified': True, 'address': f'203.0.113.{60 + i}'}, observed_at=NOW)
    i += 1

cr.refresh_findings(project.pk)
print('crypto readiness:', json.dumps(cr.summary([project.pk])['counts']))
