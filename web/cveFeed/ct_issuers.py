"""Who issues certificates for a target's names: certificate transparency issuers compared with the domain's CAA policy and the authorities its
hosts really serve certificates from.

The CT watch (``cveFeed.ctmonitor``) reads crt.sh's entries for ``%.domain``; each entry names its issuer. This module keeps one
``ProbeObservation`` per (target domain, issuing organisation) (probe ``ct-monitor``, kind ``ct-issuer``: the issuer's distinguished name, the
first and last certificate seen, a few of the names it covered) and raises two alerts (``HygieneFinding``, check names ``ct_*``):

* ``ct_caa_mismatch`` (high): a certificate in the CT logs was issued by an authority the domain's CAA records do not allow. CAA is checked by the
  authority at issuance, so a certificate outside it is either a misissuance by that authority or a CAA record that changed after it was issued;
  both need a person. The CAA policy is what a Sentinel's mail review read (``caa_policy``, stored by ``store_caa``); without one there is no CAA
  verdict.
* ``ct_unexpected_ca`` (medium): a new issuing authority appeared for the domain that none of its hosts serves a certificate from
  (``TlsCertificate.issuer``) and that the CAA records do not list. That is shadow IT, a forgotten service, or the start of a phishing or
  interception setup. The first run for a domain only learns which authorities it uses (a baseline): nothing older than that is alerted on,
  except a CAA mismatch, which needs no baseline.

A finding resolves when the run no longer sees the condition: the authority stops issuing (its certificates leave the window) or the CAA record or
the served certificates now account for it. Nothing here connects to a host or resolves a name: crt.sh was asked by the CT watch, the CAA records by
a Sentinel.
"""
import logging
import re

from django.utils import timezone

logger = logging.getLogger(__name__)

PROBE = 'ct-monitor'
ISSUER_KIND = 'ct-issuer'
CAA_KIND = 'caa'
CAA_PROBE = 'caa-policy'
MAX_NAMES = 10
RECENT_DAYS = 90  # an issuance older than this (by its notBefore) is history: it is kept, never alerted on

# CAA issuer domain names (RFC 8659 ``issue`` values) of the organisations that sign most public certificates, matched against the issuer's O=
# (or CN= when it has none) in lower case. An issuer not named here gets no CAA verdict (its CAA identifier is not known), only the new-CA check.
CAA_IDENTIFIERS = (
    (r"let'?s encrypt|\bisrg\b", ('letsencrypt.org',)),
    (r'digicert|geotrust|rapidssl|thawte|symantec|verisign', ('digicert.com', 'symantec.com', 'geotrust.com', 'rapidssl.com', 'thawte.com')),
    (r'sectigo|comodo|usertrust|zerossl', ('sectigo.com', 'comodoca.com', 'comodo.com', 'usertrust.com', 'zerossl.com', 'trust-provider.com')),
    (r'globalsign', ('globalsign.com',)),
    (r'google trust services|\bgts\b', ('pki.goog', 'google.com')),
    (r'amazon', ('amazon.com', 'amazontrust.com', 'awstrust.com', 'amazonaws.com')),
    (r'go ?daddy|starfield', ('godaddy.com', 'starfieldtech.com')),
    (r'entrust', ('entrust.net', 'affirmtrust.com')),
    (r'buypass', ('buypass.com', 'buypass.no')),
    (r'ssl\.com', ('ssl.com',)),
    (r'certum|unizeto|asseco', ('certum.pl', 'certum.eu')),
    (r'actalis', ('actalis.it',)),
    (r'microsoft', ('microsoft.com',)),
    (r'harica', ('harica.gr',)),
    (r'telia|teliasonera', ('telia.com', 'teliasonera.com')),
    (r'swisssign', ('swisssign.com',)),
    (r'quovadis', ('quovadisglobal.com', 'digicert.com')),
    (r'cloudflare', ('cloudflare.com', 'digicert.com', 'letsencrypt.org', 'pki.goog', 'sectigo.com', 'ssl.com')),
)
_O = re.compile(r'(?:^|[,/]\s*)O\s*=\s*("?)([^,/"]+)\1', re.I)
_CN = re.compile(r'(?:^|[,/]\s*)CN\s*=\s*("?)([^,/"]+)\1', re.I)
_CAA_LINE = re.compile(r'^\s*\d+\s+(issue|issuewild)\s+"?([^";\s]*)', re.I)


def issuer_org(dn):
    """The organisation of an issuer distinguished name (``C=US, O=Let's Encrypt, CN=R11``), or its CN, or '' (lower case, trimmed)."""
    text = str(dn or '')
    if '=' not in text:  # already the organisation (a served certificate's issuer, as the hygiene sweep stores it)
        return text.strip().lower()[:120]
    found = _O.search(text) or _CN.search(text)
    return found.group(2).strip().lower()[:120] if found else ''


def caa_ids(org):
    """The CAA identifiers that authorise ``org``, or ``None`` when the organisation is not one this table knows."""
    for pattern, ids in CAA_IDENTIFIERS:
        if re.search(pattern, org or '', re.I):
            return ids
    return None


def parse_caa(values):
    """``{'issue': [...], 'issuewild': [...]}`` from CAA record strings (``0 issue "letsencrypt.org"``); an empty value (``;``) forbids issuance."""
    out = {'issue': [], 'issuewild': []}
    for raw in values or []:
        found = _CAA_LINE.match(str(raw))
        if found:
            out[found.group(1).lower()].append(found.group(2).strip().lower())
    return out


def allowed(org, policy, wildcard=False):
    """``True`` / ``False`` whether the CAA policy allows the authority ``org``; ``None`` when there is no verdict (no policy, no ``issue`` property,
    or an authority this table cannot map)."""
    if not policy:
        return None
    values = policy.get('issuewild') if wildcard and policy.get('issuewild') else policy.get('issue')
    if not values:
        return None
    ids = caa_ids(org)
    if ids is None:
        return None
    return any(v in ids for v in values if v)


def issuances(entries, domain):
    """``{org: {'issuer', 'names', 'first', 'last', 'ids', 'wildcard'}}`` from crt.sh's JSON entries for ``domain`` (each with ``issuer_name``,
    ``name_value``, ``not_before`` and ``id``). Entries for names outside the domain's tree are skipped, as ``ctmonitor`` skips them."""
    from cveFeed.ctmonitor import _clean_name
    out = {}
    for entry in entries if isinstance(entries, list) else ():
        if not isinstance(entry, dict):
            continue
        org = issuer_org(entry.get('issuer_name'))
        if not org:
            continue
        raw_names = [n for n in str(entry.get('name_value') or '').splitlines() if n.strip()]
        names = [n for n in (_clean_name(r, domain) for r in raw_names) if n]
        if not names:
            continue
        when = str(entry.get('not_before') or '')[:19]
        row = out.setdefault(org, {'issuer': str(entry.get('issuer_name') or '')[:300], 'names': set(), 'first': when, 'last': when, 'ids': set(),
                                   'wildcard': False})
        row['names'].update(names)
        row['wildcard'] = row['wildcard'] or any(r.strip().startswith('*.') for r in raw_names)
        if when and (not row['first'] or when < row['first']):
            row['first'] = when
        if when and when > row['last']:
            row['last'], row['issuer'] = when, str(entry.get('issuer_name') or '')[:300]
        if isinstance(entry.get('id'), int):
            row['ids'].add(entry['id'])
    return out


def store_caa(domain, name, evidence):
    """Keep the CAA policy a Sentinel read for ``name`` under ``domain`` (one ProbeObservation, kind ``caa``)."""
    from cveFeed.models import ProbeObservation
    policy = {'issue': [str(v).lower()[:120] for v in (evidence.get('issue') or [])[:20]],
              'issuewild': [str(v).lower()[:120] for v in (evidence.get('issuewild') or [])[:20]]}
    if not policy['issue'] and not policy['issuewild']:
        policy = parse_caa(evidence.get('records') or [])
    now = timezone.now()
    ProbeObservation.objects.update_or_create(
        project_id=domain.project_id, host=str(name).lower().rstrip('.')[:500], probe=CAA_PROBE, port=0, kind=CAA_KIND, product='caa',
        defaults={'domain_id': domain.pk, 'outcome': 'found', 'confidence': 1.0, 'source': 'sentinel:hygiene_check', 'evidence': policy,
                  'observed_at': now})


def caa_policy(domain):
    """The CAA policy stored for the domain's own name, or ``None``."""
    from cveFeed.models import ProbeObservation
    row = ProbeObservation.objects.filter(project_id=domain.project_id, host=domain.name.lower(), probe=CAA_PROBE, kind=CAA_KIND).first()
    return row.evidence if row is not None else None


def served_orgs(domain):
    """The issuing organisations of the certificates the domain's hosts serve (TLS certificates the hygiene sweep read)."""
    from cveFeed.models import TlsCertificate
    rows = TlsCertificate.objects.filter(domain=domain).values_list('issuer', flat=True)[:5000]
    return {o for o in (issuer_org(i) for i in rows) if o}


def evaluate(domain, found, known, policy, served, now=None):
    """The ``hygiene.Finding`` alerts of one run. ``found`` is ``issuances()``; ``known`` the organisations stored before this run (the baseline, an
    empty set on the first run); ``policy`` the CAA policy or ``None``; ``served`` the organisations the hosts serve certificates from."""
    from datetime import timedelta

    from cveFeed.hygiene import HIGH, MEDIUM, Finding
    now = now or timezone.now()
    recent = (now - timedelta(days=RECENT_DAYS)).strftime('%Y-%m-%dT%H:%M:%S')
    out = []
    for org, row in sorted(found.items()):
        if (row['last'] or '') < recent:
            continue  # history: the authority issued nothing for this domain lately
        names = sorted(row['names'])[:MAX_NAMES]
        evidence = {'source': 'certificate transparency (crt.sh)', 'issuer': row['issuer'], 'organisation': org, 'names': names,
                    'first_seen': row['first'], 'last_seen': row['last'], 'crt_sh_ids': sorted(row['ids'])[-5:]}
        verdict = allowed(org, policy, row['wildcard'])
        if verdict is False:
            evidence['caa'] = policy
            out.append(Finding('ct_caa_mismatch', HIGH, f'Certificate issued by {row["issuer"][:120]} although the CAA record does not allow it',
                               f'The certificate transparency logs hold a certificate for {", ".join(names[:3])} issued on {row["last"][:10]} by '
                               f'{row["issuer"][:200]}, an authority the CAA records of {domain.name} do not name '
                               f'(issue: {", ".join(policy.get("issue") or []) or "none"}). Either that authority issued against the CAA record, or '
                               'the record changed afterwards. Confirm who requested it, and have it revoked if nobody in the organisation did.',
                               domain.name, evidence))
            continue
        if known and org not in known and org not in served and verdict is not True:
            out.append(Finding('ct_unexpected_ca', MEDIUM, f'New certificate authority issuing for {domain.name}: {row["issuer"][:120]}',
                               f'{row["issuer"][:200]} started issuing certificates for {", ".join(names[:3])} ({row["first"][:10]}). No host of '
                               f'{domain.name} serves a certificate from it and the CAA records do not list it. Confirm the request is the '
                               'organisation\'s own (a new service, a SaaS vendor); if not, it may be a forgotten service, shadow IT, or the start of '
                               'a phishing or interception setup. A CAA record naming the authorities in use stops others issuing.',
                               domain.name, evidence))
    return out


def record(domain, entries):
    """Store the issuers of one CT read for ``domain`` and file or resolve its ``ct_*`` alerts. Returns the number of alerts open. Never fatal."""
    from cveFeed import hygiene
    from cveFeed.models import ProbeObservation
    try:
        found = issuances(entries, domain.name)
        if not found:
            return 0
        rows = ProbeObservation.objects.filter(project_id=domain.project_id, host=domain.name.lower(), probe=PROBE, kind=ISSUER_KIND)
        known = set(rows.values_list('product', flat=True))
        alerts = evaluate(domain, found, known, caa_policy(domain), served_orgs(domain))
        now = timezone.now()
        for org, row in found.items():
            ProbeObservation.objects.update_or_create(
                project_id=domain.project_id, host=domain.name.lower(), probe=PROBE, port=0, kind=ISSUER_KIND, product=org[:120],
                defaults={'domain_id': domain.pk, 'outcome': 'found', 'confidence': 1.0, 'source': 'crt.sh', 'observed_at': now,
                          'evidence': {'issuer': row['issuer'], 'names': sorted(row['names'])[:MAX_NAMES], 'first_seen': row['first'],
                                       'last_seen': row['last'], 'wildcard': row['wildcard']}})
        hygiene.store_findings(domain, alerts, hosts={domain.name}, owns=lambda check: check.startswith('ct_'))
        return len(alerts)
    except Exception:  # noqa: BLE001 - the CT watch's host discovery stands without the issuer check
        logger.exception('could not check the certificate issuers of %s', getattr(domain, 'name', domain))
        return 0
