"""Attribution: how sure cvENGINE is that a stored host is the organization's own asset, with the signals behind that.

A scan can pick up a name the organization does not own: a name behind a shared CDN, a name on a third-party SaaS, or a cloud address that
was released and given to someone else. A strict rule would hide a forgotten server that has only one signal, so nothing is dropped here:
every host gets a confidence and the signals and flags that produced it, and each reader decides what to do with a low one.

Built only from what cvENGINE already stores, with no network call at request time:

* the host row: its CNAME, Server header, CDN flag and name (``hosting.classify``, the same rules the shared-platform checks use),
  whether a person imported it, and when a scan discovered it;
* its addresses: their last-seen date and reverse DNS, and the published edge and service ranges of CDNs and SaaS vendors
  (``hosting.provider_range``, ``hosting.vendor_range``, and the vendor front rule ``hosting.vendor_front_of``);
* the TLS certificates stored for the name (``TlsCertificate``: names, chain error, expiry);
* the lifecycle the host record keeps (``HostState.zombie_since``, the archive reason for a name that did not resolve).

Signals (``type``, ``detail``) are the evidence; flags name the four facts a reader acts on (see ``FLAGS``). The confidence follows
``evaluate``: see docs/ATTRIBUTION.md for the rule in words.
"""
import datetime as _dt

from cveFeed import hosting

FLAGS = ('shared_cdn', 'third_party_saas', 'ip_reassigned', 'dns_no_longer_resolves')
SERIOUS_FLAGS = ('ip_reassigned', 'dns_no_longer_resolves')  # the name or its address no longer belongs to the organization: low, whatever else holds
SHARED_FLAGS = ('shared_cdn', 'third_party_saas')  # the address is a platform's: the name is the organization's, the server is not
SUPPORTS = ('dns', 'tls', 'imported')  # independent evidence that the name is the organization's own
MAX_SIGNALS = 10


def _name(value):
    return str(value or '').strip().lower().rstrip('.')


def _date(value):
    if isinstance(value, _dt.datetime):
        return value.date().isoformat()
    return value.isoformat() if isinstance(value, _dt.date) else ''


def covers(host, names):
    """Whether one of a certificate's names covers ``host``: the same name, or a wildcard that matches exactly one label of it."""
    host = _name(host)
    for pattern in names:
        pattern = _name(pattern)
        if not pattern:
            continue
        if pattern == host:
            return True
        if pattern.startswith('*.') and host.endswith(pattern[1:]) and host.count('.') == pattern.count('.'):
            return True
    return False


def certificate_names(cert):
    """The names a stored certificate answers for: its SAN list, else its subject's common name."""
    names = [str(n) for n in (cert.get('sans') or []) if n]
    if names:
        return names
    subject = str(cert.get('subject') or '').strip()
    if subject.upper().startswith('CN='):
        subject = subject[3:].split(',')[0].strip()
    return [subject] if subject else []


def evaluate(facts, now=None):
    """``{'confidence': high|medium|low, 'signals': [{type, detail}], 'flags': [...]}`` for one host.

    ``facts``: ``name``, ``domain`` (the target domain the name was found under), ``cname``, ``webserver``, ``cdn_name``, ``is_cdn``,
    ``imported`` (a person added it), ``discovered`` (datetime or None), ``addresses`` ([{address, is_cdn, reverse_pointer, last_seen}]),
    ``certificates`` ([{port, sans, subject, chain_error, not_after}]), ``zombie`` and ``unresolved`` (the lifecycle the host record keeps).
    ``now`` fixes the clock for expiry (tests); it defaults to the current time.
    """
    now = now or _dt.datetime.now(_dt.timezone.utc)
    name = _name(facts.get('name'))
    addresses = [a for a in (facts.get('addresses') or []) if a.get('address')]
    signals, flags, supports = [], set(), set()

    info = hosting.classify(name=name, cname=facts.get('cname') or '', webserver=facts.get('webserver') or '', cdn_name=facts.get('cdn_name') or '',
                            is_cdn=bool(facts.get('is_cdn')), reverse_pointers=[a.get('reverse_pointer') or '' for a in addresses])
    if info['provider']:
        if info['kind'] == 'cdn':
            flags.add('shared_cdn')
        elif info['kind'] in hosting.SHARED_KINDS:
            flags.add('third_party_saas')
        signals.append({'type': 'cname' if any(e.startswith('CNAME') for e in info['evidence']) else 'platform',
                        'detail': f"{info['provider']}: {'; '.join(info['evidence'][:2])}"})
    vendor, why = hosting.vendor_front_of(name=name, cname=facts.get('cname') or '', webserver=facts.get('webserver') or '',
                                          cdn_name=facts.get('cdn_name') or '', is_cdn=bool(facts.get('is_cdn')),
                                          addresses=[a['address'] for a in addresses])
    if vendor:
        flags.add('third_party_saas')
        signals.append({'type': 'netblock' if 'ranges' in why else 'platform', 'detail': f'{vendor}: {why}'})
    for row in addresses:
        edge = hosting.provider_range(row['address'])
        if edge:
            flags.add('shared_cdn')
            signals.append({'type': 'netblock', 'detail': f"{row['address']} is in {edge[0]}'s published edge range"})
        service = hosting.vendor_range(row['address'])
        if service:
            flags.add('third_party_saas')
            signals.append({'type': 'netblock', 'detail': f"{row['address']} is in {service[0]}'s published service range"})
        if row.get('is_cdn') and not edge:
            flags.add('shared_cdn')
            signals.append({'type': 'platform', 'detail': f"{row['address']} is recorded as a shared edge address"})
        if row.get('reverse_pointer'):
            signals.append({'type': 'reverse_dns', 'detail': f"{row['address']} reverse-resolves to {_name(row['reverse_pointer'])}"})

    if addresses:
        seen = [a['last_seen'] for a in addresses if a.get('last_seen')]
        when = max(seen) if seen else facts.get('discovered')
        shown = ', '.join(a['address'] for a in addresses[:3]) + (' and more' if len(addresses) > 3 else '')
        signals.append({'type': 'dns', 'detail': f"{name} resolves under {_name(facts.get('domain')) or 'its target domain'} to {shown}"
                        + (f" (seen {_date(when)})" if _date(when) else '')})
        supports.add('dns')

    certs = [c for c in (facts.get('certificates') or []) if isinstance(c, dict)]
    cert = next((c for c in certs if c.get('port') == 443), certs[0] if certs else None)
    if cert:
        names = certificate_names(cert)
        expired = bool(cert.get('not_after') and cert['not_after'] < now)
        if covers(name, names):
            if cert.get('chain_error'):
                signals.append({'type': 'tls', 'detail': f"certificate names {name} but its chain is not trusted: {str(cert['chain_error'])[:120]}"})
            elif expired:
                signals.append({'type': 'tls', 'detail': f"certificate names {name} but expired on {_date(cert['not_after'])}"})
            else:
                signals.append({'type': 'tls', 'detail': f"valid chain, the certificate names {name}"})
                supports.add('tls')
        elif names:
            if flags & set(SHARED_FLAGS):
                signals.append({'type': 'tls', 'detail': f"the certificate names {_name(names[0])}, as a platform serves it"})
            else:
                flags.add('ip_reassigned')
                signals.append({'type': 'tls', 'detail': f"the address answers with a certificate for {_name(names[0])}, not {name}"})

    if facts.get('imported'):
        supports.add('imported')
        signals.append({'type': 'discovery', 'detail': 'added to the project by a person'})
    elif facts.get('discovered'):
        signals.append({'type': 'discovery', 'detail': f"found by a scan on {_date(facts['discovered'])}"})

    if not addresses and (facts.get('zombie') or facts.get('unresolved')):
        flags.add('dns_no_longer_resolves')
        signals.append({'type': 'lifecycle', 'detail': 'the name no longer resolves in DNS'
                        + (', but its last address still answers' if facts.get('zombie') else '')})

    ordered = [f for f in FLAGS if f in flags]
    if flags & set(SERIOUS_FLAGS):
        confidence = 'low'
    elif len(supports) >= 2:
        confidence = 'medium' if flags & set(SHARED_FLAGS) else 'high'
    else:
        confidence = 'low'  # one weak signal, or none: still listed, never hidden
    return {'confidence': confidence, 'signals': signals[:MAX_SIGNALS], 'flags': ordered}
