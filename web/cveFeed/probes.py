"""Version and identity probes: safe, read-only requests that find out what a product on a host is and which version it runs, so that
the deterministic CVE correlation has a fact to test instead of a name.

A product seen without a version is a *lead* (see ``leads_for``). Nothing in a banner or a technology tag says which of an advisory's
versions apply, so cvENGINE asks the host. The probes below are data: an id, a label, which products they help with, the requests
they make and the patterns that read the answers. The application renders every request itself; nothing is written by a model and no
request is built from a model's text. A probe only ever sends a GET (or an nmap service probe), never a cookie or a credential, caps its
requests, response sizes and time, is run by a Sentinel (an ``http_probe`` task, ``agentapi.probe_dispatch.try_http_probes``: this server sends the site nothing, it
builds the task with a scope policy and cleans what comes back), and logs to the activity feed.

What a probe finds is stored as ``ProbeObservation`` rows (with the source and a confidence) and written back as the host's technologies
(a Port row for an nmap probe), then the host is correlated again: a real version gives a real, versioned match, or none. A probe that
finds the product states no version records that too (``hidden``): the AI is told the version is unknowable from outside and never guesses.

``plan_for_host`` picks the probes for a host's leads without any AI, so this works with no AI key; the AI, when configured, may choose
among the ones this module offers (cveFeed.validation_plan) and reason over what they found."""
import itertools
import json
import logging
import os
import re
import shlex
from datetime import timedelta

from django.utils import timezone

from cvengine_scanner import cms, fingerprint, versions
from cvengine_scanner.flags import probe_nmap_flags

from cveFeed import js_libraries, ledger, php_tells, web_answers

logger = logging.getLogger(__name__)

SERVICE = 'probe'
WEB = '*web'  # a probe that helps with any web product
MAX_PROBES_PER_HOST = 5
NMAP_TIMEOUT = 150
PROBE_PATH = '/.cvengine-probe/404'  # a path no site serves: the answer is the server's own error page
EDGE_STATUSES = (202, 403, 429, 503)
HIDDEN_RETRY_DAYS = 14  # a full nmap version scan that read a product with no version is not repeated before this: the answer is the same, and it
# takes one of the host's five places and one of the scan's sixty hosts from a read that was never made
BODY_SCAN = 64 * 1024  # a response is read for markers in its first 64 KB only: a hostile page cannot make a pattern cost time by being long

# ----------------------------------------------------------------------------- the catalogue (data)
# A rule reads one response: ``request`` is the index of the request in the probe, ``where`` is body, title or header:<name>, ``regex`` the
# pattern, ``version`` the group (or groups, joined with dots) holding the version, ``kind`` version or identity, ``outcome`` hidden when
# the pattern shows the product answering without a version, and ``variant`` which look-alike product answered.
PROBES = (
    {'id': 'headers-root', 'label': 'Response headers and page markers of the front page', 'family': 'http', 'leads': WEB,
     'requests': (('GET', '/'),), 'handler': 'headers', 'safety': 'one GET of the front page'},
    {'id': 'error-page', 'label': 'Server error page signature (nginx, Apache, Tomcat, JBoss Web, Jetty, IIS footers)', 'family': 'http',
     'leads': r'nginx|openresty|apache|httpd|tomcat|jboss|jetty|iis|internetinformation|express|nextjs|springboot|ingress', 'requests': (('GET', PROBE_PATH),),
     'safety': 'one GET of a path no site serves', 'errors_only': True, 'rules': (
         {'request': 0, 'where': 'body', 'regex': r'<hr><center>nginx/(\d+\.\d+\.\d+)(?: \([^<>()]{1,60}\))?</center>', 'product': 'nginx', 'version': 1,
          'kind': 'version', 'confidence': 0.95, 'source': 'body:nginx-error-page'},
         {'request': 0, 'where': 'body', 'regex': r'<hr><center>openresty/(\d+\.\d+\.\d+(?:\.\d+)?)</center>', 'product': 'OpenResty', 'version': 1,
          'kind': 'version', 'confidence': 0.95, 'source': 'body:openresty-error-page'},
         {'request': 0, 'where': 'body', 'regex': r'<hr><center>nginx</center>', 'product': 'nginx', 'kind': 'version', 'outcome': 'hidden',
          'confidence': 0.8, 'source': 'body:nginx-error-page'},
         {'request': 0, 'where': 'body', 'regex': r'<hr><center>nginx</center>', 'product': 'nginx', 'variant': 'nginx', 'kind': 'identity',
          'confidence': 0.7, 'source': 'body:nginx-error-page'},
         # Apache's footer (ServerSignature On) is the whole server banner, modules included when ServerTokens allows them:
         # "<address>Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/7.4.33 Server at example.com Port 80</address>" (server/core.c
         # ap_psignature): the web server, and the OpenSSL, PHP and Python releases it lists
         {'request': 0, 'where': 'body', 'regex': r'(?i)<address>Apache/(\d+\.\d+\.\d+) (?:[^<>]{1,300}? )?Server at [^<>]{1,255} Port \d', 'product': 'Apache HTTP Server',
          'version': 1, 'kind': 'version', 'confidence': 0.9, 'source': 'body:apache-error-page'},
         {'request': 0, 'where': 'body', 'regex': r'(?i)<address>Apache/\d+\.\d+\.\d+ [^<>]{0,300}?\bOpenSSL/(\d+\.\d+\.\d+[a-z]{0,2})(?:-[A-Za-z0-9]{1,12})? [^<>]{0,300}?Server at [^<>]{1,255} Port \d',
          'product': 'OpenSSL', 'version': 1, 'kind': 'version', 'confidence': 0.85, 'source': 'body:apache-error-page'},
         {'request': 0, 'where': 'body', 'regex': r'(?i)<address>Apache/\d+\.\d+\.\d+ [^<>]{0,300}?\bPHP/(\d+\.\d+\.\d+)[^ <>]{0,40} [^<>]{0,300}?Server at [^<>]{1,255} Port \d',
          'product': 'PHP', 'version': 1, 'kind': 'version', 'confidence': 0.85, 'source': 'body:apache-error-page'},
         {'request': 0, 'where': 'body', 'regex': r'(?i)<address>Apache/\d+\.\d+\.\d+ [^<>]{0,300}?\bPython/(\d+\.\d+\.\d+)[^ <>]{0,40} [^<>]{0,300}?Server at [^<>]{1,255} Port \d',
          'product': 'Python', 'version': 1, 'kind': 'version', 'confidence': 0.85, 'source': 'body:apache-error-page'},
         {'request': 0, 'where': 'body', 'regex': r'(?i)<hr(?: class="line"| size="1" noshade="noshade") ?/?><h3>Apache Tomcat/(\d+\.\d+\.\d+[\w.-]*)</h3>', 'product': 'Apache Tomcat', 'version': 1,
          'kind': 'version', 'confidence': 0.9, 'source': 'body:tomcat-error-page'},
         {'request': 0, 'where': 'body', 'regex': r'<a href="https?://(?:www\.)?(?:eclipse\.(?:org|dev)/jetty|jetty\.(?:org|eclipse\.org|mortbay\.org))/?">Powered by Jetty:// (\d+\.\d+\.\d+[\w.-]*)</a>', 'product': 'Jetty', 'version': 1,
          'kind': 'version', 'confidence': 0.9, 'source': 'body:jetty-error-page'},
         # JBoss AS 4 to 7 and EAP 5 and 6 serve Tomcat's error template with their own servlet container's name: "<h3>JBoss Web/7.0.13.Final</h3>"
         # (AS 7.1), "<h3>JBossWeb/2.0.1.GA</h3>" (AS 4.2); WildFly's Undertow page states no version and is not read
         {'request': 0, 'where': 'body', 'regex': r'(?i)<hr(?: class="line"| size="1" noshade="noshade") ?/?><h3>JBoss ?Web/(\d+\.\d+\.\d+)(?:\.(?:GA|Final|CR\d{1,2}|Beta\d{1,2}|SP\d{1,2}))?</h3>',
          'product': 'JBoss Web', 'version': 1, 'kind': 'version', 'confidence': 0.9, 'source': 'body:jbossweb-error-page'},
         {'request': 0, 'where': 'title', 'regex': r'^IIS (\d+\.\d+) Detailed Error - \d{3}', 'product': 'Microsoft IIS', 'version': 1,
          'kind': 'version', 'confidence': 0.85, 'source': 'title:iis-detailed-error'},
         {'request': 0, 'where': 'body', 'regex': r'^[ \t]{0,8}default backend - 404[ \t]{0,8}$', 'product': 'nginx', 'variant': 'kubernetes-ingress',
          'kind': 'identity', 'confidence': 0.8, 'source': 'body:default-backend'},
         {'request': 0, 'where': 'body', 'regex': r'<pre>Cannot GET /', 'product': 'Express', 'variant': 'express', 'kind': 'identity',
          'confidence': 0.8, 'source': 'body:express-404'},
         {'request': 0, 'where': 'body', 'regex': r'<h1>Whitelabel Error Page</h1>', 'product': 'Spring Boot', 'variant': 'spring-boot', 'kind': 'identity',
          'confidence': 0.85, 'source': 'body:spring-whitelabel'},
         {'request': 0, 'where': 'body', 'regex': r'id="__NEXT_DATA__"|<h[12][^<>]{0,300}>This page could not be found', 'product': 'Next.js', 'variant': 'next.js',
          'kind': 'identity', 'confidence': 0.6, 'source': 'body:next-404'},
     )},
    {'id': 'nginx-variants', 'label': 'Tell nginx apart from nginx-ui, Nginx Proxy Manager and an ingress controller', 'family': 'http',
     'leads': r'nginx', 'requests': (('GET', '/'), ('GET', '/api/')), 'safety': 'two GETs', 'rules': (
         {'request': 0, 'where': 'title', 'regex': r'(?i)\bnginx ui\b', 'product': 'nginx', 'variant': 'nginx-ui', 'kind': 'identity',
          'confidence': 0.85, 'source': 'title:nginx-ui'},
         {'request': 0, 'where': 'title', 'regex': r'(?i)nginx proxy manager', 'product': 'nginx', 'variant': 'nginx-proxy-manager',
          'kind': 'identity', 'confidence': 0.85, 'source': 'title:nginx-proxy-manager'},
         {'request': 1, 'where': 'body', 'regex': r'"version"\s*:\s*\{\s*"major"\s*:\s*(\d+)\s*,\s*"minor"\s*:\s*(\d+)\s*,\s*"revision"\s*:\s*(\d+)',
          'product': 'Nginx Proxy Manager', 'version': (1, 2, 3), 'kind': 'version', 'confidence': 0.9, 'source': 'body:npm-api'},
     )},
    {'id': 'nextjs-version', 'label': 'Next.js version from the framework script the page loads', 'family': 'http', 'leads': r'nextjs',
     'requests': (('GET', '/'),), 'handler': 'nextjs', 'safety': 'the front page and up to three of its own framework scripts'},
    {'id': 'html-libraries', 'label': 'JavaScript library versions from the script files themselves', 'family': 'http',
     'leads': r'jquery|bootstrap|angular|lodash|moment|underscore|vue|react|swiper|datatables', 'requests': (('GET', '/'),),
     'handler': 'libraries', 'safety': 'the front page and up to six of the scripts it loads (its own site or a public library CDN, 300 KB each)'},
    {'id': 'drupal-changelog', 'label': 'Drupal version from its change log', 'family': 'http', 'leads': r'drupal',
     'requests': (('GET', '/core/CHANGELOG.txt'), ('GET', '/CHANGELOG.txt')), 'safety': 'two GETs', 'rules': (
         {'request': 0, 'where': 'body', 'regex': r'(?m)^Drupal (\d+\.\d+(?:\.\d+)?), \d{4}-\d{2}-\d{2}', 'product': 'Drupal', 'version': 1, 'kind': 'version',
          'confidence': 0.9, 'source': 'body:drupal-changelog'},
         {'request': 1, 'where': 'body', 'regex': r'(?m)^Drupal (\d+\.\d+(?:\.\d+)?), \d{4}-\d{2}-\d{2}', 'product': 'Drupal', 'version': 1, 'kind': 'version',
          'confidence': 0.9, 'source': 'body:drupal-changelog'},
     )},
    {'id': 'joomla-manifest', 'label': 'Joomla version from its manifest', 'family': 'http', 'leads': r'joomla',
     'requests': (('GET', '/administrator/manifests/files/joomla.xml'), ('GET', '/language/en-GB/en-GB.xml'),
                  ('GET', '/administrator/components/com_content/content.xml')), 'safety': 'three GETs of version files', 'rules': (
         {'request': 0, 'where': 'body', 'regex': r'<version>(\d+\.\d+\.\d+)</version>', 'product': 'Joomla', 'version': 1, 'kind': 'version',
          'confidence': 0.9, 'source': 'body:joomla-manifest'},
         {'request': 1, 'where': 'body', 'regex': r'<version>(\d+\.\d+\.\d+)</version>', 'product': 'Joomla', 'version': 1, 'kind': 'version',
          'confidence': 0.85, 'source': 'body:joomla-language'},
         {'request': 2, 'where': 'body', 'regex': r'<version>(\d+\.\d+\.\d+)</version>', 'product': 'Joomla', 'version': 1, 'kind': 'version',
          'confidence': 0.8, 'source': 'body:joomla-component'},
     )},
    {'id': 'magento-version', 'label': 'Magento version from its admin login page and release notes', 'family': 'http', 'leads': r'magento',
     'requests': (('GET', '/magento_version'), ('GET', '/admin'), ('GET', '/RELEASE_NOTES.txt')), 'safety': 'three GETs, no login attempt', 'rules': (
         # /magento_version answers "Magento/2.4 (Community)": the branch, never the patch release, so it names the product and no version
         {'request': 0, 'where': 'body', 'regex': r'\AMagento/\d+\.\d+ \((?:Community|Enterprise)\)', 'product': 'Magento', 'kind': 'version',
          'outcome': 'hidden', 'confidence': 0.7, 'source': 'body:magento_version'},
         {'request': 1, 'where': 'body', 'regex': r'Magento ver\. (\d+\.\d+\.\d+(?:-p\d+)?)', 'product': 'Magento', 'version': 1, 'kind': 'version',
          'confidence': 0.85, 'source': 'body:magento-admin'},
         {'request': 2, 'where': 'body', 'regex': r'(?m)^=== (\d+\.\d+\.\d+\.\d+) ===', 'product': 'Magento', 'version': 1, 'kind': 'version',
          'confidence': 0.85, 'source': 'body:magento-release-notes'},
     )},
    {'id': 'robots-txt', 'label': 'robots.txt hints at the CMS behind the site', 'family': 'http', 'leads': WEB, 'requests': (('GET', '/robots.txt'),),
     'safety': 'one GET', 'rules': (
         {'request': 0, 'where': 'body', 'regex': r'(?i)Disallow:\s*/wp-admin/|/wp-sitemap\.xml', 'product': 'WordPress', 'variant': 'wordpress',
          'kind': 'identity', 'confidence': 0.6, 'source': 'body:robots-txt'},
     )},
    {'id': 'wordpress-detect', 'label': 'Is this WordPress? (login page, REST API, generator, readme)', 'family': 'http', 'leads': r'wordpress|wpengine|woocommerce',
     'requests': (('GET', '/'), ('GET', '/wp-login.php'), ('GET', '/wp-json/')), 'handler': 'wordpress',
     'safety': 'up to four GETs, browser-like headers, no login attempt'},
    {'id': 'nmap-version-all', 'label': 'nmap service probe at full intensity with the safe banner scripts', 'family': 'nmap', 'leads': '*port',
     'safety': 'nmap -sV --version-all on one port, safe scripts only'},
)
BY_ID = {p['id']: p for p in PROBES}
IDENTITY_PROBES = ('error-page', 'nginx-variants')  # the probes that say which look-alike product answers, whatever the version
# products that only look like another product by name: an advisory for one of these is not an advisory for the base product
LOOKALIKES = {'nginx': {'ingressnginx', 'nginxingress', 'nginxui', 'nginxproxymanager', 'nginxunit', 'nginxrtmpmodule'}}
LOOKALIKE_VARIANTS = {'nginx': {'nginx-ui', 'nginx-proxy-manager', 'kubernetes-ingress'}}
PLAIN_VARIANTS = {'nginx': 'nginx', 'express': 'express', 'next.js': 'next.js'}
JAVA_RUNTIME = 'Java runtime'  # the product of an observation that states the JVM (cvengine_scanner.probes.version_probes.JAVA_RUNTIME)


def _compiled():
    for probe in PROBES:
        for rule in probe.get('rules', ()):
            rule['_re'] = re.compile(rule['regex'], re.M)
    return True


_COMPILED = _compiled()


def _token(text):
    return re.sub(r'[^a-z0-9]', '', str(text or '').lower())


# ----------------------------------------------------------------------------- leads and the plan (no AI)

def leads_for(sub):
    """The products of ``sub`` seen without a version, the leads a probe can follow up (the matching policy's list, which also drives the host
    page's unverified products)."""
    from cveFeed.match_policy import unversioned_products
    return unversioned_products(sub)


# services the unidentified-port lead leaves to the web probes (httpx and the front page already read what a web port says about itself),
# and nmap's name for a port that accepted the connection and never answered
_NOT_UNIDENTIFIED = re.compile(r'^(?:ssl/)?(?:https?|http-.*|tcpwrapped)$')


def unidentified_leads(ports):
    """Leads for the nmap probe from ``ports`` (pairs of ``(ip address, Port)``): open TCP ports a fingerprinting pass named a service on
    (a port-table guess, or a soft match such as "generic dns response: REFUSED") but no product. nmap's lower intensities stop at a soft
    match, so a DNS server on 5353 is never identified; ``--version-all`` (the ``nmap-version-all`` probe) sends the probes they skipped.
    Only that probe follows these leads, and a port the probe already answered for (source ``nmap-probe``) waits for the next fingerprinting
    pass. Kept apart from the unversioned products: a port with no product names nothing for the host page or an AI to reason about. Pure."""
    from startScan.models import OPEN_PORT_STATES, TCP_PROTOCOLS
    leads, listed = [], set()
    for ip, port in ports:
        service = (port.service_name or '').strip()
        if ((port.product or '').strip() or (port.cpe or '').strip() or not (service or (port.service_extra or '').strip())
                or port.state not in OPEN_PORT_STATES or port.protocol not in TCP_PROTOCOLS or port.source == 'nmap-probe'
                or _NOT_UNIDENTIFIED.match(service.lower()) or (ip, port.number) in listed):
            continue
        listed.add((ip, port.number))
        leads.append({'name': f'unidentified {service or "service"} on {port.number}', 'source': 'port', 'source_id': port.id, 'ip': ip,
                      'port': port.number, 'protocol': 'tcp', 'cpe': '', 'service': service, 'unidentified': True})
    return leads


def identity_leads(sub):
    """Leads from what the web identity read (``cveFeed.web_identity``) named with no version: an identity is not a technology, so the products'
    probes would never follow it (a Next.js front page, a Tomcat behind a bare error page). Each carries the port it answered on."""
    from cveFeed import web_identity
    from cveFeed.models import ProbeObservation
    if getattr(sub, 'target_domain_id', None) is None:
        return []
    rows = ProbeObservation.objects.filter(project_id=sub.target_domain.project_id, host=sub.name.lower().rstrip('.'), probe=web_identity.PROBE, kind='version',
                                           outcome='hidden').order_by('port', 'product')
    return [{'name': row.product, 'source': 'tech', 'source_id': 0, 'port': row.port, 'cpe': ''} for row in rows]


def _base_for(bases, port):
    """The web base of ``bases`` that answers on ``port``, or ''."""
    return next((base for base in bases if port and _port_of_base(base) == int(port)), '')


def _port_of_base(base):
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(base or '')
        return parts.port or (443 if parts.scheme == 'https' else 80 if parts.scheme == 'http' else 0)
    except ValueError:
        return 0


def unidentified_port_leads(sub):
    """``unidentified_leads`` for one host (a ``Subdomain``), and its web ports that answered the web identity read and named nothing
    (``unnamed_web_leads``)."""
    from startScan.models import open_ports
    return unidentified_leads([(ip.address, port) for ip in sub.ip_addresses.all() for port in open_ports(ip)]) + unnamed_web_leads(sub)


def unnamed_web_leads(sub):
    """Leads for the nmap probe from the web ports whose front page and error page named no software (``web-answer`` rows, ``unnamed``): the port scan's own
    pass left them at "http", and ``--version-all`` sends the probes that pass skipped. It is the check the service record of such a port names as its next
    one. Asked again after ``HIDDEN_RETRY_DAYS`` only (``_said_nothing``)."""
    from startScan.models import open_ports
    if getattr(sub, 'target_domain_id', None) is None:
        return []
    unnamed = {number for number, row in web_answers.stored(sub).items() if row.outcome == 'found' and (row.evidence or {}).get('unnamed')}
    return [{'name': f'unidentified {port.service_name or "web server"} on {port.number}', 'source': 'port', 'source_id': port.id, 'ip': ip.address,
             'port': port.number, 'protocol': 'tcp', 'cpe': '', 'service': port.service_name or '', 'unidentified': True}
            for ip in (sub.ip_addresses.all() if unnamed else ()) for port in open_ports(ip)
            if port.number in unnamed and not (port.product or '').strip() and not (port.cpe or '').strip() and port.source != 'nmap-probe']


def _lead_matches(probe, token, lead):
    pattern = probe['leads']
    if lead.get('unidentified'):  # a port with no product: only the full-intensity nmap probe can say what answers there
        return pattern == '*port' and lead.get('port') is not None
    if pattern == WEB:
        return lead.get('source') == 'tech' or lead.get('port') is not None
    if pattern == '*port':
        return lead.get('source') == 'port' and lead.get('port') is not None
    return bool(re.search(pattern, token))


def plan_for_host(sub, leads=None, edge_fronted=False, wanted=None, limit=MAX_PROBES_PER_HOST, edge_verified=None):
    """``[{'probe', 'label', 'family', 'target', 'for'}]``: the probes that can find the version or identity of ``sub``'s leads, chosen
    by rule, never by a model, at most ``limit`` (MAX_PROBES_PER_HOST; None for no cut, when the caller cuts after the ledger). A web probe
    targets the web base of the port its lead was seen on (the host's first web base for a technology, which names no port), an nmap probe one
    address and port (none when an edge answers there: an edge's own software is not the host's. ``edge_verified`` False says that only a header or
    a WAF fingerprint names the edge, which speaks for the web ports alone: a mail or SSH port of that host is still probed). ``wanted`` limits it to probe ids. The leads are the unversioned products and then the unidentified ports; the products'
    probes come first (at most MAX_PROBES_PER_HOST of them, as before) and an unidentified port's probe only takes a place they leave."""
    from cveFeed import route_auth, safe_tools
    leads = leads_for(sub) + unidentified_port_leads(sub) if leads is None else leads
    bases = route_auth.web_bases(sub, limit=None)
    edge_everywhere = edge_fronted if edge_verified is None else edge_fronted and edge_verified
    plan, unidentified = {}, {}
    for probe in PROBES:
        if wanted is not None and probe['id'] not in wanted:
            continue
        for lead in leads:
            if not _lead_matches(probe, _token(lead.get('name')), lead):
                continue
            if probe['family'] == 'http':
                target = {'base': _base_for(bases, lead.get('port')) or bases[0]} if bases else None
            else:
                on_edge = edge_everywhere or (edge_fronted and bool(_base_for(bases, lead.get('port'))))
                target = None if on_edge or safe_tools.syn_only(lead.get('port')) else {'ip': lead.get('ip'), 'port': lead.get('port'), 'service': lead.get('service', '')}
            if target:
                key = (probe['id'], tuple(sorted(target.items())))
                entry = plan.setdefault(key, {'probe': probe['id'], 'label': probe['label'], 'family': probe['family'], 'target': target, 'for': []})
                entry['for'].append(lead['name'])
                unidentified[key] = unidentified.get(key, True) and bool(lead.get('unidentified'))
    known = [entry for key, entry in plan.items() if not unidentified[key]][:MAX_PROBES_PER_HOST]
    ordered = known + [entry for key, entry in plan.items() if unidentified[key]]
    return ordered if limit is None else ordered[:limit]


def asset_key(host, entry):
    """The ledger asset of one planned probe on one host."""
    target = entry['target']
    return f"{host.lower()}|{entry['probe']}|{target.get('base') or str(target.get('ip')) + ':' + str(target.get('port'))}"


def unaddressable(sub, cve=None):
    """Why no probe can help, or '': a kernel or driver advisory, or a host with nothing web or service shaped to probe. Said plainly so a
    validation request never ends with "no executable check" for a lead a probe could address, and never pretends one could address this."""
    description = ' '.join(str(getattr(cve, name, '') or '') for name in ('title', 'original_description')).lower() if cve else ''
    if re.search(r'\blocal(?:ly)?\b', description) and re.search(r'\b(kernel|driver|module|hardware|nic|kvm)\b', description):
        return ('This advisory needs the host\'s own kernel, driver or hardware state; no network probe can read it. Install the host '
                'inventory reporter on the machine so its kernel and patch level are known.')
    return ''


def display_for(probe_id, target):
    """The command a person can repeat for a probe (curl for each request, or the nmap command line)."""
    probe = BY_ID[probe_id]
    if probe['family'] == 'nmap':
        return shlex.join(nmap_argv(target['ip'], target['port'], target.get('service', '')))
    base = target['base'].rstrip('/')
    return '; '.join(f"curl -gsS -i --max-time 6 {shlex.quote(base + path)}" for _method, path in probe['requests'])


def nmap_argv(ip, port, service=''):
    """The version probe's command line for one port, for a person to repeat (it is never run here: a scanner runs the probe): the reviewed scripts
    for ``service`` (cvengine_scanner.flags.probe_nmap_flags)."""
    return ['nmap', *probe_nmap_flags(port, service), str(ip)]


# ----------------------------------------------------------------------------- fetching (one bounded GET, same gates as every probe)

def challenge_of(response):
    """The edge that challenged or blocked this answer ('' when it is the site's own answer): Cloudflare's challenge header or page, an
    Akamai, Sucuri or Imperva block page, or a 202, 403, 429 or 503 an edge sent with no origin signature. cvENGINE never tries to get past
    one; it records that the edge answered and says what the owner can allow."""
    headers = {k.lower(): v for k, v in (response.get('headers') or {}).items()}
    body = (response.get('body') or '')[:20000]
    lowered = body.lower()
    if headers.get('cf-mitigated') == 'challenge' or 'cf-browser-verification' in lowered or '_cf_chl_opt' in lowered \
            or ('just a moment' in lowered and 'cloudflare' in lowered):
        return 'Cloudflare'
    if 'sucuri website firewall' in lowered or 'access denied - sucuri' in lowered:
        return 'Sucuri'
    if 'incapsula incident' in lowered or '_incapsula_' in lowered:
        return 'Imperva'
    if 'reference #' in lowered and 'edgesuite' in lowered:
        return 'Akamai'
    status = response.get('status') or 0
    edges = versions.edges_from_headers(headers)
    if status in EDGE_STATUSES and edges and not (response.get('title') or '').strip():
        return edges[0]
    return ''


def _permitted(host, project):
    """The gate every probe request passes, at the first request and at every redirect: a safe address, and not a name the organization
    excluded for good or an archived host (a redirect must not lead the probe where a scan may not go)."""
    from cveFeed import route_auth
    from cveFeed.archive_rediscovery import archived_names
    from cveFeed.exclusions import is_excluded
    if not route_auth.host_allowed(host, project):
        return False
    return not (project and (is_excluded(project, host) or host.lower().rstrip('.') in archived_names(project)))


# ----------------------------------------------------------------------------- reading answers (pure)

def as_line(o):
    """Observation ``o``, or, when the version it states names a release line of the product ("Apache/2.4"), the same as the range it is: no version, outcome
    ``range`` (``version_spans.line_of``)."""
    from cveFeed import edge_builds, version_spans
    line = version_spans.line_evidence(o['product'], o['version']) if o['kind'] == 'version' and o['version'] and o['outcome'] == 'found' else None
    return {**o, 'version': '', 'outcome': edge_builds.RANGE_OUTCOME, 'evidence': {**(o['evidence'] or {}), 'range': line}} if line else o


def _observation(kind, product, version='', variant='', outcome='found', confidence=0.0, source='', port=0, url='', evidence=None):
    return {'kind': kind, 'product': str(product)[:120], 'version': str(version)[:100], 'variant': str(variant)[:60], 'outcome': outcome,
            'confidence': confidence, 'source': str(source)[:48], 'port': port, 'url': str(url)[:500], 'evidence': evidence or {}}


def _where(response, where):
    if where == 'body':
        return (response.get('body') or '')[:BODY_SCAN]
    if where == 'title':
        return response.get('title') or ''
    return str((response.get('headers') or {}).get(where.split(':', 1)[1], ''))


def apply_rules(probe, responses):
    """Observations from the probe's data rules over ``responses`` (one response dict per request, in order, None for a request that failed). A probe
    marked ``errors_only`` reads no page answered 2xx: a site that serves its own page for every path may write about any server."""
    out = []
    for rule in probe.get('rules', ()):
        index = rule['request']
        response = responses[index] if index < len(responses) else None
        if not response or response.get('challenge'):  # an edge's challenge page says nothing about the site behind it
            continue
        if probe.get('errors_only') and 200 <= (response.get('status') or 0) < 300:
            continue
        found = rule['_re'].search(_where(response, rule['where']))
        if not found:
            continue
        number = rule.get('version')
        version = ''
        if isinstance(number, tuple):
            version = '.'.join(found.group(i) for i in number)
        elif number:
            version = found.group(number)
        out.append(_observation(rule['kind'], rule['product'], version, rule.get('variant', ''), rule.get('outcome', 'found'),
                                rule['confidence'], rule['source'], url=probe['requests'][index][1]))
    return out


def observations_from_page(response, source_prefix='page'):
    """Versions and markers a front page states, as observations: its headers (Server and modules, X-Powered-By, ASP.NET and framework
    headers, Via), every generator tag, the library versions in script names and the edge that answered. A product named with no version is
    ``hidden``, not guessed."""
    out = []
    headers = response.get('headers') or {}
    seen = set()

    def add(name, source):
        base, _, version = name.partition(':')
        if (base.lower(), version) in seen:
            return
        seen.add((base.lower(), version))
        hint = source == 'script:filename'  # a library version a script's file name carries: a hint (cveFeed.js_libraries)
        out.append(_observation('version', base, version, outcome='found' if version else 'hidden',
                                confidence=(js_libraries.CONFIDENCE['filename'] if hint else 0.9) if version else 0.7, source=source, url='/'))
    scripts = js_libraries.script_sources(response.get('body', ''), response.get('final_url') or response.get('url', ''))[0]
    found = fingerprint.from_response(response.get('server', ''), response.get('powered_by', ''), response.get('body', ''),
                                      response.get('content_type', ''), from_scripts=js_libraries.script_fingerprints(scripts), headers=headers)
    for item in found:
        add(item['name'], item['source'])
    for product in cms.SOURCES:  # a version the front page already carries (Drupal's core scripts); WordPress has its own probe
        if product != 'WordPress':
            version, label = cms.best(product, [('/', response)])
            if version:
                add(f'{product}:{version}', label)
    stated = {o['product'].lower() for o in out if o['kind'] == 'version' and o['version']}
    out = [o for o in out if not (o['kind'] == 'version' and not o['version'] and o['product'].lower() in stated)]  # a version replaces the bare name
    for provider in versions.edges_from_headers({**headers, 'server': response.get('server', '')}):
        out.append(_observation('edge', provider, outcome='edge', confidence=0.8, source='header:edge', url='/'))
    # a link to a .php URL is no evidence of PHP: one elsewhere is dropped, a same-origin one is a lead unless the server confirms PHP (cveFeed.php_tells)
    return php_tells.judge_observations(out, response=response)


def next_version(body):
    """The Next.js version a framework script states (``window.next={version:"14.1.0"}``), or ''."""
    found = re.search(r'\bnext\s{0,8}=\s{0,8}\{\s{0,8}version\s{0,8}:\s{0,8}["\'](\d+\.\d+\.\d+[\w.-]{0,20})["\']', body or '')
    return found.group(1) if found else ''


def _wordpress_signals(responses):
    """``(signals, version)`` for the WordPress probe: every signature found in a response's headers or body, and the core version a
    generator tag, a readme or a core asset states."""
    signals, generator = [], ''
    for path, response in responses:
        if not response:
            continue
        headers = {k.lower(): v for k, v in (response.get('headers') or {}).items()}
        body = (response.get('body') or '')[:BODY_SCAN]
        link = headers.get('link', '').replace("'", '"')
        if 'rel="https://api.w.org/"' in link:
            signals.append(('header:link-api.w.org', path))
        if 'xmlrpc.php' in headers.get('x-pingback', ''):
            signals.append(('header:x-pingback', path))
        if path == '/wp-login.php' and re.search(r'id=["\']loginform["\']|name=["\']log["\']|wp-submit', body):
            signals.append(('body:login-form', path))
        if path.startswith('/wp-json') and re.search(r'"namespaces"\s*:\s*\[|"wp/v2"|"code"\s*:\s*"rest_', body):
            signals.append(('body:rest-api', path))
        if path == '/' and re.search(r'/wp-content/|/wp-includes/', body):
            signals.append(('body:wp-content', path))
        for product, found in versions.generator_tags(body if path == '/' else ''):
            if product.lower() == 'wordpress':
                signals.append(('meta:generator', path))
                generator = generator or found
    # the version: the generator tag, the core's own versioned assets, the feed, the readme (cvengine_scanner.cms: best source wins, a library's ?ver= never)
    pages = [(path, response) for path, response in responses if response and not (path == '/readme.html' and 'wordpress' not in (response.get('body') or '').lower())]
    candidates = cms.read('WordPress', pages) + ([(generator, 'meta:generator', 0.9)] if generator else [])
    candidates.sort(key=lambda c: -c[2])
    if any(label.startswith('asset:') for _v, label, _c in candidates):
        signals.append(('body:core-asset-ver', '/'))
    return signals, (candidates[0][0] if candidates else '')


# ----------------------------------------------------------------------------- running one probe

def allowed_names(sub):
    names = {sub.name.lower()}
    domain = getattr(sub, 'target_domain', None)
    if domain is not None:
        apex = domain.name.lower()
        names |= {apex, f'www.{apex}'}
    if sub.name.lower().startswith('www.'):
        names.add(sub.name.lower()[4:])
    else:
        names.add(f'www.{sub.name.lower()}')
    return names


def observations_from_nmap(inventory, port):
    """Observations of the version probe from the parsed report of one port: the product and version (``hidden`` when nmap
    names the product only), the Server header the http-server-header script printed and every generator tag."""
    from cveFeed.correlation import parse_cpe
    record = next((p for host in inventory for p in host['ports'] if p['number'] == port), None)
    if record is None or record.get('state') != 'open':
        return []
    out = []
    if record['product']:
        version = record['version'] or next((c[2] for c in (parse_cpe(x) for x in record.get('cpes') or []) if c and c[2]), '')
        out.append(_observation('version', record['product'], version, outcome='found' if version else 'hidden',
                                confidence=0.9 if record['method'] == 'probed' else 0.4, source='nmap:-sV --version-all', port=port,
                                evidence={'extrainfo': record['service_extra'][:100], 'method': record['method'], 'tunnel': record['tunnel'],
                                          'cpe': record['cpe'][:120]}))
    scripts = record.get('scripts') or {}
    lines = scripts.get('http-server-header', '').splitlines() + re.findall(r'(?im)^\s*Server:\s*(.+)$', scripts.get('http-headers', ''))
    for line in lines[:4]:
        for item in versions.parse_server_header(line)['components']:
            base, _, version = item['name'].partition(':')
            out.append(_observation('version', base, version, outcome='found' if version else 'hidden', confidence=0.85,
                                    source='nmap:http-server-header', port=port))
    for product, version in filter(None, (versions.parse_generator(line) for line in scripts.get('http-generator', '').splitlines()[:4])):
        out.append(_observation('version', product, version, outcome='found' if version else 'hidden', confidence=0.8,
                                source='nmap:http-generator', port=port))
    return out


def nmap_scripts(service=''):
    """The reviewed scripts the version probe runs for ``service``, as a list of names (``probe_nmap_flags``, cvengine_scanner.flags)."""
    flags = probe_nmap_flags(1, service)
    return flags[flags.index('--script') + 1].split(',')


def _sentinel_nmap_probe(project_id, target, scan=None):
    """The version probe of ``target`` on a scanner (an ``nmap_verify`` task: ``--version-all`` with the same safe scripts as ``nmap_argv``): the host
    records cut to the probed address. Raises ``ScannerUnavailable`` when no scanner can take it: the probe never runs here."""
    from agentapi import sentinel_dispatch
    task = sentinel_dispatch.nmap_verify_target(target['ip'], [target['port']], version_all=True, scripts=nmap_scripts(target.get('service', '')),
                                                host_timeout=90)
    return sentinel_dispatch.try_nmap_verify(sentinel_dispatch._project_of(project_id), task, scan=scan)  # ``scan``: a person's own is always run


# ----------------------------------------------------------------------------- recording

OBS_KEY = ('project_id', 'host', 'probe', 'port', 'kind', 'product')  # the ProbeObservation unique key
OBS_CHUNK = 500  # rows per statement when ``upsert_many`` writes


def _obs_key(values):
    """The unique key of an observation (a lookup dict or a row), with each part as the database compares it (a port of ``'443'`` is 443)."""
    from cveFeed.models import ProbeObservation
    get = values.get if isinstance(values, dict) else (lambda name: getattr(values, name))
    return tuple(ProbeObservation._meta.get_field(name).get_prep_value(get(name)) for name in OBS_KEY)


def _json_value(value):
    try:
        return json.loads(json.dumps(value))
    except (TypeError, ValueError):
        return value  # JSON cannot hold it: it compares unequal and is written, as before


def _same(row, name, value):
    from django.db.models import JSONField
    field = row._meta.get_field(name)
    current = getattr(row, field.attname)
    if isinstance(field, JSONField):
        return _json_value(current) == _json_value(value)
    return current == value


def upsert_many(rows, existing=None):
    """``ProbeObservation.objects.update_or_create(**lookup, defaults=defaults)`` for each ``(lookup, defaults)`` of ``rows``, in batches, with the
    same end state. ``lookup`` names the unique key (``OBS_KEY``); ``defaults`` usually carries ``observed_at``.

    The rows of those keys are read in one query (or taken from ``existing``, when the caller already read every row of these keys). A new row and a
    row whose defaults changed are written with one INSERT ... ON CONFLICT DO UPDATE per batch (a row a parallel run made, or removed, in between ends as
    ``update_or_create`` left it). A row found again with the same defaults is not rewritten: only its ``observed_at`` moves, in one UPDATE for the
    batch, so its evidence JSON is not written again on every pass. Returns the rows in the order of ``rows`` (a key named twice is one row, with the
    last defaults, as the second ``update_or_create`` left it)."""
    from cveFeed.models import ProbeObservation
    if not rows:
        return []
    current = {}
    if existing is None:
        lookups = [lookup for lookup, _ in rows]
        existing = ProbeObservation.objects.filter(project_id__in={l['project_id'] for l in lookups}, host__in={l['host'] for l in lookups},
                                                   probe__in={l['probe'] for l in lookups})
    for row in existing:
        current[_obs_key(row)] = row
    out, write, touch = [], {}, {}
    for lookup, defaults in rows:
        key = _obs_key(lookup)
        row = current.get(key)
        if row is None:
            row = current[key] = ProbeObservation(**lookup, **defaults)
            write[key] = (row, set(defaults))
        else:
            changed = any(not _same(row, name, value) for name, value in defaults.items() if name != 'observed_at')
            for name, value in defaults.items():
                setattr(row, name, value)
            if key in write:
                write[key][1].update(defaults)
            elif changed:
                write[key] = (row, set(defaults))
                touch.pop(key, None)
            elif 'observed_at' in defaults:
                touch[key] = row
        out.append(row)
    groups = {}
    for key, (row, fields) in write.items():
        groups.setdefault(tuple(sorted(fields)), []).append((key, row))
    unique = ['project', 'host', 'probe', 'port', 'kind', 'product']
    for fields, members in groups.items():
        # a stored row is written through a copy holding the key and the defaults: the copy is what a create would insert, and on conflict only
        # ``fields`` (the defaults) are set on the stored row, exactly what update_or_create wrote
        batch = [row if row.pk is None else ProbeObservation(**dict(zip(OBS_KEY, key)), **{f: getattr(row, f) for f in fields})
                 for key, row in members]
        ProbeObservation.objects.bulk_create(batch, batch_size=OBS_CHUNK, update_conflicts=True, unique_fields=unique, update_fields=list(fields))
        for (_key, row), written in zip(members, batch):
            if row.pk is None:
                row.pk = written.pk
    by_time = {}
    for row in touch.values():
        by_time.setdefault(row.observed_at, []).append(row.pk)
    for observed_at, ids in by_time.items():
        for i in range(0, len(ids), OBS_CHUNK):
            ProbeObservation.objects.filter(pk__in=ids[i:i + OBS_CHUNK]).update(observed_at=observed_at)
    return out


def best_of(observations):
    """``observations`` with one per stored row (port, kind, product): the one that states a version, then the more confident. One nmap report names nginx
    three times (its own match, the Server header, the generator); written in order, the last one won, so a header without a version erased the
    version nmap had just read."""
    out = {}
    for o in observations:
        key = (int(o['port'] or 0), o['kind'], o['product'])
        held = out.get(key)
        if held is None or (bool(o['version']), o.get('outcome') == 'range', o['confidence']) > (bool(held['version']), held.get('outcome') == 'range', held['confidence']):
            out[key] = o
    return list(out.values())


def _with_earlier(project_id, host, probe_id, observations, now, existing):
    """``observations`` where one that states no version keeps, in ``evidence.earlier``, the version the same read stated before and when
    (``cveFeed.service_records`` shows it, dated): the answer changed, and what it said is not forgotten."""
    if not any(o['kind'] == 'version' and not o['version'] for o in observations):
        return observations
    if existing is None:
        from cveFeed.models import ProbeObservation
        existing = ProbeObservation.objects.filter(project_id=project_id, host=host, probe=probe_id, kind='version')
    before = {(row.port, row.product): row for row in existing if row.kind == 'version'}
    out = []
    for o in observations:
        row = before.get((int(o['port'] or 0), o['product'])) if o['kind'] == 'version' and not o['version'] else None
        held = (row.evidence or {}).get('earlier') if row is not None and isinstance(row.evidence, dict) else None
        if row is not None and row.version:
            held = {'version': row.version, 'read_at': row.observed_at.isoformat(), 'omitted_at': now.isoformat()}
        out.append({**o, 'evidence': {**(o['evidence'] or {}), 'earlier': held}} if held else o)
    return out


def address_now(domain_id, host):
    """The one address the newest row of ``host`` (lower case) in the target has, or '' when it has none or several: which of them answered is not known then."""
    from startScan.models import Subdomain
    newest = Subdomain.objects.filter(target_domain_id=domain_id, name=host).order_by('-id').values('pk')[:1]
    found = {a for a in Subdomain.objects.filter(pk__in=newest).values_list('ip_addresses__address', flat=True) if a}
    return found.pop() if len(found) == 1 else ''


def record(project_id, domain_id, host, probe_id, observations, now=None, existing=None, address=None):
    """Store ``observations`` for a host (one row per probe, port, kind and product, ``best_of`` them; a repeat updates it, so a version that
    disappeared is replaced by ``hidden``, which keeps the earlier one and its date in ``evidence.earlier``). Returns the rows. ``existing``: every stored row of this host and probe, when the caller already read them
    (``upsert_many``); a row seen again unchanged only has its ``observed_at`` moved. ``address``: where it was read. None: looked up, or not known when ``existing`` is given (such a caller
    reads in bulk and passes it)."""
    now = now or timezone.now()
    host = host.lower()
    observations = _with_earlier(project_id, host, probe_id, best_of([as_line(o) for o in observations]), now, existing)
    if address is None:
        address = address_now(domain_id, host) if observations and existing is None else ''
    return upsert_many([({'project_id': project_id, 'host': host, 'probe': probe_id, 'port': o['port'], 'kind': o['kind'], 'product': o['product']},
                         {'domain_id': domain_id, 'version': o['version'], 'variant': o['variant'], 'url': o['url'], 'outcome': o['outcome'], 'address': address[:64],
                          'confidence': o['confidence'], 'source': o['source'], 'evidence': o['evidence'], 'observed_at': o.get('observed_at') or now})
                        for o in observations], existing=existing)


def technology_names(observations):
    """The Technology names a set of observations adds to a host: a stated version ("nginx:1.24.0"), WordPress and any identity variant
    that is a product of its own. A hidden version adds nothing (the lead stays a lead), and an edge is a hosting fact, not a technology."""
    names = []
    for o in observations:
        library = (o.get('evidence') or {}).get('library') if isinstance(o.get('evidence'), dict) else None
        if o['kind'] == 'version' and isinstance(library, dict) and library.get('tech_names'):
            names += [str(n)[:500] for n in library['tech_names'] if ':' in str(n)]  # the effective copy, or each copy of an unresolved set
        elif o['kind'] == 'version' and o['product'] == JAVA_RUNTIME:
            continue  # the JVM a page states is a Java runtime reading of its own (cveFeed.java_runtime), never a technology
        elif o['kind'] == 'version' and isinstance(o.get('evidence'), dict) and o['evidence'].get('on_port'):
            continue  # a version the port row itself states (cveFeed.network_detection filled it): the port is matched, not a second technology
        elif o['kind'] == 'version' and o['outcome'] == 'found' and o['version']:
            names.append(f"{o['product']}:{o['version']}")
        elif o['kind'] == 'wordpress' and o['outcome'] == 'found':
            names.append(f"WordPress:{o['version']}" if o['version'] else 'WordPress')
        elif o['kind'] == 'identity' and o['variant'] and o['variant'] not in PLAIN_VARIANTS.values() and o['variant'] != 'kubernetes-ingress':
            names.append(o['variant'])
    return list(dict.fromkeys(names))


def apply_to_subdomain(sub, observations, source=None):
    """Add the observations' technologies to the host row so correlation reads them like any detected technology, linked under ``source``
    (``cveFeed.tech_links``: the probes', ``probe``, by default); a technology the host already has is confirmed (its link's time). Returns how
    many were new."""
    from cveFeed import tech_links, tech_rows
    names = technology_names(observations)
    if not names:
        return 0
    # one row per spelling (cveFeed.tech_rows)
    return tech_links.link_host(sub, [tech_rows.technology(name) for name in names], source or tech_links.PROBE)


def apply_known(scan):
    """Give this scan's host rows the technologies earlier probes found: hosts are stored once per scan, so a fresh row starts without
    what an earlier probe added. Only observations seen inside the TTL, and a version read from a stored page (``cveFeed.stored_pages``) only while the host
    still has the address of that page. Returns the number of technologies added."""
    from cveFeed import ledger
    from cveFeed.models import ProbeObservation
    from startScan.models import Subdomain
    project = scan.domain.project_id
    cutoff = timezone.now() - timedelta(seconds=ledger.ttl(SERVICE) * 4)
    by_host = {}
    # only what a probe read (not the candidate signals or the WordPress scan's state rows): a hint is never turned into a technology; a product a
    # version source read (cveFeed.version_sources, probe vsrc:<entry>) is one too
    from django.db.models import Q
    read = Q(probe__in=list(BY_ID)) | Q(probe__startswith='vsrc:', kind='version')
    from cveFeed import tech_links
    for row in ProbeObservation.objects.filter(read, project_id=project, outcome='found', observed_at__gte=cutoff):
        source = tech_links.VERSION_SOURCE if row.probe.startswith('vsrc:') else tech_links.PROBE
        by_host.setdefault(row.host, {}).setdefault(source, []).append({
            'kind': row.kind, 'product': row.product, 'version': row.version, 'variant': row.variant, 'outcome': row.outcome, 'evidence': row.evidence or {},
            'read_on': row.address if isinstance(row.evidence, dict) and row.evidence.get('page') else ''})
    added = 0
    for sub in Subdomain.objects.filter(scan_history=scan, name__in=list(by_host)).prefetch_related('technologies'):
        for source, observations in sorted(by_host.get(sub.name.lower(), {}).items()):
            if any(o['read_on'] for o in observations):
                here = {ip.address for ip in sub.ip_addresses.all()}
                observations = [o for o in observations if not o['read_on'] or not here or o['read_on'] in here]
            added += apply_to_subdomain(sub, observations, source)
    return added


def recorrelate(sub):
    """Correlate one host again, now that a probe changed what is known about it, so a found version gives its versioned matches (or
    closes a candidate it contradicts). Best effort: the probe's own result stands without it."""
    from cveFeed import correlation
    try:
        cve_by_id, index = correlation.cve_pool()
        return correlation.correlate_subdomains([sub], index, cve_by_id)[1]
    except Exception:  # noqa: BLE001
        logger.exception('could not correlate %s after a probe', sub.pk)
        return 0


# ----------------------------------------------------------------------------- identity: a look-alike product is not the advisory's product

def lookalike_conflict(sub, match):
    """The reason a CVE match names a product that a probe showed this host does not run, or ''. It applies only when the sighting that made
    the match is the bare base product (a technology or port named just "nginx"), a probe identified the plain product with confidence, and
    nothing else on the host (a technology, a port, another probe) says the look-alike itself runs there: a host that really runs nginx-ui
    behind a plain nginx front is not cleared of an nginx-ui advisory. Deterministic, and only on a positive identification."""
    from cveFeed.correlation import affected_product_tokens, clean_affected
    from cveFeed.models import ProbeObservation
    from startScan.models import open_ports
    project_id = sub.target_domain.project_id
    base = _token(match.matched_product)
    if base not in LOOKALIKES:
        return ''
    rows = ProbeObservation.objects.filter(project_id=project_id, host=sub.name.lower(), kind='identity')
    if not rows.filter(variant=PLAIN_VARIANTS[base], outcome='found', confidence__gte=0.7).exists():
        return ''
    if rows.filter(variant__in=LOOKALIKE_VARIANTS[base]).exists():
        return ''
    seen = [_token(t.name.partition(':')[0]) for t in sub.technologies.all()]
    seen += [_token(p.product) for ip in sub.ip_addresses.all() for p in open_ports(ip)]
    if any(token in LOOKALIKES[base] for token in seen):
        return ''
    tokens = {t for item in clean_affected(match.cve_entry.affected) if isinstance(item, dict) for t in affected_product_tokens(item)}
    if tokens and all(t in LOOKALIKES[base] for t in tokens if base in t):
        names = ', '.join(sorted(t for t in tokens if base in t))
        return (f'A probe identified the software on this host as {base} (its own error page), not the product this advisory names '
                f'({names}); the name {base} appears in both but they are different software.')
    return ''


# ----------------------------------------------------------------------------- the pipeline stage and the validation check

def _int_env(name, default):
    try:
        return max(1, int(os.environ.get(name, '')))
    except ValueError:
        return default


def max_hosts():
    return _int_env('CVENGINE_PROBE_MAX_HOSTS', 60)


def run_one(project_id, domain_id, sub, entry, scan=None):
    """Run one planned probe (``plan_for_host`` entry) on ``sub`` through a Sentinel, store what it found, apply it, and return the observations. The
    http family is a ``http_probe`` task (``agentapi.probe_dispatch.try_http_probes``: ``ScannerUnavailable`` when no Sentinel can take it, so
    nothing is recorded); the nmap family is a Sentinel's too."""
    probe_id, target = entry['probe'], entry['target']
    if BY_ID[probe_id]['family'] == 'nmap':
        from startScan.ip_rows import org_id_of_project

        from targetApp.target_types import is_scannable_ip
        if not is_scannable_ip(target['ip'], project=project_id):
            raise ValueError('probe destination is not allowed')

        from cveFeed import port_inventory
        inventory = _sentinel_nmap_probe(project_id, target, scan)
        found = observations_from_nmap(inventory, int(target['port']))
        # a port that did not answer comes back with no error and nothing found, as one that answers and hides its version may: the caller is told which it was
        entry['silent'] = not any(p['number'] == int(target['port']) and p.get('state') == 'open' for host in inventory for p in host['ports'])
        port_inventory.persist_inventory(inventory, source='nmap-probe', org_id=org_id_of_project(project_id))
        record(project_id, domain_id, sub.name, probe_id, found)
        if apply_to_subdomain(sub, found):
            recorrelate(sub)
        return found
    from agentapi import probe_dispatch
    from dashboard.models import Project
    asset = asset_key(sub.name, entry)
    if probe_id == 'error-page':
        held = web_answers.error_answer(project_id, sub.name, target['base'])
        if held is not None:
            return read_error_page(sub, target['base'], held, scan)  # the web identity read asked this page today
    answered = probe_dispatch.try_http_probes(Project.objects.get(pk=project_id), scan, [(sub, asset, entry)])
    found = answered.get(asset)
    if found is None or isinstance(found, Exception):
        raise found or RuntimeError('the scanner did not report this probe')
    return apply_remote(project_id, domain_id, sub, entry, found)


def summarize(found):
    """One line for the activity feed and a validation step: what the probe found, or that the product states no version."""
    parts = []
    for o in found:
        if o['kind'] == 'edge':
            parts.append(f"an edge answered ({o['product']})" if o['outcome'] == 'edge' else f"the edge {o['product']} challenged the request")
        elif o['kind'] == 'wordpress':
            parts.append({'found': f"WordPress{' ' + o['version'] if o['version'] else ''} (version not stated)" if not o['version'] else f"WordPress {o['version']}",
                          'absent': 'not WordPress', 'challenged': 'WordPress could not be checked: the edge challenged the scanner'}[o['outcome']])
        elif o['kind'] == 'identity':
            parts.append(f"{o['product']} is {o['variant']}")
        elif o['outcome'] == 'found':
            parts.append(f"{o['product']} {o['version']}")
        elif o['outcome'] == 'hidden':
            parts.append(f"{o['product']} states no version")
    return '; '.join(dict.fromkeys(parts))[:300] or 'nothing the probe could read'


# --- service feature reads (cveFeed.service_features; the Sentinel's probes.service_reads) -------------------------------------------------
FEATURE_SERVICE = 'service-features'  # the ledger service of a host's feature reads (7 days, inside service_features.FRESH)
WEB_FEATURES = ('http3', 'php_windows', 'webdav', 'vpn_fortinet', 'vpn_globalprotect', 'vpn_cisco', 'vpn_citrix', 'vpn_ivanti')
# the appliances whose portal is read, only on a host already identified as that vendor (a technology, a port's product or the host's own name
# for it): no portal page is ever asked of a host nothing names as the vendor
VENDOR_READS = (
    ('vpn_fortinet', re.compile(r'forti ?gate|forti ?os\b|forti ?proxy|fortinet', re.I)),
    ('vpn_globalprotect', re.compile(r'global ?protect|\bpan-?os\b|palo ?alto', re.I)),
    ('vpn_cisco', re.compile(r'adaptive security appliance|\bcisco[ _-]?(?:asa|ftd)\b|firepower threat defense|secure firewall (?:asa|threat)|webvpn|anyconnect', re.I)),
    ('vpn_citrix', re.compile(r'netscaler|citrix[ _-]?(?:adc|gateway|access gateway)', re.I)),
    ('vpn_ivanti', re.compile(r'pulse[ _-]?(?:connect[ _-]?)?secure|ivanti[ _-]?connect[ _-]?secure|\bconnect secure\b', re.I)),
)
# web servers whose CVEs include ones that need a feature these reads cover (WebDAV in IIS and Apache, HTTP/3 in nginx, PHP on Windows)
FEATURE_SERVERS = re.compile(r'\biis\b|internet ?information|apache|httpd|nginx|openresty|\bphp\b|litespeed', re.I)


def _host_words(sub):
    """What the host is known to run, as one text: its technologies and its ports' service names and products (prefetched)."""
    words = [t.name for t in sub.technologies.all()]
    for ip in sub.ip_addresses.all():
        for port in ip.ports.all():
            words += [port.service_name or '', port.product or '']
    return ' '.join(w for w in words if w)[:4000]


def features_needed(project_id, names):
    """``{host name: {feature}}``: the web features the current CVE matches of ``names`` need (``service_features.requirements``), one query."""
    from cveFeed import correlation, service_features
    from cveFeed.models import CVEMatch
    needing = service_features.index()
    if not needing or not names:
        return {}
    out = {}
    rows = (CVEMatch.objects.filter(subdomain__target_domain__project_id=project_id, subdomain__name__in=list(names), cve_entry_id__in=list(needing))
            .filter(correlation.latest_scan_q('subdomain__')).values_list('subdomain__name', 'cve_entry_id'))
    for name, cve_id in rows:
        wanted = {f for f in needing.get(cve_id, {}) if f in WEB_FEATURES}
        if wanted:
            out.setdefault(name.lower(), set()).update(wanted)
    return out


def feature_entry(sub, needed=(), edge_fronted=False):
    """The planned feature read of ``sub`` (a ``headers-root`` probe of its first web base carrying ``features``), or None. Planned for a host an
    appliance vendor is named on (its portal is read), a host whose current matches need a web feature, or one that runs a web server whose
    advisories do (IIS, Apache, nginx, PHP). The front page gives HTTP/3 and PHP on Windows with no request of its own; one OPTIONS gives WebDAV
    (``webdav``), and each vendor's portal page and one control path its ``vpn_*`` read. Not for a host an edge answers for: the edge would
    answer every read, and its readings are unknown anyway (``service_features.Server.edge_sensitive``)."""
    from cveFeed import route_auth
    if edge_fronted:
        return None
    bases = route_auth.web_bases(sub)
    if not bases:
        return None
    words = _host_words(sub)
    vendors = [read for read, pattern in VENDOR_READS if pattern.search(words) or pattern.search(sub.name or '')]
    if not (vendors or set(needed) or FEATURE_SERVERS.search(words)):
        return None
    return {'probe': 'headers-root', 'label': 'Service features (HTTP/3, PHP on Windows, WebDAV' + (', VPN portal' if vendors else '') + ')',
            'family': 'http', 'target': {'base': bases[0]}, 'for': ['service features'], 'features': ['webdav', *vendors], 'feature_only': True}


def feature_asset(host, entry):
    return f"{host.lower()}|features|{entry['target']['base']}"


@ledger.reads
def run_for_scan(scan_id, force=False):
    """The pipeline stage: for each host of the scan with unversioned products or unidentified ports, run the probes ``plan_for_host`` picks
    (at most MAX_PROBES_PER_HOST that are due; the http probes are a Sentinel's: ``http_probe``), inside the ledger TTL and ``max_hosts`` per scan, honouring exclusions, scan stop and pause. Returns ``{'hosts', 'probes', 'versions', 'reused', 'errors'}``."""
    from cveFeed import activity, host_context, ledger
    from cveFeed.nuclei_scan import scan_targets
    from cvengine import resources
    from startScan.models import ScanHistory, Subdomain
    scan = ScanHistory.objects.select_related('domain').get(pk=scan_id)
    project, domain = scan.domain.project_id, scan.domain
    reused = apply_known(scan)
    allowed, _ips, _ports = scan_targets(scan)  # the same filter every stage uses: excluded, archived and blocked names are not targets
    stats = {'hosts': 0, 'probes': 0, 'versions': 0, 'reused': reused, 'errors': 0}
    subs = Subdomain.objects.filter(scan_history=scan, name__in=allowed).prefetch_related('technologies', 'ip_addresses__ports', 'waf')
    due = []
    needed = features_needed(project, set(subs.values_list('name', flat=True)))  # the names only: the loop below reads the rows and their prefetches once
    identity_runs = _identity_reads_run(domain.project)
    rows = list(subs.select_related('target_domain').order_by('name'))
    if identity_runs:
        web_answers.prefetch(rows)
    for sub in rows:
        leads = leads_for(sub) + identity_leads(sub) + unidentified_port_leads(sub)
        todo = {}
        edge = host_context.edge_for(sub, project)
        fronted = edge['fronted']
        if leads:
            plan = plan_for_host(sub, leads, edge_fronted=fronted, limit=None, edge_verified=edge['verified'])
            plan = plan if force else [e for e in plan if not _said_nothing(project, sub.name, e)]
            assets = {asset_key(sub.name, e): e for e in plan}
            assets = without_shared_pages(sub, assets, force=force) if identity_runs else assets
            covered = set() if force else ledger.fresh(SERVICE, assets, project)
            # the cap counts what is due, in plan order: a port no product was named on is probed once the products' probes are fresh in the
            # ledger, never in their place
            todo = dict(itertools.islice(((a, e) for a, e in assets.items() if ledger._norm(a) not in covered), MAX_PROBES_PER_HOST))
        _add_feature_read(sub, todo, needed.get(sub.name.lower(), ()), fronted, project, force)
        if todo:
            due.append((sub, todo))
    # hosts with nothing due were dropped above, so the cap below cuts only work that is due: the never-probed and longest-waiting go first
    history = ledger.last_run(SERVICE, [a for _s, todo in due for a in todo], project)
    epoch = timezone.now() - timedelta(days=36500)
    due.sort(key=lambda item: min((history.get(ledger._norm(a)) or epoch) for a in item[1]))
    due = due[:max_hosts()]
    if not due:
        return stats
    if resources.abort_requested(scan_id) or resources.global_pause_requested(fail_closed=True):
        return stats  # nothing is handed to a scanner for a scan that was stopped or while scanning is paused: the probes stay due
    running = activity.log('run_check', f'Version and identity probes for {len(due)} host(s) of {domain.name}', project=project,
                           status='running', scan_id=scan.id)
    # the http probes go to a Sentinel (agentapi.probe_dispatch); this server runs none: with no scanner able to take them they stay due
    remote, waiting = _remote_http(scan, due)
    if waiting:
        stats['waiting'] = True
    for sub, todo in due:
        if resources.abort_requested(scan_id) or resources.global_pause_requested(fail_closed=True):
            break
        ran = False
        for asset, entry in todo.items():
            if waiting and BY_ID[entry['probe']]['family'] == 'http':
                continue  # no scanner can take it and it may not run here: it stays due
            try:
                if BY_ID[entry['probe']]['family'] == 'http':
                    found = remote.get(asset)
                    if found is None or isinstance(found, Exception):
                        raise found or RuntimeError('the scanner did not report this probe')
                    found = apply_remote(project, domain.id, sub, entry, found)
                else:
                    found = run_one(project, domain.id, sub, entry, scan=scan)
            except resources.ScannerUnavailable as exc:  # held here, or waiting for a scanner: not run, not failed, still due
                logger.info('probe %s on host %s held: %s', entry['probe'], sub.pk, exc)
                stats['held'] = stats.get('held', 0) + 1
                continue
            except Exception as exc:  # noqa: BLE001 - one probe failing never stops the rest; it is retried next time, not recorded as clean
                logger.warning('probe %s failed on host %s: %s', entry['probe'], sub.pk, type(exc).__name__)
                ledger.record(FEATURE_SERVICE if entry.get('feature_only') else SERVICE, [asset], project, scan, 'failed')
                stats['errors'] += 1
                continue
            ledger.record(FEATURE_SERVICE if entry.get('feature_only') else SERVICE, [asset], project, scan)  # a challenged answer is a result too
            if entry.get('feature_asset'):  # the feature reads rode on this host's own headers-root probe
                ledger.record(FEATURE_SERVICE, [entry['feature_asset']], project, scan)
            stats['probes'] += 1
            stats['versions'] += sum(1 for o in found if o['kind'] == 'version' and o['outcome'] == 'found')
            ran = True
        stats['hosts'] += int(ran)
    activity.settle(running, 'done', message=(f'Probes for {domain.name}: {stats["probes"]} probe(s) on {stats["hosts"]} host(s), '
                                              f'{stats["versions"]} version(s) found' + ('; the web probes wait for a scanner' if waiting else '')),
                    **stats)
    return stats


def _identity_reads_run(project):
    """Whether the web identity read (``cveFeed.web_identity``) runs for ``project``: switched on, and a Sentinel can take its kind now."""
    from agentapi import sentinel_dispatch
    from cveFeed import version_sources
    if not version_sources.enabled():
        return False
    try:
        return bool(sentinel_dispatch.any_scanner_for(project, version_sources.KIND))
    except Exception:  # noqa: BLE001 - no answer is no Sentinel for it: the probe asks its own page
        logger.exception('could not look for a scanner of the web identity read')
        return False


def without_shared_pages(sub, assets, force=False):
    """``assets`` (``{asset: plan entry}``) without the pages another read answers or answered today, so one host is not asked a page twice in a day:

    * the error page probe: the web identity read asks every web port the same page and hands its answer to this probe's rules (``read_error_page``). A port
      it has not asked yet is left to it (its stage follows this one); a port it asked in the last day is not asked again. One it asked longer ago is
      probed: its page was longer than the excerpt that read keeps, and no version was in the excerpt. ``force`` (a re-test) probes such a port at once;
    * a probe of the front page (``web_answers.front_probes``) on a port whose front page the identity read asked in the last day: it waits for tomorrow;
    * either, on a port that sends everyone to another port: every page of it is the other port's."""
    from cveFeed import web_identity
    front_probes = web_answers.front_probes()
    if not any(e['probe'] == 'error-page' or e['probe'] in front_probes for e in assets.values()):
        return assets
    covered, answers = {_port_of_base(b) for b in web_identity.bases(sub)}, web_answers.stored(sub)
    since = timezone.now() - web_answers.SHARED_FOR

    def shared(entry):
        base, probe = entry['target'].get('base'), entry['probe']
        port = _port_of_base(base)
        if port not in covered or (probe != 'error-page' and probe not in front_probes):
            return False
        if probe not in web_answers.SITE_PROBES and web_answers.leads_away(sub, base):
            return True
        row = answers.get(port)
        held = row.evidence if row is not None and isinstance(row.evidence, dict) and row.observed_at >= since else {}
        if probe != 'error-page':
            return bool(held.get('front')) and not force
        return row is None or (bool(held) and not (force and (held.get('error_page') or {}).get('cut')))
    return {asset: entry for asset, entry in assets.items() if not shared(entry)}


def read_error_page(sub, base, answer, scan=None):
    """Read the error page the web identity read got from ``base`` (``answer``: ``path``, ``status``, ``headers``, ``text``) with the error page probe's rules, and
    store it as that probe's result. The probe is recorded as run, except when the excerpt was cut and no version was in it. Returns the observations."""
    from cvengine_scanner.probes import version_probes

    from cveFeed import ledger, service_signatures, source_versions, whole_text
    answer = whole_text.answer(answer)
    text = str(answer.get('text') or '')
    headers = {str(k).lower(): str(v) for k, v in (answer.get('headers') or {}).items()}
    response = {'status': answer.get('status') or 0, 'headers': headers, 'body': text, 'title': service_signatures.title_of(text)}
    entry = {'probe': 'error-page', 'target': {'base': base}}
    edge = challenge_of(response)
    if edge:
        found = [_observation('edge', edge, outcome='challenged', confidence=0.8, source='edge-challenge', url=PROBE_PATH)]
    else:
        found = apply_rules(BY_ID['error-page'], [response]) + version_probes.java_observations(response, 'error_page', PROBE_PATH)
        distribution = source_versions.distribution_of(text)
        if distribution:  # "Apache/2.4.41 (Ubuntu) Server at": the build's distribution goes with its version
            found = [{**o, 'evidence': {**o['evidence'], 'distribution': distribution}} if o['source'] == 'body:apache-error-page' else o for o in found]
    project_id = sub.target_domain.project_id
    found = apply_remote(project_id, sub.target_domain_id, sub, entry, found)
    if not answer.get('cut') or any(o['version'] for o in found):
        ledger.record(SERVICE, [asset_key(sub.name, entry)], project_id, scan)
    return found


def _said_nothing(project_id, host, entry):
    """Whether ``entry`` is a full nmap version scan whose last run, inside ``HIDDEN_RETRY_DAYS``, read the port's product with no version, or a web port that
    named nothing (``unnamed_web_leads``) and had this scan inside them."""
    if BY_ID[entry['probe']]['family'] != 'nmap':
        return False
    if re.match(r'^(?:ssl/)?https?$', (entry['target'].get('service') or '').lower()):
        from cveFeed import ledger
        asset = asset_key(host, entry)
        if ledger.still_due(SERVICE, [asset], project_id):
            return False  # the host changed after that run (``ledger.DUE``): the port is asked again, whatever it said before
        last = ledger.last_run(SERVICE, [asset], project_id).get(ledger._norm(asset))
        if last is not None and last >= timezone.now() - timedelta(days=HIDDEN_RETRY_DAYS):
            return True
    from cveFeed.models import ProbeObservation
    rows = ProbeObservation.objects.filter(project_id=project_id, host=host.lower(), probe=entry['probe'], port=entry['target']['port'], kind='version',
                                           observed_at__gte=timezone.now() - timedelta(days=HIDDEN_RETRY_DAYS))
    outcomes = set(rows.values_list('outcome', flat=True))
    return outcomes == {'hidden'}


def _add_feature_read(sub, todo, needed, fronted, project, force=False):
    """Add ``sub``'s feature read (``feature_entry``) to its due probes ``todo`` when the ledger says it is due: on the host's own
    ``headers-root`` probe of the same base when one is due (no second front page), else as an entry of its own. Outside the per-host cap."""
    from cveFeed import ledger
    entry = feature_entry(sub, needed, fronted)
    if entry is None:
        return
    asset = feature_asset(sub.name, entry)
    if not force and ledger._norm(asset) in ledger.fresh(FEATURE_SERVICE, {asset: entry}, project):
        return
    ride = next((e for e in todo.values() if e['probe'] == 'headers-root' and e['target'].get('base') == entry['target']['base']), None)
    if ride is not None:
        todo[next(a for a, e in todo.items() if e is ride)] = {**ride, 'features': entry['features'], 'feature_asset': asset}
    else:
        todo[asset] = entry


def _remote_http(scan, due):
    """``(answers, waiting)``: the http probes of ``due`` a Sentinel ran (``{asset: observations or the error}``, see
    ``agentapi.probe_dispatch.try_http_probes``), and whether they must wait because no scanner can take them (the kind never runs here)."""
    from agentapi import probe_dispatch
    from cvengine.resources import ScannerUnavailable
    planned = [(sub, asset, entry) for sub, todo in due for asset, entry in todo.items() if BY_ID[entry['probe']]['family'] == 'http']
    try:
        got = probe_dispatch.try_http_probes(scan.domain.project, scan, planned)
    except ScannerUnavailable as exc:
        logger.info('version probes of scan %s wait for a scanner: %s', scan.pk, exc)
        return {}, True
    return got, False


def _judge_php_link(project_id, host, probe_id, found):
    """``found`` with a ``.php`` link observation judged (``php_tells.judge_observations``): the host's stored routes say whether the server confirms
    PHP (one read, only when there is such an observation). The version row an earlier run stored for the link is removed: it is a lead now."""
    if not any(o.get('kind') == 'version' and php_tells.is_link_tell(o.get('product'), o.get('source')) for o in found):
        return found
    from cveFeed.models import ProbeObservation, RouteAuth
    ProbeObservation.objects.filter(project_id=project_id, host=host.lower(), probe=probe_id, kind='version', source=php_tells.LINK_SOURCE).delete()
    rows = RouteAuth.objects.filter(project_id=project_id, host=host.lower(), retired_at__isnull=True).values_list('url', 'http_status', 'auth_state', 'evidence')
    results = [(url, {'status': status, 'state': state, 'evidence': evidence or {}}) for url, status, state, evidence in rows]
    return php_tells.judge_observations(found, confirmed=php_tells.host_confirmation(results).get(host.lower(), ''),
                                        contrary=php_tells.host_contrary(results).get(host.lower(), ''))


def _on_port(project_id, host, entry, found):
    """``found`` with the port of the web base that was asked: a Sentinel's http probe names none, and a version stored for no port never reached the
    service it was read from. The row an earlier build stored for the same reading with port 0 goes. The WordPress probe is left as it is: its row
    is the site's state, which the WordPress scan keeps under port 0."""
    port = _port_of_base((entry.get('target') or {}).get('base'))
    if not port or entry['probe'] == 'wordpress-detect':
        return found
    found = [o if o['port'] else {**o, 'port': port} for o in found]
    if found:
        from cveFeed.models import ProbeObservation
        ProbeObservation.objects.filter(project_id=project_id, host=host.lower(), probe=entry['probe'], port=0,
                                        product__in=[o['product'] for o in found]).delete()
    return found


# what an error page rule of the Sentinel library read before it was anchored to the product's own page: an article could say the same words
_LOOSE_RULES = frozenset({'body:apache-error-page', 'body:tomcat-error-page', 'body:jetty-error-page', 'body:jbossweb-error-page', 'title:iis-detailed-error'})


def own_observations(sub, entry, found, own_port=False):
    """``found`` (a Sentinel's observations of one http probe) less what cannot be the asked port's own. ``own_port``: the Sentinel says that it stayed on the
    port and read error pages only. Without that word a probe that names a port's software is believed where the web route check saw the port answer for
    itself (``web_answers.placed``). A version the library's error page rules took from words any page can hold is believed, whatever the Sentinel, only where
    another read of that port names the same product: this server's own rules (``PROBES``) want the product's markup, the library's do not yet. What belongs to the site of the name (WordPress, its script libraries) is kept."""
    if entry['probe'] in web_answers.SITE_PROBES or not found:
        return found
    base = entry['target'].get('base') or ''
    if not own_port and not web_answers.placed(sub, base):
        return []
    if not own_port and any(path != '/' for _method, path in BY_ID[entry['probe']].get('requests', ())) and not web_answers.stays(sub, base):
        return []  # the route check saw "/" answered here, not the path this probe asked: port 80 may send it to 443
    if not any(o.get('source') in _LOOSE_RULES and o.get('version') for o in found):
        return found
    from cveFeed import service_records
    from cveFeed.models import ProbeObservation
    from startScan.models import open_ports
    port = _port_of_base(base)
    names = [p.product for ip in sub.ip_addresses.all() for p in open_ports(ip) if p.number == port and (p.product or '').strip()]
    names += ProbeObservation.objects.filter(project_id=sub.target_domain.project_id, host=sub.name.lower().rstrip('.'), port=port, kind='version').exclude(
        probe=entry['probe']).values_list('product', flat=True)
    known = {service_records.identify(name)[0] for name in names}
    return [o for o in found if not (o.get('source') in _LOOSE_RULES and o.get('version')) or service_records.identify(o.get('product'))[0] in known]


def _versions_held(project_id, host, probe_id):
    """``{(port, product): version}`` the stored rows of one probe state."""
    from cveFeed.models import ProbeObservation
    return {(port, product): version for port, product, version in ProbeObservation.objects.filter(
        project_id=project_id, host=host.lower(), probe=probe_id, kind='version').exclude(version='').values_list('port', 'product', 'version')}


def apply_remote(project_id, domain_id, sub, entry, found):
    """Store and apply what a Sentinel's run of one planned probe found (``run_one``'s second half: the observations are the scanner's). A page
    that stated the Java runtime (``Java runtime`` observations of the headers and error-page probes) becomes a Java runtime reading of the host.
    A page's ``.php`` link (``page:.php link``) is stored as a lead, or as PHP when the host's routes confirm it (``cveFeed.php_tells``)."""
    found = [as_line(o) for o in _judge_php_link(project_id, sub.name, entry['probe'], found)]
    found = _on_port(project_id, sub.name, entry, found)
    before = _versions_held(project_id, sub.name, entry['probe']) if any(o.get('kind') == 'version' for o in found) else {}
    record(project_id, domain_id, sub.name, entry['probe'], found)
    from cveFeed import tech_links
    held = {(o['port'], o['product']): o['version'] for o in found if o.get('kind') == 'version'}
    dropped = tech_links.drop_unstated(sub, [(product, version) for (port, product), version in before.items()
                                             if held.get((port, product), version) != version])
    added = apply_to_subdomain(sub, found)
    java = any(o.get('product') == JAVA_RUNTIME and o.get('outcome') == 'found' for o in found)
    if java:
        from cveFeed import java_runtime
        try:
            java_runtime.refresh_host(sub)
        except Exception:  # noqa: BLE001 - the probe's own result stands without it
            logger.exception('could not store the Java runtime a probe read on host %s', sub.pk)
    if added or java or dropped:
        recorrelate(sub)
    return found
