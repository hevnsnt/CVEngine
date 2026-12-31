"""A lab of realistic services for the inventory's measure: what each says on the wire, and what is true of it.

Each service is raw input only: the nmap ``<service>`` element of its port and the HTTP answers of its paths, as the products send them (nginx, Apache,
Tomcat and Python's http.server were captured from local containers; the others follow each product's documentation or source). ``run`` puts them through
the real stages: the scanner library's own nmap parser, route check, version probes and version reads answer from ``wire`` instead of a network, the server's
dispatcher, result cleaning and storage are untouched. Nothing here knows how the server reads an answer, so the same file measures any build of it:
``measure`` reads the port row where the build has no service record (``cveFeed.service_records``).
"""
import contextlib
import hashlib
from unittest import mock
from xml.sax.saxutils import quoteattr

from django.utils import timezone

EDGE, HIDDEN, STATED, RANGE, SILENT = 'edge', 'hidden', 'stated', 'range', 'silent'
EXPECTED = {EDGE: 'edge', HIDDEN: 'hidden', STATED: 'version', RANGE: 'range', SILENT: 'unidentified'}  # the outcome a service record gives each
NGINX = '<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>{}</center>\r\n</body>\r\n</html>\r\n'
APACHE = ('<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n'
          '<p>The requested URL was not found on this server.</p>\n{}</body></html>\n')
TOMCAT = ('<!doctype html><html lang="en"><head><title>HTTP Status 404 \u2013 Not Found</title><style type="text/css">body {{font-family:Tahoma,Arial,sans-serif;}} '
          'h1, h2, h3, b {{color:white;background-color:#525D76;}} h1 {{font-size:22px;}} h2 {{font-size:16px;}} h3 {{font-size:14px;}} p {{font-size:12px;}} '
          'a {{color:black;}} .line {{height:1px;background-color:#525D76;border:none;}}</style></head><body><h1>HTTP Status 404 \u2013 Not Found</h1>{}</body></html>')
TOMCAT_FULL = TOMCAT.format('<hr class="line" /><p><b>Type</b> Status Report</p><p><b>Message</b> Not found</p><p><b>Description</b> The origin server did not '
                            'find a current representation for the target resource or is not willing to disclose that one exists.</p><hr class="line" />'
                            '<h3>Apache Tomcat/9.0.30</h3>')
IIS_404 = ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\r\n<html xmlns="http://www.w3.org/1999/xhtml">'
           '\r\n<head>\r\n<title>404 - File or directory not found.</title></head><body><h1>Server Error</h1></body></html>')
HTTPSYS = ('<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN""http://www.w3.org/TR/html4/strict.dtd">\r\n<HTML><HEAD><TITLE>Not Found</TITLE></HEAD>\r\n<BODY>'
           '<h2>Not Found</h2>\r\n<hr><p>HTTP Error 404. The requested resource is not found.</p>\r\n</BODY></HTML>\r\n')
HTML = {'content-type': 'text/html'}
JSON = {'content-type': 'application/json'}


def page(body='', status=200, **headers):
    return status, {**HTML, **{k.replace('_', '-'): v for k, v in headers.items()}}, body


def web(front, error=None, **paths):
    """The answers of a site: its front page, its error page (every other path) and any path of its own."""
    return {'/': front, '*': error or front, **{k: v for k, v in paths.items()}}


def svc(name, port, service, truth, pages=None, techs=(), allowed=(), tls=False, address=None, also=()):
    """``service``: the attributes nmap's report gives the port. ``truth``: ``(what it discloses, product word, version)``. ``allowed``: other versions the
    service truly states (a module, a runtime, the application behind the server). ``also``: more ports of the same host."""
    return {'name': f'{name}.example.com', 'port': port, 'service': service, 'truth': truth, 'pages': pages, 'techs': techs, 'allowed': set(allowed), 'tls': tls,
            'address': address, 'also': also}


def http(product='', version='', extrainfo='', tls=False, cpe='', **more):
    return {'name': 'http', 'method': 'probed' if product else 'table', **({'product': product} if product else {}), **({'version': version} if version else {}),
            **({'extrainfo': extrainfo} if extrainfo else {}), **({'tunnel': 'ssl'} if tls else {}), 'cpe': cpe, **more}


def tcp(name, product='', version='', extrainfo='', cpe='', banner=''):
    return {'name': name, 'method': 'probed' if product else 'table', 'product': product, 'version': version, 'extrainfo': extrainfo, 'cpe': cpe, 'banner': banner}


UNNAMED_TLS = {'name': 'https', 'method': 'table'}  # nmap asked the address: no name in SNI, so the handshake was refused or a default page came back
NEXT_PAGE = '<!DOCTYPE html><html><head><script src="/_next/static/chunks/main-0123456789abcdef.js" defer=""></script></head><body><div id="__next"></div></body></html>'
OWA = '<!DOCTYPE HTML><html><head><title>Outlook</title><link rel="shortcut icon" href="/owa/auth/15.2.1544/themes/resources/favicon.ico" type="image/x-icon"></head></html>'
EXPORT_TOOL = ('<?xml version="1.0" encoding="utf-8"?><asmv1:assembly><assemblyIdentity name="microsoft.exchange.ediscovery.exporttool.application" version="15.2.1544.4" '
               'publicKeyToken="b1d1a6c45aa418ce" language="neutral" /></asmv1:assembly>')

SERVICES = (
    # --- nginx and what is built on it
    svc('nginx-sni', 443, UNNAMED_TLS, (STATED, 'nginx', '1.27.5'), web(page('<title>Welcome to nginx!</title>', server='nginx/1.27.5'),
                                                                       page(NGINX.format('nginx/1.27.5'), 404, server='nginx/1.27.5'))),
    svc('nginx-off', 443, http('nginx', tls=True), (HIDDEN, 'nginx', ''), web(page('<h1>Shop</h1>', server='nginx'), page(NGINX.format('nginx'), 404, server='nginx'))),
    svc('nginx-ubuntu', 80, http('nginx', '1.18.0', 'Ubuntu', cpe='cpe:/a:igor_sysoev:nginx:1.18.0'), (STATED, 'nginx', '1.18.0'),
        web(page('ok', server='nginx/1.18.0 (Ubuntu)'), page(NGINX.format('nginx/1.18.0 (Ubuntu)'), 404, server='nginx/1.18.0 (Ubuntu)'))),
    svc('nginx-alt', 9443, UNNAMED_TLS, (STATED, 'nginx', '1.22.1'), web(page('ok', server='nginx/1.22.1'), page(NGINX.format('nginx/1.22.1'), 404, server='nginx/1.22.1')),
        also=((443, UNNAMED_TLS, (HIDDEN, 'nginx', ''), web(page('ok', server='nginx'), page(NGINX.format('nginx'), 404, server='nginx'))),
              (80, http('nginx'), (HIDDEN, 'nginx', ''), web(page('', 301, server='nginx', location='https://nginx-alt.example.com/'))))),
    svc('nginx-footer', 443, http('nginx', tls=True), (STATED, 'nginx', '1.20.1'), web(page('ok'), page(NGINX.format('nginx/1.20.1'), 404))),
    svc('openresty', 443, UNNAMED_TLS, (STATED, 'openresty', '1.21.4.1'), web(page('ok', server='openresty/1.21.4.1'),
                                                                             page(NGINX.format('openresty/1.21.4.1'), 404, server='openresty/1.21.4.1'))),
    svc('openresty-off', 443, http('OpenResty web app server', tls=True), (HIDDEN, 'openresty', ''),
        web(page('ok', server='openresty'), page(NGINX.format('openresty'), 404, server='openresty'))),
    svc('kong', 443, UNNAMED_TLS, (STATED, 'kong', '3.4.2'), web((404, {**JSON, 'server': 'kong/3.4.2'}, '{"message":"no Route matched with those values"}'))),
    # --- Apache
    svc('apache-unix', 80, http('Apache httpd'), (STATED, 'apache', '2.4.49'), web(page('<h1>It works!</h1>', server='Apache/2.4.49 (Unix)'),
                                                                                 page(APACHE.format(''), 404, server='Apache/2.4.49 (Unix)'))),
    svc('apache-footer', 443, UNNAMED_TLS, (STATED, 'apache', '2.4.41'),
        web(page('ok'), page(APACHE.format('<hr>\n<address>Apache/2.4.41 (Ubuntu) Server at apache-footer.example.com Port 443</address>\n'), 404))),
    svc('apache-prod', 443, http('Apache httpd', tls=True), (HIDDEN, 'apache', ''), web(page('ok', server='Apache'), page(APACHE.format(''), 404, server='Apache'))),
    svc('apache-mute', 443, UNNAMED_TLS, (HIDDEN, 'apache', ''), web(page('ok'), page(APACHE.format(''), 404))),
    svc('apache-centos', 80, http('Apache httpd', '2.4.6', '(CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16', cpe='cpe:/a:apache:http_server:2.4.6'), (STATED, 'apache', '2.4.6'),
        web(page('ok', server='Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16', x_powered_by='PHP/5.4.16')), allowed=('1.0.2k-fips', '5.4.16')),
    svc('php-package', 443, http('nginx', tls=True), (HIDDEN, 'nginx', ''), web(page('ok', server='nginx', x_powered_by='PHP/7.4.3-4ubuntu2.18'),
                                                                              page(NGINX.format('nginx'), 404, server='nginx')), allowed=('7.4.3-4ubuntu2.18',)),
    svc('wordpress', 443, http('Apache httpd', tls=True), (STATED, 'wordpress', '6.4.2'),
        web(page('<meta name="generator" content="WordPress 6.4.2" /><link href="/wp-includes/a.css?ver=6.4.2">', server='Apache'), page(APACHE.format(''), 404, server='Apache')),
        techs=('WordPress',), allowed=('6.4.2',)),
    svc('drupal', 443, http('Apache httpd', tls=True), (HIDDEN, 'apache', ''), web(page('ok', server='Apache', x_generator='Drupal 10 (https://www.drupal.org)'),
                                                                                 page(APACHE.format(''), 404, server='Apache')), techs=('Drupal',)),
    # --- Java and Python servers
    svc('tomcat', 8080, http(), (STATED, 'tomcat', '9.0.30'), web(page(TOMCAT_FULL, 404))),
    svc('tomcat-quiet', 8080, http(), (HIDDEN, 'tomcat', ''), web(page(TOMCAT.format(''), 404))),
    svc('coyote', 8080, http('Apache Tomcat/Coyote JSP engine', '1.1'), (HIDDEN, 'tomcat', ''), web(page('ok', server='Apache-Coyote/1.1'), page('gone', 404, server='Apache-Coyote/1.1'))),
    svc('jenkins', 8080, http(), (STATED, 'jetty', '10.0.18'), web(page('<title>Sign in [Jenkins]</title>', 403, server='Jetty(10.0.18)', x_jenkins='2.426.1')),
        techs=('Jenkins',), allowed=('2.426.1',)),
    svc('python', 8000, http(), (STATED, 'simplehttp', '0.6'), web(page('<title>Directory listing for /</title>', server='SimpleHTTP/0.6 Python/3.12.16')), allowed=('3.12.16',)),
    svc('gunicorn', 8000, http('Gunicorn'), (STATED, 'gunicorn', '20.0.4'), web(page('ok', server='gunicorn/20.0.4'))),
    # --- Microsoft
    svc('iis', 443, UNNAMED_TLS, (STATED, 'iis', '10.0'), web(page('<title>IIS Windows Server</title>', server='Microsoft-IIS/10.0', x_powered_by='ASP.NET'),
                                                            page(IIS_404, 404, server='Microsoft-IIS/10.0')), allowed=('4', '3.5')),
    svc('httpsys', 443, http('Microsoft HTTPAPI httpd', '2.0', 'SSDP/UPnP', tls=True), (HIDDEN, 'http.sys', ''), web(page(HTTPSYS, 404, server='Microsoft-HTTPAPI/2.0'))),
    svc('exchange', 25, tcp('smtp', 'Microsoft Exchange smtpd'), (HIDDEN, 'exchange', ''),
        also=((443, UNNAMED_TLS, (STATED, 'iis', '10.0'),
               web(page('', 302, server='Microsoft-IIS/10.0', location='/owa/'), page(IIS_404, 404, server='Microsoft-IIS/10.0'),
                   **{'/owa/auth/logon.aspx': page(OWA, server='Microsoft-IIS/10.0'),
                      '/ecp/Current/exporttool/microsoft.exchange.ediscovery.exporttool.application': (200, {'content-type': 'application/x-ms-application'}, EXPORT_TOOL)})),),
        allowed=('15.2.1544.4', '4', '3.5')),
    # --- applications behind a server that hides itself
    svc('grafana', 443, http('nginx', tls=True), (STATED, 'grafana', '10.2.3'), web(page('ok', server='nginx'), page(NGINX.format('nginx'), 404, server='nginx'),
                                                                                  **{'/api/health': (200, JSON, '{"commit":"1e84fede5","database":"ok","version":"10.2.3"}')}),
        techs=('Grafana',), allowed=('1.21.3',)),
    svc('jira', 443, http('nginx', tls=True), (STATED, 'jira', '9.12.2'),
        web(page('ok', server='nginx'), page(NGINX.format('nginx'), 404, server='nginx'),
            **{'/rest/api/2/serverInfo': (200, JSON, '{"baseUrl":"https://jira.example.com","version":"9.12.2","versionNumbers":[9,12,2],"deploymentType":"Server","buildNumber":9120002}')}),
        techs=('Jira',), allowed=('9.0.80', '9.0.82', '9.0.83', '9.0.84', '9.0.85')),
    svc('confluence', 443, http('nginx', tls=True), (STATED, 'confluence', '8.5.4'),
        web(page('ok', server='nginx'), page(NGINX.format('nginx'), 404, server='nginx'),
            **{'/rest/applinks/1.0/manifest': (200, {'content-type': 'application/xml'}, '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><manifest><id>1a2b</id><name>Wiki</name>'
                                               '<typeId>confluence</typeId><version>8.5.4</version><buildNumber>9012</buildNumber></manifest>')}), techs=('Confluence',)),
    svc('gitlab', 443, http('nginx', tls=True), (HIDDEN, 'nginx', ''), web(page('<meta content="GitLab" property="og:site_name">', server='nginx'),
                                                                         page(NGINX.format('nginx'), 404, server='nginx')), techs=('GitLab',)),
    svc('nextjs', 443, UNNAMED_TLS, (STATED, 'next.js', '14.1.0'),
        web(page(NEXT_PAGE, x_powered_by='Next.js'), page('<title>404: This page could not be found</title><script id="__NEXT_DATA__" type="application/json">{}</script>', 404),
            **{'/_next/static/chunks/main-0123456789abcdef.js': (200, {'content-type': 'application/javascript'}, 'x();window.next={version:"14.1.0",appDir:!0};')})),
    # --- edges and load balancers
    svc('cloudflare', 443, http('Cloudflare http proxy', tls=True), (EDGE, 'cloudflare', ''), web(page('ok', server='cloudflare', cf_ray='8a1-DFW'))),
    svc('cloudfront', 443, UNNAMED_TLS, (EDGE, 'cloudfront', ''),
        web(page('ok', server='CloudFront', via='1.1 abc.cloudfront.net (CloudFront)', x_amz_cf_id='x'), page('<TITLE>ERROR: The request could not be satisfied</TITLE>', 403, server='CloudFront', x_amz_cf_id='x'))),
    svc('elb', 443, http('awselb/2.0', tls=True), (EDGE, 'elastic load balancing', ''), web(page('<center><h1>503</h1></center>', 503, server='awselb/2.0'))),
    svc('haproxy', 443, http('HAProxy http proxy', extrainfo='1.3.1 or later', tls=True), (HIDDEN, 'haproxy', ''),
        web(page('<html><body><h1>503 Service Unavailable</h1>\nNo server is available to handle this request.\n</body></html>', 503))),
    svc('appgateway', 443, UNNAMED_TLS, (EDGE, 'application gateway', ''), web(page('<center><h1>404</h1></center>', 404, server='Microsoft-Azure-Application-Gateway/v2'))),
    svc('bigip', 443, UNNAMED_TLS, (HIDDEN, 'big-ip', ''), web(page('', 302, server='BigIP', location='/my.policy'), page('', 302, server='BigIP', location='/my.policy'))),
    svc('fortigate', 443, UNNAMED_TLS, (HIDDEN, 'fortigate', ''), web(page('<html><script>window.location="/ng"</script></html>', server='xxxxxxxx-xxxxx'))),
    svc('fortios', 443, UNNAMED_TLS, (RANGE, 'fortios', ''), web((200, {**HTML, 'etag': '"3a8-64a7b2c1"'}, '<html><script type="text/javascript">top.location="/remote/login";</script></html>'),
                                                               page('', 404)), techs=('FortiGate',)),
    # --- quiet or unusual web servers
    svc('caddy', 443, http('Caddy httpd', tls=True), (HIDDEN, 'caddy', ''), web(page('ok', server='Caddy'), page('', 404, server='Caddy'))),
    svc('litespeed', 443, UNNAMED_TLS, (HIDDEN, 'litespeed', ''), web(page('ok', server='LiteSpeed'))),
    svc('lighttpd', 80, http('lighttpd', '1.4.69', cpe='cpe:/a:lighttpd:lighttpd:1.4.69'), (STATED, 'lighttpd', '1.4.69'), web(page('ok', server='lighttpd/1.4.69'))),
    svc('custom', 8443, UNNAMED_TLS, (STATED, 'acmehttpd', '3.2.1'), web(page('ok', server='AcmeHTTPd/3.2.1'))),
    svc('couchdb', 5984, http('CouchDB httpd', '3.2.2', 'Erlang OTP/20', cpe='cpe:/a:apache:couchdb:3.2.2'), (STATED, 'couchdb', '3.2.2'),
        web((200, {**JSON, 'server': 'CouchDB/3.2.2 (Erlang OTP/20)'}, '{"couchdb":"Welcome","version":"3.2.2"}')), allowed=('20',)),
    # --- other protocols
    svc('ssh-ubuntu', 22, tcp('ssh', 'OpenSSH', '8.9p1 Ubuntu 3ubuntu0.6', 'Ubuntu Linux; protocol 2.0', 'cpe:/a:openbsd:openssh:8.9p1', 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6'),
        (STATED, 'openssh', '8.9p1 Ubuntu 3ubuntu0.6')),
    svc('ssh-debian', 22, tcp('ssh', 'OpenSSH', '9.2p1 Debian 2+deb12u2', 'protocol 2.0', 'cpe:/a:openbsd:openssh:9.2p1', 'SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2'),
        (STATED, 'openssh', '9.2p1 Debian 2+deb12u2')),
    svc('postfix', 25, tcp('smtp', 'Postfix smtpd', banner='220 mail.example.com ESMTP Postfix'), (HIDDEN, 'postfix', '')),
    svc('exim', 587, tcp('smtp', 'Exim smtpd', '4.96', cpe='cpe:/a:exim:exim:4.96', banner='220 mail.example.com ESMTP Exim 4.96'), (STATED, 'exim', '4.96')),
    svc('dovecot', 993, tcp('imap', 'Dovecot imapd', banner='* OK [CAPABILITY IMAP4rev1] Dovecot ready.'), (HIDDEN, 'dovecot', '')),
    svc('proftpd', 21, tcp('ftp', 'ProFTPD', '1.3.5e', cpe='cpe:/a:proftpd:proftpd:1.3.5e', banner='220 ProFTPD 1.3.5e Server (Debian)'), (STATED, 'proftpd', '1.3.5e')),
    svc('pureftpd', 21, tcp('ftp', 'Pure-FTPd', banner='220---------- Welcome to Pure-FTPd ----------'), (HIDDEN, 'pure-ftpd', '')),
    svc('ftp-greeting', 21, tcp('ftp', banner='220 (vsFTPd 3.0.3)'), (STATED, 'vsftpd', '3.0.3')),
    svc('mysql', 3306, tcp('mysql', 'MySQL', '8.0.35', cpe='cpe:/a:mysql:mysql:8.0.35'), (STATED, 'mysql', '8.0.35')),
    svc('mariadb', 3306, tcp('mysql', 'MariaDB', '5.5.5-10.11.6', cpe='cpe:/a:mariadb:mariadb:5.5.5-10.11.6'), (STATED, 'mariadb', '10.11.6')),
    svc('postgresql', 5432, tcp('postgresql', 'PostgreSQL DB', '9.6.0 or later', cpe='cpe:/a:postgresql:postgresql'), (RANGE, 'postgresql', '')),
    svc('redis', 6379, tcp('redis', 'Redis key-value store', '5.0.13', cpe='cpe:/a:redislabs:redis:5.0.13'), (STATED, 'redis', '5.0.13')),
    svc('mongodb', 27017, tcp('mongodb', 'MongoDB', '4.4.29', cpe='cpe:/a:mongodb:mongodb:4.4.29'), (STATED, 'mongodb', '4.4.29')),
    svc('memcached', 11211, tcp('memcached', 'Memcached', '1.6.21', cpe='cpe:/a:memcached:memcached:1.6.21'), (STATED, 'memcached', '1.6.21')),
    svc('wrapped', 9000, {'name': 'tcpwrapped', 'method': 'probed'}, (SILENT, '', '')),
    svc('silent', 7777, {'name': 'cbt', 'method': 'table'}, (SILENT, '', '')),
)


@contextlib.contextmanager
def using(services):
    """The stages and the measure over another lab's ``services`` (tests.service_lab_two)."""
    global SERVICES
    held, SERVICES = SERVICES, services
    try:
        yield
    finally:
        SERVICES = held


def ports():
    """``[(host name, port, service, truth, pages)]`` of every port of the lab."""
    out = []
    for s in SERVICES:
        out.append((s['name'], s['port'], s['service'], s['truth'], s['pages'], s))
        out += [(s['name'], number, service, truth, pages, s) for number, service, truth, pages in s['also']]
    return out


def _xml(address, rows):
    body = ''
    for number, service in rows:
        attrs = ' '.join(f'{k}={quoteattr(v)}' for k, v in service.items() if k not in ('cpe', 'banner', 'scripts') and v)
        cpe = f'<cpe>{service["cpe"]}</cpe>' if service.get('cpe') else ''
        banner = f'<script id="banner" output={quoteattr(service["banner"])}/>' if service.get('banner') else ''
        banner += ''.join(f'<script id="{sid}" output={quoteattr(text)}/>' for sid, text in (service.get('scripts') or {}).items())
        body += f'<port protocol="tcp" portid="{number}"><state state="open"/><service {attrs} conf="10">{cpe}</service>{banner}</port>'
    return (f'<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"/><address addr="{address}" addrtype="ipv4"/><ports>{body}</ports></host>'
            '<runstats><finished exit="success"/></runstats></nmaprun>')


def wire(url, policy=None, max_bytes=65536, **_kw):
    """``cvengine_scanner.probes.http.probe_url`` over the lab instead of a network: the same dict, built from the raw answer."""
    from urllib.parse import urlsplit

    from cvengine_scanner import versions
    from cvengine_scanner.probes.http import page_title
    parts = urlsplit(url)
    number = parts.port or (443 if parts.scheme == 'https' else 80)
    site = next((pages for name, port, _s, _t, pages, _row in ports() if name == parts.hostname and port == number), None)
    if site is None:
        raise ConnectionRefusedError(url)
    path = parts.path + (f'?{parts.query}' if parts.query else '')
    status, headers, body = site.get(path or '/') or site.get('*')
    raw = body.encode()[:max_bytes]
    return {'url': url, 'status': status, 'location': headers.get('location', ''), 'www_authenticate': '', 'cookies': [],
            'content_type': headers.get('content-type', '').split(';')[0], 'body': raw.decode(errors='replace'), 'title': page_title(body), 'bytes': len(raw),
            'read_limit': max_bytes, 'truncated': len(raw) >= max_bytes, 'sha256': hashlib.sha256(raw).hexdigest(), 'wire_head': raw[:16].hex(),
            'server': headers.get('server', ''), 'powered_by': headers.get('x-powered-by', ''), 'headers': versions.keep_headers(headers),
            'raw_headers': dict(headers)}


def sentinel(asked=None, own_port=True):
    """A fake Sentinel whose web kinds are the scanner library's own code over ``wire``. ``asked`` (a list) receives every URL requested. ``own_port``: it says
    that it stayed on the port it asked, as a Sentinel with the fix does (no page of the lab redirects to another port, so the installed library's answers
    are the same)."""
    from cvengine_scanner.probes import routes, version_probes, version_read
    from tests.fake_scanner import FakeScanner
    quiet, stayed = {'sleep': lambda _s: None, 'workers': 1}, {'own_port': True} if own_port else {}

    def get(url, policy, **kw):
        if asked is not None:
            asked.append(url)
        return wire(url, policy, **kw)

    def reads(kind):
        return lambda task: {'outcome': 'done', **version_read.run_batch(task['target'], probe=get, kind=kind, **quiet), **stayed}
    responders = {'route_probe': lambda task: {'outcome': 'done', **routes.run_batch(task['target'], probe=get, **quiet)},
                  'http_probe': lambda task: {'outcome': 'done', **version_probes.run_batch(task['target'], probe=get, **quiet), **stayed},
                  **{kind: reads(kind) for kind in ('version_read', 'version_digest', 'version_rows')}}
    return FakeScanner(kinds=list(responders), responders=responders)


def store(domain, engine):
    """The lab as one finished port scan stored it: hosts, addresses, ports (through the real parser and ``persist_inventory``) and technologies."""
    from cveFeed import port_inventory
    from startScan.models import IpAddress, ScanHistory, Subdomain, Technology
    scan = ScanHistory.objects.create(domain=domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=2, tasks=[], results_dir='x')
    xml = {}
    for index, s in enumerate(SERVICES, start=1):
        address = s['address'] or f'192.0.2.{index}'
        sub = Subdomain.objects.create(name=s['name'], target_domain=domain, scan_history=scan)
        sub.ip_addresses.add(IpAddress.objects.get_or_create(address=address)[0])
        for tech in s['techs']:
            sub.technologies.add(Technology.objects.get_or_create(name=tech)[0])
        xml[address] = _xml(address, [(s['port'], s['service'])] + [(number, service) for number, service, _t, _p in s['also']])
    for text in xml.values():
        port_inventory.persist_inventory(port_inventory.parse_xml(text), source='nmap', os_reliable=True)
    return scan


def run(scan, passes=2, asked=None):
    """The stages a scan of the lab runs, ``passes`` times (each pass a day a read is due again)."""
    from cveFeed import port_inventory, probes, route_auth, version_sources
    by_address = {f'192.0.2.{i}': s for i, s in enumerate(SERVICES, start=1)}

    def nmap(_project_id, target):
        s = by_address[target['ip']]
        rows = [(s['port'], s['service'])] + [(number, service) for number, service, _t, _p in s['also']]
        return port_inventory.parse_xml(_xml(target['ip'], [r for r in rows if r[0] == int(target['port'])]))
    with sentinel(asked), mock.patch.object(probes, '_sentinel_nmap_probe', nmap), mock.patch('cveFeed.probes.recorrelate', return_value=0), \
            mock.patch('cveFeed.route_auth.host_allowed', return_value=True), mock.patch('targetApp.target_types.is_scannable_ip', return_value=True):
        for _ in range(passes):
            route_auth.run_route_auth(scan.id, force=True)
            probes.run_for_scan(scan.id, force=True)
            version_sources.run_for_scan(scan.id, force=True)


def inventory(scan):
    """``{(host, port): record}`` as the build shows it: the service record, or (a build without one) the port row."""
    from startScan.models import Subdomain, open_services
    subs = list(Subdomain.objects.filter(scan_history=scan).select_related('target_domain').prefetch_related('ip_addresses__ports', 'technologies'))
    try:
        from cveFeed import service_records
    except ImportError:
        return {(sub.name, p.number): {'product': p.product, 'version': p.version, 'outcome': 'version' if p.version else '', 'components': []}
                for sub in subs for ip in sub.ip_addresses.all() for p in open_services(ip)}
    return {(sub.name, number): record for sub in subs for (_a, number, _p), record in service_records.load(subs)[sub.pk].items()}


def measure(found):
    """What ``found`` (``inventory``) got right: counts over the lab's truth, and every version that is wrong."""
    out = {'services': 0, 'identified': 0, 'disclosing': 0, 'version_right': 0, 'outcome_right': 0, 'wrong': [], 'missed': [], 'blank': [],
           'unnamed': [], 'outcome_wrong': []}
    for name, number, _service, (kind, product, version), _pages, row in ports():
        out['services'] += 1
        record = found.get((name, number)) or {'product': '', 'version': '', 'outcome': '', 'components': []}
        right = bool(product) and product in f'{record["product"]} {" ".join(c["product"] for c in record["components"])}'.lower()
        out['identified'] += right
        if not right and product:
            out['unnamed'].append(f'{name}:{number} {record["product"] or "nothing"}, is {product}')
        if record['outcome'] == EXPECTED[kind]:
            out['outcome_right'] += 1
        else:
            out['outcome_wrong'].append(f'{name}:{number} {record["product"] or "nothing"} {record["outcome"]}, is {EXPECTED[kind]}')
        if not record['outcome'] and not record['version']:
            out['blank'].append(f'{name}:{number}')
        stated = record['version'] or ''
        if kind == STATED:
            out['disclosing'] += 1
            if stated == version and product in record['product'].lower():
                out['version_right'] += 1
            else:
                out['missed'].append(f'{name}:{number} {record["product"]} {stated or "no version"}, states {version}')
        # a version the service never stated: the record's own, or a component's
        for said in [stated] + [c['version'] for c in record['components']]:
            if said and said != version and said not in row['allowed']:
                out['wrong'].append(f'{name}:{number} {record["product"]} {said}')
    return out
