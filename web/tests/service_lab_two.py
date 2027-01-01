"""A second lab for the inventory's measure, written before the code of the second round was touched.

The first lab (tests.service_lab) was written beside the code it measures. This one is not: every answer below is what the product's own source, manual or a
public protocol document says it sends (named beside each group), and its truth was set before a reader existed for it. The shapes a real server showed and
nobody read are here too: a product named only by the page title, the header only a script printed, a service fingerprint nmap could not match, greetings of
mail, file transfer and database servers, and the appliances most attacked at the edge. ``service_lab.using(SERVICES)`` runs it through the same stages.

A truth is ``(what the service discloses, product word, version)`` as in the first lab. ``HIDDEN``: the product is named and no answer states a version."""
import json

from tests.service_lab import (APACHE, EDGE, HIDDEN, HTML, HTTPSYS, JSON, NGINX, RANGE, SILENT, STATED, TOMCAT, UNNAMED_TLS, http, page, svc, tcp, web)

GONE = page('<html><head><title>404 Not Found</title></head><body>Not Found</body></html>', 404)
TLS = {'tls': True}


def fingerprint(number, **replies):
    """nmap's service fingerprint of a port no probe matched (nmap.org/book/vscan-community.html): each reply escaped, wrapped behind ``SF:``."""
    def escape(text):
        out = ''
        for ch in text:
            plain = {'\r': '\\r', '\n': '\\n', '\t': '\\t', '\0': '\\0', ' ': '\\x20'}.get(ch)
            out += plain or (ch if ch.isalnum() and ch.isascii() else '\\' + ch if 32 < ord(ch) < 127 else f'\\x{ord(ch):02x}')
        return out
    text = f'SF-Port{number}-TCP:V=7.98%I=7%D=12/30%Time=69546B2E%P=x86_64-pc-linux-gnu' + ''.join(
        f'%r({probe},{len(reply):X},"{escape(reply)}")' for probe, reply in replies.items()) + ';'
    return '\n'.join([text[:76]] + ['SF:' + text[i:i + 73] for i in range(76, len(text), 73)])


def unmatched(number, name='unknown', **replies):
    return {'name': name, 'method': 'probed', 'servicefp': fingerprint(number, **replies)}


def seen(name='http', tls=False, product='', version='', **scripts):
    """A port the version scan named no product for, with what the reviewed scripts printed on it."""
    return {'name': name, 'method': 'probed', **({'product': product} if product else {}), **({'version': version} if version else {}),
            **({'tunnel': 'ssl'} if tls else {}), 'scripts': {k.replace('_', '-'): v for k, v in scripts.items()}}


def reply(status, body='', **headers):
    return f'HTTP/1.1 {status}\r\n' + ''.join(f'{k.replace("_", "-")}: {v}\r\n' for k, v in headers.items()) + '\r\n' + body


TOMCAT_11 = ('<!DOCTYPE html>\n<html lang="en">\n    <head>\n        <meta charset="UTF-8" />\n        <title>Apache Tomcat/11.0.25</title>\n'
             '        <link href="favicon.ico" rel="icon" type="image/x-icon" /></head></html>')
IIS_START = ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\r\n<html xmlns="http://www.w3.org/1999/xhtml">\r\n<head>\r\n'
             '<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1" />\r\n<title>IIS Windows Server</title></head></html>')
JFROG = ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>JFrog</title><link rel="icon" href="/ui/favicon.ico"></head>'
         '<body><div id="app"></div></body></html>')
JFROG_VERSION = json.dumps({'version': '7.77.5', 'revision': '77705900', 'addons': ['build', 'docker'], 'license': 'x'})
ICONS = ('<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">\n<html>\n <head>\n  <title>Index of /icons</title>\n </head>\n <body>\n<h1>Index of /icons</h1>\n'
         '<ul><li><a href="/"> Parent Directory</a></li>\n</ul>\n<address>Apache/2.4.58 (Ubuntu) Server at apache-icons.example.com Port 443</address>\n</body></html>\n')
MANUAL = ('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\n'
          '<html xmlns="http://www.w3.org/1999/xhtml" lang="en" xml:lang="en"><head>\n'
          '<title>Apache HTTP Server Version 2.4 Documentation - Apache HTTP Server Version 2.4</title></head></html>')
NETSCALER = ('<!DOCTYPE html><html><head><title>Citrix Gateway</title><link rel="stylesheet" type="text/css" href="/vpn/../logon/fonts/citrix-fonts.css'
             '?v=765c645f7af4a1ef5c11d464fafc6244"><script src="/vpn/js/rdx.js?v=765c645f7af4a1ef5c11d464fafc6244"></script></head></html>')
AKAMAI = ('<HTML><HEAD>\n<TITLE>Invalid URL</TITLE>\n</HEAD><BODY>\n<H1>Invalid URL</H1>\nThe requested URL "&#91;no&#32;URL&#93;", is invalid.<p>\n'
          'Reference&#32;&#35;9&#46;x\n</BODY></HTML>')
IOS_CERT = 'commonName=IOS-Self-Signed-Certificate-1234567890'
VMWARE = ('\n  Server version: VMware ESXi 7.0.3\n  Build: 21930508\n  Locale version: INTL 000\n  OS type: vmnix-x86\n  Product Line ID: embeddedEsx')
PANOS_DATE = {'last-modified': 'Fri, 23 Feb 2024 18:15:17 GMT'}
MARIADB_INFO = '\n  Protocol: 10\n  Version: 5.5.5-10.6.18-MariaDB-0ubuntu0.22.04.1\n  Thread ID: 5'

SERVICES = (
    # --- the shapes measured on a real server: the title or a header is in the script output, and no product was stored
    svc('title-tomcat', 8080, seen(http_title='Apache Tomcat/11.0.25'), (STATED, 'tomcat', '11.0.25'), web(page(TOMCAT_11), page(TOMCAT.format(''), 404))),
    svc('title-tomcat-only', 8080, seen(http_title='Apache Tomcat/9.0.91'), (STATED, 'tomcat', '9.0.91')),
    svc('title-iis', 80, seen(http_title='IIS Windows Server'), (HIDDEN, 'iis', ''), web(page(IIS_START), GONE)),
    svc('title-jfrog', 443, seen('https', http_title='JFrog'), (STATED, 'artifactory', '7.77.5'),
        web(page(JFROG), GONE, **{'/artifactory/api/system/version': (200, JSON, JFROG_VERSION)})),
    svc('script-httpapi', 5985, seen(http_server_header='Microsoft-HTTPAPI/2.0', http_title='Not Found'), (HIDDEN, 'http.sys', ''),
        web(page(HTTPSYS, 404, server='Microsoft-HTTPAPI/2.0'))),
    svc('script-header', 8443, seen('https-alt', http_server_header='nginx/1.26.2'), (STATED, 'nginx', '1.26.2')),
    svc('script-headers', 8081, seen(http_headers='\n  Server: Apache/2.4.62 (Debian)\n  Content-Type: text/html\n  \n  (Request type: HEAD)\n'),
        (STATED, 'apache', '2.4.62')),
    svc('script-default', 80, seen(http_title='Apache2 Ubuntu Default Page: It works'), (HIDDEN, 'apache', ''),
        web(page('<title>Apache2 Ubuntu Default Page: It works</title>', server='Apache'), page(APACHE.format(''), 404, server='Apache'))),
    svc('script-nginx', 80, seen(http_title='Welcome to nginx!'), (HIDDEN, 'nginx', ''),
        web(page('<title>Welcome to nginx!</title>', server='nginx'), page(NGINX.format('nginx'), 404, server='nginx'))),
    svc('plesk', 8443, seen('https-alt', http_title='Plesk Obsidian 18.0.61'), (STATED, 'plesk', '18.0.61'),
        web(page('<title>Plesk Obsidian 18.0.61</title>', server='sw-cp-server'))),
    # --- the names measured with no version: an edge says edge, a server says it hides its version (each header as its operator documents it)
    svc('salesforce', 443, seen('https', http_server_header='sfdcedge'), (EDGE, 'salesforce', ''), web(page('', 301, server='sfdcedge'))),
    svc('gcs', 443, seen('https', http_server_header='UploadServer'), (EDGE, 'google', ''), web(page('<Error/>', 403, server='UploadServer', x_guploader_uploadid='x'))),
    svc('google-frontend', 443, http('Google Frontend', **TLS), (EDGE, 'google', ''), web(page('ok', server='Google Frontend'))),
    svc('istio', 443, seen('https', http_server_header='istio-envoy'), (HIDDEN, 'envoy', ''), web(page('', 404, server='istio-envoy', x_envoy_upstream_service_time='3'))),
    svc('akamai', 443, http('AkamaiGHost', **TLS), (EDGE, 'akamai', ''), web(page(AKAMAI, 400, server='AkamaiGHost'))),
    svc('alb', 80, http('awselb/2.0'), (EDGE, 'elastic load balancing', ''), web(page('<center><h1>503 Service Temporarily Unavailable</h1></center>', 503, server='awselb/2.0'))),
    svc('haproxy-later', 80, http('HAProxy http proxy', version='2.0.0 or later'), (RANGE, 'haproxy', ''),
        web(page('<html><body><h1>400 Bad request</h1>\nYour browser sent an invalid request.\n</body></html>\n', 400))),
    svc('golang', 9000, http('Golang net/http server'), (HIDDEN, 'golang', ''), web(page('404 page not found\n', 404))),
    svc('azure-fd', 443, UNNAMED_TLS, (EDGE, 'azure front door', ''), web((404, {**HTML, 'x-azure-ref': '2025Z-1'}, '<title>Microsoft Azure</title>'))),
    # --- tokens off, and another plain read still tells (httpd.apache.org: ServerSignature is set per directory; expose_php is PHP's own switch)
    svc('apache-icons', 443, http('Apache httpd', **TLS), (STATED, 'apache', '2.4.58'),
        web(page('ok', server='Apache'), page(APACHE.format(''), 404, server='Apache'), **{'/icons/': page(ICONS, server='Apache')})),
    svc('apache-manual', 443, http('Apache httpd', **TLS), (RANGE, 'apache', ''),
        web(page('ok', server='Apache'), page(APACHE.format(''), 404, server='Apache'), **{'/manual/en/index.html': page(MANUAL, server='Apache')})),
    svc('nginx-php', 443, http('nginx', **TLS), (HIDDEN, 'nginx', ''),
        web(page('ok', server='nginx'), page(NGINX.format('nginx'), 404, server='nginx'), **{'/index.php': page('ok', server='nginx', x_powered_by='PHP/8.1.27')}),
        allowed=('8.1.27',)),
    svc('nginx-etag', 443, UNNAMED_TLS, (HIDDEN, 'nginx', ''),
        web(page('ok', etag='"65f1c1a4-267"', last_modified='Wed, 13 Mar 2024 15:08:20 GMT'), page('<h1>Nothing here</h1>', 404))),
    # --- fingerprints nmap could not match (RFC 6143, the rsync, Redis, MySQL and Go sources)
    svc('fp-nginx', 8000, unmatched(8000, 'http-alt', GetRequest=reply(
        '400 Bad Request', '<html>\r\n<center><h1>400 Bad Request</h1></center>\r\n<hr><center>nginx/1.24.0</center>\r\n', Server='nginx/1.24.0')), (STATED, 'nginx', '1.24.0')),
    svc('fp-go', 8444, unmatched(8444, GetRequest='HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n'), (HIDDEN, 'go', '')),
    svc('fp-title', 9443, unmatched(9443, 'tungsten-https', GetRequest=reply(
        '200 OK', '<!DOCTYPE html><html><head><title>Portainer</title></head></html>', Content_Type='text/html')), (HIDDEN, 'portainer', '')),
    svc('fp-ftp', 2121, unmatched(2121, 'ccproxy-ftp', NULL='220 Wing FTP Server ready... (Wing FTP Server Corporate 7.2.0)\r\n'), (STATED, 'wing ftp', '7.2.0')),
    svc('fp-redis', 6380, unmatched(6380, NULL='-DENIED Redis is running in protected mode because protected mode is enabled and no password is set for the default user.\r\n'),
        (HIDDEN, 'redis', '')),
    svc('fp-mysql', 3307, unmatched(3307, 'opsession-prxy', NULL="j\0\0\x01\xffj\x04Host '192.0.2.9' is not allowed to connect to this MySQL server"), (HIDDEN, 'mysql', '')),
    svc('fp-mariadb', 3308, unmatched(3308, NULL="M\0\0\x01\xffj\x04Host '192.0.2.9' is not allowed to connect to this MariaDB server"), (HIDDEN, 'mariadb', '')),
    svc('fp-vnc', 5902, unmatched(5902, 'vnc-2', NULL='RFB 003.008\n'), (HIDDEN, 'vnc', '')),
    svc('fp-rsync', 873, unmatched(873, 'rsync', NULL='@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n'), (HIDDEN, 'rsync', '')),
    svc('fp-tls-alert', 7443, unmatched(7443, GetRequest='\x15\x03\x01\0\x02\x02F'), (SILENT, '', '')),
    # --- mail greetings (each server's manual or source: Exim smtp_banner, Sendmail SmtpGreetingMessage, RFC 5321 section 4.3.1)
    svc('smtp-exim', 25, tcp('smtp', banner='220 mx.example.com ESMTP Exim 4.97.1 Tue, 30 Dec 2025 10:00:00 +0000'), (STATED, 'exim', '4.97.1')),
    svc('smtp-sendmail', 25, tcp('smtp', banner='220 mx.example.com ESMTP Sendmail 8.17.1/8.17.1; Tue, 30 Dec 2025 10:00:00 GMT'), (STATED, 'sendmail', '8.17.1')),
    svc('smtp-postfix', 587, tcp('submission', banner='220 mx.example.com ESMTP Postfix (Debian/GNU)'), (HIDDEN, 'postfix', '')),
    svc('smtp-exchange', 25, tcp('smtp', banner='220 mx.example.com Microsoft ESMTP MAIL Service ready at Tue, 30 Dec 2025 10:00:00 +0000'), (HIDDEN, 'exchange', '')),
    svc('smtp-iis', 25, tcp('smtp', banner='220 mx.example.com Microsoft ESMTP MAIL Service, Version: 10.0.17763.1 ready at Tue, 30 Dec 2025 10:00:00 +0000'),
        (STATED, 'microsoft', '10.0.17763.1')),
    svc('smtp-haraka', 25, tcp('smtp', banner='220 mx.example.com ESMTP Haraka/2.8.28 ready'), (STATED, 'haraka', '2.8.28')),
    svc('smtp-kerio', 25, tcp('smtp', banner='220 mx.example.com Kerio Connect 9.4.2 ESMTP ready'), (STATED, 'kerio', '9.4.2')),
    svc('smtp-quiet', 25, tcp('smtp', banner='220 mx.example.com ESMTP ready'), (SILENT, '', '')),
    svc('imap-cyrus', 143, tcp('imap', banner='* OK [CAPABILITY IMAP4rev1 LITERAL+ ID ENABLE STARTTLS] mx.example.com Cyrus IMAP 3.4.3 server ready'), (STATED, 'cyrus', '3.4.3')),
    svc('imap-exchange', 143, tcp('imap', banner='* OK The Microsoft Exchange IMAP4 service is ready.'), (HIDDEN, 'exchange', '')),
    svc('imap-courier', 993, tcp('imaps', banner='* OK [CAPABILITY IMAP4rev1 UIDPLUS CHILDREN] Courier-IMAP ready. Copyright 1998-2022 Double Precision, Inc.'), (HIDDEN, 'courier', '')),
    svc('pop-dovecot', 110, tcp('pop3', banner='+OK Dovecot (Ubuntu) ready.'), (HIDDEN, 'dovecot', '')),
    svc('pop-exchange', 995, tcp('pop3s', banner='+OK The Microsoft Exchange POP3 service is ready.'), (HIDDEN, 'exchange', '')),
    # --- file transfer greetings
    svc('ftp-filezilla', 21, tcp('ftp', banner='220-FileZilla Server 1.8.2\n220 Please visit https://filezilla-project.org/'), (STATED, 'filezilla', '1.8.2')),
    svc('ftp-microsoft', 21, tcp('ftp', banner='220 Microsoft FTP Service'), (HIDDEN, 'microsoft ftp', '')),
    svc('ftp-servu', 21, tcp('ftp', banner='220 Serv-U FTP Server v15.4 ready...'), (STATED, 'serv-u', '15.4')),
    svc('ftp-proftpd', 21, tcp('ftp', banner='220 ProFTPD Server (ProFTPD Default Installation) [192.0.2.1]'), (HIDDEN, 'proftpd', '')),
    # --- databases and file shares, from the reviewed scripts' output and nmap's own match
    svc('db-mariadb', 3306, {**tcp('mysql'), 'scripts': {'mysql-info': MARIADB_INFO}}, (STATED, 'mariadb', '10.6.18')),
    svc('db-mssql', 1433, tcp('ms-sql-s', 'Microsoft SQL Server 2019', '15.00.4322.00'), (STATED, 'sql server', '15.00.4322.00')),
    svc('db-samba', 445, tcp('netbios-ssn', 'Samba smbd', '3.X - 4.X'), (RANGE, 'samba', '')),
    # --- appliances (Cisco and VMware manuals; Fox-IT's and Bishop Fox's published tables, as data/edge_fingerprints.json cites them)
    svc('cisco-asa', 443, UNNAMED_TLS, (HIDDEN, 'cisco', ''),
        web(page('<html><script>document.location.replace("/+CSCOE+/logon.html")</script></html>'), GONE, **{'/+CSCOE+/logon.html': page('<title>SSL VPN Service</title>')}),
        techs=('Cisco Adaptive Security Appliance',)),
    svc('cisco-ssh', 22, tcp('ssh', 'Cisco SSH', '1.25', 'protocol 2.0', banner='SSH-2.0-Cisco-1.25'), (HIDDEN, 'cisco', '')),
    svc('cisco-iosxe', 443, seen('https', http_server_header='openresty', ssl_cert=f'Subject: {IOS_CERT}\nIssuer: {IOS_CERT}\nNot valid before: 2024-01-01T00:00:00'),
        (HIDDEN, 'cisco ios', ''), web(page('<script>window.onload=function(){ url =\'/webui\';window.location.href=url;}</script>', server='openresty'),
                                       page(NGINX.format('openresty'), 404, server='openresty'))),
    svc('esxi', 443, {**http('VMware ESXi SOAP API', '7.0.3', **TLS), 'scripts': {'vmware-version': VMWARE}}, (STATED, 'esxi', '7.0.3-21930508'),
        web(page('<title>" + ID_EESX_Welcome + "</title>')), allowed=('7.0.3',)),
    svc('vcenter', 443, http('VMware vCenter Server SOAP API', '8.0.2', **TLS), (STATED, 'vcenter', '8.0.2'), web(page('<title>" + ID_VC_Welcome + "</title>'))),
    svc('netscaler', 443, seen('https', http_title='Citrix Gateway'), (STATED, 'netscaler', '12.1-55.330'), web(page(NETSCALER), GONE, **{'/vpn/index.html': page(NETSCALER)})),
    svc('panos', 443, seen('https', http_title='GlobalProtect Portal'), (RANGE, 'pan-os', ''), web(page('<title>GlobalProtect Portal</title>'), GONE, **{
        '/global-protect/portal/css/login.css': (200, {'content-type': 'text/css', 'etag': '"65d8e0d5-1a2b"', **PANOS_DATE}, 'body{}'),
        '/global-protect/portal/images/favicon.ico': (200, {'content-type': 'image/x-icon', 'etag': '"65d8e0d5-57e"', **PANOS_DATE}, 'x')})),
    svc('ivanti', 443, seen('https', http_title='Ivanti Connect Secure'), (RANGE, 'connect secure', ''),
        web(page('<title>Ivanti Connect Secure</title>'), GONE,
            **{'/dana-na/nc/nc_gina_ver.txt': (200, {'content-type': 'text/plain'}, '<PARAM NAME="ProductVersion"  VALUE="9.1.14.18105">')})),
    svc('sonicwall', 443, seen('https', http_server_header='SonicWALL'), (HIDDEN, 'sonicwall', ''), web(page('<title>SonicWall - Authentication</title>', server='SonicWALL'))),
    svc('bigip-title', 443, seen('https', http_title='BIG-IP&reg;- Redirect'), (HIDDEN, 'big-ip', ''), web(page('<title>BIG-IP&reg;- Redirect</title>'))),
    svc('pfsense', 443, seen('https', http_title='pfSense - Login'), (HIDDEN, 'pfsense', ''),
        web(page('<title>pfSense - Login</title>', server='nginx'), page(NGINX.format('nginx'), 404, server='nginx'))),
    # --- applications known by their own page title
    svc('proxmox', 8006, seen('https-alt', http_title='pve01 - Proxmox Virtual Environment'), (HIDDEN, 'proxmox', '')),
    svc('rabbitmq', 15672, seen(http_title='RabbitMQ Management', http_server_header='Cowboy'), (HIDDEN, 'rabbitmq', '')),
    svc('title-jenkins', 8080, seen(http_title='Sign in [Jenkins]'), (STATED, 'jenkins', '2.479.1'),
        web(page('<title>Sign in - Jenkins</title>', 403, server='Jetty(12.0.13)', x_jenkins='2.479.1')), allowed=('12.0.13',)),
    # --- a title or a header that names nothing, or only looks like a product: nothing may be read
    svc('plain-title', 443, seen('https', http_title='Welcome to Example Tomcat Rescue'), (SILENT, '', ''), web(page('<title>Welcome to Example Tomcat Rescue</title>'), GONE)),
    svc('no-title', 8088, seen(http_title="Site doesn't have a title (text/html)."), (SILENT, '', ''), web(page(''), page('', 404))),
)
