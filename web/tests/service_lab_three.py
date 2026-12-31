"""The third lab of the inventory's measure: ``REVIEWED`` holds the 15 hosts the second independent review invented to break the reads, ``FRESH`` the hosts
written after that review and before the code that answered it. Neither was changed to fit an answer: a truth here is what the service says on the wire, taken
from the product's own source or documentation (``tests.service_lab`` has the vocabulary). What the reads do not reach is named in
``tests.test_version_lab_three``."""
from tests.service_lab import (APACHE, EDGE, HIDDEN, IIS_404, JSON, NGINX, RANGE, SILENT, STATED, TOMCAT_FULL, UNNAMED_TLS, http, page, svc, tcp, web)

FILL = '220 mail.example.com ESMTP '
LONG_BANNER = FILL + 'x' * (1024 - len(FILL) - len(' Exim 4.9')) + ' Exim 4.97.1 ready'
SIX = {**svc('six', 443, UNNAMED_TLS, (STATED, 'nginx', '1.26.2'), web(page('ok', server='nginx/1.26.2'), page(NGINX.format('nginx/1.26.2'), 404, server='nginx/1.26.2')),
             address='2001:db8::10'), 'name': '2001:db8::10'}
PHPINFO = '<html><head><title>Upgrade notes</title></head><body><h1 class="p">PHP Version 5.3.3</h1><p>X-Powered-By: PHP/5.3.3</p></body></html>'

REVIEWED = (
    svc('ssh-u10', 22, tcp('ssh', 'OpenSSH', '8.9p1 Ubuntu 3ubuntu0.10', 'Ubuntu Linux; protocol 2.0', 'cpe:/a:openbsd:openssh:8.9p1', 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10'),
        (STATED, 'openssh', '8.9p1 Ubuntu 3ubuntu0.10')),
    svc('cdn-origin', 443, http('Cloudflare http proxy', tls=True), (EDGE, 'cloudflare', ''),
        web(page('ok', server='cloudflare', cf_ray='8a1-DFW'), page(NGINX.format('nginx/1.18.0'), 404, server='cloudflare', cf_ray='8a1-DFW')), allowed=('1.18.0',)),
    svc('php-two', 443, UNNAMED_TLS, (STATED, 'apache', '2.4.58'), web(page(PHPINFO, server='Apache/2.4.58 (Unix)', x_powered_by='PHP/8.1.27'),
                                                                     page(PHPINFO, 404, server='Apache/2.4.58 (Unix)')), allowed=('8.1.27',)),
    svc('apache-prod2', 443, UNNAMED_TLS, (HIDDEN, 'apache', ''), web(page('ok', server='Apache'), page('<h1>Oops</h1><p>We run Apache/2.4.1 Server at home</p>', 404, server='Apache'))),
    svc('iis-net', 443, UNNAMED_TLS, (STATED, 'iis', '8.5'), web(page('ok', server='Microsoft-IIS/8.5', x_powered_by='ASP.NET', x_aspnet_version='4.0.30319', x_aspnetmvc_version='5.2'),
                                                               page(IIS_404, 404, server='Microsoft-IIS/8.5')), allowed=('4.0.30319', '5.2', '4', '3.5')),
    svc('rewriter', 8443, UNNAMED_TLS, (STATED, 'tomcat', '9.0.30'), web(page('ok', server='WebServer'), page(TOMCAT_FULL, 404, server='WebServer'))),
    svc('h2-only', 443, http(tls=True), (SILENT, '', ''), None),
    svc('cut-exim', 25, tcp('smtp', banner=LONG_BANNER), (HIDDEN, 'exim', '')),
    SIX,
    svc('two-servers', 443, UNNAMED_TLS, (STATED, 'nginx', '1.25.3'), web(page('ok', server='nginx/1.25.3'),
                                                                         page(APACHE.format('<hr>\n<address>Apache/2.4.41 (Ubuntu) Server at two-servers.example.com Port 80</address>\n'), 404, server='nginx/1.25.3')),
        allowed=('2.4.41',)),
    # the review had this one as hidden: the header names the release line, which is what a record of it says
    svc('minor', 443, UNNAMED_TLS, (RANGE, 'apache', ''), web(page('ok', server='Apache/2.4'), page(APACHE.format(''), 404, server='Apache/2.4'))),
    svc('php-scl', 443, UNNAMED_TLS, (STATED, 'apache', '2.4.6'), web(page('ok', server='Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16', x_powered_by='PHP/7.4.33'),
                                                                     page('no', 404, server='Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16')), allowed=('1.0.2k-fips', '5.4.16', '7.4.33')),
    svc('blog-404', 443, UNNAMED_TLS, (HIDDEN, 'nginx', ''), web(page('<title>My blog</title>', server='nginx'),
                                                                page('<title>Not here</title><h2>Popular posts</h2><p>How I moved off Apache Tomcat/8.5.5</p><p>nginx/1.2.3 is old</p>'
                                                                     '<p>Powered by Jetty:// 9.4.5.v2017</p>', 404, server='nginx'))),
    svc('joined', 443, UNNAMED_TLS, (STATED, 'nginx', '1.24.0'), web(page('ok', server='nginx/1.24.0, Apache/2.4.29 (Ubuntu)'), page('no', 404, server='nginx/1.24.0, Apache/2.4.29 (Ubuntu)')),
        allowed=('2.4.29',)),
    svc('debian-php', 443, UNNAMED_TLS, (STATED, 'nginx', '1.22.1'), web(page('ok', server='nginx/1.22.1', x_powered_by='PHP/8.2.7-1~deb12u1'),
                                                                        page(NGINX.format('nginx/1.22.1'), 404, server='nginx/1.22.1')), allowed=('8.2.7-1~deb12u1', '8.2.7-1')),
)

# jetty-server ErrorHandler/ErrorPageErrorHandler: 9.4, 12 and 8
_JETTY = '<html><head><title>Error 404 Not Found</title></head><body><h2>HTTP ERROR 404 Not Found</h2><table><tr><th>URI:</th><td>/x</td></tr></table>{}</body></html>'
JETTY_9 = _JETTY.format('<hr><a href="https://eclipse.org/jetty">Powered by Jetty:// 9.4.51.v20230217</a><hr/>\n')
JETTY_12 = _JETTY.format('<hr/><a href="https://jetty.org/">Powered by Jetty:// 12.0.12</a><hr/>\n')
JETTY_8 = _JETTY.format('<hr /><i><small>Powered by Jetty://</small></i><br/>\n')
# org.apache.catalina.valves.ErrorReportValve of Tomcat 7
TOMCAT_7 = ('<html><head><title>Apache Tomcat/7.0.42 - Error report</title><style><!--H1 {font-family:Tahoma,Arial,sans-serif;}--></style> </head><body><h1>HTTP Status 404 - /x</h1>'
            '<HR size="1" noshade="noshade"><p><b>type</b> Status report</p><p><b>message</b> <u>/x</u></p><HR size="1" noshade="noshade"><h3>Apache Tomcat/7.0.42</h3></body></html>')
TOMCAT_BLOG = ('<html><head><title>Not found - Dev notes</title></head><body><h1>Nothing here</h1><h3>Apache Tomcat/9.0.1</h3><p>How we upgraded, part 1</p>'
               '<h3>JBoss Web/7.0.13.Final</h3><p>Part 2</p><footer>Dev notes</footer></body></html>')
SQUID = '<html><head><title>ERROR: The requested URL could not be retrieved</title></head><body><h1>ERROR</h1><p>Generated by proxy.example.com (squid/5.7)</p></body></html>'
ELASTIC = '{"name":"n1","cluster_name":"docs","cluster_uuid":"a","version":{"number":"8.11.3","build_flavor":"default","lucene_version":"9.8.0"},"tagline":"You Know, for Search"}'
DOCKER = '{"Platform":{"Name":"Docker Engine - Community"},"Version":"24.0.7","ApiVersion":"1.43","MinAPIVersion":"1.12","GitCommit":"311b9ff","GoVersion":"go1.20.10","Os":"linux"}'

FRESH = (
    # --- Apache as other distributions build it, and with what it runs
    svc('rocky', 443, UNNAMED_TLS, (STATED, 'apache', '2.4.57'), web(page('ok', server='Apache/2.4.57 (Rocky Linux) OpenSSL/3.0.7'),
                                                                   page(APACHE.format(''), 404, server='Apache/2.4.57 (Rocky Linux) OpenSSL/3.0.7')), allowed=('3.0.7',)),
    svc('oracle-linux', 443, UNNAMED_TLS, (STATED, 'apache', '2.4.37'), web(page('ok', server='Apache/2.4.37 (Oracle Linux Server) OpenSSL/1.1.1k'),
                                                                          page(APACHE.format(''), 404, server='Apache/2.4.37 (Oracle Linux Server) OpenSSL/1.1.1k')), allowed=('1.1.1k',)),
    svc('amazon-linux', 80, http('Apache httpd', '2.4.62', '(Amazon Linux) OpenSSL/3.0.8', cpe='cpe:/a:apache:http_server:2.4.62'), (STATED, 'apache', '2.4.62'),
        web(page('ok', server='Apache/2.4.62 (Amazon Linux) OpenSSL/3.0.8')), allowed=('3.0.8',)),
    svc('php-line', 443, http('Apache httpd', tls=True), (HIDDEN, 'apache', ''), web(page('ok', server='Apache', x_powered_by='PHP/8.1'), page(APACHE.format(''), 404, server='Apache'))),
    svc('varnished', 443, UNNAMED_TLS, (STATED, 'apache', '2.4.58'), web(page('ok', server='Apache/2.4.58 (Debian)', via='1.1 varnish (Varnish/7.1)'),
                                                                       page('no', 404, server='Apache/2.4.58 (Debian)', via='1.1 varnish (Varnish/7.1)'))),
    # --- nginx
    svc('health', 443, UNNAMED_TLS, (STATED, 'nginx', '1.25.4'), web(page('ok', server='nginx/1.25.4'), page(NGINX.format('nginx/1.25.4'), 404, server='nginx/1.25.4')),
        also=((80, http('nginx'), (HIDDEN, 'nginx', ''), web(page('healthy', server='nginx'), page(NGINX.format('nginx'), 404, server='nginx'))),)),
    svc('php-behind', 443, http('nginx', tls=True), (HIDDEN, 'nginx', ''), web(page('ok', server='nginx', x_powered_by='PHP/8.3.6'), page(NGINX.format('nginx'), 404, server='nginx')),
        allowed=('8.3.6',)),
    # --- Java servers, and a site that writes about them
    svc('jetty-9', 8080, http(), (STATED, 'jetty', '9.4.51.v20230217'), web(page('ok'), page(JETTY_9, 404))),
    svc('jetty-12', 8080, http(), (STATED, 'jetty', '12.0.12'), web(page('ok'), page(JETTY_12, 404))),
    svc('jetty-8', 8080, http(), (STATED, 'jetty', '8.1.16.v20140903'), web(page('ok', server='Jetty(8.1.16.v20140903)'), page(JETTY_8, 404, server='Jetty(8.1.16.v20140903)'))),
    svc('tomcat-7', 8080, http(), (STATED, 'tomcat', '7.0.42'), web(page('ok', server='Apache-Coyote/1.1'), page(TOMCAT_7, 404, server='Apache-Coyote/1.1'))),
    svc('tomcat-blog', 443, UNNAMED_TLS, (HIDDEN, 'nginx', ''), web(page('<title>Dev notes</title>', server='nginx'), page(TOMCAT_BLOG, 404, server='nginx'))),
    svc('wildfly', 8080, http(), (HIDDEN, 'wildfly', ''), web(page('<title>Welcome to WildFly</title>', server='WildFly/10', x_powered_by='Undertow/1'),
                                                            page('<html><head><title>Error</title></head><body>404 - Not Found</body></html>', 404, server='WildFly/10', x_powered_by='Undertow/1'))),
    # --- Python, Microsoft, a proxy
    svc('flask', 5000, http(), (STATED, 'werkzeug', '3.0.1'), web(page('ok', server='Werkzeug/3.0.1 Python/3.11.6'), page('<title>404 Not Found</title>\n<h1>Not Found</h1>\n<p>The requested URL '
                                                                 'was not found on the server. If you entered the URL manually please check your spelling and try again.</p>', 404,
                                                                 server='Werkzeug/3.0.1 Python/3.11.6')), allowed=('3.11.6',)),
    svc('uvicorn', 8000, http('Uvicorn'), (HIDDEN, 'uvicorn', ''), web(page('{"ok":true}', server='uvicorn'), page('{"detail":"Not Found"}', 404, server='uvicorn'))),
    svc('iis-arr', 443, UNNAMED_TLS, (STATED, 'iis', '10.0'), web(page('ok', server='Microsoft-IIS/10.0', x_powered_by='ARR/3.0'), page(IIS_404, 404, server='Microsoft-IIS/10.0')),
        allowed=('3.0', '4', '3.5')),
    svc('squid', 3128, http('Squid http proxy', '5.7', cpe='cpe:/a:squid-cache:squid:5.7'), (STATED, 'squid', '5.7'), web(page(SQUID, 400, server='squid/5.7'))),
    # --- applications and APIs that state their version on a page of their own
    svc('gitea', 3000, http(), (STATED, 'gitea', '1.21.4'), web(page('<title>Gitea: Git with a cup of tea</title><footer>Powered by Gitea Version: 1.21.4</footer>'), page('no', 404),
                                                              **{'/api/v1/version': (200, JSON, '{"version":"1.21.4"}')}), techs=('Gitea',)),
    svc('sonar', 9000, http(), (STATED, 'sonarqube', '9.9.4.87374'), web(page('<title>SonarQube</title>'), page('no', 404), **{'/api/server/version': (200, {'content-type': 'text/plain'}, '9.9.4.87374')}),
        techs=('SonarQube',), allowed=('9.9.4',)),  # the release without its build number, which the reader leaves out on purpose
    svc('elastic', 9200, http('Elasticsearch REST API'), (STATED, 'elasticsearch', '8.11.3'), web((200, JSON, ELASTIC), (400, JSON, '{"error":"no handler found"}')), allowed=('9.8.0',)),
    svc('docker', 2375, {'name': 'docker', 'method': 'probed', 'product': 'Docker'}, (STATED, 'docker', '24.0.7'), web((404, JSON, '{"message":"page not found"}'), **{'/version': (200, JSON, DOCKER)}),
        allowed=('1.20.10',)),
    svc('rabbit', 15672, http('Cowboy httpd'), (HIDDEN, 'rabbitmq', ''), web(page('<title>RabbitMQ Management</title>', server='Cowboy'), page('', 404, server='Cowboy'))),
    # --- other protocols
    svc('ssh-rocky', 22, tcp('ssh', 'OpenSSH', '8.7', 'protocol 2.0', 'cpe:/a:openbsd:openssh:8.7', 'SSH-2.0-OpenSSH_8.7'), (STATED, 'openssh', '8.7')),
    svc('ssh-dropbear', 22, tcp('ssh', 'Dropbear sshd', '2022.83', 'protocol 2.0', 'cpe:/a:matt_johnston:dropbear_ssh_server:2022.83', 'SSH-2.0-dropbear_2022.83'), (STATED, 'dropbear', '2022.83')),
    svc('exim-greeting', 25, tcp('smtp', banner='220 mx.example.com ESMTP Exim 4.97.1 Thu, 31 Dec 2026 10:00:00 +0000'), (STATED, 'exim', '4.97.1')),
    svc('postfix-debian', 25, tcp('smtp', 'Postfix smtpd', banner='220 mx.example.com ESMTP Postfix (Debian/GNU)'), (HIDDEN, 'postfix', '')),
    svc('samba', 445, tcp('netbios-ssn', 'Samba smbd', '3.X - 4.X', 'workgroup: LAB', 'cpe:/a:samba:samba'), (RANGE, 'samba', '')),
    svc('openldap', 389, tcp('ldap', 'OpenLDAP', '2.2.X - 2.3.X', cpe='cpe:/a:openldap:openldap'), (RANGE, 'openldap', '')),
    svc('bind', 53, tcp('domain', 'ISC BIND', '9.18.28-0ubuntu0.22.04.1', 'Ubuntu Linux', 'cpe:/a:isc:bind:9.18.28-0ubuntu0.22.04.1'), (STATED, 'bind', '9.18.28-0ubuntu0.22.04.1')),
    svc('mssql', 1433, tcp('ms-sql-s', 'Microsoft SQL Server 2019', '15.00.2000', cpe='cpe:/a:microsoft:sql_server:2019'), (STATED, 'sql server', '15.00.2000')),
)
