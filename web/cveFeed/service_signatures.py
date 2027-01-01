"""What a page title, a protocol greeting or a refused connection names: signatures of our own for the words no other reader takes.

The port scan stores what its reviewed scripts print (``http-title``, ``http-server-header``, ``http-headers``, ``ssl-cert``), the first words of a mail,
file transfer or database server (``Port.banner``) and, for a service it could not name, the raw replies (``cveFeed.servicefp``). On one real server 888
ports held such text and 1,333 ports had no product: a title "Apache Tomcat/11.0.25" said both and nobody read it. ``cveFeed.source_versions`` reads the
stored text through this module (probe ``vsrc:nmap``), ``cveFeed.web_identity`` the pages it asked for.

Every pattern is anchored to the product's own words: its default title, its own greeting. A title a site's owner wrote ("Welcome to Example Tomcat
Rescue") matches nothing. A version is read only where the text states a release: a protocol's number (RFB 003.008, @RSYNCD: 31.0, the 2.4 of Apache's
manual) is no version, and the manual's is a release line (``line``). Pure: nothing here makes a request or reads the database.
"""
import html
import re

_V = r'(\d{1,4}(?:\.\d{1,6}){1,3}(?:-[A-Za-z0-9.]{1,20})?)'


def _table(rows):
    return tuple((re.compile(pattern), product, group) for pattern, product, group in rows)


# (pattern of a whole page title, product, version group or None): the titles the products ship
TITLES = _table((
    (rf'^Apache Tomcat/{_V}(?: - Error report)?$', 'Apache Tomcat', 1),  # webapps/ROOT/index.jsp, ErrorReportValve before 8.5
    (r'^HTTP Status \d{3} (?:\u2013|\\xE2\\x80\\x93) ', 'Apache Tomcat', None),  # ErrorReportValve since 8.5: the en dash is its own
    (r'^IIS(?:7| Windows(?: Server)?)$', 'Microsoft IIS', None), (r'^Microsoft Internet Information Services 8$', 'Microsoft IIS', None),
    (rf'^IIS {_V} Detailed Error - \d{{3}}', 'Microsoft IIS', 1),
    (r'^Welcome to nginx!$', 'nginx', None), (r'^(?:Welcome to nginx on |Test Page for the Nginx HTTP Server on )', 'nginx', None),
    (r'^Welcome to OpenResty!$', 'OpenResty', None), (r'^Welcome to tengine!$', 'Tengine', None),
    (r'^Apache2 (?:Ubuntu|Debian) Default Page: It works$', 'Apache HTTP Server', None),
    # never "HTTP Server Test Page powered by": the Red Hat family's test page is one file that its nginx package serves too
    # (/usr/share/testpage/index.html)
    (r'^(?:Test Page for the Apache HTTP Server|Apache HTTP Server Test Page)', 'Apache HTTP Server', None),
    (r'^Caddy works!$', 'Caddy', None), (rf'^Plesk (?:Obsidian|Onyx) {_V}$', 'Plesk', 1), (r'^Plesk (?:Obsidian|Onyx)$', 'Plesk', None),
    (r'^(?:cPanel|WHM) Login$', 'cPanel', None),
    # applications
    (r'^JFrog$', 'Artifactory', None), (r'^Grafana$', 'Grafana', None), (r'^Kibana$', 'Kibana', None),
    (r'^(?:Sign in \[Jenkins\]|Sign in - Jenkins|Dashboard \[Jenkins\]|Dashboard - Jenkins)$', 'Jenkins', None),
    (r'^Sign in \u00b7 GitLab$', 'GitLab', None), (r'^(?:Sonatype )?Nexus Repository(?: Manager)?$', 'Nexus Repository Manager', None),
    (r'^SonarQube$', 'SonarQube', None), (r'^(?:Log [Ii]n|Dashboard) - Confluence$', 'Confluence', None),
    (r'^(?:Log in|System Dashboard) - J(?:ira|IRA)$', 'Jira', None), (r'^Log in - Bitbucket$', 'Bitbucket', None),
    (r'^(?:Sign in to|Welcome to) Keycloak$', 'Keycloak', None), (r'^Consul by HashiCorp$', 'Consul', None),
    (r'^Portainer$', 'Portainer', None), (r'^Argo CD$', 'Argo CD', None),
    (r'^RabbitMQ Management$', 'RabbitMQ', None), (r'^MinIO (?:Console|Browser)$', 'MinIO', None), (r'^phpMyAdmin$', 'phpMyAdmin', None),
    (r'^Prometheus Time Series Collection and Processing Server$', 'Prometheus', None), (r'^Alertmanager$', 'Alertmanager', None),
    (r'^Solr Admin$', 'Apache Solr', None), (r'^Apache ActiveMQ$', 'Apache ActiveMQ', None), (r'^(?:Sign In - |Sign In )?Airflow$', 'Apache Airflow', None),
    (r'^Oracle WebLogic Server Administration Console$', 'Oracle WebLogic Server', None), (r'^Welcome to WildFly', 'WildFly', None),
    (r'^GlassFish Server - Server Running$', 'GlassFish Server', None), (r'^Payara Server - Server Running$', 'Payara Server', None),
    (r'^Kubernetes Dashboard$', 'Kubernetes Dashboard', None), (r'^(?:JupyterHub|JupyterLab|Jupyter Notebook)$', 'Jupyter', None),
    (r'^Roundcube Webmail(?: :: |$)', 'Roundcube Webmail', None), (r'^Zimbra Web Client Sign In$', 'Zimbra Collaboration', None),
    (r'^Outlook Web App$', 'Microsoft Exchange Server', None), (r'^Splunk(?: \d| - |$)', 'Splunk', None), (r'^Webmin ', 'Webmin', None),
    (r'^Login \| Nextcloud$', 'Nextcloud', None), (r'^PRTG Network Monitor', 'PRTG Network Monitor', None),
    # appliances and hypervisors
    (r'(?:^| - )Proxmox Virtual Environment$', 'Proxmox Virtual Environment', None),
    (r'ID_EESX_Welcome', 'VMware ESXi', None), (r'ID_VC_Welcome', 'VMware vCenter Server', None), (r'^VMware Horizon$', 'VMware Horizon', None),
    (r'^BIG-IP(?:\u00ae)?- Redirect$', 'F5 BIG-IP', None),
    (r'^(?:Citrix Gateway|NetScaler Gateway|NetScaler AAA|Citrix ADC - Login|Netscaler Gateway)$', 'NetScaler', None),
    (r'^GlobalProtect Portal$', 'PAN-OS', None), (r'^SSL VPN Service$', 'Cisco Adaptive Security Appliance Software', None),
    (r'^Ivanti Connect Secure$', 'Ivanti Connect Secure', None), (r'^Pulse Connect Secure$', 'Pulse Connect Secure', None),
    (r'^SonicWall - (?:Authentication|Virtual Office)', 'SonicOS', None), (r'^FortiGate$', 'Fortinet FortiGate', None),
    (r'^pfSense - Login$', 'pfSense', None), (r'^Login \| OPNsense$', 'OPNsense', None), (r'^RouterOS(?: router configuration page)?$', 'RouterOS', None),
    (r'^UniFi (?:Network|OS)$', 'UniFi', None), (r'^Synology(?:\u00a0| )DiskStation', 'Synology DiskStation', None),
))

# What a server says first, or answers a client it will not serve. Recog reads the greetings it knows (``cveFeed.recog``); these are the others.
GREETINGS = _table((
    (rf'^220[ -]\S{{1,255}} ESMTP Haraka/{_V} ready', 'Haraka', 1), (r'^220[ -]\S{1,255} ESMTP Haraka ', 'Haraka', None),
    (r'^220[ -]\S{1,255} ESMTP OpenSMTPD$', 'OpenSMTPD', None), (rf'^220[ -].{{0,255}}\bMailEnable Service, Version: {_V}', 'MailEnable', 1),
    (rf'^220[ -].{{0,255}}\bIceWarp {_V} ', 'IceWarp', 1),
    (rf'^220[ -]Wing FTP Server ready\.\.\. \(Wing FTP Server(?: [A-Z][a-z]{{2,12}})? {_V}\)', 'Wing FTP Server', 1), (r'^220[ -]Wing FTP Server ready', 'Wing FTP Server', None),
    (rf'^220[ -]Titan FTP Server {_V} Ready', 'Titan FTP Server', 1), (rf'^220[ -]Core FTP Server Version {_V}', 'Core FTP Server', 1),
    (rf'^220[ -]Gene6 FTP Server v{_V} ', 'Gene6 FTP Server', 1), (r'^220[ -]Xlight FTP Server', 'Xlight FTP Server', None),
    (r'^220[ -]Microsoft FTP Service', 'Microsoft FTP Service', None),
    (r'^-DENIED Redis is running in protected mode', 'Redis', None), (r"^-(?:NOAUTH Authentication required|ERR unknown command (?:'|`)(?:GET|HELP|OPTIONS)\b)", 'Redis', None),
    (r"Host '[^']{1,255}' is not allowed to connect to this MySQL server", 'MySQL', None),
    (r"Host '[^']{1,255}' is not allowed to connect to this MariaDB server", 'MariaDB', None),
    (r"Host '[^']{1,255}' is blocked because of many connection errors; unblock with 'mysqladmin flush-hosts'", 'MySQL', None),
    (r"Host '[^']{1,255}' is blocked because of many connection errors; unblock with 'mariadb-admin flush-hosts'", 'MariaDB', None),
    (r'It looks like you are trying to access MongoDB over HTTP on the native driver port\.', 'MongoDB', None),
    (r'SFATAL.{0,20}C0A000.{0,3}Munsupported frontend protocol', 'PostgreSQL', None),
    (r'^RFB \d{3}\.\d{3}$', 'VNC server', None), (r'^@RSYNCD: \d{1,2}(?:\.\d{1,2})?(?: |$)', 'rsync', None),
    (r'^Asterisk Call Manager/', 'Asterisk', None), (r'^AMQP', 'AMQP broker', None),
))

# The whole answer of a server that got the wrong protocol or no Host: the server's own words, with no Server header beside them
BODIES = _table((
    (r'^Client sent an HTTP request to an HTTPS server\.', 'Golang net/http server', None),  # net/http server.go
    (r'^400 Bad Request: missing required Host header$', 'Golang net/http server', None),
    (r'^404 page not found$', 'Golang net/http server', None),  # net/http fs.go and server.go NotFound
))

# The ETag of a static file has the shape its server gives it: nginx "%xT-%xO" (ngx_http_set_etag: the file's time, then its size). Apache writes the size first
# and a 13 digit time in microseconds; IIS ends in ":0". The shape names the server where the Server header was taken away, and never a version.
NGINX_ETAG = re.compile(r'^(?:W/)?"([0-9a-f]{8})-([0-9a-f]{1,8})"$')
APACHE_ETAG = re.compile(r'^(?:W/)?"(?:[0-9a-f]{1,10}-)?[0-9a-f]{1,8}-[456][0-9a-f]{12}(?:-gzip)?"$')
IIS_ETAG = re.compile(r'^(?:W/)?"[0-9a-f]{12,16}:0"$')
_NO_TITLE = re.compile(r"^(?:Site doesn't have a title|Did not follow redirect|Requested resource was)")
_TITLE_TAG = re.compile(r'<title\b[^<>]{0,200}>([^<]{1,300})<', re.I)  # closed: a title the read limit cut is no title

# Titles that are also words or company names: a second sign in the markup must say the same, and without it they name nothing.
# (title, what the product's own page also holds, product)
TITLES_WITH_A_SIGN = tuple((re.compile(title), re.compile(sign), product) for title, sign, product in (
    (r'^Vault$', r'name="vault/config/environment"', 'Vault'),                 # the Ember configuration tag of its UI
    (r'^Consul$', r'name="consul-ui/config/environment"', 'Consul'),
    (r'^Harbor$', r'<harbor-app\b', 'Harbor'),                                 # the root element of its portal
    (r'^Rancher$', r'/dashboard/_nuxt/|name="ui/config/environment"', 'Rancher'),
    (r'^Elastic$', r'<kbn-injected-metadata\b', 'Kibana'),                     # core/server/rendering: every Kibana page carries it
    (r'^Webmail Login$', r'/cPanel_magic_revision_', 'cPanel'),
))
MANUAL_LINE = re.compile(r'<title>Apache HTTP Server Version (\d\.\d) Documentation')


def _first(table, text, source, said, url):
    """The first signature of ``table`` that ``text`` matches, as ``[reading]``."""
    from cveFeed import identity_readings, source_versions
    for pattern, product, group in table:
        found = pattern.search(text)
        if not found:
            continue
        got = source_versions.product_reading(product, found.group(group), source, evidence=said, url=url) if group else None
        got = got or identity_readings.reading(product, source, evidence=said, url=url)
        return [got] if got else []
    return []


def title_of(page):
    """The title of a page's markup, entities decoded, or ''."""
    found = _TITLE_TAG.search(str(page or '')[:65536])
    return clean_title(found.group(1)) if found else ''


def clean_title(text):
    return re.sub(r'[ \t\r\n]+', ' ', html.unescape(str(text or ''))).strip()[:300]


def title_readings(title, source, url='/', page=''):
    """What a page title names. ``page`` is the markup it was read from, where there is any: a title that is an ordinary word names its product only with a
    second sign there (``TITLES_WITH_A_SIGN``)."""
    from cveFeed import identity_readings
    title = clean_title(title)
    for pattern, sign, product in TITLES_WITH_A_SIGN if page else ():
        if pattern.match(title) and sign.search(page):
            got = identity_readings.reading(product, source, evidence=f'title: {title}, and the markup of {product}', url=url)
            return [got] if got else []
    return _first(TITLES, title, source, f'title: {title}', url) if title else []


def script_title(output):
    """The title the ``http-title`` script printed (its first line), or '' where it says there was none."""
    line = next((x.strip() for x in str(output or '')[:2000].splitlines() if x.strip()), '')
    return '' if _NO_TITLE.match(line) else line


def greeting_readings(text, source, url=''):
    """What the first words of a service name: a greeting's lines, or an error packet with its bytes around the words."""
    text = str(text or '')[:2000]
    for line in [x.strip() for x in text.replace('\r', '').split('\n') if x.strip()][:6]:
        got = _first(GREETINGS, line, source, 'greeting: ' + ' '.join(re.findall(r'[\x20-\x7e]{3,}', line))[:200], url)
        if got:
            return got
    return []


def body_readings(body, source, url='/'):
    text = str(body or '').strip()[:400]
    return _first(BODIES, text, source, f'answer: {text[:120]}', url) if text else []


def etag_readings(headers, source, url='/'):
    """The server a static file's ETag has the shape of, for an answer with no Server header. nginx's holds the file's own time: where Last-Modified is there
    too, the two must agree."""
    from email.utils import parsedate_to_datetime

    from cveFeed import identity_readings
    headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    etag = headers.get('etag', '').strip()
    if not etag or headers.get('server'):
        return []
    said, product = f'ETag: {etag[:80]}', ''
    nginx = NGINX_ETAG.match(etag)
    if nginx and headers.get('last-modified'):
        try:
            product = 'nginx' if int(parsedate_to_datetime(headers['last-modified']).timestamp()) == int(nginx.group(1), 16) else ''
        except (TypeError, ValueError, OverflowError):
            product = ''
    elif APACHE_ETAG.match(etag):
        product = 'Apache HTTP Server'
    elif IIS_ETAG.match(etag):
        product = 'Microsoft IIS'
    got = identity_readings.reading(product, source, evidence=said, url=url) if product else None
    return [got] if got else []
