"""The attribution notice that output based on the Greenbone Community Feed must carry (the feed is a database under the ODbL 1.0).

Greenbone's licence page gives the sentence below; it is printed word for word wherever cvENGINE shows output that came from an OpenVAS
result: the Findings page (each OpenVAS finding's row and detail, and the list's header), the PDF and CSV reports, the host export, the
REST and MCP finding rows, and the About page. OpenVAS results are stored with ``source='openvas'`` (cveFeed.openvas_scan.SOURCE) on
Vulnerability and CVEMatch rows, which is how a surface knows it holds feed-based output.

cvENGINE never hands out the feed itself, a feed file or a database built from it: a finding carries only what the NVT reported about the
customer's own host.
"""

OPENVAS_SOURCE = 'openvas'

OPENVAS_ODBL_NOTICE = ('Contains information from OPENVAS COMMUNITY FEED (GCF, https://www.greenbone.net/en/gcf-odbl-license/) which is made '
                       'available here under the Open Database License (ODbL, https://opendatacommons.org/licenses/odbl/odbl-10.txt).')


def for_source(source):
    """The notice for a finding stored with ``source``, or None when the finding did not come from OpenVAS."""
    return OPENVAS_ODBL_NOTICE if source == OPENVAS_SOURCE else None


def row_fields(source):
    """``{'data_notice': notice}`` for an OpenVAS finding, ``{}`` otherwise: spread into an API row so other rows keep their keys."""
    notice = for_source(source)
    return {'data_notice': notice} if notice else {}


def notices_for(sources):
    """The notices a report over ``sources`` (``{'cve': qs, 'scanner': qs, 'hygiene': qs}``) must print: the ODbL notice when any CVE match or
    scanner finding in them came from OpenVAS. At most two EXISTS queries."""
    for key in ('scanner', 'cve'):
        qs = sources.get(key)
        if qs is not None and qs.filter(source=OPENVAS_SOURCE).exists():
            return [OPENVAS_ODBL_NOTICE]
    return []
