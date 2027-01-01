"""Text that a limit cut, without the word the cut may have shortened.

Every text a scanner hands back has a limit: 1,024 characters of a page, 200 of a header, 4,000 of a script's output. A limit falls where it falls, and a
version cut by it still looks like one: "Apache Tomcat/9.0.30" became 9.0.3, "PHP/5.4.16" became 5.4.1, and both were stored and matched to CVEs. Nothing in
the text says so, only its length. So every reader of versions takes its text through ``whole``: text as long as its limit loses its last word, and what is
left holds complete words only. A reader then finds no version there, which is the truth.

Pure: nothing here reads the database.
"""
import re

PAGE = 1024          # the excerpt of a page a version read hands back (cvengine_scanner.probes.version_read.MAX_TEXT)
HEADER = 200         # a response header a version read or the web route check hands back (MAX_VALUE, versions.HEADER_CLIP)
ROUTE_FIELD = 100    # the route check's own ``server`` and ``powered_by`` fields (agentapi.probe_results._route_evidence)
LINE = 400           # a metrics line of a version read
SCRIPT = 4000        # the output of one reviewed script (the scanner library's SCRIPT_OUTPUT_CAP)
SCRIPTS = 16000      # every reviewed script of a port together (parsers.PORT_SCRIPT_CAP)
VERSION_SCRIPT = 2000    # the output of one version category script (VERSION_SCRIPT_CAP)
VERSION_SCRIPTS = 8000   # every one of a port together (VERSION_SCRIPT_TOTAL)
BANNER = 1024        # a greeting (the scanner library's BANNER_CAP)
EXTRA = 200          # what the port scan says beside product and version (agentapi.sentinel_broker._PORT_TEXT)
_LAST_WORD = re.compile(r'[^\s<>"\'()\[\]{},;=]*$')


def without_last_word(text):
    return _LAST_WORD.sub('', text)


def whole(text, limit, cut=False):
    """``text`` when it is shorter than ``limit``, else its first ``limit`` characters without the last word, which may have been cut. ``cut`` says that the
    text was cut whatever its length."""
    text = str(text if text is not None else '')
    return without_last_word(text[:limit]) if cut or len(text) >= limit else text


def headers(values, limit=HEADER):
    """``{name: value}`` of response headers, each ``whole``."""
    return {k: whole(v, limit) for k, v in (values or {}).items() if isinstance(v, str)}


def answer(raw):
    """One answer of a version read as its readers may take it: the page excerpt, the headers, the metrics lines and the JSON texts ``whole``. ``cut`` is True
    when the page excerpt was cut: the page went on, so what is not in the excerpt was not read. Running it again changes nothing."""
    if not isinstance(raw, dict):
        return raw
    out = dict(raw)
    if isinstance(raw.get('headers'), dict):
        out['headers'] = headers(raw['headers'])
    if isinstance(raw.get('text'), str):
        cut = len(raw['text']) >= PAGE or raw.get('truncated') is True
        out['text'] = whole(raw['text'], PAGE, cut=cut and not raw.get('cut'))
        if cut or raw.get('cut'):
            out['cut'] = True
    if isinstance(raw.get('lines'), list):
        out['lines'] = [whole(line, LINE) for line in raw['lines']]
    if isinstance(raw.get('json'), dict):
        out['json'] = {k: whole(v, HEADER) if isinstance(v, str) else v for k, v in raw['json'].items()}
    return out


def _scripts(values, limit, total):
    texts = {k: v for k, v in (values if isinstance(values, dict) else {}).items() if isinstance(v, str)}
    full = sum(len(v) for v in texts.values()) >= total  # the last one was cut at what was left
    last = list(texts)[-1] if full else None
    return {k: whole(v, limit, cut=k == last) for k, v in texts.items()}


def port_scripts(port):
    """``{script id: output}`` of a stored port's reviewed scripts (``Port.extra['scripts']``), each ``whole``."""
    return _scripts((port.extra or {}).get('scripts') if isinstance(port.extra, dict) else None, SCRIPT, SCRIPTS)


def version_scripts(port):
    """The same of the version category's scripts (``Port.extra['version_scripts']``)."""
    return _scripts((port.extra or {}).get('version_scripts') if isinstance(port.extra, dict) else None, VERSION_SCRIPT, VERSION_SCRIPTS)
