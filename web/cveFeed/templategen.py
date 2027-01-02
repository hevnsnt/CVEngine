"""AI nuclei-template generation for CVEs no installed template covers.

Flow (PIPELINE.md stage 7): use an approved installed template when available.
Otherwise the AI may write a draft, whose syntax and false positives are tested against
a benign local fixture on the built-in scanner (``sentinel_dispatch.try_nuclei_validate``).
A draft is never executed on a customer host merely because its YAML parsed and the
scanner accepted its syntax. The server runs no template itself: every check and every test
goes to a scanner, and with none live the work waits (``ScannerUnavailable``).

Sandbox: model output is untrusted. ``static_check`` only admits passive-ish
protocols (http/network/dns/ssl/tcp), rejects ``code``/``javascript``/``headless``/
``file`` (arbitrary execution or local file access) and anything off-schema, and
a scanner runs templates with code templates disabled, a timeout, and a rate limit, only
against hosts already in the inventory.
"""
import datetime
import hashlib
import json
import logging
import os
import re
from functools import lru_cache

import yaml
from django.utils import timezone

from cveFeed import check_allowlist, request_rule
from cveFeed.safeyaml import load_template
from cvengine import ai_prompts
from cvengine.ai_providers import UNTRUSTED_NOTICE, clean_text

logger = logging.getLogger(__name__)

# The validated AI-written templates, kept here (and in the database) because this server wrote and approved them. The community templates are not:
# the server keeps no copy of them. An installed template is named by a reference into the pinned release the Sentinels run, ``INSTALLED_PREFIX`` and its
# path in the release (``nuclei-templates:http/cves/2021/CVE-2021-44228.yaml``), and what this server knows about it comes from the scanner library's
# template index (``cvengine_scanner.template_index``).
GENERATED_DIR = os.environ.get("CVENGINE_GENERATED_TEMPLATES_DIR", "/root/cvengine-generated-templates")
INSTALLED_PREFIX = "nuclei-templates:"
MAX_TEMPLATE_BYTES = 20000
RUN_TIMEOUT = 180
CHUNK_HOSTS = 100  # hosts per template check

ALLOWED_PROTOCOLS = {"http", "requests", "network", "tcp", "dns", "ssl"}
FORBIDDEN_PROTOCOLS = {"code", "javascript", "headless", "file", "workflows", "flow"}
ALLOWED_TOP_KEYS = ALLOWED_PROTOCOLS | {"id", "info", "variables", "self-contained", "stop-at-first-match"}
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,100}$")
SEVERITIES = {"info", "low", "medium", "high", "critical", "unknown"}

def sentinel_rules():
    """The rules of the strict gate every check passes before a Sentinel runs it (``cveFeed.check_allowlist``), as one paragraph for the writer, built
    from that module's own tables so the text a model is told cannot drift from the rules that judge its answer."""
    rules = check_allowlist
    return (
        "The check is also judged by a strict gate that refuses anything outside these rules and says why. One plain YAML document: no --- or ..., "
        "anchors, aliases, tags or duplicate keys, at most %d levels of nesting, no control characters; write true, false, whole numbers or a "
        "decimal such as 9.8 plain, and quote every other value that could be read as another type (on, yes, no, 1e3, 0x1F, 1:30) and every "
        "value that starts with {{. Metadata keys are plain words; info.author is text or a list of text. Expressions, in {{ }} and in dsl, may call "
        "only these helpers: %s; a bare name must be one of %s, or a variable you define (never name one, or an extractor, like these or %s); "
        "a string inside an expression must not contain a quote character "
        "of either kind (put such text in a word or regex matcher); no member access or indexing. Requests: GET, HEAD or OPTIONS only; a raw entry "
        "is one request line and header lines, no blank line, body or @ annotation; at most %d headers; Host only inside raw, as {{Hostname}}, "
        "{{Host}} or {{Host}}:{{Port}}; never Authorization, Cookie, Proxy-, X-Forwarded- or any header that carries a credential. Only the keys "
        "nuclei documents for http, network, dns and ssl; matcher types %s; extractor types %s. " % (
            rules.MAX_DEPTH, ", ".join(sorted(rules.FUNCTIONS)), ", ".join(sorted(rules.PLACEHOLDERS | {"body", "header", "status_code", "content_length"})),
            ", ".join(sorted(rules.TARGET_NAMES - rules.PLACEHOLDERS)),
            rules.MAX_HEADERS, ", ".join(sorted(rules.MATCHER_TYPES)), ", ".join(sorted(rules.EXTRACTOR_TYPES))))


# ``cveFeed.request_rule`` in words, for the writer: a request it refuses is paid for and runs nowhere
ONE_PAGE = (f"Every request is a GET or HEAD of a page known to be read: /, /robots.txt, /version, /readme.txt, /wp-content/plugins/NAME/readme.txt, or a sign-in, about, health "
            "or version page that an installed Nuclei template asks for. No other path runs. "
            f"At most {request_rule.MAX_REQUESTS} requests, no query, encoding, .. or placeholder but {{{{BaseURL}}}}; no header but Accept; no redirect, so name the final page. ")

SYSTEM_PROMPT = ai_prompts.compose('template_generation',
    "Write it as nuclei v3 YAML. Output ONLY one YAML document, "
    "no prose. Rules: id must be the lowercase CVE id (e.g. cve-2024-1234); include "
    "info.name, info.author: cvengine-ai, info.severity, info.description, "
    "info.reference, info.tags including the CVE id; use ONLY the http or network "
    "protocol; the check must be non-destructive and detect the vulnerability by "
    "version or a safe response marker with matchers (never exploit, never write or "
    "delete data, no code/javascript/headless/file protocols, no interactsh). Requests may "
    "target only the scanned host: http paths must be {{BaseURL}} or {{BaseURL}}/path; network checks may only read banners without sending inputs. Network hosts "
    "must be {{Hostname}} or {{Host}}; no other URL or host. No redirects, host-redirects or max-redirects key; "
    "no port or read key in network blocks. " + ONE_PAGE +
    "More facts may follow the CVE: DETECTION_RECORD, ADVISORY_TEXTS (vendor, finders, the fixing change, an upstream check that may not run here as it is) and "
    "PRODUCT_ANSWERS. Choose a request whose answer an affected release gives and a fixed one does not, and match the part that differs: what the fix "
    "removed or added, or a version the product states, compared with the fixed release. From an upstream check keep only what these rules allow. If no "
    "allowed request tells the two apart, invent no marker: reply with one line instead of YAML, NO CHECK: and the reason in one sentence. " + sentinel_rules() + UNTRUSTED_NOTICE)


def _clean_value(value, limit, depth=0):
    """clean_text through nested lists and dicts (the feed's ``affected`` entries and ``references`` are third-party strings)."""
    if isinstance(value, str):
        return clean_text(value, limit)
    if depth < 4 and isinstance(value, (list, tuple)):
        return [_clean_value(v, limit, depth + 1) for v in value[:100]]
    if depth < 4 and isinstance(value, dict):
        return {clean_text(k, 80): _clean_value(v, limit, depth + 1) for k, v in list(value.items())[:50]}
    return value


def prompt_parts(cve_info):
    """The user message of a template draft (cveFeed.ai_jobs): the request, and the CVE feed's data fenced by the AI reviewer container."""
    safe = {k: _clean_value(v, 4000 if isinstance(v, str) else 500) for k, v in cve_info.items()}
    return [{'text': 'Write a nuclei detection template for this CVE:'}, {'fence': 'CVE', 'data': safe}]


def question_parts(cve):
    """Everything the writer of a check is told about ``cve``: the feed's data and what ``cveFeed.check_evidence`` keeps of it."""
    from cveFeed import check_evidence
    return prompt_parts(cve_info_for(cve)) + check_evidence.parts(cve)


_NO_CHECK = re.compile(r"\s*NO CHECK:\s*(\S.*)", re.S)


def extract_yaml(text):
    """Pull the YAML out of a model reply (handles ``` fences)."""
    fence = re.search(r"```(?:ya?ml)?\s*\n(.*?)```", text or "", re.DOTALL)
    return (fence.group(1) if fence else (text or "")).strip()


FORBIDDEN_KEYS = {"self-contained", "redirects", "host-redirects", "max-redirects", "protocol-redirects", "unsafe", "race", "pipeline",
                  "code", "javascript", "headless", "file", "flow", "workflows", "resolvers", "proxy",
                  # request multipliers and stateful tricks: an inline payload list or thread count multiplies the
                  # requests MAX_REQUESTS counts, and the check must stay a handful of read-only requests
                  "payloads", "attack", "fuzzing", "iterate-all", "threads", "cookie-reuse", "skip-variables-check", "body"}
ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS"}  # a version or marker check reads; it never changes state on the target
PROTOCOL_SECTIONS = ("http", "requests", "network", "tcp", "dns", "ssl")
# words every server of a kind says: a template whose only evidence is one of these flags every host running it
GENERIC_WORDS = {"nginx", "apache", "server", "openresty", "iis", "microsoft-iis", "http", "html", "ok", "200", "tomcat",
                 "php", "express", "lighttpd", "litespeed", "cloudflare", "http/1.1", "http/1.0", "text/html"}
CONTENT_MATCHERS = {"word", "regex", "binary", "xpath", "json"}
SAFE_VARS = {"BaseURL", "RootURL", "Hostname", "Host", "Port", "FQDN", "Scheme", "Path", "randstr"}
MAX_REQUESTS = 6
# Installed templates may follow redirects on the same host (nuclei's host-redirects), a few hops at most; following them
# to another host (redirects: true) stays refused. An AI-written template gets the same, with its bound written out and only on a plain
# GET or HEAD (``draft_redirect_problem``): a hop on the host that was asked is still a read of that host.
HOST_REDIRECT_KEYS = {"host-redirects", "max-redirects", "redirects"}
MAX_HOST_REDIRECTS = 3
_VAR_RE = re.compile(r"\{\{\s*([^}]*?)\s*\}\}")
_HOST_OK = re.compile(r"^\{\{(?:Hostname|Host)\}\}(?::\{\{Port\}\}|:\d{1,5})?$")


def _only_safe_vars(text):
    return all(name.split("(")[0].strip() in SAFE_VARS or name.startswith("rand_") for name in _VAR_RE.findall(text))


def _bound_http_path(value, allow_root_url=False):
    """A placeholder must end the authority before any model-controlled suffix."""
    if not isinstance(value, str) or any(ord(c) < 32 for c in value) or "\\" in value:
        return False
    placeholders = ("{{BaseURL}}", "{{RootURL}}") if allow_root_url else ("{{BaseURL}}",)
    return any(value == prefix or value.startswith(prefix + "/") for prefix in placeholders)


def _host_redirect_problem(key, value):
    if key == "host-redirects":
        return "" if isinstance(value, bool) else "host-redirects must be true or false"
    if key == "redirects":
        return "" if value is False else "redirects to other hosts are not allowed"
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_HOST_REDIRECTS:
        return f"max-redirects must be 0 to {MAX_HOST_REDIRECTS}"
    return ""


def draft_redirect_problem(doc):
    """Why an AI draft may not follow the redirects it asks for, or ''. Following one is an ordinary read when nuclei keeps it on the same host and
    port (``host-redirects``; it compares the two and stops at another), the request is a GET or HEAD built from ``path`` (a raw request is sent as
    written) and the number of hops is stated and small. The Sentinel's own rules hold the same bound (``check_allowlist``)."""
    for proto in ("http", "requests"):
        for block in doc.get(proto) or []:
            if not isinstance(block, dict) or block.get("host-redirects") is not True:
                continue
            if block.get("raw") or str(block.get("method", "GET")).upper() not in ("GET", "HEAD"):
                return "host-redirects is allowed only on a GET or HEAD request written with path"
            hops = block.get("max-redirects")
            if type(hops) is not int or not 1 <= hops <= MAX_HOST_REDIRECTS:
                return f"host-redirects needs max-redirects, 1 to {MAX_HOST_REDIRECTS}"
    return ""


def destination_check(doc, allow_root_url=False, allow_host_redirects=False):
    """A generated template may talk only to the host nuclei is pointed at. Every request destination must be a
    {{BaseURL}}/{{Hostname}}/{{Host}} placeholder: no absolute URLs, no literal hosts, no redirects, no resolvers.
    allow_host_redirects admits same-host redirects (host-redirects, max-redirects up to MAX_HOST_REDIRECTS), for the
    installed templates. Returns a reason string, or "" when the document is acceptable."""
    if not isinstance(doc, dict):
        return "template must be a mapping"
    for proto in PROTOCOL_SECTIONS:
        if proto not in doc:
            continue
        blocks = doc[proto]
        if not isinstance(blocks, list) or not blocks or any(not isinstance(b, dict) for b in blocks):
            return f"malformed {proto} section"
        for block in blocks:
            for key in ("path", "raw", "inputs", "matchers", "extractors"):
                if key in block and not isinstance(block[key], list):
                    return f"malformed {proto} {key} list"

    def walk(node, path=""):
        if isinstance(node, dict):
            for k, v in node.items():
                key = str(k).lower()
                if allow_host_redirects and key in HOST_REDIRECT_KEYS:
                    r = _host_redirect_problem(key, v)
                    if r:
                        return r
                    continue
                if key in FORBIDDEN_KEYS:
                    return f"forbidden key {k!r}"
                r = walk(v, f"{path}.{k}")
                if r:
                    return r
        elif isinstance(node, list):
            for v in node:
                r = walk(v, path)
                if r:
                    return r
        return ""
    reason = walk({k: v for k, v in doc.items() if k != "info"})
    if reason:
        return reason
    variables = doc.get("variables") or {}
    if not isinstance(variables, dict) or any(str(k).strip() in SAFE_VARS for k in variables):
        return "template variables must not override built-in target variables"
    requests_seen = 0
    for proto in ("http", "requests"):
        for block in doc.get(proto) or []:
            if not isinstance(block, dict):
                return f"malformed {proto} section"
            for p in block.get("path") or []:
                requests_seen += 1
                if not _bound_http_path(p, allow_root_url) or "://" in str(p) or not _only_safe_vars(str(p)):
                    return f"http path must be {{{{BaseURL}}}} or {{{{BaseURL}}}}/path and contain no other URL: {str(p)[:80]!r}"
            for raw in block.get("raw") or []:
                requests_seen += 1
                text = str(raw)
                if "://" in text or not _only_safe_vars(text):
                    return "raw request contains an absolute URL or an unknown variable"
                first = text.strip().splitlines()[0] if text.strip() else ""
                fields = first.split()
                target = fields[1] if len(fields) == 3 else ""
                relative = target.startswith("/") and not target.startswith("//") and "\\" not in target
                if not (relative or _bound_http_path(target, allow_root_url)):
                    return f"raw request line must use /path or {{{{BaseURL}}}}/path: {first[:60]!r}"
                for line in text.splitlines()[1:]:
                    if line.lower().startswith("host:") and not _HOST_OK.match(line.split(":", 1)[1].strip()):
                        return "raw Host header must be {{Hostname}} or {{Host}}"
    for proto in ("network", "tcp"):
        for block in doc.get(proto) or []:
            if not isinstance(block, dict):
                return f"malformed {proto} section"
            inputs = block.get("inputs") or []
            if not isinstance(inputs, list) or any(not isinstance(i, dict) or i.get("data") for i in inputs):
                return "network checks may only read banners; outgoing data is not allowed"
            for key in ("host", "address"):
                values = block.get(key) or []
                for h in values if isinstance(values, list) else [values]:
                    requests_seen += max(1, len(inputs))  # each read of a connection keeps it open, so it counts as a request
                    if not _HOST_OK.match(str(h)):
                        return f"network {key} must be {{{{Hostname}}}} or {{{{Host}}}} (optionally with a port): {str(h)[:60]!r}"
    for block in doc.get("ssl") or []:
        requests_seen += 1
        if isinstance(block, dict) and str(block.get("address", "{{Host}}:{{Port}}")) != "{{Host}}:{{Port}}":
            return "ssl address must be {{Host}}:{{Port}}"
    for block in doc.get("dns") or []:
        requests_seen += 1
        if isinstance(block, dict) and str(block.get("name", "{{FQDN}}")) != "{{FQDN}}":
            return "dns name must be {{FQDN}}"
    if requests_seen > MAX_REQUESTS:
        return f"too many requests ({requests_seen}; the limit is {MAX_REQUESTS})"
    return ""


def _is_status_only(matcher):
    kind = str(matcher.get("type", "")).lower()
    if kind == "status":
        return True
    if kind == "dsl":
        exprs = [str(e).lower() for e in (matcher.get("dsl") or [])]
        return bool(exprs) and all("status_code" in e and not any(w in e for w in ("body", "header", "contains", "regex", "content_length"))
                                   for e in exprs)
    return False


def _is_content(matcher):
    kind = str(matcher.get("type", "")).lower()
    return kind in CONTENT_MATCHERS or (kind == "dsl" and not _is_status_only(matcher))


def _is_generic(matcher):
    """A word matcher whose every word is a bare server/banner word (no version number, no distinguishing text)."""
    if str(matcher.get("type", "")).lower() != "word":
        return False
    words = [str(w).strip().lower() for w in (matcher.get("words") or [])]
    return bool(words) and all(w in GENERIC_WORDS for w in words)


def matcher_check(doc):
    """The evidence rules. A template without matchers (extractors only) matches every live host, a status-only matcher
    matches every host that answers 200, and a lone "nginx" word matches every nginx: none of those is a detection. Methods
    stay read-only. Returns a reason string, or "" when acceptable."""
    for proto in PROTOCOL_SECTIONS:
        for block in doc.get(proto) or []:
            if not isinstance(block, dict):
                continue
            matchers = [m for m in (block.get("matchers") or []) if isinstance(m, dict)]
            if not matchers:
                return f"{proto} block has no matchers: an extractor alone reports every live host as vulnerable"
            condition = str(block.get("matchers-condition", "or")).lower()
            if any(_is_status_only(m) for m in matchers):
                if condition != "and" or not any(_is_content(m) for m in matchers):
                    return "a status-code matcher must be combined (matchers-condition: and) with a word, regex or binary matcher"
            content = [m for m in matchers if _is_content(m)]
            if content and all(_is_generic(m) for m in content):
                return "the only word matchers are generic server banners; pair them with a version regex or specific marker"
            if not content:
                return f"{proto} block has no word, regex or binary matcher"
            if proto in ("http", "requests"):
                method = str(block.get("method", "GET")).upper()
                if "raw" not in block and method not in ALLOWED_METHODS:
                    return f"http method {method} is not allowed (read-only checks: {sorted(ALLOWED_METHODS)})"
                for raw in block.get("raw") or []:
                    first = str(raw).strip().splitlines()[0] if str(raw).strip() else ""
                    verb = first.split(" ", 1)[0].upper()
                    if verb not in ALLOWED_METHODS:
                        return f"raw request method {verb or '?'} is not allowed (read-only checks: {sorted(ALLOWED_METHODS)})"
    return ""


def yaml_problem(error):
    """Why a template is not YAML, for the CVE page and for the AI's repair: the place and the parser's short phrase for it. The text of the exception is
    left out: it also quotes the lines of the document."""
    if not isinstance(error, yaml.MarkedYAMLError):
        return "invalid YAML: it holds a character YAML does not allow"
    mark = error.problem_mark
    place = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
    return f"invalid YAML{place}: {error.problem or 'it cannot be read'}"


def static_check(yaml_text, expected_cve_id=None):
    """Return (ok, reason). Pure: no I/O, so the safety gate is unit-testable."""
    if not yaml_text or len(yaml_text.encode()) > MAX_TEMPLATE_BYTES:
        return False, "empty or too large"
    try:
        doc = load_template(yaml_text)
    except yaml.YAMLError as e:
        return False, yaml_problem(e)
    except RecursionError:  # a document nested thousands deep is no template
        return False, "invalid YAML: nested too deeply"
    if not isinstance(doc, dict):
        return False, "template must be a YAML mapping"
    bad = set(doc) & FORBIDDEN_PROTOCOLS
    if bad:
        return False, f"forbidden protocol(s): {sorted(bad)}"
    unknown = set(doc) - ALLOWED_TOP_KEYS
    if unknown:
        return False, f"unexpected top-level key(s): {sorted(unknown)}"
    if not ID_RE.match(str(doc.get("id", ""))):
        return False, "missing or malformed id"
    if expected_cve_id and expected_cve_id.lower() not in str(doc["id"]).lower() \
            and expected_cve_id.lower() not in json.dumps(doc.get("info", {})).lower():
        return False, "template does not reference the CVE"
    info = doc.get("info")
    if not isinstance(info, dict) or not info.get("name") or \
            str(info.get("severity", "")).lower() not in SEVERITIES:
        return False, "info.name and a valid info.severity are required"
    if not (set(doc) & ALLOWED_PROTOCOLS):
        return False, "no http/network/dns/ssl protocol section"
    reason = destination_check(doc, allow_host_redirects=True) or draft_redirect_problem(doc) or matcher_check(doc)
    if reason:
        return False, reason
    lowered = yaml_text.lower()
    if "interactsh" in lowered or re.search(r"\boast\b", lowered):
        return False, "out-of-band (interactsh) checks are not allowed"
    return True, ""


# ----------------------------------------------------------------------------- what a hit shows: the flaw, or a version string

# A template may detect a CVE "by version" (the writer is told so, and the gate accepts a version regex): a hit of such a template is the
# version read once more, the same evidence correlation already had, never a demonstration of the flaw. ``template_evidence`` sorts a
# template into one of the two, deterministically. It is an allowlist: a template is VERSION_EVIDENCE only when every part of it is one
# this classifier positively recognises as a plain read decided by a version; anything else, anything it cannot read, every ssl, dns,
# flow or unknown block is BEHAVIOR_EVIDENCE, so a genuine hit is never downgraded.
VERSION_EVIDENCE, BEHAVIOR_EVIDENCE = "version", "behavior"
# a check that matched and is not known to show the flaw (cveFeed.template_proof): it says that a page or a product is there. Never a confirmation
PRESENCE_EVIDENCE = "presence"
# what a version-class hit is recorded as on the CVE match (template_result): it is not "vulnerable", so it is not hard evidence
# (match_policy.has_hard_evidence), does not lift the heat, confirm the triage row, record a nuclei-cve finding or page
VERSION_ONLY_RESULT = "version_only"
# ... and a presence hit: like a version hit it is no hard evidence, and it does not prove the version either
PRESENCE_RESULT = "presence"
UNPROVEN_RESULTS = {VERSION_EVIDENCE: VERSION_ONLY_RESULT, PRESENCE_EVIDENCE: PRESENCE_RESULT}
_TEMPLATE_KEYS = {"id", "info", "http", "requests", "tcp", "network", "variables", "stop-at-first-match", "self-contained"}
_PLAIN_PATH = re.compile(r"^(?:\{\{(?:BaseURL|RootURL)\}\})?(?:/[A-Za-z0-9_.~+-]*)*$")  # a static path: no query, no escapes, no variables
_HOST_VALUE = "{{Hostname}}"  # the one request header a version check may set: any other header value can carry a payload
_PLAIN_HTTP_KEYS = {"method", "path", "raw", "headers", "matchers", "matchers-condition", "extractors", "host-redirects", "max-redirects",
                    "redirects", "stop-at-first-match", "max-size", "id", "name", "read-all", "disable-cookie"}
_PLAIN_NETWORK_KEYS = {"host", "address", "port", "read-size", "read-all", "matchers", "matchers-condition", "extractors", "id", "name"}
_MATCHER_KEYS = {"type", "part", "words", "regex", "dsl", "status", "condition", "name", "case-insensitive", "internal", "match-all"}
_CONTENT_PARTS = {"", "body", "header", "content_type", "all", "response", "raw", "data"}
# a version number inside a regex: digits (or a digit class) on both sides of an escaped dot ("3\.4", "\d+\.\d", "[0-4]\.", "(49|50)\.")
_REGEX_VERSION = re.compile(r"(?:\d|\\d|\]|\))(?:[+*?]|\{\d{1,3}(?:,\d{0,3})?\})?\\\.(?:\d|\\d|\[|\()")
# ... but an address (four dotted numbers) is a disclosure's own marker, not a version
_REGEX_ADDRESS = re.compile(r"(?:(?:\d{1,3}|\\d(?:[+*]|\{\d(?:,\d)?\})?|\[[^\]]{1,10}\](?:[+*]|\{\d(?:,\d)?\})?)\\\.){3}")
_REGEX_GROUP_SYNTAX = re.compile(r"\(\?P?<(?:[=!]|[A-Za-z_]\w{0,30}>)")
_WORD_CHARS = re.compile(r"^[A-Za-z0-9 ._/-]{1,80}$")  # a product and version token: no markup, quotes or payload characters
_IDENTITY_WORD = re.compile(r"^[A-Za-z0-9 ._/-]{1,80}:?$")
_IDENTITY_ATTRIBUTE = re.compile(r"""^(?:class|id)=(?:"[A-Za-z0-9 _-]{1,40}"|'[A-Za-z0-9 _-]{1,40}')$""")
_WORD_VERSION = re.compile(r"(?<![\d.])\d{1,4}\.\d{1,4}(?:\.\d{1,4})?(?![\d.]*\.\d)")
_MIME = re.compile(r"^(?:application|text)/[a-z0-9.+-]{1,40}$")
# what a product's own name never contains: a word with one of these is a marker of what a response disclosed, not an identity
_SENSITIVE = re.compile(r"(?i)pass|secret|token|key|private|root|admin|uid|credential|session|cookie|config|user|ssh-|begin |aws|db_|env")
_CONSTRAINT = re.compile(r"""^\s*(?:'\s*(?:[<>]=?|==?|!=)?\s*v?\d[\w.+-]{0,40}\s*'|"\s*(?:[<>]=?|==?|!=)?\s*v?\d[\w.+-]{0,40}\s*")\s*$""")
_COMPARE = re.compile(r"compare_versions\(\s*([A-Za-z_]\w{0,40})\s*((?:,\s*(?:'[^'\n]{1,60}'|\"[^\"\n]{1,60}\")\s*){1,6})\)")
_CONTAINS = re.compile(r"""^\s*(?:i?contains|contains_all|contains_any)\(\s*(?:body|header|all|response|content_type)\s*((?:,\s*(?:'[^'\n]{1,80}'|"[^"\n]{1,80}")\s*){1,8})\)\s*$""")
_STATUS_DSL = re.compile(r"^\s*status_code\s*==\s*2\d\d\s*$")
# "HTTP/1.1 200", and its regex forms with or without the slash ("HTTP\/1\.1", "HTTP[/]1\.1", "^HTTP.1\.0 200", "HTTP/\d", "HTTP\S1\.1",
# "HTTP\x2F1\.1"): a status line, never a product's version. "HTTP" then up to eight marks (a slash, a dot, a class bracket, an escaped
# character, a character class such as \S or \s, a hex, unicode or octal escape) and a protocol digit; a product
# word after it ("Apache HTTP Server 2.4", "IBM_HTTP_Server/8.5", "HTTPd/2.4") is no status line
_STATUS_LINE = re.compile(r"(?i)HTTP(?:[^A-Za-z0-9\\]|\\(?:[^A-Za-z0-9]|[sw]|x[0-9a-f]{2}|u[0-9a-f]{4}|u\{[0-9a-f]{1,6}\}|[0-7]{3})){0,8}"
                          r"(?:[0-3]|\\d|\[)")


# a page whose answer is itself the exposure (status pages, configuration and backup files, the process table, a Java app's descriptors,
# metrics, environment and diagnostic endpoints, password and key files, API descriptions, a registry's catalogue, CGI scripts, error
# logs): a version read there is read from a disclosure, so the hit is the disclosure's
_EXPOSURE_PATH = re.compile(r"(?i)server-(?:status|info)|application\.(?:properties|ya?ml)|(?:^|/)\.(?:env|git|svn|hg|ds_store)|actuator|phpinfo"
                            r"|info\.php|backup|\.(?:bak|old|orig|swp|sql|zip|tar|gz|tgz|7z|rar|ya?ml|ini|conf|config|log|properties|env)$"
                            r"|web\.config|wp-config|(?:^|/)(?:config|configuration|debug|console|admin|proc|etc|sys|dev|boot|windows|winnt)(?:/|$)"
                            r"|(?:^|/)(?:config|settings|appsettings|credentials|secrets?)\.json|web-inf|meta-inf|jolokia|\.axd(?:/|$)"
                            r"|(?:^|/)(?:env|metrics|prometheus|health|trace|dump|heapdump|threaddump|mappings|beans|configprops|loggers)(?:/|$|\.)"
                            r"|(?:^|/)\.ht[a-z]{1,10}$|(?:^|/)(?:swagger|openapi|api-docs)(?:\.json|\.ya?ml|/|$)|(?:^|/)\.(?:npmrc|aws|docker|ssh|kube)(?:/|$)"
                            r"|(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?$|(?:^|/)v2/_catalog|(?:^|/)(?:nginx|fpm|php-fpm|apc|haproxy)[_-]?status"
                            r"|(?:^|/)status(?:/|$|\.)|cgi-bin/|(?:^|/)error[_.-]?log")


def _plain_path(value):
    text = str(value or "").strip()
    rest = re.sub(r"^\{\{(?:BaseURL|RootURL)\}\}", "", text)
    return bool(_PLAIN_PATH.match(text)) and ".." not in text and "//" not in rest and not _EXPOSURE_PATH.search(rest)


def _plain_header(name, value):
    """The one header a version check may send: Host naming the host itself. Any other header (a User-Agent, an Accept-Language, a
    Connection list) can carry an injection, a file name or a hop-by-hop trick."""
    return str(name or "").strip().lower() == "host" and str(value if value is not None else "").strip() == _HOST_VALUE


def _plain_raw(raw):
    """A raw request that only reads: GET or HEAD of a static path, the ordinary headers with ordinary values, no body."""
    lines = str(raw or "").replace("\r\n", "\n").strip("\n").split("\n")
    fields = lines[0].split() if lines else []
    if len(fields) != 3 or fields[0].upper() not in ("GET", "HEAD") or not _plain_path(fields[1]) or not re.match(r"^HTTP/[12](?:\.[01])?$", fields[2]):
        return False
    host = False
    for index, line in enumerate(lines[1:], 1):
        if not line.strip():
            return host and not any(rest.strip() for rest in lines[index + 1:])  # a body is something sent
        if ":" not in line or not _plain_header(*line.split(":", 1)):
            return False
        host = True
    return host  # a request with no Host header is not an ordinary read


def _plain_requests(proto, block):
    """Whether one protocol block only reads (nothing a hit could owe to a payload)."""
    if proto in ("http", "requests"):
        if set(map(str, block)) - _PLAIN_HTTP_KEYS:
            return False
        if str(block.get("method", "GET")).upper() not in ("GET", "HEAD"):
            return False
        headers = block.get("headers")
        if headers is not None and not (isinstance(headers, dict) and all(_plain_header(k, v) for k, v in headers.items())):
            return False
        paths, raws = block.get("path") or [], block.get("raw") or []
        if not isinstance(paths, list) or not isinstance(raws, list) or not (paths or raws):
            return False
        return all(_plain_path(p) for p in paths) and all(_plain_raw(r) for r in raws)
    if proto in ("network", "tcp"):
        return not (set(map(str, block)) - _PLAIN_NETWORK_KEYS)  # no inputs: a banner read, nothing sent
    return False


def _strings(text):
    return re.findall(r"""'([^'\n]*)'|"([^"\n]*)\"""", text)


def _compare_only(expr, names):
    """Whether a DSL expression is only ``compare_versions`` calls over extracted versions (``names``) with version constraints, joined by
    ``&&``, ``||``, ``!`` and parentheses."""
    used = []

    def one(found):
        constraints = re.findall(r"""'[^'\n]*'|"[^"\n]*\"""", found.group(2))
        if found.group(1) not in names or not constraints or not all(_CONSTRAINT.match(c) for c in constraints):
            used.append(False)
        else:
            used.append(True)
        return " X "
    rest = _COMPARE.sub(one, str(expr))
    return bool(used) and all(used) and bool(re.fullmatch(r"(?:\s|X|\(|\)|&&|\|\||!)*", rest))


def _tokens(text):
    return {t for t in re.findall(r"[a-z0-9]+", str(text or "").lower()) if len(t) >= 2}


_TITLE_DASH = re.compile(r"\s[-\u2013\u2014]\s")  # "Product 1.2 - Vulnerability title": the product is what comes before the first dash


def _identity_tokens(doc):
    """The words the template itself names its product with: info.name's product part (what comes before the first `` - ``; the rest is the
    vulnerability's title, "Email Address Disclosure", "Directory Listing", and a name with no dash names no product apart from its
    title), metadata vendor and product, and the classification CPE's product."""
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    metadata = info.get("metadata") if isinstance(info.get("metadata"), dict) else {}
    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    cpe = str(classification.get("cpe") or "").split(":")
    name = _TITLE_DASH.split(str(info.get("name") or ""), 1)
    product = name[0] if len(name) > 1 else ""
    return _tokens(" ".join([product, str(metadata.get("vendor") or ""), str(metadata.get("product") or ""), cpe[4] if len(cpe) > 4 else ""]))


def _identity_word(word, identity):
    """A word that only names the product: plain text (a trailing colon allowed, ``SH Version:``) or a class or id attribute
    (``class="ncentral"``) whose every word the template's own product identity (``_identity_tokens``) has, with nothing a secret or a
    disclosure would contain. Any other word (``email``, ``Index of /``, ``"role":"admin"``) may be a disclosure's marker."""
    word = str(word).strip()
    attribute = _IDENTITY_ATTRIBUTE.match(word)
    if not (_IDENTITY_WORD.match(word) or attribute) or _SENSITIVE.search(word):
        return False
    value = word.split("=", 1)[1] if attribute else word
    tokens = _tokens(value)
    return bool(tokens) and tokens <= identity


def _part_ok(matcher, names):
    part = str(matcher.get("part", "") or "").strip().lower()
    return part in _CONTENT_PARTS or part in names


def _matcher_kind(matcher, names, identity=frozenset()):
    """``version`` (decides on a version), ``identity`` (names the product: a plain product word, a MIME type), ``status`` (a 2xx status)
    or ``other``. Only the first three may make a template version-class."""
    if not set(map(str, matcher)) <= _MATCHER_KEYS or matcher.get("negative") or not _part_ok(matcher, names):
        return "other"
    kind = str(matcher.get("type", "")).lower()
    if kind == "status":
        codes = matcher.get("status") or []
        return "status" if codes and all(isinstance(c, int) and 200 <= c < 300 for c in codes) else "other"
    if kind == "dsl":
        exprs = [str(e) for e in matcher.get("dsl") or []]
        if exprs and all(_compare_only(e, names) for e in exprs):
            return "version"
        if exprs and all(_STATUS_DSL.match(e) for e in exprs):
            return "status"
        if exprs and all(_CONTAINS.match(e) and all(_identity_word(a or b, identity) for a, b in _strings(_CONTAINS.match(e).group(1)))
                         for e in exprs):
            return "identity"
        return "other"
    if kind == "regex":
        patterns = [str(p) for p in matcher.get("regex") or []]
        if patterns and all(_REGEX_VERSION.search(p) and not _REGEX_ADDRESS.search(p) and not re.search(r"[<>'\"]", _REGEX_GROUP_SYNTAX.sub("", p))
                            and not _STATUS_LINE.search(p) and len(p) <= 200 for p in patterns):
            return "version"
        return "other"
    if kind == "word":
        words = [str(w) for w in matcher.get("words") or []]
        if not words:
            return "other"
        if all(_WORD_CHARS.match(w) and _WORD_VERSION.search(w) and not _STATUS_LINE.search(w) for w in words):
            return "version"
        if str(matcher.get("part", "")).lower() in ("header", "content_type") and all(_MIME.match(w.strip().lower()) for w in words):
            return "identity"
        if all(_identity_word(w, identity) for w in words):
            return "identity"
    return "other"


def _decided_by_version(block, names, identity=frozenset()):
    matchers = block.get("matchers")
    if not isinstance(matchers, list) or not matchers or not all(isinstance(m, dict) for m in matchers):
        return False
    kinds = [_matcher_kind(m, names, identity) for m in matchers]
    if "other" in kinds or "version" not in kinds:
        return False
    if str(block.get("matchers-condition", "or")).lower() == "and":
        return True  # every matcher must hold: one decides on the version, the rest only name the product or want a 2xx answer
    return all(k == "version" for k in kinds)  # any matcher can fire alone: each must be a version


_CAPTURE = re.compile(r"\((?!\?)([^()]{1,120})\)")


# a capture group of digits and dots only: digit classes (``\d``, ``[0-9]``, ``[0-9.]``, ``[\d.]``), escaped dots and quantifiers. An
# unescaped dot (any character), a letter or anything else is not a version: ``(.+\d.+)`` captures whatever the response held
_VERSION_GROUP = re.compile(r"(?:\\d|\[(?:0-9|\\d|\\?\.|_|-){1,6}\]|\\\.|[+*?]|\{\d{1,3}(?:,\d{0,3})?\})+")


def _version_shaped(pattern):
    """Whether a regex extractor captures a version: a group made of digits and dots only (``([0-9.]+)``, ``(\\d+\\.\\d+)``)."""
    return any(_VERSION_GROUP.fullmatch(group) and ("\\d" in group or "0-9" in group) and "." in group
               for group in _CAPTURE.findall(str(pattern)))


def _extractor_names(doc):
    """The extractors whose value is a version: a regex extractor every pattern of which captures digits and dots. ``compare_versions``
    or a version word over anything else (a JSON field, a DSL value, ``(.*?)``) is a comparison of whatever the response held."""
    names = set()
    for proto in ("http", "requests", "network", "tcp"):
        for block in doc.get(proto) or []:
            for extractor in (block.get("extractors") or []) if isinstance(block, dict) else []:
                if (isinstance(extractor, dict) and extractor.get("name") and str(extractor.get("type", "")).lower() == "regex"
                        and isinstance(extractor.get("regex"), list) and extractor["regex"]
                        and all(_version_shaped(p) for p in extractor["regex"])):
                    names.add(str(extractor["name"]))
    return names


def template_evidence(text):
    """VERSION_EVIDENCE when a hit of this template (its YAML ``text``) shows only a version string, else BEHAVIOR_EVIDENCE. Pure, and an
    allowlist. A template is version-class only when:

      * its top-level keys are ones this reads (id, info, http/requests, tcp/network, variables, stop-at-first-match, self-contained
        false): ssl, dns, flow, websocket, headless, code and anything unknown are behaviour;
      * it has ONE request block, and it only reads: GET or HEAD of a static path (no query, no ``..``, no empty segment, no escapes, no
        variable but ``{{BaseURL}}``, not a page that is itself an exposure: a status page, a configuration, backup or log file, the
        process table), no request header but ``Host: {{Hostname}}`` (a raw request must send it), no body; or a network banner read
        with nothing sent;
      * it is decided by a version: ``compare_versions`` over a regex extractor that captures digits and dots, a regex that spells a version
        number, or product-and-version words (never an HTTP status line). With ``matchers-condition: and`` the other matchers may only name
        the product with words the template's own name, vendor, product or CPE has, match a MIME type or want a 2xx status; with ``or``
        every matcher must be a version.

    A template it cannot parse is behaviour, so a genuine hit is never read as a version."""
    try:
        return _template_evidence(text)
    except Exception:  # noqa: BLE001 - a field of an unexpected shape: never downgrade
        return BEHAVIOR_EVIDENCE


def _template_evidence(text):
    try:
        doc = load_template(text) if text else None
    except Exception:  # noqa: BLE001 - unreadable: never downgrade
        return BEHAVIOR_EVIDENCE
    if not isinstance(doc, dict) or set(map(str, doc)) - _TEMPLATE_KEYS or doc.get("self-contained"):
        return BEHAVIOR_EVIDENCE
    names, identity = _extractor_names(doc), frozenset(_identity_tokens(doc))
    blocks = []
    for proto in ("http", "requests", "network", "tcp"):
        found = doc.get(proto) or []
        if not isinstance(found, list):
            return BEHAVIOR_EVIDENCE
        blocks += [(proto, block) for block in found]
    if len(blocks) != 1:  # one read, decided by its own answer: a later request may owe its answer to an earlier one
        return BEHAVIOR_EVIDENCE
    proto, block = blocks[0]
    if not isinstance(block, dict) or not _plain_requests(proto, block) or not _decided_by_version(block, names, identity):
        return BEHAVIOR_EVIDENCE
    return VERSION_EVIDENCE


# what upstream tags a template that decides by the version it reads and never asks for the flaw
VERSION_TAGS = frozenset({"passive", "vd", "version-detect"})
_PLAIN_QUERY_PATH = re.compile(r"^(?:\{\{(?:BaseURL|RootURL)\}\})?(?:/[A-Za-z0-9_.~+-]*)*(?:\?[A-Za-z0-9_.=&-]*)?$")


def installed_shows_no_flaw(path):
    """Why a hit of the installed template at ``path`` (a ``validation.resolve_template`` path) is known, before it runs, to be no proof, or ''. Read from
    what is known of the pinned release (``cveFeed.template_proof``) and from the tags of the template index: no text is on this server. '' for a
    template that is proof, and for one nothing is known of: the text that ran decides that one (``installed_evidence``)."""
    from cvengine_scanner import template_index

    from cveFeed import template_proof
    relative = installed_relative(path)
    if relative is None:
        return template_proof.READS_VERSION if path and _copy_reads_version(path) else ""
    known = template_proof.installed(relative)
    if known is not None:
        return "" if known["proof"] else known["why"]
    entry = template_index.entry_for(relative)
    return template_proof.READS_VERSION if entry and VERSION_TAGS & set(entry.get("tags") or []) else ""


def _copy_reads_version(path):
    """Whether the check at ``path`` is the copy of an upstream file that decides by a version."""
    from cveFeed import upstream_templates
    copy = upstream_templates.copy_at(path)
    return copy is not None and _text_reads_version(copy.yaml)


@lru_cache(maxsize=256)
def _text_reads_version(text):
    return installed_evidence(text) == VERSION_EVIDENCE


def publisher(path):
    """How a person reads which check that is, for one that ``installed_shows_no_flaw`` names: ``installed`` for a template of the release, ``upstream`` for the
    copy of a file upstream published since."""
    return "installed" if installed_relative(path) is not None else "upstream"


def installed_version_only(path):
    """Whether a hit of the installed template at ``path`` is known to be no proof (``installed_shows_no_flaw``)."""
    return bool(installed_shows_no_flaw(path))


def installed_evidence(text):
    """What a hit of an installed template shows. BEHAVIOR_EVIDENCE only when it is known that the template shows the flaw (``template_proof.judge``: the
    reviewed list, or the strict rule on its own requests and matchers). Every other one is VERSION_EVIDENCE when it is decided by a version, or
    PRESENCE_EVIDENCE: it says a page or a product is there, and a patched host can say the same."""
    from cveFeed import template_proof
    if template_proof.judge(text)["proof"]:
        return BEHAVIOR_EVIDENCE
    if template_evidence(text) == VERSION_EVIDENCE:
        return VERSION_EVIDENCE
    try:
        doc = load_template(text)
        tags = (doc.get("info") or {}).get("tags") or ""
        if VERSION_TAGS & {t.strip().lower() for t in (tags if isinstance(tags, list) else str(tags).split(","))}:
            return VERSION_EVIDENCE  # upstream itself calls it a version check
        if _compares_version(doc):
            return VERSION_EVIDENCE
    except Exception:  # noqa: BLE001 - a field of an unexpected shape: what it reads is not known
        logger.debug("could not read an installed template", exc_info=True)
    return PRESENCE_EVIDENCE


def written_evidence(text, template_id=""):
    """What a hit of a check written here shows (an AI draft that passed its gates, or one of the release's own, ``outside_checks``): the version when it
    is decided by one (``template_evidence``), the flaw only when that is known (the strict rule, or the reviewed reasons of the release's own checks),
    else that a page or a product is there. The word of the model that wrote the check, and of its fixture, is not knowledge."""
    from cveFeed import template_proof
    static = template_evidence(text)
    if static == VERSION_EVIDENCE:
        return VERSION_EVIDENCE
    return BEHAVIOR_EVIDENCE if template_proof.rule_reason(text) or template_proof.is_bank_text(text) else PRESENCE_EVIDENCE


def _split(expr, operator):
    """The sides of ``operator`` (``||`` or ``&&``) in a DSL expression, outside quotes and parentheses."""
    sides, depth, quote, start, at = [], 0, "", 0, 0
    while at < len(expr):
        char = expr[at]
        if quote:
            at += char == "\\"
            quote = "" if char == quote else quote
        elif char in "'\"":
            quote = char
        elif char in "()":
            depth += 1 if char == "(" else -1
        elif not depth and expr.startswith(operator, at):
            sides.append(expr[start:at])
            at = start = at + len(operator)
            continue
        at += 1
    return [*sides, expr[start:]]


def _compared(expr, names):
    """Whether a DSL expression cannot be true without a comparison of a version the template extracted (``names``): every side of ``||`` holds one, and so does one
    side of ``&&``. A negated comparison, or one of anything that was not read from the answer, is none."""
    expr = str(expr).strip()
    for operator, needs in (("||", all), ("&&", any)):
        sides = _split(expr, operator)
        if len(sides) > 1:
            return needs(_compared(side, names) for side in sides)
    if expr.startswith("(") and expr.endswith(")"):
        return _compared(expr[1:-1], names)
    call = _COMPARE_CALL.match(expr)
    return bool(call) and bool(names & set(re.findall(r"[A-Za-z_]\w*", call.group(1))))


_COMPARE_CALL = re.compile(r"compare_versions\(([^,'\"]{1,120}),[^()]*\)$")


def _matcher_compares(matcher, names):
    exprs = matcher.get("dsl") or []
    held = [_compared(e, names) for e in exprs] if str(matcher.get("type", "")).lower() == "dsl" and not matcher.get("negative") else []
    return bool(held) and (any(held) if str(matcher.get("condition", "or")).lower() == "and" else all(held))


def version_compared(text):
    """Whether no hit of the template ``text`` is possible unless its matchers compared a version that was extracted from the answer of the host. Only such a hit says
    that the host runs an affected version. Upstream's tag ``passive`` says nothing of it, nor does a version the template prints, or a word that holds one."""
    try:
        doc = load_template(text) if text else None
        blocks = _request_blocks({k: v for k, v in doc.items() if k != "flow"}) if isinstance(doc, dict) else None
        names = _extracted_names([block for _proto, block in blocks or []])
        live = 0
        for _proto, block in blocks or []:
            matchers = _live_matchers(block)
            if not matchers:
                if not block.get("matchers") and any(not e.get("internal") for e in block.get("extractors") or []):
                    return False  # what an extractor alone finds is reported as a match too
                continue
            needed = [_matcher_compares(m, names) for m in matchers]
            every = str(block.get("matchers-condition", "or")).lower() == "and"
            if not (any(needed) if every else all(needed)):
                return False
            live += 1
        return bool(live)
    except Exception:  # noqa: BLE001 - a shape this cannot read: not known to compare anything
        return False


def hit_compared(text, outcome):
    """Whether this hit says that the host runs an affected version: the template compared one (``version_compared``), and the stored answer does not show that it
    compared a part of it. A pattern that lists the affected releases reads 22.7R2 out of 22.7R2.5, which is the fixed one."""
    if not version_compared(text):
        return False
    hit = outcome.get("hit") if isinstance(outcome.get("hit"), dict) else {}
    response = hit.get("response") if isinstance(hit.get("response"), str) else ""
    try:
        blocks = [block for _proto, block in _request_blocks({k: v for k, v in load_template(text).items() if k != "flow"})]
        for block in blocks:
            for extractor in block.get("extractors") or []:
                name, patterns = str(extractor.get("name") or ""), extractor.get("regex") or []
                bounds = [b for m in block.get("matchers") or [] for e in m.get("dsl") or [] for call in re.findall(r"compare_versions\(([^()]*)\)", str(e))
                          if name and name in re.findall(r"[A-Za-z_]\w*", call.split(",")[0]) for b in re.findall(r"['\"]([^'\"]*)['\"]", call)]
                longest = max((len(re.findall(r"\d+", b)) for b in bounds), default=0)
                for pattern in patterns if longest else ():
                    for found in re.finditer(str(pattern), response):
                        group = int(extractor.get("group") or 0)
                        if re.match(r"[.]?\d", response[found.end(group):]) and len(re.findall(r"\d+", found.group(group))) < longest:
                            return False
    except Exception:  # noqa: BLE001 - a pattern Python does not read as the scanner does: the template's own comparison stands
        logger.debug("could not read a version hit again", exc_info=True)
    return True


_PACKAGE_BUILD = re.compile(r"(?<!\d)\d{1,20}(?:\.\d{1,20}){1,6}[A-Za-z0-9.]{0,20}[-~+][A-Za-z0-9.~+-]{1,60}")  # a version with what a package adds to it: 3.0.3-1ubuntu1.2. Every repeat has a limit: the page is hostile input
_BACKPORTS = re.compile(r"~bpo\d+")


def answer_distro(outcome):
    """The distribution whose build gave the answer of a version hit, or '': named in what the template extracted, in the packaged version the page shows, or in the
    headers. It may have ported the fix back without a new version, as for a version the inventory read (``match_explain.family_of``)."""
    from cveFeed.match_explain import family_of
    hit = outcome.get("hit") if isinstance(outcome.get("hit"), dict) else {}
    headers, _, body = str(hit.get("response") or "").replace("\r\n", "\n").partition("\n\n")
    builds = " ".join(_PACKAGE_BUILD.findall(body[:200_000])[:200])
    for text in (" ".join(str(found)[:200] for found in (hit.get("extracted-results") or [])[:20]), builds, headers[:20_000]):
        family = family_of(text) or ("debian" if _BACKPORTS.search(text) else "")
        if family:
            return family
    return ""


def _compares_version(doc):
    """Whether no HTTP block of the template can match without a version it compared (``_needs_version``)."""
    blocks = doc.get("http") or doc.get("requests") or []
    return bool(blocks) and not set(map(str, doc)) - _TEMPLATE_KEYS and not (doc.get("tcp") or doc.get("network")) \
        and all(_needs_version(block, _extracted_names(blocks)) for block in blocks)


def _extracted_names(blocks):
    return {str(e["name"]) for block in blocks for e in block.get("extractors") or [] if e.get("name")}


def _needs_version(block, names=frozenset()):
    """Whether one HTTP block only reads plain paths and has a matcher every hit needs that compares a version: also one that joins several ranges with ``||``,
    when every side compares a version the template extracted (``names``)."""
    if str(block.get("method", "GET")).upper() not in ("GET", "HEAD") or block.get("headers") or block.get("body"):
        return False
    sent = [str(p) for p in block.get("path") or []]
    for raw in block.get("raw") or []:
        lines = [x for x in str(raw).replace("\r\n", "\n").strip().split("\n") if x.strip()]
        first = lines[0].split()
        if len(first) != 3 or first[0] not in ("GET", "HEAD") or not all(_plain_header(*x.split(":", 1)) for x in lines[1:]):
            return False
        sent.append(first[1])
    if not sent or not all(_PLAIN_QUERY_PATH.match(p.strip()) and ".." not in p for p in sent):
        return False

    def compares(matcher):
        exprs = [str(e) for e in matcher.get("dsl") or []]
        held = ["compare_versions(" in e and "||" not in _COMPARE.sub("", e) for e in exprs]
        every = str(matcher.get("condition", "or")).lower() == "and"
        return bool(held) and not matcher.get("negative") and (any(held) if every else all(held)) or _matcher_compares(matcher, names)
    needed = [compares(m) for m in block.get("matchers") or []]
    return bool(needed) and (any(needed) if str(block.get("matchers-condition", "or")).lower() == "and" else all(needed))


def approved_text(path):
    """The text of the approved template at ``path`` (``validation.approved_template``), or '' when it cannot be read or is not approved."""
    try:
        from cveFeed.validation import approved_template
        text, problem = approved_template(path)
    except Exception:  # noqa: BLE001
        return ''
    return '' if problem else (text or '')


# ----------------------------------------------------------------------------- what one hit showed: the counterfactual

# ``template_evidence`` reads the template alone and is an allowlist, so a version check written in a shape it does not list (a product word
# its name does not carry, ``Server: Apache``, two request blocks) is read as behaviour: an AI-written check that only read
# ``Server: Apache/2.4.37`` from the site root was recorded as a confirmed hit (CVE-2024-38475 and CVE-2023-25690 on a RHEL httpd).
# ``hit_evidence`` asks the hit itself. The offline evaluator (``templatefixture.matches``) must agree with the scanner on the response the hit
# recorded, and the same response with every version number replaced by one no range covers must NOT match: the version decided the hit, so
# the hit is the version read again. And what surrounds the version numbers must be enough on its own, so a hit that also needed a marker
# elsewhere in the response (a file's magic, an error text) stays behaviour.
# A version number: two or three dotted parts with an optional letter (2.4.37, 1.1.1k), never part of a longer dotted run (10.0.0.1).
_HIT_VERSION = re.compile(r"(?<![\d.])\d{1,6}(?:\.\d{1,6}){1,2}[a-z]?(?!\.?\d)")
_NEUTRAL_VERSION = "0.0"  # inside no affected range
# the stored copies of a hit's response are clipped (the Sentinel's hit at 8000 characters, a finding's at 8 KiB, a validation step's at
# 4 KiB): a response this long may have lost its tail, where a matcher may have matched in a way the kept part does not show
_HIT_CLIP_FLOOR = 4000
_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,60}$")
_HEADER_END = re.compile(r"\r?\n\r?\n")
_HIT_STATUS_LINE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s|$)")
_CONTEXT_WORDS = 3  # words kept before a version number in the cut-down body ("<title>Apache Tomcat/9.0.1")


def _parse_hit_response(text, network):
    """``(fixture, headers_complete)`` of a hit's raw response: ``{status, headers, body}`` as ``templatefixture`` reads it (a network banner
    is a body). Raises ValueError for anything that is not a plain HTTP response."""
    text = str(text)
    if network:
        return {"status": 200, "headers": {}, "body": text}, True
    parts = _HEADER_END.split(text, 1)
    lines = re.split(r"\r?\n", parts[0])
    status = _HIT_STATUS_LINE.match(lines[0].strip())
    if not status:
        raise ValueError("not an HTTP response")
    headers = {}
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if not colon or not _HEADER_NAME.match(name.strip()):
            raise ValueError("not an HTTP header line")
        key = next((k for k in headers if k.lower() == name.strip().lower()), name.strip())
        headers[key] = f"{headers[key]}, {value.strip()}" if key in headers else value.strip()
    return {"status": int(status.group(1)), "headers": headers, "body": parts[1] if len(parts) > 1 else ""}, len(parts) > 1


def _neutralised(fixture):
    """The same response with every version number replaced by one no range covers."""
    def swap(value):
        return _HIT_VERSION.sub(_NEUTRAL_VERSION, value)
    return {"status": fixture["status"], "headers": {k: swap(v) for k, v in fixture["headers"].items()}, "body": swap(fixture["body"])}


def _around_versions(fixture):
    """Only what surrounds the version numbers: the headers that carry one (and the Content-Type), and in the body each word holding a
    version with the few words before it. The status stays."""
    headers = {k: v for k, v in fixture["headers"].items() if _HIT_VERSION.search(v) or k.lower() == "content-type"}
    words = fixture["body"].split()
    kept = [" ".join(words[max(0, index - _CONTEXT_WORDS):index + 1]) for index, word in enumerate(words) if _HIT_VERSION.search(word)]
    return {"status": fixture["status"], "headers": headers, "body": "\n".join(kept)}


def _request_blocks(doc):
    """``[(proto, block)]`` of a template, or None when it holds anything but plain http and network blocks."""
    if not isinstance(doc, dict) or set(map(str, doc)) - _TEMPLATE_KEYS or doc.get("self-contained"):
        return None
    blocks = []
    for proto in ("http", "requests", "network", "tcp"):
        found = doc.get(proto) or []
        if not isinstance(found, list) or not all(isinstance(b, dict) for b in found):
            return None
        blocks += [(proto, block) for block in found]
    return blocks or None


def _live_matchers(block):
    return [m for m in (block.get("matchers") or []) if isinstance(m, dict) and not m.get("internal")]


def _version_decided_hit(text, outcome):
    """Whether (a) to (e) of ``hit_evidence`` hold. Raises on anything it cannot read (the caller reads that as behaviour)."""
    from cveFeed import templatefixture
    hit = outcome.get("hit") if isinstance(outcome, dict) else None
    response = hit.get("response") if isinstance(hit, dict) else None
    if not isinstance(response, str) or not response.strip():
        return False
    blocks = _request_blocks(load_template(text))
    # (a) every request only reads: nothing the answer could owe to a payload, no page that is itself an exposure
    if not blocks or not all(_plain_requests(proto, block) for proto, block in blocks):
        return False
    network = [proto in ("network", "tcp") for proto, _block in blocks]
    if any(network) and not all(network):
        return False  # a banner and a page in one check: one response cannot stand for both
    network = all(network)
    matchers = [m for _proto, block in blocks for m in _live_matchers(block)]
    if not matchers:
        return False
    # (b) the hit's response, as the offline evaluator reads one
    fixture, headers_complete = _parse_hit_response(response, network)
    clipped = len(response) >= _HIT_CLIP_FLOOR
    if clipped and (network or not headers_complete):
        return False  # a stored copy cut inside the headers, or a banner cut short
    # (c) the offline evaluator agrees with the scanner on the real response
    if not templatefixture.matches(text, fixture):
        return False
    # several requests, or a stored copy that may have lost its tail: the response read here may not be all the scanner matched on (another
    # request's answer, the lost tail). Every matcher must hold on what is here, so no other route to the match is left unseen
    requests = sum(len(block.get("path") or []) + len(block.get("raw") or []) if proto in ("http", "requests") else 1 for proto, block in blocks)
    if requests > 1 or clipped:
        parts = templatefixture._parts(fixture)
        if not all(templatefixture._one(m, fixture, parts) for m in matchers):
            return False
    # (d) without its version numbers the response no longer matches: the version decided the hit
    if templatefixture.matches(text, _neutralised(fixture)):
        return False
    # (e) what surrounds the version numbers is enough on its own: the hit needed no marker anywhere else in the response
    return bool(templatefixture.matches(text, _around_versions(fixture)))


def hit_evidence(template_text, outcome, static=None):
    """VERSION_EVIDENCE when this hit (``outcome['hit']``, the matched result line) of the template ``template_text`` shows only a version
    string, else BEHAVIOR_EVIDENCE. Pure. ``static`` is ``template_evidence(template_text)`` when the caller has it.

    VERSION_EVIDENCE when the static classifier says so, or when all of these hold on the hit:

      (a) every request block only reads (``_plain_requests``: GET or HEAD of a static path that is not itself an exposure, no header but
          Host, no body; or a network banner read with nothing sent);
      (b) the hit's raw response parses into ``{status, headers, body}`` (a network banner is a body);
      (c) the offline evaluator (``templatefixture.matches``) matches it: it agrees with the scanner;
      (d) it does NOT match the same response with every version number (2 or 3 dotted parts and an optional letter: ``2.4.37``, ``1.1.1k``;
          never part of an address such as ``10.0.0.1``) replaced by ``0.0``, which no range covers;
      (e) it still matches the response cut down to what surrounds the version numbers (the headers that carry one, the Content-Type, a few
          words before each version in the body), so it needed no marker anywhere else.

    A template of several requests, or a response long enough to have been clipped in storage, must also hold on the recorded response with
    every matcher (another request, or the lost tail, may have matched in a way this response does not show), and a clipped copy must keep
    the headers whole. Anything the evaluator cannot decide (a dsl, xpath or json matcher: ``templatefixture.Unsupported``), a response that
    does not parse, a missing hit, or any error is BEHAVIOR_EVIDENCE: a genuine hit is never downgraded on doubt."""
    try:
        static = template_evidence(template_text) if static is None else static
        if static == VERSION_EVIDENCE:
            return VERSION_EVIDENCE
        return VERSION_EVIDENCE if template_text and _version_decided_hit(template_text, outcome) else BEHAVIOR_EVIDENCE
    except Exception:  # noqa: BLE001 - Unsupported, a parse failure, a field of an unexpected shape: never downgrade
        return BEHAVIOR_EVIDENCE


def outcome_evidence(template_text, outcome, static):
    """What one test outcome of a template shows: ``static`` (its ``template_evidence``) for a miss or an error, ``hit_evidence`` for a hit. An answer that
    only the flaw gives (``template_proof.answer_shows``) shows it, whatever is known of the template."""
    if not template_text or not outcome.get("vulnerable") or outcome.get("error"):
        return static
    from cveFeed import template_proof
    hit = outcome.get("hit") if isinstance(outcome.get("hit"), dict) else {}
    if hit_shows(hit, template_proof.known_no(template_text)):
        return BEHAVIOR_EVIDENCE
    if static == VERSION_EVIDENCE:
        return static
    if static == PRESENCE_EVIDENCE:  # the answer may still say more exactly what was read: the version string alone
        return VERSION_EVIDENCE if hit_evidence(template_text, outcome, BEHAVIOR_EVIDENCE) == VERSION_EVIDENCE else static
    if not template_proof.response_shows(template_proof.judge(template_text), hit.get("response")):
        return PRESENCE_EVIDENCE  # no answer was kept, or it lacks the mark that makes a loose match proof
    return hit_evidence(template_text, outcome, static)


def hit_shows(hit, known_no=False):
    """``template_proof.answer_shows`` of a result line. A callback says nothing for a template a review called no proof (``known_no``)."""
    from cveFeed import template_proof
    interaction = hit.get("interaction") if isinstance(hit.get("interaction"), dict) and not known_no else None
    return template_proof.answer_shows(hit.get("request"), hit.get("response"), interaction)


def is_unjudged(outcome):
    """Whether a test outcome matched and it is not known whether only the flaw gives that answer (``template_proof.unjudged``). It is no proof, it lowers no
    earlier confirmation, and it closes nothing."""
    return is_presence_hit(outcome) and bool(outcome.get("unjudged"))


def _mark_unjudged(text, outcome, installed):
    """Put ``unjudged`` on a presence hit that is not known to be no proof: ``installed`` for a template of the release or the copy of an upstream file, ``written``
    for an AI-written one."""
    from cveFeed import template_proof
    hit = outcome.get("hit") if isinstance(outcome.get("hit"), dict) else {}
    if is_presence_hit(outcome) and template_proof.unjudged(text, hit.get("response")):
        outcome["unjudged"] = "installed" if installed else "written"


def is_confirmed(outcome):
    """Whether a template test outcome demonstrates the flaw: it matched, and its hit is neither a version read nor a presence read."""
    return bool(outcome.get("vulnerable")) and outcome.get("template_evidence") not in UNPROVEN_RESULTS


def is_version_hit(outcome):
    """Whether a template test outcome matched only a version string (a version-class template)."""
    return bool(outcome.get("vulnerable")) and outcome.get("template_evidence") == VERSION_EVIDENCE


def is_presence_hit(outcome):
    """Whether a template test outcome matched, and nothing shows that only the flaw gives that answer."""
    return bool(outcome.get("vulnerable")) and outcome.get("template_evidence") == PRESENCE_EVIDENCE


_TEMPLATE_INDEX = {}  # roots -> (signature, {cve_id_lower: [paths]})


def invalidate_template_index():
    _TEMPLATE_INDEX.clear()


def _mtime(path):
    try:
        return os.stat(path).st_mtime
    except OSError:
        return 0.0


def _template_index(roots):
    """{cve_id_lower: [paths]} from one walk of ``roots``, rebuilt when a root or nuclei's .checksum marker changes
    (a template update, another worker's save) or when invalidate_template_index() is called."""
    key = tuple(roots)
    signature = tuple((_mtime(r), _mtime(os.path.join(r, ".checksum"))) for r in key)
    cached = _TEMPLATE_INDEX.get(key)
    if cached and cached[0] == signature:
        return cached[1]
    index = {}
    generated = os.path.realpath(GENERATED_DIR)
    for root in key:
        revisions = os.path.realpath(root) == generated  # only an AI-written check's revision is named <cve id>-r<n> (``revision_base``)
        for dirpath, _dirs, files in os.walk(root):
            for name in files:
                stem, dot, ext = name.rpartition(".")
                if dot and ext.lower().startswith("y") and ext.lower().endswith("ml"):
                    path = os.path.join(dirpath, name)
                    index.setdefault(stem.lower(), []).append(path)
                    base = revision_base(stem) if revisions else ""
                    if base:
                        index.setdefault(base, []).append(path)
    _TEMPLATE_INDEX[key] = (signature, index)
    return index


# A revision of an AI-written check (cveFeed.template_review) is a new row with a new id, never the old file rewritten: one template id always
# means one text (the same-check replacement of ``record_outcomes`` and ``recheck_template_hits`` rely on it). Its id and file name are the
# CVE id and "-r<n>" (cve-2024-38475-r2), so the template index still finds it for its CVE.
_REVISION_ID = re.compile(r"^(cve-\d{4}-\d{4,})-r(\d{1,4})$")


def revision_base(template_id):
    """The lowercase CVE id a revision's id or file stem (``cve-2024-38475-r2``) names, or '' for anything else."""
    found = _REVISION_ID.match(str(template_id or "").lower())
    return found.group(1) if found else ""


def revision_id(cve_id, number):
    """The id of revision ``number`` of a CVE's check: ``cve-2024-38475-r2``."""
    return f"{str(cve_id).lower()}-r{int(number)}"


def installed_relative(path):
    """The path in the pinned release of an installed template reference (``INSTALLED_PREFIX`` + path), or ``None`` for anything else."""
    path = str(path or '')
    return path[len(INSTALLED_PREFIX):] if path.startswith(INSTALLED_PREFIX) else None


def find_existing_template(cve_id, roots=None):
    """Template coverage for ``cve_id``: the paths of the validated AI-written templates named for it (under ``GENERATED_DIR``, or ``roots``), then the
    references (``INSTALLED_PREFIX`` + path) of the templates of the pinned release named for it, from the scanner library's template index. This server
    holds no copy of the release: a Sentinel reads the file from its own image."""
    from cvengine_scanner import template_index
    roots = roots or [GENERATED_DIR]
    # case-insensitive: upstream names files CVE-..., generated ones use the lowercase id
    generated = sorted(_template_index(roots).get(cve_id.lower(), []))
    return generated + [INSTALLED_PREFIX + path for path, _entry in template_index.for_cve(cve_id)]


def validate_anywhere(text, project=None):
    """The syntax check and the benign loopback fixture of a new template, ``(valid, output)``, on the built-in scanner (a ``nuclei_validate`` task in
    mode ``validate``). The kind never runs on this server: a check no scanner could take is not a verdict on the template,
    ``ScannerUnavailable`` goes to the caller."""
    from agentapi import sentinel_dispatch
    from cvengine.resources import ScannerUnavailable
    valid, output, fixture_ok, fixture_note = sentinel_dispatch.try_nuclei_validate(text, project)
    if valid and not sentinel_dispatch.draft_verdict(valid, output, fixture_ok, fixture_note):
        raise ScannerUnavailable('nuclei_validate', sentinel_dispatch.NO_CONTROL)
    if valid:
        output = (output + '\n' + (fixture_note or 'the benign local fixture was not run')).strip()
        valid = fixture_ok is True
    return valid, output


def _host_key(value):
    """The bare lowercase hostname of a host or URL, to pair a template result with the host that was asked about."""
    value = str(value or "").strip().lower()
    value = value.split("://", 1)[-1].split("/", 1)[0]
    if value.startswith("["):
        return value.split("]", 1)[0].lstrip("[")
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


def run_template(path, hosts, project=None):
    """Run one approved template against ``hosts`` on a scanner (a ``nuclei_validate`` task in mode ``test``, filed under ``project``, the one the hosts
    belong to: never another tenant's); returns a ``{host, vulnerable, output, template_evidence}`` per host, in order. The scanner runs exactly the
    bytes that were approved: an AI-written template's text (``approved_template``), or an installed one named by its path and sha256 in the pinned
    release, which the Sentinel reads from its own image. Nothing runs on this server and no host name is looked up here: the Sentinel judges every
    address a name resolves to and reports a host it refuses as not tested. A host no scanner took, or a call with no project, is reported as not
    tested (an error outcome) and stays due."""
    hosts = [hosts] if isinstance(hosts, str) else list(hosts)
    if not hosts:
        return []
    from agentapi import once_a_day
    from cveFeed import stored_pages
    asked = stored_pages.person_wants(path, hosts, getattr(project, 'pk', project), take=True)  # a person scanned them again: never answered from the run before that
    out = []
    for person, mine in ((True, [h for h in hosts if h in asked]), (False, [h for h in hosts if h not in asked])):
        if mine:
            with once_a_day.person(person):
                out += _run_on_scanner(path, mine, project)
    order = {_host_key(host): n for n, host in enumerate(hosts)}
    return sorted(out, key=lambda o: order.get(_host_key(o.get('host')), len(order)))


def _not_tested(hosts, why):
    return [{"host": host, "vulnerable": False, "output": "", "error": why} for host in hosts]


def _as_it_ran(path, text):
    """``(what a hit shows before it is looked at, who wrote the template)`` for the ``text`` that ran: ``installed``, the ``copy`` of a file upstream published
    since (``upstream_templates.copy_at``), which is read in the same way, ``untested`` for one of these without a fixture, or ``written`` here."""
    from cveFeed import upstream_templates
    copy = upstream_templates.copy_at(path)
    by = "installed" if installed_relative(path) is not None else "written" if copy is None else "copy" if upstream_templates.tested(copy) else "untested"
    try:
        return ((written_evidence(text) if by == "written" else installed_evidence(text)) if text else PRESENCE_EVIDENCE), by
    except Exception:  # noqa: BLE001 - a template this cannot read is not known to show the flaw
        return PRESENCE_EVIDENCE, by


def _read_outcome(text, outcome, static, by):
    """Put what one outcome shows on it, and for a version hit whether a version was compared (``hit_compared``). No hit of an ``untested`` copy is proof, whatever
    its text asks."""
    outcome["template_evidence"] = outcome_evidence(text, outcome, static) if text else PRESENCE_EVIDENCE
    if is_version_hit(outcome):
        outcome["version_compared"] = hit_compared(text, outcome)
        outcome["version_distro"] = answer_distro(outcome)
    if by == "untested" and outcome["template_evidence"] == BEHAVIOR_EVIDENCE:
        outcome["template_evidence"] = PRESENCE_EVIDENCE
        if is_presence_hit(outcome):
            outcome["unjudged"] = "installed"
        return
    _mark_unjudged(text, outcome, by != "written")


def _run_on_scanner(path, hosts, project):
    """The outcomes of the template at ``path`` over ``hosts``, from a scanner (``sentinel_dispatch.try_template_test``, or
    ``try_installed_template_test`` for an installed template), one per host, each with what it shows (``template_evidence``: ``outcome_evidence`` of
    the text that ran; an installed template's text comes back with the Sentinel's result)."""
    if project is None:
        return _not_tested(hosts, "not tested: a template check needs the project the host belongs to")
    from cveFeed.validation import approved_template, installed_approval
    from agentapi import sentinel_dispatch
    relative = installed_relative(path)
    if relative is not None:
        entry, problem = installed_approval(relative)
        if problem:
            return _not_tested(hosts, problem)
        from cveFeed import refused_templates, stored_pages
        if refused_templates.refused(entry.get("sha256"), project):  # its Sentinels refuse this file for its content: another host is refused the same way
            return _not_tested(hosts, "not tested: " + refused_templates.SKIP_REASON)
        outcomes, text = sentinel_dispatch.try_installed_template_test(relative, entry["sha256"], hosts, project)
        stored_pages.keep_text(entry["sha256"], text)
        if not text:  # a hit cannot be read without the text that ran (a version check is not a confirmation): not tested, it stays due
            outcomes = [{"host": o.get("host"), "vulnerable": False, "output": "",
                         "error": "not tested: the scanner did not send back the template it ran, so its hit cannot be read"}
                        if o.get("vulnerable") and not o.get("error") else o for o in outcomes]
    else:
        text, problem = approved_template(path)
        if problem:
            return _not_tested(hosts, problem)
        outcomes = sentinel_dispatch.try_template_test(text, hosts, project)
    static, by = _as_it_ran(path, text)
    for outcome in outcomes:
        outcome["template_static"] = static
        _read_outcome(text, outcome, static, by)
    return outcomes


def with_evidence(path, outcomes):
    """``outcomes`` with ``template_evidence`` on each that has none yet (``_run_on_scanner`` sets it from the text that ran): read from the approved text
    at ``path``, an AI-written template's. An installed template's text is not on this server: a hit of one that came with no reading is no proof."""
    if all('template_evidence' in o for o in outcomes):
        return outcomes
    text = approved_text(path)
    static, by = _as_it_ran(path, text)
    for outcome in outcomes:
        if 'template_evidence' not in outcome:
            outcome.setdefault('template_static', static)
            _read_outcome(text, outcome, static, by)
    return outcomes


def _test_chunk(path, hosts, project=None):
    """The check for a chunk of hosts, run by a scanner (``run_template``). A host the scanner could not test comes back as an error outcome."""
    hosts = [hosts] if isinstance(hosts, str) else list(hosts)
    return run_template(path, hosts, project=project)


def save_template_file(template_id, yaml_text):
    if not ID_RE.fullmatch(template_id):
        raise ValueError('invalid generated template filename')
    os.makedirs(GENERATED_DIR, exist_ok=True)
    path = os.path.join(GENERATED_DIR, f"{template_id}.yaml")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(yaml_text)
    invalidate_template_index()
    return path


def restore_missing_files():
    """Write back the file of every validated AI template that is missing from GENERATED_DIR, from the copy kept in the database.
    A container that is recreated (every update does) starts with an empty directory unless it is a volume; without this the
    templates would have to be regenerated and re-reviewed after each deploy. A template is written back only if its row is still
    ``valid``, its recorded path is inside GENERATED_DIR, and it passes the static safety gate again. Returns the counts."""
    from cveFeed.models import GeneratedTemplate
    generated = os.path.realpath(GENERATED_DIR)
    restored = skipped = 0
    for tmpl in GeneratedTemplate.objects.filter(status=GeneratedTemplate.STATUS_VALID).exclude(path='').select_related('cve_entry'):
        if os.path.lexists(tmpl.path):
            continue
        stem, ext = os.path.splitext(os.path.basename(tmpl.path))
        if os.path.dirname(os.path.realpath(tmpl.path)) != generated or ext != '.yaml' or not ID_RE.fullmatch(stem):
            skipped += 1
            continue
        ok, reason = static_check(tmpl.yaml, expected_cve_id=tmpl.cve_entry.cve_id)
        if not ok:
            logger.warning('not restoring generated template %s: %s', tmpl.template_id, reason)
            skipped += 1
            continue
        try:
            save_template_file(stem, tmpl.yaml)
        except FileExistsError:
            continue
        except (OSError, RuntimeError, ValueError) as exc:
            logger.warning('could not restore generated template %s: %s', tmpl.template_id, exc)
            skipped += 1
            continue
        restored += 1
    return {'restored': restored, 'skipped': skipped}


def cve_info_for(cve):
    from cveFeed.correlation import prepared_ranges  # the ranges as matching reads them: a branch the CVE List split in two is one range
    affected = cve.affected
    if isinstance(affected, list):
        affected = [{**item, "ranges": prepared_ranges(item["ranges"], keep_unusable=True)} if isinstance(item, dict) and isinstance(item.get("ranges"), list)
                    else item for item in affected]
    return {"id": cve.cve_id, "title": cve.title,
            "description": cve.original_description or cve.summary,
            "cvss": cve.cvss, "affected": affected, "references": cve.references}


BANK_WRITER = 'cvengine:check-bank'  # GeneratedTemplate.ai_model of a draft the release shipped (cveFeed.outside_checks)


class TemplateBudgetExceeded(Exception):
    """No AI template is written now: the CVE had an attempt recently, or the daily budget is spent."""


GENERATION_DEFAULTS = {'TEMPLATE_GEN_MAX_PER_DAY': 10, 'TEMPLATE_GEN_CVE_DAYS': 7, 'TEMPLATE_VALIDATION_MAX_PER_DAY': 30}


def generation_limit(name):
    """A template-generation limit: for the daily budget what an App Admin saved on Settings, configMaxxing (``cveFeed.tunables``), else
    CVENGINE_<NAME> in the environment, else the default."""
    from cveFeed import tunables
    if name.lower() in tunables.BY_KEY:
        return tunables.value(name.lower(), GENERATION_DEFAULTS[name])
    try:
        return max(1, int(os.environ.get(f'CVENGINE_{name}', '')))
    except ValueError:
        return GENERATION_DEFAULTS[name]


def _written_since(day):
    """The drafts the AI wrote since ``day``. A check the release shipped (``outside_checks.ensure_drafts``) and one upstream published
    (``cveFeed.upstream_templates``) cost no request."""
    from cveFeed.models import GeneratedTemplate
    from cveFeed.upstream_templates import WRITER
    return GeneratedTemplate.objects.filter(created_at__gte=day, supersedes__isnull=True).exclude(ai_model=BANK_WRITER).exclude(ai_model__startswith=WRITER).count()


def _generation_lease(cve):
    """Claim this CVE for one generation attempt, or raise TemplateBudgetExceeded. Every attempt, whatever its outcome, is a
    GeneratedTemplate row, so the rows are the ledger: one attempt per CVE per TEMPLATE_GEN_CVE_DAYS, and at most
    TEMPLATE_GEN_MAX_PER_DAY across all projects in any 24 hours. The cache lease stops two workers writing the same CVE at once."""
    from django.core.cache import cache
    from django.utils import timezone

    from cveFeed.models import GeneratedTemplate
    now = timezone.now()
    from cveFeed.upstream_templates import WRITER
    recent = GeneratedTemplate.objects.filter(cve_entry=cve, created_at__gte=now - datetime.timedelta(days=generation_limit('TEMPLATE_GEN_CVE_DAYS'))) \
        .exclude(ai_model__startswith=WRITER, status=GeneratedTemplate.STATUS_INVALID)  # an upstream file the gates refused is no attempt of the AI
    last = recent.order_by('-created_at').first()
    if last is not None:
        raise TemplateBudgetExceeded(f'an AI check for {cve.cve_id} was already attempted on {last.created_at:%Y-%m-%d} ({last.status})')
    held = fixture_hold_reason(cve)
    if held:
        raise TemplateBudgetExceeded(held)
    from cveFeed.models import AIJob
    asked = AIJob.objects.filter(kind='template_generation', created_at__gte=now - datetime.timedelta(days=1), status__in=AIJob.OPEN).count()
    # a person's or agent's revision (``supersedes`` set) asked the AI to write nothing: it is not part of the generation budget
    written = _written_since(now - datetime.timedelta(days=1))
    # a draft sent back once to fix what the safety gate refused (``job_answer``) was a second paid request
    repairs = AIJob.objects.filter(kind='template_generation', created_at__gte=now - datetime.timedelta(days=1), attempt__gt=1).count()
    from cveFeed import ai_value
    limit = generation_limit('TEMPLATE_GEN_MAX_PER_DAY')
    used = written + asked + repairs
    if used >= limit or (not ai_value.room(ai_value.GAP, used, limit) and not ai_value.urgent_cve(cve.pk)):  # the last ones are kept for KEV and exploited matches
        raise TemplateBudgetExceeded('the daily AI template budget is spent')
    if AIJob.objects.filter(kind='template_generation', dedupe=f'template:{cve.pk}', status__in=AIJob.OPEN).exists():
        raise TemplateBudgetExceeded(f'an AI check for {cve.cve_id} is already being written')
    key = f'cvengine:templategen:{cve.pk}'
    if not cache.add(key, 1, timeout=15 * 60):
        raise TemplateBudgetExceeded(f'an AI check for {cve.cve_id} is already being written')
    return key


def generate_template(cve, project=None, candidate_only=True):
    """Ask the AI for a template: one job queued for the AI reviewer container (cveFeed.ai_jobs). When it lands, ``job_answer`` gates it
    (static check, the syntax check and the benign fixture on a scanner) and keeps it as a draft: an AI template is never installed or run on a host
    until the automatic validator (``cveFeed.templatevalidate``) has passed it. Raises TemplateBudgetExceeded instead of asking when the generation budget
    does not allow an attempt, and ScannerUnavailable (before the AI is asked) when no scanner could check the template it would write.
    Returns the job."""
    if not candidate_only:
        raise ValueError('an AI template requires independently reviewed positive fixture evidence before installation')
    from django.core.cache import cache

    from agentapi import sentinel_dispatch
    from cveFeed import activity, ai_jobs, ai_value
    skip = skip_draft_reason(cve)  # every caller (auto fire, a validation request, a host action) is held to the same rule
    if skip:
        raise TemplateBudgetExceeded(skip)
    key = _generation_lease(cve)
    try:
        sentinel_dispatch.nuclei_validate_ready(project, cve=cve)  # raises ScannerUnavailable before the AI is asked for a template nothing could check
        # the reply is a template, whose literal values (a JWT in a header, a Basic credential, a PEM header matcher) must survive: only the
        # prompt is masked
        job = ai_jobs.enqueue('template_generation', 'template_generation', system=SYSTEM_PROMPT, parts=question_parts(cve),
                              options={'redact_reply': False}, context={'cve': cve.pk, 'project': project, 'input_hash': draft_input_hash(cve)},
                              project=project,
                              dedupe=f'template:{cve.pk}', priority=ai_value.of_cve(cve.pk, other=7))
        activity.rollup('write_check', 'asked', {'asked': 1}, lambda t: f'Asked the AI to write {t["asked"]:,} check{"" if t["asked"] == 1 else "s"} in '
                        f'the last hour; last: {cve.cve_id}', project=project)
        return job
    finally:
        cache.delete(key)


def _job_model(job):
    return f'{job.provider}:{job.model}' if job.provider else (job.model or 'unknown')


# A tool's own warning printed before anything else (nuclei, on newer Go releases: "WARNING: sonic/ast only supports (go1.17~1.26 ...) ... will
# fallback to encoding/json"): never the reason a template was refused. ``plain_reason`` drops it, as ``sentinel_broker.explain_error`` does.
_WARNING_LINE = re.compile(r"^\s*(?:\[wrn\]|\[warn(?:ing)?\]|warn(?:ing)?\b)", re.I)
_WARNING_TAIL = re.compile(r":\s*(?:\[wrn\]|warning\b).*$", re.I | re.S)


_OLD_WAITS = 'so it waits until a person or a fixed reading has judged this exact text'  # how 1.5.6.2 ended a refusal, and stored it


def in_todays_words(reason):
    """A stored reason as it is shown: one that 1.5.6.2 wrote promised a judgment that no server has a way to give."""
    return str(reason or "").replace(_OLD_WAITS, request_rule.WAITS)


def plain_reason(output, fallback="", limit=400, first_line=False):
    """The words of a check's output that say why, on one line: the tool's own warning lines (``_WARNING_LINE``) are left out, and a one-line
    message that holds the warning after a colon is cut there. ``first_line``: only the first line left. ``fallback`` when nothing is left."""
    lines = [line.strip() for line in in_todays_words(output).splitlines() if line.strip()]
    kept = [line for line in lines if not _WARNING_LINE.match(line)][:1 if first_line else None]
    text = _WARNING_TAIL.sub("", " ".join(kept)).strip()
    return " ".join((text or fallback).split())[:limit]


def holds_warning(text):
    """Whether ``text`` is, or holds after a colon, a tool's own warning (what ``plain_reason`` leaves out)."""
    return bool(_WARNING_LINE.match(str(text or "")) or _WARNING_TAIL.search(str(text or "")))


def _repair_room():
    """Whether today's template budget has room for one more request: a draft rejected by the deterministic gate is sent back to the AI once
    (``job_answer``), and that second request counts against ``TEMPLATE_GEN_MAX_PER_DAY`` (``_generation_lease`` counts it). The job being
    answered is still open, so it is counted among the asked ones."""
    from cveFeed.models import AIJob
    now = timezone.now()
    day = now - datetime.timedelta(days=1)
    asked = AIJob.objects.filter(kind='template_generation', created_at__gte=day, status__in=AIJob.OPEN).count()
    repairs = AIJob.objects.filter(kind='template_generation', created_at__gte=day, attempt__gt=1).count()
    return _written_since(day) + asked + repairs < generation_limit('TEMPLATE_GEN_MAX_PER_DAY')


def _then_plain_read(gate):
    """The last step of the gate: a text nobody judged asks only for pages known to be read (``cveFeed.request_rule``)."""
    def judged(text, cve_id):
        from cveFeed import request_rule
        return gate(text, cve_id) or request_rule.problem(text)
    judged.__doc__ = gate.__doc__
    return judged


@_then_plain_read
def gate_problem(text, cve_id):
    """Why a draft fails the deterministic gate, or '': the static check, then the allowlist a Sentinel applies to every check it runs
    (``cveFeed.check_allowlist``, the same rules), then the own-target rule the validator applies later (``validation.own_target_problem``: a
    network check that names a port of its own). All are pure, so the same text always fails them the same way, and a draft that would only fail
    the last one later is sent back for its one repair now, with that reason, instead of being stored invalid."""
    ok, reason = static_check(text, expected_cve_id=cve_id)
    if not ok:
        return f"static check: {reason}"
    from cveFeed import outside_checks
    from cveFeed.validation import own_target_problem
    held = outside_checks.owner_hold(text=text)
    if held:
        return held
    return check_allowlist.allowlist_problem(text) or own_target_problem(text)


# --- the deterministic clean-up of a draft, before the gate ------------------------------------------------------------------------------
# Writers keep adding two keys that change nothing: ``redirects: false`` (and ``host-redirects: false``, ``max-redirects: 0``), the nuclei
# default, and a network block's ``read: true`` or ``read: <bytes>``, which nuclei spells ``read-size`` on the block. The gate refuses both
# keys whatever their value (22 of 28 drafts on one server died on the first). ``normalize_draft`` takes them out before the gate, and only
# when the result is provably the same check: it edits whole lines, parses the result, and keeps it only when the parsed document equals the
# original with exactly those keys removed or renamed. Anything else (a redirects: true, a key inside a list item's first line, a value it
# does not know) is left for the gate to refuse, so the gate itself is unchanged and never loosened.
_NOOP_REDIRECTS = {"redirects": (False,), "host-redirects": (False,), "max-redirects": (0,)}
_REDIRECT_LINE = re.compile(r"^[ \t]+(redirects|host-redirects|max-redirects)[ \t]*:[ \t]*(?:false|0)[ \t]*(?:#.*)?$", re.I)
_READ_LINE = re.compile(r"^([ \t]+)read[ \t]*:[ \t]*(true|\d{1,5})[ \t]*(?:#.*)?$", re.I)
DEFAULT_READ_SIZE = 1024


def _expected_clean(doc):
    """``(document, notes)``: ``doc`` with the no-op keys taken out (see above), or ``(None, [])`` when there is nothing to take out."""
    import copy
    out, notes = copy.deepcopy(doc), []
    for proto in ("http", "requests"):
        for block in out.get(proto) or []:
            if not isinstance(block, dict):
                continue
            for key, noop in _NOOP_REDIRECTS.items():
                if key in block and any(block[key] is v or (type(block[key]) is type(v) and block[key] == v) for v in noop):
                    del block[key]
                    notes.append(f"removed {key}: {str(noop[0]).lower()} (the default)")
    for proto in ("network", "tcp"):
        for block in out.get(proto) or []:
            if not isinstance(block, dict) or "read" not in block:
                continue
            value = block["read"]
            if value is True or (type(value) is int and 0 < value <= 65536):
                del block["read"]
                if "read-size" not in block:
                    block["read-size"] = DEFAULT_READ_SIZE if value is True else value
                notes.append(f"wrote read: {str(value).lower()} as read-size")
    return (out, notes) if notes else (None, [])


def normalize_draft(text):
    """``(text, notes)``: ``text`` with the no-op keys the gate refuses taken out, when that is provably the same check (see above); else
    ``(text, [])`` unchanged. Pure."""
    try:
        doc = load_template(text) if text else None
    except (yaml.YAMLError, RecursionError, ValueError):
        return text, []
    if not isinstance(doc, dict):
        return text, []
    expected, notes = _expected_clean(doc)
    if expected is None:
        return text, []
    sized = {"read-size" in block for proto in ("network", "tcp") for block in doc.get(proto) or [] if isinstance(block, dict) and "read" in block}
    if len(sized) > 1:
        return text, []  # one block with a read-size and one without: no single line edit says which is which
    drop_read = sized == {True}  # the block states its read-size already: the read line goes, nothing is written in its place
    lines, out = text.split("\n"), []
    for line in lines:
        if _REDIRECT_LINE.match(line):
            continue
        read = _READ_LINE.match(line)
        if read:
            if not drop_read:
                value = read.group(2).lower()
                out.append(f"{read.group(1)}read-size: {DEFAULT_READ_SIZE if value == 'true' else int(value)}")
            continue
        out.append(line)
    candidate = "\n".join(out)
    try:
        again = load_template(candidate)
    except (yaml.YAMLError, RecursionError, ValueError):
        return text, []
    if again != expected or check_allowlist.yaml_problem(candidate):  # an edit inside a list item, a duplicate key, anything not exactly the
        return text, []                                                    # intended change: left as written
    return candidate, notes


def repair_hint(reason):
    """A plain instruction for the one repair request, from the gate's reason: a writer told only \"forbidden key 'redirects'\" tends to answer
    with ``redirects: false``, which the gate refuses the same way."""
    reason = in_todays_words(reason)
    if request_rule.WAITS in reason:
        return (ONE_PAGE + "If no such page tells an affected release from a fixed one, reply with one line instead of YAML, NO CHECK: and the reason in one sentence.")
    if "redirects" in reason:
        return "Delete every redirects, host-redirects and max-redirects key, and name the final page: a check follows no redirect."
    found = re.search(r"forbidden key '([^']{1,40})'|not on the allowlist: '([^']{1,40})'", reason)
    if found:
        key = found.group(1) or found.group(2)
        return f"Delete the {key} key itself: the gate refuses the key whatever its value, false included."
    if "port" in reason:
        return "Name no port: no port key, and no :port after {{Hostname}}; the check reads only the port it is run against."
    return ""


MAX_GATE_REPAIRS = 2  # how often one answer is sent back for the safety gate, each time with the exact reason and within the day's budget


def repair_parts(parts, reply, reason):
    """The original question again with why the draft was refused and the draft itself (both fenced: the reason can quote the draft, which was
    written from the CVE feed's text), for the one repair request."""
    return [*parts,
            {"text": "\nYour previous template was REJECTED by the safety gate, for the reason in the REJECTION block. Write the template again, "
                     "fixing that, and keep every rule above. Output ONLY one YAML document, no prose."},
            {"fence": "REJECTION", "data": {"reason": str(reason)[:600], "how_to_fix": repair_hint(reason),
                                            "rejected_template": str(reply)[:MAX_TEMPLATE_BYTES]}}]


def job_answer(job, text):
    """The model's template arrived: gated as before (static check, then the syntax check and the benign fixture on a scanner:
    nothing unvalidated ever exists under GENERATED_DIR) and saved as a draft or as invalid. A draft the deterministic gate refuses is sent
    back to the AI with the reason (``repair_parts``), up to ``MAX_GATE_REPAIRS`` times and while the day's budget has room; the last answer is the
    one that counts. A draft no scanner could check now waits in the ``syntax`` stage for ``cveFeed.templatevalidate`` to check it again: the
    paid answer is not thrown away and the CVE is not blocked for a week by a check that never ran."""
    from cveFeed.models import CVEEntry, GeneratedTemplate
    from cveFeed import activity, ai_jobs
    from cvengine.resources import ScannerUnavailable
    cve = CVEEntry.objects.filter(pk=job.context.get('cve')).first()
    if cve is None:
        return None
    project = job.context.get('project')
    declined = _NO_CHECK.match(extract_yaml(text))
    if declined:  # an honest no costs one request; an invented marker cost three more and ended the same way
        why = ' '.join(clean_text(declined.group(1), 300).split())
        GeneratedTemplate.objects.create(cve_entry=cve, yaml='', ai_model=_job_model(job)[:128], input_hash=str(job.context.get('input_hash') or '')[:16],
                                         status=GeneratedTemplate.STATUS_INVALID, validation_reason=FIXTURE_UNKNOWN_REASON, validated_at=timezone.now(),
                                         validation_output=f'The AI wrote no check: {why}')
        activity.log('write_check', f'The AI wrote no check for {cve.cve_id}: {why}', project=project, cve_id=cve.cve_id)
        return None
    text, cleaned = normalize_draft(extract_yaml(text))
    if cleaned:
        activity.log('write_check', f'The AI-written check for {cve.cve_id} was cleaned before the safety gate: {"; ".join(cleaned)[:200]}',
                     project=project, cve_id=cve.cve_id)
    problem = gate_problem(text, cve.cve_id)
    if problem and job.attempt <= MAX_GATE_REPAIRS and _repair_room():
        activity.log('write_check', f'The AI-written check for {cve.cve_id} failed the safety gate ({plain_reason(problem, limit=200)}); '
                     'it was sent back to the AI with the reason to fix it', project=project, cve_id=cve.cve_id)
        return ai_jobs.Retry('template_generation', repair_parts(job.packet.get('parts') or [], text, problem))
    ok, reason = static_check(text, expected_cve_id=cve.cve_id)
    tmpl = GeneratedTemplate(cve_entry=cve, yaml=text, ai_model=_job_model(job)[:128], input_hash=str(job.context.get('input_hash') or '')[:16],
                             template_id=(load_template(text) or {}).get("id", "") if ok else "")
    if not ok:
        tmpl.status, tmpl.validation_output = GeneratedTemplate.STATUS_INVALID, f"static check: {reason}"
        tmpl.validation_reason, tmpl.validated_at = plain_reason(tmpl.validation_output, "static check failed"), timezone.now()
        tmpl.save()
        activity.log('write_check', f'The AI-written check for {cve.cve_id} failed the static check', project=project, cve_id=cve.cve_id)
        return None
    # the draft row exists before its first check: a Sentinel that is not the built-in scanner checks only the exact text of a draft row
    # (agentapi.ai_checks.binding_problem). It waits under the 'syntax' stage, which the automatic validator does not pick up before the hour is out
    # (and then simply runs the same check again, cveFeed.templatevalidate.step).
    tmpl.status, tmpl.validation_stage, tmpl.validation_next_at = GeneratedTemplate.STATUS_DRAFT, 'syntax', timezone.now() + datetime.timedelta(hours=1)
    tmpl.save()
    with activity.step('validate', f'Validating the check for {cve.cve_id} (safety gate and nuclei -validate)',
                       project=project, cve_id=cve.cve_id) as handle:
        try:
            valid, output = validate_anywhere(text, project)
        except ScannerUnavailable as exc:  # the scanner went away between the check above and now: the draft waits for its check
            from cveFeed import templatevalidate
            why = templatevalidate.no_answer_reason(exc)
            tmpl.validation_next_at = timezone.now() + templatevalidate.WAIT_SYSTEM
            tmpl.validation_reason = f'waiting: {why}'
            tmpl.validation_output = f'not validated yet: {why}; the syntax check runs again when a Sentinel can take it'
            tmpl.save(update_fields=['validation_next_at', 'validation_reason', 'validation_output'])
            handle.done_message = f'Check for {cve.cve_id} waits for a Sentinel to validate it'
            return None
        handle.done_message = f'Check for {cve.cve_id} {"passed" if valid else "failed"} validation'
    tmpl.status = GeneratedTemplate.STATUS_DRAFT if valid else GeneratedTemplate.STATUS_INVALID
    tmpl.validation_stage, tmpl.validation_next_at = '', None
    tmpl.validation_output = (output + '\nPending automatic validation: a positive fixture test and a second-pass review run before it may run on a host.'
                              if valid else output)
    if not valid:
        tmpl.validation_reason = plain_reason(output, 'the scanner did not accept the template')
        tmpl.validated_at = timezone.now()
    tmpl.save()
    return None


def job_failure(job, category, detail):
    """A failed provider call is still a billable attempt: the ledger row is left, so the CVE is not asked again at once. Its reason says so."""
    from cveFeed.models import CVEEntry, GeneratedTemplate
    cve = CVEEntry.objects.filter(pk=job.context.get('cve')).first()
    if cve is not None:
        why = f'the AI provider call failed ({category}); no template was written'
        GeneratedTemplate.objects.create(cve_entry=cve, yaml='', status=GeneratedTemplate.STATUS_INVALID, ai_model=_job_model(job)[:128],
                                         input_hash=str(job.context.get('input_hash') or '')[:16],
                                         validation_output=why, validation_reason=why, validated_at=timezone.now())


def _severity_of(cvss, fallback):
    """The Vulnerability severity (0 info .. 4 critical) a CVE's CVSS score maps to."""
    if cvss is None:
        return fallback
    return 4 if cvss >= 9.0 else 3 if cvss >= 7.0 else 2 if cvss >= 4.0 else 1 if cvss > 0 else 0


def record_outcomes(cve, outcomes, project=None, template_id=""):
    """Persist what the template test found, so it shows in the findings, host heat and graph rather than only in the activity
    log: a vulnerable host gets a Vulnerability (source 'nuclei-cve', linked to the CVE, with the matched request and response as
    evidence), and every tested host's CVEMatch records the result ("vulnerable", "no_match", or "error" when it could not be
    tested). A hit that only read a version string (``template_evidence``, or the hit itself: ``hit_evidence``) is recorded as
    VERSION_ONLY_RESULT and makes no finding: it read the version again, it did not show the flaw. A hit nothing shows to be the flaw's own answer
    (``template_proof``) is recorded as PRESENCE_RESULT, with no finding either, except the hit of an installed template nobody has judged
    (``is_unjudged``): it files its finding, which keeps the answer and is not called proven, and lowers nothing. Only a "vulnerable" result replaces a
    "vulnerable" one (from nuclei, OpenVAS or the TLS audit): a miss, an error or another template's version hit of a later run never lowers
    a confirmation. The one exception is the same check read correctly: a version hit of the template that recorded the confirmation
    (``template_id`` the same) replaces it, the nuclei-cve finding that template filed for the CVE on the host is closed automatically as a
    false positive (``close_version_hit_findings``; one a person changed is left alone), and the match's triage starts over
    (``retriage``). The match's remediation status is never touched. Only hosts of ``project`` are touched: without one nothing is guessed.

    A version-class hit proves the version is on the host (``match_policy.version_read_from_component``): under the KEV heat policy a KEV or
    exploited match it turns from smoke to fire is rescored and paged once (``scoring.evidence_arrived``, ``notify.fire_confirmed``: once per
    heat rule), the state read before the write (``threat.unproven``) so a match that was already fire is not paged again. It is still no
    confirmed finding (no Vulnerability, no "template test confirmed" message). Returns the number of findings saved."""
    from django.db.models import Q

    from cveFeed.models import CVEMatch
    from cvengine.tasks import parse_nuclei_result, save_vulnerability
    from startScan.models import Subdomain
    if project is None or not outcomes:
        return 0
    stale = stale_generated_template(template_id=template_id)
    if stale is not None:  # retired (or superseded) while it ran: what it found is not recorded, not even a miss
        discarded_result(cve, stale, project=getattr(project, "pk", project))
        return 0
    by_host = {}
    for outcome in outcomes:
        by_host.setdefault(_host_key(outcome["host"]), outcome)
    latest = {}  # newest copy of each host per target (hosts are stored once per scan)
    for sub in Subdomain.objects.filter(name__in=list(by_host), target_domain__project_id=project) \
            .select_related("target_domain", "scan_history").order_by("-id"):
        latest.setdefault((sub.name, sub.target_domain_id), sub)
    from cveFeed import template_gates, threat
    # a template that matches patched releases too (template_gates.GATES): its hit on a host whose release is patched is no hit
    gated = {name for (name, _d), sub in latest.items() if template_gates.out_of_range({cve.cve_id, template_id or ''}, sub)}
    now, saved, proved, corrected, tested = timezone.now(), 0, [], [], []
    template_id = (template_id or "")[:128]
    for name, outcome in by_host.items():
        # a version-class template's hit is the version read again (template_evidence): recorded as such, never as "vulnerable"
        result = ("error" if outcome.get("error") else VERSION_ONLY_RESULT if is_version_hit(outcome) else PRESENCE_RESULT if is_presence_hit(outcome)
                  else "vulnerable" if outcome["vulnerable"] and name not in gated else "no_match")
        rows = CVEMatch.objects.filter(cve_entry=cve, subdomain__name=name, subdomain__target_domain__project_id=project)
        if result != "vulnerable":
            # a confirmation stands until a person or a confirming check says otherwise: a miss or an error of a later run (a timeout, a WAF
            # that answered this time), or another template's version hit, never lowers it, whichever tester made it. The same template's
            # version hit does: it is the same check, now read for what it showed (hit_evidence)
            standing = Q(template_result="vulnerable")
            if result == "no_match":  # but a confirmation made on an address the host left is about another machine: the miss answers for this one
                from cveFeed import proof
                standing &= ~Q(pk__in=list(rows.filter(proof.left_q()).values_list("pk", flat=True)))
            if result in (VERSION_ONLY_RESULT, PRESENCE_RESULT) and template_id and not is_unjudged(outcome):  # not known is no reason to lower one
                same = list(rows.filter(template_result="vulnerable", template_id=template_id).values_list("pk", flat=True))
                if same:
                    corrected.append((name, same, outcome))
                standing &= ~Q(template_id=template_id)
            rows = rows.exclude(standing)
        unproven = ({m.pk for m in rows.select_related("cve_entry", "triage") if threat.unproven(m)}
                    if result == VERSION_ONLY_RESULT and threat.heat_policy() != threat.LEGACY_POLICY else set())
        if result in ("no_match", "vulnerable"):
            tested.extend(rows.values_list("pk", flat=True))  # what the result may close as not reproduced, or reopen (cveFeed.fp_rules)
        address = hit_address(outcome, latest_of(latest, name)) if result in ("vulnerable", VERSION_ONLY_RESULT) else ""
        rows.update(template_result=result, template_id=template_id, template_tested_at=now, template_address=address)
        if result == VERSION_ONLY_RESULT:
            keep_version_reading(rows, template_id, outcome)
        if result == "no_match" and template_id:
            # the check ran to the end on this host and did not match. Only a confirmation on the host's current scan stands against that: the match of an older
            # scan is the very hit this run answers
            current = [sub.pk for (host, _domain), sub in latest.items() if host == name]
            if not CVEMatch.objects.filter(cve_entry=cve, subdomain_id__in=current, template_result="vulnerable").exists():
                from cveFeed import not_seen
                not_seen.after_check(getattr(project, "pk", project), "nuclei-cve", template_id, [name])  # its finding stops following the host
        if unproven:  # read before the write: only a real smoke-to-fire change is rescored and paged
            proved += [m.pk for m in CVEMatch.objects.filter(pk__in=unproven).select_related("cve_entry", "triage")
                       if not threat.unproven(m) and threat.match_heat(m) == threat.FIRE]
    for (name, _domain_id), sub in latest.items():
        outcome = by_host[name]
        hit = outcome.get("hit")
        if not ((is_confirmed(outcome) or (is_unjudged(outcome) and outcome["unjudged"] == "installed")) and hit) or name in gated:
            continue  # a hit that shows the flaw, or one of an installed template nobody has judged: filed with its answer, never called proven
        try:
            data = parse_nuclei_result(hit)
        except (KeyError, TypeError, AttributeError):
            data = {"name": cve.cve_id, "type": "http", "severity": 0, "template": "", "template_url": "",
                    "template_id": template_id, "description": "", "matcher_name": hit.get("matcher-name", ""),
                    "curl_command": hit.get("curl-command"), "request": hit.get("request"), "response": hit.get("response"),
                    "extracted_results": hit.get("extracted-results", []), "cvss_metrics": "", "cvss_score": None,
                    "cve_ids": [], "cwe_ids": [], "references": [], "tags": []}
        data.update(
            source="nuclei-cve", severity=_severity_of(cve.cvss, data.get("severity", 0)), cvss_score=cve.cvss,
            template_url=str(data.get("template_url") or "")[:2500], tags=list(data.get("tags") or []) + ["cve-check"] + (["seen-while-authenticated"] if outcome.get("authenticated") else []),
            cve_ids=sorted({*(data.get("cve_ids") or []), cve.cve_id}), template_id=data.get("template_id") or template_id)
        data["name"] = f'{cve.cve_id}: {data["name"]}'[:2500] if data.get("name") and data["name"] != cve.cve_id else cve.cve_id
        save_vulnerability(target_domain=sub.target_domain, scan_history=sub.scan_history, subdomain=sub,
                           http_url=hit.get("matched-at") or hit.get("host") or name, **data)
        saved += 1
    if proved:
        from cveFeed import scoring
        scoring.evidence_arrived(proved, confirmed=proved)
    for name, ids, outcome in corrected:
        hit = outcome.get("hit") if isinstance(outcome.get("hit"), dict) else {}
        version_hit_corrected(cve, name, getattr(project, "pk", project), {template_id, str(hit.get("template-id") or "")[:200]}, ids)
    if tested:
        from cveFeed import fp_rules
        fp_rules.apply_after_commit(tested)
    return saved


VERSION_READING = "version_check"  # the key on a match's ``evidence``: what the version check named in ``template_id`` read (``proof.version_hit``)


def keep_version_reading(rows, template_id, outcome):
    """Note on the matches what a version hit says (``hit_compared``), for the page and the decision. The template's text is not here when they ask."""
    from cveFeed.models import CVEMatch
    reading = {"check": template_id, "compared": bool(outcome.get("version_compared")), "distro": str(outcome.get("version_distro") or "")}
    for pk, evidence in rows.filter(template_result=VERSION_ONLY_RESULT, template_id=template_id).values_list("pk", "evidence"):
        evidence = evidence if isinstance(evidence, dict) else {}
        if evidence.get(VERSION_READING) != reading:
            CVEMatch.objects.filter(pk=pk).update(evidence={**evidence, VERSION_READING: reading})


def latest_of(latest, name):
    """The newest stored row of the host ``name`` in ``latest`` (``{(name, target): row}``), or None."""
    return next((sub for (host, _domain), sub in latest.items() if host == name), None)


def hit_address(outcome, sub=None):
    """The address a hit was made on: the one the scanner reports, the one in the matched URL, else the host's only stored one. '' when it is not known."""
    import ipaddress
    hit = outcome.get("hit") if isinstance(outcome, dict) and isinstance(outcome.get("hit"), dict) else {}
    for value in (hit.get("ip"), _host_key(hit.get("matched-at")), _host_key(hit.get("host"))):
        try:
            return str(ipaddress.ip_address(str(value or "").strip()))
        except ValueError:
            continue
    stored = {ip.address for ip in sub.ip_addresses.all() if ip.address} if sub is not None else set()
    return stored.pop() if len(stored) == 1 else ""


def stale_generated_template(template_id="", path=""):
    """The AI-written template (``GeneratedTemplate``) installed under ``template_id`` (or at ``path``) when it may no longer run, else None.
    A run reads the approved text before it starts (``validation.approved_template``); a review can retire the template, or a valid revision
    supersede it, while the run is out, and its result must then not be recorded (``record_outcomes``, ``validation.apply_validation``). Stale:
    every row installed under that id or path is no longer ``valid`` (retired, rejected, expired), or the valid one has a valid revision. A
    template no AI-written row was installed under (an installed upstream template) is never stale."""
    from cveFeed.models import GeneratedTemplate
    if path:
        rows = GeneratedTemplate.objects.filter(path=str(path))
    elif template_id:
        rows = GeneratedTemplate.objects.filter(template_id=str(template_id)[:128]).exclude(path="")
    else:
        return None
    rows = list(rows.select_related("cve_entry").order_by("-id")[:20])
    if not rows:
        return None
    for row in rows:
        if row.status == GeneratedTemplate.STATUS_VALID and not row.revisions.filter(status=GeneratedTemplate.STATUS_VALID).exists():
            return None
    return rows[0]


def discarded_result(cve, stale, project=None):
    """The one activity line for a result of a retired check that was thrown away."""
    from cveFeed import activity
    activity.log("validate", f"The result of a retired check ({stale.template_id or '#%d' % stale.pk}) for {cve.cve_id} was discarded: the "
                             "check was retired or superseded while it ran, so nothing it found is recorded", project=project, cve_id=cve.cve_id,
                 vulnerable=False)


VERSION_HIT_NOTE = ("Closed automatically: the template check only read the version string from the response, which is not proof of the "
                    "flaw (a distribution backports fixes without changing the version it prints). The match stays, on its version.")


def close_version_hit_findings(cve, host, project, template_ids, note=VERSION_HIT_NOTE, by="template_evidence"):
    """Close, automatically and as a false positive, the nuclei-cve findings ``template_ids`` filed for ``cve`` on ``host`` of ``project``,
    once a hit of that template is known to have read only the version string (``hit_evidence``), or once the template was retired
    (``note`` RETIRED_NOTE, ``cveFeed.template_review``). Only a finding still open that nobody works is closed (``REMEDIATION.move`` from open,
    no ``remediation_by``, no assignee, no comment): one a person changed or took keeps their decision. Each closure is written to the finding's audit trail with no user.
    Returns the ids closed."""
    from cveFeed.models import FindingAuditEvent, FindingComment
    from cvengine.state_machines import REMEDIATION
    from startScan.models import Vulnerability
    ids = [t for t in template_ids if t]
    if not ids or project is None:
        return []
    found = list(Vulnerability._base_manager.filter(source="nuclei-cve", subdomain__name=host, target_domain__project_id=project,
                                                    template_id__in=ids, cve_ids__name__iexact=cve.cve_id, remediation_status="open",
                                                    remediation_by__isnull=True, assignee__isnull=True).values_list("pk", flat=True).distinct())
    taken = set(FindingComment.objects.filter(finding_kind="vulnerability", finding_id__in=found).values_list("finding_id", flat=True))
    found = [pk for pk in found if pk not in taken]
    if not found:
        return []
    now = timezone.now()
    closed = []
    for pk in found:  # one by one, so the audit trail names only the rows that really moved
        if REMEDIATION.move(Vulnerability._base_manager.filter(pk=pk, remediation_by__isnull=True, assignee__isnull=True), "false_positive", only_from=("open",),
                            remediation_note=note, remediation_updated_at=now):
            closed.append(pk)
    FindingAuditEvent.objects.bulk_create([
        FindingAuditEvent(project_id=project, finding_kind="vulnerability", finding_id=pk, event="status", actor=None,
                          before={"status": "open"}, after={"status": "false_positive", "note": note, "by": by})
        for pk in closed])
    return closed


def other_proof(row, template_ids):
    """Whether the Triage ``row`` holds a validation hit that is not one of the checks ``template_ids``: another check showed the finding by itself."""
    if row.validation_status != "hit":
        return False
    names = {str(t).lower() for t in template_ids if t}
    kept = row.validation_evidence if isinstance(row.validation_evidence, dict) else {}
    for step in row.validation_steps or []:
        if not isinstance(step, dict) or step.get("result") != "hit":
            continue
        kind = step.get("kind")
        by = kept.get(kind) if isinstance(kept.get(kind), dict) else {}
        if kind != "nuclei_template" or (by.get("check_id") and str(by["check_id"]).lower() not in names):
            return True
    return False


def retriage(match_ids):
    """Start the triage of these CVE matches over now that their template result changed (``triage.track``: the row is reset, its
    classification, verdict and validation record dropped, the legacy verdict cleared and the hosts rescored; the triage then asks again).
    The signature holds whether a template confirmed the match, but a row that inherited a rescan twin's validation hit, or was never resynced
    after the hit, may carry a signature that already says no: its stored signature is cleared first, so every row starts over whatever it
    held. Never raises."""
    try:
        from cveFeed import triage
        from cveFeed.models import CVEMatch, Triage
        ids = list(match_ids)
        Triage.objects.filter(match_id__in=ids).update(signature="", evidence_key="")
        triage.track(triage.with_cves(CVEMatch.objects.filter(pk__in=ids).select_related("subdomain__target_domain")))
    except Exception:  # noqa: BLE001 - the next scan's triage pass reads the changed signature too
        logger.exception("could not start the triage of %d corrected matches over", len(match_ids))


def version_hit_corrected(cve, host, project, template_ids, match_ids):
    """What follows once a confirmation a template recorded is read again as a version hit (``record_outcomes``, the one-time
    ``recheck_template_hits``): its nuclei-cve finding is closed (``close_version_hit_findings``), the matches' triage starts over
    (``retriage``), the host is rescored and the activity feed says why. The matches' remediation status is never touched. Returns the
    finding ids closed. A match another check confirmed by itself (``other_proof``) keeps its proof: its triage does not start over and its finding stays."""
    from cveFeed import activity, scoring
    from cveFeed.models import Triage
    held = {row.match_id for row in Triage.objects.filter(match_id__in=list(match_ids)) if other_proof(row, template_ids)}
    match_ids = [pk for pk in match_ids if pk not in held]
    if not match_ids:
        return []
    closed = []
    try:
        closed = close_version_hit_findings(cve, host, project, template_ids)
    except Exception:  # noqa: BLE001 - the template result is recorded either way
        logger.exception("could not close the %s version-only template findings on %s", cve.cve_id, host)
    retriage(match_ids)
    scoring.rescore_quietly(project, [host])
    activity.log("validate", f"The {cve.cve_id} check on {host} did not show the flaw itself, only a version or a page: its earlier match is no longer "
                             "recorded as a confirmation" + (f", and finding #{', #'.join(map(str, closed))} was closed as a false positive"
                                                           if closed else ""),
                 project=project, cve_id=cve.cve_id, vulnerable=False)
    return closed


RETIRED_NOTE = ("Closed automatically: the AI-written template check that confirmed this was retired by a review, so its confirmation no "
                "longer stands. The match stays, on its version, until another check confirms it.")


def retired_check_corrected(cve, host, project, template_ids, match_ids):
    """What follows once a confirmation a retired AI-written template recorded is withdrawn (``cveFeed.template_review.retire``) and its hit
    cannot be read as a version hit (no stored response, or ``hit_evidence`` says it showed more): the matches were put back to no template
    result by the caller; the finding that template filed is closed as a false positive with RETIRED_NOTE (one a person changed is left alone),
    the matches' triage starts over (``retriage``), the host is rescored and the activity feed says why. The matches' remediation status is
    never touched. Returns the finding ids closed."""
    from cveFeed import activity, scoring
    closed = []
    try:
        closed = close_version_hit_findings(cve, host, project, template_ids, note=RETIRED_NOTE, by="template_retired")
    except Exception:  # noqa: BLE001 - the template result is recorded either way
        logger.exception("could not close the %s findings of a retired template on %s", cve.cve_id, host)
    retriage(match_ids)
    scoring.rescore_quietly(project, [host])
    activity.log("validate", f"The {cve.cve_id} check that confirmed {host} was retired: the confirmation no longer stands and the match is "
                             "unconfirmed again" + (f", and finding #{', #'.join(map(str, closed))} was closed as a false positive"
                                                    if closed else ""),
                 project=project, cve_id=cve.cve_id, vulnerable=False)
    return closed


def stored_hit(project_id, host, cve_id, template_ids, match_ids):
    """The response (and request) a confirmed hit of one of ``template_ids`` on ``host`` recorded, or None: the nuclei-cve finding's copy (8
    KiB; with its callback, ``interaction``, when it has one), else the validation step's (4 KiB). Read by ``recheck_template_hits`` and by the
    template review (``cveFeed.template_review``)."""
    from django.db.models import Q

    from cveFeed.models import Triage
    from startScan.models import Vulnerability
    row = (Vulnerability._base_manager.filter(source='nuclei-cve', subdomain__name=host, target_domain__project_id=project_id,
                                              template_id__in=[t for t in template_ids if t], cve_ids__name__iexact=cve_id)
           .filter(Q(response__gt='') | Q(oast_interaction__has_key='protocol')).order_by('-id').values('request', 'response', 'oast_interaction').first())
    if row:
        return {'request': row['request'] or '', 'response': row['response'] or '', **({'interaction': row['oast_interaction']} if row['oast_interaction'] else {})}
    for evidence in Triage.objects.filter(match_id__in=match_ids).order_by('-id').values_list('validation_evidence', flat=True):
        step = evidence.get('nuclei_template') if isinstance(evidence, dict) else None
        if isinstance(step, dict) and isinstance(step.get('response'), str) and step['response'].strip():
            return {'request': step.get('request') or '', 'response': step['response']}
    return None


NOT_REMOTE_REASON = ("no check from outside can decide it: the flaw is reached on the host itself, so its patch level there decides, and no AI "
                     "check is written")


def not_remote_reason(cve):
    """Why no AI scan template is worth writing for ``cve``, or ''. A CVE marked local only, or whose detection record says no check from outside
    decides it and whose attack vector is local or physical (``detection.validation_profile``), has nothing a template could read over the
    network: every such draft ended at its fixture (the CVE data does not say what an affected host shows) after spending the day's budget."""
    if getattr(cve, 'local_only', False):
        return NOT_REMOTE_REASON
    row = getattr(cve, 'detection', None)
    strategy = (row.strategy if row is not None else None) or {}
    profile = strategy.get('validation') if isinstance(strategy, dict) else None
    if isinstance(profile, dict) and profile.get('remote_determinable') == 'no' and profile.get('attack_vector') in ('local', 'physical'):
        return NOT_REMOTE_REASON
    return ''


BANNER_ONLY_REASON = ('no template needed: a version match is the check, because its detection record reads only a version a banner shows '
                      'and no request whose answer an affected host changes')


def banner_only_reason(cve):
    """Why no AI scan template is drafted for ``cve`` because a version match is its check (``detection.banner_only``), or ''. Drafts for
    such CVEs never passed their fixture, so the small daily draft budget goes to CVEs a template can test."""
    from cveFeed.detection import banner_only
    row = getattr(cve, 'detection', None)
    return BANNER_ONLY_REASON if row is not None and banner_only(row.strategy) else ''


NO_RECORD_REASON = ('no template drafted yet: the CVE has no detection record, and a draft is asked only once its record says a check from '
                    'outside can decide it')
UNDECIDED_REASON = ('no template needed: a version match is the check, because its detection record names no request or template whose '
                    'answer an affected host changes, so the CVE data does not say what an affected host shows')


def undecided_reason(cve):
    """Why no AI scan template is drafted for ``cve`` because its detection record does not say a check from outside can decide it
    (``detection.draft_decidable``), or ''. Of the drafts measured for such CVEs none passed: each ended at its fixture."""
    from cveFeed.detection import draft_decidable
    row = getattr(cve, 'detection', None)
    if row is None:
        return NO_RECORD_REASON
    return '' if draft_decidable(row.strategy) else UNDECIDED_REASON


def skip_draft_reason(cve):
    """Why no AI draft is worth asking for ``cve`` (no check from outside, a version match is the check, or no record says a check from outside
    decides it, or its installed check is held), or ''."""
    return not_remote_reason(cve) or banner_only_reason(cve) or undecided_reason(cve) or held_draft_reason(cve.cve_id)


def held_draft_reason(cve_id):
    """Why no AI check is written for this CVE, or '': its installed check is held (``cveFeed.held_templates``), and a check written in its place would have
    to do the same to the host. The hold must not start paid AI work the install did not do before."""
    from cveFeed import held_templates
    from cveFeed.validation import resolve_template
    held = held_templates.for_cve(cve_id)
    if not held or resolve_template(cve_id)[0]:  # another installed check of the CVE may run
        return ''
    return f'the installed check of this CVE is held ({held}), and no AI check is written in its place'


# The reason ``templatevalidate`` gives a draft whose fixture the AI could not write from the CVE data. Asking again for the same CVE data gets
# the same answer, so such a CVE is not asked again until its detection record or its CVE data (text, ranges, references) changes.
FIXTURE_UNKNOWN_REASON = 'the CVE data does not say what an affected host shows, so the check cannot be tested'
# parts of a detection record that change with no change in what it says about a host
_HASH_SKIP = ('revision_note',)


def draft_input_hash(cve):
    """A short hash of what a draft and its fixture are written from: the CVE data the AI sees (``cve_info_for``: title, text, CVSS, affected
    ranges, references) and the CVE's detection record. Stored on each draft (``GeneratedTemplate.input_hash``)."""
    row = getattr(cve, 'detection', None)
    strategy = row.strategy if row is not None and isinstance(row.strategy, dict) else {}
    record = {k: v for k, v in strategy.items() if k not in _HASH_SKIP}
    data = {'cve': cve_info_for(cve), 'record': record}
    from cveFeed import check_evidence
    pack = check_evidence.stored(cve)
    if pack is not None and pack.digest:  # only then, so the hash of a CVE nothing was collected for stays what it was
        data['evidence'] = pack.digest
    blob = json.dumps(data, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def fixture_hold_reason(cve, input_hash=None, rows=None):
    """Why ``cve`` is not asked for a draft again, or '': an earlier draft was refused because the CVE data does not say what an affected host
    shows (``FIXTURE_UNKNOWN_REASON``) and the CVE data and record are the same as then (``draft_input_hash``). A draft stored before the hash was
    kept has none and holds nothing beyond the usual ``TEMPLATE_GEN_CVE_DAYS``. ``rows``: the CVE's drafts, newest first, when the caller has them."""
    from cveFeed.models import GeneratedTemplate
    if rows is not None:
        refused = next(((r['input_hash'], r['created_at']) for r in rows if r['input_hash'] and r['status'] == GeneratedTemplate.STATUS_INVALID
                        and r['validation_reason'] == FIXTURE_UNKNOWN_REASON), None)
    else:
        refused = (GeneratedTemplate.objects.filter(cve_entry=cve, status=GeneratedTemplate.STATUS_INVALID, validation_reason=FIXTURE_UNKNOWN_REASON)
                   .exclude(input_hash='').order_by('-created_at', '-id').values_list('input_hash', 'created_at').first())
    if refused is None or refused[0] != (input_hash or draft_input_hash(cve)):
        return ''
    return (f'the AI check drafted for {cve.cve_id} on {refused[1]:%Y-%m-%d} was refused because the CVE data does not say what an affected '
            'host shows; it is asked again when the CVE data, its references or its detection record change')


def run_cve_tests(cve, hosts, ai=False, project=None):
    """Stage 7: test with a policy-approved installed template, or (``ai``) ask for an unrun draft.

    Returns {'source': 'existing'|'candidate'|'none', 'template': path/id, 'results': [...]}.
    """
    from cveFeed import activity
    from cvengine.resources import ScannerUnavailable
    with activity.step('run_check', f'Checking nuclei template coverage for {cve.cve_id}', project=project,
                       cve_id=cve.cve_id) as handle:
        from cveFeed.validation import resolve_template
        safe_path, reason = resolve_template(cve.cve_id)
        handle.done_message = (f'A safe template for {cve.cve_id} is available' if safe_path else reason)
    if safe_path:
        path, source, tmpl = safe_path, "existing", None
    else:
        if not ai:
            return {"source": "none", "template": "", "results": [], "reason": reason or "no AI provider configured"}
        from cveFeed import check_outcome
        outcome = check_outcome.of(cve, (safe_path, reason), ai=ai)

        def none(why, **more):  # every way out names what becomes of the check, and says it once (``check_outcome.say``)
            check_outcome.say(cve, outcome, project)
            return {"source": "none", "template": "", "results": [], "reason": why, "outcome": outcome, **more}
        for key, why in (('not_remote', not_remote_reason(cve)), ('banner_only', banner_only_reason(cve)), ('undecided', undecided_reason(cve))):
            if why:  # a draft could only be refused at its fixture: the CVE data does not say what an affected host shows from outside
                return none(why, **{key: True})
        if outcome['code'] in check_outcome.NONE_COMES:
            return none(outcome['reason'] or outcome['text'])  # no model is asked for a check that nothing may validate, or that cannot exist
        from cveFeed import named_findings
        project_id = getattr(project, 'pk', project)
        if hosts and project_id and {str(h).lower() for h in hosts} <= named_findings.hosts_reported(cve, project_id):
            return {"source": "none", "template": "", "results": [], "outcome": outcome, "reason": "a scanner finding already names this CVE on each of these hosts"}
        try:
            job = generate_template(cve, project=project, candidate_only=True)
        except (TemplateBudgetExceeded, ScannerUnavailable) as exc:
            return none(str(exc) if isinstance(exc, TemplateBudgetExceeded) else f'no scanner could check it now ({exc.kind})')
        return {"source": "candidate", "template": "", "results": [], "job": job.pk, "outcome": outcome,
                "reason": "an AI draft is being written; it is validated automatically when it lands and is never run on a host until every gate has passed"}
    results = []
    # what a hit of this template shows: the flaw, or the version string only. The template alone says so for the shapes ``template_evidence`` lists; for
    # any other, each hit is asked itself (``hit_evidence``). ``_run_on_scanner`` reads it from the text that ran and puts it on each outcome
    static = PRESENCE_EVIDENCE
    from targetApp.target_types import scannable_hosts
    hosts = scannable_hosts(hosts, project=project)  # whatever called us: exclusions, archives and scope (a name is judged by the Sentinel that runs it)
    for start in range(0, len(hosts), CHUNK_HOSTS):
        chunk = hosts[start:start + CHUNK_HOSTS]
        label = chunk[0] if len(chunk) == 1 else f'{len(chunk)} hosts'
        with activity.step('run_check', f'Running the {cve.cve_id} check against {label}', project=project,
                           cve_id=cve.cve_id) as handle:
            outcomes = with_evidence(path, _test_chunk(path, chunk, project=getattr(project, 'pk', project)))
            static = next((o.get('template_static') for o in outcomes if o.get('template_static')), static)
            errors = sum(bool(o.get('error')) for o in outcomes)
            versions = sum(is_version_hit(o) for o in outcomes)
            handle.done_message = (f'{errors} of {len(outcomes)} checks failed for {cve.cve_id}' if errors else
                                   f'{sum(o["vulnerable"] for o in outcomes)} of {len(outcomes)} hosts matched {cve.cve_id}'
                                   + (' (a version check: the version only)' if static == VERSION_EVIDENCE
                                      else f' ({versions} of them on the version string only)' if versions
                                      else ' (none of them shows the flaw itself)' if any(map(is_presence_hit, outcomes)) else ''))
        results.extend(outcomes)
    for outcome in results:
        host = outcome['host']
        activity.log('validate', (f'Check failed for {host} and {cve.cve_id}: {outcome["error"]}' if outcome.get('error')
                                  else f'Template matched only the version string for {cve.cve_id} on {host}: the version is in range, '
                                       'the flaw itself was not shown' if is_version_hit(outcome)
                                  else f'Template matched on {host} for {cve.cve_id}, and a patched host can give the same answer: the flaw itself was not shown'
                                  if is_presence_hit(outcome)
                                  else f'Template matched {cve.cve_id} on {host}' + (', seen while authenticated' if outcome.get('authenticated') else '')
                                  if outcome['vulnerable']
                                  else f'Template did not match {cve.cve_id} on {host}'),
                     project=project, cve_id=cve.cve_id, vulnerable=is_confirmed(outcome))
    try:
        record_outcomes(cve, results, project=project, template_id=tmpl.template_id if tmpl else os.path.basename(path)[:-5])
    except Exception:  # noqa: BLE001 - failing to record a result must not lose the test that ran
        logger.exception("could not record the %s check results", cve.cve_id)
    try:  # the same outcomes are the validation record of each host's finding
        from cveFeed import validation
        validation.record_template_outcomes(cve, results, project, path)
    except Exception:  # noqa: BLE001
        logger.exception("could not record the %s check results as validation", cve.cve_id)
    if tmpl:
        tmpl.test_results = [{k: v for k, v in r.items() if k != "hit"} for r in results]
        tmpl.save(update_fields=["test_results"])
    return {"source": source, "template": path, "results": results}
