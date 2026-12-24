"""Widen a too-narrow CNA version range from two deterministic cross-checks (issue 1161).

A CNA can state a narrower range than the record's other sources do: CVE-2020-11022's CNA starts at jQuery 1.12.0 while NVD's CPE keeps
versionStartIncluding 1.2 (cveFeed.range_corrections fixes that one by hand). Two checks widen a CNA range the same way, with the same rules:

- ADP phase (at ingest, cveFeed.intel.entry_from_cve5): a single-range CNA block is widened from the single-range block of the CVE List
  record's ADP containers for the same product, when the CNA gave a range at all.
- NVD phase (cveFeed.management.commands.crosscheck_nvd, dry run unless --apply): each CNA range is widened from the NVD range on the same
  release branch (the first two version components), and a fully bounded NVD branch the CNA leaves out is added.

Rules, both phases: widen only (a lower introduced bound, a higher upper bound, never one that narrows); bounded only (an absent, ``*``,
zero, or unreadable bound is never adopted, and an open-below all-versions CPE is never used); the upper key must match (fixed only from
fixed, lastAffected only from lastAffected). Each change is recorded on the block (``adp_ranges`` or ``nvd_ranges``: field, from, to, line,
source), as range_corrections records its own. A widening changes a range and nothing else: it never confirms or closes a finding by itself.
"""
import json
import os
import re
import time

_EXACT = re.compile(r"^v?(\d+(?:\.\d+)*)$", re.IGNORECASE)  # an exact dotted version: never a hash, a range text or a suffix
_UNREADABLE = ("", "*", "-", "unspecified", "unknown", "n/a", "none")
UPPER_KEYS = ("fixed", "lastAffected")
NVD_PAGE_PAUSE = 6.0  # NVD allows about 5 keyless requests per 30 seconds


def _exact(value):
    """The version tuple of an exact bound, or None: a placeholder, ``*``, a zero (open below) or any text that is not a dotted version."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.lower() in _UNREADABLE:
        return None
    m = _EXACT.match(text)
    if not m:
        return None
    parts = tuple(int(p) for p in m.group(1).split("."))
    return None if not any(parts) else parts


def _cmp(a, b):
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def _line(value):
    """The release branch of a bound: its first two components, as text (\"8.1\" for 8.1.29)."""
    parts = _exact(value)
    return ".".join(str(p) for p in parts[:2]) if parts else None


def _product(item):
    """The product a block names, reduced to its lower-case alphanumeric last coordinate part (``org.webjars.npm:jquery`` is jquery)."""
    text = str(item.get("package") or item.get("product") or "")
    return re.sub(r"[^a-z0-9]", "", re.split(r"[/:]", text.lower())[-1])


def _note(field, old, new, line, source):
    return {"field": field, "from": old, "to": new, "line": line, "source": source}


def _unfit(block):
    """True for a block this module never widens: not a dict, no range list, an oracle reading, or exact builds."""
    return not isinstance(block, dict) or bool(block.get("reading") or block.get("builds")) or not isinstance(block.get("ranges"), list)


def _single(block):
    """True for a block that takes part in the ADP phase: one range, and a block this module may widen."""
    return not _unfit(block) and len(block["ranges"]) == 1 and isinstance(block["ranges"][0], dict)


def _widen(rng, other, source):
    """``(range, notes)``: ``rng`` with its lower bound and its upper bound (same key only) widened from ``other`` where ``other`` is wider.
    Returns ``rng`` unchanged when nothing widens."""
    out, notes = dict(rng), []
    low_old, low_new = _exact(rng.get("introduced")), _exact(other.get("introduced"))
    if low_old and low_new and _cmp(low_new, low_old) < 0:
        notes.append(_note("introduced", rng["introduced"], other["introduced"], _line(other["introduced"]), source))
        out["introduced"] = other["introduced"]
    for key in UPPER_KEYS:
        if not (rng.get(key) and other.get(key)):
            continue
        up_old, up_new = _exact(rng[key]), _exact(other[key])
        if up_old and up_new and _cmp(up_new, up_old) > 0:
            notes.append(_note(key, rng[key], other[key], _line(other["introduced"]) if other.get("introduced") else _line(other[key]), source))
            out[key] = other[key]
    return out, notes


def _bounded(rng):
    """Whether a range is fully bounded: a readable introduced bound and a readable upper bound of one of the two keys."""
    return bool(_exact(rng.get("introduced")) and any(_exact(rng.get(k)) for k in UPPER_KEYS))


def _same_upper(a, b):
    """The upper key both ranges state (fixed or lastAffected), or None when they do not share one."""
    for key in UPPER_KEYS:
        if a.get(key) and b.get(key):
            return key
    return None


# ----------------------------------------------------------------------------- ADP phase

def cross_check(affected, adp_affected, source="CVE List V5 ADP container"):
    """``(affected, notes)``: CNA blocks widened from the ADP blocks of the same product. Only single-range blocks on both sides take part;
    a product the ADP names twice, or a block with several ranges, is left as it was. Each block that changes carries ``adp_ranges``."""
    if not isinstance(affected, list) or not isinstance(adp_affected, list):
        return affected, []
    by_product = {}
    for block in adp_affected:
        if _single(block):
            by_product.setdefault(_product(block), []).append(block)
    out, all_notes = [], []
    for block in affected:
        candidates = by_product.get(_product(block), []) if _single(block) else []
        if len(candidates) != 1:  # no ADP block for this product, or the ADP names it twice: nothing to check against
            out.append(block)
            continue
        adp = candidates[0]
        if block.get("vendor") and adp.get("vendor") and str(block["vendor"]).lower() != str(adp["vendor"]).lower():
            out.append(block)
            continue
        rng, other = block["ranges"][0], adp["ranges"][0]
        if _same_upper(rng, other) is None or not _bounded(other):
            out.append(block)
            continue
        widened, notes = _widen(rng, other, source)
        if not notes:
            out.append(block)
            continue
        kept = list(block.get("adp_ranges") or [])
        fresh = [n for n in notes if n not in kept]
        out.append({**block, "ranges": [widened], "adp_ranges": kept + fresh})
        all_notes += fresh
    return out, all_notes


# ----------------------------------------------------------------------------- NVD phase

def _nvd_index(record):
    """``{product: [(vendor, range)]}`` from an NVD CVE 2.0 record, the vendor being the CPE's own (lower case). Same reading as
    ``nvd_ranges``."""
    out = {}
    if not isinstance(record, dict):
        return out
    for config in record.get("configurations") or []:
        for node in (config or {}).get("nodes") or []:
            for match in (node or {}).get("cpeMatch") or []:
                if not isinstance(match, dict) or not match.get("vulnerable"):
                    continue
                parts = str(match.get("criteria") or "").split(":")
                if len(parts) < 6 or parts[2] != "a" or not parts[4] or parts[4] == "*":
                    continue
                if match.get("versionStartExcluding") or (match.get("versionEndExcluding") and match.get("versionEndIncluding")):
                    continue
                rng = {}
                if match.get("versionStartIncluding"):
                    rng["introduced"] = str(match["versionStartIncluding"])
                if match.get("versionEndExcluding"):
                    rng["fixed"] = str(match["versionEndExcluding"])
                if match.get("versionEndIncluding"):
                    rng["lastAffected"] = str(match["versionEndIncluding"])
                if not rng and parts[5] not in ("*", "-", ""):  # a single exact version
                    rng = {"introduced": parts[5], "lastAffected": parts[5]}
                if not rng:
                    continue
                key = re.sub(r"[^a-z0-9]", "", parts[4].lower())
                bucket = out.setdefault(key, [])
                if not any(v == parts[3].lower() and r == rng for v, r in bucket):
                    bucket.append((parts[3].lower(), rng))
    return out


def nvd_ranges(record):
    """``{product: [range]}`` from an NVD CVE 2.0 record: the vulnerable application CPE matches that carry a version range, whatever
    their vendor (``apply_nvd`` checks the vendor itself). A match with versionStartExcluding is skipped (it has no exact bound), and an
    open-below match with no start is kept only as it is read."""
    return {product: [rng for _vendor, rng in found] for product, found in _nvd_index(record).items()}


def _candidates(index, block):
    """The NVD ranges that describe the block's product by the block's own vendor, as ``cross_check`` compares vendors: a CPE of another
    vendor, whatever its product name, describes another product. A block that names no vendor takes the product's ranges of any vendor."""
    bv = str(block.get("vendor") or "").strip().lower()
    out = []
    for vendor, rng in index.get(_product(block), []):
        if bv and vendor != bv:
            continue
        if rng not in out:
            out.append(rng)
    return out


def _unwiden(ranges, notes):
    """The ranges as they were before the NVD phase widened them: each recorded change undone (newest first), a branch it added removed."""
    out = [dict(r) for r in ranges]
    for note in reversed(notes):
        field = note.get("field")
        if field == "branch":
            added = note.get("range")
            if isinstance(added, dict) and added in out:
                out.remove(added)
        elif field == "introduced" or field in UPPER_KEYS:
            for r in out:
                if r.get(field) == note.get("to"):
                    r[field] = note.get("from")
                    break
    return out


def widen_per_branch(cna_ranges, nvd_range_list, source="NVD CPE applicability"):
    """``(ranges, notes)``: the CNA ranges, each widened from the NVD range on the same release branch, and a fully bounded NVD branch the
    CNA leaves out added whole. Nothing narrows, and an NVD bound that is open, ``*`` or unreadable is never adopted."""
    out, notes = [dict(r) for r in cna_ranges], []
    by_line = {}
    for i, r in enumerate(out):
        by_line.setdefault(_line(r.get("introduced")), i)
    for nr in nvd_range_list:
        if not isinstance(nr, dict):
            continue
        line = _line(nr.get("introduced"))
        if line is None:
            continue
        if line in by_line:
            i = by_line[line]
            widened, new = _widen(out[i], nr, source)
            if new:
                out[i] = widened
                notes += new
        elif _bounded(nr):
            out.append(dict(nr))
            notes.append({"field": "branch", "range": dict(nr), "line": line, "source": source})
    return out, notes


def apply_nvd(affected, record, source="NVD CPE applicability"):
    """``(affected, changed)``: every block whose product and vendor NVD's record names widened per branch. Each changed block carries
    ``nvd_ranges`` (the notes of the widening that stands). A widening already stored is recomputed from the block's ranges before the NVD
    phase: one that the record no longer supports by the block's vendor lapses (a foreign vendor's same-named product, stored before the
    vendor check, is undone). Blocks with no NVD match, and blocks with several ranges that NVD does not describe, are left as they were."""
    if not isinstance(affected, list):
        return affected, 0
    index = _nvd_index(record)
    out, changed = [], 0
    for block in affected:
        if _unfit(block) or not block["ranges"]:
            out.append(block)
            continue
        had = [n for n in (block.get("nvd_ranges") or []) if isinstance(n, dict)]
        base = _unwiden(block["ranges"], had) if had else [dict(r) for r in block["ranges"]]
        candidates = _candidates(index, block)
        ranges, notes = widen_per_branch(base, candidates, source) if candidates else (base, [])
        if ranges == block["ranges"]:  # the widening that stands is the one already stored (its notes are provenance)
            out.append(block)
            continue
        lapsed = [n for n in had if n not in notes]
        changed += max(1, len([n for n in notes if n not in had]) + len(lapsed))
        fixed = {k: v for k, v in block.items() if k != "nvd_ranges"}
        out.append({**fixed, "ranges": ranges, **({"nvd_ranges": notes} if notes else {})})
    return out, changed


def nvd_url(cve_id):
    return f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"


def fetch_nvd(cve_id, cache, get=None, api_key=""):
    """The NVD CVE 2.0 record of ``cve_id``: read from the disk cache when it is there, else fetched (the CVE ID only is sent). None for an
    unknown CVE. ``cache`` is a directory; a fetched record is written to it so a later run does not ask again."""
    from cveFeed import intel
    path = os.path.join(cache, f"{cve_id}.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    headers = {"Accept": "application/json"}
    if api_key:
        headers["apiKey"] = api_key
    resp = intel._get(nvd_url(cve_id), headers, get)
    try:
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            raise intel.SourceError(f"NVD answered HTTP {resp.status_code} for {cve_id}")
        body = intel._body(resp)
    finally:
        resp.close()
    doc = json.loads(body)
    vulns = doc.get("vulnerabilities") or []
    record = (vulns[0] or {}).get("cve") if vulns and isinstance(vulns[0], dict) else None
    if record is None:
        return None
    os.makedirs(cache, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(record, fh)
    os.replace(tmp, path)
    return record


def pause_seconds(api_key):
    """The wait between two NVD requests: about 5 requests per 30 seconds without a key, a short pause with one."""
    return 0.6 if api_key else NVD_PAGE_PAUSE


def backfill(apply=False, get=None, cache=None, api_key=None, sleep=None):
    """Widen the stored CVEs that have a match, from their NVD records. ``{'cves': {cve id: notes}, 'failed': [cve id]}``. A CVE whose
    ranges change is marked for re-correlation and its cached match verdicts are dropped, as range_corrections.backfill does. Without
    ``apply`` nothing is written. The NVD record is read from the disk cache first; only a CVE ID is sent, one request at a time."""
    from django.db import transaction
    from django.utils import timezone

    from cveFeed import intel
    from cveFeed.models import CVEEntry, MatchVerdict
    api_key = os.environ.get("CVENGINE_NVD_API_KEY", "") if api_key is None else api_key
    cache = cache or os.path.join(intel.cache_dir(), "nvd")
    sleep = sleep or time.sleep
    out = {"cves": {}, "failed": []}
    rows = CVEEntry.objects.filter(id__in=MatchVerdict.objects.values("cve_entry_id")).only("id", "cve_id", "affected").order_by("id")
    for cve in rows.iterator(chunk_size=500):
        if not intel.CVE_RE.match(cve.cve_id or ""):
            continue
        fresh = not os.path.exists(os.path.join(cache, f"{cve.cve_id}.json"))
        try:
            record = fetch_nvd(cve.cve_id, cache, get=get, api_key=api_key)
        except Exception:  # noqa: BLE001 - a CVE NVD cannot answer is left as stored; the next run asks again
            out["failed"].append(cve.cve_id)
            continue
        if fresh:
            sleep(pause_seconds(api_key))
        if record is None:
            continue
        new, changed = apply_nvd(cve.affected, record)
        if not changed:
            continue
        out["cves"][cve.cve_id] = changed
        if apply:
            with transaction.atomic():
                CVEEntry.objects.filter(pk=cve.pk).update(affected=new, needs_recorrelation=True, synced_at=timezone.now())
                MatchVerdict.objects.filter(cve_entry_id=cve.pk).delete()
    return out
