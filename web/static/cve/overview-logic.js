// Pure helpers of the Overview (no DOM, no imports): the words that are not already in the server's summary, the sparkline, and what a link may point at.
// tests/test_overview_logic.mjs runs them under `node --test`. The sentences of the status block, the tiles' feet and the threat cards are built by
// cveFeed/overview.py (templates filled from counts); this file only lays them out.

const SLUG = /^[-\w]+$/;
const CVE_ID = /^CVE-\d{4}-\d{4,}$/i;
const ZERO_WIRE = "https://radar.cloudflare.com/zero-wire/";

const plural = (n, one, many) => `${Number(n).toLocaleString("en-US")} ${Number(n) === 1 ? one : many}`;

// The points of a sparkline (a polyline in a width x height box, the lowest value at the bottom). One value is a flat line, none is no line.
export function sparkPoints(values, { w = 120, h = 32, pad = 3 } = {}) {
  const v = (values || []).map(Number).filter(Number.isFinite);
  if (!v.length) return "";
  const lo = Math.min(...v);
  const span = Math.max(...v) - lo || 1;
  const xs = v.length === 1 ? [w / 2] : v.map((_, i) => (i / (v.length - 1)) * (w - pad * 2) + pad);
  return v.map((x, i) => `${xs[i].toFixed(1)},${(h - pad - ((x - lo) / span) * (h - pad * 2)).toFixed(1)}`).join(" ");
}

const num = (x) => Number(x).toLocaleString("en-US", { maximumFractionDigits: 1 });

// What a screen reader hears for a sparkline: the figure's name, how many days and where it went ("Hosts with open findings over 14 days, rising from 41 to 55").
export function sparkLabel(label, values) {
  const v = (values || []).map(Number).filter(Number.isFinite);
  if (v.length < 2) return `${label}: not enough days to draw a trend yet`;
  const first = v[0];
  const last = v[v.length - 1];
  const way = last > first ? `rising from ${num(first)} to ${num(last)}` : last < first ? `falling from ${num(first)} to ${num(last)}` : `flat at ${num(last)}`;
  return `${label} over ${v.length} days, ${way}`;
}

// The tile's colour word: worse is fire, better is ok, anything else is not coloured.
export const toneClass = (tone) => (tone === "worse" ? "worse" : tone === "better" ? "better" : "");
export const pillClass = (tone) => (tone === "fire" || tone === "ok" || tone === "smoke" ? tone : "smoke");

// Where a tile goes (the Overview's slug may be a project's or the reserved _all). Needs attention counts the hosts whose worst situation is high hygiene or
// worse, so it opens the Situations page on exactly that filter.
export function kpiHref(key, slug) {
  if (!SLUG.test(slug || "")) return "";
  const base = `/cve/${slug}`;
  return { exposed: `${base}/hosts/?exposed=1`, needs: `${base}/situations/?tier=hygiene`, critical: `${base}/vulns/?severity=critical`, mttf: `${base}/vulns/?status=fixed` }[key] || "";
}

// The hosts of a threat card: the Hosts page with the group's own search (a CVE id, or the product). Only the fallback for a summary built before the exact
// links below existed (the server keeps its digest for ten minutes).
export function hostsHref(slug, group) {
  if (!SLUG.test(slug || "") || !group || !group.hosts_query) return "";
  return `/cve/${slug}/hosts/?q=${encodeURIComponent(group.hosts_query)}`;
}

// A count of a threat card links to the Hosts page of a project (or _all) that lists exactly the hosts it counts (cveFeed/overview.py, host_links): the server
// builds the link, this accepts it only as a same-origin path to a Hosts page with a percent-encoded query (the server encodes every value), else nothing.
const HOSTS_LINK = /^\/cve\/[-\w]+\/hosts\/\?[-\w=%.&~]*$/;
export const hostsLinkHref = (href) => (typeof href === "string" && HOSTS_LINK.test(href) ? href : "");
const bucketHref = (g, bucket) => hostsLinkHref(g && g.links && g.links[bucket] ? g.links[bucket].href : "");

// "See the N hosts": the same exact link as the big number beside it (the hosts that match by version when there are any, else the version-unknown ones).
export function seeHostsHref(slug, group) {
  const g = group || {};
  return bucketHref(g, g.matched ? "matched" : "product_only") || hostsHref(slug, g);
}

// A card's second link: the Zero Wire briefing when it is one (only an address on radar.cloudflare.com/zero-wire/ is used), else the CVE catalog entry of the first CVE.
export function readLink(group) {
  if (group && typeof group.link === "string" && group.link.startsWith(ZERO_WIRE)) return { href: group.link, label: group.link_label || "Read the briefing", external: true };
  const ids = ((group && group.cve_ids) || []).filter((c) => CVE_ID.test(c));
  if (!ids.length) return null;
  return { href: `/cve/cves/?id=${encodeURIComponent(ids[0])}`, label: ids.length === 1 ? `Read ${ids[0]}` : `Read ${ids[0]} and ${ids.length - 1} more`, external: false };
}

const rowsOf = (rows) => (rows || []).filter((r) => r && r.n > 0);
const link = (r, text) => ({ text, href: hostsLinkHref(r.href) });
// "(2 Globex, 1 Stark)" as parts, each project's part a link to that project's hosts
const projectParts = (rows) => rows.flatMap((r, i) => [...(i ? [", "] : []), link(r, `${r.n} ${r.project}`)]);
const textOf = (parts) => parts.map((p) => (typeof p === "string" ? p : p.text)).join("");

// The impact panel of a card: {matched: row | null, unknown: row | null}, a row being {big, href, text, parts}: the big number and the link to exactly the hosts
// it counts (or ""), the sentence under it, and the same sentence as parts, each a string or {text, href}, so a project's share of the hosts links to that
// project's hosts (an href that does not pass hostsLinkHref is ""). In the all-projects view the hosts are split by project.
export function impactPanel(group) {
  const g = group || {};
  const by = g.by_project || null;
  const out = { matched: null, unknown: null };
  if (g.matched) {
    const rows = by ? rowsOf(by.matched) : [];
    const parts = [`${g.matched === 1 ? "matches" : "match"} by version`];
    if (rows.length === 1) parts.push(", ", link(rows[0], `all in ${rows[0].project}`));
    else if (rows.length > 1) parts.push(" (", ...projectParts(rows), ")");
    if (g.confirmed) parts.push(`, ${g.confirmed} confirmed by a check`);
    out.matched = { big: plural(g.matched, "host", "hosts"), href: bucketHref(g, "matched"), text: textOf(parts), parts };
  }
  if (g.product_only) {
    const rows = by ? rowsOf(by.product_only) : [];
    const parts = [`${g.product_only === 1 ? "runs" : "run"} ${g.product || "the product"}, version unknown`];
    if (rows.length) parts.push(" (", ...projectParts(rows), ")");
    out.unknown = { big: `${g.matched ? "+" : ""}${plural(g.product_only, "host", "hosts")}`, href: bucketHref(g, "product_only"), text: textOf(parts), parts };
  }
  return out;
}

export const allHostsText = (total) => `All ${Number(total).toLocaleString("en-US")} ${Number(total) === 1 ? "host that needs" : "hosts that need"} you →`;
export const seeHostsText = (n) => `See the ${plural(n, "host", "hosts")}`;

// "Sentinel line" and the clock: the line is hidden unless the server sent it (it does for an App Admin only).
export const sentinelText = (s) => (s && typeof s.text === "string" ? s.text : "");

// A Fix first link may only open a pane of a project: the finding it names (vulns, hygiene, secrets, with its #anchor), or hosts and situations.
const PANE = /^\/cve\/[-\w]+\/(hosts|situations|vulns|hygiene|secrets)\/(\?[-\w=%.&~]*)?(#[-\w:]*)?$/;
export const rowHref = (href) => (typeof href === "string" && PANE.test(href) ? href : "");

// The Post-quantum readiness row (cveFeed.crypto_readiness.overview). A host links to its finding (a pane of a project), the "and N more" line to the
// Crypto readiness page filtered to one state, and the docs link to the one docs page. Anything else is dropped.
const PQ_PAGE = /^\/cve\/[-\w]+\/crypto\/(\?state=(broken|classical|supported|ready|not_measured))?$/;
const PQ_DOCS = "https://github.com/hevnsnt/CVEngine/blob/HEAD/docs/CRYPTO-READINESS.md";
export const pqPageHref = (href) => (typeof href === "string" && PQ_PAGE.test(href) ? href : "");
export const pqDocsHref = (href) => (href === PQ_DOCS ? href : "");
export const PQ_STATES = ["ready", "supported", "classical", "broken", "not_measured"];
const PQ_LABEL = { ready: "Post-quantum ready", supported: "Hybrid supported", classical: "Classical only", broken: "Broken today", not_measured: "Not measured" };
// The count line: one entry per state, best first, and the numbers add up to the total the server sent (a state it left out counts 0).
export function pqCounts(p) {
  const counts = (p && p.counts) || {};
  const labels = (p && p.labels) || {};
  const rows = PQ_STATES.map((s) => ({ state: s, n: Number(counts[s]) || 0, label: labels[s] || PQ_LABEL[s] }));
  return { rows, total: rows.reduce((n, r) => n + r.n, 0) };
}
// "port 443, TLS" for a row of the host list
export const pqWhere = (row) => [row && row.port ? `port ${row.port}` : "", (row && row.service) || ""].filter(Boolean).join(", ");
export const pqMore = (n) => `and ${plural(n, "more host", "more hosts")} on the Crypto readiness page`;

// The changes link: the Changes page narrowed to the week (the server sends the start as an ISO time; only its date is used).
export function changesHref(slug, since) {
  if (!SLUG.test(slug || "")) return "";
  const day = typeof since === "string" && /^\d{4}-\d{2}-\d{2}/.test(since) ? since.slice(0, 10) : "";
  return `/cve/${slug}/changes/${day ? `?since=${day}` : ""}`;
}

// The AI activity card's badge says what the feed shows. "working" while a step is running or a line landed in the last AI_RECENT_MS, "idle" when
// the feed answers and nothing is happening, "offline" when the feed cannot be read. It used to read "working" whenever the page was connected,
// so an empty card showed a green "working" beside "The engine is idle".
export const AI_RECENT_MS = 15 * 60 * 1000;
export function aiBadge({ online = true, running = 0, newest = null, now = Date.now() } = {}) {
  if (!online) return { text: "offline", cls: "live off" };
  const at = typeof newest === "string" ? Date.parse(newest) : NaN;
  if (running > 0 || (Number.isFinite(at) && now - at >= 0 && now - at < AI_RECENT_MS)) return { text: "working", cls: "live" };
  return { text: "idle", cls: "live off" };
}
