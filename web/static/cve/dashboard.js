// Live dashboard: discovery graph + event ticker, the AI activity feed, KPIs and the CVE feed.
// Every panel reads one endpoint each, so the numbers can never disagree with the lists beside them.
import { apiErrorText } from "/staticfiles/cve/api-error.js";
import { detailDrawer, mountGraph } from "/staticfiles/cve/graph.js";
import { cveHref, hostAnchor, ipAnchor, linkify } from "/staticfiles/cve/links.js";
import { sinceLastVisit } from "/staticfiles/cve/seen.js";
import { issuesNote } from "/staticfiles/cve/finding-groups-logic.js";
import { aiBadge } from "/staticfiles/cve/overview-logic.js";
import { fmtDateTime, fmtTime } from "/staticfiles/cve/prefs.js";
import { activityMatrix, displayZone, sparkline } from "/staticfiles/cve/charts.js";
import { reportButton } from "/staticfiles/cve/report-export.js";
import { createGet, createPace, every } from "/staticfiles/cve/poll.js";
import { firstNoteHidden } from "/staticfiles/cve/first-note-logic.js";

const dash = document.getElementById("dash");
const csrf = dash.querySelector("[name=csrfmiddlewaretoken]").value;
const slug = dash.dataset.slug;
// The dashboard is scoped to the selected project; "_all" (or none) means every project the viewer can see.
const projParam = slug ? `project=${encodeURIComponent(slug)}` : "";
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text, attrs = {}) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, v));
  return n;
};
// One pace for every poller of the page: the waits grow while requests fail and honour the server's Retry-After (static/cve/poll.js).
// A GET remembers each URL's ETag and a 304 resolves to null ("nothing changed"): the pollers whose endpoints send one return before redrawing.
const pace = createPace();
const conditional = createGet();
const get = (url) =>
  conditional(url).then(
    (d) => {
      pace.ok();
      return d;
    },
    (err) => {
      pace.fail(err);
      throw err;
    },
  );
const post = (url, body) =>
  fetch(url, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-CSRFToken": csrf },
    body: JSON.stringify(body),
  }).then((r) =>
    r.json().then((d) => {
      if (!r.ok) throw new Error(apiErrorText(d, r.status));
      return d;
    }),
  );
const ago = (iso) => {
  const sec = Math.max(0, Math.round((Date.now() - new Date(iso)) / 1000));
  if (sec < 5) return "now";
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return `${Math.floor(sec / 86400)}d ago`;
};
const clock = (iso) => fmtTime(iso);
const STATUS = {
  "-1": "queued",
  0: "failed",
  1: "running",
  2: "finished",
  3: "aborted",
};
let online = true;
const setOnline = (ok) => {
  online = ok;
  $("live").className = ok ? "live" : "live off";
};
// The AI card's own badge follows the AI feed, not the page: working, idle or offline (aiBadge in overview-logic.js).
let aiOnline = true;
let aiNewest = null; // the newest time a line of the feed was written or settled
const noteAiTime = (iso) => {
  if (typeof iso === "string" && (!aiNewest || Date.parse(iso) > Date.parse(aiNewest))) aiNewest = iso;
};
function renderAiBadge() {
  const badge = $("ai-live");
  if (!badge) return;
  const b = aiBadge({ online: aiOnline, running: running.size, newest: aiNewest });
  badge.className = b.cls;
  badge.textContent = b.text;
}

// --- KPIs ---------------------------------------------------------------------------
// Numbers count up to their new value and flash when they change, so a change is noticed without staring.
const shown = {};
function setNum(id, value) {
  const n = $(id);
  if (!n || value == null) return;
  const from = shown[id];
  shown[id] = value;
  if (from === undefined || from === value || !Number.isFinite(value)) {
    n.textContent = value;
    return;
  }
  const t0 = performance.now();
  const dur = 600;
  const tick = (now) => {
    const k = Math.min((now - t0) / dur, 1);
    n.textContent = Math.round(from + (value - from) * (1 - Math.pow(1 - k, 3)));
    if (k < 1) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
  n.classList.remove("bump");
  void n.offsetWidth;
  n.classList.add("bump");
}

// Scan coverage: the share of hosts a scan has looked at. The host search already counts every temperature, so one request answers it.
let coverageAt = 0;
async function paintCoverage() {
  if (!$("n-coverage") || Date.now() - coverageAt < 30000) return;
  coverageAt = Date.now();
  try {
    const r = await get(`/api/v1/projects/${encodeURIComponent(slug || "_all")}/search?q=&page_size=1`);
    const heat = (r.facets && r.facets.heat) || {};
    const capped = Boolean(r.facets && r.facets.truncated); // the server counts at most its first 5000 hosts
    const all = Object.values(heat).reduce((n, v) => n + v, 0);
    // a host with no address a scanner can use has nothing to scan: it is counted apart, not as work that was neglected
    const u = (r.facets && r.facets.unscannable) || {};
    const noAddress = u.count || 0;
    const total = all - noAddress;
    const never = Math.max(0, (heat.unscanned || 0) - noAddress);
    if (!all) return;
    // two plain numbers: hosts scanned, out of the hosts that can be scanned. The rest of the story is in the tooltip
    const approx = capped ? "~" : "";
    $("s-coverage").textContent = `${approx}${total - never}`;
    $("s-coverage_of").textContent = `of ${approx}${total}`;
    // the hosts left out of "of N" are said, with how many, so 29 of 29 and 40 hosts elsewhere reconcile on the tile itself
    const note = $("s-coverage_note");
    if (note) note.textContent = noAddress ? `${noAddress} more with no address to scan` : never ? `${never} not scanned yet` : "";
    const why = [u.private ? `${u.private} inside a private network` : "", u.no_dns ? `${u.no_dns} with no DNS answer` : "", u.unknown ? `${u.unknown} not looked at yet` : ""].filter(Boolean).join(", ");
    $("n-coverage").title = `${total - never} of the ${total} hosts that can be scanned have been scanned.` +
      (noAddress ? ` ${noAddress} more have no address to scan (${why}).` : "") + (capped ? ` Approximate: only the first ${all} hosts are counted.` : "");
  } catch (_) {
    coverageAt = 0;
  }
}

// Internal networks: hosts inside a range the project declared internal, scanned only by a Sentinel deployed there. The group stays out of
// the page until one exists (stats.internal.has). A network whose Sentinel is not live is said to be unscanned, never shown as clean.
const SENTINEL_WORD = { online: "Sentinel online", offline: "Sentinel offline", none: "No Sentinel" };
function paintInternal(x) {
  const box = $("n-internal");
  if (!box) return;
  box.hidden = !(x && x.has);
  if (box.hidden) return;
  const num = (id, n) => ($(id).querySelector("b").textContent = String(n));
  num("in-hosts", x.hosts);
  num("in-findings", x.findings);
  num("in-matches", x.matches);
  $("in-hosts").querySelector("small").textContent = x.hosts ? `${x.hosts_live} live` : "";
  $("in-last").textContent = x.last_scan_at ? `scanned ${ago(x.last_scan_at)}` : "never scanned";
  const list = $("in-nets");
  list.textContent = "";
  (x.networks || []).forEach((n) => {
    const state = (n.sentinel && n.sentinel.state) || "none";
    const li = el("li", `in-net ${state}`);
    li.append(el("i", "in-dot"), el("b", "mono", n.cidr), el("span", "in-state", SENTINEL_WORD[state] || state));
    const scanned = n.last_scan_at ? `last scanned ${ago(n.last_scan_at)}` : "not scanned yet";
    // a quiet network with no live Sentinel has not been looked at: say since when, instead of letting it read as clean
    const note = state === "online" ? scanned : n.last_scan_at ? `not scanned since ${fmtDateTime(n.last_scan_at)}` : "never scanned";
    li.append(el("span", "in-note", `${n.hosts} host${n.hosts === 1 ? "" : "s"} · ${note}`));
    if (n.description) li.title = n.description;
    list.append(li);
  });
}

async function pollStats() {
  try {
    const s = await get(`/cve/api/stats${projParam ? "?" + projParam : ""}`);
    if (s === null) return; // 304: the same numbers
    const flat = {
      hosts: s.hosts,
      exposed_hosts: s.exposed_hosts,
      fire: s.tiers.fire,
      smoke: s.tiers.smoke,
      ice: s.tiers.ice,
      matches: s.matches,
      scanner_findings: s.scanner_findings,
      certs_expiring: s.certs_expiring,
    };
    Object.entries(flat).forEach(([k, v]) => setNum(`s-${k}`, v));
    statsNow = s;
    paintFirstNote();
    const groupNote = $("s-match_groups_note");
    if (groupNote) {
      // beside the per-host count, how many distinct issues those matches are, as the Findings list shows them grouped by product and version
      // (s.match_issues, counted in the same snapshot as s.matches). s.match_groups, the older grouping of one file on sibling hosts, stays in the API
      const note = issuesNote(s.matches, s.match_issues);
      groupNote.textContent = note.text;
      groupNote.title = note.title;
    }
    const certNote = $("s-certs_total_note");
    if (certNote) {
      // beside the count, like "out of 299 hosts" on the Hosts with open findings tile: short enough to fit the narrow tile
      certNote.textContent = s.certs_total ? `of ${s.certs_total}` : "";
      certNote.title = s.certs_total ? `${s.certs_total} certificates tracked` : "";
    }
    const stuck = $("n-queue");
    if (stuck) {
      // the activity feed also shows scans that run under a finished scan record (weekly deep Nuclei, host rescans): those are work, so not stuck
      // background work (weekly deep Nuclei, host rescans, assessments) runs under finished scan records: it is work too, so nothing is stuck
      stuck.hidden = !(s.scans_queued > 0 && s.scans_running === 0 && !(s.scans_background_running > 0) && running.size === 0);
      setNum("s-scans_queued", s.scans_queued);
    }
    paintCoverage();
    paintInternal(s.internal);
    const pct = s.hosts ? Math.round((100 * s.exposed_hosts) / s.hosts) : 0;
    $("m-exposed").style.width = `${pct}%`;
  } catch (_) {
    /* keep last values */
  }
}

// The latest headline numbers (/cve/api/stats), read by the first-run note.
let statsNow = null;

// Arriving from the first-run wizard before any host exists: say that the first look is still under way, how long it usually takes and what to do
// meanwhile. The note goes away on its own as soon as the first host is in the inventory.
function paintFirstNote() {
  const note = $("first-note");
  if (!note) return;
  note.hidden = firstNoteHidden(dash.dataset.first, statsNow);
}

// --- live discovery -----------------------------------------------------------------
let followScan = dash.dataset.follow || "";
const drawer = detailDrawer({ onClose: () => graph.deselect() });
const graph = mountGraph($("d-graph"), {
  pods: true,
  onSelect: (d) => drawer.show(d),
  pinKey: () => `cve.pins.${slug || "all"}`, // where nodes were dropped; the graph spans the project, so the key is the project
});
let lastEvent = 0;
let shownScan = null;
const tickerMax = 100; // lines kept in the live discovery ticker; the rest fall off the bottom
const agentMax = 100; // and in the AI activity card

// New lines prepend at the top. A reader who scrolled down to an earlier line keeps their place: the list only
// follows the newest line while it is at (or near) the top. Browsers differ on scroll anchoring, so do it by hand.
function keepPlace(list, change) {
  const reading = list.scrollTop > 8;
  const before = list.scrollHeight;
  const top = list.scrollTop;
  change();
  if (reading) list.scrollTop = top + (list.scrollHeight - before);
}

function drawCounts(c) {
  const box = $("d-counts");
  box.textContent = "";
  [
    ["hosts", "Hosts"],
    ["ips", "IPs"],
    ["ports", "Open ports"],
  ].forEach(([k, label]) => {
    const item = el("span", "count");
    item.append(el("b", "", c[k] ?? 0), document.createTextNode(` ${label}`));
    box.append(item);
  });
}

// what discovery just saw: a host name or an address links to its record; anything else (an open port, a URL) is text
let followedProject = slug || "";
function eventLabel(e) {
  const label = el("span", "ev-label");
  const text = e.label || e.host || "";
  if (followedProject && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(text)) label.append(ipAnchor(followedProject, text));
  else if (followedProject && (e.type === "DNS_NAME" || e.type === "DNS_NAME_UNRESOLVED") && text === e.host) label.append(hostAnchor(followedProject, text));
  else label.textContent = text;
  return label;
}

function tickerLine(e) {
  const li = el("li", "", null, { "data-id": e.id });
  li.append(
    el(
      "span",
      `ev ev-${e.type.toLowerCase()}`,
      e.type.replace("_", " ").toLowerCase(),
    ),
    eventLabel(e),
  );
  if (e.module) li.append(el("span", "ev-mod", e.module));
  return li;
}

// The graph always shows the whole project (every domain CVEngine knows about and how they relate),
// polled on its own so it stays populated even between scans or once one finishes. The discovery card's
// status badge, counts and ticker follow one scan (the one just started, else whatever is running or most
// recent) without ever narrowing what the graph itself draws.
let graphNodeCount = 0;
let graphVersion = ""; // the server answers 304 while the graph has not changed, so an idle dashboard costs almost nothing

async function pollGraph() {
  try {
    // info=0: the live graph draws no hover card, so the per-host score lines are not sent (the host map that read them is gone from the Overview)
    const g = await get(`/cve/api/graph?v=${encodeURIComponent(graphVersion)}&info=0${projParam ? "&" + projParam : ""}`);
    if (g === null) return; // 304: the graph has not changed
    graphVersion = g.version || "";
    graphNodeCount = graph.sync(g).nodes;
    $("d-empty").style.display = graphNodeCount ? "none" : "";
  } catch (_) {
    setOnline(false);
  }
}

let askAgain = false; // the next discovery read is a second one for the same cursor, so it must not be answered by the tag of the first
async function pollDiscovery() {
  try {
    const fresh = askAgain;
    askAgain = false;
    const d = await get(
      `/cve/api/discovery?scan=${followScan}&after=${lastEvent}${projParam ? "&" + projParam : ""}${fresh ? "&fresh=1" : ""}`,
    );
    setOnline(true);
    if (d === null) return; // 304: no new events
    if (!d.scan) {
      $("d-target").textContent = "Nothing has run yet. Add a target to start a first look.";
      $("d-target").hidden = false;
      return;
    }
    if (shownScan !== d.scan.id) {
      const cursor = lastEvent;
      shownScan = d.scan.id;
      lastEvent = 0;
      $("d-ticker").textContent = "";
      // Only a cursor from another scan needs the events again, from the start. With none (the first answer), this answer already is that
      // read: asking the same URL again would come back 304 (the tag of this very answer) and the line below would never be drawn.
      if (cursor) {
        askAgain = true;
        return pollDiscovery();
      }
    }
    followedProject = d.scan.project || slug || "";
    const target = $("d-target");
    target.hidden = false;
    target.textContent = "";
    linkify(
      target,
      d.scan.status === 1
        ? `Discovering ${d.scan.target} now`
        : d.scan.status === -1
          ? `Waiting to discover ${d.scan.target}${d.scan.queue_position != null ? ` (${d.scan.queue_position} ahead)` : ""}`
          : `Last discovery: ${d.scan.target} (${STATUS[d.scan.status] || ""})`,
      followedProject,
      { kinds: ["host"] },
    );
    if (followedProject) { // the scan's own page, where the badge used to lead
      const scan = document.createElement("a");
      scan.href = `/cve/${encodeURIComponent(followedProject)}/scans/${d.scan.id}/`;
      scan.textContent = "View the scan";
      scan.title = d.scan.error || "";
      target.append(" · ", scan);
    }
    drawCounts(d.counts);
    const list = $("d-ticker");
    keepPlace(list, () =>
      d.events.forEach((e) => {
        lastEvent = Math.max(lastEvent, e.id);
        if (list.querySelector(`[data-id="${e.id}"]`)) return; // a slow answer can repeat what an earlier one already drew
        list.prepend(tickerLine(e));
      }),
    );
    while (list.children.length > tickerMax) list.lastChild.remove();
  } catch (_) {
    setOnline(false);
  }
}

// Adding targets is the shared dialog (addtargets.js); when it starts a scan, follow it right away.
document.addEventListener("cve:targets-added", (e) => {
  if (e.detail.scan_ids && e.detail.scan_ids.length) {
    followScan = String(e.detail.scan_ids[0]);
    pollDiscovery();
  }
});

// --- AI activity --------------------------------------------------------------------
const KIND = {
  feed: "read feed",
  inventory: "inventory",
  target: "target",
  confirm: "reasoning",
  write_check: "writing",
  run_check: "running",
  validate: "validate",
  discovery: "discover",
  scan: "scan",
  hygiene: "hygiene",
  changes: "changes",
  saved_search: "saved search",
};
let lastActivity = 0;
let activityNow = ""; // the server's clock at the last answer, to ask which lines were repeated since
const running = new Map();
let activityPollActive = false;

function agentLine(a) {
  const li = el("li", `a-${a.status}`, null, { "data-id": a.id, "data-msg": `${a.kind}|${a.message}` });
  li.append(
    el("span", `kind k-${a.kind}`, KIND[a.kind] || a.kind),
    linkify(el("span", "a-msg"), a.message, a.project || slug),
    el("time", "a-time", ago(a.created), { datetime: a.created, title: clock(a.created) }),
  );
  if (a.repeat > 1) li.querySelector(".a-msg").append(el("span", "a-repeat", ` ×${a.repeat}`));
  if (a.status === "running")
    li.append(el("span", "spin", "", { role: "img", "aria-label": "in progress" }));
  return li;
}

// keep the relative times honest between polls
setInterval(() => {
  document.querySelectorAll("#agent time[datetime]").forEach((t) => {
    t.textContent = ago(t.getAttribute("datetime"));
  });
  renderAiBadge(); // "working" turns to "idle" once the newest line is old enough
}, 10000);

async function pollAgent() {
  if (activityPollActive) return;
  activityPollActive = true;
  try {
    const ids = [...running.keys()].join(",");
    const d = await get(
      `/cve/api/activity?after=${lastActivity}&running=${ids}&since=${encodeURIComponent(activityNow)}${projParam ? "&" + projParam : ""}`,
    );
    setOnline(true);
    aiOnline = true;
    if (d === null) return; // 304: the same lines, the same cursor
    activityNow = d.now || activityNow;
    [...d.items, ...d.settled, ...(d.bumped || [])].forEach((a) => noteAiTime(a.finished || a.created));
    const list = $("agent");
    const note = $("agent-backlog");
    if (note) {
      note.hidden = !d.backlog;
      note.textContent = d.backlog ? d.backlog.message : "";
    }
    keepPlace(list, () => {
    d.settled.forEach((a) => {
      const old = running.get(a.id);
      if (old) {
        const fresh = agentLine(a);
        old.replaceWith(fresh);
        running.delete(a.id);
      }
    });
    (d.bumped || []).forEach((a) => {
      const old = list.querySelector(`[data-id="${a.id}"]`);
      if (!old) return;
      const fresh = agentLine(a);
      old.remove();
      list.prepend(fresh); // reported again just now: back to the top with its ×N
    });
    d.items.forEach((a) => {
      lastActivity = Math.max(lastActivity, a.id);
      if (list.querySelector(`[data-id="${a.id}"]`)) return; // same cursor in two overlapping requests: show it once
      const above = list.firstElementChild;
      if (above && a.status !== "running" && above.dataset.msg === `${a.kind}|${a.message}`) return; // the same line twice in a row
      const li = agentLine(a);
      list.prepend(li);
      if (a.status === "running") running.set(a.id, li);
    });
    });
    while (list.children.length > agentMax) {
      const old = list.lastChild;
      running.delete(Number(old.dataset.id));
      old.remove(); // older history remains available on the full Activity page
    }
    $("agent-empty").style.display = list.children.length ? "none" : "";
  } catch (_) {
    setOnline(false);
    aiOnline = false;
  } finally {
    activityPollActive = false;
    renderAiBadge();
  }
}

// --- CVE feed -----------------------------------------------------------------------
const feed = $("feed");
let newest = 0;
let tierFilter = "";
function applyFilter() {
  let visible = 0;
  feed.querySelectorAll("li").forEach((li) => {
    li.hidden = Boolean(tierFilter) && li.dataset.tier !== tierFilter;
    if (!li.hidden) visible += 1;
  });
  $("feed-filter").textContent = tierFilter ? `${tierFilter} only` : "All temperatures";
  const empty = $("feed-empty");
  empty.style.display = visible ? "none" : "";
  empty.textContent = tierFilter
    ? `No ${tierFilter} CVEs in the feed yet.`
    : "Waiting for CVEs. They arrive as cve.now publishes them.";
  document.querySelectorAll(".temp").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.tier === tierFilter)));
}
document.querySelectorAll(".temp").forEach((b) =>
  b.addEventListener("click", () => {
    tierFilter = tierFilter === b.dataset.tier ? "" : b.dataset.tier;
    applyFilter();
    if (tierFilter) feed.closest(".feed-card").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }),
);
function cveRow(c) {
  const li = el("li", "", null, { "data-tier": c.tier, "data-id": c.id });
  li.append(
    el("span", `tier ${c.tier}`, c.tier),
    c.matches
      ? Object.assign(el("a", "cve-id", c.cve_id, { href: cveHref(slug || "_all", c.cve_id) }), { title: "The hosts this CVE matches" })
      : el("span", "cve-id", c.cve_id),
    el("span", "cve-title", c.title || "No description yet"),
  );
  const meta = el("div", "meta");
  if (c.cvss != null) meta.append(el("span", "", `CVSS ${c.cvss}`));
  if (c.kev) meta.append(el("span", "", "Known exploited"));
  if (c.exploit_db) meta.append(el("span", "", "Exploit-DB"));
  if (c.matches)
    meta.append(
      Object.assign(el("a", "hit", `${c.matches} host match${c.matches > 1 ? "es" : ""}`, { href: cveHref(slug || "_all", c.cve_id) }), { title: "The hosts this CVE matches" }),
    );
  li.append(meta);
  return li;
}
async function pollFeed() {
  try {
    const d = await get(`/cve/api/feed${newest ? `?after=${newest}` : ""}`);

    const first = !newest;
    const ordered = first ? d.items : d.items.slice().reverse();
    ordered.forEach((c) => {
      newest = Math.max(newest, c.id);
      if (feed.querySelector(`[data-id="${c.id}"]`)) return;
      const li = cveRow(c);
      if (first) feed.append(li);
      else feed.prepend(li);
    });
    applyFilter();
  } catch (_) {
    /* next tick */
  }
}

// Each poller re-arms itself when its request finishes (static/cve/poll.js), instead of firing from setInterval: when the server is busy
// with scans several requests were in flight with the same cursor, and each one drew the same lines again. A hidden tab does not
// poll (visibilitychange starts the loop again), every wait is jittered, and it grows while requests keep failing.
const poll = (fn, ms) => every(fn, ms, { pace });
poll(pollStats, 6000);
poll(pollGraph, 10000);
poll(pollDiscovery, 2500);
poll(pollAgent, 2000);
poll(pollFeed, 6000);

// --- changes since you last looked ---------------------------------------------------------------
// A one-line strip above the instrument panel: how many inventory changes arrived since this browser last had the Overview
// open, with a link to the Changes page narrowed to that moment. The baseline is per browser and moves forward when you leave.
(async () => {
  if (!slug) return;
  const baseline = sinceLastVisit("live", slug);
  if (!baseline) return;
  try {
    const r = await get(`/api/v1/projects/${encodeURIComponent(slug)}/changes?since=${encodeURIComponent(baseline)}&page_size=1`);
    if (!r.count) return;
    const strip = document.getElementById("since-strip");
    strip.href = `/cve/${encodeURIComponent(slug)}/changes/?since=${encodeURIComponent(baseline)}`;
    strip.textContent = "";
    strip.append(el("b", "", `${r.count} change${r.count === 1 ? "" : "s"}`), el("span", "", `since you last looked, ${ago(baseline)}`), el("em", "", "See what changed"));
    strip.hidden = false;
  } catch (_) {
    /* the strip is a convenience: stay hidden when the answer does not come */
  }
})();

// --- trends ---------------------------------------------------------------------------------------
// One chart under the counters (new findings per day and inventory changes per day, 90 days) and a small trend line in the CVE matches and
// scanner findings counters. The server counts them, exactly, with one grouped query per series (GET .../activity-days, cached like the counters),
// so every number is the real count of the window and the answer is a few kilobytes however large the project is. Nothing is asked for until the
// Trends section is about to be seen: a dashboard that is read at the top never pays for it.
const loadTrends = async () => {
  if (!slug) return;
  const base = `/api/v1/projects/${encodeURIComponent(slug)}`;
  try {
    const data = await get(`${base}/activity-days?days=90&tz=${encodeURIComponent(displayZone())}`);
    const found = data.findings;
    const moved = data.changes;
    const section = $("trends");
    if (!found.total && !moved.total) return;
    const lists = `/cve/${encodeURIComponent(slug)}`;
    section.append(
      activityMatrix({
        title: "Activity",
        first: data.first,
        last: data.last,
        rows: [
          {
            key: "findings", label: "New findings", unit: "findings", tiered: true, days: found.days,
            explain: "Findings first seen in the last 90 days, all severities and statuses: CVE matches, scanner findings and configuration checks. The Findings page (Everything) lists them with older ones.",
            href: `${lists}/vulns/?status=all`,
          },
          {
            key: "changes", label: "Inventory changes", unit: "changes", days: moved.days,
            explain: "Inventory changes (new or retired hosts, ports, versions, certificates) detected in the last 90 days. The Changes page lists exactly these.",
            href: `${lists}/changes/?since=${encodeURIComponent(data.since)}`,
          },
        ],
      }),
    );
    section.hidden = false;
    const spark = (anchorId, type, label) => {
      const a = $(anchorId);
      if (!a) return;
      const byDay = new Map(found.days.map((d) => [d.date, d[type] || 0]));
      const end = new Date(`${data.last}T00:00:00`);
      const values = [];
      for (let i = 13; i >= 0; i -= 1) {
        const d = new Date(end.getFullYear(), end.getMonth(), end.getDate() - i);
        const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
        values.push(byDay.get(key) || 0);
      }
      if (!values.some((v) => v)) return;
      a.append(sparkline(values), el("span", "sr", `${label}: ${values.reduce((n, v) => n + v, 0)} new in the last 14 days`));
    };
    spark("n-matches", "cve", "CVE matches");
    spark("n-findings", "scanner", "Scanner findings");
  } catch (_) {
    /* trends are extra: leave the section hidden when the data does not come */
  }
};
(() => {
  const section = $("trends");
  if (!slug || !section) return;
  if (!("IntersectionObserver" in window)) {
    loadTrends();
    return;
  }
  // the section is hidden until it has data, so a one-pixel marker after it stands in for "the end of the page is near"
  const marker = el("div", "trends-marker", null, { "aria-hidden": "true", style: "height:1px;grid-column:1/-1" });
  section.after(marker);
  const watch = new IntersectionObserver((entries) => {
    if (!entries.some((e) => e.isIntersecting)) return;
    watch.disconnect();
    marker.remove();
    loadTrends();
  }, { rootMargin: "400px 0px" });
  watch.observe(marker);
})();

// --- scanning now ---------------------------------------------------------------------------------
// What is being worked on right now, so it can be told apart on the graph: the domains and hosts of the running scans (the server's
// graph-live view) plus the addresses and names the running AI-activity lines mention ("Background full port scan of 198.51.100.34").
// They pulse on the graph and are listed as chips above it; a chip pans and zooms the graph to its node.
const SCAN_TOKEN = /\b(?:\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9-]+(?:\.[a-z0-9-]+)+)\b/gi;
const MAX_CHIPS = 6;
let lastLive = null; // the last graph-live answer: a 304 means it still holds, and the chips still follow the running AI-activity lines
async function pollScanning() {
  try {
    lastLive = (await get(`/cve/api/graph-live${projParam ? "?" + projParam : ""}`)) || lastLive;
    const live = lastLive;
    if (!live) return;
    const labels = new Set();
    running.forEach((li) => (String(li.dataset.msg || "").split("|").slice(1).join("|").match(SCAN_TOKEN) || []).forEach((t) => labels.add(t.toLowerCase())));
    graph.setActive(live.domains, live.hosts, [...labels]);
    const box = $("d-scanning");
    const targets = new Map(); // name -> stage
    live.scans.forEach((s) => targets.set(s.domain.toLowerCase(), s.stage || ""));
    labels.forEach((l) => { if (!targets.has(l) && graph.hasLabel(l)) targets.set(l, ""); });
    box.textContent = "";
    if (!targets.size) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    box.append(el("span", "eyebrow", "Scanning now"));
    [...targets].slice(0, MAX_CHIPS).forEach(([name, stage]) => {
      const chip = el("button", "scan-chip", name, { type: "button", title: `Show ${name} on the graph` });
      if (stage) chip.append(el("small", "", stage));
      chip.addEventListener("click", () => graph.locate(name));
      box.append(chip);
    });
    if (targets.size > MAX_CHIPS) box.append(el("span", "note", `+${targets.size - MAX_CHIPS} more`));
  } catch (_) {
    /* the next poll tries again */
  }
}
poll(pollScanning, 3000);

// The "Group CVEs" toggle: fold each host's CVEs into its bubble (default), or draw every CVE as its own dot.
{
  const toggle = $("d-pods");
  if (toggle)
    toggle.addEventListener("click", () => {
      const on = toggle.getAttribute("aria-pressed") !== "true";
      toggle.setAttribute("aria-pressed", String(on));
      graph.setPods(on);
    });
}

// --- PDF report ----------------------------------------------------------------------------------
// A report is about one project, so the button is offered once a project is selected (not in the combined All projects view).
if (slug && slug !== "_all") {
  const head = document.querySelector(".page-head");
  if (head) head.append(reportButton({ slug }));
}
