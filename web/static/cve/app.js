// CVEngine project pages: targets, scans, hosts, vulnerabilities, CVE matches (the last two as list plus detail, like hosts).
// Plain ES module over the REST API (/api/v1). DOM is built with textContent only.
import { apiErrorText, readableMessage } from "/staticfiles/cve/api-error.js";
import { areaChart, displayZone, heatmap } from "/staticfiles/cve/charts.js";
import { renderKeepingState } from "/staticfiles/cve/keep-state.js";
import { readParam, savedViews, writeParams } from "/staticfiles/cve/views.js";
import { savedSearches } from "/staticfiles/cve/saved-searches.js";
import { createBulk, undoNotice } from "/staticfiles/cve/bulk.js";
import { collectAll, exportButton, stamp } from "/staticfiles/cve/csv.js";
import { attachRowMenu } from "/staticfiles/cve/rowmenu.js";
import { fold, glance } from "/staticfiles/cve/finding-glance.js";
import { fmtDateTime, fmtDay, fmtTime, zoneLabel } from "/staticfiles/cve/prefs.js";
import { isNewSince, newTag, newToggle, sinceLastVisit } from "/staticfiles/cve/seen.js";
import { serviceCount, unprovenLine } from "/staticfiles/cve/ports-logic.js";
import { featureLine } from "/staticfiles/cve/service-features-logic.js";
import { measureLine, productLine, recordLines, serviceName } from "/staticfiles/cve/service-record-logic.js";
import { tldrcveConditions, tldrcveCredit, tldrcveFixed, tldrcveRows, tldrcveSummary } from "/staticfiles/cve/tldrcve-logic.js";
import {
  ask,
  button as uiButton,
  copyButton,
  copyText,
  dialog,
  disclosure,
  emptyState,
  field,
  text as uiText,
  watchWide,
  waiting,
  whatIs,
} from "/staticfiles/cve/ui.js";
import { cveAnchor, hostAnchor, hostHref, ipAnchor, linkify, needsValidation, pageAnchor, pageUrl } from "/staticfiles/cve/links.js";
import { inventoryBadge, openInventoryDialog, renderHostInventory } from "/staticfiles/cve/inventory.js";
import { loadSignIns, signInButton } from "/staticfiles/cve/authcheck.js";
import { reportButton } from "/staticfiles/cve/report-export.js";
import { hostExportButton } from "/staticfiles/cve/host-export.js";
import { hostReviewCard } from "/staticfiles/cve/host-review-card.js";
import { STORED, canDiscover, defaultChoice, discoverBody, discoverHint, discoverOptions, modeAfter, modeText, startedText } from "/staticfiles/cve/discover-mode-logic.js";
import { suppliersPage } from "/staticfiles/cve/suppliers.js";
import { situationsPage } from "/staticfiles/cve/situations.js";
import { secretsPage } from "/staticfiles/cve/secrets.js";
import { cryptoPage } from "/staticfiles/cve/crypto.js";
import { sourcesPage, targetsTabs } from "/staticfiles/cve/sources.js";
import { targetsTab } from "/staticfiles/cve/sources-logic.js";
import { scoreList } from "/staticfiles/cve/score-detail.js";
import { openSecret } from "/staticfiles/cve/secret-panel.js";
import * as FG from "/staticfiles/cve/finding-groups-logic.js";
import * as VG from "/staticfiles/cve/version-groups-logic.js";
import { versionGroupsCard } from "/staticfiles/cve/version-groups.js";
import * as CL from "/staticfiles/cve/closure-logic.js";
import { changeDetail, authLabel, pathOf } from "/staticfiles/cve/change-text.js";
import * as RT from "/staticfiles/cve/retest-logic.js";
import { notesList, notesSummary } from "/staticfiles/cve/notes-logic.js";
import { askClosureNote } from "/staticfiles/cve/closure-note.js";
import { explainCard, validatePlanCard } from "/staticfiles/cve/match-explain.js";
import { closeMatches } from "/staticfiles/cve/match-close.js";
import * as MC from "/staticfiles/cve/match-close-logic.js";
import { OS_LABEL, confirmBox } from "/staticfiles/cve/confirm-guide.js";
import { checkStateText } from "/staticfiles/cve/confirm-guide-logic.js";
import * as LM from "/staticfiles/cve/loadmore-logic.js";

const root = document.getElementById("section");
const { slug, kind } = root.dataset;
const csrf = root.querySelector("[name=csrfmiddlewaretoken]").value;
const base = `/api/v1/projects/${encodeURIComponent(slug)}`;
// "_all" is the read-only combined view over every project the caller may see. Each of its rows names its own project, and every
// link, detail request and screenshot goes to that project, never to "_all". Anything that changes data stays per project.
const ALL = slug === "_all";
const projectOf = (row) => (ALL ? (row && row.project) || null : slug);
const baseOf = (project) => `/api/v1/projects/${encodeURIComponent(project)}`;
const scanHref = (project, id) => `/cve/${encodeURIComponent(project)}/scans/${id}/`;
// a finished run that looked at no host (cveFeed.nothing_due): its note says why, and it never reads as an ordinary finished scan
const idleWord = (run) => (run.nothing_due ? "nothing was due" : "nothing was scanned");
const SCAN_STATUS = {
  "-1": "queued",
  0: "failed",
  1: "running",
  2: "success",
  3: "aborted",
};
const REFRESH_MS = 5000;
const LIVE_MS = 8000;

const fullScanAgo = (iso) => {
  if (!iso) return "never";
  const mins = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 60000));
  if (mins < 60) return `${mins} min ago`;
  return mins < 2880 ? `${Math.round(mins / 60)} h ago` : `${Math.round(mins / 1440)} days ago`;
};

const el = (tag, cls, text, attrs = {}) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, v));
  return n;
};
const badge = (text, cls = "") => el("span", `badge ${cls}`.trim(), text);
// a host inside a network its project declared internal: only a Sentinel deployed there ever scans it, never this server
const internalBadge = (network) => {
  const b = badge("Internal", "internal");
  b.title = network ? `Inside ${network}: scanned only by a Sentinel in that network` : "Scanned only by a Sentinel inside the network";
  return b;
};
// a network printer (its fingerprint showed one): scanned gently, never on its print ports (cveFeed.internal_scan's gentle profile). The host page
// shows the full sentence; a row of the Hosts list has room for one word, so it shows "Printer" and keeps the sentence in the tooltip.
const PRINTER_LABEL = "Printer: scanned gently";
const printerBadge = (evidence, short = false) => {
  const b = badge(short ? "Printer" : PRINTER_LABEL, "internal");
  const why = `A printer (${evidence}): only read-only web checks run on it; no TLS audit, UDP sweep, targeted pass or OpenVAS, and nothing is ever sent to its print ports`;
  b.title = short ? `${PRINTER_LABEL}. ${why}` : why;
  return b;
};
// a CVE listed as exploited in the wild, shown on its row whatever the heat: under the KEV heat policy a KEV match is fire only when its
// version is proven on the host (otherwise smoke until a check proves it), and KEV must still be visible at a glance
const kevBadge = (heatCapped) => {
  const b = badge("Known exploited", "critical");
  b.title = heatCapped
    ? "Listed as exploited in the wild. Known exploited; version not proven on this host, so it shows smoke until a check proves it; it is validated first."
    : "Listed as exploited in the wild";
  return b;
};
// why a CVE finding has its heat, from the server (threat.heat_reason): "on the KEV; version not proven", "not on the KEV and no known
// exploit", "on the KEV; version proven: template hit". Text only (el() sets textContent).
const heatWhy = (reason) => (reason ? el("span", "note heat-why", reason, { title: `Why this heat: ${reason}` }) : null);
// where a CVE match stands (cveFeed.proof): Proven, Ruled out, or Might be affected with the one missing fact in the tooltip
const proofBadge = (p) => {
  if (!p) return null;
  const b = badge(p.label, p.state === "proven" ? "fire" : p.state === "ruled_out" ? "success" : "");
  b.title = p.fact ? `Missing: ${p.fact.text}` : p.summary;
  return b;
};
const heatBadge = (heat, reason) => {
  const b = badge(heat, heat);
  if (reason) b.title = `Why ${heat}: ${reason}`;
  return b;
};
// a hostname printed anywhere (except the host page itself) links to that host's page
const hostUrl = hostHref;
// ``text``: the row's ``host_label`` (an internal host is written ``name (address)``); the link and every filter keep the address itself
const hostLink = (name, project = slug, text = name) => (name && project ? hostAnchor(project, name, text) : name ? el("span", "", text || name) : el("span", "", "-"));
// What a person calls a host or target, and the note they wrote, shown beside its address and never in place of it. Both are typed text: they only
// ever become text nodes (el() sets textContent), the note is a tooltip and a clipped line.
const aliasTag = (row) => (row && row.alias ? el("span", "alias-tag", row.alias, { title: [row.alias, row.note].filter(Boolean).join("\n") }) : null);
const named = (link, row) => {
  const box = el("span", "named");
  box.append(link);
  const tag = aliasTag(row);
  if (tag) box.append(" ", tag);
  if (row && row.note) box.append(el("span", "note alias-note", row.note, { title: row.note }));
  return box;
};
// the two fields, bounded like the server bounds them (60 characters on one line, 1000 for the note); the host page and the target dialog share them
const aliasInput = (value) => uiText(value || "", { maxlength: "60", placeholder: "A short name, e.g. Lab printer" });
const noteInput = (value) => Object.assign(el("textarea", "alias-note-box", null, { rows: "3", maxlength: "1000", placeholder: "Anything worth remembering" }), { value: value || "" });
// a CVE id printed anywhere links to its match on that host; without a match id, to the matches that name it
const cveLink = (project, cveId, matchId, host) => (project ? cveAnchor(project, cveId, matchId, host) : el("span", "", cveId));
// "CVE CVE-2026-1" in a host's search reasons links to that CVE's match on the host; the host and IP are this row itself
const matchedWhy = (text, project, host) => {
  const m = /^CVE (CVE-\d{4}-\d{4,})$/i.exec(text);
  if (!m || !project) return document.createTextNode(text);
  const n = el("span");
  n.append("CVE ", cveAnchor(project, m[1].toUpperCase(), null, host));
  return n;
};
// a link to the record its own row selects: it keeps its address, but a plain click only selects the row
const selfLink = (a) => {
  a.classList.add("self-link");
  return a;
};
const rowIp = (project, address) => {
  const n = el("span", "note");
  n.append(selfLink(ipAnchor(project, address)));
  return n;
};
// nodes separated by commas
const joinNodes = (nodes) => {
  const box = el("span");
  nodes.forEach((n, i) => box.append(...(i ? [", ", n] : [n])));
  return box;
};
// one line of a list row made of nodes and text
const rowLine = (...parts) => {
  const n = el("span", "note host-why");
  n.append(...parts);
  return n;
};
// the project a row belongs to, as a small chip (all-projects view only; null elsewhere, which append() skips via filter)
const projChip = (row) => {
  if (!ALL || !row) return null;
  if (!row.project) return el("span", "proj-chip sys", "System", { title: "System-wide: not tied to one project" });
  return el("span", "proj-chip", row.project_name || row.project, { title: `Project ${row.project}` });
};
// all-projects view: a Project column after the first one; one project: the columns as they are
const projColumn = { label: "Project", render: (r) => projChip(r) || "-" };
const withProject = (columns, at = 1) => (ALL ? [...columns.slice(0, at), projColumn, ...columns.slice(at)] : columns);
// a trailing actions column (stop, delete ...) has no place in the read-only all-projects view
const readOnlyColumns = (columns) => (ALL ? columns.slice(0, -1) : columns);
// where an item's actions live: its own project's page
const openInProject = (row, section, hash = "") => {
  const box = el("p", "note ro-note");
  const project = projectOf(row);
  if (!project) return box;
  box.append(
    document.createTextNode("Read-only here. "),
    el("a", "", `Open in ${row.project_name || project} to make changes`, { href: `/cve/${encodeURIComponent(project)}/${section}/${hash}` }),
  );
  return box;
};

async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-CSRFToken": csrf },
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = {};
  try {
    data = await res.json();
  } catch (_) {
    /* empty body */
  }
  if (!res.ok) {
    const err = new Error(apiErrorText(data, res.status));
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

function toast(message, isError = false) {
  // an error never shows a bare code ("updates_managed") or nothing at all: the plain sentence stands in
  if (isError) message = readableMessage(message instanceof Error ? message.message : message);
  const t = el("div", `toast${isError ? " err" : ""}`, message, {
    role: "status",
  });
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 3500);
}

const query = (obj) => {
  const p = new URLSearchParams();
  Object.entries(obj).forEach(([k, v]) => {
    if (v !== "" && v != null) p.set(k, v);
  });
  return p.toString();
};

// --- generic paginated list -------------------------------------------------
// What a list shows while its first page loads: the shape of the thing that is coming, not a spinner. "rows" is the
// two-line host and finding row; "table" is a header-less run of table lines.
function loadingSkeleton(shape) {
  const bar = (w) => {
    const b = el("span", "sk-bar");
    b.style.width = w;
    return b;
  };
  const out = [el("span", "sr", "Loading", { role: "status" })];
  if (shape === "rows") {
    ["68%", "54%", "72%", "60%", "66%", "48%"].forEach((w) => {
      const row = el("div", "sk-row", null, { "aria-hidden": "true" });
      row.append(bar(w), bar("38%"));
      out.push(row);
    });
  } else {
    ["92%", "84%", "88%", "78%", "90%"].forEach((w) => {
      const line = el("div", "sk-line", null, { "aria-hidden": "true" });
      line.append(bar("6%"), bar(w));
      out.push(line);
    });
  }
  return out;
}

// A list that could not load says so, says why in the server's words, and offers the same request again.
function loadError(err, retry, inline = false) {
  const box = el("div", `load-error${inline ? " inline" : ""}`, null, { role: "alert" });
  box.append(el("b", "", inline ? "Could not load more" : "Could not load this list"), el("span", "note", err.message || "The request failed."));
  const again = el("button", "btn ghost sm", "Try again", { type: "button" });
  again.onclick = retry;
  box.append(again);
  return box;
}

function createList({
  mount,
  path,
  params = () => ({}),
  render,
  empty,
  autoRefresh,
  onLoaded,
  skeleton = "table",
  onReset,
  prepare, // async (items) before the rows are drawn: what they need to know first (a project's SLA)
  pageSize = 30, // a number, or a function for a list that asks for more at a time when a filter narrows it
  noun = "item", // for the "Loaded 30 more items, 90 of 217 shown" message
  plural = "items",
}) {
  let page = 1;
  let timer = null;
  let resume = null; // the visibilitychange listener a paused auto-refresh waits on
  let lastCount = null;
  let lastSize = typeof pageSize === "function" ? pageSize() : pageSize;
  let failures = 0; // background refreshes in a row that failed: each one doubles the wait for the next
  let seq = 0; // the newest request: an answer to an older one (an earlier filter, a slower response) is dropped
  const body = el("div");
  const more = el("div", "more-row");
  // the polite live region: what a press of "Load more" added
  const say = el("p", "sr", "", { role: "status", "aria-live": "polite", "aria-atomic": "true" });
  mount.append(body, more, say);
  let moreBtn = null; // the button under the rows: the same element from page to page, so a reader's place and focus stay on it
  const announce = (text) => {
    say.textContent = "";
    setTimeout(() => (say.textContent = text), 30); // a changed node is what a screen reader reads out
  };
  function ensureBtn() {
    if (moreBtn && moreBtn.isConnected) return;
    more.textContent = "";
    moreBtn = el("button", "btn ghost", "", { type: "button" });
    moreBtn.onclick = () => {
      const focused = document.activeElement === moreBtn;
      page += 1;
      busyMore();
      load(false, false, focused);
    };
    more.append(moreBtn);
  }
  // the button while a page is on its way: disabled, aria-busy, saying how many are coming
  function busyMore() {
    const size = typeof pageSize === "function" ? pageSize() : pageSize;
    const total = lastCount == null ? 0 : lastCount;
    const view = LM.moreView({ phase: "busy", total, page: Math.max(1, page - 1), size: lastSize || size });
    ensureBtn();
    moreBtn.disabled = true;
    moreBtn.setAttribute("aria-busy", "true");
    moreBtn.textContent = view.kind === "button" ? view.label : LM.busyLabel(size);
  }
  // after a page arrived: the button says how many are left, or "All N shown" takes its place
  function paintMore(data, added, hadFocus) {
    const view = LM.moreView({ total: data.count, page: data.page, size: data.page_size });
    if (view.kind !== "button") {
      more.textContent = "";
      moreBtn = null;
      if (view.kind === "done") {
        const done = el("p", "note more-done", view.label, { tabindex: "-1" });
        more.append(done);
        if (hadFocus) done.focus({ preventScroll: true });
      }
    } else {
      ensureBtn();
      moreBtn.disabled = false;
      moreBtn.removeAttribute("aria-busy");
      moreBtn.textContent = view.label;
      if (hadFocus) moreBtn.focus({ preventScroll: true });
    }
    if (added) announce(LM.loadedMessage(added, LM.shownCount(data.count, data.page, data.page_size), data.count, noun, plural));
  }

  // The auto-refresh of a list that is waiting on something (a running scan): quiet, only while the tab is visible and the reader has
  // not asked for more rows, and backing off after a failure. A hidden tab resumes on visibilitychange.
  let refreshing = false;
  function disarm() {
    clearTimeout(timer);
    if (resume) document.removeEventListener("visibilitychange", resume);
    resume = null;
  }
  function arm(ms) {
    disarm();
    timer = setTimeout(() => {
      if (!body.isConnected) return;
      if (page > 1) return arm(REFRESH_MS);
      if (!document.hidden) return load(true, true);
      resume = () => {
        if (document.hidden) return;
        disarm();
        load(true, true);
      };
      document.addEventListener("visibilitychange", resume);
    }, ms);
  }

  // quiet: a refresh the reader did not ask for. The rows are swapped when the answer arrives, with no skeleton in between.
  async function load(reset, quiet = false, hadFocus = false) {
    const mine = ++seq;
    if (reset) page = 1;
    if (reset && !quiet) {
      if (onReset) onReset();
      body.textContent = "";
      body.setAttribute("aria-busy", "true");
      body.append(...loadingSkeleton(skeleton));
    }
    if (reset) {
      more.textContent = "";
      moreBtn = null;
    } else if (!moreBtn || !moreBtn.isConnected) busyMore(); // a retry, or the gallery asking for more: the same busy button
    try {
      const size = typeof pageSize === "function" ? pageSize() : pageSize;
      const data = await api("GET", `${path}?${query({ ...params(), page, page_size: size })}`);
      if (mine !== seq) return;
      const items = data.results || [];
      if (prepare) {
        await prepare(items);
        if (mine !== seq) return;
      }
      lastCount = data.count;
      lastSize = data.page_size || size;
      failures = 0;
      body.removeAttribute("aria-busy");
      if (reset && quiet) {
        // A refresh nobody asked for: the rows are drawn aside and handed to renderKeepingState, so a row the reader opened, a list they scrolled, a field
        // they typed in or a menu they have open is still there after it (static/cve/keep-state.js). The render function closes over the table it drew (a later
        // "Load more" appends to it), so these blocks are always replaced, never kept.
        const aside = el("div");
        if (!items.length) aside.append(emptyNode(empty, data));
        else render(aside, items, true, true);
        aside.childNodes.forEach((n) => n.setAttribute && n.setAttribute("data-keep-fresh", ""));
        renderKeepingState(body, () => Array.from(aside.childNodes));
      } else {
        if (reset) body.textContent = "";
        if (reset && !items.length) body.append(emptyNode(empty, data));
        else render(body, items, reset);
      }
      if (onLoaded) onLoaded(data, reset, quiet);
      paintMore(data, reset ? 0 : items.length, hadFocus);
      disarm();
      refreshing = Boolean(autoRefresh && autoRefresh(items));
      if (refreshing) arm(REFRESH_MS);
    } catch (err) {
      if (mine !== seq) return;
      if (quiet) {
        // a failed background refresh keeps what is on screen and tries again later, further apart each time
        failures += 1;
        if (refreshing) arm(REFRESH_MS * 2 ** Math.min(failures, 4));
        return;
      }
      body.removeAttribute("aria-busy");
      if (!reset) {
        // a failed "Load more" keeps the rows already shown and offers the same page again
        page = Math.max(1, page - 1);
        more.textContent = "";
        moreBtn = null;
        more.append(loadError(err, () => { page += 1; load(false, false, true); }, true));
        return;
      }
      if (onReset) onReset();
      body.textContent = "";
      body.append(loadError(err, () => load(true)));
    }
  }
  const live = {
    alive: () => body.isConnected,
    atTop: () => page === 1, // someone who pressed "Load more" keeps their place
    count: () => lastCount,
    peek: async () => (await api("GET", `${path}?${query({ ...params(), page: 1, page_size: 0 })}`)).count, // the count alone: no rows, no facets
    reload: () => load(true, true),
  };
  return {
    reload: () => load(true),
    // the next page of rows, for a view that shows the same rows another way (the host gallery)
    more: () => {
      page += 1;
      busyMore();
      return load(false);
    },
    left: () => (lastCount == null ? 0 : Math.max(0, lastCount - page * lastSize)),
    start: () => {
      liveLists.add(live);
      return load(true);
    },
  };
}

// --- live numbers -------------------------------------------------------------------------------
// The headline numbers are read again every few seconds (/cve/api/stats, one cheap request). The filter chips and each list's own
// count cost a full list query apiece, so they are read when a headline number moved and otherwise only on every SLOW_EVERY-th tick.
// When a headline number moves, or a filter chip's count does, or a list's own count does, the list reloads quietly. Nothing here
// polls while the tab is hidden.
const liveLists = new Set();
const livePickers = new Set();
const liveCustom = new Set();
const LIVE_KEYS = ["targets", "hosts", "hosts_live", "exposed_hosts", "matches", "scanner_findings", "scans_running", "scans_queued",
  "certs_expiring", "certs_total", "hygiene_open"];
let liveSig = null;
let liveBusy = false;
let liveTicks = 0;
const SLOW_EVERY = 4;
async function liveTick() {
  if (document.hidden || liveBusy) return;
  liveBusy = true;
  try {
    const s = await api("GET", `/cve/api/stats?project=${encodeURIComponent(slug)}`);
    const sig = LIVE_KEYS.map((k) => s[k]).join(",");
    const statsMoved = liveSig !== null && sig !== liveSig;
    let moved = statsMoved;
    liveSig = sig;
    liveTicks += 1;
    const slow = liveTicks % SLOW_EVERY === 0;
    for (const p of [...livePickers]) {
      if (!p.node.isConnected) livePickers.delete(p);
      else if ((statsMoved || slow) && (await p.refresh())) moved = true;
    }
    for (const c of [...liveCustom]) {
      if (!c.alive()) liveCustom.delete(c);
      else await c.run();
    }
    for (const l of [...liveLists]) {
      if (!l.alive()) liveLists.delete(l);
      else if (l.atTop() && (moved || (slow && (await l.peek()) !== l.count()))) await l.reload();
    }
  } catch (_) {
    /* the next tick tries again */
  } finally {
    liveBusy = false;
  }
}
setInterval(liveTick, LIVE_MS);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) liveTick();
});

function table(columns, heatOf) {
  let tbody = null;
  return (mount, items, reset) => {
    if (reset || !tbody) {
      const t = el("table", "table");
      const head = el("tr");
      columns.forEach((c) => {
        const th = el("th", "", c.head ? null : c.label);
        if (c.head) th.append(c.head());
        head.append(th);
      });
      const thead = el("thead");
      thead.append(head);
      t.append(thead);
      tbody = el("tbody");
      t.append(tbody);
      const wrap = el("div", "table-wrap");
      wrap.append(t);
      mount.append(wrap);
    }
    items.forEach((item) => {
      const tr = el("tr");
      const heat = heatOf && heatOf(item);
      if (heat) tr.dataset.heat = heat;
      columns.forEach((c) => {
        const td = el("td", c.cls || "", null, { "data-label": c.label });
        const out = c.render(item);
        if (out instanceof Node) td.append(out);
        else td.textContent = out == null ? "" : out;
        tr.append(td);
      });
      tbody.append(tr);
    });
  };
}

const duration = (from, to) => {
  const ms = (to ? new Date(to) : new Date()) - new Date(from);
  if (!Number.isFinite(ms) || ms < 0) return "-";
  const m = Math.floor(ms / 60000);
  if (m < 1) return `${Math.max(1, Math.round(ms / 1000))}s`;
  return m < 60 ? `${m}m` : `${Math.floor(m / 60)}h ${m % 60}m`;
};
// A scan's stages as a pipeline, in the order they were created. A stage's time is its start while it runs and its end once it is done,
// and stages run one after another, so a finished stage took from the end of the one before it (or the scan's start) to its own time.
// Each step shows that length as text and as a bar against the longest, so where the time went reads at a glance; the running stage
// has a live timer and a beam on its connector, a failed one its error. Returns {node, tick}: tick() repaints the live timer.
const STAGE_STATE = { not_finished: "not finished", success: "done", running: "running", queued: "waiting", failed: "failed", aborted: "stopped" };
function stagePipeline(stages, scan) {
  const steps = stages.slice().sort((a, b) => a.id - b.id);
  let prevEnd = scan.started;
  const spans = steps.map((st) => {
    if (st.status === "queued") return { from: null, to: null };
    if (st.status === "running") return { from: st.time, to: null };
    const span = { from: prevEnd, to: st.time };
    prevEnd = st.time;
    return span;
  });
  const lengthOf = ({ from, to }) => (from ? Math.max(0, (to ? new Date(to) : new Date()) - new Date(from)) : 0);
  const longest = Math.max(1, ...spans.map(lengthOf));
  const node = el("div", "pipe-wrap");
  const done = steps.filter((st) => st.status === "success").length;
  const running = steps.filter((st) => st.status === "running").map((st) => st.title || st.name);
  const failed = steps.filter((st) => st.status === "failed").length;
  const missed = steps.filter((st) => st.status === "not_finished").length;
  const total = `${steps.length} stage${steps.length === 1 ? "" : "s"}`;
  node.append(el("p", "pipe-sum", running.length || steps.some((st) => st.status === "queued")
    ? `${done} of ${total} done${running.length ? ` · now: ${running.join(", ")}` : ""}`
    : `${total}${failed ? ` · ${failed} failed` : ""}${missed ? ` · ${missed} not finished` : ""}${failed || missed ? "" : " · all done"}`));
  const list = el("ol", "pipe");
  const live = [];
  steps.forEach((st, i) => {
    const li = el("li", `pipe-step ${st.status}`);
    const main = el("div", "pipe-main");
    main.append(el("b", "", st.title || st.name), el("span", "pipe-state", STAGE_STATE[st.status] || st.status));
    if (st.error) main.append(el("p", "pipe-err", st.error));
    const bar = el("span", "pipe-bar", null, { "aria-hidden": "true" });
    const fill = el("i");
    bar.append(fill);
    const dur = el("span", "pipe-dur");
    const paint = () => {
      const span = spans[i];
      dur.textContent = span.from ? duration(span.from, span.to) : "";
      fill.style.width = span.from ? `${Math.max(3, (100 * lengthOf(span)) / Math.max(longest, lengthOf(span)))}%` : "0";
    };
    paint();
    if (st.status === "running") live.push(paint);
    li.append(el("span", "pipe-dot", null, { "aria-hidden": "true" }), main, bar, dur);
    list.append(li);
  });
  node.append(list);
  return { node, tick: () => live.forEach((paint) => paint()) };
}
const meterCell = (n, of) => {
  const box = el("div", "meter-cell");
  const bar = el("div", "meter");
  const fill = el("i");
  fill.style.width = of ? `${Math.round((100 * n) / of)}%` : "0%";
  bar.append(fill);
  box.append(bar, el("b", "", n ?? 0));
  return box;
};
// A KPI tile: big number, mono label; "hot" colours it when the number is above zero.
// Copy a value from a menu (the copy buttons do the same inline).
const copyValue = async (text, label) => {
  try {
    await copyText(text);
    toast(`Copied ${label}`);
  } catch (_) {
    toast(`Could not copy the ${label}`, true);
  }
};

// A host's likely CVE matches (open, held because the version or patch level cannot be read from outside): one row per CVE, the id a link to
// the CVE's page, its own title, how sure, and the same closing statuses as any match (fixed, false positive, accepted risk, with a note).
function likelyMatchesCard(h, project, readOnly) {
  const box = el("div", "why likely-matches", null, { id: "likely-matches" });
  const rows = h.likely_matches || [];
  box.append(el("h3", "sec", `Likely, patch level not readable from outside (${rows.length})`));
  box.append(el("p", "note", "Not confirmed and not counted as CVE matches. When you know the host is patched, close them here; a closed match stays closed on the next scan."));
  rows.forEach((r) => {
    const line = el("div", "find likely-row");
    line.append(el("a", "mono", r.cve_id, { href: `/cve/cves/?id=${encodeURIComponent(r.cve_id)}` }));
    if (r.title) line.append(el("span", "", r.title));
    if (r.kev) line.append(kevBadge(false));
    line.append(el("span", "note", r.patch_unknown ? "likely, patch level unknown" : "likely, by version"));
    if (!readOnly && project && project !== "_all") {
      const tools = el("span", "tools likely-close");
      MC.CLOSE_CHOICES.forEach(([status, label]) => {
        const b = el("button", "btn ghost xs", label, { type: "button", "data-close": status, "aria-label": `${label}: ${r.cve_id} on ${h.host}` });
        b.onclick = async () => {
          b.disabled = true;
          const done = await closeMatches(project, r.match_ids, status, { cveId: r.cve_id, host: h.host });
          b.disabled = false;
          if (done) {
            line.classList.add("closed");
            tools.hidden = true;
            line.append(el("span", "note", MC.closedText(r.cve_id, "", status)));
          }
        };
        tools.append(b);
      });
      line.append(tools);
    }
    box.append(line);
  });
  return box;
}

// Every hostname or IP the page prints is a link to that host's page (links.js); only with no project to open it in is it plain text.
const hostLinkOrText = (project, name, kind = "host") =>
  !name ? el("span", "", "") : project && project !== "_all" ? (kind === "ip" ? ipAnchor(project, name) : hostAnchor(project, name)) : el("span", "mono", name);

const tile = (label, n, { hot = "", onClick = null, href = "" } = {}) => {
  const t = el(href ? "a" : onClick ? "button" : "div", `tile${n ? ` ${hot}` : " dim"}`.trimEnd());
  if (href) t.setAttribute("href", href);
  if (onClick) {
    t.type = "button";
    t.onclick = onClick;
  }
  // Big counts read as 1.2M, with the exact figure on hover; a 7-digit number would otherwise fill the whole tile.
  const big = typeof n === "number" && n >= 100000;
  const figure = el("b", "", big ? new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 }).format(n) : n ?? "-");
  if (big) figure.title = n.toLocaleString();
  t.append(figure, el("span", "", label));
  return t;
};

const debounce = (fn, ms = 300) => {
  let t;
  return (...a) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...a), ms);
  };
};
const shortDate = (iso) => (iso ? fmtDateTime(iso) || iso.slice(0, 16).replace("T", " ") : "-");
// A timestamp on one line: the time to the second, then the day (Today, Yesterday or Oct 24), in the viewer's time zone.
// The full ISO time is the tooltip, so nothing is lost; the cell never wraps, so a column of them stays aligned.
const whenCell = (iso) => {
  if (!iso) return el("span", "note", "-");
  if (!fmtTime(iso)) return el("span", "note", shortDate(iso));
  const t = el("time", "when", null, { datetime: iso, title: `${fmtDateTime(iso)} ${zoneLabel()} (${iso.replace("T", " ").slice(0, 19)} UTC)` });
  t.append(el("b", "", fmtTime(iso)), el("span", "", fmtDay(iso)));
  return t;
};

// What an empty list shows: a plain sentence, emptyState() options, or a function returning either, so a list can tell "nothing yet"
// (say what to do next) from "nothing matches these filters" (offer to clear them).
function emptyNode(empty, data) {
  const v = typeof empty === "function" ? empty(data) : empty;  // a function may read the answer that came back (Situations: the server's state)
  return typeof v === "string" ? el("p", "empty", v) : emptyState(v);
}
// A project with no scan at all has nothing to report "fine" about: the Findings and Hygiene lists say so, and what to do, instead of "everything is fixed" or
// "looks healthy". The answer is asked for only when a list came back empty (an all-projects view has no single project to ask about).
async function neverScanned() {
  if (ALL) return false;
  try {
    return (await api("GET", `${base}/scans?${query({ page_size: 0 })}`)).count === 0;
  } catch (_) {
    return false;
  }
}
const nothingScanned = (what) => ({
  icon: "target",
  title: "Nothing has been scanned yet",
  body: `${what} appear once a scan has looked at your hosts. Add a target to start one.`,
  actions: addTargetsAction(),
});
// The empty Targets page's next step: the shell's own Add targets button, when this page has one
function addTargetsAction() {
  const add = document.querySelector("[data-add-targets]");
  return add ? [{ label: "Add targets", run: () => add.click() }] : [];
}
const NO_TARGETS = {
  icon: "target",
  title: "No targets yet",
  body: "A target is a domain, IP or range to watch. Paste a list, one per line; #Project headers sort them into projects. Discovery and scanning start on their own.",
};

function searchBox(placeholder, onChange) {
  const input = el("input", "", null, {
    type: "search",
    placeholder,
    "aria-label": placeholder,
  });
  input.addEventListener("input", debounce(onChange));
  return input;
}

// A row of toggle buttons with live counts: one is always pressed, "value" is its key. count(key) -> Promise<number>, one request per
// chip; countAll() -> Promise<{key: number}> is the same for the whole row in one request, when the endpoint can say so.
function picker(label, options, count, onChange, countAll) {
  const node = el("div", "picker", null, { role: "group", "aria-label": label });
  const out = { node, value: options[0][0] };
  const buttons = new Map();
  options.forEach(([key, text, dot]) => {
    const b = el("button", "", null, { type: "button", "aria-pressed": String(key === out.value) });
    if (dot) b.append(el("span", `dot ${dot}`));
    b.append(document.createTextNode(text), el("b", "", "·"));
    b.onclick = () => {
      out.value = key;
      buttons.forEach((btn, k) => btn.setAttribute("aria-pressed", String(k === key)));
      onChange();
    };
    buttons.set(key, b);
    node.append(b);
  });
  // resolves true when any chip's number moved since it was last drawn (the first draw is not a move)
  const paint = (key, n) => {
    const label = buttons.get(key).lastChild;
    const moved = /^\d+$/.test(label.textContent) && label.textContent !== String(n);
    label.textContent = n;
    return moved;
  };
  out.refresh = () =>
    (countAll
      ? countAll().then((all) => options.map(([key]) => paint(key, all[key] ?? 0)))
      : Promise.all(options.map(([key]) => count(key).then((n) => paint(key, n)).catch(() => false)))
    )
      .catch(() => [false])
      .then((moves) => moves.some(Boolean));
  out.node = node;
  livePickers.add(out);
  return out;
}

function select(label, options, onChange) {
  const s = el("select", "", null, { "aria-label": label });
  options.forEach(([value, text]) =>
    s.append(Object.assign(el("option", "", text), { value })),
  );
  s.addEventListener("change", onChange);
  return s;
}

// The head of a split list (Findings, CVE matches, Hosts): a search line and one line of buttons stay in view, and every other filter
// (chip groups, dropdowns, saved views) sits in a panel that opens OVER the rows, so the rows keep the column. The filters that are
// not at their first option show as removable chips; "Filters (3)" counts them. Open or closed is remembered per page.
// `lead`: nodes for the search line (the Filters button joins them). `panelNodes`: everything else. `meta`: the count and tools row, which gets the chips.
// A button with data-flag is a standalone on/off filter (Show every host); in a .picker the first button is the unfiltered one.
function listHead({ page, lead, panelNodes, meta }) {
  const key = `cvengine.filters.${page}`;
  const id = `filters-${page}`;
  const head = el("div", "list-head");
  const bar = el("div", "list-bar");
  bar.append(...lead.filter(Boolean));
  const btn = el("button", "filters-btn btn sm ghost", "Filters", { type: "button", "aria-expanded": "false", "aria-controls": id });
  const pop = el("div", "filters-pop", null, { id, role: "group", "aria-label": "Filters" });
  pop.hidden = true;
  pop.append(...panelNodes.filter(Boolean));
  const chips = el("div", "active-chips", null, { "aria-label": "Active filters" });
  chips.hidden = true;
  bar.append(btn);
  meta.prepend(chips); // the chips sit on the count line, wrapping with it
  head.append(bar, pop, meta);
  const labelOf = (b) => [...b.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent).join("").trim() || b.textContent.trim();
  const active = () => {
    const out = [];
    pop.querySelectorAll(".picker").forEach((p) => {
      if (p.hidden) return;
      const bs = [...p.querySelectorAll("button:not([data-flag])")];
      const at = bs.findIndex((b) => b.getAttribute("aria-pressed") === "true");
      if (at > 0) out.push({ label: labelOf(bs[at]), group: p.getAttribute("aria-label") || "", clear: () => bs[0].click() });
    });
    pop.querySelectorAll("button[data-flag]").forEach((b) => {
      if (b.getAttribute("aria-pressed") === "true") out.push({ label: labelOf(b), group: "", clear: () => b.click() });
    });
    pop.querySelectorAll("select:not([data-quiet])").forEach((sel) => {
      if (sel.selectedIndex > 0) out.push({ label: sel.options[sel.selectedIndex].text, group: sel.getAttribute("aria-label") || "", clear: () => { sel.selectedIndex = 0; sel.dispatchEvent(new Event("change", { bubbles: true })); } });
    });
    return out;
  };
  const refresh = () => {
    const now = active();
    chips.textContent = "";
    now.forEach((a) => {
      const c = el("button", "chip-x", null, { type: "button", "aria-label": `Remove filter ${a.group ? `${a.group}: ` : ""}${a.label}`, title: "Remove this filter" });
      c.append(a.label, el("span", "", "\u00d7", { "aria-hidden": "true" }));
      c.onclick = () => {
        a.clear();
        btn.focus();
      };
      chips.append(c);
    });
    chips.hidden = !now.length;
    btn.textContent = now.length ? `Filters (${now.length})` : "Filters";
  };
  const setOpen = (open, focus = false) => {
    pop.hidden = !open;
    btn.setAttribute("aria-expanded", String(open));
    head.classList.toggle("filters-open", open);
    try {
      localStorage.setItem(key, open ? "1" : "0");
    } catch {}
    if (focus) (open ? pop.querySelector("input, select, button") || pop : btn).focus();
  };
  btn.onclick = () => setOpen(pop.hidden, true);
  head.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || pop.hidden) return;
    e.stopPropagation();
    setOpen(false, true);
  });
  const outside = (e) => {
    if (!head.isConnected) return document.removeEventListener("pointerdown", outside, true);
    if (!pop.hidden && !head.contains(e.target)) setOpen(false);
  };
  document.addEventListener("pointerdown", outside, true);
  let queued = false;
  const later = () => {
    if (queued) return;
    queued = true;
    requestAnimationFrame(() => {
      queued = false;
      refresh();
    });
  };
  new MutationObserver(later).observe(pop, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ["aria-pressed", "hidden"] });
  pop.addEventListener("change", later);
  // the rows scroll under this head: how tall it is says how far a row must be kept from the top when it scrolls into view
  if (window.ResizeObserver) new ResizeObserver(() => head.parentElement && head.parentElement.style.setProperty("--head-h", `${head.offsetHeight}px`)).observe(head);
  // the column ends at the bottom of the screen wherever the page is scrolled: its top is the pinned edge once the page has scrolled past it, and
  // wherever the page put it before that, so a row scrolled to the bottom of the column is on screen
  const fit = () => {
    const side = head.parentElement;
    if (!side) return removeEventListener("scroll", fit);
    if (!window.matchMedia("(min-width:900px)").matches) return side.style.removeProperty("--fit");
    const bar = document.querySelector(".topbar");
    const top = Math.max(side.getBoundingClientRect().top, (bar ? bar.offsetHeight : 56) + 4);
    side.style.setProperty("--fit", `${Math.max(240, window.innerHeight - top - 8)}px`);
  };
  addEventListener("scroll", fit, { passive: true });
  addEventListener("resize", fit);
  requestAnimationFrame(fit);
  requestAnimationFrame(() => head.parentElement && head.parentElement.classList.contains("table-page") && watchWide(head.parentElement));
  let was = false;
  try {
    was = localStorage.getItem(key) === "1";
  } catch {}
  if (was) setOpen(true);
  refresh();
  return { head, refresh, setOpen };
}

// A row the reader picked opens its detail at the top: the list stays pinned while the page scrolls, so the pane's top may be above the
// screen. Only for a pick (a click), never for the first row the page selects by itself.
function revealPane(pane) {
  const bar = document.querySelector(".topbar");
  const edge = (bar ? bar.offsetHeight : 56) + 8;
  const top = pane.getBoundingClientRect().top;
  if (top < edge) window.scrollBy({ top: top - edge - 8 });
}

// --- asset changes (the Changes page and the host pane share these) ------------------------------
const CHANGE_LABEL = {
  host_new: "New host",
  host_returned: "Host returned",
  host_retired: "Host retired",
  port_opened: "Port opened",
  port_closed: "Port closed",
  service_changed: "Version changed",
  tech_added: "Technology added",
  tech_removed: "Technology removed",
  tech_version_changed: "Technology version",
  cert_changed: "Certificate changed",
  auth_changed: "Auth state",
  sensitive_found: "Sensitive data",
  zombie_host: "Zombie host",
  zombie_cleared: "Zombie cleared",
  route_retired: "Route retired",
  zombie_route: "Zombie route",
  screenshot_changed: "Screenshot changed",
};
const AUTH_RANK = { open: 0, login: 1, session_required: 2, sso: 3 };
// Amber ("smoke") for more exposure, slate ("ice") for less, plain for the rest.
function changeClass(c) {
  if (["host_new", "host_returned", "port_opened", "zombie_host", "zombie_route", "sensitive_found"].includes(c.kind)) return "smoke";
  if (["port_closed", "host_retired", "route_retired", "zombie_cleared"].includes(c.kind)) return "ice";
  if (c.kind === "auth_changed") {
    const was = AUTH_RANK[(c.before || {}).auth_state];
    const now = AUTH_RANK[(c.after || {}).auth_state];
    return was != null && now != null && now < was ? "smoke" : "";
  }
  return "";
}
const SENSITIVE_GROUP = {
  credentials: ["aws_key", "google_key", "slack_token", "github_token", "stripe_key", "jwt", "private_key"],
  pii: ["email", "phone", "card"],
  internal: ["internal_ip", "internal_host"],
};
const AUTH_BADGE = { open: "smoke", login: "", session_required: "ice", sso: "success", redirect: "queued", not_found: "queued", catch_all: "queued", error: "queued" };
const NOTABLE_ROUTES = ["open", "login", "session_required", "sso"];
function routeLine(r) {
  const line = el("div", "find");
  line.append(badge(authLabel(r.auth_state), AUTH_BADGE[r.auth_state] || ""));
  if (r.zombie_since) line.append(badge("zombie", "smoke"));
  else if (r.retired_at) line.append(badge("retired", "queued"));
  const page = { url: r.url, host: r.host, path: r.path };  // the page itself, on the scanned host: its path is the link
  line.append(pageAnchor(page, r.path), el("span", "note", r.http_status ? String(r.http_status) : ""));
  const types = Object.keys(r.sensitive || {});
  if (types.some((t) => SENSITIVE_GROUP.credentials.includes(t))) line.append(badge("credentials", "fire"));
  if (types.some((t) => SENSITIVE_GROUP.pii.includes(t))) line.append(badge("PII", "smoke"));
  if (types.some((t) => SENSITIVE_GROUP.internal.includes(t))) line.append(badge("internal", "ice"));
  const detail = r.provider || r.redirect_to;
  if (detail) line.append(el("span", "note", detail));
  if (types.length) {
    // counts and a masked sample only: the API never returns the values
    const first = r.sensitive[types[0]];
    // the path is a link to the page; the masked sample stays text after it and is never part of an address
    const note = el("span", "note");
    note.append("GET ", pageAnchor(page, r.path, "host-link"), ` → ${types.map((t) => `${t} x${r.sensitive[t].count}`).join(", ")} (${first.sample})`);
    line.append(note);
  }
  return line;
}
function shotPair(c, project = slug) {
  const pair = el("div", "shot-pair");
  [c.before, c.after].forEach((side, i) => {
    if (!side || !side.subdomain_id) return;
    const img = el("img", "shot", null, {
      src: `/cve/${encodeURIComponent(project)}/hosts/${side.subdomain_id}/screenshot/?row=1`,
      alt: `${i ? "Current" : "Previous"} screenshot of ${c.host}`,
      loading: "lazy",
    });
    img.onerror = () => img.remove();
    pair.append(img);
  });
  return pair;
}
function changeCell(c, project = slug) {
  const box = el("div", "change-detail", null, { title: changeDetail(c) }); // two lines at most in a list, the whole sentence is the tooltip
  box.append(linkify(el("span"), changeDetail(c), project, { kinds: ["ip"] }));
  if (c.kind === "screenshot_changed" && project) box.append(shotPair(c, project));
  return box;
}

// --- triage: badges, and the list-plus-detail layout of Vulnerabilities and CVE matches ----------------------
// Every finding carries the AI's classification and the state of CVEngine's own read-only checks. A likely false positive is
// listed like any other row: triage never hides a finding.
const CLASS_BADGE = {
  confirmed: ["Confirmed", "fire"],
  likely: ["Likely", "smoke"],
  needs_validation: ["Needs validation", "ice"],
  likely_false_positive: ["Likely false positive", "fp"],
  not_applicable: ["Not applicable", "fp"],
};
const VALIDATION_BADGE = {
  hit: ["Validated", "success"],
  observed: ["Metadata observed", "queued"],
  clean: ["Not reproduced", "queued"],
  failed: ["Check failed", "queued"],
  pending: ["Check queued", "queued"],
  skipped_blocked: ["Check skipped", "queued"],
};
const STEP_RESULT = {
  hit: "reproduced",
  no_match: "not reproduced",
  reaffirmed: "still holds",
  version_changed: "the version differs now",
  observed: "observed",
  failed: "failed",
  blocked: "not run",
};
const SEV_HEAT = { critical: "fire", high: "fire", medium: "smoke", low: "ice", info: "" };
const CLASS_OPTIONS = [
  ["", "All classifications"],
  ["confirmed", "Confirmed"],
  ["likely", "Likely"],
  ["needs_validation", "Needs validation"],
  ["likely_false_positive", "Likely false positive"],
];
// ``of`` = {project, kind, id} names the finding the label sits on: "Needs validation" then opens it (a match: with Validate now pressed)
const aiBadge = (t = {}, of = null) => {
  if (t.classification === "needs_validation" && of && of.project && of.id) return needsValidation(of.project, of.kind, of.id);
  if (t.classification && CLASS_BADGE[t.classification]) return badge(...CLASS_BADGE[t.classification]);
  if (t.status === "not_triaged") return badge("Not triaged", "fp");
  if (t.status === "error") return badge("Triage failed", "queued");
  return badge("Queued", "queued");
};
const validationBadge = (t = {}) => {
  const v = VALIDATION_BADGE[t.validation_status];
  return v ? badge(v[0], v[1]) : null;
};
const detailSection = (title) => {
  const box = el("div", "why");
  box.append(el("h3", "sec", title));
  return box;
};
const kvBox = (rows) => {
  const box = el("div", "kvs");
  rows.forEach(({ label, value }) => {
    const d = el("div", "kv");
    d.append(el("span", "k", label), el("span", "v", value));
    box.append(d);
  });
  return box;
};
// "ACME  ·  SRV01  ·  srv01.acme.example": what the RDP and SMB scripts say a Windows address is called
const factLine = (facts) => {
  const f = facts || {};
  return [f.os, f.computer_name, f.fqdn || f.dns_domain || f.domain].filter(Boolean).join("  ·  ");
};
// The distribution package a service banner names: "Package: openssh 8.9p1-3ubuntu0.6  ·  Ubuntu 22.04 (jammy)". A banner that names only the
// distribution is a hint ("build not shown"), another publisher's build is said so, and a distribution without synced fix data says that too.
const distroLine = (d) => {
  if (!d) return "";
  const release = [d.name, d.release, d.codename ? `(${d.codename})` : ""].filter(Boolean).join(" ");
  const how = { table: "release from the build", package: "release from the build", stated: "", host: "release from the host", stored: "" }[d.release_basis] || "";
  const pkg = d.package ? `${d.package} ${d.build || "(build not shown)"}` : d.build;
  const notes = [
    how,
    d.third_party ? `${d.third_party === "sury" ? "deb.sury.org" : d.third_party === "backports" ? "backports" : "third-party"} build: not judged by the distribution's tracker` : "",
    d.tracker === "not_synced" ? "no distribution fix data synced" : "",
  ].filter(Boolean);
  return `Package: ${[pkg, release].filter(Boolean).join("  ·  ")}${notes.length ? ` (${notes.join("; ")})` : ""}`;
};
// What runZero (asset inventory) says about an address, stored by the scheduled sync; blank when it has no record of it.
const runzeroLine = (rz) => {
  if (!rz) return "";
  const when = rz.last_seen ? `last seen ${new Date(rz.last_seen).toLocaleDateString()}` : "";
  const tags = (rz.tags || []).length ? `tags ${rz.tags.join(", ")}` : "";
  return [rz.type, rz.hw, rz.site ? `site ${rz.site}` : "", tags, when].filter(Boolean).join("  ·  ");
};
// runZero's own CVE reports for an address: extra evidence next to ours, never a confirmed finding.
const runzeroReports = (rz) => {
  const vulns = (rz && rz.vulns) || [];
  if (!vulns.length) return null;
  const box = el("details", "nse", null, { "data-keep-key": "runzero-reports" });
  box.append(el("summary", "", `runZero reports (${vulns.length})`));
  box.append(el("p", "note", "runZero's own scan lists these CVEs for this address. They are evidence, not a confirmed finding: a CVE cvENGINE also matched on the same port is ranked higher."));
  vulns.forEach((v) => {
    const line = [v.cve, v.port ? `${v.port}/${v.transport || "tcp"}` : "", v.severity, v.cvss3 != null ? `CVSS ${v.cvss3}` : "", v.name].filter(Boolean).join("  ·  ");
    box.append(el("div", "note", line));
  });
  return box;
};
// The top of the host page, Shodan-style: who hosts it, what answers on the web, what the operating system is
// Shodan-style surface summary: every address with the services that answer on it, as chips that open the Services tab.
const surfaceCard = (h, openServices) => {
  const box = el("div", "why surface");
  box.append(el("h3", "sec", "Exposed surface"));
  if (!h.ips.length) {
    box.append(el("p", "note", "No address is recorded yet. A rescan starts with fresh resolution."));
    return box;
  }
  h.ips.forEach((ip) => {
    const row = el("div", "surface-ip");
    const top = el("div", "surface-top");
    top.append(hostLinkOrText(projectOf(h), ip.address, "ip"), copyButton(ip.address, "address"));
    [ip.os, ip.country, ip.is_cdn ? "CDN" : ""].filter(Boolean).forEach((t) => top.append(el("span", "chip", t)));
    row.append(top);
    const chips = el("div", "surface-ports");
    const unproven = unprovenLine(ip);
    if (!ip.ports.length && !unproven) chips.append(el("span", "note", "No open ports recorded"));
    ip.ports.forEach((p) => {
      const b = el("button", "svc-chip", null, { type: "button", title: "Open in Services" });
      b.append(el("b", "", p.protocol === "udp" ? `${p.number}/udp` : String(p.number)), el("span", "", serviceName(p) || p.protocol || "tcp"));
      b.onclick = openServices;
      chips.append(b);
    });
    row.append(chips);
    if (unproven) row.append(el("div", "note", unproven));
    box.append(row);
  });
  return box;
};
// "14 of 22 applicable checks done" (cveFeed.check_coverage): only the checks that apply to this host are counted; the ones still due are named.
const coverageLine = (c) => {
  if (!c) return "";
  if (c.paused) return `no checks apply while the host is ${c.paused}`;
  const off = (c.checks || []).filter((x) => x.state === "off").map((x) => x.label);  // applies, and is off as shipped because it can harm a host
  const notRun = off.length ? `; not tested, off by default: ${off.join(", ")}` : "";
  if (!c.applicable) return `no check applies yet${notRun}`;
  const due = (c.checks || []).filter((x) => x.state === "due").map((x) => x.label);
  const shown = due.slice(0, 4).join(", ") + (due.length > 4 ? ` and ${due.length - 4} more` : "");
  const none = (c.no_check || []).map((x) => x.port);
  const noCheck = none.length ? `; no check exists for the service on port${none.length > 1 ? "s" : ""} ${none.slice(0, 6).join(", ")}${none.length > 6 ? ` and ${none.length - 6} more` : ""}` : "";
  return `${c.done} of ${c.applicable} applicable checks done` + (due.length ? `; due: ${shown}` : "") + notRun + noCheck;
};
// "Attribution" (cveFeed.attribution): how sure cvENGINE is the name is the organization's own, the flags, and the first signals behind it.
const ATTRIBUTION_FLAGS = { shared_cdn: "shared CDN", third_party_saas: "third-party service", ip_reassigned: "address may have been reassigned",
  dns_no_longer_resolves: "name no longer resolves" };
const attributionLine = (a) => {
  if (!a || !a.confidence) return "";
  const level = a.confidence.charAt(0).toUpperCase() + a.confidence.slice(1);
  const flags = (a.flags || []).map((f) => ATTRIBUTION_FLAGS[f] || f);
  const why = (a.signals || []).slice(0, 3).map((s) => s.detail);
  return `${level}${flags.length ? ` (${flags.join(", ")})` : ""}${why.length ? `: ${why.join("; ")}` : ""}`;
};
const hostOverview = (h) => {
  const http = h.http || {};
  const hosting = h.hosting || {};
  const rows = [];
  if (h.alias) rows.push({ label: "Alias", value: h.alias });
  if (h.note) rows.push({ label: "Note", value: h.note });
  if (h.scan_blocked) rows.push({ label: "Not scanned", value: h.scan_blocked });
  const coverage = coverageLine(h.check_coverage);
  if (coverage) rows.push({ label: "Checks", value: coverage });
  const attribution = attributionLine(h.attribution);
  if (attribution) rows.push({ label: "Attribution", value: attribution });
  if (hosting.provider) {
    const note = [hosting.kind, hosting.shared_ip ? "shared address" : "", hosting.infrastructure].filter(Boolean).join(", ");
    rows.push({ label: "Hosting", value: note ? `${hosting.provider} (${note})` : hosting.provider });
  } else if (hosting.infrastructure) rows.push({ label: "Hosting", value: hosting.infrastructure });
  const runzeroOs = (ip) => ip.runzero && [ip.runzero.os, ip.runzero.os_version].filter(Boolean).join(" ");
  const systems = [...new Set(h.ips.map((ip) => ip.os || (ip.facts || {}).os || runzeroOs(ip)).filter(Boolean))];
  if (systems.length) rows.push({ label: "Operating system", value: systems.join(", ") });
  const inventory = [...new Set(h.ips.map((ip) => runzeroLine(ip.runzero)).filter(Boolean))];
  if (inventory.length) rows.push({ label: "runZero", value: inventory.join("; ") });
  const identities = [...new Set(h.ips.map((ip) => factLine(ip.facts)).filter(Boolean))];
  if (identities.length) rows.push({ label: "Windows identity", value: identities.join("; ") });
  if (http.webserver) rows.push({ label: "Web server", value: http.webserver });
  if (http.powered_by) rows.push({ label: "Powered by", value: http.powered_by });
  if (http.title) rows.push({ label: "Page title", value: http.title });
  if (http.url) rows.push({ label: "Front page", value: `${http.url}${http.status ? ` (HTTP ${http.status})` : ""}` });
  if (h.screenshot_note) rows.push({ label: "Screenshot", value: h.screenshot_note });
  if (http.redirect_to) rows.push({ label: "Redirects to", value: http.redirect_to });
  if (http.cname) rows.push({ label: "CNAME", value: http.cname });
  const countries = [...new Set(h.ips.map((ip) => ip.country).filter(Boolean))];
  if (countries.length) rows.push({ label: "Country", value: countries.join(", ") });
  const reverse = [...new Set(h.ips.map((ip) => ip.reverse).filter(Boolean))];
  if (reverse.length) rows.push({ label: "Reverse DNS", value: reverse.join(", ") });
  const shared = h.ips.filter((ip) => ip.names_on_ip > 1).map((ip) => `${ip.address} (${ip.names_on_ip} names)`);
  if (shared.length) rows.push({ label: "Shared with", value: shared.join(", ") });
  // DNS answers one Sentinel gave that no second source confirmed yet: shown here, never stored on the host (agentapi.dns_crosscheck)
  const unconfirmed = (h.unconfirmed_addresses || []).map((u) => `${u.address} (unconfirmed${u.single_source ? ", single source" : ""}: ${u.why || u.reason}; seen in ${u.runs} run${u.runs === 1 ? "" : "s"})`);
  if (unconfirmed.length) rows.push({ label: "Unconfirmed addresses", value: unconfirmed.join("; ") });
  if (!rows.length) return el("div");
  const box = el("div", "why host-overview");
  box.append(el("h3", "sec", "Overview"), kvBox(rows));
  return box;
};
// Technologies with version, kind and where they were seen; what only the web archive remembers is listed apart and labelled
const technologyTable = (h) => {
  const details = h.technology_details || [];
  const archived = h.archived_technologies || [];
  const unverified = h.unverified_products || [];
  const javas = h.java_runtimes || [];
  const versions = h.version_sources || [];
  const leads = h.shodan_leads || [];
  if (!details.length && !archived.length && !unverified.length && !javas.length && !versions.length && !leads.length) return null;
  const box = el("div", "tech-table");
  if (details.length) {
    box.append(el("h3", "sec", `Technologies (${details.length})`));
    details.forEach((t) => {
      const line = el("div", "find tech-line");
      line.append(el("strong", "", t.name));
      if (t.version) line.append(el("span", "chip", t.version));
      if (t.category) line.append(badge(t.category, "queued"));
      line.append(el("span", "note", t.source ? `seen via ${t.source}` : ""));
      if (t.version_source === "filename") line.append(badge("version from the file name only", "ice"));
      if (t.copy_state === "shadowed") line.append(badge("replaced by a later copy", "ice"));
      box.append(line);
      // a JavaScript library the page loads more than once: every copy, and the one that runs (textContent only)
      const copies = Array.isArray(t.copies) ? t.copies : [];
      if (copies.length > 1 || t.copies_unresolved) {
        const where = copies.map((c) => `${c.version || "version unknown"} (${c.state || "?"}${c.version_source === "filename" ? ", from the file name" : ""}) ${c.path || ""}`).join("; ");
        box.append(el("p", "note", `Copies on the page, in the order they run: ${where}.${t.copies_unresolved ? " Which copy runs cannot be told from the page, so each stays a candidate." : " The last one loaded replaces the others; an earlier copy stays listed as a candidate, since older code may still use it."}`));
      }
    });
  }
  if (javas.length) {
    // the Java runtime the host was read to run (cveFeed.java_runtime); evidence is what the host said: text only
    box.append(el("h3", "sec", `Java runtime (${javas.length})`));
    box.append(el("p", "note", "Exact: the runtime or a page of the product stated it. Inferred: the JDK the vendor ships with this product version, unless it was replaced. Weak: a supported line or a minimum only. Runtime CVEs are matched against these; with no exact reading they wait for review as \"Java runtime of unknown version\"."));
    javas.forEach((j) => {
      const line = el("div", "find tech-line");
      line.append(el("strong", "", j.line_only ? `Java ${j.major}` : `Java ${j.version}`));
      if (j.vendor && j.vendor !== "unknown") line.append(el("span", "chip", j.vendor));
      line.append(badge(j.confidence, j.confidence === "exact" ? "queued" : "ice"));
      const where = `${(j.source || "").replace(/_/g, " ")}${j.port ? ` on port ${j.port}` : ""}${j.url ? ` (${j.url})` : ""}`;
      line.append(el("span", "note", j.product ? `${where}: ${j.product}` : where));
      if (j.minimum) line.append(badge(`starts only on Java ${j.minimum}+`, "ice"));
      if (j.stale) line.append(badge("not seen for 90 days", "ice"));
      box.append(line);
      if (j.evidence) box.append(el("p", "note", `Seen on the host: ${j.evidence}`));
      if (j.citation) box.append(el("p", "note", `Source: ${j.citation}`));
    });
  }
  if (versions.length) {
    // what the host's version sources state (cveFeed.version_sources); evidence is what the host said: text only
    box.append(el("h3", "sec", `Read from version sources (${versions.length})`));
    box.append(el("p", "note", "Versions the host states anonymously: a product's own version endpoint, a platform API, a metrics page, a header, an SNMP agent's system description. Products are matched like any technology (a version, not a test of the flaw). Runtimes (Python, Go, Node.js, PHP, Ruby, .NET Framework, Erlang/OTP) are matched against CVEs in the runtime; one clearly present with no version read waits for review as \"runtime of unknown version\". A component a vendor bundles with the product release (Tomcat in Jira, Jetty in Jenkins ...) is inferred: it is only ever a candidate to check, since the owner may have replaced it. A Linux kernel build is shown, never matched. A Windows release an NTLM challenge states (10.0.20348: Windows Server 2022) is the release, never its patch level: its KEV and critical network CVEs wait for review as \"release known, patch level unknown\" until the host's update revision is read."));
    versions.forEach((v) => {
      const line = el("div", "find tech-line");
      // an edge appliance's build read only as a range (cveFeed.edge_builds): the releases it can be, never one of them
      const range = v.range && Array.isArray(v.range.candidates) ? v.range.candidates.slice(0, 12).join(", ") : "";
      line.append(el("strong", "", v.version ? `${v.product} ${v.line_only ? `${v.version} line` : v.version}` : range ? `${v.product} (one of: ${range})` : `${v.product} (no version stated)`));
      line.append(el("span", "chip", v.kind));
      line.append(badge(v.confidence, v.confidence === "exact" ? "queued" : "ice"));
      const where = `${(v.source || "").replace(/_/g, " ")}${v.port ? ` on port ${v.port}` : ""}${v.url ? ` (${v.url})` : ""}`;
      line.append(el("span", "note", where));
      if (v.stale) line.append(badge("not seen for 90 days", "ice"));
      if (v.matched === false) line.append(badge("shown, not matched", "ice"));
      // a Windows release an NTLM challenge states (cveFeed.windows_builds): the release is known, its update revision is not
      if (v.release_only) line.append(badge("patch level unknown", "ice"));
      box.append(line);
      if (v.release_only && v.windows && v.windows.ambiguous) box.append(el("p", "note", `The build is shared by ${(v.windows.candidates || []).join(" and ")}; nothing read tells which.`));
      if (v.bundled_with) box.append(el("p", "note", `Inferred: ${v.bundled_with.product} ${v.bundled_with.product_version} bundles it (${v.bundled_with.source})`));
      else if (v.evidence) box.append(el("p", "note", `Seen on the host: ${v.evidence}`));
      if (range && v.range.basis) box.append(el("p", "note", `Read as a range: ${v.range.basis}. Its CVEs wait for review; the appliance's own version page decides.`));
    });
  }
  if (leads.length) {
    // what Shodan's InternetDB reported for the host's address (cveFeed.source_versions.leads_of): leads for our own checks, never products seen on the host
    box.append(el("h3", "sec", `Reported by Shodan (unverified lead) (${leads.length})`));
    box.append(el("p", "note", "Shodan's InternetDB is keyed by IP address, so it says what it once saw on the address, not what this host runs. cvENGINE never matches CVEs from it: it is a lead that queues our own check of the product, and our own result decides."));
    leads.forEach((l) => {
      const line = el("div", "find tech-line");
      line.append(el("strong", "", l.version ? `${l.product} ${l.version}` : l.product));
      line.append(badge(l.state === "open" ? "lead" : l.state === "ruled_out" ? "ruled out by our probe" : l.state === "edge" ? "shared edge address" : l.state === "confirmed" ? "also found by our scan" : "old", l.state === "open" ? "queued" : "ice"));
      line.append(el("span", "note", l.label || ""));
      box.append(line);
    });
  }
  if (unverified.length) {
    box.append(el("h3", "sec", `Unverified products (${unverified.length})`));
    box.append(el("p", "note", "Seen without a version, so they are not matched to CVEs yet: a product name alone does not say which of its advisories apply. A version found later turns them into matches."));
    const chips = el("div", "host-labels");
    unverified.forEach((u) => {
      const where = u.source === "port" ? `port ${u.port}${u.ip ? ` on ${u.ip}` : ""}` : "web fingerprint";
      chips.append(el("span", "chip", u.name, { title: `Seen via ${where}` }));
    });
    box.append(chips);
  }
  if (archived.length) {
    box.append(el("h3", "sec", "Seen in the web archive"));
    box.append(el("p", "note", "Historical only: archived pages show this host ran these at some point, not that it runs them now."));
    const chips = el("div", "host-labels");
    archived.forEach((a) => chips.append(el("span", "chip", `${a.name} (${a.urls} URLs)`, { title: (a.examples || []).join("\n") })));
    box.append(chips);
  }
  return box;
};
// WordPress on a host: where it stands (detected how, scanned when, or why it was not), and the core, plugin and theme versions the WordPress scan read.
const WP_STATE_LABELS = {
  scanned: "Scanned", detected: "WordPress detected, not scanned yet", candidate: "Signs of WordPress, not confirmed",
  blocked: "Blocked by the edge", failed: "Scan failed", waiting: "Waiting for the next scan", queued: "Queued, the scan runs on it in the background", unavailable: "Scan not available",
  not_wordpress: "Not WordPress", unreachable: "Site did not answer", redirected: "Redirects to another site", not_scannable: "Not scannable by WPScan",
  needs_token: "Not checked yet",
};
// The words cveFeed.wpscan_scan.NO_TOKEN uses for a site whose plugins and themes were not checked because no WPScan token is set
const WP_NO_TOKEN = "Not checked for WordPress plugin and theme vulnerabilities: no WPScan token yet";
const WP_TOKEN_HELP = "An administrator can add a WPScan API token in Settings, API keys. This site is then checked by itself, with no new scan needed.";
// The thorough pass asks the site for every plugin and theme the scanner knows (hours per site) after the quick pass, in the background, on a Sentinel.
const WP_THOROUGH_LABELS = {
  pending: "Thorough pass queued (takes hours, runs in the background)", running: "Thorough pass running (takes hours)", done: "Thorough pass finished",
  partial: "Thorough pass stopped early, what it read is kept", blocked: "Thorough pass blocked by the edge", failed: "Thorough pass failed",
};
const wordpressCard = (h) => {
  const wp = h.wordpress;
  if (!wp) return null;
  const box = el("div", "tech-table wordpress");
  box.append(el("h3", "sec", "WordPress"));
  const st = wp.status || {};
  const rows = [{ label: "Status", value: WP_STATE_LABELS[st.state] || st.state || "unknown" }];
  if (st.reason) rows.push({ label: "Why", value: st.reason });
  if (st.detected_how) rows.push({ label: "Detected by", value: st.detected_how });
  if (wp.core) rows.push({ label: "Core version", value: wp.core });
  if (st.scanned_at) rows.push({ label: "Scan ran", value: `${shortDate(st.scanned_at)}${st.findings != null ? `, ${st.findings} finding(s)` : ""}` });
  if (st.vulnerability_data) rows.push({ label: "Vulnerability data", value: st.vulnerability_data });
  if (st.next_scan) rows.push({ label: "Next scan", value: st.next_scan });
  if (st.hint) rows.push({ label: "What to do", value: st.hint });
  if (st.thorough) {
    rows.push({ label: "Thorough pass", value: WP_THOROUGH_LABELS[st.thorough.state] || st.thorough.state });
    if (st.thorough.reason) rows.push({ label: "Thorough pass note", value: st.thorough.reason });
  }
  box.append(kvBox(rows));
  if (st.state === "needs_token" || st.vulnerability_data === WP_NO_TOKEN) box.append(el("p", "note", WP_TOKEN_HELP));
  const list = (title, items, withLatest) => {
    if (!items.length) return;
    box.append(el("h3", "sec", `${title} (${items.length})`));
    items.forEach((p) => {
      const line = el("div", "find tech-line");
      line.append(el("strong", "", p.title || p.slug));
      if (p.title) line.append(el("span", "note", p.slug));
      line.append(el("span", "chip", p.version || "version not read"));
      if (withLatest && p.outdated) line.append(badge(`outdated${p.latest ? `, latest ${p.latest}` : ""}`, "smoke"));
      box.append(line);
    });
  };
  list("Plugins", wp.plugins || [], true);
  list("Themes", wp.themes || [], false);
  return box;
};
// What version and identity probes found on the host: a version read, a product's identity, an edge, or a version that is hidden.
const probeCard = (h) => {
  const items = h.probes || [];
  if (!items.length) return null;
  const box = el("div", "tech-table probes");
  box.append(el("h3", "sec", `Version and identity probes (${items.length})`));
  items.forEach((p) => {
    const line = el("div", "find tech-line");
    const what = p.kind === "identity" ? `${p.product} is ${p.variant}` : p.kind === "edge" ? `edge: ${p.product}` : p.product;
    line.append(el("strong", "", what));
    if (p.version) line.append(el("span", "chip", p.version));
    line.append(badge(p.outcome === "hidden" ? "version not stated" : p.outcome, p.outcome === "found" ? "success" : "queued"));
    line.append(el("span", "note", `${p.probe}, ${p.source}`));
    box.append(line);
  });
  return box;
};
// Other sites served from this host's addresses under another name (cveFeed.vhost_scan): only names already in the project's scope are listed.
const alsoServedCard = (h) => {
  const items = h.also_served || [];
  const from = h.served_from || [];
  if (!items.length && !from.length) return null;
  const box = el("div", "tech-table also-served");
  if (items.length) {
    box.append(el("h3", "sec", `Also served here (${items.length})`));
    box.append(el("p", "note", "Another site answers on this host's address under its own name, found by asking the address once for each name the project already knows. A distinct application is a host of its own, and what its page states is matched to CVEs like any other technology."));
    items.forEach((a) => {
      const line = el("div", "find tech-line");
      line.append(hostLinkOrText(projectOf(h), a.name), hostLinkOrText(projectOf(h), a.address, "ip"));
      if (a.status) line.append(el("span", "chip", `HTTP ${a.status}`));
      if (a.title) line.append(el("span", "note", a.title));
      box.append(line);
    });
  }
  if (from.length) {
    box.append(el("h3", "sec", "Served from"));
    from.forEach((a) => {
      const line = el("div", "find tech-line");
      line.append(el("span", "", `Answers on ${a.address} next to the sites already there`));
      if (a.title) line.append(el("span", "note", a.title));
      box.append(line);
    });
  }
  return box;
};
// Applications mounted under a subdirectory (cveFeed.subdir_apps): a confirmed product, with its version when the page states one, and the
// unconfirmed leads (a path that answered), which are never findings by themselves.
const subdirectoryCard = (h) => {
  const items = h.subdirectory_apps || [];
  if (!items.length) return null;
  const box = el("div", "tech-table subdirectory-apps");
  box.append(el("h3", "sec", `Applications under subdirectories (${items.filter((a) => a.outcome !== "challenged").length})`));
  box.append(el("p", "note", "Found by asking the host once for each well-known application path (and the directories its own pages and robots.txt show). A path that only answered is a lead: it becomes a CVE match only when the application and its version are both read from the response."));
  items.forEach((a) => {
    const line = el("div", "find tech-line");
    if (a.outcome === "challenged") {
      line.append(el("strong", "", `${a.product} challenged the scanner`), badge("challenged", "smoke"), el("span", "note", a.hint || ""));
    } else {
      line.append(el("strong", "", a.product), el("span", "chip", a.path));
      if (a.version) line.append(el("span", "chip", a.version));
      line.append(badge(a.confirmed ? (a.version ? "version read" : "version not stated") : "lead", a.confirmed && a.version ? "success" : "queued"));
      if (a.status) line.append(el("span", "note", `HTTP ${a.status}${a.title ? `, ${a.title}` : ""}`));
    }
    box.append(line);
  });
  return box;
};
// The browser's screenshots of a host (cveFeed.web_shot): the best picture, then every captured page with its final URL, status and
// title, and what happened to the pages that have no picture. "Take screenshot" queues a fresh capture and follows it until it is done.
const shotUrl = (project, h, extra = "") => `/cve/${encodeURIComponent(project)}/hosts/${h.id}/screenshot/?${extra}`;
const OUTCOME_TEXT = {
  ok: "Captured", queued: "Waiting for a scanner", blank: "Rendered blank", timeout: "Timed out", unreachable: "Could not be reached",
  tls_error: "TLS handshake failed", blocked: "Blocked", nla_required: "NLA required", unavailable: "Scanner could not take it", too_big: "Page too heavy", error: "Failed",
};
function screenshotsSection(h, project, isCurrent) {
  const box = el("div", "shots-box");
  const head = el("div", "host-assess-head");
  head.append(el("h3", "sec", "Screenshots"));
  const button = el("button", "btn sm", "Take screenshot", { type: "button" });
  button.title = "Queue a fresh browser capture of every web page of this host";
  button.disabled = !!(h.excluded || h.archived);
  head.append(button);
  const body = el("div", "shots-body");
  box.append(head, body);
  const paint = (data) => {
    body.textContent = "";
    const rows = data.screenshots || [];
    const withImage = rows.filter((r) => r.has_image);
    const note = data.note !== undefined ? data.note : h.screenshot_note;
    if (!withImage.length && !h.screenshot) body.append(el("p", "note", note || "No screenshot yet."));
    withImage.forEach((r) => {
      const figure = el("figure", "shot-figure");
      const img = el("img", "shot", null, {
        src: shotUrl(project, h, `scheme=${encodeURIComponent(r.scheme)}&port=${r.port}&v=${encodeURIComponent(r.captured_at || "")}`),
        alt: r.alt || `Screenshot of ${h.host} port ${r.port}`, loading: "lazy",
      });
      img.onerror = () => img.remove();
      const own = `${r.scheme}://${h.host}${(r.scheme === "https" && r.port === 443) || (r.scheme === "http" && r.port === 80) ? "" : `:${r.port}`}`;
      const caption = el("figcaption", "note");
      // the page's own address is the link (a page on the scanned host); the rest of the caption is text
      caption.append(pageAnchor({ scheme: r.scheme, host: h.host, port: r.port, path: "/" }, `${r.scheme}://${h.host}:${r.port}`, "host-link"));
      const rest = [r.http_status ? `HTTP ${r.http_status}` : "", r.title, r.captured_at ? `captured ${shortDate(r.captured_at)}` : ""].filter(Boolean);
      if (r.final_url && r.final_url.replace(/\/$/, "") !== own) {
        caption.append(" · ended at ", pageUrl({ url: r.final_url }) ? pageAnchor({ url: r.final_url }, r.final_url, "host-link") : r.final_url);
      }
      if (rest.length) caption.append(` · ${rest.join(" · ")}`);
      figure.append(img, caption);
      if (r.outcome !== "ok" && r.outcome !== "queued") figure.append(el("p", "note", `Latest attempt: ${r.reason || OUTCOME_TEXT[r.outcome] || r.outcome}`));
      if (r.has_previous) {
        const toggle = el("button", "btn ghost sm", "Compare with previous", { type: "button" });
        const before = el("img", "shot", null, { src: shotUrl(project, h, `scheme=${encodeURIComponent(r.scheme)}&port=${r.port}&previous=1`), alt: `Previous screenshot of ${h.host} port ${r.port}`, loading: "lazy" });
        before.hidden = true;
        before.onerror = () => toggle.remove();
        toggle.onclick = () => { before.hidden = !before.hidden; toggle.textContent = before.hidden ? "Compare with previous" : "Hide previous"; };
        figure.append(toggle, before);
      }
      body.append(figure);
    });
    if (!withImage.length && h.screenshot) {
      // only a discovery screenshot exists (the older bbot capture): the host's own picture URL serves it
      const img = el("img", "shot", null, { src: shotUrl(project, h, `v=${h.screenshot_version || 0}`), alt: h.screenshot_alt || `Screenshot of ${h.host}`, loading: "lazy" });
      img.onerror = () => img.remove();
      body.append(img);
      if (note) body.append(el("p", "note", note));
    }
    rows.filter((r) => !r.has_image).forEach((r) =>
      body.append(el("p", "note", `${r.scheme}://${h.host}:${r.port}: ${OUTCOME_TEXT[r.outcome] || r.outcome}${r.reason ? `. ${r.reason}` : ""}`)),
    );
    if (data.unavailable_reason) body.append(el("p", "note", data.unavailable_reason));
  };
  paint({ screenshots: h.screenshots || [], note: h.screenshot_note });
  let polling = 0;
  const follow = async (token, tries) => {
    if (!isCurrent() || token !== polling) return;
    try {
      const data = await api("GET", `${baseOf(project)}/hosts/${h.id}/screenshots`);
      paint(data);
      if (data.queued && tries > 0) return void setTimeout(() => follow(token, tries - 1), 5000);
    } catch (e) {
      body.append(el("p", "note", `Status refresh failed: ${e.message}`));
    }
    button.disabled = !!(h.excluded || h.archived);
    button.textContent = "Take screenshot";
  };
  button.onclick = async () => {
    button.disabled = true;
    button.textContent = "Queued…";
    try {
      const data = await api("POST", `${baseOf(project)}/hosts/${h.id}/screenshot`, {});
      paint(data);
      toast("Screenshot queued");
      follow(++polling, 30);
    } catch (e) {
      toast(e.message, true);
      body.append(el("p", "note", e.message));
      button.disabled = !!(h.excluded || h.archived);
      button.textContent = "Take screenshot";
    }
  };
  return box;
}
// A port's RDP login-screen capture (cveFeed.rdp_shot): the image, exactly as read by the AI (never guessed), and its summary.
// Only ever present when nmap already confirmed the server accepts a connection without Network Level Authentication.
const rdpShotCard = (shot) => {
  const box = el("div", "rdp-shot");
  if (shot.outcome === "nla_required") {
    // no picture exists to take: the server insists on Network Level Authentication and paints nothing before sign-in
    box.append(el("div", "note", `RDP login screen: not captured. ${shot.reason || "NLA is required, so there is no sign-in screen to photograph."}`));
    return box;
  }
  box.append(el("div", "note", "RDP login screen (captured with no credentials sent)"));
  if (shot.url) {
    const img = el("img", "shot rdp-shot-img", null, { src: shot.url, alt: "RDP login screen capture", loading: "lazy" });
    img.onerror = () => img.remove();
    box.append(img);
  }
  if (shot.logged_in_user) box.append(badge(`Signed in: ${shot.logged_in_user}`, "smoke"));
  else if (!shot.error) box.append(badge("No one signed in", "success"));
  if (shot.summary) box.append(el("p", "note", shot.summary));
  if (shot.error) box.append(el("p", "note", `Could not be read: ${shot.error}`));
  if (shot.captured_at) box.append(el("p", "note", `Captured ${shortDate(shot.captured_at)}`));
  return box;
};
const DB_FIELD_LABELS = {
  version: "Version", protocol: "Protocol", role: "Role", architecture: "Architecture",
  uptime: "Uptime", authentication: "Authentication", auth: "Authentication",
  windows_server: "Windows server", version_number: "Version number",
  computer_name: "Computer name", domain: "Domain", fqdn: "FQDN", dns_domain: "DNS domain", os: "Operating system",
};
// A database port's richer metadata (cveFeed.db_intel), read from its own pre-authentication greeting. This is
// version and identity only, never a sign of whether the server needs a password: that question is answered
// separately, by the critical finding cveFeed.db_exposure raises when a real connection goes through unchallenged.
const dbFactsCard = (db) => {
  const rows = [];
  const seen = new Set();
  Object.values(db || {}).forEach((facts) => {
    Object.entries(facts || {}).forEach(([key, value]) => {
      if (key === "admin_party" || seen.has(key) || value === "" || value == null) return;
      seen.add(key);
      rows.push({ label: DB_FIELD_LABELS[key] || key, value: String(value) });
    });
  });
  if (!rows.length) return null;
  const box = el("div", "db-facts");
  box.append(kvBox(rows));
  if (Object.values(db || {}).some((facts) => facts && facts.admin_party)) {
    box.append(badge("Admin party: no authentication configured", "critical"));
  }
  return box;
};
const excerpt = (label, text) => {
  const box = el("div");
  box.append(el("div", "note", label), el("pre", "banner", text));
  return box;
};
// When no external check can settle a finding, the model suggests short, read-only local commands a host owner
// can run themselves (cveFeed.triage.suggest_local_checks). Unverified by this tool: shown as a suggestion, not evidence.
const localChecksBox = (local) => {
  const box = el("div", "local-checks");
  const commands = local?.commands || [];
  if (!commands.length && !local?.caveat) return box;
  box.append(el("p", "note", "AI-suggested, unverified: confirm against the vendor's own documentation."));
  commands.forEach((c) => {
    const row = el("div", "local-check");
    const head = el("div", "tools");
    head.append(badge(OS_LABEL[c.os] || c.os, "queued"));
    const copy = el("button", "btn ghost sm", "Copy", { type: "button" });
    copy.onclick = () => navigator.clipboard.writeText(c.command);
    head.append(copy);
    row.append(head, el("pre", "banner", c.command));
    if (c.look_for) row.append(el("p", "note", `Looks for: ${c.look_for}`));
    box.append(row);
  });
  if (local?.caveat) box.append(el("p", "note", local.caveat));
  return box;
};

// What a person needs to confirm one CVE, from the shared per-CVE record (cveFeed.detection): the same for every match of that CVE.
const GUIDE_SOURCE = { rules: "Written by rules from the CVE record", ai: "Written by AI", manual: "Written by a person" };
// the general steps name <TARGET> and <PORT>; on a match whose host and port are known (validated by the server) they are filled in
const fillIn = (text, fill) => (fill ? String(text || "").replace(/<(TARGET|PORT)>/g, (m, k) => fill[k] || m) : text);
const guidanceBox = (det, cveId, fill = null) => {
  const strategy = det && det.strategy;
  if (!strategy) return null;
  const box = el("div", "cve-guidance");
  const head = el("div", "tools");
  head.append(el("h4", "sub", `How to confirm ${cveId}`));
  const note = `${GUIDE_SOURCE[det.source] || "Written automatically"}${det.ai_model ? ` (${det.ai_model})` : ""}${det.updated ? `, ${shortDate(det.updated)}` : ""}`;
  head.append(badge(note, det.source === "ai" ? "queued" : "ice"));
  box.append(head);
  if (det.source === "ai") box.append(el("p", "note", "AI-written guidance: confirm it against the vendor advisory before acting on it."));
  if (strategy.summary) box.append(el("p", "", strategy.summary));
  if (det.note) box.append(el("p", "note", `${det.note[0].toUpperCase()}${det.note.slice(1)}.`)); // a check the record names that is stopped or not installed
  if (strategy.identify) box.append(el("p", "note", `How to tell it applies: ${strategy.identify}`));
  const list = (title, items, tone) => {
    if (!items || !items.length) return;
    box.append(el("div", "note guide-h", title));
    const ul = el("ul", `guide-list${tone ? " " + tone : ""}`);
    items.forEach((t) => ul.append(el("li", "", t)));
    box.append(ul);
  };
  const profile = strategy.validation || {};
  if (profile.remote_determinable) {
    // a client-side library's record says how its version is read (from the page's script files) and what a hit means
    const text = profile.remote_note || { yes: "cvENGINE can decide this from outside.", partial: "From outside cvENGINE can only see the reported version or the exposed service; a backported fix can fool it.", no: "This cannot be decided from outside; it needs a check on the host." }[profile.remote_determinable];
    box.append(el("p", "note", `${text}${profile.recommended_tools?.length ? ` Tools: ${profile.recommended_tools.join(", ")}.` : ""}`));
  }
  const remote = strategy.remote_checks || [];
  if (remote.length) {
    box.append(el("div", "note guide-h", "From outside (what cvENGINE runs)"));
    remote.forEach((c) => {
      const row = el("div", "local-check");
      const h = el("div", "tools");
      h.append(badge(c.how?.tool || c.kind, "queued"), el("span", "note", c.description));
      row.append(h);
      if (c.how?.invocation) {
        const invocation = fillIn(c.how.invocation, fill);
        const copy = el("button", "btn ghost sm", "Copy", { type: "button" });
        copy.onclick = () => navigator.clipboard.writeText(invocation);
        h.append(copy);
        row.append(el("pre", "banner", invocation));
      }
      if (c.how?.decide) row.append(el("p", "note", c.how.decide));
      box.append(row);
    });
  }
  list("Steps to confirm it", strategy.confirm_steps);
  const local = (strategy.local_checks || []).filter((c) => (c.commands || []).length);
  if (local.length) {
    box.append(el("div", "note guide-h", "On the host (read-only commands)"));
    local.forEach((c) => {
      box.append(el("p", "note", c.description));
      c.commands.forEach((cmd) => {
        const row = el("div", "local-check");
        const h = el("div", "tools");
        h.append(badge(OS_LABEL[cmd.platform] || cmd.platform, "queued"));
        if (cmd.needs_root) h.append(badge("needs admin rights", "smoke"));
        const copy = el("button", "btn ghost sm", "Copy", { type: "button" });
        copy.onclick = () => navigator.clipboard.writeText(cmd.command);
        h.append(copy);
        row.append(h, el("pre", "banner", cmd.command));
        if (cmd.explain) row.append(el("p", "note", cmd.explain));
        box.append(row);
      });
    });
  }
  list("Likely a true positive when", [...(strategy.true_positive_signs || []), ...(profile.validated_when || [])]);
  list("Likely a false positive when", [...(strategy.false_positive_signs || []), ...(strategy.false_positive_notes ? [strategy.false_positive_notes] : [])]);
  list("Not applicable when", profile.not_applicable_when);
  if (strategy.prerequisites?.length) list("Only affects hosts where", strategy.prerequisites);
  if (strategy.remediation) box.append(el("p", "", `Fix: ${strategy.remediation}`));
  return box;
};

function renderFinding(d, cfg, row) {
  const out = [];
  let jobFold = null;
  let advisoryFold = null;
  let tldrFold = null;
  let requestFold = null;
  const project = projectOf(row); // the finding's own project: its host, history and screenshots live there
  // the detail has no cve_id of its own; a match's list row carries its CVE, else its title starts with the id
  const cveId = d.kind === "match" ? (row && row.cve && row.cve.cve_id) || (d.title || "").split(" ")[0] : "";
  const head = el("div", "host-head");
  // the bucket check's hedge on a bucket it found by guessing the name is quiet context under the title, not part of it (cveFeed.situations.OWNERSHIP_HEDGE)
  const hedge = /\s*\((?:name guess, )?ownership unconfirmed\)\s*$/i;
  const guessed = hedge.test(d.title || "");
  head.append(el("h2", "host-title", guessed ? d.title.replace(hedge, "") : d.title), copyButton(() => location.href, "link to this finding", "link"));
  if (guessed) head.append(el("p", "note finding-owner-note", "Found by guessing the bucket name from your domain: check that it is yours."));
  const detailAge = agingOf(row || {});
  // the heat it shows on its host (a heat a person set wins; the tooltip says who and why), for a CVE match or a scanner finding
  let heatChip = d.heat ? heatBadge(d.heat, d.heat_reason) : null;
  if (heatChip) head.append(heatChip);
  if (d.severity) head.append(badge(d.severity, d.severity));
  // from the machine's own inventory report, not from an outside scan: the only way a local-only CVE becomes a finding
  if (d.host_reported) head.append(Object.assign(badge("Reported by the host", "success"), { title: "Found in this host's own inventory report (installed software and patch level), not by an outside scan" }));
  if (d.assessment_status === "closed_not_applicable") head.append(badge(/local-only/.test(d.assessment_reason || "") ? "Closed: local-only vulnerability" : /no version evidence/.test(d.assessment_reason || "") ? "Closed: no version evidence" : "Closed: different product", "ice"));
  head.append(aiBadge(d.ai, { project, kind: d.kind, id: d.id }));
  const vb = validationBadge({ validation_status: d.validation.status });
  if (vb) head.append(vb);
  const chip = projChip(row);
  if (chip) head.append(chip);
  const idline = el("p", "note");
  if (d.host) { idline.append(hostLink(d.host, project, d.host_label)); if (d.target && d.target !== d.host) idline.append(document.createTextNode(" · "), hostLink(d.target, project)); }
  else if (d.target) idline.append(hostLink(d.target, project));
  out.push(head, idline);
  if (detailAge) {
    const d0 = Math.floor(detailAge.days);
    const line = el("p", `note sla-line${detailAge.overdueBy ? " overdue" : ""}`);
    line.append(el("b", "", `Open ${d0} day${d0 === 1 ? "" : "s"}`));
    if (detailAge.sla) line.append(document.createTextNode(detailAge.overdueBy ? `. ${detailAge.overdueBy} day${detailAge.overdueBy === 1 ? "" : "s"} past the ${detailAge.sla} day target for ${detailAge.severity}.` : `. The target for ${detailAge.severity} is ${detailAge.sla} days, ${Math.max(0, Math.ceil(detailAge.sla - detailAge.days))} left.`));
    out.push(line);
  }

  if (d.automatic_validation) {
    const job = d.automatic_validation;
    jobFold = fold(job.source === "manual" ? "Manual validation" : "Automatic validation", `Job #${job.id}, ${job.status}${job.finished ? `, finished ${shortDate(job.finished)}` : ""}`);
    const status = jobFold.body;
    status.append(kvBox([
      { label: "Queue priority", value: job.priority === 0 ? "Fire" : job.priority === 3 ? "Manual" : "Smoke" },
      { label: "Job", value: `#${job.id} · ${job.status}` },
      { label: "Queued", value: shortDate(job.created) },
      { label: "Started", value: shortDate(job.started) },
      { label: "Finished", value: shortDate(job.finished) },
      { label: "Check outcome", value: job.check_state || "Waiting" },
      { label: "AI review", value: job.ai_state || "Waiting" },
      ...(job.reason ? [{ label: "Why skipped", value: job.reason.replaceAll("_", " ") }] : []),
    ]));
    if (job.error) status.append(el("p", "note", job.error));
  }

  if (d.assessment_status === "closed_not_applicable") {
    const closure = detailSection("Assessment closure");
    closure.append(el("p", "", d.assessment_reason));
    closure.append(el("p", "note", "This closure applies to the recorded candidate match only. It does not establish that other software on the host is safe, and it is separate from remediation."));
    out.push(closure);
  }

  if (d.kind === "match" && d.cve) {
    advisoryFold = fold(`About ${cveId || "this CVE"}`, "What the advisory says, the products it names and its links");
    const advisory = advisoryFold.body;
    advisory.append(el("p", d.cve.description ? "" : "note", d.cve.description || "No description is available in the CVE feed yet."));
    if (d.cve.summary && d.cve.summary !== d.cve.description) {
      advisory.append(el("h3", "sec", "Feed summary"), el("p", "", d.cve.summary));
    }
    if (d.cve.affected && d.cve.affected.length) {
      advisory.append(el("h3", "sec", "Products and versions in the advisory"));
      d.cve.affected.forEach((item) => {
        const name = [item.vendor, item.product || item.package].filter(Boolean).join(" ");
        const ranges = (item.ranges || []).map((r) => Object.entries(r).filter(([k, v]) => v && k !== "type")
          .map(([k, v]) => `${k} ${v}`).join(", ")).filter(Boolean).join("; ");
        advisory.append(el("div", "find", `${name || "Unspecified product"}${ranges ? `: ${ranges}` : ""}`));
      });
    } else advisory.append(el("p", "note", "Affected product and version data is unavailable."));
    const exploitation = d.cve.exploitation || {};
    const signal = (value, yes, no) => value === true ? yes : value === false ? no : "Unknown";
    // who reported each signal, when the threat-intelligence sources did (CISA KEV, ENISA EUVD, EPSS, Exploit-DB, Metasploit)
    const by = (exploitation.exploited_by || []).map((e) => `${e.source}${e.since ? ` since ${e.since}` : ""}${e.ransomware ? ", used in ransomware" : ""}`);
    const exploits = Object.entries(exploitation.public_exploits || {}).map(([source, n]) => `${source} (${n})`);
    const epss = exploitation.epss ? `${(exploitation.epss.score * 100).toFixed(1)}% chance of exploitation in 30 days${exploitation.epss.percentile != null ? ` (${Math.round(exploitation.epss.percentile * 100)}th percentile)` : ""}` : "";
    advisory.append(kvBox([
      { label: "Exploited in the wild", value: by.length ? `Listed: ${by.join("; ")}` : signal(exploitation.cisa_kev, "Listed in CISA's catalog", "Not listed in CISA's catalog") },
      { label: "Public exploit", value: exploits.length ? exploits.join(", ") : signal(exploitation.exploit_db, "Reported by feed", "No entry reported by feed") },
      { label: "EPSS", value: epss || signal(exploitation.epss_elevated, "Elevated (reported by feed)", "Not reported by feed") },
    ]));
    advisory.append(el("p", "note", exploitation.note || "Advisory signals do not prove this host is vulnerable."));
    if (d.cve.sources && d.cve.sources.length) {
      const names = d.cve.sources.map((source) => typeof source === "string" ? source :
        [source.name, source.id, source.url].filter(Boolean).join(" · ")).filter(Boolean);
      if (names.length) advisory.append(el("p", "note", `Feed sources: ${names.join("; ")}`));
    }
    if (d.cve.references && d.cve.references.length) {
      advisory.append(el("h3", "sec", "Advisory links"));
      d.cve.references.forEach((url) => {
        const line = el("div", "find");
        line.append(el("a", "", url, { href: url, target: "_blank", rel: "noopener noreferrer" }));
        advisory.append(line);
      });
    }
  }

  if (d.kind === "match" && d.cve && d.cve.tldrcve) {
    // tl;drCVE's plain-English write-up (CC BY 4.0): its verdict is a person's reading of the CVE, not of this host, so it sits beside the
    // advisory with the credit and links the license asks for, and no check command (the server keeps none)
    const t = d.cve.tldrcve;
    tldrFold = fold("tl;drCVE write-up", tldrcveSummary(t));
    const box = tldrFold.body;
    if (t.tldr) box.append(el("p", "", t.tldr));
    const rows = tldrcveRows(t);
    if (rows.length) box.append(kvBox(rows));
    const conditions = tldrcveConditions(t);
    if (conditions.length) {
      box.append(el("h3", "sec", "Affected when all of these are true"));
      conditions.forEach((c) => {
        const line = el("div", "find");
        line.append(el("b", "", c.label));
        if (c.text) line.append(el("p", "note", c.text));
        box.append(line);
      });
    } else if (!t.page_read) box.append(el("p", "note", "The affected conditions and fixed versions are read from the page on the next threat-intel run."));
    const fixed = tldrcveFixed(t);
    if (fixed.length) {
      box.append(el("h3", "sec", "First fixed versions"));
      fixed.forEach((f) => box.append(el("div", "find", f)));
    }
    const credit = tldrcveCredit(t);
    const pageLine = el("p", "");
    pageLine.append(el("a", "", credit.page.label, { href: credit.page.href, target: "_blank", rel: "noopener noreferrer" }));
    const note = el("p", "note tldrcve-credit", `${credit.text} License: `);
    note.append(el("a", "", credit.license.label, { href: credit.license.href, target: "_blank", rel: "noopener noreferrer" }));
    box.append(pageLine, note);
  }

  // "Waiting for AI triage." is true only while a model is connected to do it: with none, a finding that has no verdict yet never gets one
  const waitingForNobody = (ai) => ai.connected === false && (ai.status === "pending" || ai.status === "untracked");
  const noAssessment = {
    not_triaged: "No AI provider is configured, so there is no written assessment. The evidence stands on its own.",
    pending: "Waiting for AI triage.",
    untracked: "Waiting for AI triage.",
    error: "The last triage attempt failed. It is retried automatically.",
  };
  const excerpts = Object.entries(d.how_found.excerpts || {}).filter(([, v]) => v);
  if (excerpts.length) {
    const scriptOnly = excerpts.every(([k]) => k === "script_url" || k === "banner");
    // a TLS audit finding keeps the tool's own result string here, folded: the page's description is the plain sentence
    const toolOnly = excerpts.every(([k]) => k === "testssl_output");
    requestFold = toolOnly
      ? fold("testssl.sh output", "The raw result line the tool reported, for the record")
      : scriptOnly
        ? fold("Script read", "The library file cvENGINE fetched and read itself")
        : fold("Request and response", "The exact exchange the scanner matched (excerpts)");
    const EXCERPT_LABEL = { request: "Request (excerpt)", response: "Response (excerpt)", script_url: "Script fetched", banner: "Banner (excerpt)", testssl_output: "testssl.sh output", curl_command: "Reproduce with curl (credentials redacted)", oast_request: "Out-of-band callback the target made", oast_response: "Interactsh answer to the callback" };
    excerpts.forEach(([k, v]) => requestFold.body.append(excerpt(EXCERPT_LABEL[k] || k, v)));
  }

  const missed = d.not_seen ? `, not seen again on ${d.not_seen.day}` : "";
  const seenFold = fold("Seen and history", `First seen ${shortDate(d.first_seen)}, last seen ${shortDate(d.last_seen)}${missed}${d.history.length ? `, ${d.history.length} change${d.history.length === 1 ? "" : "s"} on this host` : ""}`);
  const seen = seenFold.body;
  seen.append(kvBox([
    { label: "First seen", value: shortDate(d.first_seen) },
    { label: "Last seen", value: shortDate(d.last_seen) },
    ...(d.not_seen ? [{ label: "Not seen again", value: `${d.not_seen.day}. ${d.not_seen.why}` }] : []),
  ]));
  if (!d.history.length) seen.append(el("p", "note", "No inventory changes are recorded for this host."));
  d.history.forEach((c) => {
    const line = el("div", "find");
    line.append(badge(CHANGE_LABEL[c.kind] || c.kind, changeClass(c)), changeCell(c, project), el("span", "note", shortDate(c.detected)));
    seen.append(line);
  });

  // Comments and operator notes (newest first): what people and agents observed, with the observation badge
  const notesFold = (d.notes || []).length ? fold("Notes", notesSummary(d.notes)) : null;
  if (notesFold) notesFold.body.append(notesList(d.notes, el, badge, shortDate));

  // The verdict, the model's own words, the severity view and the reason are in the AI card at the top; what is left is the detail behind them.
  const aiFold = fold("AI details", `${d.ai.model ? `Assessed by ${d.ai.model}${d.ai.triaged ? ` on ${shortDate(d.ai.triaged)}` : ""}` : "How the AI reached its view"}`);
  const ai = aiFold.body;
  if (d.ai.overridden) ai.append(el("p", "note", "Deterministic evidence rules determine whether a candidate can be cleared or confirmed."));
  if (d.ai.hard_evidence.length) {
    ai.append(el("h3", "sec", "Hard evidence"));
    d.ai.hard_evidence.forEach((t) => ai.append(el("div", "find", t)));
  }
  if (d.ai.invalid_output) ai.append(el("p", "note", "The model's reply could not be used, so this is marked as needing validation."));
  if (d.ai.advice.length && d.kind !== "match") {
    ai.append(el("h3", "sec", "Checks suggested by the model"));
    d.ai.advice.forEach((a) => ai.append(el("div", "find", `${a.kind}: ${a.note}`)));
    ai.append(el("p", "note", "These suggestions have not been executed unless a matching check appears below."));
  }
  if (d.ai.diagnostic) {
    const data = JSON.stringify(d.ai.diagnostic, null, 2);
    ai.append(excerpt("Safe diagnostic to share with support", data));
    const copy = el("button", "btn ghost sm", "Copy diagnostic", { type: "button" });
    copy.onclick = () => navigator.clipboard.writeText(data);
    ai.append(copy);
  }
  const aiHasDetail = ai.children.length > 0;

  const fix = el("section", "gl-card gl-todo");
  fix.append(el("h3", "gl-h", "What to do"));
  if (d.remediation.text) fix.append(el("p", "", d.remediation.text));
  if (d.remediation.scanner) fix.append(el("p", "", d.remediation.scanner));
  if ((d.remediation.fixed_in || []).length) fix.append(el("p", "note", `Fixed in: ${d.remediation.fixed_in.join(", ")}`));
  if (!d.remediation.text && !d.remediation.scanner && !(d.remediation.fixed_in || []).length) {
    fix.append(el("p", "note", "No remediation advice is recorded yet."));
  }
  if (d.agent_task) fix.append(el("p", "note", agentLine(d.agent_task)));
  (d.secrets || []).forEach((s) => {
    // a token finding's secret lives in the secrets inventory: its mask, kind and rating, and a link there (never the value)
    const line = el("p", "note");
    line.append("Tracked in Secrets: ", el("code", "", s.masked), ` (${s.label}, ${s.status === "unverified" ? s.severity_basis : s.status.replace(/_/g, " ")}) `);
    line.append(el("a", "", "Open Secrets", { href: `/cve/${encodeURIComponent(projectOf(row) || slug)}/secrets/` }));
    fix.append(line);
  });
  let statusNode = null;
  if (cfg.statusControl) {
    // the status is a change: in the all-projects view it is shown, and set from the finding's own project
    if (!ALL) fix.append((statusNode = cfg.statusControl(d)));
    else {
      const ro = el("div", "tools");
      const chip = badge(CL.statusLabel(d.remediation.status || "open").toLowerCase());
      chip.title = CL.closureText(d.remediation);
      ro.append(el("span", "note", "Remediation status"), chip);
      fix.append(ro, openInProject(row, cfg.kind === "match" ? "matches" : "vulns", `#${row.id}`));
    }
  }
  if (cfg.statusControl && (d.kind === "match" || d.kind === "vulnerability")) {
    // set from the finding's own project; in the all-projects view only shown
    if (!ALL) fix.append(findingHeatControl(d, () => {
      const next = d.heat ? heatBadge(d.heat, d.heat_reason) : null;
      if (heatChip && next) heatChip.replaceWith(next);
      else if (next) head.append(next);
      heatChip = next;
    }));
    else if (d.heat_override) fix.append(el("p", "note heat-override", heatOverrideText(d.heat_override)));
  }
  if (d.kind === "match" && d.assessment_status !== "closed_not_applicable") {
    const controls = el("div", "tools");
    const run = el("button", "btn sm", "Validate now", { type: "button" });
    run.dataset.validate = "now";
    const state = el("span", "note", "Runs this match's safe template checks and requests AI review in the queue.");
    run.onclick = async () => {
      run.disabled = true;
      run.textContent = "Validating…";
      try {
        const path = `${baseOf(project)}/matches/${d.id}/validate`;
        let job = await api("POST", path, {});
        state.textContent = `Validation ${job.status}.`;
        while (job.status === "queued" || job.status === "running") {
          await new Promise((resolve) => setTimeout(resolve, 3000));
          if (!controls.isConnected) return;
          job = await api("GET", `${path}/${job.id}`);
          state.textContent = `Validation ${job.status}.`;
        }
        if (job.status === "failed") state.textContent = `Validation failed: ${job.error || "see check details"}. AI review: ${job.result?.ai_state || "unknown"}.`;
        else {
          const checks = job.result?.checks || {};
          const review = job.result?.ai_state || "unknown";
          const planNote = (job.result?.plans || (job.result?.plan ? [job.result.plan] : []))
            .map((plan, index) => ` Plan ${index + 1}: ${plan.reason}`).join("");
          const draft = job.result?.template_candidate;
          const draftNote = draft ? ` Template candidate: ${draft.status}; not run on this host.` : "";
          const checkNote = ["no_check", "not_run", "observed"].includes(job.result?.check_state)
            ? `${job.result?.assessment_status === "unsupported_external" ? "External validation is unsupported with current evidence." : job.result?.check_state === "observed" ? "Only metadata was observed." : "No check executed."} ${(job.result?.check_notes || []).join(" ") || "Available evidence does not support a specific check yet."}`
            : `${checks.ran || 0} checks ran, ${checks.reused || 0} reused, ${checks.capped || 0} deferred.`;
          state.textContent = `Validation request completed: ${checkNote}${planNote}${draftNote} AI review: ${review}. Refresh to see the evidence.`;
        }
      } catch (err) {
        state.textContent = err.message;
      }
      run.textContent = "Validate now";
      run.disabled = false;
    };
    controls.append(run, state);
    fix.append(controls);
  }


  // What the match means in plain words, how sure cvENGINE is, the read-only steps for the host's owner and what each answer means
  // (match-explain.js). A closure it offers opens the usual note dialog with the evidence filled in and saves through the usual route.
  let explainNode = null;
  const drawExplain = (x) => explainCard(x, { status: d.remediation.status, readOnly: ALL || !cfg.statusControl, onClose: closeWithEvidence });
  const closeWithEvidence = async (status, note) => {
    const answer = await askClosureNote(status, 1, note);
    if (!answer) return;
    try {
      const r = await api("PATCH", `${baseOf(project)}/findings/match/${d.id}`, { status, note: answer.note });
      Object.assign(d.remediation, {
        status: r.remediation_status, note: r.remediation_note, closure_note: r.closure_note, closed_by: r.closed_by,
        closed_at: r.closed_at, closed_automatically: r.closed_automatically,
      });
      d.retest = r.retest || null;
      if (statusNode) {
        const next = cfg.statusControl(d);
        statusNode.replaceWith(next);
        statusNode = next;
      }
      const again = drawExplain(r.explain || d.explain);
      if (explainNode && again) {
        explainNode.replaceWith(again);
        explainNode = again;
      }
      toast(`Marked ${CL.statusLabel(status).toLowerCase()}`);
    } catch (err) {
      toast(err.message, true);
    }
  };
  if (d.kind === "match") explainNode = drawExplain(d.explain);

  const checkFold = fold("Confirm it yourself", `${d.validation.steps.length ? `${d.validation.steps.length} check${d.validation.steps.length === 1 ? "" : "s"} run. ` : ""}${d.confirm?.where?.length ? "Where to look on this host, what to look for, " : ""}How to verify it by hand, and every check that ran`);
  const check = checkFold.body;
  const mine = confirmBox(d.confirm); // every kind has one: a CVE match, a TLS audit result, a scanner, hygiene or route finding (where, what, read-only steps)
  if (mine) check.append(mine);
  const guide = d.kind === "match" ? guidanceBox(d.cve?.detection, cveId, d.confirm?.fill) : null;
  if (guide && mine) {
    // the generic record is the same for every host: folded under this match's own guidance
    const more = el("details", "confirm-generic");
    more.append(el("summary", "note", `General guidance for ${cveId || "this CVE"} (the same for every host)`), guide);
    check.append(more);
  } else if (guide) check.append(guide);
  const v = d.validation;
  // what is really true when no check has run: one is queued (and since when), none exists for this kind, triage has not finished, or the
  // sweep will (or will not) pick it up (confirm-guide-logic.js)
  if (!v.steps.length) check.append(el("p", "note check-state", checkStateText(d, shortDate)));
  if (v.status === "no_check" && !(guide && (d.cve?.detection?.strategy?.local_checks || []).some((c) => (c.commands || []).length))) check.append(localChecksBox(d.remediation.local_checks));
  v.steps.forEach((step) => {
    const card = el("div", "svc");
    if (step.display) card.append(el("pre", "banner mono", step.display));
    const result = `${STEP_RESULT[step.result] || step.result}${step.error ? `: ${step.error}` : ""}`;
    card.append(el("div", "find", `${step.label} · ran ${shortDate(step.ran_at)} · ${result}`));
    if (step.summary) card.append(el("div", "note", step.summary));
    if (step.note) card.append(el("div", "note", step.note));
    if (step.output_excerpt && step.output_excerpt !== step.summary) card.append(el("pre", "banner", step.output_excerpt));
    check.append(card);
  });
  Object.entries(v.evidence || {}).forEach(([kindName, e]) => {
    if (e.request) check.append(excerpt(`Evidence from the ${kindName.replace("_", " ")} check: request`, e.request));
    if (e.response) check.append(excerpt("Response", e.response));
    if (e.reply) check.append(excerpt("The service replied", e.reply));
  });
  if (v.status === "failed" && v.next_attempt) check.append(el("p", "note", `A failed check is never counted as clean. It is tried again after ${shortDate(v.next_attempt)}.`));
  if (v.status === "clean") check.append(el("p", "note", d.ai.hard_evidence.length
    ? "The check did not reproduce the finding; the hard evidence listed above still needs to be reconciled."
    : "This check did not reproduce the finding. It does not prove the host is unaffected."));
  if (v.status === "observed") check.append(el("p", "note", "These checks observed host metadata only. They did not validate or rule out this CVE on this host."));
  out.push(
    ...glance(d, { row, aiBadge: aiBadge(d.ai, { project, kind: d.kind, id: d.id }), note: noAssessment[waitingForNobody(d.ai) ? "not_triaged" : d.ai.status] }),
    ...(explainNode ? [explainNode] : []),
    fix,
    ...[checkFold, advisoryFold, tldrFold, seenFold, notesFold, aiHasDetail ? aiFold : null, requestFold, jobFold].filter(Boolean).map((x) => x.root),
  );
  // an OpenVAS result is output based on the Greenbone Community Feed: its ODbL notice, word for word as the server sends it
  if (d.data_notice) out.push(el("p", "note data-notice", d.data_notice));
  return out;
}

// One page of findings: the list down the left, the selected finding's full picture on the right (like Hosts). cfg:
// kind (the API's finding kind), path, noun and plural, filters (nodes), params(), empty, onLoaded, row(item) -> {heat, title, meta[],
// notes[]}, statusControl(detail) -> node (optional).
// Who is working on a finding: the registered agent holding its task, or a note that the work is waiting for one.
function agentLine(task) {
  if (!task) return null;
  const what = task.kind === "remediate" ? "fix" : "validation";
  return task.agent ? `Assigned to agent ${task.agent} (${what}, ${task.status})` : `Queued for an agent (${what})`;
}
const agentTag = (task) => (task ? badge(task.agent ? `agent: ${task.agent}` : "queued for agent", "info") : null);

// A finding's remediation status (a CVE match, scanner or hygiene finding), set in its detail pane with the fix (the CVE matches and
// Findings pages). Closing it (fixed, accepted risk, false positive) asks why first (closure-note.js); a false positive needs the answer.
// The closure line under it says who closed it, when and why, or the reason the engine closed it on its own.
function findingStatusControl(d) {
  const kind = d.kind || "match";
  const why = el("p", "note closure-note");
  const paint = () => {
    const r = d.remediation || {};
    why.textContent = CL.closureText(r) || r.note || "";
    why.hidden = !why.textContent;
  };
  // what a re-check found after it was marked fixed, and Retest now (POST .../retest: runs the check that proved it again on a Sentinel)
  const retestLine = el("p", "note retest-line");
  const retestNow = el("button", "btn ghost sm", "Retest now", { type: "button", title: "Run the check that proved this finding again, on a Sentinel" });
  const paintRetest = () => {
    const r = RT.retestOf(d);
    retestLine.textContent = r ? RT.sentence(r) : "";
    retestLine.hidden = !r;
    retestNow.hidden = !RT.canRetestNow({ retest: d.retest, remediation_status: d.remediation.status });
  };
  retestNow.onclick = async () => {
    retestNow.disabled = true;
    try {
      const r = await api("POST", `${base}/findings/${kind}/${d.id}/retest`);
      d.retest = r.retest;
      paintRetest();
      toast(r.queued ? "Retest queued" : r.retest.text);
    } catch (err) {
      toast(err.message, true);
    }
    retestNow.disabled = false;
  };
  const s = select("Remediation status", CL.STATUS_OPTIONS, async () => {
    const value = s.value;
    let body = { status: value }; // no note when not closing: the route leaves the stored one alone, and ours may be stale
    if (CL.asksForNote(value)) {
      const answer = await askClosureNote(value, 1);
      if (!answer) {
        s.value = d.remediation.status;
        return;
      }
      body = { status: value, note: answer.note };
    }
    try {
      const r = await api("PATCH", `${base}/findings/${kind}/${d.id}`, body);
      Object.assign(d.remediation, {
        status: r.remediation_status, note: r.remediation_note, closure_note: r.closure_note, closed_by: r.closed_by,
        closed_at: r.closed_at, closed_automatically: r.closed_automatically,
      });
      d.retest = r.retest || null;
      paint();
      paintRetest();
      toast(`Marked ${CL.statusLabel(value).toLowerCase()}`);
    } catch (err) {
      s.value = d.remediation.status;
      toast(err.message, true);
    }
  });
  s.value = d.remediation.status;
  const box = el("div", "tools");
  box.append(el("span", "note", "Remediation status"), s, why, retestLine, retestNow);
  paint();
  paintRetest();
  return box;
}

// A heat a person set by hand (the finding's heat_override, POST .../findings/{kind}/{id}/heat): the line that says who set it, when and
// why, and the control to set or clear it. Setting needs a reason; Clear goes back to the heat cvENGINE derives. Text only (el() sets
// textContent).
const HEAT_CHOICES = [["fire", "Fire"], ["smoke", "Smoke"], ["ice", "Ice"]];
const heatOverrideText = (o) => (o
  ? `Heat set to ${o.heat.charAt(0).toUpperCase()}${o.heat.slice(1)} by ${o.by ? o.by.username : "a user no longer here"} on ${shortDate(o.at)}${o.reason ? `: ${o.reason}` : ""}`
  : "");
function findingHeatControl(d, onChange) {
  const line = el("p", "note heat-override");
  const s = select("Heat set by hand", HEAT_CHOICES, () => {});
  const reason = el("input", "", null, { type: "text", maxlength: "1000", placeholder: "Why this heat (required)", "aria-label": "Why this heat" });
  const save = el("button", "btn sm", "Set heat", { type: "button" });
  const clear = el("button", "btn ghost sm", "Clear", { type: "button", title: "Go back to the heat cvENGINE derives" });
  const paint = () => {
    const o = d.heat_override;
    line.textContent = heatOverrideText(o);
    line.hidden = !o;
    clear.hidden = !o;
    s.value = o ? o.heat : d.heat || "smoke";
    reason.value = o ? o.reason : "";
  };
  const send = async (heat) => {
    const why = reason.value.trim();
    if (heat && !why) {
      toast("Say why this finding is " + heat, true);
      reason.focus();
      return;
    }
    save.disabled = clear.disabled = true;
    try {
      const r = await api("POST", `${base}/findings/${d.kind}/${d.id}/heat`, { heat: heat || null, reason: why });
      Object.assign(d, { heat: r.heat, heat_reason: r.heat_reason, heat_override: r.heat_override });
      paint();
      onChange();
      toast(heat ? `Heat set to ${heat}` : `Heat back to ${r.heat || "derived"}`);
    } catch (err) {
      toast(err.message, true);
    }
    save.disabled = clear.disabled = false;
  };
  save.onclick = () => send(s.value);
  clear.onclick = () => send("");
  const box = el("div", "heat-control");
  const tools = el("div", "tools");
  tools.append(el("span", "note", "Heat"), s, reason, save, clear);
  box.append(tools, line);
  paint();
  return box;
}

// A row's status chip when it is not open, its tooltip the closure line (who, when, why). null for an open finding.
function statusBadge(item) {
  // a finding marked fixed shows what its retest found (Fixed, verifying / Verified fixed / Fixed, not verified / ...), a reopened one says so
  const retest = RT.retestOf(item);
  if (retest) {
    const chip = badge(retest.label, RT.toneOf(retest));
    chip.title = [RT.sentence(retest), CL.closureText(item)].filter(Boolean).join(" ");
    return chip;
  }
  const status = item.status ?? item.remediation_status;
  if (!status || ["open", "actionable"].includes(status)) return null;
  const chip = badge(CL.statusLabel(status).toLowerCase(), status === "false_positive" ? "fp" : "");
  const why = CL.closureText(item);
  if (why) chip.title = why;
  return chip;
}

// Group a detail pane into sections (a heading and what follows it) and fold the ones that have nothing to say into a
// single line, so a host with no routes, changes or services does not read as a page of empty headings. Idempotent:
// run it again after a section fills in.
function foldPane(pane) {
  pane.querySelectorAll(":scope > .pane-sec").forEach((s) => s.replaceWith(...s.childNodes));
  const groups = [];
  let group = null;
  [...pane.children].forEach((n) => {
    if (n.matches("h3.sec")) {
      group = [n];
      groups.push(group);
    } else if (n.matches(".why,.tiles,.host-labels,.back,.host-head,.shot,.shot-compare")) group = null;
    else if (group) group.push(n);
  });
  const onlyNote = (n) =>
    n.matches("p.note") || (n.matches(".recent-changes,.web-routes") && n.children.length > 0 && [...n.children].every((c) => c.matches("p.note")));
  groups.forEach((g) => {
    const rest = g.slice(1);
    const empty = rest.length > 0 && rest.length <= 2 && rest.every(onlyNote) && rest.map((r) => r.textContent).join("").length < 110;
    const sec = el("section", `pane-sec${empty ? " is-empty" : ""}`);
    g[0].before(sec);
    sec.append(...g);
  });
}

// The host's history: every recorded change in the last year as a timeline, grouped by day, filtered by range and by what changed.
const HISTORY_GROUPS = [
  ["all", "All", null],
  ["ports", "Ports", ["port_opened", "port_closed", "service_changed"]],
  ["tech", "Technologies", ["tech_added", "tech_removed", "tech_version_changed"]],
  ["certs", "Certificates", ["cert_changed"]],
  ["web", "Web", ["auth_changed", "route_retired", "zombie_route", "screenshot_changed", "sensitive_found"]],
  ["life", "Lifecycle", ["host_new", "host_returned", "host_retired", "zombie_host", "zombie_cleared"]],
];
function buildHistory(box, events, project, total) {
  box.textContent = "";
  if (!events.length) {
    box.append(el("p", "note", "No changes have been recorded for this host in the last year."));
    return;
  }
  const RANGES = [["30", "Last 30 days"], ["90", "Last 90 days"], ["365", "Last year"]];
  let rangeDays = "90";
  let group = "all";
  const tools = el("div", "history-tools");
  const range = select("History range", RANGES, () => {
    rangeDays = range.value;
    paint();
  });
  range.value = rangeDays;
  const chips = el("div", "picker", null, { role: "group", "aria-label": "What changed" });
  const chipBtn = new Map();
  HISTORY_GROUPS.forEach(([key, label]) => {
    const b = el("button", "", null, { type: "button", "aria-pressed": String(key === group) });
    b.append(document.createTextNode(label), el("b", "", "0"));
    b.onclick = () => {
      group = key;
      paint();
    };
    chipBtn.set(key, b);
    chips.append(b);
  });
  tools.append(range, chips);
  const summary = el("p", "note history-summary");
  const feed = el("div", "timeline");
  box.append(tools, summary, feed);
  const inGroup = (c, key) => {
    const kinds = HISTORY_GROUPS.find((g) => g[0] === key)[2];
    return !kinds || kinds.includes(c.kind);
  };
  function paint() {
    const cutoff = Date.now() - Number(rangeDays) * 86400000;
    const inRange = events.filter((c) => Date.parse(c.detected) >= cutoff);
    chipBtn.forEach((b, key) => {
      b.setAttribute("aria-pressed", String(key === group));
      b.lastChild.textContent = String(inRange.filter((c) => inGroup(c, key)).length);
    });
    const shownEvents = inRange.filter((c) => inGroup(c, group)).sort((x, y) => Date.parse(y.detected) - Date.parse(x.detected));
    summary.textContent = shownEvents.length
      ? `${shownEvents.length} change${shownEvents.length === 1 ? "" : "s"}${total > events.length ? `. The latest ${events.length} of ${total} were loaded.` : ""}`
      : "Nothing matches this range and filter.";
    feed.textContent = "";
    let day = null;
    shownEvents.forEach((c) => {
      const label = fmtDay(c.detected);
      if (label !== day) {
        day = label;
        feed.append(el("h3", "tl-day", label));
      }
      const row = el("div", "tl-event");
      row.append(el("time", "tl-time", fmtTime(c.detected, false), { datetime: c.detected, title: `${fmtDateTime(c.detected)} ${zoneLabel()}` }), badge(CHANGE_LABEL[c.kind] || c.kind, changeClass(c)));
      const what = el("span", "tl-what");
      what.append(changeCell(c, project));
      row.append(what);
      if (c.scan_id) row.append(el("a", "tl-scan", `#${c.scan_id}`, { href: scanHref(project, c.scan_id), title: "The scan that saw it" }));
      feed.append(row);
    });
  }
  paint();
}

// How long a finding has been open, against how long its severity allows. The days are the project's own (projects/<slug>/settings,
// read once per project by loadSla before a list draws its rows) and these defaults until then; a finding that is fixed, closed or
// accepted has no age to chase.
const SLA_DAYS = { critical: 7, high: 30, medium: 90, low: 180 };
const slaByProject = new Map();
async function loadSla(project) {
  if (!project || project === "_all" || slaByProject.has(project)) return;
  try {
    const settings = await api("GET", `${baseOf(project)}/settings`);
    slaByProject.set(project, { ...SLA_DAYS, ...((settings && settings.sla_days) || {}) });
  } catch (_) {
    /* the defaults stand in; the next list asks again */
  }
}
const SETTLED = ["fixed", "accepted_risk", "closed", "ruled out", "resolved", "dismissed", "not_applicable", "false_positive", "invalid"];
// The unified Findings rows carry `detected` and `severity`; a CVE match row (the matches page) has `first_seen` and a CVSS score instead,
// banded as the server bands a CVE inside the Findings list (9.0 critical, 7.0 high, 4.0 medium, else low).
const detectedOf = (item) => item.detected || item.first_seen;
const severityOf = (item) => {
  if (item.severity) return item.severity;
  const cvss = item.cve && item.cve.cvss;
  return cvss == null ? undefined : cvss >= 9 ? "critical" : cvss >= 7 ? "high" : cvss >= 4 ? "medium" : "low";
};
function agingOf(item) {
  const status = String(item.status ?? item.remediation_status ?? "").toLowerCase();
  const started = Date.parse(detectedOf(item) || "");
  if (!Number.isFinite(started) || SETTLED.includes(status)) return null;
  const days = Math.max(0, (Date.now() - started) / 86400000);
  const severity = severityOf(item);
  const sla = (slaByProject.get(projectOf(item)) || SLA_DAYS)[severity];
  return { days, sla, severity, overdueBy: sla && days > sla ? Math.floor(days - sla) : 0 };
}
const ageWord = (days) => (days < 1 ? `${Math.max(1, Math.round(days * 24))}h` : days < 60 ? `${Math.floor(days)}d` : `${Math.floor(days / 30)}mo`);
function ageTags(item) {
  const age = agingOf(item);
  if (!age) return [];
  const out = [el("span", "age-tag", ageWord(age.days), { title: `Open for ${Math.floor(age.days)} day${Math.floor(age.days) === 1 ? "" : "s"}${age.sla ? `. A ${age.severity} finding should be handled within ${age.sla} days.` : ""}` })];
  if (age.overdueBy) out.push(el("span", "age-tag overdue", `overdue ${age.overdueBy}d`, { title: `${age.overdueBy} day${age.overdueBy === 1 ? "" : "s"} past the ${age.sla} day target for ${age.severity}` }));
  return out;
}

function findingPage(mount, cfg) {
  const split = el("div", "split");
  const side = el("aside", "split-list card");
  const pane = el("section", "split-pane card");
  pane.setAttribute("aria-live", "polite");
  split.append(side, pane);
  // what waits in this project for the person-only setting (cveFeed.check_outcome.waiting): one line for the list, never one per CVE
  const checksWaiting = el("p", "note checks-waiting");
  checksWaiting.hidden = true;
  const paintChecksWaiting = (w) => {
    checksWaiting.hidden = !(w && w.text);
    checksWaiting.textContent = (w && w.text) || "";
  };
  mount.append(checksWaiting, split);
  const rows = el("div", "host-rows");
  // Bulk status change for CVE matches, scanner findings and hygiene findings through one server route
  // (POST findings/status, up to 200 items per request, per-item results). A server without that route still handles CVE
  // matches one at a time through PATCH matches/<id>; that older route replaces the note, so the fallback sends the old one back.
  const BULK_KINDS = ["match", "vulnerability", "hygiene"];
  const STATUS_LABELS = CL.STATUS_OPTIONS;
  const BULK_MAX = 200;
  const itemKind = (item) => (cfg.kindOf ? cfg.kindOf(item) : cfg.kind);
  const isBulkable = (item) => BULK_KINDS.includes(itemKind(item));
  // A group row (GET findings?group=cve) stands for several hosts' findings: it is sent as its members, each through the same route and
  // the same per-finding gates and audit, and the members' results are read back onto the row (finding-groups-logic.js).
  const resultKey = (i) => `${itemKind(i)}-${i.id}`;
  // A group sends only the members the change applies to: by default the open and in progress ones whose status it changes (fixed,
  // accepted and ruled-out hosts are left as they are unless `includeClosed`). The summary counts findings and sites, not rows.
  // `detail`: the closing note ({note}) asked for before the change, put on every finding it changes
  async function setStatusBatch(items, value, opts = {}, detail) {
    const note = detail ? detail.note : undefined;
    if (!items.some(FG.isGroup)) {
      const r = await setStatusEach(items, value, note);
      return { ...r, summary: FG.doneSummary(r.ok) };
    }
    const r = FG.foldResults(items, await setStatusEach(FG.expandForBulk(items, value, opts), value, note), resultKey);
    return { ...r, summary: FG.doneSummary(r.ok) };
  }
  // Undo: every finding (every member of a group) back to its own earlier status
  async function restoreStatuses(items, priorOf) {
    const out = { ok: [], failed: [] };
    for (const [was, group] of FG.restoreBatches(items, priorOf)) {
      const r = await setStatusEach(group, was);
      out.ok.push(...r.ok);
      out.failed.push(...r.failed);
    }
    return out;
  }
  // How many findings a change to `value` touches (a group row stands for the members it changes), for the note dialog's words
  const changeCount = (items, value, opts) => items.reduce((n, i) => n + (FG.isGroup(i) ? FG.targetsOf(i.group, value, opts).ids.length : 1), 0);
  const askNote = (value, items, opts = {}) => (CL.asksForNote(value) ? askClosureNote(value, changeCount(items, value, opts) || 1) : Promise.resolve(undefined));
  async function setStatusEach(items, value, note) {
    const noteField = note === undefined ? {} : { note }; // left out: each finding keeps its own stored note (Undo, reopening)
    const ok = [];
    const failed = [];
    const groups = new Map(); // one request series per project (the all-projects view mixes them)
    items.forEach((item) => {
      const p = projectOf(item);
      if (!groups.has(p)) groups.set(p, []);
      groups.get(p).push(item);
    });
    for (const [project, group] of groups) {
      const where = baseOf(project);
      for (let at = 0; at < group.length; at += BULK_MAX) {
        const chunk = group.slice(at, at + BULK_MAX);
        try {
          const r = await api("POST", `${where}/findings/status`, { items: chunk.map((i) => ({ kind: itemKind(i), id: i.id })), status: value, ...noteField });
          const bad = new Map((r.failed || []).map((f) => [`${f.kind}-${f.id}`, f.error || "not updated"]));
          chunk.forEach((i) => (bad.has(`${itemKind(i)}-${i.id}`) ? failed.push({ item: i, error: bad.get(`${itemKind(i)}-${i.id}`) }) : ok.push(i)));
        } catch (err) {
          if (err.status === 404 && err.message === "not found") {
            // this server does not have the bulk route yet
            for (const i of chunk) {
              if (itemKind(i) !== "match") {
                failed.push({ item: i, error: "This server cannot set a status on this kind of finding yet. Update the server." });
                continue;
              }
              try {
                await api("PATCH", `${where}/matches/${i.id}`, { status: value, ...noteField }); // without a note the stored one stays
                ok.push(i);
              } catch (e) {
                failed.push({ item: i, error: e.message });
              }
            }
          } else {
            chunk.forEach((i) => failed.push({ item: i, error: err.message }));
          }
        }
      }
    }
    return { ok, failed };
  }
  const bulk = cfg.bulk
    ? createBulk({
        side,
        rows,
        noun: "finding",
        labelOf: (item) => {
          const name = item.title || (item.cve && item.cve.id) || `#${item.id}`;
          if (FG.isGroup(item)) return `${name} ${FG.hostsText(item.group)}`;
          return item.__groupOf && item.host ? `${name} on ${item.host}` : name; // one member of a group, in a failure report
        },
        selectable: isBulkable,
        hint: "",
        afterRun: () => list.reload(),
        actions: [
          {
            select: { label: "Mark as", options: CL.STATUS_OPTIONS },
            label: "Change status",
            verb: "Updating",
            done: "Updated",
            // a selection holding a group asks first, saying how many hosts change and how many settled ones are left alone
            confirm: (n, items, value) => FG.confirmText(items, value),
            confirmTitle: (items) => `Change ${items.filter(FG.isGroup).length === 1 ? "a group of hosts" : "groups of hosts"}?`,
            // closing asks why first (a false positive must say), and the note goes on every finding the change touches
            detail: (value, items) => askNote(value, items),
            runBatch: (items, value, detail) => setStatusBatch(items, value, {}, detail),
            // Undo only where the earlier status is one the server can set back (open, in progress, fixed, accepted risk, false positive); the unified list
            // says status, the matches list remediation_status, and a group row each member's own (FG.priorOf)
            prior: FG.priorOf,
            restoreBatch: restoreStatuses,
          },
        ],
      })
    : null;
  const fresh = newToggle(rows);
  const lastLook = cfg.seenPage && !ALL ? sinceLastVisit(cfg.seenPage, slug) : null;
  // "Overdue 3": narrows the list to findings past their severity's target
  const overdueBtn = el("button", "new-toggle overdue-toggle", "", { type: "button", "aria-pressed": "false", title: "Show only findings past their time target" });
  overdueBtn.hidden = true;
  overdueBtn.onclick = () => {
    const on = !rows.classList.contains("only-overdue");
    rows.classList.toggle("only-overdue", on);
    overdueBtn.setAttribute("aria-pressed", String(on));
  };
  const updateOverdue = () => {
    const n = rows.querySelectorAll("[data-overdue]").length;
    overdueBtn.textContent = `Overdue ${n}`;
    overdueBtn.hidden = n === 0;
    if (n === 0) rows.classList.remove("only-overdue");
  };
  const metaRow = el("div", "list-meta");
  const metaTools = el("span", "meta-tools");
  metaTools.append(fresh.node, overdueBtn);
  if (cfg.csv) {
    metaTools.append(
      exportButton({
        run: async (progress) => {
          const { rows, truncated } = await collectAll((page, size) => api("GET", `${cfg.path}?${query({ ...(cfg.exportParams || cfg.params)(), page, page_size: size })}`), progress);
          return { filename: `cvengine-${cfg.csv.name}-${ALL ? "all" : slug}-${stamp()}.csv`, columns: cfg.csv.columns, rows, truncated };
        },
      }),
    );
  }
  if (bulk) metaTools.append(bulk.toggle);
  const countLine = el("span", "list-count note");
  metaRow.append(countLine, metaTools);
  const isSearch = (n) => n instanceof Element && n.matches("input[type=search]");
  const lh = listHead({ page: cfg.seenPage || cfg.kind || "findings", lead: cfg.filters.filter(isSearch), panelNodes: cfg.filters.filter((n) => !isSearch(n)), meta: metaRow });
  side.append(lh.head, ...(bulk ? [bulk.note, bulk.bar] : []), rows);
  const byId = new Map();
  let current = null;
  let token = 0;
  // A page of one kind keys its rows by id. A mixed page (cfg.kindOf: the unified Findings list) keys them "kind-id", since a
  // CVE match and a scanner finding can share an id, and each row opens the detail of its own kind.
  const kindOf = (item) => (cfg.kindOf ? cfg.kindOf(item) : cfg.kind);
  const keyOf = (item) => (cfg.kindOf ? `${kindOf(item)}-${item.id}` : String(item.id));
  const parseKey = (key) => {
    if (!cfg.kindOf) return Number(key) ? { id: Number(key), kind: cfg.kind } : null;
    if (Number(key)) return { id: Number(key), kind: cfg.kind }; // an older link (#id) names the page's own kind
    const m = /^(match|vulnerability|hygiene|route)-(\d+)$/.exec(key || "");
    return m ? { id: Number(m[2]), kind: m[1] } : null;
  };
  // The address of a selected finding. Fetching the detail needs its project, so in the all-projects view the hash carries it
  // (#project:key) and a reload reopens the finding even when it is not on the first page. One project: #key.
  const hashOf = (item) => (ALL ? `${item.project}:${keyOf(item)}` : keyOf(item));
  const wantedFromHash = () => {
    const [target, flag] = location.hash.slice(1).split("&");
    const [a, b] = target.split(":");
    const validate = flag === "validate";
    if (ALL) return b && parseKey(b) && /^[-\w]+$/.test(a) ? { key: b, project: a, validate } : null;
    return parseKey(a) ? { key: a, project: slug, validate } : null;
  };

  // ``validate``: arrived through a "Needs validation" label, which means "open this and run Validate now"
  async function show(key, project = slug, { validate = false } = {}) {
    key = key == null ? null : String(key);
    current = key;
    rows.querySelectorAll(".host-row").forEach((r) => r.classList.toggle("sel", r.dataset.key === current));
    split.classList.toggle("has-sel", !!key);
    pane.textContent = "";
    const wanted = parseKey(key);
    if (!wanted) {
      pane.append(el("p", "empty", `Select a ${cfg.noun} to see how it was found and what to do about it.`));
      return;
    }
    const { id, kind } = wanted;
    const mine = (token += 1);
    const back = el("button", "btn ghost sm back", `← All ${cfg.plural}`, { type: "button" });
    back.onclick = () => {
      history.replaceState(null, "", location.pathname + location.search);
      show(null);
    };
    pane.append(back, el("div", "skeleton"), el("div", "skeleton"));
    try {
      // the detail comes from the finding's own project; in the all-projects view the row (when loaded) supplies its name too
      const row = byId.get(key) || { id, project };
      const d = await api("GET", `${baseOf(project)}/findings/${kind}/${id}`);
      if (mine !== token) return;
      pane.textContent = "";
      pane.append(back, ...renderFinding(d, cfg.forKind ? cfg.forKind(kind) : cfg, row));
      if (FG.isGroup(row) && row.id === id && kind === "match") {
        // a group row opens its hottest member: say so, and that every host keeps its own status
        back.after(el("p", "note group-note", VG.isVersionGroup(row)
          ? `This row groups ${FG.hostsText(row.group)}, all read as ${row.group.product} ${row.group.version} (${FG.statusSplit(row.group)}). ${row.group.note} Shown here: ${d.title || "the hottest"} on ${d.host}, the hottest of them. Each finding keeps its own status, validation and history; open one from the list on the row.`
          : `This row groups the same client-side library file ${FG.hostsText(row.group)} of ${row.group.registrable_domain} (${FG.statusSplit(row.group)}). Shown here: ${d.host}, the hottest of them. Each host keeps its own status, validation and history; open one from the host list on the row.`));
      }
      if (validate) {
        if (location.hash.includes("&validate")) history.replaceState(null, "", `${location.pathname}${location.search}#${ALL ? `${project}:${key}` : key}`); // a reload must not run it again
        const run = pane.querySelector("[data-validate]");
        if (run && !run.disabled) {
          run.scrollIntoView({ block: "center" });
          run.focus(); // never click for the visitor: a link or a pasted URL must not start a validation run by itself
        } else if (run == null) pane.append(el("p", "note", "Validate now is not available for this finding."));
      }
    } catch (err) {
      if (mine !== token) return;
      pane.textContent = "";
      pane.append(back, el("p", "msg err", err.message));
    }
  }

  const list = createList({
    mount: side,
    skeleton: "rows",
    onReset: () => {
      rows.textContent = "";
      byId.clear();
    },
    path: cfg.path,
    params: cfg.params,
    empty: cfg.empty,
    noun: cfg.noun,
    plural: cfg.plural,
    onLoaded: (data, reset, quiet) => {
      countLine.textContent = `${data.count} ${data.count === 1 ? cfg.noun : cfg.plural}`;
      lh.refresh();
      if (data && "checks_waiting" in data) paintChecksWaiting(data.checks_waiting);
      if (cfg.onLoaded) cfg.onLoaded(data, reset, quiet);
    },
    prepare: async (items) => {
      await Promise.all([...new Set(items.map(projectOf))].map(loadSla));
      if (!items.length && cfg.askScanned) cfg.askScanned(await neverScanned());
    },
    // quiet: a refresh nobody asked for. The rows are drawn aside and handed to renderKeepingState, so a disclosure the reader opened in a row (the hosts of a
    // finding group) and the scroll of the list survive it (static/cve/keep-state.js)
    render: (_, items, reset, quiet) => {
      const target = reset && quiet ? el("div") : rows;
      if (reset) {
        if (target === rows) rows.textContent = "";
        byId.clear();
      }
      items.forEach((item) => {
        byId.set(keyOf(item), item);
        const r = cfg.row(item);
        const row = selectableRow(keyOf(item), r.heat, "key");
        const title = el("span", "cve-id");
        if (r.title instanceof Node) title.append(r.title);
        else title.textContent = r.title;
        // the chip that says how bad it is (r.lead) sits on the title's line, after the title, so it is never at the end of a long second line
        const lead = (r.lead || []).filter(Boolean);
        if (lead.length) {
          const top = el("span", "row-head");
          top.append(title, ...lead);
          row.append(top);
        } else row.append(title);
        // a row is two lines: the title, then one line of meta that opens with the host (and product) and carries the badges; what does not fit
        // on that line (the description, the badges past the edge) is in the pane, and the row's tooltip says all of it
        const meta = el("span", "host-meta");
        const lines = (r.notes || []).filter(Boolean);
        const hostLine = lines.length && lines[0] instanceof Node ? lines.shift() : null;
        if (hostLine) meta.append(hostLine);
        meta.append(...r.meta.filter(Boolean));
        r.notes = lines;
        if (isNewSince(detectedOf(item), lastLook)) {
          row.dataset.fresh = "1";
          meta.prepend(newTag());
        }
        const aging = agingOf(item);
        if (aging) meta.append(...ageTags(item));
        if (aging && aging.overdueBy) row.dataset.overdue = "1";
        row.append(meta);
        row.title = [title.textContent, ...lead.map((c) => c.textContent.trim()), ...[...meta.children].map((c) => c.textContent.trim()), ...lines.filter((n) => typeof n === "string")].filter(Boolean).join("\n");
        const rowName = item.title || (item.cve && item.cve.id) || `finding ${item.id}`;
        attachRowMenu(row, rowName, () => {
          const was = item.status ?? item.remediation_status;
          const prior = FG.priorOf(item);
          const menu = [
            { section: "copy", label: "Copy title", run: () => copyValue(rowName, "title") },
            { section: "copy", label: "Copy link", run: () => copyValue(`${location.origin}${location.pathname}#${hashOf(item)}`, "link") },
            { section: "open", label: "Open in a new tab", run: () => window.open(`${location.pathname}${location.search}#${hashOf(item)}`, "_blank", "noopener") },
          ];
          if (isBulkable(item)) {
            const group = FG.isGroup(item);
            // a group: the plain entries change its open and in progress hosts only; when some are fixed, accepted or ruled out, a
            // second set of entries includes them, and says so
            const variants = [{ includeClosed: false }, ...(group && FG.closedCount(item.group) ? [{ includeClosed: true }] : [])];
            variants.forEach((opts) =>
              STATUS_LABELS.forEach(([value, label]) => {
                const hosts = group ? FG.targetsOf(item.group, value, opts).ids.length : 0;
                menu.push({
                  section: opts.includeClosed ? "status-closed" : "status",
                  label: group ? FG.menuLabel(item, value, label, opts) : `Mark as ${label}`,
                  disabled: group ? hosts === 0 : was === value,
                  run: async () => {
                    const detail = await askNote(value, [item], opts);
                    if (detail === null) return; // the note dialog was cancelled
                    const r = await setStatusBatch([item], value, opts, detail);
                    if (r.failed.length) return toast(r.failed[0].error, true);
                    list.reload();
                    if (prior !== undefined) {
                      undoNotice(`Marked ${label.toLowerCase()}: ${r.summary}`, async () => {
                        const back = await restoreStatuses(r.ok, () => prior);
                        toast(back.failed.length ? back.failed[0].error : "Undone", back.failed.length > 0);
                        list.reload();
                      });
                    } else toast(`Marked ${label.toLowerCase()}: ${r.summary}`);
                  },
                });
              }),
            );
          }
          return menu;
        });
        (r.notes || []).filter(Boolean).forEach((n) => row.append(n instanceof Node ? n : el("span", "note host-why", n)));
        row.onclick = (e) => {
          const member = e.target.closest("a[data-finding-key]"); // one host of a group: open its own finding here
          if (member && !e.metaKey && !e.ctrlKey && !e.shiftKey) {
            e.preventDefault();
            history.replaceState(null, "", location.pathname + location.search + `#${ALL ? `${projectOf(item)}:` : ""}${member.dataset.findingKey}`);
            show(member.dataset.findingKey, projectOf(item));
            return;
          }
          if (e.target.closest("a, summary, details")) return; // a link inside the row goes where it points; a group's host list opens in place
          history.replaceState(null, "", location.pathname + location.search + `#${hashOf(item)}`);
          revealPane(pane); // before show(): show() empties the pane while the detail loads, and the page height it then has decides nothing
          show(keyOf(item), projectOf(item));
        };
        if (bulk) bulk.decorate(row, item, keyOf(item));
        target.append(row);
      });
      if (target !== rows) keepRows(rows, target);
      settleRows(rows);
      fresh.update();
      updateOverdue();
      if (bulk) bulk.prune();
      const wanted = wantedFromHash();
      if (current == null && wanted) show(wanted.key, wanted.project, { validate: wanted.validate });
      else if (current == null && window.matchMedia("(min-width:900px)").matches && items.length) show(keyOf(items[0]), projectOf(items[0]));
    },
  });
  // A "Needs validation" label elsewhere on this page opens its finding here without leaving the page (and, for a match, presses
  // Validate now); from any other page the same link navigates here and the hash does it.
  document.addEventListener("click", (e) => {
    const link = e.target.closest && e.target.closest("a.needs-validation");
    if (!link || e.defaultPrevented || e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
    const { kind, id, project } = link.dataset;
    // the unified Findings list opens a finding of any kind; the matches page only its own
    const mine = cfg.kindOf ? Boolean(FINDING_KINDS[kind]) : kind === cfg.kind;
    if (!root.isConnected || !mine || (!ALL && project !== slug)) return;
    e.preventDefault();
    const key = cfg.kindOf ? `${kind}-${id}` : String(id);
    history.replaceState(null, "", location.pathname + location.search + `#${ALL ? `${project}:${key}` : key}`);
    show(key, project, { validate: kind === "match" });
  });
  show(null);
  list.start();
  return list;
}

const FINDING_KINDS = { match: 1, vulnerability: 1, hygiene: 1, route: 1 };
// A list row that selects an item. It is a div, not a button: a row holds links (the host, the CVE) and a link inside a button
// is invalid HTML that browsers handle inconsistently. Keyboard use matches a button's.
// A selectable row is one control (role=button); the links inside it (host, address) stay clickable but leave the tab order,
// so the row never nests focusable content. Run after a page of rows is drawn.
// The rows of a quiet refresh (built in ``aside``) go into ``rows`` through renderKeepingState: each row is replaced (a row's handlers close over its item),
// keeping what the reader did in them and the scroll of the list.
const keepRows = (rows, aside) => {
  aside.childNodes.forEach((n) => n.setAttribute && n.setAttribute("data-keep-fresh", ""));
  renderKeepingState(rows, () => Array.from(aside.childNodes), { after: () => settleRows(rows) });
};

const settleRows = (container) => container.querySelectorAll(".host-row a").forEach((a) => a.setAttribute("tabindex", "-1"));

function selectableRow(id, heat, attr = "id") {
  // A focusable row with no button role: it holds links (host, address), and a button may not contain interactive content.
  // The selected state is mirrored to aria-current so screen readers can tell which row the detail pane shows.
  const row = el("div", "host-row", null, { tabindex: "0" });
  new MutationObserver(() => (row.classList.contains("sel") ? row.setAttribute("aria-current", "true") : row.removeAttribute("aria-current"))).observe(row, {
    attributes: true,
    attributeFilter: ["class"],
  });
  row.dataset[attr] = id;
  row.dataset.heat = heat || "";
  row.addEventListener("keydown", (e) => {
    if ((e.key === "Enter" || e.key === " ") && e.target === row) {
      e.preventDefault();
      row.click();
    }
  });
  return row;
}

// --- targets across every project (read-only): no selection, delete, scope, discovery or scan; those are per project ----------
function allTargets(mount) {
  const tools = el("div", "tools");
  const q = searchBox("Search targets", () => list.reload());
  tools.append(q);
  mount.append(
    tools,
    el(
      "p",
      "note ro-note",
      'Read-only. Open a project to scan, discover or delete its targets. "Add targets" works here with a #Project line above each list.',
    ),
  );
  const list = createList({
    mount,
    path: `${base}/targets`,
    params: () => ({ q: q.value }),
    empty: () =>
      q.value.trim()
        ? { icon: "search", title: "No target matches", body: `Nothing matches \u201c${q.value.trim()}\u201d.`, actions: [{ label: "Clear search", run: () => { q.value = ""; list.reload(); } }] }
        : { ...NO_TARGETS, actions: addTargetsAction() },
    render: table(
      withProject([
        { label: "Target", render: (t) => named(hostLink(t.name, projectOf(t)), t) },
        { label: "Scope", render: (t) => (t.host_scoped ? "this host only" : t.scope_mode === "parent" ? "includes parent domain" : "auto") },
        { label: "Discovery", render: (t) => modeText(t.discovery_mode) },
        { label: "Hosts", cls: "num", render: (t) => t.hosts ?? "-" },
        { label: "Exposed", render: (t) => meterCell(t.exposed, t.hosts) },
        { label: "Added", render: (t) => shortDate(t.created) },
        { label: "Last scan", render: (t) => shortDate(t.last_scan) },
        {
          label: "",
          render: (t) => el("a", "btn ghost sm", "Open project", { href: `/cve/${encodeURIComponent(projectOf(t))}/targets/` }),
        },
      ]),
    ),
  });
  document.addEventListener("cve:targets-added", () => list.reload());
  list.start();
}

// --- pages ----------------------------------------------------------------------
// Stop all scanning / Resume all scanning: the instance-wide pause (App Admins only), at the top of the Scans page so it is one click away.
// Stopping holds scheduled and queued work in every project and stops what is running; resuming lets queued work start again
// (scans that were stopped are not restarted). Returns null for anyone who is not an App Admin: the server allows only them.
function globalScanControl() {
  if (root.dataset.appAdmin !== "1") return null;
  const control = el("section", "scan-control");
  const button = el("button", "btn lg", "Stop all scanning", { type: "button" });
  const state = el("div", "note", null, { role: "status" });
  state.append(waiting("Loading the global scanning state", { live: false })); // state is already a status region
  control.append(button, state);
  let paused = null;
  let busy = false;
  function show(data) {
    paused = data.paused;
    button.textContent = paused ? "Resume all scanning" : "Stop all scanning";
    button.className = paused ? "btn lg" : "btn lg danger";
    button.disabled = busy;
    const tasks = data.active_worker_tasks;
    if (data.last_error) state.textContent = data.last_error;
    else if (!paused) state.textContent = "Scanning is running in every project.";
    else if (data.state === "stopping") state.textContent = `All scanning is stopped. ${tasks} task${tasks === 1 ? " is" : "s are"} still finishing.`;
    else state.textContent = `All scanning is stopped${data.reason ? ` (${data.reason})` : ""}. Queued work waits until you resume.`;
  }
  async function refresh() {
    try {
      const data = await api("GET", "/cve/api/admin/scan-control");
      if (control.isConnected) show(data);
    } catch (err) {
      state.textContent = `Could not read the scanning state: ${err.message}`;
      button.disabled = true;
    }
  }
  button.onclick = async () => {
    if (paused === null) return;
    const stopping = !paused;
    const sure = await ask(
      stopping
        ? "Every running scan in every project stops now, and nothing new starts until you press Resume all scanning. Findings already made are kept, and queued work waits."
        : "Scheduled and queued scans start again in every project. Scans that were stopped are not restarted.",
      { title: stopping ? "Stop all scanning?" : "Resume all scanning?", ok: stopping ? "Stop all scanning" : "Resume all scanning" },
    );
    if (!sure) return;
    busy = true;
    button.disabled = true;
    try {
      // the server asks for these exact words, so a stray request cannot pause or resume every project
      show(await api("POST", "/cve/api/admin/scan-control", stopping
        ? { action: "pause", confirm: "Pause all scanning" }
        : { action: "resume", confirm: "Resume scanning" }));
      toast(stopping ? "All scanning stopped" : "Scanning resumed");
    } catch (err) {
      toast(err.message, true);
    } finally {
      busy = false;
      await refresh();
    }
  };
  refresh();
  const timer = setInterval(() => {
    if (!control.isConnected) clearInterval(timer);
    else if (!document.hidden) refresh();
  }, 5000);
  return control;
}

const pages = {
  async targets(mount) {
    if (ALL) return allTargets(mount);
    // the Code and storage tab: the project's connected sources (static/cve/sources.js)
    if (targetsTab(location.search) === "sources") return sourcesPage(mount, { slug, base });
    const tools = el("div", "tools");
    const q = searchBox("Search targets", () => reload());
    tools.append(q, targetsTabs("targets", slug));
    mount.append(tools);
    const post = (path, body) => api("POST", `${base}/${path}`, body);
    const signIns = await loadSignIns(base); // null unless the viewer is an App Admin or the organization's admin
    // selection: individual rows, a whole loaded page, or every target matching the search
    const selected = new Set();
    const boxes = new Map();
    let total = 0;
    let allMatching = false;
    const bar = el("div", "selbar");
    bar.hidden = true;
    mount.insertBefore(bar, tools.nextSibling);
    const headBox = el("input", "", null, { type: "checkbox", "aria-label": "Select all targets" });
    // phones hide the table header, so a second "select all" lives above the table
    const phoneBox = el("input", "", null, { type: "checkbox", "aria-label": "Select all targets" });
    const phoneAll = el("label", "selall");
    phoneAll.append(phoneBox, document.createTextNode(" Select all"));
    mount.insertBefore(phoneAll, bar.nextSibling);
    const count = () => (allMatching ? total : selected.size);
    const syncBar = () => {
      bar.textContent = "";
      const n = count();
      headBox.checked = boxes.size > 0 && [...boxes.values()].every((b) => b.checked);
      headBox.indeterminate = !headBox.checked && [...boxes.values()].some((b) => b.checked);
      phoneBox.checked = headBox.checked;
      phoneBox.indeterminate = headBox.indeterminate;
      if (!n) {
        bar.hidden = true;
        return;
      }
      bar.hidden = false;
      bar.append(el("span", "", allMatching ? `All ${total} matching targets selected.` : `${n} selected.`));
      if (!allMatching && headBox.checked && total > selected.size) {
        const all = el("button", "btn ghost sm", `Select all ${total} targets${q.value ? " matching the search" : ""}`, { type: "button" });
        all.onclick = () => {
          allMatching = true;
          syncBar();
        };
        bar.append(all);
      }
      const del = el("button", "btn danger sm", `Delete ${n}`, { type: "button" });
      del.onclick = async () => {
        const sure = await ask(
          `${n} target${n === 1 ? "" : "s"} will be deleted with all their hosts, scans and results. This cannot be undone.`,
          { title: `Delete ${n} target${n === 1 ? "" : "s"}?`, ok: `Delete ${n}` },
        );
        if (!sure) return;
        del.disabled = true;
        try {
          const r = await post(
            "targets/delete",
            allMatching ? { all_matching: true, q: q.value } : { ids: [...selected] },
          );
          toast(`Deleted ${r.deleted}${r.skipped_running ? `; ${r.skipped_running} skipped (scan running)` : ""}`);
          reload();
        } catch (err) {
          toast(err.message, true);
          del.disabled = false;
        }
      };
      const clear = el("button", "btn ghost sm", "Clear", { type: "button" });
      clear.onclick = () => {
        selected.clear();
        allMatching = false;
        boxes.forEach((b) => (b.checked = false));
        syncBar();
      };
      bar.append(del, clear);
    };
    const toggleAll = (on) => {
      allMatching = false;
      boxes.forEach((b, id) => {
        b.checked = on;
        if (on) selected.add(id);
        else selected.delete(id);
      });
      syncBar();
    };
    headBox.onchange = () => toggleAll(headBox.checked);
    phoneBox.onchange = () => toggleAll(phoneBox.checked);
    // How far a target's scope reaches: a tenant on a provider's domain (acme.jfrog.com) is scanned as that host only; the
    // select overrides the shared-domain list (auto), forces host-only, or says the parent domain is the user's own.
    const scopeCell = (t) => {
      const box = el("div", "scope-cell");
      const note = el("span", "note", "");
      const show = () => {
        note.textContent = t.scope_mode === "host" ? "exactly this host: no subdomains" : t.host_scoped ? "provider domain: scanning this host only" : "";
      };
      const pick = el("select", "", null, { "aria-label": `Scope of ${t.name}` });
      for (const [value, label] of [
        ["auto", "Scope: auto"],
        ["host", "Scope: this host only (no subdomains)"],
        ["parent", "Scope: include parent domain"],
      ]) {
        const o = el("option", "", label, { value });
        o.selected = t.scope_mode === value;
        pick.append(o);
      }
      pick.onchange = async () => {
        pick.disabled = true;
        try {
          const r = await post(`targets/${t.id}/scope`, { scope_mode: pick.value });
          t.scope_mode = r.scope_mode;
          t.host_scoped = r.host_scoped;
          show();
          toast(`${t.name}: scope ${r.scope_mode}`);
        } catch (err) {
          pick.value = t.scope_mode;
          toast(err.message, true);
        }
        pick.disabled = false;
      };
      show();
      box.append(pick, note);
      return box;
    };
    // The alias (a short display name) and the note of a target: shown beside its name in lists, search and reports, searchable, never scanned
    const editLabel = (t) =>
      dialog(`Alias and note: ${t.name}`, (body, close) => {
        const alias = aliasInput(t.alias);
        const note = noteInput(t.note);
        body.append(
          field("Alias", alias, "A short display name. The target's name stays as it is."),
          field("Note", note),
        );
        const failure = el("p", "msg err", "", { role: "alert", style: "display:none" });
        const actions = el("div", "actions");
        const no = el("button", "btn ghost", "Cancel", { type: "button" });
        no.onclick = close;
        const save = uiButton("Save", async () => {
          failure.style.display = "none";
          try {
            const r = await post(`targets/${t.id}/profile`, { alias: alias.value, note: note.value });
            t.alias = r.alias;
            t.note = r.note;
            close();
            toast(`${t.name}: saved`);
            list.reload();
          } catch (err) {
            failure.textContent = err.message;
            failure.style.display = "block";
          }
        });
        actions.append(no, save);
        body.append(failure, actions);
        setTimeout(() => alias.focus(), 0);
      });
    // The mode discovery runs in whenever it starts on its own (the work conductor's rescans, the weekly sweeps). "Manual only" is
    // "just add it, do not scan yet": nothing automatic scans it until a person picks a mode here and presses Discover or Scan.
    const modeSelects = new Map(); // target id -> the Discovery column's choice
    const howSyncs = new Map(); // target id -> redraws the choice next to Discover (and its button) from the target's mode
    const discoveryCell = (t) => {
      const pick = el("select", "", null, { "aria-label": `Discovery mode of ${t.name}` });
      for (const [value, label] of STORED) {
        const o = el("option", "", label, { value });
        o.selected = t.discovery_mode === value;
        pick.append(o);
      }
      modeSelects.set(t.id, pick); // Discover keeps the mode it ran in: this shows it
      pick.onchange = async () => {
        pick.disabled = true;
        try {
          const r = await post(`targets/${t.id}/discovery-mode`, { discovery_mode: pick.value });
          t.discovery_mode = r.discovery_mode;
          howSyncs.get(t.id)?.();
          toast(`${t.name}: discovery ${r.discovery_mode}`);
        } catch (err) {
          pick.value = t.discovery_mode;
          toast(err.message, true);
        }
        pick.disabled = false;
      };
      const box = el("div", "scope-cell");
      box.append(pick);
      return box;
    };
    const rowBox = (t) => {
      const b = el("input", "", null, { type: "checkbox", "aria-label": `Select ${t.name}` });
      b.checked = allMatching || selected.has(t.id);
      b.onchange = () => {
        allMatching = false;
        if (b.checked) selected.add(t.id);
        else selected.delete(t.id);
        syncBar();
      };
      boxes.set(t.id, b);
      return b;
    };
    const reload = () => {
      selected.clear();
      boxes.clear();
      allMatching = false;
      syncBar();
      list.reload();
    };
    const list = createList({
      mount,
      path: `${base}/targets`,
      onLoaded: (data) => {
        total = data.count;
        syncBar();
      },
      params: () => ({ q: q.value }),
      empty: () =>
        q.value.trim()
          ? { icon: "search", title: "No target matches", body: `Nothing matches \u201c${q.value.trim()}\u201d.`, actions: [{ label: "Clear search", run: () => { q.value = ""; reload(); } }] }
          : { ...NO_TARGETS, actions: addTargetsAction() },
      render: table([
        { label: "", cls: "sel", head: () => headBox, render: rowBox },
        {
          label: "Target",
          render: (t) => {
            const box = named(hostLink(t.name), t);
            // the edit sits with the name it labels (the actions column is already full)
            const edit = el("button", "btn ghost sm alias-edit", t.alias || t.note ? "Edit alias" : "Add alias", { type: "button", "aria-label": `${t.alias || t.note ? "Edit alias" : "Add alias"} and note for ${t.name}` });
            edit.title = "Give this target a short display name and a note. The name that is scanned does not change";
            edit.onclick = () => editLabel(t);
            box.append(el("br"), edit);
            return box;
          },
        },
        { label: "Scope", render: (t) => scopeCell(t) },
        { label: "Discovery", render: (t) => discoveryCell(t) },
        { label: "Hosts", cls: "num", render: (t) => t.hosts ?? "-" },
        { label: "Exposed", render: (t) => meterCell(t.exposed, t.hosts) },
        { label: "Added", render: (t) => shortDate(t.created) },
        { label: "Last scan", render: (t) => shortDate(t.last_scan) },
        {
          label: "",
          render: (t) => {
            const box = el("div", "row-actions");
            // the mode Discover runs in: the target's own, or another one, which the server keeps on the target. A manual only target has none:
            // the choice starts empty and the button waits for one.
            const how = el("select", "", null, { "aria-label": `Mode to discover ${t.name} in` });
            const discover = el("button", "btn sm", "Discover", {
              type: "button",
            });
            let busy = false;
            const sync = () => {
              how.replaceChildren(...discoverOptions(t.discovery_mode).map(([value, label]) => Object.assign(el("option", "", label), { value })));
              how.value = defaultChoice(t.discovery_mode);
              how.title = discoverHint(t.discovery_mode);
              discover.disabled = busy || !canDiscover(how.value);
            };
            howSyncs.set(t.id, sync);
            how.onchange = () => {
              discover.disabled = busy || !canDiscover(how.value);
            };
            sync();
            discover.onclick = async () => {
              busy = true;
              discover.disabled = true;
              discover.textContent = "Queueing…";
              try {
                const stored = t.discovery_mode;
                const r = await post(`targets/${t.id}/discover`, discoverBody(stored, how.value));
                t.discovery_mode = modeAfter(r, stored);
                const shown = modeSelects.get(t.id);
                if (shown) shown.value = t.discovery_mode;
                toast(startedText(r, stored));
                discover.textContent = "Discovery queued";
                setTimeout(() => {
                  busy = false;
                  discover.textContent = "Discover";
                  sync();
                }, 8000);
              } catch (err) {
                toast(err.message, true);
                busy = false;
                discover.textContent = "Discover";
                sync();
              }
            };
            const scan = el("button", "btn ghost sm", "Scan", {
              type: "button",
            });
            scan.title =
              "Run discovery, fingerprinting and nuclei on this target (anything already covered is reused)";
            scan.onclick = async () => {
              scan.disabled = true;
              scan.textContent = "Queueing…";
              try {
                const r = await post("scans", { target_id: t.id });
                toast(`Scan #${r.scan_id} started`);
                scan.textContent = "Scan queued";
                setTimeout(() => {
                  scan.textContent = "Scan";
                  scan.disabled = false;
                }, 8000);
              } catch (err) {
                toast(err.message, true);
                scan.textContent = "Scan";
                scan.disabled = false;
              }
            };
            box.append(how, discover, scan);
            if (signIns) box.append(signInButton(signIns, t));
            return box;
          },
        },
      ]),
    });
    document.addEventListener("cve:targets-added", () => reload());
    list.start();
  },

  scans(mount) {
    const status = picker(
      "Scan status",
      [
        ["", "All"],
        ["running", "Running", "smoke"],
        ["stalled", "Stalled", "fire"],
        ["queued", "Queued"],
        ["finished", "Finished", "clean"],
        ["failed", "Failed", "fire"],
        ["aborted", "Aborted"],
      ],
      async (key) => (await api("GET", `${base}/scans?${query({ status: key, page_size: 0 })}`)).count,
      () => list.reload(),
    );
    // Stop all: every running and queued scan of this project, after a confirmation
    const stopAll = el("button", "btn sm", "Stop project scans", { type: "button" });
    stopAll.title = "Stop every running and queued scan in this project";
    stopAll.onclick = async () => {
      const sure = await ask("Every running and queued scan in this project will be stopped. Scanner processes are killed; what they already found is kept.", {
        title: "Stop all scans?",
        ok: "Stop all",
      });
      if (!sure) return;
      stopAll.disabled = true;
      try {
        const r = await api("POST", `${base}/scans/stop`);
        toast(`${r.stopped} scan${r.stopped === 1 ? "" : "s"} stopped`);
        list.reload();
      } catch (err) {
        toast(err.message, true);
      }
      stopAll.disabled = false;
    };
    // Stop all scanning / Resume all scanning (App Admins), first thing on the page
    const control = globalScanControl();
    if (control) mount.append(control);
    // the same head as Findings and Hosts: the status chips are the Filters panel, Stop all and the activity chart open from the count line
    const root = el("div", "table-page");
    mount.append(root);
    const rhythm = el("div", "chart-slot");
    const activity = disclosure("Scan activity", rhythm);
    activity.hidden = true;
    const countLine = el("span", "list-count note", "", { role: "status" });
    const tools = el("span", "meta-tools");
    tools.append(activity);
    if (!ALL) tools.append(stopAll); // stopping scans is per project
    const metaRow = el("div", "list-meta");
    metaRow.append(countLine, tools);
    const lh = listHead({ page: "scans", lead: [], panelNodes: [status.node], meta: metaRow });
    root.append(lh.head);
    // counted by the server, exactly (the newest 200 scans are a page, not the 18 weeks the chart draws)
    api("GET", `${base}/activity-days?${query({ days: 126, series: "scans", tz: displayZone() })}`)
      .then((r) => {
        if (r.scans.total > 1) {
          rhythm.append(heatmap({ title: "Scan activity", unit: "scans", perDay: r.scans.days }));
          activity.hidden = false;
        }
      })
      .catch(() => {});
    const list = createList({
      mount: root,
      path: `${base}/scans`,
      params: () => ({ status: status.value }),
      empty: () =>
        status.value
          ? { icon: "radar", title: "No scans with this status", actions: [{ label: "Show all scans", run: () => status.node.querySelector("button").click() }] }
          : {
              icon: "radar",
              title: "No scans yet",
              body: "A scan starts when you add a target, on the target's schedule, or when you press Scan on the Targets page.",
              actions: [{ label: "Go to Targets", href: `/cve/${encodeURIComponent(slug)}/targets/` }],
            },
      autoRefresh: (items) =>
        items.some((s) => s.status === -1 || (s.status === 1 && !s.stalled)),
      onLoaded: (data, reset, quiet) => {
        countLine.textContent = `${data.count} ${data.count === 1 ? "scan" : "scans"}`;
        lh.refresh();
        if (reset && !quiet) status.refresh();
      },
      render: table(
        withProject(readOnlyColumns([
          {
            label: "#",
            cls: "num",
            render: (s) => el("a", "", `#${s.id}`, { href: scanHref(projectOf(s), s.id) }),
          },
          {
            label: "Target",
            render: (s) => {
              const box = el("span");
              box.append(hostLink(s.target, projectOf(s)));
              if (s.kind === "retest") box.append(" ", badge("re-test", "queued"));
              return box;
            },
          },
          {
            label: "Status",
            render: (s) => {
              const b = badge(
                s.stalled
                  ? "stalled"
                  : s.status === -1 && s.queue_position != null
                    ? `queued, ${s.queue_position} ahead`
                    : s.not_finished
                      ? "not finished"
                      : s.note
                        ? idleWord(s)
                        : SCAN_STATUS[s.status] || s.status,
                s.stalled ? "failed" : s.not_finished || s.note ? "queued" : SCAN_STATUS[s.status],
              );
              if (s.not_finished || s.note) b.title = s.not_finished || s.note;
              return b;
            },
          },
          { label: "Hosts", cls: "num", render: (s) => s.hosts ?? "-" },
          {
            label: "Findings",
            render: (s) => {
              if (!s.findings) return "-";
              const box = el("span", "ports");
              box.style.margin = "0";
              box.append(badge(s.top_severity, s.top_severity), el("span", "port", `${s.findings}`));
              return box;
            },
          },
          {
            label: "Duration",
            cls: "num",
            render: (s) => duration(s.started, s.finished),
          },
          { label: "Started", render: (s) => shortDate(s.started) },
          {
            label: "",
            render: (s) => {
              if (ALL || (s.status !== -1 && s.status !== 1)) return "";
              const stop = el("button", "btn ghost sm", "Stop", { type: "button", "aria-label": `Stop scan #${s.id}` });
              stop.onclick = async () => {
                stop.disabled = true;
                try {
                  await api("POST", `${base}/scans/${s.id}/stop`);
                  toast(`Scan #${s.id} stopped`);
                  list.reload();
                } catch (err) {
                  toast(err.message, true);
                  stop.disabled = false;
                }
              };
              return stop;
            },
          },
        ]), 2),
        (s) => (s.status === 0 ? "fire" : s.status === 1 ? "smoke" : ""),
      ),
    });
    list.start();
  },

  hosts(mount) {
    // Shodan-style master/detail: host list down the left, the selected host's full picture on the right.
    const split = el("div", "split");
    const side = el("aside", "split-list card");
    const pane = el("section", "split-pane card");
    pane.setAttribute("aria-live", "polite");
    split.append(side, pane);
    mount.append(split);
    // The query lives in the URL (?q=) so a search can be shared: words, tech:php, port:3306, ip:10.0.0.0/24, -host:www
    const params = new URLSearchParams(location.search);
    // Every filter lives in the URL (?q=, sort=, heat=) so any view can be bookmarked or sent; defaults stay out of the link.
    const HOST_DEFAULTS = { q: "", sort: "score", heat: "all", view: "list", internal: "all", exposed: "0", names: "", label: "", archived: "0" };
    // ?names=a.example,b.example (or acme/a.example in _all): exactly these hosts, the ones a count on the Overview's threat cards names; ?label= is what the
    // chip says about them (shown as text, never markup). A label without names comes with a broader search (?q=) the Overview fell back to: it describes that
    // search, so it goes when the search is edited.
    let namesFilter = (params.get("names") || "").trim();
    let namesLabel = (params.get("label") || "").trim().slice(0, 200);
    const syncUrl = () => {
      writeParams({ q: q.value.trim(), sort: sortBy.value, heat: heatFilter, view: galleryOn ? "gallery" : "list", internal: scopeFilter, exposed: exposedFilter ? "1" : "0", names: namesFilter, label: namesLabel, archived: archivedFilter }, HOST_DEFAULTS, ["host"]);
      views.refresh();
      if (searches) searches.refresh();
    };
    const q = searchBox("Search hosts: php, port:3306, tech:nginx, auth:open -host:www", () => {
      if (!namesFilter && namesLabel) clearNames(false);
      syncUrl();
      list.reload();
    });
    // /hosts/?host=name (from the dashboard map) opens that host
    const wantedHost = params.get("host") || "";
    q.value = params.get("q") || (wantedHost ? `host:"${wantedHost}"` : "");
    // archived hosts are left out of the list (?archived=0, the default; archiving closed their findings): Archived lists them alone, Both lists every host.
    // A link to one host (?host=) opens it whether or not it is archived.
    const ARCHIVED_CHIPS = [["0", "Active"], ["only", "Archived"], ["1", "Both"]];
    let archivedFilter = readParam("archived", wantedHost ? "1" : "0", ARCHIVED_CHIPS.map((c) => c[0]));
    const sortBy = select(
      "Sort",
      [
        ["score", "Highest score first"],
        ["name", "Name"],
      ],
      () => {
        syncUrl();
        list.reload();
      },
    );
    sortBy.value = readParam("sort", "score", ["score", "name"]);
    const rows = el("div", "host-rows");
    sortBy.dataset.quiet = "1"; // an order, not a filter: no chip, not counted
    // heat filter: the server narrows the whole inventory (?heat=), and its facet counts keep every chip's real total while one is selected
    const HEAT_CHIPS = [["all", "All"], ["fire", "Fire", "fire"], ["smoke", "Smoke", "smoke"], ["ice", "Ice", "ice"], ["clean", "Clean", "clean"], ["unscanned", "Not scanned"]];
    let heatFilter = readParam("heat", "all", HEAT_CHIPS.map((c) => c[0]));
    // ?exposed=1: only the hosts the dashboard's Hosts with open findings tile counts (an open CVE match the AI has not ruled out, or an open finding of medium severity or higher)
    let exposedFilter = readParam("exposed", "0", ["0", "1"]) === "1";
    const exposedBtn = el("button", "", "Open findings only", { type: "button", "data-flag": "1", "aria-pressed": String(exposedFilter), title: "The hosts the Hosts with open findings tile on the Overview counts: an open CVE match or an open finding of medium severity or higher" });
    exposedBtn.onclick = () => {
      exposedFilter = !exposedFilter;
      exposedBtn.setAttribute("aria-pressed", String(exposedFilter));
      syncUrl();
      list.reload();
    };
    let totalHosts = 0;
    let heatFacets = null; // {fire, smoke, ice, clean, unscanned, truncated}: counted by the server over every host the search matches
    const heatChips = el("div", "picker heat-chips", null, { role: "group", "aria-label": "Temperature" });
    const chipBtn = new Map();
    HEAT_CHIPS.forEach(([key, label, dot]) => {
      const b = el("button", "", null, { type: "button", "aria-pressed": String(key === "all") });
      if (dot) b.append(el("span", `dot ${dot}`));
      b.append(document.createTextNode(label), el("b", "", "0"));
      b.onclick = () => {
        heatFilter = key;
        syncUrl();
        paintHeat();
        list.reload();
      };
      chipBtn.set(key, b);
      heatChips.append(b);
    });
    heatChips.append(exposedBtn);
    // the Overview's host list: a standalone filter (data-flag), so it shows as a removable chip on the count line and counts in "Filters (n)"
    const namesPick = el("div", "picker names-pick", null, { role: "group", "aria-label": "From the Overview" });
    const namesBtn = el("button", "", null, { type: "button", "data-flag": "1", title: "The hosts a count on the Overview names: press to show every host" });
    namesPick.append(namesBtn);
    function paintNames() {
      const on = Boolean(namesFilter || namesLabel);
      const n = namesFilter ? namesFilter.split(",").filter((x) => x.trim()).length : 0;
      namesBtn.textContent = namesLabel || `${n} listed host${n === 1 ? "" : "s"}`;
      namesBtn.setAttribute("aria-pressed", String(on));
      namesPick.hidden = !on;
    }
    function clearNames(withSearch) {
      if (withSearch && !namesFilter) q.value = ""; // the broader search came with the label: it goes with it
      namesFilter = "";
      namesLabel = "";
      paintNames();
    }
    namesBtn.onclick = () => {
      clearNames(true);
      syncUrl();
      list.reload();
    };
    paintNames();
    // scope filter (?internal=): hosts inside a network a project declared internal are scanned only by a Sentinel there; the chips appear
    // once the server says a visible project declared one
    const SCOPE_CHIPS = [["all", "All hosts"], ["0", "External"], ["1", "Internal"]];
    let scopeFilter = readParam("internal", "all", SCOPE_CHIPS.map((c) => c[0]));
    const scopeChips = el("div", "picker scope-chips", null, { role: "group", "aria-label": "Scope" });
    scopeChips.hidden = true;
    const scopeBtn = new Map();
    SCOPE_CHIPS.forEach(([key, label]) => {
      const b = el("button", "", label, { type: "button", "aria-pressed": String(key === scopeFilter) });
      b.onclick = () => {
        scopeFilter = key;
        scopeBtn.forEach((btn, k) => btn.setAttribute("aria-pressed", String(k === scopeFilter)));
        syncUrl();
        list.reload();
      };
      scopeBtn.set(key, b);
      scopeChips.append(b);
    });
    const archivedChips = el("div", "picker archived-chips", null, { role: "group", "aria-label": "Archived hosts", title: "Archived hosts are left out unless you ask for them" });
    const archivedBtn = new Map();
    ARCHIVED_CHIPS.forEach(([key, label]) => {
      const b = el("button", "", label, { type: "button", "aria-pressed": String(key === archivedFilter) });
      b.onclick = () => {
        archivedFilter = key;
        archivedBtn.forEach((btn, k) => btn.setAttribute("aria-pressed", String(k === archivedFilter)));
        syncUrl();
        list.reload();
      };
      archivedBtn.set(key, b);
      archivedChips.append(b);
    });
    const countLine = el("p", "list-count note");
    // The pane never shows a host the list is hiding: when a filter or a new search drops the selected host, the pane follows
    // to the first host that is still listed (or empties on a phone, where the list and the pane take turns).
    function settleSelection() {
      if (current == null) return;
      const row = rows.querySelector(`.host-row[data-id="${current}"]`);
      if (row && !row.hidden) return;
      const next = [...byId.values()].find((h) => heatFilter === "all" || (h.heat || "unscanned") === heatFilter);
      if (next && window.matchMedia("(min-width:900px)").matches) showHost(next);
      else showHost(null);
    }
    function paintHeat() {
      const counts = heatFacets || {};
      const all = HEAT_CHIPS.slice(1).reduce((n, [key]) => n + (counts[key] || 0), 0);
      chipBtn.forEach((b, key) => {
        b.setAttribute("aria-pressed", String(key === heatFilter));
        const n = key === "all" ? all : counts[key] || 0;
        b.lastChild.textContent = heatFacets ? `${n}${heatFacets.truncated && key === "all" ? "+" : ""}` : "0";
      });
      const kind = heatFilter === "unscanned" ? "not scanned" : heatFilter;
      countLine.textContent = totalHosts ? `${totalHosts} host${totalHosts === 1 ? "" : "s"}${heatFilter !== "all" ? ` ${kind}` : ""}` : "";
    }
    const views = savedViews({
      page: "hosts",
      slug,
      defaults: HOST_DEFAULTS,
      read: () => ({ q: q.value.trim(), sort: sortBy.value, heat: heatFilter }),
      apply: (v) => {
        q.value = v.q;
        sortBy.value = v.sort;
        heatFilter = v.heat;
        syncUrl();
        paintHeat();
        list.reload();
      },
    });
    // Searches kept on the server (with alerts) beside this browser's own views. They belong to one project, so not in "_all".
    const searches = ALL
      ? null
      : savedSearches({
          slug,
          read: () => q.value,
          apply: (query) => {
            q.value = query;
            syncUrl();
            list.reload();
          },
        });
    // Bulk actions: the server has no bulk host routes, so each action runs the single-host request for every selected row.
    const hostProfile = (h) => ({ owner: (h.profile || {}).owner || "", purpose: (h.profile || {}).purpose || "", criticality: (h.profile || {}).criticality || "unknown" });
    const bulk = createBulk({
      side,
      rows,
      noun: "host",
      labelOf: (h) => h.host,
      afterRun: () => list.reload(),
      actions: [
        { label: "Pin", verb: "Pinning", done: "Pinned", prior: (h) => Boolean(h.pinned), run: (h) => api("POST", hostPath(h, "pin"), { pinned: true }), restore: (h, was) => api("POST", hostPath(h, "pin"), { pinned: was }) },
        { label: "Unpin", verb: "Unpinning", done: "Unpinned", prior: (h) => Boolean(h.pinned), run: (h) => api("POST", hostPath(h, "pin"), { pinned: false }), restore: (h, was) => api("POST", hostPath(h, "pin"), { pinned: was }) },
        {
          label: "Archive",
          verb: "Archiving",
          done: "Archived",
          confirm: (n) => `${n} host${n === 1 ? "" : "s"} will leave active scan scheduling. Their history is kept and you can restore them later.`,
          prior: (h) => Boolean(h.archived),
          run: (h) => api("POST", hostPath(h, "archive"), { reason: "Archived in bulk from the Hosts page" }),
          restore: (h, was) => (was ? api("POST", hostPath(h, "archive"), { reason: "Restored state after undo" }) : api("POST", hostPath(h, "restore"), {})),
        },
        {
          label: "Restore",
          verb: "Restoring",
          done: "Restored",
          prior: (h) => Boolean(h.archived),
          run: (h) => api("POST", hostPath(h, "restore"), {}),
          restore: (h, was) => (was ? api("POST", hostPath(h, "archive"), { reason: "Restored state after undo" }) : api("POST", hostPath(h, "restore"), {})),
        },
        {
          select: { label: "Criticality", options: [["unknown", "Unknown"], ["low", "Low"], ["medium", "Medium"], ["high", "High"], ["critical", "Critical"]] },
          verb: "Updating",
          done: "Criticality set on",
          prior: (h) => hostProfile(h).criticality,
          run: (h, v) => api("POST", hostPath(h, "profile"), { ...hostProfile(h), criticality: v }),
          restore: (h, was) => api("POST", hostPath(h, "profile"), { ...hostProfile(h), criticality: was }),
        },
        {
          label: "Set owner",
          prompt: { title: "Set the owner", label: "Owner", placeholder: "Team or person responsible", help: "Applied to every selected host. Purpose and criticality are kept." },
          verb: "Updating",
          done: "Owner set on",
          prior: (h) => hostProfile(h).owner,
          run: (h, v) => api("POST", hostPath(h, "profile"), { ...hostProfile(h), owner: v }),
          restore: (h, was) => api("POST", hostPath(h, "profile"), { ...hostProfile(h), owner: was }),
        },
      ],
    });
    // Row menu actions. Each can be undone for ten seconds.
    async function rowPin(h) {
      const was = Boolean(h.pinned);
      try {
        await api("POST", hostPath(h, "pin"), { pinned: !was });
      } catch (err) {
        toast(err.message, true);
        return;
      }
      h.pinned = !was;
      list.reload();
      undoNotice(`${was ? "Unpinned" : "Pinned"} ${h.host}`, async () => {
        try {
          await api("POST", hostPath(h, "pin"), { pinned: was });
          h.pinned = was;
          toast("Undone");
        } catch (err) {
          toast(err.message, true);
        }
        list.reload();
      });
    }
    async function rowArchive(h) {
      const sure = await ask(`${h.host} will leave active scan scheduling and the host list, and its open findings are closed as fixed. Its history is kept; restoring it reopens them.`, { title: "Archive this host?", ok: "Archive" });
      if (!sure) return;
      try {
        await api("POST", hostPath(h, "archive"), { reason: "Archived from the row menu" });
      } catch (err) {
        toast(err.message, true);
        return;
      }
      list.reload();
      undoNotice(`Archived ${h.host}`, async () => {
        try {
          await api("POST", hostPath(h, "restore"), {});
          toast("Undone");
        } catch (err) {
          toast(err.message, true);
        }
        list.reload();
      });
    }
    const fresh = newToggle(rows);
    const lastLook = sinceLastVisit("hosts", slug);
    let newHosts = new Set();
    function markNewHosts() {
      rows.querySelectorAll(".host-row").forEach((row) => {
        const isNew = newHosts.has(row.dataset.host);
        if (isNew) row.dataset.fresh = "1";
        else delete row.dataset.fresh;
        const top = row.querySelector(".hr-top");
        if (isNew && top && !top.querySelector(".new-tag")) top.insertBefore(newTag(), top.lastChild);
      });
      fresh.update();
    }
    if (lastLook && !ALL) {
      api("GET", `${base}/changes?${query({ since: lastLook, kind: "host_new", page_size: 200 })}`)
        .then((d) => {
          newHosts = new Set((d.results || []).map((c) => c.host));
          markNewHosts();
        })
        .catch(() => {});
    }
    const metaRow = el("div", "list-meta");
    const metaTools = el("span", "meta-tools");
    const csv = exportButton({
      run: async (progress) => {
        const { rows, truncated } = await collectAll((page, size) => api("GET", `${base}/search?${query({ q: q.value, sort: sortBy.value, ...(namesFilter ? { names: namesFilter } : {}), ...(archivedFilter !== "0" ? { archived: archivedFilter } : {}), facets: "none", page, page_size: size })}`), progress); // the rows only: no heat counts per page
        const kept = heatFilter === "all" ? rows : rows.filter((h) => (h.heat || "unscanned") === heatFilter);
        const ports = (h) => [...new Set(h.ips.flatMap((ip) => ip.ports.map((p) => (p.protocol === "udp" ? `${p.number}/udp` : p.number))))];
        const columns = [
          { label: "Host", value: (h) => h.host },
          { label: "Alias", value: (h) => h.alias || "" },
          { label: "Note", value: (h) => h.note || "" },
          { label: "Also answers to", value: (h) => (h.aliases || []).join(" ") },
          ...(ALL ? [{ label: "Project", value: (h) => projectOf(h) || "" }] : []),
          { label: "Temperature", value: (h) => h.heat || "unscanned" },
          { label: "Score", value: (h) => h.score || 0 },
          { label: "Target", value: (h) => h.target },
          { label: "HTTP status", value: (h) => h.http_status },
          { label: "Addresses", value: (h) => h.ips.map((ip) => ip.address) },
          { label: "Open ports", value: ports },
          { label: "Services", value: (h) => h.ips.flatMap((ip) => ip.ports.map((p) => `${p.number} ${serviceName(p)}`.trim())) },
          { label: "CVE matches", value: (h) => h.cve_matches || 0 },
          { label: "Open findings", value: (h) => h.vuln_count || 0 },
          { label: "Owner", value: (h) => (h.profile || {}).owner },
          { label: "Criticality", value: (h) => (h.profile || {}).criticality },
          { label: "Pinned", value: (h) => (h.pinned ? "yes" : "") },
          { label: "Archived", value: (h) => (h.archived ? "yes" : "") },
          { label: "Labels", value: (h) => (h.labels || []).map((l) => l.label) },
        ];
        return { filename: `cvengine-hosts-${ALL ? "all" : slug}-${stamp()}.csv`, columns, rows: kept, truncated };
      },
    });
    // Gallery: the same hosts as screenshot cards. It shows what has been loaded (and a Load more), narrowed by the same filters.
    let galleryOn = readParam("view", "list", ["list", "gallery"]) === "gallery";
    let onlyShots = true;
    const gallery = el("div", "host-gallery");
    const galleryHead = el("div", "gallery-head");
    const galleryGrid = el("div", "gallery-grid");
    const galleryMore = el("div", "more-row");
    gallery.append(galleryHead, galleryGrid, galleryMore);
    const galleryBtn = el("button", "new-toggle gallery-toggle", "Gallery", { type: "button", "aria-pressed": String(galleryOn), title: "Show hosts as screenshots" });
    galleryBtn.onclick = () => {
      galleryOn = !galleryOn;
      applyGallery();
      syncUrl();
    };
    function paintGallery() {
      galleryHead.textContent = "";
      galleryGrid.textContent = "";
      galleryMore.textContent = "";
      const shown = [...byId.values()].filter((h) => heatFilter === "all" || (h.heat || "unscanned") === heatFilter);
      const withShot = shown.filter((h) => h.screenshot);
      const cards = onlyShots ? withShot : shown;
      const label = el("label", "gallery-only");
      const box = el("input", "", null, { type: "checkbox" });
      box.checked = onlyShots;
      box.onchange = () => {
        onlyShots = box.checked;
        paintGallery();
      };
      label.append(box, document.createTextNode(` Only hosts with a screenshot (${withShot.length} of ${shown.length})`));
      galleryHead.append(label);
      if (!cards.length) galleryGrid.append(el("p", "empty", shown.length ? "None of the loaded hosts has a screenshot yet. Screenshots are taken by a browser after a scan finds a web page, and hourly for hosts that have none; open a host and press Take screenshot to take one now." : "No hosts match."));
      cards.forEach((h) => {
        const card = el("button", "shot-card", null, { type: "button", "data-heat": h.heat || "unscanned", "aria-label": `Open ${h.host}` });
        const frame = el("span", "shot-frame");
        if (h.screenshot) {
          const img = el("img", "", null, { src: `/cve/${encodeURIComponent(projectOf(h) || slug)}/hosts/${h.id}/screenshot/?size=thumb&v=${h.screenshot_version || 0}`, alt: h.screenshot_alt || `Screenshot of ${h.host}`, loading: "lazy", decoding: "async" });
          img.onerror = () => {
            img.remove();
            frame.append(el("span", "shot-none", "No screenshot"));
          };
          frame.append(img);
        } else frame.append(el("span", "shot-none", "No screenshot", h.screenshot_note ? { title: h.screenshot_note } : {}));
        const meta = el("span", "shot-meta");
        meta.append(hostLinkOrText(projectOf(h), h.host), el("span", "note", [h.alias, `score ${h.score || 0}`, h.http_status ? `HTTP ${h.http_status}` : "", h.title].filter(Boolean).join(" · ")));
        card.append(frame, meta);
        card.onclick = () => {
          galleryOn = false;
          applyGallery();
          syncUrl();
          history.replaceState(null, "", `${location.pathname}${location.search}#${h.id}`);
          showHost(h);
        };
        galleryGrid.append(card);
      });
      if (list.left() > 0) {
        const more = el("button", "btn ghost", `Load more (${list.left()} left)`, { type: "button" });
        more.onclick = () => list.more();
        galleryMore.append(more);
      }
    }
    function applyGallery() {
      split.classList.toggle("gallery", galleryOn);
      galleryBtn.setAttribute("aria-pressed", String(galleryOn));
      if (galleryOn) paintGallery();
    }
    const inventoryBtn = el("button", "new-toggle", "Host inventory", { type: "button", title: "Have hosts report their own OS, packages and patches" });
    inventoryBtn.onclick = () => openInventoryDialog({ project: slug });
    // "Export all hosts" sits in the page head, not in the list's tools: a scope list for a testing company, made by the server (not the CSV of the current filter beside it).
    // With a host selected (#id in the address) it reads "Export host" and downloads that host's whole record as a ZIP; showHost repaints it.
    const pageHead = document.querySelector(".page-head");
    const exportBtn = pageHead ? hostExportButton({ slug, all: ALL, hostOf: (id) => byId.get(id) }) : null;
    if (pageHead) {
      pageHead.querySelectorAll(".head-action").forEach((n) => n.remove());
      pageHead.append(exportBtn);
    }
    metaTools.append(fresh.node, galleryBtn, ...(ALL ? [] : [inventoryBtn]), csv, bulk.toggle);
    metaRow.append(countLine, metaTools);
    const lh = listHead({ page: "hosts", lead: [q], panelNodes: [sortBy, views.node, ...(searches ? [searches.node] : []), namesPick, heatChips, scopeChips, archivedChips], meta: metaRow });
    side.append(lh.head, bulk.bar, rows, gallery);
    if (!ALL)
      // how much of what the project exposes is identified and versioned (cveFeed.service_records); the list works without it
      api("GET", `${base}/services?${query({ page_size: 0 })}`)
        .then((d) => {
          const line = measureLine(d.coverage);
          if (!line) return;
          const box = el("details", "note service-measure", null, { "data-keep-key": "service-measure" });
          const summary = el("summary", "", null, { title: line }); // closed it takes two lines at most, whatever the numbers are: the rows keep their place
          summary.append(el("span", "", line));
          box.append(summary);
          (d.coverage.products || []).slice(0, 25).forEach((p) => box.append(el("div", "", productLine(p))));
          lh.head.after(box);
        })
        .catch(() => {});
    split.classList.toggle("gallery", galleryOn); // painted once the list exists (see below)
    const byId = new Map();
    let hostTab = new URLSearchParams(location.search).get("tab") || "overview"; // ?tab=web: a link from a score line opens that tab
    let current = null;

    const kv = (k, v) => {
      const d = el("div", "kv");
      d.append(el("span", "k", k), el("span", "v", v));
      return d;
    };
    const jsonRows = (obj) => {
      const box = el("div", "kvs");
      Object.entries(obj || {})
        .filter(([, v]) => v !== "" && v != null && typeof v !== "object")
        .slice(0, 12)
        .forEach(([k, v]) => box.append(kv(k, String(v))));
      return box;
    };

    // Asset info: the owner, purpose and criticality a person keeps for the host (saved per project)
    const CRITICALITY = ["unknown", "low", "medium", "high", "critical"];
    const hostPath = (h, tail) => `${baseOf(projectOf(h))}/hosts/${encodeURIComponent(h.host)}/${tail}`;
    // all-projects view: the asset information is shown, not edited, and removing a host is done from its own project
    function assetInfoReadOnly(h) {
      const box = el("div", "asset-info");
      box.append(el("h3", "sec", "Asset info"));
      const p = h.profile || {};
      const rows = [
        ["Alias", h.alias],
        ["Note", h.note],
        ["Owner", p.owner],
        ["Purpose", p.purpose],
        ["Criticality", p.criticality && p.criticality !== "unknown" ? p.criticality : ""],
      ].filter(([, v]) => v);
      if (rows.length) box.append(kvBox(rows.map(([label, value]) => ({ label, value }))));
      else box.append(el("p", "note", "No asset information is recorded for this host."));
      box.append(openInProject(h, "hosts", `?host=${encodeURIComponent(h.host)}`));
      return box;
    }
    function assetInfo(h) {
      const box = el("div", "asset-info");
      box.append(el("h3", "sec", "Asset info"));
      const p = h.profile || {};
      const owner = uiText(p.owner || "", { maxlength: "200", placeholder: "Team or person responsible" });
      const purpose = uiText(p.purpose || "", { maxlength: "500", placeholder: "What this host is for" });
      const crit = select("Criticality", CRITICALITY.map((c) => [c, c[0].toUpperCase() + c.slice(1)]), () => {});
      crit.value = CRITICALITY.includes(p.criticality) ? p.criticality : "unknown";
      const grid = el("div", "asset-grid");
      grid.append(field("Owner", owner), field("Purpose", purpose), field("Criticality", crit));
      // the alias and note are the host's own (saved per project and host name); one that only the target has is shown as a hint, not edited here
      const own = (key) => (h[`${key}_from`] === "target" ? "" : h[key] || "");
      const alias = aliasInput(own("alias"));
      const note = noteInput(own("note"));
      if (h.alias_from === "target") alias.placeholder = `${h.alias} (from the target)`;
      if (h.note_from === "target") note.placeholder = "A note on the target is shown for this host";
      const names = el("div", "asset-grid alias-grid");
      names.append(field("Alias", alias, "A short display name, shown beside the address. The address and discovered names stay."), field("Note", note));
      const save = uiButton("Save", async () => {
        const r = await api("POST", hostPath(h, "profile"), { owner: owner.value, purpose: purpose.value, criticality: crit.value, alias: alias.value, note: note.value });
        h.profile = { owner: r.owner, purpose: r.purpose, criticality: r.criticality };
        Object.assign(h, { alias: r.alias, alias_from: r.alias ? "host" : "", note: r.note, note_from: r.note ? "host" : "" });
        paintAlias(h);
        list.reload();
        toast("Asset info saved");
      }, "btn sm");
      box.append(grid, names, save);
      return box;
    }
    // After a removal the host is gone from the list: back to the Hosts list, refreshed
    function afterRemoval() {
      history.replaceState(null, "", location.pathname + location.search);
      showHost(null);
      list.reload();
    }
    // Where the host belongs ("Org / Project") and, for someone who can write to another project, a move there. The host is added to
    // that project as a target and scanned from scratch; its findings and history here are deleted, and this project never brings it back.
    function hostOwnerBox(h) {
      const box = el("div", "host-move");
      box.append(el("h3", "sec", "Organization and project"));
      const here = el("p", "host-move-here", "");
      box.append(here);
      const pick = el("select", "", null, { "aria-label": "Move to project" });
      const move = el("button", "btn sm", "Move host", { type: "button" });
      const row = el("div", "host-move-row");
      row.append(pick, move);
      const note = el("p", "note", "Moving adds the host to that project as a target and scans it there from scratch. Its findings and history in this project are deleted, and this project's scans skip it from then on.");
      row.hidden = true;
      note.hidden = true;
      box.append(row, note);
      api("GET", "/api/v1/projects")
        .then((data) => {
          const all = data.results || [];
          const mine = all.find((p) => p.slug === projectOf(h));
          here.textContent = mine ? [mine.org_name, mine.name].filter(Boolean).join(" / ") : projectOf(h);
          const choices = all.filter((p) => p.slug !== projectOf(h) && p.role && p.role !== "audit");
          if (!choices.length || (mine && (!mine.role || mine.role === "audit"))) return;
          pick.append(el("option", "", "Choose a project", { value: "" }));
          const byOrg = new Map();
          choices.forEach((p) => {
            const org = p.org_name || "No organization";
            if (!byOrg.has(org)) byOrg.set(org, el("optgroup", "", null, { label: org }));
            byOrg.get(org).append(el("option", "", p.name, { value: p.slug }));
          });
          [...byOrg.values()].forEach((g) => pick.append(g));
          row.hidden = false;
          note.hidden = false;
        })
        .catch(() => (here.textContent = projectOf(h)));
      move.onclick = async () => {
        const to = pick.value;
        if (!to) {
          toast("Choose the project to move it to", true);
          return;
        }
        const label = pick.selectedOptions[0].parentElement.label ? `${pick.selectedOptions[0].parentElement.label} / ${pick.selectedOptions[0].textContent}` : pick.selectedOptions[0].textContent;
        const sure = await ask(`Move ${h.host} to ${label}? A host that is not a target is scanned there from scratch and its findings and history in this project are deleted. A target moves with its history.`, { title: "Move host?", ok: "Move host", danger: false });
        if (!sure) return;
        move.disabled = true;
        const done = (r) => {
          const n = r.hosts_moved > 1 ? ` and ${r.hosts_moved - 1} host${r.hosts_moved === 2 ? "" : "s"} under it` : "";
          toast(`Moved ${r.host}${n} to ${[r.to_org_name, r.to_project_name].filter(Boolean).join(" / ")}${r.scan_ids && r.scan_ids.length ? ": a scan has started there" : ""}`);
          afterRemoval();
        };
        try {
          done(await api("POST", hostPath(h, "move"), { to_project: to }));
        } catch (err) {
          // the host is also a target here with other hosts under it: they can only go together, so say which and ask again
          const whole = err.status === 409 && err.data && err.data.whole_target;
          if (!whole) {
            toast(err.message, true);
            move.disabled = false;
            return;
          }
          const shown = whole.hosts.slice(0, 6).join(", ");
          const more = whole.count > 6 ? ` and ${whole.count - 6} more` : "";
          const all = await ask(
            `${whole.host} is a target in this project with ${whole.count} other host${whole.count === 1 ? "" : "s"} under it (${shown}${more}). Move the target and all of them to ${label}? ${whole.keeps_history ? "Their findings, notes and history move with them, and the next scan there updates them." : "They are discovered and scanned there from scratch, and their findings and history in this project are deleted."}`,
            { title: "Move the whole target?", ok: `Move ${whole.count + 1} hosts`, danger: false },
          );
          if (!all) {
            move.disabled = false;
            return;
          }
          try {
            done(await api("POST", hostPath(h, "move"), { to_project: to, whole_target: true }));
          } catch (err2) {
            toast(err2.message, true);
            move.disabled = false;
          }
        }
      };
      return box;
    }
    function hostActions(h) {
      const box = el("div", "host-danger");
      box.append(
        el("h3", "sec", "Remove this host"),
        el("p", "note", "Delete host data removes it from this project only; a later scan can find it again. Remove & exclude removes it from every project in this organization and never scans it again. To drop a whole domain at once, put -example.com in Add targets."),
      );
      const row = el("div", "host-danger-actions");
      const del = el("button", "btn danger-ghost sm", "Delete host data", { type: "button" });
      del.onclick = async () => {
        const others = (h.aliases || []).length;
        const sure = await ask(
          `Remove ${h.host}${others ? ` and the ${others} other name${others === 1 ? "" : "s"} on the same addresses` : ""} and ${others ? "their" : "its"} findings from this project? ${others ? "They" : "It"} can be rediscovered by a future scan.`,
          { title: "Delete host data?", ok: "Delete host data" },
        );
        if (!sure) return;
        del.disabled = true;
        try {
          const r = await api("POST", hostPath(h, "delete"), { with_aliases: others > 0 });
          toast(`Deleted ${h.host}: ${r.findings} finding${r.findings === 1 ? "" : "s"} removed from this project`);
          afterRemoval();
        } catch (err) {
          toast(err.message, true);
          del.disabled = false;
        }
      };
      const exclude = el("button", "btn danger sm", "Remove & exclude", { type: "button" });
      exclude.onclick = () =>
        dialog("Remove & exclude?", (body, close) => {
          const others = h.aliases || [];
          // The Hosts page shows names on the same addresses as ONE host: excluding only the name on display would let the next one take its place.
          body.append(
            el("p", "note", `Remove ${h.host} everywhere in this organization and never scan it again? This deletes its findings across all your projects.`, { style: "font-size:14px" }),
          );
          let withAliases = null;
          if (others.length) {
            withAliases = el("input", "", null, { type: "checkbox", checked: "checked", id: "ex-aliases" });
            const label = el("label", "check", null, { for: "ex-aliases" });
            label.append(withAliases, document.createTextNode(` Also remove and exclude the ${others.length} other name${others.length === 1 ? "" : "s"} on the same addresses, so this host does not come back under another name: ${others.slice(0, 6).join(", ")}${others.length > 6 ? `, and ${others.length - 6} more` : ""}`));
            body.append(label);
          }
          // a whole domain: the host's target (or its parent domain) and everything under it, targets included
          const root = h.target && (h.host === h.target || h.host.endsWith("." + h.target)) && h.target.split(".").length >= 2 && !/^[0-9.]+$/.test(h.target) ? h.target : "";
          let wholeDomain = null;
          if (root) {
            wholeDomain = el("input", "", null, { type: "checkbox", id: "ex-domain" });
            const label = el("label", "check", null, { for: "ex-domain" });
            label.append(wholeDomain, document.createTextNode(` Exclude everything under ${root} instead: every host and target of ${root} in this organization is removed and never scanned again`));
            body.append(label);
          }
          const reason = uiText("", { maxlength: "300", placeholder: "Why (optional)" });
          body.append(field("Reason", reason));
          const failure = el("p", "msg err", "", { role: "alert", style: "display:none" });
          body.append(failure);
          const actions = el("div", "actions");
          const no = el("button", "btn ghost", "Cancel", { type: "button" });
          no.onclick = close;
          const yes = el("button", "btn danger", "Remove & exclude", { type: "button" });
          yes.onclick = async () => {
            yes.disabled = true;
            failure.style.display = "none";
            try {
              const domain = !!(wholeDomain && wholeDomain.checked);
              const target = domain ? { ...h, host: root } : h;
              const r = await api("POST", hostPath(target, "exclude"), {
                reason: reason.value,
                include_subdomains: domain,
                with_aliases: !domain && !!(withAliases && withAliases.checked),
              });
              close();
              const names = (r.names || []).length;
              toast(`Excluded ${domain ? `${r.host} and everything under it` : names > 1 ? `${h.host} and ${names - 1} other name${names === 2 ? "" : "s"}` : h.host}: removed from ${r.projects_affected} project${r.projects_affected === 1 ? "" : "s"}, ${r.hosts_removed} host${r.hosts_removed === 1 ? "" : "s"}, ${r.findings_removed} finding${r.findings_removed === 1 ? "" : "s"}`);
              afterRemoval();
            } catch (err) {
              failure.textContent = err.message; // in the dialog until the next try: a toast is gone in seconds
              failure.style.display = "block";
              yes.disabled = false;
            }
          };
          actions.append(no, yes);
          body.append(actions);
          setTimeout(() => no.focus(), 0);
        });
      row.append(del, exclude);
      box.append(row);
      return box;
    }

    // the alias beside the title of the open host, after it was saved
    function paintAlias(h) {
      const tag = pane.querySelector(".host-alias");
      if (!tag) return;
      tag.textContent = h.alias || "";
      tag.title = h.note || "";
      tag.hidden = !h.alias;
    }
    function showHost(h) {
      current = h && h.id;
      if (exportBtn) exportBtn.sync(); // the page-head button follows the address: Export host with #id, Export all hosts without
      rows.querySelectorAll(".host-row").forEach((r) =>
        r.classList.toggle("sel", Number(r.dataset.id) === current),
      );
      split.classList.toggle("has-sel", !!h);
      pane.textContent = "";
      if (!h) {
        pane.append(el("p", "empty", "Select a host to see what is known about it."));
        return;
      }
      const back = el("button", "btn ghost sm back", "← All hosts");
      back.type = "button";
      back.onclick = () => {
        history.replaceState(null, "", location.pathname + location.search);
        showHost(null);
      };
      const head = el("div", "host-head");
      head.append(el("h2", "host-title", h.host_label || h.host));
      if (h.printer) head.append(printerBadge(h.printer));
      head.append(el("span", "alias-tag host-alias", h.alias || "", { title: h.note || "" }));
      head.append(copyButton(h.host, "hostname"), copyButton(() => `${location.origin}${location.pathname}#${h.id}`, "link to this host", "link"));
      const HEAT = { fire: ["Fire", "fire"], smoke: ["Smoke", "smoke"], ice: ["Ice", "ice"], clean: ["Clean", "success"], unscanned: ["Not scanned", "queued"] };
      if (HEAT[h.heat]) head.append(badge(HEAT[h.heat][0], HEAT[h.heat][1]));
      if (h.http_status) head.append(badge(`HTTP ${h.http_status}`));
      head.append(badge(`Score ${h.score || 0}`));
      const chip = projChip(h);
      if (chip) head.append(chip);
      if ((h.aliases || []).length) head.append(el("span", "note", `Also answers to ${h.aliases.join(", ")}`, { title: "Names that resolve to the same addresses are one host" }));
      if ((h.unconfirmed_addresses || []).length) head.append(el("span", "note", `Unconfirmed DNS answer: ${h.unconfirmed_addresses.map((u) => u.address).join(", ")}`, { title: "A single Sentinel gave this address; the host keeps its addresses until a second source confirms it" }));
      if (h.zombie) head.append(badge("Zombie: DNS gone, still answering", "smoke"));
      if (h.secrets) {
        const s = el("a", "badge medium", `Secrets: ${h.secrets}`, { href: `/cve/${encodeURIComponent(projectOf(h))}/secrets/`, title: "Exposed secrets this host serves (masked values only)" });
        head.append(s);
      }
      if (h.excluded) head.append(badge("Excluded: never scanned", "smoke"));
      if (h.archived) head.append(badge("Archived: history retained", "queued"));
      if (h.pinned) head.append(badge("Pinned", "success"));
      if (h.inventory) head.append(inventoryBadge(h.inventory));
      const S = {};
      ["overview", "services", "web", "findings", "inventory", "changes", "manage"].forEach((k) => (S[k] = el("div", `host-tab host-tab-${k}`)));
      const OV = { main: el("div", "host-col"), side: el("div", "host-col") };
      S.overview.append(OV.main, OV.side);
      const tabBtns = {};
      const setTabCount = (name, n) => {
        const b = tabBtns[name];
        if (!b) return;
        let c = b.querySelector(".tabcount");
        if (!c) b.append((c = el("b", "tabcount")));
        c.textContent = String(n);
      };
      const foldTabs = () => Object.values(S).forEach((box) => foldPane(box));
      const hdr = el("div", "host-hdr");
      hdr.append(head);
      pane.append(back, hdr);
      const assessBox = el("div", "why");
      const assessHead = el("div", "host-assess-head");
      assessHead.append(el("h3", "sec", "Host assessment"));
      const assessButton = el("button", "btn sm", "Rescan host");
      assessButton.type = "button";
      assessButton.disabled = !!(h.excluded || h.archived);
      assessButton.title = h.excluded ? "This host is excluded from scanning" : h.archived ? "Restore this host before scanning" : "Refresh DNS and run the permitted host checks now";
      assessButton.classList.add("host-rescan");
      head.append(assessButton);
      const assessBody = el("div", "note");
      assessBody.append(waiting("Checking for an existing assessment"));
      assessBox.append(assessHead, assessBody);
      S.manage.append(assessBox);
      // a PDF of this host: findings with evidence and remediation status, built in the background and downloaded when ready
      const reportBox = el("div", "why");
      reportBox.append(el("h3", "sec", "PDF report"), el("p", "note", "Open findings, the evidence and the exact checks that showed them, remediation text and who is on it."));
      if (projectOf(h)) reportBox.append(reportButton({ slug: projectOf(h), host: h.host }));
      S.manage.append(reportBox);
      const assessPath = `${baseOf(projectOf(h))}/host-assessments`;
      let pollToken = 0;
      const drawAssessment = (job) => {
        if (current !== h.id) return;
        assessBody.textContent = "";
        if (!job || job.status === "never_requested") {
          assessBody.append(el("p", "note", "No requested host assessment yet. Inventory alone does not establish scan coverage."));
          return;
        }
        const labels = { queued: "Queued", running: "Running", completed: "Completed", inconclusive: "Inconclusive", failed: "Failed", stopped: "Stopped" };
        assessBody.append(badge(job.note ? idleWord(job) : labels[job.status] || job.status, job.status === "completed" && !job.note ? "success" : job.status === "failed" ? "fire" : "queued"));
        if (job.note) assessBody.append(el("p", "note", job.note));
        if (job.scan_id) assessBody.append(el("a", "note", `Scan #${job.scan_id}`, { href: scanHref(projectOf(h), job.scan_id) }));
        if (job.error) assessBody.append(el("p", "note", job.error));
        (job.stages || []).forEach((stage) => {
          const state = { "-1": "queued", "0": "failed", "1": "running", "2": "completed", "3": "stopped" }[String(stage.status)] || "unknown";
          if (stage.not_finished) return void assessBody.append(el("p", "note", `${stage.title || stage.name}: ${stage.not_finished.charAt(0).toLowerCase()}${stage.not_finished.slice(1)}`));
          assessBody.append(el("p", "note", `${stage.title || stage.name}: ${state}${stage.error_message ? `: ${stage.error_message}` : ""}`));
        });
        if (job.status === "queued" || job.status === "running") {
          // queued by the background top-up: a person's Rescan moves it to the front of the queue
          const movable = job.status === "queued" && !job.front;
          assessButton.disabled = !movable;
          assessButton.textContent = movable ? "Rescan now" : job.status === "queued" ? "Rescan queued" : "Scanning host";
          const stop = el("button", "btn ghost sm", "Stop assessment");
          stop.type = "button";
          stop.onclick = async () => {
            stop.disabled = true;
            try { drawAssessment(await api("POST", `${assessPath}/${job.id}/stop`, {})); }
            catch (e) { assessBody.append(el("p", "note", e.message)); stop.disabled = false; }
          };
          assessBody.append(stop);
          const token = ++pollToken;
          setTimeout(async () => {
            if (current !== h.id || token !== pollToken) return;
            try { drawAssessment(await api("GET", `${assessPath}/${job.id}`)); }
            catch (e) { assessBody.append(el("p", "note", `Status refresh failed: ${e.message}`)); }
          }, 4000);
        } else {
          pollToken++;
          assessButton.disabled = !!(h.excluded || h.archived);
          assessButton.textContent = "Rescan host";
        }
      };
      assessButton.onclick = async () => {
        assessButton.disabled = true;
        assessButton.textContent = "Queueing…";
        assessBody.textContent = "Queueing a fresh assessment…";
        try {
          drawAssessment(await api("POST", assessPath, { host_id: h.id }));
          toast("Rescan queued at the front of the queue");
        } catch (e) {
          assessBody.textContent = e.message;
          assessButton.textContent = "Rescan host";
          assessButton.disabled = !!(h.excluded || h.archived);
          toast(e.message, true);
        }
      };
      api("GET", `${assessPath}?host_id=${h.id}`).then(drawAssessment).catch((e) => {
        if (current === h.id) assessBody.textContent = e.message;
      });
      if (!h.ips.length) S.services.append(el("p", "note", "No scannable address is recorded. A rescan starts with fresh resolution; until then, service reachability is unknown."));
      if (h.archived || !ALL) {
        const archiveBox = el("div", "why");
        archiveBox.append(el("h3", "sec", "Asset lifecycle"));
        archiveBox.append(el("p", "note", h.archived
          ? `Archived${h.archive_reason ? `: ${h.archive_reason}` : ""}. History is retained; automatic scans skip this host, it is left out of searches and counts, and the findings open when it was archived were closed (restoring it reopens them).`
          : "Active in scan scheduling. Pin a critical asset to keep it from archival."));
        if (h.archive_checked_at) archiveBox.append(el("p", "note", `Last rediscovery check: ${h.archive_check_status || "unknown"} · ${h.archive_checked_at}`));
        if (ALL) archiveBox.append(openInProject(h, "hosts", `?host=${encodeURIComponent(h.host)}`));
        else {
          const actions = el("div", "host-assess-head");
          const pin = el("button", "btn ghost sm", h.pinned ? "Unpin host" : "Pin host");
          pin.type = "button";
          pin.onclick = async () => {
            pin.disabled = true;
            try { const state = await api("POST", hostPath(h, "pin"), { pinned: !h.pinned }); h.pinned = state.pinned; showHost(h); }
            catch (e) { archiveBox.append(el("p", "note", e.message)); pin.disabled = false; }
          };
          actions.append(pin);
          const change = el("button", "btn ghost sm", h.archived ? "Restore host" : "Archive host");
          change.type = "button";
          change.onclick = async () => {
            if (!h.archived && !window.confirm(`Archive ${h.host}? It leaves active scan scheduling and the host list, and its open findings are closed as fixed. Its history is kept; restoring it reopens them.`)) return;
            change.disabled = true;
            try {
              const state = await api("POST", hostPath(h, h.archived ? "restore" : "archive"), h.archived ? {} : { reason: "Manually archived" });
              h.archived = !!state.archived_at; h.archive_reason = state.archive_reason; h.archive_checked_at = state.last_check_at;
              h.archive_check_status = state.last_check_status; showHost(h);
              const moved = state.findings_closed ?? state.findings_reopened ?? 0;
              toast(h.archived ? `Archived; ${moved} open finding${moved === 1 ? "" : "s"} closed` : `Restored; ${moved} finding${moved === 1 ? "" : "s"} reopened`);
            } catch (e) { archiveBox.append(el("p", "note", e.message)); change.disabled = false; }
          };
          actions.append(change);
          archiveBox.append(actions);
        }
        S.manage.append(archiveBox);
      }
      // informational detections (a WAF, a server version, federated sign-in): chips, not findings
      if (h.labels && h.labels.length) {
        const chips = el("div", "host-labels");
        h.labels.forEach((l) => chips.append(el("span", "chip", l.label, l.detail ? { title: l.detail } : {})));
        hdr.append(chips);
      }
      const openPorts = serviceCount(h);
      const stats = el("div", "tiles");
      stats.style.margin = "14px 0 0";
      stats.append(
        tile("Open ports", openPorts, { onClick: () => openTab("services") }),
        tile("Open findings", h.vuln_count ?? (h.vulns || []).filter((v) => v.severity !== "info").length, { hot: "smoke", onClick: () => openTab("findings") }),
        tile("CVE matches", h.cve_matches, { hot: "fire", href: h.cve_matches ? `/cve/${encodeURIComponent(projectOf(h))}/matches/?host=${encodeURIComponent(h.host)}` : "" }),
      );
      // the matches that stand on a version or patch level unreadable from outside: counted apart, never as confirmed, the same rows the settle panel lists
      if (h.cve_likely) stats.append(tile("Likely CVEs", h.cve_likely, { onClick: () => openTab("findings") }));
      pane.append(stats);
      OV.main.append(hostReviewCard({ base: baseOf(projectOf(h)), hostId: h.id, isCurrent: () => current === h.id, ago: fullScanAgo }));
      // the commands for the host's owner that settle the most of its open matches, one question per package, exploited first
      const plan = validatePlanCard(h.validate_plan, { host: h.host, project: projectOf(h) });
      if (plan) OV.main.append(plan);
      OV.side.append(hostOverview(h));
      // why the host has its colour, so the rating can be checked rather than trusted
      const why = el("div", "why");
      const reasons = h.heat_reasons || [];
      if (reasons.length) {
        why.append(el("h3", "sec", `Why this host is ${HEAT[h.heat] ? HEAT[h.heat][0].toLowerCase() : h.heat}`));
        reasons.forEach((r) => {
          const line = el("div", "find");
          const text = `${r.kind === "cve" ? "" : "Finding: "}${r.label}`;
          // each reason opens the finding's own page: how it was found, the AI's classification, the checks that ran
          const label = r.id
            ? el("a", "", text, { href: `/cve/${encodeURIComponent(projectOf(h))}/${r.finding === "match" ? "matches" : "vulns"}/#${r.id}` })
            : el("span", "", text);
          line.append(heatBadge(r.temp, r.heat_reason), label, el("span", "note", r.detail));
          if (r.kev) line.append(kevBadge(r.heat_capped));
          if (r.kind === "cve") line.append(el("span", "note host-why", r.description || "Description unavailable in the CVE feed."));
          if (r.id) line.append(aiBadge({ classification: r.classification, status: r.classification ? "triaged" : "pending" }, { project: projectOf(h), kind: r.finding === "match" ? "match" : "vulnerability", id: r.id }));
          why.append(line);
        });
      } else if (h.heat === "clean" && h.cve_likely) {
        why.append(el("p", "note", `No confirmed CVE matches. ${h.cve_likely} likely CVE${h.cve_likely === 1 ? "" : "s"} wait${h.cve_likely === 1 ? "s" : ""} on a patch level that cannot be read from outside: see Settle these matches on the host, or the Findings tab.`));
      } else if (h.heat === "clean") {
        why.append(el("p", "note", "No CVE matches and no open findings are recorded for this host."));
      }
      OV.main.prepend(surfaceCard(h, () => openTab("services")));
      OV.main.append(why);
      // the score is the sum of these lines, so it can be checked rather than trusted: every line says what it is, where and why it scores,
      // and links to the evidence behind it (a stored line without a link still shows its label and points)
      if (h.score_detail && h.score_detail.length) {
        const scoreBox = el("div", "why score-why", null, { id: "score" });
        scoreBox.append(el("h3", "sec", `Why the score is ${h.score}`));
        scoreBox.append(
          scoreList(h.score_detail, { slug: projectOf(h), host: h.host }, {
            score: h.score,
            // a line that points at a tab of this very page opens it in place
            onOpen: (l) => {
              if (l.ref && l.ref.type === "secret" && l.ref.id) {
                openSecret(projectOf(h), l.ref.id);
                return true;
              }
              if (!l.ref || l.ref.type !== "host_tab" || !(l.ref.tab in S)) return false;
              openTab(l.ref.tab);
              pane.scrollIntoView({ block: "start" });
              return true;
            },
          }),
        );
        OV.main.append(scoreBox);
      }
      if (h.title) hdr.append(el("p", "sub", h.title));
      if (h.target) hdr.append(el("p", "note", `Target ${h.target}`));
      const compareBox = el("div", "shot-compare");
      S.web.append(screenshotsSection(h, projectOf(h), () => current === h.id));
      S.web.append(compareBox);
      const techBox = technologyTable(h);
      if (techBox) OV.side.append(techBox);
      [wordpressCard(h), probeCard(h), alsoServedCard(h)].forEach((card) => {
        if (card) OV.side.append(card);
      });
      const appsCard = subdirectoryCard(h);
      if (appsCard) S.web.append(appsCard);
      const historyBox = el("div", "history");
      S.changes.append(historyBox);
      api("GET", `${baseOf(projectOf(h))}/changes?${query({ host: h.host, since: "365d", page_size: 200 })}`)
        .then((data) => {
          if (current !== h.id) return;
          const items = (data.results || []).filter((c) => c.host === h.host);
          setTabCount("changes", items.length);
          const shot = items.find((c) => c.kind === "screenshot_changed" && c.before && c.before.subdomain_id);
          if (shot) {
            // the front page changed: let the previous screenshot be looked at next to the current one
            const toggle = el("button", "btn ghost sm", "Compare with previous", { type: "button" });
            const before = el("img", "shot", null, {
              src: `/cve/${encodeURIComponent(projectOf(h))}/hosts/${shot.before.subdomain_id}/screenshot/?row=1`,
              alt: `Previous screenshot of ${h.host}`,
              loading: "lazy",
            });
            before.hidden = true;
            before.onerror = () => toggle.remove();
            toggle.onclick = () => {
              before.hidden = !before.hidden;
              toggle.textContent = before.hidden ? "Compare with previous" : "Hide previous";
            };
            compareBox.append(toggle, before);
          }
          buildHistory(historyBox, items, projectOf(h), data.count || items.length);
          foldTabs();
        })
        .catch(() => historyBox.append(el("p", "note", "History could not be loaded.")));
      if (h.names && h.names.length) {
        S.services.append(el("h3", "sec", "Names this IP answers to"));
        h.names.forEach(([how, name]) =>
          S.services.append(el("div", "ip-line", `${name}  ·  ${how === "ptr" ? "reverse DNS" : "certificate"}`)),
        );
        S.services.append(el("p", "note", "Not added as targets: they may be out of scope."));
      }
      const portTotal = serviceCount(h);
      S.services.append(el("h3", "sec", `Services (${portTotal})`));
      if (!h.ips.length) S.services.append(el("p", "note", "No IP addresses resolved yet."));
      h.ips.forEach((ip) => {
        const ipLine = el("div", "ip-line");
        ipLine.append(hostLinkOrText(projectOf(h), ip.address, "ip"), ip.os ? `  ·  ${ip.os}` : "");
        S.services.append(ipLine);
        const identity = factLine(ip.facts);
        if (identity) S.services.append(el("div", "note", identity));
        const inventory = runzeroLine(ip.runzero);
        if (inventory) S.services.append(el("div", "note", `runZero: ${inventory}`));
        const reports = runzeroReports(ip.runzero);
        if (reports) S.services.append(reports);
        S.services.append(el("div", "note", `full port scan: ${fullScanAgo(ip.full_scanned_at)}${ip.full_scanned_at ? ` (${ip.full_scan_ports} open)` : ""}`));
        if ((ip.udp_unanswered || []).length)
          S.services.append(el("div", "note", `UDP ${ip.udp_unanswered.join(", ")}: no answer (open or filtered, not counted as open)`));
        const unproven = unprovenLine(ip);
        if (unproven) S.services.append(el("div", "note", unproven));
        (ip.cut_notes || []).forEach((note) => S.services.append(el("div", "note", `The scanner cut its report for this address: ${note}`)));
        ip.ports.forEach((p) => {
          const card = el("div", "svc");
          const top = el("div", "svc-top");
          top.append(
            el("span", "svc-port", `${p.number}/${p.protocol || "tcp"}`),
            el("span", "svc-name", serviceName(p) + (p.tunnel === "ssl" ? " (TLS)" : "")),
          );
          card.append(top);
          recordLines(p).forEach((line) => card.append(el("div", "note", line)));
          if (p.info) card.append(el("div", "note", p.info));
          const pkg = distroLine(p.distro);
          if (pkg) card.append(el("div", "note", pkg));
          const cpe = (p.record && p.record.cpe) || p.cpe;
          if (cpe) card.append(el("div", "note mono", cpe));
          const said = (p.record && p.record.raw) || p.banner;
          if (said) card.append(el("pre", "banner", said));
          Object.entries(p.scripts || {}).forEach(([id, text]) => {
            const det = el("details", "nse", null, { "data-keep-key": `nse:${id}` });
            det.append(el("summary", "mono", id), el("pre", "banner", text));
            card.append(det);
          });
          if (p.db) { const facts = dbFactsCard(p.db); if (facts) card.append(facts); }
          if (p.http) card.append(jsonRows(p.http));
          if (p.tls) card.append(jsonRows(p.tls));
          const features = featureLine(h.service_features, p.number);
          if (features) card.append(el("div", "note", features));
          if (p.rdp_screenshot) card.append(rdpShotCard(p.rdp_screenshot));
          S.services.append(card);
        });
      });
      const routesBox = el("div", "web-routes");
      S.web.append(el("h3", "sec", "Web routes"), routesBox);
      api("GET", `${baseOf(projectOf(h))}/routes?${query({ host: h.host, page_size: 50 })}`)
        .then((data) => {
          if (current !== h.id) return;
          const items = (data.results || []).filter((r) => r.host === h.host);
          // only routes that matter: an open page, a login, a session-gated page or SSO. 404s, plain redirects and errors are noise
          const notable = items.filter((r) => NOTABLE_ROUTES.includes(r.auth_state));
          setTabCount("web", notable.length);
          if (!items.length) routesBox.append(el("p", "note", "No web routes have been checked on this host."));
          else if (!notable.length) routesBox.append(el("p", "note", "No notable web routes."));
          notable.forEach((r) => routesBox.append(routeLine(r)));
          if (notable.length && items.length > notable.length)
            routesBox.append(el("p", "note", `${items.length - notable.length} other routes probed (redirects, 404s)`));
          foldTabs();
        })
        .catch(() => routesBox.append(el("p", "note", "Web routes could not be loaded.")));
      // findings (low or worse) and informational detections are counted apart, as on the Scanner findings page and the dashboard
      const findingLines = (title, items, total) => {
        if (!items.length) return;
        S.findings.append(el("h3", "sec", `${title} (${total ?? items.length})`));
        items.forEach((v) => {
          const line = el("div", "find");
          const label = v.id
            ? el("a", "", v.name, { href: `/cve/${encodeURIComponent(projectOf(h))}/vulns/#${v.id}` })
            : el("span", "", v.name);
          line.append(badge(v.severity, v.severity), label);
          if (v.classification) line.append(aiBadge({ classification: v.classification, status: "triaged" }, { project: projectOf(h), kind: "vulnerability", id: v.id }));
          if (v.kept) line.append(el("div", "note", `${v.kept.proven ? "Proven" : "Last seen"} on ${v.kept.proven_at}. ${v.kept.why}`));
          if (v.not_seen) line.append(el("div", "note", `Not seen again on ${v.not_seen.day}. ${v.not_seen.why}`));
          S.findings.append(line);
        });
      };
      // the host's open CVE matches, one collapsed row per product version reading (nginx 1.31.1: 18 CVEs, upgrade to 1.31.9), each opening to its CVEs
      if (h.cve_matches)
        S.findings.append(versionGroupsCard({ base: baseOf(projectOf(h)), project: projectOf(h), host: h.host, names: [h.host, ...(h.aliases || [])], isCurrent: () => current === h.id }));
      if ((h.likely_matches || []).length) S.findings.append(likelyMatchesCard(h, projectOf(h), ALL));
      findingLines("Open findings", (h.vulns || []).filter((v) => v.severity !== "info"), h.vuln_count);
      findingLines("Informational detections", (h.vulns || []).filter((v) => v.severity === "info"), h.info_count);
      // the validation and remediation work agents hold or wait for on this host
      const agentBox = el("div", "agent-work");
      S.findings.append(agentBox);
      api("GET", `${baseOf(projectOf(h))}/agent-tasks?${query({ host: h.host, status: "active", page_size: 20 })}`)
        .then((data) => {
          if (current !== h.id) return;
          const mine = (data.results || []).filter((t) => t.host === h.host);
          if (!mine.length) return;
          agentBox.append(el("h3", "sec", `Agent work (${mine.length})`));
          mine.forEach((t) => agentBox.append(el("div", "find", `${t.finding.cve || "finding"}: ${agentLine({ kind: t.kind, status: t.status, agent: t.agent && t.agent.name })}`)));
          foldTabs();
        })
        .catch(() => {});
      if (ALL) S.manage.append(assetInfoReadOnly(h));
      else S.manage.append(assetInfo(h), hostOwnerBox(h), hostActions(h));
      foldTabs();
      const loadInventory = renderHostInventory(S.inventory, { h, project: projectOf(h), readOnly: ALL });
      const tabLabels = { overview: "Overview", services: "Services", web: "Web", findings: "Findings", inventory: "Inventory", changes: "History", manage: "Manage" };
      const findingCount = (h.vulns || []).length;
      const openTab = (name) => {
        hostTab = name;
        if (name === "inventory") loadInventory();
        Object.entries(S).forEach(([k, box]) => (box.hidden = k !== name));
        Object.entries(tabBtns).forEach(([k, b]) => b.setAttribute("aria-selected", String(k === name)));
      };
      const tabBar = el("div", "tools host-tabs", null, { role: "tablist" });
      Object.keys(S).forEach((k) => {
        const b = el("button", "btn ghost sm", tabLabels[k], { role: "tab", "aria-selected": "false", type: "button" });
        b.onclick = () => openTab(k);
        tabBtns[k] = b;
        tabBar.append(b);
      });
      setTabCount("services", portTotal);
      setTabCount("findings", (h.vuln_count ?? findingCount) + (h.cve_matches || 0) + (h.cve_likely || 0));
      if (h.inventory) setTabCount("inventory", h.inventory.packages);
      pane.append(tabBar, ...Object.values(S));
      openTab(hostTab in S ? hostTab : "overview");
    }

    const list = createList({
      mount: side,
      skeleton: "rows",
      noun: "host",
      plural: "hosts",
      onReset: () => {
        rows.textContent = "";
        byId.clear();
        paintHeat();
        settleSelection(); // a new search may return nothing; the pane must not keep showing a host from the old one
      },
      path: `${base}/search`,
      params: () => ({ q: q.value, sort: sortBy.value, ...(namesFilter ? { names: namesFilter } : {}), ...(heatFilter !== "all" ? { heat: heatFilter } : {}), ...(scopeFilter !== "all" ? { internal: scopeFilter } : {}), ...(exposedFilter ? { exposed: 1 } : {}), ...(archivedFilter !== "0" ? { archived: archivedFilter } : {}) }),
      pageSize: () => (heatFilter === "all" && !exposedFilter ? 30 : 200), // a temperature filter lists everything it finds, up to the API's page maximum
      empty: () =>
        q.value.trim() || namesFilter || heatFilter !== "all" || scopeFilter !== "all" || exposedFilter || archivedFilter !== "0"
          ? {
              icon: "search",
              title: "No host matches",
              body: q.value.trim() ? "Try a bare word, or one filter such as port:443 or tech:nginx." : archivedFilter === "only" ? "No host is archived." : "No host is at this temperature right now.",
              actions: [
                {
                  label: "Clear filters",
                  run: () => {
                    q.value = "";
                    clearNames(false);
                    heatFilter = "all";
                    scopeFilter = "all";
                    archivedFilter = "0";
                    archivedBtn.forEach((btn, k) => btn.setAttribute("aria-pressed", String(k === "0")));
                    exposedFilter = false;
                    exposedBtn.setAttribute("aria-pressed", "false");
                    scopeBtn.forEach((btn, k) => btn.setAttribute("aria-pressed", String(k === "all")));
                    syncUrl();
                    paintHeat();
                    list.reload();
                  },
                },
              ],
            }
          : {
              icon: "server",
              title: "No hosts yet",
              body: "Hosts appear as discovery and port scans finish on your targets.",
              actions: [{ label: "Go to Targets", href: `/cve/${encodeURIComponent(slug)}/targets/` }],
            },
      onLoaded: (data) => {
        totalHosts = data.count || 0;
        scopeChips.hidden = !data.has_internal && scopeFilter === "all";
        if (data.facets && data.facets.heat) heatFacets = { ...data.facets.heat, truncated: Boolean(data.facets.truncated) };
        paintHeat();
      },
      render: (m, items, reset, quiet) => {
        const target = reset && quiet ? el("div") : rows;
        if (reset) {
          if (target === rows) rows.textContent = "";
          byId.clear();
        }
        items.forEach((h) => {
          byId.set(h.id, h);
          const ports = h.ips.reduce((n, ip) => n + ip.ports.length, 0);
          const row = selectableRow(h.id, h.heat);
          row.dataset.heatKey = h.heat || "unscanned";
          row.dataset.host = h.host;
          // line one: the name (a link to this very record, so it can be shared) and the score; line two: address, ports, CVEs
          const top = el("span", "hr-top");
          const nameBox = el("span", "cve-id");
          nameBox.append(selfLink(hostAnchor(projectOf(h), h.host, h.host_label)));
          const tag = aliasTag(h);
          if (tag) nameBox.append(" ", tag); // beside the address, which stays the link
          top.append(nameBox, el("span", "hr-score", String(h.score || 0), { title: "Score" }));
          const meta = el("span", "host-meta");
          meta.append(h.ips[0] ? rowIp(projectOf(h), h.ips[0].address) : el("span", "note", "no IP"));
          const portNumbers = [...new Set(h.ips.flatMap((ip) => ip.ports.map((p) => p.number)))];
          const ribbon = el("span", "hr-ports");
          if (!portNumbers.length) ribbon.append(el("span", "note", "no ports"));
          portNumbers.slice(0, 4).forEach((n) => ribbon.append(el("i", "", String(n))));
          if (portNumbers.length > 4) ribbon.append(el("i", "more", `+${portNumbers.length - 4}`));
          meta.append(ribbon);
          if (h.cve_matches) meta.append(badge(`${h.cve_matches} CVE`, "fire"));
          if (h.internal) meta.append(internalBadge(h.network));
          if (h.printer) meta.append(printerBadge(h.printer, true));
          const chip = projChip(h);
          if (chip) meta.append(chip);
          row.append(top, meta);
          bulk.decorate(row, h, h.id);
          attachRowMenu(row, h.host, () => [
            { section: "copy", label: "Copy hostname", run: () => copyValue(h.host, "hostname") },
            { section: "copy", label: "Copy link", run: () => copyValue(`${location.origin}${location.pathname}#${h.id}`, "link") },
            { section: "open", label: "Open in a new tab", run: () => window.open(`${location.pathname}${location.search}#${h.id}`, "_blank", "noopener") },
            { section: "act", label: h.pinned ? "Unpin" : "Pin", run: () => rowPin(h) },
            { section: "act", label: "Archive", danger: true, run: () => rowArchive(h) },
          ], top);
          if (h.matched && h.matched.length) row.append(rowLine(...h.matched.slice(0, 3).flatMap((t, i) => [i ? " · " : "", matchedWhy(t, projectOf(h), h.host)])));
          row.onclick = (e) => {
            const link = e.target.closest("a");
            if (link && !link.classList.contains("self-link")) return;
            if (link) e.preventDefault();
            history.replaceState(null, "", `#${h.id}`);
            revealPane(pane); // before showHost(), for the same reason as on Findings
            showHost(h);
          };
          target.append(row);
        });
        if (target !== rows) keepRows(rows, target);
        settleRows(rows);
        paintHeat();
        markNewHosts();
        bulk.prune();
        settleSelection();
        if (galleryOn) paintGallery();
        const wanted = Number(location.hash.slice(1));
        const named = wantedHost && items.find((h) => h.host === wantedHost);
        if (current == null && named) showHost(named);
        else if (current == null && wanted && byId.has(wanted)) showHost(byId.get(wanted));
        else if (current == null && window.matchMedia("(min-width:900px)").matches && items.length) {
          // open the first host the heat filter lets through, so the pane never shows a host the list is hiding
          const first = items.find((h) => heatFilter === "all" || (h.heat || "unscanned") === heatFilter);
          if (first) showHost(first);
        }
      },
    });
    // a hash typed or followed (a link to #id, back and forward between them) opens that host, and an address without one goes back to the list
    const followHash = () => {
      if (!split.isConnected) {
        window.removeEventListener("hashchange", followHash);
        return;
      }
      const id = Number(location.hash.slice(1));
      if (id && byId.has(id)) {
        if (current !== id) showHost(byId.get(id));
      } else if (!location.hash && current != null) showHost(null);
      else if (exportBtn) exportBtn.sync();
    };
    window.addEventListener("hashchange", followHash);
    showHost(null);
    applyGallery();
    list.start();
  },

  vulns(mount) {
    // The unified Findings list: CVE matches on hosts, scanner findings and hygiene findings as one population, hottest first.
    // Two labelled axes (what kind of finding, how severe) and one switch (actionable or everything) instead of one row of chips.
    const TYPE_LABEL = { cve: "CVE match", scanner: "Scanner", hygiene: "Hygiene" };
    const wanted = new URLSearchParams(location.search);
    const initial = (key, allowed) => (allowed.includes(wanted.get(key)) ? wanted.get(key) : null);
    const header = el("p", "note");
    mount.append(header);
    // grouped by default: the CVE matches that rest on one product version reading of one host (nginx 1.31.1 on example.org and www.) are one row
    // that opens to its CVEs; "One row per library file" keeps the older grouping (the same jQuery file on sibling hosts of one site); "Show every host"
    // lists each host's finding on its own row. Grouping is display only: every finding keeps its own status, heat and history.
    let groupMode = FG.MODES.includes(wanted.get("group")) ? wanted.get("group") : FG.BY_PRODUCT;
    // ?alert=12 (or 12,13): the link of an emergency email or a chat message, which opens exactly the findings that alert named (cveFeed.alert_links)
    let alertFilter = /^\d{1,18}(,\d{1,18}){0,19}$/.test(wanted.get("alert") || "") ? wanted.get("alert") : "";
    // ?ids=match-12,vulnerability-3: the link at the end of a score line or a report row that names a few of a list, which opens exactly that list
    let idsFilter = /^(match|vulnerability|hygiene)-\d{1,18}(,(match|vulnerability|hygiene)-\d{1,18}){0,199}$/.test(wanted.get("ids") || "") ? wanted.get("ids") : "";
    const alertNote = el("div", "tools");
    const alertWords = el("span", "note");
    const alertClear = el("button", "btn ghost sm", "Show all findings", { type: "button" });
    alertNote.append(alertWords, alertClear);
    const paintAlertNote = () => {
      alertNote.hidden = !alertFilter && !idsFilter;
      alertWords.textContent = alertFilter ? (alertFilter.includes(",") ? "Only the findings these alerts named" : "Only the findings this alert named") : "Only the findings of the list you opened";
    };
    alertClear.onclick = () => {
      alertFilter = "";
      idsFilter = "";
      paintAlertNote();
      reload();
    };
    const filtersNow = () => ({ type: type.value, severity: sev.value, status: status.value, host: q.value, ...(scope.value ? { internal: scope.value } : {}), ...(kev.value ? { kev: kev.value } : {}), ...(ai.value ? { ai: ai.value } : {}), ...(alertFilter ? { alert: alertFilter } : {}), ...(idsFilter ? { ids: idsFilter } : {}) });
    const params = () => FG.listParams(filtersNow(), groupMode);
    const everyHost = select("Rows", [[FG.BY_PRODUCT, "One row per product version"], [FG.GROUPED, "One row per library file"], [FG.EVERY_HOST, "Show every host"]], () => {
      setGroupMode(everyHost.value);
      reload();
    });
    everyHost.title = "One row per product version: the CVE matches that rest on one version reading of one host (all its names) are one row that opens to its CVEs. One row per library file: the same client-side library file on sibling hosts of one site is one row. Show every host: one row per finding.";
    const setGroupMode = (mode) => {
      groupMode = FG.MODES.includes(mode) ? mode : FG.BY_PRODUCT;
      everyHost.value = groupMode;
    };
    setGroupMode(groupMode);
    const countOf = (over) => async (key) => (await api("GET", `${base}/findings?${query({ ...params(), ...over(key), page_size: 0 })}`)).total;
    const q = searchBox("Filter by host", () => reload());
    q.value = wanted.get("host") || "";
    // findings on hosts inside a network a project declared internal (scanned only by a Sentinel there) can be told apart and filtered
    const scope = select("Scope", [["", "All scopes"], ["0", "External only"], ["1", "Internal only"]], () => reload());
    scope.value = ["0", "1"].includes(wanted.get("internal")) ? wanted.get("internal") : "";
    // KEV whatever the heat: a KEV match whose version is not proven is smoke, so heat alone does not find every exploited CVE
    const kev = select("Known exploited", [["", "Any CVE"], ["1", "Known exploited (KEV) only"]], () => reload());
    kev.value = wanted.get("kev") === "1" ? "1" : "";
    // what the AI reviewer said: disputed = it called the finding a false positive and cvENGINE kept it open, so a person should look
    const ai = select("AI reviewer", [["", "Any verdict"], ["disputed", "AI disputed (kept open, look at these)"], ["real", "AI says real"]], () => reload());
    ai.value = ["disputed", "real"].includes(wanted.get("ai")) ? wanted.get("ai") : "";
    const type = picker(
      "Type",
      [["all", "All"], ["cve", "CVE matches"], ["scanner", "Scanner"], ["hygiene", "Hygiene"]],
      countOf((key) => ({ type: key })),
      () => reload(),
      // the response already says how many of each type match the other filters: one request for the four chips
      async () => {
        const r = await api("GET", `${base}/findings?${query({ ...params(), type: "all", page_size: 0 })}`);
        return FG.chipCounts(r); // rows when grouped, as the list shows them
      },
    );
    const sev = picker(
      "Severity",
      [
        ["all", "Any severity"],
        ["critical", "Critical", "fire"],
        ["high", "High", "fire"],
        ["medium", "Medium", "smoke"],
        ["low", "Low", "ice"],
        ["info", "Info"],
      ],
      countOf((key) => ({ severity: key })),
      () => reload(),
    );
    // closed: fixed, accepted risk and false positive together; false positive alone, to review those decisions
    const status = picker(
      "Status",
      [["actionable", "Actionable"], ["review", "Needs review"], ["closed", "Closed"], ["false_positive", "False positive"], ...RT.FILTERS, ["all", "Everything"]],
      countOf((key) => ({ status: key })),
      () => reload(),
    );
    const ALLOWED = { type: ["all", "cve", "scanner", "hygiene"], severity: ["all", "critical", "high", "medium", "low", "info"], status: ["actionable", "review", "closed", "false_positive", ...RT.FILTERS.map(([key]) => key), "all"] };
    const FINDING_DEFAULTS = { type: "all", severity: "all", status: "actionable", host: "", internal: "", kev: "", ai: "", alert: "", ids: "", group: FG.BY_PRODUCT };
    const setPicker = (p, key, value) => {
      p.value = value;
      p.node.querySelectorAll("button").forEach((b, i) => b.setAttribute("aria-pressed", String(ALLOWED[key][i] === value)));
    };
    [[type, "type"], [sev, "severity"], [status, "status"]].forEach(([p, key]) => {
      const start = initial(key, ALLOWED[key]);
      if (start) setPicker(p, key, start);
    });
    // the filters live in the URL (type=, severity=, status=, host=) so a view can be bookmarked or sent; defaults stay out of it
    const syncUrl = () => {
      writeParams({ type: type.value, severity: sev.value, status: status.value, host: q.value.trim(), internal: scope.value, kev: kev.value, ai: ai.value, alert: alertFilter, ids: idsFilter, group: groupMode }, FINDING_DEFAULTS);
      views.refresh();
    };
    const views = savedViews({
      page: "findings",
      slug,
      defaults: FINDING_DEFAULTS,
      read: () => ({ type: type.value, severity: sev.value, status: status.value, host: q.value.trim(), internal: scope.value, kev: kev.value, ai: ai.value, group: groupMode }),
      apply: (v) => {
        setGroupMode(v.group);
        setPicker(type, "type", v.type);
        setPicker(sev, "severity", v.severity);
        setPicker(status, "status", v.status);
        q.value = v.host;
        scope.value = v.internal || "";
        kev.value = v.kev || "";
        ai.value = v.ai || "";
        reload();
      },
    });
    const hint = el("details", "how-filter", null, { "data-keep-key": "how-filter" });
    hint.append(el("summary", "", "What does Actionable mean?"), el("p", "", "Actionable is what makes a host hot on its card: CVE matches the AI has not ruled out, and open scanner and hygiene findings above info. Everything adds informational, closed and ruled-out findings."));
    mount.append(hint);
    function reload() {
      syncUrl();
      [type, sev, status].forEach((p) => p.refresh());
      list.reload();
    }
    function describe(data) {
      const { count = 0, truncated = false } = data;
      header.textContent = "";
      const link = (key, n) => el("a", "", `${n} ${{ cve: n === 1 ? "CVE match" : "CVE matches", scanner: n === 1 ? "scanner finding" : "scanner findings", hygiene: n === 1 ? "hygiene finding" : "hygiene findings" }[key]}`,
        { href: `/cve/${encodeURIComponent(slug)}/${{ cve: "matches", scanner: "vulns", hygiene: "hygiene" }[key]}/${key === "scanner" ? "?type=scanner" : ""}` });
      // the per-type numbers stay per host finding in both modes; grouped, the lead also says how many rows that is
      const { lead, counts, grouped, note: issuesNote, truncated: truncatedNote } = FG.headerParts(data);
      header.append(lead);
      ["cve", "scanner", "hygiene"].forEach((key, i) => header.append(...(i ? [" · "] : []), link(key, counts[key] || 0)));
      if (grouped) header.append(`. ${grouped}`);
      if (issuesNote) header.append(`. ${issuesNote}`);
      if (truncatedNote) header.append(" ", el("strong", "group-truncated", truncatedNote));
      if (truncated) header.append(` (the list shows the first ${count}; narrow the filters to see the rest)`);
      // the list holds OpenVAS results: the Greenbone Community Feed's ODbL notice, once, under the counts
      const notice = (data.results || []).map((r) => r.data_notice).find(Boolean);
      if (notice) header.append(el("br"), el("span", "data-notice", notice));
      // an alert's link opened after a finding it named closed: say when and why, so an old email does not read as still open
      for (const c of (alertFilter && data.alert_closed) || []) {
        const line = el("span", "alert-closed");
        if (c.host) line.append(hostLinkOrText(projectOf(c) || slug, c.host), ": ");
        line.append(c.text);
        header.append(el("br"), line);
      }
    }
    // a group row: how many hosts (or CVEs, grouped by product), their own statuses, and the members themselves (each opens its own finding here)
    const groupHosts = (f) => {
      const g = f.group;
      const byProduct = g.by === FG.BY_PRODUCT;
      const box = el("details", "group-hosts", null, { "data-keep-key": `group-hosts:${byProduct ? g.id : g.registrable_domain || f.id}` });
      const heat = FG.heatSplit(g);
      const triage = byProduct ? VG.triageText(g) : "";
      box.append(el("summary", "", `${FG.hostsText(g)} · ${FG.statusSplit(g)}${heat ? ` · ${heat}` : ""}${triage ? ` · ${triage}` : ""}`));
      if (byProduct) box.append(el("p", "note group-version-note", g.note));
      const list = el("ul", "group-members");
      FG.sortedMembers(g).forEach((m) => {
        const li = el("li");
        li.append(
          ...[
            el("a", "", byProduct ? VG.memberText(m) : m.host, { href: `#${FG.memberHash(m, projectOf(f), ALL)}`, "data-finding-key": `match-${m.id}`, title: byProduct ? `Open ${m.cve} on ${m.host}` : `Open the finding on ${m.host}` }),
            m.heat ? badge(m.heat, m.heat) : null,
            badge(String(m.status).replace(/_/g, " ")),
            m.classification ? badge(m.classification.replace(/_/g, " ")) : null,
          ].filter(Boolean),
        );
        list.append(li);
      });
      if (g.members_truncated) list.append(el("li", "note", `and ${g.findings - g.members.length} more (Show every host lists them all)`));
      box.append(list);
      return box;
    };
    let unscanned = false; // the project has no scan at all (asked for when the list is empty): the empty state says so
    const list = findingPage(mount, {
      bulk: true,
      seenPage: "findings",
      csv: {
        name: "findings",
        columns: [
          { label: "Type", value: (f) => f.type },
          { label: "Severity", value: (f) => f.severity },
          { label: "Status", value: (f) => f.status },
          { label: "Title", value: (f) => f.title },
          { label: "Host", value: (f) => f.host },
          ...(ALL ? [{ label: "Project", value: (f) => projectOf(f) || "" }] : []),
          { label: "Temperature", value: (f) => f.heat },
          { label: "CVSS", value: (f) => f.cvss },
          { label: "Detected", value: (f) => f.detected },
          { label: "Note", value: (f) => f.note },
          { label: "Closure note", value: (f) => f.closure_note || "" },
          { label: "Closed by", value: (f) => (f.closed_by ? f.closed_by.username : f.closed_automatically ? "cvENGINE" : "") },
          { label: "Closed at", value: (f) => f.closed_at || "" },
        ],
      },
      kind: "vulnerability",
      kindOf: (item) => item.kind,
      forKind: (kind) => (["match", "vulnerability", "hygiene"].includes(kind) ? { kind, statusControl: findingStatusControl } : { kind }),
      noun: "finding",
      plural: "findings",
      path: `${base}/findings`,
      filters: [alertNote, views.node, q, scope, kev, ai, type.node, sev.node, status.node, everyHost],
      params,
      exportParams: filtersNow, // the CSV is one line per host finding whatever the list shows
      askScanned: (none) => (unscanned = none),
      empty: () => {
        if (alertFilter || idsFilter)
          return {
            icon: "search",
            title: alertFilter ? "Nothing to show for this alert" : "Nothing to show for this list",
            body: alertFilter
              ? "An alert's link is kept for 90 days. Past that, or when its findings belong to a project you cannot see, it opens an empty list."
              : "The findings of this list are gone, or belong to a project you cannot see.",
          };
        const narrowed = type.value !== "all" || sev.value !== "all" || q.value.trim() || scope.value || kev.value;
        if (narrowed)
          return {
            icon: "search",
            title: "Nothing matches these filters",
            actions: [
              {
                label: "Clear filters",
                run: () => {
                  setPicker(type, "type", "all");
                  setPicker(sev, "severity", "all");
                  q.value = "";
                  scope.value = "";
                  kev.value = "";
                  reload();
                },
              },
            ],
          };
        if (unscanned) return nothingScanned("Findings");
        if (status.value === "actionable")
          return {
            icon: "shield",
            tone: "calm",
            title: "Nothing needs action",
            body: "Every finding is fixed, accepted, a false positive, info only or ruled out by the AI. Scans keep looking.",
            actions: [{ label: "Show everything", run: () => { setPicker(status, "status", "all"); reload(); } }],
          };
        if (status.value !== "all") return { icon: "search", title: status.value === "false_positive" ? "No finding is marked a false positive" : "No closed findings" };
        return { icon: "bug", title: "No findings yet", body: "Findings appear as scans finish and new CVEs match your hosts." };
      },
      onLoaded: (data, reset) => {
        if (reset) describe(data);
      },
      row: (f) => ({
        heat: f.heat,
        title: VG.isVersionGroup(f) ? VG.groupTitle(f.group) : f.type === "cve" && projectOf(f) ? cveAnchor(projectOf(f), f.title, f.id) : f.title,
        lead: [badge(VG.isVersionGroup(f) ? f.group.severity : f.severity, VG.isVersionGroup(f) ? f.group.severity : f.severity)],
        meta: [badge(TYPE_LABEL[f.type] || f.type), VG.isVersionGroup(f) ? badge(`${f.group.cves} CVEs`, "info") : FG.isGroup(f) ? badge(`${f.group.hosts} hosts`, "info") : null, f.internal ? internalBadge() : null, f.kev ? kevBadge(f.heat_capped) : null, f.type === "cve" && !FG.isGroup(f) && !VG.isVersionGroup(f) ? proofBadge(f.proof) : null, f.type === "cve" ? heatWhy(f.heat_reason) : null, aiBadge(f.triage, { project: projectOf(f), kind: f.kind, id: f.id }), validationBadge(f.triage),
               !FG.isGroup(f) ? statusBadge(f) : null, agentTag(f.agent_task), projChip(f)],
        notes: VG.isVersionGroup(f)
          ? [rowLine(VG.joinNames(f.group.host_names || []), ""), groupHosts(f)]
          : FG.isGroup(f)
          ? [rowLine(`${f.group.registrable_domain}`, f.note ? ` · ${f.note}` : ""), groupHosts(f), f.description || ""]
          : [rowLine(f.host ? hostLink(f.host, projectOf(f), f.host_label) : "-", f.note ? ` · ${f.note}` : ""), f.description || ""],
      }),
    });
    paintAlertNote();
    [type, sev, status].forEach((p) => p.refresh());
  },

  matches(mount) {
    // /matches/?cve=CVE-X&host=name is where a CVE named in free text points: the matches for it, narrowed to a host when known
    const urlq = new URLSearchParams(location.search);
    let cveOnly = /^CVE-\d{4}-\d{4,}$/i.test(urlq.get("cve") || "") ? urlq.get("cve").toUpperCase() : "";
    const q = searchBox("Filter by host", () => list.reload());
    q.value = (urlq.get("host") || "").slice(0, 255);
    const cveNote = el("div", "tools");
    const paintCveNote = () => {
      cveNote.textContent = "";
      cveNote.hidden = !cveOnly;
      if (!cveOnly) return;
      const clear = el("button", "btn ghost sm", "Show all matches", { type: "button" });
      clear.onclick = () => {
        cveOnly = "";
        history.replaceState(null, "", location.pathname + location.hash);
        paintCveNote();
        status.refresh();
        list.reload();
      };
      cveNote.append(el("span", "note", `Matches for ${cveOnly}`), clear);
    };
    // Matches the AI has ruled out are kept (nothing is hidden) but are not what the dashboard's CVE matches counts, so the
    // page opens on the same view and says so.
    const verdict = select(
      "AI verdict",
      [
        ["active", "Not ruled out by the AI"],
        ["not_affected", "Ruled out by the AI"],
        ["", "Any verdict"],
      ],
      () => {
        status.refresh();
        list.reload();
      },
    );
    const status = picker(
      "Remediation status",
      [["", "All"], ...CL.STATUS_OPTIONS, ["closed", "Any closed"], ...RT.FILTERS],
      async (key) => (await api("GET", `${base}/matches?${query({ status: key, host: q.value, classification: cls.value, verdict: verdict.value, cve: cveOnly, kev: kev.value, page_size: 0 })}`)).count,
      () => list.reload(),
    );
    const cls = select("AI classification", CLASS_OPTIONS, () => {
      status.refresh();
      list.reload();
    });
    // KEV whatever the heat: a KEV match whose version is not proven is smoke
    const kev = select("Known exploited", [["", "Any CVE"], ["1", "Known exploited (KEV) only"]], () => {
      status.refresh();
      list.reload();
    });
    kev.value = urlq.get("kev") === "1" ? "1" : "";
    const statusControl = findingStatusControl;
    const list = findingPage(mount, {
      bulk: true,
      seenPage: "matches",
      kind: "match",
      noun: "match",
      plural: "matches",
      path: `${base}/matches`,
      filters: [cveNote, q, status.node, cls, verdict, kev],
      params: () => ({ host: q.value, status: status.value, classification: cls.value, verdict: verdict.value, cve: cveOnly, kev: kev.value }),
      empty: () =>
        q.value.trim() || status.value || cls.value || cveOnly || kev.value || verdict.value !== "active"
          ? { icon: "search", title: "No match for these filters" }
          : {
              icon: "match",
              tone: "calm",
              title: "No open CVE matches",
              body: "When a new CVE matches software on one of your hosts, it appears here with the AI's verdict.",
            },
      onLoaded: (_, reset, quiet) => reset && !quiet && status.refresh(),
      statusControl,
      row: (m) => ({
        heat: m.cve.tier,
        title: projectOf(m) ? cveAnchor(projectOf(m), m.cve.cve_id, m.id) : m.cve.cve_id,
        lead: [heatBadge(m.cve.tier, m.heat_reason)],
        meta: [proofBadge(m.proof), m.cve.kev ? kevBadge(m.cve.heat_capped) : null, heatWhy(m.heat_reason), m.host_reported ? badge("Reported by the host", "success") : null, aiBadge(m.triage, { project: projectOf(m), kind: "match", id: m.id }), validationBadge(m.triage), statusBadge({ ...m, status: m.remediation_status }), agentTag(m.agent_task), projChip(m)],
        notes: [rowLine(m.host ? hostLink(m.host, projectOf(m), m.host_label) : "-", ` · ${[m.product_name || m.product, m.version].filter(Boolean).join(" ") || "-"}`), m.cve.short_description || "Description unavailable in the CVE feed."],
      }),
    });
    paintCveNote();
  },
};

pages.hygiene = function hygiene(mount) {
  const run = el("button", "btn sm", "Run checks now", { type: "button" });
  run.onclick = async () => {
    run.disabled = true;
    run.textContent = "Queueing…";
    try {
      const r = await api("POST", `${base}/hygiene/run`, {});
      toast(
        `Checking ${r.queued} target${r.queued === 1 ? "" : "s"}. Results appear in a minute.`,
      );
      run.textContent = "Checks queued";
      setTimeout(() => {
        run.textContent = "Run checks now";
        run.disabled = false;
        paintTiles();
      }, 60000);
    } catch (err) {
      toast(err.message, true);
      run.textContent = "Run checks now";
      run.disabled = false;
    }
  };

  // The issues come first, under one line of numbers: the same head as Scans and Hosts, so the first screen shows the user's data. The
  // certificates are a one-line disclosure under the list (the two certificate numbers open it).
  const certs = el("details", "card hy-card hy-certs", null, { id: "certs", "data-keep-key": "hygiene-certs" });
  const certsLine = el("span", "note", "");
  const certsSum = el("summary", "hy-certs-sum");
  certsSum.append(el("h2", "", "Certificates"), certsLine);
  const openCerts = () => {
    certs.open = true;
    certs.scrollIntoView({ block: "start" });
  };

  // headline numbers, each a count request with page_size 0 (the count alone)
  const tiles = el("div", "tiles slim");
  mount.append(tiles);
  const countOf = (path, qs) =>
    api("GET", `${base}/${path}?${query({ ...qs, page_size: 0 })}`).then((r) => r.count).catch(() => null);
  const paintTiles = async () => {
    const [tracked, expiring, crit, high, open] = await Promise.all([
      countOf("certificates", {}),
      countOf("certificates", { expiring_within: 30 }),
      countOf("hygiene", { severity: "critical" }),
      countOf("hygiene", { severity: "high" }),
      countOf("hygiene", {}),
    ]);
    tiles.textContent = "";
    // a phone has one tile for both certificate numbers (one 44px button instead of two), a screen with room keeps the two
    const narrow = typeof matchMedia === "function" && matchMedia("(max-width:639px)").matches;
    tiles.append(
      ...(narrow
        ? [tile(`Certificates tracked, ${expiring == null ? "-" : expiring} expiring in 30 days`, tracked, { hot: expiring ? "smoke" : "", onClick: openCerts })]
        : [tile("Certificates tracked", tracked, { onClick: openCerts }), tile("Expiring in 30 days", expiring, { hot: "smoke", onClick: openCerts })]),
      tile("Critical or high issues", crit == null ? null : crit + (high || 0), { hot: "fire" }),
      tile("Open issues", open, { hot: "ice" }),
    );
    certsLine.textContent = tracked == null ? "" : tracked === 0
      ? "None checked yet. They are checked after discovery, daily, or when you run the checks."
      : `${tracked} tracked, ${expiring || 0} expiring in 30 days. Soonest expiry first.`;
  };
  paintTiles();
  liveCustom.add({ alive: () => tiles.isConnected, run: paintTiles });

  const dayBadge = (d) => {
    if (d == null) return "-";
    const cls =
      d < 0 ? "critical" : d <= 7 ? "high" : d <= 30 ? "medium" : "success";
    return badge(d < 0 ? `expired ${-d}d ago` : `${d} days`, cls);
  };

  const root = el("div", "table-page");
  mount.append(root);
  root.append(el("h2", "visually-hidden", "TLS, email authentication and cleartext services"));
  const sev = picker(
    "Severity",
    [
      ["", "All"],
      ["critical", "Critical", "fire"],
      ["high", "High", "fire"],
      ["medium", "Medium", "smoke"],
      ["low", "Low", "ice"],
      ["info", "Info"],
    ],
    (key) => countOf("hygiene", { severity: key, check: kind.value, q: q.value }),
    () => list.reload(),
  );
  const kind = select(
    "Area",
    [
      ["", "All areas"],
      ["tls", "TLS and certificates"],
      ["cleartext", "Cleartext services"],
      ["spf", "SPF"],
      ["dkim", "DKIM"],
      ["dmarc", "DMARC"],
      ["caa", "CAA"],
      ["mx", "Mail exchangers"],
      ["mta_sts", "MTA-STS"],
      ["smtp_tlsrpt", "TLS reporting"],
      ["dane", "DANE"],
      ["dnssec", "DNSSEC"],
      ["bimi", "BIMI"],
      ["arc", "ARC"],
      ["adsp", "ADSP"],
      ["mailchannels", "MailChannels"],
    ],
    () => list.reload(),
  );
  const q = searchBox("Filter by host", () => list.reload());
  const countLine = el("span", "list-count note", "", { role: "status" });
  const tools = el("span", "meta-tools");
  if (!ALL) tools.append(run); // running the checks is per project
  const metaRow = el("div", "list-meta");
  metaRow.append(countLine, tools);
  const lh = listHead({ page: "hygiene", lead: [q], panelNodes: [sev.node, kind], meta: metaRow });
  let unscanned = false; // the project has no scan at all (asked for when the list is empty): the empty state says so
  root.append(lh.head);
  const list = createList({
    mount: root,
    path: `${base}/hygiene`,
    params: () => ({ severity: sev.value, check: kind.value, q: q.value }),
    prepare: async (items) => {
      unscanned = !items.length && (await neverScanned());
    },
    empty: () =>
      sev.value || kind.value || q.value.trim()
        ? { icon: "search", title: "No issue matches these filters" }
        : unscanned
        ? nothingScanned("Hygiene checks (certificates, TLS, email settings, cleartext services)")
        : {
            icon: "shield",
            tone: "calm",
            title: "No open hygiene issues",
            body: "Certificates, TLS settings, SPF, DKIM and DMARC look healthy, and no Telnet, FTP or other cleartext service was found.",
          },
    onLoaded: (data, reset, quiet) => {
      countLine.textContent = `${data.count} ${data.count === 1 ? "issue" : "issues"}`;
      lh.refresh();
      if (reset && !quiet) sev.refresh();
    },
    render: table(withProject([
      { label: "Severity", render: (f) => badge(f.severity, f.severity) },
      {
        label: "Issue",
        cls: "full",
        render: (f) => {
          const b = el("div", "row-card");
          b.append(el("span", "", f.title), el("span", "note", f.detail));
          return b;
        },
      },
      { label: "Host", render: (f) => hostLink(f.host, projectOf(f), f.host_label) },
      { label: "Since", render: (f) => shortDate(f.first_seen) },
    ], 3), (f) => f.severity),
  });
  list.start();

  // the certificates: one line until opened, the list is asked for when it is
  const certsBody = el("div", "hy-certs-body");
  certs.append(certsSum, certsBody);
  mount.append(certs);
  let certsStarted = false;
  const startCerts = () => {
    if (certsStarted || !certs.open) return;
    certsStarted = true;
    createList({
      mount: certsBody,
      path: `${base}/certificates`,
      empty:
        "No certificates checked yet. They are checked after discovery, daily, or when you run the checks.",
      render: table(withProject([
        { label: "Host", render: (c) => { const n = el("span"); n.append(hostLink(c.host, projectOf(c)), document.createTextNode(`:${c.port}`)); return n; } },
        {
          label: "Expires",
          cls: "cert-expiry",
          render: (c) => (c.not_after ? c.not_after.slice(0, 10) : "-"),
        },
        { label: "Left", render: (c) => dayBadge(c.days_left) },
        { label: "Issuer", render: (c) => c.issuer || "-" },
        { label: "Key", render: (c) => c.key || "-" },
        {
          label: "TLS",
          render: (c) =>
            c.legacy_tls ? badge("1.0/1.1 on", "medium") : c.protocol || "-",
        },
        // whether the service offers HTTP/2 (the ALPN protocol it chose; cveFeed.service_features)
        { label: "HTTP/2", render: (c) => (c.http2 ? (c.http2.offered ? "offered" : "not offered") : "-") },
      ]), (c) => (c.days_left == null ? "" : c.days_left < 0 ? "critical" : c.days_left <= 7 ? "high" : c.days_left <= 30 ? "medium" : "")),
    }).start();
  };
  certs.addEventListener("toggle", startCerts);
  if (location.hash === "#certs") openCerts();
};

// --- scan detail: overview + tabs over the scan's sub-resources ------------------
pages.changes = function changes(mount) {
  const tools = el("div", "tools");
  const since = select(
    "Since",
    [
      ["24h", "Last 24 hours"],
      ["7d", "Last 7 days"],
      ["30d", "Last 30 days"],
    ],
    () => {
      kinds.refresh();
      list.reload();
    },
  );
  // /changes/?since=<ISO time> arrives from "changes since you last looked" on the Overview: offer it as one more choice
  const sinceParam = new URLSearchParams(location.search).get("since") || "";
  if (Number.isFinite(Date.parse(sinceParam)) && !/^\d+[hdw]$/.test(sinceParam)) {
    since.prepend(Object.assign(el("option", "", "Since you last looked"), { value: sinceParam }));
    since.value = sinceParam;
  } else since.value = "7d";
  const host = searchBox("Filter by host", () => {
    kinds.refresh();
    list.reload();
  });
  tools.append(host, since);
  const count = async (key) =>
    (await api("GET", `${base}/changes?${query({ since: since.value, host: host.value, kind: key, page_size: 0 })}`)).count;
  const kinds = picker(
    "Kind",
    [
      ["", "All"],
      ["host_new", "New hosts", "smoke"],
      ["port_opened", "Ports opened", "smoke"],
      ["service_changed", "Version changes"],
      ["tech_added", "Technologies added"],
      ["cert_changed", "Certificates"],
      ["auth_changed", "Auth state"],
      ["sensitive_found", "Sensitive data", "smoke"],
      ["screenshot_changed", "Screenshots"],
      ["zombie_host", "Zombie hosts", "smoke"],
      ["zombie_route", "Zombie routes", "smoke"],
      ["route_retired", "Retired routes", "ice"],
      ["port_closed", "Ports closed", "ice"],
      ["host_retired", "Retired hosts", "ice"],
    ],
    count,
    () => list.reload(),
  );
  // the daily chart is closed under its own line (the changes come first on the screen) and opens on the same 7 days the list starts on
  const trend = el("details", "chart-slot changes-trend", null, { "data-keep-key": "changes-chart" });
  trend.hidden = true;
  const trendSum = el("summary", "", "Changes per day");
  trend.append(trendSum);
  mount.append(trend, tools, kinds.node);
  // counted by the server, exactly: the newest 200 changes are a page, and the chart's total is the sum of what it is given
  api("GET", `${base}/activity-days?${query({ days: 60, series: "changes", tz: displayZone() })}`)
    .then((r) => {
      if (!r.changes.total) return;
      trendSum.textContent = `Changes per day, chart (${r.changes.total} in the last 60 days)`;
      trend.append(areaChart({ title: "Changes per day", unit: "changes", ranges: [["7D", 7], ["30D", 30]], perDay: r.changes.days, compare: false, defaultRange: "7D" }));
      trend.hidden = false;
    })
    .catch(() => {});
  const list = createList({
    mount,
    path: `${base}/changes`,
    params: () => ({ since: since.value, host: host.value, kind: kinds.value }),
    empty: { icon: "pulse", title: "No changes in this period", body: "Changes appear when a scan finds something different from the last one." },
    onLoaded: (_, reset, quiet) => reset && !quiet && kinds.refresh(),
    render: table(withProject([
      { label: "When", render: (c) => whenCell(c.detected) },
      { label: "Kind", render: (c) => badge(CHANGE_LABEL[c.kind] || c.kind, changeClass(c)) },
      { label: "Host", cls: "mono change-host", render: (c) => Object.assign(hostLink(c.host, projectOf(c)), { title: c.host }) },
      { label: "Detail", render: (c) => changeCell(c, projectOf(c)) },
      {
        label: "Scan",
        render: (c) => (c.scan_id ? el("a", "", `#${c.scan_id}`, { href: scanHref(projectOf(c), c.scan_id) }) : "-"),
      },
    ], 3)),
  });
  list.start();
};

// The full AI activity log: this project's entries and the system-wide ones, newest first (the live card keeps the last 100).
const ACTIVITY_KIND = {
  feed: "Read feed",
  inventory: "Inventory",
  target: "Target",
  confirm: "Reasoning",
  write_check: "Writing",
  run_check: "Running",
  validate: "Validate",
  discovery: "Discover",
  scan: "Scan",
  hygiene: "Hygiene",
  changes: "Changes",
  remediation: "Remediation",
  saved_search: "Saved search",
};
const ACTIVITY_BADGE = { target: "fire", validate: "success", hygiene: "success" };

pages.activity = function activity(mount) {
  const tools = el("div", "tools");
  if (ALL) {
    const control = globalScanControl();
    if (control) mount.append(control);
  }
  const kinds = select("Kind", [["", "All kinds"], ...Object.entries(ACTIVITY_KIND)], () => list.reload());
  tools.append(kinds);
  mount.append(tools);
  const list = createList({
    mount,
    path: `${base}/activity`,
    params: () => ({ kind: kinds.value }),
    empty: { icon: "pulse", title: "No activity yet", body: "The engine reports here as it reads the feed, checks the inventory and runs scans." },
    render: table(withProject([
      { label: "When", render: (a) => whenCell(a.created) },
      { label: "Kind", render: (a) => badge(ACTIVITY_KIND[a.kind] || a.kind, ACTIVITY_BADGE[a.kind] || "") },
      {
        label: "Activity",
        render: (a) => {
          const box = linkify(el("span"), a.message, projectOf(a));
          if (a.repeat > 1) box.append(el("span", "a-repeat", ` ×${a.repeat}`));
          if (a.status === "failed") box.append(document.createTextNode(" "), badge("failed", "failed"));
          return box;
        },
      },
      {
        label: "Scan",
        // a system-wide entry names no project, so in the all-projects view its scan (if any) has no page to link to
        render: (a) => (a.scan_id ? (projectOf(a) ? el("a", "", `#${a.scan_id}`, { href: scanHref(projectOf(a), a.scan_id) }) : `#${a.scan_id}`) : "-"),
      },
    ], 2)),
  });
  list.start();
};

const INVENTORY_KIND = {
  azure_tenant: "Azure tenant",
  affiliate_domain: "Affiliate domain",
  storage_bucket: "Storage bucket",
  code_repository: "Code repository",
  email: "Email address",
  asn: "Network (ASN)",
};

// One line from an inventory item's detail: the names and domains of a tenant, a bucket's provider, a repository's type, an ASN's name and ranges.
function inventoryDetail(detail) {
  return Object.entries(detail || {})
    .filter(([, v]) => (Array.isArray(v) ? v.length : v))
    .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.slice(0, 5).join(", ") + (v.length > 5 ? ` and ${v.length - 5} more` : "") : v}`)
    .join("; ");
}

pages.scan = async function scanDetail(mount) {
  const scanBase = `${base}/scans/${root.dataset.scan}`;
  const tabs = el("div", "tools", null, { role: "tablist" });
  const panel = el("div");
  mount.append(tabs, panel);
  let refresh = null;
  let ticker = null; // live duration on a running scan's overview

  const tabDefs = {
    overview: { label: "Overview", open: overview },
    subdomains: {
      label: "Subdomains",
      open: (m) =>
        listTab(m, "subdomains", "Search subdomains", [
          { label: "Subdomain", render: (r) => hostLink(r.name) },
          { label: "HTTP", cls: "num", render: (r) => r.http_status || "-" },
          { label: "Title", render: (r) => r.title || "-" },
          { label: "IPs", render: (r) => (r.ips.length ? joinNodes(r.ips.map((ip) => ipAnchor(slug, ip))) : "-") },
          { label: "Tech", render: (r) => r.technologies.join(", ") || "-" },
        ], [["Export hosts", "subdomains"], ["Export URLs", "urls"]]),
    },
    endpoints: {
      label: "Endpoints",
      open: (m) =>
        listTab(m, "endpoints", "Search URLs", [
          { label: "URL", render: (r) => pageAnchor({ url: r.url }, r.url, "host-link") },
          { label: "HTTP", cls: "num", render: (r) => r.http_status || "-" },
          { label: "Title", render: (r) => r.title || "-" },
          { label: "Type", render: (r) => r.content_type || "-" },
          { label: "Patterns", render: (r) => r.patterns.join(", ") || "-" },
        ], [["Export endpoints", "endpoints"]]),
    },
    findings: { label: "Findings", open: findings },
    inventory: {
      // what discovery learned about the organization that is not a host: its tenant, affiliate domains, buckets, repositories, emails, ASNs
      label: "Inventory",
      open: (m) =>
        listTab(m, "inventory", "Search inventory", [
          { label: "Kind", render: (r) => INVENTORY_KIND[r.kind] || r.kind },
          { label: "Value", render: (r) => r.value },
          { label: "Detail", render: (r) => inventoryDetail(r.detail) || "-" },
          { label: "Found by", render: (r) => r.module || "-" },
          { label: "Last seen", render: (r) => shortDate(r.last_seen) },
        ]),
    },
    activity: {
      label: "Activity",
      open: (m) =>
        listTab(m, "activity", null, [
          { label: "Task", render: (r) => r.title },
          { label: "Status", render: (r) => badge(r.status, r.status) },
          { label: "Time", render: (r) => shortDate(r.time) },
          { label: "Error", render: (r) => r.error || "-" },
        ]),
    },
  };

  function listTab(m, resource, placeholder, columns, exports = []) {
    let q = null;
    if (placeholder) {
      const tools = el("div", "tools");
      q = searchBox(placeholder, () => list.reload());
      tools.append(q);
      exports.forEach(([label, kind]) =>
        tools.append(el("a", "btn ghost sm", label, { href: `/scan/export/${kind}/${root.dataset.scan}`, download: "" })),
      );
      m.append(tools);
    }
    const list = createList({
      mount: m,
      path: `${scanBase}/${resource}`,
      params: () => ({ q: q ? q.value : "" }),
      empty: `No ${resource} yet.`,
      render: table(columns),
    });
    list.start();
  }

  function findings(m) {
    const sev = picker(
      "Severity",
      [
        ["", "All"],
        ["critical", "Critical", "fire"],
        ["high", "High", "fire"],
        ["medium", "Medium", "smoke"],
        ["low", "Low", "ice"],
        ["info", "Info"],
      ],
      async (key) => (await api("GET", `${scanBase}/vulnerabilities?${query({ severity: key, page_size: 0 })}`)).count,
      () => list.reload(),
    );
    m.append(sev.node);
    const list = createList({
      mount: m,
      path: `${scanBase}/vulnerabilities`,
      params: () => ({ severity: sev.value }),
      empty: "No findings in this scan.",
      onLoaded: (_, reset, quiet) => reset && !quiet && sev.refresh(),
      render: table(
        [
          { label: "Severity", render: (v) => badge(v.severity, v.severity) },
          { label: "Finding", render: (v) => v.name },
          { label: "Host", render: (v) => hostLink(v.host, slug, v.host_label) },
          { label: "CVE", render: (v) => (v.cves.length ? joinNodes(v.cves.map((c) => cveLink(slug, c, v.cve_matches && v.cve_matches[c], v.host))) : "-") },
          { label: "URL", render: (v) => (v.url ? pageAnchor({ url: v.url }, v.url, "host-link") : "-") },
        ],
        (v) => v.severity,
      ),
    });
    list.start();
  }

  async function overview(m) {
    const draw = async () => {
      let s;
      let stages = [];
      try {
        s = await api("GET", scanBase);
        stages = (await api("GET", `${scanBase}/activity?page_size=50`)).results || [];
      } catch (err) {
        m.textContent = "";
        m.append(el("p", "msg err", err.message));
        return;
      }
      clearInterval(ticker);
      m.textContent = "";
      [["subdomains", s.subdomains], ["endpoints", s.endpoints], ["findings", s.vulnerabilities]].forEach(([name, n]) => {
        const b = tabs.querySelector(`[data-tab="${name}"]`);
        if (!b) return;
        b.textContent = `${tabDefs[name].label} `;
        b.append(el("b", "tabcount", String(n ?? 0)));
      });
      const live = s.status === -1 || s.status === 1;
      const head = el("div", "card scan-head");
      const top = el("div", "card-head");
      const title = el("h2");
      title.append(hostLink(s.target, slug));
      top.append(title, s.not_finished ? badge("not finished", "queued") : s.note ? badge(idleWord(s), "queued") : badge(SCAN_STATUS[s.status] || s.status, SCAN_STATUS[s.status]));
      const meta = el("div", "scan-meta");
      const fact = (label, value) => {
        const box = el("span", "fact");
        const v = el("b", "", value);
        box.append(el("small", "", label), v);
        return [box, v];
      };
      const [durBox, durValue] = fact("Duration", duration(s.started, s.finished));
      let pipe = null;
      const paintDur = () => {
        durValue.textContent = duration(s.started, s.finished);
        if (pipe) pipe.tick();
      };
      if (live) ticker = setInterval(paintDur, 1000);
      meta.append(fact("Started", shortDate(s.started))[0], durBox);
      if (s.finished) meta.append(fact("Finished", shortDate(s.finished))[0]);
      // report downloads: a PDF built by the server from this scan's results and the branding in Settings > Reports
      const pop = el("details", "pop", null, { "data-keep-key": "report-menu", "data-keep-popover": "" }); // an open menu holds a refresh back (static/cve/keep-state.js)
      pop.append(el("summary", "btn ghost sm", "Download report"));
      const menu = el("div", "pop-menu");
      [
        ["Full report", "report_type=full"],
        ["Reconnaissance only", "report_type=recon"],
        ["Vulnerabilities only", "report_type=vulnerability"],
        ["Vulnerabilities, without info findings", "report_type=vulnerability&ignore_info_vuln=1"],
      ].forEach(([label, qs]) =>
        menu.append(el("a", "", label, { href: `/scan/create_report/${s.id}?${qs}&report_template=modern`, target: "_blank", rel: "noopener" })),
      );
      pop.append(menu);
      top.insertBefore(pop, top.lastChild);
      head.append(top, meta);
      if (stages.length) {
        pipe = stagePipeline(stages, s);
        head.append(pipe.node);
      }
      if (s.error) head.append(el("p", s.not_finished === s.error ? "msg warn" : "msg err", s.error));
      if (s.note) head.append(el("p", "msg", `${s.note} No scanner looked at a host in this run. Rescan host on a host's page runs every check again.`));

      const tiles = el("div", "tiles");
      const go = (name) => () => open(name);
      const sc = s.severity_counts;
      tiles.append(
        tile("Subdomains", s.subdomains, { onClick: go("subdomains") }),
        tile("Endpoints", s.endpoints, { onClick: go("endpoints") }),
        tile("Findings, all severities", s.vulnerabilities, { onClick: go("findings") }),
        tile("Critical", sc.critical, { hot: "fire", onClick: go("findings") }),
        tile("High", sc.high, { hot: "fire", onClick: go("findings") }),
        tile("Medium", sc.medium, { hot: "smoke", onClick: go("findings") }),
      );
      m.append(head, tiles);
      if (s.vulnerabilities) {
        const bar = el("div", "sevbar", null, { role: "img", "aria-label": "Findings by severity" });
        ["critical", "high", "medium", "low", "info"].forEach((k) => {
          if (!sc[k]) return;
          const seg = el("i", k, null, { title: `${k}: ${sc[k]}` });
          seg.style.flexGrow = sc[k];
          bar.append(seg);
        });
        const card = el("div", "card");
        card.append(el("h2", "", "Findings by severity"), bar);
        card.querySelector("h2").style.marginBottom = "10px";
        const legend = el("ul", "sev-legend");
        ["critical", "high", "medium", "low", "info"].forEach((k) => {
          if (!sc[k]) return;
          const li = el("li");
          li.append(el("i", k), document.createTextNode(`${k} `), el("b", "", String(sc[k])));
          legend.append(li);
        });
        card.append(legend);
        m.append(card);
      }
      clearTimeout(refresh);
      // a hidden tab skips the round (the timer keeps its beat) and the page catches up when it is visible again
      const again = () => {
        if (!document.hidden) return draw();
        refresh = setTimeout(again, REFRESH_MS);
      };
      if (live) refresh = setTimeout(again, REFRESH_MS);
    };
    await draw();
  }

  function open(name) {
    clearTimeout(refresh);
    clearInterval(ticker);
    tabs
      .querySelectorAll("button")
      .forEach((b) =>
        b.setAttribute("aria-selected", String(b.dataset.tab === name)),
      );
    panel.textContent = "";
    tabDefs[name].open(panel);
  }
  Object.entries(tabDefs).forEach(([name, def]) => {
    const b = el("button", "btn ghost sm", def.label, {
      role: "tab",
      "data-tab": name,
      "aria-selected": "false",
    });
    b.type = "button";
    b.onclick = () => open(name);
    tabs.append(b);
  });
  open("overview");
};

// Third-party suppliers: host cards and the technology search (static/cve/suppliers.js)
pages.suppliers = (mount) => suppliersPage(mount, { slug, all: ALL, listHead });

// Exposed secrets: the secrets inventory, masked values only (static/cve/secrets.js); the API refuses a change the caller's role does not allow
pages.secrets = (mount) => secretsPage(mount, { slug, all: ALL, canWrite: !ALL, listHead });

// Situations: what needs a person, one host at a time, ranked (static/cve/situations.js)
pages.situations = (mount) => situationsPage(mount, { slug, all: ALL, listHead, createList, selectableRow, addTargets: addTargetsAction });

// Crypto readiness: broken, classical-only and post-quantum ready TLS and SSH services, with the CSV, JSON and CycloneDX CBOM exports (static/cve/crypto.js)
pages.crypto = (mount) => cryptoPage(mount, { slug, all: ALL });

pages[kind](root.querySelector("#view"));
