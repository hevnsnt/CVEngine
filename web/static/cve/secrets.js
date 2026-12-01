// Exposed secrets: the project's secrets inventory (docs/SECRETS-PLAN.md section 11). One row per secret, however many hosts and URLs served it.
// The list shows the mask (AIza…x7Qz), the kind and where it was seen; the full value is in the secret's panel, with a Copy button. DOM is built
// with textContent only.
import { api, badge, disclosure, el, selectOf, shortDate, table, whatIs } from "/staticfiles/cve/ui.js";
import { openSecret } from "/staticfiles/cve/secret-panel.js";
import { pageAnchor, pageUrl } from "/staticfiles/cve/links.js";
import { STATUS_WORDS } from "/staticfiles/cve/secret-detail-logic.js";
import { groupByPlace, PLACE_WORDS } from "/staticfiles/cve/sources-logic.js";
import { secretsExportButton } from "/staticfiles/cve/secrets-export.js";

const SEV_BADGE = { critical: "critical", high: "high", medium: "medium", low: "low", info: "info" };
const CLASS_WORDS = { P: "Browser key", S: "Server secret", I: "Identifier" };
// The search is the head's line; the two selects sit in the Filters panel (app.js listHead), so the rows start under one short head.
function filterBar(onChange) {
  const status = selectOf([["open", "Open"], ["quiet", "Closed (false positives, public, accepted, revoked)"], ["all", "All"], ["live", "Active (validated)"]], "open", "Show secrets that are");
  const klass = selectOf([["", "Every class"], ["S", "Server secrets"], ["P", "Browser keys"], ["I", "Identifiers"]], "", "Class");
  const q = el("input", "", null, { type: "search", placeholder: "Provider, kind, host or mask", "aria-label": "Filter secrets" });
  [status, klass].forEach((s) => (s.onchange = onChange));
  q.oninput = () => {
    clearTimeout(q.timer);
    q.timer = setTimeout(onChange, 250);
  };
  return { q, panel: [status, klass], params: () => ({ status: status.value, class: klass.value, q: q.value.trim() }) };
}

function validationPanel(state) {
  const v = state.validation;
  const box = el("div", "card secrets-validation");
  box.append(el("h3", "", "Secret checks"));
  box.append(el("p", "note", v.enabled
    ? "On for every project. Each credential a scan finds is checked with the service that issued it (read-only, one request a second, every check logged). An active one with broad access is Fire and emailed; other active ones are high; a restricted or unusable one (revoked, expired, limited to your own site or app, a publishable key) is closed as a false positive and kept in the closed list."
    : v.blocked_reason || "Off for this project."));
  return box;
}

// Where a secret is served, as a link to that page on the scanned host (the line number stays text beside it).
function foundAt(where) {
  if (!where) return "not served now";
  const line = where.line != null ? ` (line ${where.line})` : "";
  if (!pageUrl({ url: where.url })) return `${where.url}${line}`;
  const box = el("span");
  box.append(pageAnchor({ url: where.url }, where.url, "host-link"), line);
  return box;
}

export async function secretsPage(mount, { slug, all, canWrite, listHead }) {
  const root = el("div", "table-page");
  mount.append(root);
  const bar = filterBar(() => load());
  const summary = el("span", "list-count note", "", { role: "status" });
  const tools = el("span", "meta-tools");
  const metaRow = el("div", "list-meta");
  metaRow.append(summary, tools);
  // the intro and the validation switch open over the rows from the count line; they no longer sit above the table
  const top = el("div", "secrets-top");
  tools.append(whatIs("API keys, tokens and private keys the project's pages and scripts serve, one row per secret however many places serve it. The list shows the format prefix and the last four characters; open a secret to see and copy its full value. Each credential is checked with its provider: active with broad access is Fire, other active is high, and a restricted or unusable one is closed as a false positive."));
  const lh = listHead({ page: "secrets", lead: [bar.q], panelNodes: bar.panel, meta: metaRow });
  const list = el("div");
  root.append(lh.head, list);
  // "Export secrets" sits in the page head, as "Export all hosts" does on the Hosts page: a SARIF or JSON file the server makes, with the list's filters
  const pageHead = document.querySelector(".page-head");
  if (pageHead) {
    pageHead.querySelectorAll(".head-action").forEach((n) => n.remove());
    pageHead.append(secretsExportButton({ slug, all, filters: () => bar.params() }));
  }

  async function settings() {
    if (all) return;
    try {
      const state = await api("GET", `/api/v1/projects/${encodeURIComponent(slug)}/secrets/settings`);
      if (!top.isConnected) tools.prepend(top);
      top.replaceChildren(disclosure(`Checks: ${state.validation.enabled ? "on" : "off"}`, validationPanel(state)));
    } catch (_) {
      /* the switch is a convenience on this page */
    }
  }

  async function load() {
    const p = bar.params();
    const qs = new URLSearchParams({ page_size: "200", status: p.status });
    const source = new URLSearchParams(location.search).get("source"); // ?source=ID from the Code and storage tab: the secrets of one source
    if (source && /^\d+$/.test(source)) qs.set("source", source);
    if (p.class) qs.set("class", p.class);
    if (p.q) qs.set("q", p.q);
    try {
      const data = await api("GET", `/api/v1/projects/${encodeURIComponent(slug)}/secrets?${qs}`);
      list.textContent = "";
      summary.textContent = `${data.count} secret${data.count === 1 ? "" : "s"}${data.count > data.results.length ? `, the worst ${data.results.length} shown` : ""}.`;
      if (!data.results.length) {
        list.append(el("p", "note", p.status === "open" ? "No open secrets. The secrets scan reads the web hosts' pages and scripts once a week." : "Nothing matches."));
        return;
      }
      // grouped by place: each host, repository, image or bucket a secret is in, hosts first; a secret in two places is under both. The place
      // is named on its first row only, so the groups cost no extra lines on the first screen.
      const rows = [];
      groupByPlace(data.results).forEach((g) => g.rows.forEach((s, i) => rows.push({ ...s, _place: i === 0 ? g : null })));
      const cols = [
        { label: "Place", cls: "clip", render: (s) => (s._place ? `${PLACE_WORDS[s._place.type] || s._place.type}: ${s._place.name}` : "") },
        { label: "Severity", render: (s) => badge(s.severity, SEV_BADGE[s.severity] || "info") },
        { label: "Provider", render: (s) => s.provider || "(none)" },
        { label: "Kind", cls: "clip", render: (s) => `${s.kind}${s.catalogued ? "" : " (uncatalogued)"}` },
        { label: "Secret", render: (s) => el("code", "", s.masked) },
        { label: "Found at", cls: "clip", render: (s) => foundAt(s.where) },
        { label: "Class", render: (s) => CLASS_WORDS[s.class] || s.class },
        { label: "Status", render: (s) => STATUS_WORDS[s.status] || s.status },
        // one line, so a row stays one line tall and five fit the first screen; the cell's tooltip and the secret's panel say it in full
        { label: "Verdict", cls: "clip", render: (s) => s.verdict || "" },
        { label: "Hosts", render: (s) => String(s.hosts) },
        { label: "Places", render: (s) => String(s.occurrences) },
        { label: "Last seen", render: (s) => shortDate(s.last_seen) },
      ];
      if (all) cols.unshift({ label: "Project", render: (s) => s.project_name || s.project });
      cols.push({
        label: "",
        render: (s) => {
          const b = el("button", "btn ghost sm", "Open", { type: "button", "aria-label": `Open the secret ${s.masked}` });
          b.onclick = () => openSecret(s.project || slug, s.id, { refresh: load });
          return b;
        },
      });
      list.append(table(cols, rows));
    } catch (err) {
      list.textContent = "";
      list.append(el("p", "msg err", `Could not load secrets: ${err.message}`));
    }
  }
  settings();
  load();
  // /secrets/?open=ID (a link from a host's score line) opens that secret
  const wanted = new URLSearchParams(location.search).get("open");
  if (wanted && /^\d+$/.test(wanted)) openSecret(slug, Number(wanted), { refresh: load });
}
