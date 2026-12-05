// Crypto readiness: which TLS terminators and SSH servers use cryptography that is broken today, which use only classical key exchange, and
// which already negotiate a post-quantum hybrid key exchange. The server decides everything (cveFeed.crypto_readiness, the REST route
// projects/{slug}/crypto-readiness); this page draws its answer with textContent only and offers the CSV, JSON and CycloneDX CBOM exports.
import { api, badge, el, selectOf, table, toast, whatIs } from "/staticfiles/cve/ui.js";
import { fmtDateTime } from "/staticfiles/cve/prefs.js";
import { saveDownload } from "/staticfiles/cve/host-export.js";
import * as L from "/staticfiles/cve/crypto-logic.js";

function stateBadge(state) {
  const b = badge(L.STATE_LABEL[state] || state, L.STATE_BADGE[state] || "info");
  b.title = L.STATE_HELP[state] || "";
  return b;
}

function exportButtons(slug, filters) {
  const box = el("span", "head-action crypto-exports");
  L.FORMATS.forEach(([format, label]) => {
    const b = el("button", "btn sm ghost", `Export ${label}`, { type: "button" });
    b.onclick = async () => {
      b.disabled = true;
      try {
        toast(L.doneMessage(await saveDownload(L.exportUrl(slug, format, filters()), L.fallbackName(format), L.countsFrom)));
      } catch (err) {
        toast(err.message, true);
      } finally {
        b.disabled = false;
      }
    };
    box.append(b);
  });
  return box;
}

export async function cryptoPage(mount, { slug, all }) {
  const root = el("div", "table-page crypto-page");
  mount.append(root);
  const stateSel = selectOf([["", "Every state"], ...L.STATES.map((s) => [s, L.STATE_LABEL[s]])], new URLSearchParams(location.search).get("state") || "", "State");
  const serviceSel = selectOf(L.SERVICES, "", "Service");
  const q = el("input", "", null, { type: "search", placeholder: "Name or address", "aria-label": "Name or address" });
  const filters = () => ({ state: stateSel.value, service: serviceSel.value, q: q.value.trim() });
  const bar = el("div", "list-bar");
  bar.append(q, stateSel, serviceSel);
  const tiles = el("div", "crypto-tiles");
  const count = el("p", "list-count note", "", { role: "status" });
  const list = el("div");
  const dates = el("div", "crypto-dates");
  const sigs = el("div", "crypto-signatures");
  const help = whatIs(
    "Every TLS terminator and SSH server the TLS audit and the SSH inspection read, one row per terminator however many names it serves. " +
      "Broken today is real risk now. Classical only is a planning item: one low finding per terminator, never in Fix first, Situations or Needs you now. " +
      "Not measured means a Sentinel too old to tell, never classical.",
  );
  root.append(help, tiles, bar, count, list, dates, sigs);
  const pageHead = document.querySelector(".page-head");
  if (pageHead) {
    pageHead.querySelectorAll(".head-action").forEach((n) => n.remove());
    pageHead.append(exportButtons(slug, filters));
  }

  function drawTiles(d) {
    tiles.replaceChildren();
    L.STATES.forEach((s) => {
      const b = el("button", "btn ghost sm crypto-tile", null, { type: "button", "aria-pressed": String(stateSel.value === s), title: L.STATE_HELP[s] });
      b.append(stateBadge(s), ` ${Number(d.counts[s] || 0).toLocaleString()} `, el("small", "note", L.tileFoot(d.counts[s], d.names[s])));
      b.onclick = () => {
        stateSel.value = stateSel.value === s ? "" : s;
        load();
      };
      tiles.append(b);
    });
  }

  function drawRows(rows) {
    const cols = [
      { label: "Service", cls: "mono", render: (r) => r.label },
      { label: "State", render: (r) => stateBadge(r.state) },
      { label: "Key exchange", render: (r) => L.serviceText(r) },
      { label: "Why", render: (r) => L.whyText(r) },
      { label: "Names", cls: "clip", render: (r) => L.namesText(r) },
      {
        label: "Finding",
        render: (r) => {
          const href = L.safeLink(r.finding_link) || L.safeLink((r.broken_links || [])[0]);
          return href ? el("a", "", "Open the finding", { href }) : "";
        },
      },
      ...(all ? [{ label: "Project", render: (r) => r.project }] : []),
      { label: "Read", render: (r) => (r.observed_at ? fmtDateTime(r.observed_at) : "") },
    ];
    list.replaceChildren(rows.length ? table(cols, rows) : el("p", "empty", "Nothing matches these filters."));
  }

  function drawNotes(d) {
    const ul = el("ul", "note");
    (d.dates || []).forEach((x) => ul.append(el("li", "", L.dateText(x))));
    dates.replaceChildren(el("h3", "", "The dates"), ul);
    const s = d.signatures || {};
    sigs.replaceChildren(
      el("h3", "", "Certificates and host keys"),
      el("p", "note", `TLS certificate keys: ${L.familyLine(s.tls_certificates)}. SSH host keys: ${L.familyLine(s.ssh_host_keys)}.`),
      el("p", "note", s.note || ""),
    );
  }

  async function load() {
    const p = new URLSearchParams({ page_size: "500" });
    Object.entries(filters()).forEach(([k, v]) => {
      if (v) p.set(k, v);
    });
    try {
      const d = await api("GET", `${L.apiPath(slug)}?${p}`);
      drawTiles(d);
      count.textContent = `${L.countLine(d.count, d.services)} ${d.sentence || ""}`.trim();
      drawRows(d.rows || []);
      drawNotes(d);
    } catch (err) {
      count.textContent = `Could not read crypto readiness: ${err.message}`;
    }
  }
  stateSel.onchange = load;
  serviceSel.onchange = load;
  let typing = null;
  q.oninput = () => {
    clearTimeout(typing);
    typing = setTimeout(load, 300);
  };
  await load();
}
