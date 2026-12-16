// One threat card of the Overview's "This week's threats" (data: cveFeed.overview threat groups). Every CVE is named by id, a link to its page,
// with its own plain title; every host is a link to its page with how sure the match is and a Mark fixed control; text from a scan or a feed is
// set with textContent only, never as markup.
import { el } from "/staticfiles/cve/ui.js";
import { threatHostsLine } from "/staticfiles/cve/reports-logic.js";
import { closeMatches } from "/staticfiles/cve/match-close.js";
import { hostStatusText, patchNote } from "/staticfiles/cve/match-close-logic.js";
import { readLink, seeHostsHref, seeHostsText } from "/staticfiles/cve/overview-logic.js";

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
// A threat card shows at most this many hosts inline; the rest fold behind "+N more hosts" and the card's "See the N hosts" button.
const HOSTS_SHOWN = 5;

// One card per threat, scannable in seconds: each CVE by id (a link to its page) with its own plain title, one sentence of what it is from
// cvENGINE's CVE data (never a feed's filler), the hosts it is open on (each a link to its page, how sure, and a Mark fixed control), the one
// honest line when only the patch level is unknown, then one primary button for the hosts and the briefing as a quiet link.
function hostRow(c, h) {
  const li = el("li", "ov-host");
  li.append(el("a", "host-link ov-host-name", h.host, { href: h.href, title: h.project ? `${h.host}, ${h.project}` : h.host }));
  li.append(el("span", `ov-host-status ${h.status === "confirmed" ? "hot" : ""}`.trim(), hostStatusText(h.status)));
  if (h.slug && (h.match_ids || []).length) {
    const b = el("button", "btn ghost xs ov-host-close", "Mark fixed", { type: "button", "aria-label": `Mark ${c.id} fixed on ${h.host}` });
    b.onclick = async () => {
      b.disabled = true;
      const done = await closeMatches(h.slug, h.match_ids, "fixed", { cveId: c.id, host: h.host });
      if (done) {
        li.classList.add("closed");
        b.replaceWith(el("span", "ov-host-done", "Marked fixed"));
      } else b.disabled = false;
    };
    li.append(b);
  }
  return li;
}
function cveBlock(c, first) {
  const box = el("div", "ov-cve");
  const head = el(first ? "h3" : "h4", "ov-cve-head");
  head.append(el("a", "ov-cve-id", c.id, { href: c.href || `/cve/cves/?id=${encodeURIComponent(c.id)}` }));
  if (c.title) head.append(el("span", "ov-cve-title", c.title));
  box.append(head);
  if (c.sentence) box.append(el("p", "ov-threat-text", c.sentence));
  const facts = el("div", "ov-badges");
  if (c.kev) facts.append(el("span", "ov-badge kev", "Known exploited"));
  if (c.exploit) facts.append(el("span", "ov-badge", "Public exploit"));
  if (c.remote_no_login) facts.append(el("span", "ov-badge", "Remote, no login"));
  if (c.cvss != null) facts.append(el("span", "ov-badge", `CVSS ${c.cvss}`));
  if (facts.childNodes.length) box.append(facts);
  if ((c.hosts || []).length) {
    const shown = c.hosts.slice(0, HOSTS_SHOWN);
    const list = el("ul", "ov-hosts", null, { "aria-label": `Hosts with ${c.id}` });
    shown.forEach((h) => list.append(hostRow(c, h)));
    box.append(list);
    // Fold the rest behind "+N more hosts": N counts everything past the rows shown, whether or not the server sent them.
    const more = Math.max(0, (c.host_total || 0) - shown.length);
    if (more > 0) box.append(el("p", "ov-note-line", `+${more} more host${more === 1 ? "" : "s"}`));
  }
  const note = patchNote(c);
  if (Array.isArray(note)) {
    const steps = el("ul", "ov-note-steps", null, { "aria-label": `What to do about ${c.id}` });
    note.forEach((line) => steps.append(el("li", "ov-note-line", line)));
    box.append(steps);
  } else if (note) box.append(el("p", "ov-note-line", note));
  return box;
}
export function threatCard(g, slug) {
  const art = el("article", "ov-threat");
  const main = el("div", "ov-threat-main");
  const cves = (g.cves || []).filter((c) => c && c.id);
  if (cves.length > 1) main.append(el("h3", "ov-threat-group", g.title));
  if (cves.length) cves.forEach((c, i) => main.append(cveBlock(c, i === 0 && cves.length === 1)));
  else {
    // a briefing that names no CVE we hold: its title, its own sentence when it has one, and the hosts that run what it names
    main.append(el("h3", "ov-threat-group", g.title));
    if (g.summary) main.append(el("p", "ov-threat-text", g.summary));
    const rows = g.host_rows || [];
    if (rows.length) {
      const shown = rows.slice(0, HOSTS_SHOWN);
      const list = el("ul", "ov-hosts", null, { "aria-label": "Hosts that run it" });
      shown.forEach((h) => {
        const li = el("li", "ov-host");
        li.append(el("a", "host-link ov-host-name", h.host, { href: h.href }), el("span", "ov-host-status", g.product ? `runs ${g.product}` : "runs it"));
        list.append(li);
      });
      main.append(list);
      const more = Math.max(0, (g.affected || g.matched || g.product_only || 0) - shown.length);
      if (more > 0) main.append(el("p", "ov-note-line", `+${more} more host${more === 1 ? "" : "s"}`));
    } else main.append(el("p", "ov-note-line", threatHostsLine({ host_total: g.affected || g.matched || g.product_only })));
  }
  if (g.fix) main.append(el("p", "ov-fix-line", `Fix: ${g.fix}`));
  const side = el("div", "ov-threat-side");
  const n = g.affected || g.matched || g.product_only || 0;
  side.append(el("p", "ov-threat-count", plural(n, "host", "hosts")));
  if (g.confirmed) side.append(el("p", "ov-threat-sub", `${g.confirmed} confirmed by a check`));
  const hosts = seeHostsHref(slug, g);
  if (hosts && n) side.append(el("a", "btn ov-threat-open", seeHostsText(n), { href: hosts }));
  const link = readLink(g);
  if (link && link.external) side.append(el("a", "ov-quiet-link", link.label, { href: link.href, rel: "noopener noreferrer", target: "_blank" }));
  art.append(main, side);
  return art;
}
