// The Overview's front: the status sentences, the four tiles, this week's threats, Fix first, What changed and the Health group's Post-quantum readiness row.
// One endpoint (GET /cve/api/overview, cveFeed/overview.py) holds all of it, shared for a minute by everyone who sees the same projects; this file draws its
// answer on the same cadence the page polls its counters, with the same pace and conditional GET (static/cve/poll.js), so an unchanged answer is a 304 and
// no redraw. Every string that came from a scan or a third-party feed is set with textContent, never as markup, and every link is checked by overview-logic.js.
// The AI activity box and the Live discovery card are dashboard.js's and are not touched here.
import { renderKeepingState } from "/staticfiles/cve/keep-state.js";
import { fmtDay, fmtTime } from "/staticfiles/cve/prefs.js";
import { createGet, createPace, every } from "/staticfiles/cve/poll.js";
import { threatHostsLine } from "/staticfiles/cve/reports-logic.js";
import { closeMatches } from "/staticfiles/cve/match-close.js";
import { hostStatusText, patchNote } from "/staticfiles/cve/match-close-logic.js";
import {
  allHostsText, changesHref, kpiHref, pillClass, pqCounts, pqDocsHref, pqMore, pqPageHref, pqWhere, readLink, rowHref, seeHostsHref, seeHostsText,
  sentinelText, sparkLabel, sparkPoints, toneClass,
} from "/staticfiles/cve/overview-logic.js";

const root = document.getElementById("ov");
if (root) {
  const slug = root.dataset.slug || "";
  const all = slug === "_all";
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text, attrs = {}) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, v));
    return n;
  };
  const svg = (tag, attrs = {}) => {
    const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, v));
    return n;
  };
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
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

  // --- status -------------------------------------------------------------------------
  function paintStatus(s, sentinels) {
    const pill = $("ov-pill");
    pill.className = `ov-pill ${pillClass(s.tone)}`;
    $("ov-pill-text").textContent = s.pill;
    $("status-h").textContent = s.headline;
    const sub = $("status-sub");
    sub.textContent = s.sub || "";
    sub.hidden = !s.sub;
    const line = sentinelText(sentinels);
    const box = $("ov-sentinels");
    box.hidden = !line;
    if (line) {
      $("ov-sentinels-text").textContent = line;
      box.classList.toggle("off", !(sentinels.live > 0));
    }
  }

  // --- tiles --------------------------------------------------------------------------
  function paintKpis(kpis) {
    const wrap = $("ov-kpis");
    kpis.forEach((k) => {
      const tile = wrap.querySelector(`[data-kpi="${k.key}"]`);
      if (!tile) return;
      const href = kpiHref(k.key, slug);
      if (href) tile.setAttribute("href", href);
      const value = tile.querySelector(".ov-kpi-value");
      value.textContent = k.value_text;
      if (k.unit && k.value != null) value.append(el("small", "", ` ${k.unit}`));
      const spark = tile.querySelector(".ov-spark");
      while (spark.firstChild) spark.removeChild(spark.firstChild);
      const pts = sparkPoints(k.series);
      if (k.series.length > 1 && pts) {
        spark.setAttribute("aria-label", sparkLabel(k.label, k.series));
        spark.append(svg("polyline", { points: pts, fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linejoin": "round", "stroke-linecap": "round" }));
        spark.hidden = false;
      } else {
        spark.hidden = true;
      }
      const delta = tile.querySelector(".ov-delta");
      delta.textContent = k.delta_text || "";
      delta.className = `ov-delta ${toneClass(k.tone)}`;
      tile.querySelector(".ov-foot").textContent = (k.foot ? ` ${k.foot}` : "");
      tile.title = k.as_of ? `As of ${k.as_of}` : "";
      tile.setAttribute("aria-busy", "false");
    });
  }

  // --- threats ------------------------------------------------------------------------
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
    if (c.kev) facts.append(el("span", "ov-badge kev", "CISA KEV"));
    if (c.exploit) facts.append(el("span", "ov-badge", "Public exploit"));
    if (c.remote_no_login) facts.append(el("span", "ov-badge", "Remote, no login"));
    if (c.cvss != null) facts.append(el("span", "ov-badge", `CVSS ${c.cvss}`));
    if (facts.childNodes.length) box.append(facts);
    if ((c.hosts || []).length) {
      const list = el("ul", "ov-hosts", null, { "aria-label": `Hosts with ${c.id}` });
      c.hosts.forEach((h) => list.append(hostRow(c, h)));
      box.append(list);
      const more = (c.host_total || 0) - c.hosts.length;
      if (more > 0) box.append(el("p", "ov-note-line", `And ${more} more host${more === 1 ? "" : "s"}.`));
    }
    const note = patchNote(c);
    if (note) box.append(el("p", "ov-note-line", note));
    return box;
  }
  function threatCard(g) {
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
        const list = el("ul", "ov-hosts", null, { "aria-label": "Hosts that run it" });
        rows.forEach((h) => {
          const li = el("li", "ov-host");
          li.append(el("a", "host-link ov-host-name", h.host, { href: h.href }), el("span", "ov-host-status", g.product ? `runs ${g.product}` : "runs it"));
          list.append(li);
        });
        main.append(list);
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
  function paintThreats(t) {
    $("threats-period").textContent = t.period ? `${t.period} · CISA KEV, new critical CVEs with an exploit${t.note && /Zero Wire/.test(t.note) ? ", Cloudflare Zero Wire" : ""}` : "";
    renderKeepingState($("threats-body"), () => {
      const blocks = [];
      const keyed = (node, key) => {
        node.setAttribute("data-keep-key", key);
        blocks.push(node);
      };
      if (t.failed) {
        keyed(el("p", "ov-empty", "This week's threats could not be read just now. They will be tried again."), "failed");
        return blocks;
      }
      t.groups.forEach((g, i) => keyed(threatCard(g), `threat-${g.key || i}`));
      // nothing new affects a host here: one sentence, never a list of what does not
      if (!t.groups.length) keyed(el("p", "ov-empty", t.empty || "Nothing new this week affects your hosts."), "empty");
      if (t.note && t.groups.length) keyed(el("p", "ov-note", t.note), "note");
      return blocks;
    });
  }

  // --- fix first ----------------------------------------------------------------------
  const CHIP = { proven: "proven", likely: "likely", confirmed: "confirmed", hygiene: "hygiene", exposure: "exposure", minor: "minor" };
  // One line of Fix first, on one grid so every line lines up: the number, the host (a link to the finding), the tier, one sentence that names the
  // finding, and one action of the same shape on every line. Both links open the exact finding the line asks about, never the host page.
  function fixRow(r) {
    const li = el("li", "ov-fix-row");
    li.append(el("span", "ov-rank", String(r.rank), { "aria-hidden": "true" }));
    const href = rowHref(r.link);
    const main = el("div", "ov-fix-main");
    const head = el("div", "ov-fix-head");
    const hostAttrs = { title: (r.hosts && r.hosts.length ? r.hosts : [r.title]).join(", ") };  // the whole name, should a phone cut it
    head.append(href ? el("a", "ov-fix-host", r.title, { href, ...hostAttrs }) : el("span", "ov-fix-host", r.title, hostAttrs));
    if (all && r.project_name) head.append(el("span", "ov-fix-tag", r.project_name));
    if (r.internal) head.append(el("span", "ov-fix-tag", "internal"));
    // a folded line names its other hosts on a quiet line of their own, each a link to that host's copy of the finding
    const others = (r.others || []).filter((o) => o && o.host);
    if (others.length) {
      const also = el("span", "ov-fix-others");
      also.append("Also ");
      others.forEach((o, i) => {
        const to = rowHref(o.link);
        also.append(to ? el("a", "ov-fix-other", o.host, { href: to }) : el("span", "", o.host));
        if (i < others.length - 2) also.append(", ");
        else if (i === others.length - 2) also.append(" and ");
      });
      head.append(also);
    } else if (r.also) head.append(el("span", "ov-fix-also", r.also, hostAttrs));
    const line = el("p", "ov-fix-reason", null, r.reason_full && r.reason_full !== r.reason ? { title: r.reason_full } : {});
    // a CVE id never breaks at its hyphens
    String(r.reason || "").split(/(CVE-\d{4}-\d+)/).forEach((part, i) => part && line.append(i % 2 ? el("span", "ov-nowrap", part) : part));
    if (r.more) line.append(" ", el("span", "ov-fix-more", `${r.more} more on this host`));
    main.append(head, line);
    // the tier and the action stack in one column that starts on the host line, so every row's badge and button sit at the same height
    const side = el("div", "ov-fix-side");
    side.append(el("span", `ov-chip ${CHIP[r.chip_kind || r.lead] || ""}`, r.chip));
    // the first line's action is the one filled button of the card: the most important thing first
    const cls = r.rank === 1 ? "ov-fix-action primary" : "ov-fix-action";
    side.append(href ? el("a", cls, r.action, { href }) : el("span", cls, r.action));
    li.append(main, side);
    return li;
  }
  function paintFix(f) {
    const list = $("fix-list");
    const link = $("fix-all");
    $("fix-empty").hidden = true;
    link.hidden = !f.total;
    if (f.total) {
      link.textContent = allHostsText(f.total);
    }
    renderKeepingState(list, () => f.rows.map((r, i) => {
      const li = fixRow(r);
      li.setAttribute("data-keep-key", `fix-${i}`);
      return li;
    }));
    list.hidden = !f.rows.length;
    if (!f.rows.length) {
      const empty = $("fix-empty");
      empty.hidden = false;
      empty.textContent = f.state === "unscanned" ? "Nothing has been scanned yet, so there is nothing to fix. Add a target to start a first look." : "Nothing needs fixing right now.";
    }
  }

  // --- what changed -------------------------------------------------------------------
  function paintChanged(c) {
    const list = $("changed-list");
    renderKeepingState(list, () => c.lines.map((l) => {
      const li = el("li", "ov-changed-row");
      li.append(el("span", `ov-changed-n ${toneClass(l.tone)}`, l.value));
      const t = el("span", "ov-changed-text");
      t.append(el("strong", "", l.title), document.createElement("br"), l.detail);
      li.append(t);
      li.setAttribute("data-keep-key", l.key);
      return li;
    }));
    const href = changesHref(slug, c.since);
    const link = $("changed-all");
    if (href) link.setAttribute("href", href);
  }

  // --- post-quantum readiness (Health group) -------------------------------------------
  // The internet-facing TLS terminators by key exchange state: the count line adds up to the total, then the hosts of each state (broken today first,
  // then classical only, the migration work), why it matters and where to read more. A planning item: nothing here is counted anywhere else.
  function pqRow(r) {
    const li = el("li", "ov-pq-row");
    const href = rowHref(r.href);
    li.append(href ? el("a", "ov-pq-host mono", r.host, { href, title: r.host }) : el("span", "ov-pq-host mono", r.host, { title: r.host }));
    li.append(el("span", "ov-pq-where", pqWhere(r)));
    li.append(el("span", "ov-pq-what", r.measured || ""));
    const when = r.measured_at ? fmtDay(r.measured_at) : "";
    li.append(when ? el("time", "ov-pq-when", `Measured ${when}`, { datetime: r.measured_at }) : el("span", "ov-pq-when", ""));
    return li;
  }
  function paintPq(p) {
    const box = $("pq-body");
    if (!box) return;
    renderKeepingState(box, () => {
      const blocks = [];
      const keyed = (node, key) => {
        node.setAttribute("data-keep-key", key);
        blocks.push(node);
      };
      if (!p) {
        keyed(el("p", "ov-empty", "Post-quantum readiness could not be read just now. It will be tried again."), "pq-failed");
        return blocks;
      }
      const c = pqCounts(p);
      if (p.sentence) keyed(el("p", "ov-pq-sentence", p.sentence), "pq-sentence");
      if (c.total) {
        const ul = el("ul", "ov-pq-counts", null, { "aria-label": "Terminators by state" });
        c.rows.forEach((r) => {
          const li = el("li", `ov-pq-count pq-${r.state.replace("_", "-")}`, null, { title: (p.help || {})[r.state] || "" });
          li.append(el("b", "", r.n.toLocaleString("en-US")), el("span", "", r.label));
          ul.append(li);
        });
        keyed(ul, "pq-counts");
      }
      if (p.empty) keyed(el("p", "ov-empty", p.empty), "pq-empty");
      if (p.note) keyed(el("p", "ov-note", p.note), "pq-note");
      (p.groups || []).forEach((g) => {
        const sec = el("section", `ov-pq-group pq-${String(g.state).replace("_", "-")}`, null, { "aria-label": g.label });
        const head = el("h3", "ov-pq-head", null, { title: g.help || "" });
        head.append(el("span", "", g.label), el("span", "ov-pq-n", String(g.n)));
        sec.append(head);
        if (g.help) sec.append(el("p", "ov-pq-help", g.help));
        const ul = el("ul", "ov-pq-list");
        (g.rows || []).forEach((r) => ul.append(pqRow(r)));
        sec.append(ul);
        const more = pqPageHref(g.more_href);
        if (g.more) sec.append(more ? el("a", "ov-link ov-pq-more", pqMore(g.more), { href: more }) : el("p", "ov-note", pqMore(g.more)));
        keyed(sec, `pq-${g.state}`);
      });
      if (p.why) keyed(el("p", "ov-pq-why", p.why), "pq-why");
      const links = el("p", "ov-pq-links");
      const page = pqPageHref(p.page_href);
      if (page) links.append(el("a", "ov-link", "Open Crypto readiness", { href: page }));
      const docs = pqDocsHref(p.docs_url);
      if (docs) links.append(el("a", "ov-link", "How it is measured", { href: docs, rel: "noopener noreferrer", target: "_blank" }));
      if (page || docs) keyed(links, "pq-links");
      return blocks;
    });
  }

  // --- the poll -----------------------------------------------------------------------
  let drawn = false;
  async function poll() {
    try {
      const s = await get(`/cve/api/overview${slug ? `?project=${encodeURIComponent(slug)}` : ""}`);
      $("ov-updated").textContent = `Updated ${fmtTime(new Date().toISOString(), false)}`; // a 304 is a look that found the same: it is as fresh
      if (s === null) return;
      root.setAttribute("aria-busy", "false");
      paintStatus(s.status, s.sentinels);
      paintKpis(s.kpis);
      paintThreats(s.threats);
      paintFix(s.fix_first);
      paintChanged(s.what_changed);
      paintPq(s.pq_readiness);
      drawn = true;
    } catch (_) {
      if (!drawn) $("status-h").textContent = "The overview could not be read just now.";
    }
  }
  every(poll, 6000, { pace });
}
