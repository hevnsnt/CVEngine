// SOC mode's side panel takes turns: Scanning now for five minutes, then the Top 10 to fix for five minutes, and so on while SOC mode is on.
// The panel fades out, its content changes while it cannot be seen (so its new size never jumps on screen), and it fades back in. With
// prefers-reduced-motion the change is at once, with no fade. The Top 10 is read from GET /cve/api/soc-top (cveFeed.soc_top: the first ten
// Needs you findings of the projects in view, the order the weekly email and the Overview use) once each time it comes up.
//
// DOM is built with textContent only. Every host name and address is a link to the host's page, and every CVE id a link to its matches
// (static/cve/links.js). tests/test_soc_top10.mjs drives the rotation with fake timers.
import { cveAnchor, hostAnchor } from "/staticfiles/cve/links.js";

export const PANEL_MS = 5 * 60 * 1000; // how long each panel stays up
export const FADE_MS = 400; // the fade out (and in) of the panel; the CSS transition has the same length
export const PANELS = ["scans", "top"];
export const TITLES = { scans: "Scanning now", top: "Top 10 to fix" };

const motionReduced = () => Boolean(globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches);

/** "4:05": minutes and seconds left, from milliseconds. */
export function clockText(ms) {
  const s = Math.max(0, Math.ceil(ms / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/**
 * The turn taking of ``feed`` (the aside holding both panels). ``feed.dataset.panel`` names the panel shown; while it fades the aside carries the
 * class ``soc-fading``. ``onShow(panel)`` runs as a panel comes up (before it fades in), so the Top 10 can ask for its list. ``reduced()``
 * says whether to skip the fade. Returns ``{start, stop, next, shown, remaining}``; ``start`` always begins on Scanning now.
 */
export function rotation(feed, { period = PANEL_MS, fade = FADE_MS, reduced = motionReduced, onShow = () => {}, now = () => Date.now(), timers = globalThis } = {}) {
  let turn = 0, fadeTimer = 0, since = now(), running = false;
  const show = (panel) => {
    feed.classList.remove("soc-fading");
    feed.dataset.panel = panel;
    feed.setAttribute("aria-label", TITLES[panel]);
    onShow(panel);
  };
  const next = () => {
    const panel = feed.dataset.panel === "top" ? "scans" : "top";
    since = now();
    timers.clearTimeout(fadeTimer);
    if (reduced()) {
      show(panel);
      return;
    }
    feed.classList.add("soc-fading");
    fadeTimer = timers.setTimeout(() => show(panel), fade);
  };
  return {
    start() {
      this.stop();
      running = true;
      since = now();
      show("scans");
      const step = () => {
        next();
        turn = timers.setTimeout(step, period); // each turn is armed from the last one, so a slow tab never fires two at once
      };
      turn = timers.setTimeout(step, period);
    },
    stop() {
      running = false;
      timers.clearTimeout(turn);
      timers.clearTimeout(fadeTimer);
      feed.classList.remove("soc-fading");
      feed.dataset.panel = "scans";
      feed.setAttribute("aria-label", TITLES.scans);
    },
    next,
    shown: () => feed.dataset.panel || "scans",
    remaining: () => (running ? Math.max(0, period - (now() - since)) : period),
  };
}

const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};

/** One row of the Top 10, two lines: the CVE (or the finding) and what it is about, with its heat; then the host and its address, its project, and
 * how sure cvENGINE is. */
export function topRow(item, scopeSlug) {
  const li = el("li", "soc-top-row");
  li.append(el("span", "soc-rank", String(item.rank)));
  const main = el("div", "soc-top-main");
  const head = el("div", "soc-top-head");
  const subject = el("span", "soc-top-subject");
  if (item.kind === "match" && item.cve) {
    subject.append(cveAnchor(item.project, item.cve, item.id));
    const about = [item.what, item.more ? `and ${item.more} more CVE${item.more === 1 ? "" : "s"}` : ""].filter(Boolean).join(", ");
    if (about) subject.append(el("span", "soc-top-what", about));
  } else {
    const a = el("a", "soc-finding", item.what);
    a.setAttribute("href", item.link);
    subject.append(a);
  }
  head.append(subject);
  if (item.heat === "fire" || item.heat === "smoke") head.append(el("span", `badge ${item.heat}`, item.heat));
  main.append(head);
  const where = el("div", "soc-top-where");
  where.append(hostAnchor(item.project, item.host, item.address ? `${item.host} (${item.address})` : item.host));
  if (scopeSlug === "_all" && item.project_name) where.append(el("span", "soc-project", item.project_name));
  const sure = el("span", `soc-sure ${item.sure === "Confirmed" ? "is-confirmed" : "is-likely"}`, item.kev ? `${item.sure}, known exploited` : item.sure);
  sure.title = item.sure === "Confirmed" ? "A check reproduced it, or cvENGINE observed it directly" : "The version matches or a scanner saw a sign; nothing has reproduced it yet";
  where.append(sure);
  main.append(where);
  li.append(main);
  return li;
}

/** Draws the Top 10 into ``list`` and the count into ``count``: the rows, or one calm sentence when nothing needs a fix (or nothing was read yet). */
export function renderTop(list, count, data, scopeSlug) {
  const items = (data && data.items) || [];
  const rows = items.length ? items.map((item) => topRow(item, scopeSlug))
    : [el("li", "soc-idle", data ? "Nothing in these projects needs a fix right now." : "Reading the findings to fix.")];
  list.replaceChildren(...rows);
  count.textContent = items.length && data.total > items.length ? `${items.length} of ${data.total}` : "";
}
