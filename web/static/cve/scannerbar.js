// Every page, every user: a quiet strip when work is waiting for a scanner. It is not the scanning pause (nothing is held and nothing has failed) and not the
// update bar: it is read from /cve/api/scanner, which derives it from the Sentinels' own heartbeats, so it disappears by itself when a scanner reconnects.
// The second sentence (a kind no scanner ever registered for) is sent to an App Admin only and is the louder of the two. It is drawn in the one status strip
// (statusstrip.js) with the admin alerts, and can be dismissed for the browser session.
import { fmtDay, fmtTime, tzMode, zoneLabel } from "/staticfiles/cve/prefs.js";
import { setNotices } from "/staticfiles/cve/statusstrip.js";

const EVERY_MS = 60000;

// The server words the retry time in UTC; the page shows it in the zone every other time on the page uses (prefs.js).
function coolingText(s) {
  const times = Object.values(s.cooling || {}).map((r) => Date.parse(r.retry_at)).filter((t) => !Number.isNaN(t));
  if (!times.length) return s.cooling_message;
  const local = `${fmtTime(new Date(Math.min(...times)).toISOString(), false)} (${zoneLabel()})`;
  return s.cooling_message.replace(/ at \d\d:\d\d UTC/, ` at ${local}`);
}

// "18:00" as "6:00 PM": American English times in the strip
function twelveHour(hm) {
  const m = /^(\d\d):(\d\d)$/.exec(hm || "");
  if (!m) return hm;
  const h = Number(m[1]);
  return `${h % 12 || 12}:${m[2]} ${h < 12 ? "AM" : "PM"}`;
}

// When AI work resumes, in the reader's terms: "at 6:00 PM your time", "on Dec 4 at 6:00 PM your time", or the UTC time when the page shows UTC
export function resumeText(iso) {
  const time = twelveHour(fmtTime(iso, false));
  if (!time) return "";
  const day = fmtDay(iso);
  const zone = tzMode() === "utc" ? "UTC" : "your time";
  return `${day === "Today" ? "at" : `on ${day} at`} ${time} ${zone}`;
}

// The server's budget line names the moment AI work starts again in UTC ("It starts again at 00:00 UTC on <date>." for the day, "paused until <date>
// (UTC)" for the month): that moment is said in the reader's own time instead, in the same sentence
export function budgetText(s) {
  const message = s.ai_budget_message || "";
  if (s.ai_budget_level !== "reached" || !s.ai_budget_resumes_at) return message;
  const when = resumeText(s.ai_budget_resumes_at);
  if (!when) return message;
  return message
    .replace(/It starts again at 00:00 UTC on \d{4}-\d\d-\d\d\./, `It starts again ${when}.`)
    .replace(/paused until \d{4}-\d\d-\d\d \(UTC\)/, `paused until ${when.replace(/^(at|on) /, "")}`);
}

function paint(s) {
  const lines = [];
  if (s && s.message) lines.push({ kind: "waiting", text: s.message, rank: 1 });
  if (s && s.cooling_message) lines.push({ kind: "cooling", text: coolingText(s), rank: 1 }); // the scanner is online; a kind failed repeatedly and is withheld until its retry time
  if (s && s.disabled_message) lines.push({ kind: "disabled", text: s.disabled_message, rank: 1 }); // turned off by a setting, not a scanner that is gone
  if (s && s.never_seen_message) lines.push({ kind: "never", text: s.never_seen_message, rank: 1, dismissible: true }); // an optional scanner: dismiss it for the session
  setNotices("scanner", lines);
  // the AI money budget (an App Admin's only): reached, AI work waits for the next UTC day or month; or 80 percent of it spent
  // a live fact about money: no Dismiss, it clears by itself (statusstrip.js says so on the row)
  const budget = s && s.ai_budget_message ? [{ kind: "aibudget", text: budgetText(s), rank: s.ai_budget_level === "reached" ? 0 : 1, live: true }] : [];
  setNotices("aibudget", budget);
}

async function tick() {
  if (!document.hidden) {
    try {
      const r = await fetch("/cve/api/scanner", { credentials: "same-origin", cache: "no-store" });
      if (r.ok) paint(await r.json());
    } catch (_) {
      /* down: sitewatch covers the page */
    }
  }
  setTimeout(tick, EVERY_MS);
}
tick();
