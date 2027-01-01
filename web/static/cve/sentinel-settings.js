// A Sentinel's settings, version, updates and capability policy on the Sentinels page. GET /api/v1/agents/{id} reports `settings` with value, source,
// at and by, and `kinds`: per task kind whether the Sentinel declares it, whether cvENGINE offers it work of that kind, its policy (allow, deny, prefer),
// who decided that, and its per-kind cap. The settings panel edits that policy (PATCH {settings: {kinds: {kind: {mode, max_concurrent}|null}}}); the chips
// of a card show it (allowed, denied with who or what decided, withheld after repeated failures with the retry time). Network also reports its server grant and machine setting, with value showing the usable location. PATCH the same
// address with {settings: {...}} (network null restores its provisioned grant; other null values clear the dashboard setting)
// or {update: "now"}. A server or Sentinel too old to
// report them simply leaves the keys out, and then nothing here is drawn. Everything the machine reports is set with textContent.
import {
  api,
  ask,
  badge,
  button,
  dialog,
  el,
  field,
  text,
  toast,
} from "/staticfiles/cve/ui.js";
import { machineText, sentinelTuningText } from "/staticfiles/cve/config-maxxing-logic.js";

export const SENTINEL_KINDS = [
  "nmap",
  "naabu",
  "nuclei_light",
  "nuclei_targeted",
  "nuclei_deep",
  "testssl",
  "nmap_udp",
  "wpscan",
  "openvas",
  "discover",
  "bbot_discovery",
  "waf",
  "http_probe",
  "dns_resolve",
  "nmap_full",
  "nmap_verify",
  "node2shell",
  "rdp_shot",
  "db_probe",
  "path_probe",
  "nuclei_validate",
  "alive_check",
  "bucket_check",
  "vhost_probe",
  "subdir_probe",
  "supplier_check",
  "hygiene_check",
  "dangling_dns_check",
  "route_probe",
  "route_probe_signed",
  "page_read",
  "identity_check",
  "web_screenshot",
  "ssh_probe",
  "java_runtime",
  "version_read",
  "version_digest",
  "wpscan_thorough",
];
const KIND_WORDS = {
  nmap: "nmap",
  naabu: "naabu",
  nuclei_light: "nuclei (light)",
  nuclei_targeted: "nuclei (targeted)",
  nuclei_deep: "nuclei (deep)",
  testssl: "testssl",
  nmap_udp: "nmap UDP",
  wpscan: "WPScan",
  openvas: "OpenVAS",
  discover: "internal discovery",
  waf: "WAF fingerprint",
  bbot_discovery: "bbot discovery",
  http_probe: "version probes",
  dns_resolve: "name resolution",
  nmap_full: "full port sweep",
  nmap_verify: "service version probe",
  node2shell: "node2shell check",
  rdp_shot: "RDP screenshot",
  db_probe: "database exposure probe",
  path_probe: "scan path check",
  nuclei_validate: "template check",
  alive_check: "retired host checks",
  bucket_check: "cloud storage checks",
  vhost_probe: "virtual host checks",
  subdir_probe: "subdirectory application checks",
  supplier_check: "supplier posture checks",
  hygiene_check: "TLS and email checks",
  dangling_dns_check: "dangling DNS checks",
  route_probe: "web route checks",
  route_probe_signed: "signed-in web route checks",
  page_read: "validation page reads",
  identity_check: "name and certificate reads",
  web_screenshot: "web screenshots",
  ssh_probe: "SSH inspection",
  java_runtime: "Java runtime reads",
  version_read: "version source reads",
  version_digest: "edge appliance build reads",
  wpscan_thorough: "thorough WordPress scan",
};
const MAX_CONCURRENT = 10; // agent_broker.MAX_CONCURRENT_CAP; the server says so in its 400 if this changes
const UPDATE_WORDS = {
  waiting: "Update waiting",
  draining: "Finishing running tasks",
  updating: "Updating",
  done: "Updated",
  failed: "Update failed",
};
const UPDATE_TONE = {
  waiting: "queued",
  draining: "queued",
  updating: "running",
  done: "success",
  failed: "fire",
};
const MANUAL_NOTE =
  "Drains the running tasks first, then updates. In Manual mode a Sentinel only updates when you press this.";

const detailUrl = (id) => `/api/v1/agents/${id}`;
const reported = (d) =>
  Boolean(d && (d.settings || d.version !== undefined || d.update));

function ago(iso) {
  if (!iso) return "";
  const s = Math.max(
    0,
    Math.round((Date.now() - new Date(iso).getTime()) / 1000),
  );
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

// "Set from this dashboard by alice, 2h ago" or "Set on the Sentinel's machine, 1d ago"
export function sourceLine(setting) {
  if (!setting) return "Not set";
  if (setting.server_grant) {
    const machine = setting.machine_value || "not reported";
    const grant = setting.managed
      ? `Set by an administrator${setting.grant_by ? ` (${setting.grant_by})` : ""}${setting.grant_at ? `, ${ago(setting.grant_at)}` : ""}`
      : "No dashboard override";
    return `Server grant: ${setting.server_grant}. Machine setting: ${machine}. Effective: ${setting.value}. ${grant}.`;
  }
  const when = setting.at ? `, ${ago(setting.at)}` : "";
  const limit = setting.limited_by_machine
    ? ` (limited by this machine's setting${setting.machine_value ? `: ${setting.machine_value}` : ""}, so this does not take effect)`
    : "";
  return (
    (setting.source === "server"
      ? `Set from this dashboard${setting.by ? ` by ${setting.by}` : ""}${when}`
      : `Set on the Sentinel's machine${when}`) + limit
  );
}

const shown = (key, value) => {
  if (key === "discovery_keys")
    return value === false ? "Never sent" : "Sent when the instance setting is on";
  if (value == null) return "not set";
  if (key === "network")
    return value === "internal" ? "Internal network" : "External";
  if (key === "profile")
    return value === "light" ? "Light (no OpenVAS)" : "Full";
  return String(value);
};

// --- the capability policy: what a Sentinel declares, and what an administrator lets it take ------------------------------------------------
const MODE_WORDS = { allow: "Allow", deny: "Deny", prefer: "Prefer" };
export const UNAVAILABLE_NOTE =
  "Not available on this Sentinel (tool missing or off on the machine).";
export const MACHINE_NOTE =
  "Turned off on the machine. Only a change there lifts it.";
export const kindWord = (k) => KIND_WORDS[k] || k;

// The one word for what a kind is on this Sentinel: `on`, `denied`, `machine_off`, `unavailable` (not declared), `cool_off` or `outdated`.
// The server says it (`state`); an older server that does not is read from the other fields.
export function kindState(info) {
  if (!info) return "unavailable";
  if (info.state) return info.state;
  if (info.source === "machine") return "machine_off";
  if (info.mode === "deny") return "denied";
  if (!info.declared) return "unavailable";
  if (info.source === "cool-off") return "cool_off";
  if (info.source === "contract") return "outdated";
  return "on";
}

const clock = (iso) =>
  iso
    ? new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
    : "";

// The sentence behind a chip or a row: who decided, and what to do about it.
export function kindNote(info) {
  const state = kindState(info);
  if (state === "machine_off") return MACHINE_NOTE;
  if (state === "unavailable") return UNAVAILABLE_NOTE;
  if (state === "outdated") return "Its client is too old to run this; update it.";
  if (state === "cool_off")
    return `Withheld after repeated failures until ${clock(info.retry_at) || "the retry time"}; then tried again.`;
  const when = info.at ? `, ${ago(info.at)}` : "";
  if (state === "denied") {
    if (info.source === "hosted license")
      return "Off on this hosted server (CVENGINE_HOSTED_LICENSE_SAFE) until a WPScan API token is saved in Settings, API keys.";
    if (info.source === "instance default")
      return `Denied by the instance default${info.by ? ` (set by ${info.by})` : ""}${when}.`;
    return `Denied${info.by ? ` by ${info.by}` : ""}${when}.`;
  }
  const cap = info.cap ? `at most ${info.cap} at once` : "";
  const mode = info.mode === "prefer" ? "Preferred: other Sentinels wait a moment so this one gets the work first" : "Allowed";
  return [mode, cap].filter(Boolean).join(", ") + ".";
}

// The modes an administrator may pick for a kind: none for a kind the Sentinel does not declare (it cannot be enabled) or one its machine turned off.
export const modesOffered = (info) =>
  info && info.declared && kindState(info) !== "machine_off" && info.source !== "hosted license" ? ["allow", "deny", "prefer"] : [];
export const canReset = (info) => Boolean(info && info.source === "agent");
const validCap = (cap) =>
  cap == null || (Number.isInteger(cap) && cap >= 1 && cap <= MAX_CONCURRENT);
// The sentence under a cap field that cannot be saved ("" when it can: empty means no cap).
export const capProblem = (raw) => {
  const t = String(raw ?? "").trim();
  if (t === "") return "";
  return validCap(/^\d+$/.test(t) ? Number(t) : NaN)
    ? ""
    : `At once must be a whole number from 1 to ${MAX_CONCURRENT}, or empty for no limit.`;
};
// One line for the panel when an instance default denies kinds here: an own Allow overrides it for this Sentinel only.
export function defaultHint(kinds) {
  const names = Object.entries(kinds || {})
    .filter(([, i]) => i && i.source === "instance default" && i.mode === "deny" && i.declared)
    .map(([k]) => kindWord(k));
  return names.length
    ? `${names.join(", ")} ${names.length === 1 ? "is" : "are"} denied here by the instance default. Choosing Allow overrides that default for this Sentinel only.`
    : "";
}

// What to PATCH: ``picks`` is {kind: {mode, cap, reset}} read from the panel; only a kind whose mode or cap differs from what the server shows is sent
// (null removes the Sentinel's own policy for it, which hands the kind back to the instance default).
export function kindsChange(kinds, picks) {
  const out = {};
  Object.entries(picks).forEach(([k, p]) => {
    const info = (kinds || {})[k] || {};
    if (p.reset) {
      if (canReset(info)) out[k] = null;
      return;
    }
    if (!p.mode || !modesOffered(info).length) return;
    const cap = p.cap == null || p.cap === "" ? null : Number(p.cap);
    if (!validCap(cap))
      throw new Error(`${kindWord(k)}: at once must be a whole number from 1 to ${MAX_CONCURRENT}, or empty.`);
    if (p.mode === info.mode && cap === (info.cap ?? null)) return;
    out[k] = { mode: p.mode, max_concurrent: cap };
  });
  return out;
}

// The capability chips of a card, in three styles: allowed (`kind-on`), denied (`kind-denied`, the title says by whom or what) and withheld after
// failing or too old (`kind-held`, the title says until when). A kind the Sentinel does not declare has no chip. Returns null when there is nothing to show.
export function kindChips(kinds) {
  const box = el("div", "chips sl-kinds", null, { role: "list", "aria-label": "Capabilities" });
  let n = 0;
  Object.entries(kinds || {}).forEach(([k, info]) => {
    const state = kindState(info);
    if (state === "unavailable") return;
    // each style also says its state in words, so it never depends on colour: a denied kind is struck through and marked, one turned off on the machine
    // is hatched, dashed and marked "off on machine" (the server cannot lift it), a withheld one is marked too
    const tone = { on: "kind-on", denied: "kind-denied", machine_off: "kind-locked", cool_off: "kind-held", outdated: "kind-held" }[state] || "kind-denied";
    const cue = { denied: " (denied)", machine_off: " (off on machine)", cool_off: " (withheld)", outdated: " (outdated)" }[state] || "";
    const word = `${kindWord(k)}${cue}${state === "on" && info.mode === "prefer" ? " (preferred)" : ""}${info.cap && state === "on" ? ` x${info.cap}` : ""}`;
    const note = kindNote(info);
    box.append(
      el("span", `chip ${tone}`, word, { role: "listitem", title: note, "aria-label": `${kindWord(k)}: ${note}` }),
    );
    n += 1;
  });
  return n ? box : null;
}

// The per-kind rows of the settings panel: Allow / Deny / Prefer and a cap each, the note of who decided, and "Use default" where the Sentinel has a policy of
// its own. A kind the Sentinel does not declare, or its machine turned off, shows why and offers nothing.
// What a cap field holds; a number field with letters typed into it reports an empty value and ``validity.badInput``, which is not "no limit".
const capText = (input) => (input.validity && input.validity.badInput ? "x" : input.value);

export function kindsPanel(kinds, onReset, onValidity = () => {}) {
  const box = el("div", "ss-pol", null, { role: "group", "aria-label": "What this Sentinel may take" });
  const hint = el("p", "note ss-pol-hint");
  hint.hidden = true;
  box.append(hint);
  const rows = new Map();
  const check = () => {
    rows.forEach((r) => {
      const problem = r.cap.hidden ? "" : capProblem(capText(r.cap));
      r.err.textContent = problem;
      r.err.hidden = !problem;
      if (problem) r.cap.setAttribute("aria-invalid", "true");
      else r.cap.removeAttribute("aria-invalid");
      r.cap.classList.toggle("invalid", Boolean(problem));
    });
    onValidity(!invalid());
  };
  const invalid = () => [...rows.values()].some((r) => !r.cap.hidden && capProblem(capText(r.cap)));
  SENTINEL_KINDS.forEach((k) => {
    const row = el("div", "ss-pol-row");
    const note = el("span", "note ss-pol-note");
    const mode = el("select", "ss-pol-mode", null, { "aria-label": `${kindWord(k)} policy` });
    Object.entries(MODE_WORDS).forEach(([v, t]) => mode.append(el("option", "", t, { value: v })));
    const cap = text("", {
      type: "number", min: "1", max: String(MAX_CONCURRENT), step: "1", inputmode: "numeric",
      placeholder: "no limit", "aria-label": `${kindWord(k)} at once`,
    });
    const err = el("p", "msg err ss-pol-err", "", { role: "alert", "aria-live": "assertive" });
    err.hidden = true;
    cap.addEventListener("input", check);
    const reset = button("Use default", async () => onReset(k), "btn sm ghost");
    // a stable grid: kind | mode | cap | use default, then the note and any error on their own full-width lines
    row.append(el("b", "ss-pol-name", kindWord(k)), mode, cap, reset, note, err);
    box.append(row);
    rows.set(k, { row, note, mode, cap, reset, err });
  });
  // refill: the inputs take the server's values (after a save or a reset), never while someone is typing
  function paint(next, refill) {
    rows.forEach((r, k) => {
      const info = (next || {})[k];
      const offered = modesOffered(info).length > 0;
      r.row.setAttribute("data-state", kindState(info));
      r.note.textContent = kindNote(info);
      r.mode.hidden = r.cap.hidden = !offered; // hidden controls keep their column (visibility), so the rows line up
      r.reset.hidden = !canReset(info);
      if (refill && info) {
        r.mode.value = info.mode || "allow";
        r.cap.value = info.cap == null ? "" : String(info.cap);
      }
    });
    const line = defaultHint(next);
    hint.textContent = line;
    hint.hidden = !line;
    check();
  }
  function read() {
    const picks = {};
    rows.forEach((r, k) => {
      if (!r.mode.hidden) picks[k] = { mode: r.mode.value, cap: r.cap.value.trim() };
    });
    return picks;
  }
  paint(kinds, true);
  return { node: box, paint, read, invalid };
}

// Whether the running build is the newest the server saw (its cached look at the Sentinel repository's main branch, never made while a page is built),
// and since when it has been running: "last updated". Nothing is drawn for what the server did not report.
function checkedAgo(when, now = Date.now()) {
  const minutes = Math.max(0, Math.round((now - when.getTime()) / 60000));
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} minute${minutes === 1 ? "" : "s"} ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} hour${hours === 1 ? "" : "s"} ago`;
  const days = Math.round(hours / 24);
  return `${days} days ago`;
}

export function newestLine(d) {
  const v = d.version_state;
  const parts = [];
  if (v && v.status === "current") parts.push("The newest build the server saw");
  else if (v && v.status === "behind")
    parts.push(
      `${typeof v.behind_by === "number" ? `${v.behind_by} commit${v.behind_by === 1 ? "" : "s"} behind` : "Behind"} the newest build (${v.latest || "unknown"})`,
    );
  if (v && v.checked_at && parts.length) {
    const checked = new Date(v.checked_at);
    if (!Number.isNaN(checked.getTime())) parts.push(`checked ${checkedAgo(checked)}`);
  }
  if (d.version_since) {
    const when = new Date(d.version_since);
    if (!Number.isNaN(when.getTime())) parts.push(`running since ${when.toLocaleString()}`);
  }
  return parts.length ? el("p", "note ss-detail", parts.join(", ")) : null;
}

// "Tools behind" next to "version behind": the tool versions the Sentinel reports against the ones this release ships (``d.tools_state`` from agentapi/sentinel_tools.py).
// Drawn in the error style an update that did not happen uses, since a Sentinel on stale tools is something to act on; nothing for a Sentinel that reports none.
export function toolsLine(d) {
  const t = d.tools_state;
  if (!t || t.status !== "behind" || !(t.behind || []).length) return null;
  const parts = t.behind.map((b) => `${b.tool} ${b.running} (this release ships ${b.current})`);
  return el("p", t.flagged ? "msg err ss-detail" : "note ss-detail", `Tools behind: ${parts.join(", ")}`);
}

// "running abc1234, newest def5678, update requested 10:42": what cvENGINE knows about keeping this Sentinel on the newest version, in plain words
// (``d.auto_update`` from agentapi/sentinel_autoupdate.py). Nothing is drawn for a server that does not report it.
const short = (v) => (v ? String(v).slice(0, 7) : "");
export function updateLine(d) {
  const a = d.auto_update;
  if (!a) return null;
  const u = d.update || {};
  const parts = [`running ${short(a.running || d.version) || "unknown"}`];
  if (a.newest) parts.push(`newest ${short(a.newest)}`);
  let tail;
  if (a.code === "requested") {
    const when = a.requested_at ? new Date(a.requested_at) : null;
    const hhmm = when && !Number.isNaN(when.getTime()) ? when.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";
    tail = ["draining", "updating"].includes(u.status) ? "updating" : `update requested${hhmm ? ` ${hhmm}` : ""}`;
  } else if (a.code === "current") tail = "current";
  else tail = a.text || "";
  if (tail) parts.push(tail);
  return el("p", a.flagged ? "msg err ss-detail" : "note ss-detail", parts.join(", "));
}

// Why a kind is not being taken, as the Sentinel itself reports it: heavy kinds waiting for memory (what they need, what is free, which tasks hold the rest), and
// a task the server took back that is still stopping. Waiting for memory is back-pressure, not a fault: it is a calm amber line, and turns red only once it has
// lasted longer than the Sentinel's own watchdog should ever let it (WAIT_RED_SECONDS), which says the watchdog is off, too old, or the machine really lacks
// memory. Nothing is drawn when nothing waits.
export const WAIT_RED_SECONDS = 20 * 60;
const minutesOrSeconds = (s) => (s >= 120 ? `${Math.round(s / 60)} min` : `${s} s`);
const KIND_PLAIN = { nuclei_light: "nuclei (light)", nuclei_targeted: "nuclei (targeted)", nuclei_deep: "nuclei (deep)", web_screenshot: "screenshots", nmap: "nmap", naabu: "naabu" };
const kindPlain = (k) => KIND_PLAIN[k] || KIND_WORDS[k] || String(k).replace(/_/g, " ");
export function waitingLines(d) {
  const rows = Array.isArray(d.waiting) ? d.waiting : [];
  const where = d.name ? ` on ${d.name}` : "";
  const lines = [];
  const waits = rows.filter((w) => !w.stopping);
  if (waits.length) {
    const seconds = Math.max(...waits.map((w) => w.seconds || 0));
    const kinds = [...new Set(waits.map((w) => kindPlain(w.kind)))].join(", ");
    const holders = [];
    for (const w of waits) for (const h of w.held_by || []) if (!holders.some((x) => x.task === h.task)) holders.push(h);
    const heldBy = holders.map((h) => `${kindPlain(h.kind)}${where} (${minutesOrSeconds(h.seconds)})`).join(", ");
    const first = waits[0];
    const late = seconds >= WAIT_RED_SECONDS;
    const text = `Waiting for memory, ${minutesOrSeconds(seconds)}: ${kinds}. Needs ${first.need_mb} MB, ${first.free_mb} MB free of ${first.budget_mb} MB${heldBy ? `; held by ${heldBy}` : ""}.` +
      (late ? " This is longer than the Sentinel's watchdog should allow: check that it is up to date and has enough memory." : "");
    lines.push(el("p", late ? "msg err ss-detail" : "msg warn ss-detail", text));
  }
  for (const w of rows) {
    if (w.stopping) lines.push(el("p", "note ss-detail", `Task ${w.task} (${w.kind}) was taken back by the server and is still stopping, ${minutesOrSeconds(w.seconds)} later. It is killed and its slot freed shortly.`));
  }
  return lines;
}

// What the Sentinel's own watchdog did lately (``d.watchdog.actions``, plain words from the server, newest first), at most five, and a red line when the
// watchdog itself has stopped ticking. Nothing is drawn for a Sentinel that reports no watchdog.
export function watchdogLines(d) {
  const w = d.watchdog;
  if (!w || typeof w !== "object") return [];
  const out = [];
  if (w.stale) out.push(el("p", "msg err ss-detail", `This Sentinel's watchdog has not run for ${minutesOrSeconds(w.age_seconds || 0)}. It should run every 10 seconds.`));
  if (w.low_disk) out.push(el("p", "msg warn ss-detail", "Low on disk: taking no new work until space is freed."));
  const now = Date.now() / 1000;
  for (const a of (Array.isArray(w.actions) ? w.actions : []).slice(0, 5)) {
    const ago = a.at ? `${minutesOrSeconds(Math.max(0, Math.round(now - a.at)))} ago: ` : "";
    out.push(el("p", "note ss-detail", `Watchdog ${ago}${a.text}.`));
  }
  return out;
}

// A Sentinel that finished work while cvENGINE was down keeps the results on disk and hands them over when the server answers again (an update does not
// wait for scans on Sentinels). It says how many it holds, and since when, in the heartbeat; nothing is drawn when it holds none.
export function spoolLine(d) {
  const n = d.spool && Number.isInteger(d.spool.count) ? d.spool.count : 0;
  if (n < 1) return null;
  const age = Number.isInteger(d.spool.oldest_seconds) ? ` The oldest has waited ${minutesOrSeconds(d.spool.oldest_seconds)}.` : "";
  return el("p", "note ss-detail", `Holding ${n} result${n === 1 ? "" : "s"} until cvENGINE is back. It hands them over as soon as the server answers.${age}`);
}

// The version and update line of one card, and its "Update now" and "Settings" buttons. ``d`` is the agent detail; nothing is drawn
// when it does not report these keys.
// ``builtin`` (the install's own scanner) has no "Update now": it never updates itself, so the button would promise what cannot happen.
export function versionBlock(d, { onChange, builtin = false }) {
  if (!reported(d)) return null;
  const box = el("div", "ss-version");
  const line = el("p", "ss-vline");
  line.append(
    el("span", "note", "Version"),
    el("b", "mono", d.version || "not reported"),
  );
  // the release number of a tagged Sentinel image (1.5.0), beside the commit; display only, and nothing is drawn for a build that reports none
  if (d.release) line.append(el("span", "note", "Release"), el("b", "mono", d.release));
  const u = d.update || {};
  const pending = Boolean(u.requested_at);
  if (u.status && u.status !== "idle") {
    line.append(
      badge(
        u.status === "done" && u.to
          ? `Updated to ${u.to}`
          : UPDATE_WORDS[u.status] || u.status,
        UPDATE_TONE[u.status] || "",
      ),
    );
  } else if (pending) {
    line.append(badge("Update requested", "queued"));
  }
  box.append(line);
  const newest = newestLine(d);
  if (newest) box.append(newest);
  const tools = toolsLine(d);
  if (tools) box.append(tools);
  const keeping = updateLine(d);
  if (keeping) box.append(keeping);
  if (d.credential_filter && d.credential_filter.note) box.append(el("p", "msg err ss-detail", d.credential_filter.note));
  if (d.reviewed_sets && d.reviewed_sets.note) box.append(el("p", "note ss-detail", d.reviewed_sets.note));
  if (d.contract && d.contract.note)
    box.append(el("p", d.contract.state === "unsupported" ? "msg err ss-detail" : "note ss-detail", d.contract.note));
  const machine = machineText(d.machine);
  if (machine) box.append(el("p", "note ss-detail", `Machine: ${machine}.`));
  const tuning = sentinelTuningText(d.tuning);
  if (tuning) box.append(el("p", "note ss-detail", `${tuning}.`));
  box.append(...waitingLines(d));
  const held = spoolLine(d);
  if (held) box.append(held);
  box.append(...watchdogLines(d));
  const sub =
    u.status === "failed"
      ? u.detail
      : ["waiting", "draining", "updating"].includes(u.status)
        ? [u.phase, u.from && u.to ? `${u.from} to ${u.to}` : ""]
            .filter(Boolean)
            .join(" · ")
        : "";
  if (sub)
    box.append(
      el(
        "p",
        u.status === "failed" ? "msg err ss-detail" : "note ss-detail",
        sub,
      ),
    );
  if (builtin)
    box.append(
      el(
        "p",
        "note ss-detail",
        "The built-in scanner follows the newest published Sentinel image. The server's updates and a daily Scanner update pull it and keep it only once it has checked in, so there is no Update now. To hold it at one version, set CVENGINE_SCANNER_IMAGE in .env.",
      ),
    );
  const actions = el("div", "ss-actions");
  const now = button(
    pending ? "Update requested" : "Update now",
    async () => {
      await api("PATCH", detailUrl(d.id), { update: "now" });
      toast(`Update requested for ${d.name}`);
      onChange();
    },
    "btn sm ghost",
  );
  now.title = MANUAL_NOTE;
  // `waiting` is what the updater reports every hour while Manual mode waits for an administrator: exactly when Update now is needed
  now.disabled = pending || ["draining", "updating"].includes(u.status);
  if (!builtin) actions.append(now);
  if (d.settings)
    actions.append(
      button("Settings", async () => openSettings(d, onChange), "btn sm ghost"),
    );
  box.append(actions);
  return box;
}

function control(key, value) {
  if (key === "name")
    return text(value || "", {
      maxlength: "64",
      autocomplete: "off",
      spellcheck: "false",
    });
  if (key === "network" || key === "profile") {
    const s = el("select");
    const opts =
      key === "network"
        ? [
            ["external", "External: reaches the internet-facing targets"],
            ["internal", "Internal: inside a private network"],
          ]
        : [
            ["full", "Full: also runs OpenVAS"],
            ["light", "Light: never runs OpenVAS"],
          ];
    if (value == null) s.append(el("option", "", "not set", { value: "" }));
    opts.forEach(([v, label]) =>
      s.append(el("option", "", label, { value: v })),
    );
    s.value = value || "";
    return s;
  }
  if (key === "discovery_keys") {
    const s = el("select");
    [
      ["true", "Send them when the instance setting is on (the default)"],
      ["false", "Never send discovery API keys to this Sentinel"],
    ].forEach(([v, label]) => s.append(el("option", "", label, { value: v })));
    s.value = value === false ? "false" : "true";
    return s;
  }
  if (key === "max_concurrent")
    return text(value == null ? "" : String(value), {
      type: "number",
      min: "1",
      max: String(MAX_CONCURRENT),
      step: "1",
      inputmode: "numeric",
    });
  return text(value || "");
}

function readControl(key, node) {
  if (key === "discovery_keys") return node.value !== "false";
  if (key === "max_concurrent")
    return node.value.trim() === "" ? undefined : Number(node.value);
  const v = node.value.trim();
  return v === "" ? undefined : v;
}

const same = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
const controlValue = (key, setting) =>
  key === "network"
    ? setting?.server_grant ?? setting?.value
    : key === "discovery_keys"
      ? setting?.value ?? true
      : setting?.value;

const ROWS = [
  ["name", "Name", "How it appears in cvENGINE."],
  [
    "network",
    "Where it runs",
    "Choose the server grant. An internal Sentinel scans only hosts inside the declared internal ranges, and only when its machine setting allows it; it never takes external work.",
  ],
  ["profile", "Size", "Light never runs OpenVAS."],
  [
    "discovery_keys",
    "Discovery API keys",
    "Whether this Sentinel may be sent a project's discovery API keys (Shodan and the like), once per discovery task of that project. The instance setting under Settings, configMaxxing, Discovery API keys must also be on, and the Sentinel must be up to date.",
  ],
  [
    "max_concurrent",
    "Tasks at once",
    `A whole number from 1 to ${MAX_CONCURRENT}.`,
  ],
];

export function openSettings(first, onChange) {
  dialog(`Settings of ${first.name}`, (body, close) => {
    body.classList.add("ss-dialog");
    body.append(
      el(
        "p",
        "note",
        "For most settings, the most recent change wins. Private network access comes from provisioning or an administrator, and the Sentinel's own setting can limit it. Changes reach the Sentinel within a heartbeat or so; this panel refreshes by itself.",
      ),
    );
    let d = first;
    const rows = new Map();
    const form = el("div", "ss-rows");
    ROWS.forEach(([key, label, help]) => {
      const row = el("div", "ss-row");
      const head = el("div", "ss-row-head");
      const now = el("b", "ss-now");
      const src = el("span", "note ss-src");
      head.append(el("span", "ss-label", label), now);
      const input = control(key, controlValue(key, d.settings[key]));
      const reset = button(
        key === "network" ? "Restore provisioned location" : "Reset to the Sentinel's value",
        async () => {
          if (
            !(await ask(
              key === "network"
                ? "Restore the network access granted when this Sentinel was provisioned? A Sentinel without an enrollment returns to external."
                : `Hand ${label.toLowerCase()} back to the Sentinel's own .env?`,
              { title: "Reset setting", ok: "Reset", danger: false },
            ))
          )
            return;
          d = await api("PATCH", detailUrl(d.id), {
            settings: { [key]: null },
          });
          toast(key === "network" ? "Provisioned network access restored" : `${label} handed back to the Sentinel`);
          paint(true);
          onChange();
        },
        "btn sm ghost ss-reset",
      );
      row.append(head, src, field(help, input), reset);
      form.append(row);
      rows.set(key, { now, src, input, reset, label });
    });
    body.append(form);
    let panel = null;
    let save = null; // the Save button, made below; the panel tells it when a cap cannot be saved
    if (d.kinds) {
      body.append(
        el("h4", "ss-pol-title", "What it may take"),
        el(
          "p",
          "note",
          "Allow offers the kind, Deny never does, Prefer also holds the work back from the others for a moment while this Sentinel has room. The number caps how many of that kind it runs at once. Only what the Sentinel declares can be enabled.",
        ),
      );
      panel = kindsPanel(
        d.kinds,
        async (kind) => {
          d = await api("PATCH", detailUrl(d.id), { settings: { kinds: { [kind]: null } } });
          toast(`${kindWord(kind)} handed back to the default`);
          paint(true);
          onChange();
        },
        (ok) => {
          if (save) save.disabled = !ok; // an invalid cap cannot be saved: the field says why
        },
      );
      body.append(panel.node);
    }
    const msg = el("p", "note ss-msg");
    const actions = el("div", "actions");
    save = button("Save changes", async () => {
        const change = {};
        rows.forEach((r, key) => {
          const next = readControl(key, r.input);
          const cur = controlValue(key, d.settings[key]);
          if (next !== undefined && !same(next, cur)) change[key] = next;
        });
        const kindChange = panel ? kindsChange(d.kinds, panel.read()) : {};
        if (Object.keys(kindChange).length) change.kinds = kindChange;
        if (!Object.keys(change).length) {
          msg.textContent = "Nothing changed.";
          return;
        }
        if (
          "max_concurrent" in change &&
          !(
            Number.isInteger(change.max_concurrent) &&
            change.max_concurrent >= 1 &&
            change.max_concurrent <= MAX_CONCURRENT
          )
        )
          throw new Error(
            `Tasks at once must be a whole number from 1 to ${MAX_CONCURRENT}.`,
          );
        d = await api("PATCH", detailUrl(d.id), { settings: change });
        toast("Saved. The Sentinel picks it up at its next heartbeat.");
        paint(true);
        onChange();
      });
    actions.append(msg, el("span", "grow"), button("Close", async () => close(), "btn ghost"), save);
    body.append(actions);
    if (panel && panel.invalid()) save.disabled = true;

    // the effective value and why it has it; the inputs are only refilled after a save or a reset, never while someone is typing
    function paint(refill) {
      if (panel) panel.paint(d.kinds, refill);
      rows.forEach((r, key) => {
        const s = d.settings[key];
        r.now.textContent = shown(key, s && s.value);
        r.src.textContent = sourceLine(s);
        r.reset.hidden = !(s && (key === "network" ? (s.managed ?? (s.source === "server")) : s.source === "server"));
        if (refill) {
          const fresh = control(key, controlValue(key, s));
          r.input.replaceWith(fresh);
          fresh.id = r.input.id;
          r.input = fresh;
        }
      });
    }
    paint(false);
    const poll = setInterval(async () => {
      try {
        const next = await api("GET", detailUrl(d.id));
        if (next && next.settings) {
          d = next;
          paint(false);
        }
      } catch (_) {
        /* keep what is shown */
      }
    }, 5000);
    body.closest("dialog").addEventListener("close", () => clearInterval(poll));
  });
}

// The detail of every Sentinel on the page, asked for now and then: the list does not carry settings, version or update.
// ``refresh(ids, only)`` asks for ``only`` (default: all of ``ids``) and forgets Sentinels that are no longer in ``ids``.
export function detailCache(onUpdate) {
  const cache = new Map();
  let busy = false;
  return {
    get: (id) => cache.get(id),
    has: (id) => cache.has(id),
    async refresh(ids, only = ids) {
      if (busy) return false;
      busy = true;
      try {
        const got = await Promise.all(
          only.map((id) => api("GET", detailUrl(id)).catch(() => null)),
        );
        only.forEach((id, i) => {
          if (got[i]) cache.set(id, got[i]);
        });
        [...cache.keys()].forEach((id) => {
          if (!ids.includes(id)) cache.delete(id);
        });
      } finally {
        busy = false;
      }
      onUpdate();
      return true;
    },
  };
}
