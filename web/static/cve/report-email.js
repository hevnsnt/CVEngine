// The Email reports tab of the Reporting page: the cards of a scope's email reports, the create and edit dialog, the preview and the test send.
// Everything comes from /api/v1/report-subscriptions and /api/v1/reporting/digest-preview; the server decides who may do what and this only hides what
// would be refused. Names, addresses and server messages are set with textContent only, and the preview is a sandboxed frame without scripts.
import { api, ask, badge, couldNotRead, dialog, el, emptyState, field, selectOf, toast, waiting } from "/staticfiles/cve/ui.js";
import { fmtDateTime } from "/staticfiles/cve/prefs.js";
import { attachRowMenu } from "/staticfiles/cve/rowmenu.js";
import { attachText, defaultName, impactTone, threatHostsLine, safeLink, fieldOfError, lastResultText, lastTestText, MAX_RECIPIENTS, nextSendText, parseRecipients, recipientsText, scheduleSummary, statusPill } from "/staticfiles/cve/reports-logic.js";

const WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const BASE = "/api/v1/report-subscriptions";
const narrow = () => typeof matchMedia === "function" && matchMedia("(max-width: 619px)").matches;
const when = (iso) => fmtDateTime(iso) || String(iso || "").slice(0, 16).replace("T", " ");
const query = (scope) => (scope.kind === "org" ? `org=${encodeURIComponent(scope.slug)}` : `project=${encodeURIComponent(scope.slug)}`);

function zones() {
  try {
    if (typeof Intl.supportedValuesOf === "function") return Intl.supportedValuesOf("timeZone");
  } catch (_) { /* an older browser */ }
  return [];
}

function localZone() {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"; } catch (_) { return "UTC"; }
}

// --- the preview ---------------------------------------------------------------------------------------------------------------

/** Opens the preview of an email: ``path`` is the preview address without a format (it may already hold a query). */
export function openPreview(path) {
  const join = (format) => `${path}${path.includes("?") ? "&" : "?"}format=${format}`;
  dialog("Preview of the email", (body, close) => {
    const head = el("p", "note", "Building the preview…");
    const toggle = el("div", "tools");
    const frame = el("iframe", "report-preview", null, { sandbox: "", title: "Preview of the email report", loading: "lazy" });
    const plain = el("pre", "report-plain");
    plain.hidden = true;
    const htmlBtn = el("button", "btn ghost sm", "HTML", { type: "button", "aria-pressed": "true" });
    const textBtn = el("button", "btn ghost sm", "Plain text", { type: "button", "aria-pressed": "false" });
    const show = (isHtml) => {
      frame.hidden = !isHtml;
      plain.hidden = isHtml;
      htmlBtn.setAttribute("aria-pressed", String(isHtml));
      textBtn.setAttribute("aria-pressed", String(!isHtml));
    };
    htmlBtn.onclick = () => show(true);
    textBtn.onclick = () => show(false);
    const open = el("a", "btn ghost sm", "Open in a new tab", { href: join("html"), target: "_blank", rel: "noopener" });
    toggle.append(htmlBtn, textBtn, open);
    const done = el("button", "btn", "Close", { type: "button" });
    done.onclick = close;
    const actions = el("div", "actions");
    actions.append(done);
    body.append(head, toggle, frame, plain, actions);
    api("GET", join("json"))
      .then((data) => {
        head.textContent = `Preview of the email for the period ${data.digest.period.label} (built now; the real email is built when it is sent).`;
        plain.textContent = `${data.subject}\n\n${data.text}`;
        frame.setAttribute("src", join("html"));
      })
      .catch((err) => { head.textContent = err.message; });
  });
}

// --- the create and edit dialog -------------------------------------------------------------------------------------------------

function segmented(options, value, onChange) {
  const box = el("div", "tools report-seg", null, { role: "group" });
  const buttons = options.map(([v, label]) => {
    const b = el("button", "btn ghost sm", label, { type: "button", "aria-pressed": String(v === value) });
    b.addEventListener("click", () => {
      buttons.forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      onChange(v);
    });
    box.append(b);
    return b;
  });
  return box;
}

/**
 * The dialog to create (``sub`` null) or edit an email report. ``env``: {scopes (can_subscribe ones are offered), scope (the selected one), me_email,
 * done()} .
 */
function editDialog(sub, env) {
  const choices = env.scopes.filter((s) => s.can_subscribe);
  const state = { cadence: sub ? sub.cadence : "weekly", scope: sub ? null : (choices.find((s) => s.kind === env.scope.kind && s.slug === env.scope.slug) || choices[0] || env.scope) };
  dialog(sub ? "Edit email report" : "New email report", (body, close) => {
    const errors = {};
    const wrap = (key, label, input, help) => {
      const f = field(label, input, help);
      errors[key] = el("p", "msg err", "", { role: "alert" });
      errors[key].hidden = true;
      f.append(errors[key]);
      return f;
    };
    // name
    const name = Object.assign(el("input", "", null, { type: "text", maxlength: "80" }), { value: sub ? sub.name : "" });
    let touched = Boolean(sub);
    name.addEventListener("input", () => { touched = true; });
    const scopeName = () => (sub ? sub.scope.name : state.scope.name);
    const rename = () => { if (!touched) name.value = defaultName(state.cadence, scopeName()); };
    if (!sub) name.value = defaultName(state.cadence, scopeName());
    body.append(wrap("name", "Name", name));
    // scope
    if (sub) {
      body.append(el("p", "note", `Scope: ${sub.scope.name} (${sub.scope.kind === "org" ? "whole organization" : "project"}). To change it, delete this report and make a new one.`));
    } else {
      const pick = selectOf((choices.length ? choices : [env.scope]).map((s) => [`${s.kind}:${s.slug}`, s.kind === "org" ? `Whole organization: ${s.name}` : s.name]), `${state.scope.kind}:${state.scope.slug}`, "Scope");
      pick.addEventListener("change", () => { state.scope = choices.find((s) => `${s.kind}:${s.slug}` === pick.value); rename(); });
      body.append(field("Scope", pick));
    }
    // recipients
    const recipients = el("textarea", "", null, { rows: "3", "aria-label": "Recipients", placeholder: "name@example.org, other@example.org" });
    recipients.value = sub ? sub.recipients.join("\n") : "";
    const chips = el("div", "chips");
    const count = el("p", "note");
    const optedBox = el("div");
    let optedChecks = [];
    const addMe = el("button", "btn ghost sm", "Add me", { type: "button" });
    addMe.disabled = !env.me_email;
    const paintRecipients = () => {
      const parsed = parseRecipients(recipients.value, MAX_RECIPIENTS);
      chips.textContent = "";
      parsed.valid.forEach((e) => chips.append(el("span", "chip", e)));
      parsed.invalid.forEach((e) => chips.append(el("span", "chip bad", `${e} (not an address)`)));
      parsed.over.forEach((e) => chips.append(el("span", "chip bad", `${e} (over the limit)`)));
      count.textContent = `${parsed.valid.length} of ${MAX_RECIPIENTS}${parsed.duplicates.length ? `, ${parsed.duplicates.length} repeated` : ""}`;
      optedBox.textContent = "";
      optedChecks = [];
      const out = ((sub && sub.opted_out) || []).filter((o) => parsed.valid.includes(o.email));
      out.forEach((o) => {
        const row = el("label", "plan-opt");
        const box = el("input", "", null, { type: "checkbox", "data-opted": o.email });
        optedChecks.push(box);
        row.append(box, el("span", "", `${o.email} unsubscribed on ${String(o.at).slice(0, 10)}; tick to add back`));
        optedBox.append(row);
      });
      return parsed;
    };
    recipients.addEventListener("input", paintRecipients);
    addMe.addEventListener("click", () => {
      if (!parseRecipients(recipients.value).valid.includes(env.me_email.toLowerCase())) recipients.value = `${recipients.value.trim()}${recipients.value.trim() ? "\n" : ""}${env.me_email}`;
      paintRecipients();
    });
    const rf = wrap("recipients", "Recipients", recipients, "Separate addresses with a comma, a semicolon or a new line.");
    rf.append(chips, count, optedBox, addMe);
    body.append(rf);
    // schedule
    const weekday = selectOf(WEEKDAYS.map((d, i) => [String(i), d]), String(sub ? sub.weekday : 0), "Weekday");
    const day = selectOf(Array.from({ length: 28 }, (_, i) => [String(i + 1), String(i + 1)]), String(sub ? sub.day_of_month : 1), "Day of the month");
    const weekdayField = wrap("weekday", "Day of the week", weekday);
    const dayField = wrap("day_of_month", "Day of the month", day, "Day 1 covers the whole previous month");
    const showCadence = () => { weekdayField.hidden = state.cadence !== "weekly"; dayField.hidden = state.cadence !== "monthly"; };
    body.append(field("How often", segmented([["weekly", "Weekly"], ["monthly", "Monthly"]], state.cadence, (v) => { state.cadence = v; showCadence(); rename(); })), weekdayField, dayField);
    showCadence();
    const time = Object.assign(el("input", "", null, { type: "time", step: "900" }), { value: sub ? sub.send_time : "08:00" });
    body.append(wrap("send_time", "Time", time));
    const zoneList = zones();
    const here = sub ? sub.timezone : localZone();
    const zone = zoneList.length
      ? selectOf((zoneList.includes(here) ? zoneList : [here, ...zoneList]).map((z) => [z, z]), here, "Time zone")
      : Object.assign(el("input", "", null, { type: "text", maxlength: "64" }), { value: here });
    body.append(wrap("timezone", "Time zone", zone));
    const attach = selectOf([["none", "None"], ["pdf", "PDF"], ["csv", "CSV"]], sub ? sub.attach : "none", "Attach the full report");
    body.append(wrap("attach", "Attach the full report", attach, `Attachments over ${env.limits.attach_max_mb} MB are replaced by a note with a link to cvENGINE.`));

    const status = el("p", "note", "", { role: "status", "aria-live": "polite" });
    const actions = el("div", "actions");
    const cancel = el("button", "btn ghost", "Cancel", { type: "button" });
    cancel.onclick = close;
    const preview = el("button", "btn ghost", "Preview", { type: "button" });
    preview.onclick = () => {
      const scope = sub ? sub.scope : state.scope;
      openPreview(`/api/v1/reporting/digest-preview?${query(scope)}&cadence=${state.cadence}&timezone=${encodeURIComponent(zone.value)}`);
    };
    const save = el("button", "btn", "Save", { type: "button" });
    save.onclick = async () => {
      Object.values(errors).forEach((e) => { e.hidden = true; });
      status.textContent = "";
      const payload = {
        name: name.value, recipients: parseRecipients(recipients.value, 1000).valid, cadence: state.cadence, weekday: Number(weekday.value), day_of_month: Number(day.value),
        send_time: time.value, timezone: zone.value, attach: attach.value,
        confirm_opted_out: optedChecks.some((i) => i.checked),
      };
      if (!sub) Object.assign(payload, state.scope.kind === "org" ? { org: state.scope.slug } : { project: state.scope.slug });
      save.disabled = true;
      try {
        const saved = await api(sub ? "PATCH" : "POST", sub ? `${BASE}/${sub.id}` : BASE, payload);
        toast(saved.next_run_at ? `Saved. The next email goes out ${when(saved.next_run_at)}.` : "Saved.");
        close();
        env.done();
      } catch (err) {
        const key = fieldOfError(err.message);
        const target = errors[key];
        if (target) { target.textContent = err.message; target.hidden = false; } else status.textContent = err.message;
        toast(err.message, true);
        save.disabled = false;
      }
    };
    actions.append(cancel, preview, save);
    body.append(status, actions);
    paintRecipients();
  });
}

// --- the cards ------------------------------------------------------------------------------------------------------------------

function card(sub, env) {
  const box = el("div", "card report-sub");
  const head = el("div", "card-head");
  head.append(el("h3", "", sub.name));
  const [label, tone] = statusPill(sub);
  head.append(badge(label, tone));
  box.append(head);
  const meta = el("p", "note");
  meta.append(el("span", "chip", sub.scope.kind === "org" ? `Organization: ${sub.scope.name}` : sub.scope.name));
  box.append(meta);
  const lines = [
    scheduleSummary(sub),
    `To ${recipientsText(sub.recipients)}`,
    attachText(sub.attach),
    sub.enabled ? `Next email: ${nextSendText(sub.next_run_at)}` : "Next email: not scheduled",
    `Last result: ${lastResultText(sub, when)}`,
  ];
  lines.forEach((l) => box.append(el("p", "note report-line", l)));
  const testLine = lastTestText(sub.last_test, when);  // a test never changes "Last result", so it gets its own line
  if (testLine) box.append(el("p", `note report-line${sub.last_test.status === "failed" ? " msg err" : ""}`, testLine));
  if (!sub.enabled && sub.last_status === "disabled" && sub.last_error) box.append(el("p", "msg err", sub.last_error));
  const act = {
    preview: () => openPreview(`${BASE}/${sub.id}/preview`),
    test: async () => {
      if (!env.mail_ready) return toast("Outgoing mail is not set up.", true);
      const r = await api("POST", `${BASE}/${sub.id}/test`);
      toast(`A test email is being made and sent to ${r.to}. This card shows the result.`);
      env.done();
    },
    edit: () => editDialog(sub, env),
    pause: async () => {
      await api("PATCH", `${BASE}/${sub.id}`, { enabled: !sub.enabled });
      toast(sub.enabled ? "Paused." : "Resumed.");
      env.done();
    },
    remove: async () => {
      if (!(await ask(`Delete the email report '${sub.name}'? It stops at once and its history is removed.`, { title: 'Delete this email report?', ok: 'Delete' }))) return;
      await api("DELETE", `${BASE}/${sub.id}`);
      toast("Deleted.");
      env.done();
    },
  };
  const guard = (fn) => async () => { try { await fn(); } catch (err) { toast(err.message, true); } };
  const items = [["Preview", act.preview, true], ["Send test to me", act.test, false], ["Edit", act.edit, false],
    [sub.enabled ? "Pause" : "Resume", act.pause, false], ["Delete", act.remove, false]].filter(([, , readOnlyOk]) => sub.can_manage || readOnlyOk);
  if (narrow()) {
    attachRowMenu(box, sub.name, () => items.map(([text, run]) => ({ label: text, run: guard(run), danger: text === "Delete" })));
  } else {
    const row = el("div", "report-actions");
    items.forEach(([text, run]) => {
      const b = el("button", `btn ghost sm${text === "Delete" ? " danger-ghost" : ""}`, text, { type: "button" });
      if (text === "Send test to me" && !env.mail_ready) {
        b.disabled = true;
        b.title = env.mailNote;
      }
      b.addEventListener("click", guard(run));
      row.append(b);
    });
    box.append(row);
  }
  return box;
}

// --- this week's most important vulnerabilities ---------------------------------------------------------------------------------

/** One item: its title, then the hosts it affects and what to do, then the badges and one line of the advisory, the rest folded away. */
function threatRow(t) {
  const row = el("div", "report-threat");
  const href = safeLink(t.link);
  row.append(href ? el("a", "report-threat-title", t.title, { href, target: "_blank", rel: "noopener noreferrer" }) : el("b", "report-threat-title", t.title));
  row.append(el("p", `report-impact ${impactTone(t.impact)}`.trim(), threatHostsLine(t)));
  if (t.action) row.append(el("p", "report-action", t.action));
  const chips = el("div", "chips");
  (t.badges || []).forEach((b) => chips.append(el("span", "chip", b)));
  row.append(chips);
  if (t.summary) row.append(el("p", "note", t.summary));
  if (t.detail && t.detail !== t.summary) {
    const fold = el("details", "report-threat-detail", null, { "data-keep-key": `about-${(t.cve_ids || [])[0] || t.title}` });
    fold.append(el("summary", "", "About this advisory"), el("p", "", t.detail));
    if (t.cve_ids && t.cve_ids.length > 1) fold.append(el("p", "note", t.cve_ids.join(", ")));
    row.append(fold);
  }
  return row;
}

/** The card at the top of the tab: what the email's "most important vulnerabilities" section would say for the selected scope now, and the App Admin's switch. */
function threatsCard(env) {
  const box = el("div", "card report-threats");
  box.append(el("h2", "", `This week's most important vulnerabilities for ${env.scope.name}`));
  const list = el("div", "report-threat-list");
  const note = el("p", "note");
  box.append(list, note);
  list.append(waiting("Reading this week's vulnerabilities"));
  api("GET", `/api/v1/reporting/threats?${query(env.scope)}&days=7`)
    .then((data) => {
      list.textContent = "";
      // only what affects a host of this scope is sent (cveFeed.report_threats): with none, the one sentence the email says too
      if (!data.items.length) list.append(el("p", "", data.empty || "Nothing new this week affects your hosts."));
      data.items.forEach((t) => list.append(threatRow(t)));
      note.textContent = data.note || "";
    })
    .catch((err) => {
      list.textContent = "";
      list.append(couldNotRead("This week's vulnerabilities", () => {}, err.message));
    });
  if (env.isAppAdmin) {
    const row = el("label", "plan-opt", null, { for: "zero-wire-on" });
    const on = el("input", "", null, { type: "checkbox", id: "zero-wire-on" });
    const status = el("span", "note");
    row.append(on, el("span", "", "Include Cloudflare Zero Wire briefings (read every six hours from radar.cloudflare.com)"));
    box.append(row, status);
    api("GET", "/api/v1/reporting/zero-wire").then((z) => {
      on.checked = z.enabled;
      if (z.hosted_off) {
        on.disabled = true;
        status.textContent = "Off on this hosted server (CVENGINE_HOSTED_LICENSE_SAFE): the feed is CC BY-NC 4.0, for non-commercial use only.";
        return;
      }
      status.textContent = z.error ? `The last read failed: ${z.error}` : z.synced_at ? `Last read ${when(z.synced_at)}, ${z.briefings} briefing${z.briefings === 1 ? "" : "s"} kept.` : "Not read yet.";
    }).catch(() => {});
    on.addEventListener("change", async () => {
      try {
        const z = await api("PUT", "/api/v1/reporting/zero-wire", { enabled: on.checked });
        toast(z.enabled ? "Zero Wire briefings are on." : "Zero Wire briefings are off.");
      } catch (err) {
        on.checked = !on.checked;
        toast(err.message, true);
      }
    });
  }
  return box;
}

// Emergency emails.

/** The project's emergency emails (docs/NOTIFICATIONS.md): on or off, and extra addresses beside the project's people. Read from and saved to the
 * project settings; a person without a write role sees the state only. */
function emergencyCard(env, canManage) {
  const box = el("div", "card report-emergency");
  box.append(el("h2", "", `Emergency emails for ${env.scope.name}`),
    el("p", "note", "An email to this project's people when a CVE turns fire on one of its hosts: exploited or with a known exploit, and proven on the host. One email per event, a summary when several arrive together, at most four an hour. Each person can turn them off under My account."));
  const status = el("p", "note");
  box.append(status);
  const path = `/api/v1/projects/${encodeURIComponent(env.scope.slug)}/settings`;
  api("GET", path).then((data) => {
    const cfg = data.emergency_email || {};
    const on = el("input", "", null, { type: "checkbox", id: "emergency-on" });
    on.checked = !!cfg.enabled;
    on.disabled = !canManage;
    const row = el("label", "plan-opt", null, { for: "emergency-on" });
    row.append(on, el("span", "", "Send emergency emails for this project"));
    const extra = el("input", "", null, { type: "text", id: "emergency-extra", value: (cfg.recipients || []).join(", "), placeholder: "oncall@example.com", autocomplete: "off" });
    extra.disabled = !canManage;
    box.insertBefore(row, status);
    box.insertBefore(field("Extra addresses (comma separated, at most 10)", extra), status);
    const notes = [];
    if (!cfg.mail_ready) notes.push(env.mailNote || "Outgoing mail is not set up, so nothing is sent.");
    if (cfg.opted_out) notes.push(`${cfg.opted_out} extra address${cfg.opted_out === 1 ? "" : "es"} used the unsubscribe link.`);
    if (!canManage) notes.push("Only project members with write access can change this.");
    status.textContent = notes.join(" ");
    if (!canManage) return;
    const save = el("button", "btn sm", "Save", { type: "button" });
    save.addEventListener("click", async () => {
      save.disabled = true;
      const parsed = parseRecipients(extra.value, 10);
      if (parsed.invalid.length || parsed.over.length) {
        toast(parsed.invalid.length ? `Not an email address: ${parsed.invalid[0]}` : "At most 10 extra addresses.", true);
        save.disabled = false;
        return;
      }
      const recipients = parsed.valid;
      try {
        await api("PUT", path, { emergency_email: { enabled: on.checked, recipients } });
        toast(on.checked ? "Emergency emails are on for this project." : "Emergency emails are off for this project.");
      } catch (err) {
        if (/used the unsubscribe link/.test(err.message) && (await ask("An address you added used the unsubscribe link before. Add it back?", { title: "Add the address back?", ok: "Add it back", danger: false }))) {
          await api("PUT", path, { emergency_email: { enabled: on.checked, recipients, confirm_opted_out: true } }).then(() => toast("Saved")).catch((e) => toast(e.message, true));
        } else {
          toast(err.message, true);
        }
      }
      save.disabled = false;
    });
    box.insertBefore(save, status);
  }).catch((err) => { status.textContent = err.message; });
  return box;
}

/**
 * Draws the tab into ``panel``. ``env``: {scopes, scope (the selected scope of the page), me_email, isAppAdmin, limits (from the scopes route)}.
 */
export async function emailTab(panel, env) {
  const root = el("div", "report-email");
  panel.append(root);
  let everything = false;
  async function draw() {
    root.textContent = "";
    root.append(waiting("Reading the email reports"));
    let data;
    try {
      data = await api("GET", everything ? BASE : `${BASE}?${query(env.scope)}`);
    } catch (err) {
      root.textContent = "";
      root.append(couldNotRead("The email reports", draw, err.message));
      return;
    }
    root.textContent = "";
    root.append(threatsCard(env));
    const mailNote = env.isAppAdmin ? "Outgoing mail is not set up. Set it up in Settings, Email." : "Outgoing mail is not set up. Ask an App Admin to set it up; email reports are kept and start sending once it is.";
    const local = { ...env, mail_ready: data.mail_ready, limits: data.limits || env.limits, mailNote, done: draw };
    if (env.scope.kind === "project") root.append(emergencyCard({ ...env, mailNote }, !!data.can_create));
    if (!data.mail_ready) {
      root.append(emptyState({ icon: "report", tone: "warn", title: "Outgoing mail is not set up", body: mailNote.replace(/^Outgoing mail is not set up\. /, ""),
        actions: env.isAppAdmin ? [{ label: "Open Settings, Email", href: "/cve/settings/#email" }] : [] }));
    }
    const tools = el("div", "tools");
    const filter = selectOf([["scope", "This scope"], ["all", "Everything I can see"]], everything ? "all" : "scope", "Which email reports");
    filter.addEventListener("change", () => { everything = filter.value === "all"; draw(); });
    tools.append(filter);
    if (data.can_create && !everything) {
      const add = el("button", "btn", "New email report", { type: "button" });
      add.addEventListener("click", () => editDialog(null, local));
      tools.append(add);
    }
    root.append(tools);
    if (!everything && !data.can_create) {
      root.append(el("p", "note", "Only project members with write access (or an Org Admin, for a whole organization) can create email reports."));
    }
    if (!data.results.length) {
      root.append(el("p", "note", everything ? "No email reports yet." : "No email reports for this scope yet."));
      return;
    }
    data.results.forEach((sub) => root.append(card(sub, local)));
  }
  await draw();
}
