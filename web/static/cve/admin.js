// Administration: people, organizations, projects, timings, audit log. The API decides what each admin may do;
// this page just shows what it allows.
import {
  ask,
  api,
  badge,
  button,
  dialog,
  el,
  field,
  selectOf,
  shortDate,
  table,
  tabs,
  text,
  toast,
} from "/staticfiles/cve/ui.js";
import { openvasPanel } from "/staticfiles/cve/openvas-panel.js";
import { watchdogPanel } from "/staticfiles/cve/watchdog-panel.js";

import { legacyAdminTarget } from "/staticfiles/cve/admin-legacy-logic.js";
import { orgCell } from "/staticfiles/cve/admin-projects.js";
import { canSee, scopeBlock, scopeCell, scopeFilter, searchText } from "/staticfiles/cve/admin-people.js";

// The Agents tab moved: Sentinels have their own page, and the rest of its work is on the API keys page.
const moved = legacyAdminTarget(location.hash);
if (moved) location.replace(moved);

const A = "/cve/api/admin";
const root = document.getElementById("view");
let me = { is_superuser: false };
let emailReady = false; // outgoing mail is set up (Settings, Email), so a new person can be invited by email

const ROLE_OPTIONS = {
  org: [
    ["admin", "Org Admin"],
    ["user", "Org Member"],
    ["audit", "Audit (read only)"],
  ],
  project: [
    ["user", "Project Member"],
    ["audit", "Audit (read only)"],
  ],
};

function revealPassword(title, username, password, why) {
  dialog(title, (body, close) => {
    if (why)
      body.append(
        el("p", "note", `The email could not be sent (${why}).`),
      );
    body.append(
      el(
        "p",
        "note",
        `Give ${username} this temporary password. It is shown once and they must choose their own at first sign-in.`,
      ),
    );
    const box = el("input", "mono-box", null, {
      readonly: "",
      value: password,
      "aria-label": "Temporary password",
    });
    box.addEventListener("focus", () => box.select());
    body.append(box);
    const actions = el("div", "actions");
    actions.append(
      el("span", "grow"),
      button(
        "Copy",
        async () => {
          await navigator.clipboard.writeText(password);
          toast("Copied");
        },
        "btn ghost",
      ),
      button("Done", async () => close()),
    );
    body.append(actions);
  });
}

// ---------------------------------------------------------------------------- users
async function usersTab(panel) {
  const [users, orgs, projects] = await Promise.all([
    api("GET", `${A}/users`),
    api("GET", `${A}/orgs`),
    api("GET", `${A}/projects`),
  ]);
  me = users.actor;
  emailReady = !!users.email_ready;
  const tools = el("div", "tools");
  const q = text("", {
    type: "search",
    placeholder: "Search people",
    "aria-label": "Search people",
  });
  const where = scopeFilter(orgs.results, projects.results); // "Can see: any / an organization / a project"
  tools.append(
    q,
    ...(where ? [where] : []),
    button(
      "+ New person",
      () =>
        newUser(orgs.results, projects.results, () => usersTab(reset(panel))),
      "btn sm",
    ),
  );
  const list = el("div");
  panel.append(tools, list);
  const draw = () => {
    list.textContent = "";
    const term = q.value.toLowerCase();
    const rows = users.results.filter(
      (u) =>
        (!term || searchText(u).includes(term)) &&
        (!where || canSee(u, where.value, projects.results)),
    );
    if (!rows.length) {
      list.append(el("p", "empty", term || (where && where.value) ? "Nobody matches." : "Nobody here yet."));
      return;
    }
    list.append(
      table(
        [
          {
            label: "Person",
            cls: "full",
            render: (u) => {
              const b = el("div", "row-card");
              b.append(
                el("span", "cve-id", u.name),
                el(
                  "span",
                  "note",
                  `${u.username}${u.email ? ` · ${u.email}` : ""}`,
                ),
              );
              return b;
            },
          },
          { label: "Role", render: (u) => u.role_label },
          { label: "Scope", render: scopeCell },
          {
            label: "Two-step",
            render: (u) =>
              u.mfa_enabled ? badge("on", "success") : badge("off", "medium"),
          },
          ...(me.bounty_available === false
            ? [] // CVENGINE_BOUNTY=0: the feature is off on this instance, so there is nothing to show or grant
            : [
                {
                  label: "Bug bounty",
                  render: (u) =>
                    u.is_superuser
                      ? badge("always", "success")
                      : u.bugbounty_enabled
                        ? badge("authorized", "success")
                        : badge("no", "info"),
                },
              ]),
          { label: "Last sign-in", render: (u) => shortDate(u.last_login) },
          {
            label: "Status",
            render: (u) =>
              u.is_active
                ? u.invite_pending
                  ? badge("invited", "info")
                  : u.must_change_password
                  ? badge("temp password", "medium")
                  : badge("active", "success")
                : badge("disabled", "critical"),
          },
          {
            label: "",
            render: (u) =>
              button(
                "Manage",
                () =>
                  manageUser(u, orgs.results, projects.results, () =>
                    usersTab(reset(panel)),
                  ),
                "btn ghost sm",
              ),
          },
        ],
        rows,
      ),
    );
  };
  q.addEventListener("input", draw);
  if (where) where.addEventListener("change", draw);
  draw();
}
const reset = (panel) => {
  panel.textContent = "";
  return panel;
};

function scopePicker(orgs, projects) {
  const scope = selectOf([
    ["org", "Organization"],
    ["project", "One project"],
  ]);
  const target = selectOf(orgs.map((o) => [o.id, o.name]));
  const role = selectOf(ROLE_OPTIONS.org, "user");
  const sync = () => {
    const isOrg = scope.value === "org";
    target.textContent = "";
    (isOrg
      ? orgs.map((o) => [o.id, o.name])
      : projects.map((p) => [p.id, `${p.name} (${p.org_name})`])
    ).forEach(([v, t]) =>
      target.append(Object.assign(el("option", "", t), { value: v })),
    );
    role.textContent = "";
    ROLE_OPTIONS[scope.value].forEach(([v, t]) =>
      role.append(Object.assign(el("option", "", t), { value: v })),
    );
    role.value = "user";
  };
  scope.addEventListener("change", sync);
  return { scope, target, role, sync };
}

function newUser(orgs, projects, done) {
  if (!orgs.length) {
    toast("Create an organization first.", true);
    return;
  }
  dialog("New person", (body, close) => {
    const username = text("", {
      autocapitalize: "none",
      autocomplete: "off",
      spellcheck: "false",
    });
    const first = text("");
    const last = text("");
    const email = text("", { type: "email" });
    const pick = scopePicker(orgs, projects);
    pick.sync();
    const emailNote = el("p", "note", "", { style: "margin:-6px 0 12px" });
    const showNote = () => {
      emailNote.textContent = !emailReady
        ? "Outgoing mail is not set up (Settings, Email), so you will be shown a temporary password to hand over."
        : email.value.trim()
          ? "They will get an onboarding email with their username and a link to choose a password."
          : "Add an email address to send them an onboarding email; without one you will be shown a temporary password.";
    };
    email.addEventListener("input", showNote);
    showNote();
    body.append(
      field("Account name", username, "Letters, digits and . @ + - _"),
      field("First name", first),
      field("Last name", last),
      field("Email", email, null),
      emailNote,
      field("Add them to", pick.scope),
      field("Which one", pick.target),
      field("Their role", pick.role),
    );
    const actions = el("div", "actions");
    actions.append(
      el("span", "grow"),
      button("Cancel", async () => close(), "btn ghost"),
      button("Create", async () => {
        const r = await api("POST", `${A}/users`, {
          username: username.value,
          first_name: first.value,
          last_name: last.value,
          email: email.value,
          scope: pick.scope.value,
          scope_id: pick.target.value,
          role: pick.role.value,
        });
        close();
        if (r.invited) toast(`Invitation sent to ${r.email}`);
        else
          revealPassword(
            "Account created",
            r.username,
            r.temporary_password,
            r.invite_error,
          );
        done();
      }),
    );
    body.append(actions);
  });
}

function manageUser(u, orgs, projects, done) {
  dialog(u.name, (body, close) => {
    const first = text(u.first_name);
    const last = text(u.last_name);
    const email = text(u.email, { type: "email" });
    body.append(
      el(
        "p",
        "note",
        `${u.username} · joined ${shortDate(u.date_joined)} · last sign-in ${shortDate(u.last_login)}`,
      ),
      scopeBlock(u),
      field("First name", first),
      field("Last name", last),
      field("Email", email),
      button(
        "Save details",
        async () => {
          await api("PATCH", `${A}/users/${u.id}`, {
            first_name: first.value,
            last_name: last.value,
            email: email.value,
          });
          toast("Saved");
          done();
        },
        "btn sm",
      ),
    );
    body.append(el("h2", "", "Access", { style: "margin-top:20px" }));
    if (!u.memberships.length)
      body.append(
        el(
          "p",
          "note",
          u.is_superuser
            ? "App Admin: access to everything."
            : "No access yet.",
        ),
      );
    u.memberships.forEach((m) => {
      const row = el("div", "access-row");
      row.append(
        el("span", "kind", m.kind),
        el("span", "", m.scope_name),
        badge(m.label),
      );
      row.append(
        button(
          "Remove",
          async () => {
            await api("DELETE", `${A}/memberships/${m.kind}/${m.id}`);
            toast("Removed");
            close();
            done();
          },
          "btn ghost sm",
        ),
      );
      body.append(row);
    });
    if (!u.is_superuser) {
      const pick = scopePicker(orgs, projects);
      pick.sync();
      const add = el("div", "add-access");
      add.append(
        pick.scope,
        pick.target,
        pick.role,
        button(
          "Add access",
          async () => {
            await api("POST", `${A}/memberships`, {
              user_id: u.id,
              scope: pick.scope.value,
              scope_id: pick.target.value,
              role: pick.role.value,
            });
            toast("Access updated");
            close();
            done();
          },
          "btn sm",
        ),
      );
      body.append(add);
    }
    if (me.is_superuser && me.bounty_available !== false) {
      body.append(el("h2", "", "Bug bounty", { style: "margin-top:20px" }));
      if (u.is_superuser) {
        body.append(el("p", "note", "App Admins always have bug bounty access."));
      } else {
        body.append(
          el(
            "p",
            "note",
            u.bugbounty_enabled
              ? `${u.username} is authorized. They can browse programs, work them and send reports from their own HackerOne account.`
              : `${u.username} is not authorized. Only an App Admin can authorize bug bounty, because reports and scope data go to outside platforms.`,
          ),
          button(
            u.bugbounty_enabled ? "Withdraw bug bounty access" : "Authorize bug bounty",
            async () => {
              if (
                !u.bugbounty_enabled &&
                !(await ask(
                  `${u.username} will get the Bug bounty page: program scope, importing it as targets, and sending reports to platforms under their own account. This is written to the audit log.`,
                  { title: `Authorize bug bounty for ${u.username}?`, ok: "Authorize", danger: false },
                ))
              )
                return;
              await api("PUT", `${A}/users/${u.id}/bug-bounty`, {
                enabled: !u.bugbounty_enabled,
              });
              toast(u.bugbounty_enabled ? "Bug bounty access withdrawn" : "Bug bounty authorized");
              close();
              done();
            },
            "btn ghost sm",
          ),
        );
      }
    }
    body.append(el("h2", "", "Account", { style: "margin-top:20px" }));
    const row = el("div", "actions", null, { style: "flex-wrap:wrap" });
    if (emailReady && u.email && u.must_change_password)
      row.append(
        button(
          "Send the link again",
          async () => {
            const r = await api("POST", `${A}/users/${u.id}/resend-invite`);
            close();
            if (r.invited) toast(`Invitation sent to ${u.email}`);
            else
              revealPassword(
                "Invitation not sent",
                u.username,
                r.temporary_password,
                r.invite_error,
              );
            done();
          },
          "btn ghost sm",
        ),
      );
    row.append(
      button(
        "Reset password",
        async () => {
          const byEmail = emailReady && u.email;
          if (
            !(await ask(
              byEmail
                ? `${u.username} will be signed out everywhere and locked out of the old password. They are emailed a link at ${u.email} to choose a new one.`
                : `${u.username} will be signed out everywhere and given a temporary password.`,
              { title: `Reset the password for ${u.username}?`, ok: "Reset password" },
            ))
          )
            return;
          const r = await api("POST", `${A}/users/${u.id}/reset-password`);
          close();
          if (r.invited) toast(`Reset link sent to ${r.email}`);
          else
            revealPassword(
              "Password reset",
              r.username,
              r.temporary_password,
              r.invite_error,
            );
          done();
        },
        "btn ghost sm",
      ),
      button(
        u.mfa_enabled ? "Reset two-step sign-in" : "Two-step is off",
        async () => {
          if (!u.mfa_enabled) return;
          if (!(await ask("They can set it up again afterwards.", { title: `Turn off two-step sign-in for ${u.username}?`, ok: "Turn off" }))) return;
          await api("POST", `${A}/users/${u.id}/reset-mfa`);
          toast("Two-step sign-in reset");
          close();
          done();
        },
        "btn ghost sm",
      ),
      button(
        u.is_active ? "Disable account" : "Enable account",
        async () => {
          await api("PATCH", `${A}/users/${u.id}`, { is_active: !u.is_active });
          toast(u.is_active ? "Account disabled" : "Account enabled");
          close();
          done();
        },
        "btn ghost sm",
      ),
    );
    if (me.is_superuser && u.id !== me.id) {
      row.append(
        button(
          "Delete account",
          async () => {
            if (
              window.prompt(
                `Type ${u.username} to delete this account permanently.`,
              ) !== u.username
            )
              return;
            await api("DELETE", `${A}/users/${u.id}`);
            toast("Account deleted");
            close();
            done();
          },
          "btn ghost sm",
        ),
      );
    }
    body.append(row);
    const actions = el("div", "actions");
    actions.append(
      el("span", "grow"),
      button("Close", async () => close(), "btn ghost"),
    );
    body.append(actions);
  });
}

// ---------------------------------------------------------------------------- organizations
function openOrgApiKeys(o) {
  dialog(`${o.name}: API keys`, (body, close) => {
    body.append(
      el(
        "p",
        "note",
        "Shared across every project in this organization. A project may set its own key instead, which overrides this one for that project only.",
      ),
    );
    const list = el("div");
    body.append(list);
    async function draw() {
      list.textContent = "";
      const data = await api("GET", `${A}/orgs/${o.id}/api-keys`);
      data.results.filter((svc) => !(svc.retired && !svc.configured)).forEach((svc) => {
        const row = el("div", "access-row");
        row.append(el("span", "", svc.label));
        if (svc.configured) row.append(badge("configured", "success"));
        if (svc.retired) row.append(badge("retired", "queued"), el("span", "note", svc.retired));
        else if (svc.used_by_sync) row.append(el("span", "note", "read by the scheduled sync"));
        else if (!svc.used_in_scans) row.append(el("span", "note", "not used by scans yet"));
        row.append(
          button(
            svc.retired ? "Remove" : svc.configured ? "Edit" : "Configure",
            () => openOrgApiKeyEditor(o, svc, draw),
            "btn ghost sm",
          ),
        );
        list.append(row);
      });
    }
    draw();
    const actions = el("div", "actions");
    actions.append(
      el("span", "grow"),
      button("Close", async () => close(), "btn ghost"),
    );
    body.append(actions);
  });
}

// "Addresses we must never scan": a plain list of IPv4/IPv6 addresses and networks the server never sends work to, whatever name leads there.
// The AI review policy of one organization or project (issue 1159): plain text the AI reviewer gets after the built-in rules. A person writes
// it here; the API refuses an agent. Empty clears it.
function openReviewPolicy(title, url) {
  dialog(title, async (body, close) => {
    body.append(
      el(
        "p",
        "note",
        "Optional plain text for the AI reviewer of this scope, added after the built-in rules (those still decide how scanned data is treated and the answer format). The most specific policy wins: project over organization over server. Leave it empty for none. A change asks the AI reviewer again about this scope's findings, within the daily limits.",
      ),
    );
    const area = el("textarea", "", null, { rows: "8", maxlength: "4000", "aria-label": title });
    body.append(field("Review policy (4000 characters at most)", area));
    const current = await api("GET", url);
    area.value = current.text || "";
    const actions = el("div", "actions");
    actions.append(
      button(
        "Save",
        async () => {
          const saved = await api("PUT", url, { text: area.value });
          toast(saved.hash ? "Review policy saved" : "Review policy cleared");
          close();
        },
        "btn sm",
      ),
    );
    body.append(actions);
  });
}

function openOrgExcludedAddresses(o) {
  dialog(`${o.name}: addresses we must never scan`, (body, close) => {
    body.append(
      el(
        "p",
        "note",
        "Nothing is scanned at these addresses, and nothing is scanned at a host name that resolves to one. Private ranges are fine. If this list cannot be read, no address work runs. Adding an entry cancels the work already waiting for it.",
      ),
    );
    const list = el("div");
    body.append(list);
    async function draw() {
      list.textContent = "";
      const data = await api("GET", `${A}/orgs/${o.id}/excluded-addresses`);
      const own = data.this_server;
      if (own && (own.names.length || own.addresses.length)) {
        // this cvENGINE server is never scanned, for every organization: shown here, never removable
        if (own.names.length) {
          const row = el("div", "access-row");
          row.append(el("code", "", own.names.join(", ")), el("span", "note", `${own.label} (its names)`));
          list.append(row);
        }
        (own.address_reasons || own.addresses.map((a) => ({ address: a, reason: "" }))).forEach((r) => {
          const row = el("div", "access-row");
          row.append(el("code", "", r.address), el("span", "note", r.reason ? `${own.label}: ${r.reason}` : own.label));
          list.append(row);
        });
      }
      (own && own.not_denied || []).forEach((r) => {
        // the server's name resolves here, but the address is shared (a CDN edge), so other sites on it stay scannable
        const row = el("div", "access-row");
        row.append(el("code", "", r.address), el("span", "note", `Not excluded: ${r.reason}`));
        list.append(row);
      });
      if (!data.results.length) list.append(el("p", "empty", "No addresses listed."));
      data.results.forEach((r) => {
        const row = el("div", "access-row");
        row.append(el("code", "", r.cidr), el("span", "note", r.note || ""));
        row.append(
          button(
            "Remove",
            async () => {
              if (!(await ask("Scans may reach this address again.", { title: `Remove ${r.cidr}?`, ok: "Remove" }))) return;
              await api("DELETE", `${A}/orgs/${o.id}/excluded-addresses/${r.id}`);
              toast("Removed");
              draw();
            },
            "btn ghost sm",
          ),
        );
        list.append(row);
      });
      list.append(el("p", "note", `${data.results.length} of at most ${data.limit} entries`));
    }
    const cidr = text("", { placeholder: "198.51.100.7 or 198.51.100.0/24 or 2001:db8::/48", maxlength: "64", autocomplete: "off", spellcheck: "false" });
    const note = text("", { placeholder: "why (optional)", maxlength: "300" });
    body.append(field("Address or network", cidr), field("Note", note));
    async function add(confirm_broad) {
      const r = await api("POST", `${A}/orgs/${o.id}/excluded-addresses`, { cidr: cidr.value, note: note.value, confirm_broad });
      toast(r.cancelled_tasks ? `Added; ${r.cancelled_tasks} waiting task(s) canceled` : "Added");
      cidr.value = "";
      note.value = "";
      draw();
    }
    const actions = el("div", "actions");
    actions.append(
      el("span", "grow"),
      button("Close", async () => close(), "btn ghost"),
      button("Add", async () => {
        try {
          await add(false);
        } catch (e) {
          if (!String(e.message).includes("confirm it to add it")) throw e;
          if (await ask(e.message, { title: "Add a very large network?", ok: "Add it" })) await add(true);
        }
      }),
    );
    body.append(actions);
    draw();
  });
}

function openOrgApiKeyEditor(o, svc, onSaved) {
  dialog(`${o.name}: ${svc.label}`, (body, close) => {
    if (svc.retired) body.append(el("p", "note", svc.retired));
    const inputs = (svc.retired ? [] : svc.fields).map((f) => {
      const input = text("", {
        type: f.secret ? "password" : "text",
        autocomplete: "off",
        spellcheck: "false",
        placeholder:
          f.secret && svc.set[f.name] ? "saved (leave blank to keep)" : "",
      });
      body.append(field(f.label, input));
      return { name: f.name, input };
    });
    const actions = el("div", "actions");
    const remove = button(
      "Remove",
      async () => {
        await api("DELETE", `${A}/orgs/${o.id}/api-keys/${svc.service}`);
        toast(`${svc.label} key removed`);
        close();
        onSaved();
      },
      "btn ghost",
    );
    remove.style.display = svc.configured ? "" : "none";
    const cancel = el("button", "btn ghost", "Cancel", { type: "button" });
    cancel.onclick = close;
    actions.append(
      remove,
      el("span", "grow"),
      cancel,
      ...(svc.retired ? [] : [button("Save", async () => {
        const values = Object.fromEntries(
          inputs.map((i) => [i.name, i.input.value]).filter(([, v]) => v),
        );
        await api("PUT", `${A}/orgs/${o.id}/api-keys/${svc.service}`, values);
        toast(`${svc.label} key saved`);
        close();
        onSaved();
      })]),
    );
    body.append(actions);
  });
}

async function orgsTab(panel) {
  const orgs = (await api("GET", `${A}/orgs`)).results;
  const tools = el("div", "tools");
  if (me.is_superuser) {
    tools.append(
      button(
        "+ New organization",
        async () => {
          const name = window.prompt("Organization name");
          if (!name) return;
          await api("POST", `${A}/orgs`, { name });
          toast("Organization created");
          orgsTab(reset(panel));
        },
        "btn sm",
      ),
    );
  }
  panel.append(tools);
  if (!orgs.length) panel.append(el("p", "empty", "No organizations."));
  orgs.forEach((o) => {
    const card = el("section", "card org-card");
    if (o.deleting) {
      // the background job is removing it: no actions, and the card goes when it is done (watchDeletions)
      card.append(el("h2", "", `Deleting ${o.name}...`));
      card.dataset.deleting = String(o.id);
      panel.append(card);
      return;
    }
    card.append(el("h2", "", o.name));
    card.append(
      el(
        "p",
        "note",
        `${o.members} member${o.members === 1 ? "" : "s"}, ${o.admins} admin${o.admins === 1 ? "" : "s"}, ${o.projects.length} project${o.projects.length === 1 ? "" : "s"}`,
      ),
    );
    const projects = el("div", "chips");
    o.projects.forEach((p) => projects.append(el("span", "chip", p.name)));
    card.append(projects);
    const row = el("div", "actions", null, {
      style: "flex-wrap:wrap;margin-top:12px",
    });
    row.append(
      button(
        o.require_mfa
          ? "Two-step required: turn off"
          : "Require two-step sign-in",
        async () => {
          await api("PATCH", `${A}/orgs/${o.id}`, {
            require_mfa: !o.require_mfa,
          });
          toast("Updated");
          orgsTab(reset(panel));
        },
        "btn ghost sm",
      ),
      button(
        "Rename",
        async () => {
          const name = window.prompt("New name", o.name);
          if (!name || name === o.name) return;
          await api("PATCH", `${A}/orgs/${o.id}`, { name });
          toast("Renamed");
          orgsTab(reset(panel));
        },
        "btn ghost sm",
      ),
      button("API keys", () => openOrgApiKeys(o), "btn ghost sm"),
      button("Review policy", () => openReviewPolicy(`${o.name}: review policy`, `${A}/orgs/${o.id}/review-policy`), "btn ghost sm"),
      button("Addresses we must never scan", () => openOrgExcludedAddresses(o), "btn ghost sm"),
    );
    if (me.is_superuser) {
      row.append(
        button(
          "Delete organization",
          async () => {
            if (
              window.prompt(
                `Type ${o.name} to delete this organization${o.projects.length ? " AND its projects, targets, scans and findings" : ""}.`,
              ) !== o.name
            )
              return;
            await api("DELETE", `${A}/orgs/${o.id}`, {
              confirm: o.name,
              delete_projects: true,
            });
            toast(`Deleting ${o.name}...`);
            orgsTab(reset(panel));
          },
          "btn ghost sm",
        ),
      );
    }
    card.append(row);
    panel.append(card);
  });
  watchDeletions(panel, "orgs");
}

// A project or organization being deleted is listed as "Deleting NAME..." while the background job removes its rows (cveFeed.tenant_delete).
// Every few seconds the list is read again and the row of each one that is gone is taken out of the page; nothing else on it is redrawn.
function watchDeletions(panel, path) {
  const check = async () => {
    const marks = [...panel.querySelectorAll("[data-deleting]")];
    if (!marks.length || !panel.isConnected) return;
    let data;
    try {
      data = await api("GET", `${A}/${path}`);
    } catch (_) {
      setTimeout(check, 15000);
      return;
    }
    const still = new Set(data.results.filter((r) => r.deleting).map((r) => String(r.id)));
    marks.forEach((m) => {
      if (!still.has(m.dataset.deleting)) (m.closest("tr, section") || m).remove();
    });
    setTimeout(check, 5000);
  };
  setTimeout(check, 5000);
}

// ---------------------------------------------------------------------------- projects
async function projectsTab(panel) {
  const [projects, orgs] = await Promise.all([
    api("GET", `${A}/projects`),
    api("GET", `${A}/orgs`),
  ]);
  const tools = el("div", "tools");
  tools.append(
    button(
      "+ New project",
      () => {
        if (!orgs.results.length) {
          toast("You do not administer an organization.", true);
          return;
        }
        dialog("New project", (body, close) => {
          const name = text("");
          const org = selectOf(orgs.results.map((o) => [o.id, o.name]));
          body.append(field("Project name", name), field("Organization", org));
          const actions = el("div", "actions");
          actions.append(
            el("span", "grow"),
            button("Cancel", async () => close(), "btn ghost"),
            button("Create", async () => {
              await api("POST", `${A}/projects`, {
                name: name.value,
                org_id: org.value,
              });
              toast("Project created");
              close();
              projectsTab(reset(panel));
            }),
          );
          body.append(actions);
        });
      },
      "btn sm",
    ),
  );
  panel.append(tools);
  if (!projects.results.length) {
    panel.append(el("p", "empty", "No projects yet."));
    return;
  }
  panel.append(
    table(
      [
        {
          label: "Project",
          render: (p) => {
            if (!p.deleting) return p.name;
            const line = el("span", "note", `Deleting ${p.name}...`);
            line.dataset.deleting = String(p.id);
            return line;
          },
        },
        // with two or more organizations: a choice and Save, which moves the whole project (admin-projects.js); the page then loads again,
        // so the top bar's organization and project choices show where it went
        { label: "Organization", render: (p) => orgCell(p, orgs.results, () => location.reload()) },
        {
          label: "",
          render: (p) => {
            const box = el("div", "row-actions");
            if (p.deleting) return box; // being deleted: nothing to open or delete
            box.append(
              Object.assign(el("a", "btn ghost sm", "Open"), {
                href: `/cve/${p.slug}/targets/`,
                style:
                  "display:inline-flex;align-items:center;text-decoration:none",
              }),
              button(
                "Review policy",
                () => openReviewPolicy(`${p.name}: review policy`, `${A}/projects/${p.id}/review-policy`),
                "btn ghost sm",
              ),
              button(
                "Delete",
                async () => {
                  if (
                    window.prompt(
                      `Type ${p.name} to delete this project with all its targets, scans and findings. This cannot be undone.`,
                    ) !== p.name
                  )
                    return;
                  await api("DELETE", `${A}/projects/${p.id}`, {
                    confirm: p.name,
                  });
                  toast(`Deleting ${p.name}...`);
                  projectsTab(reset(panel));
                },
                "btn ghost sm",
              ),
            );
            return box;
          },
        },
      ],
      projects.results,
    ),
  );
  watchDeletions(panel, "projects");
}

// ---------------------------------------------------------------------------- timings (App Admin)
async function timingsTab(panel) {
  const t = await api("GET", `${A}/timings`);
  const fields = [
    ["cve_sync_minutes", "Read the CVE feed every (minutes)"],
    ["hygiene_hour_utc", "Daily certificate and email check at (hour, UTC)"],
    ["ct_watch_minutes", "Re-check certificate transparency every (minutes)"],
    ["discovery_timeout_hours", "Longest a discovery may run (hours)"],
    ["nuclei_timeout_hours", "Longest a nuclei scan may run (hours)"],
  ];
  const inputs = {};
  const card = el("section", "card");
  card.style.maxWidth = "560px";
  card.append(
    el("h2", "", "Timings"),
    el(
      "p",
      "note",
      "Schedules apply immediately. Run limits apply to the next scan.",
    ),
  );
  fields.forEach(([k, label]) => {
    inputs[k] = text(t[k], {
      type: "number",
      min: t.limits[k][0],
      max: t.limits[k][1],
    });
    card.append(
      field(
        label,
        inputs[k],
        `Between ${t.limits[k][0]} and ${t.limits[k][1]}.`,
      ),
    );
  });
  // a lookup crt.sh cannot answer asks Cert Spotter instead (cveFeed/ctmonitor.py)
  const fallback = el("input", "", null, {
    type: "checkbox",
    "aria-label": "CT fallback source",
  });
  fallback.checked = !!t.ct_fallback_source;
  const fallbackLabel = el("label", "", " CT fallback source (Cert Spotter)");
  fallbackLabel.prepend(fallback);
  card.append(
    field(
      "Certificate transparency",
      fallbackLabel,
      t.hosted_license_safe
        ? "Off on this hosted server: CVENGINE_HOSTED_LICENSE_SAFE keeps Cert Spotter off, because its API without a key is for personal or evaluation use."
        : t.ct_fallback_forced_off
        ? "Off on this server: CVENGINE_CT_FALLBACK turns it off whatever this box says."
        : "When crt.sh cannot answer, ask Cert Spotter (a few lookups an hour) so new hosts are still found.",
    ),
  );
  if (t.ct_watch_status) card.append(el("p", "note", t.ct_watch_status));
  card.append(
    button("Save timings", async () => {
      await api("PUT", `${A}/timings`, {
        ...Object.fromEntries(fields.map(([k]) => [k, inputs[k].value])),
        ct_fallback_source: fallback.checked,
      });
      toast("Timings saved");
    }),
  );
  panel.append(card);
}

// ---------------------------------------------------------------------------- audit
async function auditTab(panel) {
  const rows = (await api("GET", `${A}/audit`)).results;
  if (!rows.length) panel.append(el("p", "empty", "Nothing has been changed yet."));
  else panel.append(
    table(
      [
        { label: "When", render: (r) => shortDate(r.at) },
        { label: "Who", render: (r) => r.actor },
        { label: "What", render: (r) => r.action },
        { label: "On", render: (r) => r.target || "-" },
      ],
      rows,
    ),
  );
  if (me.is_superuser) await apiCallsSection(panel);
}

// The REST call log (App Admins): every request an API key made on /api/v1/, refused ones included. No query strings or bodies are kept.
async function apiCallsSection(panel) {
  const box = el("div");
  const key = el("input", "", null, { type: "number", min: "1", placeholder: "Key ID", "aria-label": "API key ID" });
  const refused = el("input", "", null, { type: "checkbox", "aria-label": "Refused only" });
  const refusedLabel = el("label", "note", "Refused only ");
  refusedLabel.prepend(refused);
  const output = el("div");
  async function load() {
    const params = new URLSearchParams();
    if (key.value.trim()) params.set("token", key.value.trim());
    if (refused.checked) params.set("refused", "1");
    const data = await api("GET", `${A}/api-calls?${params}`);
    if (!panel.isConnected) return;
    output.textContent = "";
    const limit = data.read_limit;
    output.append(el("p", "note", `Kept ${data.retention_days} days. Read limit per key: ${limit.window_limit || "no limit"} in ${limit.window_seconds} seconds, ${limit.daily_limit || "no limit"} a day.`));
    if (!data.results.length) {
      output.append(el("p", "empty", "No API key requests yet."));
      return;
    }
    output.append(table([
      { label: "When", render: (r) => shortDate(r.at) },
      { label: "Key", render: (r) => `${r.token_name || "-"} (#${r.token_id ?? "-"})` },
      { label: "Who", render: (r) => r.username || "-" },
      { label: "Request", render: (r) => `${r.method} ${r.path}` },
      { label: "Status", render: (r) => badge(String(r.status), r.status >= 400 ? "failed" : "") },
      { label: "Time", render: (r) => `${r.duration_ms} ms` },
    ], data.results));
  }
  box.append(el("h3", "", "API key requests"), el("div", "tools"));
  box.lastChild.append(key, refusedLabel, button("Apply filters", () => load(), "btn sm"));
  box.append(output);
  panel.append(box);
  await load();
}

async function activityTab(panel) {
  const controls = el("div", "tools");
  const search = el("input", "", null, { type: "search", placeholder: "Search message or CVE", "aria-label": "Search activity" });
  const project = el("input", "", null, { type: "search", placeholder: "Project slug", "aria-label": "Project slug" });
  const stage = el("input", "", null, { type: "search", placeholder: "Stage", "aria-label": "Activity stage" });
  const job = el("input", "", null, { type: "number", min: "1", placeholder: "Job ID", "aria-label": "Job ID" });
  const finding = el("input", "", null, { type: "number", min: "1", placeholder: "Finding ID", "aria-label": "Finding ID" });
  const errors = el("input", "", null, { type: "checkbox", "aria-label": "Errors only" });
  const errorsLabel = el("label", "note", "Errors only ");
  errorsLabel.prepend(errors);
  const output = el("div");
  let page = 1;
  let requestNumber = 0;
  async function load(reset = true) {
    if (reset) { page = 1; output.textContent = ""; }
    const current = ++requestNumber;
    const params = new URLSearchParams({ page: String(page), page_size: "100" });
    for (const [key, input] of [["q", search], ["project", project], ["stage", stage],
                               ["job_id", job], ["finding_id", finding]]) {
      if (input.value.trim()) params.set(key, input.value.trim());
    }
    if (errors.checked) params.set("errors", "1");
    const data = await api("GET", `${A}/activity?${params}`);
    if (current !== requestNumber || !panel.isConnected) return;
    output.querySelector(".activity-more")?.remove();
    if (!data.results.length && page === 1) output.append(el("p", "empty", "No matching retained activity."));
    if (data.results.length) output.append(table([
      { label: "When", render: (r) => shortDate(r.at) },
      { label: "Project", render: (r) => r.project || "System" },
      { label: "Stage", render: (r) => r.kind },
      { label: "Status", render: (r) => badge(r.status, r.status === "failed" ? "failed" : "") },
      { label: "Activity", render: (r) => r.message },
      { label: "Diagnostic", render: (r) => {
        if (!r.diagnostic) return r.status === "failed" ? "Not captured by this worker version" : "-";
        const details = el("details");
        const safe = JSON.stringify(r.diagnostic, null, 2);
        details.append(el("summary", "", "View safe worker trace"), el("pre", "", safe),
          button("Copy diagnostic", async () => {
            await navigator.clipboard.writeText(safe);
            toast("Diagnostic copied");
          }, "btn ghost sm"));
        return details;
      } },
    ], data.results));
    if (page * data.page_size < data.count) {
      const more = button("Load older", () => { page += 1; load(false); }, "btn ghost sm activity-more");
      output.append(more);
    }
  }
  controls.append(search, project, stage, job, finding, errorsLabel,
    button("Apply filters", () => load(), "btn sm"), button("Refresh latest", () => load(), "btn ghost sm"));
  panel.append(controls, el("p", "note", "Shows retained activity. Older entries trimmed by previous versions cannot be recovered."), output);
  await load();
}

async function healthTab(panel) {
  const output = el("div");
  const refresh = button("Refresh health", load, "btn sm");
  panel.append(el("p", "note", "Worker counts are a short live inspection. Beat dispatch times come from the schedule database; this page cannot prove that the Beat process is alive."), refresh, output);
  async function load() {
    const data = await api("GET", `${A}/health`);
    if (!panel.isConnected) return;
    output.textContent = "";
    output.append(el("h3", "", "Workers"), el("p", "note", `Inspection: ${data.workers_state}. ${data.worker_note || ""}`));
    if (data.workers.length) output.append(table([
      { label: "Worker", render: (r) => r.worker },
      { label: "Required queue", render: (r) => r.queue },
      { label: "Consuming", render: (r) => r.consuming === null ? "unknown" : r.consuming ? "yes" : "no" },
      { label: "Active", render: (r) => r.active === null ? "unknown" : String(r.active) },
    ], data.workers));
    output.append(el("h3", "", "Pending work"), table([
      { label: "Kind", render: (r) => r[0].replaceAll("_", " ") },
      { label: "Pending", render: (r) => String(r[1].pending) },
      { label: "Oldest", render: (r) => shortDate(r[1].oldest) },
    ], Object.entries(data.jobs).filter(([kind]) => kind !== "scans")));
    output.append(el("p", "note", `${data.jobs.scans.pending} scans queued; ${data.jobs.scans.running} running.`));
    const archived = data.archive_rediscovery;
    if (archived) {
      output.append(el("h3", "", "Archived asset rediscovery"));
      output.append(el("p", "note", `${archived.archived_hosts} hosts currently archived. ${archived.run_id ?
        `Daily run #${archived.run_id}: ${archived.status}; ${archived.checked} visited (started with ${archived.total_at_start}), ${archived.reactivated} reactivated, ${archived.deferred} deferred, ${archived.errors} errors. ${archived.finished_at ? `Finished ${shortDate(archived.finished_at)}.` : "More work may remain."}` :
        "No daily check has run yet."}`));
    }
    const inactive = data.inactive_archive_review;
    if (inactive) {
      output.append(el("h3", "", "Inactive host review"));
      output.append(el("p", "note", `${inactive.retired_unarchived} retired hosts remain active in inventory. ${inactive.run_id ?
        `Daily run #${inactive.run_id}: ${inactive.status}; ${inactive.checked} checked, ${inactive.archived} archived, ${inactive.reactivated} reappeared, ${inactive.deferred} deferred, ${inactive.errors} errors. Cursor ${inactive.cursor}.` :
        "No daily inactive-host review has run yet."} Archival needs repeated negative observations at least 30 days apart; pinning prevents it.`));
    }
    output.append(el("h3", "", "Scheduled dispatch"), table([
      { label: "Task", render: (r) => r.name },
      { label: "Queue", render: (r) => r.queue },
      { label: "Last dispatch", render: (r) => shortDate(r.last_dispatch) },
      { label: "Next due", render: (r) => r.next_due ? `${shortDate(r.next_due)}${r.next_due_state === "past_due_unconfirmed" ? " · past due; dispatch unconfirmed" : ""}` : "unknown" },
      { label: "Count", render: (r) => String(r.dispatch_count) },
    ], data.schedules));
    for (const status of ["running", "done", "failed"]) {
      const row = data.last_activity[status];
      output.append(el("p", "note", `Last ${status} activity: ${row ? `${row.stage} at ${shortDate(row.at)}` : "none retained"}`));
    }
  }
  await load();
}

(async () => {
  try {
    me = (await api("GET", `${A}/users`)).actor;
  } catch (err) {
    root.append(el("p", "msg err", err.message));
    return;
  }
  const defs = {
    users: { label: "People", open: usersTab },
    orgs: { label: "Organizations", open: orgsTab },
    projects: { label: "Projects", open: projectsTab },
  };
  if (me.is_superuser) defs.timings = { label: "Timings", open: timingsTab };
  if (me.is_superuser) defs.health = { label: "Scheduler detail", open: healthTab };
  if (me.is_superuser) defs.watchdog = { label: "Watchdog", open: watchdogPanel };
  defs.openvas = { label: "OpenVAS", open: openvasPanel };
  defs.audit = { label: "Audit log", open: auditTab };
  defs.activity = { label: "Activity and errors", open: activityTab };
  document.getElementById("admin-sub").textContent = me.is_superuser
    ? "You are an App Admin: everything is yours."
    : "You administer the organizations shown here.";
  tabs(root, defs, "users");
})();
