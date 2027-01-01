// OpenVAS, as simple as it can be: say what to scan. Used by Settings > OpenVAS (App Admins) and Administration > OpenVAS (App Admins and Org Admins).
// The server decides what a person may choose (the organizations they administer); this page only shows it. Switching a choice on switches the
// add-on on, so there is nothing to type here. Everything from the server is set with textContent.
import { api, badge, button, el, toast } from "/staticfiles/cve/ui.js";

const A = "/cve/api/admin/openvas";
const TONE = { off: "queued", ready: "success" };

function statusCard(data, redraw) {
  const e = data.engine;
  const c = el("div", "card ov-status");
  const head = el("div", "ov-head");
  const locked = e.state === "off" && !e.can_switch;
  head.append(el("h2", "", "OpenVAS scanner"), badge(locked ? "Disabled by App Admin" : e.headline, TONE[e.state] || ""));
  c.append(head);
  if (e.detail) c.append(el("p", "note", e.detail));
  if (e.state === "off" && e.can_switch) {
    c.append(
      el(
        "p",
        "note",
        "OpenVAS is a second vulnerability scanner that looks deeper than the built-in checks. The scan runs on a Sentinel, not on this server, and it scans slowly on purpose, a few hosts at a time, without denial-of-service or brute-force tests. Switching it on lets Sentinels that run OpenVAS scan; organization admins can then choose what it scans.",
      ),
    );
  }
  const actions = el("div", "ov-actions");
  if (e.state === "off" && e.can_switch) {
    actions.append(
      button("Switch on", async () => {
        await api("PUT", A, { enabled: true });
        await redraw();
      }),
    );
  }
  if (e.enabled && e.can_switch) {
    actions.append(
      button("Switch off", async () => {
        await api("PUT", A, { enabled: false });
        toast("OpenVAS is switched off. Your choices are kept.");
        await redraw();
      }, "btn ghost"),
    );
  }
  if (actions.children.length) c.append(actions);
  return c;
}

// The line beside a project. Only the status says whether the scan failed: a finished one has a remark too when it did not cover everything.
export function lastScanText(run) {
  if (run.status === "failed") return `last scan failed${run.error ? `: ${run.error}` : ""}`;
  if (run.status === "running") return `last scan running (${run.progress}%)`;
  return `last scan ${run.status}${run.error ? `: ${run.error}` : ""}`;
}

function projectRow(org, project, save, on) {
  const id = `ov-p${project.id}`;
  const row = el("label", "ov-row", null, { for: id });
  const box = el("input", "", null, { type: "checkbox", id });
  box.checked = project.enabled; // what the sweep does: the project's own choice, or its organization's unless the project was unticked
  box.disabled = !on;
  box.onchange = () => save({ projects: { [project.id]: box.checked } });
  const text = el("span", "ov-name");
  text.append(el("span", "", project.name));
  if (project.via_org) text.append(el("span", "note", "covered by the organization; untick to leave it out"));
  else if (project.excluded && org.enabled) text.append(el("span", "note", "left out of the organization's scan"));
  else if (project.last_run) text.append(el("span", "note", lastScanText(project.last_run)));
  row.append(box, text);
  return row;
}

function orgCard(org, save, on) {
  const c = el("div", "card ov-org");
  const id = `ov-o${org.id}`;
  const head = el("label", "ov-row ov-org-head", null, { for: id });
  const box = el("input", "", null, { type: "checkbox", id });
  box.checked = org.enabled;
  box.disabled = !on;
  box.onchange = () => save({ orgs: { [org.id]: box.checked } });
  const name = el("span", "ov-name");
  name.append(el("b", "", org.name), el("span", "note", `Scan every project in ${org.name}, including ones added later`));
  head.append(box, name);
  c.append(head);
  if (org.projects.length) {
    const list = el("div", "ov-projects");
    org.projects.forEach((p) => list.append(projectRow(org, p, save, on)));
    c.append(list);
  } else c.append(el("p", "note", "This organization has no projects yet."));
  return c;
}

export async function openvasPanel(mount) {
  const wrap = el("div", "ov");
  mount.append(wrap);
  const draw = (data) => {
    wrap.textContent = "";
    const save = async (change) => {
      try {
        draw(await api("PUT", A, change));
        toast("Saved");
      } catch (err) {
        toast(err.message, true);
        await redraw();
      }
    };
    wrap.append(statusCard(data, redraw));
    if (!data.engine.enabled && !data.engine.can_switch) return;
    if (!data.orgs.length) {
      wrap.append(el("p", "note", "You do not administer any organization, so there is nothing to choose here."));
    } else {
      wrap.append(el("h3", "ov-h", data.who === "app_admin" ? "What should it scan?" : "What should it scan in your organizations?"));
      wrap.append(el("p", "note", "Pick whole organizations or single projects. Only hosts that belong to them are scanned, and excluded, archived and private-network hosts are always left out."));
      data.orgs.forEach((o) => wrap.append(orgCard(o, save, data.engine.enabled)));
    }
  };
  const redraw = async () => draw(await api("GET", A));
  await redraw();
}
