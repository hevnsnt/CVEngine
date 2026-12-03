// Code and storage: the Targets page tab for a project's connected sources (docs/SOURCES.md). Code hosts, trackers, registries and buckets
// the secrets scan reads, each with the identity and scopes its provider reported. A credential is typed once into the Add source dialog and
// never shown again: the API returns only its mask. DOM is built with textContent only.
import { apiErrorText } from "/staticfiles/cve/api-error.js";
import { api, badge, csrfToken, dialog, el, field, selectOf, shortDate, table, text, toast, whatIs } from "/staticfiles/cve/ui.js";
import { addBody, credentialInput, expiryWords, identityLine, scanLine, scopesLine, stateOf } from "/staticfiles/cve/sources-logic.js";

// The two tabs of the Targets page, as links: the GitHub App flow comes back to ?tab=sources.
export function targetsTabs(current, slug) {
  const nav = el("span", "seg", null, { role: "tablist", "aria-label": "Targets" });
  [["targets", "Domains and addresses"], ["sources", "Code and storage"]].forEach(([key, label]) => {
    const href = `/cve/${encodeURIComponent(slug)}/targets/${key === "sources" ? "?tab=sources" : ""}`;
    nav.append(el("a", `btn ghost sm${key === current ? " active" : ""}`, label, { href, role: "tab", "aria-selected": String(key === current) }));
  });
  return nav;
}

function githubStep(body, base, close) {
  const org = text("", { placeholder: "your-org", autocomplete: "off" });
  const type = selectOf([["organization", "An organization"], ["user", "My personal account"]], "organization", "Account type");
  body.append(
    el("p", "note", "Creates a GitHub App owned by your own organization, with read access to repository contents and metadata and nothing else. GitHub shows you the app before it is created; then you pick the repositories it may read."),
    field("Organization or account", org),
    field("It is", type),
  );
  const go = el("button", "btn", "Create the GitHub App", { type: "button" });
  go.onclick = async () => {
    try {
      const r = await api("POST", `${base}/sources/github-app`, { organization: org.value.trim(), account_type: type.value });
      // GitHub's manifest flow takes the manifest as a form post to its own page
      const form = el("form", "", null, { method: "post", action: r.action });
      form.append(el("input", "", null, { type: "hidden", name: "manifest", value: r.manifest }));
      document.body.append(form);
      form.submit();
    } catch (err) {
      toast(err.message, true);
    }
  };
  const actions = el("div", "actions");
  const cancel = el("button", "btn ghost", "Cancel", { type: "button" });
  cancel.onclick = close;
  actions.append(cancel, go);
  body.append(actions);
}

function addDialog(kinds, base, done) {
  dialog("Add source", (body, close) => {
    const pick = selectOf(kinds.map((k) => [k.kind, k.label]), kinds[0].kind, "Kind");
    const box = el("div");
    body.append(field("Kind", pick), box);
    const render = () => {
      box.textContent = "";
      const kind = kinds.find((k) => k.kind === pick.value);
      if (kind.auth === "github_app") return githubStep(box, base, close);
      const inputs = { label: text("", { placeholder: "A name for this source" }) };
      box.append(field("Label", inputs.label));
      kind.fields.forEach((f) => {
        inputs[f.name] = f.name === "images" ? el("textarea", "", null, { rows: "3" }) : text("", { autocomplete: "off" });
        box.append(field(`${f.label}${f.required ? "" : " (optional)"}`, inputs[f.name]));
      });
      const cred = credentialInput(kind);
      if (cred) {
        inputs[cred.name] = cred.multiline ? el("textarea", "", null, { rows: "4", autocomplete: "off", spellcheck: "false" })
          : text("", { type: "password", autocomplete: "new-password" });
        box.append(field(cred.label, inputs[cred.name], "Checked with the provider before it is kept. A credential that can write is refused. It is stored encrypted and never shown again."));
      }
      if (kind.auth === "aws_role") {
        inputs.trusted_principal = text("", { placeholder: "arn:aws:iam::111122223333:role/scanner" });
        inputs.role_arn = text("", { placeholder: "arn:aws:iam::123456789012:role/cvengine-read" });
        box.append(field("The AWS identity your scanner runs as (optional)", inputs.trusted_principal),
          field("RoleArn (optional now; give it after creating the role from the template)", inputs.role_arn));
      }
      const msg = el("p", "msg", "", { role: "status" });
      const actions = el("div", "actions");
      const cancel = el("button", "btn ghost", "Cancel", { type: "button" });
      cancel.onclick = close;
      const save = el("button", "btn", "Connect", { type: "button" });
      save.onclick = async () => {
        const values = Object.fromEntries(Object.entries(inputs).map(([k, v]) => [k, v.value]));
        save.disabled = true;
        msg.className = "msg";
        msg.textContent = "Asking the provider…";
        try {
          const r = await api("POST", `${base}/sources`, addBody(kind, values));
          Object.values(inputs).forEach((i) => (i.value = ""));
          if (r.template) {
            box.textContent = "";
            box.append(el("p", "note", `Create the role in your AWS account from this CloudFormation template. Its external ID is ${r.external_id}. Then give the RoleArn output to this source.`),
              el("pre", "code-block", JSON.stringify(r.template, null, 2)));
          } else {
            close();
          }
          toast(`Connected ${r.label}: ${identityLine(r)}`);
          done();
        } catch (err) {
          msg.className = "msg err";
          msg.textContent = err.message;
        }
        save.disabled = false;
      };
      actions.append(cancel, save);
      box.append(msg, actions);
    };
    pick.onchange = render;
    render();
  });
}

export async function sourcesPage(mount, { slug, base }) {
  const tools = el("div", "tools");
  const add = el("button", "btn", "Add source", { type: "button" });
  tools.append(targetsTabs("sources", slug), add, whatIs("Code hosts, issue trackers, model hubs, container registries and storage buckets the secrets scan reads. Each connection is yours: a GitHub App your organization owns, a role in your AWS account, a key or a read-only token. A credential that can write is refused. Secrets found here are checked with their provider like any other, and listed on the Secrets page under the repository, image or bucket they are in."));
  const list = el("div");
  mount.append(tools, list);
  const params = new URLSearchParams(location.search);
  if (params.get("source_error")) list.before(el("p", "msg err", params.get("source_error")));
  if (params.get("connected")) list.before(el("p", "msg ok", "GitHub is connected."));
  let kinds = [];
  add.onclick = () => kinds.length && addDialog(kinds, base, load);

  async function act(path, method = "POST") {
    try {
      await api(method, `${base}/sources/${path}`);
      load();
    } catch (err) {
      toast(err.message, true);
    }
  }

  // An uploaded archive source takes its file as the request body itself (application/octet-stream), never as a form.
  function uploadButton(s) {
    const input = el("input", "", null, { type: "file", "aria-label": `Archive for ${s.label}`, hidden: "" });
    const pickFile = el("button", "btn ghost sm", s.scan && s.scan.upload ? "Replace archive" : "Upload archive", { type: "button" });
    pickFile.onclick = () => input.click();
    input.onchange = async () => {
      const file = input.files && input.files[0];
      if (!file) return;
      pickFile.disabled = true;
      try {
        const r = await fetch(`${base}/sources/${s.id}/upload`, {
          method: "POST", credentials: "same-origin", body: file,
          headers: { "Content-Type": "application/octet-stream", "X-CSRFToken": csrfToken(), "X-File-Name": file.name.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 120) },
        });
        const data = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(apiErrorText(data, r.status));
        toast(`Uploaded ${data.upload.name}`);
        load();
      } catch (err) {
        toast(err.message, true);
      }
      pickFile.disabled = false;
    };
    const wrap = el("span");
    wrap.append(input, pickFile);
    return wrap;
  }

  async function load() {
    try {
      const data = await api("GET", `${base}/sources`);
      kinds = data.kinds || [];
      list.textContent = "";
      if (!data.results.length) {
        list.append(el("p", "note", "No sources yet. Add a GitHub organization, a GitLab group, a bucket or a registry so the secrets scan reads it."));
        return;
      }
      list.append(table([
        { label: "Kind", render: (s) => s.kind_label },
        { label: "Source", cls: "clip", render: (s) => s.label },
        { label: "Account", cls: "clip", render: (s) => identityLine(s) },
        { label: "Scopes", cls: "clip", render: (s) => scopesLine(s) },
        { label: "Credential", render: (s) => el("code", "", s.has_credential ? s.masked || "held" : "deleted") },
        { label: "Expires", render: (s) => expiryWords(s.expires_at) },
        { label: "State", render: (s) => { const st = stateOf(s); return badge(st.words, st.tone); } },
        { label: "Open secrets", render: (s) => s.secrets ? el("a", "", String(s.secrets), { href: `/cve/${encodeURIComponent(slug)}/secrets/?source=${s.id}` }) : "0" },
        { label: "Last scan", render: (s) => shortDate(s.last_scan_at) },
        { label: "Scan", cls: "clip", render: (s) => scanLine(s) },
        {
          label: "",
          render: (s) => {
            const box = el("span", "row-actions");
            const scan = el("button", "btn ghost sm", "Scan now", { type: "button" });
            scan.onclick = () => act(`${s.id}/scan`);
            const off = el("button", "btn ghost sm", "Disconnect", { type: "button", title: "Delete the credential now and keep the source" });
            off.onclick = () => act(`${s.id}/disconnect`);
            const rm = el("button", "btn ghost sm danger", "Remove", { type: "button" });
            rm.title = "Delete the source and its credential; secrets already found in it stay on the Secrets page";
            rm.onclick = () => act(`${s.id}`, "DELETE");
            if (s.auth === "upload") box.append(uploadButton(s));
            if (s.has_credential && (s.auth !== "upload" || (s.scan && s.scan.upload))) box.append(scan);
            if (s.has_credential && s.auth !== "none" && s.auth !== "upload") box.append(off);
            box.append(rm);
            return box;
          },
        },
      ], data.results));
    } catch (err) {
      list.textContent = "";
      list.append(el("p", "msg err", `Could not load sources: ${err.message}`));
    }
  }
  load();
}
