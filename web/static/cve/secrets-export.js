// "Export secrets": a button in the Secrets page head and the small dialog behind it. The server writes the file (agentapi/secret_export.py);
// this fetches it with the page's own sign-in and saves it. The export keeps the list's current filters.
import { api, dialog, el, field, selectOf, toast } from "/staticfiles/cve/ui.js";
import { saveDownload } from "/staticfiles/cve/host-export.js";
import { organizationsOf } from "/staticfiles/cve/host-export-logic.js";
import {
  BUTTON_LABEL, BUTTON_TITLE, CONTAINS, DEFAULT_FORMAT, FORMATS, NOTE, countsFrom, doneMessage, exportPath, exportQuery, fallbackName,
} from "/staticfiles/cve/secrets-export-logic.js";

/**
 * Open the dialog. ``all`` is the All projects view: the dialog then offers every project you can see, or one organization.
 * @param {{slug: string, all?: boolean, filters?: () => object}} options
 */
export function openSecretsExport({ slug, all = false, filters = () => ({}) }) {
  dialog(BUTTON_LABEL, (body, close) => {
    body.append(el("p", "note", all ? "The secrets of every project you can access, or of one organization, as the list's filters keep them." : "The secrets of this project, as the list's filters keep them."));
    body.append(el("p", "note", CONTAINS), el("p", "note", NOTE));
    let scopePick = null;
    if (all) {
      scopePick = selectOf([["", "Every project you can access"]], "", "Which projects");
      body.append(field("Which projects", scopePick));
      api("GET", "/api/v1/projects")
        .then((d) => {
          organizationsOf(d.results).forEach((o) => scopePick.append(Object.assign(el("option", "", `${o.name} (${o.projects} project${o.projects === 1 ? "" : "s"})`), { value: o.slug })));
        })
        .catch(() => {
          /* every project stays the choice */
        });
    }
    const format = selectOf(FORMATS, DEFAULT_FORMAT, "Format");
    body.append(field("Format", format));
    const status = el("p", "note", "", { role: "status", "aria-live": "polite" });
    const actions = el("div", "actions");
    const cancel = el("button", "btn ghost", "Cancel", { type: "button" });
    cancel.onclick = close;
    const go = el("button", "btn", "Export", { type: "button" });
    actions.append(cancel, go);
    body.append(status, actions);
    go.onclick = async () => {
      const org = scopePick ? scopePick.value : "";
      const url = `${exportPath(org ? { org } : { slug })}?${exportQuery({ format: format.value, filters: filters() })}`;
      go.disabled = true;
      go.textContent = "Exporting…";
      status.textContent = "";
      try {
        const counts = await saveDownload(url, fallbackName(format.value), countsFrom);
        toast(doneMessage(counts));
        close();
      } catch (err) {
        status.textContent = err.message;
        toast(err.message, true);
        go.textContent = "Export";
        go.disabled = false;
      }
    };
  });
}

/** The page-head button of the Secrets page. ``filters()`` gives the list's current filters, read when the dialog exports. */
export function secretsExportButton({ slug, all = false, filters = () => ({}) }) {
  const b = el("button", "btn sm head-action", BUTTON_LABEL, { type: "button", title: BUTTON_TITLE });
  b.onclick = () => openSecretsExport({ slug, all, filters });
  return b;
}
