// Administration, Projects: the Organization cell. With two or more organizations it is a choice of organization with a Save button that appears
// once the choice changes; Save shows one sentence of who loses and gains access, asks for one confirm, and moves the whole project
// (POST /cve/api/admin/projects/<id>/move, cveFeed.project_move). With one organization it is the organization's name, as before.
import { api as realApi, ask as realAsk, button, el, toast } from "/staticfiles/cve/ui.js";

const A = "/cve/api/admin";

// Whether the cell offers a move: more than one organization the admin may choose from, and a project that is not being deleted.
export function canMove(project, orgs) {
  return !project.deleting && (orgs || []).filter((o) => !o.deleting || o.id === project.org_id).length > 1;
}

// The confirm text: the server's sentence first (who loses and gains access), then anything else the move does.
export function confirmText(preview) {
  return [preview.sentence, ...(preview.notes || [])].join(" ");
}

// Ask the server what the move does, show it, and move on one confirm. A name the new organization already has is offered a rename.
// Returns the moved project, or null when the admin cancelled.
export async function moveProject(project, orgId, deps = {}) {
  const api = deps.api || realApi;
  const ask = deps.ask || realAsk;
  const prompt = deps.prompt || ((text, value) => window.prompt(text, value));
  let name = project.name;
  for (;;) {
    let preview;
    try {
      preview = await api("POST", `${A}/projects/${project.id}/move`, { org_id: orgId, name });
    } catch (err) {
      if (!(err.data && err.data.name_taken)) throw err;
      const again = prompt(err.message, name);
      if (again == null || !again.trim()) return null;
      name = again.trim();
      continue;
    }
    const title = preview.renamed
      ? `Move ${project.name} to ${preview.to_org_name} as ${preview.name}?`
      : `Move ${project.name} to ${preview.to_org_name}?`;
    if (!(await ask(confirmText(preview), { title, ok: "Move project", danger: true }))) return null;
    return api("POST", `${A}/projects/${project.id}/move`, { org_id: orgId, name, confirm: true });
  }
}

// The Organization cell of one row. ``onMoved(result)`` runs after a move (the page reloads, so the top bar's organization and project
// choices show the new place too).
export function orgCell(project, orgs, onMoved, deps = {}) {
  if (!canMove(project, orgs)) return project.org_name;
  const box = el("div", "row-actions org-move");
  const pick = el("select", "", null, { "aria-label": `Organization of ${project.name}` });
  orgs
    .filter((o) => !o.deleting || o.id === project.org_id)
    .forEach((o) => pick.append(Object.assign(el("option", "", o.name), { value: String(o.id) })));
  pick.value = String(project.org_id);
  const save = button(
    "Save",
    async () => {
      const result = await moveProject(project, Number(pick.value), deps);
      if (!result) return;
      toast(`${result.name} moved to ${result.org_name}`);
      if (onMoved) onMoved(result);
    },
    "btn sm",
  );
  save.hidden = true;
  pick.addEventListener("change", () => {
    save.hidden = pick.value === String(project.org_id);
  });
  box.append(pick, save);
  return box;
}
