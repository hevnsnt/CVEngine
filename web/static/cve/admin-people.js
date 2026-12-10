// Administration, People: what each person can see. The server sends it once per person as ``scope`` (GET /cve/api/admin/users,
// cveFeed.admin_api._scope), already limited to the organizations the viewer administers, so nothing here can name any other organization.
// The table cell shows at most two places and "+N more" (the whole list on hover and in Manage); a person who can see nothing gets the
// warning badge, because a member with no access is a setup mistake.
import { badge, el } from "/staticfiles/cve/ui.js";

const SHOWN = 2; // places shown in the table cell before "+N more"

// "all 3 projects" under an organization; the words for none and one read naturally too.
export function projectWords(n) {
  if (!n) return "no projects yet";
  return n === 1 ? "1 project" : `all ${n} projects`;
}

// Every place a person can see, as [name, small text] pairs: organizations first, then projects outside them.
export function scopeLines(scope) {
  if (!scope || scope.everything) return [];
  return [
    ...(scope.orgs || []).map((o) => [o.name, projectWords(o.projects)]),
    ...(scope.projects || []).map((p) => [p.name, p.org_name || ""]),
  ];
}

// The one line read out on hover and used by the search box.
export function scopeTitle(scope) {
  if (!scope) return "";
  if (scope.everything) return "Everything";
  const lines = scopeLines(scope);
  return lines.length ? lines.map(([name, small]) => (small ? `${name} (${small})` : name)).join("\n") : "Nothing yet";
}

function line([name, small]) {
  const row = el("span", "scope-item");
  row.append(el("span", "scope-name", name));
  if (small) row.append(el("span", "note", small));
  return row;
}

// The Scope cell of one row.
export function scopeCell(u) {
  const scope = u.scope || {};
  const box = el("div", "scope-cell");
  if (scope.everything) {
    box.append(el("span", "scope-name", "Everything"));
    return box;
  }
  const lines = scopeLines(scope);
  if (!lines.length) {
    box.append(badge("nothing yet", "medium"));
    box.setAttribute("title", "No organization or project yet: open Manage to add access");
    return box;
  }
  lines.slice(0, SHOWN).forEach((l) => box.append(line(l)));
  if (lines.length > SHOWN) box.append(el("span", "note scope-more", `+${lines.length - SHOWN} more`));
  box.setAttribute("title", scopeTitle(scope));
  return box;
}

// The same facts, in full, at the top of Manage.
export function scopeBlock(u) {
  const scope = u.scope || {};
  const box = el("div", "scope-full");
  const lines = scopeLines(scope);
  const lead = u.invite_pending ? "Will see, once they choose a password" : "Can see";
  if (scope.everything) {
    box.append(el("p", "scope-lead", lead), el("span", "scope-name", "Everything, as an App Admin"));
    return box;
  }
  if (!lines.length) {
    const p = el("p", "note");
    p.append(badge("nothing yet", "medium"), " Add access below so they can see an organization or a project.");
    box.append(p);
    return box;
  }
  box.append(el("p", "scope-lead", lead));
  const list = el("div", "scope-cell");
  lines.forEach((l) => list.append(line(l)));
  box.append(list);
  return box;
}

// Whether ``u`` can see the place a filter value names: "" (anyone), "org:ID" or "project:ID". An App Admin can see every place;
// a project's organization role counts for the project, and a project counts for its organization.
export function canSee(u, value, projects) {
  if (!value) return true;
  const scope = u.scope || {};
  if (scope.everything) return true;
  const [kind, raw] = value.split(":");
  const id = Number(raw);
  const orgIds = new Set((scope.orgs || []).map((o) => o.id));
  if (kind === "org") return orgIds.has(id) || (scope.projects || []).some((p) => p.org_id === id);
  const project = (projects || []).find((p) => p.id === id);
  return (scope.projects || []).some((p) => p.id === id) || (!!project && orgIds.has(project.org_id));
}

// The words the search box matches for a person: their names plus every place they can see.
export function searchText(u) {
  const scope = u.scope || {};
  const places = [
    ...(scope.orgs || []).map((o) => o.name),
    ...(scope.projects || []).flatMap((p) => [p.name, p.org_name || ""]),
  ];
  return `${u.username} ${u.name} ${u.email} ${places.join(" ")}`.toLowerCase();
}

// The "Can see" filter above the table: anyone, then each organization, then each project, all from lists the viewer may see.
// Returns null when there is only one place, because a choice of one filters nothing.
export function scopeFilter(orgs, projects) {
  const liveOrgs = (orgs || []).filter((o) => !o.deleting);
  const liveProjects = (projects || []).filter((p) => !p.deleting);
  if (liveOrgs.length + liveProjects.length < 2) return null;
  const pick = el("select", "scope-filter", null, { "aria-label": "Show people who can see" });
  const option = (value, text) => Object.assign(el("option", "", text), { value });
  pick.append(option("", "Can see: any"));
  const group = (label, items) => {
    if (!items.length) return;
    const g = el("optgroup", "", null, { label });
    items.forEach(([value, text]) => g.append(option(value, text)));
    pick.append(g);
  };
  group("Organizations", liveOrgs.map((o) => [`org:${o.id}`, `Can see: ${o.name}`]));
  group("Projects", liveProjects.map((p) => [`project:${p.id}`, `Can see: ${p.name} (${p.org_name})`]));
  pick.value = "";
  return pick;
}
