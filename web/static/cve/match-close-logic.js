// The words and the requests of closing CVE matches from a card that is not the match's own page: a threat card on the Overview, the host's
// "Settle these matches on the host" panel and its likely matches. Every close goes through the same status route as the Findings page
// (PATCH /api/v1/projects/<project>/matches/<id> with {status, note}), so a closed match is closed everywhere and stays closed on the next scan.
export const CLOSE_CHOICES = [
  ["fixed", "Mark fixed"],
  ["false_positive", "False positive"],
  ["accepted_risk", "Accept risk"],
];

// The match ids to send, each once, as numbers; anything else is dropped.
export function matchIds(ids) {
  const out = [];
  (Array.isArray(ids) ? ids : []).forEach((id) => {
    const n = Number(id);
    if (Number.isInteger(n) && n > 0 && !out.includes(n)) out.push(n);
  });
  return out;
}

// The requests that close ``ids`` of ``project`` as ``status`` with ``note``: [{method, url, body}], one per match.
export function closeRequests(project, ids, status, note) {
  if (!project || project === "_all") return [];
  return matchIds(ids).map((id) => ({
    method: "PATCH",
    url: `/api/v1/projects/${encodeURIComponent(project)}/matches/${id}`,
    body: note ? { status, note } : { status },
  }));
}

// What a host's status reads on a threat card: how sure the match is, in a few words.
export function hostStatusText(status) {
  if (status === "confirmed") return "confirmed by a check";
  if (status === "likely") return "likely, patch level unknown";
  return "likely, by version";
}

// The one honest sentence under a CVE whose matches stand only on a patch level that cannot be read from outside; "" otherwise.
export function patchNote(cve) {
  const c = cve || {};
  if (!c.patch_unknown) return "";
  return c.microsoft
    ? "The patch level cannot be read from outside: check Windows Update on these hosts for the update Microsoft names."
    : "The patch level cannot be read from outside: check the installed update on these hosts.";
}

// The toast after a close: "CVE-2026-1 marked fixed on a.example.test".
export function closedText(cveId, host, status, count = 1) {
  const label = { fixed: "fixed", false_positive: "a false positive", accepted_risk: "an accepted risk" }[status] || String(status || "").replace(/_/g, " ");
  const what = cveId ? `${cveId}${host ? ` on ${host}` : ""}` : `${count} match${count === 1 ? "" : "es"}`;
  return `${what} marked ${label}.`;
}
