// Close CVE matches from a card (a threat card, the host's settle panel, its likely matches): the closure note dialog, then the status route
// for each match (match-close-logic.js). Resolves true when every match was closed, false when cancelled or refused (the error is shown).
import { api, toast } from "/staticfiles/cve/ui.js";
import { askClosureNote } from "/staticfiles/cve/closure-note.js";
import { closeRequests, closedText, matchIds } from "/staticfiles/cve/match-close-logic.js";

export async function closeMatches(project, ids, status, { cveId = "", host = "", initial = "" } = {}) {
  const list = matchIds(ids);
  if (!list.length) return false;
  const answer = await askClosureNote(status, list.length, initial);
  if (!answer) return false;
  try {
    for (const r of closeRequests(project, list, status, answer.note)) await api(r.method, r.url, r.body);
  } catch (err) {
    toast(err.message, true);
    return false;
  }
  toast(closedText(cveId, host, status, list.length));
  return true;
}
