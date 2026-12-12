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

// CVE-2026-142748 (NemesIIS): what a host owner needs, in plain words, from Microsoft's advisory, Searchlight, VulnCheck, CISA and Huntress.
// The .NET Framework update is separate from the monthly Windows update, and a restart is needed. Exploitation is widespread, so a
// patched server can already be compromised: its machineKey values are rotated and its web folders searched for webshells.
export const NEMESIIS_ID = "CVE-2026-142748";
export const NEMESIIS_STEPS = [
  "The fix is the .NET Framework security update. It installs separately from the monthly Windows update, so a server that only got the monthly update can still be exposed.",
  "Fixed builds: .NET 4.8 build 4.8.4813.0; 4.8.1 build 4.8.9366.0 (4.8.10011.0 on Windows 11 26H2); 4.6.2 to 4.7.2 build 4.7.4152.0; 3.5 build 2.0.50727.8990, 2.0.50727.9077 or 2.0.50727.9192, depending on the Windows release.",
  "Check each server with one PowerShell command: (Get-Item \"$env:windir\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Web.dll\").VersionInfo.FileVersion. Compare the version with the fixed build for its .NET line.",
  "Install the update and restart the server. The fix takes effect only after the restart.",
  "No update is listed for Windows 8.1, Windows 8, Windows 7, Windows Server 2012, Windows Server 2012 R2 or Windows Server 2008 R2. Those servers stay exposed until legacy path handling is switched off or the server is replaced.",
  "Exploitation is widespread and has been seen since December 9, and CISA lists the flaw as used in ransomware campaigns. A server patched after that may already be compromised: rotate its ASP.NET machineKey values, then look for unknown .aspx files, such as _vti_*.aspx, in aspnet_client and similar folders.",
  "Until the update is in, set the switch Switch.System.IO.UseLegacyPathHandling to false, as an appSettings key named AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling with the value false, and put a web application firewall rule in front of the site. The firewall lowers the risk but does not replace the update.",
];

// The honest note under a CVE whose matches stand only on a patch level that cannot be read from outside; "" otherwise. NemesIIS gets its
// own list of steps (an array, one item each); every other CVE keeps the one-sentence note.
export function patchNote(cve) {
  const c = cve || {};
  if (!c.patch_unknown) return "";
  if (c.id === NEMESIIS_ID) return NEMESIIS_STEPS.slice();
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
