// "Export secrets" on the Secrets page: the choices, the address of the download and the words around it. No DOM here, so it is tested on its own
// (web/tests/test_secrets_export_logic.mjs). The file is made by the server (agentapi/secret_export.py).

export const FORMATS = [
  ["sarif", "SARIF 2.1.0 (code scanning and security tools)"],
  ["json", "cvENGINE JSON"],
];

export const DEFAULT_FORMAT = "sarif";

export const BUTTON_LABEL = "Export secrets";
export const BUTTON_TITLE = "Download the secrets this list shows as a SARIF or JSON file: one result per place, masked values and a link to each finding";

// What every export holds, said once: the dialog and the docs agree.
export const CONTAINS =
  "One result per place a secret was seen: the rule, a level from its heat, the URL and line, its kind, status, validation outcome, permission level, identity, when it was checked and a link to the finding.";
export const NOTE = "Values are masked. The full value stays on the finding, where each read is written to the audit log. Each export is written to the audit log too.";

// the list filters the export keeps (the server reads the same names as the list)
const FILTERS = ["status", "class", "provider", "severity", "host", "q"];

/** The route of the download: a project's (``_all`` for every project you can see), or an organization's. */
export function exportPath({ slug = "", org = "" }) {
  if (org) return `/api/v1/orgs/${encodeURIComponent(org)}/secrets/export`;
  return `/api/v1/projects/${encodeURIComponent(slug)}/secrets/export`;
}

/** The query string: the format (an unknown one falls back to SARIF) and the list's current filters, empty ones left out. */
export function exportQuery({ format = DEFAULT_FORMAT, filters = {} } = {}) {
  const f = FORMATS.some(([v]) => v === format) ? format : DEFAULT_FORMAT;
  const qs = new URLSearchParams({ format: f });
  FILTERS.forEach((k) => {
    const v = filters && filters[k] != null ? String(filters[k]).trim() : "";
    if (v) qs.set(k, v);
  });
  return qs.toString();
}

/** The file name the browser saves when the server sends none. */
export function fallbackName(format) {
  return `cvengine-secrets.${format === "json" ? "json" : "sarif"}`;
}

const plural = (n, one, many) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;

/** The counts the server sends in headers, as numbers (NaN when a proxy removed them). */
export function countsFrom(headers) {
  const num = (name) => {
    const v = headers && typeof headers.get === "function" ? headers.get(name) : null;
    return v == null || v === "" ? NaN : Number(v);
  };
  return { secrets: num("X-Export-Secrets"), results: num("X-Export-Results") };
}

/** The toast after a download: how many secrets and places the file holds. */
export function doneMessage({ secrets, results }) {
  if (!Number.isFinite(secrets)) return "Exported the secrets";
  if (secrets === 0) return "Exported an empty file: no secret matches the list's filters";
  const base = `Exported ${plural(secrets, "secret", "secrets")}`;
  return Number.isFinite(results) ? `${base} (${plural(results, "place", "places")})` : base;
}
