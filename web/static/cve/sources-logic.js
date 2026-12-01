// Connected sources: the pure parts of the Code and storage tab (static/cve/sources.js). No credential ever reaches this module: the API
// never returns one, only its mask.

// The tab of the Targets page a query string asks for: "sources" (Code and storage) or "targets" (Domains and addresses).
export function targetsTab(search) {
  return new URLSearchParams(search || "").get("tab") === "sources" ? "sources" : "targets";
}

// Who the provider said the credential belongs to, in one line.
export function identityLine(source) {
  const id = source.identity || {};
  const who = id.account || id.login || id.service_account || id.name || id.workspace || id.user_id || "";
  const where = id.group || id.site || id.registry || id.bucket || (id.container ? `${id.account}/${id.container}` : "") || "";
  const parts = [];
  if (who) parts.push(String(who));
  if (where && where !== who) parts.push(`on ${where}`);
  if (id.repository_selection) parts.push(id.repository_selection === "all" ? "(every repository)" : "(selected repositories)");
  return parts.join(" ") || "not reported";
}

// The scopes the provider reported, or why there are none.
export function scopesLine(source) {
  if (!source.scopes_reported) return "Not reported by the provider";
  const scopes = source.scopes || [];
  if (!scopes.length) return "none reported";
  return scopes.length > 4 ? `${scopes.slice(0, 4).join(", ")} and ${scopes.length - 4} more` : scopes.join(", ");
}

// The state of a source, in words, from the same state value the badge reads.
const STATE_WORDS = { connected: "Connected", pending: "Waiting for the role", disconnected: "Disconnected", expired: "Expired" };
const STATE_TONE = { connected: "low", pending: "medium", disconnected: "info", expired: "high" };
export function stateOf(source) {
  return { words: STATE_WORDS[source.status] || source.status, tone: STATE_TONE[source.status] || "info" };
}

// What the source scan says about a source, in one line: running, waiting (and why), the last outcome.
export function scanLine(source) {
  const scan = source.scan || {};
  if (scan.task_id) return "Running on a Sentinel";
  if (scan.waiting) return `Waiting: ${scan.waiting}`;
  if (scan.last_outcome === "failed") return `Failed: ${scan.last_error || "the scan did not finish"}`;
  if (scan.last_outcome === "done") return `${scan.last_secrets || 0} secret${scan.last_secrets === 1 ? "" : "s"} found`;
  return "Not scanned yet";
}

// The expiry of a credential, in words, against now (ms).
export function expiryWords(iso, now = Date.now()) {
  if (!iso) return "no expiry";
  const days = Math.floor((Date.parse(iso) - now) / 86400000);
  if (Number.isNaN(days)) return "no expiry";
  if (days < 0) return "expired";
  if (days === 0) return "expires today";
  return `in ${days} day${days === 1 ? "" : "s"}`;
}

// What the credential field of a kind is called and how it is typed: a token is a password field, a key a text area.
export function credentialInput(kind) {
  if (!kind || !kind.credential) return null;
  if (kind.credential === "key") return { name: "key", label: "Service account key (JSON)", multiline: true };
  if (kind.credential === "sas_url") return { name: "sas_url", label: "Container SAS URL (read and list only, with an expiry)", secret: true };
  return { name: "token", label: "Read-only token", secret: true };
}

// The body of an add request from the form's values: the kind, a label, every field the kind has, and the credential.
export function addBody(kind, values) {
  const body = { kind: kind.kind };
  if (values.label) body.label = values.label;
  kind.fields.forEach((f) => {
    const v = (values[f.name] || "").trim();
    if (!v) return;
    body[f.name] = f.name === "images" || f.name === "exclude_repos" ? v.split(/[\s,]+/).filter(Boolean) : v;
  });
  const cred = credentialInput(kind);
  if (cred && values[cred.name]) body[cred.name] = values[cred.name];
  if (kind.auth === "aws_role") {
    if (values.role_arn) body.role_arn = values.role_arn.trim();
    if (values.trusted_principal) body.trusted_principal = values.trusted_principal.trim();
  }
  return body;
}

// The places the Secrets page groups a secret under, in order: hosts first, then each kind of source place.
const PLACE_ORDER = ["host", "repository", "image", "bucket", "issue", "page", "file"];
export const PLACE_WORDS = { host: "Host", repository: "Repository", image: "Image", bucket: "Bucket", issue: "Issues", page: "Pages", file: "File" };
export function groupByPlace(rows) {
  const groups = new Map();
  rows.forEach((row) => {
    const places = row.places && row.places.length ? row.places : [{ type: "host", name: (row.where && row.where.place_name) || "(not served now)" }];
    places.forEach((p) => {
      const key = `${p.type} | ${p.name}`;
      if (!groups.has(key)) groups.set(key, { type: p.type, name: p.name, rows: [] });
      const g = groups.get(key);
      if (!g.rows.includes(row)) g.rows.push(row);
    });
  });
  return [...groups.values()].sort((a, b) => PLACE_ORDER.indexOf(a.type) - PLACE_ORDER.indexOf(b.type) || a.name.localeCompare(b.name));
}
