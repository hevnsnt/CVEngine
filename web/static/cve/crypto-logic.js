// The words and rules of the Crypto readiness page (static/cve/crypto.js), kept apart from the DOM so tests/test_crypto_page.mjs can check them.
// The server decides every state (cveFeed.crypto_readiness); this only says it. "Not measured" is never shown as classical.

export const STATES = ["broken", "classical", "supported", "ready", "not_measured"];

export const STATE_LABEL = {
  broken: "Broken today",
  classical: "Classical only",
  supported: "Hybrid supported, choice not measured",
  ready: "Post-quantum ready",
  not_measured: "Not measured",
};

// broken is real risk today; classical is a planning item (low); ready is good; the other two are facts still to learn
export const STATE_BADGE = { broken: "high", classical: "low", supported: "info", ready: "success", not_measured: "queued" };

export const STATE_HELP = {
  broken: "Cryptography that is weak today: TLS 1.0 or 1.1, SSLv3, weak ciphers, an RSA key under 2048 bits, a SHA-1 or MD5 signature, SHA-1 SSH key exchange. Each keeps the severity of its own finding.",
  classical: "The key exchange is not post-quantum: traffic recorded today could be decrypted later. A planning item, one low finding per TLS terminator or SSH server.",
  supported: "The server supports a hybrid group, and which group a browser gets has not been measured yet.",
  ready: "The server chose an ML-KEM hybrid group (TLS) or offers a post-quantum key exchange (SSH).",
  not_measured: "No reading yet: the Sentinel or its testssl.sh is too old to tell, or the handshake did not complete. Never counted as classical.",
};

export const SERVICES = [["", "TLS and SSH"], ["tls", "TLS"], ["ssh", "SSH"]];

export const FORMATS = [["csv", "CSV"], ["json", "JSON"], ["cbom", "CycloneDX CBOM 1.6"]];

const plural = (n, one, many) => `${Number(n || 0).toLocaleString()} ${n === 1 ? one : many}`;

// "12 services on 40 host names": the line under a state tile
export function tileFoot(services, names) {
  if (!services) return "none";
  return `${plural(services, "service", "services")} on ${plural(names, "host name", "host names")}`;
}

// the count line over the table
export function countLine(count, total) {
  if (!total) return "No TLS or SSH service has been audited in the last 45 days yet.";
  if (count === total) return `${plural(total, "service", "services")}`;
  return `${plural(count, "service", "services")} of ${total.toLocaleString()}`;
}

// what a row says in its "Why" cell: the broken reasons first, then the key exchange reading
export function whyText(r) {
  const parts = [];
  if (r.broken && r.broken.length) parts.push(`Broken today: ${r.broken.join(", ")}.`);
  if (r.why) parts.push(`Key exchange: ${r.why}.`);
  return parts.join(" ");
}

// "TLS" or "SSH", with the group the server selected when there is one
export function serviceText(r) {
  const name = r.service === "ssh" ? "SSH" : "TLS";
  return r.group ? `${name}, ${r.group}` : name;
}

export function namesText(r, shown = 3) {
  const names = r.names || [];
  if (names.length <= shown) return names.join(", ");
  return `${names.slice(0, shown).join(", ")} and ${(names.length - shown).toLocaleString()} more`;
}

// only links into this app's own panes are followed
export function safeLink(href) {
  return typeof href === "string" && /^\/cve\/[-\w]+\/[a-z]+\/(#[-\w:]+)?$/.test(href) ? href : "";
}

export function apiPath(slug) {
  return `/api/v1/projects/${encodeURIComponent(slug)}/crypto-readiness`;
}

export function exportUrl(slug, format, filters = {}) {
  const q = new URLSearchParams({ format });
  Object.entries(filters).forEach(([k, v]) => {
    if (v) q.set(k, v);
  });
  return `${apiPath(slug)}/export?${q}`;
}

export function fallbackName(format) {
  return format === "cbom" ? "crypto-cbom.cdx.json" : `crypto-readiness.${format === "json" ? "json" : "csv"}`;
}

export const countsFrom = (headers) => Number((headers && headers.get && headers.get("X-Export-Services")) || 0);

export const doneMessage = (n) => `Exported ${plural(n, "service", "services")}.`;

// one date line: "2030-12-31: Post-quantum key establishment ... (EO 14412)"
export const dateText = (d) => `${d.date}: ${d.what} (${d.source})`;

// the signature roll-up as one line of counts: "RSA 12, ECDSA 30"
export function familyLine(counts) {
  const parts = Object.entries(counts || {}).map(([k, v]) => `${k} ${Number(v).toLocaleString()}`);
  return parts.length ? parts.join(", ") : "none read yet";
}
