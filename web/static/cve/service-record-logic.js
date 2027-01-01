// The merged service record of one port (cveFeed.service_records, the host row's `record`) and a project's service measure, in words.
// Kept free of the DOM and of imports so that `node --test` can run it (tests/test_service_record_logic.mjs).

const day = (value) => String(value || "").slice(0, 10);

// "nginx 1.27.5", "FortiOS 7.0.1 to 7.0.12 (range)", or what the port scan's row says when there is no record
export function serviceName(p) {
  const r = p.record;
  if (!r) return [p.product || p.service, p.version].filter(Boolean).join(" ");
  const range = r.version ? "" : r.range_text || "";
  const name = r.product || r.edge || p.product || p.service || "";
  return [name, r.version || (range && `${range} (range)`)].filter(Boolean).join(" ");
}

// the lines under a service's name, most useful first
export function recordLines(p) {
  const r = p.record;
  if (!r) return [];
  const out = [];
  if (r.outcome !== "version") out.push(`${r.label}. ${r.reason || ""}`.trim());
  else if (r.reason) out.push(r.reason);
  if (r.next_check && r.next_check.text) out.push(`Next: ${r.next_check.text}`);
  const read = r.read_by ? `Read by ${r.read_by}${r.read_at ? ` on ${day(r.read_at)}` : ""}` : "";
  const seen = r.seen_at ? `port last seen ${day(r.seen_at)}` : "";
  if (read || seen) out.push([read, seen].filter(Boolean).join(", "));
  const about = [r.vendor && `Vendor: ${r.vendor}`, r.os && `System: ${r.os}`, r.package && `Package: ${r.package}`].filter(Boolean).join(" · ");
  if (about) out.push(about);
  if (r.edge && r.edge !== r.product) out.push(`Behind ${r.edge}`);
  if ((r.components || []).length)
    out.push(`Also here: ${r.components.map((c) => [c.product, c.version].filter(Boolean).join(" ")).join(", ")}`);
  (r.conflicts || []).forEach((c) => out.push(`Conflict: ${c.source} read ${c.version}${c.read_at ? ` on ${day(c.read_at)}` : ""}`));
  return out;
}

// the measure in one line; null when the project has no service
export function measureLine(c) {
  if (!c || !c.services) return null;
  return [
    `${c.services} ${c.services === 1 ? "service" : "services"}`,
    `${c.identified} identified`,
    `${c.with_version} with version`,
    c.version_range ? `${c.version_range} with a version range` : "",
    c.hidden_by_service ? `${c.hidden_by_service} hidden by the service` : "",
    c.edge_only ? `${c.edge_only} edge only` : "",
    c.version_not_read_yet ? `${c.version_not_read_yet} version not read yet` : "",
    `${c.not_identified} not identified yet`,
  ]
    .filter(Boolean)
    .join(" · ");
}

export function productLine(p) {
  const parts = [
    p.version && `${p.version} with version`,
    p.range && `${p.range} range`,
    p.hidden && `${p.hidden} hidden`,
    p.pending && `${p.pending} not read yet`,
    p.edge && `${p.edge} edge`,
  ].filter(Boolean);
  return `${p.product}: ${p.services} (${parts.join(", ")})`;
}
