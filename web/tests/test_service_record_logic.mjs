import assert from 'node:assert/strict';
import { test } from 'node:test';
import { measureLine, productLine, recordLines, serviceName } from '../static/cve/service-record-logic.js';

test('a version is shown as the record states it', () => {
  assert.equal(serviceName({ service: 'https', record: { product: 'nginx', version: '1.27.5' } }), 'nginx 1.27.5');
  assert.equal(serviceName({ product: 'nginx', version: '1.0', record: null }), 'nginx 1.0');
});

test('a range is never shown as one version', () => {
  assert.equal(serviceName({ record: { product: 'PostgreSQL', version: '', range_text: '9.6.0 or later' } }), 'PostgreSQL 9.6.0 or later (range)');
  assert.equal(serviceName({ record: { product: 'FortiOS', version: '', range_text: 'before 7.2.6, 7.4.0 to 7.4.1' } }), 'FortiOS before 7.2.6, 7.4.0 to 7.4.1 (range)');
});

test('a port with no name falls back to its edge, then its service', () => {
  assert.equal(serviceName({ service: 'https', record: { product: '', version: '', edge: 'Cloudflare' } }), 'Cloudflare');
  assert.equal(serviceName({ service: 'cbt', record: { product: '', version: '', edge: '' } }), 'cbt');
});

test('the lines say why, what is next, who read it and every conflict', () => {
  const lines = recordLines({
    record: {
      outcome: 'hidden', label: 'Product known, version hidden by the service', reason: 'nginx states no version.', next_check: { text: 'Install the reporter.' },
      read_by: 'web identity read', read_at: '2026-12-30T01:00:00Z', seen_at: '2026-12-29T01:00:00Z', components: [{ product: 'PHP', version: '7.4.3' }],
      conflicts: [{ source: 'port scan', version: '1.2', read_at: '2026-12-01T00:00:00Z' }],
    },
  });
  assert.deepEqual(lines, [
    'Product known, version hidden by the service. nginx states no version.', 'Next: Install the reporter.',
    'Read by web identity read on 2026-12-30, port last seen 2026-12-29', 'Also here: PHP 7.4.3', 'Conflict: port scan read 1.2 on 2026-12-01',
  ]);
});

test('the measure counts every outcome, and is silent without services', () => {
  assert.equal(measureLine({ services: 0 }), null);
  const c = { services: 9, identified: 8, with_version: 3, version_range: 1, hidden_by_service: 2, edge_only: 1, version_not_read_yet: 1, not_identified: 1 };
  assert.equal(measureLine(c), '9 services · 8 identified · 3 with version · 1 with a version range · 2 hidden by the service · 1 edge only · 1 version not read yet · 1 not identified yet');
  // what does not occur is left out, so the line stays short; what is still open is always said
  assert.equal(measureLine({ ...c, version_range: 0, hidden_by_service: 0, edge_only: 0, version_not_read_yet: 0, not_identified: 0 }), '9 services · 8 identified · 3 with version · 0 not identified yet');
  assert.equal(productLine({ product: 'nginx', services: 3, version: 1, hidden: 2 }), 'nginx: 3 (1 with version, 2 hidden)');
});
