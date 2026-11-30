import assert from 'node:assert/strict';
import {test} from 'node:test';

// "Export secrets" (static/cve/secrets-export-logic.js, drawn by secrets-export.js): the route, the query, the words after the download.
const L = await import('../static/cve/secrets-export-logic.js');

test('a project export goes to the project route, all projects to _all and an organization to the organization route', () => {
  assert.equal(L.exportPath({slug: 'acme-web'}), '/api/v1/projects/acme-web/secrets/export');
  assert.equal(L.exportPath({slug: '_all'}), '/api/v1/projects/_all/secrets/export');
  assert.equal(L.exportPath({slug: 'ignored', org: 'acme'}), '/api/v1/orgs/acme/secrets/export');
  assert.equal(L.exportPath({slug: 'a b/c'}), '/api/v1/projects/a%20b%2Fc/secrets/export');
});

test('the default format is SARIF and an unknown one falls back to it', () => {
  assert.equal(L.exportQuery(), 'format=sarif');
  assert.equal(L.exportQuery({format: 'json'}), 'format=json');
  assert.equal(L.exportQuery({format: 'csv'}), 'format=sarif');
});

test('the list filters reach the query and empty ones are left out', () => {
  assert.equal(L.exportQuery({format: 'json', filters: {status: 'all', class: 'S', q: ' github ', provider: ''}}), 'format=json&status=all&class=S&q=github');
  assert.equal(L.exportQuery({filters: {status: 'open', class: '', q: ''}}), 'format=sarif&status=open');
  assert.equal(L.exportQuery({filters: {unknown: 'x'}}), 'format=sarif');
});

test('the button says what it does and the dialog says values are masked', () => {
  assert.equal(L.BUTTON_LABEL, 'Export secrets');
  assert.match(L.NOTE, /masked/);
  assert.match(L.CONTAINS, /validation outcome/);
  assert.equal(L.fallbackName('json'), 'cvengine-secrets.json');
  assert.equal(L.fallbackName('sarif'), 'cvengine-secrets.sarif');
});

test('the toast counts secrets and places from the headers', () => {
  const headers = (h) => ({get: (k) => h[k] ?? null});
  assert.deepEqual(L.countsFrom(headers({'X-Export-Secrets': '3', 'X-Export-Results': '7'})), {secrets: 3, results: 7});
  assert.equal(L.doneMessage({secrets: 3, results: 7}), 'Exported 3 secrets (7 places)');
  assert.equal(L.doneMessage({secrets: 1, results: 1}), 'Exported 1 secret (1 place)');
  assert.equal(L.doneMessage({secrets: 0, results: 0}), 'Exported an empty file: no secret matches the list\'s filters');
  assert.equal(L.doneMessage(L.countsFrom(headers({}))), 'Exported the secrets');
});
