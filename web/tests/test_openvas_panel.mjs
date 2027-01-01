import assert from 'node:assert/strict';
import {register} from 'node:module';
import {test} from 'node:test';

import {Page} from './fake_page.mjs';

// Settings > OpenVAS: the line beside a project says "failed" only for a scan that failed. A finished scan that did not cover everything has a remark as well.
const hook = `
export async function resolve(specifier, context, next) {
  if (specifier.startsWith('/staticfiles/cve/')) {
    return next(new URL('../static/cve/' + specifier.slice('/staticfiles/cve/'.length), ${JSON.stringify(import.meta.url)}).href, context);
  }
  return next(specifier, context);
}`;
register('data:text/javascript,' + encodeURIComponent(hook));
globalThis.document = {
  createElement: (tag) => new Page(tag), createTextNode: (t) => ({nodeType: 3, textContent: t}), getElementById: () => null, querySelector: () => null, querySelectorAll: () => [],
  addEventListener() {}, removeEventListener() {}, visibilityState: 'hidden', cookie: '', body: new Page('body'), activeElement: null,
};
globalThis.window = globalThis;
globalThis.localStorage = {getItem: () => null, setItem() {}, removeItem() {}};
const partial = 'the scan did not cover everything; the results found so far were kept';
let run = null;
globalThis.fetch = async () => ({ok: true, status: 200, headers: {get: () => null}, json: async () => ({
  engine: {enabled: true, can_switch: false, state: 'ready', headline: 'On', detail: '', fix: null}, who: 'org_admin',
  orgs: [{id: 1, name: 'Example', enabled: false, projects: [{id: 2, name: 'Site', enabled: true, via_org: false, excluded: false, last_run: run}]}],
})});

const {lastScanText, openvasPanel} = await import('../static/cve/openvas-panel.js');

test('only a failed scan is called failed', () => {
  assert.equal(lastScanText({status: 'done', progress: 100, error: partial}), `last scan done: ${partial}`);
  assert.equal(lastScanText({status: 'done', progress: 100, error: ''}), 'last scan done');
  assert.equal(lastScanText({status: 'failed', progress: 3, error: 'no Sentinel'}), 'last scan failed: no Sentinel');
  assert.equal(lastScanText({status: 'failed', progress: 0, error: ''}), 'last scan failed');
  assert.equal(lastScanText({status: 'running', progress: 40, error: ''}), 'last scan running (40%)');
  assert.equal(lastScanText({status: 'stopped', progress: 40, error: ''}), 'last scan stopped');
});

test('the panel prints that line', async () => {
  run = {status: 'done', progress: 100, error: partial, finished_at: null};
  const mount = new Page('div');
  await openvasPanel(mount);
  assert.match(mount.textContent, /last scan done: the scan did not cover everything/);
  assert.doesNotMatch(mount.textContent, /failed/);
});
