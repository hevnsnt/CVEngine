import assert from 'node:assert/strict';
import {register} from 'node:module';
import {test} from 'node:test';

// "Export secrets" (static/cve/secrets-export.js): the page-head button, the dialog's choices and the download, against a tiny DOM and a fake
// server.
const hook = `
export async function resolve(specifier, context, next) {
  if (specifier.startsWith('/staticfiles/cve/')) {
    return next(new URL('../static/cve/' + specifier.slice('/staticfiles/cve/'.length), ${JSON.stringify(import.meta.url)}).href, context);
  }
  return next(specifier, context);
}`;
register('data:text/javascript,' + encodeURIComponent(hook));

const clicks = [];
class Node {
  constructor(tag) { this.tag = tag; this.children = []; this.attrs = {}; this.style = {}; this.dataset = {}; this._text = ''; this.className = ''; this.disabled = false; this.hidden = false; this.listeners = {}; this.checked = false; this.isConnected = true; this.value = ''; }
  setAttribute(k, v) { this.attrs[k] = String(v); if (k === 'id') this.id = String(v); if (k === 'value') this.value = String(v); }
  getAttribute(k) { return this.attrs[k]; }
  append(...kids) { kids.forEach((k) => this.children.push(typeof k === 'string' ? Object.assign(new Node('#text'), {_text: k}) : k)); }
  appendChild(k) { this.children.push(k); return k; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  fire(type) { (this.listeners[type] || []).forEach((fn) => fn({target: this})); }
  showModal() { this.open = true; }
  close() { if (this.open) { this.open = false; this.fire('close'); } }
  focus() {}
  click() { clicks.push(this); }
  remove() {}
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); }
}
const walk = (n, f) => { f(n); n.children.forEach((c) => walk(c, f)); };
const find = (root, pred) => { const out = []; walk(root, (n) => pred(n) && out.push(n)); return out; };
const named = (root, text) => find(root, (n) => n.tag === 'button' && n.textContent === text)[0];
const selects = (d) => find(d, (n) => n.tag === 'select');
const settle = () => new Promise((resolve) => setImmediate(resolve));

const body = new Node('body');
globalThis.document = {
  createElement: (tag) => new Node(tag),
  createTextNode: (t) => Object.assign(new Node('#text'), {_text: t}),
  querySelector: () => null,
  querySelectorAll: () => [],
  cookie: '',
  body,
};
globalThis.localStorage = {getItem: () => null, setItem() {}};
globalThis.location = {search: '', hash: ''};
const winListeners = {};
globalThis.window = {
  addEventListener: (type, fn) => { (winListeners[type] ||= []).push(fn); },
  removeEventListener: (type, fn) => { winListeners[type] = (winListeners[type] || []).filter((f) => f !== fn); },
};
const fireWindow = (type) => (winListeners[type] || []).slice().forEach((fn) => fn({}));
globalThis.URL.createObjectURL = () => 'blob:fake';
globalThis.URL.revokeObjectURL = () => {};
const timers = [];
globalThis.setTimeout = (fn, ms) => { if (ms >= 60000) return 0; timers.push(fn); return timers.length; };
globalThis.clearTimeout = () => {};

const calls = [];
let fail = null;
const PROJECTS = [
  {slug: 'web', name: 'Web', org: 'acme', org_name: 'Acme'},
  {slug: 'api', name: 'API', org: 'acme', org_name: 'Acme'},
  {slug: 'x', name: 'X', org: 'zeta', org_name: 'Zeta Corp'},
];
let projects = PROJECTS;
globalThis.fetch = async (url, opts = {}) => {
  calls.push(url);
  if (String(url).startsWith('/api/v1/projects?') || url === '/api/v1/projects') return {ok: true, status: 200, json: async () => ({results: projects})};
  if (fail) return {ok: false, status: 404, json: async () => ({error: fail})};
  const headers = new Map([['Content-Disposition', 'attachment; filename="cvengine-secrets-web-2026-11-30.sarif"'], ['X-Export-Secrets', '3'], ['X-Export-Results', '5']]);
  return {ok: true, status: 200, headers, blob: async () => new Blob(['x'])};
};

const {secretsExportButton, openSecretsExport} = await import('../static/cve/secrets-export.js');
const dialogOf = () => find(body, (n) => n.tag === 'dialog').at(-1);
const toasts = () => find(body, (n) => n.className && n.className.startsWith('toast')).map((t) => t.textContent);

test('the page-head button says Export secrets and opens the dialog', () => {
  const b = secretsExportButton({slug: 'web'});
  assert.equal(b.textContent, 'Export secrets');
  assert.match(b.className, /head-action/);
  b.onclick();
  const d = dialogOf();
  assert.equal(d.attrs['aria-label'], 'Export secrets');
  assert.ok(d.open);
  assert.match(d.textContent, /masked/);
  assert.match(d.textContent, /validation outcome, permission level, identity/);
  d.close();
});

test('a project dialog offers the format only, SARIF by default', () => {
  openSecretsExport({slug: 'web'});
  const d = dialogOf();
  assert.equal(selects(d).length, 1);
  assert.equal(selects(d)[0].value, 'sarif');
  assert.match(d.textContent, /SARIF 2.1.0/);
  assert.match(d.textContent, /cvENGINE JSON/);
  d.close();
});

test('Export downloads with the list filters, saves the file the server named and toasts the counts', async () => {
  calls.length = 0;
  clicks.length = 0;
  openSecretsExport({slug: 'web', filters: () => ({status: 'all', class: 'S', q: 'github'})});
  const d = dialogOf();
  selects(d)[0].value = 'json';
  await named(d, 'Export').onclick();
  assert.deepEqual(calls, ['/api/v1/projects/web/secrets/export?format=json&status=all&class=S&q=github']);
  assert.equal(clicks.length, 1);
  assert.equal(clicks[0].attrs.download, 'cvengine-secrets-web-2026-11-30.sarif');
  assert.ok(toasts().includes('Exported 3 secrets (5 places)'), toasts().join('|'));
  assert.equal(d.open, false);
});

test('All projects exports every project by default, or the organization picked', async () => {
  calls.length = 0;
  openSecretsExport({slug: '_all', all: true, filters: () => ({status: 'open'})});
  let d = dialogOf();
  await settle();
  const [scope] = selects(d);
  assert.equal(scope.value, '');
  assert.match(d.textContent, /Every project you can access/);
  assert.match(d.textContent, /Acme \(2 projects\)/);
  await named(d, 'Export').onclick();
  assert.ok(calls.includes('/api/v1/projects/_all/secrets/export?format=sarif&status=open'), calls.join('|'));
  calls.length = 0;
  openSecretsExport({slug: '_all', all: true});
  d = dialogOf();
  await settle();
  selects(d)[0].value = 'acme';
  await named(d, 'Export').onclick();
  assert.deepEqual(calls.filter((c) => c.includes('/export')), ['/api/v1/orgs/acme/secrets/export?format=sarif']);
});

test('a refusal stays in the dialog with the server\'s words and nothing is saved', async () => {
  clicks.length = 0;
  fail = 'project not found';
  openSecretsExport({slug: 'web'});
  const d = dialogOf();
  await named(d, 'Export').onclick();
  fail = null;
  assert.equal(clicks.length, 0);
  assert.ok(d.open);
  assert.match(d.textContent, /project not found/);
  assert.equal(named(d, 'Export').disabled, false);
  d.close();
});
