import assert from 'node:assert/strict';
import {register} from 'node:module';
import {test} from 'node:test';

// Administration, Projects: the Organization cell (static/cve/admin-projects.js). A plain name with one organization; with two or more, a choice
// with a Save button that appears once the choice changes, one sentence of who loses and gains access, one confirm, then the move.
const hook = `
export async function resolve(specifier, context, next) {
  if (specifier.startsWith('/staticfiles/cve/')) {
    return next(new URL('../static/cve/' + specifier.slice('/staticfiles/cve/'.length), ${JSON.stringify(import.meta.url)}).href, context);
  }
  return next(specifier, context);
}`;
register('data:text/javascript,' + encodeURIComponent(hook));

class Node {
  constructor(tag) { this.tag = tag; this.children = []; this.attrs = {}; this.style = {}; this.dataset = {}; this._text = ''; this.className = ''; this.disabled = false; this.hidden = false; this.listeners = {}; this.isConnected = true; this.value = ''; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k]; }
  append(...kids) { kids.forEach((k) => this.children.push(typeof k === 'string' ? Object.assign(new Node('#text'), {_text: k}) : k)); }
  appendChild(k) { this.children.push(k); return k; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  fire(type) { (this.listeners[type] || []).forEach((fn) => fn({target: this})); }
  remove() {}
  focus() {}
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); }
}
const walk = (n, f) => { f(n); n.children.forEach((c) => walk(c, f)); };
const find = (root, pred) => { const out = []; walk(root, (n) => pred(n) && out.push(n)); return out; };
const body = new Node('body');
globalThis.document = {
  createElement: (tag) => new Node(tag),
  createTextNode: (t) => Object.assign(new Node('#text'), {_text: t}),
  querySelector: () => null,
  querySelectorAll: () => [],
  cookie: '',
  body,
};
globalThis.setTimeout = () => 0;
globalThis.localStorage = {getItem: () => null, setItem() {}};

const {canMove, confirmText, moveProject, orgCell} = await import('../static/cve/admin-projects.js');

const WEB = {id: 7, name: 'Web', slug: 'web', org_id: 1, org_name: 'Example', deleting: false};
const ONE = [{id: 1, name: 'Example'}];
const TWO = [{id: 1, name: 'Example'}, {id: 2, name: 'Acme'}];
const PREVIEW = {preview: true, name: 'Web', renamed: false, to_org_name: 'Acme', sentence: '3 people in Example lose access, 1 person in Acme gains it.', notes: []};

test('with one organization the cell is the plain name, no choice and no Save', () => {
  assert.equal(orgCell(WEB, ONE), 'Example');
  assert.equal(canMove(WEB, ONE), false);
  assert.equal(canMove(WEB, [...ONE, {id: 3, name: 'Gone', deleting: true}]), false); // an organization being deleted is no place to move to
});

test('with two organizations the cell is a choice of every organization with the current one selected, and Save shows only after a change', () => {
  const cell = orgCell(WEB, TWO);
  const [pick] = find(cell, (n) => n.tag === 'select');
  assert.deepEqual(find(pick, (n) => n.tag === 'option').map((o) => [o.value, o.textContent]), [['1', 'Example'], ['2', 'Acme']]);
  assert.equal(pick.value, '1');
  const [save] = find(cell, (n) => n.tag === 'button');
  assert.equal(save.textContent, 'Save');
  assert.equal(save.hidden, true);
  pick.value = '2';
  pick.fire('change');
  assert.equal(save.hidden, false);
  pick.value = '1';
  pick.fire('change');
  assert.equal(save.hidden, true);
});

test('a project being deleted shows its organization as text', () => {
  assert.equal(orgCell({...WEB, deleting: true}, TWO), 'Example');
});

test('Save asks what changes, shows that one sentence, and moves on one confirm', async () => {
  const calls = [];
  const asked = [];
  const api = async (method, url, data) => { calls.push([method, url, data]); return data.confirm ? {moved: true, name: 'Web', org_name: 'Acme'} : PREVIEW; };
  const ask = async (text, opts) => { asked.push([text, opts.title, opts.ok]); return true; };
  const out = await moveProject(WEB, 2, {api, ask});
  assert.deepEqual(calls, [
    ['POST', '/cve/api/admin/projects/7/move', {org_id: 2, name: 'Web'}],
    ['POST', '/cve/api/admin/projects/7/move', {org_id: 2, name: 'Web', confirm: true}],
  ]);
  assert.deepEqual(asked, [['3 people in Example lose access, 1 person in Acme gains it.', 'Move Web to Acme?', 'Move project']]);
  assert.equal(out.moved, true);
});

test('Cancel at the confirm moves nothing', async () => {
  const calls = [];
  const api = async (method, url, data) => { calls.push(data); return PREVIEW; };
  assert.equal(await moveProject(WEB, 2, {api, ask: async () => false}), null);
  assert.equal(calls.length, 1);
  assert.ok(!calls[0].confirm);
});

test('a name the new organization already has offers a rename, then moves under the new name', async () => {
  const calls = [];
  const prompts = [];
  const api = async (method, url, data) => {
    calls.push(data);
    if (data.name === 'Web') throw Object.assign(new Error('Acme already has a project named Web. Give this project another name to move it there.'), {status: 409, data: {name_taken: true}});
    return data.confirm ? {moved: true, name: data.name, org_name: 'Acme'} : {...PREVIEW, name: data.name, renamed: true};
  };
  const prompt = (text, value) => { prompts.push([text, value]); return 'Web West'; };
  const titles = [];
  const out = await moveProject(WEB, 2, {api, ask: async (t, o) => { titles.push(o.title); return true; }, prompt});
  assert.deepEqual(prompts, [['Acme already has a project named Web. Give this project another name to move it there.', 'Web']]);
  assert.deepEqual(calls.map((c) => [c.name, Boolean(c.confirm)]), [['Web', false], ['Web West', false], ['Web West', true]]);
  assert.deepEqual(titles, ['Move Web to Acme as Web West?']);
  assert.equal(out.name, 'Web West');
});

test('another refusal is shown as the server said it, never retried', async () => {
  const api = async () => { throw Object.assign(new Error('Acme already tracks the target example.com in its project Web. Remove it from one of the two projects, then move again.'), {status: 409, data: {target_taken: 'example.com'}}); };
  await assert.rejects(moveProject(WEB, 2, {api, ask: async () => true, prompt: () => 'x'}), /already tracks the target example.com/);
});

test('the confirm text is the sentence, then what else the move does', () => {
  assert.equal(confirmText({sentence: 'A.', notes: ['B.', 'C.']}), 'A. B. C.');
});
