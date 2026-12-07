import assert from 'node:assert/strict';
import {register} from 'node:module';
import {test} from 'node:test';

// Administration, People: the Scope cell, its hover text, the Manage block, the "Can see" filter and the search words
// (static/cve/admin-people.js), from the ``scope`` the server sends for each person.
const hook = `
export async function resolve(specifier, context, next) {
  if (specifier.startsWith('/staticfiles/cve/')) {
    return next(new URL('../static/cve/' + specifier.slice('/staticfiles/cve/'.length), ${JSON.stringify(import.meta.url)}).href, context);
  }
  return next(specifier, context);
}`;
register('data:text/javascript,' + encodeURIComponent(hook));

class Node {
  constructor(tag) { this.tag = tag; this.children = []; this.attrs = {}; this.style = {}; this.dataset = {}; this._text = ''; this.className = ''; this.listeners = {}; this.value = ''; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k]; }
  append(...kids) { kids.forEach((k) => this.children.push(typeof k === 'string' ? Object.assign(new Node('#text'), {_text: k}) : k)); }
  appendChild(k) { this.children.push(k); return k; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); }
}
const walk = (n, f) => { f(n); n.children.forEach((c) => walk(c, f)); };
const find = (root, pred) => { const out = []; walk(root, (n) => pred(n) && out.push(n)); return out; };
const byClass = (root, cls) => find(root, (n) => (n.className || '').split(' ').includes(cls));
globalThis.document = {createElement: (tag) => new Node(tag), querySelector: () => null, querySelectorAll: () => [], cookie: ''};
globalThis.localStorage = {getItem: () => null, setItem() {}};

const {canSee, projectWords, scopeBlock, scopeCell, scopeFilter, scopeTitle, searchText} = await import('../static/cve/admin-people.js');

const ORG = {id: 1, name: 'Example Org', projects: 3};
const LABS = {id: 2, name: 'Example Labs', projects: 1};
const proj = (id, name, orgId, orgName) => ({id, name, org_id: orgId, org_name: orgName});
const person = (scope, extra = {}) => ({username: 'pat', name: 'Pat Example', email: 'pat@example.test', scope, ...extra});
const ADMIN = person({everything: true, orgs: [], projects: [], summary: 'Everything'});
const MEMBER = person({everything: false, orgs: [ORG], projects: [], summary: 'Example Org'});
const NOBODY = person({everything: false, orgs: [], projects: [], summary: 'Nothing yet'});
const MANY = person({everything: false, orgs: [], summary: 'Api, Mail and 2 more',
  projects: [proj(11, 'Api', 1, 'Example Org'), proj(12, 'Mail', 1, 'Example Org'), proj(13, 'Web', 1, 'Example Org'), proj(21, 'Lab', 2, 'Example Labs')]});
const lines = (cell) => byClass(cell, 'scope-item').map((n) => n.children.map((c) => c.textContent));

test('an App Admin can see everything', () => {
  const cell = scopeCell(ADMIN);
  assert.equal(cell.textContent, 'Everything');
  assert.equal(byClass(cell, 'badge').length, 0);
});

test('an Org Member shows the organization and all of its projects', () => {
  assert.deepEqual(lines(scopeCell(MEMBER)), [['Example Org', 'all 3 projects']]);
  assert.equal(projectWords(0), 'no projects yet');
  assert.equal(projectWords(1), '1 project');
});

test('a Project Member shows each project with its organization in small text, two at most, then +N more with the full list on hover', () => {
  const cell = scopeCell(MANY);
  assert.deepEqual(lines(cell), [['Api', 'Example Org'], ['Mail', 'Example Org']]);
  const [small] = find(byClass(cell, 'scope-item')[0], (n) => n.className === 'note');
  assert.equal(small.textContent, 'Example Org');
  assert.equal(byClass(cell, 'scope-more')[0].textContent, '+2 more');
  assert.equal(cell.getAttribute('title'), 'Api (Example Org)\nMail (Example Org)\nWeb (Example Org)\nLab (Example Labs)');
  assert.equal(scopeTitle(MANY.scope).split('\n').length, 4);
});

test('two places show both and no +N more', () => {
  const two = person({everything: false, orgs: [ORG], projects: [proj(21, 'Lab', 2, 'Example Labs')]});
  assert.deepEqual(lines(scopeCell(two)), [['Example Org', 'all 3 projects'], ['Lab', 'Example Labs']]);
  assert.equal(byClass(scopeCell(two), 'scope-more').length, 0);
});

test('a person who can see nothing gets the warning badge', () => {
  const cell = scopeCell(NOBODY);
  const [b] = byClass(cell, 'badge');
  assert.equal(b.textContent, 'nothing yet');
  assert.ok(b.className.includes('medium'));
  assert.match(cell.getAttribute('title'), /Manage/);
});

test('Manage lists every place, and says what an invited person will see', () => {
  const block = scopeBlock(MANY);
  assert.equal(byClass(block, 'scope-lead')[0].textContent, 'Can see');
  assert.equal(byClass(block, 'scope-item').length, 4);
  const invited = scopeBlock({...MEMBER, invite_pending: true});
  assert.equal(byClass(invited, 'scope-lead')[0].textContent, 'Will see, once they choose a password');
  assert.match(scopeBlock(ADMIN).textContent, /Everything, as an App Admin/);
  assert.match(scopeBlock(NOBODY).textContent, /nothing yet/);
});

test('the Can see filter matches organizations through their projects and projects through their organization', () => {
  const projects = [proj(11, 'Api', 1, 'Example Org'), proj(21, 'Lab', 2, 'Example Labs')];
  assert.ok(canSee(MEMBER, '', projects));
  assert.ok(canSee(MEMBER, 'org:1', projects));
  assert.ok(!canSee(MEMBER, 'org:2', projects));
  assert.ok(canSee(MEMBER, 'project:11', projects)); // the org role covers the project
  assert.ok(!canSee(MEMBER, 'project:21', projects));
  assert.ok(canSee(MANY, 'org:2', projects)); // one project of the organization
  assert.ok(canSee(MANY, 'project:21', projects));
  assert.ok(canSee(ADMIN, 'project:21', projects));
  assert.ok(!canSee(NOBODY, 'org:1', projects));
});

test('the filter lists organizations then projects, skips places being deleted, and is absent with one place', () => {
  const pick = scopeFilter([{id: 1, name: 'Example Org'}, {id: 3, name: 'Gone', deleting: true}],
    [{id: 11, name: 'Api', org_name: 'Example Org'}]);
  assert.deepEqual(find(pick, (n) => n.tag === 'option').map((o) => [o.value, o.textContent]),
    [['', 'Can see: any'], ['org:1', 'Can see: Example Org'], ['project:11', 'Can see: Api (Example Org)']]);
  assert.deepEqual(find(pick, (n) => n.tag === 'optgroup').map((g) => g.attrs.label), ['Organizations', 'Projects']);
  assert.equal(scopeFilter([{id: 1, name: 'Example Org'}], []), null);
});

test('the search words include the places a person can see', () => {
  assert.ok(searchText(MANY).includes('lab'));
  assert.ok(searchText(MANY).includes('example labs'));
  assert.ok(searchText(MEMBER).includes('example org'));
  assert.ok(searchText(MEMBER).includes('pat@example.test'));
});
