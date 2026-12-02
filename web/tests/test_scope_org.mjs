import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';

// scope-org.js runs in <head> on every page. On an All projects page (<html data-scope-org>) it puts the page's organization on every
// request and followed link for All projects, so the data always matches the organization the heading names, whatever the shared
// browser session says. It is a classic script, so it runs here in a context with a stand-in window and document.
const source = readFileSync(new URL('../static/cve/scope-org.js', import.meta.url), 'utf8');

function load(scopeOrg, href = 'https://cve.example/cve/?project=_all&org=default') {
  const sent = [];
  const listeners = {};
  const root = {
    hasAttribute: (k) => k === 'data-scope-org' && scopeOrg !== null,
    getAttribute: (k) => (k === 'data-scope-org' ? scopeOrg : null),
  };
  const window = {location: {href}, fetch: (input, init) => { sent.push(input); return Promise.resolve({input, init}); }};
  const document = {documentElement: root, addEventListener: (name, fn, capture) => { listeners[name] = {fn, capture}; }};
  const ctx = {window, document, URL, Request, console};
  vm.runInNewContext(source, ctx);
  return {window, sent, listeners};
}

test('an All projects page names its organization on each request it makes for All projects', async () => {
  const {window, sent} = load('default');
  await window.fetch('/cve/api/stats?project=_all');
  await window.fetch('/cve/api/graph?v=1&project=_all');
  await window.fetch('/api/v1/projects/_all/situations?page_size=50');
  await window.fetch('/api/v1/projects/_all/hosts');
  await window.fetch(new URL('https://cve.example/cve/api/discovery?scan=&after=0&project=_all'));
  assert.deepEqual(sent.slice(0, 4), [
    '/cve/api/stats?project=_all&org=default',
    '/cve/api/graph?v=1&project=_all&org=default',
    '/api/v1/projects/_all/situations?page_size=50&org=default',
    '/api/v1/projects/_all/hosts?org=default',
  ]);
  assert.equal(sent[4], 'https://cve.example/cve/api/discovery?scan=&after=0&project=_all&org=default');
});

test('a Request object is rebuilt with the organization and keeps its method', async () => {
  const {window, sent} = load('default');
  await window.fetch(new Request('https://cve.example/api/v1/projects/_all/findings', {method: 'GET', headers: {Accept: 'application/json'}}));
  assert.equal(sent[0].url, 'https://cve.example/api/v1/projects/_all/findings?org=default');
  assert.equal(sent[0].headers.get('Accept'), 'application/json');
});

test('every organization is named too, so the session never decides', async () => {
  const {window, sent} = load('');
  await window.fetch('/cve/api/stats?project=_all');
  assert.deepEqual(sent, ['/cve/api/stats?project=_all&org=']);
});

test('an address that already names an organization, a project, another site or nothing scoped is left alone', async () => {
  const {window, sent} = load('default');
  const untouched = [
    '/cve/api/stats?project=_all&org=',
    '/cve/api/stats?project=_all&org=lakeside',
    '/cve/api/stats?project=acme',
    '/api/v1/projects/acme/hosts',
    '/api/v1/projects/_allowed/hosts',
    '/cve/api/feed?after=5',
    '/cve/api/alive?t=1',
    'https://other.example/api/v1/projects/_all/hosts',
  ];
  for (const u of untouched) await window.fetch(u);
  assert.deepEqual(sent, untouched);
});

test('a project page and a page with no project change nothing', async () => {
  const {window, sent, listeners} = load(null, 'https://cve.example/cve/?project=acme');
  await window.fetch('/cve/api/stats?project=_all');
  assert.deepEqual(sent, ['/cve/api/stats?project=_all']);
  assert.equal(listeners.click, undefined);
  assert.equal(window.cveScopeOrg.org, null);
});

test('a link followed from the page keeps the organization', () => {
  const {listeners} = load('default');
  assert.equal(listeners.click.capture, true);
  const link = (href) => {
    const a = {attrs: {href}, getAttribute: (k) => a.attrs[k], setAttribute: (k, v) => { a.attrs[k] = v; }};
    a.closest = () => a;
    return a;
  };
  const rail = link('/cve/_all/hosts/');
  listeners.click.fn({target: rail});
  assert.equal(rail.attrs.href, '/cve/_all/hosts/?org=default');
  const threat = link('/cve/_all/hosts/?names=a.example.com#x');
  listeners.auxclick.fn({target: threat});
  assert.equal(threat.attrs.href, '/cve/_all/hosts/?names=a.example.com&org=default#x');
  const other = link('/cve/acme/hosts/');
  listeners.click.fn({target: other});
  assert.equal(other.attrs.href, '/cve/acme/hosts/');
  const chosen = link('/cve/_all/hosts/?org=');
  listeners.click.fn({target: chosen});
  assert.equal(chosen.attrs.href, '/cve/_all/hosts/?org=');
});
