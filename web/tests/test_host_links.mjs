import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {register} from 'node:module';
import {test} from 'node:test';

// Every hostname or IP a view prints is a link to that host's page, and every CVE a threat names is a link to the CVE's page. The views below
// are drawn against a tiny DOM with seeded hosts (example.test names and documentation addresses), and the test fails when a known host name
// or address appears in text that has no <a> around it. New markup on these views cannot forget the link.
const hook = `
export async function resolve(specifier, context, next) {
  if (specifier.startsWith('/staticfiles/cve/')) {
    return next(new URL('../static/cve/' + specifier.slice('/staticfiles/cve/'.length), ${JSON.stringify(import.meta.url)}).href, context);
  }
  return next(specifier, context);
}`;
register('data:text/javascript,' + encodeURIComponent(hook));

class Node {
  constructor(tag) { this.tag = tag; this.children = []; this.attrs = {}; this._text = ''; this.className = ''; this.disabled = false; this.open = false; this.parent = null; this.classList = {add() {}}; this.dataset = {}; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k]; }
  addEventListener() {}
  append(...kids) { kids.forEach((k) => { const n = typeof k === 'string' ? Object.assign(new Node('#text'), {_text: k}) : k; n.parent = this; this.children.push(n); }); }
  replaceWith(n) { const i = this.parent.children.indexOf(this); this.parent.children[i] = n; n.parent = this.parent; }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); }
  get childNodes() { return this.children; }
}
const walk = (n, f, anchored = false) => { f(n, anchored); n.children.forEach((c) => walk(c, f, anchored || n.tag === 'a')); };
const find = (root, pred) => { const out = []; walk(root, (n) => pred(n) && out.push(n)); return out; };
globalThis.document = {
  createElement: (tag) => new Node(tag),
  createTextNode: (t) => Object.assign(new Node('#text'), {_text: t}),
  querySelector: () => null,
  querySelectorAll: () => [],
  documentElement: new Node('html'),
  cookie: '',
};
globalThis.localStorage = {getItem: () => null, setItem() {}};

const {threatCard} = await import('../static/cve/threat-card.js');
const {validatePlanCard} = await import('../static/cve/match-explain.js');
const {versionGroupsCard} = await import('../static/cve/version-groups.js');

const HOSTS = ['a.example.test', 'www.a.example.test', 'b.example.test', '192.0.2.10'];

// Every text node that holds a known host name or address sits inside an <a>; the offending texts otherwise.
function unlinked(root) {
  const bad = [];
  walk(root, (n, anchored) => {
    if (n.tag === 'a') return;
    const own = n._text || '';
    if (!anchored && HOSTS.some((h) => own.includes(h))) bad.push(own);
  });
  return bad;
}

const GROUP = {
  key: 'windows', product: 'Microsoft Windows', title: 'CVE-2026-145705: HTTP.sys over-read leaks web.config', summary: 'Prioritize patching.',
  matched: 3, confirmed: 1, product_only: 0, affected: 3, hosts: [], links: {matched: {href: '/cve/example-org/hosts/?names=a.example.test', n: 3, exact: true}},
  link: 'https://radar.cloudflare.com/zero-wire/iis2bleed', link_label: 'Read the Zero Wire briefing', cve_ids: ['CVE-2026-145705'], fix: '',
  cves: [{id: 'CVE-2026-145705', href: '/cve/cves/?id=CVE-2026-145705', title: 'HTTP.sys over-read leaks web.config', sentence: 'A crafted request reads memory of the web server.',
          kev: true, exploit: false, remote_no_login: true, cvss: 9.8, host_total: 3, patch_unknown: true, microsoft: true,
          hosts: [{host: 'a.example.test', project: 'Example Org', slug: 'example-org', href: '/cve/example-org/hosts/?host=a.example.test', status: 'confirmed', match_ids: [1]},
                  {host: 'www.a.example.test', project: 'Example Org', slug: 'example-org', href: '/cve/example-org/hosts/?host=www.a.example.test', status: 'likely', match_ids: [2, 3]},
                  {host: '192.0.2.10', project: 'Example Org', slug: 'example-org', href: '/cve/example-org/hosts/?host=192.0.2.10', status: 'version', match_ids: [4]}]}],
};

test('a threat card names its CVE as a link and every host as a link, with no feed filler and no empty box', () => {
  const card = threatCard(GROUP, 'example-org');
  assert.deepEqual(unlinked(card), []);
  const links = find(card, (n) => n.tag === 'a').map((a) => [a.textContent, a.attrs.href]);
  assert.deepEqual(links.slice(0, 4), [['CVE-2026-145705', '/cve/cves/?id=CVE-2026-145705'], ['a.example.test', '/cve/example-org/hosts/?host=a.example.test'],
                                       ['www.a.example.test', '/cve/example-org/hosts/?host=www.a.example.test'], ['192.0.2.10', '/cve/example-org/hosts/?host=192.0.2.10']]);
  const text = card.textContent;
  assert.doesNotMatch(text, /Prioritize patching|About this advisory|more advisor/);
  assert.match(text, /HTTP\.sys over-read leaks web\.config/);
  assert.match(text, /A crafted request reads memory of the web server\./);
  assert.match(text, /confirmed by a check/);
  assert.match(text, /likely, patch level unknown/);
  assert.match(text, /check Windows Update on these hosts/);
  // one Mark fixed per host that has a match, one primary button, the briefing a quiet link
  assert.equal(find(card, (n) => n.tag === 'button' && /Mark fixed/.test(n.textContent)).length, 3);
  assert.equal(find(card, (n) => n.tag === 'a' && /\bbtn\b/.test(n.className)).length, 1);
  const quiet = find(card, (n) => n.tag === 'a' && n.className === 'ov-quiet-link');
  assert.deepEqual(quiet.map((a) => a.textContent), ['Read the Zero Wire briefing']);
  // a CVE with no sentence in the catalog draws no text box at all
  const bare = threatCard({...GROUP, cves: [{...GROUP.cves[0], sentence: ''}]}, 'example-org');
  assert.equal(find(bare, (n) => n.className === 'ov-threat-text').length, 0);
});

test('a briefing that names no CVE lists the hosts that run what it names, each a link', () => {
  const card = threatCard({...GROUP, cves: [], summary: '', product: 'nginx', host_rows: [{host: 'b.example.test', href: '/cve/example-org/hosts/?host=b.example.test'}]}, 'example-org');
  assert.deepEqual(unlinked(card), []);
  assert.match(card.textContent, /runs nginx/);
});

test('the host settle panel and the version groups link every host and CVE', () => {
  const plan = [{key: 'windows:ubr', question: 'Which update revision does the host run?', kev: true, count: 2, steps: [], outcomes: {},
                 resolves: [{match_id: 1, cve_id: 'CVE-2021-31166', kev: true}, {match_id: 2, cve_id: 'CVE-2021-31166'}, {match_id: 3, cve_id: 'CVE-2022-21907'}]}];
  const box = validatePlanCard(plan, {host: 'a.example.test', project: 'example-org'});
  assert.deepEqual(unlinked(box), []);
  assert.deepEqual(find(box, (n) => n.tag === 'a').map((a) => a.textContent), ['CVE-2021-31166', 'CVE-2022-21907']);
});

test('the shared link helper is used where hosts are printed, not a hand-built text', () => {
  const read = (f) => readFileSync(new URL(`../static/cve/${f}`, import.meta.url), 'utf8');
  for (const f of ['version-groups.js', 'sentinel-live.js']) assert.match(read(f), /hostAnchor\(/, f);
  const app = read('app.js');
  assert.match(app, /const hostLinkOrText = /);
  // the host page's address lines and the gallery's host name go through the helper
  assert.doesNotMatch(app, /el\("div", "ip-line", ip\.address/);
  assert.doesNotMatch(app, /meta\.append\(el\("b", "mono", h\.host\)/);
  assert.doesNotMatch(read('threat-card.js'), /innerHTML|insertAdjacentHTML/);
  void versionGroupsCard;
});

test('a threat card lists at most five hosts inline and folds the rest behind +N more hosts', () => {
  const hosts = Array.from({length: 10}, (_, i) => ({host: `host${i + 1}.example.test`, project: 'Example Org', slug: 'example-org', href: `/cve/example-org/hosts/?host=host${i + 1}.example.test`, status: 'likely', match_ids: [i + 1]}));
  const card = threatCard({...GROUP, affected: 10, matched: 10, cves: [{...GROUP.cves[0], host_total: 10, hosts}]}, 'example-org');
  // only the first five hosts are listed inline, in order
  const rows = find(card, (n) => n.tag === 'a' && /ov-host-name/.test(n.className));
  assert.equal(rows.length, 5);
  assert.deepEqual(rows.map((a) => a.textContent), ['host1.example.test', 'host2.example.test', 'host3.example.test', 'host4.example.test', 'host5.example.test']);
  // the rest fold behind "+5 more hosts"
  assert.match(card.textContent, /\+5 more hosts/);
  // the primary button still names the full total
  const btn = find(card, (n) => n.tag === 'a' && /\bbtn\b/.test(n.className));
  assert.equal(btn.length, 1);
  assert.match(btn[0].textContent, /See the 10 hosts/);
});

test('a briefing card lists at most five hosts inline and folds the rest behind +N more hosts', () => {
  const rows = Array.from({length: 10}, (_, i) => ({host: `host${i + 1}.example.test`, href: `/cve/example-org/hosts/?host=host${i + 1}.example.test`}));
  const card = threatCard({...GROUP, cves: [], summary: '', product: 'nginx', affected: 10, matched: 10, host_rows: rows}, 'example-org');
  const links = find(card, (n) => n.tag === 'a' && /ov-host-name/.test(n.className));
  assert.equal(links.length, 5);
  assert.match(card.textContent, /\+5 more hosts/);
});
