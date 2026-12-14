import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtempSync, readFileSync, writeFileSync} from 'node:fs';
import {register} from 'node:module';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {mock, test} from 'node:test';

// SOC mode's side panel (static/cve/soc-top10.js): the turn taking between Scanning now and the Top 10 to fix, driven with fake timers, with and
// without reduced motion, and the Top 10 rows drawn against a tiny DOM: every host name and address in them is inside a link to the host's page,
// and every CVE id is a link.
const hook = `
export async function resolve(specifier, context, next) {
  if (specifier.startsWith('/staticfiles/cve/')) {
    return next(new URL('../static/cve/' + specifier.slice('/staticfiles/cve/'.length), ${JSON.stringify(import.meta.url)}).href, context);
  }
  return next(specifier, context);
}`;
register('data:text/javascript,' + encodeURIComponent(hook));

class Node {
  constructor(tag) { this.tag = tag; this.children = []; this.attrs = {}; this._text = ''; this.className = ''; this.dataset = {}; this.title = ''; }
  get classList() {
    const names = () => this.className.split(/\s+/).filter(Boolean);
    return {
      add: (c) => { if (!names().includes(c)) this.className = [...names(), c].join(' '); },
      remove: (c) => { this.className = names().filter((n) => n !== c).join(' '); },
      contains: (c) => names().includes(c),
    };
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k]; }
  append(...kids) { kids.forEach((k) => { const n = typeof k === 'string' ? Object.assign(new Node('#text'), {_text: k}) : k; this.children.push(n); }); }
  replaceChildren(...kids) { this.children = []; this._text = ''; this.append(...kids); }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); }
}
globalThis.document = {createElement: (tag) => new Node(tag), createTextNode: (t) => Object.assign(new Node('#text'), {_text: t})};

const {FADE_MS, PANEL_MS, clockText, renderTop, rotation} = await import('../static/cve/soc-top10.js');

// node's mock clock jumps to the end of a long tick before it runs what fell due inside it, so time moves in small steps here, as it does for real
const advance = (ms) => { for (let left = ms; left > 0; left -= 100) mock.timers.tick(Math.min(100, left)); };
const fakeTime = (body) => async () => {
  mock.timers.enable({apis: ['setTimeout', 'setInterval', 'Date'], now: 0});
  try { await body(); } finally { mock.timers.reset(); }
};

test('the panel starts on Scanning now and turns to the Top 10 after five minutes, fading out first', fakeTime(() => {
  const feed = new Node('aside');
  const shown = [];
  const turns = rotation(feed, {reduced: () => false, onShow: (p) => shown.push(p)});
  turns.start();
  assert.equal(feed.dataset.panel, 'scans');
  assert.equal(feed.getAttribute('aria-label'), 'Scanning now');
  advance(PANEL_MS - 1);
  assert.equal(feed.dataset.panel, 'scans');
  assert.equal(feed.classList.contains('soc-fading'), false);
  advance(1);
  assert.equal(feed.classList.contains('soc-fading'), true, 'it fades out before it changes');
  assert.equal(feed.dataset.panel, 'scans', 'the content changes only once it cannot be seen');
  advance(FADE_MS);
  assert.equal(feed.dataset.panel, 'top');
  assert.equal(feed.classList.contains('soc-fading'), false, 'and it fades back in');
  assert.equal(feed.getAttribute('aria-label'), 'Top 10 to fix');
  advance(PANEL_MS);
  advance(FADE_MS);
  assert.equal(feed.dataset.panel, 'scans', 'then back to Scanning now');
  advance(PANEL_MS + FADE_MS);
  assert.equal(feed.dataset.panel, 'top', 'and so on');
  assert.deepEqual(shown, ['scans', 'top', 'scans', 'top']);
}));

test('with reduced motion the panels change at once, with no fade', fakeTime(() => {
  const feed = new Node('aside');
  const turns = rotation(feed, {reduced: () => true});
  turns.start();
  advance(PANEL_MS);
  assert.equal(feed.dataset.panel, 'top');
  assert.equal(feed.classList.contains('soc-fading'), false);
  advance(PANEL_MS);
  assert.equal(feed.dataset.panel, 'scans');
}));

test('the countdown counts the time left on the panel shown, and stopping goes back to Scanning now', fakeTime(() => {
  const feed = new Node('aside');
  const turns = rotation(feed, {reduced: () => false});
  turns.start();
  assert.equal(clockText(turns.remaining()), '5:00');
  advance(55 * 1000);
  assert.equal(clockText(turns.remaining()), '4:05');
  advance(PANEL_MS - 55 * 1000 + FADE_MS);
  assert.equal(clockText(turns.remaining()), '5:00', 'the count starts again as the panel turns');
  turns.stop();
  assert.equal(feed.dataset.panel, 'scans');
  assert.equal(feed.classList.contains('soc-fading'), false);
  advance(PANEL_MS * 3);
  assert.equal(feed.dataset.panel, 'scans', 'a stopped rotation never turns again');
}));

test('stopping in the middle of a fade leaves no fade behind', fakeTime(() => {
  const feed = new Node('aside');
  const turns = rotation(feed, {reduced: () => false});
  turns.start();
  advance(PANEL_MS + 10);
  turns.stop();
  advance(FADE_MS);
  assert.equal(feed.dataset.panel, 'scans');
  assert.equal(feed.classList.contains('soc-fading'), false);
}));

const HOSTS = ['a.example.test', 'b.example.test', '192.0.2.10', '198.51.100.7'];
const walk = (n, f, anchored = false) => { f(n, anchored); n.children.forEach((c) => walk(c, f, anchored || n.tag === 'a')); };
const find = (root, pred) => { const out = []; walk(root, (n) => pred(n) && out.push(n)); return out; };
const unlinked = (root, words) => {
  const bad = [];
  walk(root, (n, anchored) => { if (n.tag !== 'a' && !anchored && words.some((h) => (n._text || '').includes(h))) bad.push(n._text); });
  return bad;
};
const DATA = {total: 14, items: [
  {rank: 1, cve: 'CVE-2026-0001', what: 'Example Server 2.4', more: 2, more_cves: ['CVE-2026-0002', 'CVE-2026-0003'], host: 'a.example.test', address: '192.0.2.10',
   project: 'example-a', project_name: 'Example A', heat: 'fire', kev: true, sure: 'Confirmed', kind: 'match', id: 41, link: '/cve/example-a/vulns/#match-41'},
  {rank: 2, cve: '', what: 'Open database on CVE-2026-0009 port', more: 0, more_cves: [], host: '198.51.100.7', address: '',
   project: 'example-b', project_name: 'Example B', heat: 'smoke', kev: false, sure: 'Likely', kind: 'vulnerability', id: 7, link: '/cve/example-b/vulns/#vulnerability-7'},
  {rank: 3, cve: 'CVE-2026-0004', what: 'Example Mail 1.0', more: 0, more_cves: [], host: 'b.example.test', address: '',
   project: 'example-b', project_name: 'Example B', heat: '', kev: false, sure: 'Likely', kind: 'match', id: 9, link: '/cve/example-b/vulns/#match-9'},
]};

test('every host name, address and CVE id in the Top 10 is a link, and each host link opens that host', () => {
  const list = new Node('ol'), count = new Node('span');
  renderTop(list, count, DATA, '_all');
  assert.equal(find(list, (n) => n.tag === 'li').length, 3);
  assert.deepEqual(unlinked(list, HOSTS), []);
  assert.deepEqual(unlinked(list, ['CVE-2026-0001', 'CVE-2026-0004', 'CVE-2026-0009']), []);
  const hrefs = find(list, (n) => n.tag === 'a').map((a) => a.attrs.href);
  assert.ok(hrefs.includes('/cve/example-a/hosts/?host=a.example.test'), hrefs);
  assert.ok(hrefs.includes('/cve/example-b/hosts/?host=198.51.100.7'), hrefs);
  assert.ok(hrefs.includes('/cve/example-a/matches/#41'), 'a CVE opens its match on that host');
  assert.ok(hrefs.includes('/cve/example-b/vulns/#vulnerability-7'), 'a finding opens on the Findings page');
  assert.match(list.textContent, /a\.example\.test \(192\.0\.2\.10\)/, 'a host shows its address in parentheses');
  assert.match(list.textContent, /and 2 more CVEs/);
  assert.match(list.textContent, /Example A/, 'All projects names each row\'s project');
  assert.equal(count.textContent, '3 of 14');
  const badges = find(list, (n) => /\bbadge\b/.test(n.className)).map((n) => n.className);
  assert.deepEqual(badges, ['badge fire', 'badge smoke']);
});

test('one project leaves the project tag out; an empty scope says one calm sentence; nothing read yet says so', () => {
  const list = new Node('ol'), count = new Node('span');
  renderTop(list, count, DATA, 'example-a');
  assert.doesNotMatch(list.textContent, /Example A/);
  renderTop(list, count, {items: [], total: 0}, '_all');
  assert.equal(list.textContent, 'Nothing in these projects needs a fix right now.');
  assert.equal(count.textContent, '');
  renderTop(list, count, null, '_all');
  assert.equal(list.textContent, 'Reading the findings to fix.');
});

test('the graph page script that runs the panels parses, and wires the turns to SOC mode', () => {
  const html = readFileSync(new URL('../cveFeed/templates/cveFeed/graph.html', import.meta.url), 'utf8');
  const script = html.split('<script type="module">')[1].split('</script>')[0];
  assert.doesNotMatch(script, /\{%/, 'no template tag inside the module script');
  const file = join(mkdtempSync(join(tmpdir(), 'soc-')), 'graph.mjs');
  writeFileSync(file, script);
  execFileSync(process.execPath, ['--check', file]);  // throws on a syntax error
  assert.match(script, /turns\.start\(\)/);
  assert.match(script, /turns\.stop\(\)/);
  assert.match(script, /\/cve\/api\/soc-top\?/);
  for (const id of ['soc-feed', 'soc-top', 'soc-top-count', 'soc-scans']) assert.ok(html.includes(`id="${id}"`), id);
});
