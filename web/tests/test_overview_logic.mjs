import assert from 'node:assert/strict';
import {test} from 'node:test';

import {AI_RECENT_MS, aiBadge, allHostsText, changesHref, hostsHref, hostsLinkHref, impactPanel, kpiHref, pillClass, pqCounts, pqDocsHref, pqMore, pqPageHref, pqWhere, readLink, rowHref, seeHostsHref, seeHostsText, sparkLabel, sparkPoints, toneClass} from '../static/cve/overview-logic.js';

test('a sparkline puts the lowest value at the bottom and the newest at the right', () => {
  const pts = sparkPoints([1, 2, 3]).split(' ').map((p) => p.split(',').map(Number));
  assert.equal(pts.length, 3);
  assert.deepEqual(pts[0], [3, 29]);
  assert.deepEqual(pts[2], [117, 3]);
  assert.ok(pts[0][1] > pts[1][1] && pts[1][1] > pts[2][1]);
});

test('a flat series is a flat line, one value is a point in the middle and nothing is nothing', () => {
  const ys = new Set(sparkPoints([5, 5, 5]).split(' ').map((p) => p.split(',')[1]));
  assert.equal(ys.size, 1);
  assert.equal(sparkPoints([7]).split(',')[0], '60.0');
  assert.equal(sparkPoints([]), '');
  assert.equal(sparkPoints(null), '');
  assert.equal(sparkPoints([1, NaN, 3]).split(' ').length, 2);
});

test('the sparkline says in words where the figure went', () => {
  assert.equal(sparkLabel('Hosts with open findings', [41, 30, 55]), 'Hosts with open findings over 3 days, rising from 41 to 55');
  assert.equal(sparkLabel('Hosts with open findings', [9, 4]), 'Hosts with open findings over 2 days, falling from 9 to 4');
  assert.equal(sparkLabel('Mean time to fix', [3.3, 3.3]), 'Mean time to fix over 2 days, flat at 3.3');
  assert.match(sparkLabel('Hosts with open findings', [1]), /not enough days/);
});

test('worse is fire and better is ok; anything else is not coloured', () => {
  assert.equal(toneClass('worse'), 'worse');
  assert.equal(toneClass('better'), 'better');
  assert.equal(toneClass('flat'), '');
  assert.equal(toneClass(undefined), '');
  assert.equal(pillClass('fire'), 'fire');
  assert.equal(pillClass('nonsense'), 'smoke');
});

test('a tile links to the page it counts, and nowhere for a slug that is not one', () => {
  assert.equal(kpiHref('exposed', 'acme'), '/cve/acme/hosts/?exposed=1');
  assert.equal(kpiHref('exposed', '_all'), '/cve/_all/hosts/?exposed=1');
  assert.equal(kpiHref('critical', 'acme'), '/cve/acme/vulns/?severity=critical');
  assert.equal(kpiHref('needs', 'acme'), '/cve/acme/situations/?tier=hygiene');  // the hosts Needs attention counts: high hygiene or worse
  assert.equal(kpiHref('needs', '_all'), '/cve/_all/situations/?tier=hygiene');
  assert.equal(kpiHref('needs', 'a/../b'), '');
  assert.equal(kpiHref('nope', 'acme'), '');
});

test('the hosts of a card are searched with the group query, encoded', () => {
  assert.equal(hostsHref('acme', {hosts_query: 'tech:"PHP"'}), '/cve/acme/hosts/?q=tech%3A%22PHP%22');
  assert.equal(hostsHref('acme', {hosts_query: ''}), '');
  assert.equal(hostsHref('bad slug', {hosts_query: 'x'}), '');
});

test('the second link is the Zero Wire briefing only when it is on radar.cloudflare.com/zero-wire, else the first CVE', () => {
  assert.deepEqual(readLink({link: 'https://radar.cloudflare.com/zero-wire/x', link_label: 'Read the Zero Wire briefing', cve_ids: ['CVE-2026-1234']}),
    {href: 'https://radar.cloudflare.com/zero-wire/x', label: 'Read the Zero Wire briefing', external: true});
  assert.equal(readLink({link: 'https://evil.example/zero-wire/', cve_ids: ['CVE-2026-1234']}).href, '/cve/cves/?id=CVE-2026-1234');
  assert.equal(readLink({link: 'javascript:alert(1)', cve_ids: ['CVE-2026-1234', 'CVE-2026-1235']}).label, 'Read CVE-2026-1234 and 1 more');
  assert.equal(readLink({cve_ids: ['<script>']}), null);
});

test('the impact panel names the hosts, splits them by project in the all-projects view and drops what is zero', () => {
  const g = {matched: 3, confirmed: 0, product_only: 4, product: 'PHP', by_project: {matched: [{project: 'Globex Corporation', n: 3}], product_only: [{project: 'Globex Corporation', n: 2}, {project: 'Stark', n: 2}, {project: 'Empty', n: 0}]}};
  const p = impactPanel(g);
  assert.deepEqual([p.matched.big, p.matched.text, p.matched.href], ['3 hosts', 'match by version, all in Globex Corporation', '']);
  assert.deepEqual([p.unknown.big, p.unknown.text], ['+4 hosts', 'run PHP, version unknown (2 Globex Corporation, 2 Stark)']);
  const one = impactPanel({matched: 1, confirmed: 1, product_only: 0, product: 'PHP', by_project: null});
  assert.deepEqual([one.matched.big, one.matched.text, one.matched.parts, one.unknown], ['1 host', 'matches by version, 1 confirmed by a check', ['matches by version', ', 1 confirmed by a check'], null]);
  const unknown = impactPanel({matched: 0, product_only: 1, product: '', by_project: null}).unknown;
  assert.deepEqual([unknown.big, unknown.text], ['1 host', 'runs the product, version unknown']);
  assert.deepEqual(impactPanel(null), {matched: null, unknown: null});
});

const LINK = (names) => `/cve/acme/hosts/?names=${names}&label=PHP%3A%20two%20flaws`;
const linked = {
  matched: 2, confirmed: 0, product_only: 2, product: 'PHP', hosts_query: 'tech:"PHP"',
  links: {matched: {href: '/cve/hooli/hosts/?names=a.example%2Cb.example&label=x', n: 2, exact: true}, product_only: {href: '/cve/_all/hosts/?names=acme%2Fc.example%2Cglobex%2Fd.example', n: 2, exact: true}},
  by_project: {
    matched: [{project: 'Hooli', n: 2, slug: 'hooli', href: '/cve/hooli/hosts/?names=a.example%2Cb.example&label=x'}],
    product_only: [{project: 'AcmeFoundation', n: 1, slug: 'acme', href: LINK('c.example')}, {project: 'GlobexCorp', n: 1, slug: 'globex', href: 'javascript:alert(1)'}],
  },
};

test('each count and each project share of it links to exactly those hosts', () => {
  const p = impactPanel(linked);
  assert.equal(p.matched.href, '/cve/hooli/hosts/?names=a.example%2Cb.example&label=x');
  assert.equal(p.unknown.href, '/cve/_all/hosts/?names=acme%2Fc.example%2Cglobex%2Fd.example');
  assert.deepEqual(p.matched.parts, ['match by version', ', ', {text: 'all in Hooli', href: '/cve/hooli/hosts/?names=a.example%2Cb.example&label=x'}]);
  assert.deepEqual(p.unknown.parts, ['run PHP, version unknown', ' (', {text: '1 AcmeFoundation', href: LINK('c.example')}, ', ', {text: '1 GlobexCorp', href: ''}, ')']);
  assert.equal(p.unknown.text, 'run PHP, version unknown (1 AcmeFoundation, 1 GlobexCorp)');
});

test('"See the N hosts" opens the same hosts as the big number: matched first, else the version-unknown ones, else the old search', () => {
  assert.equal(seeHostsHref('acme', linked), linked.links.matched.href);
  assert.equal(seeHostsHref('acme', {...linked, matched: 0}), linked.links.product_only.href);
  assert.equal(seeHostsHref('acme', {...linked, links: null}), '/cve/acme/hosts/?q=tech%3A%22PHP%22');  // a summary from before the links
  assert.equal(seeHostsHref('acme', {...linked, links: {matched: {href: 'https://evil.example/cve/acme/hosts/?q=x'}}}), '/cve/acme/hosts/?q=tech%3A%22PHP%22');
  assert.equal(seeHostsHref('acme', null), '');
});

test('a count link may only open a Hosts page of this site with an encoded query', () => {
  for (const ok of ['/cve/acme/hosts/?names=a.example', '/cve/_all/hosts/?names=acme%2Fa.example%2Cb%2Fc.example&label=PHP%3A%20x', '/cve/acme/hosts/?q=cve%3ACVE-2026-1']) {
    assert.equal(hostsLinkHref(ok), ok);
  }
  for (const bad of ['//evil.example/cve/acme/hosts/?names=a', 'https://evil.example/cve/acme/hosts/?names=a', 'javascript:alert(1)', '/cve/acme/vulns/?names=a',
    '/cve/acme/hosts/?names=a"><script>', '/cve/acme/hosts/?names=a b', '/cve/../admin/hosts/?x=1', '/cve/acme/hosts/', null, undefined, 42, {href: '/cve/acme/hosts/?x=1'}]) {
    assert.equal(hostsLinkHref(bad), '', String(bad));
  }
});

test('the small words', () => {
  assert.equal(allHostsText(693), 'All 693 hosts that need you →');
  assert.equal(allHostsText(1), 'All 1 host that needs you →');
  assert.equal(allHostsText(1345), 'All 1,345 hosts that need you →');
  assert.equal(seeHostsText(3), 'See the 3 hosts');
  assert.equal(seeHostsText(1), 'See the 1 host');
});

test('a row opens a host or a situations page of a project and nothing else', () => {
  assert.equal(rowHref('/cve/a/hosts/?host=x.example.com'), '/cve/a/hosts/?host=x.example.com');
  assert.equal(rowHref('/cve/a/situations/'), '/cve/a/situations/');
  // a Fix first line opens the finding it names: its own anchor, or the Findings list of a folded row with the lead finding open
  assert.equal(rowHref('/cve/a/vulns/#hygiene-12'), '/cve/a/vulns/#hygiene-12');
  assert.equal(rowHref('/cve/a/vulns/#match-3'), '/cve/a/vulns/#match-3');
  assert.equal(rowHref('/cve/a/vulns/?ids=match-1%2Cmatch-3&status=all&group=none#match-1'), '/cve/a/vulns/?ids=match-1%2Cmatch-3&status=all&group=none#match-1');
  assert.equal(rowHref('/cve/a/secrets/?open=4'), '/cve/a/secrets/?open=4');
  assert.equal(rowHref('/cve/a/vulns/#x"onmouseover'), '');
  assert.equal(rowHref('https://evil.example/'), '');
  assert.equal(rowHref('javascript:alert(1)'), '');
});

test('the changes link is the Changes page since the start of the week', () => {
  assert.equal(changesHref('acme', '2026-11-14T15:54:00+00:00'), '/cve/acme/changes/?since=2026-11-14');
  assert.equal(changesHref('acme', null), '/cve/acme/changes/');
  assert.equal(changesHref('a b', '2026-11-14'), '');
});

test('the AI badge reads working only while a step runs or a line is recent, idle when quiet, offline when the feed fails', () => {
  const now = Date.parse('2026-11-28T12:00:00Z');
  const iso = (ms) => new Date(now - ms).toISOString();
  assert.deepEqual(aiBadge({online: true, running: 0, newest: null, now}), {text: 'idle', cls: 'live off'});
  assert.deepEqual(aiBadge({online: true, running: 1, newest: null, now}), {text: 'working', cls: 'live'});
  assert.deepEqual(aiBadge({online: true, running: 0, newest: iso(60 * 1000), now}), {text: 'working', cls: 'live'});
  assert.deepEqual(aiBadge({online: true, running: 0, newest: iso(AI_RECENT_MS + 1000), now}), {text: 'idle', cls: 'live off'});
  assert.deepEqual(aiBadge({online: false, running: 2, newest: iso(1000), now}), {text: 'offline', cls: 'live off'});
  assert.deepEqual(aiBadge({online: true, newest: 'not a date', now}), {text: 'idle', cls: 'live off'});
});

test('the dashboard never ships the AI badge as working: it starts idle and is set from the feed', async () => {
  const {readFile} = await import('node:fs/promises');
  const html = await readFile(new URL('../cveFeed/templates/cveFeed/dashboard.html', import.meta.url), 'utf8');
  assert.match(html, /<span class="live off" id="ai-live">idle<\/span>/);
  const js = await readFile(new URL('../static/cve/dashboard.js', import.meta.url), 'utf8');
  assert.doesNotMatch(js, /\$\("ai-live"\)\.className = ok/);
  assert.match(js, /aiBadge\(/);
});

test('the post-quantum count line has every state, best first, and adds up to the total', () => {
  const c = pqCounts({counts: {ready: 2, supported: 1, classical: 5, broken: 1, not_measured: 3}, labels: {ready: 'Post-quantum ready'}});
  assert.deepEqual(c.rows.map((r) => r.state), ['ready', 'supported', 'classical', 'broken', 'not_measured']);
  assert.equal(c.total, 12);
  assert.equal(c.rows[0].label, 'Post-quantum ready');
  assert.equal(c.rows[4].label, 'Not measured');  // never the raw code, even when the server sent no label
  assert.deepEqual(pqCounts(null).rows.map((r) => r.n), [0, 0, 0, 0, 0]);
});

test('the post-quantum row links only to a project pane, the Crypto readiness page by state and the one docs page', () => {
  assert.equal(pqPageHref('/cve/acme/crypto/?state=classical'), '/cve/acme/crypto/?state=classical');
  assert.equal(pqPageHref('/cve/_all/crypto/'), '/cve/_all/crypto/');
  assert.equal(pqPageHref('/cve/acme/crypto/?state=x"onload'), '');
  assert.equal(pqPageHref('https://evil.example/cve/acme/crypto/'), '');
  assert.equal(pqDocsHref('https://github.com/hevnsnt/CVEngine/blob/HEAD/docs/CRYPTO-READINESS.md'), 'https://github.com/hevnsnt/CVEngine/blob/HEAD/docs/CRYPTO-READINESS.md');
  assert.equal(pqDocsHref('javascript:alert(1)'), '');
  assert.equal(rowHref('/cve/acme/vulns/#hygiene-12'), '/cve/acme/vulns/#hygiene-12');
  assert.equal(pqWhere({port: 443, service: 'TLS'}), 'port 443, TLS');
  assert.equal(pqMore(1), 'and 1 more host on the Crypto readiness page');
  assert.equal(pqMore(12), 'and 12 more hosts on the Crypto readiness page');
});
