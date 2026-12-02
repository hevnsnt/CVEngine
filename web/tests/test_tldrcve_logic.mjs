import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

// tldrcve-logic.js turns the tl;drCVE write-up the server sends on a CVE match (cveFeed.intel.tldrcve_view) into the lines of its fold.
const read = (name) => readFileSync(new URL(name, import.meta.url), 'utf8');
const T = await import(`data:text/javascript,${encodeURIComponent(read('../static/cve/tldrcve-logic.js'))}`);
const app = read('../static/cve/app.js');

// what the server sends for the recorded WP Rocket page (tests/fixtures/tldrcve/wp-rocket-rce.json)
const VIEW = {
  name: 'WP Rocket RCE', url: 'https://tldrcve.com/wp-rocket-rce/', kind: 'vulnerability', verdict: 'if', verdict_label: 'Patch now if',
  scare: 2.8, scare_label: 'Check today', exploit: 'demonstrated', attacks: 'seen', kev: '', no_login: true, updated: '2026-12-02',
  tldr: 'WP Rocket, a WordPress caching plugin, lets attackers with no login plant and run PHP code.',
  affected: [{label: 'WP Rocket older than 3.24.2', text: '3.24.2 (19 Nov 2026) fixes it.'}, {label: 'A risky setting is on', text: 'At least one of these is on.'}],
  fixed_in: [{product: 'WP Rocket', line: '3.24', fixed: '3.24.2'}], page_read: true, license: 'CC BY 4.0',
  license_url: 'https://creativecommons.org/licenses/by/4.0/',
  credit: 'From tl;drCVE (tldrcve.com), licensed CC BY 4.0. Shortened here: the check commands are left out. A write-up is a hint; the scan evidence decides.',
};

test('the fold summary names the verdict and the scare level', () => {
  assert.equal(T.tldrcveSummary(VIEW), 'Patch now if, scare 2.8 of 4 (Check today)');
  assert.equal(T.tldrcveSummary({kind: 'incident'}), 'Incident');
  assert.equal(T.tldrcveSummary({}), 'A plain-English write-up of this CVE');
});

test('the rows read as words', () => {
  assert.deepEqual(T.tldrcveRows(VIEW), [
    {label: 'Verdict', value: 'Patch now if'}, {label: 'Scare level', value: '2.8 of 4, Check today'},
    {label: 'Exploit', value: 'demonstrated'}, {label: 'Attacks', value: 'seen'}, {label: 'Login needed', value: 'No'},
    {label: 'Updated', value: '2026-12-02'},
  ]);
  const rows = T.tldrcveRows({...VIEW, no_login: null, kev: '2026-10-26', exploit: 'none', attacks: 'none'});
  assert.ok(!rows.some((r) => r.label === 'Login needed'));  // unknown stays unsaid
  assert.deepEqual(rows.find((r) => r.label === 'CISA KEV'), {label: 'CISA KEV', value: 'Listed 2026-10-26'});
  assert.equal(rows.find((r) => r.label === 'Exploit').value, 'none known');
  assert.equal(rows.find((r) => r.label === 'Attacks').value, 'none seen');
});

test('the affected conditions and the first fixed versions', () => {
  assert.deepEqual(T.tldrcveConditions(VIEW).map((c) => c.label), ['WP Rocket older than 3.24.2', 'A risky setting is on']);
  assert.deepEqual(T.tldrcveFixed(VIEW), ['WP Rocket 3.24: 3.24.2']);
  assert.deepEqual(T.tldrcveConditions({}), []);
});

test('the credit names the source, the license with its link and the page', () => {
  const c = T.tldrcveCredit(VIEW);
  assert.match(c.text, /tl;drCVE \(tldrcve\.com\), licensed CC BY 4\.0/);
  assert.match(c.text, /check commands are left out/);
  assert.deepEqual(c.license, {label: 'CC BY 4.0', href: 'https://creativecommons.org/licenses/by/4.0/'});
  assert.deepEqual(c.page, {label: 'Read WP Rocket RCE on tldrcve.com', href: 'https://tldrcve.com/wp-rocket-rce/'});
});

test('the match detail renders the fold beside the advisory', () => {
  assert.match(app, /import \{ tldrcveConditions, tldrcveCredit, tldrcveFixed, tldrcveRows, tldrcveSummary \} from "\/staticfiles\/cve\/tldrcve-logic\.js";/);
  assert.match(app, /fold\("tl;drCVE write-up", tldrcveSummary\(t\)\)/);
  assert.match(app, /\[checkFold, advisoryFold, tldrFold, seenFold,/);
});
