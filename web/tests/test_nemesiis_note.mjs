// The note under CVE-2026-142748 (NemesIIS) on a threat card: the facts a host owner acts on, one step each, in plain words. Every other
// CVE keeps the one-sentence note. The steps name only what Microsoft's advisory and the public write-ups state; no request, payload or
// exploit path appears in them.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

const logic = await import('../static/cve/match-close-logic.js');
const {patchNote, NEMESIIS_ID, NEMESIIS_STEPS} = logic;
const NEMESIIS = {id: NEMESIIS_ID, patch_unknown: true, microsoft: true};

test('NemesIIS gets its steps, one item each, and the other CVEs keep one sentence', () => {
  const note = patchNote(NEMESIIS);
  assert.ok(Array.isArray(note));
  assert.equal(note.length, NEMESIIS_STEPS.length);
  assert.equal(typeof patchNote({id: 'CVE-2026-90001', patch_unknown: true, microsoft: true}), 'string');
  assert.match(patchNote({id: 'CVE-2026-90001', patch_unknown: true, microsoft: true}), /check Windows Update on these hosts/);
  assert.equal(patchNote({id: 'CVE-2026-90001', patch_unknown: true, microsoft: false}).includes('check the installed update'), true);
  assert.equal(patchNote({id: NEMESIIS_ID, patch_unknown: false}), '');
  assert.equal(patchNote(null), '');
});

test('the steps carry the fixed builds, the one check, the restart and the separate update', () => {
  const text = patchNote(NEMESIIS).join(' ');
  for (const fact of ['4.8.4813.0', '4.8.9366.0', '4.8.10011.0 on Windows 11 26H2', '4.7.4152.0', '2.0.50727.8990', '2.0.50727.9077',
    '2.0.50727.9192', 'System.Web.dll', 'VersionInfo.FileVersion', 'restart', 'separately from the monthly Windows update',
    'Windows Server 2012 R2', 'Windows Server 2008 R2', 'ransomware campaigns', 'machineKey', '_vti_*.aspx', 'aspnet_client',
    'Switch.System.IO.UseLegacyPathHandling', 'web application firewall', 'does not replace the update']) {
    assert.ok(text.includes(fact), `missing: ${fact}`);
  }
});

test('no dash of any kind and no double hyphen in the user-facing text', () => {
  const text = patchNote(NEMESIIS).join(' ');
  assert.doesNotMatch(text, /[\u2012\u2013\u2014\u2015]|\u002d\u002d/);
});

test('the steps name no request path, payload or exploit step', () => {
  const text = patchNote(NEMESIIS).join(' ').toLowerCase();
  for (const word of ['payload', 'exploit code', 'curl ', 'http://', 'https://', 'post /', 'get /', 'viewstate']) {
    assert.ok(!text.includes(word), `unexpected: ${word}`);
  }
});

test('the card renders the steps as a list', () => {
  const src = readFileSync(new URL('../static/cve/threat-card.js', import.meta.url), 'utf8');
  assert.match(src, /Array\.isArray\(note\)/);
  assert.match(src, /"ov-note-steps"/);
  assert.doesNotMatch(src, /innerHTML|insertAdjacentHTML/);
});
