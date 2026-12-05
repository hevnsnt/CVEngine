import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

import * as L from '../static/cve/crypto-logic.js';

const page = readFileSync(new URL('../static/cve/crypto.js', import.meta.url), 'utf8');
const logic = readFileSync(new URL('../static/cve/crypto-logic.js', import.meta.url), 'utf8');

test('every state the server sends has a label, a badge and a help line', () => {
  assert.deepEqual(L.STATES, ['broken', 'classical', 'supported', 'ready', 'not_measured']);
  for (const s of L.STATES) {
    assert.ok(L.STATE_LABEL[s], s);
    assert.ok(L.STATE_BADGE[s], s);
    assert.ok(L.STATE_HELP[s], s);
  }
  assert.equal(L.STATE_LABEL.not_measured, 'Not measured');
  assert.match(L.STATE_HELP.not_measured, /Never counted as classical/);
});

test('a row says the broken reasons first, then the key exchange reading', () => {
  const r = {service: 'tls', group: 'X25519', why: 'the server selected X25519 when a client offered X25519MLKEM768 first', broken: ['accepts TLS 1.0 or 1.1']};
  assert.equal(L.whyText(r), 'Broken today: accepts TLS 1.0 or 1.1. Key exchange: the server selected X25519 when a client offered X25519MLKEM768 first.');
  assert.equal(L.serviceText(r), 'TLS, X25519');
  assert.equal(L.serviceText({service: 'ssh', group: ''}), 'SSH');
});

test('a shared terminator lists three names and how many more', () => {
  const names = Array.from({length: 40}, (_, i) => `n${i}.example.com`);
  assert.equal(L.namesText({names}), 'n0.example.com, n1.example.com, n2.example.com and 37 more');
  assert.equal(L.namesText({names: ['a.example.com']}), 'a.example.com');
  assert.equal(L.tileFoot(1, 40), '1 service on 40 host names');
  assert.equal(L.tileFoot(0, 0), 'none');
});

test('only links into the app panes are followed', () => {
  assert.equal(L.safeLink('/cve/acme/vulns/#hygiene-12'), '/cve/acme/vulns/#hygiene-12');
  assert.equal(L.safeLink('https://evil.example/'), '');
  assert.equal(L.safeLink('javascript:alert(1)'), '');
  assert.equal(L.safeLink(null), '');
});

test('the exports keep the filters and name the CBOM format', () => {
  assert.equal(L.exportUrl('acme', 'cbom', {state: 'classical', service: '', q: 'www'}), '/api/v1/projects/acme/crypto-readiness/export?format=cbom&state=classical&q=www');
  assert.equal(L.fallbackName('cbom'), 'crypto-cbom.cdx.json');
  assert.equal(L.fallbackName('csv'), 'crypto-readiness.csv');
  assert.deepEqual(L.FORMATS.map(([f]) => f), ['csv', 'json', 'cbom']);
  assert.equal(L.countsFrom(new Map([['X-Export-Services', '7']])), 7);
  assert.equal(L.doneMessage(1), 'Exported 1 service.');
});

test('the page builds its DOM with text only and reads the one crypto readiness route', () => {
  assert.doesNotMatch(page, /innerHTML/);
  assert.match(logic, /\/crypto-readiness/);
});

test('no words on the page use dashes as punctuation', () => {
  for (const s of (logic + page).match(/"[^"\n]*"|`[^`\n]*`/g) || []) {
    assert.doesNotMatch(s, /\u2014|\u2013|\x2d\x2d/, s);
  }
});
