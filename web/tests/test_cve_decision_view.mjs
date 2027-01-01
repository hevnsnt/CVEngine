import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

// What cvENGINE decided about a CVE (static/cve/cve-decision.js), on the CVE page and a finding: words, steps and evidence, text only.
class Node {
  constructor(tag, cls, text) { this.tag = tag; this.cls = cls || ''; this.text = text || ''; this.kids = []; }
  append(...kids) { this.kids.push(...kids); }
  get textContent() { return this.text + this.kids.map((k) => k.textContent).join(''); }
}
globalThis.document = {createTextNode: (t) => new Node('#text', '', t)};
globalThis.__el = (tag, cls, text) => new Node(tag, cls, text);
const source = readFileSync(new URL('../static/cve/cve-decision.js', import.meta.url), 'utf8')
  .replace(/import [^;]+;/, 'const el = globalThis.__el; const badge = (t, c) => el("span", `badge ${c}`, t);');
const {decisionView, decisionTime} = await import(`data:text/javascript,${encodeURIComponent(source)}`);

const decision = {
  outcome: 'read_queued', label: 'Version read queued', summary: '2 hosts run it.', minutes_to_decision: 4.2, reopened: 1,
  steps: [{question: 'Which fact is missing?', text: 'Missing: the nginx version.', evidence: ['<b>www.example.com</b>: nginx']}],
};

test('the outcome, the time it took and each step with its evidence are shown', () => {
  const text = decisionView(decision, 'Main').textContent;
  for (const part of ['Main', 'Version read queued', '2 hosts run it.', 'Decided 4 minutes after its arrival.', 'Changed 1 time since.', 'Missing: the nginx version.', '<b>www.example.com</b>: nginx']) {
    assert.ok(text.includes(part), part);
  }
});

test('an open decision has no steps and no time', () => {
  const box = decisionView({outcome: 'open', label: 'Being decided', summary: 'The CVE arrived and is being decided.', minutes_to_decision: null, reopened: 0, steps: []});
  assert.equal(box.textContent, 'Being decidedThe CVE arrived and is being decided.');
});

test('the time is said in the unit a person reads', () => {
  assert.equal(decisionTime(0.3), 'Decided within a minute of its arrival.');
  assert.equal(decisionTime(180), 'Decided 3 hours after its arrival.');
  assert.equal(decisionTime(null), '');
});
