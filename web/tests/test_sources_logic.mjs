import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

// sources-logic.js is pure: the words of the Code and storage tab and the Secrets page grouping. No credential ever reaches it.
const read = (name) => readFileSync(new URL(`../static/cve/${name}`, import.meta.url), 'utf8');
const logic = await import(`data:text/javascript,${encodeURIComponent(read('sources-logic.js'))}`);

test('the tab comes from the query string', () => {
  assert.equal(logic.targetsTab('?tab=sources'), 'sources');
  assert.equal(logic.targetsTab('?tab=sources&connected=4'), 'sources');
  assert.equal(logic.targetsTab(''), 'targets');
  assert.equal(logic.targetsTab('?tab=other'), 'targets');
});

test('the account line names who the provider said, and where', () => {
  assert.equal(logic.identityLine({identity: {account: 'acme', repository_selection: 'selected'}}), 'acme (selected repositories)');
  assert.equal(logic.identityLine({identity: {login: 'alice', group: 'acme'}}), 'alice on acme');
  assert.equal(logic.identityLine({identity: {}}), 'not reported');
});

test('scopes that were not reported say so', () => {
  assert.equal(logic.scopesLine({scopes_reported: false, scopes: []}), 'Not reported by the provider');
  assert.equal(logic.scopesLine({scopes_reported: true, scopes: ['a', 'b', 'c', 'd', 'e', 'f']}), 'a, b, c, d and 2 more');
});

test('a state badge and its words come from one state value', () => {
  for (const status of ['connected', 'pending', 'disconnected', 'expired']) {
    const s = logic.stateOf({status});
    assert.ok(s.words && s.tone, status);
  }
  assert.equal(logic.stateOf({status: 'expired'}).words, 'Expired');
});

test('expiry in days', () => {
  const now = Date.parse('2026-01-01T00:00:00Z');
  assert.equal(logic.expiryWords(null, now), 'no expiry');
  assert.equal(logic.expiryWords('2025-12-31T00:00:00Z', now), 'expired');
  assert.equal(logic.expiryWords('2026-01-11T00:00:00Z', now), 'in 10 days');
});

test('the add body carries the fields and the credential, lists split', () => {
  const kind = {kind: 'docker', auth: 'token', credential: 'token', fields: [{name: 'images'}, {name: 'base_url'}]};
  assert.deepEqual(logic.addBody(kind, {images: 'a/b, c/d', base_url: '', token: 't', label: 'L'}), {kind: 'docker', label: 'L', images: ['a/b', 'c/d'], token: 't'});
  assert.equal(logic.credentialInput({credential: 'key'}).multiline, true);
  assert.equal(logic.credentialInput({credential: 'token'}).secret, true);
  assert.equal(logic.credentialInput({auth: 'github_app', credential: null}), null);
});

test('the Secrets page groups by place, hosts first, a secret under each of its places', () => {
  const a = {id: 1, places: [{type: 'repository', name: 'acme/app'}, {type: 'host', name: 'www.example.com'}]};
  const b = {id: 2, places: [{type: 'bucket', name: 'logs'}]};
  const c = {id: 3, places: [], where: null};
  const groups = logic.groupByPlace([a, b, c]);
  assert.deepEqual(groups.map((g) => [g.type, g.name, g.rows.map((r) => r.id)]), [
    ['host', '(not served now)', [3]],
    ['host', 'www.example.com', [1]],
    ['repository', 'acme/app', [1]],
    ['bucket', 'logs', [2]],
  ]);
});
