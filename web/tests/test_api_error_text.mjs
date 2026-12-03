import assert from 'node:assert/strict';
import {readdirSync, readFileSync} from 'node:fs';
import {register} from 'node:module';
import {test} from 'node:test';

import {Page} from './fake_page.mjs';

// A failed API call shows the server's human sentence ("message"), never its machine code ("error": "updates_managed"), and a plain sentence
// when the answer held nothing readable. Covers the shared helper, the shared api() and toast() of ui.js, and a source guard over every page script.
const hook = `
export async function resolve(specifier, context, next) {
  if (specifier.startsWith('/staticfiles/cve/')) {
    return next(new URL('../static/cve/' + specifier.slice('/staticfiles/cve/'.length), ${JSON.stringify(import.meta.url)}).href, context);
  }
  return next(specifier, context);
}`;
register('data:text/javascript,' + encodeURIComponent(hook));
globalThis.document = {createElement: (tag) => new Page(tag), body: new Page('body'), cookie: '', querySelector: () => null, querySelectorAll: () => [], addEventListener() {}, documentElement: new Page('html')};
globalThis.window = globalThis;
globalThis.localStorage = {getItem: () => null, setItem() {}, removeItem() {}};

const {apiErrorText, isBareCode, readableMessage, statusSentence} = await import('../static/cve/api-error.js');
const ui = await import('../static/cve/ui.js');

const MANAGED = {error: 'updates_managed', message: 'This server is kept up to date for you. Nothing to do here.'};

test('the human message wins over the error code', () => {
  assert.equal(apiErrorText(MANAGED, 403), MANAGED.message);
  assert.equal(apiErrorText({error: 'reauth_needed', code: 'reauth_needed', message: 'Confirm it is you.'}, 403), 'Confirm it is you.');
  assert.equal(apiErrorText({detail: 'Authentication credentials were not provided.'}, 401), 'Authentication credentials were not provided.');
});

test('an error that is already a sentence is still shown', () => {
  assert.equal(apiErrorText({error: 'Choose at least one target.'}, 400), 'Choose at least one target.');
  assert.equal(apiErrorText({error: 'not found'}, 404), 'not found');
});

test('a bare code alone is never shown: the status sentence stands in', () => {
  for (const code of ['updates_managed', 'forbidden', 'not_linked', 'too_many_attempts', 'bad_request', 'rate.limited']) {
    assert.ok(isBareCode(code), code);
    const text = apiErrorText({error: code}, 403);
    assert.equal(text, statusSentence(403));
    assert.doesNotMatch(text, /_/);
  }
  assert.equal(apiErrorText({error: 'updates_managed', message: ''}, 403), statusSentence(403));
});

test('nothing readable (no body, HTML, a number) gives a plain sentence for the status', () => {
  assert.equal(apiErrorText({}, 500), statusSentence(500));
  assert.equal(apiErrorText(null, 429), statusSentence(429));
  assert.equal(apiErrorText({error: 42}, 404), statusSentence(404));
  assert.match(statusSentence(0), /did not go through/);
  for (const s of [400, 401, 403, 404, 405, 409, 413, 429, 500, 502, 503, 0, 418]) {
    const t = statusSentence(s);
    assert.match(t, /^[A-Z].*\)?\.$/, `${s}: ${t}`);
    assert.doesNotMatch(t, /[\u2013\u2014]|--/);
  }
});

test('readableMessage passes a sentence through and replaces a code or an empty value', () => {
  assert.equal(readableMessage('The save failed.'), 'The save failed.');
  assert.equal(readableMessage('updates_managed', 403), statusSentence(403));
  assert.match(readableMessage(''), /could not be completed/);
  assert.match(readableMessage(undefined), /could not be completed/);
});

test('ui.js api() throws the message, not the code, and keeps the status and body', async () => {
  globalThis.fetch = async () => ({ok: false, status: 403, json: async () => MANAGED});
  await assert.rejects(ui.api('POST', '/cve/api/settings/updates/check'), (err) => {
    assert.equal(err.message, MANAGED.message);
    assert.equal(err.status, 403);
    assert.equal(err.data.error, 'updates_managed');
    return true;
  });
  globalThis.fetch = async () => ({ok: false, status: 403, json: async () => ({error: 'updates_managed'})});
  await assert.rejects(ui.api('POST', '/x'), (err) => err.message === statusSentence(403));
  globalThis.fetch = async () => ({ok: false, status: 502, json: async () => { throw new SyntaxError('HTML'); }});
  await assert.rejects(ui.api('POST', '/x'), (err) => err.message === statusSentence(502));
});

test('an error toast never draws a bare code', () => {
  ui.toast('updates_managed', true);
  const alerts = document.body.querySelectorAll('[role=alert]');
  const last = alerts[alerts.length - 1];
  assert.doesNotMatch(last.textContent, /updates_managed/);
  assert.match(last.textContent, /could not be completed/);
  ui.toast(new Error(MANAGED.message), true);
  assert.ok(document.body.querySelectorAll('[role=alert]').some((a) => a.textContent.includes(MANAGED.message)));
});

test('no page script builds a failure message from a response\'s error code', () => {
  const dir = new URL('../static/cve/', import.meta.url);
  // the parsed body of a failed fetch goes by these names in the page scripts; a job's own error text (state.error) is a sentence and is fine
  const bad = /new Error\(\s*(?:data|body|d|json|payload)\.error\s*\|\||\(await \w+\.json\(\)\)\.error/;
  for (const name of readdirSync(dir).filter((f) => f.endsWith('.js') && !f.endsWith('.min.js'))) {
    const src = readFileSync(new URL(name, dir), 'utf8');
    const hit = src.match(bad);
    assert.equal(hit && hit[0], null, `${name} shows a response's error code; use apiErrorText from api-error.js`);
  }
  for (const name of ['app.js', 'settings.js', 'ui.js']) {
    assert.match(readFileSync(new URL(name, dir), 'utf8'), /readableMessage\(/, `${name}'s toast must pass errors through readableMessage`);
  }
});
