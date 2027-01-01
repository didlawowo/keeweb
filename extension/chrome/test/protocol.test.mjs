import test from 'node:test';
import assert from 'node:assert/strict';
import { webOrigin, sameOrigin, request, decode, codes, isPopupRequest, trustedPopup, isListReply, errorCode } from '../dist/protocol.js';
const origin = 'https://example.test';
const context = { tabId: 7, documentId: 'document-1', origin };
const success = payload => ({ v: 1, id: 'a', ok: true, payload });
test('origin is exact scheme, host and effective port', () => {
  for (const url of [origin, origin + '/login?x=1', 'https://EXAMPLE.test:443/login']) assert.ok(sameOrigin(origin, url));
  for (const url of ['http://example.test', 'https://sub.example.test', 'https://example.test.evil.test', 'https://example.test:444', 'https://example.test@evil.test', 'https://user@example.test', 'file:///tmp/login', 'data:text/html,test', 'blob:https://example.test/id', 'null']) assert.equal(sameOrigin(origin, url), false);
  assert.equal(sameOrigin(origin + '/login', origin), false);
  assert.equal(webOrigin('https://[::1]:8443/path'), 'https://[::1]:8443');
});
test('all v1 requests and byte limits', () => {
  for (const [op, payload] of [['hello', { client: 'extension', contract: 1 }], ['status', {}], ['match_origin', { origin }], ['reveal', { origin, entry_id: 'a' }], ['lock', {}]]) assert.deepEqual(request('a', op, payload), { v: 1, id: 'a', op, payload });
  for (const payload of [{ origin, entry_id: 'é'.repeat(65) }, { origin: origin + '/path', entry_id: 'a' }, { origin, entry_id: 'a', password: 'synthetic' }]) assert.throws(() => request('a', 'reveal', payload), /E_INVALID/);
  assert.throws(() => request('a', 'unknown', {}), /E_INVALID/);
});
test('strict response envelope and operation shape', () => {
  const entry = { id: 'one', title: 'Synthetic', username: 'test' };
  const good = success({ entries: [entry] });
  assert.deepEqual(decode(good, 'a', 'match_origin'), good.payload);
  assert.deepEqual(decode(success({ username: '', password: 'synthetic' }), 'a', 'reveal'), { username: '', password: 'synthetic' });
  assert.deepEqual(decode(success({ app: 'KeeWeb', contract: 1, state: 'locked' }), 'a', 'hello').state, 'locked');
  assert.deepEqual(decode(success({ state: 'unlocked', vault: 'synthetic' }), 'a', 'status').state, 'unlocked');
  assert.deepEqual(decode(success({}), 'a', 'lock'), {});
  for (const value of [null, [], { ...good, id: 'other' }, { ...good, ok: 1 }, { ...good, extra: true }, success({ entries: [{ ...entry, password: 'synthetic' }] }), success({ entries: [entry, entry] }), success({ entries: [{ ...entry, id: 1 }] }), success({ entries: [{ ...entry, title: 'x'.repeat(512 * 1024) }] })]) assert.throws(() => decode(value, 'a', 'match_origin'));
  assert.throws(() => decode({ ...good, v: 2 }, 'a', 'match_origin'), /E_BAD_VERSION/);
  assert.throws(() => decode(success({ username: 'test', password: 1 }), 'a', 'reveal'), /E_INVALID/);
});
test('fixed v1 errors only, never peer text', () => {
  for (const code of codes) assert.throws(() => decode({ v: 1, id: 'a', ok: false, error: { code, message: 'synthetic-sensitive-text' } }, 'a', 'reveal'), error => error.message === code);
  assert.throws(() => decode({ v: 1, id: 'a', ok: false, error: { code: 'UNKNOWN', message: 'x' } }, 'a', 'reveal'), /E_INVALID/);
  assert.equal(errorCode({ ok: false, code: 'E_DENIED', message: 'x' }), 'E_INVALID');
});
test('popup messages and sender are validated', () => {
  assert.ok(isPopupRequest({ type: 'list' }));
  assert.ok(isPopupRequest({ type: 'fill', context, entryId: 'one' }));
  for (const value of [{ type: 'list', origin }, { type: 'fill', context: { ...context, origin: origin + '/x' }, entryId: 'one' }, { type: 'fill', context: { ...context, tabId: -1 }, entryId: 'one' }, { type: 'fill', context, entryId: '' }, { type: 'reveal' }, null]) assert.equal(isPopupRequest(value), false);
  const id = 'abcdefghijklmnopabcdefghijklmnop';
  const sender = { id, url: 'chrome-extension://' + id + '/popup.html', origin: 'chrome-extension://' + id };
  assert.ok(trustedPopup(sender, id, sender.url));
  for (const bad of [{ ...sender, tab: {} }, { ...sender, origin }, { ...sender, url: sender.url + '?x' }, { ...sender, id: 'other' }, {}]) assert.equal(trustedPopup(bad, id, sender.url), false);
  assert.ok(isListReply({ ok: true, context, entries: [] }));
  assert.equal(isListReply({ ok: true, context, entries: [], password: 'synthetic' }), false);
});
