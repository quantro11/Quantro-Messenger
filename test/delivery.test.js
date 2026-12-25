import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { createScheduledMessageItem, scheduleAfterAttempt } from '../js/pro-features.js';
import { cancelQueuedMessage, deliverQueuedMessage, enqueueOfflineMessage, flushOfflineOutbox, listOfflineMessages } from '../js/storage.js';

test('outbox never stores a separate preview or flushes another account', async () => {
  await assert.rejects(enqueueOfflineMessage({}), /owner/);
  for (const ownerId of ['a', 'b']) {
    const item = await enqueueOfflineMessage({ ownerId, plaintextPreview: 'private', payload: { content: 'wire' } });
    assert.equal('plaintextPreview' in item, false);
  }
  assert.deepEqual(await listOfflineMessages(), []);
  const delivered = [];
  await flushOfflineOutbox(async item => delivered.push(item.ownerId), 'b');
  assert.deepEqual(delivered, ['b']);
  assert.equal((await listOfflineMessages('a')).length, 1);
});

const app = fs.readFileSync(new URL('../js/app.js', import.meta.url), 'utf8');
const source = app.slice(app.indexOf('async function roomRecipients('), app.indexOf('async function publishMyPrekeyBundle('));
function fixture() {
  const state = {
    user: { id: 'me' }, qrsa: { peerBundles: { alice: {}, bob: {} } },
    activeRoom: { room_id: 'one', other_id: 'alice' },
    rooms: [{ room_id: 'two', other_id: 'bob' }, { room_id: 'group' }],
  };
  const context = vm.createContext({
    state, identityReadyPromise: null, fetchRoomPrekeyBundles: async () => {},
    apiFetch: async () => ({ members: [{ user_id: 'me' }, { user_id: 'alice' }] }),
  });
  vm.runInContext(source, context);
  return context;
}

test('forwarding and group delivery select only destination peers', async () => {
  const ctx = fixture();
  assert.deepEqual(Object.keys(await ctx.roomRecipients('two')), ['bob']);
  assert.deepEqual(Object.keys(await ctx.roomRecipients('group')), ['alice']);
  ctx.apiFetch = async () => ({ members: [] });
  await assert.rejects(ctx.roomRecipients('group'), /Membership/);
});

test('missing identity or recipient key stops delivery', async () => {
  const ctx = fixture();
  await assert.rejects(ctx.encryptOutgoingText('private', 'one'), /Encryption unavailable/);
  delete ctx.state.qrsa.peerBundles.alice;
  await assert.rejects(ctx.roomRecipients('one'), /key unavailable/);
});

test('concurrent retries share a single write and a lost reply preserves the delivery ID', async () => {
  const row = await enqueueOfflineMessage({ ownerId: 'sender', payload: { content: 'wire' } });
  const writes = [];
  const send = async item => {
    writes.push(item.payload.client_id);
    throw new Error('lost reply');
  };
  const pending = deliverQueuedMessage(row, send);
  assert.equal(deliverQueuedMessage(row, send), pending);
  await assert.rejects(pending, /lost reply/);
  const [record] = await listOfflineMessages('sender');
  assert.equal(record.payload.owner_id, 'sender');
  assert.ok(record.payload.client_id);
  await deliverQueuedMessage(record, async item => writes.push(item.payload.client_id));
  assert.deepEqual(writes, [row.payload.client_id, row.payload.client_id]);
  assert.deepEqual(await listOfflineMessages('sender'), []);
});

test('scheduled retry preserves identity, respects cancellation and keeps later messages', () => {
  const item = createScheduledMessageItem({ roomId: 'r', text: 'hello', sendAtMs: Date.now() + 60000 });
  const later = { id: 'later' };
  const items = scheduleAfterAttempt([item, later], item, false, 100);
  assert.ok(item.clientId);
  assert.equal(items[0].clientId, item.clientId);
  assert.equal(items[0].retryAt, 10100);
  assert.deepEqual(scheduleAfterAttempt(items, item, true), [later]);
  assert.deepEqual(scheduleAfterAttempt([], item, false), []);
});

test('only the owner can cancel, and a cancelled snapshot cannot be sent', async () => {
  const row = await enqueueOfflineMessage({ ownerId: 'owner', payload: { content: 'wire' } });
  assert.equal(await cancelQueuedMessage('other', row.id), false);
  assert.equal(await cancelQueuedMessage('owner', row.id), true);
  let requests = 0;
  await assert.rejects(deliverQueuedMessage(row, async () => requests++), /unavailable/);
  assert.equal(requests, 0);
});
