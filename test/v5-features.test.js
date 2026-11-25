import test from 'node:test';
import assert from 'node:assert/strict';

import {
  QuantumRatchetSession,
  decryptAttachment,
  decryptMessage,
  encryptAttachment,
  encryptMessage,
  generateIdentityKeyPair,
  importPeerPublicBundle,
  randomBytes,
} from '../js/quantum-rsa.js';
import {
  enqueueOfflineMessage,
  flushOfflineOutbox,
  listOfflineMessages,
  vaultDelete,
  vaultGet,
  vaultSet,
} from '../js/storage.js';
import { CALL_STATES, WebRtcCallManager, createSignalPayload } from '../js/webrtc-call.js';
import { clearPersistedSession, loadPersistedSession, savePersistedSession } from '../js/app.js';
import otpHandler, { createOtpChallenge, verifyOtpChallenge } from '../api/otp.js';
import pushHandler from '../api/push.js';

function createMockRes() {
  const headers = {};
  return {
    statusCode: 200,
    headers,
    body: null,
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    status(code) { this.statusCode = code; return this; },
    json(data) { this.body = data; return this; },
  };
}

test('Double Ratchet PFS advances chain key, produces unique per-message keys, and integrates with encryptMessage', async () => {
  const ratchet = await QuantumRatchetSession.create({ roomId: 'room-pfs', quantumEntropy: randomBytes(32) });
  const fp0 = ratchet.getChainFingerprint();
  const s0 = await ratchet.nextMessageKey();
  const fp1 = ratchet.getChainFingerprint();
  const s1 = await ratchet.nextMessageKey();

  assert.equal(s0.index, 0);
  assert.equal(s1.index, 1);
  assert.notEqual(fp0, fp1);
  assert.notDeepEqual(s0.messageKey, s1.messageKey);

  const [alice, bob] = await Promise.all([
    generateIdentityKeyPair({ modulusLength: 2048 }),
    generateIdentityKeyPair({ modulusLength: 2048 }),
  ]);
  const bobPub = await importPeerPublicBundle(bob.publicBundle);
  const alicePub = await importPeerPublicBundle(alice.publicBundle);

  const { wire } = await encryptMessage({
    plaintext: 'PFS korumalı gizli mesaj',
    roomId: 'room-pfs',
    senderId: 'alice',
    senderIdentity: alice,
    recipientBundles: { bob: bobPub },
    ratchetSession: ratchet,
  });

  const dec = await decryptMessage({
    wire,
    roomId: 'room-pfs',
    senderId: 'alice',
    myUserId: 'bob',
    myIdentity: bob,
    peerBundles: { alice: alicePub },
  });
  assert.equal(dec.plaintext, 'PFS korumalı gizli mesaj');
  assert.equal(dec.ratchetIndex, 2);
  assert.equal(dec.verified, true);
  assert.ok(dec.alg.includes('+PFS'));
});

test('Client-side E2EE attachment encryption roundtrip and tamper rejection', async () => {
  const [alice, bob] = await Promise.all([
    generateIdentityKeyPair({ modulusLength: 2048 }),
    generateIdentityKeyPair({ modulusLength: 2048 }),
  ]);
  const bobPub = await importPeerPublicBundle(bob.publicBundle);
  const originalFile = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10, 42, 99, 100, 255, 0, 128]);

  const { encryptedBytes, metaWire, sha256 } = await encryptAttachment({
    bytes: originalFile,
    fileName: 'secret.png',
    mimeType: 'image/png',
    roomId: 'room-att',
    senderId: 'alice',
    senderIdentity: alice,
    recipientBundles: { bob: bobPub },
    quantumEntropy: randomBytes(32),
  });

  assert.notDeepEqual(encryptedBytes.slice(0, originalFile.length), originalFile);
  const metaDec = await decryptMessage({
    wire: metaWire,
    roomId: 'room-att',
    senderId: 'alice',
    myUserId: 'bob',
    myIdentity: bob,
  });
  const descriptor = JSON.parse(metaDec.plaintext);
  assert.equal(descriptor.__qrsa_type, 'attachment');
  assert.equal(descriptor.sha256, sha256);

  const decFile = await decryptAttachment({
    encryptedBytes,
    descriptor,
    roomId: 'room-att',
    senderId: 'alice',
  });
  assert.deepEqual(decFile.bytes, originalFile);
  assert.equal(decFile.mimeType, 'image/png');
  assert.equal(decFile.name, 'secret.png');

  // Corrupting 1 byte in encrypted file MUST fail AES-GCM auth
  const tampered = new Uint8Array(encryptedBytes);
  tampered[0] ^= 0xff;
  await assert.rejects(() => decryptAttachment({
    encryptedBytes: tampered,
    descriptor,
    roomId: 'room-att',
    senderId: 'alice',
  }));
});

test('Vault KV & Offline Outbox Queue persist, list, and flush reliably', async () => {
  await vaultSet('test_key', { hello: 'quantum' });
  assert.deepEqual(await vaultGet('test_key'), { hello: 'quantum' });
  await vaultDelete('test_key');
  assert.equal(await vaultGet('test_key'), null);

  await enqueueOfflineMessage({ id: 'q1', room_id: 'r1', payload: { content: 'c1' } });
  await enqueueOfflineMessage({ id: 'q2', room_id: 'r1', payload: { content: 'c2' } });
  const queued = await listOfflineMessages();
  assert.equal(queued.length, 2);

  const delivered = [];
  const flushRes = await flushOfflineOutbox(async (item) => {
    delivered.push(item.id);
  });
  assert.equal(flushRes.sent, 2);
  assert.equal(flushRes.remaining, 0);
  assert.deepEqual(delivered, ['q1', 'q2']);
  assert.equal((await listOfflineMessages()).length, 0);
});

test('api/otp creates HMAC-signed 6-digit challenge, verifies valid code, rejects wrong & expired codes', async () => {
  const now = 1700000000000;
  const ch = createOtpChallenge('+905321234567', now);
  assert.match(ch.code, /^\d{6}$/);

  const ok = verifyOtpChallenge({ phone: '+905321234567', code: ch.code, token: ch.token, nowMs: now + 5000 });
  assert.equal(ok.valid, true);

  const wrong = verifyOtpChallenge({ phone: '+905321234567', code: '000000', token: ch.token, nowMs: now + 5000 });
  assert.equal(wrong.valid, false);
  assert.equal(wrong.reason, 'mismatch');

  const expired = verifyOtpChallenge({ phone: '+905321234567', code: ch.code, token: ch.token, nowMs: now + 10 * 60 * 1000 });
  assert.equal(expired.valid, false);
  assert.equal(expired.reason, 'expired');

  // HTTP handler roundtrip
  const reqRes = createMockRes();
  await otpHandler({ method: 'POST', body: { action: 'request', phone: '+905551112233' } }, reqRes);
  assert.equal(reqRes.statusCode, 200);
  assert.equal(reqRes.body.ok, true);
  assert.match(reqRes.body.previewCode, /^\d{6}$/);

  const verRes = createMockRes();
  await otpHandler({
    method: 'POST',
    body: { action: 'verify', phone: '+905551112233', code: reqRes.body.previewCode, token: reqRes.body.token },
  }, verRes);
  assert.equal(verRes.statusCode, 200);
  assert.equal(verRes.body.valid, true);
});

test('api/push returns capability on GET and validates PushSubscription on POST', () => {
  const getRes = createMockRes();
  pushHandler({ method: 'GET' }, getRes);
  assert.equal(getRes.statusCode, 200);
  assert.equal(getRes.body.ok, true);

  const badPost = createMockRes();
  pushHandler({ method: 'POST', body: { subscription: { endpoint: 'http://insecure.example' } } }, badPost);
  assert.equal(badPost.statusCode, 400);

  const goodPost = createMockRes();
  pushHandler({ method: 'POST', body: { subscription: { endpoint: 'https://fcm.googleapis.com/fcm/send/abc' } } }, goodPost);
  assert.equal(goodPost.statusCode, 200);
  assert.equal(goodPost.body.registered, true);
  assert.equal(goodPost.body.endpointHost, 'fcm.googleapis.com');
});

test('WebRtcCallManager state machine handles outgoing offer, incoming ringing, accept, mute, and hangup', async () => {
  const signals = [];
  const states = [];
  const fakeRtc = () => ({
    connectionState: 'new',
    createOffer: async () => ({ type: 'offer', sdp: 'v=0-offer' }),
    createAnswer: async () => ({ type: 'answer', sdp: 'v=0-answer' }),
    setLocalDescription: async () => {},
    setRemoteDescription: async () => {},
    addIceCandidate: async () => {},
    addTrack: () => {},
    close: () => {},
  });

  const caller = new WebRtcCallManager({
    sendSignal: (s) => signals.push(s),
    onStateChange: (st) => states.push(st),
    rtcFactory: fakeRtc,
  });

  await caller.startCall({ myId: 'u1', myName: 'Alice', peerName: 'Bob', mode: 'video' });
  assert.equal(caller.state, CALL_STATES.CALLING);
  assert.equal(signals[0].type, 'offer');

  const calleeSignals = [];
  const callee = new WebRtcCallManager({
    sendSignal: (s) => calleeSignals.push(s),
    rtcFactory: fakeRtc,
  });
  await callee.handleSignal(signals[0], { myId: 'u2', myName: 'Bob' });
  assert.equal(callee.state, CALL_STATES.RINGING);

  await callee.acceptIncoming({ myId: 'u2', myName: 'Bob' });
  assert.equal(callee.state, CALL_STATES.CONNECTED);
  assert.equal(calleeSignals[0].type, 'answer');

  await caller.handleSignal(calleeSignals[0], { myId: 'u1', myName: 'Alice' });
  assert.equal(caller.state, CALL_STATES.CONNECTED);

  assert.equal(caller.toggleMute(), true);
  assert.equal(caller.toggleCamera(), true);

  caller.hangup('u1', 'Alice', true);
  assert.equal(caller.state, CALL_STATES.IDLE);
  assert.equal(signals[signals.length - 1].type, 'hangup');

  const sig = createSignalPayload('ice', { callId: 'c1', fromId: 'u1', fromName: 'Alice', candidate: { candidate: 'a' } });
  assert.equal(sig.type, 'ice');
});

test('Persistent DB session saves, restores without re-asking phone number, and clears on logout', async () => {
  await clearPersistedSession();
  assert.equal(await loadPersistedSession(), null);

  const saved = await savePersistedSession({
    id: 'user-db-99',
    display_name: 'Faruk',
    identifier: '+905321234567',
    theme: 'dark',
    app_language: 'tr',
  });
  assert.equal(saved.identifier, '+905321234567');

  const restored = await loadPersistedSession();
  assert.equal(restored.id, 'user-db-99');
  assert.equal(restored.display_name, 'Faruk');
  assert.equal(restored.identifier, '+905321234567');

  await clearPersistedSession();
  assert.equal(await loadPersistedSession(), null);
});
