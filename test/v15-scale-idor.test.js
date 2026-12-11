import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import authHandler from '../api/auth.js';
import {
  getCachedSessionVersion,
  invalidateCachedSessionVersion,
  setCachedSessionVersion,
} from '../api/_security.js';
import {
  createDeviceTransferOffer,
  decryptDeviceTransferBundle,
  decryptMessage,
  encryptDeviceTransferBundle,
  encryptMessage,
  generateIdentityKeyPair,
  importPeerPublicBundle,
} from '../js/quantum-rsa.js';
import { computeJitteredDelay } from '../js/realtime-client.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function createMockRes() {
  return {
    statusCode: 200,
    headers: {},
    body: null,
    setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
    status(code) { this.statusCode = code; return this; },
    json(obj) { this.body = obj; return this; },
    end() { return this; },
  };
}

test('v15 Multi-Device ECDH Transfer: encrypts/decrypts bundle across devices and rejects wrong pairing code or tampering', async () => {
  const offer = await createDeviceTransferOffer('QTR9-4821');
  assert.equal(offer.privateKey.extractable, false, 'Transfer ECDH private key must be non-extractable');

  const secretHistory = {
    version: '15.0.0',
    theme: 'dark',
    rooms: [{ id: 'r1', preview: 'Gizli konuşma' }],
  };

  const bundle = await encryptDeviceTransferBundle({
    payload: secretHistory,
    receiverPublicJwk: offer.publicJwk,
    pairingCode: 'QTR9-4821',
  });
  assert.equal(bundle.alg, 'ECDH-P256+HKDF-SHA512+AES-256-GCM');

  const restored = await decryptDeviceTransferBundle({
    bundle,
    receiverPrivateKey: offer.privateKey,
    pairingCode: 'QTR9-4821',
  });
  assert.deepEqual(restored, secretHistory);

  // Wrong pairing code MUST fail AES-GCM authentication (AAD + HKDF binding)
  await assert.rejects(() => decryptDeviceTransferBundle({
    bundle,
    receiverPrivateKey: offer.privateKey,
    pairingCode: 'WRONG-9999',
  }));

  // 1-char tampered ciphertext MUST fail AES-GCM authentication
  const tampered = { ...bundle, ct: bundle.ct.slice(0, -2) + (bundle.ct.endsWith('AA') ? 'BB' : 'AA') };
  await assert.rejects(() => decryptDeviceTransferBundle({
    bundle: tampered,
    receiverPrivateKey: offer.privateKey,
    pairingCode: 'QTR9-4821',
  }));
});

test('v15 High-Scale Resilience: jittered reconnect avoids thundering herd & L1 session_version cache invalidates immediately', () => {
  const d0 = computeJitteredDelay(0, 1500, 30_000, () => 0.5);
  const dLow = computeJitteredDelay(0, 1500, 30_000, () => 0.0);
  const dHigh = computeJitteredDelay(0, 1500, 30_000, () => 1.0);
  assert.equal(d0, 1500);
  assert.ok(dLow < d0 && dHigh > d0, 'Jitter must spread reconnect delays around base');
  assert.ok(computeJitteredDelay(8, 1500, 30_000, () => 0.5) <= 30_000);

  setCachedSessionVersion('uid-scale-1', 3);
  assert.equal(getCachedSessionVersion('uid-scale-1'), 3);
  invalidateCachedSessionVersion('uid-scale-1');
  assert.equal(getCachedSessionVersion('uid-scale-1'), null);
});

test('v15 Cross-Tenant 2-User IDOR & Cryptographic Isolation: User A revocation does not affect User B, and User C cannot decrypt A->B E2EE', async () => {
  const phoneA = '+905319990001';
  const phoneB = '+905319990002';

  const regA = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.15.0.1' },
    body: { action: 'register', display_name: 'User A', username: 'user_a_v15', phone: phoneA, password: 'PasswordA#15' },
  }, regA);
  assert.equal(regA.statusCode, 200);
  const cookieA = regA.headers['set-cookie'].split(';')[0];

  const regB = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.15.0.2' },
    body: { action: 'register', display_name: 'User B', username: 'user_b_v15', phone: phoneB, password: 'PasswordB#15' },
  }, regB);
  assert.equal(regB.statusCode, 200);
  const cookieB = regB.headers['set-cookie'].split(';')[0];

  // User A revokes all their sessions -> old cookieA dies, User B's cookieB stays 100% isolated & valid
  const revA = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app', cookie: cookieA },
    socket: { remoteAddress: '10.15.0.1' },
    body: { action: 'revoke_all_sessions' },
  }, revA);
  assert.equal(revA.statusCode, 200);

  const checkA = createMockRes();
  await authHandler({
    method: 'GET',
    headers: { origin: 'https://quantro-messenger.vercel.app', cookie: cookieA },
    socket: { remoteAddress: '10.15.0.1' },
  }, checkA);
  assert.equal(checkA.statusCode, 401);

  const checkB = createMockRes();
  await authHandler({
    method: 'GET',
    headers: { origin: 'https://quantro-messenger.vercel.app', cookie: cookieB },
    socket: { remoteAddress: '10.15.0.2' },
  }, checkB);
  assert.equal(checkB.statusCode, 200);
  assert.equal(checkB.body.authenticated, true);

  // Cryptographic cross-tenant IDOR: message A -> B cannot be decrypted by outsider C
  const [idA, idB, idC] = await Promise.all([
    generateIdentityKeyPair({ modulusLength: 2048, extractable: false }),
    generateIdentityKeyPair({ modulusLength: 2048, extractable: false }),
    generateIdentityKeyPair({ modulusLength: 2048, extractable: false }),
  ]);
  const { wire } = await encryptMessage({
    plaintext: 'Top secret between A and B',
    roomId: 'room-ab-only',
    senderId: 'user-a',
    senderIdentity: idA,
    recipientBundles: { 'user-b': await importPeerPublicBundle(idB.publicBundle) },
  });
  await assert.rejects(() => decryptMessage({
    wire,
    roomId: 'room-ab-only',
    senderId: 'user-a',
    myUserId: 'user-c',
    myIdentity: idC,
  }));
});

test('v15 High-Scale SQL Architecture, Single-Query Delta SSE & Zero-Leak New Modules Audit', () => {
  const sql = fs.readFileSync(path.join(ROOT, 'sql/v15_high_scale_architecture.sql'), 'utf8');
  assert.ok(sql.includes('FORCE ROW LEVEL SECURITY'));
  assert.ok(sql.includes('auth.uid()'));
  assert.ok(sql.includes('get_realtime_delta'));
  assert.ok(sql.includes('LEFT JOIN LATERAL'), 'get_realtime_delta must use O(rooms) LATERAL lookup instead of scanning all messages');
  assert.ok(sql.includes('GREATEST('), 'get_realtime_delta watermark must detect message edits and soft-deletes');
  assert.equal(/COUNT\s*\(\s*m\.id\s*\)/i.test(sql), false, 'get_realtime_delta must NOT run O(total_messages) COUNT(m.id)');
  assert.ok(sql.includes('idx_room_members_user_room'));
  assert.ok(sql.includes('idx_chat_messages_room_created_desc'));
  assert.ok(sql.includes('idx_call_signals_room_created_desc'));
  assert.ok(sql.includes('idx_typing_indicators_room_updated'));
  assert.equal(/\bEXECUTE\s+format\s*\(/i.test(sql), false);
  assert.equal(/\bEXECUTE\s+'/i.test(sql), false);

  const realtimeClient = fs.readFileSync(path.join(ROOT, 'js/realtime-client.js'), 'utf8');
  assert.ok(realtimeClient.includes('navigator.locks.request'), 'HighScaleRealtimeClient must use Web Locks single-leader election');

  const wpSettings = fs.readFileSync(path.join(ROOT, 'js/wp-settings.js'), 'utf8');
  assert.ok(wpSettings.includes('createDeviceTransferOffer') && wpSettings.includes('encryptDeviceTransferBundle') && wpSettings.includes('decryptDeviceTransferBundle'), 'Settings transfer UI must wire real ECDH device transfer');

  const realtimeApi = fs.readFileSync(path.join(ROOT, 'api/realtime.js'), 'utf8');
  assert.ok(realtimeApi.includes('get_realtime_delta'), 'api/realtime.js must use single-query get_realtime_delta RPC');
  assert.ok(realtimeApi.includes('rooms_watermark'), 'api/realtime.js must check rooms_watermark before calling list_my_rooms');

  for (const rel of ['js/realtime-client.js', 'js/ui-a11y.js']) {
    const src = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.equal(/supabase\.co|eyJhbGci|\beval\s*\(|\b(alert|confirm|prompt)\s*\(/i.test(src), false, `Security audit failed on ${rel}`);
  }
});
