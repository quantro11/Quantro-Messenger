import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import authHandler from '../api/auth.js';
import { hashAccountPassword, verifyAccountPassword } from '../api/_security.js';
import {
  QuantumRatchetSession,
  decryptMessage,
  encryptMessage,
  generateEphemeralDhKeyPair,
  generateIdentityKeyPair,
  importPeerPublicBundle,
} from '../js/quantum-rsa.js';
import { vaultLoadCryptoIdentity, vaultStoreCryptoIdentity } from '../js/storage.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function createMockRes() {
  const res = {
    statusCode: 200,
    headers: {},
    body: null,
    setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
    status(code) { this.statusCode = code; return this; },
    json(obj) { this.body = obj; return this; },
    end() { return this; },
  };
  return res;
}

test('v13 Auth Hardening: scrypt password hashing & Account Takeover 401 protection on login_phone', async () => {
  const hash = hashAccountPassword('SuperSecret#2026');
  assert.ok(hash.startsWith('scrypt_v1:'));
  assert.equal(verifyAccountPassword('SuperSecret#2026', hash), true);
  assert.equal(verifyAccountPassword('WrongPassword!', hash), false);
  assert.throws(() => hashAccountPassword('12345'));

  const phone = '+905391112233';
  const regRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.13.0.1' },
    body: {
      action: 'register',
      display_name: 'Deniz Kaya',
      username: 'deniz_k13',
      phone,
      password: 'MyStrongPassword99',
    },
  }, regRes);
  assert.equal(regRes.statusCode, 200);
  assert.equal(regRes.body.user.password_hash, undefined, 'password_hash must never be leaked in API response');

  // Attacker tries phone-only login without password -> MUST get 401
  const noPwRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.13.0.2' },
    body: { action: 'login_phone', phone },
  }, noPwRes);
  assert.equal(noPwRes.statusCode, 401);
  assert.equal(noPwRes.body.code, 'PASSWORD_REQUIRED');

  // Attacker tries wrong password -> MUST get 401
  const badPwRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.13.0.3' },
    body: { action: 'login_phone', phone, password: 'wrong-password' },
  }, badPwRes);
  assert.equal(badPwRes.statusCode, 401);
  assert.equal(badPwRes.body.code, 'INVALID_PASSWORD');

  // Legitimate user with correct password -> 200
  const okRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.13.0.4' },
    body: { action: 'login_phone', phone, password: 'MyStrongPassword99' },
  }, okRes);
  assert.equal(okRes.statusCode, 200);
  assert.equal(okRes.body.authenticated, true);

  // RED-TEAM TEST 1: Attacker tries register-based Account Takeover on existing phone -> MUST get 409 ACCOUNT_EXISTS!
  const takeoverRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.13.0.5' },
    body: {
      action: 'register',
      display_name: 'Attacker',
      username: 'attacker_99',
      phone,
      password: 'AttackerPassword99',
    },
  }, takeoverRes);
  assert.equal(takeoverRes.statusCode, 409);
  assert.equal(takeoverRes.body.code, 'ACCOUNT_EXISTS');

  // RED-TEAM TEST 2: Distributed IP brute-force against same phone triggers 429 ACCOUNT_LOCKED after 5 failures!
  for (let i = 0; i < 5; i++) {
    const failRes = createMockRes();
    await authHandler({
      method: 'POST',
      headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
      socket: { remoteAddress: `10.13.9.${i + 1}` }, // different IP every attempt!
      body: { action: 'login_phone', phone, password: `guess-${i}` },
    }, failRes);
    assert.equal(failRes.statusCode, 401);
  }
  const lockedRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.13.9.99' },
    body: { action: 'login_phone', phone, password: 'MyStrongPassword99' },
  }, lockedRes);
  assert.equal(lockedRes.statusCode, 429);
  assert.equal(lockedRes.body.code, 'ACCOUNT_LOCKED');

  // RED-TEAM TEST 3: Authenticated change_password verifies old password and updates hash
  const cookieHeader = okRes.headers['set-cookie'].split(';')[0];
  const badChange = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app', cookie: cookieHeader },
    socket: { remoteAddress: '10.13.0.6' },
    body: { action: 'change_password', current_password: 'wrong', new_password: 'NewPassword2026!' },
  }, badChange);
  assert.equal(badChange.statusCode, 401);

  const goodChange = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app', cookie: cookieHeader },
    socket: { remoteAddress: '10.13.0.6' },
    body: { action: 'change_password', current_password: 'MyStrongPassword99', new_password: 'NewPassword2026!' },
  }, goodChange);
  assert.equal(goodChange.statusCode, 200);
  assert.equal(goodChange.body.updated, true);
});

test('v13 Crypto Hardening: ECDH P-256 DH Ratchet rotates ephemeral keys and advances live on QRSA1 wire', async () => {
  const alice = await generateIdentityKeyPair({ modulusLength: 2048, extractable: false });
  const bob = await generateIdentityKeyPair({ modulusLength: 2048, extractable: false });
  const aliceRatchet = await QuantumRatchetSession.create({ roomId: 'room-pcs-wire' });
  const bobRatchet = await QuantumRatchetSession.create({ roomId: 'room-pcs-wire' });

  assert.ok(aliceRatchet.dhPublicJwk && aliceRatchet.dhPublicJwk.kty === 'EC');
  const bobFpBefore = bobRatchet.getChainFingerprint();
  const bobDhBefore = bobRatchet.dhPublicJwk.x;

  const { wire, envelope } = await encryptMessage({
    plaintext: 'Live ECDH DH Ratchet message',
    roomId: 'room-pcs-wire',
    senderId: 'alice',
    senderIdentity: alice,
    recipientBundles: { bob: await importPeerPublicBundle(bob.publicBundle) },
    ratchetSession: aliceRatchet,
  });
  assert.ok(envelope.dh && envelope.dh.kty === 'EC', 'Wire envelope must carry ephemeral ECDH public key');

  const dec = await decryptMessage({
    wire,
    roomId: 'room-pcs-wire',
    senderId: 'alice',
    myUserId: 'bob',
    myIdentity: bob,
    peerBundles: { alice: await importPeerPublicBundle(alice.publicBundle) },
    ratchetSession: bobRatchet,
  });
  assert.equal(dec.plaintext, 'Live ECDH DH Ratchet message');
  assert.equal(dec.dhRatcheted, true, 'Receiver must advance ECDH DH ratchet on live wire');
  assert.equal(bobRatchet.dhStep, 1);
  assert.notEqual(bobRatchet.getChainFingerprint(), bobFpBefore);
  assert.notEqual(bobRatchet.dhPublicJwk.x, bobDhBefore);
});

test('v13 Crypto Hardening: Non-extractable WebCrypto CryptoKey identity cannot be exported yet encrypts/decrypts and persists', async () => {
  const alice = await generateIdentityKeyPair({ modulusLength: 2048, extractable: false });
  const bob = await generateIdentityKeyPair({ modulusLength: 2048, extractable: false });

  assert.equal(alice.encKeyPair.privateKey.extractable, false);
  assert.equal(alice.signKeyPair.privateKey.extractable, false);
  await assert.rejects(() => globalThis.crypto.subtle.exportKey('jwk', alice.encKeyPair.privateKey));

  await vaultStoreCryptoIdentity(alice);
  const loaded = await vaultLoadCryptoIdentity();
  assert.equal(loaded.nonExtractable, true);
  assert.equal(loaded.publicBundle.fingerprint, alice.publicBundle.fingerprint);

  const bobPub = await importPeerPublicBundle(bob.publicBundle);
  const alicePub = await importPeerPublicBundle(alice.publicBundle);
  const { wire } = await encryptMessage({
    plaintext: 'Non-extractable E2EE roundtrip!',
    roomId: 'room-nx-1',
    senderId: 'alice',
    senderIdentity: loaded,
    recipientBundles: { bob: bobPub },
  });
  const dec = await decryptMessage({
    wire,
    roomId: 'room-nx-1',
    senderId: 'alice',
    myUserId: 'bob',
    myIdentity: bob,
    peerBundles: { alice: alicePub },
  });
  assert.equal(dec.plaintext, 'Non-extractable E2EE roundtrip!');
  assert.equal(dec.verified, true);
});

test('v13 E2EE Reply Privacy, Cursor Pagination, Adaptive Realtime & SQL Migration audit', () => {
  const messagesApi = fs.readFileSync(path.join(ROOT, 'api/messages.js'), 'utf8');
  assert.ok(messagesApi.includes("content.startsWith('QRSA1:')"), 'Server must strip plaintext reply quotes for QRSA1 wire messages');
  assert.ok(messagesApi.includes('get_room_messages_page'), 'Messages API must support cursor pagination RPC');
  assert.ok(messagesApi.includes('has_more') && messagesApi.includes('next_cursor'));

  const realtimeApi = fs.readFileSync(path.join(ROOT, 'api/realtime.js'), 'utf8');
  assert.ok(realtimeApi.includes('last-event-id'), 'Realtime SSE must honor Last-Event-ID cursor');
  assert.ok(realtimeApi.includes('idleTicks'), 'Realtime SSE must apply adaptive backoff when idle');

  const sql = fs.readFileSync(path.join(ROOT, 'sql/v13_production_hardening.sql'), 'utf8');
  assert.ok(sql.includes('FORCE ROW LEVEL SECURITY'));
  assert.ok(sql.includes('auth.uid()'));
  assert.ok(sql.includes('set_my_account_password'));
  assert.ok(sql.includes('get_account_auth_challenge'));
  assert.ok(sql.includes('get_room_messages_page'));
  assert.equal(/\bEXECUTE\s+format\s*\(/i.test(sql), false);
  assert.equal(/\bEXECUTE\s+'/i.test(sql), false);
});
