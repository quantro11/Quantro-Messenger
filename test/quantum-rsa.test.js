import test from 'node:test';
import assert from 'node:assert/strict';

import {
  PROTOCOL_PREFIX,
  calculateShannonEntropy,
  computeKeyFingerprint,
  computeSafetyNumber,
  decodeKeyExchangeWire,
  decryptMessage,
  encodeKeyExchangeWire,
  encryptMessage,
  exportIdentityBackup,
  generateIdentityKeyPair,
  hexToBytes,
  importIdentityBackup,
  importPeerPublicBundle,
  isEncryptedWire,
  isKeyExchangeWire,
  mixEntropy,
  pemToSpki,
  randomBytes,
  simulateBB84Session,
} from '../js/quantum-rsa.js';

let alice;
let bob;
let charlie;
let mallory;

test('setup: generate RSA-OAEP + RSA-PSS identities (4096-bit & 2048-bit)', async () => {
  [alice, bob, charlie, mallory] = await Promise.all([
    generateIdentityKeyPair({ modulusLength: 4096 }),
    generateIdentityKeyPair({ modulusLength: 2048 }),
    generateIdentityKeyPair({ modulusLength: 2048 }),
    generateIdentityKeyPair({ modulusLength: 2048 }),
  ]);

  assert.equal(alice.publicBundle.modulusLength, 4096);
  assert.equal(bob.publicBundle.modulusLength, 2048);
  assert.match(alice.publicBundle.fingerprint, /^[0-9A-F]{64}$/);
  assert.ok(alice.publicBundle.encPem.startsWith('-----BEGIN PUBLIC KEY-----'));
  assert.ok(alice.publicBundle.encPem.endsWith('-----END PUBLIC KEY-----'));
  assert.ok(pemToSpki(alice.publicBundle.encPem).length > 400);
});

test('Quantum XOR entropy mixer preserves length and high Shannon entropy', () => {
  const local = randomBytes(64);
  const quantum = randomBytes(64);
  const mixed = mixEntropy(local, quantum);
  assert.equal(mixed.length, 64);
  assert.notDeepEqual(mixed, local);
  assert.notDeepEqual(mixed, quantum);
  // XOR twice cancels out
  assert.deepEqual(mixEntropy(mixed, quantum), local);
  assert.ok(calculateShannonEntropy(mixed) > 4.5);
});

test('BB84 QKD simulation: clean channel has 0 QBER, Eve intercept-resend is detected', async () => {
  const clean = await simulateBB84Session({ numQubits: 256, evePresent: false });
  assert.equal(clean.qber, 0);
  assert.equal(clean.eveDetected, false);
  assert.equal(clean.sessionSalt.length, 32);
  assert.ok(clean.siftedLength > 60);

  // Run with high qubit count so Eve intercept-resend (~25% QBER) is reliably > 11%
  const attacked = await simulateBB84Session({ numQubits: 1024, evePresent: true });
  assert.ok(attacked.qber > 0.11, `Expected QBER > 0.11 with Eve, got ${attacked.qber}`);
  assert.equal(attacked.eveDetected, true);
});

test('Safety Number is symmetric (order-independent) and deterministic', async () => {
  const snAB = await computeSafetyNumber(alice.publicBundle.fingerprint, bob.publicBundle.fingerprint);
  const snBA = await computeSafetyNumber(bob.publicBundle.fingerprint, alice.publicBundle.fingerprint);
  assert.equal(snAB, snBA);
  assert.equal(snAB.split(' ').length, 12);
  assert.match(snAB, /^(\d{5} ){11}\d{5}$/);
});

test('Identity backup export & import roundtrip preserves keys and rejects tampered fingerprint', async () => {
  const backup = await exportIdentityBackup(bob);
  assert.equal(backup.format, 'QUANTRO-QRSA1-IDENTITY');
  const restored = await importIdentityBackup(backup);
  assert.equal(restored.publicBundle.fingerprint, bob.publicBundle.fingerprint);

  const tampered = structuredClone(backup);
  tampered.publicBundle.fingerprint = '0'.repeat(64);
  await assert.rejects(() => importIdentityBackup(tampered), /fingerprint mismatch/i);
});

test('Public key wire codec encodes and decodes peer bundle cleanly', async () => {
  const wire = encodeKeyExchangeWire(alice.publicBundle);
  assert.equal(isKeyExchangeWire(wire), true);
  const decoded = decodeKeyExchangeWire(wire);
  const imported = await importPeerPublicBundle(decoded);
  assert.equal(imported.fingerprint, alice.publicBundle.fingerprint);
  assert.equal(await computeKeyFingerprint(imported.encJwk), alice.publicBundle.fingerprint);
});

test('Hybrid RSA-OAEP-4096 + AES-256-GCM + RSA-PSS end-to-end encrypt/decrypt roundtrip (Unicode/TR/Emoji)', async () => {
  const bobPub = await importPeerPublicBundle(bob.publicBundle);
  const alicePub = await importPeerPublicBundle(alice.publicBundle);
  const bb84 = await simulateBB84Session({ numQubits: 128, evePresent: false });
  const quantumEntropy = randomBytes(64);
  const message = 'Merhaba Kuantum Dünya! ⚛🔐 Türkçe karakterler: ğüşiöçĞÜŞİÖÇ — gizli anahtar testi 2026.';

  const { wire, envelope } = await encryptMessage({
    plaintext: message,
    roomId: 'room-42',
    senderId: 'alice',
    senderIdentity: alice,
    recipientBundles: { bob: bobPub },
    quantumEntropy,
    qrngSource: 'anu-quantum-mixed',
    bb84Session: bb84,
  });

  assert.ok(wire.startsWith(PROTOCOL_PREFIX));
  assert.equal(isEncryptedWire(wire), true);
  assert.equal(envelope.mode, 'rsa');
  assert.ok(!wire.includes('Kuantum'));
  assert.ok(!wire.includes('gizli'));

  // Bob decrypts and verifies Alice's RSA-PSS signature
  const bobDec = await decryptMessage({
    wire,
    roomId: 'room-42',
    senderId: 'alice',
    myUserId: 'bob',
    myIdentity: bob,
    peerBundles: { alice: alicePub },
  });
  assert.equal(bobDec.encrypted, true);
  assert.equal(bobDec.plaintext, message);
  assert.equal(bobDec.verified, true);
  assert.equal(bobDec.mode, 'rsa');
  assert.equal(bobDec.qrngSource, 'anu-quantum-mixed');

  // Alice can also decrypt her own sent message from history
  const aliceDec = await decryptMessage({
    wire,
    roomId: 'room-42',
    senderId: 'alice',
    myUserId: 'alice',
    myIdentity: alice,
  });
  assert.equal(aliceDec.plaintext, message);
  assert.equal(aliceDec.verified, true);

  // Mallory (attacker without private key slot) CANNOT decrypt
  await assert.rejects(
    () => decryptMessage({
      wire,
      roomId: 'room-42',
      senderId: 'alice',
      myUserId: 'mallory',
      myIdentity: mallory,
    }),
    /Cannot unwrap message key/i
  );
});

test('Multi-recipient group chat RSA-OAEP encryption works for all members and excludes outsiders', async () => {
  const bobPub = await importPeerPublicBundle(bob.publicBundle);
  const charliePub = await importPeerPublicBundle(charlie.publicBundle);
  const alicePub = await importPeerPublicBundle(alice.publicBundle);

  const { wire } = await encryptMessage({
    plaintext: 'Grup toplantısı saat 21:00',
    roomId: 'group-100',
    senderId: 'alice',
    senderIdentity: alice,
    recipientBundles: { bob: bobPub, charlie: charliePub },
    quantumEntropy: randomBytes(32),
  });

  const decBob = await decryptMessage({
    wire, roomId: 'group-100', senderId: 'alice', myUserId: 'bob', myIdentity: bob, peerBundles: { alice: alicePub },
  });
  const decCharlie = await decryptMessage({
    wire, roomId: 'group-100', senderId: 'alice', myUserId: 'charlie', myIdentity: charlie, peerBundles: { alice: alicePub },
  });
  assert.equal(decBob.plaintext, 'Grup toplantısı saat 21:00');
  assert.equal(decCharlie.plaintext, 'Grup toplantısı saat 21:00');
  assert.equal(decBob.verified, true);
  assert.equal(decCharlie.verified, true);

  await assert.rejects(() => decryptMessage({
    wire, roomId: 'group-100', senderId: 'alice', myUserId: 'mallory', myIdentity: mallory,
  }));
});

test('AAD binding prevents cross-room replay and ciphertext tampering', async () => {
  const bobPub = await importPeerPublicBundle(bob.publicBundle);
  const { wire } = await encryptMessage({
    plaintext: 'Sadece oda-1 için geçerli',
    roomId: 'room-1',
    senderId: 'alice',
    senderIdentity: alice,
    recipientBundles: { bob: bobPub },
  });

  // Transplanting ciphertext to room-2 MUST fail AES-GCM authentication
  await assert.rejects(() => decryptMessage({
    wire,
    roomId: 'room-2',
    senderId: 'alice',
    myUserId: 'bob',
    myIdentity: bob,
  }));

  // Flipping a character in wire payload MUST fail
  const tamperedWire = wire.slice(0, -4) + (wire.endsWith('AAAA') ? 'BBBB' : 'AAAA');
  await assert.rejects(() => decryptMessage({
    wire: tamperedWire,
    roomId: 'room-1',
    senderId: 'alice',
    myUserId: 'bob',
    myIdentity: bob,
  }));
});

test('Quantum Room fallback mode (qroom) works before peer RSA key exchange and signs with RSA-PSS', async () => {
  const alicePub = await importPeerPublicBundle(alice.publicBundle);
  const { wire, envelope } = await encryptMessage({
    plaintext: 'İlk offline mesaj',
    roomId: 'room-offline',
    senderId: 'alice',
    senderIdentity: alice,
    recipientBundles: {},
  });

  assert.equal(envelope.mode, 'qroom');
  const bobDec = await decryptMessage({
    wire,
    roomId: 'room-offline',
    senderId: 'alice',
    myUserId: 'bob',
    myIdentity: bob,
    peerBundles: { alice: alicePub },
  });
  assert.equal(bobDec.plaintext, 'İlk offline mesaj');
  assert.equal(bobDec.verified, true);
  assert.equal(bobDec.mode, 'qroom');
});

test('Backward compatibility: legacy plaintext messages pass through cleanly', async () => {
  const res = await decryptMessage({
    wire: 'Eski şifresiz mesaj',
    roomId: 'room-legacy',
    senderId: 'alice',
    myUserId: 'bob',
    myIdentity: bob,
  });
  assert.equal(res.encrypted, false);
  assert.equal(res.plaintext, 'Eski şifresiz mesaj');
  assert.equal(res.mode, 'plaintext');
});

test('hexToBytes rejects odd-length hex', () => {
  assert.throws(() => hexToBytes('abc'), /Invalid hex/i);
  assert.deepEqual(hexToBytes('0a0b'), new Uint8Array([10, 11]));
});
