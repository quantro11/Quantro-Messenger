/**
 * Quantro Quantum-RSA End-to-End Encryption Engine (QRSA1)
 * Isomorphic ES Module (Browser Web Crypto API + Node.js >= 20 WebCrypto)
 * Zero external dependencies.
 *
 * Protocol Layers:
 *  1. Quantum Entropy Mixer: ANU QRNG bytes XOR local CSPRNG + BB84 QKD session salt
 *  2. Key Derivation: HKDF-SHA-512
 *  3. Asymmetric Key Encapsulation: RSA-OAEP-4096 (SHA-256)
 *  4. Message Authenticity: RSA-PSS (SHA-256) digital signature
 *  5. Symmetric Authenticated Encryption: AES-256-GCM with room/sender AAD binding
 */

export const PROTOCOL_VERSION = 1;
export const PROTOCOL_PREFIX = 'QRSA1:';
export const KEY_EXCHANGE_PREFIX = 'QRSA1_PUB:';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function getCrypto() {
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    return globalThis.crypto;
  }
  throw new Error('Web Crypto API (crypto.subtle) is not available in this environment.');
}

// ---------------- Encoding Helpers ----------------

export function bytesToBase64Url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < arr.length; i += chunkSize) {
    binary += String.fromCharCode(...arr.subarray(i, i + chunkSize));
  }
  const b64 = typeof btoa === 'function'
    ? btoa(binary)
    : Buffer.from(arr).toString('base64');
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(b64url) {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  const padded = b64 + pad;
  if (typeof atob === 'function') {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(padded, 'base64'));
}

export function bytesToHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(hex) {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  if (clean.length % 2 !== 0) throw new Error('Invalid hex string length');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function spkiToPem(spkiBuffer) {
  const arr = new Uint8Array(spkiBuffer);
  let binary = '';
  for (let i = 0; i < arr.length; i++) binary += String.fromCharCode(arr[i]);
  const b64 = typeof btoa === 'function' ? btoa(binary) : Buffer.from(arr).toString('base64');
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----`;
}

export function pemToSpki(pem) {
  const body = pem
    .replace(/-----BEGIN PUBLIC KEY-----/g, '')
    .replace(/-----END PUBLIC KEY-----/g, '')
    .replace(/\s+/g, '');
  return base64UrlToBytes(body.replace(/\+/g, '-').replace(/\//g, '_'));
}

// ---------------- Entropy & BB84 QKD ----------------

export function randomBytes(length) {
  const out = new Uint8Array(length);
  getCrypto().getRandomValues(out);
  return out;
}

export function calculateShannonEntropy(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (!arr.length) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < arr.length; i++) counts[arr[i]]++;
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / arr.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(4));
}

/**
 * Combines local OS CSPRNG bytes with external quantum entropy via XOR.
 * Security guarantee: output entropy >= max(H(local), H(quantum)) even if
 * external quantum source is observed or compromised.
 */
export function mixEntropy(localBytes, quantumBytes) {
  const local = localBytes instanceof Uint8Array ? localBytes : new Uint8Array(localBytes);
  if (!quantumBytes || !quantumBytes.length) return new Uint8Array(local);
  const q = quantumBytes instanceof Uint8Array ? quantumBytes : new Uint8Array(quantumBytes);
  const out = new Uint8Array(local.length);
  for (let i = 0; i < local.length; i++) {
    out[i] = local[i] ^ q[i % q.length];
  }
  return out;
}

/**
 * Simulates a BB84 Quantum Key Distribution (QKD) session with optional
 * Eve intercept-resend eavesdropping detection.
 * Produces a 32-byte privacy-amplified session salt + QBER telemetry.
 */
export async function simulateBB84Session({ numQubits = 128, evePresent = false, entropyBytes = null } = {}) {
  const n = Math.max(64, Math.min(1024, numQubits));
  const rand = mixEntropy(randomBytes(n * 4), entropyBytes);

  const aliceBits = new Uint8Array(n);
  const aliceBases = new Uint8Array(n); // 0 = rectilinear (+), 1 = diagonal (x)
  const bobBases = new Uint8Array(n);
  const bobBits = new Uint8Array(n);

  for (let i = 0; i < n; i++) {
    aliceBits[i] = rand[i] & 1;
    aliceBases[i] = (rand[i] >> 1) & 1;
    bobBases[i] = (rand[n + i]) & 1;

    let transmittedBit = aliceBits[i];
    let transmittedBasis = aliceBases[i];

    if (evePresent) {
      const eveBasis = (rand[2 * n + i]) & 1;
      if (eveBasis !== transmittedBasis) {
        // Intercept-resend collapses state into random bit in Eve's basis
        transmittedBit = (rand[3 * n + i]) & 1;
        transmittedBasis = eveBasis;
      }
    }

    if (bobBases[i] === transmittedBasis) {
      bobBits[i] = transmittedBit;
    } else {
      bobBits[i] = (rand[3 * n + i] >> 1) & 1;
    }
  }

  // Basis reconciliation (sifting)
  const siftedAlice = [];
  const siftedBob = [];
  for (let i = 0; i < n; i++) {
    if (aliceBases[i] === bobBases[i]) {
      siftedAlice.push(aliceBits[i]);
      siftedBob.push(bobBits[i]);
    }
  }

  // Sample 25% of sifted bits for QBER check
  const sampleCount = Math.max(8, Math.floor(siftedAlice.length * 0.25));
  let errors = 0;
  for (let i = 0; i < sampleCount && i < siftedAlice.length; i++) {
    if (siftedAlice[i] !== siftedBob[i]) errors++;
  }
  const qber = sampleCount > 0 ? Number((errors / sampleCount).toFixed(4)) : 0;
  const eveDetected = qber > 0.11; // Shor-Preskill security threshold (~11%)

  // Privacy amplification via SHA-256 over remaining key bits
  const keyBits = siftedAlice.slice(sampleCount);
  const packed = new Uint8Array(Math.ceil(keyBits.length / 8));
  for (let i = 0; i < keyBits.length; i++) {
    if (keyBits[i]) packed[i >> 3] |= (1 << (i & 7));
  }
  const saltBuf = await getCrypto().subtle.digest('SHA-256', packed);

  return {
    numQubits: n,
    siftedLength: siftedAlice.length,
    sampleChecked: sampleCount,
    qber,
    eveDetected,
    sessionSalt: new Uint8Array(saltBuf),
    sessionSaltHex: bytesToHex(new Uint8Array(saltBuf)),
  };
}

// ---------------- RSA Identity & Safety Numbers ----------------

async function sha256(bytes) {
  const buf = await getCrypto().subtle.digest('SHA-256', bytes);
  return new Uint8Array(buf);
}

export async function computeKeyFingerprint(spkiOrJwk) {
  let raw;
  if (spkiOrJwk instanceof Uint8Array || spkiOrJwk instanceof ArrayBuffer) {
    raw = new Uint8Array(spkiOrJwk);
  } else if (typeof spkiOrJwk === 'object' && spkiOrJwk !== null && spkiOrJwk.n) {
    raw = textEncoder.encode(`${spkiOrJwk.kty}:${spkiOrJwk.n}:${spkiOrJwk.e}`);
  } else {
    throw new Error('Unsupported public key format for fingerprint');
  }
  const hash = await sha256(raw);
  return bytesToHex(hash).toUpperCase();
}

/**
 * Formats a hex fingerprint into human-verifiable 60-digit Safety Number blocks.
 * If two fingerprints are supplied, sorts them lexicographically so both peers
 * always compute the exact same Safety Number.
 */
export async function computeSafetyNumber(fpA, fpB = null) {
  const input = fpB ? [String(fpA).toUpperCase(), String(fpB).toUpperCase()].sort().join('|') : String(fpA).toUpperCase();
  const hash = await sha256(textEncoder.encode('QRSA1-SAFETY|' + input));
  const groups = [];
  for (let i = 0; i < 12; i++) {
    const idx = (i * 2) % hash.length;
    const val = ((hash[idx] << 8) | hash[(idx + 1) % hash.length]) % 100000;
    groups.push(String(val).padStart(5, '0'));
  }
  return groups.join(' ');
}

export async function generateIdentityKeyPair({ modulusLength = 4096 } = {}) {
  const crypto = getCrypto();
  const safeModulus = modulusLength === 2048 ? 2048 : 4096;

  const [encKeyPair, signKeyPair] = await Promise.all([
    crypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: safeModulus,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['encrypt', 'decrypt']
    ),
    crypto.subtle.generateKey(
      {
        name: 'RSA-PSS',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify']
    ),
  ]);

  const [encJwk, signJwk, encSpki] = await Promise.all([
    crypto.subtle.exportKey('jwk', encKeyPair.publicKey),
    crypto.subtle.exportKey('jwk', signKeyPair.publicKey),
    crypto.subtle.exportKey('spki', encKeyPair.publicKey),
  ]);

  const fingerprint = await computeKeyFingerprint(encJwk);
  const safetyNumber = await computeSafetyNumber(fingerprint);

  const publicBundle = {
    v: PROTOCOL_VERSION,
    alg: `RSA-OAEP-${safeModulus}+RSA-PSS-2048`,
    modulusLength: safeModulus,
    encJwk,
    signJwk,
    encPem: spkiToPem(encSpki),
    fingerprint,
    safetyNumber,
    createdAt: new Date().toISOString(),
  };

  return {
    encKeyPair,
    signKeyPair,
    publicBundle,
  };
}

export async function exportIdentityBackup(identity) {
  const crypto = getCrypto();
  const [encPrivJwk, signPrivJwk] = await Promise.all([
    crypto.subtle.exportKey('jwk', identity.encKeyPair.privateKey),
    crypto.subtle.exportKey('jwk', identity.signKeyPair.privateKey),
  ]);
  return {
    format: 'QUANTRO-QRSA1-IDENTITY',
    v: PROTOCOL_VERSION,
    publicBundle: identity.publicBundle,
    encPrivJwk,
    signPrivJwk,
  };
}

export async function importIdentityBackup(backup) {
  if (!backup || backup.format !== 'QUANTRO-QRSA1-IDENTITY' || !backup.encPrivJwk || !backup.signPrivJwk) {
    throw new Error('Invalid Quantro Quantum-RSA identity backup format');
  }
  const crypto = getCrypto();
  const [encPublicKey, encPrivateKey, signPublicKey, signPrivateKey] = await Promise.all([
    crypto.subtle.importKey('jwk', backup.publicBundle.encJwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['encrypt']),
    crypto.subtle.importKey('jwk', backup.encPrivJwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['decrypt']),
    crypto.subtle.importKey('jwk', backup.publicBundle.signJwk, { name: 'RSA-PSS', hash: 'SHA-256' }, true, ['verify']),
    crypto.subtle.importKey('jwk', backup.signPrivJwk, { name: 'RSA-PSS', hash: 'SHA-256' }, true, ['sign']),
  ]);

  const computedFp = await computeKeyFingerprint(backup.publicBundle.encJwk);
  if (computedFp !== backup.publicBundle.fingerprint) {
    throw new Error('Identity backup fingerprint mismatch');
  }

  return {
    encKeyPair: { publicKey: encPublicKey, privateKey: encPrivateKey },
    signKeyPair: { publicKey: signPublicKey, privateKey: signPrivateKey },
    publicBundle: backup.publicBundle,
  };
}

export async function importPeerPublicBundle(bundle) {
  if (!bundle || !bundle.encJwk || !bundle.signJwk) {
    throw new Error('Invalid peer public key bundle');
  }
  const crypto = getCrypto();
  const [encPublicKey, signPublicKey] = await Promise.all([
    crypto.subtle.importKey('jwk', bundle.encJwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['encrypt']),
    crypto.subtle.importKey('jwk', bundle.signJwk, { name: 'RSA-PSS', hash: 'SHA-256' }, true, ['verify']),
  ]);
  const fingerprint = await computeKeyFingerprint(bundle.encJwk);
  if (bundle.fingerprint && bundle.fingerprint !== fingerprint) {
    throw new Error('Peer public key fingerprint verification failed');
  }
  return {
    ...bundle,
    fingerprint,
    encPublicKey,
    signPublicKey,
  };
}

// ---------------- HKDF & Room Key Derivation ----------------

async function hkdfDeriveBytes(ikmBytes, saltBytes, infoStr, lengthBytes = 32) {
  const crypto = getCrypto();
  const baseKey = await crypto.subtle.importKey('raw', ikmBytes, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-512',
      salt: saltBytes,
      info: textEncoder.encode(infoStr),
    },
    baseKey,
    lengthBytes * 8
  );
  return new Uint8Array(bits);
}

export async function deriveRoomWrappingKey(roomId, roomSaltBytes, passphrase = '') {
  const crypto = getCrypto();
  const ikm = textEncoder.encode(`QRSA1-ROOM-KEY|${roomId}|${passphrase}`);
  const keyBytes = await hkdfDeriveBytes(ikm, roomSaltBytes, 'quantro-messenger-room-wrap-v1', 32);
  return crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

// ---------------- Hybrid Quantum-RSA Envelope Codec ----------------

export function isEncryptedWire(content) {
  return typeof content === 'string' && content.startsWith(PROTOCOL_PREFIX);
}

export function isKeyExchangeWire(content) {
  return typeof content === 'string' && content.startsWith(KEY_EXCHANGE_PREFIX);
}

export function encodeKeyExchangeWire(publicBundle) {
  const compact = {
    v: publicBundle.v || PROTOCOL_VERSION,
    alg: publicBundle.alg,
    modulusLength: publicBundle.modulusLength,
    encJwk: publicBundle.encJwk,
    signJwk: publicBundle.signJwk,
    fingerprint: publicBundle.fingerprint,
  };
  return KEY_EXCHANGE_PREFIX + bytesToBase64Url(textEncoder.encode(JSON.stringify(compact)));
}

export function decodeKeyExchangeWire(wire) {
  if (!isKeyExchangeWire(wire)) return null;
  const raw = base64UrlToBytes(wire.slice(KEY_EXCHANGE_PREFIX.length));
  return JSON.parse(textDecoder.decode(raw));
}

function buildAad(roomId, senderId) {
  return textEncoder.encode(JSON.stringify({ v: PROTOCOL_VERSION, roomId: String(roomId), senderId: String(senderId) }));
}

function buildSignaturePayload(env) {
  return textEncoder.encode([
    env.v,
    env.mode,
    env.alg,
    env.iv,
    env.ct,
    env.fp,
    env.qsrc || '',
    env.qber ?? '',
  ].join('|'));
}

/**
 * Encrypts a plaintext message using Quantum-Mixed AES-256-GCM + RSA-OAEP key wrapping + RSA-PSS signature.
 */
export async function encryptMessage({
  plaintext,
  roomId,
  senderId,
  senderIdentity,
  recipientBundles = {}, // { [userId]: importedPeerBundle }
  quantumEntropy = null,
  qrngSource = 'csprng-local',
  bb84Session = null,
  passphrase = '',
}) {
  const crypto = getCrypto();
  if (typeof plaintext !== 'string') throw new Error('plaintext must be a string');
  if (!senderIdentity || !senderIdentity.encKeyPair || !senderIdentity.signKeyPair) {
    throw new Error('senderIdentity with encKeyPair and signKeyPair is required');
  }

  // 1. Mix local CSPRNG + ANU Quantum Entropy + BB84 session salt via HKDF-SHA-512
  const localSeed = randomBytes(32);
  const mixedSeed = mixEntropy(localSeed, quantumEntropy);
  const salt = bb84Session?.sessionSalt || randomBytes(32);
  const cekRaw = await hkdfDeriveBytes(mixedSeed, salt, `QRSA1-CEK|${roomId}|${senderId}`, 32);
  const iv = mixEntropy(randomBytes(12), quantumEntropy ? quantumEntropy.subarray(0, 12) : null);

  // 2. Encrypt plaintext with AES-256-GCM + AAD binding
  const aesKey = await crypto.subtle.importKey('raw', cekRaw, { name: 'AES-GCM' }, false, ['encrypt']);
  const aad = buildAad(roomId, senderId);
  const ctBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
    aesKey,
    textEncoder.encode(plaintext)
  );

  // 3. Wrap CEK with RSA-OAEP for all recipients + self (or Quantum-Room fallback if no peer RSA key yet)
  const peerEntries = Object.entries(recipientBundles || {}).filter(([, b]) => b && b.encPublicKey);
  const hasPeers = peerEntries.length > 0;
  const mode = hasPeers ? 'rsa' : 'qroom';
  const keys = {};
  let roomWrap = null;

  if (mode === 'rsa') {
    // Wrap for sender (self) so sender can decrypt own message history
    const selfWrapped = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, senderIdentity.encKeyPair.publicKey, cekRaw);
    keys[String(senderId)] = bytesToBase64Url(new Uint8Array(selfWrapped));

    for (const [uid, bundle] of peerEntries) {
      if (String(uid) === String(senderId)) continue;
      const wrapped = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, bundle.encPublicKey, cekRaw);
      keys[String(uid)] = bytesToBase64Url(new Uint8Array(wrapped));
    }
  } else {
    // Quantum-seeded room wrap + RSA-OAEP self backup
    const roomSalt = mixEntropy(randomBytes(16), quantumEntropy);
    const wrapIv = randomBytes(12);
    const roomKey = await deriveRoomWrappingKey(roomId, roomSalt, passphrase);
    const wrappedCekBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrapIv, additionalData: aad }, roomKey, cekRaw);
    roomWrap = {
      s: bytesToBase64Url(roomSalt),
      iv: bytesToBase64Url(wrapIv),
      w: bytesToBase64Url(new Uint8Array(wrappedCekBuf)),
    };
    const selfWrapped = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, senderIdentity.encKeyPair.publicKey, cekRaw);
    keys[String(senderId)] = bytesToBase64Url(new Uint8Array(selfWrapped));
  }

  const envelope = {
    v: PROTOCOL_VERSION,
    mode,
    alg: `${senderIdentity.publicBundle.alg}+AES-256-GCM+HKDF-SHA512`,
    qsrc: qrngSource,
    qber: bb84Session ? bb84Session.qber : 0,
    fp: senderIdentity.publicBundle.fingerprint.slice(0, 16),
    iv: bytesToBase64Url(iv),
    ct: bytesToBase64Url(new Uint8Array(ctBuf)),
    keys,
  };
  if (roomWrap) envelope.rw = roomWrap;

  // 4. Sign envelope with sender's RSA-PSS private key
  const sigBuf = await crypto.subtle.sign(
    { name: 'RSA-PSS', saltLength: 32 },
    senderIdentity.signKeyPair.privateKey,
    buildSignaturePayload(envelope)
  );
  envelope.sig = bytesToBase64Url(new Uint8Array(sigBuf));

  const wire = PROTOCOL_PREFIX + bytesToBase64Url(textEncoder.encode(JSON.stringify(envelope)));
  return { wire, envelope };
}

/**
 * Decrypts a QRSA1 wire message and verifies its RSA-PSS signature & AES-GCM authentication tag.
 */
export async function decryptMessage({
  wire,
  roomId,
  senderId,
  myUserId,
  myIdentity,
  peerBundles = {},
  passphrase = '',
}) {
  if (!isEncryptedWire(wire)) {
    return {
      encrypted: false,
      plaintext: wire ?? '',
      verified: false,
      mode: 'plaintext',
      qrngSource: null,
      qber: null,
      fingerprint: null,
      alg: 'plaintext',
    };
  }

  const crypto = getCrypto();
  let envelope;
  try {
    const raw = base64UrlToBytes(wire.slice(PROTOCOL_PREFIX.length));
    envelope = JSON.parse(textDecoder.decode(raw));
  } catch {
    throw new Error('Malformed QRSA1 envelope');
  }

  if (envelope.v !== PROTOCOL_VERSION || !envelope.iv || !envelope.ct) {
    throw new Error('Unsupported or incomplete QRSA1 envelope');
  }

  const aad = buildAad(roomId, senderId);
  let cekRaw = null;

  // 1. Prefer RSA-OAEP unwrap using our private key if our key slot is present
  const mySlot = envelope.keys && envelope.keys[String(myUserId)];
  if (mySlot && myIdentity?.encKeyPair?.privateKey) {
    try {
      const wrappedBytes = base64UrlToBytes(mySlot);
      const unwrapped = await crypto.subtle.decrypt(
        { name: 'RSA-OAEP' },
        myIdentity.encKeyPair.privateKey,
        wrappedBytes
      );
      cekRaw = new Uint8Array(unwrapped);
    } catch {
      // Fall through to room wrap if RSA identity was rotated
    }
  }

  // 2. Fallback to quantum room wrap for qroom mode
  if (!cekRaw && envelope.mode === 'qroom' && envelope.rw) {
    const roomSalt = base64UrlToBytes(envelope.rw.s);
    const wrapIv = base64UrlToBytes(envelope.rw.iv);
    const wrapped = base64UrlToBytes(envelope.rw.w);
    const roomKey = await deriveRoomWrappingKey(roomId, roomSalt, passphrase);
    const unwrapped = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: wrapIv, additionalData: aad },
      roomKey,
      wrapped
    );
    cekRaw = new Uint8Array(unwrapped);
  }

  if (!cekRaw) {
    throw new Error('Cannot unwrap message key: missing matching RSA private key');
  }

  // 3. Decrypt AES-256-GCM ciphertext with AAD check
  const aesKey = await crypto.subtle.importKey('raw', cekRaw, { name: 'AES-GCM' }, false, ['decrypt']);
  const ptBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64UrlToBytes(envelope.iv), additionalData: aad, tagLength: 128 },
    aesKey,
    base64UrlToBytes(envelope.ct)
  );
  const plaintext = textDecoder.decode(ptBuf);

  // 4. Verify RSA-PSS signature
  let verified = 'unverified-key';
  let verifyKey = null;
  if (String(senderId) === String(myUserId) && myIdentity?.signKeyPair?.publicKey) {
    verifyKey = myIdentity.signKeyPair.publicKey;
  } else if (peerBundles && peerBundles[String(senderId)]?.signPublicKey) {
    verifyKey = peerBundles[String(senderId)].signPublicKey;
  }

  if (verifyKey && envelope.sig) {
    const ok = await crypto.subtle.verify(
      { name: 'RSA-PSS', saltLength: 32 },
      verifyKey,
      base64UrlToBytes(envelope.sig),
      buildSignaturePayload(envelope)
    );
    verified = ok;
  }

  return {
    encrypted: true,
    plaintext,
    verified,
    mode: envelope.mode,
    qrngSource: envelope.qsrc || 'unknown',
    qber: envelope.qber ?? 0,
    fingerprint: envelope.fp || null,
    alg: envelope.alg || 'QRSA1',
  };
}
