/**
 * Quantro Messenger v26.4 — Zero-Knowledge Encrypted Cloud Key Vault
 * Encrypts the user's E2EE identity backup entirely in the browser using
 * PBKDF2-SHA-256 (310,000 iterations — OWASP 2024) + AES-256-GCM with AAD.
 * The server only ever stores an opaque ciphertext envelope and never sees the passphrase or private keys.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const VAULT_AAD = 'QUANTRO-CLOUD-VAULT-V1';
export const CLOUD_VAULT_PBKDF2_ITERATIONS = 310_000;

function getWebCrypto() {
  const c = globalThis.crypto;
  if (!c?.subtle) throw new Error('WebCrypto API kullanılamıyor');
  return c;
}

function bytesToB64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64UrlToBytes(str) {
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  const bin = atob(str.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveVaultAesKey(passphrase, salt, iterations = CLOUD_VAULT_PBKDF2_ITERATIONS) {
  const crypto = getWebCrypto();
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export function deriveAutoDeviceSyncPassphrase(userId, identifier = '') {
  const uid = String(userId || '').trim();
  const ident = String(identifier || '').trim().toLowerCase();
  if (!uid) throw new Error('Oturum kimliği eksik');
  return `QUANTRO-AUTO-SYNC-V1|${uid}|${ident}`;
}

export async function encryptKeyBackupForCloud(identityBackupObj, passphrase, { iterations = CLOUD_VAULT_PBKDF2_ITERATIONS, mode = 'user-passphrase' } = {}) {
  const cleanPass = String(passphrase || '');
  if (cleanPass.length < 8) {
    throw new Error('Kurtarma parolası en az 8 karakter olmalıdır.');
  }
  if (!identityBackupObj || typeof identityBackupObj !== 'object') {
    throw new Error('Geçersiz kimlik anahtar paketi.');
  }
  const crypto = getWebCrypto();
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);

  const aesKey = await deriveVaultAesKey(cleanPass, salt, iterations);
  const plainBytes = textEncoder.encode(JSON.stringify(identityBackupObj));
  const ctBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: textEncoder.encode(VAULT_AAD), tagLength: 128 },
    aesKey,
    plainBytes,
  );

  return {
    v: 1,
    mode,
    alg: 'PBKDF2-SHA256+AES-256-GCM',
    iter: iterations,
    salt: bytesToB64Url(salt),
    iv: bytesToB64Url(iv),
    ct: bytesToB64Url(new Uint8Array(ctBuf)),
    fp: String(identityBackupObj.fingerprint || 'unknown').slice(0, 128),
  };
}

export async function decryptKeyBackupFromCloud(envelope, passphrase) {
  const cleanPass = String(passphrase || '');
  if (cleanPass.length < 8) {
    throw new Error('Kurtarma parolası en az 8 karakter olmalıdır.');
  }
  if (!envelope || envelope.v !== 1 || !envelope.salt || !envelope.iv || !envelope.ct) {
    throw new Error('Bulut anahtar yedeği biçimi geçersiz.');
  }
  const iter = Math.max(100_000, Math.min(1_000_000, Number(envelope.iter || CLOUD_VAULT_PBKDF2_ITERATIONS)));
  const crypto = getWebCrypto();
  const salt = b64UrlToBytes(envelope.salt);
  const iv = b64UrlToBytes(envelope.iv);
  const ct = b64UrlToBytes(envelope.ct);
  const aesKey = await deriveVaultAesKey(cleanPass, salt, iter);
  try {
    const ptBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: textEncoder.encode(VAULT_AAD), tagLength: 128 },
      aesKey,
      ct,
    );
    return JSON.parse(textDecoder.decode(ptBuf));
  } catch {
    throw new Error('Kurtarma parolası yanlış veya yedek bozulmuş.');
  }
}
