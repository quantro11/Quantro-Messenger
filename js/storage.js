/**
 * Quantro IndexedDB Vault & Offline Outbox Queue
 * Persists RSA identity backup, peer public keys, starred messages,
 * wallpaper preference, and pending offline messages.
 * Falls back transparently to an in-memory store in non-browser/test environments.
 */

const DB_NAME = 'quantro_messenger_v5';
const DB_VERSION = 1;
const STORE_KV = 'kv';
const STORE_OUTBOX = 'outbox';

const memoryKv = new Map();
const memoryOutbox = new Map();

function hasIndexedDb() {
  return typeof indexedDB !== 'undefined' && indexedDB !== null;
}

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_KV)) db.createObjectStore(STORE_KV);
      if (!db.objectStoreNames.contains(STORE_OUTBOX)) db.createObjectStore(STORE_OUTBOX, { keyPath: 'id' });
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function vaultSet(key, value) {
  if (!hasIndexedDb()) {
    memoryKv.set(String(key), structuredClone(value));
    return;
  }
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_KV, 'readwrite');
    tx.objectStore(STORE_KV).put(value, String(key));
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}

export async function vaultGet(key) {
  if (!hasIndexedDb()) {
    const v = memoryKv.get(String(key));
    return v === undefined ? null : structuredClone(v);
  }
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_KV, 'readonly');
    const req = tx.objectStore(STORE_KV).get(String(key));
    req.onsuccess = () => { db.close(); resolve(req.result ?? null); };
    req.onerror = () => { db.close(); reject(req.error); };
  });
}

export async function vaultDelete(key) {
  if (!hasIndexedDb()) {
    memoryKv.delete(String(key));
    return;
  }
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_KV, 'readwrite');
    tx.objectStore(STORE_KV).delete(String(key));
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}

/**
 * Stores native WebCrypto CryptoKey handles (including extractable:false private keys)
 * directly in IndexedDB via structured clone so private key bytes cannot be read by JS/XSS.
 */
export async function vaultStoreCryptoIdentity(identity) {
  if (!identity?.encKeyPair || !identity?.signKeyPair || !identity?.publicBundle) {
    throw new Error('Invalid CryptoKey identity');
  }
  const record = {
    v: 3,
    nonExtractable: identity.encKeyPair.privateKey?.extractable === false,
    encKeyPair: identity.encKeyPair,
    signKeyPair: identity.signKeyPair,
    pqKeyPair: identity.pqKeyPair || null,
    publicBundle: identity.publicBundle,
  };
  if (!hasIndexedDb()) {
    memoryKv.set('rsa_identity_cryptokey_v13', record);
    return;
  }
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_KV, 'readwrite');
    tx.objectStore(STORE_KV).put(record, 'rsa_identity_cryptokey_v13');
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}

export async function vaultLoadCryptoIdentity() {
  if (!hasIndexedDb()) {
    return memoryKv.get('rsa_identity_cryptokey_v13') || null;
  }
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_KV, 'readonly');
    const req = tx.objectStore(STORE_KV).get('rsa_identity_cryptokey_v13');
    req.onsuccess = () => { db.close(); resolve(req.result ?? null); };
    req.onerror = () => { db.close(); reject(tx.error); };
  });
}

// ---------------- Offline Outbox Queue ----------------

export async function enqueueOfflineMessage(item) {
  const entry = {
    id: item.id || `outbox-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    room_id: item.room_id,
    payload: item.payload,
    plaintextPreview: item.plaintextPreview || '',
    created_at: item.created_at || new Date().toISOString(),
    attempts: item.attempts || 0,
  };
  if (!hasIndexedDb()) {
    memoryOutbox.set(entry.id, structuredClone(entry));
    return entry;
  }
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_OUTBOX, 'readwrite');
    tx.objectStore(STORE_OUTBOX).put(entry);
    tx.oncomplete = () => { db.close(); resolve(entry); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}

export async function listOfflineMessages() {
  if (!hasIndexedDb()) {
    return Array.from(memoryOutbox.values()).sort((a, b) => a.created_at.localeCompare(b.created_at));
  }
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_OUTBOX, 'readonly');
    const req = tx.objectStore(STORE_OUTBOX).getAll();
    req.onsuccess = () => {
      db.close();
      const rows = (req.result || []).sort((a, b) => a.created_at.localeCompare(b.created_at));
      resolve(rows);
    };
    req.onerror = () => { db.close(); reject(req.error); };
  });
}

export async function removeOfflineMessage(id) {
  if (!hasIndexedDb()) {
    memoryOutbox.delete(id);
    return;
  }
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_OUTBOX, 'readwrite');
    tx.objectStore(STORE_OUTBOX).delete(id);
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}

export async function flushOfflineOutbox(sendFn) {
  const items = await listOfflineMessages();
  let sent = 0;
  let failed = 0;
  for (const item of items) {
    try {
      await sendFn(item);
      await removeOfflineMessage(item.id);
      sent++;
    } catch {
      failed++;
    }
  }
  return { sent, failed, remaining: failed };
}
