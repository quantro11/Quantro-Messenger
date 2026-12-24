import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import { decryptKeyBackupFromCloud, encryptKeyBackupForCloud } from '../js/cloud-key-vault.js';
import settingsHandler, { isSafePreviewUrl } from '../api/settings.js';
import { SESSION_COOKIE_NAME, signSessionToken } from '../api/_security.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function mockRes() {
  const headers = {};
  return {
    statusCode: 200,
    body: null,
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    getHeader(k) { return headers[k.toLowerCase()]; },
    status(code) { this.statusCode = code; return this; },
    json(obj) { this.body = obj; return this; },
  };
}

describe('Quantro v26.4 — Zero-Knowledge Cloud Key Vault, ?join= Auto-Join & SSRF-Safe Link Preview', () => {
  it('encryptKeyBackupForCloud & decryptKeyBackupFromCloud roundtrip with AES-256-GCM and reject wrong passphrase or tamper', async () => {
    const sampleIdentity = { fingerprint: 'QRSA-FP-123456', encJwk: { kty: 'RSA', n: 'abc' }, signJwk: { kty: 'RSA', n: 'def' } };
    const env = await encryptKeyBackupForCloud(sampleIdentity, 'CokGucluParola!2026', { iterations: 100_000 });
    assert.equal(env.v, 1);
    assert.equal(env.alg, 'PBKDF2-SHA256+AES-256-GCM');
    assert.equal(env.fp, 'QRSA-FP-123456');
    assert.ok(!JSON.stringify(env).includes('CokGucluParola'));

    const restored = await decryptKeyBackupFromCloud(env, 'CokGucluParola!2026');
    assert.deepEqual(restored, sampleIdentity);

    // Wrong passphrase must fail
    await assert.rejects(() => decryptKeyBackupFromCloud(env, 'YanlisParola!9999'));

    // Tampered ciphertext must fail GCM tag verification
    const tampered = { ...env, ct: env.ct.slice(0, -2) + (env.ct.endsWith('AA') ? 'BB' : 'AA') };
    await assert.rejects(() => decryptKeyBackupFromCloud(tampered, 'CokGucluParola!2026'));

    // Short passphrase rejected
    await assert.rejects(() => encryptKeyBackupForCloud(sampleIdentity, '12345'));
  });

  it('isSafePreviewUrl blocks all SSRF vectors and permits clean public HTTPS URLs', () => {
    assert.equal(isSafePreviewUrl('https://quantro-messenger.vercel.app/tanitim'), true);
    assert.equal(isSafePreviewUrl('https://github.com/quantro11'), true);

    const blocked = [
      'http://example.com',
      'https://127.0.0.1/admin',
      'https://169.254.169.254/latest/meta-data/',
      'https://10.0.0.5/',
      'https://192.168.1.1/',
      'https://localhost/secret',
      'https://db.internal/',
      'https://printer.local/',
      'https://[::1]/',
      'https://user:pass@example.com/',
      'https://example.com:8443/',
      'file:///etc/passwd',
      'javascript:alert(1)',
    ];
    for (const bad of blocked) {
      assert.equal(isSafePreviewUrl(bad), false, `SSRF URL should be blocked: ${bad}`);
    }
  });

  it('api/settings.js enforces auth (401) on key_backup & link_preview and returns 400 on SSRF URLs', async () => {
    for (const req of [
      { method: 'GET', query: { resource: 'key_backup' } },
      { method: 'POST', body: { action: 'save_key_backup', envelope: { v: 1 } } },
      { method: 'POST', body: { action: 'delete_key_backup' } },
      { method: 'POST', body: { action: 'link_preview', url: 'https://example.com' } },
    ]) {
      const res = mockRes();
      await settingsHandler({
        ...req,
        headers: { host: 'quantro-messenger.vercel.app', origin: 'https://quantro-messenger.vercel.app' },
      }, res);
      assert.equal(res.statusCode, 401);
    }

    const tok = signSessionToken({ uid: '11111111-1111-4111-8111-111111111111', phone: '+905321234567', name: 'Test' });
    const resSsrf = mockRes();
    await settingsHandler({
      method: 'POST',
      headers: {
        host: 'quantro-messenger.vercel.app',
        origin: 'https://quantro-messenger.vercel.app',
        cookie: `${SESSION_COOKIE_NAME}=${tok}`,
      },
      socket: { remoteAddress: '10.29.0.1' },
      body: { action: 'link_preview', url: 'https://169.254.169.254/latest/meta-data/' },
    }, resSsrf);
    assert.equal(resSsrf.statusCode, 400);
  });

  it('sql/v29_cloud_key_vault.sql enforces FORCE RLS, auth.uid(), zero dynamic SQL, and migrate registration', () => {
    const sql = fs.readFileSync(path.join(ROOT, 'sql', 'v29_cloud_key_vault.sql'), 'utf8');
    assert.match(sql, /ALTER TABLE public\.user_key_backups FORCE ROW LEVEL SECURITY/i);
    assert.match(sql, /auth\.uid\(\)/);
    assert.match(sql, /CREATE OR REPLACE FUNCTION public\.upsert_my_key_backup/i);
    assert.match(sql, /CREATE OR REPLACE FUNCTION public\.get_my_key_backup/i);
    assert.match(sql, /CREATE OR REPLACE FUNCTION public\.delete_my_key_backup/i);
    assert.doesNotMatch(sql, /\bEXECUTE\s+'/i);
    assert.doesNotMatch(sql, /USING\s*\(\s*true\s*\)/i);

    const mig = fs.readFileSync(path.join(ROOT, 'scripts', 'migrate.mjs'), 'utf8');
    assert.ok(mig.includes('v29_cloud_key_vault.sql'));

    const appSrc = fs.readFileSync(path.join(ROOT, 'js', 'app.js'), 'utf8');
    assert.ok(appSrc.includes("qs.get('join')"));
    assert.ok(appSrc.includes("case 'cloud-vault-save':"));
    assert.ok(appSrc.includes("case 'cloud-vault-restore':"));
  });
});
